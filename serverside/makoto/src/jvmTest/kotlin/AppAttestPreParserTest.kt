package at.asitplus.attestation

import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.testballoon.matrix.matrixSuite
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.dataformat.cbor.CBORFactory
import com.fasterxml.jackson.module.kotlin.registerKotlinModule
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.types.shouldBeInstanceOf
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Date
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/** `30 80` repeated [levels] times, then the matching end-of-contents octets: indefinite-length BER, nested [levels] deep. */
internal fun indefiniteNesting(levels: Int): ByteArray =
    ByteArray(2 * levels) { if (it % 2 == 0) 0x30 else 0x80.toByte() } + ByteArray(2 * levels)

/** Definite-length SEQUENCEs nested [levels] deep around [innermost], built in one pass (headers outermost first). */
internal fun definiteNesting(levels: Int, innermost: ByteArray = byteArrayOf(0x05, 0x00)): ByteArray {
    val headers = ArrayList<ByteArray>(levels)
    var length = innermost.size
    repeat(levels) {
        val header = byteArrayOf(0x30) + encodeLength(length)
        headers += header
        length += header.size
    }
    val out = java.io.ByteArrayOutputStream(length)
    headers.asReversed().forEach(out::write)
    out.write(innermost)
    return out.toByteArray()
}

private fun encodeLength(length: Int): ByteArray = when {
    length < 0x80 -> byteArrayOf(length.toByte())
    length < 0x100 -> byteArrayOf(0x81.toByte(), length.toByte())
    length < 0x10000 -> byteArrayOf(0x82.toByte(), (length shr 8).toByte(), length.toByte())
    else -> byteArrayOf(0x83.toByte(), (length shr 16).toByte(), (length shr 8).toByte(), length.toByte())
}

/**
 * A well-formed, self-signed certificate whose App Attest nonce extension holds [nonceExtensionValue] (the contents
 * of `extnValue`). The JDK and BouncyCastle accept the certificate itself, because neither parses the contents of an
 * unknown extension, but App Attest verification parses them to read the nonce.
 */
private fun certificateWithNonceExtension(nonceExtensionValue: ByteArray): ByteArray {
    val keys = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    return JcaX509v3CertificateBuilder(
        X500Name("CN=crafted"), BigInteger.ONE, Date(0), Date(4_102_444_800_000), X500Name("CN=crafted"), keys.public,
    ).addExtension(ASN1ObjectIdentifier("1.2.840.113635.100.8.2"), false, nonceExtensionValue)
        .build(JcaContentSignerBuilder("SHA256withECDSA").build(keys.private))
        .encoded
}

val AppAttestPreParserTest by matrixSuite {
    val sample = Attestation.fromJSON(
        requireNotNull(this::class.java.classLoader.getResourceAsStream("ios-appattest.json")).readBytes().decodeToString()
    ) as IosHomebrewAttestation
    val sampleObject = appAttestReader.readValue<AttestationObject>(sample.attestation)
    val cborWriter = ObjectMapper(CBORFactory()).registerKotlinModule()
    val (credentialCertificate, intermediateCertificate) = sampleObject.attStmt.x5c

    fun withStatement(x5c: List<ByteArray> = sampleObject.attStmt.x5c, receipt: ByteArray = sampleObject.attStmt.receipt) =
        cborWriter.writeValueAsBytes(sampleObject.copy(attStmt = AttestationObject.AttestationStatement(x5c, receipt)))

    val makoto = Makoto(
        IosAttestationConfiguration(
            IosAttestationConfiguration.AppData("9CYHJNG644", "at.asitplus.signumtest.iosApp", sandbox = true)
        ),
        FixedTimeClock(2024u, 10u, 1u),
        verificationTimeOffset = 12.hours + 45.minutes,
    )

    // The pre-parser relies on this: if BouncyCastle ever recursed without a limit again, these would overflow the stack
    "BouncyCastle stops at its nesting limit with an ordinary exception" {
        shouldThrow<Exception> { X509CertificateHolder(indefiniteNesting(60_000)) }
        shouldThrow<Exception> { X509CertificateHolder(definiteNesting(100_000)) }
        shouldThrow<Exception> { indefiniteNesting(60_000).readAsSignedData() }
        shouldThrow<Exception> { definiteNesting(100_000).readAsSignedData() }
    }

    "Statements the pre-parser rejects" - {
        mapOf(
            "indefinite-length nesting in the intermediate certificate" to
                    withStatement(x5c = listOf(credentialCertificate, indefiniteNesting(60_000))),
            "indefinite-length nesting in the credential certificate" to
                    withStatement(x5c = listOf(indefiniteNesting(60_000), intermediateCertificate)),
            "indefinite-length nesting in the receipt" to withStatement(receipt = indefiniteNesting(60_000)),
            "definite-length nesting in the receipt" to withStatement(receipt = definiteNesting(100_000)),
            "no certificate" to withStatement(x5c = emptyList()),
            "eleven certificates" to withStatement(x5c = listOf(credentialCertificate) + List(10) { intermediateCertificate }),
        ).forEach { (name, attestationObject) ->
            name {
                makoto.ios.verifyAppAttestation(attestationObject, sample.clientDataJSON)
                    .shouldBeInstanceOf<AttestationResult.Error>()
                    .cause.shouldBeInstanceOf<AttestationException.Content>()
            }
        }
    }

    "Ten certificates pass the pre-parser and fail chain validation" {
        makoto.ios.verifyAppAttestation(
            withStatement(x5c = listOf(credentialCertificate) + List(9) { intermediateCertificate }),
            sample.clientDataJSON,
        ).shouldBeInstanceOf<AttestationResult.Error>()
            .cause.shouldBeInstanceOf<AttestationException.Certificate.Trust>()
    }

    // The pre-parser does not look into extensions; BouncyCastle's limit protects the App Attest library reading the nonce
    "Deep nesting inside the nonce extension fails verification without overflowing the stack" {
        makoto.ios.verifyAppAttestation(
            withStatement(x5c = listOf(certificateWithNonceExtension(definiteNesting(100_000)), intermediateCertificate)),
            sample.clientDataJSON,
        ).shouldBeInstanceOf<AttestationResult.Error>()
    }

    "The unmodified sample still verifies" {
        makoto.ios.verifyAppAttestation(withStatement(), sample.clientDataJSON)
            .shouldBeInstanceOf<AttestationResult.IOS.Verified>()
    }
}
