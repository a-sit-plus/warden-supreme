@file:OptIn(ExperimentalTime::class)

package at.asitplus.attestation

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.PatchLevel
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.attestation.data.SecurityLevel
import at.asitplus.attestation.data.TEST_REVOCATION
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.AttributeTypeAndValue
import org.bouncycastle.asn1.x500.RDN
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Date
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.ExperimentalTime

private fun tlv(tag: Int, content: ByteArray): ByteArray = ByteArrayOutputStream().apply {
    write(tag)
    when {
        content.size < 0x80 -> write(content.size)
        content.size < 0x100 -> { write(0x81); write(content.size) }
        content.size < 0x10000 -> { write(0x82); write(content.size shr 8); write(content.size) }
        else -> { write(0x83); write(content.size shr 16); write(content.size shr 8); write(content.size) }
    }
    write(content)
}.toByteArray()

private fun constructed(tag: Int, children: Int): ByteArray =
    tlv(tag, ByteArray(children * 2) { if (it % 2 == 0) 0x05 else 0x00 }) // NULLs

/** [levels] SEQUENCEs nested in one another, built from the inside out. */
private fun nestedSequences(levels: Int): ByteArray {
    var der = byteArrayOf(0x05, 0x00)
    repeat(levels) { der = tlv(0x30, der) }
    return der
}

/** A certificate whose issuer name is one RDN of [attributes] attributes of distinct types. */
private fun certificateWithLargeRdn(attributes: Int): ByteArray {
    val keys = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    val rdn = RDN(Array(attributes) { AttributeTypeAndValue(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.${it + 1}"), DERUTF8String("x")) })
    return X509v3CertificateBuilder(
        X500Name(arrayOf(rdn)), BigInteger.ONE, Date(), Date(System.currentTimeMillis() + 60_000), X500Name("CN=leaf"),
        SubjectPublicKeyInfo.getInstance(keys.public.encoded),
    ).build(JcaContentSignerBuilder("SHA256withECDSA").build(keys.private)).encoded
}

val Asn1InputLimitsTest by matrixSuite {

    "A SEQUENCE" - {
        "of MAX_CHILDREN children is accepted" {
            shouldNotThrowAny { Asn1InputLimits.requireWithinLimits(constructed(0x30, Asn1InputLimits.MAX_CHILDREN)) }
        }
        "of one child more is rejected" {
            shouldThrow<Asn1Exception> { Asn1InputLimits.requireWithinLimits(constructed(0x30, Asn1InputLimits.MAX_CHILDREN + 1)) }
        }
    }

    "A SET of one child more than MAX_CHILDREN is rejected" {
        shouldThrow<Asn1Exception> { Asn1InputLimits.requireWithinLimits(constructed(0x31, Asn1InputLimits.MAX_CHILDREN + 1)) }
    }

    "A context-specific constructed element of one child more than MAX_CHILDREN is rejected" {
        shouldThrow<Asn1Exception> { Asn1InputLimits.requireWithinLimits(constructed(0xA0, Asn1InputLimits.MAX_CHILDREN + 1)) }
    }

    "A SET deep inside an OCTET STRING that encapsulates DER is checked" {
        val hidden = tlv(0x30, tlv(0x04, tlv(0x30, constructed(0x31, Asn1InputLimits.MAX_CHILDREN + 1))))
        shouldThrow<Asn1Exception> { Asn1InputLimits.requireWithinLimits(hidden) }
    }

    "Deep nesting is walked without recursion" {
        shouldNotThrowAny { Asn1InputLimits.requireWithinLimits(nestedSequences(100_000)) }
    }

    "Indefinite-length BER is rejected" {
        shouldThrow<Asn1Exception> { Asn1InputLimits.requireWithinLimits(byteArrayOf(0x30, 0x80.toByte(), 0x05, 0x00, 0x00, 0x00)) }
    }

    "Trailing bytes are rejected" {
        shouldThrow<Asn1Exception> { Asn1InputLimits.requireWithinLimits(byteArrayOf(0x05, 0x00, 0x05, 0x00)) }
    }

    "Android verification" - {
        val challenge = "42".encodeToByteArray()
        val packageName = "fa.ke.it.till.you.make.it"
        val signatureDigest = Random.nextBytes(32)
        val chain = FakeAttestations.createAttestationWithKeys(
            challenge, packageName, signatureDigest, 5, 11, securityLevel = SecurityLevel.STRONGBOX,
        ).certificateChain.map { it.encoded }
        val makoto = Makoto(
            androidAttestationConfiguration = AndroidAttestationConfiguration(
                applications = listOf(AndroidAttestationConfiguration.AppData(packageName, setOf(signatureDigest), appVersion = 5)),
                androidVersion = 11,
                patchLevel = PatchLevel(2021, 8),
                requireStrongBox = true,
                hardwareTrustedRoots = setOf(TrustedRoot.Certificate(Certificate.fromAsn1(chain.last()))),
                revocation = TEST_REVOCATION,
            ),
            verificationTimeOffset = Duration.ZERO,
        )
        val unparsable = "Could not parse Android attestation certificate chain"

        "verifies the unmodified chain" {
            makoto.verifyAttestation(chain, challenge).shouldBeInstanceOf<AttestationResult.Android.Verified>()
        }

        "reports a certificate beyond the limits as unparsable" {
            val result = makoto.verifyAttestation(listOf(certificateWithLargeRdn(Asn1InputLimits.MAX_CHILDREN + 1)) + chain, challenge)
            result.shouldBeInstanceOf<AttestationResult.Error>().explanation shouldBe unparsable
        }

        "parses a certificate within the limits and fails it later" {
            val result = makoto.verifyAttestation(listOf(certificateWithLargeRdn(Asn1InputLimits.MAX_CHILDREN)) + chain, challenge)
            result.shouldBeInstanceOf<AttestationResult.Error>().explanation shouldNotBe unparsable
        }
    }
}
