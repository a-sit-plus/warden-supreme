@file:OptIn(ExperimentalTime::class)

package at.asitplus.attestation


import at.asitplus.awesn1.*
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.decodeToUtf8String
import at.asitplus.awesn1.encoding.parse
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.io.ByteArrayBase64Serializer
import at.asitplus.signum.indispensable.io.X509CertificateBase64Serializer
import at.asitplus.signum.indispensable.misc.ANSIECPrefix
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import ch.veehait.devicecheck.appattest.attestation.AttestationValidator
import ch.veehait.devicecheck.appattest.attestation.ValidatedAttestation
import ch.veehait.devicecheck.appattest.common.AuthenticatorData
import ch.veehait.devicecheck.appattest.common.AuthenticatorDataFlag
import ch.veehait.devicecheck.appattest.receipt.Receipt
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.listSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import net.swiftzer.semver.SemVer
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DLSequence
import org.bouncycastle.asn1.DLTaggedObject
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.util.encoders.Base64
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.ZoneId
import java.util.*
import javax.annotation.processing.Generated
import kotlin.experimental.and
import kotlin.experimental.xor
import kotlin.time.Clock
import kotlin.time.ExperimentalTime
import kotlin.time.toJavaInstant
import kotlin.time.toKotlinInstant

/**
 * The certificate's public key, encoded exactly as in the certificate's `subjectPublicKeyInfo`.
 *
 * For algorithms the JDK does not know (e.g. ML-DSA on JDK < 24), [X509Certificate.getPublicKey] returns a generic
 * `X509Key`, which JDK 17 re-encodes with NULL algorithm parameters. That breaks byte-wise key comparisons against the
 * client's SPKI. For all keys whose JDK encoding already matches, this returns [X509Certificate.getPublicKey] itself.
 */
fun X509Certificate.canonicalPublicKey(): PublicKey {
    val jdkKey = publicKey
    val spki = org.bouncycastle.asn1.x509.Certificate.getInstance(encoded).subjectPublicKeyInfo.encoded
    return if (jdkKey.encoded.contentEquals(spki)) jdkKey else CanonicallyEncodedPublicKey(jdkKey.algorithm, spki)
}

private class CanonicallyEncodedPublicKey(private val alg: String, private val der: ByteArray) : PublicKey {
    override fun getAlgorithm() = alg
    override fun getFormat() = "X.509"
    override fun getEncoded(): ByteArray = der.copyOf()
    override fun equals(other: Any?) = (other is PublicKey) && other.format == "X.509" && der.contentEquals(other.encoded)
    override fun hashCode() = der.contentHashCode()
    override fun toString() = "CanonicallyEncodedPublicKey($alg, ${der.size} bytes)"
}

//copied from AppAttest Library
private val certificateFactory = CertificateFactory.getInstance("X.509")
fun ByteArray.parseToCertificate(): X509Certificate? = kotlin.runCatching {
    certificateFactory.generateCertificate(this.inputStream()) as X509Certificate
}.getOrNull()

data class AttestationObject(
    val fmt: String,
    val attStmt: AttestationStatement,
    val authData: ByteArray
) {
    data class AttestationStatement(
        val x5c: List<ByteArray>,
        val receipt: ByteArray
    )
}

internal data class AssertionEnvelope(
    val signature: ByteArray,
    val authenticatorData: ByteArray,
) {
    @Generated
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as AssertionEnvelope

        if (!signature.contentEquals(other.signature)) return false
        if (!authenticatorData.contentEquals(other.authenticatorData)) return false

        return true
    }

    fun authenticatorDataParsed(): AuthenticatorData {
        val authenticatorDataBlob = authenticatorData.copyOf()
        authenticatorDataBlob[AuthenticatorData.FLAGS_INDEX] =
            authenticatorDataBlob[AuthenticatorData.FLAGS_INDEX]
                .and(AuthenticatorDataFlag.ED.bitmask.xor(1))
                .and(AuthenticatorDataFlag.AT.bitmask.xor(1))
        return AuthenticatorData.parse(authenticatorDataBlob)

    }

    @Generated
    override fun hashCode(): Int {
        var result = signature.contentHashCode()
        result = 31 * result + authenticatorData.contentHashCode()
        return result
    }
}

internal fun ByteArray.readAsSignedData(): CMSSignedData = ASN1InputStream(this).use {
    it.readObject().let(ContentInfo::getInstance).let(::CMSSignedData)
}
//END COPIED



//the following two functions are ripped and adapted from https://github.com/veehaitch/devicecheck-appattest
private inline fun <reified T : Any> ASN1InputStream.readObjectAs(): T = this.readObject() as T
private fun X509Certificate.getTaggedOctetString(oid: String, tagNo: Int): DEROctetString? {
    val value = getExtensionValue(oid)
    val envelope = ASN1InputStream(value).readObjectAs<DEROctetString>()
    val sequence = ASN1InputStream(envelope.octetStream).readObjectAs<DLSequence>()
    val taggedObject =
        sequence.firstOrNull {
            (it is DLTaggedObject) && it.tagNo == tagNo
                    && (it.baseObject as DEROctetString).octets.isNotEmpty()
        } as DLTaggedObject?
    return taggedObject?.baseObject as DEROctetString?
}

/**
 * The iOS version and build number from Apple's OS-version extension of [this] App Attest credential certificate (the
 * first `x5c` entry of an App Attest attestation object). Only reads the certificate; nothing is verified, so it also
 * works for attestations that failed verification.
 *
 * The version is `null` if it is absent or no valid [SemVer]; the build number is `null` if it is absent.
 * Throws if the build number is present but malformed, or if the certificate lacks the OS-version extension altogether.
 */
fun X509Certificate.appAttestOsVersions(): ParsedVersions = runCatching {
    getTaggedOctetString(
        oid = AttestationValidator.AppleCertificateExtensions.OS_VERSION_OID,
        tagNo = AttestationValidator.AppleCertificateExtensions.OS_VERSION_TAG_NO,
    )?.octets?.let(::String)?.let { SemVer.parse(it) }
}.getOrNull() to getTaggedOctetString(
    oid = AttestationValidator.AppleCertificateExtensions.OS_VERSION_OID,
    //the SemVer-encoded iOS version and the build number use distinct tags, which are three numbers apart
    tagNo = AttestationValidator.AppleCertificateExtensions.OS_VERSION_TAG_NO + 3,
)?.octets?.let(::String)?.let(::BuildNumber)

fun Receipt.serialize(): ByteArray = p7
fun ByteArray.readAsReceipt() = Receipt(Receipt.Payload.parse(readAsSignedData()), this)


fun ValidatedAttestation.canonicalize(): CanonicalIosAttestation = CanonicalIosAttestation(this)

/**
 * Canonical, serializable representation of [ValidatedAttestation]
 */
@Serializable(with = CanonicalIosAttestation.Serializer::class)
data class CanonicalIosAttestation(val cert: X509Certificate, val receipt: Receipt, val iosVersion: String?) :
    Asn1Encodable<Asn1Sequence> {
    constructor(validatedAttestation: ValidatedAttestation) : this(
        validatedAttestation.certificate,
        validatedAttestation.receipt,
        validatedAttestation.iOSVersion
    )

    fun toValidatedAttestation(): ValidatedAttestation = ValidatedAttestation(cert, receipt, iosVersion)

    override fun encodeToTlv() = Asn1.Sequence {
        +Asn1Element.parse(cert.encoded)
        +Asn1OctetString(receipt.p7)
        iosVersion?.let { +Asn1String.UTF8(it) }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CanonicalIosAttestation) return false

        if (!cert.encoded.contentEquals(other.cert.encoded)) return false
        if (!receipt.p7.contentEquals(other.receipt.p7)) return false
        if (iosVersion != other.iosVersion) return false

        return true
    }

    override fun hashCode(): Int {
        var result = cert.encoded.contentHashCode()
        result = 31 * result + receipt.p7.contentHashCode()
        result = 31 * result + (iosVersion?.hashCode() ?: 0)
        return result
    }


    object Serializer : KSerializer<CanonicalIosAttestation> {
        override val descriptor = listSerialDescriptor<String>()

        override fun serialize(
            encoder: Encoder,
            value: CanonicalIosAttestation
        ) {
            encoder.encodeSerializableValue(ValidatedAttestationSerializer, value.toValidatedAttestation())
        }

        override fun deserialize(decoder: Decoder): CanonicalIosAttestation {
            return CanonicalIosAttestation(decoder.decodeSerializableValue(ValidatedAttestationSerializer))
        }
    }

    companion object : Asn1Decodable<Asn1Sequence, CanonicalIosAttestation> {
        override fun doDecode(src: Asn1Sequence): CanonicalIosAttestation = src.decodeAs {
            val cert = at.asitplus.signum.indispensable.pki.Certificate.fromAsn1(next())

            val receipt = next().asOctetString().content.let {
                Receipt(Receipt.Payload.parse((it.readAsSignedData())), it)
            }
            val iosVersion = if (hasNext())
                next().asPrimitive().decodeToUtf8String()
            else null

            CanonicalIosAttestation(cert.toJcaCertificateBlocking(), receipt, iosVersion?.value)
        }
    }
}

object ValidatedAttestationSerializer : KSerializer<ValidatedAttestation> {
    override val descriptor = listSerialDescriptor<String>()

    override fun serialize(
        encoder: Encoder,
        value: ValidatedAttestation
    ) {

        val encoder = encoder.beginCollection(descriptor, if (value.iOSVersion == null) 2 else 3)
        encoder.encodeSerializableElement(
            X509CertificateBase64Serializer.descriptor, 0,
            X509CertificateBase64Serializer, value.certificate.toKmpCertificate()
        )
        encoder.encodeSerializableElement(
            ByteArrayBase64Serializer.descriptor,
            1,
            ByteArrayBase64Serializer,
            value.receipt.p7
        )
        value.iOSVersion?.let {
            encoder.encodeStringElement(String.serializer().descriptor, 2, it)
        }
        encoder.endStructure(descriptor)
    }

    override fun deserialize(decoder: Decoder): ValidatedAttestation {
        val decoder = decoder.beginStructure(descriptor)
        val cert = decoder.decodeSerializableElement(
            X509CertificateBase64Serializer.descriptor,
            decoder.decodeElementIndex(X509CertificateBase64Serializer.descriptor),
            X509CertificateBase64Serializer
        )
        val receipt = decoder.decodeSerializableElement(
            ByteArrayBase64Serializer.descriptor,
            decoder.decodeElementIndex(ByteArrayBase64Serializer.descriptor),
            ByteArrayBase64Serializer
        ).let { Receipt(Receipt.Payload.parse((it.readAsSignedData())), it) }

        val iosVersion = decoder.decodeElementIndex(String.serializer().descriptor)
            .let { if (it == -1) null else decoder.decodeStringElement(String.serializer().descriptor, it) }
        decoder.endStructure(descriptor)
        return ValidatedAttestation(cert.toJcaCertificateBlocking(), receipt, iosVersion)
    }
}

internal fun PublicKey.transcodeToAllFormats() = toPublicKey().let {
    when (it) {
        is EcdsaPublicKey -> listOf(
            it.asn1.toDer(),
            it.toAnsiX963Encoded(useCompressed = it.preferCompressedRepresentation),
            it.toAnsiX963Encoded(useCompressed = !it.preferCompressedRepresentation),
            it.didEncoded.encodeToByteArray()
        )

        is RsaPublicKey -> listOf(
            it.asn1.toDer(),
            it.iosEncoded,
            it.didEncoded.encodeToByteArray()
        )

        else -> throw IllegalArgumentException("Unsupported public key type: ${it::class}")
    }
}

internal fun String.decodeBase64ToArray() = Base64.decode(this)

internal fun ByteArray.encodeBase64() = Base64.toBase64String(this)

internal fun Clock.toJavaClock(): java.time.Clock =
    object : java.time.Clock() {
        override fun getZone(): ZoneId = systemDefaultZone().zone


        override fun withZone(zone: ZoneId?): java.time.Clock {
            TODO("Not yet implemented")
        }

        override fun instant(): Instant = now().toJavaInstant()

    }

internal fun kotlin.time.Instant.toJavaDate() = Date.from(toJavaInstant())

fun ByteArray.parseToPublicKey(): PublicKey =
    try {
        CryptoPublicKey.fromAsn1(this).toJcaPublicKey()
    } catch (e: Throwable) {
        when (firstOrNull()?.toUByte()) {
            ANSIECPrefix.UNCOMPRESSED.prefixUByte -> EcdsaPublicKey.fromIosEncoded(this)
            (BERTags.SEQUENCE or BERTags.CONSTRUCTED) -> RsaPublicKey.fromIosEncoded(this)
            else -> throw IllegalArgumentException("Unknown iOS key type")
        }.toJcaPublicKey()
    }

/**
 * Drops or adds zero bytes at the start until the [size] is reached
 */
private fun ByteArray.ensureSize(size: Int): ByteArray = when {
    this.size > size -> this.drop(1).toByteArray().ensureSize(size)
    this.size < size -> (byteArrayOf(0) + this).ensureSize(size)
    else -> this
}

// taken from https://github.com/Kotlin/kotlinx-datetime/pull/249/
fun java.time.Clock.toKotlinClock(): Clock = let {
    object : Clock {
        override fun now(): kotlin.time.Instant = instant().toKotlinInstant()
    }
}

class InstantLongSerializer : KSerializer<kotlin.time.Instant> {

    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("InstantLongSerializer", PrimitiveKind.LONG)

    override fun deserialize(decoder: Decoder): kotlin.time.Instant {
        return kotlin.time.Instant.fromEpochMilliseconds(decoder.decodeLong())
    }

    override fun serialize(encoder: Encoder, value: kotlin.time.Instant) {
        encoder.encodeLong(value.toEpochMilliseconds())
    }

}
