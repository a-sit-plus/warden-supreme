package at.asitplus.attestation

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.fromIosEncodedPublicKeyLength
import at.asitplus.signum.indispensable.iosEncoded
import at.asitplus.signum.indispensable.misc.ANSIECPrefix
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import kotlin.io.encoding.Base64
import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.time.Instant

/** All encodings a client may have passed to App Attest for this key. */
internal fun PublicKey.transcodeToAllFormats(): List<ByteArray> = when (this) {
    is EcdsaPublicKey -> listOf(
        asn1.toDer(),
        toAnsiX963Encoded(useCompressed = preferCompressedRepresentation),
        toAnsiX963Encoded(useCompressed = !preferCompressedRepresentation),
        didEncoded.encodeToByteArray()
    )

    is RsaPublicKey -> listOf(
        asn1.toDer(),
        iosEncoded,
        didEncoded.encodeToByteArray()
    )

    else -> throw IllegalArgumentException("Unsupported public key type: ${this::class}")
}

/**
 * Parses a public key from X.509 SubjectPublicKeyInfo DER, or from either of the raw formats iOS exports:
 * uncompressed ANSI X9.63 (EC) and PKCS#1 DER (RSA).
 */
internal fun ByteArray.parseToSignumPublicKey(): PublicKey = when (firstOrNull()) {
    ANSIECPrefix.UNCOMPRESSED.prefixByte -> EcdsaPublicKey.fromAnsiX963Bytes(
        ECCurve.fromIosEncodedPublicKeyLength(size)
            ?: throw IllegalArgumentException("Unknown curve in iOS raw key"),
        this,
    )

    else -> catchingUnwrapped { PublicKey.fromAsn1(this) }.getOrElse { spkiError ->
        catchingUnwrapped { RsaPublicKey.fromAsn1.PKCS1(this) }
            .getOrElse { throw IllegalArgumentException("Unknown public key encoding", spkiError) }
    }
}

internal fun ByteArray.encodeBase64() = Base64.encode(this)

class InstantLongSerializer : KSerializer<Instant> {

    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("InstantLongSerializer", PrimitiveKind.LONG)

    override fun deserialize(decoder: Decoder): Instant = Instant.fromEpochMilliseconds(decoder.decodeLong())

    override fun serialize(encoder: Encoder, value: Instant) = encoder.encodeLong(value.toEpochMilliseconds())
}
