package at.asitplus.attestation

import at.asitplus.awesn1.BERTags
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

/** Parses a DER-encoded public key, or one in the raw format iOS uses. */
internal fun ByteArray.parseToSignumPublicKey(): PublicKey =
    try {
        PublicKey.fromAsn1(this)
    } catch (_: Throwable) {
        when (firstOrNull()?.toUByte()) {
            ANSIECPrefix.UNCOMPRESSED.prefixUByte -> EcdsaPublicKey.fromAnsiX963Bytes(
                ECCurve.fromIosEncodedPublicKeyLength(size)
                    ?: throw IllegalArgumentException("Unknown curve in iOS raw key"),
                this,
            )
            (BERTags.SEQUENCE or BERTags.CONSTRUCTED) -> RsaPublicKey.fromAsn1.PKCS1(this)
            else -> throw IllegalArgumentException("Unknown iOS key type")
        }
    }

internal fun ByteArray.encodeBase64() = Base64.encode(this)

class InstantLongSerializer : KSerializer<Instant> {

    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("InstantLongSerializer", PrimitiveKind.LONG)

    override fun deserialize(decoder: Decoder): Instant = Instant.fromEpochMilliseconds(decoder.decodeLong())

    override fun serialize(encoder: Encoder, value: Instant) = encoder.encodeLong(value.toEpochMilliseconds())
}
