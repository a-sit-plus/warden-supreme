package at.asitplus.attestation.supreme


import at.asitplus.attestation.android.androidAttestationExtension
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class InstantLongSerializer : KSerializer<Instant> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("InstantLongSerializer", PrimitiveKind.LONG)

    override fun deserialize(decoder: Decoder): kotlin.time.Instant {
        return kotlin.time.Instant.fromEpochMilliseconds(decoder.decodeLong())
    }

    override fun serialize(encoder: Encoder, value: kotlin.time.Instant) {
        encoder.encodeLong(value.toEpochMilliseconds())
    }
}

object DigestSerializer : KSerializer<Digest> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("DigestNamer", PrimitiveKind.STRING)
    override fun deserialize(decoder: Decoder): Digest =
        decoder.decodeString()
            .let { name -> at.asitplus.signum.indispensable.digest.WellKnownDigest.entries.single { it.name == name } }

    override fun serialize(encoder: Encoder, value: Digest) {
        encoder.encodeString(value.name)
    }
}

/**
 * Warden's wire names of the elliptic curves it supports: the JOSE/JWK names of the NIST curves.
 * Signum no longer makes curves serializable (it dropped `ECCurveSerializer` and `jwkName`), so Warden owns this mapping.
 */
private val wardenCurveNames: Map<ECCurve, String> = mapOf(
    ECCurve.SECP_256_R_1 to "P-256",
    ECCurve.SECP_384_R_1 to "P-384",
    ECCurve.SECP_521_R_1 to "P-521",
)

/** The curve's wire name in Warden (`P-256`, `P-384`, `P-521`); throws for curves Warden does not support. */
val ECCurve.wardenName: String
    get() = wardenCurveNames[this] ?: throw IllegalArgumentException("Curve $name is not supported by Warden Supreme")

/** Resolves a Warden curve wire name (`P-256`, `P-384`, `P-521`), or `null` if unknown. */
fun ECCurve.Companion.fromWardenNameOrNull(name: String): ECCurve? =
    wardenCurveNames.entries.firstOrNull { it.value == name }?.key

/** (De)serializes an [ECCurve] by its Warden wire name (`P-256`, `P-384`, `P-521`). Same wire format as before. */
object ECCurveSerializer : KSerializer<ECCurve> {
    internal val supportedNames: Collection<String> get() = wardenCurveNames.values

    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("EllipticCurveName", PrimitiveKind.STRING)

    override fun deserialize(decoder: Decoder): ECCurve = decoder.decodeString().let { name ->
        ECCurve.fromWardenNameOrNull(name) ?: wardenCurveNames.keys.firstOrNull { it.name == name }
            ?: throw SerializationException("Unsupported EC curve '$name'")
    }

    override fun serialize(encoder: Encoder, value: ECCurve) {
        val name = wardenCurveNames[value] ?: throw SerializationException("Unsupported EC curve '${value.name}'")
        encoder.encodeString(name)
    }
}


object DurationWholeSecondsSerializer : KSerializer<Duration> {
    override val descriptor = PrimitiveSerialDescriptor("DurationInWholeSeconds", PrimitiveKind.LONG)

    override fun deserialize(decoder: Decoder): Duration = decoder.decodeLong().seconds

    override fun serialize(encoder: Encoder, value: Duration) {
        encoder.encodeLong(value.inWholeSeconds)
    }
}


object BitLengthSerializer : KSerializer<BitLength> {
    override val descriptor = PrimitiveSerialDescriptor("BitLength", PrimitiveKind.INT)
    override fun deserialize(decoder: Decoder): BitLength {
        val bits = decoder.decodeInt()
        return BitLength.fromBits(bits.toUInt())
    }

    override fun serialize(encoder: Encoder, value: BitLength) {
        encoder.encodeInt(value.bits.toInt())
    }
}

/**
 * Returns a list of certificates that contain an attestation extension; in-order.
 *
 * @throws Throwable In case a certificate in the chain is malformed
 */
@Throws(Throwable::class)
fun CertificateChain.withAndroidAttestationExtensions(): List<Certificate> =
    filter { it.androidAttestationExtension != null }

/**
 * Returns the certificate matching the predicate that is closest to the root. Can be the root itself.
 *
 * @throws Throwable if no match is found
 */
fun List<Certificate>.closestToRoot(predicate: (Certificate) -> Boolean) = last(predicate)

/**
 * Returns the certificate matching the predicate that is closes to the root. Can be the root itself.
 */
fun List<Certificate>.closestToRootOrNull(predicate: (Certificate) -> Boolean) =
    catchingUnwrapped { closestToRoot(predicate) }.getOrNull()
