package at.asitplus.attestation.supreme

import kotlinx.datetime.TimeZone
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Duration
import kotlin.time.Instant
import at.asitplus.awesn1.ObjectIdentifier

/**
 * The [AttestationChallenge.version] an [AttestationVerifier] issues, set through
 * [SupremeConfiguration.challengeVersion]. Each value maps to one [AttestationChallenge] factory method.
 *
 * Clients reject challenges whose version is newer than the newest version they support, and accept all older ones.
 * A version therefore sets the **minimum** Warden Supreme client release:
 *
 * | Value | Factory                                      | Accepted by clients | Adds                                                        |
 * |-------|----------------------------------------------|---------------------|-------------------------------------------------------------|
 * | [V2]  | [AttestationChallenge.SignatureOnlyV2]       | 1.0.x and newer     | signature-authenticated CSRs                                |
 * | [V3]  | [AttestationChallenge.HashCapableV3]         | 1.1.x and newer     | hash authentication and requested attributes                 |
 * | [V4]  | [AttestationChallenge.MlDsaAndInfoCapableV4] | 1.3.x and newer     | ML-DSA key constraints; client tolerates `AttestationResponse.info` |
 *
 * The default is [V3], which keeps every client from 1.1.x on working. Deployments that must serve 1.0.x clients set
 * [V2]; deployments that request ML-DSA keys or set `AttestationResponse.info` must set [V4].
 *
 * Serialized as its [number] (e.g. `challengeVersion: 4` in YAML), matching [AttestationChallenge.version] on the wire.
 */
@Serializable(with = ChallengeVersion.NumberSerializer::class)
enum class ChallengeVersion(
    /** The [AttestationChallenge.version] put on the wire. */
    val number: Int,
) {
    /** All clients (1.0.x on). Signature authentication only; no requested attributes, no ML-DSA. */
    V2(2),

    /** Clients from 1.1.x on. Adds hash authentication and requested attributes; no ML-DSA. */
    V3(3),

    /** Clients from 1.3.x on. Adds ML-DSA key constraints; the client tolerates `AttestationResponse.info`. */
    V4(4);

    /**
     * Throws [IllegalArgumentException] if a challenge with this version cannot express [dataAuth],
     * [toBeAttestedAttributes] or [keyConstraints].
     */
    @Throws(IllegalArgumentException::class)
    internal fun requireSupports(
        dataAuth: DataAuthentication,
        toBeAttestedAttributes: AttestationChallenge.CertificationRequestAttributeAttestationDescriptor?,
        keyConstraints: KeyConstraints?,
    ) {
        if (this == V2) {
            require(dataAuth == DataAuthentication.Signature) {
                "challengeVersion V2 supports signature authentication only, but $dataAuth was configured; use V3 or V4"
            }
            require(toBeAttestedAttributes == null) {
                "challengeVersion V2 cannot request client-provided attributes; use V3 or V4"
            }
        }
        if (this != V4) require(keyConstraints?.algorithmParameters !is KeyConstraints.AlgorithmParameters.MLDSA) {
            "challengeVersion $name cannot request ML-DSA keys; set challengeVersion to V4 (clients from 1.3.x on)"
        }
    }

    /** Creates a challenge of this version through the matching [AttestationChallenge] factory method. */
    @Throws(IllegalArgumentException::class)
    internal fun create(
        issuedAt: Instant,
        validity: Duration,
        timeZone: TimeZone?,
        nonce: ByteArray,
        attestationEndpoint: String,
        proofOID: ObjectIdentifier,
        genericDeviceNameOID: ObjectIdentifier?,
        keyConstraints: KeyConstraints?,
        toBeAttestedAttributes: AttestationChallenge.CertificationRequestAttributeAttestationDescriptor?,
        dataAuth: DataAuthentication,
    ): AttestationChallenge {
        requireSupports(dataAuth, toBeAttestedAttributes, keyConstraints)
        @Suppress("DEPRECATION")
        return when (this) {
            V2 -> AttestationChallenge.SignatureOnlyV2(
                issuedAt = issuedAt,
                validity = validity,
                timeZone = timeZone,
                nonce = nonce,
                attestationEndpoint = attestationEndpoint,
                proofOID = proofOID,
                genericDeviceNameOID = genericDeviceNameOID,
                keyConstraints = keyConstraints,
            )

            V3 -> AttestationChallenge.HashCapableV3(
                issuedAt = issuedAt,
                validity = validity,
                timeZone = timeZone,
                nonce = nonce,
                attestationEndpoint = attestationEndpoint,
                proofOID = proofOID,
                genericDeviceNameOID = genericDeviceNameOID,
                keyConstraints = keyConstraints,
                toBeAttestedAttributes = toBeAttestedAttributes,
                dataAuth = dataAuth,
            )

            V4 -> AttestationChallenge.MlDsaAndInfoCapableV4(
                issuedAt = issuedAt,
                validity = validity,
                timeZone = timeZone,
                nonce = nonce,
                attestationEndpoint = attestationEndpoint,
                proofOID = proofOID,
                genericDeviceNameOID = genericDeviceNameOID,
                keyConstraints = keyConstraints,
                toBeAttestedAttributes = toBeAttestedAttributes,
                dataAuth = dataAuth,
            )
        }
    }

    /**
     * Serializes a [ChallengeVersion] as its [number]. Decoding also accepts the number as a string, since Hoplite and
     * Spring hand over scalar config values as strings.
     */
    object NumberSerializer : KSerializer<ChallengeVersion> {
        override val descriptor: SerialDescriptor =
            PrimitiveSerialDescriptor("at.asitplus.attestation.supreme.ChallengeVersion", PrimitiveKind.INT)

        override fun serialize(encoder: Encoder, value: ChallengeVersion) = encoder.encodeInt(value.number)

        override fun deserialize(decoder: Decoder): ChallengeVersion {
            val raw = if (decoder is JsonDecoder) {
                (decoder.decodeJsonElement() as? JsonPrimitive)?.content
            } else decoder.decodeString()
            val number = raw?.trim()?.toIntOrNull()
            return entries.firstOrNull { it.number == number }
                ?: throw SerializationException(
                    "Unsupported challengeVersion '$raw'; expected one of ${entries.joinToString { it.number.toString() }}"
                )
        }
    }
}
