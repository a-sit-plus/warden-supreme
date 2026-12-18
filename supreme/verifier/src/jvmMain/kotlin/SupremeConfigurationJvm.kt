package at.asitplus.attestation.supreme

import at.asitplus.attestation.AttestationException
import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.awesn1.ObjectIdentifier
import kotlin.time.toJavaDuration

/**
 * Creates a [SupremeConfiguration] with `java.time` types. Java callers use the constructor with the same parameters.
 * **At least one of [ios] and [android] must be non-null!**
 */
@Throws(AttestationException.Configuration::class, IllegalArgumentException::class)
@JvmSynthetic
fun SupremeConfiguration(
    ios: IosAttestationConfiguration?,
    android: AndroidAttestationConfiguration?,
    javaClock: java.time.Clock = java.time.Clock.systemUTC(),
    verificationTimeOffsetJ: java.time.Duration = Makoto.DEFAULT_TIME_OFFSET.toJavaDuration(),
    attestationProofOID: ObjectIdentifier = WardenDefaults.OIDs.ATTESTATION_PROOF,
    genericDeviceNameOID: ObjectIdentifier? = WardenDefaults.OIDs.DEVICE_NAME,
    defaultKeyConstraints: KeyConstraints? = WardenDefaults.KeyConstraints.p256Signer,
    dataAuth: DataAuthentication = DataAuthentication.Signature,
    toBeAttestedAttributes: AttestationChallenge.CertificationRequestAttributeAttestationDescriptor? = null,
    maxAttestationPayloadBytes: Int = WardenDefaults.DEFAULT_MAX_ATTESTATION_PAYLOAD_BYTES,
    challengeVersion: ChallengeVersion = ChallengeVersion.V3,
): SupremeConfiguration = SupremeConfiguration(
    ios = ios,
    android = android,
    clock = SupremeConfiguration.Clock.from(javaClock),
    verificationTimeOffsetJ = verificationTimeOffsetJ,
    attestationProofOID = attestationProofOID,
    genericDeviceNameOID = genericDeviceNameOID,
    defaultKeyConstraints = defaultKeyConstraints,
    dataAuth = dataAuth,
    toBeAttestedAttributes = toBeAttestedAttributes,
    maxAttestationPayloadBytes = maxAttestationPayloadBytes,
    challengeVersion = challengeVersion,
)
