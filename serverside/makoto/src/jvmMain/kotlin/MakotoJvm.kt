@file:JvmMultifileClass
@file:JvmName("MakotoKt")

package at.asitplus.attestation

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.toPublicKey
import kotlinx.coroutines.runBlocking
import java.security.PublicKey
import java.security.cert.X509Certificate
import kotlin.time.toKotlinDuration
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

/*
 * JVM-only Makoto API: java.time factories, blocking variants and JCA overloads.
 * Java uses constructors and methods instead, except for functions of AttestationService.Android: these are static methods of MakotoKt.
 */

/**
 * Creates a [Makoto] for Android and iOS with `java.time` types.
 *
 * @param iosAttestationConfigurationJ IOS AppAttest configuration.  See [IosAttestationConfiguration] for details.
 * @param androidAttestationConfigurationJ Configuration for Android key attestation. See [AndroidAttestationConfiguration]
 * @param verificationTimeOffsetJ allows for fine-grained clock drift compensation (this duration is added to the certificate
 * validity checks); can be negative. [AndroidAttestationConfiguration] also supports setting a verification time offset.
 * For the sake of consistency and intelligibility, **only** set this offset globally and not inside [androidAttestationConfigurationJ].
 * @param javaClock a clock to set the time of verification (used for certificate validity checks)
 */
@JvmSynthetic // Java has the constructors
fun Makoto(
    iosAttestationConfigurationJ: IosAttestationConfiguration,
    androidAttestationConfigurationJ: AndroidAttestationConfiguration,
    verificationTimeOffsetJ: java.time.Duration,
    javaClock: java.time.Clock = java.time.Clock.systemUTC(),
): Makoto = Makoto(
    androidAttestationConfiguration = androidAttestationConfigurationJ,
    iosAttestationConfiguration = iosAttestationConfigurationJ,
    clock = javaClock.toKotlinClock(),
    verificationTimeOffset = verificationTimeOffsetJ.toKotlinDuration(),
)

/**
 * Creates an Android-only [Makoto] with `java.time` types.
 *
 * @param androidAttestationConfigurationJ Configuration for Android key attestation. See [AndroidAttestationConfiguration]
 * @param verificationTimeOffsetJ allows for fine-grained clock drift compensation (this duration is added to the certificate
 * validity checks); can be negative. [AndroidAttestationConfiguration] also supports setting a verification time offset.
 * For the sake of consistency and intelligibility, **only** set this offset globally.
 * @param javaClock a clock to set the time of verification (used for certificate validity checks)
 */
@JvmSynthetic // Java has the constructors
fun Makoto(
    androidAttestationConfigurationJ: AndroidAttestationConfiguration,
    verificationTimeOffsetJ: java.time.Duration,
    javaClock: java.time.Clock = java.time.Clock.systemUTC(),
): Makoto = Makoto(
    androidAttestationConfiguration = androidAttestationConfigurationJ,
    clock = javaClock.toKotlinClock(),
    verificationTimeOffset = verificationTimeOffsetJ.toKotlinDuration(),
)

/**
 * Creates an iOS-only [Makoto] with `java.time` types.
 *
 * @param iosAttestationConfigurationJ IOS AppAttest configuration.  See [IosAttestationConfiguration] for details.
 * @param verificationTimeOffsetJ allows for fine-grained clock drift compensation (this duration is added to the certificate
 * validity checks); can be negative.
 * @param javaClock a clock to set the time of verification (used for certificate validity checks)
 */
@JvmSynthetic // Java has the constructors
fun Makoto(
    iosAttestationConfigurationJ: IosAttestationConfiguration,
    verificationTimeOffsetJ: java.time.Duration,
    javaClock: java.time.Clock = java.time.Clock.systemUTC(),
): Makoto = Makoto(
    iosAttestationConfiguration = iosAttestationConfigurationJ,
    clock = javaClock.toKotlinClock(),
    verificationTimeOffset = verificationTimeOffsetJ.toKotlinDuration(),
)

/**
 * Collects a debug dump of an attestation call.
 * Use this if you called ``` <T : PublicKey> verifyKeyAttestation(
 *         attestationProof: List<ByteArray>,
 *         expectedChallenge: ByteArray,
 *         keyToBeAttested: T
 *     )```
 *
 *  The resulting [WardenDebugAttestationStatement] features JSON-based`.serialize()` and `deserialize()` methods
 */
fun Makoto.collectDebugInfo(
    attestationProof: List<ByteArray>,
    challenge: ByteArray,
    publicKey: PublicKey
) = WardenDebugAttestationStatement(
    method = WardenDebugAttestationStatement.Method.KEY_ATTESTATION_LEGACY,
    androidAttestationConfiguration = androidAttestationConfiguration,
    iosAttestationConfiguration = iosAttestationConfiguration,
    genericAttestationProof = attestationProof,
    challenge = challenge,
    clientData = publicKey.encoded,
    verificationTime = clock.now(),
    verificationTimeOffset = verificationTimeOffset,
    revocationLists = revocationListsFor(attestationProof, challenge),
    version = Makoto.version
)

/** Blocking variant of [AttestationService.verifyKeyAttestation]. */
fun AttestationService.verifyKeyAttestationBlocking(
    attestationProof: Attestation,
    challenge: ByteArray,
): KeyAttestation<SignumPublicKey> = runBlocking { verifyKeyAttestation(attestationProof, challenge) }

/** JCA variant of [AttestationService.verifyKeyAttestation]. JCA types are second-class, so this takes the challenge first. */
@Deprecated(
    "JCA types are second-class. Use verifyKeyAttestation(proof, challenge) for a Signum public key.",
    ReplaceWith("verifyKeyAttestation(proof, challenge).toJcaKeyAttestation()", "at.asitplus.attestation.toJcaKeyAttestation"),
)
@JvmName("verifyKeyAttestationSuspending")
suspend fun AttestationService.verifyKeyAttestation(challenge: ByteArray, proof: Attestation): KeyAttestation<PublicKey> =
    verifyKeyAttestation(proof, challenge).toJcaKeyAttestation()

/** JCA variant of [verifyKeyAttestationBlocking]. JCA types are second-class, so this takes the challenge first. */
@Deprecated(
    "JCA types are second-class. Use verifyKeyAttestationBlocking(proof, challenge) for a Signum public key.",
    ReplaceWith("verifyKeyAttestationBlocking(proof, challenge).toJcaKeyAttestation()", "at.asitplus.attestation.toJcaKeyAttestation"),
)
fun AttestationService.verifyKeyAttestationBlocking(challenge: ByteArray, proof: Attestation): KeyAttestation<PublicKey> =
    verifyKeyAttestationBlocking(proof, challenge).toJcaKeyAttestation()

/**
 * Verifies key attestation for both Android and Apple devices.
 *
 * Succeeds if attestation data structures of the client (in [attestationProof]) can be verified and [expectedChallenge] matches
 * the attestation challenge. For Android clients, this function makes sure that [keyToBeAttested] matches the key contained in the attestation certificate.
 * For iOS this key needs to be specified explicitly anyhow to emulate key attestation
 *
 * @param attestationProof On Android, this is simply the certificate chain from the attestation certificate
 * (i.e. the certificate corresponding to the key to be attested) up to one of the [Google hardware attestation root
 * certificates](https://developer.android.com/training/articles/security-key-attestation#root_certificate).
 * on iOS this must contain the [AppAttest attestation statement](https://developer.apple.com/documentation/devicecheck/validating_apps_that_connect_to_your_server#3576643)
 * at index `0` and an [assertion](https://developer.apple.com/documentation/devicecheck/validating_apps_that_connect_to_your_server#3576644)
 * at index `1`, which, is verified for integrity and to match [keyToBeAttested].
 * The signature counter in the attestation must be `0` and the signature counter in the assertion must be `1`.
 *
 * Passing a public key created in the same app on the iDevice's secure hardware as `clientData` to create an assertion effectively
 * emulates Android's key attestation: Attesting such a secondary key through an assertion, proves that
 * it was also created within the same app, on the same device, resulting in an attested key, which can then be used
 * for general-purpose crypto. **BEWARE: supports only EC key on iOS (either the ANSI X9.63 encoded or DER encoded).
 * The key can be passed in either encoding to the secure enclave for assertion/attestation**
 *
 * @param expectedChallenge
 * @param keyToBeAttested
 *
 * @return [KeyAttestation] containing the attested public key on success or null in case of failure (see [KeyAttestation])
 */
@Deprecated(
    "This uses the legacy attestation format, which is not future-proof, makes too few guarantees wrt. encoding, " +
            "guesses the platform based on the number of elements in the attestation proof, etc. " +
            "Construct a typed attestation proof and call verifyKeyAttestation(proof, challenge)."
)
@JvmName("verifyKeyAttestationSuspending")
suspend fun <T : PublicKey> AttestationService.verifyKeyAttestation(
    attestationProof: List<ByteArray>,
    expectedChallenge: ByteArray,
    keyToBeAttested: T
): KeyAttestation<T> =
    verifyLegacyKeyAttestation(attestationProof, expectedChallenge, keyToBeAttested.toPublicKey()).let {
        KeyAttestation(if (it.isSuccess) keyToBeAttested else null, it.details)
    }

/** Blocking variant of the overload taking the same parameters. */
@Deprecated(
    "This uses the legacy attestation format, which is not future-proof, makes too few guarantees wrt. encoding, " +
            "guesses the platform based on the number of elements in the attestation proof, etc. " +
            "Construct a typed attestation proof and call verifyKeyAttestationBlocking(proof, challenge)."
)
@Suppress("DEPRECATION")
fun <T : PublicKey> AttestationService.verifyKeyAttestationBlocking(
    attestationProof: List<ByteArray>,
    expectedChallenge: ByteArray,
    keyToBeAttested: T
): KeyAttestation<T> = runBlocking { verifyKeyAttestation(attestationProof, expectedChallenge, keyToBeAttested) }

/** Verifies the legacy attestation format, taking an encoded (either ANSI X9.63 or DER) public key as a byte array. */
@Deprecated(
    "This uses the legacy attestation format, which is not future-proof, makes too few guarantees wrt. encoding, " +
            "guesses the platform based on the number of elements in the attestation proof, etc. " +
            "Construct a typed attestation proof and call verifyKeyAttestation(proof, challenge)."
)
@Suppress("DEPRECATION")
@JvmName("verifyKeyAttestationSuspending")
suspend fun AttestationService.verifyKeyAttestation(
    attestationProof: List<ByteArray>,
    challenge: ByteArray,
    encodedPublicKey: ByteArray
): KeyAttestation<PublicKey> =
    verifyKeyAttestation(attestationProof, challenge, encodedPublicKey.parseToPublicKey())

/** Blocking variant of the overload taking the same parameters. */
@Deprecated(
    "This uses the legacy attestation format, which is not future-proof, makes too few guarantees wrt. encoding, " +
            "guesses the platform based on the number of elements in the attestation proof, etc. " +
            "Construct a typed attestation proof and call verifyKeyAttestationBlocking(proof, challenge)."
)
@Suppress("DEPRECATION")
fun AttestationService.verifyKeyAttestationBlocking(
    attestationProof: List<ByteArray>,
    challenge: ByteArray,
    encodedPublicKey: ByteArray
): KeyAttestation<PublicKey> = runBlocking { verifyKeyAttestation(attestationProof, challenge, encodedPublicKey) }

/** Blocking variant of [AttestationService.Android.verifyKeyAttestation]. */
fun AttestationService.Android.verifyKeyAttestationBlocking(
    certificates: CertificateChain,
    expectedChallenge: ByteArray,
): KeyAttestation<SignumPublicKey> = runBlocking { verifyKeyAttestation(certificates, expectedChallenge) }

/**
 * JCA variant of [AttestationService.Android.verifyKeyAttestation]. JCA types are second-class, so this takes the challenge first.
 * Attests the public key contained in the leaf and returns the caller's own JCA leaf key on success.
 * @param expectedChallenge attestation challenge
 * @param attestationCerts attestation certificate chain
 */
@Deprecated(
    "JCA types are second-class. Use verifyKeyAttestation(certificates, expectedChallenge) with a Signum CertificateChain.",
)
@JvmName("verifyKeyAttestationSuspending")
suspend fun AttestationService.Android.verifyKeyAttestation(
    expectedChallenge: ByteArray,
    attestationCerts: List<X509Certificate>,
): KeyAttestation<PublicKey> =
    catchingUnwrapped { attestationCerts.map { it.toKmpCertificate() } }.fold(
        onSuccess = {
            // hand back the caller's own leaf key object, as before
            verifyKeyAttestation(it, expectedChallenge).let { result ->
                KeyAttestation(if (result.isSuccess) attestationCerts.first().publicKey else null, result.details)
            }
        },
        onFailure = { KeyAttestation(null, it.toAttestationResultError()) },
    )

/** Blocking variant of the overload taking the same parameters. */
@Suppress("DEPRECATION")
@Deprecated(
    "JCA types are second-class. Use verifyKeyAttestationBlocking(certificates, expectedChallenge) with a Signum CertificateChain.",
)
fun AttestationService.Android.verifyKeyAttestationBlocking(
    expectedChallenge: ByteArray,
    attestationCerts: List<X509Certificate>,
): KeyAttestation<PublicKey> = runBlocking { verifyKeyAttestation(expectedChallenge, attestationCerts) }

/**
 * Keeps the pre-Signum argument order `android.verifyKeyAttestation(attestationCerts, expectedChallenge)` compiling in Kotlin.
 * JCA types are second-class; the regular JCA variant takes the challenge first.
 */
@Suppress("DEPRECATION")
@Deprecated(
    "JCA types are second-class. Use verifyKeyAttestation(certificates, expectedChallenge) with a Signum CertificateChain.",
    ReplaceWith("verifyKeyAttestation(expectedChallenge, attestationCerts)"),
)
@JvmSynthetic
@JvmName("verifyJcaKeyAttestationSuspending")
suspend fun AttestationService.Android.verifyKeyAttestation(
    attestationCerts: List<X509Certificate>,
    expectedChallenge: ByteArray,
): KeyAttestation<PublicKey> = verifyKeyAttestation(expectedChallenge, attestationCerts)

/**
 * Keeps the pre-Signum argument order `android.verifyKeyAttestationBlocking(attestationCerts, expectedChallenge)` compiling
 * in Kotlin. JCA types are second-class; the regular JCA variant takes the challenge first.
 */
@Suppress("DEPRECATION")
@Deprecated(
    "JCA types are second-class. Use verifyKeyAttestationBlocking(certificates, expectedChallenge) with a Signum CertificateChain.",
    ReplaceWith("verifyKeyAttestationBlocking(expectedChallenge, attestationCerts)"),
)
@JvmSynthetic
@JvmName("verifyJcaKeyAttestationBlocking")
fun AttestationService.Android.verifyKeyAttestationBlocking(
    attestationCerts: List<X509Certificate>,
    expectedChallenge: ByteArray,
): KeyAttestation<PublicKey> = verifyKeyAttestationBlocking(expectedChallenge, attestationCerts)
