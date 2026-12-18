@file:Suppress("DEPRECATION")

package at.asitplus.attestation

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.toPublicKey
import ch.veehait.devicecheck.appattest.assertion.AssertionException
import com.google.android.attestation.ParsedAttestationRecord
import kotlinx.coroutines.runBlocking
import java.security.PublicKey
import java.security.cert.X509Certificate
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

/*
 * Everything public is for Kotlin and Java callers alike. `internal` functions with an explicit `@JvmName` are for Java callers only.
 * Their Kotlin name is the Java name with the suffix `ForJava`.
 *
 * Java methods that block where Kotlin has a suspending function are called `…Blocking`, as in Kotlin. Older names without the suffix are
 * deprecated. Roboto does the same.
 */

actual sealed class AttestationServiceJavaApi actual constructor() {
    private val service get() = this as AttestationService

    /** Blocking variant of [AttestationService.verifyKeyAttestation]. */
    fun verifyKeyAttestationBlocking(
        attestationProof: Attestation,
        challenge: ByteArray,
    ): KeyAttestation<SignumPublicKey> = runBlocking { service.verifyKeyAttestation(attestationProof, challenge) }

    /** JCA variant of [AttestationService.verifyKeyAttestation]. JCA types are second-class, so this takes the challenge first. */
    @Deprecated(
        "JCA types are second-class. Use verifyKeyAttestation(proof, challenge) for a Signum public key.",
        ReplaceWith("verifyKeyAttestation(proof, challenge).toJcaKeyAttestation()"),
    )
    @JvmName("verifyKeyAttestationSuspending")
    suspend fun verifyKeyAttestation(challenge: ByteArray, proof: Attestation): KeyAttestation<PublicKey> =
        service.verifyKeyAttestation(proof, challenge).toJcaKeyAttestation()

    /** JCA variant of [verifyKeyAttestationBlocking]. JCA types are second-class, so this takes the challenge first. */
    @Deprecated(
        "JCA types are second-class. Use verifyKeyAttestationBlocking(proof, challenge) for a Signum public key.",
        ReplaceWith("verifyKeyAttestationBlocking(proof, challenge).toJcaKeyAttestation()"),
    )
    fun verifyKeyAttestationBlocking(challenge: ByteArray, proof: Attestation): KeyAttestation<PublicKey> =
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
    suspend fun <T : PublicKey> verifyKeyAttestation(
        attestationProof: List<ByteArray>,
        expectedChallenge: ByteArray,
        keyToBeAttested: T
    ): KeyAttestation<T> =
        service.verifyLegacyKeyAttestation(attestationProof, expectedChallenge, keyToBeAttested.toPublicKey()).let {
            KeyAttestation(if (it.isSuccess) keyToBeAttested else null, it.details)
        }

    /** Blocking variant of the overload taking the same parameters. */
    @Deprecated(
        "This uses the legacy attestation format, which is not future-proof, makes too few guarantees wrt. encoding, " +
                "guesses the platform based on the number of elements in the attestation proof, etc. " +
                "Construct a typed attestation proof and call verifyKeyAttestationBlocking(proof, challenge)."
    )
    fun <T : PublicKey> verifyKeyAttestationBlocking(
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
    @JvmName("verifyKeyAttestationSuspending")
    suspend fun verifyKeyAttestation(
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
    fun verifyKeyAttestationBlocking(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        encodedPublicKey: ByteArray
    ): KeyAttestation<PublicKey> = runBlocking { verifyKeyAttestation(attestationProof, challenge, encodedPublicKey) }

    /** Former name of [verifyKeyAttestationBlocking] for Java callers. */
    @Deprecated("This blocks. Use verifyKeyAttestationBlocking. This name will be hidden from Java in a future release.")
    @JvmName("verifyKeyAttestation")
    internal fun verifyKeyAttestationForJava(
        attestationProof: Attestation,
        challenge: ByteArray,
    ): KeyAttestation<SignumPublicKey> = verifyKeyAttestationBlocking(attestationProof, challenge)

    /** Former name of [verifyKeyAttestationBlocking] for Java callers, taking the legacy attestation format. */
    @Deprecated("This blocks and uses the legacy attestation format. Use verifyKeyAttestationBlocking(proof, challenge). This name will be hidden from Java in a future release.")
    @JvmName("verifyKeyAttestation")
    internal fun <T : PublicKey> verifyKeyAttestationForJava(
        attestationProof: List<ByteArray>,
        expectedChallenge: ByteArray,
        keyToBeAttested: T
    ): KeyAttestation<T> = verifyKeyAttestationBlocking(attestationProof, expectedChallenge, keyToBeAttested)
}

actual sealed interface AndroidAttestationServiceJavaApi {
    /** Blocking variant of [verifyKeyAttestation]. */
    fun verifyKeyAttestationBlocking(
        certificates: CertificateChain,
        expectedChallenge: ByteArray,
    ): KeyAttestation<SignumPublicKey> = runBlocking { android.verifyKeyAttestation(certificates, expectedChallenge) }

    /**
     * JCA variant of [verifyKeyAttestation]. JCA types are second-class, so this takes the challenge first.
     * Attests the public key contained in the leaf and returns the caller's own JCA leaf key on success.
     * @param expectedChallenge attestation challenge
     * @param attestationCerts attestation certificate chain
     */
    @Deprecated(
        "JCA types are second-class. Use verifyKeyAttestation(certificates, expectedChallenge) with a Signum CertificateChain.",
    )
    suspend fun verifyKeyAttestation(
        expectedChallenge: ByteArray,
        attestationCerts: List<X509Certificate>,
    ): KeyAttestation<PublicKey> =
        catchingUnwrapped { attestationCerts.map { it.toKmpCertificate() } }.fold(
            onSuccess = {
                // hand back the caller's own leaf key object, as before
                android.verifyKeyAttestation(it, expectedChallenge).let { result ->
                    KeyAttestation(if (result.isSuccess) attestationCerts.first().publicKey else null, result.details)
                }
            },
            onFailure = { KeyAttestation(null, it.toAttestationResultError()) },
        )

    /** Blocking variant of the overload taking the same parameters. */
    @Deprecated(
        "JCA types are second-class. Use verifyKeyAttestationBlocking(certificates, expectedChallenge) with a Signum CertificateChain.",
    )
    fun verifyKeyAttestationBlocking(
        expectedChallenge: ByteArray,
        attestationCerts: List<X509Certificate>,
    ): KeyAttestation<PublicKey> = runBlocking { verifyKeyAttestation(expectedChallenge, attestationCerts) }

    /**
     * Keeps the pre-Signum argument order compiling. JCA types are second-class; the regular JCA variant takes the challenge first.
     *
     * @param attestationCerts attestation certificate chain, leaf first. This is a [Collection], because the JVM cannot tell lists of
     * different certificates apart.
     */
    @Deprecated(
        "JCA types are second-class. Use verifyKeyAttestation(certificates, expectedChallenge) with a Signum CertificateChain.",
        ReplaceWith("verifyKeyAttestation(expectedChallenge, attestationCerts)"),
    )
    suspend fun verifyKeyAttestation(
        attestationCerts: Collection<X509Certificate>,
        expectedChallenge: ByteArray,
    ): KeyAttestation<PublicKey> = verifyKeyAttestation(expectedChallenge, attestationCerts.toList())

    /**
     * Keeps the pre-Signum argument order compiling. JCA types are second-class; the regular JCA variant takes the challenge first.
     *
     * @param attestationCerts attestation certificate chain, leaf first. This is a [Collection], because the JVM cannot tell lists of
     * different certificates apart.
     */
    @Deprecated(
        "JCA types are second-class. Use verifyKeyAttestationBlocking(certificates, expectedChallenge) with a Signum CertificateChain.",
        ReplaceWith("verifyKeyAttestationBlocking(expectedChallenge, attestationCerts)"),
    )
    fun verifyKeyAttestationBlocking(
        attestationCerts: Collection<X509Certificate>,
        expectedChallenge: ByteArray,
    ): KeyAttestation<PublicKey> = verifyKeyAttestationBlocking(expectedChallenge, attestationCerts.toList())
}

actual sealed interface MakotoJavaApi {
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
    fun collectDebugInfo(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        publicKey: PublicKey
    ): WardenDebugAttestationStatement = with(this as Makoto) {
        WardenDebugAttestationStatement(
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
    }
}

actual sealed interface AndroidResultJavaApi {
    /** [AttestationResult.Android.attestationCertificateChain] as JCA certificates. JCA types are second-class: prefer [AttestationResult.Android.attestationCertificateChain]. */
    val jcaAttestationCertificateChain: List<X509Certificate>
        get() = result.attestationCertificateChain.map { it.toJcaCertificateBlocking() }

    /** [AttestationResult.Android.attestationCertificateClosestToRoot] as JCA certificate. JCA types are second-class: prefer [AttestationResult.Android.attestationCertificateClosestToRoot]. */
    val jcaAttestationCertificateClosestToRoot: X509Certificate
        get() = result.attestationCertificateClosestToRoot.toJcaCertificateBlocking()

    /** [AttestationResult.Android.leafCertificate] as JCA certificate. JCA types are second-class: prefer [AttestationResult.Android.leafCertificate]. */
    val jcaLeafCertificate: X509Certificate
        get() = result.leafCertificate.toJcaCertificateBlocking()

    /** Note: this will fail when using the [NoopAttestationService] with an unparsable chain! */
    @Deprecated(
        "Uses legacy Google parser, will be removed at some point (no ETA yet)",
        replaceWith = ReplaceWith("androidAttestationExtension")
    )
    val attestationRecord: ParsedAttestationRecord
        get() = ParsedAttestationRecord.createParsedAttestationRecord(jcaAttestationCertificateChain)
}

private val AndroidResultJavaApi.result get() = this as AttestationResult.Android

private val AndroidAttestationServiceJavaApi.android get() = this as AttestationService.Android

actual sealed class VerifiedAndroidResultJavaFactories actual constructor() {
    /** Creates a result from JCA certificates. JCA types are second-class: prefer the constructor taking a Signum certificate chain. */
    fun fromJcaCertificateChain(attestationCertificateChain: List<X509Certificate>): AttestationResult.Android.Verified =
        AttestationResult.Android.Verified(attestationCertificateChain.map { it.toKmpCertificate() })

    /** Keeps `Verified(List<X509Certificate>)` compiling in Kotlin; the constructor now takes a Signum chain. */
    @Deprecated(
        "JCA types are second-class. Use the constructor taking Signum certificates or fromJcaCertificateChain.",
        ReplaceWith("AttestationResult.Android.Verified.fromJcaCertificateChain(attestationCertificateChain)"),
    )
    @JvmSynthetic // Java has a constructor
    operator fun invoke(attestationCertificateChain: List<X509Certificate>): AttestationResult.Android.Verified =
        fromJcaCertificateChain(attestationCertificateChain)
}

actual sealed class KeyAttestationJavaApi actual constructor() {
    /**
     * Converts a Signum key attestation to the legacy JCA representation.
     * For Android, the key is taken from the JCA leaf certificate, so it is the same JCA key type legacy integrations received.
     * A key attestation that already holds a JCA key keeps it.
     */
    fun toJcaKeyAttestation(): KeyAttestation<PublicKey> = (this as KeyAttestation<*>).let { attestation ->
        KeyAttestation(
            when (val key = attestation.attestedPublicKey) {
                null -> null
                is PublicKey -> key
                else -> (attestation.details as? AttestationResult.Android)?.jcaLeafCertificate?.publicKey
                    ?: (key as SignumPublicKey).toJcaPublicKey()
            },
            attestation.details,
        )
    }
}

actual sealed class IosExceptionJavaFactories actual constructor() {
    /** Maps the App Attest library's assertion errors to Warden's. */
    operator fun invoke(cause: AssertionException): AttestationException.Content.iOS = AttestationException.Content.iOS(
        cause.message,
        cause = IosAttestationException(
            cause.message,
            cause,
            reason = when (cause) {
                is AssertionException.InvalidAuthenticatorData -> when (cause.message) {
                    "Assertion counter is not greater than the counter saved counter" -> IosAttestationException.Reason.SIG_CTR
                    "App ID hash does not match RP ID hash" -> IosAttestationException.Reason.IDENTIFIER
                    else -> IosAttestationException.Reason.APP_UNEXPECTED
                }

                is AssertionException.InvalidChallenge -> IosAttestationException.Reason.CHALLENGE
                is AssertionException.InvalidSignature -> IosAttestationException.Reason.APP_UNEXPECTED
            }
        )
    )
}
