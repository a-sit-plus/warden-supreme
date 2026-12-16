@file:OptIn(ExperimentalTime::class)

package at.asitplus.attestation

import at.asitplus.attestation.Makoto.Companion.assertionReader
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.toKmpCertificate
import ch.veehait.devicecheck.appattest.assertion.Assertion
import ch.veehait.devicecheck.appattest.assertion.AssertionChallengeValidator
import ch.veehait.devicecheck.appattest.attestation.ValidatedAttestation
import kotlinx.coroutines.runBlocking
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import kotlin.time.ExperimentalTime
import at.asitplus.attestation.AttestationException as AttException

abstract class AttestationService: AutoCloseable {


    internal abstract suspend fun verifyAttestation(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        clientData: ByteArray? = null
    ): AttestationResult

    /**
     * Blocking variant of [verifyKeyAttestation].
     *
     * JCA types are second-class: the deprecated variant returning a JCA public key takes the challenge first,
     * i.e. `verifyKeyAttestationBlocking(challenge, proof)`.
     */
    @JvmName("verifyKeyAttestation")
    fun verifyKeyAttestationBlocking(attestationProof: Attestation, challenge: ByteArray): KeyAttestation<SignumPublicKey> =
        runBlocking { verifyKeyAttestation(attestationProof, challenge) }

    /**
     * Verifies key attestation of a typed [attestationProof] against [challenge].
     * On success, [KeyAttestation.attestedPublicKey] holds the attested Signum public key;
     * on failure, it is null and [KeyAttestation.details] is an [AttestationResult.Error].
     * Use [toJcaKeyAttestation] to convert the result to a JCA public key.
     *
     * JCA types are second-class: the deprecated variant returning a JCA public key takes the challenge first,
     * i.e. `verifyKeyAttestation(challenge, proof)`.
     */
    abstract suspend fun verifyKeyAttestation(attestationProof: Attestation, challenge: ByteArray): KeyAttestation<SignumPublicKey>

    /** JCA variant of [verifyKeyAttestationBlocking]. JCA types are second-class, so this takes the challenge first. */
    @Deprecated(
        "JCA types are second-class. Use verifyKeyAttestationBlocking(proof, challenge) for a Signum public key.",
        ReplaceWith("verifyKeyAttestationBlocking(proof, challenge).toJcaKeyAttestation()", "at.asitplus.attestation.toJcaKeyAttestation"),
    )
    @JvmName("verifyKeyAttestation")
    fun verifyKeyAttestationBlocking(challenge: ByteArray, proof: Attestation): KeyAttestation<PublicKey> =
        verifyKeyAttestationBlocking(proof, challenge).toJcaKeyAttestation()

    /** JCA variant of [verifyKeyAttestation]. JCA types are second-class, so this takes the challenge first. */
    @Deprecated(
        "JCA types are second-class. Use verifyKeyAttestation(proof, challenge) for a Signum public key.",
        ReplaceWith("verifyKeyAttestation(proof, challenge).toJcaKeyAttestation()", "at.asitplus.attestation.toJcaKeyAttestation"),
    )
    @JvmName("verifyKeyAttestationSuspending")
    suspend fun verifyKeyAttestation(challenge: ByteArray, proof: Attestation): KeyAttestation<PublicKey> =
        verifyKeyAttestation(proof, challenge).toJcaKeyAttestation()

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
                "Construct a typed attestation proof and call verifyKeyAttestationBlocking(proof, challenge)."
    )
    @JvmName("verifyKeyAttestation")
    fun <T : PublicKey> verifyKeyAttestationBlocking(
        attestationProof: List<ByteArray>,
        expectedChallenge: ByteArray,
        keyToBeAttested: T
    ): KeyAttestation<T> = runBlocking {
        verifyKeyAttestation(
            attestationProof,
            expectedChallenge,
            keyToBeAttested
        )
    }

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
    ): KeyAttestation<T> = keyToBeAttested.transcodeToAllFormats().let { transcended ->
        // try all different key encodings
        // not the most efficient way, but doing it like this won't involve any guesswork at all
        transcended.forEachIndexed { i, it ->
            when (val secondTry =
                catchingUnwrapped { verifyAttestation(attestationProof, expectedChallenge, it) }
                    .getOrElse {
                        val message = it.message ?: it.javaClass.simpleName
                        if (it is AttException) {
                            AttestationResult.Error(message, it)
                        } else AttestationResult.Error(
                            message,
                            AttException.Content.Unknown(message, it)
                        )
                    }.also {
                        if (i == transcended.lastIndex) return KeyAttestation(null, it)
                    }) {
                is AttestationResult.Error -> {} //try again, IOS could have encoded it differently

                //if this works, perfect!
                is AttestationResult.IOS, is AttestationResult.Android -> {
                    return KeyAttestation(
                        keyToBeAttested,
                        secondTry
                    )
                }
            }
        }
        //can never be reached
        throw logicalError(keyToBeAttested, attestationProof, expectedChallenge)
    }


    /** Same as [verifyKeyAttestation], but taking an encoded (either ANSI X9.63 or DER) publix key as a byte array
     * @see verifyKeyAttestation
     *
     */
    @Deprecated(
        "This uses the legacy attestation format, which is not future-proof, makes too few guarantees wrt. encoding, " +
                "guesses the platform based on the number of elements in the attestation proof, etc. " +
                "Construct a typed attestation proof and call verifyKeyAttestation(proof, challenge)."
    )
    @JvmName("verifyKeyAttestation")
    suspend fun verifyKeyAttestationBlocking(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        encodedPublicKey: ByteArray
    ): KeyAttestation<PublicKey> = verifyKeyAttestation(attestationProof, challenge, encodedPublicKey)

    /** Same as [verifyKeyAttestation], but taking an encoded (either ANSI X9.63 or DER) publix key as a byte array
     * @see verifyKeyAttestation
     */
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

    /**
     * Groups iOS-specific API to reduce toplevel clutter.
     *
     * Exposes iOS-specific functionality in a more expressive, and less confusing manner
     */
    abstract val ios: IOS

    interface IOS {
        /**
         * convenience method specific to iOS, which only verifies App Attestation and no assertion
         * @param attestationObject the AppAttest attestation object to verify
         * @param challenge the challenge to verify against
         */
        fun verifyAppAttestation(
            attestationObject: ByteArray,
            challenge: ByteArray,
        ): AttestationResult

        /**
         * Verifies an App Attestation in conjunction with an assertion for some client data.
         *
         * First, it verifies that the attestation was created over [challenge]. It then verifies that the same attested
         * key signed [referenceClientData] in its first assertion. This binds [referenceClientData] to the fresh
         * attestation, so [referenceClientData] does not itself need to contain [challenge].
         *
         * App Attest assertions do not contain the client data. [referenceClientData] must be the exact, unhashed bytes
         * whose SHA-256 digest the client passed to `generateAssertion`.
         * The caller must obtain [challenge] from trusted server-side state and enforce its expiry and single use.
         *
         * @param attestationObject the AppAttest attestation object to verify
         * @param assertionFromDevice the assertion data created on the device.
         * @param referenceClientData the exact client data cryptographically bound to [assertionFromDevice]
         * @param challenge the one-time server challenge used to create [attestationObject]
         */
        fun verifyCombined(
            attestationObject: ByteArray,
            assertionFromDevice: ByteArray,
            referenceClientData: ByteArray,
            challenge: ByteArray,
        ): AttestationResult

        /**
         * Verifies an assertion whose entire client data is [expectedChallenge], tied to [validatedAttestation].
         *
         * The client must pass `SHA-256(expectedChallenge)` as `clientDataHash` to `generateAssertion`. App Attest does
         * not include the challenge or client data in the assertion; verification succeeds because the assertion
         * signature is reconstructed using [expectedChallenge]. The caller must obtain the expected challenge from
         * trusted server-side state and enforce its expiry and single use.
         *
         * @param validatedAttestation the previously validated attestation
         * @param assertion the assertion to validate
         * @param expectedChallenge the server-issued challenge used as the complete client data
         * @param lastSeenCounter the counter of the last validated assertion
         * @param maxCounterAdvance the maximum permitted counter advance since [lastSeenCounter]
         */
        fun validateAssertionOverChallenge(
            validatedAttestation: ValidatedAttestation,
            assertion: ByteArray,
            expectedChallenge: ByteArray,
            lastSeenCounter: Long,
            maxCounterAdvance: Long = Long.MAX_VALUE,
        ): Result<Assertion>

        /**
         * Verifies an assertion over arbitrary client data, tied to a previously stored attestation.
         *
         * [referenceClientData] must contain the exact, unhashed bytes whose SHA-256 digest the client passed to
         * `generateAssertion`. App Attest assertions do not contain those bytes. Signature verification proves their
         * integrity, while [validator] is responsible for parsing them and verifying that they contain
         * [expectedChallenge]. The caller must obtain the expected challenge from trusted server-side state and enforce
         * its expiry and single use.
         *
         * **The attestation is not verified again!**
         * There is no timeliness guarantee of any kind, so manually verify the freshness of the challenge **before**
         * calling this function
         *
         * **A Note on Counters:**<br>
         * AppAttest only checks whether the signature counter is _higher_ than *the last seen counter**. That is, a value of `0L` will always work.
         * Warden Supreme also allows specifying how much the counter may at most have advanced since the [lastSeenCounter]
         * (i.e. since the signaure count of the last seen valid assertion), hence [maxCounterAdvance].<br>
         *
         * Example:
         * ```kotlin
         * // calling for the very first time, an assertion is received:
         * with(validator) {
         *   validateAssertion(attestation, assertion, clientData, challenge,
         *     lastSeenCounter = 0L, //No signatures have been created
         *     maxCounterAdvance = 1L //Make sure that this is the first signature to be created
         * }
         * ```
         *
         *
         * @param validator an [AssertionChallengeValidator] that extracts and verifies [expectedChallenge] in [referenceClientData]
         * @param validatedAttestation the previously validated attestation
         * @param assertion the assertions to validate
         * @param referenceClientData the exact client data cryptographically bound to [assertion]
         * @param expectedChallenge the server-issued challenge that [validator] must find in [referenceClientData]
         * @param lastSeenCounter the counter of the last recorded assertion; the current [assertion] counter must be > [lastSeenCounter]. That is, a value of `0L` will always work.
         * @param maxCounterAdvance the maximum the counter is allowed to have advanced since the last validated assertion.
         */
        context(validator: AssertionChallengeValidator)
        fun validateAssertion(
            validatedAttestation: ValidatedAttestation,
            assertion: ByteArray,
            referenceClientData: ByteArray,
            expectedChallenge: ByteArray,
            lastSeenCounter: Long,
            maxCounterAdvance: Long = Long.MAX_VALUE,
        ): Result<Assertion>
    }

    /**
     * Exposes Android-specific API to reduce toplevel clutter
     */
    abstract val android: Android

    interface Android {
        /**
         * Verifies the Android attestation certificate chain [certificates] (leaf first) against [expectedChallenge].
         * On success, [KeyAttestation.attestedPublicKey] holds the leaf's Signum public key.
         *
         * JCA types are second-class: the deprecated variant taking JCA certificates takes the challenge first,
         * i.e. `verifyKeyAttestation(expectedChallenge, attestationCerts)`.
         */
        suspend fun verifyKeyAttestation(certificates: CertificateChain, expectedChallenge: ByteArray): KeyAttestation<SignumPublicKey>

        /**
         * Blocking variant of [verifyKeyAttestation].
         *
         * JCA types are second-class: the deprecated variant taking JCA certificates takes the challenge first,
         * i.e. `verifyKeyAttestationBlocking(expectedChallenge, attestationCerts)`.
         */
        fun verifyKeyAttestationBlocking(certificates: CertificateChain, expectedChallenge: ByteArray): KeyAttestation<SignumPublicKey> =
            runBlocking { verifyKeyAttestation(certificates, expectedChallenge) }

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
                    verifyKeyAttestation(it, expectedChallenge).let { result ->
                        KeyAttestation(if (result.isSuccess) attestationCerts.first().publicKey else null, result.details)
                    }
                },
                onFailure = { KeyAttestation(null, it.toAttestationResultError()) },
            )

        /** JCA variant of [verifyKeyAttestationBlocking]. JCA types are second-class, so this takes the challenge first. */
        @Suppress("DEPRECATION")
        @Deprecated(
            "JCA types are second-class. Use verifyKeyAttestationBlocking(certificates, expectedChallenge) with a Signum CertificateChain.",
        )
        fun verifyKeyAttestationBlocking(
            expectedChallenge: ByteArray,
            attestationCerts: List<X509Certificate>,
        ): KeyAttestation<PublicKey> = runBlocking { verifyKeyAttestation(expectedChallenge, attestationCerts) }
    }
}

/**
 * Keeps the pre-Signum argument order `android.verifyKeyAttestation(attestationCerts, expectedChallenge)` compiling in Kotlin.
 * JCA types are second-class; the JCA member variant takes the challenge first.
 */
@Suppress("DEPRECATION")
@Deprecated(
    "JCA types are second-class. Use verifyKeyAttestation(certificates, expectedChallenge) with a Signum CertificateChain.",
    ReplaceWith("verifyKeyAttestation(expectedChallenge, attestationCerts)"),
)
@JvmSynthetic
suspend fun AttestationService.Android.verifyKeyAttestation(
    attestationCerts: List<X509Certificate>,
    expectedChallenge: ByteArray,
): KeyAttestation<PublicKey> = verifyKeyAttestation(expectedChallenge, attestationCerts)

/**
 * Keeps the pre-Signum argument order `android.verifyKeyAttestationBlocking(attestationCerts, expectedChallenge)` compiling
 * in Kotlin. JCA types are second-class; the JCA member variant takes the challenge first.
 */
@Suppress("DEPRECATION")
@Deprecated(
    "JCA types are second-class. Use verifyKeyAttestationBlocking(certificates, expectedChallenge) with a Signum CertificateChain.",
    ReplaceWith("verifyKeyAttestationBlocking(expectedChallenge, attestationCerts)"),
)
@JvmSynthetic
fun AttestationService.Android.verifyKeyAttestationBlocking(
    attestationCerts: List<X509Certificate>,
    expectedChallenge: ByteArray,
): KeyAttestation<PublicKey> = verifyKeyAttestationBlocking(expectedChallenge, attestationCerts)

/**
 * Pairs an Apple [AppAttest](https://developer.apple.com/documentation/devicecheck/validating_apps_that_connect_to_your_server#3576644)
 * assertion with the referenced `clientData` value
 */
@JvmInline
value class AssertionData private constructor(private val pair: Pair<ByteArray, ByteArray>) {

    /**
     * Pairs an Apple AppAttest assertion with the referenced clientData value
     */
    constructor(assertion: ByteArray, clientData: ByteArray) : this(assertion to clientData)

    val assertion get() = pair.first
    val clientData get() = pair.second
}

/**
 * NOOP attestation service. Useful during unit tests for disabling attestation integrated into service endpoints.
 * Simply forwards inputs but performs no attestation whatsoever.
 *
 * Do not use in production!
 */

@DisabledAttestation
object NoopAttestationService : AttestationService() {
    //NOOP; who would've though…
    override fun close() {}

    @DisabledAttestation
    override suspend fun verifyAttestation(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        clientData: ByteArray?
    ): AttestationResult =
        if (attestationProof.size > 2) AttestationResult.Android.NOOP(
            attestationProof.mapNotNull { catchingUnwrapped { Certificate.fromAsn1(it) }.getOrNull() }
        )
        else AttestationResult.IOS.NOOP(clientData)

    @DisabledAttestation
    inline fun <T : Any, R> KeyAttestation<T>.foldTyped(
        onError: (AttestationResult.Error) -> R,
        onSuccess: (T, AttestationResult.NOOP) -> R
    ): R = if (isSuccess) onSuccess(attestedPublicKey!!, details as AttestationResult.NOOP)
    else onError(details as AttestationResult.Error)

    @DisabledAttestation
    override suspend fun verifyKeyAttestation(
        attestationProof: Attestation,
        challenge: ByteArray
    ): KeyAttestation<SignumPublicKey> = when (attestationProof) {
        is IosHomebrewAttestation -> attestationProof.parsedClientData.publicKey.let { key ->
            KeyAttestation(key, AttestationResult.IOS.NOOP(key.asn1.toDer()))
        }

        is AndroidKeystoreAttestation -> noopAndroid(attestationProof.certificateChain)

        else -> KeyAttestation(
            null, AttestationResult.Error(
                explanation = "Unsupported attestation proof type",
                cause = AttException.Content.Unknown(
                    message = null,
                    cause = IllegalArgumentException()
                )
            )
        )
    }

    private fun noopAndroid(chain: CertificateChain) =
        KeyAttestation(chain.first().publicKey, AttestationResult.Android.NOOP(chain))

    @DisabledAttestation
    override val ios: IOS
        get() = object : IOS {

            @DisabledAttestation
            override fun verifyAppAttestation(attestationObject: ByteArray, challenge: ByteArray) =
                runBlocking { verifyAttestation(listOf(attestationObject), challenge, clientData = null) }

            @DisabledAttestation
            override fun verifyCombined(
                attestationObject: ByteArray,
                assertionFromDevice: ByteArray,
                referenceClientData: ByteArray,
                challenge: ByteArray,
            ) = runBlocking {
                verifyAttestation(
                    listOf(attestationObject, assertionFromDevice),
                    challenge,
                    referenceClientData
                )
            }

            //Will always throw
            @DisabledAttestation
            override fun validateAssertionOverChallenge(
                validatedAttestation: ValidatedAttestation,
                assertion: ByteArray,
                expectedChallenge: ByteArray,
                lastSeenCounter: Long,
                maxCounterAdvance: Long
            ): Result<Assertion> = with(object : AssertionChallengeValidator {
                override fun validate(
                    assertionObj: Assertion,
                    clientData: ByteArray,
                    attestationPublicKey: ECPublicKey,
                    challenge: ByteArray
                ) = true
            }) {
                validateAssertion(
                    validatedAttestation,
                    assertion,
                    expectedChallenge,
                    expectedChallenge,
                    lastSeenCounter, maxCounterAdvance
                )
            }


            //Will always throw
            @DisabledAttestation
            context(validator: AssertionChallengeValidator)
            override fun validateAssertion(
                validatedAttestation: ValidatedAttestation,
                assertion: ByteArray,
                referenceClientData: ByteArray,
                expectedChallenge: ByteArray,
                lastSeenCounter: Long,
                maxCounterAdvance: Long
            ): Result<Assertion> {
                val envelope = assertionReader.readValue<AssertionEnvelope>(assertion)
                return catchingUnwrapped {
                    Assertion(envelope.signature, envelope.authenticatorDataParsed())
                }

            }

        }

    @DisabledAttestation
    override val android: Android
        get() = object : Android {
            @DisabledAttestation
            override suspend fun verifyKeyAttestation(certificates: CertificateChain, expectedChallenge: ByteArray) =
                noopAndroid(certificates)
        }

}

@RequiresOptIn(message = "Access to disabled attestation. ALL BETS ARE OFF! NO AUTH GUARANTEES WHATSOEVER!")
/** This is dangerous. It is exposed if you know what you are doing. Never use in production, only for testing*/
annotation class DisabledAttestation()
