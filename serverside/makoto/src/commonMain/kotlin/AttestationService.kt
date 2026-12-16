@file:OptIn(ExperimentalTime::class)

package at.asitplus.attestation

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import kotlin.jvm.JvmInline
import kotlin.jvm.JvmName
import kotlin.time.ExperimentalTime
import at.asitplus.attestation.AttestationException as AttException

/**
 * Verifies app and key attestations of Android and iOS clients. [Makoto] is the functional implementation.
 *
 * Blocking variants and those using JCA types are available on the JVM only. Kotlin callers import them as extensions. Java callers
 * use the methods named `verifyKeyAttestation`; those on [android] are static methods of `MakotoKt`.
 */
abstract class AttestationService: AutoCloseable {


    internal abstract suspend fun verifyAttestation(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        clientData: ByteArray? = null
    ): AttestationResult

    /**
     * Verifies key attestation of a typed [attestationProof] against [challenge].
     * On success, [KeyAttestation.attestedPublicKey] holds the attested Signum public key;
     * on failure, it is null and [KeyAttestation.details] is an [AttestationResult.Error].
     *
     * On the JVM, there is also a blocking variant, and deprecated variants that return a JCA public key.
     */
    abstract suspend fun verifyKeyAttestation(attestationProof: Attestation, challenge: ByteArray): KeyAttestation<SignumPublicKey>

    /** Blocking variant for Java callers. */
    @JvmName("verifyKeyAttestation")
    internal fun verifyKeyAttestationForJava(attestationProof: Attestation, challenge: ByteArray): KeyAttestation<SignumPublicKey> =
        verifyForJava(attestationProof, challenge)

    /** Blocking JCA variant for Java callers. JCA types are second-class, so this takes the challenge first. */
    @Deprecated("JCA types are second-class. Use verifyKeyAttestation(proof, challenge) for a Signum public key.")
    @JvmName("verifyKeyAttestation")
    internal fun verifyKeyAttestationForJava(challenge: ByteArray, proof: Attestation): KeyAttestation<JavaPublicKey> =
        verifyJcaForJava(proof, challenge)

    /** Blocking variant for Java callers that verifies the legacy attestation format. */
    @Deprecated("The legacy attestation format is not future-proof. Use verifyKeyAttestation(proof, challenge).")
    @JvmName("verifyKeyAttestation")
    internal fun <T : JavaPublicKey> verifyKeyAttestationForJava(
        attestationProof: List<ByteArray>,
        expectedChallenge: ByteArray,
        keyToBeAttested: T,
    ): KeyAttestation<T> = verifyLegacyForJava(attestationProof, expectedChallenge, keyToBeAttested)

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
         */
        suspend fun verifyKeyAttestation(certificates: CertificateChain, expectedChallenge: ByteArray): KeyAttestation<SignumPublicKey>
    }
}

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
    ): AttestationResult = noop(attestationProof, clientData)

    private fun noop(attestationProof: List<ByteArray>, clientData: ByteArray?): AttestationResult =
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
                noop(listOf(attestationObject), clientData = null)

            @DisabledAttestation
            override fun verifyCombined(
                attestationObject: ByteArray,
                assertionFromDevice: ByteArray,
                referenceClientData: ByteArray,
                challenge: ByteArray,
            ) = noop(listOf(attestationObject, assertionFromDevice), referenceClientData)

            //Will always throw
            @DisabledAttestation
            override fun validateAssertionOverChallenge(
                validatedAttestation: ValidatedAttestation,
                assertion: ByteArray,
                expectedChallenge: ByteArray,
                lastSeenCounter: Long,
                maxCounterAdvance: Long
            ): Result<Assertion> = parseAssertionWithoutVerification(assertion)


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
            ): Result<Assertion> = parseAssertionWithoutVerification(assertion)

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

/**
 * Verifies the legacy attestation format against every encoding a client may have used for [keyToBeAttested].
 * Not the most efficient way, but doing it like this won't involve any guesswork at all.
 */
internal suspend fun AttestationService.verifyLegacyKeyAttestation(
    attestationProof: List<ByteArray>,
    expectedChallenge: ByteArray,
    keyToBeAttested: SignumPublicKey,
): KeyAttestation<SignumPublicKey> = keyToBeAttested.transcodeToAllFormats().let { transcended ->
    transcended.forEachIndexed { i, it ->
        when (val secondTry =
            catchingUnwrapped { verifyAttestation(attestationProof, expectedChallenge, it) }
                .getOrElse {
                    val message = it.message ?: it::class.simpleName.toString()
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
