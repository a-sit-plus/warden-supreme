package at.asitplus.attestation

import kotlin.time.Clock
import kotlin.time.Duration

/**
 * A successfully validated App Attest attestation. Keep it to validate assertions later on.
 *
 * On the JVM, this is `ch.veehait.devicecheck.appattest.attestation.ValidatedAttestation`.
 */
expect class ValidatedAttestation

/**
 * A validated App Attest assertion.
 *
 * On the JVM, this is `ch.veehait.devicecheck.appattest.assertion.Assertion`.
 */
expect class Assertion

/**
 * Checks that the client data an App Attest assertion was created over contains the expected challenge.
 *
 * On the JVM, this is `ch.veehait.devicecheck.appattest.assertion.AssertionChallengeValidator`.
 */
expect interface AssertionChallengeValidator

/** Verifies App Attest attestations and assertions. Platform-specific, because the underlying library is. */
internal interface IosAttestationVerifier {

    /**
     * Verifies an Apple [AppAttest attestation statement](https://developer.apple.com/documentation/devicecheck/validating_apps_that_connect_to_your_server#3576643)
     * It is optionally possible to pass an [assertionData] pair, mapping an
     * [assertion](https://developer.apple.com/documentation/devicecheck/validating_apps_that_connect_to_your_server#3576644)
     * to a `clientData` [ByteArray].
     * The signature counter in the attestation must be `0` and the signature counter in the assertion must be `1`,
     * meaning that a fresh attestation statement must have been created. If [assertionData] is present, this freshly
     * attested key must have been used exactly once to sign the `clientData` object contained within [assertionData]
     *
     * Passing a public key created in the same app on the iDevice's secure hardware as `clientData` effectively
     * emulates Android's key attestation: Attesting such a secondary key through an assertion, proves that
     * it was also created within the same app, on the same device, resulting in an attested key, which can then be used
     * for general-purpose crypto. **BEWARE if you pass the public key on iOS to be signed as is. iOS uses the ANSI X9.63
     * format represent public keys, so conversion is needed**
     *
     * @param attestationObject the AppAttest Attestation object. Must be freshly created (i.e. signature counter must be zero)
     * @param expectedChallenge the challenge to be verified against
     * @param assertionData optional assertion data containing `clientData` and an [assertion](https://developer.apple.com/documentation/devicecheck/validating_apps_that_connect_to_your_server#3576644)
     * @param counter highest expected value of the signature counter before the assertion was created (if present). Defaults to 0
     *
     * @return [AttestationResult.IOS.Verified] on success when using the [Makoto] ([AttestationResult.IOS]
     * when using [NoopAttestationService]) and [AttestationResult.Error] when attestation fails.
     *
     */
    fun verifyAttestation(
        attestationObject: ByteArray,
        expectedChallenge: ByteArray,
        assertionData: AssertionData?,
        counter: Long,
    ): AttestationResult

    /** @see AttestationService.IOS.validateAssertionOverChallenge */
    fun validateAssertionOverChallenge(
        validatedAttestation: ValidatedAttestation,
        assertion: ByteArray,
        expectedChallenge: ByteArray,
        lastSeenCounter: Long,
        maxCounterAdvance: Long,
    ): Result<Assertion>

    /** @see AttestationService.IOS.validateAssertion */
    context(validator: AssertionChallengeValidator)
    fun validateAssertion(
        validatedAttestation: ValidatedAttestation,
        assertion: ByteArray,
        referenceClientData: ByteArray,
        expectedChallenge: ByteArray,
        lastSeenCounter: Long,
        maxCounterAdvance: Long,
    ): Result<Assertion>
}

/** Creates the verifier for [configuration]. Without one, every verification fails with a configuration error. */
internal expect fun createIosAttestationVerifier(
    configuration: IosAttestationConfiguration?,
    clock: Clock,
    verificationTimeOffset: Duration,
): IosAttestationVerifier

/** Parses an assertion without verifying anything. Only for [NoopAttestationService]. */
internal expect fun parseAssertionWithoutVerification(assertion: ByteArray): Result<Assertion>

/** Human-readable details for [AttestationResult.IOS.Verified]. */
internal expect fun ValidatedAttestation.describe(iosVersion: ParsedVersions): String
