package examples.docs

import at.asitplus.awesn1.encoding.encodeToDer

import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.CanonicalIosAttestation
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.ValidatedAttestationSerializer
import at.asitplus.attestation.canonicalize
import at.asitplus.awesn1.encoding.decodeFromDer
import ch.veehait.devicecheck.appattest.assertion.Assertion
import ch.veehait.devicecheck.appattest.attestation.ValidatedAttestation
import kotlinx.serialization.json.Json

/**
 * iOS-only assertion validation with a previously stored [ValidatedAttestation].
 *
 * This mirrors the raw integration flow:
 * 1. Verify App Attestation
 * 2. Persist ValidatedAttestation
 * 3. Load it later
 * 4. Verify a fresh assertion
 */
object RawIosAssertionExample {

    fun verifyAssertionWithStoredAttestation(
        makoto: Makoto,
        attestationObject: ByteArray,
        challengeAtRegistration: ByteArray,
        assertionFromDevice: ByteArray,
        expectedChallenge: ByteArray,
        previousCounter: Long,
    ): Pair<Result<Assertion>, Result<Assertion>> { val json = Json {}


        // --8<-- [start:ios-assertion-verification]
        val registration = /*(1)!*/makoto.ios.verifyAppAttestation(attestationObject, challengeAtRegistration)
        val verified = /*(2)!*/registration as AttestationResult.IOS.Verified

        // JSON persistence using ValidatedAttestationSerializer
        val storedJson: String = /*(3)!*/json.encodeToString(ValidatedAttestationSerializer, verified.attestation)
        val validatedAttestationFromJson: ValidatedAttestation =
            json.decodeFromString(ValidatedAttestationSerializer, storedJson)

        val assertionResultFromJson = /*(4)!*/makoto.ios.validateAssertionOverChallenge(
            validatedAttestation = validatedAttestationFromJson,
            assertion = assertionFromDevice,
            expectedChallenge = expectedChallenge,
            lastSeenCounter = /*(5)!*/previousCounter,
            maxCounterAdvance = 1L
        )

        // ASN.1/DER persistence using CanonicalIosAttestation is also possible
        val storedDer: ByteArray = /*(6)!*/verified.attestation.canonicalize().encodeToDer()
        val validatedAttestationFromDer =
            CanonicalIosAttestation.decodeFromDer(storedDer).toValidatedAttestation()

        val assertionResultFromDer = makoto.ios.validateAssertionOverChallenge(
            validatedAttestation = validatedAttestationFromDer,
            assertion = assertionFromDevice,
            expectedChallenge = expectedChallenge,
            lastSeenCounter = previousCounter,
            maxCounterAdvance = 1L
        )
        // --8<-- [end:ios-assertion-verification]





        return assertionResultFromJson to assertionResultFromDer
    }
}
