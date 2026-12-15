package at.asitplus.attestation.supreme

import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.WardenDebugAttestationStatement
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.PublicKey
import java.util.concurrent.CompletableFuture
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Java-facing adapter for [AttestationVerifier].
 *
 * The verifier itself remains suspend-based. This adapter exposes ordinary Java callback methods and
 * completes a [CompletableFuture] when the asynchronous verification operation finishes.
 */
internal class JavaAttestationVerifier internal constructor(configuration: SupremeConfiguration) {

    private val verifier = AttestationVerifier(configuration)

    @JvmName("issueChallenge")
    internal fun issueChallenge(endpoint: String): CompletableFuture<AttestationChallenge> = submit {
        verifier.issueChallenge(endpoint)
    }

    @JvmName("verifyAttestation")
    internal fun verifyAttestation(proof: AttestationProof, callbacks: Callbacks): CompletableFuture<AttestationResponse> =
        submit {
            verifier.verifyAttestation(
                attestationProof = proof,
                onChallengeValidated = { callbacks.onChallengeValidated(this, proof) },
                onPreAttestationError = { callbacks.onPreAttestationError(this) },
                onAttestationError = { debugInfo -> callbacks.onAttestationError(this, debugInfo) },
                onAttestationSuccess = { publicKey -> callbacks.onAttestationSuccess(this, publicKey) },
                additionalVerifications = { attestationProof, verified ->
                    callbacks.additionalVerifications(this, attestationProof, verified)
                },
                certificateIssuer = { attestationProof ->
                    callbacks.certificateIssuer(this, attestationProof)
                },
            )
        }

    /**
     * Closes the HTTP clients that load Android revocation lists (see [AttestationVerifier.shutdown]).
     *
     * Create one instance and use it for the lifetime of a service. Call this when the service stops, once all returned
     * futures have completed. This instance must not be used afterwards. It may be called more than once.
     */
    @JvmName("shutdown")
    internal fun shutdown() = verifier.shutdown()

    internal interface Callbacks {
        fun onChallengeValidated(challenge: AttestationChallenge, proof: AttestationProof)

        fun onPreAttestationError(error: PreAttestationError): String?

        fun onAttestationError(
            error: AttestationResult.Error,
            debugInfo: WardenDebugAttestationStatement,
        ): String?

        fun onAttestationSuccess(verified: AttestationResult.Verified, publicKey: PublicKey)

        fun additionalVerifications(
            challenge: AttestationChallenge,
            proof: AttestationProof,
            verified: AttestationResult.Verified,
        ): AttestationResponse.Failure?

        fun certificateIssuer(
            verified: AttestationResult.Verified,
            proof: AttestationProof,
        ): List<Certificate>
    }

    private fun <T> submit(block: suspend () -> T): CompletableFuture<T> = CompletableFuture<T>().also { future ->
        scope.launch {
            catchingUnwrapped { block() }
                .onSuccess(future::complete)
                .onFailure(future::completeExceptionally)
        }
    }

    private companion object {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    }
}
