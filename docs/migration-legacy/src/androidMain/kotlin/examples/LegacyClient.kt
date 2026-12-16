package examples.docs.legacy

import at.asitplus.attestation.supreme.AttestationClient
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.attestationEndpointUrl
import at.asitplus.attestation.supreme.createAttestationProof
import at.asitplus.attestation.supreme.performAttestationFlow
import io.ktor.client.*
import io.ktor.http.*

// The guide shows client code only once, because it compiles with 1.2 and 2.0 alike. This file proves the 1.2 half of
// that claim. Keep it in step with supreme/client/src/commonTest/kotlin/examples/MigrationClient.kt.

@Suppress("DEPRECATION")
suspend fun attestInOneCall(store: (AttestationResponse.Success) -> Unit) {
    val client = AttestationClient(HttpClient())

    when (val response = client.performAttestationFlow("my-key", Url("https://example.com/challenge"))) {
        is AttestationResponse.Success -> store(response)
        is AttestationResponse.Failure -> error("Attestation failed: ${response.kind}")
    }
}

@Suppress("DEPRECATION")
suspend fun attestStepByStep(client: AttestationClient): AttestationResponse {
    val challenge = client.getChallenge(Url("https://example.com/challenge")).getOrThrow()
    val proof = challenge.createAttestationProof("my-key").getOrThrow()
    return client.attest(proof, challenge.attestationEndpointUrl)
}
