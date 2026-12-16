package examples.docs.migration

import at.asitplus.attestation.supreme.AttestationClient
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.attestationEndpointUrl
import at.asitplus.attestation.supreme.createAttestationProof
import at.asitplus.attestation.supreme.performAttestationFlow
import io.ktor.client.*
import io.ktor.http.*

// The guide promises that this code compiles with 1.2 and 2.0 alike. The same functions therefore also exist in
// docs/migration-legacy/src/androidMain/kotlin/examples/LegacyClient.kt, compiled against 1.2. Keep both in step.

suspend fun attestInOneCall(store: (AttestationResponse.Success) -> Unit) {
    // --8<-- [start:migration-client]
    val client = AttestationClient(HttpClient())

    when (val response = client.performAttestationFlow("my-key", Url("https://example.com/challenge"))) {
        is AttestationResponse.Success -> store(response)
        is AttestationResponse.Failure -> error("Attestation failed: ${response.kind}")
    }
    // --8<-- [end:migration-client]
}

suspend fun attestStepByStep(client: AttestationClient): AttestationResponse {
    val challenge = client.getChallenge(Url("https://example.com/challenge")).getOrThrow()
    val proof = challenge.createAttestationProof("my-key").getOrThrow()
    return client.attest(proof, challenge.attestationEndpointUrl)
}
