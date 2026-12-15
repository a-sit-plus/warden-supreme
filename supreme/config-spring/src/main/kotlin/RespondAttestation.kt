@file:JvmName("WardenSpring")

package at.asitplus.attestation.supreme

import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity

/**
 * Creates a `200 OK` response carrying [challenge] in its JSON wire form ([AttestationChallenge.toJsonString]), as
 * clients expect it. Return it from a controller method:
 * ```java
 * import static at.asitplus.attestation.supreme.WardenSpring.respondAttestation;
 *
 * @GetMapping("/challenge")
 * CompletableFuture<ResponseEntity<String>> challenge() {
 *     return verifier.issueChallenge(attestUrl).thenApply(WardenSpring::respondAttestation);
 * }
 * ```
 *
 * Do not return the challenge object itself: whichever converter Spring picks for it (Jackson, Gson, or
 * kotlinx.serialization with an application-wide `Json`) produces something clients cannot decode. The body is a
 * ready-made string, so no converter interprets it.
 */
fun respondAttestation(challenge: AttestationChallenge): ResponseEntity<String> =
    ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(challenge.toJsonString())

/**
 * Creates a `200 OK` response carrying [response] in its JSON wire form ([AttestationResponse.toJsonString]), as
 * clients expect it.
 *
 * The status is always `200 OK`, also for an [AttestationResponse.Failure]: clients decode the failure from the body
 * and treat any other status as a transport error.
 *
 * Do not return the response object itself: whichever converter Spring picks for it (Jackson, Gson, or
 * kotlinx.serialization with an application-wide `Json`) produces something clients cannot decode. The body is a
 * ready-made string, so no converter interprets it.
 */
fun respondAttestation(response: AttestationResponse): ResponseEntity<String> =
    ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(response.toJsonString())
