@file:JvmName("WardenKtor")

package at.asitplus.attestation.supreme

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.response.respondText

/**
 * Responds with [challenge] in its JSON wire form ([AttestationChallenge.toJsonString]), as clients expect it.
 *
 * Use this instead of `call.respond(challenge)`: that goes through whatever `ContentNegotiation` is installed, and a
 * customised `Json` (naming strategy, class discriminator, …) silently changes the wire format clients rely on. This
 * function bypasses content negotiation entirely, so nothing has to be installed for it.
 */
suspend fun ApplicationCall.respondAttestation(challenge: AttestationChallenge) =
    respondText(challenge.toJsonString(), ContentType.Application.Json, HttpStatusCode.OK)

/**
 * Responds with [response] in its JSON wire form ([AttestationResponse.toJsonString]), as clients expect it.
 *
 * The status is always `200 OK`, also for an [AttestationResponse.Failure]: clients decode the failure from the body
 * and treat any other status as a transport error.
 *
 * Use this instead of `call.respond(response)`: that goes through whatever `ContentNegotiation` is installed, and a
 * customised `Json` (naming strategy, class discriminator, …) silently changes the wire format clients rely on. This
 * function bypasses content negotiation entirely, so nothing has to be installed for it.
 */
suspend fun ApplicationCall.respondAttestation(response: AttestationResponse) =
    respondText(response.toJsonString(), ContentType.Application.Json, HttpStatusCode.OK)
