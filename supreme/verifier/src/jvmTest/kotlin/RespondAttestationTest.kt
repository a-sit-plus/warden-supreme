package at.asitplus.attestation.supreme

import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.request.get
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNamingStrategy
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

private val challenge = AttestationChallenge.MlDsaAndInfoCapableV4(
    issuedAt = Instant.fromEpochSeconds(1_700_000_000),
    validity = 30.seconds,
    nonce = ByteArray(16) { it.toByte() },
    attestationEndpoint = "https://example.invalid/attest",
    proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
    genericDeviceNameOID = WardenDefaults.OIDs.DEVICE_NAME,
    keyConstraints = WardenDefaults.KeyConstraints.mlDsa65Signer,
)

private val failure = AttestationResponse.Failure(
    AttestationResponse.Failure.Type.TRUST, "untrusted", mutableMapOf("id" to "abc"),
)

/** An integrator's application-wide `Json`, which must not affect the wire format. */
@OptIn(ExperimentalSerializationApi::class)
private val hostileJson = Json {
    namingStrategy = JsonNamingStrategy.SnakeCase
    classDiscriminator = "#class"
    encodeDefaults = true
}

private suspend fun HttpResponse.shouldBeWireJson(expected: String) {
    status shouldBe HttpStatusCode.OK
    contentType()?.withoutParameters() shouldBe ContentType.Application.Json
    bodyAsText() shouldBe expected
}

val RespondAttestationTest by matrixSuite {
    test("respondAttestation bypasses content negotiation and sends the wire format") {
        testApplication {
            install(ContentNegotiation) { json(hostileJson) }
            routing {
                get("/challenge") { call.respondAttestation(challenge) }
                get("/failure") {
                    call.response.status(HttpStatusCode.BadRequest)
                    call.respondAttestation(failure as AttestationResponse)
                }
                get("/failure-subtype") { call.respondAttestation(failure) }
                get("/negotiated") { call.respond(challenge) }
            }

            client.get("/challenge").shouldBeWireJson(challenge.toJsonString())
            AttestationChallenge.fromJsonString(client.get("/challenge").bodyAsText()) shouldBe challenge

            client.get("/failure").shouldBeWireJson(failure.toJsonString())
            client.get("/failure-subtype").shouldBeWireJson(failure.toJsonString())
            AttestationResponse.fromJsonString(client.get("/failure-subtype").bodyAsText())
                .shouldBeInstanceOf<AttestationResponse.Failure>().let {
                    it.kind shouldBe failure.kind
                    it.explanation shouldBe failure.explanation
                    it.info shouldBe failure.info
                }

            // Sanity check that the test is meaningful: content negotiation would have changed the wire format.
            client.get("/negotiated").bodyAsText() shouldNotBe challenge.toJsonString()
        }
    }

    test("respondAttestation works without content negotiation") {
        testApplication {
            routing { get("/challenge") { call.respondAttestation(challenge) } }
            client.get("/challenge").shouldBeWireJson(challenge.toJsonString())
        }
    }
}
