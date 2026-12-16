package at.asitplus.attestation.springweb

import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.attestation.supreme.WardenDefaults
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf
import org.springframework.boot.SpringBootConfiguration
import org.springframework.boot.WebApplicationType
import org.springframework.boot.autoconfigure.EnableAutoConfiguration
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Import
import org.springframework.http.converter.json.KotlinSerializationJsonHttpMessageConverter
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNamingStrategy
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

object WardenWebFixtures {
    @JvmStatic
    val challenge: AttestationChallenge = AttestationChallenge.MlDsaAndInfoCapableV4(
        issuedAt = Instant.fromEpochSeconds(1_700_000_000),
        validity = 30.seconds,
        nonce = ByteArray(16) { it.toByte() },
        attestationEndpoint = "https://example.invalid/attest",
        proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
        genericDeviceNameOID = WardenDefaults.OIDs.DEVICE_NAME,
        keyConstraints = WardenDefaults.KeyConstraints.mlDsa65Signer,
    )

    @JvmStatic
    val configuration = SupremeConfiguration(
        ios = IosAttestationConfiguration(
            IosAttestationConfiguration.AppData("9CYHJNG644", "at.asitplus.attestation-client")
        )
    )

    @JvmStatic
    val failure = AttestationResponse.Failure(
        AttestationResponse.Failure.Type.TRUST, "untrusted", mutableMapOf("id" to "abc"),
    )
}

@SpringBootConfiguration
@EnableAutoConfiguration
@Import(WardenWebTestController::class)
open class WardenWebTestApplication {
    /** An integrator's application-wide kotlinx.serialization setup, which must not affect the wire format. */
    @OptIn(ExperimentalSerializationApi::class)
    @Bean
    open fun customKotlinJson() = KotlinSerializationJsonHttpMessageConverter(Json {
        namingStrategy = JsonNamingStrategy.SnakeCase
        encodeDefaults = true
    })
}

val WardenWebTest by matrixSuite {
    test("respondAttestation sends challenges and responses in the wire format, independent of Spring's converters") {
        val context = SpringApplicationBuilder(WardenWebTestApplication::class.java)
            .web(WebApplicationType.SERVLET)
            .properties("server.port=0", "spring.main.banner-mode=off")
            .run()
        try {
            val port = context.environment.getProperty("local.server.port")!!.toInt()
            val http = HttpClient.newHttpClient()
            fun get(path: String): HttpResponse<String> = http.send(
                HttpRequest.newBuilder(URI("http://localhost:$port$path")).GET().build(),
                HttpResponse.BodyHandlers.ofString(),
            )
            fun HttpResponse<String>.shouldBeWireJson(expected: String) {
                statusCode() shouldBe 200
                headers().firstValue("Content-Type").get() shouldStartWith "application/json"
                body() shouldBe expected
            }

            val challengeJson = WardenWebFixtures.challenge.toJsonString()
            get("/challenge").shouldBeWireJson(challengeJson)
            get("/challenge-async").let {
                // freshly issued, so it can only be compared with its own re-encoding
                it.shouldBeWireJson(AttestationChallenge.fromJsonString(it.body()).toJsonString())
            }
            AttestationChallenge.fromJsonString(get("/challenge").body()) shouldBe WardenWebFixtures.challenge

            get("/failure").shouldBeWireJson(WardenWebFixtures.failure.toJsonString())
            AttestationResponse.fromJsonString(get("/failure").body())
                .shouldBeInstanceOf<AttestationResponse.Failure>().let {
                    it.kind shouldBe AttestationResponse.Failure.Type.TRUST
                    it.explanation shouldBe "untrusted"
                }

            // Sanity check that the test is meaningful: the application's customised converter changes the wire format.
            get("/challenge-object").body() shouldNotBe challengeJson
            // Everything else still goes through the application's own converters (Jackson here).
            get("/other").body() shouldBe """{"unrelated":1}"""
        } finally {
            context.close()
        }
    }
}
