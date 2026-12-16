package examples.docs.legacy

import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.attestation.supreme.decodeAttestationProof
import at.asitplus.attestation.supreme.tbsCsr
import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.asn1.Asn1String
import at.asitplus.signum.indispensable.asn1.Asn1Time
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.X509Certificate
import at.asitplus.signum.indispensable.toX509SignatureAlgorithm
import at.asitplus.signum.supreme.sign
import at.asitplus.signum.supreme.sign.Signer
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.testing.*
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.random.Random
import kotlin.test.Test
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

private const val publicEndpoint = "https://example.com"

class LegacyBackend {

    private val caKey = Signer.Ephemeral { ec { } }.getOrThrow()

    private fun name(commonName: String) =
        listOf(RelativeDistinguishedName(AttributeTypeAndValue.CommonName(Asn1String.UTF8(commonName))))

    // --8<-- [start:legacy-issue-certificate]
    suspend fun issueCertificate(attestedKey: CryptoPublicKey): X509Certificate =
        caKey.sign(
            TbsCertificate(
            /* (1)! */ serialNumber = byteArrayOf(1) + Random.nextBytes(19),
                publicKey = attestedKey,
            /* (2)! */ signatureAlgorithm = caKey.signatureAlgorithm.toX509SignatureAlgorithm().getOrThrow(),
                validFrom = Asn1Time(Clock.System.now()),
                validUntil = Asn1Time(Clock.System.now() + 10.days),
            /* (3)! */ issuerName = name("Example CA"),
                subjectName = name("Attested Client"),
            )
    /* (4)! */ ).getOrThrow()
    // --8<-- [end:legacy-issue-certificate]

    // --8<-- [start:legacy-backend]
    fun Application.attestation(verifier: AttestationVerifier, caCertificate: X509Certificate) {
        install(ContentNegotiation) { json() }

        routing {
            get("/challenge") {
            /* (1)! */ call.respond(verifier.issueChallenge("$publicEndpoint/attest"))
            }
            post("/attest") {
                val proof = verifier.decodeAttestationProof(call.receive<ByteArray>()).getOrThrow()
                val response = verifier.verifyAttestation(proof) { received ->
                    listOf(issueCertificate(received.tbsCsr.publicKey), caCertificate)
                }
            /* (2)! */ call.respond(response)
            }
        }
    }
    // --8<-- [end:legacy-backend]

    @Test
    fun attestsADevice() = runTest {
        val device = FakeAndroidDevice()
        val verifier = AttestationVerifier(SupremeConfiguration(android = configurationTrusting(device.root)))
        val caCertificate = issueCertificate(caKey.publicKey)
        testApplication {
            application { attestation(verifier, caCertificate) }

            val challenge = Json.decodeFromString<AttestationChallenge>(client.get("/challenge").bodyAsText())
            val csr = device.respondTo(challenge)
            val response = Json.decodeFromString<AttestationResponse>(
                client.post("/attest") { setBody(csr.encodeToDer()) }.bodyAsText()
            )

            response.shouldBeInstanceOf<AttestationResponse.Success>()
                .certificateChain.first().decodedPublicKey.getOrThrow() shouldBe csr.tbsCsr.publicKey
        }
    }
}
