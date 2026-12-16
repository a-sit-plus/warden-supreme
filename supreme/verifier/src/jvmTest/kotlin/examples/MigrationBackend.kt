package examples.docs.migration

import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.ChallengeVersion
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.attestation.supreme.decodeAttestationProof
import at.asitplus.attestation.supreme.respondAttestation
import at.asitplus.attestation.supreme.tbsCsr
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.toBigInteger
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import io.ktor.server.testing.*
import kotlinx.coroutines.runBlocking
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

// Counterpart of docs/migration-legacy/src/jvmTest/kotlin/examples/LegacyBackend.kt. Keep both in step.

private const val publicEndpoint = "https://example.com"

private val caKey = runBlocking {
    Signum.installSupreme()
    Signer.Ephemeral { ec { } }
}

private fun name(commonName: String) =
    Name(listOf(RelativeDistinguishedName(X500AttributeTypeAndValue.CommonName(commonName))))

private object Backend {
    // --8<-- [start:migration-issue-certificate]
    suspend fun issueCertificate(attestedKey: PublicKey): Certificate =
        caKey.sign(
            TbsCertificate(
            /* (1)! */ serialNumber = Asn1Integer.fromUnsignedByteArray(byteArrayOf(1) + Random.nextBytes(19)).toBigInteger(),
                publicKey = attestedKey,
            /* (2)! */ signatureAlgorithm = caKey.signatureAlgorithm,
                validFrom = Clock.System.now(),
                validUntil = Clock.System.now() + 10.days,
            /* (3)! */ issuerName = name("Example CA"),
                subjectName = name("Attested Client"),
            )
    /* (4)! */ )
    // --8<-- [end:migration-issue-certificate]

    // --8<-- [start:migration-backend]
    fun Application.attestation(verifier: AttestationVerifier, caCertificate: Certificate) {
        // no more serialization footgun

        routing {
            get("/challenge") {
            /* (1)! */ call.respondAttestation(verifier.issueChallenge("$publicEndpoint/attest"))
            }
            post("/attest") {
                val proof = verifier.decodeAttestationProof(call.receive<ByteArray>()).getOrThrow()
                val response = verifier.verifyAttestation(proof) { received ->
                    listOf(issueCertificate(received.tbsCsr.publicKey), caCertificate)
                }
            /* (2)! */ call.respondAttestation(response)
            }
        }
    }
    // --8<-- [end:migration-backend]

    // --8<-- [start:migration-shutdown]
    fun Application.shutDownWith(verifier: AttestationVerifier) {
        monitor.subscribe(ApplicationStopped) { verifier.shutdown() }
    }
    // --8<-- [end:migration-shutdown]

    fun Application.attestationWithInfo(verifier: AttestationVerifier, caCertificate: Certificate) {
        routing {
            get("/challenge") { call.respondAttestation(verifier.issueChallenge("$publicEndpoint/attest")) }
            post("/attest") {
                val proof = verifier.decodeAttestationProof(call.receive<ByteArray>()).getOrThrow()
                // --8<-- [start:migration-response-info]
                val response = verifier.verifyAttestation(proof) { received ->
                    listOf(issueCertificate(received.tbsCsr.publicKey), caCertificate)
                }
            /* (1)! */ response.info["enrolmentId"] = "c1f4"
                response.info["remainingDevices"] = 2
                call.respondAttestation(response)
                // --8<-- [end:migration-response-info]
            }
        }
    }
}

private suspend fun ApplicationTestBuilder.enrol(device: FakeAndroidDevice): Pair<AttestationResponse, PublicKey> {
    val challenge = AttestationChallenge.fromJsonString(client.get("/challenge").bodyAsText())
    val csr = device.respondTo(challenge) { Signer.Ephemeral { ec { } } }
    val response = client.post("/attest") { setBody(csr.asn1.toDer()) }.bodyAsText()
    return AttestationResponse.fromJsonString(response) to csr.tbsCsr.publicKey
}

val MigrationBackend by matrixSuite {

    "attests a device" {
        val device = FakeAndroidDevice()
        val verifier = AttestationVerifier(SupremeConfiguration(android = configurationTrusting(device.root)))
        val caCertificate = Backend.issueCertificate(caKey.publicKey)
        testApplication {
            application { with(Backend) { attestation(verifier, caCertificate); shutDownWith(verifier) } }
            val (response, attestedKey) = enrol(device)
            response.shouldBeInstanceOf<AttestationResponse.Success>()
                .certificateChain.first().publicKey shouldBe attestedKey
        }
    }

    "returns properties along with the result" {
        val device = FakeAndroidDevice()
        val android = configurationTrusting(device.root)
        // --8<-- [start:migration-challenge-version]
        val configuration = SupremeConfiguration(
            android = android,
        /* (1)! */ challengeVersion = ChallengeVersion.V4,
        )
        // --8<-- [end:migration-challenge-version]
        val caCertificate = Backend.issueCertificate(caKey.publicKey)
        testApplication {
            application { with(Backend) { attestationWithInfo(AttestationVerifier(configuration), caCertificate) } }
            val (response, _) = enrol(device)
            response.shouldBeInstanceOf<AttestationResponse.Success>()
                .info shouldBe mapOf("enrolmentId" to "c1f4", "remainingDevices" to 2)
        }
    }
}
