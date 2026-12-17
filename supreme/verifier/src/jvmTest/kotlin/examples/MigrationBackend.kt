package examples.docs.migration

import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationChallengeValidator
import at.asitplus.attestation.supreme.AttestationProof
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.ChallengeValidationResult
import at.asitplus.attestation.supreme.ChallengeValidationResult.Failure
import at.asitplus.attestation.supreme.ChallengeValidationResult.Success
import at.asitplus.attestation.supreme.ChallengeVersion
import at.asitplus.attestation.supreme.PreAttestationError
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.attestation.supreme.decodeAttestationProof
import at.asitplus.attestation.supreme.nonce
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
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

// Counterpart of docs/migration-legacy/src/jvmTest/kotlin/examples/LegacyBackend.kt. Keep both in step.

private const val publicEndpoint = "https://example.com"

private val caKey = runBlocking {
    Signum.installSupreme()
    Signer.Ephemeral { ec { } }
}

private fun name(commonName: String) =
    Name(listOf(RelativeDistinguishedName(X500AttributeTypeAndValue.CommonName(commonName))))

/** Stands in for a database that all instances of a service share. */
private interface ChallengeTable {
    suspend fun insert(challenge: AttestationChallenge)

    /** Deletes the challenge with this [nonce], and returns it if it had not expired by [validAt]. */
    suspend fun take(nonce: ByteArray, validAt: Instant): AttestationChallenge?
}

private class FakeTable : ChallengeTable {
    private val challenges = mutableListOf<AttestationChallenge>()

    override suspend fun insert(challenge: AttestationChallenge) {
        challenges += challenge
    }

    override suspend fun take(nonce: ByteArray, validAt: Instant): AttestationChallenge? =
        challenges.find { it.nonce contentEquals nonce }?.also { challenges -= it }?.takeIf { it.validUntil > validAt }
}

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

    suspend fun verifyCsr(verifier: AttestationVerifier, requestBody: ByteArray, caCertificate: Certificate): AttestationResponse {
        // --8<-- [start:migration-signed-csr]
    /* (1)! */ val proof = verifier.decodeAttestationProof(requestBody).getOrThrow()
        val response = verifier.verifyAttestation(
            proof,
            onPreAttestationError = {
                when (this) {
                /* (2)! */ is PreAttestationError.AugmentedAttestationStatementExtraction -> "Not attested"
                    else -> null
                }
            },
    /* (3)! */ ) { received ->
            listOf(issueCertificate(received.tbsCsr.publicKey), caCertificate)
        }
        // --8<-- [end:migration-signed-csr]
        return response
    }

    // --8<-- [start:migration-challenge-validator]
    class DatabaseChallenges(
        private val table: ChallengeTable,
        private val clock: Clock,
        private val offset: Duration,
    ) : AttestationChallengeValidator {

        override suspend fun store(challenge: AttestationChallenge) = table.insert(challenge)

    /* (1)! */ override suspend fun validate(attestationProof: AttestationProof): ChallengeValidationResult {
            val nonce = attestationProof.tbsCsr.nonce.getOrElse { return Failure.NonceExtraction(it) }
            val challenge = table.take(nonce, validAt = clock.now() + offset)
                ?: return Failure.Other(NoSuchElementException("Unknown or expired challenge"))
            return Success(challenge)
        }
    }

    fun createVerifier(
        configuration: SupremeConfiguration,
        table: ChallengeTable,
    ) = AttestationVerifier(
        configuration,
    /* (2)! */ attestationChallengeValidator = { clock, offset -> DatabaseChallenges(table, clock, offset) },
    )
    // --8<-- [end:migration-challenge-validator]

    // --8<-- [start:migration-shutdown]
    fun Application.shutDownWith(verifier: AttestationVerifier) {
        monitor.subscribe(ApplicationStopped) { verifier.close() }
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

    "verifies a signed CSR" {
        val device = FakeAndroidDevice()
        val verifier = AttestationVerifier(SupremeConfiguration(android = configurationTrusting(device.root)))
        val caCertificate = Backend.issueCertificate(caKey.publicKey)

        val csr = device.respondTo(verifier.issueChallenge("$publicEndpoint/attest")) { Signer.Ephemeral { ec { } } }
        Backend.verifyCsr(verifier, csr.asn1.toDer(), caCertificate).shouldBeInstanceOf<AttestationResponse.Success>()

        val unattested = device.respondTo(verifier.issueChallenge("$publicEndpoint/attest"), attested = false) {
            Signer.Ephemeral { ec { } }
        }
        Backend.verifyCsr(verifier, unattested.asn1.toDer(), caCertificate)
            .shouldBeInstanceOf<AttestationResponse.Failure>().explanation shouldBe "Not attested"
    }

    "keeps challenges in a database" {
        val device = FakeAndroidDevice()
        val configuration = SupremeConfiguration(android = configurationTrusting(device.root))
        val verifier = Backend.createVerifier(configuration, FakeTable())
        val caCertificate = Backend.issueCertificate(caKey.publicKey)

        val csr = device.respondTo(verifier.issueChallenge("$publicEndpoint/attest")) { Signer.Ephemeral { ec { } } }.asn1.toDer()
        Backend.verifyCsr(verifier, csr, caCertificate).shouldBeInstanceOf<AttestationResponse.Success>()
        Backend.verifyCsr(verifier, csr, caCertificate).shouldBeInstanceOf<AttestationResponse.Failure>()
    }
}
