package examples.docs.legacy

import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.ChallengeValidationResult
import at.asitplus.attestation.supreme.ChallengeValidationResult.Failure
import at.asitplus.attestation.supreme.ChallengeValidationResult.Success
import at.asitplus.attestation.supreme.ChallengeValidator
import at.asitplus.attestation.supreme.PreAttestationError
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.attestation.supreme.decodeAttestationProof
import at.asitplus.attestation.supreme.nonce
import at.asitplus.attestation.supreme.tbsCsr
import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.asn1.Asn1String
import at.asitplus.signum.indispensable.asn1.Asn1Time
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.Pkcs10CertificationRequest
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
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

private const val publicEndpoint = "https://example.com"

/** Stands in for a database that all instances of a service share. */
interface ChallengeTable {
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

    suspend fun verifyCsr(verifier: AttestationVerifier, requestBody: ByteArray, caCertificate: X509Certificate): AttestationResponse {
        // --8<-- [start:legacy-signed-csr]
    /* (1)! */ val csr = Pkcs10CertificationRequest.decodeFromDer(requestBody)
        val response = verifier.verifyAttestation(
            csr,
            onPreAttestationError = {
                when (this) {
                /* (2)! */ is PreAttestationError.AttestationStatementExtraction -> "Not attested"
                    else -> null
                }
            },
    /* (3)! */ ) { received ->
            listOf(issueCertificate(received.tbsCsr.publicKey), caCertificate)
        }
        // --8<-- [end:legacy-signed-csr]
        return response
    }

    // --8<-- [start:legacy-challenge-validator]
    class DatabaseChallenges(
        private val table: ChallengeTable,
        private val clock: Clock,
        private val offset: Duration,
    ) : ChallengeValidator {

        override suspend fun store(challenge: AttestationChallenge) = table.insert(challenge)

    /* (1)! */ override suspend fun validate(csr: Pkcs10CertificationRequest): ChallengeValidationResult {
            val nonce = csr.tbsCsr.nonce.getOrElse { return Failure.NonceExtraction(it) }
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
    /* (2)! */ challengeValidator = { clock, offset -> DatabaseChallenges(table, clock, offset) },
    )
    // --8<-- [end:legacy-challenge-validator]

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

    @Test
    fun verifiesASignedCsr() = runTest {
        val device = FakeAndroidDevice()
        val verifier = AttestationVerifier(SupremeConfiguration(android = configurationTrusting(device.root)))
        val caCertificate = issueCertificate(caKey.publicKey)

        val csr = device.respondTo(verifier.issueChallenge("$publicEndpoint/attest"))
        verifyCsr(verifier, csr.encodeToDer(), caCertificate).shouldBeInstanceOf<AttestationResponse.Success>()

        val unattested = device.respondTo(verifier.issueChallenge("$publicEndpoint/attest"), attested = false)
        verifyCsr(verifier, unattested.encodeToDer(), caCertificate)
            .shouldBeInstanceOf<AttestationResponse.Failure>().explanation shouldBe "Not attested"
    }

    @Test
    fun keepsChallengesInADatabase() = runTest {
        val device = FakeAndroidDevice()
        val verifier = createVerifier(SupremeConfiguration(android = configurationTrusting(device.root)), FakeTable())
        val caCertificate = issueCertificate(caKey.publicKey)

        val csr = device.respondTo(verifier.issueChallenge("$publicEndpoint/attest")).encodeToDer()
        verifyCsr(verifier, csr, caCertificate).shouldBeInstanceOf<AttestationResponse.Success>()
        verifyCsr(verifier, csr, caCertificate).shouldBeInstanceOf<AttestationResponse.Failure>()
    }
}
