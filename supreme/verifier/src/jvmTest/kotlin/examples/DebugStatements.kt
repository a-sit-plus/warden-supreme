package examples.docs

import at.asitplus.attestation.WardenDebugAttestationStatement
import at.asitplus.attestation.android.androidAttestationExtension
import at.asitplus.attestation.android.prettyPrint
import at.asitplus.attestation.supreme.AttestationProof
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.testballoon.matrix.matrixSuite
import examples.docs.migration.FakeAndroidDevice
import examples.docs.migration.configurationTrusting
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import java.io.File

val DebugStatements by matrixSuite {

    "record a failed attestation and replay it" {
        val recorded = mutableListOf<String>()
        val logger = object {
            fun error(message: String) {
                recorded += message
            }
        }

        // the verifier trusts another device's root, so the attestation fails
        val verifier = AttestationVerifier(SupremeConfiguration(android = configurationTrusting(FakeAndroidDevice().root)))
        val challenge = verifier.issueChallenge("https://example.com/attest")
        val proof = AttestationProof.Signed(FakeAndroidDevice().respondTo(challenge) { Signer.Ephemeral { ec { } } })

        // --8<-- [start:debug-record]
        val response = verifier.verifyAttestation(
            proof,
            onAttestationError = { debugInfo ->
                logger.error(debugInfo.serializeCompact())
                null
            },
        ) { TODO("issue a certificate") }
        // --8<-- [end:debug-record]

        response.shouldBeInstanceOf<AttestationResponse.Failure>()
        val recordedLine = recorded.shouldHaveSize(1).single()

        // --8<-- [start:debug-replay]
        val statement = WardenDebugAttestationStatement.deserializeCompact(recordedLine)
        println(statement.serialize()) // optional human-readable JSON
        val replayedResult = statement.replay()
        // --8<-- [end:debug-replay]

        replayedResult.toString() shouldContain "Error"
    }

    "pretty-print an attestation record for the manual" {
        val record = FakeAndroidDevice().attest("challenge from your back-end".encodeToByteArray())
            .certificateChain.androidAttestationExtension.shouldNotBeNull().prettyPrint()

        record shouldContain "at.asitplus.attestation_client"
        File("../../docs/docs/examples").apply { mkdirs() }.resolve("attestation-record.txt").writeText(record)
    }
}
