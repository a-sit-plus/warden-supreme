package examples.docs.migration

import at.asitplus.attestation.supreme.AttestationProof
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.ChallengeVersion
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.attestation.supreme.WardenDefaults
import at.asitplus.attestation.supreme.tbsCsr
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

val MigrationPostQuantum by matrixSuite {

    "requesting ML-DSA keys" {
        val device = FakeAndroidDevice()
        val android = configurationTrusting(device.root)

        // --8<-- [start:migration-mldsa]
        val verifier = AttestationVerifier(
            SupremeConfiguration(
                android = android,
            /* (1)! */ defaultKeyConstraints = WardenDefaults.KeyConstraints.mlDsa65Signer,
            /* (2)! */ challengeVersion = ChallengeVersion.V4,
            )
        )
        // --8<-- [end:migration-mldsa]

        val challenge = verifier.issueChallenge("https://example.com/attest")
        challenge.version shouldBe 4
        val csr = device.respondTo(challenge) {
            Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } }
        }

        var attestedKey: PublicKey? = null
        verifier.verifyAttestation(
            AttestationProof.Signed(csr),
            onAttestationSuccess = { attestedKey = it },
        ) { emptyList() }.shouldBeInstanceOf<AttestationResponse.Success>()

        attestedKey.shouldBeInstanceOf<MlDsaPublicKey>() shouldBe csr.tbsCsr.publicKey
    }

    "ML-DSA needs version 4 challenges" {
        shouldThrow<IllegalArgumentException> {
            SupremeConfiguration(
                android = configurationTrusting(FakeAndroidDevice().root),
                defaultKeyConstraints = WardenDefaults.KeyConstraints.mlDsa65Signer,
            )
        }
    }
}
