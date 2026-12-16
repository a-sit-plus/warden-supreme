package examples.docs.migration

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AndroidAttestationConfiguration.AppData
import at.asitplus.attestation.android.Roboto
import at.asitplus.attestation.android.androidAttestationExtension
import at.asitplus.attestation.android.getRkpData
import at.asitplus.attestation.android.sammy14
import at.asitplus.attestation.data.TEST_REVOCATION
import at.asitplus.attestation.data.certificateChain
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlin.io.encoding.Base64

/** Lives in commonTest on purpose: the documentation claims that this code is multiplatform. */
val MigrationMultiplatform by matrixSuite {

    "verifying an attestation in common code" {
        val challenge = sammy14.challenge
        val certificateChain = sammy14.certificateChain
        val receivedAt = sammy14.verificationDate
        val signerDigest = Base64.decode("NLl2LE1skNSEMZQMV73nMUJYsmQg7+Fqx/cnTw0zCtU=")
        val revocation = TEST_REVOCATION

        // --8<-- [start:migration-roboto-multiplatform]
    /* (1)! */ val roboto = Roboto(
            AndroidAttestationConfiguration(
                applications = listOf(AppData("at.asitplus.atttest", setOf(signerDigest))),
                revocation = revocation,
            )
        )
        val verified = roboto.verify(certificateChain, receivedAt, challenge).getOrThrow()

    /* (2)! */ val securityLevel = verified.androidAttestationExtension?.keyMintSecurityLevel
    /* (3)! */ val provisionedCertificates = verified.getRkpData()?.certificatesIssued
        roboto.shutdown()
        // --8<-- [end:migration-roboto-multiplatform]

        securityLevel.toString() shouldBe "TRUSTED_ENVIRONMENT"
        provisionedCertificates shouldBe 128
    }
}
