package examples.docs.migration

import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.testballoon.matrix.matrixSuite
import examples.javaapi.MigrationJava
import io.kotest.matchers.shouldBe
import java.security.PublicKey
import kotlin.random.Random

// Counterpart of docs/migration-legacy/src/jvmTest/kotlin/examples/LegacyJavaTest.kt. Keep both in step.

val MigrationJavaTest by matrixSuite {

    val device = FakeAndroidDevice()
    val rootCertificate = (device.root as TrustedRoot.Certificate).jcaCertificate
    val challenge = Random.nextBytes(16)

    "Makoto" {
        val chain = device.attest(challenge).certificateChain
        MigrationJava.makoto(configurationTrusting(device.root), AndroidKeystoreAttestation(chain), challenge)
            .attestedPublicKey shouldBe chain.first().toJcaCertificateBlocking().publicKey
    }

    "conversions" {
        MigrationJava.conversions(rootCertificate.publicKey, rootCertificate).let { (key, certificate) ->
            // Signum converts EC keys to BouncyCastle's JCEECPublicKey, which only equals its own kind. Compare encodings.
            (key as PublicKey).encoded shouldBe rootCertificate.publicKey.encoded
            certificate shouldBe rootCertificate
        }
    }
}
