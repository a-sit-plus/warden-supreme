package at.asitplus.attestation.android

import at.asitplus.attestation.android.exceptions.CertificateInvalidException
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.attestation.data.TEST_REVOCATION
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.math.BigInteger
import java.time.YearMonth
import kotlin.time.Clock

/** Runs [RobotoFromJava]: the parts of the 1.2 API that only Java sees. */
val JavaApiTest by matrixSuite {
    val challenge = "42".encodeToByteArray()
    val packageName = "com.example.java"
    val signer = ByteArray(32) { it.toByte() }
    val chain = FakeAttestations.createAttestation(challenge, packageName, signer)
    val root = chain.last()
    val roboto = Roboto(RobotoFromJava.configuration(packageName, signer, root, TEST_REVOCATION.single()))

    "trusted roots" {
        val signum = root.toKmpCertificate()
        RobotoFromJava.trustedRoots(root) shouldBe listOf(
            TrustedRoot.Certificate(signum),
            TrustedRoot.Certificate.AndroidSpecific(signum, true),
            TrustedRoot.PublicKey(signum.publicKey),
            TrustedRoot.PublicKey(signum.publicKey, signum.tbsCertificate.subjectName),
            TrustedRoot.PublicKey.AndroidSpecific(signum.publicKey, enforceFactoryProvisionedChainValidity = true),
            TrustedRoot.PublicKey.AndroidSpecific(signum.publicKey, signum.tbsCertificate.subjectName, true),
        )
    }

    "configuration builder" {
        val expected = setOf<TrustedRoot>(TrustedRoot.PublicKey(root.toKmpCertificate().publicKey))
        roboto.attestationConfiguration.hardwareTrustedRoots shouldBe expected
        roboto.attestationConfiguration.softwareTrustedRoots shouldBe expected
    }

    "patch level" {
        RobotoFromJava.patchLevelRoundTrip(YearMonth.of(2026, 3)) shouldBe YearMonth.of(2026, 3)
    }

    "blocking verification returns the JCA chain" {
        RobotoFromJava.verify(roboto, chain, challenge).forEach { it.getOrThrow() shouldBe chain }
    }

    "debug statements replay" {
        RobotoFromJava.debugInfo(roboto, chain, challenge).forEach {
            it.attestationStatement shouldBe chain.map { certificate -> certificate.toKmpCertificate() }
            it.replay().isSuccess shouldBe true
        }
    }

    "revocation list" {
        val entry = AndroidRevocationList.Entry(AndroidRevocationList.RevocationStatus.REVOKED)
        val list = AndroidRevocationList(mapOf("abc" to entry))
        RobotoFromJava.isListed(list, BigInteger("ABC", 16)) shouldBe true
        RobotoFromJava.isListed(list, BigInteger.ONE) shouldBe false
        RobotoFromJava.revoked(chain, chain.first(), entry).revokedCertificate shouldBe chain.first().toKmpCertificate()
    }

    "exceptions" {
        RobotoFromJava.exceptions(chain, root).forEach {
            it.certificateChain shouldBe chain.map { certificate -> certificate.toKmpCertificate() }
            it.invalidCertificate shouldBe root.toKmpCertificate()
            it.reason shouldBe CertificateInvalidException.Reason.TRUST
        }
    }

    "revocation list loaders" {
        val loader = TEST_REVOCATION.single().createLoader()
        RobotoFromJava.load(loader) shouldBe loader.load(Clock.System.now())
    }

    "YAML" {
        RobotoFromJava.yamlRoundTrip(roboto.attestationConfiguration) shouldBe roboto.attestationConfiguration
    }

    "JCA getters" {
        val signum = root.toKmpCertificate()
        val entry = AndroidRevocationList.Entry(AndroidRevocationList.RevocationStatus.REVOKED)
        RobotoFromJava.jcaGetters(
            TrustedRoot.Certificate(signum),
            TrustedRoot.PublicKey(signum.publicKey, signum.tbsCertificate.subjectName),
            RobotoFromJava.exceptions(chain, root).first(),
            RobotoFromJava.revoked(chain, root, entry),
        ) shouldBe listOf(
            root, root.publicKey.encoded, root, root.publicKey.encoded, root.subjectX500Principal, chain, root, chain, root,
        )
    }
}
