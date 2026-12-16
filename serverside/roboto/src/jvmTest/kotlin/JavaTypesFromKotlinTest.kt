@file:Suppress("DEPRECATION")

// Not Roboto's own package: here, a member that turns into an extension needs an import and no longer compiles.
package at.asitplus.test.android

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AndroidDebugAttestationStatement
import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.attestation.android.PatchLevel
import at.asitplus.attestation.android.Roboto
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.android.exceptions.CertificateInvalidException
import at.asitplus.attestation.android.exceptions.RevocationException
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.attestation.data.TEST_REVOCATION
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.math.BigInteger
import java.time.YearMonth
import kotlin.time.Clock

/** Kotlin code as written for Warden Supreme 1.2: everything taking or returning a Java type is there without an import. */
val JavaTypesFromKotlinTest by matrixSuite {
    val challenge = "42".encodeToByteArray()
    val packageName = "com.example.kotlin"
    val signer = ByteArray(32) { it.toByte() }
    val chain = FakeAttestations.createAttestation(challenge, packageName, signer)
    val root = chain.last()
    val signum = root.toKmpCertificate()
    val configuration = AndroidAttestationConfiguration.Builder(AndroidAttestationConfiguration.AppData(packageName, setOf(signer)))
        .hardwareAttestationTrustAnchors(setOf(root.publicKey))
        .addHardwareAttestationTrustAnchor(root.publicKey)
        .softwareAttestationTrustAnchors(setOf(root.publicKey))
        .addSoftwareAttestationTrustAnchor(root.publicKey)
        .revocation(TEST_REVOCATION)
        .build()
    val roboto = Roboto(configuration)

    "configuration builders" {
        val expected = setOf<TrustedRoot>(TrustedRoot.PublicKey(signum.publicKey))
        configuration.hardwareTrustedRoots shouldBe expected
        configuration.softwareTrustedRoots shouldBe expected
        AndroidAttestationConfiguration.AppData.Builder(packageName, setOf(signer))
            .trustedRootOverrides(setOf(root.publicKey)).build() shouldBe
                AndroidAttestationConfiguration.AppData.Builder(packageName, setOf(signer)).trustedRootOverrides(expected).build()
    }

    "YAML" {
        AndroidAttestationConfiguration.fromYamlString(configuration.toYamlString()) shouldBe configuration
    }

    "patch level" {
        PatchLevel(YearMonth.of(2026, 3)) shouldBe PatchLevel(2026, 3)
        PatchLevel(YearMonth.of(2026, 3), maxFuturePatchLevelMonths = null).asYearMonth shouldBe YearMonth.of(2026, 3)
    }

    "verification and debug statements" {
        roboto.verify(chain, expectedChallenge = challenge).getOrThrow() shouldBe chain
        roboto.collectDebugInfo(chain, challenge).replay().isSuccess shouldBe true
        AndroidDebugAttestationStatement(roboto, configuration, Clock.System.now(), challenge, chain).replay().isSuccess shouldBe true
    }

    "trusted roots" {
        TrustedRoot(root) shouldBe TrustedRoot.Certificate(signum)
        TrustedRoot.Certificate(root).jcaCertificate shouldBe root
        TrustedRoot.Certificate(root, true) shouldBe TrustedRoot.Certificate.AndroidSpecific(signum, true)
        TrustedRoot.Certificate.AndroidSpecific(root, true).jcaPublicKey.encoded shouldBe root.publicKey.encoded
        TrustedRoot(root.publicKey) shouldBe TrustedRoot.PublicKey(signum.publicKey)
        TrustedRoot.PublicKey(root.publicKey, root.subjectX500Principal).jcaCaName shouldBe root.subjectX500Principal
        TrustedRoot.PublicKey.AndroidSpecific(root.publicKey, enforceFactoryProvisionedChainValidity = true)
            .jcaTrustAnchor.caPublicKey.encoded shouldBe root.publicKey.encoded
    }

    "revocation list" {
        val loader = TEST_REVOCATION.single().createLoader()
        loader.loadBlocking(Clock.System.now()) shouldBe loader.load(Clock.System.now())
        val entry = AndroidRevocationList.Entry(AndroidRevocationList.RevocationStatus.REVOKED)
        val list = AndroidRevocationList(mapOf("abc" to entry))
        list.find(BigInteger("ABC", 16)) shouldBe entry
        list.isRevokedOrSuspended(BigInteger.ONE) shouldBe false
        list.isExpired(java.time.Instant.now()) shouldBe false
        entry.isExpired(java.time.Instant.now()) shouldBe false
    }

    "exceptions" {
        val reason = CertificateInvalidException.Reason.TRUST
        listOf(
            CertificateInvalidException("m", certificateChain = chain, invalidCertificate = root, reason = reason),
            CertificateInvalidException.NoMatchingRoot("m", certificateChain = chain, invalidCertificate = root),
            CertificateInvalidException.InvalidRoot("m", certificateChain = chain, invalidCertificate = root, reason = reason),
            CertificateInvalidException.OtherMatchingRoot(
                "m", certificateChain = chain, invalidCertificate = root,
                rootCertStage = CertificateInvalidException.OtherMatchingRoot.Stage.SOFTWARE,
            ),
        ).forEach {
            it.jcaCertificateChain shouldBe chain
            it.jcaInvalidCertificate shouldBe root
        }
        val entry = AndroidRevocationList.Entry(AndroidRevocationList.RevocationStatus.REVOKED)
        RevocationException.Revoked("m", certificateChain = chain, revokedCertificate = root, entry = entry)
            .jcaRevokedCertificate shouldBe root
    }
}
