@file:Suppress("DEPRECATION")

// Not Makoto's own package: here, a member that turns into an extension needs an import and no longer compiles.
package at.asitplus.test.makoto

import at.asitplus.attestation.AttestationException
import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.IosAttestationException
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.MakotoFromJava
import at.asitplus.attestation.WardenDebugAttestationStatement
import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.attestation.data.TEST_REVOCATION
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.testballoon.matrix.matrixSuite
import ch.veehait.devicecheck.appattest.assertion.AssertionException
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

/**
 * Everything taking or returning a Java type, and everything blocking: Kotlin callers find it without an import, and Java callers
 * ([MakotoFromJava]) as methods.
 */
val MakotoJavaTypesTest by matrixSuite {
    val challenge = "42".encodeToByteArray()
    val packageName = "com.example.makoto"
    val signer = ByteArray(32) { it.toByte() }
    val chain = FakeAttestations.createAttestation(challenge, packageName, signer)
    val signum = chain.map { it.toKmpCertificate() }
    val key = chain.first().publicKey
    val rawProof = chain.map { it.encoded }
    val typedProof = AndroidKeystoreAttestation(signum)
    val makoto = Makoto(
        AndroidAttestationConfiguration(
            AndroidAttestationConfiguration.AppData(packageName, setOf(signer)),
            hardwareTrustedRoots = setOf(TrustedRoot.Certificate(signum.last())),
            revocation = TEST_REVOCATION,
        )
    )

    "typed proofs" {
        makoto.verifyKeyAttestationBlocking(typedProof, challenge).attestedPublicKey shouldBe signum.first().publicKey
        makoto.verifyKeyAttestationBlocking(challenge, typedProof).attestedPublicKey?.encoded shouldBe key.encoded
        makoto.verifyKeyAttestation(challenge, typedProof).attestedPublicKey?.encoded shouldBe key.encoded
        MakotoFromJava.verify(makoto, typedProof, challenge).map { it.attestedPublicKey } shouldBe List(2) { signum.first().publicKey }
    }

    "legacy proofs" {
        makoto.verifyKeyAttestation(rawProof, challenge, key).attestedPublicKey shouldBe key
        makoto.verifyKeyAttestationBlocking(rawProof, challenge, key).attestedPublicKey shouldBe key
        makoto.verifyKeyAttestationBlocking(rawProof, challenge, key.encoded).isSuccess shouldBe true
        MakotoFromJava.verifyLegacyProof(makoto, rawProof, challenge, key).attestedPublicKey shouldBe key
    }

    "Android certificate chains" {
        makoto.android.verifyKeyAttestationBlocking(signum, challenge).attestedPublicKey shouldBe signum.first().publicKey
        makoto.android.verifyKeyAttestationBlocking(challenge, chain).attestedPublicKey shouldBe key
        makoto.android.verifyKeyAttestation(challenge, chain).attestedPublicKey shouldBe key
        // the parameter order of 1.2
        makoto.android.verifyKeyAttestation(chain, challenge).attestedPublicKey shouldBe key
        makoto.android.verifyKeyAttestationBlocking(chain, challenge).attestedPublicKey shouldBe key
        MakotoFromJava.verify(makoto, chain, challenge).attestedPublicKey shouldBe key
    }

    "conversion to JCA keys" {
        val jca = makoto.verifyKeyAttestation(typedProof, challenge).toJcaKeyAttestation()
        jca.attestedPublicKey?.encoded shouldBe key.encoded
        jca.toJcaKeyAttestation() shouldBe jca
        makoto.verifyKeyAttestation(typedProof, "wrong".encodeToByteArray()).toJcaKeyAttestation().attestedPublicKey shouldBe null
    }

    "results" {
        val expected = AttestationResult.Android.Verified(signum)
        AttestationResult.Android.Verified(chain) shouldBe expected
        AttestationResult.Android.Verified.fromJcaCertificateChain(chain) shouldBe expected
        MakotoFromJava.results(chain) shouldBe listOf(expected, expected)

        expected.jcaAttestationCertificateChain shouldBe chain
        expected.jcaAttestationCertificateClosestToRoot shouldBe chain.first()
        expected.jcaLeafCertificate shouldBe chain.first()
        MakotoFromJava.jcaGetters(expected) shouldBe
                listOf(chain, chain.first(), chain.first(), expected.attestationRecord.attestationVersion())
    }

    "debug statements" {
        val fromKotlin = makoto.collectDebugInfo(rawProof, challenge, key)
        fromKotlin.method shouldBe WardenDebugAttestationStatement.Method.KEY_ATTESTATION_LEGACY
        fromKotlin.clientData shouldBe key.encoded
        fromKotlin.replayKeyAttestationLegacy().isSuccess shouldBe true
        MakotoFromJava.debugInfo(makoto, rawProof, challenge, key).clientData shouldBe key.encoded
    }

    "App Attest errors" {
        val cause = AssertionException.InvalidChallenge("wrong challenge")
        AttestationException.Content.iOS(cause).cause.shouldBeInstanceOf<IosAttestationException>().reason shouldBe
                IosAttestationException.Reason.CHALLENGE
    }
}
