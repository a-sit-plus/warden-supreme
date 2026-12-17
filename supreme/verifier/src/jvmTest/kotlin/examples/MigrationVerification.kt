package examples.docs.migration

import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AndroidAttestationConfiguration.AppData
import at.asitplus.attestation.android.AndroidAttestationConfiguration.TrustedRootOverrides
import at.asitplus.attestation.android.Roboto
import at.asitplus.attestation.android.androidAttestationExtension
import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.DataAuthentication
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.attestation.supreme.WardenDefaults
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.jsonEncoded
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

// Counterpart of docs/migration-legacy/src/jvmTest/kotlin/examples/LegacyVerification.kt. Keep both in step.

val MigrationVerification by matrixSuite {

    val device = FakeAndroidDevice()
    val challenge = Random.nextBytes(16)

    "Makoto" {
        val makoto = Makoto(androidAttestationConfiguration = configurationTrusting(device.root))
        val issued = device.attest(challenge)
        val attestationJson = AndroidKeystoreAttestation(issued.certificateChain).jsonEncoded

        // --8<-- [start:migration-makoto]
        val attestation = Attestation.fromJSON(attestationJson)
        val result = makoto.verifyKeyAttestation(attestation, challenge)

    /* (1)! */ val signumKey: PublicKey? = result.attestedPublicKey
    /* (2)! */ val jcaKey: java.security.PublicKey? = result.toJcaKeyAttestation().attestedPublicKey

        val details = result.details as AttestationResult.Android.Verified
    /* (3)! */ val chain: CertificateChain = details.attestationCertificateChain
        // --8<-- [end:migration-makoto]

        signumKey shouldBe issued.leafSigner.publicKey
        jcaKey shouldBe details.jcaAttestationCertificateChain.first().publicKey
        chain shouldBe issued.certificateChain
    }

    "Roboto" {
        val roboto = Roboto(configurationTrusting(device.root))
        val certificateChain = device.attest(challenge).certificateChain

        // --8<-- [start:migration-roboto]
    /* (1)! */ val verified: CertificateChain = roboto.verify(
            certificates = certificateChain,
            expectedChallenge = challenge,
        ).getOrThrow()

    /* (2)! */ val statement = verified.androidAttestationExtension
        // --8<-- [end:migration-roboto]

        statement?.attestationChallenge shouldBe challenge
    }

    "parsed attestation" {
        val certificateChain = device.attest(challenge).certificateChain

        // --8<-- [start:migration-attestation-record]
    /* (1)! */ val statement = certificateChain.androidAttestationExtension
    /* (2)! */ val attestedChallenge = statement?.attestationChallenge
        val securityLevel = statement?.attestationSecurityLevel
        // --8<-- [end:migration-attestation-record]

        attestedChallenge shouldBe challenge
        securityLevel?.name shouldBe "TRUSTED_ENVIRONMENT"
    }

    "iOS assertion" {
        val iosDevice = FakeIosDevice()
        val makoto = Makoto(iosAttestationConfiguration = IosAttestationConfiguration(iosDevice.app))
        val validatedAttestation = iosDevice.validatedAttestation
        val expectedChallenge = challenge
        val previousCounter = 5L

        suspend fun verify(counter: Int) = iosDevice.assert(expectedChallenge, counter).let { assertionFromDevice ->
            // --8<-- [start:migration-ios-assertion]
            val assertion = makoto.ios.validateAssertionOverChallenge(
                validatedAttestation = validatedAttestation,
                assertion = assertionFromDevice,
                expectedChallenge = expectedChallenge,
            /* (1)! */ lastSeenCounter = previousCounter,
            /* (2)! */ maxCounterAdvance = 1,
            )
            // --8<-- [end:migration-ios-assertion]
            assertion
        }

        verify(counter = 5).isSuccess shouldBe false
        verify(counter = 6).isSuccess shouldBe true
        verify(counter = 7).isSuccess shouldBe false
    }

    "trusted roots for a test app" {
        val testDevice = device
        val testRoot = device.root

        // --8<-- [start:migration-trusted-roots]
        val configuration = AndroidAttestationConfiguration(
            applications = listOf(
                AppData(
                    packageName = "at.asitplus.attestation_client",
                    signerFingerprints = setOf(appSignerDigest),
                /* (1)! */ trustedRootOverrides = TrustedRootOverrides(hardware = setOf(testRoot)),
                )
            ),
        /* (2)! */ supremeParser = true,
            revocation = emptyList(),
        )
        // --8<-- [end:migration-trusted-roots]

        val chain = testDevice.attest(challenge).certificateChain
        Roboto(configuration).verify(chain, expectedChallenge = challenge).isSuccess shouldBe true
    }

    "the Supreme parser is the default" {
        configurationTrusting(device.root).supremeParser shouldBe true
    }

    "challenge factories" {
        val nonce = challenge

        @Suppress("DEPRECATION") // shown on purpose: 1.x clients are still out there
        // --8<-- [start:migration-challenge]
    /* (1)! */ val challenge = AttestationChallenge.HashCapableV3(
            issuedAt = Clock.System.now(),
            validity = 5.minutes,
            nonce = nonce,
            attestationEndpoint = "https://example.com/attest",
            proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
        /* (2)! */ dataAuth = DataAuthentication.Hash(Digest.SHA256),
        )
        // --8<-- [end:migration-challenge]

        challenge.version shouldBe 3
    }

    "signature-only challenges are version 3 by default, unlike in 1.2" {
        AttestationVerifier(SupremeConfiguration(android = configurationTrusting(device.root)))
            .issueChallenge("https://example.com/attest").version shouldBe 3
    }

    "YAML functions need no import" {
        val configuration = SupremeConfiguration(android = configurationTrusting(device.root))
        SupremeConfiguration.fromYamlString(configuration.toYamlString()) shouldBe configuration
    }
}
