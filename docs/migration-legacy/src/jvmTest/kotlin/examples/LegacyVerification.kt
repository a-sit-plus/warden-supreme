package examples.docs.legacy

import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AndroidAttestationConfiguration.AppData
import at.asitplus.attestation.android.Roboto
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.android.androidAttestationExtension
import at.asitplus.attestation.android.closestToRootOrNull
import at.asitplus.attestation.android.parsedAttestationRecord
import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.DataAuthentication
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.attestation.supreme.WardenDefaults
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.Digest
import at.asitplus.signum.indispensable.jsonEncoded
import at.asitplus.signum.indispensable.toCryptoPublicKey
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlinx.coroutines.test.runTest
import java.security.cert.X509Certificate
import kotlin.random.Random
import kotlin.test.Test
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

class LegacyVerification {

    private val device = FakeAndroidDevice()
    private val challenge = Random.nextBytes(16)

    @Test
    fun makoto() = runTest {
        val makoto = Makoto(androidAttestationConfiguration = configurationTrusting(device.root))
        val issued = device.attest(challenge)
        val attestationJson = AndroidKeystoreAttestation(issued.certificateChain).jsonEncoded

        // --8<-- [start:legacy-makoto]
        val attestation = Attestation.fromJSON(attestationJson)
        val result = makoto.verifyKeyAttestation(attestation, challenge)

    /* (1)! */ val jcaKey: java.security.PublicKey? = result.attestedPublicKey
    /* (2)! */ val signumKey: CryptoPublicKey? = jcaKey?.toCryptoPublicKey()?.getOrThrow()

        val details = result.details as AttestationResult.Android.Verified
    /* (3)! */ val chain: List<X509Certificate> = details.attestationCertificateChain
        // --8<-- [end:legacy-makoto]

        signumKey shouldBe issued.leafSigner.publicKey
        jcaKey shouldBe chain.first().publicKey
    }

    @Test
    fun roboto() = runTest {
        val roboto = Roboto(configurationTrusting(device.root))
        val certificateChain = device.attest(challenge).jcaCertificateChain

        // --8<-- [start:legacy-roboto]
    /* (1)! */ val verified: List<X509Certificate> = roboto.verify(
            certificates = certificateChain,
            expectedChallenge = challenge,
        ).getOrThrow()

    /* (2)! */ val statement = verified.closestToRootOrNull { it.androidAttestationExtension != null }
            ?.androidAttestationExtension
        // --8<-- [end:legacy-roboto]

        statement?.attestationChallenge shouldBe challenge
    }

    @Test
    fun googleRecord() {
        val certificateChain = device.attest(challenge).jcaCertificateChain

        // --8<-- [start:legacy-attestation-record]
    /* (1)! */ val record = certificateChain.parsedAttestationRecord
    /* (2)! */ val attestedChallenge = record?.attestationChallenge()?.toByteArray()
        val securityLevel = record?.attestationSecurityLevel()
        // --8<-- [end:legacy-attestation-record]

        attestedChallenge shouldBe challenge
        securityLevel?.name shouldBe "TRUSTED_ENVIRONMENT"
    }

    @Test
    fun assertion() = runTest {
        val device = FakeIosDevice()
        val makoto = Makoto(iosAttestationConfiguration = IosAttestationConfiguration(device.app))
        val validatedAttestation = device.validatedAttestation
        val expectedChallenge = challenge
        val previousCounter = 5L

        suspend fun verify(counter: Int) = device.assert(expectedChallenge, counter).let { assertionFromDevice ->
            // --8<-- [start:legacy-ios-assertion]
            val assertion = makoto.ios.verifyAssertion(
                validatedAttestation = validatedAttestation,
                assertion = assertionFromDevice,
                expectedChallenge = expectedChallenge,
            /* (1)! */ validCounters = previousCounter..previousCounter + 2,
            )
            // --8<-- [end:legacy-ios-assertion]
            assertion
        }

        verify(counter = 5).isSuccess shouldBe false
        verify(counter = 6).isSuccess shouldBe true
        verify(counter = 7).isSuccess shouldBe false
    }

    @Test
    fun testRoot() = runTest {
        val testDevice = device
        val testRoot = device.root

        // --8<-- [start:legacy-trusted-roots]
        val configuration = AndroidAttestationConfiguration(
            applications = listOf(
                AppData(
                    packageName = "at.asitplus.attestation_client",
                    signerFingerprints = setOf(appSignerDigest),
                /* (1)! */ trustedRootOverrides = setOf(testRoot),
                )
            ),
        /* (2)! */ supremeParser = true,
            revocation = emptyList(),
        )
        // --8<-- [end:legacy-trusted-roots]

        val chain = testDevice.attest(challenge).jcaCertificateChain
        Roboto(configuration).verify(chain, expectedChallenge = challenge).isSuccess shouldBe true
    }

    @Test
    fun googleParserIsTheDefault() {
        configurationTrusting(device.root).supremeParser shouldBe false
    }

    @Test
    fun challenge() {
        val nonce = challenge

        // --8<-- [start:legacy-challenge]
    /* (1)! */ val challenge = AttestationChallenge(
            issuedAt = Clock.System.now(),
            validity = 5.minutes,
            nonce = nonce,
            attestationEndpoint = "https://example.com/attest",
            proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
        /* (2)! */ dataAuth = DataAuthentication.Hash(Digest.SHA256),
        )
        // --8<-- [end:legacy-challenge]

        challenge.version shouldBe 3
    }

    /** 2.0 always issues version 3 by default; see `MigrationChallengeVersions`. */
    @Test
    fun signatureOnlyChallengesAreVersion2() = runTest {
        AttestationVerifier(SupremeConfiguration(android = configurationTrusting(device.root)))
            .issueChallenge("https://example.com/attest").version shouldBe 2
    }

    @Test
    fun yaml() {
        val exported = SupremeConfiguration(android = configurationTrusting(device.root)).toYamlString()
        SupremeConfiguration.fromYamlString(exported).android shouldNotBe null
    }
}
