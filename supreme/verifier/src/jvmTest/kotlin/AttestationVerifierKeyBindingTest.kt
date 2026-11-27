@file:OptIn(kotlin.time.ExperimentalTime::class)

package at.asitplus.attestation.supreme

import at.asitplus.awesn1.encoding.encodeToDer
import at.asitplus.awesn1.serialization.encodeToTlv

import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.awesn1.Asn1String
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.CsrAttribute
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.random.Random
import at.asitplus.signum.indispensable.toKmpCertificate

val AttestationVerifierKeyBindingTest by matrixSuite {
    test("an Android leaf binds to the same EC point encoded differently in a signed CSR") {
        val fixture = generateAndroidFixture()
        val verifier = fixture.verifier(fixture.trustedConfig())
        val challenge = verifier.issueChallenge(attestationEndpoint)
        val attestedKey = fixture.fake.certificateChain.toSignumChain().first().publicKey
            .shouldBeInstanceOf<EcdsaPublicKey>()
        val claimedKey = EcdsaPublicKey(attestedKey.publicPoint, !attestedKey.preferCompressedRepresentation)
        val csr = createCsrWithSubject(
            subjectName = listOf(RelativeDistinguishedName(challenge.getRdnSerialNumber())),
            keyPair = fixture.fake.leafKeyPair,
            attributes = listOf(CsrAttribute(challenge.proofOID, Asn1String.UTF8(fixture.fake.attestationJson()).encodeToTlv())),
            publicKey = claimedKey,
        )
        val parsed = CertificationRequest.fromAsn1(csr.asn1.toDer())
        parsed.publicKey.asn1.toDer() shouldNotBe attestedKey.asn1.toDer()

        verifier.verifyAttestation(AttestationProof.Signed(parsed), certificateIssuer = { emptyList() })
            .shouldBeInstanceOf<AttestationResponse.Success>()
    }

    data(
        "authentication methods",
        listOf(DataAuthentication.Signature, DataAuthentication.Hash(Digest.SHA256)),
        nameFn = { _, value -> value::class.simpleName!! },
    ) test { authentication ->
        val nonce = Random(authentication.hashCode()).nextBytes(16)
        val challengeTemplate = AttestationChallenge.MlDsaAndInfoCapableV4(
            issuedAt = fixedClock.now(),
            validity = kotlin.time.Duration.ZERO,
            nonce = nonce,
            attestationEndpoint = attestationEndpoint,
            proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
        )
        val hashInput = AttestationHashInput(
            subjectName = listOf(RelativeDistinguishedName(challengeTemplate.getRdnSerialNumber())),
        )
        val attestationNonce = when (authentication) {
            DataAuthentication.Signature -> nonce
            is DataAuthentication.Hash -> authentication.algorithm.digest(hashInput.encodeToDer())
        }
        val fake = createFakeAndroidAttestation(
            challenge = attestationNonce,
            packageName = fakeAndroidPackage,
            signatureDigest = fakeAndroidSignerDigest,
        )
        val verifier = AttestationVerifier(
            configuration = fixedAndroidConfiguration(
                androidConfigForFake(
                    packageName = fakeAndroidPackage,
                    signatureDigest = fakeAndroidSignerDigest,
                    trustedRoots = setOf(TrustedRoot.Certificate(fake.rootCertificate.toKmpCertificate())),
                ),
                genericDeviceNameOID = null,
            ),
            nonceGenerator = suspend { nonce },
        )
        val challenge = verifier.issueChallenge(attestationEndpoint, dataAuth = authentication)
        val claimedPublicKey = generateEcKeyPair().public.toPublicKey()
        val proof = when (authentication) {
            DataAuthentication.Signature -> AttestationProof.Signed(
                createCsrWithSubject(
                    subjectName = listOf(RelativeDistinguishedName(challenge.getRdnSerialNumber())),
                    keyPair = fake.leafKeyPair,
                    attributes = listOf(
                        CsrAttribute(
                            challenge.proofOID,
                            Asn1String.UTF8(fake.attestationJson()).encodeToTlv(),
                        )
                    ),
                    publicKey = claimedPublicKey,
                )
            )

            is DataAuthentication.Hash -> AttestationProof.Hashed(
                hashInput.toTbsCsr(
                    claimedPublicKey,
                    CsrAttribute(
                        challenge.proofOID,
                        Asn1String.UTF8(fake.attestationJson()).encodeToTlv(),
                    ),
                ),
            )
        }
        var issuerCalled = false
        var callbackError: PreAttestationError.ClientDataValidation? = null

        val failure = verifier.verifyAttestation(
            proof,
            onPreAttestationError = {
                callbackError = shouldBeInstanceOf<PreAttestationError.ClientDataValidation>()
                "callback"
            },
            certificateIssuer = {
                issuerCalled = true
                emptyList()
            },
        ).shouldBeInstanceOf<AttestationResponse.Failure>()

        failure.kind shouldBe AttestationResponse.Failure.Type.TRUST
        failure.explanation shouldBe "callback"
        callbackError?.reason shouldBe
            PreAttestationError.ClientDataValidation.Reason.ATTESTED_PUBLIC_KEY_MISMATCH
        issuerCalled shouldBe false
    }
}
