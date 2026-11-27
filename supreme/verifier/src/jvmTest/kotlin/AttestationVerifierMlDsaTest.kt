@file:OptIn(kotlin.time.ExperimentalTime::class)

package at.asitplus.attestation.supreme

import at.asitplus.attestation.Makoto
import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.encoding.encodeToDer
import at.asitplus.awesn1.serialization.encodeToTlv
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.StrictJson
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.jsonEncoded
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.CsrAttribute
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date
import kotlin.random.Random
import kotlin.time.Clock

private data class MlDsaFixture(
    val key: Signer,
    val chain: List<X509Certificate>,
    val verifier: AttestationVerifier,
    val challenge: AttestationChallenge,
    val hashInput: AttestationHashInput?,
) {
    val attestationJson get() = AndroidKeystoreAttestation(chain.toSignumChain()).jsonEncoded
    val proofAttribute get() = CsrAttribute(challenge.proofOID, Asn1String.UTF8(attestationJson).encodeToTlv())
}

/**
 * A fake Android chain whose leaf is an ML-DSA key, as Android 17's Keystore produces it
 * (ML-DSA leaf, EC attestation certificates above it).
 */
private suspend fun mlDsaFixture(
    set: MlDsaParameterSet,
    dataAuth: DataAuthentication,
    key: Signer? = null,
): MlDsaFixture {
    val key = key ?: mlDsaSigner(set)
    val nonce = Random.nextBytes(16)
    // The challenge's RDN depends on the nonce only, so it can be predicted for the hash input.
    val template = AttestationChallenge.MlDsaAndInfoCapableV4(
        issuedAt = fixedClock.now(),
        validity = kotlin.time.Duration.ZERO,
        nonce = nonce,
        attestationEndpoint = attestationEndpoint,
        proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
        genericDeviceNameOID = null,
    )
    val hashInput = (dataAuth as? DataAuthentication.Hash)?.let {
        AttestationHashInput(subjectName = listOf(RelativeDistinguishedName(template.getRdnSerialNumber())))
    }
    val attestedNonce = when (dataAuth) {
        DataAuthentication.Signature -> nonce
        is DataAuthentication.Hash -> dataAuth.algorithm.digest(hashInput!!.encodeToDer())
    }
    val chain = FakeAttestations.createAttestationForKey(
        subjectKey = key.publicKey,
        challenge = attestedNonce,
        packageName = fakeAndroidPackage,
        signatureDigest = fakeAndroidSignerDigest,
        creationTime = Date(fixedClock.now().toEpochMilliseconds()),
    )
    val verifier = AttestationVerifier(
        SupremeConfiguration(
            androidConfigForFake(
                packageName = fakeAndroidPackage,
                signatureDigest = fakeAndroidSignerDigest,
                trustedRoots = setOf(TrustedRoot.Certificate(chain.last().toKmpCertificate())),
            ),
            clock = SupremeConfiguration.Clock.from(fixedClock),
            verificationTimeOffset = kotlin.time.Duration.ZERO,
            genericDeviceNameOID = null,
            defaultKeyConstraints = KeyConstraints(KeyConstraints.AlgorithmParameters.MLDSA(set)),
            challengeVersion = ChallengeVersion.V4,
        ),
        nonceGenerator = { nonce },
    )
    val challenge = verifier.issueChallenge(attestationEndpoint, dataAuth = dataAuth)
    return MlDsaFixture(key, chain, verifier, challenge, hashInput)
}

private fun MlDsaFixture.tbsCsr(publicKey: PublicKey = key.publicKey) = TbsCertificationRequest(
    subjectName = Name(listOf(RelativeDistinguishedName(challenge.getRdnSerialNumber()))),
    publicKey = publicKey,
    attributes = listOf(proofAttribute),
)

private suspend fun MlDsaFixture.signedProof(signingKey: Signer = key): CertificationRequest =
    signingKey.sign(tbsCsr(signingKey.publicKey))

private suspend fun mlDsaSigner(set: MlDsaParameterSet): Signer = Signer.Ephemeral { mlDsa { parameterSet = set } }

private fun MlDsaFixture.proof(): AttestationProof = when (challenge.dataAuth) {
    DataAuthentication.Signature -> error("use signedProof()")
    is DataAuthentication.Hash -> AttestationProof.Hashed(hashInput!!.toTbsCsr(key.publicKey, proofAttribute))
}

private suspend fun AttestationVerifier.verifyCapturing(proof: AttestationProof): Pair<AttestationResponse, Any?> {
    var captured: Any? = null
    val response = verifyAttestation(
        proof,
        onPreAttestationError = { captured = this; null },
        onAttestationSuccess = { captured = it },
        certificateIssuer = { emptyList() },
    )
    return response to captured
}

private val mlDsaSets = listOf(MlDsaParameterSet.ML_DSA_65, MlDsaParameterSet.ML_DSA_87)

val AttestationVerifierMlDsaTest by matrixSuite {

    data("challenge requests ML-DSA", mlDsaSets, nameFn = { _, it -> it.jcaName }) test { set ->
        val fixture = mlDsaFixture(set, DataAuthentication.Signature)
        fixture.challenge.keyConstraints?.algorithmParameters.shouldBeInstanceOf<KeyConstraints.AlgorithmParameters.MLDSA>()
            .parameterSet shouldBe set
        // survives the wire
        val json = Json.encodeToString(AttestationChallenge.serializer(), fixture.challenge)
        Json.decodeFromString(AttestationChallenge.serializer(), json).keyConstraints shouldBe fixture.challenge.keyConstraints
    }

    data("signed ML-DSA CSR verifies", mlDsaSets, nameFn = { _, it -> it.jcaName }) test { set ->
        val fixture = mlDsaFixture(set, DataAuthentication.Signature)
        val csr = fixture.signedProof()
        csr.signatureAlgorithm shouldBe MlDsaSignatureAlgorithm[set]
        // the CSR survives DER encoding and parsing (as when POSTed)
        val reparsed = CertificationRequest.fromAsn1(csr.asn1.toDer())
        reparsed.signature.shouldBeInstanceOf<MlDsaSignature>()

        val (response, captured) = fixture.verifier.verifyCapturing(AttestationProof.Signed(reparsed))
        response.shouldBeInstanceOf<AttestationResponse.Success>()
        captured shouldBe fixture.key.publicKey
    }

    data("hashed ML-DSA TBS CSR verifies", mlDsaSets, nameFn = { _, it -> it.jcaName }) test { set ->
        val fixture = mlDsaFixture(set, DataAuthentication.Hash(Digest.SHA256))
        val (response, captured) = fixture.verifier.verifyCapturing(fixture.proof())
        response.shouldBeInstanceOf<AttestationResponse.Success>()
        captured shouldBe fixture.key.publicKey
    }

    test("tampered ML-DSA CSR signature is rejected") {
        val fixture = mlDsaFixture(MlDsaParameterSet.ML_DSA_65, DataAuthentication.Signature)
        val csr = fixture.signedProof()
        val bytes = (csr.signature as MlDsaSignature).rawBytes.also { it[42] = (it[42].toInt() xor 0x01).toByte() }
        val tampered = CertificationRequest(csr.tbsCsr, csr.signatureAlgorithm, MlDsaSignature(bytes))
        val (response, _) = fixture.verifier.verifyCapturing(AttestationProof.Signed(tampered))
        response.shouldBeInstanceOf<AttestationResponse.Failure>().kind shouldBe AttestationResponse.Failure.Type.TRUST
    }

    data(
        "CSR for a different ML-DSA key than the attested one is rejected",
        listOf<DataAuthentication>(DataAuthentication.Signature, DataAuthentication.Hash(Digest.SHA256)),
        nameFn = { _, it -> it.toString() },
    ) test { auth ->
        val fixture = mlDsaFixture(MlDsaParameterSet.ML_DSA_65, auth)
        val other = mlDsaSigner(MlDsaParameterSet.ML_DSA_65)
        val proof = when (auth) {
            DataAuthentication.Signature -> AttestationProof.Signed(fixture.signedProof(signingKey = other))
            is DataAuthentication.Hash -> AttestationProof.Hashed(fixture.hashInput!!.toTbsCsr(other.publicKey, fixture.proofAttribute))
        }
        val (response, captured) = fixture.verifier.verifyCapturing(proof)
        response.shouldBeInstanceOf<AttestationResponse.Failure>().kind shouldBe AttestationResponse.Failure.Type.TRUST
        captured.shouldBeInstanceOf<PreAttestationError.ClientDataValidation>().reason shouldBe
                PreAttestationError.ClientDataValidation.Reason.ATTESTED_PUBLIC_KEY_MISMATCH
    }

    // Isolate JCA's process-wide provider list so other tests cannot affect either scenario.
    data(
        "Android ML-DSA leaf binds to the same key with either provider setup",
        listOf("withoutProviders", "withBouncyCastle"),
        nameFn = { _, it -> it },
    ) test { scenario ->
        isolatedScenario(LeafKeyBindingScenarios::class.java, scenario)
    }

    data("iOS ClientData carries ML-DSA keys (v2 wire)", mlDsaSets, nameFn = { _, it -> it.jcaName }) test { set ->
        val key = mlDsaSigner(set).publicKey
        val challenge = Random.nextBytes(16)
        val clientData = IosHomebrewAttestation.ClientData(key, challenge)
        val json = clientData.prepareDigestInput()
        json.decodeToString() shouldContain "\"version\":2"
        // what Makoto does with it
        val parsed = IosHomebrewAttestation(attestation = byteArrayOf(), clientDataJSON = json).parsedClientData
        parsed shouldBe clientData
        parsed shouldBe IosHomebrewAttestation.ClientData(parsed.publicKey, challenge)
        parsed shouldNotBe IosHomebrewAttestation.ClientData(mlDsaSigner(set).publicKey, challenge)
        parsed.publicKey.toJcaPublicKey().encoded.contentEquals(key.asn1.toDer()) shouldBe true
        StrictJson.decodeFromString<IosHomebrewAttestation.ClientData>(json.decodeToString()).publicKey shouldBe key
    }
}

/** Run through [isolatedScenario], each in a fresh JVM. */
internal object LeafKeyBindingScenarios {

    @JvmStatic
    fun withoutProviders() {
        verifyLeafKey()
        Security.getProvider("BC") shouldBe null
    }

    @JvmStatic
    fun withBouncyCastle() {
        Security.addProvider(org.bouncycastle.jce.provider.BouncyCastleProvider())
        verifyLeafKey()
    }

    private fun verifyLeafKey() = runBlocking {
        at.asitplus.signum.Signum.installSupremeMlDsa()
        val key = mlDsaSigner(MlDsaParameterSet.ML_DSA_65)
        val challenge = Random.nextBytes(16)
        val packageName = "com.example.fake.android"
        val signatureDigest = ByteArray(32) { it.toByte() }
        val chain = FakeAttestations.createAttestationForKey(
            subjectKey = key.publicKey,
            challenge = challenge,
            packageName = packageName,
            signatureDigest = signatureDigest,
        )
        val config = AndroidAttestationConfiguration.Builder(
            AndroidAttestationConfiguration.AppData.Builder(packageName, signatureDigest).build(),
        ).supremeParser(true).hardwareTrustedRoots(setOf(TrustedRoot.Certificate(chain.last().toKmpCertificate()))).build()
        val now = Clock.System.now()
        val makoto = Makoto(config, clock = object : Clock { override fun now() = now })
        val attestation = AndroidKeystoreAttestation(chain.map { Certificate.fromAsn1(it.encoded) })

        val result = makoto.verifyKeyAttestation(attestation, challenge)
        result.attestedPublicKey shouldBe key.publicKey
        Security.getProvider("KeyAttestation") shouldBe null
    }
}
