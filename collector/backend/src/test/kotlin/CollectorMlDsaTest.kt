package at.asitplus.warden

import at.asitplus.attestation.fromYamlString
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationHashInput
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.ChallengeVersion
import at.asitplus.attestation.supreme.DataAuthentication
import at.asitplus.attestation.supreme.KeyConstraints
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.encoding.encodeToDer
import at.asitplus.awesn1.serialization.encodeToTlv
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.jsonEncoded
import at.asitplus.signum.indispensable.pki.CsrAttribute
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.indispensable.pki.Certificate as SignumX509Certificate
import at.asitplus.testballoon.matrix.*
import at.asitplus.warden.collector.shared.CollectorKeyType
import at.asitplus.warden.collector.shared.CollectorPaths
import at.asitplus.warden.collector.shared.CollectorPlatform
import at.asitplus.warden.collector.shared.CollectorProfile
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.call.body
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.config.MapApplicationConfig
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import java.io.File
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import kotlin.io.path.createTempDirectory
import kotlin.random.Random

private val bundledConfiguration: SupremeConfiguration by lazy {
    SupremeConfiguration.fromYamlString(
        requireNotNull(CollectorMlDsaFixture::class.java.classLoader.getResourceAsStream("supreme.yaml")).readBytes()
            .decodeToString()
    )
}

private val collectorPackage get() = bundledConfiguration.android!!.applications.single().packageName
private val collectorSigner get() = bundledConfiguration.android!!.applications.single().signerFingerprints.first()

/**
 * A fake Android attestation, as the collector app would submit it for [subjectKey] on a challenge with a predictable
 * [nonce], plus the bundled collector configuration trusting the fake chain's root.
 */
private class CollectorMlDsaFixture private constructor(
    val subjectKey: PublicKey,
    val nonce: ByteArray,
    private val hashInput: AttestationHashInput,
    val chain: List<X509Certificate>,
) {
    companion object {
        suspend fun create(subjectKey: PublicKey): CollectorMlDsaFixture {
            val nonce = Random.nextBytes(32)
            // The challenge's subject RDN depends on the nonce only, so the hash input can be predicted.
            val hashInput = AttestationHashInput(
                subjectName = listOf(
                    RelativeDistinguishedName(
                        AttestationChallenge.MlDsaAndInfoCapableV4(
                            issuedAt = kotlin.time.Clock.System.now(),
                            validity = kotlin.time.Duration.ZERO,
                            nonce = nonce,
                            attestationEndpoint = "https://example.invalid",
                            proofOID = bundledConfiguration.attestationProofOID,
                        ).getRdnSerialNumber()
                    )
                ),
                // the generic device name, as the app adds it
                attributes = listOf(
                    CsrAttribute(
                        bundledConfiguration.genericDeviceNameOID!!,
                        Asn1String.UTF8("Fake ML-DSA Phone").encodeToTlv(),
                    )
                ),
            )
            val chain = FakeAttestations.createAttestationForKey(
                subjectKey = subjectKey,
                challenge = (bundledConfiguration.dataAuthentication as DataAuthentication.Hash).algorithm
                    .digest(hashInput.encodeToDer()),
                packageName = collectorPackage,
                signatureDigest = collectorSigner,
            )
            return CollectorMlDsaFixture(subjectKey, nonce, hashInput, chain)
        }
    }

    val configuration = SupremeConfiguration(
        android = bundledConfiguration.android!!.copy(
            hardwareTrustedRoots = setOf(TrustedRoot.Certificate(chain.last().toKmpCertificate())),
            revocation = emptyList(),
        ),
        clock = bundledConfiguration.clock,
        verificationTimeOffset = bundledConfiguration.verificationTimeOffset,
        attestationProofOID = bundledConfiguration.attestationProofOID,
        genericDeviceNameOID = bundledConfiguration.genericDeviceNameOID,
        defaultKeyConstraints = bundledConfiguration.defaultKeyConstraints,
        dataAuth = bundledConfiguration.dataAuthentication,
        challengeVersion = bundledConfiguration.challengeVersion,
    )

    /** The DER-encoded hashed TBS CSR, as the app POSTs it. */
    fun proofBytes(challenge: AttestationChallenge): ByteArray {
        val attestation = AndroidKeystoreAttestation(chain.map { SignumX509Certificate.fromAsn1(it.encoded) })
        val proofAttribute = CsrAttribute(challenge.proofOID, Asn1String.UTF8(attestation.jsonEncoded).encodeToTlv())
        return hashInput.toTbsCsr(subjectKey, proofAttribute).asn1.toDer()
    }
}

private fun ecP256Key() =
    KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public.toPublicKey()

private fun mlDsa87Key() = kotlinx.coroutines.runBlocking { Signer.Ephemeral { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 } }.publicKey }

private suspend fun withCollector(
    fixture: CollectorMlDsaFixture,
    block: suspend ApplicationTestBuilder.(File) -> Unit,
) {
    val outputDir = createTempDirectory("collector-mldsa-test").toFile()
    try {
        testApplication {
            environment { config = MapApplicationConfig("collector.outputDir" to outputDir.absolutePath) }
            application {
                configureSerialization()
                configureCollectorRouting(fixture.configuration, nonceGenerator = { fixture.nonce })
            }
            block(outputDir)
        }
    } finally {
        outputDir.deleteRecursively()
    }
}

private suspend fun ApplicationTestBuilder.challenge(profile: CollectorProfile) =
    Json.decodeFromString<AttestationChallenge>(client.get(profile.challengePath).bodyAsText())

private suspend fun ApplicationTestBuilder.attest(profile: CollectorProfile, fixture: CollectorMlDsaFixture) =
    client.post(profile.attestPath) {
        contentType(ContentType.Application.OctetStream)
        setBody(fixture.proofBytes(challenge(profile)))
    }.bodyAsText().let { Json.decodeFromString<AttestationResponse>(it) }

val CollectorMlDsaTest by matrixSuite {

    "the bundled configuration opts in to version 4 challenges" {
        bundledConfiguration.challengeVersion shouldBe ChallengeVersion.V4
    }

    "all nine challenge routes respond with their key type and version 4" {
        withCollector(CollectorMlDsaFixture.create(mlDsa87Key())) {
            CollectorProfile.entries.forEach { profile ->
                val response = client.get(profile.challengePath)
                response.status shouldBe HttpStatusCode.OK
                val challenge = Json.decodeFromString<AttestationChallenge>(response.bodyAsText())
                // supreme.yaml sets challengeVersion: 4, so EC profiles issue version 4 as well
                challenge.version shouldBe 4
                challenge.attestationEndpoint.endsWith(profile.attestPath) shouldBe true
                challenge.keyConstraints shouldBe profile.keyType.keyConstraints
                when (profile.keyType) {
                    CollectorKeyType.EC -> {
                        // supreme.yaml's EC default and the shared EC key type are the same constraints
                        challenge.keyConstraints shouldBe bundledConfiguration.defaultKeyConstraints
                        challenge.keyConstraints!!.algorithmParameters
                            .shouldBeInstanceOf<KeyConstraints.AlgorithmParameters.EC>()
                    }

                    CollectorKeyType.ML_DSA_87 -> {
                        challenge.keyConstraints!!.algorithmParameters
                            .shouldBeInstanceOf<KeyConstraints.AlgorithmParameters.MLDSA>()
                            .parameterSet shouldBe MlDsaParameterSet.ML_DSA_87
                    }
                }
            }
            client.get("/api/v1/ml-dsa-87/strongbox/challenge").status shouldBe HttpStatusCode.NotFound
        }
    }

    "ML-DSA-87 attestation on the default ML-DSA profile verifies end to end" {
        val fixture = CollectorMlDsaFixture.create(mlDsa87Key())
        withCollector(fixture) { outputDir ->
            val response = attest(CollectorProfile.DEFAULT_ML_DSA_87, fixture)
            val success = response.shouldBeInstanceOf<AttestationResponse.Success>()
            // the issued certificate certifies the attested ML-DSA key
            success.certificateChain shouldHaveSize 1
            val issued = SignumX509Certificate.fromAsn1(success.certificateChain.single().asn1.toDer())
            issued.publicKey.shouldBeInstanceOf<MlDsaPublicKey>().parameterSet shouldBe MlDsaParameterSet.ML_DSA_87
            issued.publicKey shouldBe fixture.subjectKey

            val recordDir = outputDir.listFiles { it: File -> it.isDirectory }!!.single()
            val id = recordDir.name
            val chainDer = File(recordDir, "chain.der").readBytes()
            chainDer.contentEquals(fixture.chain.fold(byteArrayOf()) { acc, it -> acc + it.encoded }) shouldBe true
            File(recordDir, "record.json").readText() shouldContain "\"verified\":true"
            val record = Json.decodeFromString<CollectedRecord>(File(recordDir, "record.json").readText())
            record.platform shouldBe CollectorPlatform.ANDROID
            record.hasKey shouldBe true
            // key.der is the attested leaf's subjectPublicKeyInfo, byte for byte
            val keyDer = File(recordDir, "key.der").readBytes()
            keyDer.contentEquals(
                org.bouncycastle.asn1.x509.Certificate.getInstance(fixture.chain.first().encoded).subjectPublicKeyInfo.encoded
            ) shouldBe true
            PublicKey.fromAsn1(keyDer) shouldBe fixture.subjectKey
            // the success statement was stored
            File(recordDir, "debug-statement.json").isFile shouldBe true

            // the report shell for the browser-rendered "Key" column
            val report = client.get(CollectorPaths.ROOT_PATH).bodyAsText()
            report shouldContain "<th>Platform</th>"
            report shouldContain "<td>Android</td>"
            report shouldContain "<th>Key</th>"
            report shouldContain "data-key=\"${CollectorPaths.FILES_PATH}/$id/key.der\""
            report shouldContain "src=\"${CollectorPaths.REPORT_SCRIPT_PATH}\""
            report shouldContain "Fake ML-DSA Phone"
            client.get("${CollectorPaths.FILES_PATH}/$id/chain.der").body<ByteArray>().contentEquals(chainDer) shouldBe true
            client.get("${CollectorPaths.FILES_PATH}/$id/key.der").body<ByteArray>().contentEquals(keyDer) shouldBe true
            val script = client.get(CollectorPaths.REPORT_SCRIPT_PATH)
            script.status shouldBe HttpStatusCode.OK
            (script.bodyAsText().length > 1000) shouldBe true
        }
    }

    "EC P-256 attestation still verifies on the default EC profile" {
        val fixture = CollectorMlDsaFixture.create(ecP256Key())
        withCollector(fixture) {
            attest(CollectorProfile.DEFAULT_EC, fixture).shouldBeInstanceOf<AttestationResponse.Success>()
        }
    }

    "EC key on an ML-DSA profile is rejected" {
        val fixture = CollectorMlDsaFixture.create(ecP256Key())
        withCollector(fixture) {
            val failure = attest(CollectorProfile.DEFAULT_ML_DSA_87, fixture)
                .shouldBeInstanceOf<AttestationResponse.Failure>()
            failure.kind shouldBe AttestationResponse.Failure.Type.CONTENT
            failure.explanation shouldBe "requested ML-DSA-87, got EC P-256"
        }
    }

    "ML-DSA key on an EC profile is rejected" {
        val fixture = CollectorMlDsaFixture.create(mlDsa87Key())
        withCollector(fixture) {
            val failure = attest(CollectorProfile.UNLOCKED_BOOTLOADER_EC, fixture)
                .shouldBeInstanceOf<AttestationResponse.Failure>()
            failure.kind shouldBe AttestationResponse.Failure.Type.CONTENT
            failure.explanation shouldBe "requested EC P-256, got ML-DSA-87"
        }
    }
}
