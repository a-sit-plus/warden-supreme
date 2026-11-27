package at.asitplus.warden

import at.asitplus.attestation.fromYamlString
import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.FixedTimeClock
import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.KeyAttestation
import at.asitplus.attestation.WardenDebugAttestationStatement
import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.DataAuthentication
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.serialization.encodeToTlv
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.jsonEncoded
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.CsrAttribute
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.testballoon.matrix.*
import at.asitplus.warden.collector.shared.AppAttestObject
import at.asitplus.warden.collector.shared.CollectorPaths
import at.asitplus.warden.collector.shared.CollectorPlatform
import at.asitplus.warden.collector.shared.CollectorProfile
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.server.config.MapApplicationConfig
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import kotlin.io.path.createTempDirectory
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/*
 * The real App Attest sample (ios-appattest.json, from supreme-verifier's tests) was attested for team 9CYHJNG644,
 * bundle at.asitplus.signumtest.iosApp in the sandbox, on the nonce below, by an iPhone on iOS 17.5.1 (21F90). It only
 * verifies at the verifier tests' fixed time.
 *
 * Its private key is not available, so no CSR can be signed with it, and hashed data authentication would change the
 * nonce. Through the routes, the sample therefore fails at proof of possession (TRUST), after App Attest verification:
 * the stored debug statement covers the key attestation only, which verifies. Successful verification, the success
 * statement and the platform check are tested directly with the verified result of the same sample.
 */
private const val SAMPLE_TEAM = "9CYHJNG644"
private const val SAMPLE_BUNDLE = "at.asitplus.signumtest.iosApp"
private const val SAMPLE_APP_ID = "$SAMPLE_TEAM.$SAMPLE_BUNDLE"
private val sampleNonce = "D4BD9EFC2A1AB1E2351143A4E67BB91F".hexToByteArray()
private val sampleKey: PublicKey get() = iosAppAttestSample.parsedClientData.publicKey

private val bundled: SupremeConfiguration by lazy {
    SupremeConfiguration.fromYamlString(
        requireNotNull(CollectorIosFixture::class.java.classLoader.getResourceAsStream("supreme.yaml")).readBytes()
            .decodeToString()
    )
}

private object CollectorIosFixture

/** The bundled collector configuration, trusting the sample's app, at the sample's time, with signed CSRs. */
private fun iosConfiguration(teamIdentifier: String = SAMPLE_TEAM) = SupremeConfiguration(
    android = bundled.android!!,
    ios = IosAttestationConfiguration(
        IosAttestationConfiguration.AppData(teamIdentifier, SAMPLE_BUNDLE, sandbox = true)
    ),
    clock = SupremeConfiguration.Clock.Fixed(FixedTimeClock(2024u, 10u, 1u).now()),
    verificationTimeOffset = 12.hours + 45.minutes,
    attestationProofOID = bundled.attestationProofOID,
    genericDeviceNameOID = bundled.genericDeviceNameOID,
    defaultKeyConstraints = bundled.defaultKeyConstraints,
    dataAuth = DataAuthentication.Signature,
    challengeVersion = bundled.challengeVersion,
)

/** The sample as the iOS app submits it: a CSR for the attested key, not signed by it (see above). */
private fun proofBytes(challenge: AttestationChallenge): ByteArray {
    val tbsCsr = TbsCertificationRequest(
        subjectName = Name(listOf(RelativeDistinguishedName(challenge.getRdnSerialNumber()))),
        publicKey = sampleKey,
        attributes = listOf(
            CsrAttribute(challenge.proofOID, Asn1String.UTF8(iosAppAttestSample.jsonEncoded).encodeToTlv()),
            CsrAttribute(bundled.genericDeviceNameOID!!, Asn1String.UTF8("iPhone16,1").encodeToTlv()),
        ),
    )
    // a well-formed signature by some other key
    val otherKey = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().private
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(otherKey)
        update(tbsCsr.asn1.toDer())
        sign()
    }
    return CertificationRequest(tbsCsr, EcdsaAlgorithm.withSHA256, EcdsaSignature.fromRawSignatureValue(signature))
        .asn1.toDer()
}

private suspend fun withIosCollector(
    configuration: SupremeConfiguration,
    block: suspend ApplicationTestBuilder.(File) -> Unit,
) {
    val outputDir = createTempDirectory("collector-ios-test").toFile()
    try {
        testApplication {
            environment { config = MapApplicationConfig("collector.outputDir" to outputDir.absolutePath) }
            application {
                configureSerialization()
                configureCollectorRouting(configuration, nonceGenerator = { sampleNonce })
            }
            block(outputDir)
        }
    } finally {
        outputDir.deleteRecursively()
    }
}

private suspend fun ApplicationTestBuilder.attestSample(profile: CollectorProfile): AttestationResponse {
    val challenge = Json.decodeFromString<AttestationChallenge>(client.get(profile.challengePath).bodyAsText())
    return client.post(profile.attestPath) {
        contentType(ContentType.Application.OctetStream)
        setBody(proofBytes(challenge))
    }.bodyAsText().let { Json.decodeFromString<AttestationResponse>(it) }
}

private fun File.record(): CollectedRecord = Json.decodeFromString(File(this, "record.json").readText())

/** The verified result of the sample, as the collector's DEFAULT_EC verifier computes it. */
private suspend fun verifiedSample(configuration: SupremeConfiguration = iosConfiguration()): AttestationResult.IOS.Verified {
    val makoto = AttestationVerifier(configuration.forCollectorProfile(CollectorProfile.DEFAULT_EC), nonceGenerator = { sampleNonce }).makoto
    val keyAttestation: KeyAttestation<*> = makoto.verifyKeyAttestation(iosAppAttestSample, sampleNonce)
    return keyAttestation.details.shouldBeInstanceOf<AttestationResult.IOS.Verified>()
}

/** The iOS columns every record of the sample carries, verified or not. */
private fun CollectedRecord.shouldHaveIosColumns() {
    platform shouldBe CollectorPlatform.IOS
    securityLevel shouldBe "Secure Enclave"
    osAndPatch shouldBe "17.5.1 / 21F90"
    avb.shouldBeNull()
    packageName shouldBe SAMPLE_APP_ID
    packageVersion.shouldBeNull()
    provisioning.shouldBeNull()
    certValidityStart shouldBe "2024-09-30T12:41:40Z"
    certValidityEnd shouldBe "2025-04-14T21:44:40Z"
    createdOnDevice shouldBe "2024-10-01T12:41:40.077Z"
    hasStatement shouldBe true
    hasChain shouldBe true
    hasKey shouldBe true
    hasAttestationJson shouldBe true
}

/** chain.der holds the x5c, key.der the ClientData key, attestation.json the iOS rendering. */
private fun File.shouldHaveIosFiles() {
    val parsed = AppAttestObject.parse(iosAppAttestSample.attestation)
    File(this, "chain.der").readBytes().contentEquals(parsed.x5c.fold(byteArrayOf()) { acc, it -> acc + it }) shouldBe true
    PublicKey.fromAsn1(File(this, "key.der").readBytes()) shouldBe sampleKey
    val attestationJson = Json.parseToJsonElement(File(this, "attestation.json").readText()).jsonObject
    attestationJson["fmt"]!!.jsonPrimitive.content shouldBe "apple-appattest"
    attestationJson["receipt"]!!.jsonObject["appId"]!!.jsonPrimitive.content shouldBe SAMPLE_APP_ID
    attestationJson["clientData"]!!.jsonObject["challenge"]!!.jsonPrimitive.content shouldBe sampleNonce.toHexString()
    record().attestationJson shouldBe attestationJson
}

val CollectorIosTest by matrixSuite {

    "the sample verifies on the default EC profile, and its success statement replays" {
        val verifiedResult = verifiedSample()
        checkCollectorPlatform(CollectorProfile.DEFAULT_EC, verifiedResult).shouldBeNull()
        val makoto = AttestationVerifier(iosConfiguration().forCollectorProfile(CollectorProfile.DEFAULT_EC), nonceGenerator = { sampleNonce }).makoto
        val statement = makoto.successStatement(verifiedResult, iosAppAttestSample).shouldNotBeNull()
        statement.keyAttestation shouldBe iosAppAttestSample
        statement.challenge!!.contentEquals(sampleNonce) shouldBe true
        val replayed = WardenDebugAttestationStatement.deserializeCompact(statement.serializeCompact()).replay()
        replayed.shouldBeInstanceOf<KeyAttestation<*>>().details.shouldBeInstanceOf<AttestationResult.IOS.Verified>()
        // without the submitted attestation, there is nothing to build an iOS statement from
        makoto.successStatement(verifiedResult, null).shouldBeNull()

        val outputDir = createTempDirectory("collector-ios-store").toFile()
        try {
            CollectorStore(outputDir).use { store ->
                store.collect(
                    submittedAtEpochMs = 1_000,
                    deviceName = "iPhone16,1",
                    result = "Verified",
                    verified = true,
                    statement = statement.serializeCompact(),
                    proofBytes = byteArrayOf(1),
                    verification = verifiedResult,
                )
            }
            val recordDir = outputDir.listFiles { it: File -> it.isDirectory }!!.single()
            recordDir.record().run {
                verified shouldBe true
                shouldHaveIosColumns()
            }
            recordDir.shouldHaveIosFiles()
            val report = File(outputDir, "index.html").readText()
            report shouldContain "<td>iOS</td>"
            report shouldContain "data-key=\"${CollectorPaths.FILES_PATH}/${recordDir.name}/key.der\""
            report shouldContain "$SAMPLE_APP_ID, v—"
        } finally {
            outputDir.deleteRecursively()
        }
    }

    "only the default profiles accept iOS attestations" {
        val verified = verifiedSample()
        CollectorProfile.entries.forEach { profile ->
            val failure = checkCollectorPlatform(profile, verified)
            if (CollectorPlatform.IOS in profile.platforms) failure.shouldBeNull()
            else failure.shouldNotBeNull().run {
                kind shouldBe AttestationResponse.Failure.Type.CONTENT
                explanation shouldBe "${profile.label} is Android-only"
            }
        }
    }

    "an iOS submission through the routes is stored with a debug statement, iOS columns and files, and replays" {
        withIosCollector(iosConfiguration()) { outputDir ->
            val failure = attestSample(CollectorProfile.DEFAULT_EC).shouldBeInstanceOf<AttestationResponse.Failure>()
            // App Attest verification passed; the CSR is not signed by the attested key (see above)
            failure.kind shouldBe AttestationResponse.Failure.Type.TRUST
            failure.explanation shouldBe "CSR signature verification failed"

            val recordDir = outputDir.listFiles { it: File -> it.isDirectory }!!.single()
            File(recordDir, "debug-statement.json").isFile shouldBe true
            recordDir.record().run {
                result shouldStartWith "TRUST"
                verified shouldBe false
                deviceName shouldBe "iPhone16,1"
                // all values parsed from the statement without verification
                shouldHaveIosColumns()
            }
            recordDir.shouldHaveIosFiles()
            client.get(CollectorPaths.ROOT_PATH).bodyAsText() shouldContain "<td>iOS</td>"

            // the debug statement is exported like Android ones
            val exported = Json.parseToJsonElement(client.get(CollectorPaths.GET_STATEMENTS_PATH).bodyAsText())
            exported.toString() shouldContain "ios-appattest"

            // the startup replay re-verifies the statement and rewrites the derived files, also deleted ones
            File(recordDir, "key.der").delete()
            File(recordDir, "chain.der").delete()
            File(recordDir, "attestation.json").delete()
            CollectorStore(outputDir).close()
            recordDir.record().run {
                // the statement covers the key attestation, which verifies; the failed CSR signature is not part of it
                result shouldBe "Verified"
                verified shouldBe true
                shouldHaveIosColumns()
            }
            recordDir.shouldHaveIosFiles()
        }
    }

    "a failed iOS submission still records the iOS version, from the unverified credential certificate" {
        // a Team ID that does not match the sample's
        withIosCollector(iosConfiguration(teamIdentifier = "ABCDE12345")) { outputDir ->
            val failure = attestSample(CollectorProfile.DEFAULT_EC).shouldBeInstanceOf<AttestationResponse.Failure>()
            failure.kind shouldBe AttestationResponse.Failure.Type.CONTENT

            val recordDir = outputDir.listFiles { it: File -> it.isDirectory }!!.single()
            recordDir.record().run {
                verified shouldBe false
                result shouldStartWith "CONTENT"
                shouldHaveIosColumns()
            }
            recordDir.shouldHaveIosFiles()
        }
    }
}
