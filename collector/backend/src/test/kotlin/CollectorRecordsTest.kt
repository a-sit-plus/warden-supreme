package at.asitplus.warden

import at.asitplus.attestation.fromYamlString
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.indispensable.pki.Certificate as SignumX509Certificate
import at.asitplus.testballoon.matrix.*
import at.asitplus.warden.collector.shared.CollectorPlatform
import at.asitplus.warden.collector.shared.CollectorProfile
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.json.Json
import java.io.File
import java.security.KeyPairGenerator
import kotlin.io.path.createTempDirectory
import kotlin.random.Random

/** A record.json as the collector wrote it before iOS support: no platform, no key.der. */
private fun oldAndroidRecord(submittedAtEpochMs: Long) = """{
    "submittedAtEpochMs": $submittedAtEpochMs,
    "deviceName": "Old Phone",
    "result": "original",
    "verified": false,
    "securityLevel": "TEE",
    "certValidityStart": "old-start",
    "certValidityEnd": "old-end",
    "hasChain": true,
    "hasStatement": false
}""".trimIndent()

private suspend fun withOutputDir(block: suspend (File) -> Unit) {
    val outputDir = createTempDirectory("collector-records-test").toFile()
    try {
        block(outputDir)
    } finally {
        outputDir.deleteRecursively()
    }
}

val CollectorRecordsTest by matrixSuite {

    "an old Android record without platform still loads and shows as Android" {
        withOutputDir { outputDir ->
            File(outputDir, "1000-aaaaa").apply { mkdirs() }.let { File(it, "record.json").writeText(oldAndroidRecord(1000)) }
            // an old record without chain cannot tell its platform
            File(outputDir, "2000-bbbbb").apply { mkdirs() }.let {
                File(it, "record.json").writeText(oldAndroidRecord(2000).replace("\"hasChain\": true", "\"hasChain\": false"))
            }
            CollectorStore(outputDir).use { store ->
                val records = store.list().associate { it.first to it.second }
                records.getValue("1000-aaaaa").run {
                    platform.shouldBeNull()
                    hasKey shouldBe false
                    result shouldBe "original"
                }
            }
            val report = File(outputDir, "index.html").readText()
            // only the record with a chain is inferred to be Android
            report.split("<td>Android</td>").size shouldBe 2
            report shouldContain "<td class=\"key\">—</td>"
        }
    }

    "the startup replay creates key.der for stored Android statements" {
        withOutputDir { outputDir ->
            val bundled = SupremeConfiguration.fromYamlString(
                requireNotNull(this::class.java.classLoader.getResourceAsStream("supreme.yaml")).readBytes().decodeToString()
            )
            val makoto = AttestationVerifier(bundled.forCollectorProfile(CollectorProfile.DEFAULT_EC), nonceGenerator = { ByteArray(16) }).makoto
            val subjectKey = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public
            val challenge = Random.nextBytes(32)
            val chain = FakeAttestations.createAttestationForKey(
                subjectKey = subjectKey.toPublicKey(),
                challenge = challenge,
                packageName = "at.asitplus.warden.collector",
                signatureDigest = ByteArray(32),
            )
            val statement = makoto.collectDebugInfo(
                AndroidKeystoreAttestation(chain.map { SignumX509Certificate.fromAsn1(it.encoded) }),
                challenge,
            )
            val recordDir = File(outputDir, "1000-aaaaa").apply { mkdirs() }
            File(recordDir, "record.json").writeText(oldAndroidRecord(1000))
            File(recordDir, "debug-statement.json").writeText(statement.serialize())

            CollectorStore(outputDir).close()

            val record = Json.decodeFromString<CollectedRecord>(File(recordDir, "record.json").readText())
            record.platform shouldBe CollectorPlatform.ANDROID
            record.hasKey shouldBe true
            record.deviceName shouldBe "Old Phone"
            // the fake chain's root is not trusted
            record.verified shouldBe false
            File(recordDir, "key.der").readBytes().contentEquals(subjectKey.encoded) shouldBe true
        }
    }
}
