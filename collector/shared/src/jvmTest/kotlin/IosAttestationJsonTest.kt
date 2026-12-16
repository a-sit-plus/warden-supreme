@file:OptIn(ExperimentalStdlibApi::class)

import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.warden.collector.shared.AppAttestObject
import at.asitplus.warden.collector.shared.AppAttestReceipt
import at.asitplus.warden.collector.shared.toReadableJson
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The real App Attest sample of supreme-verifier's tests: team 9CYHJNG644, sandbox, iOS 17.5.1. */
private val sample: IosHomebrewAttestation by lazy {
    assertIs<IosHomebrewAttestation>(
        Attestation.fromJSON(
            requireNotNull(IosAttestationJsonTest::class.java.classLoader.getResourceAsStream("ios-appattest.json"))
                .readBytes().decodeToString()
        )
    )
}

class IosAttestationJsonTest {

    @Test
    fun parsesTheAttestationObjectWithoutVerification() {
        val parsed = AppAttestObject.parse(sample.attestation)
        assertEquals("apple-appattest", parsed.fmt)
        assertEquals(2, parsed.x5c.size)
        assertEquals(0L, parsed.counter)
        assertEquals("development", parsed.environment)
        assertEquals("cab99367c1be0b054cdcd8aca0c73abd290d989f41671012860a152cdd9ad9d6", parsed.credentialId.toHexString())
        // the credential certificate is the first x5c entry, a DER SEQUENCE
        assertEquals(0x30, parsed.credentialCertificate[0].toInt())

        val receipt = parsed.parsedReceipt!!
        assertEquals("9CYHJNG644.at.asitplus.signumtest.iosApp", receipt.appId)
        assertEquals("ATTEST", receipt.type)
        assertEquals("sandbox", receipt.environment)
        assertEquals("2024-10-01T12:41:40.077Z", receipt.creationTime)
        assertEquals("2024-12-30T12:41:40.077Z", receipt.expirationTime)
        assertNull(receipt.riskMetric, "attestation receipts carry no risk metric")
        assertEquals(32, receipt.clientHash!!.size)
    }

    @Test
    fun rendersTheSampleReadably() {
        val json = sample.toReadableJson()
        assertEquals("apple-appattest", json["fmt"]!!.jsonPrimitive.content)
        assertEquals("development", json["environment"]!!.jsonPrimitive.content)
        assertEquals(0L, json["counter"]!!.jsonPrimitive.long)
        assertEquals(
            "cab99367c1be0b054cdcd8aca0c73abd290d989f41671012860a152cdd9ad9d6",
            json["credentialId"]!!.jsonPrimitive.content,
        )

        val receipt = json["receipt"]!!.jsonObject
        assertEquals("9CYHJNG644.at.asitplus.signumtest.iosApp", receipt["appId"]!!.jsonPrimitive.content)
        assertEquals("sandbox", receipt["environment"]!!.jsonPrimitive.content)
        assertEquals("2024-10-01T12:41:40.077Z", receipt["creationTime"]!!.jsonPrimitive.content)
        assertTrue("riskMetric" !in receipt)

        val clientData = json["clientData"]!!.jsonObject
        assertEquals(IosHomebrewAttestation.THE_PURPOSE, clientData["purpose"]!!.jsonPrimitive.content)
        assertEquals(1, clientData["version"]!!.jsonPrimitive.int)
        assertEquals("d4bd9efc2a1ab1e2351143a4e67bb91f", clientData["challenge"]!!.jsonPrimitive.content)
        val key = clientData["publicKey"]!!.jsonObject
        assertEquals("EC", key["algorithm"]!!.jsonPrimitive.content)
        assertEquals("P-256", key["curve"]!!.jsonPrimitive.content)
        assertEquals(256, key["size"]!!.jsonPrimitive.int)
    }

    @Test
    fun undecodablePartsAreMarkedInsteadOfFailingTheRendering() {
        val broken = IosHomebrewAttestation(byteArrayOf(0x01, 0x02), sample.clientDataJSON)
        val json = broken.toReadableJson()
        assertEquals("attestation object", json["attestation"]!!.jsonObject["_unparsed"]!!.jsonPrimitive.content)
        // the client data still renders
        assertEquals("EC", json["clientData"]!!.jsonObject["publicKey"]!!.jsonObject["algorithm"]!!.jsonPrimitive.content)

        val noClientData = IosHomebrewAttestation(sample.attestation, "{}".encodeToByteArray()).toReadableJson()
        assertEquals("apple-appattest", noClientData["fmt"]!!.jsonPrimitive.content)
        assertEquals("publicKey", noClientData["clientData"]!!.jsonObject["publicKey"]!!.jsonObject["_unparsed"]!!.jsonPrimitive.content)
    }

    @Test
    fun malformedInputIsRejected() {
        assertFailsWith<IllegalArgumentException> { AppAttestObject.parse(byteArrayOf()) }
        assertFailsWith<IllegalArgumentException> { AppAttestObject.parse(byteArrayOf(0xa0.toByte())) } // empty map
        assertFailsWith<IllegalArgumentException> { AppAttestObject.parse(sample.attestation.copyOf(100)) }
        assertFailsWith<IllegalArgumentException> { AppAttestReceipt.parse(byteArrayOf(0x30, 0x80.toByte(), 0x00)) }
    }

    /** Declared lengths are attacker-controlled: they must be checked against the input before anything is allocated or read. */
    @Test
    fun bogusCborLengthsAreRejected() {
        listOf(
            "9a10000000", // array of 2^28 elements, none present
            "9b0000000100000000", // array of 2^32 elements: 0 when truncated to Int
            "9bffffffffffffffff", // array length is negative as a Long
            "ba10000000", // map of 2^28 entries, none present
            "bb0000000100000000", // map of 2^32 entries: 0 when truncated to Int
            "a15b7fffffffffffffff", // byte string whose end overflows a Long
            "825b7fffffffffffffff00", // the same, with the reader moving backwards
        ).forEach {
            val failure = assertFailsWith<IllegalArgumentException>(it) { AppAttestObject.parse(it.hexToByteArray()) }
            assertEquals("truncated", failure.message, it)
        }
    }

    @Test
    fun deeplyNestedReceiptsAreRejected() {
        val indefinite = "3080".repeat(20_000).hexToByteArray()
        val failure = assertFailsWith<IllegalArgumentException> { AppAttestReceipt.parse(indefinite) }
        assertEquals("BER nesting too deep", failure.message)
    }
}
