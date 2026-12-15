import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.attestation.supreme.AttestationResponse
import at.asitplus.attestation.supreme.wardenWireJson
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import at.asitplus.attestation.supreme.DataAuthentication
import at.asitplus.attestation.supreme.KeyConstraints
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.misc.BitLength
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import at.asitplus.attestation.supreme.PrimitiveType
import at.asitplus.attestation.supreme.WardenDefaults
import at.asitplus.attestation.supreme.requireBoundedArrayNesting
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

private val challengeJson = Json {
    encodeDefaults = true
}

private val requestedAttributes = AttestationChallenge.CertificationRequestAttributeAttestationDescriptor(
    WardenDefaults.OIDs.DEVICE_NAME,
    listOf(AttestationChallenge.AttributeAttestationDescriptor("value", PrimitiveType.STRING)),
)

val AttestationChallengeNonceTest by matrixSuite {
    "nonce length accepts inclusive 4 to 128 byte boundary" {
        challengeWithNonce(ByteArray(4)).nonce.size shouldBe 4
        challengeWithNonce(ByteArray(128)).nonce.size shouldBe 128
    }

    "nonce length rejects values smaller than 4 bytes" {
        shouldThrow<IllegalArgumentException> { challengeWithNonce(ByteArray(3)) }.message shouldContain "at least 4 bytes"
    }

    "nonce length rejects values larger than 128 bytes" {
        shouldThrow<IllegalArgumentException> { challengeWithNonce(ByteArray(129)) }.message shouldContain "at most 128 bytes"
    }

    "nonce length is enforced when decoding wire data" {
        val encoded = challengeJson.encodeToString(
            AttestationChallenge.serializer(),
            challengeWithNonce(ByteArray(4))
        )
        val encodedWithShortNonce = encoded.replace(
            Regex("\"nonce\":\"[^\"]+\""),
            "\"nonce\":\"AQID\""
        )

        shouldThrow<IllegalArgumentException> {
            challengeJson.decodeFromString(AttestationChallenge.serializer(), encodedWithShortNonce)
        }.message shouldContain "at least 4 bytes"
    }

    "new default fields stay absent for old clients" {
        val encoded = challengeJson.encodeToString(
            AttestationChallenge.serializer(),
            challengeWithNonce(ByteArray(4)),
        )

        encoded shouldNotContain "\"toBeAttestedAttributes\""
        encoded shouldNotContain "\"dataAuth\""
    }

    "nesting guard ignores delimiters in strings" {
        requireBoundedArrayNesting("""{"value":"[{]} \" [}"}""")
        shouldThrow<SerializationException> { requireBoundedArrayNesting("[}") }
    }
}

private data class FactoryCase(
    val name: String,
    val expectedVersion: Int,
    val create: () -> AttestationChallenge,
)

private val ec = KeyConstraints(KeyConstraints.AlgorithmParameters.EC(ECCurve.SECP_384_R_1))
private val rsa = KeyConstraints(KeyConstraints.AlgorithmParameters.RSA(BitLength(3072u)))
private val mlDsa = WardenDefaults.KeyConstraints.mlDsa65Signer
private val hash = DataAuthentication.Hash(Digest.SHA256)

@Suppress("DEPRECATION")
private fun v2(keyConstraints: KeyConstraints? = null) = AttestationChallenge.SignatureOnlyV2(
    issuedAt = Instant.fromEpochMilliseconds(0),
    validity = 5.seconds,
    nonce = ByteArray(8),
    attestationEndpoint = "https://example.invalid/attest",
    proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
    keyConstraints = keyConstraints,
)

@Suppress("DEPRECATION")
private fun v3(
    keyConstraints: KeyConstraints? = null,
    dataAuth: DataAuthentication = DataAuthentication.Signature,
    attributes: AttestationChallenge.CertificationRequestAttributeAttestationDescriptor? = null,
) = AttestationChallenge.HashCapableV3(
    issuedAt = Instant.fromEpochMilliseconds(0),
    validity = 5.seconds,
    nonce = ByteArray(8),
    attestationEndpoint = "https://example.invalid/attest",
    proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
    keyConstraints = keyConstraints,
    toBeAttestedAttributes = attributes,
    dataAuth = dataAuth,
)

private fun v4(
    keyConstraints: KeyConstraints? = null,
    dataAuth: DataAuthentication = DataAuthentication.Signature,
    attributes: AttestationChallenge.CertificationRequestAttributeAttestationDescriptor? = null,
) = AttestationChallenge.MlDsaAndInfoCapableV4(
    issuedAt = Instant.fromEpochMilliseconds(0),
    validity = 5.seconds,
    nonce = ByteArray(8),
    attestationEndpoint = "https://example.invalid/attest",
    proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
    keyConstraints = keyConstraints,
    toBeAttestedAttributes = attributes,
    dataAuth = dataAuth,
)

private val factoryCases = listOf(
    FactoryCase("V2, no key constraints", 2) { v2() },
    FactoryCase("V2, EC", 2) { v2(ec) },
    FactoryCase("V2, RSA", 2) { v2(rsa) },
    FactoryCase("V3, signature only", 3) { v3() },
    FactoryCase("V3, signature, EC", 3) { v3(ec) },
    FactoryCase("V3, hash", 3) { v3(dataAuth = hash) },
    FactoryCase("V3, hash with attributes", 3) { v3(rsa, hash, requestedAttributes) },
    FactoryCase("V4, signature only", 4) { v4() },
    FactoryCase("V4, hash with attributes", 4) { v4(ec, hash, requestedAttributes) },
    FactoryCase("V4, ML-DSA", 4) { v4(mlDsa) },
    FactoryCase("V4, ML-DSA, hash with attributes", 4) { v4(mlDsa, hash, requestedAttributes) },
)

val AttestationChallengeFactoryTest by matrixSuite {
    test("current version is 4") {
        AttestationChallenge.CURRENT_VERSION shouldBe 4
    }

    test("V2 produces version 2 with signature authentication and no requested attributes") {
        listOf(null, ec, rsa).forEach { constraints ->
            val challenge = v2(constraints)
            challenge.version shouldBe 2
            challenge.dataAuth shouldBe DataAuthentication.Signature
            challenge.toBeAttestedAttributes shouldBe null
            challenge.keyConstraints shouldBe constraints
        }
    }

    test("V3 produces version 3, even for signature-only challenges") {
        v3().version shouldBe 3
        v3(ec).version shouldBe 3
        v3(dataAuth = hash).version shouldBe 3
        v3(rsa, hash, requestedAttributes).let {
            it.version shouldBe 3
            it.dataAuth shouldBe hash
            it.toBeAttestedAttributes shouldBe requestedAttributes
        }
    }

    test("V4 produces version 4") {
        v4().version shouldBe 4
        v4(mlDsa).version shouldBe 4
        v4(mlDsa, hash, requestedAttributes).version shouldBe 4
    }

    test("V2 and V3 reject ML-DSA key constraints") {
        shouldThrow<IllegalArgumentException> { v2(mlDsa) }.message shouldContain "ML-DSA"
        shouldThrow<IllegalArgumentException> { v3(mlDsa) }.message shouldContain "ML-DSA"
        shouldThrow<IllegalArgumentException> { v3(mlDsa, hash, requestedAttributes) }.message shouldContain "ML-DSA"
    }

    test("factories enforce the nonce size") {
        shouldThrow<IllegalArgumentException> {
            @Suppress("DEPRECATION")
            AttestationChallenge.SignatureOnlyV2(
                issuedAt = Instant.fromEpochMilliseconds(0),
                validity = 5.seconds,
                nonce = ByteArray(3),
                attestationEndpoint = "https://example.invalid/attest",
                proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
            )
        }.message shouldContain "at least 4 bytes"
    }

    data("JSON round trip keeps the version", factoryCases, nameFn = { _, case -> case.name }) test { case ->
        val challenge = case.create()
        challenge.version shouldBe case.expectedVersion
        listOf(Json, challengeJson, wardenWireJson).forEach { format ->
            val json = format.encodeToString(AttestationChallenge.serializer(), challenge)
            format.parseToJsonElement(json).jsonObject["version"]!!.jsonPrimitive.int shouldBe case.expectedVersion
            val decoded = format.decodeFromString(AttestationChallenge.serializer(), json)
            decoded shouldBe challenge
            decoded.version shouldBe case.expectedVersion
        }
    }

    test("deprecated constructor keeps its previous version selection for binary compatibility") {
        @Suppress("DEPRECATION_ERROR")
        fun legacy(
            keyConstraints: KeyConstraints? = null,
            dataAuth: DataAuthentication = DataAuthentication.Signature,
            attributes: AttestationChallenge.CertificationRequestAttributeAttestationDescriptor? = null,
        ) = AttestationChallenge(
            issuedAt = Instant.fromEpochMilliseconds(0),
            validity = 5.seconds,
            nonce = ByteArray(8),
            attestationEndpoint = "https://example.invalid/attest",
            proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
            keyConstraints = keyConstraints,
            toBeAttestedAttributes = attributes,
            dataAuth = dataAuth,
        )
        legacy().version shouldBe 2
        legacy(ec).version shouldBe 2
        legacy(attributes = requestedAttributes).version shouldBe 3
        legacy(dataAuth = hash).version shouldBe 3
        legacy(mlDsa).version shouldBe 4
    }
}

val WardenWireJsonTest by matrixSuite {
    test("challenges decode with unknown top-level and nested keys") {
        val challenge = v4(mlDsa, hash, requestedAttributes)
        val json = Json.encodeToJsonElement(AttestationChallenge.serializer(), challenge).jsonObject
        val extended = JsonObject(
            json + ("someFutureField" to JsonPrimitive("future")) +
                    ("keyConstraints" to JsonObject(
                        json["keyConstraints"]!!.jsonObject + ("someFutureKeyField" to JsonPrimitive(42))
                    )) +
                    ("toBeAttestedAttributes" to JsonObject(
                        json["toBeAttestedAttributes"]!!.jsonObject + ("someFutureAttributeField" to JsonPrimitive(true))
                    ))
        ).toString()

        shouldThrow<SerializationException> { Json.decodeFromString(AttestationChallenge.serializer(), extended) }
        AttestationChallenge.fromJsonString(extended) shouldBe challenge
    }

    test("responses decode with unknown keys and info") {
        val encodedFailure = Json.encodeToJsonElement(
            AttestationResponse.serializer(),
            AttestationResponse.Failure(AttestationResponse.Failure.Type.TIME, "late", mutableMapOf("id" to "abc")),
        ).jsonObject
        val failure = JsonObject(
            encodedFailure + ("someFutureField" to JsonObject(mapOf("nested" to JsonPrimitive(1))))
        ).toString()
        shouldThrow<SerializationException> { Json.decodeFromString(AttestationResponse.serializer(), failure) }
        AttestationResponse.fromJsonString(failure)
            .shouldBeInstanceOf<AttestationResponse.Failure>().let {
                it.kind shouldBe AttestationResponse.Failure.Type.TIME
                it.explanation shouldBe "late"
                it.info shouldBe mutableMapOf<String, Any?>("id" to "abc")
            }

        val success = """{"type":"Success","certificateChain":[],"someFutureField":"x"}"""
        AttestationResponse.fromJsonString(success)
            .shouldBeInstanceOf<AttestationResponse.Success>().certificateChain shouldBe emptyList()
    }

    test("fromJsonString rejects excessive nesting before parsing") {
        val nested = "[".repeat(1000) + "]".repeat(1000)
        shouldThrow<SerializationException> { AttestationChallenge.fromJsonString(nested) }
        shouldThrow<SerializationException> { AttestationResponse.fromJsonString(nested) }
    }

    test("toJsonString encodes subclasses of AttestationResponse with the type discriminator") {
        val failure = AttestationResponse.Failure(AttestationResponse.Failure.Type.CONTENT, null)
        failure.toJsonString() shouldBe (failure as AttestationResponse).toJsonString()
        failure.toJsonString() shouldContain "\"type\":\"Failure\""
    }

    // Golden wire format: clients of every supported version decode exactly this. A change here is a wire change.
    data("challenge wire format is stable", goldenChallenges, nameFn = { _, case -> case.first }) test { (_, challenge, expected) ->
        challenge.toJsonString() shouldBe expected
        AttestationChallenge.fromJsonString(expected) shouldBe challenge
    }

    test("response wire format is stable") {
        AttestationResponse.Success(emptyList()).toJsonString() shouldBe GOLDEN_SUCCESS
        AttestationResponse.Failure(AttestationResponse.Failure.Type.TRUST, "untrusted").toJsonString() shouldBe GOLDEN_FAILURE
        AttestationResponse.Failure(AttestationResponse.Failure.Type.TIME, null, mutableMapOf("id" to "abc"))
            .toJsonString() shouldBe GOLDEN_FAILURE_INFO
    }
}

private val goldenChallenges = listOf(
    Triple("V2", v2(), GOLDEN_V2),
    Triple("V2 EC", v2(ec), GOLDEN_V2_EC),
    Triple("V3 hash with attributes", v3(rsa, hash, requestedAttributes), GOLDEN_V3),
    Triple("V4 ML-DSA", v4(mlDsa), GOLDEN_V4),
)

private const val GOLDEN_V2 =
    """{"issuedAt":0,"validity":5,"nonce":"AAAAAAAAAAA","attestationEndpoint":"https://example.invalid/attest","proofOID":"2.25.84909157162398755923739785575458177302","version":2}"""
private const val GOLDEN_V2_EC =
    """{"issuedAt":0,"validity":5,"nonce":"AAAAAAAAAAA","attestationEndpoint":"https://example.invalid/attest","proofOID":"2.25.84909157162398755923739785575458177302","version":2,"keyConstraints":{"algorithmParameters":{"type":"EC","curve":"P-384"}}}"""
private const val GOLDEN_V3 =
    """{"issuedAt":0,"validity":5,"nonce":"AAAAAAAAAAA","attestationEndpoint":"https://example.invalid/attest","proofOID":"2.25.84909157162398755923739785575458177302","version":3,"keyConstraints":{"algorithmParameters":{"type":"RSA","keySize":3072}},"toBeAttestedAttributes":{"oid":"2.25.161066711659881035499644753588417948207","attributes":[{"name":"value","type":3}]},"dataAuth":{"type":"HASH","algorithm":"SHA256"}}"""
private const val GOLDEN_V4 =
    """{"issuedAt":0,"validity":5,"nonce":"AAAAAAAAAAA","attestationEndpoint":"https://example.invalid/attest","proofOID":"2.25.84909157162398755923739785575458177302","version":4,"keyConstraints":{"algorithmParameters":{"type":"ML-DSA"}}}"""
private const val GOLDEN_SUCCESS =
    """{"type":"Success","certificateChain":[]}"""
private const val GOLDEN_FAILURE =
    """{"type":"Failure","kind":"TRUST","explanation":"untrusted"}"""
private const val GOLDEN_FAILURE_INFO =
    """{"type":"Failure","kind":"TIME","explanation":null,"info":{"id":{"type":"string","value":"abc"}}}"""
private fun challengeWithNonce(
    nonce: ByteArray,
    dataAuth: DataAuthentication = DataAuthentication.Signature,
    requestedAttributes: AttestationChallenge.CertificationRequestAttributeAttestationDescriptor? = null,
) = AttestationChallenge.MlDsaAndInfoCapableV4(
    issuedAt = Instant.fromEpochMilliseconds(0),
    validity = 5.seconds,
    timeZone = null,
    nonce = nonce,
    attestationEndpoint = "https://example.invalid/attest",
    proofOID = WardenDefaults.OIDs.ATTESTATION_PROOF,
    toBeAttestedAttributes = requestedAttributes,
    dataAuth = dataAuth,
)
