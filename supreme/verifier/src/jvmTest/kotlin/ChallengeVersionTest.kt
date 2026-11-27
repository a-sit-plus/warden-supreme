package at.asitplus.attestation.supreme

import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.testballoon.matrix.matrixSuite
import examples.javaapi.JavaAttestationVerifierTestApi
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.collections.shouldContain as shouldContainElement
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

private val versionTestIos = IosAttestationConfiguration(
    IosAttestationConfiguration.AppData(
        teamIdentifier = "9CYHJNG644",
        bundleIdentifier = "at.asitplus.attestation-client",
    ),
)

private val hash = DataAuthentication.Hash(Digest.SHA256)
private val mlDsa = WardenDefaults.KeyConstraints.mlDsa65Signer
private val attributes = AttestationChallenge.CertificationRequestAttributeAttestationDescriptor(
    ObjectIdentifier("1.3.6.1.4.1.60387.9"),
    listOf(AttestationChallenge.AttributeAttestationDescriptor("value", PrimitiveType.STRING)),
)

private fun configuration(
    challengeVersion: ChallengeVersion? = null,
    dataAuth: DataAuthentication = DataAuthentication.Signature,
    toBeAttestedAttributes: AttestationChallenge.CertificationRequestAttributeAttestationDescriptor? = null,
    defaultKeyConstraints: KeyConstraints? = WardenDefaults.KeyConstraints.p256Signer,
) = if (challengeVersion == null) SupremeConfiguration(
    ios = versionTestIos,
    defaultKeyConstraints = defaultKeyConstraints,
    dataAuth = dataAuth,
    toBeAttestedAttributes = toBeAttestedAttributes,
) else SupremeConfiguration(
    ios = versionTestIos,
    defaultKeyConstraints = defaultKeyConstraints,
    dataAuth = dataAuth,
    toBeAttestedAttributes = toBeAttestedAttributes,
    challengeVersion = challengeVersion,
)

val ChallengeVersionTest by matrixSuite {

    test("default challenge version is V3") {
        configuration().challengeVersion shouldBe ChallengeVersion.V3
        val verifier = AttestationVerifier(configuration())
        verifier.challengeVersion shouldBe ChallengeVersion.V3
        verifier.issueChallenge("https://example.invalid/attest").version shouldBe 3
        // the deprecated programmatic constructor defaults to V3 as well
        @Suppress("DEPRECATION")
        AttestationVerifier(makoto).challengeVersion shouldBe ChallengeVersion.V3
    }

    data(
        "challengeVersion selects the factory",
        ChallengeVersion.entries,
        nameFn = { _, it -> it.name },
    ) test { version ->
        val verifier = AttestationVerifier(configuration(version))
        verifier.challengeVersion shouldBe version
        val challenge = verifier.issueChallenge("https://example.invalid/attest")
        challenge.version shouldBe version.number
        challenge.dataAuth shouldBe DataAuthentication.Signature
        challenge.keyConstraints shouldBe WardenDefaults.KeyConstraints.p256Signer
    }

    test("V3 and V4 issue hash-authenticated challenges with attributes") {
        listOf(ChallengeVersion.V3, ChallengeVersion.V4).forEach { version ->
            val challenge = AttestationVerifier(configuration(version, hash, attributes))
                .issueChallenge("https://example.invalid/attest")
            challenge.version shouldBe version.number
            challenge.dataAuth shouldBe hash
            challenge.toBeAttestedAttributes shouldBe attributes
        }
    }

    test("V4 issues ML-DSA challenges") {
        val challenge = AttestationVerifier(configuration(ChallengeVersion.V4, defaultKeyConstraints = mlDsa))
            .issueChallenge("https://example.invalid/attest")
        challenge.version shouldBe 4
        challenge.keyConstraints shouldBe mlDsa
    }

    test("contradicting configurations fail at construction") {
        shouldThrow<IllegalArgumentException> { configuration(ChallengeVersion.V2, dataAuth = hash) }
            .message shouldContain "V2"
        shouldThrow<IllegalArgumentException> { configuration(ChallengeVersion.V2, toBeAttestedAttributes = attributes) }
            .message shouldContain "V2"
        shouldThrow<IllegalArgumentException> { configuration(ChallengeVersion.V2, defaultKeyConstraints = mlDsa) }
            .message shouldContain "ML-DSA"
        shouldThrow<IllegalArgumentException> { configuration(ChallengeVersion.V3, defaultKeyConstraints = mlDsa) }
            .message shouldContain "ML-DSA"
        // ML-DSA default key constraints without an explicit V4
        shouldThrow<IllegalArgumentException> { configuration(defaultKeyConstraints = mlDsa) }
            .message shouldContain "V4"
    }

    test("deprecated programmatic constructor fails on contradicting settings") {
        @Suppress("DEPRECATION")
        shouldThrow<IllegalArgumentException> {
            AttestationVerifier(makoto, defaultKeyConstraints = mlDsa)
        }.message shouldContain "V4"
        @Suppress("DEPRECATION")
        shouldThrow<IllegalArgumentException> {
            AttestationVerifier(makoto, dataAuth = hash, challengeVersion = ChallengeVersion.V2)
        }.message shouldContain "V2"
        @Suppress("DEPRECATION")
        AttestationVerifier(makoto, defaultKeyConstraints = mlDsa, challengeVersion = ChallengeVersion.V4)
            .challengeVersion shouldBe ChallengeVersion.V4
    }

    test("per-call overrides that contradict the version fail when issuing") {
        val v3 = AttestationVerifier(configuration(ChallengeVersion.V3))
        shouldThrow<IllegalArgumentException> {
            v3.issueChallenge("https://example.invalid/attest", keyConstraints = mlDsa)
        }.message shouldContain "ML-DSA"
        val v2 = AttestationVerifier(configuration(ChallengeVersion.V2))
        shouldThrow<IllegalArgumentException> {
            v2.issueChallenge("https://example.invalid/attest", dataAuth = hash)
        }.message shouldContain "V2"
        shouldThrow<IllegalArgumentException> {
            v2.issueChallenge("https://example.invalid/attest", toBeAttestedAttributes = attributes)
        }.message shouldContain "V2"
    }

    data(
        "SupremeConfiguration round-trips challengeVersion through JSON and YAML",
        ChallengeVersion.entries,
        nameFn = { _, it -> it.name },
    ) test { version ->
        val config = configuration(
            version,
            defaultKeyConstraints = if (version == ChallengeVersion.V4) mlDsa else WardenDefaults.KeyConstraints.p256Signer,
        )
        // serialized as the wire number, like AttestationChallenge.version
        config.toJsonString().lines().map { it.trim() } shouldContainElement "\"challengeVersion\": ${version.number}"
        config.toYamlString().lines() shouldContainElement "challengeVersion: ${version.number}"
        SupremeConfiguration.fromJsonString(config.toJsonString()) shouldBe config
        SupremeConfiguration.fromYamlString(config.toYamlString()) shouldBe config
    }

    test("configuration without challengeVersion loads as V3") {
        val yaml = configuration(ChallengeVersion.V2).toYamlString()
            .lines().filterNot { it.startsWith("challengeVersion:") }.joinToString("\n")
        SupremeConfiguration.fromYamlString(yaml).challengeVersion shouldBe ChallengeVersion.V3
        val json = configuration(ChallengeVersion.V2).toJsonString()
            .lines().filterNot { it.contains("\"challengeVersion\"") }.joinToString("\n")
            .replace(Regex(",\\s*}\\s*$"), "\n}")
        SupremeConfiguration.fromJsonString(json).challengeVersion shouldBe ChallengeVersion.V3
    }

    test("Java calls the factory statically and opts down via the Java constructor") {
        val issuedAt = Instant.fromEpochSeconds(1_700_000_000)
        val challenge = JavaAttestationVerifierTestApi.createV4Challenge(
            issuedAt, 5.minutes, ByteArray(8), "https://example.invalid/attest"
        )
        challenge.version shouldBe 4
        challenge.issuedAt shouldBe issuedAt
        challenge.validity shouldBe 5.minutes
        challenge.keyConstraints shouldBe mlDsa

        val optedDown = JavaAttestationVerifierTestApi.withChallengeVersionV2(configuration())
        optedDown.challengeVersion shouldBe ChallengeVersion.V2
        AttestationVerifier(optedDown).issueChallenge("https://example.invalid/attest").version shouldBe 2
    }

    test("challengeVersion serializes as the wire number") {
        ChallengeVersion.entries.forEach { version ->
            Json.encodeToString(ChallengeVersion.serializer(), version) shouldBe version.number.toString()
            Json.decodeFromString(ChallengeVersion.serializer(), version.number.toString()) shouldBe version
            // Hoplite and Spring pass scalars as strings
            Json.decodeFromString(ChallengeVersion.serializer(), "\"${version.number}\"") shouldBe version
        }
        shouldThrow<SerializationException> { Json.decodeFromString(ChallengeVersion.serializer(), "\"V4\"") }
            .message shouldContain "expected one of 2, 3, 4"
        shouldThrow<SerializationException> { Json.decodeFromString(ChallengeVersion.serializer(), "5") }
    }
}
