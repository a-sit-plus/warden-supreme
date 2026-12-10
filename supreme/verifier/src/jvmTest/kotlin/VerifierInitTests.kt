package at.asitplus.attestation.supreme

import at.asitplus.attestation.APPLE_DEFAULT_TRUSTED_ROOTS
import at.asitplus.attestation.FixedTimeClock
import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.IosAttestationConfiguration.OsVersions
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.android.*
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

val initTests by matrixSuite {
    val clock = FixedTimeClock(78452137)
    val clockCfg = object: SupremeConfiguration.Clock {
        override val timeSource: Clock
            get() = clock
    }
    val offset = 456.seconds

    val androidAttestationConfiguration = AndroidAttestationConfiguration(
        applications = listOf(
            /*(1)!*/AndroidAttestationConfiguration.AppData(
                packageName = "at.asitplus.attestation_client",
                signerFingerprints = setOf("34 b9 76 2c 4d 6c 90 d4 84 31 94 0c 57 bd e7 31 42 58 b2 64 20 ec".parseHex()),
            ),
            /*(2)!*/AndroidAttestationConfiguration.AppData(
                /*(3)!*/packageName = "at.asitplus.attestation_client-hardened",
                signerFingerprints = setOf("34 b9 76 2c 4d 6c 90 d4 84 31 94 0c 57 bd e7 31 42 58 b2 64 20 ec".parseHex()),
                appVersion = 2,
                /*(4)!*/androidVersionOverride = 160000,
                patchLevelOverride = PatchLevel(
                    year = 2025, month = 9,
                    /*(5)!*/maxFuturePatchLevelMonths = 2
                ),
                /*(6)!*/requireRemoteKeyProvisioningOverride = true,
                /*(7)!*/trustedRootOverrides = AndroidAttestationConfiguration.TrustedRootOverrides(
                    hardware = setOf(GOOGLE_RKP_EC_ROOT),
                ),
                /*(8)!*/requireStrongBoxOverride = true,
            )
        ),
        /*(9)!*/androidVersion = 130000, patchLevel = PatchLevel(2023, 12), requireStrongBox = false,
        allowBootloaderUnlock = false, //DEFAULT
        /*(10)!*/requireRollbackResistance = false, //DEFAULT
        /*(11)!*/ignoreLeafValidity = false, // defaults to true
        hardwareTrustedRoots = GOOGLE_DEFAULT_HARDWARE_TRUST_ANCHORS, //DEFAULT
        softwareTrustedRoots = GOOGLE_SOFTWARE_TRUST_ANCHORS_UNTIL_A12, //DEFAULT
        verificationSecondsOffset = 0, //DEFAULT
        /*(12)!*/disableHardwareAttestation = false,
        enableSoftwareAttestation = false, //DEFAULT
        /*(14)!*/attestationStatementValiditySeconds = null, // DEFAULT; no validity time checks!
        /*(15)!*/ revocation = listOf(AndroidRevocationList.GoogleDefaultLoaderConfig.withHttpProxy("https://localhost:2345"),
            AndroidRevocationList.FileLoader.Configuration("./localrevocation.json")), // Defaults to null
        requireRemoteKeyProvisioning = false //DEFAULT

    )

    val iosAttestationConfiguration = IosAttestationConfiguration(
        applications = listOf(
            /*(16)!*/IosAttestationConfiguration.AppData(
                teamIdentifier = "9CYHJNG644",
                bundleIdentifier = "at.asitplus.attestation-client",
                /*(17)!*/iosVersionOverride = OsVersions("16.0", "20A10"),
                /*(18)!*/sandbox = true, //defaults to false
            )
        ),
        /* Same as 17.0 ↘↘ */
        /*(20)!*/iosVersion = OsVersions("17", "21A36"), //defaults to null (= no version check)
        /*(21)!*/attestationStatementValiditySeconds = 600, //DEFAULT
        /*(22)!*/trustedRoots = APPLE_DEFAULT_TRUSTED_ROOTS //DEFAULT
    )

    val makoto = Makoto(
        androidAttestationConfiguration = androidAttestationConfiguration,
        iosAttestationConfiguration = iosAttestationConfiguration,
        clock = clock, //DEFAULT
        /*(23)!*/verificationTimeOffset = offset, //OPTIONAL, defaults shown
    )

    val verifier = AttestationVerifier(
        SupremeConfiguration(androidAttestationConfiguration, iosAttestationConfiguration, clockCfg, offset)
    )

    "configuration is passed to Makoto" {
        verifier.makoto.clock shouldBe makoto.clock
        verifier.makoto.verificationTimeOffset shouldBe makoto.verificationTimeOffset
        verifier.makoto.androidAttestationConfiguration shouldBe makoto.androidAttestationConfiguration
        verifier.makoto.iosAttestationConfiguration shouldBe makoto.iosAttestationConfiguration
    }

    "configured clock and inverse offset are passed to the challenge cache" {
        val cache = verifier.challengeValidator as InMemoryChallengeCache
        verifier.nonceValidity shouldBe makoto.longestValidityDuration
        cache.clock shouldBe makoto.clock
        cache.offset shouldBe -makoto.verificationTimeOffset
    }

    "payload limit is propagated and enforced" {
        val verifier = AttestationVerifier(
            SupremeConfiguration(
                androidAttestationConfiguration,
                iosAttestationConfiguration,
                maxAttestationPayloadBytes = 16,
            )
        )
        verifier.maxAttestationPayloadBytes shouldBe 16
        verifier.decodeAttestationProof(ByteArray(17)).isFailure shouldBe true
    }


}
