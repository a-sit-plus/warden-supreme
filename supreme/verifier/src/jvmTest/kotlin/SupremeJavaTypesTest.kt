// Not Warden Supreme's own package: here, a member that turns into an extension needs an import and no longer compiles.
package at.asitplus.test.supreme

import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import kotlin.time.Duration.Companion.minutes
import kotlin.time.toKotlinInstant

/** Kotlin callers pass `java.time` types without importing anything but the classes themselves. */
val SupremeJavaTypesTest by matrixSuite {
    val ios = IosAttestationConfiguration(IosAttestationConfiguration.AppData("9CYHJNG644", "at.asitplus.attestation-client"))
    val instant = Instant.parse("2026-01-02T03:04:05Z")
    val clock = Clock.fixed(instant, ZoneOffset.UTC)

    "clocks" {
        SupremeConfiguration.Clock.from(clock).timeSource.now() shouldBe instant.toKotlinInstant()
        SupremeConfiguration.Clock.Fixed(instant) shouldBe SupremeConfiguration.Clock.Fixed(instant.toKotlinInstant())
    }

    "configuration" {
        val configuration = SupremeConfiguration(ios, null, clock, Duration.ofMinutes(-3))
        configuration.clock.timeSource.now() shouldBe instant.toKotlinInstant()
        configuration.verificationTimeOffset shouldBe (-3).minutes
    }
}
