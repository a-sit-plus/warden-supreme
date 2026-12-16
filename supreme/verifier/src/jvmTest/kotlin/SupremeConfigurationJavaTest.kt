package at.asitplus.attestation.supreme

import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.Makoto
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import kotlin.time.Duration.Companion.minutes
import kotlin.time.toKotlinInstant

/** Runs [SupremeConfigurationFromJava]: the constructors that only Java sees. */
val SupremeConfigurationJavaTest by matrixSuite {
    val ios = IosAttestationConfiguration(IosAttestationConfiguration.AppData("9CYHJNG644", "at.asitplus.attestation-client"))
    val instant = Instant.parse("2026-01-02T03:04:05Z")
    val clock = Clock.fixed(instant, ZoneOffset.UTC)

    "defaults" {
        SupremeConfigurationFromJava.defaults(ios) shouldBe SupremeConfiguration(ios = ios)
    }

    "Java clock and offset" {
        val fromJava = SupremeConfigurationFromJava.javaClock(ios, clock, Duration.ofMinutes(-3))
        fromJava.clock.timeSource.now() shouldBe instant.toKotlinInstant()
        fromJava.verificationTimeOffset shouldBe (-3).minutes
    }

    "fixed clock survives serialization" {
        val fromJava = SupremeConfigurationFromJava.fixedClock(ios, instant)
        fromJava shouldBe SupremeConfiguration(ios = ios, clock = SupremeConfiguration.Clock.Fixed(instant.toKotlinInstant()))
        fromJava.verificationTimeOffset shouldBe Makoto.DEFAULT_TIME_OFFSET
        SupremeConfiguration.fromJsonString(fromJava.toJsonString()) shouldBe fromJava
    }

    "adapted clock" {
        val fromJava = SupremeConfigurationFromJava.adaptedClock(ios, clock, Duration.ofMinutes(1))
        fromJava.clock.timeSource.now() shouldBe instant.toKotlinInstant()
        fromJava.verificationTimeOffset shouldBe 1.minutes
    }
}
