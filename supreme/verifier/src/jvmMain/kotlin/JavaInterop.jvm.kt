package at.asitplus.attestation.supreme

import at.asitplus.attestation.toKotlinClock
import kotlin.time.Duration
import kotlin.time.Instant
import kotlin.time.toKotlinDuration
import kotlin.time.toKotlinInstant

internal actual typealias JavaClock = java.time.Clock
internal actual typealias JavaDuration = java.time.Duration
internal actual typealias JavaInstant = java.time.Instant

internal actual fun JavaClock.toKotlin(): kotlin.time.Clock = toKotlinClock()

internal actual fun JavaDuration.toKotlin(): Duration = toKotlinDuration()

internal actual fun JavaInstant.toKotlin(): Instant = toKotlinInstant()
