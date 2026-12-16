package at.asitplus.attestation.supreme

import kotlin.time.Duration
import kotlin.time.Instant


/*
 * Placeholders for the Java types that back-ends pass to common classes.
 *
 * Common code knows nothing about them but their names. On the JVM they are type aliases of the real types.
 *
 * Common classes accept the internal ones only in `internal` constructors. Java can call these, Kotlin callers do not see them and use
 * the factories in the JVM sources. Makoto and Roboto do the same.
 */

/**
 * `java.time.Clock` on the JVM.
 *
 * Public, unlike the other placeholders, because [SupremeConfiguration.Clock.from] is a static method for Java callers, and
 * interfaces can only have public ones.
 */
expect abstract class JavaClock

/** `java.time.Duration` */
internal expect class JavaDuration

/** `java.time.Instant` */
internal expect class JavaInstant

internal expect fun JavaClock.toKotlin(): kotlin.time.Clock

internal expect fun JavaDuration.toKotlin(): Duration

internal expect fun JavaInstant.toKotlin(): Instant
