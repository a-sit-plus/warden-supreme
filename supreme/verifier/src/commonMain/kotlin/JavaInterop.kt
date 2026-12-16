package at.asitplus.attestation.supreme

import kotlin.time.Duration
import kotlin.time.Instant


/*
 * Placeholders for the Java types that Java back-ends pass to constructors and methods of common classes.
 *
 * Common code knows nothing about them but their names. On the JVM they are type aliases of the real types.
 *
 * Common classes accept them only in `internal` constructors, and in `internal` functions with an explicit `@JvmName`. Java can
 * call both, because their names are not mangled. Kotlin callers do not see them and use the functions of the same name
 * in the JVM sources. Makoto and Roboto do the same.
 */

/** `java.time.Clock` */
internal expect abstract class JavaClock

/** `java.time.Duration` */
internal expect class JavaDuration

/** `java.time.Instant` */
internal expect class JavaInstant

internal expect fun JavaClock.toKotlin(): kotlin.time.Clock

internal expect fun JavaDuration.toKotlin(): Duration

internal expect fun JavaInstant.toKotlin(): Instant
