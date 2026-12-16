package at.asitplus.attestation

import at.asitplus.signum.indispensable.pki.Certificate
import kotlin.time.Clock
import kotlin.time.Duration

/*
 * Placeholders for the Java types that Java back-ends pass to constructors of common classes. Constructors cannot be inherited, so
 * the supertypes in JavaApi.kt, which add methods with Java types, do not help here.
 *
 * Common code knows nothing about them but their names. On the JVM they are type aliases of the real types.
 *
 * Common classes accept them only in `internal` constructors. Java can call these, Kotlin callers do not see them and use the
 * functions of the same name in the JVM sources, or the factories of the companion objects. Roboto does the same.
 */

/** `java.security.cert.X509Certificate` */
internal expect abstract class JavaCertificate {
    abstract override fun toString(): String
}

/** `java.time.Duration` */
internal expect class JavaDuration

/** `java.time.Clock` */
internal expect abstract class JavaClock

internal expect fun JavaDuration.toKotlin(): Duration

internal expect fun JavaClock.toKotlin(): Clock

internal expect fun JavaCertificate.toSignum(): Certificate
