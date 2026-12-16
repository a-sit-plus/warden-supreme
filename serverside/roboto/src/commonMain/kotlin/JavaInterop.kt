package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

/*
 * Placeholders for the Java types that Java back-ends pass to constructors of common classes. Constructors cannot be inherited, so
 * the supertypes in JavaApi.kt, which add methods with Java types, do not help here.
 *
 * Common code knows nothing about them but their names. On the JVM and Android they are type aliases of the real types. On all
 * other targets nobody can create an instance, so whatever takes one cannot be called.
 *
 * Common classes accept them only in `internal` constructors. Java can call these, Kotlin callers do not see them and use the
 * factories of the companion objects.
 */

/** `java.security.cert.X509Certificate` */
internal expect abstract class JavaCertificate {
    abstract override fun toString(): String
}

/** `java.security.PublicKey` */
internal expect interface JavaPublicKey

/** `javax.security.auth.x500.X500Principal` */
internal expect class JavaPrincipal

/** `java.time.YearMonth` */
internal expect class JavaYearMonth

internal expect fun JavaCertificate.toSignum(): Certificate
internal expect fun JavaPublicKey.toSignum(): SignumPublicKey
internal expect fun JavaPrincipal.toSignum(): Name

internal expect val JavaYearMonth.yearNumber: Int
internal expect val JavaYearMonth.monthNumber: Int
