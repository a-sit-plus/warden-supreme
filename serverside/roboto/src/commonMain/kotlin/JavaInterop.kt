package at.asitplus.attestation.android

import at.asitplus.KmmResult
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import kotlin.time.Instant
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

/*
 * Placeholders for the Java types that Java back-ends pass to constructors and methods of common classes.
 *
 * Common code knows nothing about them but their names. On the JVM and Android they are type aliases of the real types. On all
 * other targets nobody can create an instance, so whatever takes one cannot be called.
 *
 * Common classes accept them only in `internal` constructors, and in `internal` functions with an explicit `@JvmName`. Java can
 * call both, because their names are not mangled. Kotlin callers do not see them and use the extensions of the same name
 * in the JVM sources.
 */

/** `java.security.cert.X509Certificate` */
internal expect abstract class JavaCertificate {
    abstract override fun toString(): String
}

/** `java.security.PublicKey` */
internal expect interface JavaPublicKey

/** `javax.security.auth.x500.X500Principal` */
internal expect class JavaPrincipal

/** `java.math.BigInteger` */
internal expect class JavaBigInteger

/** `java.time.YearMonth` */
internal expect class JavaYearMonth

/** `java.time.Instant` */
internal expect class JavaInstant

/** `java.util.Date` */
internal expect class JavaDate

internal expect fun JavaCertificate.toSignum(): Certificate
internal expect fun JavaPublicKey.toSignum(): SignumPublicKey
internal expect fun JavaPrincipal.toSignum(): Name

/** Lower-case hexadecimal digits, as used in revocation lists. */
internal expect fun JavaBigInteger.toHex(): String
internal expect fun JavaInstant.toKotlin(): Instant
internal expect fun JavaDate.toKotlin(): Instant

internal expect fun javaInstantNow(): JavaInstant
internal expect fun javaYearMonth(year: Int, month: Int): JavaYearMonth
internal expect val JavaYearMonth.yearNumber: Int
internal expect val JavaYearMonth.monthNumber: Int

internal expect fun Roboto.verifyForJava(
    certificates: List<JavaCertificate>, verificationDate: Instant, expectedChallenge: ByteArray,
): KmmResult<List<JavaCertificate>>

internal expect fun Roboto.collectDebugInfoForJava(
    certificates: List<JavaCertificate>, expectedChallenge: ByteArray, verificationDate: Instant,
): AndroidDebugAttestationStatement
