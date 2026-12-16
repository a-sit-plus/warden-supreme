package at.asitplus.attestation.android

import at.asitplus.KmmResult
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import kotlin.time.Instant
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

// Nobody can create instances of these types, so nothing below can ever be called.

internal actual abstract class JavaCertificate private constructor() {
    actual abstract override fun toString(): String
}

internal actual interface JavaPublicKey
internal actual class JavaPrincipal private constructor()
internal actual class JavaBigInteger private constructor()
internal actual class JavaYearMonth private constructor()
internal actual class JavaInstant private constructor()
internal actual class JavaDate private constructor()

private fun unavailable(): Nothing = throw UnsupportedOperationException("Java types exist only on the JVM and Android")

internal actual fun JavaCertificate.toSignum(): Certificate = unavailable()
internal actual fun JavaPublicKey.toSignum(): SignumPublicKey = unavailable()
internal actual fun JavaPrincipal.toSignum(): Name = unavailable()
internal actual fun JavaBigInteger.toHex(): String = unavailable()
internal actual fun JavaInstant.toKotlin(): Instant = unavailable()
internal actual fun JavaDate.toKotlin(): Instant = unavailable()

internal actual fun javaInstantNow(): JavaInstant = unavailable()
internal actual fun javaYearMonth(year: Int, month: Int): JavaYearMonth = unavailable()
internal actual val JavaYearMonth.yearNumber: Int get() = unavailable()
internal actual val JavaYearMonth.monthNumber: Int get() = unavailable()

internal actual fun Roboto.verifyForJava(
    certificates: List<JavaCertificate>, verificationDate: Instant, expectedChallenge: ByteArray,
): KmmResult<List<JavaCertificate>> = unavailable()

internal actual fun Roboto.collectDebugInfoForJava(
    certificates: List<JavaCertificate>, expectedChallenge: ByteArray, verificationDate: Instant,
): AndroidDebugAttestationStatement = unavailable()
