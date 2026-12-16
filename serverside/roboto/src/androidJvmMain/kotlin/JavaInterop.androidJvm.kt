package at.asitplus.attestation.android

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.toPublicKey
import kotlinx.coroutines.runBlocking
import kotlin.time.Instant
import kotlin.time.toKotlinInstant
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

internal actual typealias JavaCertificate = java.security.cert.X509Certificate
internal actual typealias JavaPublicKey = java.security.PublicKey
internal actual typealias JavaPrincipal = javax.security.auth.x500.X500Principal
internal actual typealias JavaBigInteger = java.math.BigInteger
internal actual typealias JavaYearMonth = java.time.YearMonth
internal actual typealias JavaInstant = java.time.Instant
internal actual typealias JavaDate = java.util.Date

internal actual fun JavaCertificate.toSignum(): Certificate = toKmpCertificate()
internal actual fun JavaPublicKey.toSignum(): SignumPublicKey = toPublicKey()
internal actual fun JavaPrincipal.toSignum(): Name = Name.fromAsn1(encoded)
internal actual fun JavaBigInteger.toHex(): String = toString(16).lowercase()
internal actual fun JavaInstant.toKotlin(): Instant = toKotlinInstant()
internal actual fun JavaDate.toKotlin(): Instant = Instant.fromEpochMilliseconds(time)

internal actual fun javaInstantNow(): JavaInstant = java.time.Instant.now()
internal actual fun javaYearMonth(year: Int, month: Int): JavaYearMonth = java.time.YearMonth.of(year, month)
internal actual val JavaYearMonth.yearNumber: Int get() = year
internal actual val JavaYearMonth.monthNumber: Int get() = monthValue

internal actual fun Roboto.verifyForJava(
    certificates: List<JavaCertificate>, verificationDate: Instant, expectedChallenge: ByteArray,
): KmmResult<List<JavaCertificate>> = catching {
    runBlocking { verify(certificates.map { it.toSignum() }, verificationDate, expectedChallenge) }.getOrThrow()
    certificates
}

internal actual fun Roboto.collectDebugInfoForJava(
    certificates: List<JavaCertificate>, expectedChallenge: ByteArray, verificationDate: Instant,
): AndroidDebugAttestationStatement =
    runBlocking { collectDebugInfo(certificates.map { it.toSignum() }, expectedChallenge, verificationDate) }
