@file:JvmMultifileClass
@file:JvmName("RobotoKt")

package at.asitplus.attestation.android

import at.asitplus.KmmResult
import at.asitplus.attestation.android.exceptions.AttestationValueException
import at.asitplus.attestation.android.exceptions.CertificateInvalidException
import at.asitplus.attestation.android.exceptions.RevocationException
import at.asitplus.catching
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.toKmpCertificate
import kotlinx.coroutines.runBlocking
import java.security.cert.X509Certificate
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Instant

/*
 * JVM-only Roboto API for Kotlin callers: JCA overloads and blocking variants.
 * Java callers use the blocking methods of Roboto itself, which Kotlin callers do not see.
 */

/**
 * Packs
 * * the current configuration
 * * the passed attestation proof
 * * the passed date
 *
 * into a serializable data structure for easy debugging
 */
@Deprecated(
    "Use the overload taking a Signum CertificateChain.",
    ReplaceWith("collectDebugInfo(certificates.map { it.toKmpCertificate() }, expectedChallenge, verificationDate)", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
@JvmName("collectDebugInfoSuspending")
suspend fun Roboto.collectDebugInfo(
    certificates: List<X509Certificate>,
    expectedChallenge: ByteArray,
    verificationDate: Instant = Clock.System.now(),
) = collectDebugInfo(
    certificates.map { it.toKmpCertificate() },
    expectedChallenge,
    verificationDate,
)

/**
 * Verifies Android Key attestation Implements in accordance with https://developer.android.com/training/articles/security-key-attestation.
 * Checks are performed according to the properties set in the [Roboto.attestationConfiguration].
 *
 * @See [AndroidAttestationConfiguration] for details on what is and is not checked.
 *
 *
 * @return `KmmResult<List<X509Certificate>>`. Failures contain a subclass of [at.asitplus.attestation.android.exceptions.AndroidAttestationException]:
 * * AttestationValueException if a property fails to verify according to the current configuration
 * * RevocationException if a certificate has been revoked
 * * CertificateInvalidException if certificates fail to verify
 *
 */
@Deprecated(
    "Use the overload taking a Signum CertificateChain.",
    ReplaceWith("verify(certificates.map { it.toKmpCertificate() }, verificationDate, expectedChallenge)", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
@Throws(AttestationValueException::class, CertificateInvalidException::class, RevocationException::class, CancellationException::class)
suspend fun Roboto.verify(
    certificates: List<X509Certificate>,
    verificationDate: Instant = Clock.System.now(),
    expectedChallenge: ByteArray,
): KmmResult<List<X509Certificate>> = catching {
    verify(certificates.map { it.toKmpCertificate() }, verificationDate, expectedChallenge).getOrThrow()
    certificates
}

/**
 * Blocking version of [Roboto.verifyAttestation]
 */
@Deprecated(
    "Use the overload taking a Signum CertificateChain.",
    ReplaceWith("verifyBlocking(certificates.map { it.toKmpCertificate() }, verificationDate, expectedChallenge)", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
@Suppress("DEPRECATION")
@Throws(AttestationValueException::class, CertificateInvalidException::class, RevocationException::class)
fun Roboto.verifyBlocking(
    certificates: List<X509Certificate>,
    verificationDate: Instant = Clock.System.now(),
    expectedChallenge: ByteArray
): KmmResult<List<X509Certificate>> = runBlocking { verify(certificates, verificationDate, expectedChallenge) }

@JvmName("verifyAttestationBlocking")
fun Roboto.verifyBlocking(
    certificates: CertificateChain,
    verificationDate: Instant = Clock.System.now(),
    expectedChallenge: ByteArray,
): KmmResult<CertificateChain> = runBlocking { verify(certificates, verificationDate, expectedChallenge) }

/**
 * Blocking version of [Roboto.collectDebugInfo]
 */
@Deprecated(
    "Use the overload taking a Signum CertificateChain.",
    ReplaceWith("collectDebugInfoBlocking(certificates.map { it.toKmpCertificate() }, expectedChallenge, verificationDate)", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
@Suppress("DEPRECATION")
fun Roboto.collectDebugInfoBlocking(
    certificates: List<X509Certificate>,
    expectedChallenge: ByteArray,
    verificationDate: Instant = Clock.System.now(),
) = runBlocking { collectDebugInfo(certificates, expectedChallenge, verificationDate) }

@JvmName("collectAttestationDebugInfoBlocking")
fun Roboto.collectDebugInfoBlocking(
    certificates: CertificateChain,
    expectedChallenge: ByteArray,
    verificationDate: Instant = Clock.System.now(),
) = runBlocking { collectDebugInfo(certificates, expectedChallenge, verificationDate) }
