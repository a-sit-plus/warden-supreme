@file:JvmMultifileClass
@file:JvmName("RobotoKt")

package at.asitplus.attestation.android

import at.asitplus.KmmResult
import at.asitplus.attestation.android.exceptions.AttestationValueException
import at.asitplus.attestation.android.exceptions.CertificateInvalidException
import at.asitplus.attestation.android.exceptions.RevocationException
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.toKmpCertificate
import kotlinx.coroutines.runBlocking
import java.security.cert.X509Certificate
import kotlin.time.Clock
import kotlin.time.Instant

/*
 * Blocking variants for Kotlin callers on the JVM. Java callers use the blocking methods Roboto inherits from RobotoJavaApi, which
 * Kotlin callers do not see.
 */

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
