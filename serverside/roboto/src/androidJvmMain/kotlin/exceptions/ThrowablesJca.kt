@file:JvmName("ThrowablesJca")

package at.asitplus.attestation.android.exceptions

import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toKmpCertificate
import java.security.cert.X509Certificate

/** [CertificateInvalidException.certificateChain] as JCA certificates. JCA types are second-class: prefer [CertificateInvalidException.certificateChain]. */
val CertificateInvalidException.jcaCertificateChain: List<X509Certificate>
    get() = certificateChain.map { it.toJcaCertificateBlocking() }

/** [CertificateInvalidException.invalidCertificate] as JCA certificate. JCA types are second-class: prefer [CertificateInvalidException.invalidCertificate]. */
val CertificateInvalidException.jcaInvalidCertificate: X509Certificate?
    get() = invalidCertificate?.toJcaCertificateBlocking()

/** [RevocationException.Revoked.certificateChain] as JCA certificates. JCA types are second-class: prefer [RevocationException.Revoked.certificateChain]. */
val RevocationException.Revoked.jcaCertificateChain: List<X509Certificate>
    get() = certificateChain.map { it.toJcaCertificateBlocking() }

/** [RevocationException.Revoked.revokedCertificate] as JCA certificate. JCA types are second-class: prefer [RevocationException.Revoked.revokedCertificate]. */
val RevocationException.Revoked.jcaRevokedCertificate: X509Certificate
    get() = revokedCertificate.toJcaCertificateBlocking()

@Deprecated("Pass Signum certificates instead of JCA certificates.")
operator fun CertificateInvalidException.Companion.invoke(
    message: String, cause: Throwable? = null,
    certificateChain: List<X509Certificate>,
    invalidCertificate: X509Certificate?, reason: CertificateInvalidException.Reason,
) = CertificateInvalidException(message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate(), reason)

@Deprecated("Pass Signum certificates instead of JCA certificates.")
operator fun CertificateInvalidException.OtherMatchingRoot.Companion.invoke(
    message: String, cause: Throwable? = null,
    certificateChain: List<X509Certificate>,
    invalidCertificate: X509Certificate?, rootCertStage: CertificateInvalidException.OtherMatchingRoot.Stage,
) = CertificateInvalidException.OtherMatchingRoot(
    message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate(), rootCertStage
)

@Deprecated("Pass Signum certificates instead of JCA certificates.")
operator fun CertificateInvalidException.NoMatchingRoot.Companion.invoke(
    message: String, cause: Throwable? = null,
    certificateChain: List<X509Certificate>,
    invalidCertificate: X509Certificate?,
) = CertificateInvalidException.NoMatchingRoot(
    message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate()
)

@Deprecated("Pass Signum certificates instead of JCA certificates.")
operator fun CertificateInvalidException.InvalidRoot.Companion.invoke(
    message: String, cause: Throwable? = null,
    certificateChain: List<X509Certificate>,
    invalidCertificate: X509Certificate?, reason: CertificateInvalidException.Reason,
) = CertificateInvalidException.InvalidRoot(
    message, cause, reason, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate()
)

@Deprecated("Pass Signum certificates instead of JCA certificates.")
operator fun RevocationException.Revoked.Companion.invoke(
    message: String?, cause: Throwable? = null,
    certificateChain: List<X509Certificate>,
    revokedCertificate: X509Certificate, entry: AndroidRevocationList.Entry,
) = RevocationException.Revoked(
    message, cause, certificateChain.map { it.toKmpCertificate() }, revokedCertificate.toKmpCertificate(), entry
)
