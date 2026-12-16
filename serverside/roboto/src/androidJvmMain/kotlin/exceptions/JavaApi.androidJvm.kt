package at.asitplus.attestation.android.exceptions

import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toKmpCertificate
import java.security.cert.X509Certificate

actual sealed interface CertificateInvalidExceptionJavaApi {
    /** [CertificateInvalidException.certificateChain] as JCA certificates. JCA types are second-class: prefer [CertificateInvalidException.certificateChain]. */
    val jcaCertificateChain: List<X509Certificate>
        get() = (this as CertificateInvalidException).certificateChain.map { it.toJcaCertificateBlocking() }

    /** [CertificateInvalidException.invalidCertificate] as JCA certificate. JCA types are second-class: prefer [CertificateInvalidException.invalidCertificate]. */
    val jcaInvalidCertificate: X509Certificate?
        get() = (this as CertificateInvalidException).invalidCertificate?.toJcaCertificateBlocking()
}

actual sealed interface RevokedJavaApi {
    /** [RevocationException.Revoked.certificateChain] as JCA certificates. JCA types are second-class: prefer [RevocationException.Revoked.certificateChain]. */
    val jcaCertificateChain: List<X509Certificate>
        get() = (this as RevocationException.Revoked).certificateChain.map { it.toJcaCertificateBlocking() }

    /** [RevocationException.Revoked.revokedCertificate] as JCA certificate. JCA types are second-class: prefer [RevocationException.Revoked.revokedCertificate]. */
    val jcaRevokedCertificate: X509Certificate
        get() = (this as RevocationException.Revoked).revokedCertificate.toJcaCertificateBlocking()
}

actual sealed class CertificateInvalidExceptionJavaFactories actual constructor() {
    @Deprecated("Pass Signum certificates instead of JCA certificates.")
    operator fun invoke(
        message: String, cause: Throwable? = null,
        certificateChain: List<X509Certificate>, invalidCertificate: X509Certificate?, reason: CertificateInvalidException.Reason,
    ): CertificateInvalidException = CertificateInvalidException(message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate(), reason)
}

actual sealed class OtherMatchingRootJavaFactories actual constructor() {
    @Deprecated("Pass Signum certificates instead of JCA certificates.")
    operator fun invoke(
        message: String, cause: Throwable? = null,
        certificateChain: List<X509Certificate>, invalidCertificate: X509Certificate?,
        rootCertStage: CertificateInvalidException.OtherMatchingRoot.Stage,
    ): CertificateInvalidException.OtherMatchingRoot = CertificateInvalidException.OtherMatchingRoot(
        message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate(), rootCertStage
    )
}

actual sealed class NoMatchingRootJavaFactories actual constructor() {
    @Deprecated("Pass Signum certificates instead of JCA certificates.")
    operator fun invoke(
        message: String, cause: Throwable? = null,
        certificateChain: List<X509Certificate>, invalidCertificate: X509Certificate?,
    ): CertificateInvalidException.NoMatchingRoot = CertificateInvalidException.NoMatchingRoot(
        message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate()
    )
}

actual sealed class InvalidRootJavaFactories actual constructor() {
    @Deprecated("Pass Signum certificates instead of JCA certificates.")
    operator fun invoke(
        message: String, cause: Throwable? = null,
        certificateChain: List<X509Certificate>, invalidCertificate: X509Certificate?, reason: CertificateInvalidException.Reason,
    ): CertificateInvalidException.InvalidRoot = CertificateInvalidException.InvalidRoot(
        message, cause, reason, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate()
    )
}

actual sealed class RevokedJavaFactories actual constructor() {
    @Deprecated("Pass Signum certificates instead of JCA certificates.")
    operator fun invoke(
        message: String?, cause: Throwable? = null,
        certificateChain: List<X509Certificate>, revokedCertificate: X509Certificate, entry: AndroidRevocationList.Entry,
    ): RevocationException.Revoked = RevocationException.Revoked(
        message, cause, certificateChain.map { it.toKmpCertificate() }, revokedCertificate.toKmpCertificate(), entry
    )
}
