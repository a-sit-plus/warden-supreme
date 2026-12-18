package at.asitplus.attestation

import org.slf4j.LoggerFactory
import java.security.PublicKey
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException

internal actual fun Throwable.isPlatformCertificateException(): Boolean = this is CertificateException

internal actual fun Throwable.equalsCertPathError(other: Throwable): Boolean? {
    if (this !is CertPathValidatorException) return null
    if (other !is CertPathValidatorException) return false
    return reason == other.reason && certPath == other.certPath && index == other.index
}

internal actual fun encodedPlatformKey(key: Any): ByteArray? = (key as? PublicKey)?.encoded

internal actual val log: Log = object : Log {
    private val logger = LoggerFactory.getLogger(Makoto::class.java)
    override fun debug(message: String) = logger.debug(message)
    override fun warn(message: String) = logger.warn(message)
}
