package at.asitplus.attestation

/** Whether this is the platform's own certificate error, which Warden reports as a lack of trust. */
internal expect fun Throwable.isPlatformCertificateException(): Boolean

/**
 * Compares the platform's own certificate path errors, which lack a sensible `equals`.
 * `null` if this is no such error.
 */
internal expect fun Throwable.equalsCertPathError(other: Throwable): Boolean?

/** The encoded form of a platform-specific public key, or `null` if [key] is none. */
internal expect fun encodedPlatformKey(key: Any): ByteArray?

internal interface Log {
    fun debug(message: String)
    fun warn(message: String)
}

internal expect val log: Log
