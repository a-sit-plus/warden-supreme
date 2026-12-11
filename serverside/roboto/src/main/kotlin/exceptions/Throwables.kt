package at.asitplus.attestation.android.exceptions

import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.attestation.android.contentEqualsIfArray
import at.asitplus.signum.indispensable.contentEqualsIfArray
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toKmpCertificate

/**
 * Base class for all well-defined Android attestation exceptions.
 * If this one is thrown, a well-defined error arose.
 */
abstract class AndroidAttestationException(message: String?, cause: Throwable?) : Throwable(message, cause) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AndroidAttestationException) return false
        return true
    }

    override fun hashCode(): Int {
        return javaClass.hashCode()
    }
}

/**
 * Thrown if neither hardware nor software attestation is enabled or configuration objects
 * are passed into incompatible verifiers.
 */
class ConfigurationException(message:String): AndroidAttestationException(message, null)


/**
 * Indicates an attestation error during App or OS attestation
 *
 * @param message the error message
 * @param cause the underlying exception
 * @param reason one of a set of well-defined [Reason]s why the attestation failed
 */
class AttestationValueException(
    message: String?, cause: Throwable? = null, val reason: Reason,
    val expectedValue: Any, val actualValue: Any?
) : AndroidAttestationException(message, cause) {

    /**
     * Possible reasons an [AttestationValueException] was thrown
     */
    enum class Reason {
        /**
         * Indicates an unlocked bootloader and/or modified system image
         */
        SYSTEM_INTEGRITY,

        /**
         * Indicates that the app was not signed by the developer (i.e. a repackaged app has been detected9
         */
        APP_SIGNER_DIGEST,

        /**
         * Indicates that "this is not the app you are looking for" (i.e. an unauthorized client is connecting to your back-end)
         */
        PACKAGE_NAME,

        /**
         * Indicates an app version mismatch (i.e. the app used is too old)
         */
        APP_VERSION,

        /**
         * Indicates an unexpected error when trying to attest an app's properties. This should never happen, but a borked
         * attestation extension in the leaf certificate could cause this.
         */
        APP_UNEXPECTED,

        /**
         * Indicates an unsupported (i.e. outdated) OS or patch level version being used.
         */
        OS_VERSION,

        /**
         * If you encounter this, you are assumed to know what it is about
         */
        ROLLBACK_RESISTANCE,

        /**
         * Happens if the challenge in the attestation record does not pass the challenge verification function
         * (which, by default, simply checks for equality)
         */
        CHALLENGE,

        /**
         * Indicates that the security level of the attestation does not match the configured one (i.e. an attestation
         * record produced in hardware being validated against a [SoftwareAttestationVerifier].
         *
         * **Note** that this reason might be shadowed by a [CertificateInvalidException] with [CertificateInvalidException.Reason.TRUST]
         * since software and hardware attestation use different trust anchors
         */
        SEC_LEVEL,


        /**
         * Indicates that the attestation statement creation time is too far off or missing
         */
        STATEMENT_TIME;

        companion object
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AttestationValueException) return false
        if (!super.equals(other)) return false

        if (reason != other.reason) return false
        if (expectedValue is Collection<*> && other.expectedValue is Collection<*>) {
            if (!expectedValue.toTypedArray().contentDeepEquals(other.expectedValue.toTypedArray())) return false
        } else {
            if (!expectedValue.contentEqualsIfArray(other.expectedValue)) return false
        }
        if (actualValue is Collection<*> && other.actualValue is Collection<*>) {
            if (!actualValue.toTypedArray().contentDeepEquals(other.actualValue.toTypedArray())) return false
        } else {
            if (!actualValue.contentEqualsIfArray(other.actualValue)) return false
        }

        return true
    }

    override fun hashCode(): Int {
        var result = super.hashCode()
        result = 31 * result + reason.hashCode()
        result = 31 * result + expectedValue.hashCode()
        result = 31 * result + (actualValue?.hashCode() ?: 0)
        return result
    }

}

/**
 * Indicates an error verifying the attestation's underlying certificate chain
 *
 * @param message the error message
 * @param cause the underlying exception
 * @param reason one of a set of well-defined [Reason]s why the attestation failed
 */
open class CertificateInvalidException(
    message: String, cause: Throwable? = null,
    val certificateChain: CertificateChain,
    val invalidCertificate: Certificate?,
    val reason: Reason
) :
    AndroidAttestationException(message, cause) {

    @Deprecated("Pass Signum certificates instead of JCA certificates.")
    constructor(
        message: String, cause: Throwable? = null,
        certificateChain: List<java.security.cert.X509Certificate>,
        invalidCertificate: java.security.cert.X509Certificate?, reason: Reason,
    ) : this(message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate(), reason)

    /** [certificateChain] as JCA certificates. JCA types are second-class: prefer [certificateChain]. */
    val jcaCertificateChain: List<java.security.cert.X509Certificate> by lazy {
        certificateChain.map { it.toJcaCertificateBlocking() }
    }

    /** [invalidCertificate] as JCA certificate. JCA types are second-class: prefer [invalidCertificate]. */
    val jcaInvalidCertificate: java.security.cert.X509Certificate? by lazy { invalidCertificate?.toJcaCertificateBlocking() }

    private val encodedChain by lazy { certificateChain.map { it.asn1.toDer() }.toTypedArray() }
    private val encodedInvalidCertificate by lazy { invalidCertificate?.asn1?.toDer() }

    /**
     * Possible reasons a [CertificateInvalidException] was thrown
     */
    enum class Reason {
        /**
         * Indicates either a borked certificate chain, or a mismatching trust anchor
         */
        TRUST,

        /**
         * Indicates that temporal invalidity of at least one certificate
         */
        TIME,

    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CertificateInvalidException) return false
        if (!super.equals(other)) return false

        if (!encodedChain.contentDeepEquals(other.encodedChain)) return false
        if (!encodedInvalidCertificate.contentEquals(other.encodedInvalidCertificate)) return false
        if (reason != other.reason) return false

        return true
    }

    override fun hashCode(): Int {
        var result = super.hashCode()
        result = 31 * result + encodedChain.contentDeepHashCode()
        result = 31 * result + (encodedInvalidCertificate?.contentHashCode() ?: 0)
        result = 31 * result + reason.hashCode()
        return result
    }


    class OtherMatchingRoot(
        message: String,
        cause: Throwable? = null,
        certificateChain: CertificateChain,
        invalidCertificate: Certificate?,
        val rootCertStage: Stage
    ) : CertificateInvalidException(message, cause, certificateChain, invalidCertificate, reason = Reason.TRUST) {
        @Deprecated("Pass Signum certificates instead of JCA certificates.")
        constructor(
            message: String, cause: Throwable? = null,
            certificateChain: List<java.security.cert.X509Certificate>,
            invalidCertificate: java.security.cert.X509Certificate?, rootCertStage: Stage,
        ) : this(message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate(), rootCertStage)

        enum class Stage {
            SOFTWARE,
            HARDWARE,
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is OtherMatchingRoot) return false
            if (!super.equals(other)) return false

            if (rootCertStage != other.rootCertStage) return false

            return true
        }

        override fun hashCode(): Int {
            var result = super.hashCode()
            result = 31 * result + rootCertStage.hashCode()
            return result
        }
    }


    class NoMatchingRoot(
        message: String,
        cause: Throwable? = null,
        certificateChain: CertificateChain,
        invalidCertificate: Certificate?,
    ) : CertificateInvalidException(message, cause, certificateChain, invalidCertificate, reason = Reason.TRUST) {
        @Deprecated("Pass Signum certificates instead of JCA certificates.")
        constructor(
            message: String, cause: Throwable? = null,
            certificateChain: List<java.security.cert.X509Certificate>,
            invalidCertificate: java.security.cert.X509Certificate?,
        ) : this(message, cause, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate())


        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is NoMatchingRoot) return false
            if (!super.equals(other)) return false
            return true
        }
    }

    class InvalidRoot(
        message: String,
        cause: Throwable? = null,
        reason: Reason,
        certificateChain: CertificateChain,
        invalidCertificate: Certificate?,
    ) : CertificateInvalidException(message, cause, certificateChain, invalidCertificate, reason) {
        @Deprecated("Pass Signum certificates instead of JCA certificates.")
        constructor(
            message: String, cause: Throwable? = null,
            certificateChain: List<java.security.cert.X509Certificate>,
            invalidCertificate: java.security.cert.X509Certificate?, reason: Reason,
        ) : this(message, cause, reason, certificateChain.map { it.toKmpCertificate() }, invalidCertificate?.toKmpCertificate())


        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is InvalidRoot) return false
            if (!super.equals(other)) return false
            return true
        }
    }
}

/**
 * Indicates an attestation error due to revocation or inability to fetch a revocation list
 * @param message the error message
 * @param cause the underlying exception
 * @param reason one of a set of well-defined [Reason]s why the attestation failed
 */
sealed class RevocationException(message: String?, cause: Throwable? = null, val reason: Reason) :
    AndroidAttestationException(message, cause) {

    /**
     * Possible reasons, a [RevocationException] was thrown
     */
    enum class Reason {

        /**
         * Indicates an error fetching the revocation list.
         */
        LIST_UNAVAILABLE,

        /**
         * Indicates that a certificate on the chain was revoked or suspended.
         */
        REVOKED
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RevocationException) return false
        if (!super.equals(other)) return false

        if (reason != other.reason) return false

        return true
    }

    override fun hashCode(): Int {
        var result = super.hashCode()
        result = 31 * result + reason.hashCode()
        return result
    }

    class ListUnavailable(message: String?, cause: Throwable? = null) :
        RevocationException(message, cause, Reason.LIST_UNAVAILABLE) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ListUnavailable) return false
            if (!super.equals(other)) return false
            return true
        }

    }

    class Revoked(
        message: String?,
        cause: Throwable? = null,
        val certificateChain: CertificateChain,
        val revokedCertificate: Certificate,
        val entry: AndroidRevocationList.Entry,
    ) : RevocationException(message, cause, Reason.REVOKED) {
        @Deprecated("Pass Signum certificates instead of JCA certificates.")
        constructor(
            message: String?, cause: Throwable? = null,
            certificateChain: List<java.security.cert.X509Certificate>,
            revokedCertificate: java.security.cert.X509Certificate, entry: AndroidRevocationList.Entry,
        ) : this(message, cause, certificateChain.map { it.toKmpCertificate() }, revokedCertificate.toKmpCertificate(), entry)

        /** [certificateChain] as JCA certificates. JCA types are second-class: prefer [certificateChain]. */
        val jcaCertificateChain: List<java.security.cert.X509Certificate> by lazy {
            certificateChain.map { it.toJcaCertificateBlocking() }
        }

        /** [revokedCertificate] as JCA certificate. JCA types are second-class: prefer [revokedCertificate]. */
        val jcaRevokedCertificate: java.security.cert.X509Certificate by lazy { revokedCertificate.toJcaCertificateBlocking() }

        private val encodedChain by lazy { certificateChain.map { it.asn1.toDer() }.toTypedArray() }
        private val encodedCertificate by lazy { revokedCertificate.asn1.toDer() }
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Revoked) return false
            if (!super.equals(other)) return false

            if (!encodedChain.contentDeepEquals(other.encodedChain)) return false
            if (!encodedCertificate.contentEquals(other.encodedCertificate)) return false
            if (entry != other.entry) return false

            return true
        }

        override fun hashCode(): Int {
            var result = super.hashCode()
            result = 31 * result + encodedChain.contentDeepHashCode()
            result = 31 * result + encodedCertificate.contentHashCode()
            result = 31 * result + entry.hashCode()
            return result
        }
    }
}
