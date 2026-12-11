package at.asitplus.attestation


import at.asitplus.attestation.android.*
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toKmpCertificate
import ch.veehait.devicecheck.appattest.assertion.Assertion
import ch.veehait.devicecheck.appattest.attestation.ValidatedAttestation
import com.google.android.attestation.ParsedAttestationRecord
import java.security.PublicKey
import java.security.cert.X509Certificate
import at.asitplus.attestation.AttestationException as AttException


/**
 * The outcome of attestation verification. Every outcome except [Error] is a [Kind], which carries any public key
 * bound by the verification.
 */
sealed class AttestationResult {
    override fun toString() = "AttestationResult::$details"
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AttestationResult) return false

        if (details != other.details) return false

        return true
    }

    abstract val platform: Platform

    override fun hashCode(): Int {
        return details.hashCode()
    }

    protected abstract val details: String

    /** A non-error outcome: [Android] or [IOS]. */
    sealed interface Kind {
        /**
         * The Signum public key bound by key attestation, or null when only the attestation was verified without binding a key.
         * Not part of [equals], as it is fully determined by the attested data.
         */
        val attestedPublicKey: SignumPublicKey?
    }
    sealed interface Verified : Kind

    @DisabledAttestation
    sealed interface NOOP : Kind

    /**
     * Converts a key verification outcome to the legacy JCA representation.
     * For Android, the key is taken from the JCA leaf certificate, so it is the same JCA key type legacy integrations received.
     */
    @Suppress("DEPRECATION")
    fun toJcaKeyAttestation(): KeyAttestation<PublicKey> = when (this) {
        is Error -> KeyAttestation(null, this)
        is Android -> KeyAttestation(requireAttestedKey().let { leafCertificate.publicKey }, this)
        is IOS -> KeyAttestation(requireAttestedKey().toJcaPublicKey(), this)
    }

    private fun Kind.requireAttestedKey() =
        checkNotNull(attestedPublicKey) { "This result does not carry an attested public key" }

    /**
     * Successful Android Key Attestation result. [certificateChain] contains the attested certificate.
     *
     * All attested information in [androidAttestationExtension] is available for further processing, should this be desired.
     */
    @Suppress("MemberVisibilityCanBePrivate")
    abstract class Android protected constructor(
        val certificateChain: CertificateChain,
        override val attestedPublicKey: SignumPublicKey?,
    ) : AttestationResult(), Kind {
        @Deprecated("Pass a CertificateChain to the Signum constructor.")
        constructor(attestationCertificateChain: List<X509Certificate>) :
            this(attestationCertificateChain.map { it.toKmpCertificate() }, null)

        @Deprecated("Use certificateChain for Signum certificates.")
        val attestationCertificateChain: List<X509Certificate> by lazy {
            certificateChain.map { it.toJcaCertificateBlocking() }
        }

        override val platform get() = Platform.ANDROID

        protected abstract val androidDetails: String
        override val details: String by lazy { "Android::$androidDetails" }

        /** Note: this will fail when using the [NoopAttestationService] with an unparsable chain! */
        @Deprecated(
            "Uses legacy Google parser, will be removed at some point (no ETA yet)",
            replaceWith = ReplaceWith("androidAttestationExtension")
        )
        @Suppress("DEPRECATION")
        open val attestationRecord: ParsedAttestationRecord by lazy {
            catchingUnwrapped { ParsedAttestationRecord.createParsedAttestationRecord(attestationCertificateChain) }
                .getOrNull()!!
        }

        private val attested by lazy {
            certificateChain.attestationClosestToRoot()
                ?: throw IllegalStateException("No Android attestation extension present in certificate chain")
        }

        /**
         * The attestation extension present in the certificate that actually carries the attestation
         * record. When multiple certificates in the chain contain an attestation extension, this is
         * the one closest to the root, matching the verifier's parsing strategy.
         */
        val androidAttestationExtension: AttestationKeyDescription get() = attested.value

        /**
         * The certificate from [certificateChain] whose attestation extension was used for
         * verification. This is the certificate closest to the root that still carries the Android
         * attestation extension.
         */
        val attestedCertificate: Certificate get() = certificateChain[attested.index]

        val leaf: Certificate
            get() = certificateChain.firstOrNull()
                ?: throw IllegalStateException("Android attestation certificate chain is empty")

        @Suppress("DEPRECATION")
        @Deprecated("Use attestedCertificate for the Signum certificate.")
        val attestationCertificateClosestToRoot: X509Certificate
            get() = attestationCertificateChain[attested.index]

        @Suppress("DEPRECATION")
        @Deprecated("Use leaf for the Signum certificate.")
        val leafCertificate: X509Certificate
            get() = attestationCertificateChain.firstOrNull()
                ?: throw IllegalStateException("Android attestation certificate chain is empty")

        val isLeafAttestationCertificate: Boolean get() = attested.index == 0

        @DisabledAttestation
        class NOOP internal constructor(certificateChain: CertificateChain, attestedPublicKey: SignumPublicKey?) :
            Android(certificateChain, attestedPublicKey), AttestationResult.NOOP {
            internal constructor(attestationCertificateChain: List<ByteArray>) : this(
                attestationCertificateChain.mapNotNull { catchingUnwrapped { Certificate.fromAsn1(it) }.getOrNull() }, null,
            )

            override val androidDetails = "NOOP"
        }

        class Verified internal constructor(certificateChain: CertificateChain, attestedPublicKey: SignumPublicKey?) :
            Android(certificateChain, attestedPublicKey), AttestationResult.Verified {

            @Deprecated(
                "Use fromCertificateChain with Signum certificates.",
                ReplaceWith(
                    "AttestationResult.Android.Verified.fromCertificateChain(attestationCertificateChain.map { it.toKmpCertificate() })",
                    "at.asitplus.attestation.AttestationResult", "at.asitplus.signum.indispensable.toKmpCertificate",
                ),
            )
            constructor(attestationCertificateChain: List<X509Certificate>) :
                this(attestationCertificateChain.map { it.toKmpCertificate() }, null)

            companion object {
                @JvmStatic
                fun fromCertificateChain(certificateChain: CertificateChain): Verified = Verified(certificateChain, null)
            }

            override val androidDetails =
                buildString {
                    append("Verified(keyMaster security level: ")
                    append(androidAttestationExtension.keymasterSecurityLevel.name)
                    append(", attestation security level: ")
                    append(androidAttestationExtension.attestationSecurityLevel.name)
                    append(", ")
                    val key = attestedCertificate.publicKey
                    append(when (key) {
                        is EcdsaPublicKey -> "EC"
                        is RsaPublicKey -> "RSA"
                        else -> key::class.simpleName
                    })
                    append(" public key: ")
                    append(key.asn1.toDer().encodeBase64())
                    append(
                        androidAttestationExtension.softwareEnforced.attestationApplicationId?.let { app ->
                            ", packageInfos: ${
                                when (app) {
                                    is AttestationValue.Failure<*> -> app
                                    is AttestationValue.Success<AuthorizationList.AttestationApplicationId> ->
                                        //@formatter:off
                                        app.value.packageInfos.joinToString(prefix = "[", postfix = "]") { "${it.packageName}:${it.version}" }
                                        //@formatter:on
                                }
                            }"
                        }
                    )
                }
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Android) return false

            if (certificateChain.size != other.certificateChain.size || certificateChain.indices.any {
                    !certificateChain[it].asn1.toDer().contentEquals(other.certificateChain[it].asn1.toDer())
                }) return false
            if (androidDetails != other.androidDetails) return false

            return true
        }

        override fun hashCode(): Int {
            var result = certificateChain.map { it.asn1.toDer().contentHashCode() }.hashCode()
            result = 31 * result + androidDetails.hashCode()
            return result
        }
    }


    /**
     * Successful iOS attestation. Typed key verification binds the application key through the attested client data.
     * The [Makoto], returns [IOS.Verified], also setting [IOS.Verified.attestation].
     * The [NoopAttestationService] returns [IOS.NOOP] (which is useful to as it enables skipping any
     * and all attestation checks for unit testing, when used with dependency injection, for example).
     */
    @Suppress("MemberVisibilityCanBePrivate")
    abstract class IOS internal constructor(
        val clientData: ByteArray?,
        override val attestedPublicKey: SignumPublicKey?,
    ) : AttestationResult(), Kind {
        constructor(clientData: ByteArray?) : this(clientData, null)

        abstract val iosDetails: String
        override val details: String by lazy { "iOS::$iosDetails" }
        override val platform get() = Platform.IOS

        class Verified internal constructor(
            val attestation: ValidatedAttestation,
            val iosVersion: ParsedVersions,
            val assertedClientData: Pair<ByteArray, Assertion>?,
            attestedPublicKey: SignumPublicKey?,
        ) : IOS(assertedClientData?.first, attestedPublicKey), AttestationResult.Verified {
            constructor(
                attestation: ValidatedAttestation,
                iosVersion: ParsedVersions,
                assertedClientData: Pair<ByteArray, Assertion>?,
            ) : this(attestation, iosVersion, assertedClientData, null)

            override val iosDetails =
                "Verified(${attestation.certificate.publicKey.algorithm} public key: ${attestation.certificate.publicKey.encoded.encodeBase64()}, " +
                        "iOS version: (semVer=${iosVersion.first}, buildNumber=[${iosVersion.second}]), app: ${attestation.receipt.payload.appId}"
        }

        @DisabledAttestation
        class NOOP internal constructor(clientData: ByteArray?, attestedPublicKey: SignumPublicKey?) :
            IOS(clientData, attestedPublicKey), AttestationResult.NOOP {
            constructor(clientData: ByteArray?) : this(clientData, null)

            override val iosDetails = "NOOP"
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is IOS) return false

            if (clientData != null) {
                if (other.clientData == null) return false
                if (!clientData.contentEquals(other.clientData)) return false
            } else if (other.clientData != null) return false
            if (iosDetails != other.iosDetails) return false

            return true
        }

        override fun hashCode(): Int {
            var result = clientData?.contentHashCode() ?: 0
            result = 31 * result + iosDetails.hashCode()
            return result
        }


    }

    /**
     * Represents an attestation verification failure. Always contains an  [explanation] about what went wrong.
     */
    class Error(val explanation: String, val cause: AttException) : AttestationResult() {
        override val details = "Error($explanation, Cause: ${cause::class.qualifiedName})"
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Error) return false

            if (explanation != other.explanation) return false
            if (cause != other.cause) return false
            if (details != other.details) return false

            return true
        }
        override val platform get() = cause.platform

        override fun hashCode(): Int {
            var result = explanation.hashCode()
            result = 31 * result + cause.hashCode()
            result = 31 * result + details.hashCode()
            return result
        }
    }
}

/**
 * Result type returned by [AttestationService.verifyKeyAttestation].
 * [attestedPublicKey] contains an attested public key if attestation was successful (null otherwise)
 * [details] contains the detailed attestation result (see [AttestationResult] for more details)
 *
 */
@ConsistentCopyVisibility
data class KeyAttestation<T : PublicKey> internal constructor(
    val attestedPublicKey: T?,
    val details: AttestationResult
) {
    val isSuccess get() = attestedPublicKey != null

    val platform: Platform get() = details.platform

    override fun toString() = "Key$details"

    @Suppress("UNUSED")
    inline fun <R> fold(
        onError: (AttestationResult.Error) -> R,
        onSuccess: (T, AttestationResult.Verified?) -> R
    ): R = if (isSuccess) onSuccess(attestedPublicKey!!, details as? AttestationResult.Verified)
    else onError(details as AttestationResult.Error)


    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyAttestation<*>) return false

        if (!attestedPublicKey?.encoded.contentEquals(other.attestedPublicKey?.encoded)) return false
        if (details != other.details) return false

        return true
    }

    override fun hashCode(): Int {
        var result = attestedPublicKey?.encoded?.contentHashCode() ?: 0
        result = 31 * result + details.hashCode()
        return result
    }
}

/** The attestation extension closest to the root, together with the index of the certificate carrying it. */
internal fun CertificateChain.attestationClosestToRoot(): IndexedValue<AttestationKeyDescription>? =
    indices.reversed().firstNotNullOfOrNull { i -> get(i).androidAttestationExtension?.let { IndexedValue(i, it) } }
