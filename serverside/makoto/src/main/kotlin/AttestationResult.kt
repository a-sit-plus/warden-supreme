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
 * The outcome of attestation verification, including any public key bound by the verification.
 */
sealed class AttestationResult(
    /** The bound Signum key from key attestation, or null when the result carries no key. */
    val attestedPublicKey: SignumPublicKey? = null,
) {
    override fun toString() = "AttestationResult::$details)"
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

    sealed interface Kind
    sealed interface Verified : Kind

    @DisabledAttestation
    sealed interface NOOP : Kind

    @OptIn(DisabledAttestation::class)
    internal fun withAttestedPublicKey(key: SignumPublicKey?): AttestationResult =
        if (key == attestedPublicKey) this else when (this) {
            is Android.Verified -> Android.Verified(certificateChain, javaCertificates, key)
            is Android.NOOP -> Android.NOOP(certificateChain, javaCertificates, key)
            is IOS.Verified -> IOS.Verified(attestation, iosVersion, assertedClientData, key)
            is IOS.NOOP -> IOS.NOOP(clientData, key)
            else -> error("Cannot attach an attested public key to ${this::class.simpleName}")
        }

    /** Converts a key verification outcome to the legacy JCA representation. */
    @Suppress("DEPRECATION")
    fun toJcaKeyAttestation(): KeyAttestation<PublicKey> {
        check(attestedPublicKey != null || this is Error) { "This result does not carry an attested public key" }
        val legacyDetails = withAttestedPublicKey(null)
        val key = attestedPublicKey?.let { key ->
            (legacyDetails as? Android)
                ?.takeIf { it.certificateChain.firstOrNull()?.publicKey == key }
                ?.leafCertificate?.publicKey ?: key.toJcaPublicKey()
        }
        return KeyAttestation(key, legacyDetails)
    }

    /**
     * Successful Android Key Attestation result. [certificateChain] contains the attested certificate.
     *
     * All attested information in [attestationRecord] is available for further processing, should this be desired.
     * Note: this will fail when using the [NoopAttestationService]!
     */
    @Suppress("MemberVisibilityCanBePrivate")
    abstract class Android protected constructor(
        val certificateChain: CertificateChain,
        internal val javaCertificates: List<X509Certificate>?,
        attestedPublicKey: SignumPublicKey?,
    ) : AttestationResult(attestedPublicKey) {
        protected constructor(certificateChain: CertificateChain, javaCertificates: List<X509Certificate>?) :
            this(certificateChain, javaCertificates, null)

        @Deprecated("Pass a CertificateChain to the Signum constructor.")
        constructor(attestationCertificateChain: List<X509Certificate>) :
            this(attestationCertificateChain.map { it.toKmpCertificate() }, attestationCertificateChain)

        @Deprecated("Use certificateChain for Signum certificates.")
        val attestationCertificateChain: List<X509Certificate> by lazy {
            javaCertificates ?: certificateChain.map { it.toJcaCertificateBlocking() }
        }

        override val platform get() = Platform.ANDROID

        protected abstract val androidDetails: String
        override val details: String by lazy { "Android::$androidDetails" }

        @Deprecated(
            "Uses legacy Google parser, will be removed at some point (no ETA yet)",
            replaceWith = ReplaceWith("androidAttestationExtension")
        )
        abstract val attestationRecord: ParsedAttestationRecord

        /**
         * The attestation extension present in the certificate that actually carries the attestation
         * record. When multiple certificates in the chain contain an attestation extension, this is
         * the one closest to the root, matching the verifier's parsing strategy.
         */
        val androidAttestationExtension: AttestationKeyDescription by lazy {
            attestedCertificate.androidAttestationExtension
                ?: throw IllegalStateException("No Android attestation extension present in certificate chain")
        }

        @Suppress("DEPRECATION")
        @Deprecated("Use attestedCertificate for the certificate carrying the verified attestation.",
            level = DeprecationLevel.ERROR)
        val attestationCertificate by lazy { attestationCertificateChain.first() }


        /**
         * The certificate from [certificateChain] whose attestation extension was used for
         * verification. This is the certificate closest to the root that still carries the Android
         * attestation extension.
         */
        val attestedCertificate: Certificate get() = certificateChain[attestedCertificateIndex]

        private val attestedCertificateIndex by lazy {
            certificateChain.indexOfLast { it.androidAttestationExtension != null }.also {
                check(it >= 0) { "No Android attestation extension present in certificate chain" }
            }
        }

        val leaf: Certificate
            get() = certificateChain.firstOrNull()
                ?: throw IllegalStateException("Android attestation certificate chain is empty")

        @Suppress("DEPRECATION")
        @Deprecated("Use attestedCertificate for the Signum certificate.")
        val attestationCertificateClosestToRoot: X509Certificate
            get() = attestationCertificateChain[attestedCertificateIndex]

        @Suppress("DEPRECATION")
        @Deprecated("Use leaf for the Signum certificate.")
        val leafCertificate: X509Certificate
            get() = attestationCertificateChain.firstOrNull()
                ?: throw IllegalStateException("Android attestation certificate chain is empty")

        val isLeafAttestationCertificate by lazy {
            leaf.asn1.toDer().contentEquals(attestedCertificate.asn1.toDer())
        }

        @DisabledAttestation
        class NOOP internal constructor(
            certificateChain: CertificateChain,
            javaCertificates: List<X509Certificate>?,
            attestedPublicKey: SignumPublicKey? = null,
        ) : Android(certificateChain, javaCertificates, attestedPublicKey), AttestationResult.NOOP {
            internal constructor(attestationCertificateChain: List<ByteArray>) : this(
                attestationCertificateChain.mapNotNull { catchingUnwrapped { Certificate.fromAsn1(it) }.getOrNull() }, null,
            )

            override val androidDetails = "NOOP"

            @Deprecated(
                "Uses legacy Google parser, will be removed at some point (no ETA yet)",
                replaceWith = ReplaceWith("androidAttestationExtension")
            )
            @Suppress("DEPRECATION")
            override val attestationRecord: ParsedAttestationRecord by lazy { attestationCertificateChain.parsedAttestationRecord!! }

        }

        class Verified internal constructor(
            certificateChain: CertificateChain,
            javaCertificates: List<X509Certificate>?,
            attestedPublicKey: SignumPublicKey? = null,
        ) : Android(certificateChain, javaCertificates, attestedPublicKey), AttestationResult.Verified {

            @Deprecated(
                "Use fromCertificateChain with Signum certificates.",
                ReplaceWith(
                    "AttestationResult.Android.Verified.fromCertificateChain(attestationCertificateChain.map { it.toKmpCertificate() })",
                    "at.asitplus.attestation.AttestationResult", "at.asitplus.signum.indispensable.toKmpCertificate",
                ),
            )
            constructor(attestationCertificateChain: List<X509Certificate>) :
                this(attestationCertificateChain.map { it.toKmpCertificate() }, attestationCertificateChain)

            companion object {
                @JvmStatic
                fun fromCertificateChain(certificateChain: CertificateChain): Verified = Verified(certificateChain, null)
            }

            @Deprecated(
                "Uses legacy Google parser, will be removed at some point (no ETA yet)",
                replaceWith = ReplaceWith("androidAttestationExtension")
            )
            @Suppress("DEPRECATION")
            override val attestationRecord: ParsedAttestationRecord by lazy { attestationCertificateChain.parsedAttestationRecord!! }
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
            if (attestedPublicKey != other.attestedPublicKey) return false

            return true
        }

        override fun hashCode(): Int {
            var result = certificateChain.map { it.asn1.toDer().contentHashCode() }.hashCode()
            result = 31 * result + androidDetails.hashCode()
            return attestedPublicKey?.let { 31 * result + it.hashCode() } ?: result
        }
    }


    /**
     * Successful iOS attestation. Typed key verification binds the application key through the attested client data.
     * The [Makoto], returns [IOS.Verified], also setting [IOS.Verified.attestation].
     * The [NoopAttestationService] returns [IOS.NOOP] (which is useful to as it enables skipping any
     * and all attestation checks for unit testing, when used with dependency injection, for example).
     */
    @Suppress("MemberVisibilityCanBePrivate")
    abstract class IOS protected constructor(
        val clientData: ByteArray?,
        attestedPublicKey: SignumPublicKey?,
    ) : AttestationResult(attestedPublicKey) {
        constructor(clientData: ByteArray?) : this(clientData, null)

        abstract val iosDetails: String
        override val details: String by lazy { "iOS::$iosDetails" }
        override val platform get() = Platform.IOS

        class Verified internal constructor(
            val attestation: ValidatedAttestation,
            val iosVersion: ParsedVersions,
            val assertedClientData: Pair<ByteArray, Assertion>?,
            attestedPublicKey: SignumPublicKey?,
        ) :
            IOS(assertedClientData?.first, attestedPublicKey), AttestationResult.Verified {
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
            if (attestedPublicKey != other.attestedPublicKey) return false

            return true
        }

        override fun hashCode(): Int {
            var result = clientData?.contentHashCode() ?: 0
            result = 31 * result + iosDetails.hashCode()
            return attestedPublicKey?.let { 31 * result + it.hashCode() } ?: result
        }


    }

    /**
     * Represents an attestation verification failure. Always contains an  [explanation] about what went wrong.
     */
    class Error(val explanation: String, val cause: AttException) : AttestationResult() {
        override val details = "Error($explanation, Cause: ${cause::class.qualifiedName}"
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
            result = 31 * result + (cause.hashCode() ?: 0)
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
