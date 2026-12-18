package at.asitplus.attestation


import at.asitplus.attestation.android.*
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey
import at.asitplus.signum.indispensable.asn1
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
 * The outcome of attestation verification. Key attestation wraps it in a [KeyAttestation] together with the attested key.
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
    sealed interface Kind
    sealed interface Verified : Kind

    @DisabledAttestation
    sealed interface NOOP : Kind

    /**
     * Successful Android Key Attestation result. [attestationCertificateChain] contains the attested certificate.
     *
     * All attested information in [androidAttestationExtension] is available for further processing, should this be desired.
     */
    @Suppress("MemberVisibilityCanBePrivate")
    abstract class Android internal constructor(
        /** The attestation certificate chain, leaf first. */
        val attestationCertificateChain: CertificateChain,
    ) : AttestationResult(), Kind {

        /** [attestationCertificateChain] as JCA certificates. JCA types are second-class: prefer [attestationCertificateChain]. */
        val jcaAttestationCertificateChain: List<X509Certificate> by lazy {
            attestationCertificateChain.map { it.toJcaCertificateBlocking() }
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
            catchingUnwrapped { ParsedAttestationRecord.createParsedAttestationRecord(jcaAttestationCertificateChain) }
                .getOrNull()!!
        }

        private val attested by lazy {
            attestationCertificateChain.attestationClosestToRoot()
                ?: throw IllegalStateException("No Android attestation extension present in certificate chain")
        }

        /**
         * The attestation extension present in the certificate that actually carries the attestation
         * record. When multiple certificates in the chain contain an attestation extension, this is
         * the one closest to the root, matching the verifier's parsing strategy.
         */
        val androidAttestationExtension: AttestationKeyDescription get() = attested.value

        /**
         * The certificate from [attestationCertificateChain] whose attestation extension was used for
         * verification. This is the certificate closest to the root that still carries the Android
         * attestation extension.
         */
        val attestationCertificateClosestToRoot: Certificate get() = attestationCertificateChain[attested.index]

        val leafCertificate: Certificate
            get() = attestationCertificateChain.firstOrNull()
                ?: throw IllegalStateException("Android attestation certificate chain is empty")

        /** [attestationCertificateClosestToRoot] as JCA certificate. JCA types are second-class: prefer [attestationCertificateClosestToRoot]. */
        val jcaAttestationCertificateClosestToRoot: X509Certificate
            get() = jcaAttestationCertificateChain[attested.index]

        /** [leafCertificate] as JCA certificate. JCA types are second-class: prefer [leafCertificate]. */
        val jcaLeafCertificate: X509Certificate
            get() = jcaAttestationCertificateChain.firstOrNull()
                ?: throw IllegalStateException("Android attestation certificate chain is empty")

        val isLeafAttestationCertificate: Boolean get() = attested.index == 0

        @DisabledAttestation
        class NOOP internal constructor(attestationCertificateChain: CertificateChain) :
            Android(attestationCertificateChain), AttestationResult.NOOP {

            override val androidDetails = "NOOP"
        }

        class Verified(attestationCertificateChain: CertificateChain) :
            Android(attestationCertificateChain), AttestationResult.Verified {

            companion object {
                /** Creates a result from JCA certificates. JCA types are second-class: prefer the constructor taking a Signum [CertificateChain]. */
                @JvmStatic
                fun fromJcaCertificateChain(attestationCertificateChain: List<X509Certificate>): Verified =
                    Verified(attestationCertificateChain.map { it.toKmpCertificate() })

                /** Keeps `Verified(List<X509Certificate>)` compiling in Kotlin; the constructor now takes a Signum chain. */
                @Deprecated(
                    "JCA types are second-class. Use the constructor taking Signum certificates or fromJcaCertificateChain.",
                    ReplaceWith("AttestationResult.Android.Verified.fromJcaCertificateChain(attestationCertificateChain)"),
                )
                @JvmSynthetic
                operator fun invoke(attestationCertificateChain: List<X509Certificate>): Verified =
                    fromJcaCertificateChain(attestationCertificateChain)
            }

            override val androidDetails =
                buildString {
                    append("Verified(keyMaster security level: ")
                    append(androidAttestationExtension.keymasterSecurityLevel.name)
                    append(", attestation security level: ")
                    append(androidAttestationExtension.attestationSecurityLevel.name)
                    append(", ")
                    val key = attestationCertificateClosestToRoot.publicKey
                    append(key.algorithmName)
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

            private val SignumPublicKey.algorithmName: String? get() = when (this) {
                is EcdsaPublicKey -> "EC"
                is RsaPublicKey -> "RSA"
                else -> this::class.simpleName
            }
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Android) return false

            if (attestationCertificateChain.size != other.attestationCertificateChain.size || attestationCertificateChain.indices.any {
                    !attestationCertificateChain[it].asn1.toDer().contentEquals(other.attestationCertificateChain[it].asn1.toDer())
                }) return false
            if (androidDetails != other.androidDetails) return false

            return true
        }

        override fun hashCode(): Int {
            var result = attestationCertificateChain.map { it.asn1.toDer().contentHashCode() }.hashCode()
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
    abstract class IOS(val clientData: ByteArray?) : AttestationResult(), Kind {

        abstract val iosDetails: String
        override val details: String by lazy { "iOS::$iosDetails" }
        override val platform get() = Platform.IOS

        class Verified(
            val attestation: ValidatedAttestation,
            val iosVersion: ParsedVersions,
            val assertedClientData: Pair<ByteArray, Assertion>?,
        ) : IOS(assertedClientData?.first), AttestationResult.Verified {

            override val iosDetails =
                "Verified(${attestation.certificate.publicKey.algorithm} public key: ${attestation.certificate.publicKey.encoded.encodeBase64()}, " +
                        "iOS version: (semVer=${iosVersion.first}, buildNumber=[${iosVersion.second}]), app: ${attestation.receipt.payload.appId}"
        }

        @DisabledAttestation
        class NOOP(clientData: ByteArray?) : IOS(clientData), AttestationResult.NOOP {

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
 * Result type of [AttestationService.verifyKeyAttestation]: with a Signum public key for typed proofs, and with a JCA
 * [PublicKey] for the deprecated JCA variants (JCA types are second-class).
 * [attestedPublicKey] contains an attested public key if attestation was successful (null otherwise)
 * [details] contains the detailed attestation result (see [AttestationResult] for more details)
 *
 */
@ConsistentCopyVisibility
data class KeyAttestation<T : Any> internal constructor(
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

        if (!attestedPublicKey?.encodedKey().contentEquals(other.attestedPublicKey?.encodedKey())) return false
        if (details != other.details) return false

        return true
    }

    override fun hashCode(): Int {
        var result = attestedPublicKey?.encodedKey()?.contentHashCode() ?: 0
        result = 31 * result + details.hashCode()
        return result
    }
}

/**
 * Converts a Signum key attestation to the legacy JCA representation.
 * For Android, the key is taken from the JCA leaf certificate, so it is the same JCA key type legacy integrations received.
 */
fun KeyAttestation<SignumPublicKey>.toJcaKeyAttestation(): KeyAttestation<PublicKey> = KeyAttestation(
    attestedPublicKey?.let { key -> (details as? AttestationResult.Android)?.jcaLeafCertificate?.publicKey ?: key.toJcaPublicKey() },
    details,
)

/** Keys are only ever JCA or Signum keys, as [KeyAttestation] is constructed internally. */
private fun Any.encodedKey(): ByteArray = when (this) {
    is PublicKey -> encoded
    is SignumPublicKey -> asn1.toDer()
    else -> throw IllegalStateException("Unsupported key type ${this::class.qualifiedName}")
}

/** The attestation extension closest to the root, together with the index of the certificate carrying it. */
internal fun CertificateChain.attestationClosestToRoot(): IndexedValue<AttestationKeyDescription>? =
    indices.reversed().firstNotNullOfOrNull { i -> get(i).androidAttestationExtension?.let { IndexedValue(i, it) } }
