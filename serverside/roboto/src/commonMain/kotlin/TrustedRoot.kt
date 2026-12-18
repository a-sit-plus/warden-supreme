package at.asitplus.attestation.android

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.pki.Certificate as SignumCertificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.TrustAnchor as SignumTrustAnchor
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey
import io.ktor.util.*
import kotlinx.serialization.*
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.SerialKind
import kotlinx.serialization.encoding.CompositeDecoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonPrimitive
import kotlin.io.encoding.Base64
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic

/**
 * Represents a trusted root entity, which can either be a public key or an X.509 certificate.
 *
 * This sealed class hierarchy encapsulates otherwise disjoint trust anchor types
 *
 * A trusted root can be constructed from either:
 *  - An X.509 certificate, which serves as the trust anchor.
 *  - A raw public key, optionally associated with a certificate authority's distinguished name.
 */
@Serializable(with = TrustedRootSerializer::class)
sealed interface TrustedRoot : TrustedRootJavaApi {
    val value: WithSourceRepresentation

    /** The Signum trust anchor. An unnamed public-key pin has a null principal. */
    val trustAnchor: SignumTrustAnchor

    /** Android-only policy attached to a trust root. */
    sealed interface AndroidSpecific : TrustedRoot {
        val enforceFactoryProvisionedChainValidity: Boolean
    }

    /**
     * Creates a TrustedRoot from a public key.
     * @param value the public key
     * @param caName the optional distinguished name of the certificate authority. For an unnamed key,
     * Android validation takes the anchor name from the presented root certificate.
     */
    @Serializable(with = TrustedRootSerializer::class)
    open class PublicKey @JvmOverloads constructor(
        value: SignumPublicKey,
        caName: Name? = null,
    ) : TrustedRootPublicKeyJavaApi(), TrustedRoot {
        constructor(encoded: ByteArray) : this(SignumPublicKey.fromAsn1(encoded))

        /** For Java callers. */
        @Deprecated("Use the constructor that takes a Signum public key and name.")
        @JvmOverloads
        internal constructor(publicKey: JavaPublicKey, caName: JavaPrincipal? = null) :
            this(publicKey.toSignum(), caName?.toSignum())

        final override val trustAnchor = SignumTrustAnchor.PublicKey(value, caName)
        override val value: SignumPublicKey get() = trustAnchor.publicKey

        /** The optional distinguished name of the certificate authority. */
        val caName: Name? get() = trustAnchor.principal
        override val publicKey: SignumPublicKey get() = value

        override fun toString(): String = derEncoded.encodeBase64()

        override fun equals(other: Any?): Boolean = this === other || other is PublicKey &&
            derEncoded.contentEquals(other.derEncoded) && caName == other.caName &&
            androidValidityPolicy() == other.androidValidityPolicy()

        override fun hashCode(): Int =
            31 * (31 * derEncoded.contentHashCode() + (caName?.hashCode() ?: 0)) +
                (androidValidityPolicy()?.hashCode() ?: 0)

        class AndroidSpecific @JvmOverloads constructor(
            value: SignumPublicKey,
            caName: Name? = null,
            override val enforceFactoryProvisionedChainValidity: Boolean,
        ) : PublicKey(value, caName), TrustedRoot.AndroidSpecific {
            /** For Java callers. */
            @Deprecated("Use the constructor that takes a Signum public key and name.")
            @JvmOverloads
            internal constructor(
                publicKey: JavaPublicKey, caName: JavaPrincipal? = null, enforceFactoryProvisionedChainValidity: Boolean,
            ) : this(publicKey.toSignum(), caName?.toSignum(), enforceFactoryProvisionedChainValidity)

            override fun toString() =
                "[${super.toString()},  enforceFactoryProvisionedChainValidity=$enforceFactoryProvisionedChainValidity]"

            companion object : AndroidSpecificPublicKeyJavaFactories()
        }

        companion object : TrustedRootPublicKeyJavaFactories() {
            operator fun invoke(value: SignumPublicKey, caName: Name? = null,
                enforceFactoryProvisionedChainValidity: Boolean): PublicKey =
                AndroidSpecific(value, caName, enforceFactoryProvisionedChainValidity)
        }
    }

    @Serializable(with = TrustedRootSerializer::class)
    open class Certificate(value: SignumCertificate) : TrustedRootCertificateJavaApi(), TrustedRoot {
        constructor(encoded: ByteArray) : this(SignumCertificate.fromAsn1(encoded))

        /** For Java callers. */
        @Deprecated("Use the constructor that takes a Signum certificate.")
        internal constructor(certificate: JavaCertificate) : this(certificate.toSignum())

        final override val trustAnchor = SignumTrustAnchor.Certificate(value)
        override val value: SignumCertificate get() = trustAnchor.cert

        /** The trusted certificate; same as [value]. */
        val certificate: SignumCertificate get() = value
        override val publicKey: SignumPublicKey get() = value.publicKey

        override fun toString(): String = Base64.encode(derEncoded)

        override fun equals(other: Any?): Boolean = this === other || other is Certificate &&
            derEncoded.contentEquals(other.derEncoded) && androidValidityPolicy() == other.androidValidityPolicy()

        override fun hashCode(): Int = 31 * derEncoded.contentHashCode() + (androidValidityPolicy()?.hashCode() ?: 0)

        class AndroidSpecific(
            value: SignumCertificate,
            override val enforceFactoryProvisionedChainValidity: Boolean,
        ) : Certificate(value), TrustedRoot.AndroidSpecific {
            /** For Java callers. */
            @Deprecated("Use the constructor that takes a Signum certificate.")
            internal constructor(certificate: JavaCertificate, enforceFactoryProvisionedChainValidity: Boolean) :
                this(certificate.toSignum(), enforceFactoryProvisionedChainValidity)

            override fun toString() =
                "[${super.toString()},  enforceFactoryProvisionedChainValidity=$enforceFactoryProvisionedChainValidity]"

            companion object : AndroidSpecificCertificateJavaFactories()
        }

        companion object : TrustedRootCertificateJavaFactories() {
            operator fun invoke(value: SignumCertificate, enforceFactoryProvisionedChainValidity: Boolean): Certificate =
                AndroidSpecific(value, enforceFactoryProvisionedChainValidity)
        }
    }

    /** The trusted public key. */
    val publicKey: SignumPublicKey

    val derEncoded: ByteArray
        get() = when (this) {
            is PublicKey -> value.asn1.toDer()
            is Certificate -> value.asn1.toDer()
        }

    companion object : TrustedRootJavaFactories() {
        @JvmStatic
        @Throws(Throwable::class)
        fun decode(encoded: ByteArray): TrustedRoot = catchingUnwrapped { TrustedRoot.PublicKey(encoded) }.getOrElse {
            catchingUnwrapped { TrustedRoot.Certificate(encoded) }.getOrElse { throw Asn1Exception("Input is neither public key nor certificate") }
        }

        operator fun invoke(cert: SignumCertificate) = TrustedRoot.Certificate(cert)
        operator fun invoke(publicKey: SignumPublicKey, caName: Name? = null) = TrustedRoot.PublicKey(publicKey, caName)
    }

}

internal fun TrustedRoot.androidValidityPolicy(): Boolean? =
    (this as? TrustedRoot.AndroidSpecific)?.enforceFactoryProvisionedChainValidity

object TrustedRootSerializer : KSerializer<TrustedRoot> {
    @OptIn(SealedSerializationApi::class)
    override val descriptor: SerialDescriptor
        get() = object : SerialDescriptor {
            override val serialName = "TrustedRoot"
            override val kind = SerialKind.CONTEXTUAL
            override val elementsCount = 0

            override fun getElementName(index: Int): String =
                throw IndexOutOfBoundsException()

            override fun getElementIndex(name: String): Int =
                CompositeDecoder.UNKNOWN_NAME

            override fun getElementAnnotations(index: Int): List<Annotation> =
                emptyList()

            override fun getElementDescriptor(index: Int): SerialDescriptor =
                throw IndexOutOfBoundsException()

            override fun isElementOptional(index: Int): Boolean =
                throw IndexOutOfBoundsException()
        }

    override fun serialize(
        encoder: Encoder,
        value: TrustedRoot
    ) {
        val pem = when (value) {
            is TrustedRoot.Certificate -> value.value.asn1.toPem()
            is TrustedRoot.PublicKey -> value.value.asn1.toPem()
        }
        val caName = (value as? TrustedRoot.PublicKey)?.caName?.toString()
        val policy = value.androidValidityPolicy()
        if (caName == null && policy == null) {
            encoder.encodeString(pem)
        } else when (encoder) {
            is JsonEncoder -> encoder.encodeJsonElement(JsonArray(buildList {
                add(JsonPrimitive(pem))
                caName?.let { add(JsonPrimitive(it)) }
                policy?.let { add(JsonPrimitive(it)) }
            }))

            else -> {
                val values = listOfNotNull(pem, caName, policy?.toString())
                if (!encoder.encodeYamlScalarList(values)) throw SerializationException(
                    "A trust root with CA name or validity policy can only be serialized as JSON or YAML"
                )
            }
        }
    }

    override fun deserialize(decoder: Decoder): TrustedRoot {
        val values = when (decoder) {
            is JsonDecoder -> decoder.decodeJsonElement().let { element ->
                when (element) {
                    is JsonPrimitive -> listOf(element.content to false)
                    is JsonArray -> element.map {
                        require(it is JsonPrimitive) { "Trust root entries must be strings or booleans" }
                        it.content to it.isString.not()
                    }

                    else -> error("Trust root must be a string or list")
                }
            }

            else -> (decoder.decodeYamlScalarsOrNull() ?: listOf(decoder.decodeString())).map { it to false }
        }

        require(values.isNotEmpty()) { "Trust root list must not be empty" }
        val (policies, strings) = values.partition { (value, isBoolean) -> isBoolean || value == "true" || value == "false" }
            .let { (policies, strings) -> policies.map { it.first } to strings.map { it.first } }
        require(policies.size <= 1) { "Trust root may contain at most one validity policy" }
        val policy = policies.singleOrNull()?.toBooleanStrictOrNull()
        require(policy != null || policies.isEmpty()) { "Trust root validity policy must be a boolean" }
        require(strings.isNotEmpty()) { "Trust root is missing its PEM value" }

        val (publicKeys, others) = strings.map { it to catchingUnwrapped { SignumPublicKey.fromAsn1(it) }.getOrNull() }
            .partition { it.second != null }
        publicKeys.firstOrNull()?.second?.let { publicKey ->
            val caNames = others.map { it.first }
            require(caNames.size <= 1) { "Public-key trust root may contain at most one CA name" }
            val caName = caNames.singleOrNull()?.let(Name::fromString)
            return if (policy == null) TrustedRoot.PublicKey(publicKey, caName)
            else TrustedRoot.PublicKey(publicKey, caName, policy)
        }

        val certificates = strings.mapNotNull { pem -> catchingUnwrapped { SignumCertificate.fromAsn1(pem) }.getOrNull() }
        require(certificates.size == 1 && strings.size == 1) { "Certificate trust root must contain exactly one PEM certificate" }
        return if (policy == null) TrustedRoot.Certificate(certificates.single())
        else TrustedRoot.Certificate(certificates.single(), policy)
    }
}
