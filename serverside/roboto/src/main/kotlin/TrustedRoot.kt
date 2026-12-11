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
import net.mamoe.yamlkt.YamlElement
import net.mamoe.yamlkt.YamlList
import net.mamoe.yamlkt.YamlLiteral
import java.security.MessageDigest
import java.security.cert.TrustAnchor
import javax.security.auth.x500.X500Principal
import kotlin.io.encoding.Base64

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
sealed interface TrustedRoot {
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
    ) : TrustedRoot {
        @Deprecated(
            "Use the constructor that takes a Signum public key and name.",
            ReplaceWith(
                "TrustedRoot.PublicKey(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })",
                "at.asitplus.attestation.android.TrustedRoot",
                "at.asitplus.signum.indispensable.toPublicKey",
                "at.asitplus.signum.indispensable.fromAsn1",
                "at.asitplus.signum.indispensable.pki.Name",
            ),
        )
        @JvmOverloads
        constructor(publicKey: java.security.PublicKey, caName: X500Principal? = null) :
            this(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })

        constructor(encoded: ByteArray) : this(SignumPublicKey.fromAsn1(encoded))

        final override val trustAnchor = SignumTrustAnchor.PublicKey(value, caName)
        override val value: SignumPublicKey get() = trustAnchor.publicKey

        /** The optional distinguished name of the certificate authority. */
        val caName: Name? get() = trustAnchor.principal
        override val publicKey: SignumPublicKey get() = value

        /** [caName] as JCA principal. JCA types are second-class: prefer [caName]. */
        val jcaCaName: X500Principal? get() = caName?.toX500Principal()

        override fun toString(): String = derEncoded.encodeBase64()

        override fun equals(other: Any?): Boolean = this === other || other is PublicKey &&
            derEncoded.contentEquals(other.derEncoded) && caName?.toX500Principal() == other.caName?.toX500Principal() &&
            androidValidityPolicy() == other.androidValidityPolicy()

        override fun hashCode(): Int =
            31 * (31 * derEncoded.contentHashCode() + (caName?.toX500Principal()?.hashCode() ?: 0)) +
                (androidValidityPolicy()?.hashCode() ?: 0)

        class AndroidSpecific @JvmOverloads constructor(
            value: SignumPublicKey,
            caName: Name? = null,
            override val enforceFactoryProvisionedChainValidity: Boolean,
        ) : PublicKey(value, caName), TrustedRoot.AndroidSpecific {
            @Deprecated(
                "Use the constructor that takes a Signum public key and name.",
                ReplaceWith(
                    "TrustedRoot.PublicKey.AndroidSpecific(publicKey.toPublicKey(), " +
                        "caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity)",
                    "at.asitplus.attestation.android.TrustedRoot",
                    "at.asitplus.signum.indispensable.toPublicKey",
                    "at.asitplus.signum.indispensable.fromAsn1",
                    "at.asitplus.signum.indispensable.pki.Name",
                ),
            )
            @JvmOverloads
            constructor(publicKey: java.security.PublicKey, caName: X500Principal? = null,
                enforceFactoryProvisionedChainValidity: Boolean) :
                this(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity)

            override fun toString() =
                "[${super.toString()},  enforceFactoryProvisionedChainValidity=$enforceFactoryProvisionedChainValidity]"
        }

        companion object {
            operator fun invoke(value: SignumPublicKey, caName: Name? = null,
                enforceFactoryProvisionedChainValidity: Boolean): PublicKey =
                AndroidSpecific(value, caName, enforceFactoryProvisionedChainValidity)

            @Deprecated(
                "Use the factory that takes a Signum public key and name.",
                ReplaceWith(
                    "TrustedRoot.PublicKey(publicKey.toPublicKey(), " +
                        "caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity)",
                    "at.asitplus.attestation.android.TrustedRoot",
                    "at.asitplus.signum.indispensable.toPublicKey",
                    "at.asitplus.signum.indispensable.fromAsn1",
                    "at.asitplus.signum.indispensable.pki.Name",
                ),
            )
            operator fun invoke(publicKey: java.security.PublicKey, caName: X500Principal? = null,
                enforceFactoryProvisionedChainValidity: Boolean): PublicKey =
                AndroidSpecific(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity)
        }
    }

    @Serializable(with = TrustedRootSerializer::class)
    open class Certificate(value: SignumCertificate) : TrustedRoot {
        @Deprecated(
            "Use the constructor that takes a Signum certificate.",
            ReplaceWith(
                "TrustedRoot.Certificate(certificate.toKmpCertificate())",
                "at.asitplus.attestation.android.TrustedRoot",
                "at.asitplus.signum.indispensable.toKmpCertificate",
            ),
        )
        constructor(certificate: java.security.cert.X509Certificate) : this(certificate.toKmpCertificate())
        constructor(encoded: ByteArray) : this(SignumCertificate.fromAsn1(encoded))

        final override val trustAnchor = SignumTrustAnchor.Certificate(value)
        override val value: SignumCertificate get() = trustAnchor.cert

        /** The trusted certificate; same as [value]. */
        val certificate: SignumCertificate get() = value
        override val publicKey: SignumPublicKey get() = value.publicKey

        /** [certificate] as JCA certificate. JCA types are second-class: prefer [certificate]. */
        val jcaCertificate: java.security.cert.X509Certificate get() = value.toJcaCertificateBlocking()

        override fun toString(): String = Base64.encode(derEncoded)

        override fun equals(other: Any?): Boolean = this === other || other is Certificate &&
            derEncoded.contentEquals(other.derEncoded) && androidValidityPolicy() == other.androidValidityPolicy()

        override fun hashCode(): Int = 31 * derEncoded.contentHashCode() + (androidValidityPolicy()?.hashCode() ?: 0)

        class AndroidSpecific(
            value: SignumCertificate,
            override val enforceFactoryProvisionedChainValidity: Boolean,
        ) : Certificate(value), TrustedRoot.AndroidSpecific {
            @Deprecated(
                "Use the constructor that takes a Signum certificate.",
                ReplaceWith(
                    "TrustedRoot.Certificate.AndroidSpecific(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)",
                    "at.asitplus.attestation.android.TrustedRoot",
                    "at.asitplus.signum.indispensable.toKmpCertificate",
                ),
            )
            constructor(certificate: java.security.cert.X509Certificate, enforceFactoryProvisionedChainValidity: Boolean) :
                this(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)

            override fun toString() =
                "[${super.toString()},  enforceFactoryProvisionedChainValidity=$enforceFactoryProvisionedChainValidity]"
        }

        companion object {
            operator fun invoke(value: SignumCertificate, enforceFactoryProvisionedChainValidity: Boolean): Certificate =
                AndroidSpecific(value, enforceFactoryProvisionedChainValidity)

            @Deprecated(
                "Use the factory that takes a Signum certificate.",
                ReplaceWith(
                    "TrustedRoot.Certificate(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)",
                    "at.asitplus.attestation.android.TrustedRoot",
                    "at.asitplus.signum.indispensable.toKmpCertificate",
                ),
            )
            operator fun invoke(certificate: java.security.cert.X509Certificate,
                enforceFactoryProvisionedChainValidity: Boolean): Certificate =
                AndroidSpecific(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)
        }
    }

    /** The trusted public key. */
    val publicKey: SignumPublicKey

    /** [publicKey] as JCA key. JCA types are second-class: prefer [publicKey]. */
    val jcaPublicKey: java.security.PublicKey get() = publicKey.toJcaPublicKey()

    val derEncoded: ByteArray
        get() = when (this) {
            is PublicKey -> value.asn1.toDer()
            is Certificate -> value.asn1.toDer()
        }

    /** [trustAnchor] as JCA trust anchor. JCA types are second-class: prefer [trustAnchor]. */
    val jcaTrustAnchor: TrustAnchor get() = trustAnchor.toJcaTrustAnchor()

    companion object {
        @JvmStatic
        @Throws(Throwable::class)
        fun decode(encoded: ByteArray): TrustedRoot = catchingUnwrapped { TrustedRoot.PublicKey(encoded) }.getOrElse {
            catchingUnwrapped { TrustedRoot.Certificate(encoded) }.getOrElse { throw Asn1Exception("Input is neither public key nor certificate") }
        }

        @Deprecated(
            "Use the factory that takes a Signum public key and name.",
            ReplaceWith(
                "TrustedRoot(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })",
                "at.asitplus.attestation.android.TrustedRoot",
                "at.asitplus.signum.indispensable.toPublicKey",
                "at.asitplus.signum.indispensable.fromAsn1",
                "at.asitplus.signum.indispensable.pki.Name",
            ),
        )
        operator fun invoke(publicKey: java.security.PublicKey, caName: X500Principal? = null) =
            TrustedRoot.PublicKey(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })

        @Deprecated(
            "Use the factory that takes a Signum certificate.",
            ReplaceWith(
                "TrustedRoot(cert.toKmpCertificate())",
                "at.asitplus.attestation.android.TrustedRoot",
                "at.asitplus.signum.indispensable.toKmpCertificate",
            ),
        )
        operator fun invoke(cert: java.security.cert.X509Certificate) = TrustedRoot.Certificate(cert.toKmpCertificate())
        operator fun invoke(cert: SignumCertificate) = TrustedRoot.Certificate(cert)
        operator fun invoke(publicKey: SignumPublicKey, caName: Name? = null) = TrustedRoot.PublicKey(publicKey, caName)
    }

}

// Preserve the JDK's canonical DN equality and hashing, including whitespace and Unicode normalization,
// and its RFC 2253 rendering for the serialized caName.
private fun Name.toX500Principal(): X500Principal = X500Principal(asn1.toDer())

/**
 * Parses a configured CA name through JCA instead of Signum's [Name.fromString].
 * Signum's string parser only accepts RFC 2253/4514 syntax. It rejects RFC 1779 forms that [X500Principal]
 * accepts and that configs written before the Signum 4 port may contain, such as `OID.2.5.4.5=1234, CN=Root`.
 * Going through JCA keeps every CA name that loaded before loading identically.
 */
private fun parseCaName(name: String): Name = Name.fromAsn1(X500Principal(name).encoded)

/** Converts to Warden's legacy JCA anchor representation, using a synthetic CA name for an unnamed key. */
fun SignumTrustAnchor.toJcaTrustAnchor(): TrustAnchor = toJcaTrustAnchor(issuerForUnnamedKey = null)

internal fun SignumTrustAnchor.toJcaTrustAnchor(issuerForUnnamedKey: X500Principal?): TrustAnchor = when (this) {
    // Keep JCA's certificate-form anchor and Android's existing handling of anchor constraints.
    is SignumTrustAnchor.Certificate -> TrustAnchor(cert.toJcaCertificateBlocking(), null)
    is SignumTrustAnchor.PublicKey -> TrustAnchor(
        principal?.toX500Principal() ?: issuerForUnnamedKey
            ?: X500Principal("CN=" + MessageDigest.getInstance("SHA-256").digest(publicKey.asn1.toDer()).toHexString()),
        publicKey.toJcaPublicKey(),
        null,
    )
}

private fun TrustedRoot.androidValidityPolicy(): Boolean? =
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
        val caName = (value as? TrustedRoot.PublicKey)?.caName?.toX500Principal()?.name
        val policy = value.androidValidityPolicy()
        if (caName == null && policy == null) {
            encoder.encodeString(pem)
        } else when (encoder) {
            is JsonEncoder -> encoder.encodeJsonElement(JsonArray(buildList {
                add(JsonPrimitive(pem))
                caName?.let { add(JsonPrimitive(it)) }
                policy?.let { add(JsonPrimitive(it)) }
            }))

            else -> encoder.encodeSerializableValue(
                YamlElement.serializer(),
                YamlList(buildList {
                    add(YamlLiteral(pem))
                    caName?.let { add(YamlLiteral(it)) }
                    policy?.let { add(YamlLiteral(it.toString())) }
                }),
            )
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

            else -> decoder.decodeSerializableValue(YamlElement.serializer()).let { element ->
                when (element) {
                    is YamlLiteral -> listOf(requireNotNull(element.content) to false)
                    is YamlList -> element.map {
                        require(it is YamlLiteral) { "Trust root entries must be scalar values" }
                        requireNotNull(it.content) to false
                    }

                    else -> error("Trust root must be a scalar or list")
                }
            }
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
            val caName = caNames.singleOrNull()?.let(::parseCaName)
            return if (policy == null) TrustedRoot.PublicKey(publicKey, caName)
            else TrustedRoot.PublicKey(publicKey, caName, policy)
        }

        val certificates = strings.mapNotNull { pem -> catchingUnwrapped { SignumCertificate.fromAsn1(pem) }.getOrNull() }
        require(certificates.size == 1 && strings.size == 1) { "Certificate trust root must contain exactly one PEM certificate" }
        return if (policy == null) TrustedRoot.Certificate(certificates.single())
        else TrustedRoot.Certificate(certificates.single(), policy)
    }
}
