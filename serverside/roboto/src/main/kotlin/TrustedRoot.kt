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

    /** The Signum anchor. An unnamed public-key pin has a null principal. */
    val anchor: SignumTrustAnchor

    /** Android-only policy attached to a trust root. */
    sealed interface AndroidSpecific : TrustedRoot {
        val enforceFactoryProvisionedChainValidity: Boolean
    }

    /**
     * Creates a TrustedRoot from a public key.
     * @param value the public key
     * @param name the optional distinguished name of the certificate authority. For an unnamed key,
     * Android validation takes the anchor name from the presented root certificate.
     */
    @Serializable(with = TrustedRootSerializer::class)
    open class PublicKey @JvmOverloads constructor(
        value: SignumPublicKey,
        name: Name? = null,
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

        final override val anchor = SignumTrustAnchor.PublicKey(value, name)
        override val value: SignumPublicKey get() = anchor.publicKey
        val name: Name? get() = anchor.principal
        override val cryptoPublicKey: SignumPublicKey get() = value

        @Deprecated(
            "Use cryptoPublicKey for Signum operations.",
            ReplaceWith("cryptoPublicKey.toJcaPublicKey()", "at.asitplus.signum.indispensable.toJcaPublicKey"),
        )
        override val publicKey: java.security.PublicKey get() = value.toJcaPublicKey()

        @Deprecated(
            "Use name for the Signum distinguished name.",
            ReplaceWith(
                "name?.let { X500Principal(it.asn1.toDer()) }",
                "at.asitplus.signum.indispensable.asn1",
                "javax.security.auth.x500.X500Principal",
            ),
        )
        val caName: X500Principal? get() = name?.toX500Principal()

        @Deprecated(
            "Use anchor for Signum validation or convert it explicitly for JCA interoperability.",
            ReplaceWith("anchor.toJcaTrustAnchor()", "at.asitplus.attestation.android.toJcaTrustAnchor"),
        )
        override val trustAnchor: TrustAnchor get() = anchor.toJcaTrustAnchor()

        override fun toString(): String = derEncoded.encodeBase64()

        override fun equals(other: Any?): Boolean = this === other || other is PublicKey &&
            derEncoded.contentEquals(other.derEncoded) && name?.toX500Principal() == other.name?.toX500Principal() &&
            androidValidityPolicy() == other.androidValidityPolicy()

        override fun hashCode(): Int =
            31 * (31 * derEncoded.contentHashCode() + (name?.toX500Principal()?.hashCode() ?: 0)) +
                (androidValidityPolicy()?.hashCode() ?: 0)

        class AndroidSpecific @JvmOverloads constructor(
            value: SignumPublicKey,
            name: Name? = null,
            override val enforceFactoryProvisionedChainValidity: Boolean,
        ) : PublicKey(value, name), TrustedRoot.AndroidSpecific {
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
            operator fun invoke(value: SignumPublicKey, name: Name? = null,
                enforceFactoryProvisionedChainValidity: Boolean): PublicKey =
                AndroidSpecific(value, name, enforceFactoryProvisionedChainValidity)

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

        final override val anchor = SignumTrustAnchor.Certificate(value)
        override val value: SignumCertificate get() = anchor.cert
        override val cryptoPublicKey: SignumPublicKey get() = value.publicKey

        @Deprecated(
            "Use value for the Signum certificate.",
            ReplaceWith("value.toJcaCertificateBlocking()", "at.asitplus.signum.indispensable.toJcaCertificateBlocking"),
        )
        val certificate: java.security.cert.X509Certificate get() = value.toJcaCertificateBlocking()

        @Deprecated(
            "Use cryptoPublicKey for Signum operations.",
            ReplaceWith("cryptoPublicKey.toJcaPublicKey()", "at.asitplus.signum.indispensable.toJcaPublicKey"),
        )
        override val publicKey: java.security.PublicKey get() = cryptoPublicKey.toJcaPublicKey()

        @Deprecated(
            "Use anchor for Signum validation or convert it explicitly for JCA interoperability.",
            ReplaceWith("anchor.toJcaTrustAnchor()", "at.asitplus.attestation.android.toJcaTrustAnchor"),
        )
        override val trustAnchor: TrustAnchor get() = anchor.toJcaTrustAnchor()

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

    val cryptoPublicKey: SignumPublicKey

    @Deprecated(
        "Use cryptoPublicKey for Signum operations.",
        ReplaceWith("cryptoPublicKey.toJcaPublicKey()", "at.asitplus.signum.indispensable.toJcaPublicKey"),
    )
    val publicKey: java.security.PublicKey

    val derEncoded: ByteArray
        get() = when (this) {
            is PublicKey -> value.asn1.toDer()
            is Certificate -> value.asn1.toDer()
        }

    @Deprecated(
        "Use anchor for Signum validation or convert it explicitly for JCA interoperability.",
        ReplaceWith("anchor.toJcaTrustAnchor()", "at.asitplus.attestation.android.toJcaTrustAnchor"),
    )
    val trustAnchor: TrustAnchor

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
        operator fun invoke(publicKey: SignumPublicKey, name: Name? = null) = TrustedRoot.PublicKey(publicKey, name)
    }

}

// Preserve the JDK's canonical DN equality and hashing, including whitespace and Unicode normalization,
// and its RFC 2253 rendering for the serialized caName.
private fun Name.toX500Principal(): X500Principal = X500Principal(asn1.toDer())

/** Converts to Warden's legacy JCA anchor representation, using a synthetic CA name for an unnamed key. */
fun SignumTrustAnchor.toJcaTrustAnchor(): TrustAnchor = toJcaTrustAnchor(issuerForUnnamedKey = null)

internal fun SignumTrustAnchor.toJcaTrustAnchor(issuerForUnnamedKey: X500Principal?): TrustAnchor = when (this) {
    // Keep JCA's certificate-form anchor and Android's existing handling of anchor constraints.
    is SignumTrustAnchor.Certificate -> TrustAnchor(cert.toJcaCertificateBlocking(), null)
    is SignumTrustAnchor.PublicKey -> TrustAnchor(
        principal?.toX500Principal() ?: issuerForUnnamedKey
            ?: X500Principal("CN=" + MessageDigest.getInstance("SHA-256").digest(publicKey.asn1.toDer())),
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
        val caName = (value as? TrustedRoot.PublicKey)?.name?.toX500Principal()?.name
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
        val policies = values.filter { (value, isBoolean) -> isBoolean || value == "true" || value == "false" }
        require(policies.size <= 1) { "Trust root may contain at most one validity policy" }
        val policy = policies.singleOrNull()?.first?.toBooleanStrictOrNull()
        require(policy != null || policies.isEmpty()) { "Trust root validity policy must be a boolean" }
        val strings =
            values.filterNot { (value, isBoolean) -> isBoolean || value == "true" || value == "false" }.map { it.first }
        require(strings.isNotEmpty()) { "Trust root is missing its PEM value" }

        val publicKey = strings.firstNotNullOfOrNull { pem ->
            catchingUnwrapped {
                SignumPublicKey.fromAsn1(pem)
            }.getOrNull()
        }
        if (publicKey != null) {
            val caNames = strings.filter { pem ->
                catchingUnwrapped { SignumPublicKey.fromAsn1(pem) }.isFailure
            }
            require(caNames.size <= 1) { "Public-key trust root may contain at most one CA name" }
            return if (policy == null) TrustedRoot.PublicKey(publicKey, caNames.singleOrNull()?.let(Name::fromString))
            else TrustedRoot.PublicKey(publicKey, caNames.singleOrNull()?.let(Name::fromString), policy)
        }

        val certificates = strings.mapNotNull { pem ->
            catchingUnwrapped {
                SignumCertificate.fromAsn1(pem)
            }.getOrNull()
        }
        require(certificates.size == 1 && strings.size == 1) { "Certificate trust root must contain exactly one PEM certificate" }
        return if (policy == null) TrustedRoot.Certificate(certificates.single())
        else TrustedRoot.Certificate(certificates.single(), policy)
    }
}
