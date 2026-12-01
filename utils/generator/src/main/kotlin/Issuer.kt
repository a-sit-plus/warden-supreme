@file:OptIn(at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.attestation.generator

import at.asitplus.signum.Signum
import kotlinx.serialization.encodeToByteArray

import at.asitplus.attestation.android.AttestationKeyDescription
import at.asitplus.signum.indispensable.CryptoPrivateKey
import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.BitSet
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.toBigInteger
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.Name
import kotlinx.coroutines.runBlocking
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Instant

/**
 * The runtime counterpart of [IssuerSpec]: a root, an attestation CA chain, and the keys to sign with.
 *
 * All crypto material lives here and nowhere else; [spec] is the configuration that produced it, with
 * a generated root filled back in, so `GeneratorConfig(issuer.spec, …)` reproduces this issuer exactly.
 *
 * Every [issue] call mints a fresh attestation key and a fresh attested leaf key, as real devices do.
 */
class AndroidAttestationIssuer private constructor(
    val spec: IssuerSpec,
    /** The trust anchor of everything this issuer issues. */
    val root: CertifiedKey,
    /** Signs the per-issuance attestation key. Bottom-most CA of [caChain], or [root] itself. */
    val attestationCa: CertifiedKey,
    /** The CA certificates between leaf and root, ordered leaf-most first. */
    private val caChain: List<Certificate>,
) {
    val rootCertificate: Certificate get() = root.certificate

    /** The configuration reproducing this issuer, together with the attestations to create from it. */
    fun configuration(
        attestations: List<AttestationSpec> = listOf(AttestationSpec()),
        outputDirectory: String = "generator-output",
    ) = GeneratorConfig(spec, attestations, outputDirectory)

    fun issue(attestation: AttestationSpec = AttestationSpec()): IssuedAttestation {
        val leafKey = ephemeralEcP256Signer()
        return IssuedAttestation(
            certificateChain = issueChain(attestation, leafKey.publicKey),
            leafSigner = leafKey,
        )
    }

    /**
     * Issues an attestation chain (leaf first, root last) for an externally held [subjectKey].
     * Works for any key type Signum can encode, e.g. provider-defined post-quantum keys.
     * The attestation certificates above the leaf stay EC, as on real devices.
     */
    fun issueChain(attestation: AttestationSpec = AttestationSpec(), subjectKey: CryptoPublicKey): List<Certificate> {
        val validity = attestation.createdAt.validFor(spec.validity)
        val attestationKey = attestationCa.certifySubordinateCa(spec.attestationSubject, validity, pathLength = 0)
        val leaf = attestationKey.certify(
            subject = commonName("Android Keystore Key"),
            subjectKey = subjectKey,
            validity = validity,
            // A leaf that may sign certificates is only ever wanted for chain-extension attack vectors.
            role = if (attestation.leafCanSignCertificates) Role.CertificateAuthority(pathLength = 0)
            else Role.EndEntity,
            extensions = listOf(attestation.keyDescription.asCertificateExtension()),
        )
        return listOf(leaf, attestationKey.certificate) + caChain + root.certificate
    }

    /** [issueChain] with the type-safe DSL. */
    fun issueChain(subjectKey: CryptoPublicKey, block: AttestationSpecBuilder.() -> Unit): List<Certificate> =
        issueChain(AttestationSpecBuilder().apply(block).build(), subjectKey)

    /** Builds the statement with the type-safe DSL instead of passing a prepared [AttestationSpec]. */
    fun issue(block: AttestationSpecBuilder.() -> Unit): IssuedAttestation =
        issue(AttestationSpecBuilder().apply(block).build())

    companion object {
        init { Signum.installSupreme() }

        fun from(spec: IssuerSpec): AndroidAttestationIssuer {
            val validity = spec.issuedAt.validFor(spec.validity)
            val (root, rootSpec) = spec.root?.let { it.load() to it }
                ?: selfSignedRoot(validity).let { it to it.export() }
            // Every CA below the root states exactly how many CA certificates may follow it: the
            // remaining intermediates plus the per-issuance attestation certificate.
            val subjects = spec.certificateAuthoritySubjects
            val cas = subjects.foldIndexed(listOf<CertifiedKey>()) { index, chain, subject ->
                chain + (chain.lastOrNull() ?: root)
                    .certifySubordinateCa(subject, validity, pathLength = subjects.size - index)
            }
            return AndroidAttestationIssuer(
                spec = spec.copy(root = rootSpec),
                root = root,
                attestationCa = cas.last(),
                caChain = cas.asReversed().map { it.certificate },
            )
        }
    }
}

/** One issued attestation: the chain a client would present, and the attested leaf key. */
data class IssuedAttestation(
    /** Leaf first, root last. */
    val certificateChain: List<Certificate>,
    /** The attested private key, for signing payloads the attestation vouches for. */
    val leafSigner: Signer.WithExportableKey,
) {
    val leafCertificate: Certificate get() = certificateChain.first()
    val rootCertificate: Certificate get() = certificateChain.last()

    fun chainPem(): String = certificateChain.joinToString("\n") { it.asn1.toPem() }
    fun leafPrivateKeyPem(): String = runBlocking { leafSigner.exportPrivateKey().asn1.toPem() }
}

/** Certificate validity: not-before and not-after. */
typealias Validity = Pair<Asn1Time, Asn1Time>

/**
 * A private key together with the certificate that binds it: the unit an issuer actually signs with.
 *
 * This is issuing material, private key included -- which is the point of a fake-attestation generator.
 */
class CertifiedKey(val certificate: Certificate, val signer: Signer.WithExportableKey) {
    val subject: List<RelativeDistinguishedName> get() = certificate.tbsCertificate.subjectName.relativeDistinguishedNames

    fun certify(
        subject: List<RelativeDistinguishedName>,
        subjectKey: CryptoPublicKey,
        validity: Validity,
        role: Role,
        extensions: List<CertificateExtension> = emptyList(),
    ): Certificate = issueCertificate(
        issuer = this.subject,
        subject = subject,
        subjectKey = subjectKey,
        signer = signer,
        validity = validity,
        extensions = role.extensions(subjectKey, signer.publicKey) + extensions,
    )

    /** Generates a fresh key and certifies it as a CA under this one. */
    fun certifySubordinateCa(
        subject: List<RelativeDistinguishedName>,
        validity: Validity,
        pathLength: Int?,
    ): CertifiedKey = ephemeralEcP256Signer().let {
        CertifiedKey(certify(subject, it.publicKey, validity, Role.CertificateAuthority(pathLength)), it)
    }

    /** This key as reusable configuration. */
    fun export() = RootSpec(
        certificatePem = certificate.asn1.toPem(),
        privateKeyPkcs8Pem = runBlocking { signer.exportPrivateKey().asn1.toPem() },
    )
}

/**
 * The CA certificates to place between root and attestation key, root-most first, named the way
 * Android's real chains name them.
 */
private val IssuerSpec.certificateAuthoritySubjects: List<List<RelativeDistinguishedName>>
    get() = when (provisioning) {
        Provisioning.FACTORY -> listOf(factoryProvisioned(securityLevel))
        Provisioning.RKP -> listOf(googleCa("Droid CA2"), googleCa("Droid CA3"))
    }

/**
 * The subject of the per-issuance attestation certificate. On real devices this is where the security
 * level is stated: as a `title` on factory-provisioned chains, as an `O` on remotely provisioned ones.
 */
private val IssuerSpec.attestationSubject: List<RelativeDistinguishedName>
    get() = when (provisioning) {
        Provisioning.FACTORY -> factoryProvisioned(securityLevel)
        Provisioning.RKP -> listOf(
            relativeDistinguishedName(X500AttributeTypeAndValue.Organization(Asn1String.UTF8(securityLevel.androidName))),
            relativeDistinguishedName(X500AttributeTypeAndValue.CommonName(Asn1String.UTF8(randomHex()))),
        )
    }

/** `serialNumber=<hex>, title=TEE|StrongBox`, as factory-provisioned CAs and attestation keys carry. */
private fun factoryProvisioned(securityLevel: AttestationKeyDescription.SecurityLevel) = listOf(
    relativeDistinguishedName(X500AttributeTypeAndValue(SERIAL_NUMBER, Asn1String.UTF8(randomHex()))),
    relativeDistinguishedName(X500AttributeTypeAndValue(TITLE, Asn1String.UTF8(securityLevel.androidName))),
)

/** `O=Google LLC, CN=<name>`, as the remote-provisioning CAs carry. */
private fun googleCa(name: String) = listOf(
    relativeDistinguishedName(X500AttributeTypeAndValue.Organization(Asn1String.UTF8("Google LLC"))),
    relativeDistinguishedName(X500AttributeTypeAndValue.CommonName(Asn1String.UTF8(name))),
)

/** How Android spells the security level inside a subject name. */
private val AttestationKeyDescription.SecurityLevel.androidName: String
    get() = if (this == AttestationKeyDescription.SecurityLevel.STRONGBOX) "StrongBox" else "TEE"

private val SERIAL_NUMBER = ObjectIdentifier("2.5.4.5")
private val TITLE = ObjectIdentifier("2.5.4.12")

@OptIn(ExperimentalStdlibApi::class)
private fun randomHex() = Random.nextBytes(16).toHexString()

private fun RootSpec.load(): CertifiedKey = runBlocking {
    val certificate = Certificate.fromAsn1(certificatePem)
    val key = PrivateKey.fromAsn1(privateKeyPkcs8Pem) as? PrivateKey.WithPublicKey
        ?: error("Imported root private key carries no public key")
    require(key.publicKey == certificate.publicKey) {
        "Imported root certificate does not match its private key"
    }
    val algorithm: SignatureAlgorithm = SignatureAlgorithm.ECDSA(Digest.SHA256, null)
    CertifiedKey(certificate, algorithm.signerFor(key))
}

/** Roots state `CA:TRUE` without a path-length constraint, the way Google's attestation root does. */
private fun selfSignedRoot(validity: Validity): CertifiedKey = ephemeralEcP256Signer().let { signer ->
    val subject = commonName("Generator Test Root")
    val role = Role.CertificateAuthority(pathLength = null)
    CertifiedKey(
        issueCertificate(
            issuer = subject,
            subject = subject,
            subjectKey = signer.publicKey,
            signer = signer,
            validity = validity,
            extensions = role.extensions(signer.publicKey, signer.publicKey),
        ),
        signer,
    )
}

/**
 * What a certificate is for, and therefore which RFC 5280 extensions it carries.
 *
 * Real attestation chains are ordinary, compliant X.509: without these, strict path validation
 * (OpenSSL's included) rejects the chain outright with *invalid CA certificate*.
 */
sealed interface Role {
    /** @param pathLength how many CA certificates may follow; `null` leaves it unconstrained. */
    data class CertificateAuthority(val pathLength: Int?) : Role

    data object EndEntity : Role

    fun extensions(subjectKey: CryptoPublicKey, issuerKey: CryptoPublicKey): List<CertificateExtension> =
        listOf(subjectKeyIdentifier(subjectKey), authorityKeyIdentifier(issuerKey)) + when (this) {
            is CertificateAuthority -> listOf(basicConstraints(pathLength), keyUsage(KEY_CERT_SIGN, CRL_SIGN))
            EndEntity -> listOf(keyUsage(DIGITAL_SIGNATURE))
        }
}

/** `basicConstraints`: `CA:TRUE`, optionally with a path-length constraint. RFC 5280 4.2.1.9. */
private fun basicConstraints(pathLength: Int?) = extension("2.5.29.19", critical = true) {
    Asn1.Sequence {
        +Asn1.Bool(true)
        pathLength?.let { +Asn1.Int(it) }
    }
}

/** `keyUsage`, as a DER BIT STRING of the given RFC 5280 4.2.1.3 bit positions. */
private fun keyUsage(vararg bits: Long) = extension("2.5.29.15", critical = true) {
    Asn1.BitString(BitSet().apply { bits.forEach { set(it, true) } })
}

private const val DIGITAL_SIGNATURE = 0L
private const val KEY_CERT_SIGN = 5L
private const val CRL_SIGN = 6L

/** `subjectKeyIdentifier`. RFC 5280 4.2.1.2. */
private fun subjectKeyIdentifier(subjectKey: CryptoPublicKey) = extension("2.5.29.14") {
    Asn1.OctetString(subjectKey.keyIdentifier())
}

/** `authorityKeyIdentifier`, identifying the issuer by its key. RFC 5280 4.2.1.1. */
private fun authorityKeyIdentifier(issuerKey: CryptoPublicKey) = extension("2.5.29.35") {
    Asn1.Sequence { +Asn1Primitive(Asn1.ImplicitTag(0uL), issuerKey.keyIdentifier()) }
}

/** RFC 5280 method 1: the SHA-1 digest of the `subjectPublicKey` BIT STRING contents. */
private fun CryptoPublicKey.keyIdentifier(): ByteArray {
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }; the BIT STRING's
    // content starts with its count of unused bits, which is not part of the key.
    val subjectPublicKey = at.asitplus.awesn1.Asn1Element.parse(asn1.toDer()).asSequence().children[1].asPrimitive().content
    return runBlocking { Digest.SHA1.digest(subjectPublicKey.copyOfRange(1, subjectPublicKey.size)) }
}

private fun extension(oid: String, critical: Boolean = false, value: () -> Asn1Element) =
    CertificateExtension(ObjectIdentifier(oid), critical, Asn1.OctetStringEncapsulating { +value() })

internal fun AttestationKeyDescription.asCertificateExtension() = CertificateExtension(
    AttestationKeyDescription.oid,
    false,
    Asn1.OctetStringEncapsulating { +this@asCertificateExtension },
)

/**
 * 20 random bytes, forced positive and minimally encoded: a random top byte makes DER serial numbers
 * that strict parsers (OpenSSL among them) reject outright.
 */
private fun randomSerialNumber() = byteArrayOf(1) + Random.nextBytes(19)

private fun ephemeralEcP256Signer() = runBlocking { Signer.Ephemeral { ec { } } }

private fun commonName(value: String) =
    listOf(relativeDistinguishedName(X500AttributeTypeAndValue.CommonName(Asn1String.UTF8(value))))

private fun relativeDistinguishedName(attribute: X500AttributeTypeAndValue) =
    RelativeDistinguishedName(attribute)

private fun Instant.validFor(duration: Duration) = Asn1Time(this) to Asn1Time(this + duration)

private fun issueCertificate(
    issuer: List<RelativeDistinguishedName>,
    subject: List<RelativeDistinguishedName>,
    subjectKey: CryptoPublicKey,
    signer: Signer,
    validity: Validity,
    extensions: List<CertificateExtension> = emptyList(),
): Certificate = runBlocking {
    signer.sign(
        TbsCertificate(
            serialNumber = Asn1Integer.fromUnsignedByteArray(randomSerialNumber()).toBigInteger(),
            publicKey = subjectKey,
            signatureAlgorithm = signer.signatureAlgorithm,
            validFrom = validity.first.instant,
            validUntil = validity.second.instant,
            issuerName = Name(issuer),
            subjectName = Name(subject),
            extensions = extensions,
        )
    )
}
