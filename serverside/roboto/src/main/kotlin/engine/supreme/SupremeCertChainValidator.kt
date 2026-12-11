@file:OptIn(at.asitplus.signum.indispensable.pki.ExperimentalPkiApi::class)

package at.asitplus.attestation.android.engine

import at.asitplus.attestation.android.*
import at.asitplus.awesn1.encoding.decodeToString
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.CertificateExpiredException
import at.asitplus.signum.indispensable.pki.CertificateNotYetValidException
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.validate.AnchoredCertificateChain
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import javax.security.auth.x500.X500Principal
import kotlin.time.Instant

/** Validates the supplied leaf-first Android chain without path building or Java certificate conversion. */
class SupremeCertChainValidator : CertChainValidator {

    constructor(attestationConfiguration: AndroidAttestationConfiguration) : super(attestationConfiguration)

    internal constructor(
        attestationConfiguration: AndroidAttestationConfiguration,
        revocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
    ) : super(attestationConfiguration, revocationCheckers)

    init {
        Signum.installSupreme()
    }

    override fun Certificate.checkValidityAt(date: Instant) {
        if (date < tbsCertificate.validFrom) throw CertificateNotYetValidException(tbsCertificate.validFrom, date)
        if (date > tbsCertificate.validUntil) throw CertificateExpiredException(tbsCertificate.validUntil, date)
    }

    override suspend fun Certificate.checkSignedBy(issuerKey: PublicKey) {
        signatureAlgorithm.verifierFor(issuerKey).verify(this)
    }

    /**
     * Applies the structural rules of Google's `KeyAttestation` cert path validator. Android compatibility rules do not
     * impose generic PKIX CA/KU or critical-extension policies.
     */
    override fun AnchoredCertificateChain.validatePath(date: Instant, enforceValidity: Boolean) {
        val rootFirst = validationPath.toList()
        val chain: CertificateChain = rootFirst.asReversed() // leaf first, for provisioning detection
        require(chain.size >= 3) { "At least 3 certificates are required" }
        val root = rootFirst.first()
        require(root.tbsCertificate.issuerName.matches(root.tbsCertificate.subjectName)) {
            "Root certificate is not self-issued"
        }

        // The target certificate is the one carrying the Android attestation extension, i.e. the leaf holding the
        // attested key. Every certificate between the root and the target has a fixed role, which depends on how the
        // device was provisioned. That is decided solely by the certificate directly below the root, as in Google's
        // KeyAttestationCertPath. targetIndex is the target's position in `path` (below the root, issuer first):
        //
        //   RKP:      Droid CA2 intermediate → RKP server → attestation → target   targetIndex 3 (5 certs incl. root)
        //   factory:  factory intermediate → attestation → target                  targetIndex 2 (4 certs incl. root)
        //   other:    attestation → target                                         targetIndex 1 (3 certs incl. root)
        //
        // "other" covers software chains: both the fixed Google software root and the rotating
        // "Droid Unregistered Device CA" of newer emulators sign the attestation certificate directly.
        val path = rootFirst.drop(1)
        val targetIndex = when {
            chain.isFactoryProvisioned() -> 2 // serialNumber RDN below the root
            chain.isRemoteKeyProvisioned() -> 3 // CN=Droid CA2, O=Google LLC below the root
            // Google accepts any other 4-certificate chain as factory-shaped. Its own TODO says this only exists
            // because of badly formed test data; kept for identical results.
            chain.size == 4 -> 2
            else -> 1
        }
        var issuer = trustAnchor.principal ?: root.tbsCertificate.issuerName
        path.forEachIndexed { index, certificate ->
            // Nothing may follow the target: this rejects chains extended below the attested key, where an attacker
            // uses the attested key as a CA for a key of their own (Google: CHAIN_EXTENDED_FOR_KEY).
            require(index <= targetIndex) { "Unexpected certificate after the target certificate" }
            require(certificate.tbsCertificate.issuerName.matches(issuer)) { "Subject/issuer name chaining check failed" }
            // The extension must sit exactly on the target and nowhere else. This rejects fake extensions on
            // intermediates and chains too short for their provisioning type (their leaf sits before targetIndex).
            // Together with the check above, it fixes the chain length per provisioning type.
            val hasAttestation = certificate.tbsCertificate.extensions.any { it.oid == AttestationKeyDescription.oid }
            require(hasAttestation == (index == targetIndex)) { "Unexpected attestation extension placement" }
            issuer = certificate.tbsCertificate.subjectName
        }
    }

    override fun CertificateChain.securityLevel(): AttestationKeyDescription.SecurityLevel? = when {
        isFactoryProvisioned() -> if (listOf(get(1), get(size - 2)).any {
                it.tbsCertificate.subjectName.toRfc2253String().contains("strongbox", ignoreCase = true)
            }) AttestationKeyDescription.SecurityLevel.STRONGBOX else null

        isRemoteKeyProvisioned() -> when (get(1).tbsCertificate.subjectName.relativeDistinguishedNames
            .flatMap { it.attrsAndValues }.lastOrNull { it.oid == AttributeTypeAndValue.OID.organizationName }
            ?.asn1?.toRepresentation()?.value?.asPrimitive()?.decodeToString()) {
            "TEE" -> AttestationKeyDescription.SecurityLevel.TRUSTED_ENVIRONMENT
            "StrongBox" -> AttestationKeyDescription.SecurityLevel.STRONGBOX
            else -> AttestationKeyDescription.SecurityLevel.SOFTWARE
        }

        else -> null
    }

    private fun CertificateChain.isFactoryProvisioned(): Boolean = get(size - 2).tbsCertificate.subjectName
        .relativeDistinguishedNames.any { rdn -> rdn.attrsAndValues.any { it.oid == AttributeTypeAndValue.OID.serialNumber } }

    // Preserve JDK canonical DN equality for issuer and trust-anchor matching,
    // including whitespace and Unicode normalization.
    private fun Name.matches(other: Name): Boolean = X500Principal(asn1.toDer()) == X500Principal(other.asn1.toDer())
}
