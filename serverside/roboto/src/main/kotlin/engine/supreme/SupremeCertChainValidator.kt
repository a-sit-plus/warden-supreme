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
    override fun CertificateChain.validatePath(trustedRoot: TrustedRoot, date: Instant, enforceValidity: Boolean) {
        require(size >= 3) { "At least 3 certificates are required" }
        require(last().tbsCertificate.issuerName.matches(last().tbsCertificate.subjectName)) {
            "Root certificate is not self-issued"
        }
        // Certificates below the root, issuer first.
        val path = dropLast(1).asReversed()
        val targetIndex = when {
            isFactoryProvisioned() -> 2
            isRemoteKeyProvisioned() -> 3
            size == 4 -> 2 // The reference also accepts this legacy factory shape without a serial-number RDN.
            else -> 1
        }
        var issuer = trustedRoot.anchor.principal ?: last().tbsCertificate.issuerName
        path.forEachIndexed { index, certificate ->
            require(index <= targetIndex) { "Unexpected certificate after the target certificate" }
            require(certificate.tbsCertificate.issuerName.matches(issuer)) { "Subject/issuer name chaining check failed" }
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
