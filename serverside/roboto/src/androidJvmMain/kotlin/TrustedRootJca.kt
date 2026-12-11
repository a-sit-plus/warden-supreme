@file:JvmName("TrustedRootJca")

package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.toPublicKey
import java.security.MessageDigest
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal
import at.asitplus.signum.indispensable.pki.TrustAnchor as SignumTrustAnchor

/** [TrustedRoot.publicKey] as JCA key. JCA types are second-class: prefer [TrustedRoot.publicKey]. */
val TrustedRoot.jcaPublicKey: java.security.PublicKey get() = publicKey.toJcaPublicKey()

/** [TrustedRoot.trustAnchor] as JCA trust anchor. JCA types are second-class: prefer [TrustedRoot.trustAnchor]. */
val TrustedRoot.jcaTrustAnchor: TrustAnchor get() = trustAnchor.toJcaTrustAnchor()

/** [TrustedRoot.PublicKey.caName] as JCA principal. JCA types are second-class: prefer [TrustedRoot.PublicKey.caName]. */
val TrustedRoot.PublicKey.jcaCaName: X500Principal? get() = caName?.toX500Principal()

/** [TrustedRoot.Certificate.certificate] as JCA certificate. JCA types are second-class: prefer [TrustedRoot.Certificate.certificate]. */
val TrustedRoot.Certificate.jcaCertificate: X509Certificate get() = value.toJcaCertificateBlocking()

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
operator fun TrustedRoot.PublicKey.Companion.invoke(publicKey: java.security.PublicKey, caName: X500Principal? = null) =
    TrustedRoot.PublicKey(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })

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
operator fun TrustedRoot.PublicKey.Companion.invoke(
    publicKey: java.security.PublicKey, caName: X500Principal? = null,
    enforceFactoryProvisionedChainValidity: Boolean,
): TrustedRoot.PublicKey = TrustedRoot.PublicKey.AndroidSpecific(
    publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity
)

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
operator fun TrustedRoot.PublicKey.AndroidSpecific.Companion.invoke(
    publicKey: java.security.PublicKey, caName: X500Principal? = null,
    enforceFactoryProvisionedChainValidity: Boolean,
) = TrustedRoot.PublicKey.AndroidSpecific(
    publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity
)

@Deprecated(
    "Use the constructor that takes a Signum certificate.",
    ReplaceWith(
        "TrustedRoot.Certificate(certificate.toKmpCertificate())",
        "at.asitplus.attestation.android.TrustedRoot",
        "at.asitplus.signum.indispensable.toKmpCertificate",
    ),
)
operator fun TrustedRoot.Certificate.Companion.invoke(certificate: X509Certificate) =
    TrustedRoot.Certificate(certificate.toKmpCertificate())

@Deprecated(
    "Use the factory that takes a Signum certificate.",
    ReplaceWith(
        "TrustedRoot.Certificate(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)",
        "at.asitplus.attestation.android.TrustedRoot",
        "at.asitplus.signum.indispensable.toKmpCertificate",
    ),
)
operator fun TrustedRoot.Certificate.Companion.invoke(
    certificate: X509Certificate, enforceFactoryProvisionedChainValidity: Boolean,
): TrustedRoot.Certificate =
    TrustedRoot.Certificate.AndroidSpecific(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)

@Deprecated(
    "Use the constructor that takes a Signum certificate.",
    ReplaceWith(
        "TrustedRoot.Certificate.AndroidSpecific(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)",
        "at.asitplus.attestation.android.TrustedRoot",
        "at.asitplus.signum.indispensable.toKmpCertificate",
    ),
)
operator fun TrustedRoot.Certificate.AndroidSpecific.Companion.invoke(
    certificate: X509Certificate, enforceFactoryProvisionedChainValidity: Boolean,
) = TrustedRoot.Certificate.AndroidSpecific(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)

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
operator fun TrustedRoot.Companion.invoke(publicKey: java.security.PublicKey, caName: X500Principal? = null) =
    TrustedRoot.PublicKey(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })

@Deprecated(
    "Use the factory that takes a Signum certificate.",
    ReplaceWith(
        "TrustedRoot(cert.toKmpCertificate())",
        "at.asitplus.attestation.android.TrustedRoot",
        "at.asitplus.signum.indispensable.toKmpCertificate",
    ),
)
operator fun TrustedRoot.Companion.invoke(cert: X509Certificate) = TrustedRoot.Certificate(cert.toKmpCertificate())

internal fun Name.toX500Principal(): X500Principal = X500Principal(asn1.toDer())
