@file:JvmName("TrustedRootJca")

package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toJcaPublicKey
import java.security.MessageDigest
import java.security.cert.TrustAnchor
import javax.security.auth.x500.X500Principal
import at.asitplus.signum.indispensable.pki.TrustAnchor as SignumTrustAnchor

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

internal fun Name.toX500Principal(): X500Principal = X500Principal(asn1.toDer())
