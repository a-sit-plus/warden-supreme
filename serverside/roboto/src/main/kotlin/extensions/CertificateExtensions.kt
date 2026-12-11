package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.catchingUnwrapped
import co.nstant.`in`.cbor.CborDecoder
import java.security.cert.X509Certificate
import at.asitplus.signum.indispensable.toKmpCertificate


import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.asn1
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.decodeToString
import co.nstant.`in`.cbor.model.UnsignedInteger
import com.android.keyattestation.verifier.asInteger

@JvmName("getRkpDataFromChain")
fun CertificateChain.getRkpData(): co.nstant.`in`.cbor.model.Map? = catchingUnwrapped {
    require(isRemoteKeyProvisioned())
    get(1).tbsCertificate.extensions.firstOrNull { it.oid == ObjectIdentifier(OID_RKP) }?.let {
        CborDecoder.decode(it.asn1.toRepresentation().value).first() as co.nstant.`in`.cbor.model.Map
    }
}.getOrNull()

@JvmName("getRemotelyProvisionedCertificateCount")
fun CertificateChain.getNumberOfRemotelyProvisionedCertificates(): Int? = catchingUnwrapped {
    requireNotNull(getRkpData()?.get(UnsignedInteger(1L))).asInteger()
}.getOrNull()

@JvmName("isRemotelyProvisioned")
fun CertificateChain.isRemoteKeyProvisioned(): Boolean = size >= 2 && get(size - 2).isRkpIntermediate()

/** Whether this is the RKP intermediate (`CN=Droid CA2, O=Google LLC`) that sits directly below the root of RKP chains. */
internal fun Certificate.isRkpIntermediate(): Boolean {
    val attributes = tbsCertificate.subjectName.relativeDistinguishedNames
        .flatMap { it.attrsAndValues }
        .filter { it.oid == AttributeTypeAndValue.OID.commonName || it.oid == AttributeTypeAndValue.OID.organizationName }
        .associate { it.oid to it.asn1.toRepresentation().value.asPrimitive().decodeToString() }
    return attributes[AttributeTypeAndValue.OID.commonName] == "Droid CA2" &&
        attributes[AttributeTypeAndValue.OID.organizationName] == "Google LLC"
}

/**
 * Returns the parsed, but generic contents of the [Remote Key Provisioning
 * extension](https://source.android.com/docs/security/features/keystore/attestation#provisioninginfo_extension),
 * if present in an Android attestation certificate chain.
 * One would assume that we could define a type-safe data structure for that, but Samsung being Samsung
 * has kindly reminded us of the fact that phrases like "conforms schema" are thrown around far too often in specifications.
 *
 * Google's code has such a type for that, but I wouldn't trust vendors to observe the CBOR schema,
 * so we just check for valid CBOR as a baseline.
 *
 * @see getNumberOfRemotelyProvisionedCertificates to get the number of issued certificates
 */
@Deprecated(
    "Use the overload on a Signum CertificateChain.",
    ReplaceWith("map { it.toKmpCertificate() }.getRkpData()", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
fun List<X509Certificate>.getRkpData(): co.nstant.`in`.cbor.model.Map? =
    catchingUnwrapped { map { it.toKmpCertificate() } }.getOrNull()?.getRkpData()

/**
 * **TRIES** to parse the number of remotely provisioned attestation certificates.
 * Note that this method returning `null` does not necessarily mean that a remotely provisioned
 * certificate is not present. It could very well be that the extension is present but botched.
 * (Looking at you, Samsung!).
 *
 * @see isRemoteKeyProvisioned
 */
@Deprecated(
    "Use the overload on a Signum CertificateChain.",
    ReplaceWith("map { it.toKmpCertificate() }.getNumberOfRemotelyProvisionedCertificates()", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
fun List<X509Certificate>.getNumberOfRemotelyProvisionedCertificates(): Int? =
    catchingUnwrapped { map { it.toKmpCertificate() } }.getOrNull()?.getNumberOfRemotelyProvisionedCertificates()

/**
 * Indicates whether the attestation certificate in this certificate chain is remotely provisioned.
 *
 * This snippet incorporates [code](https://github.com/android/keyattestation/blob/main/src/main/kotlin/provider/KeyAttestationCertPath.kt#L119) from Google's CertPathValidator
 */
@Deprecated(
    "Use the overload on a Signum CertificateChain.",
    ReplaceWith("map { it.toKmpCertificate() }.isRemoteKeyProvisioned()", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
fun List<X509Certificate>.isRemoteKeyProvisioned(): Boolean =
    catchingUnwrapped { map { it.toKmpCertificate() } }.getOrNull()?.isRemoteKeyProvisioned() ?: false
