@file:JvmMultifileClass
@file:JvmName("CertificateExtensionsKt")

package at.asitplus.attestation.android

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.toKmpCertificate
import co.nstant.`in`.cbor.CborDecoder
import java.security.cert.X509Certificate

/**
 * Returns the parsed, but generic contents of the [Remote Key Provisioning
 * extension](https://source.android.com/docs/security/features/keystore/attestation#provisioninginfo_extension),
 * if present in an Android attestation certificate chain, as `co.nstant.in:cbor` map.
 * Unlike [getRkpData], this only checks for valid CBOR, so it also returns maps that do not follow the schema.
 *
 * **Migration:** this was called `getRkpData()` before. `getRkpData()` now returns the typed, multiplatform
 * [RkpProvisioningInfo].
 */
@JvmName("getRkpCborMapFromChain")
fun CertificateChain.getRkpCborMap(): co.nstant.`in`.cbor.model.Map? = catchingUnwrapped {
    rkpExtensionCbor()?.let { CborDecoder.decode(it).first() as co.nstant.`in`.cbor.model.Map }
}.getOrNull()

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
    "Use getRkpCborMap() on a Signum CertificateChain, or getRkpData() for the typed provisioning info.",
    ReplaceWith("map { it.toKmpCertificate() }.getRkpCborMap()", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
fun List<X509Certificate>.getRkpData(): co.nstant.`in`.cbor.model.Map? =
    catchingUnwrapped { map { it.toKmpCertificate() } }.getOrNull()?.getRkpCborMap()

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
