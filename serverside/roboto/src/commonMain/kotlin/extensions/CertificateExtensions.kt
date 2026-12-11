@file:JvmMultifileClass
@file:JvmName("CertificateExtensionsKt")

package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.asn1
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.decodeToString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.Cbor
import kotlinx.serialization.cbor.CborLabel
import kotlin.jvm.JvmMultifileClass
import kotlin.jvm.JvmName

/**
 * Contents of the [provisioning-info extension](https://source.android.com/docs/security/features/keystore/attestation#provisioninginfo_extension)
 * of remotely provisioned attestation certificate chains.
 * Vendors do not reliably observe the CBOR schema (looking at you, Samsung!), so every field is optional and
 * unknown entries are ignored.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class RkpProvisioningInfo(
    /** The number of certificates issued to the device in the last 30 days (key `1`). */
    @CborLabel(1) val certificatesIssued: Int? = null,
)

@OptIn(ExperimentalSerializationApi::class)
private val rkpCbor = Cbor {
    preferCborLabelsOverNames = true
    ignoreUnknownKeys = true
}

/** The raw CBOR of the provisioning-info extension, if this is a remotely provisioned chain that carries one. */
internal fun CertificateChain.rkpExtensionCbor(): ByteArray? = catchingUnwrapped {
    require(isRemoteKeyProvisioned())
    get(1).tbsCertificate.extensions.firstOrNull { it.oid == ObjectIdentifier(OID_RKP) }?.asn1?.toRepresentation()?.value
}.getOrNull()

/**
 * Returns the parsed contents of the [Remote Key Provisioning
 * extension](https://source.android.com/docs/security/features/keystore/attestation#provisioninginfo_extension),
 * if present in an Android attestation certificate chain and valid CBOR of the expected shape.
 *
 * **Migration:** this used to return the generic CBOR map of the `co.nstant.in:cbor` library. That variant is now
 * JVM-only and called `getRkpCborMap()`.
 *
 * @see getNumberOfRemotelyProvisionedCertificates to get the number of issued certificates
 */
@JvmName("getRkpDataFromChain")
fun CertificateChain.getRkpData(): RkpProvisioningInfo? = catchingUnwrapped {
    rkpExtensionCbor()?.let { rkpCbor.decodeFromByteArray(RkpProvisioningInfo.serializer(), it) }
}.getOrNull()

/**
 * **TRIES** to parse the number of remotely provisioned attestation certificates.
 * Note that this method returning `null` does not necessarily mean that a remotely provisioned
 * certificate is not present. It could very well be that the extension is present but botched.
 * (Looking at you, Samsung!).
 *
 * @see isRemoteKeyProvisioned
 */
@JvmName("getRemotelyProvisionedCertificateCount")
fun CertificateChain.getNumberOfRemotelyProvisionedCertificates(): Int? = getRkpData()?.certificatesIssued

/**
 * Indicates whether the attestation certificate in this certificate chain is remotely provisioned.
 *
 * This snippet incorporates [code](https://github.com/android/keyattestation/blob/main/src/main/kotlin/provider/KeyAttestationCertPath.kt#L119) from Google's CertPathValidator
 */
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
