package examples.docs.legacy

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AuthorizationList
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.generator.IssuedAttestation
import at.asitplus.attestation.generator.androidAttestationIssuer
import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.asn1.Asn1String
import at.asitplus.signum.indispensable.jsonEncoded
import at.asitplus.signum.indispensable.pki.Pkcs10CertificationRequest
import at.asitplus.signum.indispensable.pki.Pkcs10CertificationRequestAttribute
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.supreme.sign
import kotlinx.datetime.Month
import java.security.cert.X509Certificate
import kotlin.time.Clock

internal const val appPackage = "at.asitplus.attestation_client"
internal val appSignerDigest = ByteArray(32) { 0x11 }

/** Stands in for an Android phone: its attestations lead to a root of its own instead of Google's. */
internal class FakeAndroidDevice {
    private val issuer = androidAttestationIssuer { factoryProvisioned() }

    val root: TrustedRoot get() = TrustedRoot.Certificate(issuer.rootCertificate.toJcaCertificate())

    fun attest(challenge: ByteArray): IssuedAttestation = issuer.issue {
        nonce = challenge
        softwareEnforced = AuthorizationList(
            creationDateTime = AuthorizationList.CreationDateTime(Clock.System.now()),
            attestationApplicationId = AuthorizationList.AttestationApplicationId(
                packageInfos = setOf(AuthorizationList.AttestationPackageInfo(appPackage, version = 1u)),
                signatureDigests = setOf(appSignerDigest),
            ),
        )
        hardwareEnforced = AuthorizationList(
            rootOfTrust = AuthorizationList.RootOfTrust(
                verifiedBootKeyDigest = ByteArray(32) { 0x22 },
                deviceLocked = true,
                verifiedBootState = AuthorizationList.RootOfTrust.VerifiedBootState.Verified,
                verifiedBootHash = ByteArray(32) { 0x33 },
            ),
            osVersion = AuthorizationList.OsVersion(14u, 0u, 0u),
            osPatchLevel = AuthorizationList.OsPatchLevel(2026u, Month.AUGUST),
        )
    }

    /** What the Supreme client does with a challenge. */
    suspend fun respondTo(challenge: AttestationChallenge): Pkcs10CertificationRequest {
        val attestation = attest(challenge.nonce)
        return attestation.leafSigner.sign(
            TbsCertificationRequest(
                subjectName = listOf(RelativeDistinguishedName(challenge.getRdnSerialNumber())),
                publicKey = attestation.leafSigner.publicKey,
                attributes = listOf(
                    Pkcs10CertificationRequestAttribute(
                        challenge.proofOID,
                        Asn1String.UTF8(AndroidKeystoreAttestation(attestation.certificateChain).jsonEncoded).encodeToTlv(),
                    )
                ),
            )
        ).getOrThrow()
    }
}

internal val IssuedAttestation.jcaCertificateChain: List<X509Certificate>
    get() = certificateChain.map { it.toJcaCertificate() }

private fun at.asitplus.signum.indispensable.pki.X509Certificate.toJcaCertificate(): X509Certificate =
    java.security.cert.CertificateFactory.getInstance("X.509")
        .generateCertificate(encodeToDer().inputStream()) as X509Certificate

internal fun configurationTrusting(root: TrustedRoot) = AndroidAttestationConfiguration(
    applications = listOf(AndroidAttestationConfiguration.AppData(appPackage, setOf(appSignerDigest))),
    hardwareTrustedRoots = setOf(root),
    revocation = emptyList(),
)
