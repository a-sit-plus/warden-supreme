package examples.docs.migration

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AuthorizationList
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.generator.AttestationSpecBuilder
import at.asitplus.attestation.generator.androidAttestationIssuer
import at.asitplus.attestation.supreme.AttestationChallenge
import at.asitplus.awesn1.Asn1String
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.jsonEncoded
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.CertificationRequest
import at.asitplus.signum.indispensable.pki.CsrAttribute
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificationRequest
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import kotlinx.datetime.Month
import kotlin.time.Clock

// Counterpart of docs/migration-legacy/src/jvmTest/kotlin/examples/LegacyFixtures.kt. Keep both in step.

internal const val appPackage = "at.asitplus.attestation_client"
internal val appSignerDigest = ByteArray(32) { 0x11 }

/** Stands in for an Android phone: its attestations lead to a root of its own instead of Google's. */
internal class FakeAndroidDevice {
    private val issuer = androidAttestationIssuer { factoryProvisioned() }

    val root: TrustedRoot get() = TrustedRoot.Certificate(issuer.rootCertificate)

    fun attest(challenge: ByteArray) = issuer.issue { statement(challenge) }

    fun attest(key: PublicKey, challenge: ByteArray): CertificateChain = issuer.issueChain(key) { statement(challenge) }

    private fun AttestationSpecBuilder.statement(challenge: ByteArray) {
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
    suspend fun respondTo(
        challenge: AttestationChallenge,
        createKey: suspend () -> Signer,
    ): CertificationRequest {
        val key = createKey()
        return key.sign(
            TbsCertificationRequest(
                subjectName = Name(listOf(RelativeDistinguishedName(challenge.getRdnSerialNumber()))),
                publicKey = key.publicKey,
                attributes = listOf(
                    CsrAttribute(
                        challenge.proofOID,
                        Asn1String.UTF8(AndroidKeystoreAttestation(attest(key.publicKey, challenge.nonce)).jsonEncoded)
                            .encodeToTlv(),
                    )
                ),
            )
        )
    }
}

internal fun configurationTrusting(root: TrustedRoot) = AndroidAttestationConfiguration(
    applications = listOf(AndroidAttestationConfiguration.AppData(appPackage, setOf(appSignerDigest))),
    hardwareTrustedRoots = setOf(root),
    revocation = emptyList(),
)
