package examples.docs.legacy

import at.asitplus.attestation.IosAttestationConfiguration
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
import at.asitplus.signum.supreme.signature
import ch.veehait.devicecheck.appattest.attestation.ValidatedAttestation
import ch.veehait.devicecheck.appattest.receipt.Receipt
import ch.veehait.devicecheck.appattest.receipt.Receipt.ReceiptAttribute
import kotlinx.datetime.Month
import java.nio.ByteBuffer
import java.security.MessageDigest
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
    suspend fun respondTo(challenge: AttestationChallenge, attested: Boolean = true): Pkcs10CertificationRequest {
        val attestation = attest(challenge.nonce)
        return attestation.leafSigner.sign(
            TbsCertificationRequest(
                subjectName = listOf(RelativeDistinguishedName(challenge.getRdnSerialNumber())),
                publicKey = attestation.leafSigner.publicKey,
                attributes = if (!attested) emptyList() else listOf(
                    Pkcs10CertificationRequestAttribute(
                        challenge.proofOID,
                        Asn1String.UTF8(AndroidKeystoreAttestation(attestation.certificateChain).jsonEncoded).encodeToTlv(),
                    )
                ),
            )
        ).getOrThrow()
    }
}

/**
 * Stands in for an iPhone whose app was attested earlier. The receipt is made up: checking an assertion only takes the app and the key
 * from it.
 */
internal class FakeIosDevice {
    private val attested = FakeAndroidDevice().attest(byteArrayOf())

    val app = IosAttestationConfiguration.AppData(teamIdentifier = "9CYHJNG644", bundleIdentifier = "at.asitplus.attestation.client")
    private val appId = "${app.teamIdentifier}.${app.bundleIdentifier}".encodeToByteArray()

    val validatedAttestation: ValidatedAttestation = run {
        val certificate = attested.jcaCertificateChain.first()
        val now = java.time.Instant.now()
        fun attribute(type: Receipt.AttributeType, value: ByteArray) =
            Receipt.AttributeSequence(type.field.toBigInteger(), 1.toBigInteger(), value)

        ValidatedAttestation(
            certificate,
            Receipt(
                Receipt.Payload(
                    appId = ReceiptAttribute.String(attribute(Receipt.AttributeType.APP_ID, appId)),
                    attestationCertificate = ReceiptAttribute.X509Certificate(
                        attribute(Receipt.AttributeType.ATTESTED_PUBLIC_KEY, certificate.encoded)
                    ),
                    clientHash = ReceiptAttribute.ByteArray(attribute(Receipt.AttributeType.CLIENT_HASH, byteArrayOf())),
                    token = ReceiptAttribute.String(attribute(Receipt.AttributeType.TOKEN, byteArrayOf())),
                    type = ReceiptAttribute.Type(attribute(Receipt.AttributeType.RECEIPT_TYPE, "ATTEST".encodeToByteArray())),
                    environment = null,
                    creationTime = ReceiptAttribute.Instant(
                        attribute(Receipt.AttributeType.CREATION_TIME, "$now".encodeToByteArray())
                    ),
                    riskMetric = null,
                    notBefore = null,
                    expirationTime = ReceiptAttribute.Instant(
                        attribute(Receipt.AttributeType.EXPIRATION_TIME, "$now".encodeToByteArray())
                    ),
                ),
                byteArrayOf(),
            ),
            null,
        )
    }

    /** What `DCAppAttestService.generateAssertion` returns when the key signs for the [counter]-th time. */
    suspend fun assert(clientData: ByteArray, counter: Int): ByteArray {
        val authenticatorData = sha256(appId) + 0 + ByteBuffer.allocate(Int.SIZE_BYTES).putInt(counter).array()
        val signature = attested.leafSigner.sign(sha256(authenticatorData + sha256(clientData))).signature.encodeToDer()
        // CBOR: a map of two entries, each a text and a byte string
        return byteArrayOf(0xA2.toByte()) +
                (0x60 + "signature".length).toByte() + "signature".encodeToByteArray() +
                0x58 + signature.size.toByte() + signature +
                (0x60 + "authenticatorData".length).toByte() + "authenticatorData".encodeToByteArray() +
                0x58 + authenticatorData.size.toByte() + authenticatorData
    }

    private fun sha256(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data)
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
