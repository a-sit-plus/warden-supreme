@file:OptIn(ExperimentalTime::class)

package at.asitplus.attestation

import at.asitplus.attestation.data.TEST_REVOCATION
import at.asitplus.signum.Signum
import kotlinx.serialization.decodeFromByteArray


import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.PatchLevel
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.android.closestToRootOrNull
import at.asitplus.attestation.android.hasAndroidKeyAttestationExtensionOid
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.attestation.data.CreatedAttestation
import at.asitplus.attestation.data.SecurityLevel
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.pki.Certificate as SignumX509Certificate
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.ExperimentalTime
import at.asitplus.signum.indispensable.toKmpCertificate

val GeneratedAttestationTests by matrixSuite {

    val challenge = "42".encodeToByteArray()
    val packageName = "fa.ke.it.till.you.make.it"
    val signatureDigest = Random.nextBytes(32)
    val appVersion = 5
    val androidVersion = 11

    val createdAttestation = FakeAttestations.createAttestationWithKeys(
        challenge,
        packageName,
        signatureDigest,
        appVersion,
        androidVersion,
        securityLevel = SecurityLevel.STRONGBOX,
        attestationLeafCanSignCertificates = true
    )
    val attestationProof = createdAttestation.certificateChain

    fun prependForgedAttestationLeaf(chain: List<X509Certificate>): List<X509Certificate> {
        val attestationLeaf = chain.first()
        val forgedKeyPair = KeyPairGenerator.getInstance("EC").also { it.initialize(256) }.genKeyPair()
        val now = Date()
        val forgedLeaf = X509v3CertificateBuilder(
            X500Name("CN=Forged Issuer"),
            BigInteger.valueOf(Random.nextLong()),
            now,
            Date(now.time + 60_000L),
            X500Name("CN=Forged Subject"),
            SubjectPublicKeyInfo.getInstance(forgedKeyPair.public.encoded)
        ).addExtension(
            ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17"),
            false,
            ASN1OctetString.getInstance(
                attestationLeaf.getExtensionValue("1.3.6.1.4.1.11129.2.1.17")
            ).octets
        ).build(
            JcaContentSignerBuilder("SHA256withECDSA").build(forgedKeyPair.private)
        ).encoded.let {
            CertificateFactory.getInstance("X.509").generateCertificate(it.inputStream()) as X509Certificate
        }

        return listOf(forgedLeaf) + chain
    }

    fun prependSignedChildLeaf(attestation: CreatedAttestation): List<X509Certificate> {
        val attestationLeaf = attestation.certificateChain.first()
        val childKeyPair = KeyPairGenerator.getInstance("EC").also { it.initialize(256) }.genKeyPair()
        val now = Date()
        val childLeaf = X509v3CertificateBuilder(
            X500Name(attestationLeaf.subjectX500Principal.name),
            BigInteger.valueOf(Random.nextLong()),
            now,
            Date(now.time + 60_000L),
            X500Name("CN=Forged Child Subject"),
            SubjectPublicKeyInfo.getInstance(ASN1Sequence.getInstance(childKeyPair.public.encoded))
        ).build(
            JcaContentSignerBuilder("SHA256withECDSA").build(attestation.leafKeyPair.private)
        ).encoded.let {
            CertificateFactory.getInstance("X.509").generateCertificate(it.inputStream()) as X509Certificate
        }

        return listOf(childLeaf) + attestation.certificateChain
    }

    fun List<X509Certificate>.toAndroidKeystoreAttestation() =
        AndroidKeystoreAttestation(map { SignumX509Certificate.fromAsn1(it.encoded) })

    val attestationService = Makoto(
        androidAttestationConfiguration = AndroidAttestationConfiguration(
            applications = listOf(
                AndroidAttestationConfiguration.AppData(
                    packageName = packageName,
                    signerFingerprints = setOf(signatureDigest),
                    appVersion = appVersion
                )
            ),
            androidVersion = androidVersion,
            patchLevel = PatchLevel(2021, 8),
            requireStrongBox = true,
            allowBootloaderUnlock = false,
            ignoreLeafValidity = false,
            hardwareTrustedRoots = setOf(TrustedRoot.Certificate(attestationProof.last().toKmpCertificate())),
            revocation = TEST_REVOCATION,
        ),
        iosAttestationConfiguration = IosAttestationConfiguration(
            applications = listOf(
                IosAttestationConfiguration.AppData(
                    teamIdentifier = "9CYHJNG644",
                    bundleIdentifier = "at.asitplus.attestation-client"
                )
            )
        ),
        verificationTimeOffset = Duration.ZERO
    )

    "Generated Attestation Test" {
        val result = attestationService.verifyAttestation(attestationProof = attestationProof.map { it.encoded }, challenge)
            .shouldBeInstanceOf<AttestationResult.Android.Verified>()
        result.jcaAttestationCertificateClosestToRoot shouldBe attestationProof.first()

        val dbg = attestationService.collectDebugInfo(attestationProof.map { it.encoded }, challenge).serialize()

        WardenDebugAttestationStatement.deserialize(dbg).replayGenericAttestation()
            .shouldBeInstanceOf<AttestationResult.Android.Verified>().jcaAttestationCertificateClosestToRoot shouldBe attestationProof.first()
    }

    "typed verification retains the supplied Signum chain and supports the JCA result" {
        val proof = attestationProof.toAndroidKeystoreAttestation()
        val result = attestationService.verifyKeyAttestation(proof, challenge)
        result.attestedPublicKey shouldBe proof.certificateChain.first().publicKey
        val verified = result.details.shouldBeInstanceOf<AttestationResult.Android.Verified>()
        (verified.attestationCertificateChain === proof.certificateChain) shouldBe true

        // JCA types are second-class: the JCA variant takes the challenge first
        @Suppress("DEPRECATION")
        val legacy = attestationService.verifyKeyAttestation(challenge, proof)
        legacy.attestedPublicKey shouldBe attestationProof.first().publicKey
        legacy.details.shouldBeInstanceOf<AttestationResult.Android.Verified>().jcaAttestationCertificateChain shouldBe attestationProof

        val statement = WardenDebugAttestationStatement.deserialize(attestationService.collectDebugInfo(proof, challenge).serialize())
        val replay = statement.replayKeyAttestation()
        replay shouldBe result
        replay.details.shouldBeInstanceOf<AttestationResult.Android.Verified>().attestationCertificateChain shouldBe proof.certificateChain
    }

    "legacy JCA Android entry point forwards to the Signum one" {
        @Suppress("DEPRECATION")
        val legacy = attestationService.android.verifyKeyAttestation(attestationProof, challenge)
        legacy.attestedPublicKey shouldBe attestationProof.first().publicKey
        legacy.details shouldBe AttestationResult.Android.Verified(attestationProof.toAndroidKeystoreAttestation().certificateChain)
        @Suppress("DEPRECATION")
        val reordered = attestationService.android.verifyKeyAttestation(challenge, attestationProof)
        reordered shouldBe legacy
    }

    "Android key binding accepts an equivalent EC point in a different SPKI encoding" {
        val attestedKey = attestationProof.first().toKmpCertificate().publicKey.shouldBeInstanceOf<EcdsaPublicKey>()
        val encodedClaim = EcdsaPublicKey(attestedKey.publicPoint, !attestedKey.preferCompressedRepresentation).asn1.toDer()
        encodedClaim shouldNotBe attestedKey.asn1.toDer()

        attestationService.verifyAttestation(attestationProof.map { it.encoded }, challenge, encodedClaim)
            .shouldBeInstanceOf<AttestationResult.Android.Verified>()
    }

    "Android result surfaces attestation certificate closest to root" {
        val forgedChain = prependForgedAttestationLeaf(attestationProof)
        val result = AttestationResult.Android.Verified(forgedChain)

        forgedChain.closestToRootOrNull { it.hasAndroidKeyAttestationExtensionOid }!!.encoded shouldBe attestationProof.first().encoded

        result.isLeafAttestationCertificate shouldBe false
        result.jcaAttestationCertificateClosestToRoot shouldBe attestationProof.first()
        result.androidAttestationExtension.attestationChallenge shouldBe challenge
    }

    "Android key binding requires attestation on the leaf certificate" {
        val normal = AttestationResult.Android.Verified(attestationProof)
        normal.isLeafAttestationCertificate shouldBe true
        normal.attestationCertificateChain.requireLeafAttestationCertificateForKeyBinding().getOrThrow() shouldBe normal.attestationCertificateChain.first()

        val forged = AttestationResult.Android.Verified(prependForgedAttestationLeaf(attestationProof))
        forged.attestationCertificateChain.requireLeafAttestationCertificateForKeyBinding()
            .exceptionOrNull()
            .shouldBeInstanceOf<AttestationException.Content.Android>()
    }

    "Makoto rejects a chain-extension attack with a signed child below the attested certificate" {
        val extendedChain = prependSignedChildLeaf(createdAttestation)

        extendedChain.first().verify(attestationProof.first().publicKey)
        extendedChain.first().hasAndroidKeyAttestationExtensionOid shouldBe false
        extendedChain[1].hasAndroidKeyAttestationExtensionOid shouldBe true

        val result = attestationService.verifyKeyAttestation(
            extendedChain.toAndroidKeystoreAttestation(),
            challenge
        )

        result.attestedPublicKey shouldBe null
        result.details.shouldBeInstanceOf<AttestationResult.Error>()
        result.toJcaKeyAttestation().isSuccess shouldBe false
    }

}
