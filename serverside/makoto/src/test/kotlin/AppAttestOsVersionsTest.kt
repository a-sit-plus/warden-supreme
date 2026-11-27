package at.asitplus.attestation

import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Date

val AppAttestOsVersionsTest by matrixSuite {

    "reads iOS version and build from the credential certificate of a real App Attest sample, without verification" {
        val sample = Attestation.fromJSON(
            requireNotNull(this::class.java.classLoader.getResourceAsStream("ios-appattest.json")).readBytes().decodeToString()
        ).shouldBeInstanceOf<IosHomebrewAttestation>()
        val credCert = Makoto.appAttestReader.readValue<AttestationObject>(sample.attestation)
            .attStmt.x5c.first().parseToCertificate()!!

        val (version, build) = credCert.appAttestOsVersions()
        version.toString() shouldBe "17.5.1"
        build!!.buildTrain shouldBe 21u
        build.minorVersion shouldBe "F"
        build.buildVer shouldBe 90u
        build.masteringCounter shouldBe null
    }

    "a certificate without Apple's OS-version extension is rejected" {
        val keys = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val certificate = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                X500Name("CN=test"), BigInteger.ONE, Date(), Date(System.currentTimeMillis() + 60_000),
                X500Name("CN=test"), keys.public,
            ).build(JcaContentSignerBuilder("SHA256withECDSA").build(keys.private))
        )
        shouldThrowAny { certificate.appAttestOsVersions() }
    }
}
