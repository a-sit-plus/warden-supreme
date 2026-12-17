import at.asitplus.attestation.Warden
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldNotBeInstanceOf

val WardenInitTest by matrixSuite {
    // DER: SEQUENCE { BOOLEAN TRUE }
    val validBasicConstraints = byteArrayOf(0x30, 0x03, 0x01, 0x01, 0xFF.toByte())

    test("installs the PKIX providers, also when called repeatedly") {
        repeat(2) { Warden.init() }
        CertificateExtension(BasicConstraints.oid, true, validBasicConstraints)
            .shouldBeInstanceOf<BasicConstraints>().ca shouldBe true
        AttributeTypeAndValue.fromString("CN=Warden").shouldBeInstanceOf<CommonName>()
    }

    test("a malformed standard extension stays untyped instead of failing") {
        Warden.init()
        CertificateExtension(BasicConstraints.oid, true, byteArrayOf(0x04, 0x00)).let {
            it.shouldNotBeInstanceOf<BasicConstraints>()
            it.oid shouldBe BasicConstraints.oid
            it.critical shouldBe true
        }
    }
}
