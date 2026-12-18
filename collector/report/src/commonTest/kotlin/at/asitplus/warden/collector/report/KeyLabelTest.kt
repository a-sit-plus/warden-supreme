package at.asitplus.warden.collector.report

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.MLDSA44_ECDSA_P256_SHA256
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals

class KeyLabelTest {

    private fun label(fixture: String) = keyLabelForSpki(Base64.decode(fixture))

    @Test
    fun labelsKeysAsWrittenToKeyDer() {
        assertEquals("EC P-256", label(SpkiFixtures.EC_P256))
        assertEquals("EC P-384", label(SpkiFixtures.EC_P384))
        assertEquals("RSA 2048", label(SpkiFixtures.RSA_2048))
        assertEquals("ML-DSA-65", label(SpkiFixtures.ML_DSA_65))
        assertEquals("ML-DSA-87", label(SpkiFixtures.ML_DSA_87))
    }

    @Test
    fun labelsTheAttestedKeyOfARealAppAttestSample() {
        assertEquals("EC P-256", label(SpkiFixtures.IOS_APP_ATTEST))
    }

    private fun spki(oid: String) =
        SubjectPublicKeyInfo(X509AlgorithmIdentifier(ObjectIdentifier(oid), null), Asn1BitString(byteArrayOf(1, 2, 3)))

    @Test
    fun unknownAlgorithmsFallBackToTheirNameOrDottedOid() {
        val named = KnownOIDs.MLDSA44_ECDSA_P256_SHA256
        assertEquals("MLDSA44-ECDSA-P256-SHA256", keyLabel(spki(named.toString())))
        assertEquals("1.2.3.4.5.6.7", keyLabel(spki("1.2.3.4.5.6.7")))
    }

    @Test
    fun malformedInputYieldsQuestionMark() {
        assertEquals(UNKNOWN_KEY_LABEL, keyLabelForSpki(byteArrayOf()))
        assertEquals(UNKNOWN_KEY_LABEL, keyLabelForSpki(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)))
        assertEquals(UNKNOWN_KEY_LABEL, keyLabelForSpki(byteArrayOf(0x30, 0x7f, 0x01)))
        val ec = Base64.decode(SpkiFixtures.EC_P256)
        assertEquals(UNKNOWN_KEY_LABEL, keyLabelForSpki(ec.copyOf(40)))
        // trailing bytes are rejected
        assertEquals(UNKNOWN_KEY_LABEL, keyLabelForSpki(ec + ec))
        // an EC key without a curve parameter is still recognised as EC
        assertEquals("EC ?", keyLabel(spki("1.2.840.10045.2.1")))
    }
}
