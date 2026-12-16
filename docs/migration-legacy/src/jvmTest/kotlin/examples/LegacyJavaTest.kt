package examples.docs.legacy

import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import io.kotest.matchers.shouldBe
import java.security.PublicKey
import kotlin.random.Random
import kotlin.test.Test

class LegacyJavaTest {

    private val device = FakeAndroidDevice()
    private val rootCertificate = (device.root as TrustedRoot.Certificate).certificate
    private val challenge = Random.nextBytes(16)

    @Test
    fun makoto() {
        val issued = device.attest(challenge)
        LegacyJava.makoto(configurationTrusting(device.root), AndroidKeystoreAttestation(issued.certificateChain), challenge)
            .attestedPublicKey shouldBe issued.jcaCertificateChain.first().publicKey
    }

    @Test
    fun conversions() {
        LegacyJava.conversions(rootCertificate.publicKey, rootCertificate).let { (key, certificate) ->
            // Signum converts EC keys to BouncyCastle's JCEECPublicKey, which only equals its own kind. Compare encodings.
            (key as PublicKey).encoded shouldBe rootCertificate.publicKey.encoded
            certificate shouldBe rootCertificate
        }
    }
}
