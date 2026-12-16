package examples.docs.legacy

import at.asitplus.KmmResult
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.android.Roboto
import at.asitplus.attestation.supreme.ChallengeValidator
import at.asitplus.signum.indispensable.pki.Pkcs10CertificationRequest
import at.asitplus.signum.supreme.sign.Signer
import io.kotest.matchers.shouldBe
import kotlin.reflect.KClass
import kotlin.test.Test

/**
 * Guards against this build resolving the in-tree Warden Supreme instead of the released 1.2.0. `ChallengeValidator`,
 * `Pkcs10CertificationRequest` and a `KmmResult`-returning `Signer.Ephemeral` do not exist in 2.0 (not even as
 * deprecated aliases), so this file only compiles against the legacy artefacts.
 */
class LegacyGuardTest {
    @Test
    fun legacyApiIsResolved() {
        val legacyOnly: List<KClass<*>> = listOf(ChallengeValidator::class, Pkcs10CertificationRequest::class)
        legacyOnly.size shouldBe 2
        val signer: KmmResult<Signer> = Signer.Ephemeral { ec { } }
        signer.isSuccess shouldBe true
        Makoto.version shouldBe "1.2.0"
        Roboto.version shouldBe "1.2.0"
    }
}
