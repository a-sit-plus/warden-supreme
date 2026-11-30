import at.asitplus.attestation.supreme.mldsa.installWardenMlDsa
import at.asitplus.signum.Signum
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.TestSession

/** Tests create keys (EC, ML-DSA) before any verifier installs Signum's providers. */
class ModuleTestSession : TestSession() {
    init {
        Signum.installSupreme()
        Signum.installWardenMlDsa()
    }
}
