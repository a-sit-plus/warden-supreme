import at.asitplus.attestation.Warden
import de.infix.testBalloon.framework.core.TestSession

/** Tests create keys (EC, ML-DSA) before any verifier installs Signum's providers. */
class ModuleTestSession : TestSession() {
    init {
        Warden.init()
    }
}
