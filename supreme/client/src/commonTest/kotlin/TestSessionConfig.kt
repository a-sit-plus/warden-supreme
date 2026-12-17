import at.asitplus.attestation.Warden
import de.infix.testBalloon.framework.core.TestSession

class ModuleTestSession : TestSession() {
    init { Warden.init() }
}
