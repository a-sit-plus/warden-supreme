package at.asitplus.attestation

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.supreme.installSupremeMlDsa
import kotlin.jvm.JvmStatic

/** Process-wide setup shared by all _Warden Supreme_ modules. */
object Warden {

    /**
     * Installs the _Signum_ providers _Warden Supreme_ relies on: cryptographic operations, ML-DSA, and the typed
     * representations of standard X.509 extensions and names.
     *
     * Configurations, verifiers, and clients call this on creation. Call it yourself if you use _Signum_ earlier, for
     * example to create a signer. Repeated calls are harmless.
     *
     * _Signum_ asks the provider registered last first. So register your own providers after calling this function.
     */
    @JvmStatic
    fun init() {
        Signum.installSupremeMlDsa()
        Signum.installPkix()
    }
}
