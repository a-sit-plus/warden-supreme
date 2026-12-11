package at.asitplus.attestation.android

import at.asitplus.attestation.android.engine.AndroidAttestationEngine
import at.asitplus.attestation.android.engine.RtgAttestationEngine
import at.asitplus.attestation.android.engine.SupremeAttestationEngine

internal actual fun createEngine(
    software: Boolean,
    configuration: AndroidAttestationConfiguration,
    verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean,
    revocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
): AndroidAttestationEngine<*, *> = when {
    configuration.supremeParser && software -> SupremeAttestationEngine.Software(configuration, verifyChallenge, revocationCheckers)
    configuration.supremeParser -> SupremeAttestationEngine.Hardware(configuration, verifyChallenge, revocationCheckers)
    software -> RtgAttestationEngine.Software(configuration, verifyChallenge, revocationCheckers)
    else -> RtgAttestationEngine.Hardware(configuration, verifyChallenge, revocationCheckers)
}
