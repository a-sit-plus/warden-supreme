package at.asitplus.attestation.android

import at.asitplus.attestation.android.engine.AndroidAttestationEngine
import at.asitplus.attestation.android.engine.SupremeAttestationEngine

// Only the Supreme engine exists on this target, whatever supremeParser says.
internal actual fun createEngine(
    software: Boolean,
    configuration: AndroidAttestationConfiguration,
    verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean,
    revocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
): AndroidAttestationEngine<*, *> =
    if (software) SupremeAttestationEngine.Software(configuration, verifyChallenge, revocationCheckers)
    else SupremeAttestationEngine.Hardware(configuration, verifyChallenge, revocationCheckers)
