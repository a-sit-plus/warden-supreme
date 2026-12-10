package examples.docs.config.minimal
import at.asitplus.attestation.supreme.AttestationVerifier
import at.asitplus.attestation.supreme.SupremeConfiguration

// --8<-- [start:minimal-verifier]
val verifier = AttestationVerifier(
    SupremeConfiguration(
        android = makoto.androidAttestationConfiguration!!,
        ios = makoto.iosAttestationConfiguration!!,
    )
)/*(1)!*/
// --8<-- [end:minimal-verifier]
