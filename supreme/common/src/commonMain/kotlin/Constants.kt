package at.asitplus.attestation.supreme

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.awesn1.ObjectIdentifier
import org.kotlincrypto.random.CryptoRand
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

object WardenDefaults {
    /**
     * OIDs used inside the CSR
     */
    @OptIn(ExperimentalUuidApi::class)
    object OIDs {
        /**
         * Default attestation proof attribute OID
         */
        val ATTESTATION_PROOF = ObjectIdentifier(Uuid.parse("3fe0e8a9-4a7a-4cd1-a3cc-93c228908116"))

        /**
         * Default device name attribute OID, can be uses, if desired, but must be manually set
         */
        val DEVICE_NAME = ObjectIdentifier(Uuid.parse("792c51ff-6032-47a3-9c1c-2401be1b6a2f"))

    }

    /**
     * Default, secure random 64-byte nonce generator
     */
    val nonceGenerator = suspend { CryptoRand.nextBytes(ByteArray(64)) }

    /**
     * Default maximum payload size exchange between client and verifier. Affects:
     * * [AttestationChallenge]
     * * Client-sent attestation proofs, such as  [at.asitplus.signum.indispensable.pki.CertificationRequest]s
     * * Responses, like the resulting [AttestationResponse]
     */
    const val DEFAULT_MAX_ATTESTATION_PAYLOAD_BYTES: Int = 1 * 1024 * 1024

    object KeyConstraints {
        val p256Signer = at.asitplus.attestation.supreme.KeyConstraints(
            at.asitplus.attestation.supreme.KeyConstraints.AlgorithmParameters.EC(
                curve = ECCurve.SECP_256_R_1,
                allowKeyAgreement = false
            )
        )

        /**
         * Pure ML-DSA-65 signing key (post-quantum). Supported on Android 17 (API 37, KeyMint ≥ 5) and iOS 26+.
         * Requires [at.asitplus.signum.supreme.installSupremeMlDsa] on client and verifier.
         */
        val mlDsa65Signer = at.asitplus.attestation.supreme.KeyConstraints(
            at.asitplus.attestation.supreme.KeyConstraints.AlgorithmParameters.MLDSA(
                at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet.ML_DSA_65
            )
        )
    }
}
