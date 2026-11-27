package at.asitplus.attestation.supreme

import at.asitplus.signum.indispensable.io.X509CertificateBase64UrlSerializer
import at.asitplus.signum.indispensable.pki.Certificate
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
sealed class AttestationResponse {

    /**
     * Optional integrator-defined information, filled in after `AttestationVerifier.verifyAttestation` returns.
     *
     * Only clients that accept version 4 challenges (Warden Supreme 1.3.x and newer, see
     * [AttestationChallenge.MlDsaAndInfoCapableV4]) are known to tolerate this key, since older clients decode responses
     * strictly. Integrators who serve older clients must leave it empty. This is not enforced by Warden Supreme.
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @Serializable(with = PrimitiveMapSerializer::class)
    abstract val info: MutableMap<String, Primitive>

    @SerialName("Success")
    @Serializable
    class Success(
        val certificateChain: List<@Serializable(with = X509CertificateBase64UrlSerializer::class) Certificate>,
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @Serializable(with = PrimitiveMapSerializer::class)
        override val info: MutableMap<String, Primitive> = mutableMapOf(),
    ) : AttestationResponse()

    @SerialName("Failure")
    @Serializable
    class Failure(
        val kind: Type, val explanation: String?,
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @Serializable(with = PrimitiveMapSerializer::class)
        override val info: MutableMap<String, Primitive> = mutableMapOf(),
    ) : AttestationResponse() {
        @Serializable
        enum class Type {
            TRUST,
            TIME,

            /**
             * Invalid attestation proof content. I.e., a CSR without a nonce, an invalid nonce, or containing a non-parsable Attestation statement
             */
            CONTENT,
            INTERNAL
        }
    }
}