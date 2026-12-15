package at.asitplus.attestation.supreme

import at.asitplus.signum.indispensable.io.X509CertificateBase64UrlSerializer
import at.asitplus.signum.indispensable.pki.Certificate
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlin.jvm.JvmStatic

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

    /**
     * Encodes this response into its JSON wire form, as clients expect it, including the `type` discriminator that
     * tells [Success] and [Failure] apart.
     *
     * Always use this (or the Ktor and Spring integrations, which call it) to send a response, instead of handing the
     * response to a general-purpose JSON mapper: Jackson or Gson ignore the kotlinx.serialization serializers, a
     * customised kotlinx [kotlinx.serialization.json.Json] (naming strategy, class discriminator, …) changes the wire
     * format, and encoding a subclass with its own serializer drops the discriminator.
     *
     * Send it with HTTP status 200 even for a [Failure]: clients treat any other status as a transport error.
     */
    fun toJsonString(): String = wardenWireJson.encodeToString(AttestationResponse.serializer(), this)

    companion object {
        /**
         * Decodes a response from its JSON wire form, as produced by [toJsonString].
         *
         * Unknown keys are ignored, so that fields added by newer verifiers do not break older clients. Excessive nesting
         * is rejected before parsing (see [requireBoundedArrayNesting]); bound the size of [json] before calling this.
         *
         * @throws SerializationException if [json] is not a valid response.
         */
        @JvmStatic
        @Throws(SerializationException::class, IllegalArgumentException::class)
        fun fromJsonString(json: String): AttestationResponse {
            requireBoundedArrayNesting(json)
            return wardenWireJson.decodeFromString(AttestationResponse.serializer(), json)
        }
    }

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