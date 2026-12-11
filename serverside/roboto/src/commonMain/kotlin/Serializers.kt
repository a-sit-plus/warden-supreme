package at.asitplus.attestation.android

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

object CertificatePemSerializer : TransformingSerializerTemplate<at.asitplus.signum.indispensable.pki.Certificate, String>(
    parent = String.serializer(),
    encodeAs = { it.asn1.toPem() },
    decodeAs = { at.asitplus.signum.indispensable.pki.Certificate.fromAsn1(it) },
)

object CustomPropertiesSerializer : KSerializer<Map<String, String>> {
    private val ser = MapSerializer(String.serializer(), String.serializer())
    override val descriptor: SerialDescriptor
        get() = SerialDescriptor("at.asitplus.attestation.CustomProperties", ser.descriptor)

    @OptIn(ExperimentalSerializationApi::class)
    override fun serialize(
        encoder: Encoder,
        value: Map<String, String>
    ) {
        if (value.isNotEmpty()) ser.serialize(encoder, value)
        else encoder.encodeNull()
    }

    @OptIn(ExperimentalSerializationApi::class)
    override fun deserialize(decoder: Decoder): Map<String, String> {
        val additionalProps = decoder.decodeNullableSerializableValue(ser)
        return additionalProps ?: emptyMap()
    }

}
