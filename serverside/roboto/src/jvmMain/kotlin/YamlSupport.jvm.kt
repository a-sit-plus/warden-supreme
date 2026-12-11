package at.asitplus.attestation.android

import at.asitplus.attestation.isYamlDecoder
import at.asitplus.attestation.isYamlEncoder
import at.asitplus.attestation.android.AndroidAppDataSerializer.decodeOverrides
import at.asitplus.attestation.android.AndroidAppDataSerializer.moveOverride
import kotlinx.serialization.KSerializer
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import net.mamoe.yamlkt.Yaml
import net.mamoe.yamlkt.YamlElement
import net.mamoe.yamlkt.YamlList
import net.mamoe.yamlkt.YamlLiteral
import net.mamoe.yamlkt.YamlMap

internal actual fun Encoder.encodeYamlScalarList(values: List<String>): Boolean {
    if (!isYamlEncoder()) return false
    encodeSerializableValue(YamlElement.serializer(), YamlList(values.map(::YamlLiteral)))
    return true
}

internal actual fun Decoder.decodeYamlScalarsOrNull(): List<String>? {
    if (!isYamlDecoder()) return null
    return when (val element = decodeSerializableValue(YamlElement.serializer())) {
        is YamlLiteral -> listOf(requireNotNull(element.content))
        is YamlList -> element.map {
            require(it is YamlLiteral) { "Trust root entries must be scalar values" }
            requireNotNull(it.content)
        }

        else -> error("Trust root must be a scalar or list")
    }
}

private val yamlWireKey = YamlLiteral(AndroidAppDataSerializer.wireKey)
private val yamlLegacyKey = YamlLiteral(AndroidAppDataSerializer.legacyKey)

internal actual fun Encoder.encodeAppDataYaml(
    delegate: KSerializer<AndroidAttestationConfiguration.AppData>,
    value: AndroidAttestationConfiguration.AppData,
): Boolean {
    if (!isYamlEncoder()) return false
    val yaml = Yaml { serializersModule = this@encodeAppDataYaml.serializersModule }
    // ponytail: reuse the native YAML serializer to preserve the other AppData fields.
    val fields = yaml.decodeYamlMapFromString(yaml.encodeToString(delegate, value))
    encodeSerializableValue(YamlMap.serializer(), YamlMap(fields.content.moveOverride(yamlLegacyKey, yamlWireKey)))
    return true
}

internal actual fun Decoder.decodeAppDataYamlOrNull(
    delegate: KSerializer<AndroidAttestationConfiguration.AppData>,
): AndroidAttestationConfiguration.AppData? {
    if (!isYamlDecoder()) return null
    val yaml = Yaml { serializersModule = this@decodeAppDataYamlOrNull.serializersModule }
    val fields = decodeSerializableValue(YamlMap.serializer()).content
    val overrides = fields[yamlWireKey]
    if (overrides is YamlMap) AndroidAppDataSerializer.validateOverrideKeys(overrides.keys.map { it.content })
    val input = fields.decodeOverrides(yamlWireKey, yamlLegacyKey, overrides is YamlList)
    return yaml.decodeFromString(delegate, yaml.encodeToString(YamlMap.serializer(), YamlMap(input)))
}
