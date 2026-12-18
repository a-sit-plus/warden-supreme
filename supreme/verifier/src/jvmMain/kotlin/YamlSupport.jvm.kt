package at.asitplus.attestation.supreme

import at.asitplus.attestation.isYamlDecoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import net.mamoe.yamlkt.YamlElement
import net.mamoe.yamlkt.YamlList
import net.mamoe.yamlkt.YamlLiteral
import net.mamoe.yamlkt.YamlMap
import net.mamoe.yamlkt.YamlNull

internal actual fun Decoder.decodeYamlAsJsonOrNull(): JsonElement? =
    if (isYamlDecoder()) decodeSerializableValue(YamlElement.serializer()).toJsonElement() else null

private fun YamlElement.toJsonElement(): JsonElement = when (this) {
    is YamlMap -> buildJsonObject {
        content.forEach { (key, value) -> put(key.content.toString(), value.toJsonElement()) }
    }
    is YamlList -> buildJsonArray { content.forEach { add(it.toJsonElement()) } }
    is YamlNull -> JsonPrimitive(null as String?)
    is YamlLiteral -> JsonPrimitive(content)
    else -> JsonPrimitive(content?.toString())
}
