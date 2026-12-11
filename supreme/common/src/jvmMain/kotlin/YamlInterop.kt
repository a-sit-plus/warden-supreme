package at.asitplus.attestation

import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.longOrNull
import net.mamoe.yamlkt.YamlElement
import net.mamoe.yamlkt.YamlList
import net.mamoe.yamlkt.YamlLiteral
import net.mamoe.yamlkt.YamlMap
import net.mamoe.yamlkt.YamlNull
import net.mamoe.yamlkt.toYamlElement

internal actual fun Encoder.encodeAsYaml(element: JsonElement): Boolean {
    if (!isYamlEncoder()) return false
    encodeSerializableValue(YamlElement.serializer(), jsonElementToYamlElement(element))
    return true
}

internal actual fun Decoder.decodeYamlAsJsonOrNull(): JsonElement? =
    if (isYamlDecoder()) yamlElementToJsonElement(decodeSerializableValue(YamlElement.serializer())) else null

internal fun jsonElementToYamlElement(element: JsonElement): YamlElement =
    jsonElementToPlain(element).toYamlElement()

private fun jsonElementToPlain(element: JsonElement): Any? = when (element) {
    is JsonObject -> element.entries.associate { (k, v) -> k to jsonElementToPlain(v) }
    is JsonArray -> element.jsonArray.map { jsonElementToPlain(it) }
    is JsonPrimitive -> when {
        element.isString -> element.content
        element.booleanOrNull != null -> element.booleanOrNull
        element.longOrNull != null -> element.longOrNull
        element.doubleOrNull != null -> element.doubleOrNull
        else -> element.content
    }
    else -> null
}

internal fun yamlElementToJsonElement(element: YamlElement): JsonElement = when (element) {
    is YamlMap -> buildJsonObject {
        element.content.forEach { (k, v) ->
            val key = k.content?.toString() ?: "null"
            put(key, yamlElementToJsonElement(v))
        }
    }
    is YamlList -> buildJsonArray {
        element.content.forEach { add(yamlElementToJsonElement(it)) }
    }
    is YamlNull -> JsonPrimitive(null as String?)
    is YamlLiteral -> yamlLiteralToJsonPrimitive(element)
    else -> JsonPrimitive(element.content?.toString())
}

private fun yamlLiteralToJsonPrimitive(literal: YamlLiteral): JsonPrimitive {
    val content = literal.content
    val lower = content.lowercase()
    if (lower == "true" || lower == "false") return JsonPrimitive(lower == "true")
    content.toLongOrNull()?.let { return JsonPrimitive(it) }
    content.toDoubleOrNull()?.let { return JsonPrimitive(it) }
    return JsonPrimitive(content)
}
