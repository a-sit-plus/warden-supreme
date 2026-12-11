package at.asitplus.attestation

import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.modules.SerializersModule
import kotlinx.serialization.PolymorphicSerializer
import kotlin.reflect.KClass

/**
 * Polymorphic serializer that flattens `type`/`value` wrappers for yamlkt (JVM) only.
 * For all other formats, it delegates to the default polymorphic serializer unchanged.
 */
open class YamlFlatteningPolymorphicSerializer<T : Any>(
    private val base: KClass<T>
) : KSerializer<T> {

    private val polymorphicSerializer = PolymorphicSerializer(base)

    override val descriptor: SerialDescriptor = polymorphicSerializer.descriptor

    override fun serialize(encoder: Encoder, value: T) {
        if (encoder.isYamlEncoder()) {
            val json = jsonFor(encoder.serializersModule)
            val element = json.encodeToJsonElement(polymorphicSerializer, value)
            if (encoder.encodeAsYaml(flattenTypeValue(element))) return
        }
        encoder.encodeSerializableValue(polymorphicSerializer, value)
    }

    override fun deserialize(decoder: Decoder): T {
        decoder.decodeYamlAsJsonOrNull()?.let { element ->
            val json = jsonFor(decoder.serializersModule)
            return json.decodeFromJsonElement(polymorphicSerializer, flattenTypeValue(element))
        }
        return decoder.decodeSerializableValue(polymorphicSerializer)
    }
}

fun Encoder.isYamlEncoder(): Boolean =
    this::class.qualifiedName?.startsWith("net.mamoe.yamlkt") == true

fun Decoder.isYamlDecoder(): Boolean =
    this::class.qualifiedName?.startsWith("net.mamoe.yamlkt") == true

internal fun jsonFor(serializersModule: SerializersModule) = Json {
    this.serializersModule = serializersModule
    classDiscriminator = "type"
    encodeDefaults = true
    ignoreUnknownKeys = true
    explicitNulls = false
}

internal fun flattenTypeValue(element: JsonElement): JsonElement = when (element) {
    is JsonObject -> {
        val type = element["type"]
        val value = element["value"]
        if (type is JsonPrimitive && value is JsonObject) {
            buildJsonObject {
                put("type", type)
                value.entries.forEach { (k, v) -> put(k, flattenTypeValue(v)) }
                element.entries
                    .filter { it.key != "type" && it.key != "value" }
                    .forEach { (k, v) -> put(k, flattenTypeValue(v)) }
            }
        } else {
            buildJsonObject {
                element.entries.forEach { (k, v) -> put(k, flattenTypeValue(v)) }
            }
        }
    }
    else -> when (element) {
        is JsonArray -> buildJsonArray {
            element.jsonArray.forEach { add(flattenTypeValue(it)) }
        }
        else -> element
    }
}

/**
 * Encodes [element] as YAML if this is yamlkt's encoder (JVM only) and returns `true`; returns `false` for every other
 * encoder, which then runs the regular serializer.
 */
internal expect fun Encoder.encodeAsYaml(element: JsonElement): Boolean

/**
 * Decodes the next value as YAML and converts it to JSON if this is yamlkt's decoder (JVM only); returns `null` for
 * every other decoder, which then runs the regular serializer.
 */
internal expect fun Decoder.decodeYamlAsJsonOrNull(): JsonElement?
