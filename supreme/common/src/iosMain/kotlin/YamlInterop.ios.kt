package at.asitplus.attestation

import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonElement

// YAML (yamlkt) is supported on the JVM only.
internal actual fun Encoder.encodeAsYaml(element: JsonElement): Boolean = false

internal actual fun Decoder.decodeYamlAsJsonOrNull(): JsonElement? = null
