package at.asitplus.attestation.supreme

import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.json.JsonElement

/** Reads the current value as JSON if this decodes YAML, with all scalars as strings. Returns `null` for any other format. */
internal expect fun Decoder.decodeYamlAsJsonOrNull(): JsonElement?
