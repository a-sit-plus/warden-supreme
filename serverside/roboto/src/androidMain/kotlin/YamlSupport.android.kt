package at.asitplus.attestation.android

import kotlinx.serialization.KSerializer
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

// YAML (yamlkt) is supported on the JVM only.

internal actual fun Encoder.encodeYamlScalarList(values: List<String>): Boolean = false

internal actual fun Decoder.decodeYamlScalarsOrNull(): List<String>? = null

internal actual fun Encoder.encodeAppDataYaml(
    delegate: KSerializer<AndroidAttestationConfiguration.AppData>,
    value: AndroidAttestationConfiguration.AppData,
): Boolean = false

internal actual fun Decoder.decodeAppDataYamlOrNull(
    delegate: KSerializer<AndroidAttestationConfiguration.AppData>,
): AndroidAttestationConfiguration.AppData? = null
