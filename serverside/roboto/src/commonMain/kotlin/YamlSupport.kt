package at.asitplus.attestation.android

import kotlinx.serialization.KSerializer
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/*
 * YAML (yamlkt) is supported on the JVM only. These hooks let common serializers handle YAML specifically there;
 * on other targets they report "not YAML" and the regular serializer runs.
 */

/** Encodes [values] as a YAML sequence of scalars and returns `true` if this is yamlkt's encoder; `false` otherwise. */
internal expect fun Encoder.encodeYamlScalarList(values: List<String>): Boolean

/** Decodes a YAML scalar or sequence of scalars if this is yamlkt's decoder; `null` otherwise. */
internal expect fun Decoder.decodeYamlScalarsOrNull(): List<String>?

/** YAML half of the app-data serializer's legacy override mapping; `false` if this is not yamlkt's encoder. */
internal expect fun Encoder.encodeAppDataYaml(
    delegate: KSerializer<AndroidAttestationConfiguration.AppData>,
    value: AndroidAttestationConfiguration.AppData,
): Boolean

/** YAML half of the app-data serializer's legacy override mapping; `null` if this is not yamlkt's decoder. */
internal expect fun Decoder.decodeAppDataYamlOrNull(
    delegate: KSerializer<AndroidAttestationConfiguration.AppData>,
): AndroidAttestationConfiguration.AppData?
