@file:JvmName("AttestationConfigurationYaml")

package at.asitplus.attestation

import kotlinx.serialization.modules.SerializersModule
import net.mamoe.yamlkt.Yaml

/**
 * Serialises this config into its canonical form (YAML). Can be loaded using [fromYamlString] afterwards.
 */
@OptIn(ConfigurationSerializationApi::class)
fun AttestationConfiguration.toYamlString(): String =
    configurationYaml(reader.serializersModule).encodeToString(serializer, this)

/**
 * Loads the config from its canonical form (YAML), as produced by [toYamlString].
 */
@OptIn(ConfigurationSerializationApi::class)
fun <A : AttestationConfiguration> AttestationConfiguration.Reader<A>.fromYamlString(yamlRepresentation: String): A =
    configurationYaml(serializersModule).decodeFromString(serializer, yamlRepresentation)

private fun configurationYaml(serializersModule: SerializersModule) = Yaml { this.serializersModule = serializersModule }
