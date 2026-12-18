package at.asitplus.attestation

import kotlinx.serialization.modules.SerializersModule
import net.mamoe.yamlkt.Yaml

actual sealed interface AttestationConfigurationYamlApi {
    /**
     * Serialises this config into its canonical form (YAML). Can be loaded using [ConfigurationReaderYamlApi.fromYamlString] afterwards.
     */
    @OptIn(ConfigurationSerializationApi::class)
    fun toYamlString(): String = (this as AttestationConfiguration).let {
        configurationYaml(it.reader.serializersModule).encodeToString(it.serializer, it)
    }
}

actual sealed interface ConfigurationReaderYamlApi<A : AttestationConfiguration> {
    /**
     * Loads the config from its canonical form (YAML), as produced by [AttestationConfigurationYamlApi.toYamlString].
     */
    @OptIn(ConfigurationSerializationApi::class)
    fun fromYamlString(yamlRepresentation: String): A = (this as AttestationConfiguration.Reader<A>).let {
        configurationYaml(it.serializersModule).decodeFromString(it.serializer, yamlRepresentation)
    }
}

private fun configurationYaml(serializersModule: SerializersModule) = Yaml { this.serializersModule = serializersModule }
