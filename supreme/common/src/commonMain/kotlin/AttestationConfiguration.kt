package at.asitplus.attestation

import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.modules.EmptySerializersModule
import kotlinx.serialization.modules.SerializersModule

/**
 * Marks the API that connects attestation configurations to serialization formats.
 * Format integrations that live outside the configuration classes, such as the JVM-only YAML functions, use it to
 * serialize any configuration. It is not meant for regular use and may change without notice.
 */
@RequiresOptIn(
    message = "Connects attestation configurations to serialization formats. Not meant for regular use; may change without notice.",
    level = RequiresOptIn.Level.ERROR,
)
@Retention(AnnotationRetention.BINARY)
@Target(AnnotationTarget.PROPERTY, AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
annotation class ConfigurationSerializationApi

/**
 * An attestation configuration with a canonical JSON form.
 * On the JVM, it also has a YAML form: see `toYamlString` and [Reader]'s `fromYamlString`.
 */
interface AttestationConfiguration : AttestationConfigurationYamlApi {

    /** The [Reader] of this configuration's type, usually its companion object. */
    @ConfigurationSerializationApi
    val reader: Reader<*>

    /**
     * Serialises this config into its canonical form (JSON). Can be loaded using [Reader.fromJsonString] afterwards.
     */
    @OptIn(ConfigurationSerializationApi::class)
    fun toJsonString(): String = configurationJson(reader.serializersModule).encodeToString(serializer, this)

    /**
     * Serialises this config into a [JsonObject]. Can be loaded using [Reader.fromJsonObject] afterwards.
     */
    @OptIn(ConfigurationSerializationApi::class)
    fun toJsonElement(): JsonObject =
        configurationJson(reader.serializersModule).encodeToJsonElement(serializer, this).jsonObject

    interface Reader<A : AttestationConfiguration> : ConfigurationReaderYamlApi<A> {

        /** The serializer of the configuration type this reader loads. */
        @ConfigurationSerializationApi
        val serializer: KSerializer<A>

        /** Serializers for the polymorphic and contextual parts of the configuration type. */
        @ConfigurationSerializationApi
        val serializersModule: SerializersModule get() = EmptySerializersModule()

        /**
         *  Loads the config from its canonical form (JSON), as produced by [toJsonString].
         */
        @OptIn(ConfigurationSerializationApi::class)
        fun fromJsonString(jsonRepresentation: String): A =
            configurationJson(serializersModule).decodeFromString(serializer, jsonRepresentation)

        /**
         * Loads the config from its canonical form (JSON), as produced by [toJsonElement].
         */
        @OptIn(ConfigurationSerializationApi::class)
        fun fromJsonObject(jsonRepresentation: JsonElement): A =
            configurationJson(serializersModule).decodeFromJsonElement(serializer, jsonRepresentation)
    }
}

/** The serializer of this configuration's own type, from its [AttestationConfiguration.reader]. */
@ConfigurationSerializationApi
@Suppress("UNCHECKED_CAST")
internal val AttestationConfiguration.serializer: KSerializer<AttestationConfiguration>
    get() = reader.serializer as KSerializer<AttestationConfiguration>

/** The JSON format of every configuration's canonical form. */
internal fun configurationJson(serializersModule: SerializersModule) = Json {
    encodeDefaults = true
    ignoreUnknownKeys = true
    prettyPrint = true
    this.serializersModule = serializersModule
    classDiscriminator = "type"
}
