package at.asitplus.attestation.android

import at.asitplus.attestation.SerializerRegistry
import at.asitplus.attestation.SentinelEmptyListSerializer
import at.asitplus.attestation.YamlFlatteningPolymorphicSerializer
import at.asitplus.attestation.android.AndroidRevocationList.HttpLoader.Configuration.ProxyConfig.Type
import at.asitplus.attestation.android.AndroidRevocationList.Loader.Configuration
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.ktor.client.*
import io.ktor.client.call.*
import io.ktor.client.engine.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.client.request.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.datetime.LocalDate
import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.TimeZone
import kotlinx.datetime.UtcOffset
import kotlinx.datetime.atStartOfDayIn
import kotlinx.datetime.toInstant
import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.io.readString
import kotlinx.serialization.KSerializer
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.modules.plus
import kotlin.coroutines.cancellation.CancellationException
import kotlin.jvm.JvmField
import kotlin.jvm.JvmName
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.ExperimentalTime
import kotlin.time.Instant


/**
 * Represents a revocation list specific to Android attestation  as per
 * [the official specification}(https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status),
 * containing information about revoked or suspended certificates, metadata on expiration, and modification timestamps.
 *
 * @property entries A map where keys represent unique certificate serial numbers and values
 * correspond to revocation entries detailing the status and reason.
 * @property date The optional timestamp indicating when the revocation list was issued.
 * @property expires The optional expiration timestamp after which this list is no longer valid.
 * If `null`, the entry does not expire. See also [isExpired].
 * @property lastModified The optional timestamp indicating the last modification date of the list.
 */
@OptIn(ExperimentalTime::class)
@Serializable
data class AndroidRevocationList(
    val entries: Map<String, Entry>,
    val date: Instant? = null,
    val expires: Instant? = null,
    val lastModified: Instant? = null
) {

    fun isExpired(now: Instant): Boolean = expires?.let { now > it } ?: false

    /** For Java callers. */
    @JvmName("isExpired")
    internal fun isExpiredForJava(now: JavaInstant): Boolean = isExpired(now.toKotlin())

    /**
     * Represents a revocation entry containing information about the status,
     * reason for revocation, and the optional expiration date.
     *
     * @property status The revocation status of the entry, indicating if it is revoked or suspended.
     * @property reason The reason for the revocation, such as revoked or suspended.
     * @property expires The optional expiration date for the entry in ISO-8601 format.
     * Only ever present for [RevocationStatus.SUSPENDED]. If `null`, the entry does not expire.
     * See also [isExpired].
     */
    @Serializable
    data class Entry(
        val status: RevocationStatus,
        val reason: RevocationReason? = null,
        @Serializable(with = Iso8601YyyMmDdSerializer::class)
        val expires: Instant? = null,
        val comment: String? = null
    ) {
        fun isExpired(now: Instant): Boolean = expires?.let { now > it } ?: false

        /** For Java callers. */
        @JvmName("isExpired")
        internal fun isExpiredForJava(now: JavaInstant): Boolean = isExpired(now.toKotlin())
        }

    @Serializable
    enum class RevocationStatus {
        REVOKED,
        SUSPENDED
    }

    @Serializable
    enum class RevocationReason {
        UNSPECIFIED,
        KEY_COMPROMISE,
        CA_COMPROMISE,
        SUPERSEDED,
        SOFTWARE_FLAW
    }


    /**
     * Checks if a device with the given serial number is either revoked or suspended.
     *
     * @param serial The unique serial number of the certificate being checked.
     * @return `true` if the serial number exists in the revocation list, indicating
     *         that the device has been revoked or suspended; `false` otherwise.
     */
    fun isRevokedOrSuspended(serial: String) = entries.containsKey(serial)

    /**
     * Checks if a device with the given serial number is either revoked or suspended.
     *
     * @param serialNumber The unique serial number of the certificate being checked.
     * @return `true` if the serial number exists in the revocation list, indicating
     *         that the device has been revoked or suspended; `false` otherwise.
     */
    fun isRevokedOrSuspended(serialNumber: BigInteger): Boolean = isRevokedOrSuspended(serialNumber.normalize())

    /** For Java callers. */
    @JvmName("isRevokedOrSuspended")
    internal fun isRevokedOrSuspendedForJava(serialNumber: JavaBigInteger): Boolean = isRevokedOrSuspended(serialNumber.toHex())


    /**
     * Retrieves a revocation entry corresponding to the provided serial number.
     *
     * @param serial The unique serial number of the certificate or device being queried.
     * @return The [Entry] associated with the serial number if it exists in the revocation list,
     *         or `null` if no entry is found.
     */
    fun find(serial: String): Entry? = entries[serial]

    /**
     * Retrieves a revocation entry corresponding to the provided serial number.
     *
     * @param serialNumber The unique serial number of the certificate or device.
     *                     It will be normalized before lookup.
     * @return The corresponding [Entry] from the revocation list if it exists, or `null` if no match is found.
     */
    fun find(serialNumber: BigInteger): Entry? = entries[serialNumber.normalize()]

    /** For Java callers. */
    @JvmName("find")
    internal fun findForJava(serialNumber: JavaBigInteger): Entry? = find(serialNumber.toHex())


    fun serialize() = json.encodeToString(this)

    private fun BigInteger.normalize(): String = toString(16).lowercase()

    /**
     * Thrown during serializer registration failures.
     *
     * @param message The detail message explaining the reason for the exception.
     * @param firstAccess Created by the call that finalized registered serializer and prevented future
     * registration like the illegal call that causes this exception being thrown; its stack trace shows where that was.
     */
    class SerializerRegistrationException(message: String, val firstAccess: Throwable) :
        Throwable(message, firstAccess)

    /**
     * Serializer for [AndroidAttestationConfiguration.revocation] that also accepts (and emits) the
     * token [DISABLED] as the explicit spelling of "no revocation checking at all".
     *
     * @see SentinelEmptyListSerializer
     */
    object ConfigurationListSerializer :
        SentinelEmptyListSerializer<Loader.Configuration<*>>(Loader.Configuration::class, DISABLED)

    companion object {

        /**
         * The token that switches revocation checking off. It resolves to an empty `revocation`
         * list, which means no loader runs at all, so no revocation list is fetched, consulted or
         * recorded. It exists because Spring Boot cannot represent an empty collection.
         *
         * @see SentinelEmptyListSerializer
         */
        private const val DISABLED = "DISABLED"

        @JvmField
        val GoogleDefaultLoaderConfig = HttpLoader.GoogleOfficial()

        /**
         * Use to register custom [Loader.Configuration]s, if you need custom revocation list loaders.
         * Must be called only once before ever using the registered loaders.
         *
         * @See SerializerRegistry
         */
        val loaderRegistry = SerializerRegistry(Configuration::class)


        init {
            loaderRegistry.register(InMemoryLoader.Configuration::class)
            loaderRegistry.register(FileLoader.Configuration::class)
            loaderRegistry.register(HttpLoader.Generic::class)
            loaderRegistry.register(HttpLoader.GoogleOfficial::class)
        }

        internal val json by lazy {
            Json {
                ignoreUnknownKeys = true
                isLenient = true
                encodeDefaults = false
                explicitNulls = false
                serializersModule = loaderRegistry.modules.reduce { acc, e -> acc + e }
                classDiscriminator = "type"
            }
        }


        fun deserialize(
            jsonString: String,
            dateOverride: Instant? = null,
            expiresOverride: Instant? = null,
            lastModifiedOverride: Instant? = null
        ): AndroidRevocationList =
            deserialize(
                json.decodeFromString<JsonObject>(jsonString),
                dateOverride = dateOverride,
                expiresOverride = expiresOverride,
                lastModifiedOverride = lastModifiedOverride
            )

        fun deserialize(
            jsonObject: JsonObject,
            dateOverride: Instant? = null,
            expiresOverride: Instant? = null,
            lastModifiedOverride: Instant? = null
        ): AndroidRevocationList =
            json.decodeFromJsonElement<AndroidRevocationList>(jsonObject)
                .let { parsed -> dateOverride?.let { parsed.copy(date = it) } ?: parsed }
                .let { parsed -> expiresOverride?.let { parsed.copy(expires = it) } ?: parsed }
                .let { parsed -> lastModifiedOverride?.let { parsed.copy(lastModified = it) } ?: parsed }
    }

    /**
     * Generic Interface to load an [AndroidRevocationList].
     * Implementing classes are expected to be configured with any
     * parameters needed for loading, s.t. loading itself requires no parameters
     */
    interface Loader : AutoCloseable {
        val fallbackRevocationListValiditySeconds: Long

        @OptIn(ExperimentalSerializationApi::class)
        @Serializable(with = ConfigurationSerializer::class)
        interface Configuration<L : Loader> {
            fun createLoader(): L
            val fallbackRevocationListValiditySeconds: Long

        }


        /**
         * Loads an [AndroidRevocationList], which provides information
         * about revoked or suspended devices as per the official specification.
         * The implementation details, such as the source of the revocation list,
         * may vary depending on the specific implementation of the `Loader` interface.
         *
         * This will only return a fresh [AndroidRevocationList] if the last loaded one is expired.
         *
         * @return The loaded `AndroidAttestationRevocationList`, containing details
         * on revoked or suspended entries, along with metadata such as expiration
         * and modification dates (when available).
         * @throws Throwable if an error occurs during the loading process, such as
         * network issues, IO errors, or invalid data.
         */
        @Throws(Throwable::class, CancellationException::class)
        suspend fun load(now: Instant): AndroidRevocationList

        /**
         * Releases resources held by this loader, such as an HTTP client. The loader must not be used afterwards.
         * Does nothing by default; [HttpLoader] closes its HTTP client. May be called more than once.
         */
        override fun close() {}

        companion object {
            object ConfigurationSerializer :
                YamlFlatteningPolymorphicSerializer<Configuration<*>>(Configuration::class)
        }
    }

    abstract class CachingLoader : Loader {
        private val cacheLock = Mutex()
        private var cachedList: AndroidRevocationList? = null

        @Throws(Throwable::class, CancellationException::class)
        override suspend fun load(now: Instant): AndroidRevocationList = cacheLock.withLock {
            cachedList?.let {
                if (it.expires == null || it.expires > now)
                    return it
            }
            fetch(now).also { cachedList = it }
        }

        abstract suspend fun fetch(now: Instant): AndroidRevocationList

    }

    /**
     * HTTP [CachingLoader] that fetches an
     * [AndroidRevocationList] over HTTP. This class uses an
     * [HttpClient] to perform requests and parses the fetched JSON content
     * into the revocation list format.
     *
     * ## Expiry resolution
     *
     * The loader computes an effective expiry instant and stores it into [AndroidRevocationList.expires].
     * It always starts by parsing the JSON body; invalid JSON (including an invalid `expires` value in the
     * JSON) will fail the request.
     *
     * When `preferHeaderBasedExpiry = true` (default), the effective validity is chosen as:
     * 1. A validity derived from HTTP caching headers (see below), if parseable.
     * 2. Otherwise the JSON `expires`, if present.
     * 3. Otherwise [fallbackRevocationListValiditySeconds].
     *
	     * When `preferHeaderBasedExpiry = false`, the effective validity is chosen as:
	     * 1. The JSON `expires`, if present (short-circuit: no expiry-related HTTP header parsing is performed; however,
	     *    [HttpHeaders.Date]/[HttpHeaders.LastModified] may still be read to fill missing metadata).
	     * 2. Otherwise a validity derived from HTTP caching headers (see below), if parseable.
	     * 3. Otherwise [fallbackRevocationListValiditySeconds].
     *
     * ### Header-derived validity
     * - [HttpHeaders.CacheControl]: all values are joined, then:
     *   - `no-cache` or `no-store` forces a validity of `0s`.
     *   - `max-age=<seconds>` is parsed (non-negative integers only). If multiple `max-age` directives are present,
     *     the smallest value is used (conservative).
     *   - If no usable directive is present, Cache-Control is treated as absent/malformed.
     * - [HttpHeaders.Expires]: only used if there is exactly one value and it is RFC1123-parseable; otherwise it is
     *   treated as absent/malformed.
     * - If both Cache-Control validity and Expires are parseable, Cache-Control wins.
     * - Malformed/unsupported header values never hard-fail the load; they are ignored and the loader falls back
     *   according to the precedence rules above.
     *
     * If the response provides [HttpHeaders.Date] or [HttpHeaders.LastModified], these values are used to fill missing
     * [AndroidRevocationList.date] and [AndroidRevocationList.lastModified] fields when they are not present in the JSON.
     *
     * @param T The type of the [HttpClientEngineConfig] to configure the HTTP engine.
     * @param engineFactory The factory responsible for creating the engine used for the HTTP client.
     * @param url The URL from which the revocation list will be fetched.
     * Defaults to the official Google attestation revocation list URL.
     * @param preferHeaderBasedExpiry Controls whether HTTP header-derived expiry should be preferred over a JSON `expires`
     * value (see "Expiry resolution" for full details). Google explicitly mentions Cache-Control to communicate expiry times,
     * most probably because it will work as expected regardless of clock drifts.
     *
     * @param config An optional HTTP client configuration lambda that allows customization of the client's behaviour.
     * Note that fixed defaults for caching, content-negotiation, and deserialization may override parts of the provided config.
     */
    class HttpLoader<T : HttpClientEngineConfig>(
        engineFactory: HttpClientEngineFactory<T>,
        val url: String,
        override val fallbackRevocationListValiditySeconds: Long,
        private val preferHeaderBasedExpiry: Boolean = true,
        config: HttpClientConfig<T>.() -> Unit
    ) : AndroidRevocationList.CachingLoader() {

        /**
         * Closes the HTTP client instance associated with the loader.
         *
         * This method releases resources held by the HTTP client to ensure that
         * no further network connections or operations can occur. It should be
         * called when the loader is no longer needed to clean up resources
         * effectively and avoid potential memory leaks.
         */
        override fun close() = httpClient.close()

        @Deprecated("Renamed to close().", ReplaceWith("close()"))
        fun shutdown() = close()

        private val httpClient = HttpClient(engineFactory) {
            config()
            install(ContentNegotiation) { json(json) }
        }

        override suspend fun fetch(now: Instant): AndroidRevocationList =
            httpClient.get(url).run {
                val fromJson = body<AndroidRevocationList>()

                val dateFromHeader = headers.getInstant(HttpHeaders.Date)
                val lastModifiedFromHeader = headers.getInstant(HttpHeaders.LastModified)

                if (!this@HttpLoader.preferHeaderBasedExpiry && fromJson.expires != null) {
                    return@run fromJson
                        .let { parsed ->
                            if (parsed.date == null) dateFromHeader?.let { parsed.copy(date = it) }
                                ?: parsed else parsed
                        }
                        .let { parsed ->
                            if (parsed.lastModified == null) lastModifiedFromHeader?.let { parsed.copy(lastModified = it) }
                                ?: parsed else parsed
                        }
                }

                val jsonValidity: Duration? = fromJson.expires?.let { it - now }
                val dateOverride = dateFromHeader
                val lastModifiedOverride = lastModifiedFromHeader

                val expiresHeaderTime: Duration? = headers.getAll(HttpHeaders.Expires)
                    .orEmpty()
                    .singleOrNull()
                    ?.let { parseHttpDateInstant(it) }
                    ?.let { it - now }

                val cacheControlTime: Duration? = HttpHeaders.cacheControlValidity(headers)

                val headerValidity: Duration? = cacheControlTime ?: expiresHeaderTime

                val effectiveValidity = if (this@HttpLoader.preferHeaderBasedExpiry) {
                    headerValidity ?: jsonValidity ?: fallbackRevocationListValiditySeconds.seconds
                } else {
                    jsonValidity ?: headerValidity ?: fallbackRevocationListValiditySeconds.seconds
                }

                fromJson.copy(
                    date = fromJson.date ?: dateOverride,
                    expires = now + effectiveValidity,
                    lastModified = fromJson.lastModified ?: lastModifiedOverride,
                )
            }


        @Serializable
        abstract class Configuration : Loader.Configuration<HttpLoader<HttpClientEngineConfig>> {
            abstract val url: String
            abstract override val fallbackRevocationListValiditySeconds: Long
            abstract val preferHeaderBasedExpiry: Boolean
            abstract val proxyConfig: ProxyConfig?

            override fun createLoader(): HttpLoader<HttpClientEngineConfig> =
                HttpLoader(defaultHttpEngineFactory(), url, fallbackRevocationListValiditySeconds, preferHeaderBasedExpiry) {
                    applyProxy(proxyConfig)
                }


            @Serializable
            data class ProxyConfig(val type: Type, val url: String) {
                enum class Type {
                    SOCKS,
                    HTTP,

                }
            }

            /**
             * Convenience helper to copy this config, setting or clearing an HTTP Proxy:
             * * if [url] is `null`, no proxy will be configured
             * * otherwise an HTTP proxy will be configured based on [url]
             */
            abstract fun withHttpProxy(url: String?): Configuration
        }

        /**
         * Uses the official Google revocation list and always prefers header-derived expiry.
         * See [HttpLoader] for details on caching behaviour regarding validity calculation.
         */
        @Serializable
        @SerialName("google")
        data class GoogleOfficial(
            override val fallbackRevocationListValiditySeconds: Long = 60 /*To avoid rate limiting issues, should the server transmit a short-lived list for whatever reasons*/,
            override val proxyConfig: Configuration.ProxyConfig? = null,
        ) : Configuration() {
            @Transient
            override val url: String = GOOGLE_OFFICIAL_REVOCATION_LIST
            @Transient
            override val preferHeaderBasedExpiry: Boolean = true

            override fun withHttpProxy(url: String?): Configuration =
                copy(proxyConfig = url?.let { ProxyConfig(type = Type.HTTP, it) })
        }

        /**
         * Generic HTTP loader configuration.
         * See [HttpLoader] for details on caching behaviour regarding validity calculation.
         */
        @Serializable
        @SerialName("http")
        data class Generic(
            override val url: String = GOOGLE_OFFICIAL_REVOCATION_LIST,
            override val fallbackRevocationListValiditySeconds: Long = 0,
            override val preferHeaderBasedExpiry: Boolean = true,
            override val proxyConfig: Configuration.ProxyConfig? = null
        ) : Configuration() {
            override fun withHttpProxy(url: String?): Configuration =
                copy(proxyConfig = url?.let { ProxyConfig(type = Type.HTTP, it) })
        }

        companion object {

            internal fun <T : HttpClientEngineConfig> HttpClientConfig<T>.applyProxy(
                proxyConfig: Configuration.ProxyConfig?
            ) {
                proxyConfig?.let { cfg ->
                    when (cfg.type) {
                        Type.SOCKS -> {
                            val hostAndPort = cfg.url.split(":")
                            engine { proxy = ProxyBuilder.socks(hostAndPort.first(), hostAndPort.last().toInt()) }
                        }

                        Type.HTTP -> engine { proxy = ProxyBuilder.http(cfg.url) }
                    }
                }
            }

            private val months = listOf("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
            private val daysOfWeek = listOf("mon", "tue", "wed", "thu", "fri", "sat", "sun")

            // RFC 1123 dates as java.time's RFC_1123_DATE_TIME parses them: optional day of week (checked against the
            // date), one- or two-digit day, optional seconds, `GMT` or a numeric offset; case-insensitive.
            private val rfc1123 = Regex(
                """(?:([a-z]{3}), )?(\d{1,2}) ([a-z]{3}) (\d{4}) (\d{2}):(\d{2})(?::(\d{2}))? (GMT|[+-]\d{4})""",
                RegexOption.IGNORE_CASE,
            )

            internal fun parseHttpDateInstant(value: String): Instant? = runCatching {
                val (dayOfWeek, day, month, year, hour, minute, second, zone) =
                    requireNotNull(rfc1123.matchEntire(value.trim())).destructured
                val monthNumber = months.indexOf(month.lowercase()) + 1
                require(monthNumber > 0)
                val dateTime = LocalDateTime(
                    year.toInt(), monthNumber, day.toInt(), hour.toInt(), minute.toInt(), second.ifEmpty { "0" }.toInt(),
                )
                if (dayOfWeek.isNotEmpty())
                    require(daysOfWeek.indexOf(dayOfWeek.lowercase()) == dateTime.date.dayOfWeek.ordinal)
                val sign = if (zone[0] == '-') -1 else 1
                val offset = if (zone.equals("GMT", ignoreCase = true)) UtcOffset.ZERO
                else UtcOffset(hours = sign * zone.substring(1, 3).toInt(), minutes = sign * zone.substring(3, 5).toInt())
                dateTime.toInstant(offset)
            }.getOrNull()

            private fun HttpHeaders.cacheControlValidity(headers: Headers): Duration? {
                val cacheControl = headers.getAll(CacheControl)
                    .orEmpty()
                    .joinToString(",")
                    .trim()
                if (cacheControl.isEmpty()) return null

                val directives = cacheControl.split(',')
                    .asSequence()
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .map { it.substringBefore(';').trim() }
                    .filter { it.isNotEmpty() }
                    .toList()

                if (directives.any { it.equals("no-store", ignoreCase = true) || it.equals("no-cache", ignoreCase = true) }) {
                    return 0.seconds
                }

                val maxAges = directives
                    .asSequence()
                    .filter { it.startsWith("max-age", ignoreCase = true) }
                    .mapNotNull { directive ->
                        val parts = directive.split("=", limit = 2)
                        if (parts.size != 2) return@mapNotNull null
                        parts[1].trim()
                            .removeSurrounding("\"")
                            .toLongOrNull()
                            ?.takeIf { it >= 0 }
                    }
                    .toList()

                return maxAges.minOrNull()?.seconds
            }

            private fun Headers.getInstant(name: String): Instant? =
                get(name)?.let { parseHttpDateInstant(it) }

            val GOOGLE_OFFICIAL_REVOCATION_LIST = "https://android.googleapis.com/attestation/status"
        }
    }


    class FileLoader(
        val path: String,
        override val fallbackRevocationListValiditySeconds: Long,
        private val fallbackToFileSystemInfo: Boolean = true
    ) : CachingLoader() {


        override suspend fun fetch(now: Instant) = withContext(Dispatchers.IO) {
            val content = SystemFileSystem.source(Path(path)).buffered().use { it.readString() }
            var read = deserialize(json.decodeFromString<JsonObject>(content))
            if (fallbackToFileSystemInfo) {
                if (read.lastModified == null) {
                    fileLastModified(path)?.let { read = read.copy(lastModified = it) }
                }
                if (read.date == null) {
                    fileCreated(path)?.let { read = read.copy(date = it) }
                }
            }

            if (read.expires == null) read =
                read.copy(expires = now + fallbackRevocationListValiditySeconds.seconds)
            read
        }


        @Serializable
        @SerialName("file")
        data class Configuration(
            val path: String,
            override val fallbackRevocationListValiditySeconds: Long = 0,
            val fallbackToFileSystemInfo: Boolean = true
        ) : Loader.Configuration<FileLoader> {
            override fun createLoader() =
                FileLoader(path, fallbackRevocationListValiditySeconds, fallbackToFileSystemInfo)

        }
    }

    /**
     * In-Memory "Loader", that will always return [list] and ignore all validity.
     */
    class InMemoryLoader(val list: AndroidRevocationList) : Loader {
        override val fallbackRevocationListValiditySeconds: Long = -1
        override suspend fun load(now: Instant) = list


        @Serializable
        @SerialName("mem")
        data class Configuration(val list: AndroidRevocationList) : Loader.Configuration<InMemoryLoader> {
            override fun createLoader() = InMemoryLoader(list)
            override val fallbackRevocationListValiditySeconds: Long = -1
        }

    }
}

@OptIn(ExperimentalTime::class)
private object Iso8601YyyMmDdSerializer : KSerializer<Instant> {
    override val descriptor = PrimitiveSerialDescriptor("Iso8601YyyMmDd", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: Instant) {
        encoder.encodeString(value.toString().take(10))
    }

    override fun deserialize(decoder: Decoder): Instant {
        val value = decoder.decodeString()
        return runCatching { Instant.parse(value) }.getOrElse {
            LocalDate.parse(value).atStartOfDayIn(TimeZone.UTC)
        }
    }

}

/** The ktor engine of revocation-list HTTP loaders created from configurations. */
internal expect fun defaultHttpEngineFactory(): HttpClientEngineFactory<HttpClientEngineConfig>

/** Last modification time of the file at [path], or `null` if unavailable. */
internal expect fun fileLastModified(path: String): Instant?

/** Creation time of the file at [path], or `null` if unavailable. */
internal expect fun fileCreated(path: String): Instant?
