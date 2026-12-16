@file:OptIn(ExperimentalStdlibApi::class)

package at.asitplus.warden.collector.shared

/**
 * Unverified, read-only parsing of Apple App Attest attestation objects, for display. Nothing here checks signatures,
 * certificates or the nonce; that is Warden's job. Malformed input throws.
 *
 * Lives in collector-shared (jvm + android + ios), without CBOR or CMS libraries: App Attest objects are small,
 * definite-length CBOR maps, and their receipts are BER-encoded (indefinite-length) PKCS #7 containers.
 */
class AppAttestObject(
    /** The attestation statement format; `apple-appattest`. */
    val fmt: String,
    /** The certificate chain: the credential certificate first, then Apple's intermediate (DER each). */
    val x5c: List<ByteArray>,
    /** The PKCS #7 receipt as Apple encodes it (BER). */
    val receipt: ByteArray,
    /** WebAuthn authenticator data. */
    val authData: ByteArray,
) {
    /** The credential certificate (the attested App Attest key's certificate, DER). */
    val credentialCertificate: ByteArray get() = x5c.first()

    /** The authenticator data's signature counter; 0 for attestations. */
    val counter: Long
        get() = authData.sliceArray(COUNTER_OFFSET until AAGUID_OFFSET)
            .fold(0L) { acc, byte -> (acc shl 8) or (byte.toLong() and 0xff) }

    /** The AAGUID, which tells the App Attest environment. */
    val aaguid: ByteArray get() = authData.sliceArray(AAGUID_OFFSET until CREDENTIAL_ID_LENGTH_OFFSET)

    /** `development` or `production`, from [aaguid]; `null` for any other AAGUID. */
    val environment: String?
        get() = when {
            aaguid.contentEquals(AAGUID_DEVELOPMENT) -> "development"
            aaguid.contentEquals(AAGUID_PRODUCTION) -> "production"
            else -> null
        }

    /** The credential ID: the SHA-256 hash of the App Attest key, which is also the key ID the app used. */
    val credentialId: ByteArray
        get() {
            val length = ((authData[CREDENTIAL_ID_LENGTH_OFFSET].toInt() and 0xff) shl 8) or
                    (authData[CREDENTIAL_ID_LENGTH_OFFSET + 1].toInt() and 0xff)
            val start = CREDENTIAL_ID_LENGTH_OFFSET + 2
            require(authData.size >= start + length) { "authenticator data too short" }
            return authData.sliceArray(start until start + length)
        }

    /** The receipt's payload, or `null` if it cannot be decoded. */
    val parsedReceipt: AppAttestReceipt? by lazy { runCatching { AppAttestReceipt.parse(receipt) }.getOrNull() }

    companion object {
        private const val COUNTER_OFFSET = 33 // rpIdHash (32) + flags (1)
        private const val AAGUID_OFFSET = COUNTER_OFFSET + 4
        private const val CREDENTIAL_ID_LENGTH_OFFSET = AAGUID_OFFSET + 16
        private val AAGUID_DEVELOPMENT = "appattestdevelop".encodeToByteArray()
        private val AAGUID_PRODUCTION = "appattest".encodeToByteArray() + ByteArray(7)

        /** Parses the CBOR attestation object. Throws if it is not an App Attest attestation object. */
        fun parse(attestationObject: ByteArray): AppAttestObject {
            val map = CborReader(attestationObject).readItem() as? Map<*, *>
                ?: throw IllegalArgumentException("attestation object is not a CBOR map")
            val statement = map["attStmt"] as? Map<*, *> ?: throw IllegalArgumentException("attStmt missing")
            return AppAttestObject(
                fmt = map["fmt"] as? String ?: throw IllegalArgumentException("fmt missing"),
                x5c = (statement["x5c"] as? List<*>)?.map { it as ByteArray }?.takeIf { it.isNotEmpty() }
                    ?: throw IllegalArgumentException("x5c missing"),
                receipt = statement["receipt"] as? ByteArray ?: throw IllegalArgumentException("receipt missing"),
                authData = map["authData"] as? ByteArray ?: throw IllegalArgumentException("authData missing"),
            ).also { require(it.authData.size >= CREDENTIAL_ID_LENGTH_OFFSET + 2) { "authenticator data too short" } }
        }
    }
}

/**
 * The payload of an App Attest receipt: its attributes by type, as Apple documents them in "Assessing fraud risk".
 * Values are the raw attribute octets; the typed accessors decode the ones that are text.
 */
class AppAttestReceipt(val attributes: Map<Int, ByteArray>) {
    private fun text(type: Int) = attributes[type]?.decodeToString()

    val appId: String? get() = text(APP_ID)
    val clientHash: ByteArray? get() = attributes[CLIENT_HASH]
    /** `ATTEST` for receipts that come with an attestation, `RECEIPT` for refreshed ones. */
    val type: String? get() = text(TYPE)
    /** `sandbox` for the development environment. */
    val environment: String? get() = text(ENVIRONMENT)
    val creationTime: String? get() = text(CREATION_TIME)
    /** Only present in refreshed receipts. */
    val riskMetric: String? get() = text(RISK_METRIC)
    val notBefore: String? get() = text(NOT_BEFORE)
    val expirationTime: String? get() = text(EXPIRATION_TIME)

    companion object {
        const val APP_ID = 2
        const val ATTESTED_PUBLIC_KEY = 3
        const val CLIENT_HASH = 4
        const val TOKEN = 5
        const val TYPE = 6
        const val ENVIRONMENT = 7
        const val CREATION_TIME = 12
        const val RISK_METRIC = 17
        const val NOT_BEFORE = 19
        const val EXPIRATION_TIME = 21

        /**
         * Extracts the payload from [receipt], a PKCS #7 `ContentInfo` holding `SignedData`, whose encapsulated content
         * is a DER `SET` of `SEQUENCE { type INTEGER, version INTEGER, value OCTET STRING }`. The signature is not checked.
         */
        fun parse(receipt: ByteArray): AppAttestReceipt {
            val contentInfo = BerElement.parse(receipt)
            val signedData = contentInfo.child(1, CONTEXT_0).child(0, SEQUENCE)
            val encapsulated = signedData.child(2, SEQUENCE)
            val content = encapsulated.child(1, CONTEXT_0).child(0).octets()
            val set = BerElement.parse(content).expect(SET)
            val attributes = set.children.associate { attribute ->
                attribute.expect(SEQUENCE)
                val type = attribute.child(0, INTEGER).content.fold(0) { acc, byte -> (acc shl 8) or (byte.toInt() and 0xff) }
                type to attribute.child(2, OCTET_STRING).content
            }
            return AppAttestReceipt(attributes)
        }

        private const val INTEGER = 0x02
        private const val OCTET_STRING = 0x04
        private const val SEQUENCE = 0x30
        private const val SET = 0x31
        private const val CONTEXT_0 = 0xa0
    }
}

/** A BER TLV with a single-byte tag; definite and indefinite lengths. Just enough for App Attest receipts. */
private class BerElement(val tag: Int, val content: ByteArray, val children: List<BerElement>) {
    val constructed get() = tag and 0x20 != 0

    fun expect(tag: Int) = also { require(this.tag == tag) { "expected tag ${tag.toHexString()}, got ${this.tag.toHexString()}" } }

    fun child(index: Int, tag: Int? = null): BerElement =
        (children.getOrNull(index) ?: throw IllegalArgumentException("missing element $index"))
            .also { if (tag != null) it.expect(tag) }

    /** The octets of an OCTET STRING, concatenating the segments of a constructed one. */
    fun octets(): ByteArray = when (tag) {
        0x04 -> content
        0x24 -> children.map { it.octets() }.let { segments ->
            ByteArray(segments.sumOf { it.size }).also { joined ->
                segments.fold(0) { offset, segment -> segment.copyInto(joined, offset); offset + segment.size }
            }
        }
        else -> throw IllegalArgumentException("expected OCTET STRING, got ${tag.toHexString()}")
    }

    companion object {
        /** Receipts nest about ten levels deep. Every level copies its content, so the depth must be bounded. */
        private const val MAX_DEPTH = 32

        fun parse(der: ByteArray): BerElement = Reader(der).run {
            read().also { require(position == der.size) { "trailing bytes" } }
        }
    }

    private class Reader(val bytes: ByteArray, val depth: Int = 0) {
        var position = 0

        private fun byte(): Int = (bytes.getOrNull(position++) ?: throw IllegalArgumentException("truncated")).toInt() and 0xff

        fun read(depth: Int = this.depth): BerElement {
            require(depth < MAX_DEPTH) { "BER nesting too deep" }
            val tag = byte()
            require(tag and 0x1f != 0x1f) { "multi-byte tags are not supported" }
            val first = byte()
            val constructed = tag and 0x20 != 0
            if (first == 0x80) {
                require(constructed) { "indefinite length on a primitive element" }
                val children = mutableListOf<BerElement>()
                while (!(bytes.getOrNull(position) == 0.toByte() && bytes.getOrNull(position + 1) == 0.toByte())) {
                    children += read(depth + 1)
                }
                position += 2
                return BerElement(tag, byteArrayOf(), children)
            }
            val length = if (first < 0x80) first else {
                val count = first and 0x7f
                require(count in 1..3) { "unsupported length" }
                (0 until count).fold(0) { acc, _ -> (acc shl 8) or byte() }
            }
            val end = position + length
            require(end <= bytes.size) { "truncated" }
            val content = bytes.sliceArray(position until end)
            val children = if (constructed) Reader(content, depth + 1).run {
                buildList { while (position < content.size) add(read()) }
            } else emptyList()
            position = end
            return BerElement(tag, content, children)
        }
    }
}

/**
 * A definite-length CBOR decoder to plain Kotlin values: unsigned and negative integers as [Long], byte strings as
 * [ByteArray], text strings as [String], arrays as [List], maps as [Map], `true`/`false`/`null`. Tags are skipped.
 *
 * Declared lengths are untrusted: each is checked against the remaining input before anything is allocated for it.
 */
private class CborReader(private val bytes: ByteArray) {
    private var position = 0

    private fun byte(): Int = (bytes.getOrNull(position++) ?: throw IllegalArgumentException("truncated")).toInt() and 0xff

    private fun argument(info: Int): Long = when (info) {
        in 0..23 -> info.toLong()
        24 -> byte().toLong()
        25 -> (0 until 2).fold(0L) { acc, _ -> (acc shl 8) or byte().toLong() }
        26 -> (0 until 4).fold(0L) { acc, _ -> (acc shl 8) or byte().toLong() }
        27 -> (0 until 8).fold(0L) { acc, _ -> (acc shl 8) or byte().toLong() }
        else -> throw IllegalArgumentException("unsupported CBOR length $info")
    }

    /** Reads the number of entries that follow, each of which takes at least [minEntryBytes] of the remaining input. */
    private fun count(info: Int, minEntryBytes: Int): Int {
        val count = argument(info)
        require(count in 0..(bytes.size - position) / minEntryBytes) { "truncated" }
        return count.toInt()
    }

    private fun take(info: Int): ByteArray {
        val length = count(info, minEntryBytes = 1)
        return bytes.sliceArray(position until position + length).also { position += length }
    }

    fun readItem(depth: Int = 0): Any? {
        require(depth < 16) { "CBOR nesting too deep" }
        val initial = byte()
        val info = initial and 0x1f
        return when (initial shr 5) {
            0 -> argument(info)
            1 -> -1 - argument(info)
            2 -> take(info)
            3 -> take(info).decodeToString()
            4 -> List(count(info, minEntryBytes = 1)) { readItem(depth + 1) }
            5 -> buildMap { repeat(count(info, minEntryBytes = 2)) { put(readItem(depth + 1), readItem(depth + 1)) } }
            6 -> { argument(info); readItem(depth + 1) }
            else -> when (info) {
                20 -> false
                21 -> true
                22, 23 -> null
                else -> throw IllegalArgumentException("unsupported CBOR simple value $info")
            }
        }
    }
}
