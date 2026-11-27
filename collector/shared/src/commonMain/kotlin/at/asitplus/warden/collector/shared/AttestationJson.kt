@file:OptIn(ExperimentalStdlibApi::class, ExperimentalTime::class)

package at.asitplus.warden.collector.shared


import at.asitplus.attestation.supreme.wardenName
import at.asitplus.attestation.android.AttestationKeyDescription
import at.asitplus.attestation.android.AttestationValue
import at.asitplus.attestation.android.AuthorizationList
import at.asitplus.attestation.android.androidAttestationExtension
import at.asitplus.awesn1.*
import at.asitplus.awesn1.encoding.*
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.io.encoding.Base64
import kotlin.time.ExperimentalTime
import kotlin.time.Instant

/**
 * One-way, human-readable rendering of Android key-attestation contents to [JsonObject], for display
 * (e.g. the collector app's JSON tree, or a future web UI listing collected proofs). Values are
 * decoded to their intelligible form — enum names, decimal integers, ISO instants, hex digests —
 * rather than raw ASN.1. Deserialization is intentionally not supported.
 *
 * Lives in collector-shared (jvm + android + ios) so both the app and the backend can use it.
 */

/** Renders the full attestation extension of [this] leaf certificate, or null if absent/unparsable. */
fun Certificate.androidAttestationJson(): JsonObject? = androidAttestationExtension?.toReadableJson()

/** Renders the attestation extension closest to the root of [this] chain, or null if none present. */
fun CertificateChain.androidAttestationJson(): JsonObject? = androidAttestationExtension?.toReadableJson()

/**
 * Renders an App Attest attestation as the iOS app submits it: the attestation object's format, App Attest environment,
 * counter and credential ID; the receipt's fields; and the decoded `ClientData` with the attested key. Nothing is
 * verified. Parts that cannot be decoded are rendered as `{"_unparsed": …}` instead of failing the whole rendering.
 */
fun IosHomebrewAttestation.toReadableJson(): JsonObject = buildJsonObject {
    runCatching { AppAttestObject.parse(attestation) }.fold(
        onSuccess = { parsed ->
            put("fmt", JsonPrimitive(parsed.fmt))
            put("environment", JsonPrimitive(parsed.environment ?: parsed.aaguid.toHexString()))
            put("counter", JsonPrimitive(parsed.counter))
            parsedOrFailure("credentialId", { JsonPrimitive(parsed.credentialId.toHexString()) })
            put("certificates", JsonPrimitive(parsed.x5c.size))
            parsedOrFailure("receipt", { requireNotNull(parsed.parsedReceipt).toReadableJson() })
        },
        onFailure = { put("attestation", failureJson("attestation object", it)) },
    )
    parsedOrFailure("clientData", { clientDataJson() })
}

/** Renders the fields of an App Attest receipt that are meaningful to people. */
fun AppAttestReceipt.toReadableJson(): JsonObject = buildJsonObject {
    appId?.let { put("appId", JsonPrimitive(it)) }
    type?.let { put("type", JsonPrimitive(it)) }
    environment?.let { put("environment", JsonPrimitive(it)) }
    creationTime?.let { put("creationTime", JsonPrimitive(it)) }
    notBefore?.let { put("notBefore", JsonPrimitive(it)) }
    expirationTime?.let { put("expirationTime", JsonPrimitive(it)) }
    riskMetric?.let { put("riskMetric", it.toLongOrNull()?.let(::JsonPrimitive) ?: JsonPrimitive(it)) }
    clientHash?.let { put("clientHash", JsonPrimitive(it.toHexString())) }
}

/** Describes [key]: its algorithm, plus curve and size (EC), size (RSA) or parameter set (ML-DSA). */
fun describeKey(key: PublicKey): JsonObject = buildJsonObject {
    when (key) {
        is EcdsaPublicKey -> {
            put("algorithm", JsonPrimitive("EC"))
            put("curve", JsonPrimitive(key.curve.wardenName))
            put("size", JsonPrimitive(key.curve.coordinateLength.bits.toLong()))
        }

        is RsaPublicKey -> {
            put("algorithm", JsonPrimitive("RSA"))
            put("size", JsonPrimitive(key.bits.number.toLong()))
        }

        is MlDsaPublicKey -> {
            put("algorithm", JsonPrimitive("ML-DSA"))
            put("parameterSet", JsonPrimitive(key.parameterSet.jcaName))
        }

        else -> put("algorithm", JsonPrimitive(key::class.simpleName ?: "unknown"))
    }
}

private fun IosHomebrewAttestation.clientDataJson(): JsonObject = buildJsonObject {
    val raw = Json.parseToJsonElement(clientDataJSON.decodeToString()).jsonObject
    raw["purpose"]?.let { put("purpose", it) }
    // ClientData v1 has no version field
    put("version", raw["version"] ?: JsonPrimitive(1))
    raw["challenge"]?.jsonPrimitive?.content?.let {
        put("challenge", JsonPrimitive(Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT_OPTIONAL).decode(it).toHexString()))
    }
    parsedOrFailure("publicKey", { describeKey(parsedClientData.publicKey) })
}

private inline fun kotlinx.serialization.json.JsonObjectBuilder.parsedOrFailure(name: String, value: () -> JsonElement) {
    put(name, runCatching(value).getOrElse { failureJson(name, it) })
}

private fun failureJson(elementName: String, cause: Throwable): JsonElement = buildJsonObject {
    put("_unparsed", JsonPrimitive(elementName))
    put("_reason", JsonPrimitive(cause.message ?: cause::class.simpleName ?: "unknown"))
}

/** Renders an [AttestationKeyDescription] (both authorization lists plus the header fields). */
fun AttestationKeyDescription.toReadableJson(): JsonObject = buildJsonObject {
    put("attestationVersion", JsonPrimitive(attestationVersion))
    put("attestationSecurityLevel", JsonPrimitive(attestationSecurityLevel.name))
    put("keyMintVersion", JsonPrimitive(keyMintVersion))
    put("keyMintSecurityLevel", JsonPrimitive(keyMintSecurityLevel.name))
    put("attestationChallenge", JsonPrimitive(attestationChallenge.toHexString()))
    put("uniqueId", JsonPrimitive(uniqueId.toHexString()))
    put("softwareEnforced", softwareEnforced.toReadableJson())
    put("hardwareEnforced", hardwareEnforced.toReadableJson())
}

/** Renders a single [AuthorizationList], emitting only the tags that are actually present. */
fun AuthorizationList.toReadableJson(): JsonObject = buildJsonObject {
    purpose?.let { v -> put("purpose", v.toJsonArray { JsonPrimitive(it.name) }) }
    algorithm?.let { v -> put("algorithm", v.toJson { JsonPrimitive(it.name) }) }
    keySize?.let { v -> put("keySize", v.toJson { it.intValue.numericJson() }) }
    blockMode?.let { v -> put("blockMode", v.toJsonArray { JsonPrimitive(it.name) }) }
    digest?.let { v -> put("digest", v.toJsonArray { JsonPrimitive(it.name) }) }
    padding?.let { v -> put("padding", v.toJsonArray { JsonPrimitive(it.name) }) }
    callerNonce?.let { v -> put("callerNonce", v.toJson { JsonPrimitive(true) }) }
    minMacLength?.let { v -> put("minMacLength", v.toJson { it.intValue.numericJson() }) }
    ecCurve?.let { v -> put("ecCurve", v.toJson { JsonPrimitive(it.name) }) }
    mlDsaVariant?.let { v -> put("mlDsaVariant", v.toJson { JsonPrimitive(it.name) }) }
    rsaPublicExponent?.let { v -> put("rsaPublicExponent", v.toJson { it.intValue.numericJson() }) }
    mgfDigest?.let { v -> put("mgfDigest", v.toJsonArray { it.intValue.numericJson() }) }
    rollbackResistance?.let { v -> put("rollbackResistance", v.toJson { JsonPrimitive(true) }) }
    earlyBootOnly?.let { v -> put("earlyBootOnly", v.toJson { JsonPrimitive(true) }) }
    activeDateTime?.let { v -> put("activeDateTime", v.toJson { epochMillisJson(it.intValue) }) }
    originationExpireDateTime?.let { v -> put("originationExpireDateTime", v.toJson { epochMillisJson(it.intValue) }) }
    usageExpireDateTime?.let { v -> put("usageExpireDateTime", v.toJson { epochMillisJson(it.intValue) }) }
    usageCountLimit?.let { v -> put("usageCountLimit", v.toJson { it.intValue.numericJson() }) }
    userSecureId?.let { v -> put("userSecureId", v.toJson { it.intValue.numericJson() }) }
    noAuthRequired?.let { v -> put("noAuthRequired", v.toJson { JsonPrimitive(true) }) }
    userAuthType?.let { v -> put("userAuth", v.toJson { userAuthJson(it) }) }
    authTimeout?.let { v -> put("authTimeout", v.toJson { JsonPrimitive(it.duration.toString()) }) }
    allowWhileOnBody?.let { v -> put("allowWhileOnBody", v.toJson { JsonPrimitive(true) }) }
    trustedUserPresenceRequired?.let { v -> put("trustedUserPresenceRequired", v.toJson { JsonPrimitive(true) }) }
    trustedConfirmationRequired?.let { v -> put("trustedConfirmationRequired", v.toJson { JsonPrimitive(true) }) }
    unlockedDeviceRequired?.let { v -> put("unlockedDeviceRequired", v.toJson { JsonPrimitive(true) }) }
    allApplications?.let { v -> put("allApplications", v.toJson { JsonPrimitive(true) }) }
    creationDateTime?.let { v -> put("creationDateTime", v.toJson { JsonPrimitive(it.timestamp.toString()) }) }
    origin?.let { v -> put("origin", v.toJson { JsonPrimitive(it.name) }) }
    rollbackResistant?.let { v -> put("rollbackResistant", v.toJson { JsonPrimitive(true) }) }
    rootOfTrust?.let { v -> put("rootOfTrust", v.toJson { rootOfTrustJson(it) }) }
    osVersion?.let { v -> put("osVersion", v.toJson { JsonPrimitive("${it.major}.${it.minor}.${it.sub}") }) }
    osPatchLevel?.let { v -> put("osPatchLevel", v.toJson { JsonPrimitive(it.toYearMonth().toString()) }) }
    attestationApplicationId?.let { v -> put("attestationApplicationId", v.toJson { attestationAppIdJson(it) }) }
    attestationIdBrand?.let { v -> put("attestationIdBrand", v.toJson { JsonPrimitive(it.stringValue) }) }
    attestationIdDevice?.let { v -> put("attestationIdDevice", v.toJson { JsonPrimitive(it.stringValue) }) }
    attestationIdProduct?.let { v -> put("attestationIdProduct", v.toJson { JsonPrimitive(it.stringValue) }) }
    attestationIdSerial?.let { v -> put("attestationIdSerial", v.toJson { JsonPrimitive(it.stringValue) }) }
    attestationIdImei?.let { v -> put("attestationIdImei", v.toJson { JsonPrimitive(it.stringValue) }) }
    attestationIdMeid?.let { v -> put("attestationIdMeid", v.toJson { JsonPrimitive(it.stringValue) }) }
    attestationIdManufacturer?.let { v -> put("attestationIdManufacturer", v.toJson { JsonPrimitive(it.stringValue) }) }
    attestationIdModel?.let { v -> put("attestationIdModel", v.toJson { JsonPrimitive(it.stringValue) }) }
    vendorPatchLevel?.let { v -> put("vendorPatchLevel", v.toJson { JsonPrimitive(patchLevelString(it)) }) }
    bootPatchLevel?.let { v -> put("bootPatchLevel", v.toJson { JsonPrimitive(patchLevelString(it)) }) }
    deviceUniqueAttestation?.let { v -> put("deviceUniqueAttestation", v.toJson { JsonPrimitive(true) }) }
    attestationIdSecondImei?.let { v -> put("attestationIdSecondImei", v.toJson { JsonPrimitive(it.stringValue) }) }
    moduleHash?.let { v -> put("moduleHash", v.toJson { JsonPrimitive(it.sha256Digest.toHexString()) }) }
    additionalProperties.takeIf { it.isNotEmpty() }
        ?.let { extras -> put("additionalProperties", JsonArray(extras.map { JsonPrimitive(it.toDerHexString()) })) }
}

// --- helpers -----------------------------------------------------------------------------------

/** Unwraps a single [AttestationValue]: success → [success]; failure → a small {_unparsed, _rawDer} object. */
private fun <T : Asn1Encodable<*>> AttestationValue<T>.toJson(success: (T) -> JsonElement): JsonElement =
    fold(onSuccess = success, onFailure = { name, _, raw -> failureJson(name, raw) })

/** Unwraps a set of [AttestationValue]s into a JSON array. */
private fun <T : Asn1Encodable<*>> Set<AttestationValue<T>>.toJsonArray(success: (T) -> JsonElement): JsonElement =
    JsonArray(map { it.toJson(success) })

private fun failureJson(elementName: String, raw: Asn1Element): JsonElement = buildJsonObject {
    put("_unparsed", JsonPrimitive(elementName))
    put("_rawDer", JsonPrimitive(raw.toDerHexString()))
}

/** Decimal number if it fits in a Long, otherwise the value's string form. */
private fun Asn1Integer.numericJson(): JsonElement =
    runCatching { Long.decodeFromAsn1ContentBytes(encodeToAsn1ContentBytes()) }.getOrNull()
        ?.let { JsonPrimitive(it) } ?: JsonPrimitive(toString())

/** Milliseconds-since-epoch integer rendered as an ISO-8601 instant (falls back to the raw number). */
private fun epochMillisJson(millis: Asn1Integer): JsonElement =
    runCatching {
        Instant.fromEpochMilliseconds(Long.decodeFromAsn1ContentBytes(millis.encodeToAsn1ContentBytes())).toString()
    }.getOrNull()?.let { JsonPrimitive(it) } ?: millis.numericJson()

private fun userAuthJson(userAuth: AuthorizationList.UserAuth): JsonElement = buildJsonObject {
    put("authTypes", JsonArray(userAuth.authTypes.map { JsonPrimitive(it.name) }))
    put("raw", userAuth.intValue.numericJson())
}

private fun rootOfTrustJson(rot: AuthorizationList.RootOfTrust): JsonElement = buildJsonObject {
    put("deviceLocked", JsonPrimitive(rot.deviceLocked))
    put("verifiedBootState", JsonPrimitive(rot.verifiedBootState.name))
    put("verifiedBootKeyDigest", JsonPrimitive(rot.verifiedBootKeyDigest.toHexString()))
    rot.verifiedBootHash?.let { put("verifiedBootHash", JsonPrimitive(it.toHexString())) }
}

private fun attestationAppIdJson(appId: AuthorizationList.AttestationApplicationId): JsonElement = buildJsonObject {
    put("packageInfos", JsonArray(appId.packageInfos.map { info ->
        buildJsonObject {
            put("packageName", JsonPrimitive(info.packageName))
            put("version", JsonPrimitive(info.version.toLong()))
        }
    }))
    put("signatureDigests", JsonArray(appId.signatureDigests.map { JsonPrimitive(it.toHexString()) }))
}

private fun patchLevelString(patch: AuthorizationList.PatchLevel): String {
    val month = (patch.month.ordinal + 1).toString().padStart(2, '0')
    return if (patch.day == null) "${patch.year}-$month"
    else "${patch.year}-$month-${patch.day.toString().padStart(2, '0')}"
}
