package at.asitplus.warden.collector.report

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.Pkcs1RsaPublicKeyInfo
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.describeAll
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.readOid
import at.asitplus.awesn1.serialization.DER

/** Shown when a key cannot be decoded. */
const val UNKNOWN_KEY_LABEL = "?"

private val EC_PUBLIC_KEY = ObjectIdentifier("1.2.840.10045.2.1")
private val RSA_ENCRYPTION = ObjectIdentifier("1.2.840.113549.1.1.1")

private val curveNames = mapOf(
    ObjectIdentifier("1.2.840.10045.3.1.7") to "P-256",
    ObjectIdentifier("1.3.132.0.34") to "P-384",
    ObjectIdentifier("1.3.132.0.35") to "P-521",
)

private val mlDsaNames = mapOf(
    ObjectIdentifier("2.16.840.1.101.3.4.3.18") to "ML-DSA-65",
    ObjectIdentifier("2.16.840.1.101.3.4.3.19") to "ML-DSA-87",
)

private val oidDescriptions by lazy { KnownOIDs.describeAll(); KnownOIDs }

/**
 * Labels the attested key in [spkiDer], its DER-encoded SubjectPublicKeyInfo as the backend writes it to `key.der`
 * (for Android the attested leaf's key, for iOS the key in App Attest's `ClientData`). Returns [UNKNOWN_KEY_LABEL] for
 * anything that cannot be decoded, including trailing bytes.
 */
fun keyLabelForSpki(spkiDer: ByteArray): String = runCatching {
    keyLabel(DER.decodeFromTlv(SubjectPublicKeyInfo.serializer(), Asn1Element.parse(spkiDer)))
}.getOrDefault(UNKNOWN_KEY_LABEL)

/**
 * "EC P-256", "RSA 2048", "ML-DSA-87", …; unknown algorithms fall back to the OID's name (from awesn1's `oids`
 * module) or its dotted form.
 */
fun keyLabel(spki: SubjectPublicKeyInfo): String = runCatching {
    val oid = spki.algorithmOid
    when (oid) {
        EC_PUBLIC_KEY -> {
            val curve = runCatching { (spki.algorithmParameters as Asn1Primitive).readOid() }.getOrNull()
            "EC " + (curve?.let { curveNames[it] ?: oidName(it) } ?: UNKNOWN_KEY_LABEL)
        }

        RSA_ENCRYPTION -> "RSA " + rsaModulusBits(spki)
        in mlDsaNames -> mlDsaNames.getValue(oid)
        else -> oidName(oid)
    }
}.getOrDefault(UNKNOWN_KEY_LABEL)

private fun rsaModulusBits(spki: SubjectPublicKeyInfo): String = runCatching {
    val modulus = Pkcs1RsaPublicKeyInfo.of(spki).modulus.twosComplement()
    val significant = modulus.dropWhile { it == 0.toByte() }
    if (significant.isEmpty()) 0
    else (significant.size - 1) * 8 + (32 - (significant.first().toInt() and 0xff).countLeadingZeroBits())
}.map { it.toString() }.getOrDefault(UNKNOWN_KEY_LABEL)

/** The awesn1 name of [oid] without its parenthesised context, or the dotted OID. */
fun oidName(oid: ObjectIdentifier): String =
    oidDescriptions[oid]?.substringBefore(" (")?.ifBlank { null } ?: oid.toString()
