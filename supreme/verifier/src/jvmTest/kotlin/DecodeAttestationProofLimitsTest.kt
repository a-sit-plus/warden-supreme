package at.asitplus.attestation.supreme

import at.asitplus.attestation.Asn1InputLimits
import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator

private fun tlv(tag: Int, vararg content: ByteArray): ByteArray = ByteArrayOutputStream().apply {
    val size = content.sumOf { it.size }
    write(tag)
    when {
        size < 0x80 -> write(size)
        size < 0x100 -> { write(0x81); write(size) }
        size < 0x10000 -> { write(0x82); write(size shr 8); write(size) }
        else -> { write(0x83); write(size shr 16); write(size shr 8); write(size) }
    }
    content.forEach(::write)
}.toByteArray()

/** The [index]-th of 8^6 distinct seven-byte strings with one polynomial hash. */
private fun colliding(index: Int): ByteArray {
    val t = IntArray(8)
    for (k in 0 until 6) t[k + 1] = ((index shr (3 * k)) and 7) - 4
    return ByteArray(7) { j -> (31 * (if (j == 0) 0 else t[j]) - (if (j == 6) 0 else t[j + 1])).toByte() }
}

/**
 * A TBS CSR with an empty subject and one attribute of [members] colliding OCTET STRINGs: the proof that made decoding
 * quadratic before awesn1 0.11.1.
 */
private fun proof(members: Int): ByteArray {
    val values = (0 until members).map(::colliding).sortedWith(java.util.Arrays::compareUnsigned).map { tlv(0x04, it) }
    val spki = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public.encoded
    val commonName = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)
    return tlv(0x30, byteArrayOf(2, 1, 0), tlv(0x30), spki, tlv(0xA0, tlv(0x30, commonName, tlv(0x31, *values.toTypedArray()))))
}

val DecodeAttestationProofLimitsTest by matrixSuite {
    val verifier = AttestationVerifier(
        SupremeConfiguration(IosAttestationConfiguration(IosAttestationConfiguration.AppData("9CYHJNG644", "at.asitplus.x", sandbox = true)))
    )

    "has colliding members" {
        (0 until 4096).map { colliding(it).contentHashCode() }.distinct().size shouldBe 1
    }

    "a proof with a SET of MAX_CHILDREN members decodes" {
        verifier.decodeAttestationProof(proof(Asn1InputLimits.MAX_CHILDREN)).getOrThrow().shouldBeInstanceOf<AttestationProof.Hashed>()
    }

    "a proof with a SET of 100 000 colliding members is rejected before it is decoded" {
        verifier.decodeAttestationProof(proof(100_000)).exceptionOrNull().shouldBeInstanceOf<Asn1Exception>()
    }
}
