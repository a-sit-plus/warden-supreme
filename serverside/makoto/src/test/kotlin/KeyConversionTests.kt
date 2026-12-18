
import at.asitplus.signum.indispensable.iosEncoded
import at.asitplus.attestation.decodeBase64ToArray
import at.asitplus.attestation.parseToPublicKey
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

val KeyConversionTests by matrixSuite {

    "Given an X509-encoded key" - {
        val x509Key =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFT1XwEeF8NftY84GfnqTFBoxHNkdG7wZHcOkLKwT4W6333Jqmga1XkKySq/ApnslBPNZE1Os363SAv8X85ZIrQ==".decodeBase64ToArray()
        "it should be parsable" - {
            val parsedKey = x509Key.parseToPublicKey()
            "and encodable to ANSI X9.62" - {
                val ansiBytes = parsedKey.toPublicKey().iosEncoded
                "and decodable" - {
                    val decoded = ansiBytes.parseToPublicKey()
                    "to match the original X5095-encoded key" {
                        decoded.encoded shouldBe x509Key
                    }
                }
            }
        }
    }

    "Raw iOS encodings match the X509-encoded key" - {
        listOf("secp256r1", "secp384r1", "secp521r1").forEach { curve ->
            "EC $curve as ANSI X9.63" {
                val key = KeyPairGenerator.getInstance("EC")
                    .apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair().public
                key.toPublicKey().iosEncoded.parseToPublicKey().encoded shouldBe key.encoded
                key.encoded.parseToPublicKey().encoded shouldBe key.encoded
            }
        }
        "RSA as PKCS#1" {
            val key = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public
            key.toPublicKey().iosEncoded.parseToPublicKey().encoded shouldBe key.encoded
            key.encoded.parseToPublicKey().encoded shouldBe key.encoded
        }
    }

    "An unsupported algorithm is reported as such" {
        val ed25519 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().public
        shouldThrow<UnsupportedCryptoException> { ed25519.encoded.parseToPublicKey() }
    }

    "Anything else is rejected" - {
        mapOf(
            "empty input" to byteArrayOf(),
            "garbage" to byteArrayOf(1, 2, 3),
            "an empty sequence" to byteArrayOf(0x30, 0),
            "an X9.63 point of unknown length" to ByteArray(64) { 4 },
        ).forEach { (name, bytes) ->
            name { shouldThrow<IllegalArgumentException> { bytes.parseToPublicKey() } }
        }
    }
}
