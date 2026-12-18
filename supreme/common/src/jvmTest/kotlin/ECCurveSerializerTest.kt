import at.asitplus.attestation.supreme.ECCurveSerializer
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json

val ECCurveSerializerTest by matrixSuite {
    test("preserves built-in curve names on the wire and accepts their Signum names") {
        for ((name, curve) in listOf(
            "P-256" to ECCurve.SECP_256_R_1,
            "P-384" to ECCurve.SECP_384_R_1,
            "P-521" to ECCurve.SECP_521_R_1,
        )) {
            Json.encodeToString(ECCurveSerializer, curve) shouldBe "\"$name\""
            Json.decodeFromString(ECCurveSerializer, "\"$name\"") shouldBe curve
            Json.decodeFromString(ECCurveSerializer, "\"${curve.name}\"") shouldBe curve
        }
        shouldThrow<SerializationException> {
            Json.decodeFromString(ECCurveSerializer, "\"unknown\"")
        }
    }
}
