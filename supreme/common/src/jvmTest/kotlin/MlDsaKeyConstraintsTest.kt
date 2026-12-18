import at.asitplus.attestation.supreme.KeyConstraints
import at.asitplus.attestation.supreme.WardenDefaults
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlinx.serialization.json.Json
import net.mamoe.yamlkt.Yaml

val MlDsaKeyConstraintsTest by matrixSuite {
    data(
        "KeyConstraints round-trip",
        listOf(
            KeyConstraints(KeyConstraints.AlgorithmParameters.MLDSA()),
            KeyConstraints(KeyConstraints.AlgorithmParameters.MLDSA(MlDsaParameterSet.ML_DSA_87)),
            WardenDefaults.KeyConstraints.mlDsa65Signer,
            WardenDefaults.KeyConstraints.p256Signer,
            KeyConstraints(KeyConstraints.AlgorithmParameters.RSA(BitLength(2048u))),
            KeyConstraints(KeyConstraints.AlgorithmParameters.MLDSA(), KeyConstraints.KeyProtection(deviceLock = true)),
        ),
        nameFn = { i, it -> "$i ${it.algorithmParameters::class.simpleName}" },
    ) test { constraints ->
        val json = Json.encodeToString(KeyConstraints.serializer(), constraints)
        Json.decodeFromString(KeyConstraints.serializer(), json) shouldBe constraints
        val yaml = Yaml.encodeToString(KeyConstraints.serializer(), constraints)
        Yaml.decodeFromString(KeyConstraints.serializer(), yaml) shouldBe constraints
    }

    test("KeyConstraints ML-DSA wire format") {
        val json = Json.encodeToString(KeyConstraints.serializer(), WardenDefaults.KeyConstraints.mlDsa65Signer)
        // defaults are not encoded, as for EC's curve
        json shouldBe """{"algorithmParameters":{"type":"ML-DSA"}}"""
        Json.encodeToString(
            KeyConstraints.serializer(),
            KeyConstraints(KeyConstraints.AlgorithmParameters.MLDSA(MlDsaParameterSet.ML_DSA_87))
        ) shouldBe """{"algorithmParameters":{"type":"ML-DSA","parameterSet":"ML-DSA-87"}}"""
        WardenDefaults.KeyConstraints.mlDsa65Signer.algorithmParameters.digests shouldBe emptySet()
        WardenDefaults.KeyConstraints.mlDsa65Signer shouldNotBe
                KeyConstraints(KeyConstraints.AlgorithmParameters.MLDSA(MlDsaParameterSet.ML_DSA_87))
    }
}
