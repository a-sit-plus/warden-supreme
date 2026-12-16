package at.asitplus.attestation.supreme

import at.asitplus.attestation.Makoto
import at.asitplus.attestation.WardenDebugAttestationStatement
import at.asitplus.attestation.android.AndroidDebugAttestationStatement
import at.asitplus.attestation.android.Roboto
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlin.time.Duration

/** Without recorded revocation lists, a replay creates loaders from the original configuration, and must close them. */
val DebugReplayClosesLoadersTest by matrixSuite {

    fixture { generateAndroidFixture() } - {
        fun makotoReplay(
            name: String,
            replay: suspend WardenDebugAttestationStatement.() -> Any,
            record: Makoto.(AndroidFixture) -> WardenDebugAttestationStatement,
        ) =
            test(name) { fixture ->
                val loader = CountingLoaderConfiguration()
                val makoto = Makoto(
                    androidAttestationConfiguration = fixture.trustedConfig().copy(revocation = listOf(loader)),
                    clock = fixedClock,
                    verificationTimeOffset = Duration.ZERO,
                )
                makoto.record(fixture).replay()
                loader.created shouldBe 1
                loader.closed shouldBe 1
            }

        makotoReplay("generic attestation", { replayGenericAttestation() }) {
            collectDebugInfo(it.fake.certificateChain.map { cert -> cert.encoded }, it.nonce)
        }
        makotoReplay("key attestation", { replayKeyAttestation() }) {
            collectDebugInfo(AndroidKeystoreAttestation(it.fake.certificateChain.toSignumChain()), it.nonce)
        }
        makotoReplay("legacy key attestation", { replayKeyAttestationLegacy() }) {
            collectDebugInfo(it.fake.certificateChain.map { cert -> cert.encoded }, it.nonce, it.fake.leafKeyPair.public.encoded)
        }

        test("Roboto") { fixture ->
            val loader = CountingLoaderConfiguration()
            AndroidDebugAttestationStatement(
                version = Roboto.version,
                configuration = fixture.trustedConfig().copy(revocation = listOf(loader)),
                verificationTime = fixedClock.now(),
                challenge = fixture.nonce,
                attestationStatement = fixture.fake.certificateChain.toSignumChain(),
                revocationLists = emptyList(),
            ).replay()
            loader.created shouldBe 1
            loader.closed shouldBe 1
        }
    }
}
