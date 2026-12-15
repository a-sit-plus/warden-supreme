package at.asitplus.attestation.android

import at.asitplus.attestation.android.engine.SupremeAttestationEngine
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlin.time.Instant

/** Counts how often loaders are created from it and shut down. */
private class CountingLoaderConfiguration : AndroidRevocationList.Loader.Configuration<CountingLoaderConfiguration.Loader> {
    var created = 0
    var shutDown = 0
    override val fallbackRevocationListValiditySeconds: Long = 60

    override fun createLoader() = Loader().also { created++ }

    inner class Loader : AndroidRevocationList.Loader {
        override val fallbackRevocationListValiditySeconds: Long = 60
        override suspend fun load(now: Instant) = AndroidRevocationList(emptyMap())
        override fun shutdown() {
            shutDown++
        }
    }
}

private fun configuration(loader: CountingLoaderConfiguration, software: Boolean = false) =
    AndroidAttestationConfiguration(
        listOf(
            AndroidAttestationConfiguration.AppData(
                "at.asitplus.example",
                setOf("NLl2LE1skNSEMZQMV73nMUJYsmQg7+Fqx/cnTw0zCtU=".decodeBase64ToArray()),
            )
        ),
        enableSoftwareAttestation = software,
        revocation = listOf(loader),
    )

val RevocationLoaderShutdownTests by matrixSuite {

    "Roboto" - {
        "shutdown before any verification creates no loaders" {
            val loader = CountingLoaderConfiguration()
            Roboto(configuration(loader)).shutdown()
            loader.created shouldBe 0
            loader.shutDown shouldBe 0
        }

        "shutdown closes the loader shared by all engines" {
            val loader = CountingLoaderConfiguration()
            val roboto = Roboto(configuration(loader, software = true))
            roboto.revocationCheckers.value
            loader.created shouldBe 1
            roboto.shutdown()
            loader.shutDown shouldBe 1
        }
    }

    "a standalone engine shuts down its own loaders" {
        val loader = CountingLoaderConfiguration()
        val engine = SupremeAttestationEngine.Hardware(configuration(loader)) { expected, actual -> expected contentEquals actual }
        engine.certChainValidator.revocationCheckers
        engine.shutdown()
        loader.created shouldBe 1
        loader.shutDown shouldBe 1
    }
}
