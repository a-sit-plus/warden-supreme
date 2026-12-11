package at.asitplus.attestation.android

import at.asitplus.attestation.android.engine.SupremeAttestationEngine
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlin.time.Instant

/** Counts how often loaders are created from it and closed. Closing throws [closeFailure], if any. */
private class CountingLoaderConfiguration(private val closeFailure: Throwable? = null) : AndroidRevocationList.Loader.Configuration<CountingLoaderConfiguration.Loader> {
    var created = 0
    var closed = 0
    override val fallbackRevocationListValiditySeconds: Long = 60

    override fun createLoader() = Loader().also { created++ }

    inner class Loader : AndroidRevocationList.Loader {
        override val fallbackRevocationListValiditySeconds: Long = 60
        override suspend fun load(now: Instant) = AndroidRevocationList(emptyMap())
        override fun close() {
            closed++
            closeFailure?.let { throw it }
        }
    }
}

private fun configuration(vararg loaders: CountingLoaderConfiguration, software: Boolean = false) =
    AndroidAttestationConfiguration(
        listOf(
            AndroidAttestationConfiguration.AppData(
                "at.asitplus.example",
                setOf("NLl2LE1skNSEMZQMV73nMUJYsmQg7+Fqx/cnTw0zCtU=".decodeBase64ToArray()),
            )
        ),
        enableSoftwareAttestation = software,
        revocation = loaders.toList(),
    )

val RevocationLoaderShutdownTests by matrixSuite {

    "Roboto" - {
        "closing before any verification creates no loaders" {
            val loader = CountingLoaderConfiguration()
            Roboto(configuration(loader)).close()
            loader.created shouldBe 0
            loader.closed shouldBe 0
        }

        "closing closes the loader shared by all engines" {
            val loader = CountingLoaderConfiguration()
            val roboto = Roboto(configuration(loader, software = true))
            roboto.revocationCheckers.value
            loader.created shouldBe 1
            roboto.close()
            loader.closed shouldBe 1
        }

        "a loader failing to close does not keep the others open" {
            val failures = List(2) { IllegalStateException("failure $it") }
            val loaders = listOf(
                CountingLoaderConfiguration(failures[0]),
                CountingLoaderConfiguration(failures[1]),
                CountingLoaderConfiguration(),
            )
            val roboto = Roboto(configuration(*loaders.toTypedArray()))
            roboto.revocationCheckers.value
            val thrown = shouldThrow<IllegalStateException> { roboto.close() }
            thrown shouldBeSameInstanceAs failures[0]
            thrown.suppressedExceptions shouldBe listOf(failures[1])
            loaders.map { it.closed } shouldBe listOf(1, 1, 1)
        }
    }

    "a standalone engine closes its own loaders" {
        val loader = CountingLoaderConfiguration()
        val engine = SupremeAttestationEngine.Hardware(configuration(loader)) { expected, actual -> expected contentEquals actual }
        engine.certChainValidator.revocationCheckers
        engine.close()
        loader.created shouldBe 1
        loader.closed shouldBe 1
    }
}
