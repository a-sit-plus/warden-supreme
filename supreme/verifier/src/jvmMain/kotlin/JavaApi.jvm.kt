package at.asitplus.attestation.supreme

import kotlin.time.toKotlinInstant

actual sealed class FixedClockJavaFactories actual constructor() {
    /** Creates a fixed clock, useful for testing. */
    @JvmSynthetic // Java has a constructor
    operator fun invoke(instant: java.time.Instant): SupremeConfiguration.Clock.Fixed =
        SupremeConfiguration.Clock.Fixed(instant.toKotlinInstant())
}
