package at.asitplus.attestation.supreme

/**
 * Creates [SupremeConfiguration.Clock.Fixed] from Java types. Empty except on the JVM.
 *
 * Being a supertype of the companion object, it adds members that callers use without an import. Makoto and Roboto do the same.
 */
expect sealed class FixedClockJavaFactories()
