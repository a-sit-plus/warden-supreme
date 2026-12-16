package at.asitplus.attestation.android.exceptions

// Like JavaApi.kt, for exceptions: empty except on the JVM and Android.

/** Members of [CertificateInvalidException] that use Java types. Empty except on the JVM and Android. */
expect sealed interface CertificateInvalidExceptionJavaApi

/** Members of [RevocationException.Revoked] that use Java types. Empty except on the JVM and Android. */
expect sealed interface RevokedJavaApi

/** Creates [CertificateInvalidException]s from Java types. Empty except on the JVM and Android. */
expect sealed class CertificateInvalidExceptionJavaFactories()

/** Creates [CertificateInvalidException.OtherMatchingRoot] from Java types. Empty except on the JVM and Android. */
expect sealed class OtherMatchingRootJavaFactories()

/** Creates [CertificateInvalidException.NoMatchingRoot] from Java types. Empty except on the JVM and Android. */
expect sealed class NoMatchingRootJavaFactories()

/** Creates [CertificateInvalidException.InvalidRoot] from Java types. Empty except on the JVM and Android. */
expect sealed class InvalidRootJavaFactories()

/** Creates [RevocationException.Revoked] from Java types. Empty except on the JVM and Android. */
expect sealed class RevokedJavaFactories()
