package at.asitplus.attestation.android.exceptions

// Java types exist only on the JVM and Android.

actual sealed interface CertificateInvalidExceptionJavaApi
actual sealed interface RevokedJavaApi
actual sealed class CertificateInvalidExceptionJavaFactories actual constructor()
actual sealed class OtherMatchingRootJavaFactories actual constructor()
actual sealed class NoMatchingRootJavaFactories actual constructor()
actual sealed class InvalidRootJavaFactories actual constructor()
actual sealed class RevokedJavaFactories actual constructor()
