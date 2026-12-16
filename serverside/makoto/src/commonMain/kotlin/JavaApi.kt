package at.asitplus.attestation

/*
 * Supertypes that add members with Java types to common classes.
 *
 * In common code they are empty. On the JVM, their actual declarations have the members that take or return JCA types, or that block.
 * So Kotlin and Java callers find these on the class itself and need no imports. Roboto does the same.
 *
 * Constructors cannot be inherited. Java callers get theirs through the placeholder types in JavaInterop.kt.
 */

/** Blocking members of [AttestationService] and members that use Java types. Empty except on the JVM. */
expect sealed class AttestationServiceJavaApi()

/** Blocking members of [AttestationService.Android] and members that use Java types. Empty except on the JVM. */
expect sealed interface AndroidAttestationServiceJavaApi

/** Members of [Makoto] that use Java types. Empty except on the JVM. */
expect sealed interface MakotoJavaApi

/** Members of [AttestationResult.Android] that use Java types. Empty except on the JVM. */
expect sealed interface AndroidResultJavaApi

/** Creates [AttestationResult.Android.Verified] from Java types. Empty except on the JVM. */
expect sealed class VerifiedAndroidResultJavaFactories()

/** Members of [KeyAttestation] that use Java types. Empty except on the JVM. */
expect sealed class KeyAttestationJavaApi()

/** Creates [AttestationException.Content.iOS] from errors of the App Attest library. Empty except on the JVM. */
expect sealed class IosExceptionJavaFactories()
