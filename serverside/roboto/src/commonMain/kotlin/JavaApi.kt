package at.asitplus.attestation.android

/*
 * Supertypes that add members with Java types to common classes.
 *
 * In common code and on iOS they are empty. On the JVM and Android, their actual declarations have the members that take or return
 * JCA and `java.time` types, or that block. So Kotlin and Java callers find these on the class itself and need no imports.
 *
 * Constructors cannot be inherited. Java callers get theirs through the placeholder types in JavaInterop.kt, Kotlin callers through
 * the factories that companion objects inherit from here.
 */

/** Members of [Roboto] that use Java types. Empty except on the JVM and Android. */
expect sealed class RobotoJavaApi()

/** Members of [PatchLevel] that use Java types. Empty except on the JVM and Android. */
expect sealed class PatchLevelJavaApi()

/** Creates [PatchLevel]s from Java types. Empty except on the JVM and Android. */
expect sealed class PatchLevelJavaFactories()

/** Members of [AndroidAttestationConfiguration.Builder] that use Java types. Empty except on the JVM and Android. */
expect sealed class ConfigurationBuilderJavaApi()

/** Members of [AndroidAttestationConfiguration.AppData.Builder] that use Java types. Empty except on the JVM and Android. */
expect sealed class AppDataBuilderJavaApi()

/** Members of [AndroidRevocationList] that use Java types. Empty except on the JVM and Android. */
expect sealed class RevocationListJavaApi()

/** Members of [AndroidRevocationList.Entry] that use Java types. Empty except on the JVM and Android. */
expect sealed class RevocationEntryJavaApi()

/** Blocking members of [AndroidRevocationList.Loader]. Empty except on the JVM and Android. */
expect sealed interface RevocationListLoaderJavaApi

/** Members of [TrustedRoot] that use Java types. Empty except on the JVM and Android. */
expect sealed interface TrustedRootJavaApi

/** Members of [TrustedRoot.PublicKey] that use Java types. Empty except on the JVM and Android. */
expect sealed class TrustedRootPublicKeyJavaApi()

/** Members of [TrustedRoot.Certificate] that use Java types. Empty except on the JVM and Android. */
expect sealed class TrustedRootCertificateJavaApi()

/** Creates [TrustedRoot]s from Java types. Empty except on the JVM and Android. */
expect sealed class TrustedRootJavaFactories()

/** Creates [TrustedRoot.PublicKey]s from Java types. Empty except on the JVM and Android. */
expect sealed class TrustedRootPublicKeyJavaFactories()

/** Creates [TrustedRoot.PublicKey.AndroidSpecific] from Java types. Empty except on the JVM and Android. */
expect sealed class AndroidSpecificPublicKeyJavaFactories()

/** Creates [TrustedRoot.Certificate]s from Java types. Empty except on the JVM and Android. */
expect sealed class TrustedRootCertificateJavaFactories()

/** Creates [TrustedRoot.Certificate.AndroidSpecific] from Java types. Empty except on the JVM and Android. */
expect sealed class AndroidSpecificCertificateJavaFactories()

/** Creates [AndroidDebugAttestationStatement]s from Java types. Empty except on the JVM and Android. */
expect sealed class DebugAttestationStatementJavaFactories()
