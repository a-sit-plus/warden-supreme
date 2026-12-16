package at.asitplus.attestation

/*
 * The YAML library supports only the JVM. So these supertypes have the YAML functions there, and are empty on all other platforms.
 */

/** YAML functions of [AttestationConfiguration]. Empty except on the JVM. */
expect sealed interface AttestationConfigurationYamlApi

/** YAML functions of [AttestationConfiguration.Reader]. Empty except on the JVM. */
expect sealed interface ConfigurationReaderYamlApi<A : AttestationConfiguration>
