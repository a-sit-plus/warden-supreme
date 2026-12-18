# Changelog

## 2.0.0-beta

## 2.0.0-alpha

The [migration guide](https://a-sit-plus.github.io/warden-supreme/latest/migration/) explains the breaking changes, with
old and new code side by side.

**1.x support:** until the final 2.0.0 is released, 1.x receives critical security fixes only, backported after individual
evaluation. After that, 1.x no longer receives any updates.

* **Port to Signum 4** (**breaking**)
    * The API uses Signum 4's types throughout: `Certificate`, `CertificationRequest`, `PublicKey`, `CsrAttribute`,
      `CertificateExtension`, `digest.Digest`, and awesn1's `ObjectIdentifier`, among others
    * **Names without a prefix hold Signum types, names of JCA types carry the prefix `jca`** (**breaking**):
        * `AttestationResult.Android`: `attestationCertificateChain`, `attestationCertificateClosestToRoot`, `leafCertificate`
        * `TrustedRoot`: `publicKey`, `trustAnchor`, `PublicKey.caName`, `Certificate.certificate`
        * `CertificateInvalidException`: `certificateChain`, `invalidCertificate`
        * `RevocationException.Revoked`: `certificateChain`, `revokedCertificate`
    * `verifyKeyAttestation(proof, challenge)`, `android.verifyKeyAttestation(certificates, challenge)`, and their blocking
      variants return a Signum public key (**breaking**). JCA variants take the challenge first;
      `KeyAttestation.toJcaKeyAttestation()` converts a result
    * `onAttestationSuccess` and its Java counterpart receive a Signum public key (**breaking**)
    * `WardenDebugAttestationStatement.replayKeyAttestation()` returns a Signum public key (**breaking**)
    * `KeyAttestation`'s type parameter is no longer bound to `java.security.PublicKey` (**breaking**)
    * `AttestationResult.Android` can no longer be subclassed outside Warden (**breaking**)
    * `ByteArray.parseToPublicKey` is not part of the public API any more (**breaking**). It was cursed anyway, and is only
      relevant for legacy paths
    * Rename `JvmCertChainValidator` to `JcaCertChainValidator`; the old name remains as a deprecated alias
    * Deprecate `android.verifyKeyAttestation(…)` with JCA certificates as first argument, its blocking variant, and
      `AttestationResult.Android.Verified(List<X509Certificate>)`. Use the variants taking Signum certificates, or
      `Verified.fromJcaCertificateChain(…)`
    * Deprecate Roboto's JCA overloads, its JCA RKP helpers, and the JCA constructors of its exceptions
* **Remove deprecated APIs** (**breaking**)
    * Client: `attest(csr, …)`, and the CSR-only variants of `performAttestationFlow` and `createAttestationProof`. Calls
      without a lambda for requested attributes still compile, because the lambda is optional now. They follow the
      authentication the challenge asks for, and `createAttestationProof` returns an `AttestationProof` instead of a CSR
    * Verifier: `verifyAttestation(csr, …)`, `ChallengeValidator` (use `AttestationChallengeValidator`) and the
      `AttestationVerifier` factory taking it, `PreAttestationError.AttestationStatementExtraction` (use
      `AugmentedAttestationStatementExtraction`), and the type alias `CertificateIssuer` (use `ProofToChain`)
    * Makoto: `ios.verifyAssertion(…)` (use `validateAssertionOverChallenge` or `validateAssertion`),
      `AttestationResult.Android.attestationCertificate`
    * Roboto: `List<X509Certificate>.androidAttestationExtension`, `List<X509Certificate>.parsedAttestationRecord`
* **Makoto is a Kotlin Multiplatform module**, for now targeting only the JVM (**breaking**)
    * Maven and non-multiplatform Gradle builds depend on `at.asitplus.warden:makoto-jvm`
    * Kotlin and Java callers on the JVM keep all constructors, functions, and properties that use JCA or `java.time` types, or
      that block, without additional imports. Common code does not have them
    * Java: deprecate `verifyKeyAttestation(…)`, which blocks, in favour of `verifyKeyAttestationBlocking(…)`. The old name will be
      hidden in a future release
    * `WardenDebugAttestationStatement.replayKeyAttestationLegacy()` returns a Signum public key (**breaking**)
    * Fix: `verifyKeyAttestationBlocking` for the legacy proof format with an encoded public key was not blocking
    * iOS versions are `Version`s of the multiplatform `io.github.z4kn4fein:semver` instead of `net.swiftzer.semver`'s `SemVer`
      (**breaking**). Affected: `ParsedVersions`, `OsVersions.semVerParsed`, and `BuildNumber.semVerRepresentation`. They may
      still omit trailing zeros, but an empty version is rejected
* **Roboto is a Kotlin Multiplatform module** for the JVM, Android, and iOS (**breaking**)
    * Maven and non-multiplatform Gradle builds depend on `at.asitplus.warden:roboto-jvm`
    * The Supreme parser, certificate chain validation, the configuration model, and revocation lists are multiplatform.
      Google's parser stays JVM-only
    * **`supremeParser` defaults to `true`** (**breaking**), also for configurations that do not mention it
    * Kotlin and Java callers on the JVM keep all constructors, functions, and properties that use JCA or `java.time` types, or
      that block, without additional imports. Common code does not have them
    * Java: deprecate `collectDebugInfo(…)`, which blocks, in favour of `collectDebugInfoBlocking(…)`. Pass `date.toInstant()` instead
      of a `java.util.Date`. The old names will be hidden in a future release
    * `toYamlString()` and `fromYamlString()` of all configurations are JVM-only, too
    * `getRkpData()` on a Signum `CertificateChain` returns the typed `RkpProvisioningInfo` (**breaking**). The generic CBOR map
      remains available on the JVM as `getRkpCborMap()`
    * CA names are parsed, compared, and written by Signum instead of the JCA. RFC 1779 names still parse; exports use
      RFC 4514 and may be spelled differently
    * `AttestationConfiguration` implements the JSON functions for all configurations. Implementations provide `reader`,
      `serializer`, and `serializersModule` through the opt-in `ConfigurationSerializationApi` (**breaking**)
    * `firstAccess` of `SerializerRegistry.RegistrationException` and `AndroidRevocationList.SerializerRegistrationException` is
      a `Throwable` instead of a stack trace (**breaking**)
    * `CertChainValidator` is an abstract class that fixes the order of checks (**breaking**). `SupremeCertChainValidator` is new
* **Split `supreme-verifier` into common and JVM code.** It still targets only the JVM, under the same coordinates
    * Java: `SupremeConfiguration` can be created with a `SupremeConfiguration.Clock`, such as `Clock.Fixed`. Without any clock, it can
      be serialized now
* Add `Warden.init()`, which installs all required *Signum* providers: operations, ML-DSA, and typed X.509 extensions and names.
  Configurations, verifiers, and clients call it automatically. Call it first if you use *Signum* before creating one of them
* **Add post-quantum ML-DSA (FIPS 204) key attestation** for ML-DSA-65 and ML-DSA-87
    * Request it through `WardenDefaults.KeyConstraints.mlDsa65Signer` or `KeyConstraints.AlgorithmParameters.MLDSA(…)`.
      Requires version 4 challenges
    * Android: Android 17 (API 37) with KeyMint 5, in the TEE. iOS: iOS 26, in the Secure Enclave, bound to App Attest
    * The Android attestation parser knows `Algorithm.ML_DSA` and the `mlDsaVariant` tag
* **Explicit challenge versions**
    * Add `challengeVersion` to `SupremeConfiguration`. It selects the version of issued challenges, and with it the oldest client
      release that accepts them: `V2` for 1.0.x, `V3` for 1.1.x, `V4` for 2.0.x. Configurations and per-challenge overrides that
      contradict the version are rejected
    * **The default is `V3`** (**breaking**). 1.x issued version 2 unless you used hash authentication or requested attributes.
      **Set `V2` if 1.0.x clients are still in the field**
    * Add the factories `AttestationChallenge.SignatureOnlyV2`, `HashCapableV3` (both deprecated, as they are only needed for older
      clients), and `MlDsaAndInfoCapableV4`. Calling the constructor is an error (**breaking**)
    * Bump `AttestationChallenge.CURRENT_VERSION` to 4
* **Wire format independent of JSON configuration**
    * Add `toJsonString()` and `fromJsonString(…)` to `AttestationChallenge` and `AttestationResponse`
    * Add `respondAttestation(…)` for Ktor (`supreme-verifier`) and Spring Web (`config-spring`)
    * `AttestationClient` no longer installs `ContentNegotiation`
    * Clients ignore unknown JSON keys in challenges and responses
* **Add `info` to `AttestationResponse`**, a map of primitives from the back-end to the client
    * Only clients from 2.0.x on accept it, so set it only with version 4 challenges. This is not enforced
    * Swift: add `IosAttestationResult.info`; rename `AttestedAttributeValue` to `Primitive` (the old name is a deprecated alias)
    * Add the reusable `PrimitiveSerializer` and `PrimitiveMapSerializer`
* **Stricter Android checks** (**breaking**)
    * The security level of the certificate chain must match both security levels in the attestation. Set
      `allowTeeSecurityLevelForStrongbox` to accept TEE levels on StrongBox chains
    * Split an app's `trustedRootOverrides` into `hardware` and `software`. Non-empty lists in configuration files still load, but
      require exactly one of hardware and software attestation to be enabled
* `AttestationVerifier`, `JavaAttestationVerifier`, `Makoto`, and `Roboto` are `AutoCloseable`: `close()` closes the HTTP clients
  loading revocation lists. So are engines, `CertChainValidator`, and `AndroidRevocationList.Loader`
    * Deprecate `HttpLoader.shutdown()` in favour of `close()`
    * Replaying a debug statement closes the HTTP clients it creates
* Load revocation lists once per chain validation, and share loaders between the engines of a `Roboto` instance
* Compare attested and claimed keys by value, so that different encodings of the same key match
* Makoto: add `X509Certificate.appAttestOsVersions()`, which reads the iOS version from an App Attest credential certificate
* Generator: add `AndroidAttestationIssuer.issueChain(subjectKey)`, which attests keys you already hold
* Attestation Collector:
    * Add ML-DSA-87 profiles
    * Verify, store, and report iOS attestations
    * Return the ID of the stored proof in `info`, which requires version 4 challenges
    * Show the key type and platform in the report, and store each attested key as `key.der`
    * Add an API to query statements within a timeframe
* **Harden App Attest verification against crafted ASN.1** (**breaking**)
    * Makoto parses all certificates and the receipt of an attestation statement with BouncyCastle before the App Attest
      library reads them. Deeply nested BER in a certificate overflowed the stack in the JDK's `CertificateFactory`, and
      the `StackOverflowError` escaped verification. This relies on BouncyCastle's nesting limit
      (`org.bouncycastle.asn1.max_cons_depth`, 64 by default); don't raise it
    * `x5c` must hold 1 to 10 certificates. A statement that breaks this or does not parse fails with
      `AttestationException.Content` instead of a later error
    * Remove `ByteArray.parseToCertificate()` from Makoto (**breaking**). Use `CertificateFactory` or Signum's
      `Certificate.fromAsn1(…)`
* **Android certificate chains are checked for their shape before any signature is verified** (**breaking**): at most 10
  certificates (`CertChainValidator.MAX_CHAIN_LENGTH`), none of them twice, and only the root signed by its own key
* **Bound ASN.1 collections from clients before decoding them** (**breaking**): `decodeAttestationProof` and Makoto's
  Android verification reject DER in which a constructed element, or an OCTET STRING that encapsulates DER, has more
  than 128 children (`Asn1InputLimits.MAX_CHILDREN`, new in Roboto). Crafted `SET OF` members with colliding hashes
  made decoding quadratic. A rejected proof fails to decode; a rejected certificate makes the chain unparsable
* `JavaAttestationVerifier` completes its futures for every throwable. Fatal errors and a `CancellationException` thrown by a
  callback left them pending, so that `join()` blocked forever. Fatal errors are still rethrown
* Fixes:
    * Load non-default key constraints from YAML through Hoplite
    * Load camelCase properties of polymorphic configuration values with relaxed property names
    * Give unnamed public-key trust anchors a proper synthetic JCA name
* Documentation:
    * Add a release announcement and a migration guide whose examples run against both 1.2.0 and the current sources
    * Every code example is now part of a test suite or the iOS demo app
    * Fix the YAML example of a fixed clock, which did not parse
* AGP 9.5.3

## 1.2.0
* **Add iOS (Swift) Client**
* Add Fixed time source shorthand in `SupremeConfiguration`
* More Java-Friendliness all over the place (see docs/integration/java)
    * Mark Java-Only APIs `internal` and use `@JvmName` to hide them from the public Kotlin API
* Add per-Android-trust-anchor factory-provisioned certificate-chain validity policies.
    * `enforceFactoryProvisionedChainValidity` remains `true` globally
    * Warden's default Google factory-provisioned roots with subject `SERIALNUMBER=f92009e853b6b045`, and the bundled raw public-key roots,
      explicitly permit expired factory-provisioned chains (`false`).  
      **THIS IS A BEHAVIOURAL CHANGE:** whereas some checks might have failed with a certificate/time exceptions, they may now succeed by default or fail
      due to attestation statement creation time, instead of expired/not-yet valid certificates
* Update Conventions to 20260918 with
    * TestBalloon Addons 0.17.0
    * Bouncy Castle 1.86


## 1.1.4
* Fix Spring Boot config loading (which is more cursed than anticipated):
    * Add `revocation: DISABLED` as the canonical way to switch Android revocation checking off
    * Spring Boot cannot represent an empty collection — it flattens both `[]` and `{}` into an empty string, indistinguishable from a blank environment variable
    * Hence, an empty `revocation` list now uses an explicit sentinel that survives every property source and round-trips through `toYamlString()`/`toJsonString()`.
    * A blank or `[]` value is rejected with an error naming the token, rather than silently disabling a security control.
    * Extend `config-spring` tests with a real Spring Boot application covering every Spring Boot configuration-loading mechanism: classpath and external YAML/properties files, profiles, multi-document YAML, `spring.config.import`, command-line arguments, JVM system properties, environment variables, `@TestPropertySource`, `@DynamicPropertySource` and `ApplicationContextRunner`.
* Add the **attestation generator** (`at.asitplus.warden:generator`): a test-scoped library and a command-line tool that mint
  Android key attestation statements and the certificate chains carrying them, from factory-provisioned TEE/StrongBox
  chains to remotely provisioned (RKP) ones, which could not be generated before. Statements are built on the same types
  the verifier parses, so structurally invalid properties are expressible for negative test vectors.
  See the new [Attestation Generator](generator.md) page; the command-line tool is downloadable from there, and its
  example configurations are generated and verified on every build.
* **Fix Android attestation-extension parsing.** Each of the following made a structurally odd but
  entirely plausible authorization list unparsable. Since `X509Certificate.androidAttestationExtension`
  never throws, an affected certificate silently read back as carrying **no attestation extension at all**:
    * `attestationIdBrand [710]` had no decoder at all (unlike every other `AttestationId`), so decoding
      any authorization list containing a device brand threw a `ClassCastException`.
    * `rootOfTrust [704]` carrying anything but a `SEQUENCE` threw out of the lenient decoding path
      before it could catch anything. Mistyped values of any narrowly typed property now become an
      `AttestationValue.Failure` for that property, like every other unparsable value.
* Fix: `usageExpireDateTime [402]` decoded into a `UsageCountLimit` instead of a `UsageExpireDateTime`.
  The bytes were right, the type was not.
* Add per-property schema coverage for `AuthorizationList`: every one of the 46 schema properties is
  asserted to be present after decoding -- as a success or as a failure -- for both a well-formed and a
  schema-illegal value, to re-encode byte-for-byte, and to be checked against the schema by reflection,
  so a newly added property cannot stay untested.
* Add a `platform` member to `AttestationResult` and `KeyAttestation`, making cas splits smoother

## 1.1.3
* Fix: Preserve the meaningful Android attestation failure when both hardware and software verification fail, instead of masking it with a trust-anchor mismatch from the wrong verification engine.
* Clarify debugging
* Update android keyattestation to 2b0f4f300592a38139d5592ac1c27e2ef70566c2

## 1.1.2
* Fix: Include the Android revocation-list snapshot used during certificate-chain validation in debug statements and reuse it during replay.

## 1.1.1
* Fix: Use StrongBox by default where available
* Add Attestation collector

## 1.1.0
* Remove Deprecations schedules for removal in 1.1
* Deprecate APIs with rough edges (will be removed in Warden Supreme 1.3)
* **Rework iOS App Attest assertion validation**
    * Add `validateAssertionOverChallenge` for assertions whose complete client data is the server challenge.
    * Add `validateAssertion` with a caller-provided `AssertionChallengeValidator` for arbitrary client data.
    * Replace counter ranges with explicit `lastSeenCounter` and `maxCounterAdvance` parameters.
    * Deprecate the legacy `verifyAssertion` overloads for removal in Warden Supreme 1.3.
    * Clarify challenge binding for standalone and combined attestation/assertion validation, and expand coverage for
      wrong challenges, mismatched client data, custom validators, and counter bounds.
* **Selectable attestation-proof authentication and attested client attributes**
    * Add `DataAuthentication.Signature` (default) and `DataAuthentication.Hash` challenge modes.
    * Signature mode preserves the existing signed-PKCS#10 behaviour and proof-of-possession check.
    * Hash mode returns an unsigned TBS CSR and binds its version, subject, extensions, and non-proof attributes through
      a canonical DER hash used as the platform attestation nonce. It deliberately does not prove possession.
    * Always verify that the public key in the received TBS CSR matches the key proven by the platform attestation.
    * Add `AttestationProof` as the verifier/client transport abstraction and structurally decode its DER as either
      a complete CSR or TBS CSR. Hash algorithms remain challenge-owned and are never supplied with client transport.
      Deprecate CSR-only overloads; they reject hash authentication and requested attributes instead of silently changing
      behaviour.
    * Add ordered required/optional client-provided attributes using `toBeAttestedAttributes`.
      Values are authenticated by either supported mode.
    * Move authentication selection from optional `KeyConstraints` into `AttestationChallenge`.
    * Add canonical `AttestationHashInput` conversion to and from TBS CSR data, excluding only the public key and exactly
      one attestation-proof attribute.
    * Reject authentication-mode mismatches, duplicate CSR attribute/extension OIDs, malformed extension requests,
      non-canonical attribute order, key mismatches, and missing or invalid requested attributes.
    * Route all new verifier validation failures through `onPreAttestationError` as typed
      `PreAttestationError.ClientDataValidation` values.
    * Add `dataAuthentication` and human-readable `toBeAttestedAttributes` support to `SupremeConfiguration` JSON/YAML.
    * Expand client, verifier, property, and Android-emulator end-to-end coverage for both authentication modes and
      required/optional attribute combinations.
    * Bump ChallengeVersion to 3, but still transmit 2, of DataAuthentication.Signature is used without any requested to-be-attested attributes  
      **This keeps compatibility between non-aligned clients and verifiers across Warden Supreme 1.0 and 1.1.**
* Add Supreme dependency to `supreme-common`
* Dependency Updates:
    * Bouncy Castle 1.85
    * Signum Indispensable 3.25.0

## 1.0.5
* Fix Spring Boot config loading (which is more cursed than anticipated):
    * Add `revocation: DISABLED` as the canonical way to switch Android revocation checking off
    * Spring Boot cannot represent an empty collection — it flattens both `[]` and `{}` into an empty string, indistinguishable from a blank environment variable
    * Hence, an empty `revocation` list now uses an explicit sentinel that survives every property source and round-trips through `toYamlString()`/`toJsonString()`.
    * A blank or `[]` value is rejected with an error naming the token, rather than silently disabling a security control.
    * Extend `config-spring` tests with a real Spring Boot application covering every Spring Boot configuration-loading mechanism: classpath and external YAML/properties files, profiles, multi-document YAML, `spring.config.import`, command-line arguments, JVM system properties, environment variables, `@TestPropertySource`, `@DynamicPropertySource` and `ApplicationContextRunner`.
* Add the **attestation generator** (`at.asitplus.warden:generator`): a test-scoped library and a command-line tool that mint
  Android key attestation statements and the certificate chains carrying them, from factory-provisioned TEE/StrongBox
  chains to remotely provisioned (RKP) ones, which could not be generated before. Statements are built on the same types
  the verifier parses, so structurally invalid properties are expressible for negative test vectors.
  See the new [Attestation Generator](generator.md) page; the command-line tool is downloadable from there, and its
  example configurations are generated and verified on every build.
* **Fix Android attestation-extension parsing.** Each of the following made a structurally odd but
  entirely plausible authorization list unparsable. Since `X509Certificate.androidAttestationExtension`
  never throws, an affected certificate silently read back as carrying **no attestation extension at all**:
    * `attestationIdBrand [710]` had no decoder at all (unlike every other `AttestationId`), so decoding
      any authorization list containing a device brand threw a `ClassCastException`.
    * `rootOfTrust [704]` carrying anything but a `SEQUENCE` threw out of the lenient decoding path
      before it could catch anything. Mistyped values of any narrowly typed property now become an
      `AttestationValue.Failure` for that property, like every other unparsable value.
* Fix: `usageExpireDateTime [402]` decoded into a `UsageCountLimit` instead of a `UsageExpireDateTime`.
  The bytes were right, the type was not.
* Add per-property schema coverage for `AuthorizationList`: every one of the 46 schema properties is
  asserted to be present after decoding -- as a success or as a failure -- for both a well-formed and a
  schema-illegal value, to re-encode byte-for-byte, and to be checked against the schema by reflection,
  so a newly added property cannot stay untested.
* Add a `platform` member to `AttestationResult` and `KeyAttestation`, making cas splits smoother

## 1.0.4
* **Fix:** Include the Android revocation-list snapshot used during certificate-chain validation in debug statements and reuse it during replay.
* **Dependency Update:**
    * Signum 3.26.0 / Supreme 0.16.0, upgrading to Strongbox where available

## 1.0.3
* Security hardening:
    * Verify Android attestation certificate chains before fully decoding their attacker-controlled attestation extensions.
    * Use a narrowly scoped, size-limited application-ID extraction for per-application trust-anchor selection ((GHSA-4r28-jj7j-g7v8)[https://github.com/a-sit-plus/warden-supreme/security/advisories/GHSA-4r28-jj7j-g7v8])
    * Canonicalize Android application package information and signer digests with ordered collections rather than attacker-controlled hash sets.
    * Replace full-cache expiry scans in `InMemoryChallengeCache` with nonce- and expiry-ordered indexes ([GHSA-3chr-q239-rmpp](https://github.com/a-sit-plus/warden-supreme/security/advisories/GHSA-3chr-q239-rmpp)).
    * Bound payload sizes and recursion depth ([GHSA-qv7m-wr3r-hfg3](https://github.com/a-sit-plus/warden-supreme/security/advisories/GHSA-qv7m-wr3r-hfg3)) ([GHSA-3qj3-8wvm-fmcp](https://github.com/a-sit-plus/warden-supreme/security/advisories/GHSA-3qj3-8wvm-fmcp))
    * Clarify docs wrt. configuration ([GHSA-744h-w68v-qfpc](https://github.com/a-sit-plus/warden-supreme/security/advisories/GHSA-744h-w68v-qfpc))
    * Fix tag conflation in supreme parser ([GHSA-rxrw-2p38-wfmr](https://github.com/a-sit-plus/warden-supreme/security/advisories/GHSA-rxrw-2p38-wfmr))
    * Fix iOS stage confusion bug ([GHSA-2f9g-97q5-f2wr](https://github.com/a-sit-plus/warden-supreme/security/advisories/GHSA-2f9g-97q5-f2wr))
* Dependency Updates
    * KeyAttestation [47f970d044ae4da7b00da068e7e1a4e952b0fd2f](https://github.com/android/keyattestation/commit/47f970d044ae4da7b00da068e7e1a4e952b0fd2f)
    * AGP 9.1.1
    * Gradle 9.6.1
    * Kotlin 2.4.10
    * TestBalloon 1.0.1
    * TestBalloon Addons 0.16.0

# 1.0.2
* Ktor 3.5.1
* kotlinx.datetime 0.8.0
* Assert security level from certificate chain ([GHSA-frpv-cj76-xm4r](https://github.com/a-sit-plus/warden-supreme/security/advisories/GHSA-frpv-cj76-xm4r))
    * **For Strongbox-requiring policies**, the attestation security level is now **derived from the certificate chain** and must match the level advertised in the attestation extension (`keymasterSecurityLevel`). A mismatch now fails verification.
    * **Impact on generated attestation chains (automated testing):** synthetic chains must now be shaped to match the claimed security level. Chains that previously passed (e.g. a three-certificate chain advertising a StrongBox extension) are now rejected — either with a certificate-trust error (wrong chain shape) or an `AttestationValueException` for the security-level mismatch (surfaced as `CONTENT`). Required shapes:
        * **StrongBox** (factory-provisioned): `ROOT → FACTORY_INTERMEDIATE → ATTESTATION → TARGET` (four certificates). The factory intermediate's subject must carry a serialNumber (OID `2.5.4.5`) **and** a title (OID `2.5.4.12`) of exactly `TEE` or `StrongBox`.
        * RKP chains are also asserted, but those cannot be generated manually, as of now, because of strict validations against the actual production RKP chains.


# 1.0.1
* Defence-in-depth
* Actually use kotlinx.serialization 1.11.0
* Update to Signum 3.24.0 / Supreme 0.15.0

# 1.0.0
* Add hook to explicitly perform additional verifications before issuing
* Rename `AndroidAttestationConfiguration.AppData.Builder.signatureDigests` -> `AndroidAttestationConfiguration.AppData.Builder.signerFingerprints` for conistency
* Add the ability to attach custom properties to AndroidAttestationConfiguration and IosAttestationConfiguration
* Explicitly support only a single attestation certificate as leaf for now.
* Deprecate insecure attestation extension accessor on cert chains
* Enforce at least 4 bytes for nonces
* Security hardening:
    * Bound the default `InMemoryChallengeCache` used by `AttestationVerifier` to `100_000` in-flight challenges.
    * Add `InMemoryChallengeCache.ChallengeCacheFullException` for cache-overflow handling; callers should map this to back-end rate limiting / HTTP `429 Too Many Requests` as appropriate.
    * Allow duplicate nonce overwrites and prune expired entries before enforcing the in-memory challenge limit.
* Dependency updates:
    * Kotlin 2.4.0 [with 18 Months of support](https://blog.jetbrains.com/kotlin/2026/05/security-support-policy-for-the-kotlin-standard-library/#introducing-a-security-support-policy-for-kotlin)
    * Bouncy Castle 1.84
    * Ktor 3.5.0
    * kotlinx.coroutines 1.11.0
    * kotlinx.serialization 1.11.0
* Matrix testing

# 1.0.0-RC11

* Update to latest Google upstream attestation library (`a83ff03aa1c1c03ab5090bfcdc352aa8ff5eeb60`)
* Possibility to configure cert chain validity checks for non-RKP chains

# 1.0.0-RC10
* Android:
    * Fix `AuthorizationList` parser bug
    * Canonical configuration now prefers hex encoding of signer fingerprints over base64Url (use 64 characters length as a threshold plus checks for `:` and whitespace to discriminate)

# 1.0.0-RC9
* Relax Spring and Hoplite parsing (property names / keys can now be snake_case (upper and lower) and kebap-case as well)
* Add Java-friendly Spring config loading functions
* Signum 3.21.0 / Supreme 0.13.0
* Drop Apple X64 targets

# 1.0.0-RC8
* Stabilise Hoplite and Spring Config Loading

# 1.0.0-RC7
* Features
    * Support custom verified boot keys
        * Allows treating self-signed just like a locked bootloader if desired
        * Makes it possible to disallow even OEM ROMS and allow only GrapheneOS, for example
* API Changes:
    * Signer fingerprints is now a `Set` and not a list anymore
* Behavioural Changes:
    * `parseHex` now also strips `:` by default
* Dependency Updates
    * Signum 3.20.0 + Supreme 0.12.0 fixing DER SET ordering
    * Kotlinx.serialization 1.10.0

# 1.0.0-RC5
* Features
    * Proper iOS assertion validation (thanks @andreybogdanov-sprind!)
    * Serializers and ASN.1 codec for `ValidatedAttestation`
    * Move `AttestationConfiguration` helpers into `supreme-common`.
    * Add `config-hoplite` module that provides `hopliteDecoder()` for all `AttestationConfiguration` readers.
    * Add **experimental** `config-spring` module that binds Spring Boot config loading to the canonical serialization path.
    * YAML polymorphic configs now use a flat `type` shape (matching JSON) while still accepting legacy `type`/`value` YAML on decode.
* Fixes
    * Expose Kotlin-Stdlib as API dependency to make integration with Java projects smoother 
* Tests
    * Extend configuration round-trip tests to include Hoplite loading and legacy YAML fixtures.
* API Changes:
    * rename `AttestationService.ios.verifyAssertion` -> `AttestationService.ios.verifyCombined` and deprecate the old function 
* Dependency Updates
    * Update upstream attestation library to 9066c0a003225e776b93ba5906d46c45904173de

# 1.0.0-RC3
* Features:
    * Get Attestation extension from certificate chain (same as Google's parser: return the attestation extension closest to the root)
    * Rework custom Attestation extension parser 
        * Now list-based to handle arbitrary properties
        * Add missing properties to custom parser
        * Expose known properties as getters from this list
        * Custom Parser correctly handles UserAuthType and many more
        * -> **Warden Supreme now parses more Attestation extensions correctly than Google's shiny new parser AND with better semantics and Debugging**
        * Add `attestationExtension` shorthand to `AttestationResult`, returning an `AttestationKeyDescription`
    * Refactor Roboto
        * `Roboto` changes from abstract base class to a concrete wired based on config (experimentalParser, HW/SW toggles)
        * Delegate actual checks to `Engines` to prepare replacing Google's parser and PKIX cert path validator  
          (set `experimentalParser = true` in config to try it out)
        * Deprecate old blocking verification function that was tied to Google's old parser
        * Introduce new suspending verification function
            * Returns a `KmmResult<List<X509Certificate>>`
            * Never throws
        * **First preview of attestation checks based on own parser**
* Fixes:
    * Relax the upstream parser to glitch out less often
        * -> **Warden Supreme now parses more Attestation extensions than WARDEN-roboto ever could.**
    * Correctly re-encode cursed X.509 certificate extensions that encode `critical=true` instead of omitting it
    * Artefacts don't need `google()` maven repo any more
    * No mire init crash in Java projects using Warden Supreme
* API-Changes:
    * Roboto refactor 
        * Directly instantiate Roboto (see "Refactor Roboto")
        * Roboto's functions now expect Kotlin `Instant` instead of Java `Date`
        * Blocking functions have been made extensions instead of members
        * Java-compatible signature remain
        * `HardwareAttestationVerifier` / `SoftwareAttestationVerifier` are no longer classes
            * Now they are deprecated factory objects returning a `Roboto` instance
    * Weed out half-baked `AttestationValue` functions and add mappings from/to (Kmm)Result
    * Weed out half-baked `AttestationValue` functions and add mappings from/to (Kmm)Result
* Revised and expanded documentation
* Dependency Updates:
    * Signum 3.19.3 / Supreme 0.11.3


# 1.0.0-RC2
* Features:
    * Relax custom parser to report less values as error
    * Add extension to read/write configurations directly from/to files
* Fixes:
    * Correct generation of API docs 
    * Support cursed RSA PKCS1 X.509 signature algorithm profiles used by one of the larges OEMs
* Revised and extended documentation
* Dependency Updates:
    * Signum 3.19.2 / Supreme 0.11.2


# 1.0.0-RC
**Release Candidate for Warden Supreme 1.0.0**

**Critical fix (integrated flow):**  
Warden Supreme (and its predecessors WARDEN and WARDEN-roboto) always correctly validated attestation.
However, earlier Warden Supreme builds had a bug in the **proof-of-possession check for the client private key** (signature verification).
This only affected the fully integrated ("Supreme") flow (implemented in `AttestationVerifier`).  
**Roboto and Makoto were never affected** since neither did proof-of-possession checks.

**If you use `AttestationVerifier` (the integrated flow), update to this release. If you use Roboto and/or Makoto directly, you are not affected.**

* **New Features**
    * Make it possible to configure only iOS or only Android attestation
        * `AttestationResult.Error.CONTENT` is now thrown when an attestation is received for a non-configured platform
    * Ability to set the clock on the client for testing/debugging (only sensible on Android)
    * Add custom Android Attestation Extension parser (for debugging purposes, for now)
    * Revamp AttestationChallenge
        * Configurable device name OID
            * Replace `includeGenericDeviceName` in favour of `genericDeviceNameOID`
            * Old constructor signatures have been removed
            * Also affects `AttestationVerifier`
        * Bump challenge version to `2`
    * Revamp challenge validation API to take the full CSR from the client instead of just the nonce already extracted from it
    * Introduce canonical config format to avoid issues with config loading
        * Discourage config loading through Hoplite or Spring Boot
        * Includes YAML and JSON format
        * Docs include auto-generated full JSON and YAML as a reference
    * Completely revamped Android revocation checks based on configurable, chainable loaders
        * Allows specifying custom revocation lists
        * Allows disabling revocation checks altogether
        * Extensible with custom loaders
        * Included loaders:
            * HTTP-based, caching
                * Supports SOCKS and HTTP proxies
            * File-based, caching
            * In-memory, static, non-caching
    * Provide fully-fledged Android revocation lists
        * The Android-specific `Revoked` error now includes the revocation list entry that indicates a revocation or suspension.
    * Debugging is now smoother because debug statements now include the snapshot of the revocations lists they have been using 
* **Fixes**
    * **Fix a proof-of-possession (client private key) verification bug in the Supreme integrated `AttestationVerifier` flow**
        * **Attestation verification was always correct; only proof-of-possession was affected**
        * **Neither Roboto nor Makoto were ever affected by this**
    * Per-App Strongbox overrides are now respected
    * Fix custom auth prompts not propagating for fully integrated flows
    * Fix per-app trust anchors not being picked up when using the config builders.
    * Allow specifying CSR attributes and extensions for fully integrated flows
    * Fix nonce validity duration calculation
    * Additional fixes to exception equality checks
* **Removed Features**
   * Nougat Hybrid Attestation has been completely removed due to irrelevance
       * Android 7 was released a decade ago
       * Devices released with Android 7 it lost support around eight years ago
* **API-only Changes**
    * Remove all deprecations marked for removal with 1.0.0.
    * Switch order of `androidAttestationConfigurationJ` and `iosAttestationConfigurationJ` for Java-oriented Makoto constructor
    * Remove ability to specify challenge validity as instant
        * Validity is set as a duration
        * read-only `validUntil` Instant-property stays
    * Make Content exception a sealed class
    * Rename `AttestationValueException.Reason.TIME` -> `AttestationValueException.Reason.STATEMENT_TIME`
    * AttestationResult.Error will now always contain a `cause`
    * Make attestation functions suspending and provide blocking wrappers under old `@JvmName`s
    * Make Makoto configs publicly accessible
    * Deprecate misnamed and overly complex APIs. They will be removed with 1.1
    * Fail early on invalid iOS team identifier length
    * Android-only debug statements must now also contain a version number
    * Add `onChallengeValidated` callback to `AttestationVerifier.verifyAttestation`
    * Make `verifyAttestation` callbacks suspending and ignore callback exceptions
* **Dependency and Build updates**
    * Gradle 9 + Kotlin 2.3
        * Return value checker defaults to `check`
    * Dependency updates:
        * Dokka 2.10.0  
        * AGP 8.12.3
        * Ktor 3.3.3
        * Bouncy Castle 1.83 (no more forcing exact version)
        * Android Key Attestation Check lib from Google b5176b4d3fdd97301be0d194ab48ab3c6fa558fb


## 0.9.9999.1
* Fix missing old HW trust anchor

## 0.9.9999
* Fix infinite recursion on clock conversion
* Integration tests with default validity periods
* Fix wrong offset sign with secondary `AttestationVerifier` constructor
* Rework NOOP attestation and NOOP results
    * Non-error AttestationResults now come with an `AttestationResult.Kind` marker interface
    * Makoto produces `AttestationResult.Verified`
    * NoopAttestationService produces `AttestationResult.NOOP`
    * `KeyAttestation.fold` now produces a nullable `AttestationResult.Verified` on success to acccount for NOOP results
    * Makoto and NoopAttestationService bring their own `foldTyped` extenstion (which sadly cannot override a common abstract extension, because they need to be inline)
* Make `makoto` property of `AttestationVerifier` public
* Versioned debug statements

## 0.9.999
* Quality of life improvements:
    * Truly, fully integrated attestation flows in a single line of client code
    * Ability to set an auth prompt text and cancel message for integrated flows
    * Various documentation fixes
* Force allow signing
* Add schemas to docs
* Fix `supreme-commons` build setup

## 0.9.99

This release introduces breaking changes to the integrated ("Supreme") components to deliver **truly, fully integrated
key and app attestation**, pinning down the last unnecessarily moving parts:

* Rename `AttestationValidator` -> `AttestationVerifier` to align with wording (and introduce typealias, but marked as deprecated)
* Rename `verifyKeyAttestation` -> `verifyAttestation` (and introduce delegate, but marked as deprecated)
    * `CertificateIssuer` now has `AttestationResult.Verified` as receiver for the new function.
    * The deprecated function stays as it is.
* Allow `CertificateIssuer` to throw instead of returning a `KmmResult`
* Constrain challenge issuing wrt. validity duration: No more params can be specified, but informational adding of time zone is still allowed.

**It also includes behavioural changes to the Android and iOS attestation defaults:**

* Don't allow negative validity durations
* Ignore Android leaf cert validity by default, because Warden Supreme, by default, uses random cryptographic nonces.
    * `ingoreLeafValidity()` (yes, with typo!) function of the `AndroidAttestationConfiguration.Builder` is now a deprecated NOOP to be removed.
    * `enforceLeafValidity()` (without typo!) function was introduced
* Android `attestationStatementValiditySeconds` defaults to `null`, because Warden Supreme, by default, uses random cryptographic nonces.
* iOS clock verification time offset defaults to five minutes, which are added to the attestation statement validity by default.
* Rename `Warden` -> `Makoto` to more clearly distinguish individual components by name
    * A `typealias Warden = Makoto` is present, but marked as deprecated
* Rename `AndroidAttestationChecker` -> `Roboto` to more clearly distinguish individual components by name
    * Rename `HardwareAttestationChecker` -> `HardwareAttestationVerifier` (and introduce typealias, but marked as deprecated) 
    * Rename `NougatHybridAttestationChecker` -> `NougatHybridAttestationVerifier` (and introduce typealias, but marked as deprecated) 
    * Rename `SoftwareAttestationChecker` -> `SoftwareAttestationVerifier` (and introduce typealias, but marked as deprecated)
* Android total validity offset is now more lenient and simply checked for overflows
* **If all parameters are configured explicitly, nothing changes, except for some renames**

**New features:**

* Ship a default OID to identify the attestation proof.
* Add defaults for keyConstraints and nonce validity duration &rarr; Fully integrated key and attestation generation
* Transmit device names inside CSR on a best-effort basis
* Per-App StrongboxOverride
* Expose Makoto `verificationTimeOffset` and `clock`, `shortestValidityDuration`
* Rework Trust Anchor Management:
    * Introduce `TrustedRoot` interface to represent trust anchors
        * `TrustedRoot.Certificate` for certificates
        * `TrustedRoot.PublicKey` for using raw public keys, optionally specifying a CA name
            * No CA name -> no CA name check
            * CA name set -> CA name check
    * Android trust anchors can now be certificates or public keys thanks to `TrustedRoot`
        * Default hardware attestation trust anchors are available in `GOOGLE_DEFAULT_HARDWARE_TRUST_ANCHORS`
        * Default software attestation trust anchors for Android <=11 are available in
          `GOOGLE_SOFTWARE_TRUST_ANCHORS_UNTIL_A11`
    * iOS now also supports setting custom trust anchors (currently certificates only) via
        * `trustedRoots` config property
        * `trustedRootOverrides` for app-specific overrides
        * `overrideTrustedRoots` for the builder
        * Defaults trusted roots are available in `APPLE_DEFAULT_TRUSTED_ROOTS`
    * Default android trust anchors are now all the attestation certificates, not just a raw public key
    * Existing function signatures and constants are preserved for compatibility **but will be removed in the next major
      release**
    * Android configuration migration guide (iOS only got added functionality):
        * `hardwareAttestationTrustAnchors` -> `hardwareTrustedRoots`
        * `softwareAttestationTrustAnchors` -> `softwareTrustedRoots`
        * `AppData.overrideTrustAnchors` -> `AppData.trustedRootOverrides`
        * `AppData.trustAnchorOverrides` -> `AppData.trustedRootOverrides`
        * `AppData.signatureDigests` -> `AppData.signerFingerprints`
* Consistent configuration Builder API functions
    * `overrideXXX(s)` -> `XXXoverride(s)`

## Warden Supreme 0.9.1

* First-Class support for remote provisioning checks on Android
* API CHANGE: `CerfificateIssuer` Lambda now also has access to the full attestation result
* FIX: [challenge validity checks](https://github.com/a-sit-plus/warden-supreme/issues/4)
* Added new Google HW root signing key
* Dependency Updates
    * `keyattestation` to 2025-10-21
    * Signum 3.18.2 / Supreme 0.10.2
    * Guava 33.5.0-jre
    * gson 2.13.2
    * errorprone 2.43.0
    * protobuf 4.33.0

## Warden Supreme 0.9.0

* Breaking change: `AttestationResult` hierarchy has been amended by a `Verified` subinterface
* Export Apple App Attest Validation library as API dependency
* Attach more context to Android exceptions
* Introduce dedicated callbacks for attestation errors and successes on the back-end
* Verify that Android patch levels are not too far in the future (default leeway: 1 month)
* More powerful `patchLevel`
* Dependency updates
    * Update conventions to 20250729
    * Update Kotlin to 2.2.20
    * Replace `kotlinx.datetime` with `kotlin.time`

---

# WARDEN changelog

Since Warden Supreme is an evolution of WARDEN and continues to maintain and publish both WARDEN and WARDEN roboto as
dedicated artefacts,
this changelog also includes the original WARDEN changelog.

---

## WARDEN 2.0.0

Breaking changes ahead!

- Parsing of iOS Build numbers in addition to OS Versions
    - Requires changes to configuration format
    - Introduces changes to IOS Attestation result
- Update to latest android-attestation
    - Changes types of ParsedAttestationRecord's properties
    - Exposes Guava as API dependency
- Update to latest conventions plugin
    - Kotlin 1.9.23
    - Publish version catalog
    - Depend on BC 1.77 strict
- Gradle 8.5

### 2.4.2

* Update to latest WARDEN-roboto, bringing Google's PKI cert path validator to guard against cert path validations
* Per-App trust anchor overrides
* BEHAVIOURAL CHANGE:
    * Android attestation errors due to certificate revocation don't fall into the `Content` exception category any more
    * Instead, they are now more correctly binned into the `Certificate.Trust` exception subtree
    * Per-App trust anchor overrides changes the order of checks on Android:
        * App-metadata checks are now performed first
        * Consequence: package, signature, … mismatches are reported even before certificate chain validation errors
* Kotlin 2.1.21
* Bouncy Castle 1.81
* KmmResult 1.9.3
* Signum 3.16.3
* Ktor 3.2.0

### 2.4.1

- Update to warden-roboto 1.8.1, allowing for ignoring Android attestation statement creation time
- Force specifying whether to ignore proxy settings for replaying debug attestation statements.

### 2.4.0 (Breaking binary configuration changes!)

- Update to WARDEN-roboto 1.8.0, which changes the Android configuration format to use `Long` instead of `Int` for
  temporal units in seconds
- To match WARDEN-roboto, the `attestationStatementValiditySeconds` iOS config has also been changed to `Long`
- Ability to record debug infos, serialize, deserialize and replay them
- Re-structure high-level attestation checks
- Dependency Updates
    * Kotlin 2.1.20
    * Kotlinx-Serialization 1.8.0
    * Ktor 3.0.3

### 2.3.3

- include latest WARDEN-roboto to work around upstream
  bug [#77](https://github.com/google/android-key-attestation/issues/77)
- Dependency Updates:
    - Ktor 3.0.3

### 2.3.2

* Fix documentation issue (Android version was missing a zero in all docs)
* Dependency Updates
    * WARDEN-roboto 1.7.1 (also fixing the same documentation issue)
    * Kotlin 2.1.0
    * Signum Indispensable 3.12.0
    * Bouncy Castle 1.79

### 2.3.1

* Fix wrong dependency

### 2.3.0: Behavioural Changes!

- Update to WARDEN-roboto 1.7.0
    - Android attestation statements (for SW, HW, but not Hybrid Nougat Attestation) do now verify attestation creation
      time!
    - Refer to the [WARDEN-roboto changelog](https://github.com/a-sit-plus/warden-roboto/blob/main/CHANGELOG.md#170)!
- Change Android verification offset calculation:  
  It is now the sum of the toplevel offset and the Android-specific offset
- Change the reason for iOS attestation statement temporal invalidity:
    - It is now
      `AttestationException.Content.iOS(cause = IosAttestationException(…, reason = IosAttestationException.Reason.STATEMENT_TIME))`
        - This reason was newly introduced in this release, making it binary and source incompatible!
    - iOS attestations are now also rejected if their validity starts in the future
    - The validity time can now be configured in the same way as for Android, using the
      `attestationStatementValiditySeconds` property
    - Any configured `verificationTimeOffset` is NOT automatically compensated for any more. This means if you have
      previously used a five minutes offset, you now have to manually increase the `attestationStatementValiditySeconds`
      to `10 * 60`!

### 2.2.0

- Introduce new attestation format

### 2.1.3

- Fix Parsing of iOS Build Numbers
- Dependency Updates:
    - Kotlin 2.0.20
    - Serialization 1.7.2

### 2.1.2

- Rely on [Signum](https://github.com/a-sit-plus/signum) to transcode public keys
- Add working `hashCode` and `equals` to `AttestationResult` and `KeyAttestation`
- Rework key attestation key comparison
    - Try all encodings for public keys
    - Throw exception with very detailed message when key attestation runs into a logical error

### 2.1.0

- Rebrand to WARDEN
- Dependency Updates
    - Update android-attestation 1.5.2 to WARDEN-roboto 1.6.0

### 2.0.2

- Dependency Updates:
    - Android-Attestation 1.5.2 with HTTP Proxy support for fetching revocation info
    - Java 17
    - Kotlin 2.0.0
    - bouncycastle: 1.78.1!!
    - coroutines: 1.8.1
    - datetime: 0.6.0
    - kmmresult: 1.6.1
    - kotest: 5.9.1!!
    - kotlin: 2.0.0
    - ksp: 1.0.22
    - ktor: 2.3.11
    - napier: 2.7.1
    - nexus: 1.3.0
    - serialization: 1.7.1

### 2.0.1

- Fix publishing
- Gradle 8.7

## WARDEN 1.0.0

This release introduces breaking changes as it allows multiple apps to be attested and introduces multi-stage
attestation on Android, please re-read the readme!

- Kotlin 1.9.10!
- Bouncy Castle 1.76
- Android-Attestation 1.0.0

### 1.5.0

- better iOS-specific exception handling and enumerable error cases
- Kotlin 1.9.22
- Various dependency updates including BC

#### 1.4.5

- make fold function of KeyAttestation inline

#### 1.4.4

- update android-attestation
- update gradle conventions

#### 1.4.3

- update android-attestation

#### 1.4.2

- fix temporal iOS receipt validation error not being propagated as such

#### 1.4.1

- make all config classes data classes
- update to android attestation 1.2.1

### 1.4.0

- Discriminate between temporal certificate validation errors and trust-related ones

### 1.3.0

- Documentation updates
- Update to android-attestation 1.2.0
- Refactor exceptions

### 1.2.0

- introduce builder for AppData
- Introduce ByteArray.parseToPublicKey which takes ANSI X9.63 and DER-encoded byte arrays
  (only P-256 is supported for ANSI)
- Update android-attestation to 1.1.0

### 1.1.0

- remove verifyAttestation
- introduce verifyKeyAttestation taking an encoded public key as a byte array

## WARDEN 0.5.0

- Group OS-specific interfaces
- Align exception types between iOS and Android

### 0.5.6

- android-attestation 0.9.3
- better java interop

### 0.5.5 (java-interop impaired)

- android-attestation (0.9.2)

### 0.5.4 (broken!)

- fix dependency on wrong android-attestation version

### 0.5.3 (broken!)

- android-attestation updated
- use A-SIT Plus gradle conventions plugin
- Kotlin 1.9
- BC 1.75

### 0.5.2

- Kotlin 1.8.21
- Gradle 8.1.1
- depend on android-attestation 0.8.4 to support custom Android trust anchors and testing against software-created
  attestations.

### 0.5.1

- depend on android-attestation 0.8.3 (MR Jar)

## WARDEN 0.4

- ability to ignore timely validity of leaf cert for Android key attestation

### 0.4.1

- bugfix: NOOP attestation service actually being a NOOP

## WARDEN 0.3

Explicit verifyKeyAttestation function for both mobile platforms

### 0.3.3

- update upstream google code

### 0.3.2

- fixed iOS leeway calculation

### 0.3.1

- More Java-friendly API
- More detailed toplevel exception messages on certificate verification error (Android)
- Kotlin 1.8.0

## WARDEN 0.2

Reworked API and workflow to enable emulation of key attestation on iOS

## WARDEN 0.1

Initial Release
