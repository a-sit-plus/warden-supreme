{% from 'annotations.jinja' import annotated %}

# Using Warden Supreme from Java

Warden Supreme is written in Kotlin, but its server-side JVM modules can also be used from Java. The regular data model
and configuration classes are directly accessible; small Java-facing adapters bridge the places where the Kotlin API
uses suspending functions, receiver lambdas, or Kotlin time types.

!!! info "Java-only API"
    Java-only adapters are deliberately marked `internal` in Kotlin source so they do not clutter the Kotlin API.
    Kotlin/JVM still emits them as public JVM declarations, and `@JvmName` gives their methods stable, idiomatic Java
    names. The examples on this page are compiled and exercised from the Java test source set.

## Integrated Attestation

For a new integration, use `JavaAttestationVerifier`. It wraps the Kotlin-first `AttestationVerifier` and exposes:

* regular methods instead of suspending functions
* an ordinary `Callbacks` interface instead of Kotlin receiver lambdas and `FunctionN` types
* `CompletableFuture` results for challenge issuance and attestation verification
* `close()`, which closes the HTTP clients that load revocation lists. Call it when the service stops, once all futures
  have completed

The following complete example is compiled as part of the JVM test suite:

{% call annotated() %}
```java
--8<-- "SupremeVerifierJavaApi.java:java-example-verifier"
```

1. Configure the iOS application using the regular Java constructor.
2. Create the platform and integrated policy through the Java-friendly configuration helper shown below.
3. Implement the regular Java callback interface. The challenge has already been validated when this callback runs.
4. Successful verification provides both the verified platform result and the attested public key.
5. Return `null` to accept the proof after application-specific checks, or return an `AttestationResponse.Failure` to
   reject it.
6. Return the certificate chain issued for the attested key. An empty list is useful only when exercising an error path,
   as this test example does.
7. Keep one verifier instance and compose the returned futures at the application's asynchronous boundary.
{% endcall %}

!!! tip "Working with `CompletableFuture`"
    Use `thenApply`, `thenCompose`, or `exceptionally` to continue asynchronously. `join()` is convenient at a genuinely
    synchronous boundary, but must not block an event-loop thread.

!!! warning "Sending challenges and responses"
    Send `challenge.toJsonString()` and `response.toJsonString()` as `application/json` with status `200 OK`, never the
    objects themselves: Jackson or Gson would produce JSON that clients cannot decode. Spring Web users can return
    `WardenSpring.respondAttestation(…)` from `config-spring`. See
    [Sending Challenges and Responses](supreme.md#sending-challenges-and-responses).

## Configuration and Time

`SupremeConfiguration` provides a Java-friendly constructor with nullable iOS and Android policies followed by Java
standard-library time types:

```java
--8<-- "SupremeVerifierJavaApi.java:java-example-configuration"
```

1. Pass the iOS policy, or `null` for an Android-only verifier.
2. Pass the Android policy, or `null` for an iOS-only verifier. At least one platform policy must be present.
3. Supply the clock used for verification. `Clock.systemUTC()` is the default.
4. Set the verification-time offset used to compensate for clock drift. The default is five minutes.

The constructor uses `@JvmOverloads`, so trailing arguments can be omitted when their defaults are suitable. In
particular, `new SupremeConfiguration(iosConfiguration, androidConfiguration)` uses the system UTC clock and the default
verification-time offset.

A second constructor takes a `SupremeConfiguration.Clock` in place of the Java clock. For deterministic tests, pass it
`new SupremeConfiguration.Clock.Fixed(java.time.Instant)`, which can be serialized.

!!! note "Clocks in externalised configuration"
    `Clock.Fixed` and the system clock have canonical YAML and JSON representations. A configuration created with a
    Java clock holds a runtime adapter and should not be written to externalised configuration. See
    [Externalising Configuration](config.md) for the supported formats.

## Using Makoto or Roboto Directly

The integrated flow above is the recommended path. The APIs in this section are useful when the application owns its
wire format and calls [_Warden makoto_ or _Warden roboto_ directly](raw.md).

### _Warden makoto_

_Makoto_ is a Kotlin Multiplatform module that targets the JVM; its JVM artifact is `makoto-jvm`.

Create an instance for both platforms, for Android only, or for iOS only:

* `new Makoto(IosAttestationConfiguration, AndroidAttestationConfiguration)`, or with a single policy, uses the system
  clock and the default verification-time offset of five minutes
* `new Makoto(IosAttestationConfiguration, AndroidAttestationConfiguration, java.time.Duration, java.time.Clock)`, or
  with a single policy, sets the offset and the clock. The clock can be omitted.

The following example verifies an Android attestation and continues with JCA types:

```java
--8<-- "MigrationJava.java:migration-java-makoto"
```

1. `verifyKeyAttestationBlocking` returns a _Signum_ public key. Skip the conversion if you can work with that.
2. Likewise, `details.getAttestationCertificateChain()` returns _Signum_ certificates.

Methods that block where Kotlin has a suspending function are called `…Blocking`. The names without this suffix, which 1.2 had in
places, are deprecated, and a future release will hide them. The most useful synchronous methods are:

* `makoto.verifyKeyAttestationBlocking(Attestation, byte[])` for the unified key-attestation representation
* `makoto.getAndroid().verifyKeyAttestationBlocking(List<Certificate>, byte[])` for a raw Android chain of _Signum_
  certificates
* `makoto.getIos().verifyAppAttestation(byte[], byte[])` for an App Attest object and challenge
* `makoto.getIos().verifyCombined(byte[], byte[], byte[], byte[])` for App Attest plus assertion verification
* the `collectDebugInfo(...)` overload matching the failed verification call

The two key-attestation methods return a `KeyAttestation<at.asitplus.signum.indispensable.PublicKey>`:
on success, `getAttestedPublicKey()` holds the attested _Signum_ public key, and `getDetails()` holds the `AttestationResult`.
On failure, the key is `null` and `getDetails()` is an `AttestationResult.Error`. The iOS methods return an `AttestationResult`.

### Working with JCA Types

_Signum_ types are the default, and their getters carry no prefix. The JCA counterparts carry the prefix `jca`:

| Type | JCA counterparts |
| --- | --- |
| `KeyAttestation` | `toJcaKeyAttestation()` converts the whole result |
| `AttestationResult.Android` | `getJcaAttestationCertificateChain()`, `getJcaAttestationCertificateClosestToRoot()`, `getJcaLeafCertificate()` |
| `TrustedRoot` | `getJcaPublicKey()`, `getJcaTrustAnchor()`; `getJcaCertificate()` of a `Certificate`; `getJcaCaName()` of a `PublicKey` |
| `CertificateInvalidException` | `getJcaCertificateChain()`, `getJcaInvalidCertificate()` |
| `RevocationException.Revoked` | `getJcaCertificateChain()`, `getJcaRevokedCertificate()` |

To convert keys and certificates in either direction, use _Signum_'s `JcaExtensionsKt`. The conversions throw if they fail:

```java
--8<-- "MigrationJava.java:migration-java-conversions"
```

1. `toPublicKey` converts a JCA key to a _Signum_ key, `toJcaPublicKey` converts it back.
2. `toKmpCertificate` converts a JCA certificate, `toJcaCertificateBlocking` converts it back.

!!! warning "A converted EC key may not equal the original"
    _Signum_ converts EC keys to a BouncyCastle class whose `equals` accepts only its own kind. So `converted.equals(original)`
    can be `false` for the same key, although `original.equals(converted)` is `true`. Compare `getEncoded()` of both, or
    compare _Signum_ keys.

Both methods that verify key attestations have a deprecated JCA variant, which returns a JCA public key. It takes the
challenge **before** the `Attestation` or the `List<X509Certificate>`. On `makoto.getAndroid()`, the parameter order of 1.2 works
as well. The overloads accepting the legacy `List<byte[]>`
proof format are deprecated as well. Use them only while migrating an existing integration.

### _Warden roboto_

Construct `Roboto` with an `AndroidAttestationConfiguration`. A second constructor accepting a Kotlin `Function2` is
visible on the JVM, but the one-argument overload provides the intended Java experience and compares challenge bytes by
content.

_Roboto_ is a Kotlin Multiplatform module; its JVM artifact is `roboto-jvm`. Java back-ends use its blocking methods:

* `verifyBlocking(List<X509Certificate>, java.time.Instant, byte[])`, or omit the instant to use the current time
* `collectDebugInfoBlocking(List<X509Certificate>, byte[], java.time.Instant)`, or omit the instant

`verifyBlocking` returns a `KmmResult` and does not throw if the verification fails. **If you ignore the result, you accept every
attestation.** Check `isSuccess()`, or call `getOrThrow()`.

!!! note "IntelliJ IDEA flags these methods, but they compile"
    Methods and constructors that exist for Java only are `internal` in Kotlin, which hides them from Kotlin callers. The Java
    compiler ignores that, but IntelliJ IDEA reports the use of a Kotlin-internal declaration. They are part of the supported API
    nonetheless, as are `JavaAttestationVerifier` and the constructors below. Put
    `@SuppressWarnings("KotlinInternalInJava")` on the class that calls them, or disable this inspection for your project.

Constructors and methods that take JCA or `java.time` types, such as `new TrustedRoot.Certificate(X509Certificate)`,
`new PatchLevel(YearMonth, Integer)` and `AndroidRevocationList#find(BigInteger)`, exist on the JVM and Android. `RobotoKt` and
`MakotoKt` hold functions for Kotlin callers, which are not meant to be called from Java.
