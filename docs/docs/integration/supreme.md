{% from 'annotations.jinja' import annotated %}

# Warden Supreme Integration
[![A-SIT Plus Official](https://img.shields.io/badge/A--SIT_Plus-official-005b79?logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxNDMuNzYyODYgMTg0LjgxOTk5Ij48ZGVmcz48Y2xpcFBhdGggaWQ9ImEiIGNsaXBQYXRoVW5pdHM9InVzZXJTcGFjZU9uVXNlIj48cGF0aCBkPSJNMCA1OTUuMjhoODQxLjg5VjBIMFoiLz48L2NsaXBQYXRoPjwvZGVmcz48ZyBjbGlwLXBhdGg9InVybCgjYSkiIHRyYW5zZm9ybT0ibWF0cml4KDEuMzMzMzMzMyAwIDAgLTEuMzMzMzMzMyAtNDgyLjI1IDUxNy41MykiPjxwYXRoIGZpbGw9IiMwMDViNzkiIGQ9Ik00MTUuNjcgMjQ5LjUzYy03LjE1LjA4LTEzLjk0IDEtMjAuMTcgMi43NWE1Mi4zMyA1Mi4zMyAwIDAgMC0xNy40OCA4LjQ2IDQwLjQzIDQwLjQzIDAgMCAwLTExLjk2IDE0LjU2Yy0yLjY4IDUuNDEtNC4xNCAxMS44NC00LjM1IDE5LjA5bC0uMDIgNi4xMnYyLjE3YS43MS43MSAwIDAgMCAuNy43M2gxNi41MmMuMzkgMCAuNy0uMzIuNzEtLjdsLjAxLTIuMmMwLTIuNi4wMi01LjgyLjAzLTYuMDcuMi00LjYgMS4yNC04LjY2IDMuMDgtMTIuMDZhMjguNTIgMjguNTIgMCAwIDEgOC4yMy05LjU4IDM1LjI1IDM1LjI1IDAgMCAxIDExLjk2LTUuNTggNTUuMzggNTUuMzggMCAwIDEgMTIuNTgtMS43NmM0LjMyLjEgOC42LjcgMTIuNzQgMS44YTM1LjA3IDM1LjA3IDAgMCAxIDExLjk2IDUuNTcgMjguNTQgMjguNTQgMCAwIDEgOC4yNCA5LjU3YzEuOTYgMy42NCAzIDguMDIgMy4xMiAxMy4wMnYyNC4wOUgzNjIuNGEuNy43IDAgMCAwLS43MS43VjMzNWMwIDguNDMuMDEgOC4wNS4wMSA4LjE0LjIgNy4zIDEuNjcgMTMuNzcgNC4zNiAxOS4yMmE0MC40MyA0MC40MyAwIDAgMCAxMS45NiAxNC41N2M1IDMuNzYgMTAuODcgNi42MSAxNy40OCA4LjQ2YTc3LjUgNzcuNSAwIDAgMCAyMC4wMiAyLjc3YzcuMTUtLjA3IDEzLjk0LTEgMjAuMTctMi43NGE1Mi4zIDUyLjMgMCAwIDAgMTcuNDgtOC40NiA0MC40IDQwLjQgMCAwIDAgMTEuOTUtMTQuNTdjMS42Mi0zLjI2IDMuNzctMTAuMDQgMy43Ny0xNC42OCAwLS4zOC0uMTctLjc0LS41NC0uODJsLTE2Ljg5LS40Yy0uMi0uMDQtLjM0LjM0LS4zNC41NCAwIC4yNy0uMDMuNC0uMDYuNi0uNSAyLjgyLTEuMzggNS40LTIuNjEgNy42OWEyOC41MyAyOC41MyAwIDAgMS04LjI0IDkuNTggMzUuMDEgMzUuMDEgMCAwIDEtMTEuOTYgNS41NyA1NS4yNSA1NS4yNSAwIDAgMS0xMi41NyAxLjc3Yy00LjMyLS4xLTguNjEtLjcxLTEyLjc1LTEuOGEzNS4wNSAzNS4wNSAwIDAgMS0xMS45Ni01LjU3IDI4LjUyIDI4LjUyIDAgMCAxLTguMjMtOS41OGMtMS44Ni0zLjQ0LTIuOS03LjU1LTMuMDktMTIuMmwtLjAxLTcuNDdoODkuMTZhLjcuNyAwIDAgMCAuNy0uNzJ2LTM5LjVjLS4xLTcuNjUtMS41OC0xNC40LTQuMzgtMjAuMDZhNDAuNCA0MC40IDAgMCAwLTExLjk1LTE0LjU2IDUyLjM3IDUyLjM3IDAgMCAwLTE3LjQ4LTguNDcgNzcuNTYgNzcuNTYgMCAwIDAtMjAuMDEtMi43N1oiLz48cGF0aCBmaWxsPSIjY2U0OTJlIiBkPSJNNDE5LjM4IDI4MC42M2gtNy41N2EuNy43IDAgMCAwLS43MS43MXYxNS40MmE4LjE3IDguMTcgMCAwIDAtMy43OCA2LjkgOC4yOCA4LjI4IDAgMCAwIDE2LjU0IDAgOC4yOSA4LjI5IDAgMCAwLTMuNzYtNi45di0xNS40MmEuNy43IDAgMCAwLS43Mi0uNzEiLz48L2c%2BPC9zdmc%2B&logoColor=white&labelColor=white)](https://a-sit-plus.github.io)
[![GitHub license](https://img.shields.io/badge/license-Apache%20License%202.0-brightgreen.svg?style=flat)](http://www.apache.org/licenses/LICENSE-2.0)
[![Kotlin](https://img.shields.io/badge/kotlin-2.4.10-blue.svg?logo=kotlin)](http://kotlinlang.org)
![Java](https://img.shields.io/badge/java-17-blue.svg?logo=OPENJDK)
[![Maven Central](https://img.shields.io/maven-central/v/at.asitplus.warden/supreme-common)](https://mvnrepository.com/artifact/at.asitplus.warden/)



_Warden Supreme_ is a fully integrated key and app attestation suite with three components:

1. A mobile client library (iOS and Android) to generate attestation statements
2. A unified server-side key and app attestation verification library
3. Agnostic communication logic for process flows and the wire format

!!! bug inline end "Bugs Ahead!"
    Several devices and OS versions in the field come with bugs and quirks. [Quirks and Hints](../technical/quirks.md) discusses them.
    Be sure to read up on them **before** integrating attestation into your services.

Warden Supreme combines the server-side lineage of [WARDEN](https://github.com/a-sit-plus/warden) with Signum's data types and its
[_Supreme_ KMP crypto provider](https://a-sit-plus.github.io/signum/supreme/), on the back-end and on clients. Clients get a common
KMP library for Android and iOS, plus a native Swift façade for Xcode projects.
The original server-side-only key and app attestation library is still available and actively maintained, as it is one
of the pillars supporting Warden Supreme.
It now lives on as [Warden makoto](https://github.com/a-sit-plus/warden-supreme/tree/main/serverside/makoto) and continues to be published to Maven Central.


## Using Warden Supreme in Your Projects

Warden Supreme targets Android and iOS clients and JVM-based back-ends.
It uses HTTP for communication and [Ktor](https://ktor.io/) on mobile clients. The back-end can
use [Spring](https://spring.io/), Ktor, or another HTTP framework.

* On the back-end, add `at.asitplus.warden:supreme-verifier`.
* In KMP mobile clients, add `at.asitplus.warden:supreme-client`.
* In native iOS apps, add the [Swift package](ios.md#installing-the-swift-package).

Upgrading from an earlier release? Read [Migration from Warden Supreme 1.x](../migration.md) first.


### Signum Initialisation

Signum's cryptographic providers must be installed before their first use, so call `Warden.init()` at startup.
You can skip this call entirely if one of these actions happen before you try to parse, create, or process any data:

* creating or deserialising a `SupremeConfiguration`, `AndroidAttestationConfiguration`, or `IosAttestationConfiguration`,
  and hence also creating a `Makoto` or `Roboto`
* creating an `AttestationVerifier`
* creating an `AttestationClient`, or calling `createAttestationProof`
* creating an `AndroidAttestationIssuer`

This auto-install is provided on a best-effort basis.

## High-Level Attestation Flow

Figure&nbsp;1 shows the attestation flow:

1. The client fetches a challenge from the back-end.
2. The client prepares the TBS CSR data and feeds either the server nonce or a hash of that data into hardware-backed key
   generation to create an attestation statement.
3. The client sends the challenge-selected attestation proof back to the back-end.
    * `DataAuthentication.Signature` (the default) sends a complete signed CSR and therefore proves possession of the
      attested private key.
    * `DataAuthentication.Hash` sends an unsigned TBS CSR. Its version, subject, extensions, and all non-proof attributes
      are bound through a canonical DER hash used as the platform attestation nonce. This mode deliberately provides no
      proof of possession.
    * Both modes carry the attestation statement in a custom TBS CSR attribute and can bind required or optional
      client-provided attributes.
    * The public key cannot be part of the pre-generation hash, so the verifier separately requires it to equal the key
      proven by the platform attestation.
4. The back-end verifies the attestation statement against a predefined policy.
    * If the attestation is considered valid, the back-end issues a certificate for the attested key, thus vouching for the integrity of the client.
    * If the attestation does not verify, the back-end records the reason for this failure.
5. The back-end responds either with the full certificate chain (success) or a detailed error reason (failure).

### Choosing an Authentication Mode

Use signature mode when the ceremony must prove that the client can operate the attested private key at that moment. This
is the default. If key use requires biometric or device authentication, creating the
CSR signature may display the configured authentication prompt.

Use hash mode when binding the request data and attested key is sufficient and an immediate private-key operation is
undesirable. Hash mode authenticates the TBS CSR contents but is **not** a proof of possession. A valid platform
attestation still proves how and where the key was generated, and the verifier still matches that attested key to the TBS
CSR public key.

The modes are not interchangeable: the verifier rejects a signed CSR for a hash challenge and an unsigned TBS CSR for a
signature challenge.

### Requesting Client-Provided Attributes

The verifier can place a `CertificationRequestAttributeAttestationDescriptor` in a challenge. It contains a dedicated
attribute OID and an ordered list of `AttributeAttestationDescriptor(name, type, required)` entries. The client callback
receives that list and returns one `Primitive` per entry. Required values must be present; optional values can be `null`.

These values are produced by the app, not independently certified by Android or Apple. Successful verification means the
expected app supplied them and the selected authentication mode bound them into this ceremony.
Both signature and hash mode bind the same attribute sequence.

<figure>
<picture>

    <img
        src="../../assets/images/flow-dark.png"
        alt="Warden Supreme attestation flow"
        style="width:100%;height:auto;" />

</picture>

<figcaption>Figure&nbsp;1: Remotely establishing trust in mobile clients</figcaption>
</figure>



The server must be configured before it can evaluate a client. Android and iOS use the same attestation flow and
verifier, while their client façades and policy configuration remain platform-specific.

## Warden Supreme Step-by-Step Guide
!!! note "Signum Is Included"
    Since 2.0, *Warden Supreme* uses *Signum*'s data types and its [_Supreme_ crypto provider]({{ links.signum_supreme }}) on clients and
    back-ends alike. Both come as transitive dependencies, so you do not need to add a crypto provider. The examples use *Supreme*
    to create signing keys and sign certificates.

Warden Supreme integrates server-side and client-side logic into a lean interface.

This interface covers the ceremony from challenge issuance through verification and certificate issuance. The following
setup uses a Ktor back-end and a KMP client; the verifier itself is not tied to either choice.

* Decide on HTTPS endpoints to issue challenges and verify attestation statements, and record the app identifiers and signer digests (Android) / team ID (iOS).
* Back-end:
    1. Configure a `Makoto` instance based on your policy and app identifiers.
    2. Create an `AttestationVerifier` based on the configured `Makoto` instance, your CA certificate, and signing keys.
    3. Wire HTTPS endpoints to the `AttestationVerifier` and start an HTTP server.
* Mobile app:
    1. Wire the verifier to the HTTPS endpoints in an `AttestationClient`.
    2. Call the endpoints.
    3. Store the received certificate chain after a successful attestation.

### Attestation Policy Configuration
Since Android and iOS attestation require different configuration parameters, distinct configuration classes exist.
The following snippet shows an MWE that also accounts for five minutes of clock drift:

```kotlin
--8<-- "Readme-Config-min.kt:minimal-makoto-config"
```

1. At least package identifier and a single signer digest need to be configured for an Android application to be attested.
    * The combination of package identifier and signature digest fully identify an Android application and make it possible to attest its authenticity.
    * For production apps distributed through the Google Play Store, this is the digest of a Google cloud signing certificate.
2. An iOS application is uniquely identified by a bundle identifier and a team ID.  
   This combination makes it possible to attest its authenticity.

!!! warning "With great power comes great responsibility!"
    The example above is deliberately minimal.
    Many more configuration properties exist. Explicitly set **all properties relevant to your scenario** after
    considering the intended audience and required security properties.
    
    **Warden Supreme, by definition, cannot take these decisions from you!**


The [API documentation](../dokka/makoto/at.asitplus.attestation/-makoto/index.html) describes every configuration
property; the expandable example below shows them together.
**Be sure to read up on [Clock drift issues](../technical/quirks.md#clock-drifts-and-temporal-validity) before tweaking properties!**

<div id="config-options-example"></div>

!!! example "Comprehensive example of Makoto config options"
    The below config illustrates configuring two different Android apps: a regular one for the masses and a second one
    with much tighter security constraints. This makes no sense when Warden Supreme is integrated into a back-end.
    If, however, a dedicated attestation service is deployed that is then used to issue certificates for apps used by different services, this can be legitimate. 
    A single iOS-app is configured for test purposes only. In this example, the iOS app has not yet launched and is purely simulated.
    To still be able to test the attestation code path for iOS, custom trusted roots are set and all iOS attestation statements
    sent to the back-end are created in software, purely for evaluation purposes.
    
    **Be sure to check the annotations!**
    
{% call annotated() %}
    ```kotlin
    --8<-- "Readme-Config.kt:makoto-config"
    ```
    
    1. The ordered list may contain more than one app. Each Android entry requires a package name and one or more
       SHA-256 signer fingerprints. For production apps distributed through Google Play, use the fingerprint of the
       Google cloud signing certificate.
    2. A second, experimental high-security app demonstrates configuring multiple applications.
    3. Different package name from the first app
    4. Enforce a minimum app version.
    5. These values replace the global minimum OS and security-patch requirements for this app. Android major versions
       use steps of 10,000, so Android 16 is `160000`; patch levels use a four-digit year and numeric month.
    6. Security patch levels this many months in the future are tolerated.
    7. Only remote key provisioning is considered trustworthy for this app
    8. This app replaces its global hardware roots with the configured RKP root. The software field inherits the global
       software roots. See [App-Specific Trust Anchors](config.md#app-specific-trust-anchors) for configuration-file semantics.
    9. The app's key is required to use Android StrongBox.
    10. We want to mark the hardened app. We can use a `Map<String,String>` to attach arbitrary properties to the attestation configuration.
        See [below](#attaching-custom-configuration-properties) for an example that reads those out.
    11. These are the global defaults. Here Android 13 with a minimum December 2023 patch level is required, while
        StrongBox remains optional. The second app overrides these values.
    12. Allow OEM-managed `VERIFIED` boot and one pinned `SELF_SIGNED` verified boot key for locked devices only.
        Omit `OEM` if you want to trust only explicitly pinned custom ROM keys. This has no effect once unlocked
        bootloaders are allowed.
    13. Rollback resistance is unsupported by many devices and is disabled by default. See the
        [Android documentation](https://source.android.com/docs/security/features/keystore/implementer-ref#rollback_resistance).
    14. Timely leaf-certificate validity is ignored by default, because some implementations produce incorrectly dated
        leaf certificates. Set the shown value to `false` to enforce it. Challenge validation still ensures freshness.
    15. The two sets replace the global hardware and software trust anchors, respectively. Hardware verification can be
        disabled; software-only attestation can be permitted as a fallback and is primarily useful for test devices and
        emulators.
    16. This limits the age of the statement, not the certificate. The default `null` disables this age check;
        challenge validation still ensures freshness.
    17. Required if you run Warden behind a proxy to fetch revocation information from Google servers.
    18. Factory-provisioned Android attestation chains are checked for timely certificate validity by default.
        It is safe to disable this when using the default Google hardware roots of trust as per the
        [official documentation](https://developer.android.com/privacy-and-security/security-key-attestation#expired_factory_keys).
    19. We want to attach a `Map<String, String>` with a single entry. Can be extended arbitrarily.
        See [below](#attaching-custom-configuration-properties) for an example that reads those out.
    20. The ordered iOS list may also contain more than one app. Each entry is identified by its team and bundle
        identifiers.
    21. This sets the app's minimum iOS version using both a SemVer value and an Apple build number. For build-number
        details, see [this explanation](https://tidbits.com/2020/07/08/how-to-decode-apple-version-and-build-numbers/)
        by David Shayer.
    22. The shown value selects Apple's sandbox environment; production is the default.
    23. The global Apple trust-anchor pairs are replaced for this app. Custom roots enable generating iOS attestation
        statements in software for evaluation.
    24. We want to mark the iOS app. We can use a `Map<String,String>` to attach arbitrary properties to the attestation configuration.
        See [below](#attaching-custom-configuration-properties) for an example that reads those out.
    25. The global minimum iOS version also contains both a SemVer value and build number. The default `null` performs no
        minimum-version check; an app-specific value takes precedence.
    26. This sets the maximum accepted statement age. The default is Apple's recommendation plus five minutes.
    27. These replace the global Apple attestation and receipt trust-anchor pairs; production roots are the default.
    28. We want to attach a `Map<String, String>` with a single entry. Can be extended arbitrarily.
    29. Account for clock drift throughout the integrated configuration. iOS checks use the clock plus this offset.
        Android checks use the clock plus this offset **and** the Android-specific offset in seconds; the offsets
        are added together.
{% endcall %}

    Be sure to check out [Externalising Configuration](config.md#config-serialized) for serialized (YAML + JSON) configuration examples!


!!! tip "Pinned `SELF_SIGNED` Android boot keys"
    If you need to trust a known-good custom Android build, configure `verifiedBootKeys`. The default `[OEM]` accepts
    vendor-managed `VERIFIED` boot, `[OEM, "<hex>"]` accepts either vendor-managed `VERIFIED` boot or an explicitly
    whitelisted `SELF_SIGNED` key, and `["<hex>"]` accepts only explicitly whitelisted `SELF_SIGNED` keys. Keep
    `allowBootloaderUnlock = false`, otherwise bootloader-lock, verified boot state, and verified boot key checks are
    skipped entirely.

For an iOS-only or Android-only deployment, omit `androidAttestationConfiguration` or
`iosAttestationConfiguration`, respectively. Verification for an unconfigured platform always returns an error.
The shorthand `AttestationVerifier` constructor that directly accepts `androidAttestationConfiguration` and `iosAttestationConfiguration` properties
instead of a pre-configured `Makoto` instance does not support such omissions.


#### Accepting Expired Non-RKP Certificate Chains
As of May 2026, the intermediate certificates and roots of some **old** non-RKP devices — that is, devices no longer receiving security updates — have expired.
Warden Supreme enforces timely validity for factory-provisioned chains by default. Set
`enforceFactoryProvisionedChainValidity = false` in `AndroidAttestationConfiguration` to relax this for generic roots.

!!! warning "Changed in Warden Supreme 1.2.0"
    The default Google factory-provisioned roots with subject `SERIALNUMBER=f92009e853b6b045`, as well as the
    bundled raw public-key roots, carry a per-root `enforceFactoryProvisionedChainValidity = false` override. They
    accept expired factory-provisioned chains despite the global default of `true`. Other generic roots use the global
    setting. Consequently, attestations that previously failed because a certificate was expired or not yet valid may
    now succeed, or may instead fail on the attestation statement's creation time.

An Android-specific trusted root can instead carry its own `enforceFactoryProvisionedChainValidity` value. For a
factory-provisioned chain, that per-root value takes precedence over the configuration-wide value. For a generic root,
the configuration-wide value applies. The provisioning method is derived from the received certificate chain at
verification time, not from Google's published root lists. RKP chains always enforce timely validity, regardless of
either setting.

See [Externalising Configuration](config.md#android-trusted-root-validity-overrides) for the serialized trusted-root
forms, or the [`full example of Makoto config options`](#config-options-example) for the global setting.

!!! note "Google Pixel 6 Series"
    As of July 2026, the Google Pixel 6 series still received security updates, but still ships with an expired certificate chain.


#### Trusting GrapheneOS
A practical example of pinning `SELF_SIGNED` verified boot keys is GrapheneOS. To obtain current GrapheneOS verified
boot key hashes, use GrapheneOS's
[`attestation.json`](https://grapheneos.org/attestation.json) and verify it against the detached signature at
[`attestation.json.sig`](https://grapheneos.org/attestation.json.sig).

```kotlin
--8<-- "Readme-Config-Graphene.kt:grapheneos-config"
```

1. Order is irrelevant, and Warden Supreme makes this explicit by forcing a `Set` of verified boot key hashes
2. Also keep `OEM` so stock/vendor Android trusted, while pinning all GrapheneOS verified boot keys.
3. Keep `allowBootloaderUnlock = false` (which is the default). Otherwise, bootloader-lock, verified boot state, and verified
boot key checks are skipped entirely.

The concrete digests pinned in the example above were retrieved on 2026-06-15. Do fetch and verify them yourself, if you
want to trust GrapheneOS

#### Attaching Custom Configuration Properties
Warden Supreme defines a canonical configuration format with custom loaders for Spring Boot and Hoplite (see [Externalising Configuration](config.md)).
This removes the need for any custom configuration parsing. Still, you may want to attach
arbitrary configuration properties to an application's attestation configuration, or globally to the configuration
subtree dedicated to attestation configuration.

To keep canonical parsing while still allowing such extensions, you can attach
mappings of string keys to string values under `customProperties` at the following layers:

* `AndroidAttestationConfiguration`
* `AndroidAttestationConfiguration.AppData`
* `IosAttestationConfiguration`
* `IosAttestationConfiguration.AppData`

A map of string keys to string values has well-defined parsing behaviour and can be extended at will. If you need to attach complex structures, serialise them to a string and
deserialise them before use.

!!! tip "Reading Custom Properties"
    Read them like any other Kotlin map. Select the matching application before reading app-specific values:

    ```kotlin
    --8<-- "Readme-Config.kt:read-custom-properties"
    ```

    A missing configuration, application, or key produces `null` in this example.

??? note "A Note on Android Attestation"
    This library allows combining different flavours of Android attestation, ranging from full hardware attestation
    to (rather useless in practice) software-only attestation, which can be useful for testing using an Android emulator.
    Hardware attestation is enabled by default, while software-only attestation needs to be explicitly enabled.
    Doing so checks an attestation against the hardware policy first, and against the software policy after that.
    Verification succeeds when any enabled checker accepts the attestation. Therefore, enabling software attestation
    makes software-only attestation an accepted fallback even when hardware attestation remains enabled; it does not
    require hardware backing as well. Enable it only in environments where software-only devices, such as emulators in
    test stages, are acceptable.
    Hardware attestation can be disabled with `disableHardwareAttestation = true`, which is primarily useful for testing.

#### Flexible Android Revocation Configuration
Warden Supreme checks against the official Google revocation list by default, and accepts any number of other revocation
list loaders. To disable revocation checks, set the `revocation` property to `DISABLED` in the Android configuration:

```yaml
--8<-- "ConfigFragments.kt:config-revocation-disabled"
```

Omitting `revocation` does **not** disable checks; it retains the default Google revocation-list loader.
Warden Supreme ships with three loaders by default:

1. `HttpLoader`
2. `FileLoader`
3. `InMemoryLoader`

The first two cache: they re-serve a previously loaded list until it expires.
The format conforms to the [revocation list schema specified by Google]({{ links.android_key_attestation }})
with the addition of `date`, `expires`, and `lastModified` fields.
This allows for encoding freshness information directly into the revocation list, which is relevant when serving from the
file system, instead of an HTTP server, where HTTP headers are used to encode this info.  
The in-memory loader, on the other hand, will only ever serve a single, static pre-configured revocation list.

### Attestation Verifier Setup

!!! info "Important Nonce Info"
    Under the hood, the attestation verifier needs a source to generate attestation challenges, track them, invalidate them, and match them against incoming attestation requests.
    Warden Supreme provides a secure nonce generation service and uses a bounded in-memory challenge cache by default.
    The default cache allows up to `100_000` unexpired in-flight challenges per verifier instance. Once full, it prunes expired entries and then throws `InMemoryChallengeCache.ChallengeCacheFullException` instead of evicting active challenges.
    Challenge nonces are sensitive replay-protection material. Treat them as bearer values for their short lifetime: do not log them, do not expose them across sessions or callers, serve them only over protected transport, and bind/rate-limit callers in your HTTP layer when your service needs that context.
    Map that exception at your HTTP layer to `429 Too Many Requests` and, if useful, a `Retry-After` header.
    The cache deliberately does not implement backoff; caller-aware rate limiting needs IP, account, tenant, or device context and should live outside Warden Supreme.
    For horizontally scaled or high-volume deployments, provide a distributed TTL-backed `AttestationChallengeValidator`
    instead (Redis, for example). Its `validate(AttestationProof)` method handles both signed and hash-based proofs.


Create an `AttestationVerifier` from a `SupremeConfiguration`:


```kotlin
--8<-- "Readme-Verifier-min.kt:minimal-verifier"
```

1. This minimal setup covers most deployments. Defaults include instructions (`KeyConstraints`) for the client to create
   a hardware-backed P-256 key.

??? example "Comprehensive list of Verifier options"
    `SupremeConfiguration` bundles the iOS and Android attestation policies with object identifiers, key constraints,
    authentication mode, and requested attributes. You can also load it from YAML or JSON
    (see [Externalising Configuration](config.md)).

{% call annotated() %}
    ```kotlin
    --8<-- "Readme-Verifier-config.kt:verifier-config-supreme"
    ```

    1. Android and iOS attestation policies. Here they are lifted from the `Makoto` instance configured above, but you can
       equally construct the `AndroidAttestationConfiguration` and `IosAttestationConfiguration` directly or load them from
       externalised configuration.
    2. The system clock is the default verification time source. For deterministic tests and replay, use the new
       serialisable `SupremeConfiguration.Clock.Fixed(Instant)`; both system and fixed clocks round-trip through the
       canonical YAML and JSON configuration formats.
    3. We want Warden Supreme to convey the attestation statement payload inside the TBS CSR using a custom OID.
    4. We don't care about device names in this example and don't require it from the client.
    5. We explicitly specify the key we want to have created on the client.
       The values shown here correspond to the defaults, as this is supported by Android and iOS.
    6. We require user authentication to use the private key:
        * Protected by biometric auth
        * Usable for 30 seconds without reauthentication
        * Enrolling new biometric factors will invalidate the key
    7. Request two application-provided values under one dedicated attribute OID. `accountId` is required; `riskScore`
       may be omitted as `null`. Order and type are part of the schema.
    8. Authenticate the TBS CSR data by hashing it with SHA-256 and feeding the digest into platform attestation. Set
       `DataAuthentication.Signature` (the default) when proof of possession is required.
    9. A custom nonce generator passed to the verifier. The nonce generator and challenge validator are not part of the
       `SupremeConfiguration`, since they are runtime services rather than policy.
    10. We want extra long nonces (default: 64 bytes; max: 128 bytes).
    11. Checking and invalidating challenges is handled by a Redis-backed `AttestationChallengeValidator` (not shown here;
        roll your own). This is the recommended approach when multiple verifier instances issue challenges. Omit this
        trailing lambda to use the default bounded in-memory challenge validator.
{% endcall %}

To supply your own nonce generator or challenge validator, pass them alongside the configuration:

```kotlin
--8<-- "Readme-Verifier-config-supreme.kt:verifier-from-supreme-config"
```

1. Default, secure nonce generator.
2. Default bounded in-memory challenge validator.

#### Shutting Down

`AttestationVerifier`, `JavaAttestationVerifier`, `Makoto` and `Roboto` keep HTTP clients open to load revocation lists. Create
one instance per service and call `close()` when the service stops. A verifier must not be used after that.

#### Requesting Post-Quantum (ML-DSA) Keys

Warden Supreme can request, attest and verify **ML-DSA** keys in addition to ECDSA and RSA keys (FIPS 204, pure ML-DSA as
profiled for X.509 by RFC 9881). Configure them as the default key constraints:

```kotlin
--8<-- "MigrationPostQuantum.kt:migration-mldsa"
```

1. For ML-DSA-87, pass `KeyConstraints(KeyConstraints.AlgorithmParameters.MLDSA(MlDsaParameterSet.ML_DSA_87))` instead.
2. ML-DSA requires version 4 challenges.

!!! warning "Not every device can do this"
    ML-DSA needs Android 17 with KeyMint 5, or iOS 26 with a Secure Enclave. On older devices, key creation fails, and the
    client does not fall back to another algorithm.

The client creates an attested ML-DSA key and proves possession with an ML-DSA-signed CSR (or sends a hashed TBS CSR).
The client and the verifier install the required *Signum* providers automatically. If you use *Signum* directly before creating
either, call `Warden.init()` first (see [Signum Initialisation](#signum-initialisation)).

| Parameter set | Android Keystore              | iOS (CryptoKit)                           | Verifier (JVM)  |
|---------------|-------------------------------|-------------------------------------------|-----------------|
| ML-DSA-65     | API 37+ with KeyMint ≥ 5 (TEE) | iOS 26+, Secure Enclave (App Attest bound) | ✓               |
| ML-DSA-87     | API 37+ with KeyMint ≥ 5 (TEE) | iOS 26+, Secure Enclave (App Attest bound) | ✓               |

* Android attests ML-DSA keys like any other Keystore key: the leaf certificate carries the ML-DSA key, the attestation
  certificates above it stay EC. StrongBox-backing is unsupported for ML-DSA, meaning that ML-DSA keys will reside in the TEE,
  but not in the dedicated HSM, even on devices that have one.
* On iOS, keys live in the Secure Enclave and are bound to App Attest exactly like EC keys. Without a Secure Enclave
  (simulator) and with `backing = DISCOURAGED`, unprotected software keys are used; protected keys require the Secure Enclave.
* Key constraints are advisory: the verifier checks the attestation and proof of possession, not that the client used the
  requested algorithm. Use an additional verification policy if you need to enforce ML-DSA.
* Requesting ML-DSA keys requires `challengeVersion = ChallengeVersion.V4` (see
  [Challenge Versions and Client Compatibility](#challenge-versions-and-client-compatibility)). Clients older than 2.0.x
  reject version 4 challenges when fetching them. A configuration with ML-DSA default key constraints and a lower
  `challengeVersion` is rejected at construction.

#### Challenge Versions and Client Compatibility

Every challenge carries a version. Clients reject challenges whose version is newer than the newest version they support,
and accept all older ones. A challenge version therefore sets the **minimum** Warden Supreme client release; choosing an
older version never locks out newer clients, it only gives up the features added after it.

| `challengeVersion`      | Factory method                               | Accepted by clients | Adds                                                                  |
|-------------------------|----------------------------------------------|---------------------|-----------------------------------------------------------------------|
| `2` (`V2`)              | `AttestationChallenge.SignatureOnlyV2`       | 1.0.x and newer     | signature-authenticated CSRs                                          |
| `3` (`V3`), default     | `AttestationChallenge.HashCapableV3`         | 1.1.x and newer     | hash authentication and requested attributes                          |
| `4` (`V4`)              | `AttestationChallenge.MlDsaAndInfoCapableV4` | 2.0.x and newer     | ML-DSA key constraints; client tolerates `AttestationResponse.info`   |

`SupremeConfiguration.challengeVersion` (`ChallengeVersion.V2` in Kotlin; the plain number, e.g. `challengeVersion: 2`, in YAML/JSON, matching
`AttestationChallenge.version` on the wire) selects the version `issueChallenge` produces. Pick the newest version that the oldest client you must support accepts:

* The default, `V3`, keeps every client from 1.1.x on working.
* Set `V2` if 1.0.x clients must still be served. Hash authentication and requested attributes are then unavailable.
  Back-ends older than 2.0.x issued version 2 on their own whenever neither was used; now you have to ask for it.
* Set `V4` to request ML-DSA keys or to return `AttestationResponse.info`. Only clients from 2.0.x on tolerate `info`, since
  older clients decode responses strictly; Warden Supreme does not enforce this, so do not set `info` while serving
  older clients.

Configurations that contradict their version are rejected at construction, and per-call `issueChallenge` overrides that
the version cannot express throw. When creating challenges by hand, call the factory method directly; the
`AttestationChallenge` constructor is deprecated without an automatic replacement, because the version it picked depended
on the requested features.

Clients ignore unknown JSON keys in challenges and responses, so fields added in the future do not break them.

#### Additional Verification Policy

`Makoto` verifies the generic platform and app attestation policy: challenge freshness, attestation statement validity,
trust anchors, app identifiers, signer digests, boot state, OS and app version constraints, and similar platform-specific
properties. Some back-ends also need service-specific checks on top of that policy, for example tenant binding, account
state, risk engine decisions, device inventory rules, or client-provided attested attributes. `additionalPayload` is
server-controlled context sent to the client; it is not client evidence to validate on receipt.

Use `additionalVerifications` for such checks:

{% call annotated() %}
```kotlin
--8<-- "Readme-Backend-additional-verifications.kt:additional-verifications"
```

1. This is the `AttestationProof` received from the client: a signed CSR or hash-authenticated TBS CSR.
2. `additionalVerifications` runs after challenge validation, attestation verification, public-key matching, requested
   attribute validation, and the challenge-selected authentication check (including CSR signature verification in
   signature mode). The validated `AttestationChallenge` is the receiver; the proof transport and verified attestation
   result are parameters.
3. `receivedProof.attestedAttributes` parses the client-provided values using the schema from the validated challenge and
   exposes them by configured name. Optional absent values map to `null`.
4. Return an `AttestationResponse.Failure` to stop the flow with your own failure kind and explanation.
5. Return `null` to continue to certificate issuance.
6. Certificate issuance only runs if generic attestation and all additional checks succeed.
{% endcall %}

Do not throw from this lambda; if an exception escapes, Warden Supreme maps it to an `INTERNAL` failure and does not call
the certificate issuer.



!!! tip
    Warden Supreme does not check whether a device has biometrics enrolled. If you choose to bind a to-be-attested key
    to biometric auth, you need to check device capa&shy;bili&shy;ties beforehand.  
    **&rarr;&nbsp;[AuthCheckKit](https://github.com/a-sit-plus/AuthCheckKit)
    provides a unified multiplatform API for that.**

### Handling Requests
This example assumes Ktor. Since this is an example environment, TLS is omitted for brevity.

!!! danger "Bound Attestation Proof Reads!"
    Always decode received attestation proofs using `attestationVerifier.decodeAttestationProof(…)` as it checks the total
    size of the payload and refuses to decode anything larger than the configured `maxAttestationPayloadBytes`, which
    defaults to 1MB. It also refuses ASN.1 collections of more than `Asn1InputLimits.MAX_CHILDREN` elements, before
    decoding builds sets of them.

{% call annotated() %}
```kotlin
--8<-- "Readme-Backend.kt:backend-server"
```

1. Endpoint to serve challenges to clients
2. `respondAttestation` sends the challenge (and, below, the response) in its JSON wire form. No `ContentNegotiation`
   is needed, and an installed one is bypassed. See [Sending Challenges and Responses](#sending-challenges-and-responses).
3. It does nothing but issue challenges. In production, catch `InMemoryChallengeCache.ChallengeCacheFullException` here and return `429 Too Many Requests`; apply caller-aware rate limiting outside the verifier.
4. The full URL to post the attestation proof to
5. Endpoint expecting DER-encoded attestation proofs.
6. `verifier.decodeAttestationProof(…)` distinguishes the complete-CSR and TBS-CSR ASN.1 structures.
   The verifier obtains the expected mode and algorithm from the matched challenge and rejects a shape
   mismatch.
7. Here, inside the `verifyAttestation` lambda, we already have a verified attestation according to the configured `makoto` instance.
8. Signing a `TbsCertificate` automatically creates an X.509 certificate
9. The contents of the leaf certificate are service-specific; the code below is an example.
10. The certificate issuer receives `AttestationProof`. Its TBS CSR public key has already been matched to the
    attested key, regardless of authentication mode.
11. Build the full certificate chain
12. Finally, respond with the result, always with status `200 OK`:
    * On success, the certificate chain produced above will be returned.
    * On failure, an explanation about what failed will be returned.
{% endcall %}

#### Sending Challenges and Responses

Challenges and attestation responses travel as JSON in a fixed wire format. Never hand an `AttestationChallenge` or
`AttestationResponse` to a general-purpose JSON mapper: Jackson and Gson ignore their kotlinx.serialization serializers,
and an application-wide kotlinx.serialization `Json` with a naming strategy, a different class discriminator, or similar
settings changes the wire format. Either way, clients can no longer decode what they receive.

Instead, use the format-independent API:

| Framework | Challenge | Response | Module |
|-----------|-----------|----------|--------|
| Ktor | `call.respondAttestation(challenge)` | `call.respondAttestation(response)` | `supreme-verifier` (Ktor is a compile-only dependency) |
| Spring Web | `return respondAttestation(challenge);` | `return respondAttestation(response);` | `config-spring` (Java: `WardenSpring.respondAttestation`; Spring Web is a compile-only dependency) |
| Anything else | `challenge.toJsonString()` | `response.toJsonString()` | `supreme-common` |

The Ktor and Spring helpers send `application/json` with status `200 OK`, also for an `AttestationResponse.Failure`:
clients decode the failure from the body and treat any other status as a transport error. When using `toJsonString()`
directly, do the same. `AttestationChallenge.fromJsonString(…)` and `AttestationResponse.fromJsonString(…)` decode the
wire format (ignoring unknown keys), should you ever need to.

With `JavaAttestationVerifier`, a Spring controller can stay fully asynchronous:

```java
--8<-- "at/asitplus/attestation/springweb/WardenWebTestController.java:java-spring-respond"
```

!!! warning "Android `ATTEST_KEY` Is Intentionally Unsupported"
    Warden Supreme supports Android key binding only when the **leaf certificate is itself the attestation
    certificate**.

    Using Android's `ATTEST_KEY` purpose to create subordinate keys or certificates below an attested key is
    intentionally unsupported. Supporting that safely would make certificate-chain validation more complex, and
    Warden will only consider it after thorough investigation to ensure length-extension attacks remain prohibited.

    If you need that use case, the supported approach is:

    1. create and attest the would-be issuing key through Warden's regular flow
    2. issue a certificate for that key on your CA infrastructure
    3. manually set the appropriate CA-related extensions and key-usage flags so it becomes a legitimate intermediate CA certificate allowed to sign subordinate certificates

    Attested intermediate CAs therefore require manual issuance work.


!!! tip "Java Back-Ends"
    Use `JavaAttestationVerifier` for `CompletableFuture`-based verification and ordinary Java callbacks. The dedicated
    [Java interoperability guide](java.md) contains a complete, compiled example.


### Client Integration

!!! warning inline end "Key Management"
    Trying to create a key for an existing alias will cause an error! Key management is your responsibility!

#### Swift Client

Warden Supreme comes with a Swift client to integrate into native iOS apps.
Swift Package installation, App Attest provisioning, native Security-framework APIs, local development information, and a
demonstrator app are covered in the dedicated [iOS client integration guide](ios.md).

#### Kotlin Multiplatform Client

The Warden Supreme client is built around Ktor and its Kotlin Multiplatform support.
Doing so allows for obtaining a certificate chain for an attested key in three short lines of code, if the challenge already specifies key
constraints:

!!! warning "Trust the Challenge Endpoint"
    The client deserializes the challenge before it can validate its contents, so the verifier/challenge endpoint is a
    trust boundary. Fetch challenges only over HTTPS from a verifier you trust, and configure certificate pinning on the
    supplied Ktor client where appropriate. The initial challenge fetch is unauthenticated; a malicious or compromised
    endpoint must be treated as a compromise of the attestation flow.

{% call annotated() %}
```kotlin
--8<-- "Readme-client-min.kt:minimal-client-flow"
```

1. Create an `AttestationClient` from a [Ktor](https://ktor.io/) client.
2. Perform the fully integrated attestation flow **iff key constraints are defined in the challenge** consisting of the following steps:
    1. Fetches the challenge from `ENDPOINT_CHALLENGE` 
    2. Automatically creates a key for `ALIAS` and an accompanying attestation statement payload. **Beware:** if a key for this alias exists, this will fail!
    3. Builds the challenge-selected proof: either a signed CSR with proof of possession or a hash-authenticated unsigned
       TBS CSR.
    4. Calls the attribute provider once if the verifier requested client-provided values. The returned values must match
       the requested order and types; required values cannot be `null`.
    5. Sends it to the endpoint encoded in the received challenge.
3. Supply the required `accountId` requested by the verifier. Its value must match the declared `PrimitiveType.STRING`;
   returning `null` for a required attribute is rejected before the proof is sent.
4. The verifier declared `riskScore` optional, so the provider may return `null`. The list must still contain an entry for it,
   preserving the exact order of the challenge's requested-attribute schema.
5. If everything worked out, store the received certificate chain using whatever storage approach you choose
6. The kind of error tells you what went wrong. An `AttestationResponse.Failure` **may** also contain a string explaining further details.
{% endcall %}

This really is it! If you've made it this far, you have successfully issued certificates to mobile clients that fulfil your policy.
The `AttestationClient` doesn't even come with any configuration options.

!!! note "Key backing: hardware-preferred, software-fallback"
    On Android, the default client (`createAttestationProof` / `performAttestationFlow`) requests a **hardware-backed** key —
    StrongBox where available, otherwise the TEE — but **transparently falls back to a software-backed key** when the platform
    cannot provide hardware backing, most notably on **emulators**. This is deliberate: the same client code runs in
    emulator-based tests without special-casing.

    This is **not** a security weakness. The client only *produces* a proof; the **verifier** decides whether to accept it. A
    software-backed key yields a software-level attestation, which the verifier **rejects by policy** unless you explicitly opt in
    via `enableSoftwareAttestation` (see [Attestation Policy Configuration](#attestation-policy-configuration)). Keep software
    attestation disabled in production, and hardware/StrongBox requirements are enforced server-side regardless of what the client
    managed to create.

??? "Lower-level APIs"
    If you need more control, you can also manually perform individual steps, as shown below
    
    ```kotlin
    --8<-- "Readme-client-step-by-step.kt:step-by-step-client-flow"
    ```
    
    1. Create an `AttestationClient` from a [Ktor](https://ktor.io/) client.
    2. Fetch the challenge
    3. Create the signed or hash-authenticated proof selected by the challenge and provide any requested attributes
    4. Send it to the verifier endpoint contained in the challenge
    5. Store the received certificate chain on success
    6. Handle errors based on what went wrong
    
    In addition, even more low-level access is possible by directly using Signum Supreme. The following example is
    intentionally **signature-mode only**; it rejects hash challenges and requested attributes rather than accidentally
    creating a proof with different semantics:

    ```kotlin
    --8<-- "Readme-client-manual-lowlevel.kt:manual-client-flow"
    ```
    
    1. Create an `AttestationClient` from a [Ktor](https://ktor.io/) client.
    2. Fetch the challenge
    3. Assert that this manual implementation supports the received challenge, then create and configure a signer using
       Signum Supreme based on your demands
       This also allows client hints from the received challenge to be overridden
    4. Don't forget to pass the nonce to enable attestation!
    5. Create and sign the CSR as desired
    6. Wrap it as `AttestationProof.Signed` and send it to the verifier endpoint contained in the challenge
    7. Store the received certificate chain on success
    8. Handle errors based on what went wrong

    For new integrations, prefer `createAttestationProof`: it implements both authentication modes, canonical hash-input
    construction, key matching expectations, and requested-attribute encoding.

## Beyond the Basics

The step-by-step guide covers the intended integration and fixes most moving parts in place. Deployments that require
more control can hook into every outcome of attestation verification. These hooks support operational logging and custom
explanations returned to clients.


!!! tip inline end "Error Handling and Debugging"
    Head over to the dedicated [debugging page](debugging.md) to learn how to debug attestation issues. For how to handle and interpret
    Warden Supreme's attestation errors, see the [error handling page](errorhandling.md).
    

The Supreme attestation verifier only returns an enum indicating the reason for an error, with the option to attach a custom explanatory string.
This avoids exposing back-end internals to clients.

The back-end still needs enough information to analyse failures. The Supreme attestation verifier therefore provides
four side-effect-free callbacks for challenge validation, attestation errors, and successful verification:

{% call annotated() %}
```kotlin
--8<-- "Readme-Backend-callbacks.kt:verifier-callbacks"
```

1. This is the `AttestationProof` from the client, as in the minimal example.
2. `onChallengeValidated` is called after the proof's challenge binding was validated. It has the validated challenge as
   receiver and the signed CSR or unsigned TBS CSR wrapper as parameter. Do not log challenge nonces.
3. `onPreAttestationError` is called for challenge/extraction/operational failures and for new client-data validation
   failures. `ClientDataValidation.reason` distinguishes authentication mismatch, ambiguous or malformed CSR structure,
   hash binding, attested-key mismatch, and requested-attribute failures.
4. At the end of `onPreAttestationError`, it is possible to return a custom error explanation to the client (can be null).
5. `onAttestationError` is called if the platform attestation statement fails to verify. This includes an invalid
   bootloader lock state, wrong package identifier, nonce/hash mismatch, etc. An invalid CSR signature in signature mode
   is also reported here.
   See [the dedicated error handling guide](errorhandling.md) for more details!
6. This logs a debug statement that can be used to replicate and debug the attestation process. **Beware of privacy implications!** See the [Debugging](debugging.md) page.
7. Again, a custom error message can be sent to the client
8. `onAttestationSuccess` is called right before an `AttestationResponse.Success` is returned. It has a verified attestation statement as its receiver and the associated public key as parameter.
   This can be useful for statistical analyses, for example.
9. This is the certificate signing lambda, also having a fully verified attestation result as receiver.
   In contrast to `onAttestationSuccess`, it is not side-effect-free, but is expected to return a certificate chain, whose
   leaf certifies the attested key. It receives the fully verified `AttestationProof`; extract its TBS CSR from the
   signed or hashed subtype as needed.
{% endcall %}


The step-by-step guide [above](#warden-supreme-step-by-step-guide) covers most use cases. Warden Supreme also permits
more direct control where required:

* Instead of always using the defaults, it is possible to specify challenge properties manually for each challenge issued
* Key constraints need not be specified. In that case, it is up to the client to create a suitable key and construct the
  authentication mode requested by the challenge manually.
  See the [API docs](../dokka/supreme-client/at.asitplus.attestation.supreme/index.html#110236803%2FFunctions%2F-1347999820)
  for the manual client flow.
* By default, a generic device name is encoded into the TBS CSR on a best-effort basis; this can be toggled.

For more details, refer to the API docs on the [verifier](../dokka/supreme-verifier/at.asitplus.attestation.supreme/-attestation-verifier/index.html) and on the [client](../dokka/supreme-client/at.asitplus.attestation.supreme/-attestation-client/index.html)!
