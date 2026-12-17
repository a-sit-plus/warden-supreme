{% from 'annotations.jinja' import annotated %}

# Migration from Warden Supreme 1.x

## Overview

*Warden Supreme* 2.0 builds on [Signum 4]({{ links.signum_home }}), verifies Android attestations in multiplatform code,
and attests post-quantum keys. Most of your migration comes down to one thing: *Warden Supreme*'s API exposes *Signum*
types, and *Signum* 4 renamed many of them. Replace the imports, delete a few `getOrThrow()` calls, and what remains fits
on this page.

The client and the configuration format need the least work. If you use the integrated flow with the defaults, start with
[Changes the Compiler Will Not Tell You](#changes-the-compiler-will-not-tell-you), then fix what no longer compiles. If your back-end is written in Java, also read [Java](#java).

!!! tip "1.x Maintenance Mode"
    Until Warden Supreme 2.0.0 proper is released, 1.x versions are in maintenance mode.
    We evaluate each fix individually before we backport it and 1.x will still receive critical security fixes. Once the final 2.0.0 version is out, 1.x no
    longer receives any updates. [Why We Release an Alpha](announce.md#why-we-release-an-alpha) explains the plan.
    This transition phase is expected to take several weeks.

| Module | What to expect |
| --- | --- |
| `at.asitplus.warden:supreme-client` | The integrated flow needs no code changes, unless you name one of the renamed types. |
| `at.asitplus.warden:supreme-verifier` | Renamed types. Challenges are versioned explicitly, and responses no longer depend on your JSON setup. |
| `at.asitplus.warden:makoto` | Results hold *Signum* types. Their JCA counterparts carry the prefix `jca`. Now a Kotlin Multiplatform module that targets the JVM. Maven and non-multiplatform Gradle builds depend on `at.asitplus.warden:makoto-jvm`. |
| `at.asitplus.warden:roboto` | Now a Kotlin Multiplatform module. Maven and non-multiplatform Gradle builds depend on `at.asitplus.warden:roboto-jvm`. |
| `at.asitplus.warden:config-hoplite`, `at.asitplus.warden:config-spring` | The coordinates and the way you load configurations are unchanged. |

The [changelog](CHANGELOG.md) lists every change. This guide explains the ones you will run into. Still on WARDEN or
WARDEN-roboto? Start with [Migration from WARDEN](integration/migration.md). The old code in this guide is that of 1.2. If your
Java back-end is still on 1.0, also read [Coming From 1.0](#coming-from-10).

### Reading This Guide

This guide is written for you and for the coding assistant you may hand the migration to. So it spells out the fate of
every old name, and it never relies on an IDE.

Where code changes, a pair of tabs shows the same task twice: **Warden Supreme 1.2** first, then **Warden Supreme 2.0**.
Numbered markers refer to the list below the code block. Names such as `challenge` or `certificateChain` stand for your
own values.

In the tables, **Breaks** means that the old code no longer compiles. **Deprecated** means that it still compiles, with
a warning that names the replacement. **Compiles** means that it compiles unchanged, but does something else.

We suggest this order: dependencies, renamed types, back-end, client, and finally the silent changes.

??? info "For LLMs and agents: reading this page from its Markdown source"
    The code on this page is cut from tests: the old code compiles against the released Warden Supreme 1.2.0 in
    `docs/migration-legacy`, the new code against the current sources. Building this manual compiles all of it and runs
    everything except the client example, which needs a real device. It appears only once, because it compiles against
    both releases. In the Markdown source, a code block holds only
    a line that starts with `--8<--`, followed by a quoted `file:region`.

    * The file lives in one of the directories listed under `pymdownx.snippets` → `base_path` in `docs/mkdocs.yml`,
      relative to `docs/`.
    * The region is the code between `// --8<-- [start:region]` and `// --8<-- [end:region]`.
    * A marker `/* (n)! */` belongs to the n-th item of the numbered list after the code block.
    * A line `=== "label"` starts a tab; the block indented below it belongs to that tab.
    * [Changes the Compiler Will Not Tell You](#changes-the-compiler-will-not-tell-you) lists what a successful build
      does not prove. Check each item against the code and the deployed configuration.

## Changes the Compiler Will Not Tell You

!!! danger "Check these even if everything compiles"
    Two of them can lock out clients or change which attestations you accept.

* **Back-ends now issue version 3 challenges by default, and 1.0.x clients reject those.** 1.2 issued version 2 as long as
  you used neither hash authentication nor requested attributes. If 1.0.x clients are still in the field, set
  `challengeVersion` to `V2`. See [Challenge Versions](#challenge-versions).
* **The Supreme parser is the default.** `supremeParser` was `false` in 1.2 and is `true` now, also for configuration files
  that do not mention it. Set it to `false` to keep Google's parser, which is only available on the JVM. Before you roll
  out, [replay recorded attestations](integration/debugging.md) against both.
* **Android security levels have to be consistent.** The level claimed by the certificate chain must match the levels in
  the attestation. A StrongBox chain that attests a TEE-backed key is rejected unless you set
  `allowTeeSecurityLevelForStrongbox`.
* **`verifyKeyAttestation(proof, challenge)` returns a *Signum* key.** With an inferred type, the call compiles as before,
  and only the code using the key notices.
* **Trusted roots for individual apps are split by security level.** A non-empty `trustedRootOverrides` list in a
  configuration file still loads, but only while exactly one of hardware and software attestation is enabled.
* **CA names may be spelled differently.** Exported configurations write CA names in *Signum*'s RFC 4514 form. They match
  the same certificates, but a textual comparison of two exports will differ.

## Renamed Types

These *Signum* types appear in *Warden Supreme*'s API. [Signum's own migration guide]({{ links.signum_migration }})
covers the rest of *Signum*.

| *Warden Supreme* 1.2 (*Signum* 3) | *Warden Supreme* 2.0 (*Signum* 4) | Where you meet it |
| --- | --- | --- |
| `at.asitplus.signum.indispensable.CryptoPublicKey` | `at.asitplus.signum.indispensable.PublicKey` | `onAttestationSuccess`, TBS CSRs, `KeyAttestation` |
| `at.asitplus.signum.indispensable.pki.X509Certificate` | `at.asitplus.signum.indispensable.pki.Certificate` | The certificate issuer passed to `verifyAttestation`, `AttestationResponse.Success` |
| `at.asitplus.signum.indispensable.pki.Pkcs10CertificationRequest` | `at.asitplus.signum.indispensable.pki.CertificationRequest` | `AttestationProof.Signed` |
| `at.asitplus.signum.indispensable.pki.Pkcs10CertificationRequestAttribute` | `at.asitplus.signum.indispensable.pki.CsrAttribute` | `performAttestationFlow`, `createAttestationProof` |
| `at.asitplus.signum.indispensable.pki.X509CertificateExtension` | `at.asitplus.signum.indispensable.pki.CertificateExtension` | `performAttestationFlow`, `createAttestationProof` |
| `at.asitplus.signum.indispensable.Digest` | `at.asitplus.signum.indispensable.digest.Digest` | `DataAuthentication.Hash`, `KeyConstraints` |
| `at.asitplus.signum.indispensable.RSAPadding` | `at.asitplus.signum.indispensable.sign.RsaAlgorithm.Padding` | `KeyConstraints.AlgorithmParameters.RSA` |
| `at.asitplus.signum.indispensable.asn1.ObjectIdentifier` | `at.asitplus.awesn1.ObjectIdentifier` | `attestationProofOID`, `genericDeviceNameOID` |

All of them break: *Warden Supreme* declares no aliases for *Signum*'s old names.

## Back-End

### Serving Challenges and Responses

In 1.2, the wire format depended on how you had configured `ContentNegotiation`. Challenges and responses now bring
their own JSON representation, so you can delete the plugin unless other endpoints need it.

=== "Warden Supreme 1.2"

{% call annotated() %}
    ```kotlin
    --8<-- "LegacyBackend.kt:legacy-backend"
    ```

    1. The `Json` instance installed above serializes the challenge. A naming strategy or another class discriminator
       breaks the wire format.
    2. The response goes through the same plugin.
{% endcall %}

=== "Warden Supreme 2.0"

{% call annotated() %}
    ```kotlin
    --8<-- "MigrationBackend.kt:migration-backend"
    ```

    1. `respondAttestation` always sends the wire format and bypasses an installed `ContentNegotiation`.
    2. The response goes out with status `200 OK`, also for a failed attestation: clients read the failure from the body.
{% endcall %}

Spring Web has the same helper in *config-spring*. For any other framework, send the result of `toJsonString()`.
[Sending Challenges and Responses](integration/supreme.md#sending-challenges-and-responses) has the details.

### Issuing Certificates

Your back-end signs the certificate for the attested key with *Signum*, so this code changes with *Signum* 4, not
with *Warden Supreme*. Apart from the new type names in [Renamed Types](#renamed-types), it needs fewer conversions: the
serial number is a `BigInteger`, the signature algorithm and the validity dates go in as they are, and signing returns
the certificate instead of a `KmmResult`. What the certificate issuer receives from the verifier is covered in
[Signed CSRs](#signed-csrs).

=== "Warden Supreme 1.2"

    ```kotlin
    --8<-- "LegacyBackend.kt:legacy-issue-certificate"
    ```

    1. The serial number was a byte array.
    2. The signer's algorithm had to be converted to an X.509 algorithm, and the conversion returned a `KmmResult`.
    3. A name was a list of relative distinguished names.
    4. Signing returned a `KmmResult`.

=== "Warden Supreme 2.0"

    ```kotlin
    --8<-- "MigrationBackend.kt:migration-issue-certificate"
    ```

    1. The serial number is a `BigInteger`. Reading the bytes as unsigned keeps it positive.
    2. *Signum* has one set of algorithms, so no conversion is needed. Validity dates are plain `Instant`s.
    3. `Name` wraps the relative distinguished names.
    4. Signing returns the certificate and throws if it fails.

!!! warning "Creating a signer before the verifier?"
    *Signum* 4 needs its providers installed before it can create or load keys. *Warden Supreme* installs them, but not
    before you create a configuration or a verifier. Call `Signum.installSupreme()` first if your signer comes earlier.

### Shutting Down

The HTTP clients that load Android revocation lists were never closed in 1.2. `AttestationVerifier`,
`JavaAttestationVerifier`, `Makoto` and `Roboto` are `AutoCloseable` now, and `close()` closes these clients. Create one
instance per service, and close it when the service stops:

```kotlin
--8<-- "MigrationBackend.kt:migration-shutdown"
```

If you create an `AndroidRevocationList.HttpLoader` yourself, its `shutdown()` is deprecated. Call `close()` instead.

### Challenge Versions

A client rejects challenges newer than it understands, so the challenge version decides which client releases you can
serve. Warden Supreme 1.2 derived it from the features you requested. Now you choose it:

```kotlin
--8<-- "MigrationBackend.kt:migration-challenge-version"
```

1. Also available as `challengeVersion: 4` in configuration files. Every client older than 2.0 rejects these challenges.

| Challenge Version | Accepted by clients (Warden Supreme Version) | Choose it when |
| --- | --- | --- |
| `V2` | 1.0.x and newer | 1.0.x clients are still in the field |
| `V3` (default) | 1.1.x and newer | you need hash authentication or requested attributes, but no 1.0.x clients |
| `V4` | 2.0.x and newer | you request ML-DSA keys or return `AttestationResponse.info` |

If you create challenges yourself, replace the constructor with the factory for the version you need:

=== "Warden Supreme 1.2"

    ```kotlin
    --8<-- "LegacyVerification.kt:legacy-challenge"
    ```

    1. The constructor picked the version.
    2. Hash authentication turned this into a version 3 challenge. Without it, the version would have been 2.

=== "Warden Supreme 2.0"

    ```kotlin
    --8<-- "MigrationVerification.kt:migration-challenge"
    ```

    1. The factory's name says which version it creates. `SignatureOnlyV2` and `HashCapableV3` are deprecated as a
       reminder that you only need them while older clients are around. The constructor no longer compiles.
    2. The parameters are the same as before.

### Removed Verifier APIs

We announced these removals in earlier releases. All of them break.

#### Signed CSRs

`verifyAttestation` takes an `AttestationProof` now, which is either a signed CSR or hash-authenticated data:

=== "Warden Supreme 1.2"

{% call annotated() %}
    ```kotlin
    --8<-- "LegacyBackend.kt:legacy-signed-csr"
    ```

    1. You decoded the CSR yourself, so nothing limited the size of the request body.
    2. The error had the CSR in its property `csr`.
    3. The certificate issuer received the CSR. Its type was `CertificateIssuer`.
{% endcall %}

=== "Warden Supreme 2.0"

{% call annotated() %}
    ```kotlin
    --8<-- "MigrationBackend.kt:migration-signed-csr"
    ```

    1. Decodes both kinds of proof and refuses oversized ones. If you already have a CSR, wrap it in
       `AttestationProof.Signed`.
    2. The error has the proof in its property `clientData`.
    3. The certificate issuer receives the proof, and `tbsCsr` works on both kinds. Its type is `ProofToChain`.
{% endcall %}

#### Custom Challenge Validators

`ChallengeValidator` is now part of `AttestationChallengeValidator`:

=== "Warden Supreme 1.2"

    ```kotlin
    --8<-- "LegacyBackend.kt:legacy-challenge-validator"
    ```

    1. Only signed CSRs could be matched to a challenge.
    2. The parameter was called `challengeValidator`.

=== "Warden Supreme 2.0"

    ```kotlin
    --8<-- "MigrationBackend.kt:migration-challenge-validator"
    ```

    1. `validate` takes every kind of proof. There is still an overload for CSRs, which calls this one.
    2. The parameter is called `attestationChallengeValidator`.

#### iOS Assertions

`makoto.ios.verifyAssertion` is gone. Its range of valid counters was easy to get wrong: `a..b` accepted the counters from `a + 1` to
`b - 1`. Now you pass the last counter you have seen, and how far it may have advanced:

=== "Warden Supreme 1.2"

    ```kotlin
    --8<-- "LegacyVerification.kt:legacy-ios-assertion"
    ```

    1. Accepted only the counter following the previous one.

=== "Warden Supreme 2.0"

    ```kotlin
    --8<-- "MigrationVerification.kt:migration-ios-assertion"
    ```

    1. The start of the old range, `a`.
    2. Accepts only the counter following the previous one. For `a..b`, pass `b - 1 - a`.

The overload for arbitrary client data is called `validateAssertion`. It no longer takes the `AssertionChallengeValidator` as a
parameter, but as a context: `with(validator) { … }`.

#### Google's Attestation Record

The extension `parsedAttestationRecord` returned the result of Google's parser. Use the parsed attestation extension instead:

=== "Warden Supreme 1.2"

{% call annotated() %}
    ```kotlin
    --8<-- "LegacyVerification.kt:legacy-attestation-record"
    ```

    1. Worked on a list of JCA certificates.
    2. Returned Google's types, such as a protobuf `ByteString`.
{% endcall %}

=== "Warden Supreme 2.0"

{% call annotated() %}
    ```kotlin
    --8<-- "MigrationVerification.kt:migration-attestation-record"
    ```

    1. Works on a `CertificateChain`, which is a list of *Signum* certificates.
    2. Returns Kotlin types.
{% endcall %}

#### Coming From Before 1.0

Two more names are gone, but no 1.x release compiled code using them. You only meet them if you come from WARDEN or a version before 1.0:

* `AttestationResult.Android.attestationCertificate` returned the first certificate of the chain. That is `leafCertificate`. To get the
  certificate whose attestation was verified, use `attestationCertificateClosestToRoot`.
* `androidAttestationExtension` on a `List<X509Certificate>` of JCA certificates. Use the property of the same name on a
  `CertificateChain`.

## Client

If you use the integrated flow, your client code stays as it is, unless it names one of the
[renamed types](#renamed-types), such as a certificate. This compiles with 1.2 and 2.0 alike:

```kotlin
--8<-- "MigrationClient.kt:migration-client"
```

In 1.2, calling `performAttestationFlow` or `createAttestationProof` without a lambda was deprecated and limited to signed
CSRs. Now, it follows whatever authentication the challenge asks for. The lambda supplies the attributes your
back-end requests, so you only need it if there are any. Without it, the client refuses such a challenge before it creates
a key.

| Warden Supreme 1.2 | Warden Supreme 2.0 | Status |
| --- | --- | --- |
| `performAttestationFlow(…)` without a lambda | The same call. It supports hash authentication now. | Compiles |
| `createAttestationProof(…)` without a lambda | Returns an `AttestationProof` instead of a CSR. Pass it to `attest` as before. | Compiles, unless you use the CSR yourself |
| `AttestationClient.attest(csr, destination)` | `attest(AttestationProof.Signed(csr), destination)` | Breaks |
| `AttestedAttributeValue` (Swift) | `Primitive` | Deprecated |

## Makoto

=== "Warden Supreme 1.2"

{% call annotated() %}
    ```kotlin
    --8<-- "LegacyVerification.kt:legacy-makoto"
    ```

    1. The attested key was a JCA key.
    2. Getting a *Signum* key took a conversion.
    3. Certificates were JCA certificates.
{% endcall %}

=== "Warden Supreme 2.0"

{% call annotated() %}
    ```kotlin
    --8<-- "MigrationVerification.kt:migration-makoto"
    ```

    1. The attested key is a *Signum* key.
    2. `toJcaKeyAttestation()` converts the whole result, should you need a JCA key.
    3. Certificates are *Signum* certificates. `jcaAttestationCertificateChain` has the JCA ones.
{% endcall %}

The rule behind all of this: names without a prefix hold *Signum* types, and JCA types carry the prefix `jca`. JCA
variants of functions take their parameters in a different order, which keeps the overloads apart.

??? abstract "All renamed members"

    | JCA in Warden Supreme 1.2 | JCA in Warden Supreme 2.0 | Status of the old code |
    | --- | --- | --- |
    | `verifyKeyAttestation(proof, challenge)` | `verifyKeyAttestation(challenge, proof)` | Compiles, returns a *Signum* key |
    | `verifyKeyAttestationBlocking(proof, challenge)` | `verifyKeyAttestationBlocking(challenge, proof)` | Compiles, returns a *Signum* key |
    | `android.verifyKeyAttestation(certificates, challenge)` | `android.verifyKeyAttestation(challenge, certificates)` | Deprecated |
    | `android.verifyKeyAttestationBlocking(certificates, challenge)` | `android.verifyKeyAttestationBlocking(challenge, certificates)` | Deprecated |
    | `AttestationResult.Android.attestationCertificateChain` | `jcaAttestationCertificateChain` | Breaks |
    | `AttestationResult.Android.attestationCertificateClosestToRoot` | `jcaAttestationCertificateClosestToRoot` | Breaks |
    | `AttestationResult.Android.leafCertificate` | `jcaLeafCertificate` | Breaks |
    | `AttestationResult.Android.Verified(certificates)` | `AttestationResult.Android.Verified.fromJcaCertificateChain(certificates)` | Deprecated |
    | `TrustedRoot.publicKey` | `jcaPublicKey` | Breaks |
    | `TrustedRoot.trustAnchor` | `jcaTrustAnchor` | Breaks |
    | `TrustedRoot.PublicKey.caName` | `jcaCaName` | Breaks |
    | `TrustedRoot.Certificate.certificate` | `jcaCertificate` | Breaks |
    | `CertificateInvalidException.certificateChain` | `jcaCertificateChain` | Breaks |
    | `CertificateInvalidException.invalidCertificate` | `jcaInvalidCertificate` | Breaks |
    | `RevocationException.Revoked.certificateChain` | `jcaCertificateChain` | Breaks |
    | `RevocationException.Revoked.revokedCertificate` | `jcaRevokedCertificate` | Breaks |
    | `JvmCertChainValidator` | `JcaCertChainValidator` | Deprecated |

    **Breaks** means that code using the value as a JCA type breaks. The old names still exist and hold *Signum* types.

    **Deprecated** calls still take and return JCA types. The statuses are those of Kotlin code; [Java](#java) has its own
    table.

### Common Code and the JVM

*Warden makoto* is a Kotlin Multiplatform module now. It still targets the JVM alone, because the App Attest library it relies on
does. Your back-end keeps everything that uses Java types or blocks, and needs no new imports. Code that you move to
`commonMain` cannot use these members:

* `verifyKeyAttestationBlocking(…)`, also on `makoto.android`
* All functions taking or returning JCA keys and certificates, including the deprecated ones for the legacy
  `List<ByteArray>` proof format
* `collectDebugInfo(…)` taking a `java.security.PublicKey`
* `AttestationResult.Android.attestationRecord`, the result of Google's parser

The constructors of `Makoto` taking `java.time` types became functions of the same name. Kotlin code using them compiles
unchanged, as long as it passes an offset.

The *Supreme* verifier is split in the same way. Its coordinates do not change, and `SupremeConfiguration.Clock` still accepts
`java.time.Clock` and `java.time.Instant`.

Parsed iOS versions are of type `io.github.z4kn4fein.semver.Version` instead of `net.swiftzer.semver.SemVer`. This affects
`AttestationResult.IOS.Verified.iosVersion`, `OsVersions.semVerParsed` and `BuildNumber.semVerRepresentation`. `major`,
`minor`, `patch` and comparisons work as before. Configuration files need no change.

`WardenDebugAttestationStatement.replayKeyAttestationLegacy()` returns a *Signum* key, as `replayKeyAttestation()` does.

## Roboto

=== "Warden Supreme 1.2"

{% call annotated() %}
    ```kotlin
    --8<-- "LegacyVerification.kt:legacy-roboto"
    ```

    1. Took and returned JCA certificates.
    2. You had to find the certificate carrying the attestation yourself. Only the one closest to the root counts.
{% endcall %}

=== "Warden Supreme 2.0"

{% call annotated() %}
    ```kotlin
    --8<-- "MigrationVerification.kt:migration-roboto"
    ```

    1. Takes and returns *Signum* certificates. The result is still a `KmmResult`, and **ignoring it means ignoring a
       failed verification**.
    2. On a chain, `androidAttestationExtension` already picks the certificate closest to the root.
{% endcall %}

Calls that pass JCA certificates still compile on the JVM, and verification still returns JCA certificates. They are deprecated
though, as are the JCA helpers for remote key provisioning:

| JCA in Warden Supreme 1.2 | Warden Supreme 2.0 | Status of the old code |
| --- | --- | --- |
| `roboto.verify(List<X509Certificate>, …)` | `roboto.verify(CertificateChain, …)` | Deprecated |
| `roboto.verifyBlocking(List<X509Certificate>, …)` | `roboto.verifyBlocking(CertificateChain, …)` | Deprecated |
| `roboto.collectDebugInfo(List<X509Certificate>, …)` | `roboto.collectDebugInfo(CertificateChain, …)` | Deprecated |
| `roboto.collectDebugInfoBlocking(List<X509Certificate>, …)` | `roboto.collectDebugInfoBlocking(CertificateChain, …)` | Deprecated |
| `List<X509Certificate>.getRkpData()` | `CertificateChain.getRkpCborMap()`, or `CertificateChain.getRkpData()` for typed data | Deprecated |
| `List<X509Certificate>.isRemoteKeyProvisioned()`, `getNumberOfRemotelyProvisionedCertificates()` | The same functions on a `CertificateChain` | Deprecated |

A `CertificateChain` is a list of *Signum* certificates. `toKmpCertificate()` converts each JCA certificate. The statuses are those
of Kotlin code. In Java, `roboto.verifyBlocking(…)` and `roboto.collectDebugInfoBlocking(…)` take JCA certificates and are not
deprecated, see [Java](#java).

### Multiplatform

The Supreme parser, certificate chain validation, the configuration model and revocation lists moved to common code. So
does this example, which is a common test of *Warden roboto*:

```kotlin
--8<-- "MigrationMultiplatform.kt:migration-roboto-multiplatform"
```

1. The configuration is the same on every platform. Other than on the JVM, the Supreme parser is the only one.
2. The parsed attestation, without any JCA or Google type involved.
3. Remote key provisioning data is typed now. On the JVM, `getRkpCborMap()` still returns the generic CBOR map.

Back-ends on the JVM keep everything that uses Java types or blocks, under the same names and without new imports. This includes
`PatchLevel(YearMonth)`, `PatchLevel.asYearMonth`, the builder functions taking JCA keys, the functions of `AndroidRevocationList`
taking Java types, and `loadBlocking(…)`. Common code and iOS do not have these functions. The YAML functions `toYamlString()` and
`fromYamlString(…)` of all configurations exist on the JVM only; everything else uses JSON.

## Java

The sections above apply to Java as well. Java keeps the constructors and methods that take JCA or `java.time` types. What
changes is what it gets back: *Signum* types are the default, so you convert keys and certificates wherever the rest of your
code uses the JCA.

These keep working as they are:

* All constructors of `Makoto` and `SupremeConfiguration`, and `SupremeConfiguration.Clock.from(java.time.Clock)`
* `makoto.getAndroid().verifyKeyAttestationBlocking(List<X509Certificate>, byte[])`, which still returns a JCA key, but is deprecated
* `new AttestationResult.Android.Verified(List<X509Certificate>)`
* `AttestationResult.Android.getAttestationRecord()`, deprecated as before
* `roboto.verifyBlocking(…)`, which still returns JCA certificates, `roboto.collectDebugInfoBlocking(…)`, and
  `makoto.collectDebugInfo(…)`
* The constructors of `TrustedRoot`, `PatchLevel`, and *Roboto*'s exceptions, and the configuration builders
* `AndroidRevocationList.isExpired(…)`, `find(…)`, and `isRevokedOrSuspended(…)`
* `loader.loadBlocking(…)`
* `configuration.toYamlString()`, and `fromYamlString(…)` on the configuration's `Companion`

Methods that block where Kotlin has a suspending function are called `…Blocking` throughout. The names that lacked the suffix still
exist, but are deprecated, and a future release will hide them:

| Deprecated in Warden Supreme 2.0 | Use instead |
| --- | --- |
| `makoto.verifyKeyAttestation(…)` | `makoto.verifyKeyAttestationBlocking(…)` |
| `roboto.collectDebugInfo(…, java.time.Instant)` | `roboto.collectDebugInfoBlocking(…, java.time.Instant)` |
| `roboto.collectDebugInfo(…, java.util.Date)` | `roboto.collectDebugInfoBlocking(…, date.toInstant())` |

`makoto.collectDebugInfo(…)` and the methods of `makoto.getIos()` keep their names, because they do not suspend in Kotlin either.

Code completion offers more than you need. `roboto.verifyAttestation(…)` and every other method with a `Continuation` parameter is a
suspending Kotlin function. `RobotoKt` holds the blocking functions for Kotlin callers. Among them are
`verifyAttestationBlocking(…)` and `collectAttestationDebugInfoBlocking(…)`, as the JVM calls the variants taking *Signum*
certificates. From Java, call the methods of `roboto` instead.

!!! note "IntelliJ IDEA flags methods that exist for Java only, but they compile"
    These methods and constructors are `internal` in Kotlin, which hides them from Kotlin callers. The Java compiler ignores that,
    but IntelliJ IDEA reports the use of a Kotlin-internal declaration. They are part of the supported API nonetheless.

    You will see this for `roboto.verifyBlocking(…)`, `roboto.collectDebugInfoBlocking(…)`, all of `JavaAttestationVerifier`, and
    constructors taking JCA or `java.time` types. Put `@SuppressWarnings("KotlinInternalInJava")` on the class that calls them, or
    disable this inspection for your project.

`JavaAttestationVerifier` needs little work. It returns a `CompletableFuture` instead of blocking, so its methods keep their
names. Only two types in its `Callbacks` changed: `onAttestationSuccess` receives a *Signum* `PublicKey`, and `certificateIssuer`
returns a list of *Signum*'s `Certificate`. Call its new `close()` when your service stops.

### Converting Between JCA and Signum

The conversions are static methods of *Signum*'s `JcaExtensionsKt`:

=== "Warden Supreme 1.2"

    ```java
    --8<-- "LegacyJava.java:legacy-java-conversions"
    ```

    1. Every conversion returned a `KmmResult`.
    2. *Signum*'s certificate had the same simple name as the JCA one.

=== "Warden Supreme 2.0"

    ```java
    --8<-- "MigrationJava.java:migration-java-conversions"
    ```

    1. Conversions return the value and throw if they fail. `toCryptoPublicKey` still works, but is deprecated.
    2. *Signum*'s certificate is called `Certificate`. Only `PublicKey` clashes with the JCA now.

### Makoto in Java

=== "Warden Supreme 1.2"

    ```java
    --8<-- "LegacyJava.java:legacy-java-makoto"
    ```

    1. The result held a JCA key.
    2. Certificates were JCA certificates.

=== "Warden Supreme 2.0"

    ```java
    --8<-- "MigrationJava.java:migration-java-makoto"
    ```

    1. The result holds a *Signum* key. `toJcaKeyAttestation` converts it.
    2. Getters of JCA types carry the prefix `jca`. `getAttestationCertificateChain()` returns *Signum* certificates.

### Coming From 1.0

1.1 removed what 1.0 had deprecated, so a back-end on 1.0 misses a few more names. *Makoto*'s methods for verifying key
attestations are the same in 1.0 and 1.2. The largest change is the one to `roboto.verifyAttestation(…)`.

!!! danger "`verifyBlocking` does not throw if the verification fails"
    `roboto.verifyAttestation(…)` threw an exception. `roboto.verifyBlocking(…)` returns a `KmmResult` instead. It still declares the
    same exceptions, so an existing `catch` block compiles but is never reached. **If you ignore the result, you accept every
    attestation.** Check `isSuccess()` and `exceptionOrNull()`, or call `getOrThrow()`.

| Warden Supreme 1.0 | Warden Supreme 2.0 |
| --- | --- |
| `roboto.verifyAttestation(certificates, date, challenge)` returning a `ParsedAttestationRecord` | `roboto.verifyBlocking(certificates, date.toInstant(), challenge)` returning the certificates. To read the attestation, convert them to *Signum* certificates and pass the list to `AttestationExtensionKt.getAndroidAttestationExtension(…)`. |
| `RobotoKt.verifyBlocking(roboto, …)`, `RobotoKt.collectDebugInfoBlocking(roboto, …)` with a `kotlin.time.Instant` | `roboto.verifyBlocking(…)`, `roboto.collectDebugInfoBlocking(…)` with a `java.time.Instant`. The old calls compile, but are deprecated. |
| `HardwareAttestationVerifier.INSTANCE.invoke(configuration)`, `SoftwareAttestationVerifier.INSTANCE.invoke(configuration)` | `new Roboto(configuration)`. The configuration enables hardware and software attestation. |
| `AndroidAttestationConfigurationKt.getDEFAULT_HARDWARE_TRUST_ANCHORS()` | `AndroidAttestationConfigurationKt.getGOOGLE_DEFAULT_HARDWARE_TRUST_ANCHORS()`, a set of `TrustedRoot` |
| `SoftwareAttestationVerifier.GOOGLE_SOFTWARE_EC_ROOT`, `GOOGLE_SOFTWARE_RSA_ROOT` | `AndroidAttestationConfigurationKt.getGOOGLE_SOFTWARE_TRUST_ANCHORS_UNTIL_A12()`, a set of `TrustedRoot` |
| `AttestationValueException.Reason.Companion.getTIME()` | `AttestationValueException.Reason.STATEMENT_TIME` |
| `makoto.getIos().verifyAssertion(…, challenge, counter)` taking an attestation object | `makoto.getIos().verifyCombined(…, challenge)`. The counter was ignored. |

### Where Everything Went

Every old call in this table breaks, because it returns another type or takes other parameters.

??? abstract "All members that changed, as seen from Java"

    | Warden Supreme 1.2 | Warden Supreme 2.0 |
    | --- | --- |
    | `makoto.verifyKeyAttestation(Attestation, byte[])` returning a JCA key | `makoto.verifyKeyAttestationBlocking(Attestation, byte[])` returns a *Signum* key, and so does the deprecated old name. `makoto.verifyKeyAttestationBlocking(byte[], Attestation)` returns a JCA key, but is deprecated as well. |
    | `AttestationResult.Android`: `getAttestationCertificateChain()`, `getAttestationCertificateClosestToRoot()`, `getLeafCertificate()` as JCA types | `getJcaAttestationCertificateChain()`, `getJcaAttestationCertificateClosestToRoot()`, `getJcaLeafCertificate()` |
    | `TrustedRoot`: `getPublicKey()`, `getTrustAnchor()`, `PublicKey.getCaName()`, `Certificate.getCertificate()` as JCA types | `getJcaPublicKey()`, `getJcaTrustAnchor()`, `PublicKey.getJcaCaName()`, `Certificate.getJcaCertificate()` |
    | `CertificateInvalidException`: `getCertificateChain()`, `getInvalidCertificate()` as JCA types | `getJcaCertificateChain()`, `getJcaInvalidCertificate()` |
    | `RevocationException.Revoked`: `getCertificateChain()`, `getRevokedCertificate()` as JCA types | `getJcaCertificateChain()`, `getJcaRevokedCertificate()` |
    | `AndroidDebugAttestationStatement.getAttestationStatement()` returning JCA certificates | Returns *Signum* certificates. Convert them with `JcaExtensionsKt`. |
    | `new AndroidAttestationConfiguration.AppData(…)` with eight or more arguments | A parameter of type `TrustedRootOverrides` was inserted after the `Set<TrustedRoot>`. Use the builder, or pass `null` for the one you do not need. |
    | `new AndroidAttestationConfiguration(…)` taking a single `AppData`, or sets of trust anchors as `byte[]` | One more `boolean` at the end. Use the builder to leave it out. |

    The getters that return JCA types in 1.2 still exist, but return *Signum* types. [Using Warden Supreme from
    Java](integration/java.md) describes the API as it is now.

## Configuration

Existing configuration files load, with the two changes described in
[Changes the Compiler Will Not Tell You](#changes-the-compiler-will-not-tell-you). In code, roots for individual apps
name the security level they apply to:

=== "Warden Supreme 1.2"

    ```kotlin
    --8<-- "LegacyVerification.kt:legacy-trusted-roots"
    ```

    1. One set of roots, for hardware and software attestation alike.
    2. You had to opt in to the Supreme parser.

=== "Warden Supreme 2.0"

    ```kotlin
    --8<-- "MigrationVerification.kt:migration-trusted-roots"
    ```

    1. `hardware` and `software` are independent. What you leave out keeps using the global roots.
    2. This is the default now. We spell it out to match the old code.

## Requesting ML-DSA Keys

Once all your clients run 2.0, you can switch to post-quantum keys. It takes two settings on the back-end and nothing
on the client:

```kotlin
--8<-- "MigrationPostQuantum.kt:migration-mldsa"
```

1. Clients create an ML-DSA-65 key. ML-DSA-87 works, too.
2. Required for ML-DSA. A configuration with a lower version is rejected.

!!! warning "Not every device can do this"
    ML-DSA needs Android 17 with KeyMint 5, or iOS 26 with a Secure Enclave. On older devices, key creation fails, and the
    client does not fall back to another algorithm. Know your fleet before you switch.

[Requesting Post-Quantum (ML-DSA) Keys](integration/supreme.md#requesting-post-quantum-ml-dsa-keys) lists what each
platform supports.

## Returning Properties with the Result

Responses carry an `info` map now, for values the client needs right after enrolment:

```kotlin
--8<-- "MigrationBackend.kt:migration-response-info"
```

1. Values are Kotlin primitives, including `null` and `ByteArray`. The client reads them from `AttestationResponse.info`.

!!! danger "Only for version 4 challenges"
    Older clients fail to decode a response with `info`, and we cannot detect that for you. Leave the map empty until
    you issue version 4 challenges.

## Coming from 1.0.x

1.1 generalised the transport from signed CSRs to `AttestationProof`. If you skipped 1.1 and 1.2, this applies to you, too:

* `AttestationProof.Signed` wraps a complete CSR and proves possession of the key. `AttestationProof.Hashed` wraps an
  unsigned TBS CSR, authenticated through the platform's attestation nonce.
* `AttestationChallenge.dataAuth` selects between the two, and `toBeAttestedAttributes` requests values from the client.
* `onChallengeValidated`, `additionalVerifications` and the certificate issuer receive an `AttestationProof`.
* Decode request bodies with `AttestationVerifier.decodeAttestationProof(…)`. It limits the size and tells the two forms
  apart. The verifier then rejects a form that the challenge did not ask for.

!!! tip "Stuck?"
    [Open an issue](https://github.com/a-sit-plus/warden-supreme/issues/new), and we will extend this guide. If you would
    rather have us do the migration with you, see our [services](services.md).
