# Warden Supreme 2.0 Alpha Release Notice

*Warden Supreme* 2.0 attests post-quantum keys, verifies Android attestations in multiplatform code, and moves to
*Signum* 4. Clients from 1.1 on keep working while you upgrade your back-end. Your code will need some changes, and the
[migration guide](migration.md) shows old and new code side by side.
{ .ws-lead }

!!! tip "1.x Maintenance Mode"
    Until Warden Supreme 2.0.0 proper is released, 1.x versions are in maintenance mode.
    We evaluate each fix individually before we backport it and 1.x will still receive critical security fixes. Once the final 2.0.0 version is out, 1.x no
    longer receives any updates. [Why We Release an Alpha](#why-we-release-an-alpha) explains the plan.
    This transition phase is expected to take several weeks.

!!! warning "Still serving 1.0.x clients?"
    Set `challengeVersion` to `V2` before you deploy. Otherwise, your back-end issues challenges that 1.0.x clients
    reject. Clients from 1.1 on are not affected. See [Challenge Versions](migration.md#challenge-versions).

## What's New

### Post-Quantum Keys

Your back-end can now ask for ML-DSA keys, and iOS and Android devices deliver them, attested and hardware-backed:
Android in the TEE, iOS in the Secure Enclave. Two settings on the back-end are all it takes, and your client code stays
as it is:

```kotlin
--8<-- "MigrationPostQuantum.kt:migration-mldsa"
```

1. Clients create an ML-DSA-65 key. ML-DSA-87 works, too.
2. Keeps clients that do not know ML-DSA from accepting such a challenge.

The catch is the hardware: you need Android 17 with KeyMint 5, or iOS 26. Few devices qualify today, but your
infrastructure can be ready before your users' phones are. An attestation always identifies a key, so once the phones
catch up, moving a user to a post-quantum key takes one more attestation.

One limit is out of our hands. The certificates *above* an attested key belong to Google and Apple, and they still use
classical signatures. ML-DSA protects what your users sign with their keys, not the vendors' chains of trust.

[Requesting Post-Quantum (ML-DSA) Keys](integration/supreme.md#requesting-post-quantum-ml-dsa-keys) has the details.

### Warden Goes Multiplatform

*Warden roboto*, our Android attestation verifier, is a Kotlin Multiplatform module now. Parsing attestations, validating
certificate chains, checking revocation and the configuration model all live in common code, and run on the JVM, Android
and iOS.  
*Warden makoto* and the *Supreme* verifier still run on the JVM only. Both are already split into common code and a
JVM-specific part, so the API changes this takes are behind you once you have migrated. We are working on making them fully
multiplatform, but some things need sorting out first. We do not expect this to bring any more breaking API changes for
integrators, so there is no reason to hold off on migrating to 2.0.

This became possible because we wrote our own attestation parser and certificate chain validator. In 1.x, you had to opt
in to the parser. In 2.0, it is the default, and it copes with attestations that trip Google's parser, such as those of
some Android 16 devices. Google's parser remains available on the JVM, for now, but will be sunset with Warden Supreme 2.1.  
This is a significant step towards freeing attestation verifiers from the JVM, as it will allow iOS and Android devices to directly verify
attestations, without the need for a dedicated server.

### Built on Signum 4

[*Signum* 4]({{ links.signum_home }}) is crypto-agile: algorithms are provided by modules instead of being a fixed list.
This is how ML-DSA got into *Warden Supreme*, and how its successors will.

It is also the reason why this release breaks API in many small places too. *Signum* renamed its core types, and *Warden Supreme* exposes them. We
used the occasion to clean up: *Signum* types are the standard everywhere, and whatever still returns a JCA type says
`jca` in its name. This also paved the way for the multiplatform migration.

### Fewer Ways to Break the Wire Format

Challenges and responses used to go through your web framework's JSON setup. One naming strategy in the wrong place, and
clients could not read them anymore. Challenges and responses now bring their own JSON representation, with helpers for
Ktor and Spring, and `toJsonString()` for everything else.

Challenges are versioned explicitly, too. You choose the oldest client you want to serve, and a configuration that
demands more than this client can do is rejected when your service starts.

### Everything Else

* Responses can carry additional values in `info`, such as a device ID. Swift clients read them as well.
* Verifiers are `AutoCloseable`. `close()` closes the HTTP clients that load revocation lists.
* Trusted roots for individual Android apps can differ for hardware and software attestation.
* The security level of an Android certificate chain has to match the security level in the attestation.
* The [Attestation Generator](generator.md) can attest keys you already hold.
* The [Attestation Collector](collector.md) offers ML-DSA profiles and supports iOS.

The [changelog](CHANGELOG.md) has the complete list.

## Why We Release an Alpha

We release the alpha to give you time. Breaking changes in a library that decides whom your service trusts
should not be rushed, so we want you to have an upgrade path well before you need it. 1.x and 2.0 will overlap for many
weeks:

| | Warden Supreme 1.x | Warden Supreme 2.0 |
| --- | --- | --- |
| **Until the final 2.0.0** | Critical security fixes only, each backported after individual evaluation | All new features and fixes |
| **From the final 2.0.0 on** | No updates | All new features and fixes |

Individual evaluation means that a backport is not a given: we look at how severe an issue is, and at what fixing it in
1.x takes. So don't plan on staying with 1.x. Start migrating now, while both are supported.

## What Alpha Means Here

The alpha label is about the API. *Warden Supreme* exposes *Signum* 4, which is an alpha itself, and a small breaking
change may still happen in either of them before the final release. The wire format is versioned separately: an API change
means work for you, but does not lock out clients that are already out there.

We test against attestations recorded from real devices, and every example in this manual runs before we publish it. What
no test suite can give us is the variety of devices out there. Post-quantum keys in particular are new on every
platform, so this is where we expect surprises.

!!! tip "Found a bug? Tell us!"
    Open an [issue on GitHub]({{ links.github_bug_report }}). If an attestation fails, attach a
    [debug statement](integration/debugging.md), so that we can replay the failed check.

    **A debug statement from production contains sensitive data**: the attestation itself and your whole configuration.
    Reproduce the problem in a debug setup instead, with a test device, a test app and a configuration made for this
    purpose. You can then share the debug statement publicly, right in the issue.

## Upgrading

Start with [Changes the Compiler Will Not Tell You](migration.md#changes-the-compiler-will-not-tell-you). It lists what
behaves differently even though your code still compiles. The rest is mostly renamed types and deleted
`getOrThrow()` calls, and the migration guide puts old and new code side by side.

We wrote the guide for you and for your coding assistant. The assistant can do the renaming. Reviewing which attestations
your service accepts is up to you.

Need a hand? We offer [professional services](services.md) around attestation.
