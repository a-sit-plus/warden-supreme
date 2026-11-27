# Attestation Collector

The Attestation Collector produces and inspects Android Key Attestation and Apple App Attest on a real device without
requiring an integration of your own. It shows the attested security level, OS version, verified-boot state (Android),
application identity, certificate chain, and parsed attestation.

<div class="collector-launch">
  <figure>
  <a class="md-button md-button--primary" href="{{ links.attestation_collector }}">Open the<br>Attestation<br>Collector</a>
  <figcaption>Click to see collected attestations</figcaption>
  </figure>
  <figure>
    <a href="{{ links.attestation_collector }}/collector.apk">
      <img src="../assets/images/collector-apk-qr.svg" alt="QR code linking directly to the Attestation Collector APK">
    </a>
    <figcaption>Click or scan to download the APK</figcaption>
  </figure>
</div>

## Using the Collector

1. Open the collector and download the Android APK.
2. Install the APK on the device you want to examine.
3. Keep the preconfigured backend domain, select a verification policy, and select **Attest**.
4. Inspect the result in the app or the collected-attestations table in your browser.

The collector creates a fresh attested key and sends its proof through Warden Supreme. The parsed statement shows what
the device produced; the verification result shows whether the selected policy accepts it. Failures are often the more
interesting half.

!!! warning "Public Testing Only"
    **The Attestation Collector app and this public service are completely separate from applications and services that
    integrate Warden Supreme.** Integrating Warden Supreme does not register with, connect to, or transmit data to this
    service. The service receives data only when someone deliberately submits an attestation using the Attestation
    Collector app.

    **Never configure a production deployment to send attestations to this service.** This is a public testing endpoint:
    submitted attestation data and diagnostic artefacts may be stored and published.

## iOS

The collector app also runs on iOS (`collector/iosApp`), where Warden Supreme attests its keys with Apple App Attest.
The backend verifies, stores, replays and exports iOS submissions like Android ones.

- **Building:** open `collector/iosApp/iosApp.xcodeproj` in Xcode. The app ID (Team ID and bundle ID) and the App Attest
  environment must match the backend's `ios` configuration in `supreme.yaml`; otherwise attestations reach the backend,
  but fail verification.
- **Team ID:** `collector/iosApp/Configuration/Config.xcconfig` (`TEAM_ID`) and the backend's `supreme.yaml`
  (`ios.applications[].teamIdentifier`) carry the placeholder `ABCDE12345`. Replace both with your Apple Team ID.
  A deployment can keep its real Team ID out of the repository with an external configuration
  (`collector.supremeConfig`), as with the Android signer.
- **Environment:** the entitlement `com.apple.developer.devicecheck.appattest-environment` in
  `iosApp/iosApp.entitlements` is `development`, matching `sandbox: true` in `supreme.yaml`. Xcode device builds use
  `development`; TestFlight and App Store builds use `production`, which needs a second `ios.applications` entry with
  `sandbox: false`.
- **Real device:** App Attest is unavailable on the simulator. The app then shows **App Attest is unavailable on this
  device** and submits nothing.
- **Profiles:** iOS offers only **Default EC** and, on iOS 26 and later with a Secure Enclave, **Default ML-DSA-87**
  (CryptoKit Secure Enclave keys). The other policies change Android-specific checks; the backend rejects iOS
  attestations on them with `CONTENT: "<profile> is Android-only"`.
- **Local backends:** the app may reach plain-HTTP backends on the local network (`NSAllowsLocalNetworking`: local IP
  addresses and `.local` names). Remote backends must use HTTPS.

In the collected-attestations table, iOS rows show **iOS** as the platform, the attested key from App Attest's client
data in **Key**, **Secure Enclave** as security level, the iOS version and build (read from the App Attest credential
certificate, also for failed submissions), the App ID, the credential certificate's validity and the receipt's creation
time. Bootloader, provisioning and package version do not apply and show "—". **Chain** holds the App Attest `x5c`.

## Fetching Debug Statements

`GET /api/debug-statements` returns a JSON array of stored debug statements, ordered by submission time.
Optional `from` and `to` query parameters are integer UTC Unix epoch seconds: `from` is inclusive and `to`
is exclusive. Omit either parameter for an open bound, or both to fetch all statements. For example,
`/api/debug-statements?from=1786960000&to=1787050000`. Empty ranges return `[]`; invalid bounds return `400`.

The backend indexes timestamps from existing submission directory names at startup and updates the index
after successful collection. No additional metadata files are needed. Responses stream existing JSON files
without parsing them. At most two API exports run simultaneously; excess requests receive `429` and should
be retried later. New submissions may appear during an export; external storage changes require a restart.
Configure request-rate limits at the reverse proxy when exposing the endpoint publicly.

## Signing a Deployed Collector APK

The Docker build signs the release APK and embeds it in the backend JAR. On Sliplane, set
`COLLECTOR_KEYSTORE_PATH`, `COLLECTOR_KEYSTORE_PASSWORD`, `COLLECTOR_KEY_ALIAS`, and `COLLECTOR_KEY_PASSWORD`
before rebuilding the service. Sliplane passes these settings as build arguments, which the Dockerfile declares in
its `build` stage. Changing only the running container's environment cannot change the embedded APK's signature.

`COLLECTOR_KEYSTORE_PATH` must refer to a file available inside the build container. Relative paths resolve from
`/workspace`, the copied repository root. The selected certificate's SHA-256 fingerprint must match the backend's
`signerFingerprints` in `supreme.yaml`. Without signing overrides, local builds use `supreme/client/keystore.p12`,
whose test certificate is not trusted by the public collector. After deploying, verify the downloaded APK with
`apksigner verify --print-certs collector.apk`.

## Exploring Failure Conditions with Custom Builds

You can build or deliberately modify the Attestation Collector app and submit attestations to the public service. The
attestation can be created and uploaded, but online verification is expected to fail because locally built APKs are not
signed with the certificate trusted for the official Collector release.

Custom builds are useful for exploring client behaviour and error conditions. After submitting an attestation:

1. Download the resulting `debug-statement.json` from the public table.
2. Replace the expected `signerFingerprints` in its recorded Android verification configuration with the fingerprint of
   your locally signed APK.
3. Replay the modified debug statement locally as described in
   [Debugging, Recording, and Replaying Attestation Checks](integration/debugging.md).

Changing `signerFingerprints` affects the recorded verification configuration, not the attestation evidence. If the
package name remains `at.asitplus.warden.collector`, replacing the signer fingerprint lets replay get past the expected
signer mismatch and reach the error under investigation. A changed application ID also needs to be reflected in the
recorded package-name configuration.

## Interpreting Results

The public collector uses Warden Supreme's Android defaults, except for already using our home-grown attestation
extension parser. Its selectable policies are:

- **Default** requires hardware-backed attestation, a locked bootloader, vendor-managed OEM verified boot, and a chain
  anchored in the default Google hardware-attestation roots. Certificate validity is enforced except where a bundled
  factory root carries Warden Supreme's explicit per-root override.
- **Trust old factory certs** disables the configuration-wide validity check for factory-provisioned chains. Per-root
  overrides still take precedence, and RKP chains are still checked.
- **Unlocked BL** also permits unlocked bootloaders. Verified boot state and boot-key checks are skipped for this policy.
- **GrapheneOS** accepts expired factory-provisioned chains and locked devices using either OEM verified boot or one of
  the pinned GrapheneOS verified boot keys. Its EC variant also requires StrongBox.
- **StrongBox only** uses the default policy and additionally requires the attested key to be backed by StrongBox.

Each policy is offered as an **EC** profile, which attests a P-256 ECDSA key as all collector versions did. Default, Trust
old factory certs, Unlocked BL, and GrapheneOS are also offered as **ML-DSA-87** profiles, which attest a post-quantum
ML-DSA-87 key, for nine profiles in total:

| Policy | EC | ML-DSA-87 |
|---|---|---|
| Default | ✓ | ✓ |
| Trust old factory certs | ✓ | ✓ |
| Unlocked BL | ✓ | ✓ |
| GrapheneOS | ✓ (StrongBox required) | ✓ (StrongBox not required) |
| StrongBox only | ✓ | — |

ML-DSA keys are never requested in StrongBox, so there is no StrongBox-only ML-DSA-87 profile. The app offers the
ML-DSA-87 profiles only on devices running Android 17 (API 37) or later whose Keystore reports KeyMint 5
(`FEATURE_HARDWARE_KEYSTORE` version 500). Other devices show **ML-DSA is unsupported** above the profile selection and
offer the five EC profiles. The backend checks that the attested key is of the type the profile requested. The
collected-attestations table shows each submission's attested key type in its **Key** column (from the row's `key.der`,
the attested key's SubjectPublicKeyInfo) and its platform in the **Platform** column.

Because it requests ML-DSA keys and returns the stored proof ID in `AttestationResponse.info`, the backend's
`supreme.yaml` sets `challengeVersion: 4`. All profiles, including the EC ones, therefore issue version 4 challenges,
which only the current collector app (Warden Supreme 1.3.x client) accepts.

**The result describes the selected collector policy, not some universally correct attestation policy!** Patch-level,
minimum Android-version, StrongBox, and application-specific requirements belong to the service performing verification.
The collector defaults are intentionally generous in these areas.

!!! warning "Public Diagnostic Data"
    Submitted attestation details and downloadable diagnostic artefacts appear in the collector's public table. Use it
    only with a device whose attestation information you are comfortable sharing publicly.
