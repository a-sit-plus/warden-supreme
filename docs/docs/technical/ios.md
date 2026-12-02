# iOS DeviceCheck / App Attest Deep Dive

App Attest establishes trust in an iOS app instance through an Apple-managed key in the Secure Enclave. This page
follows the process from key creation through attestation and subsequent assertions, then describes the checks performed
by the service. Client-library configuration is covered elsewhere.


## Setup
The setup assumes:

* Active Apple Developer Program membership
* An iOS device (not Simulator) as target, running iOS 14+
* Xcode 15+ recommended

### Step 1: Prepare App ID and Signing

* Ensure your app’s Bundle ID is registered in your Apple Developer account.
* Build and run on a physical device using a valid signing certificate and provisioning profile.

### Step 2: Add Required Capabilities in Xcode

* Open your project > target > Signing & Capabilities.
* Add Associated Domains (recommended):
    * If you’ll bind to your domain, add `webcredentials:your.domain` (and/or `applinks:your.domain` for related flows).
* App Attest entitlement:
    * Click on "+ Capability"
    * Select "App Attest"
        * An app can be built for two environments: _production_ for App Store distribution and _debug/development/sandbox_ for testing/development purposes.
        * Your server must verify this!
        * Warden Supreme exposes this via the iOS-specific `sandbox` configuration parameter

Once configured, the app can use App Attest.

## High-Level Flow

Apple distinguishes _attestation_ from _assertion_. Attestation initially establishes the app instance; assertions
subsequently demonstrate continuity before selected operations.

1. **Attestation**
    - App calls `generateKey()` to create a **Secure Enclave** key for App Attest.
    - App obtains a **one-time server challenge** and then calls `attestKey(keyId, clientDataHash)`.
    - Apple returns an **attestation object** proving that the key belongs to a legitimate instance of your app, and a
      **certificate chain** rooted in **Apple’s App Attest CA**.
    - App sends `{attestationObject, keyId, challenge}` to your back-end.

2. **Ongoing use (Assertion)**
    - For each privileged request, your server issues a fresh **challenge**.
    - App calls `generateAssertion(keyId, clientDataHash)` to get an **assertion**:
      `{authenticatorData, signature, keyId, (counter)}`.
    - Server verifies the assertion using the **stored public key** (from registration) and ensures the **counter
      increases**, proving continuity.

Figure&nbsp;1 shows the entities involved in both flows.

<figure>
<picture>
    <img
        src="https://docs-assets.developer.apple.com/published/4af6b5e0a27bb7176fa92a73104de5e3/establishing_your_app_s_integrity-1~dark%402x.png"
        alt="Apple App Attest Flows"
        style="width:100%;height:auto;" />

</picture>

<figcaption>Figure&nbsp;1: Apple App Attest Flows</figcaption>
</figure>

Warden Supreme relies on attestation, but also generates a separate public/private key pair inside the Secure Enclave and
feeds the public key’s hash into `clientDataHash` to bind that usable key to the Apple-signed attestation.
Since App Attest does not provide native key attestation for arbitrary keys, this binding is used to emulate key attestation
(see [Emulating Key Attestation](#emulating-key-attestation)).
If you are deciding between direct App Attest tooling and Warden Supreme, see [Why Warden Supreme?](../why-supreme.md).

The fully integrated Warden Supreme flow uses attestation and emulated key attestation to provide the same model on
Android and iOS. It does not natively support assertions for the reasons explained [below](#assertion-wrap-up).

## Server-Side Validation

### Parse & Verify the Certificate Chain

- Extract `attStmt.x5c` and build a chain to Apple’s **App Attest intermediate** and **root**; verify signatures, Basic
  Constraints, key usages, and time validity.
- Pin trust to **Apple’s App Attest roots**; do **not** rely on a general-purpose system trust store.

### Recompute and Verify the Nonce

Apple defines the **nonce** as the SHA‑256 hash of `authenticatorData || SHA256(challengeBytes)` (concatenation of raw
bytes). It is calculated as follows:

1. Compute `clientDataHash = SHA256(challengeBytes)` using exactly the challenge your server issued.
2. Concatenate `authenticatorData || clientDataHash`, then compute `nonce = SHA256(...)`.
3. Compare `nonce` to the value in the **leaf attestation certificate extension** as specified by Apple’s guide.

### Validate `authenticatorData` Semantics

!!! note inline end "Limitations"
    Unlike Android, iOS does not allow binding arbitrary app keys to system-enforced user authentication with configurable timeouts, nor can such user-auth requirements be attested for those keys.

Within `authenticatorData`, validate at least:

- **RP ID hash**: Must equal `SHA‑256( TeamID + "." + BundleID )`. Reject if mismatched.
- **Flags**: Ensure expected bits are set (user present/verified semantics are Apple-defined for App Attest; you
  primarily rely on counter and RP ID hash).
- **Sign count / counter**: On **attestation**, Apple requires **counter = 0**.
- **AAGUID / environment**: Confirms **Production** vs **Sandbox**; reject environment mismatches.

## Emulating Key Attestation

App Attest natively attests **the app instance** (App ID) and the Apple‑managed key. To emulate **key attestation** for
**your** application key material:

1. Your client builds `clientDataBytes` that includes your **public key bytes** (to be used for subsequent
   protocol steps) and the **server challenge**.
2. Compute `clientDataHash = SHA256(clientDataBytes)` and pass it into **`attestKey`** / **`generateAssertion`**.
3. On the server, after validating the Apple artefacts, extract and validate the **public key bytes** embedded in your
   client data.
4. This binds Apple’s attestation to your application key, yielding **verifiable linkage** similar to Android key
   attestation.

Warden Supreme implements this process and delegates the platform-specific verification to Vincent Haupert's
[DeviceCheck / AppAttest library](https://github.com/veehaitch/devicecheck-appattest). No custom binding logic is
required on the client or back-end.

## Assertions and Usage Model

After recording an initial attestation, a service can use assertions to check continuity of the app instance.

### Assertion Contents
An assertion from `generateAssertion(keyId, clientDataHash)` yields:
- `authenticatorData`: Includes the RP ID hash and a monotonically increasing sign counter.
- `signature`: Over `authenticatorData || clientDataHash` using the registered App Attest key. Hence, the key used for the original attestation must be recorded.
- `keyId`: Identifies the App Attest key pair on device.

The server verifies the signature with the stored public key (from the attestation/registration step) and validates that
the RP ID hash matches the expected `SHA256(TeamID + "." + BundleID)`.

### The Sign Counter
An assertion contains a counter value.
- The counter starts at `0` at attestation time.
- Each successful `generateAssertion` should increase it by at least `+1`.
- The server needs to persist the highest seen counter per `keyId`. On each request:
    - Reject if the new counter `<=` last seen (replay or rollback).
    - Accept if strictly higher, then update stored value.
- Counter continuity provides tamper-resistance (e.g., against state rollback from device backups).

### Periodic Re-Attestation via Assertions

!!! warning inline end "Complexity Ahead!"
    Performing re-attestation through assertions requires tracking device states over the whole lifetime of the service
    used by the app.

- Apple intended assertions to guard privileged actions with a fresh, server-bound challenge.
- You can treat recurring assertions as “lightweight re-attestation”:
    - Issue a challenge at session start, high-risk operations, or on a cadence (e.g., hourly).
    - Require a valid assertion and counter increment to proceed.
    - This confirms the same App Attest key is active, on the same app instance, and not rolled back.

### Apple’s Intended Usage of App Attest
- Protect critical sections and privileged API calls with per-request challenges and assertions.
- Use full attestation (registration) once per user per device (or per app instance for apps without user accounts),
  then rely on assertions to maintain trust over time (see [Establishing Your App’s Integrity]({{ links.ios_establishing_integrity }}) and [WWDC26: Secure your apps with App Attest]({{ links.ios_app_attest_wwdc26 }})).
- Assertions are generated locally, without contacting Apple. The app still needs to exchange challenges and assertions
  with your back-end. Assertion generation incurs cryptographic overhead on the device (see
  [WWDC26: Secure your apps with App Attest]({{ links.ios_app_attest_wwdc26 }}), chapter _Assertion_).

### Assertion Wrap-Up

Using assertions as “re-attestation” has two notable downsides:
- Back-end state management burden
    - You must persist per-device key state (keyId, highest seen counter, environment), enforce strict counter monotonicity,
      handle resets/rollbacks (e.g., device restores), and design recovery paths (counter desync, key rotation, multi-device users).
      This adds storage, concurrency control, migration, and incident-handling complexity.
      Risk-based policies (cadence, per-action challenges) further increase statefulness and operational overhead
      (see [Validating Apps That Connect to Your Server]({{ links.ios_validating_apps }}) for the required verification state).

- Privacy and tracking concerns on the back-end
    - Assertion generation itself does not expose assertion events to Apple (see
      [WWDC26: Secure your apps with App Attest]({{ links.ios_app_attest_wwdc26 }}), chapter _Assertion_). The back-end, however, must associate assertions with a
      previously registered key and its counter (see [Validating Apps That Connect to Your Server]({{ links.ios_validating_apps }})).
      This can facilitate cross-session correlation. Scope identifiers and retain only the state required for verification.

Warden Supreme relies on fresh attestations with emulated key attestation rather than assertions in its integrated flow.
This avoids maintaining long-lived App Attest assertion state and matches the Android ceremony more closely, at the cost
of contacting Apple for each fresh attestation. Assertions provide fresh challenge-bound evidence using a previously
attested key, not a fresh Apple-signed attestation (see [Establishing Your App’s Integrity]({{ links.ios_establishing_integrity }})).

### Receipts and Risk Assessment
A _receipt_ is part of the attestation structure sent from an iOS device to the back-end. It contains the bundle
identifier, attestation certificate, validity period, and other information used by Apple.

After successful attestation, the back-end can retain this receipt and later send it to Apple for an additional risk
assessment. Apple returns a new receipt containing a risk metric. [According to Apple]({{ links.ios_assessing_fraud_risk }}),
it _indicates the number of attested keys associated with a given device over the past 30 days_ and one should
_look for this value to be a low number_ (for whatever that means).

The more important concern is privacy. Apple already observes App Attest requests; receipt exchange additionally creates
direct communication between the back-end and Apple after the service registers for an authentication token.

!!! note inline end
    For critical services and a real risk of a single rogue device being used to create hundreds or thousands of attestations
    by proxy, it **can** be viable to utilise Apple's service to assess fraud risk. Use at your own discretion.

Apple thus provides a behaviour-dependent risk metric without clear interpretation guidance and at an additional privacy
cost. Warden Supreme considers the exchange out of scope, but exposes the receipt through `ValidatedAttestation` after
successful verification. A service can extract, store, and submit it independently if its threat model justifies this.


## Operational Guidance

- **Online dependency**: Only `attestKey()` requires a **live connection to Apple** among the three App Attest client
  operations. `generateKey()` and `generateAssertion()` run locally ([Apple engineer, August 2026]({{ links.ios_app_attest_rate_limits }})).
  Implement retries/queuing and clear UX for attestation.
- **Rate limiting**: See [Rate Limiting and Quotas](#rate-limiting-and-quotas) below.
- **Stage separation**: Keep **Sandbox** and **Production** separate. Keys and receipts cannot be exchanged between
  environments (see [Preparing to Use App Attest]({{ links.ios_preparing_app_attest }})).
- **Privacy**: Apple is involved in each fresh attestation, but not in generating subsequent assertions
  (see [WWDC26: Secure your apps with App Attest]({{ links.ios_app_attest_wwdc26 }}), chapters _Attestation_ and _Assertion_).

### Rate Limiting and Quotas

| Operation | Apple service dependency | Rate limiting |
|-----------|--------------------------|---------------|
| `generateKey()` | None | None ([Apple engineer, August 2026]({{ links.ios_app_attest_rate_limits }})) |
| `attestKey()` | Yes | Recommended: fewer than **100 requests/s** across installations of your apps; actual threshold may vary (see [Preparing to Use App Attest]({{ links.ios_preparing_app_attest }})). |
| `generateAssertion()` | None | None ([Apple engineer, August 2026]({{ links.ios_app_attest_rate_limits }})); Apple does not impose a per-key assertion count limit (see [Establishing Your App’s Integrity]({{ links.ios_establishing_integrity }})). |
| Fraud risk receipt exchange (back-end) | Yes | HTTP `429`; no numerical quota specified. Receipt refresh must respect the _Not Before_ and expiration times (see [Assessing Fraud Risk]({{ links.ios_assessing_fraud_risk }})). |

Apple describes throttling traffic from a particular app and recommends gradually onboarding at most **10 million users
per day per app**. Neither figure constitutes a guaranteed quota. The published guidance does not specify separate
per-device, per-Team-ID, per-environment, or per-IP request budgets, burst limits, or cooldown periods
(see [Preparing to Use App Attest]({{ links.ios_preparing_app_attest }}) and [Apple engineer, August 2026]({{ links.ios_app_attest_rate_limits }})).
Repeated attestations within a few minutes can also risk throttling; see the linked Apple engineer's response.

!!! warning "Development vs. Production"
    Sandbox key counts are separate from production counts. Apple permits generating and attesting any number of sandbox
    keys on a device without affecting its production count. This is **not** a documented exemption from request-rate
    limiting, nor does Apple specify special quotas for registered development devices. TestFlight, App Store, and\n+    Apple Developer Enterprise Program distributions always use production.
    Development builds may explicitly opt into production (see [Preparing to Use App Attest]({{ links.ios_preparing_app_attest }})).

For recurring full attestations, budget for peak request rates rather than just daily averages. For example, 300,000
attestations evenly distributed over 24 hours amount to roughly 3.5 requests/s; the same number in 30 minutes amounts to
roughly 167 requests/s. Routine assertions do not consume this budget (see the table above).

Apple recommends server-controlled initiation of attestations and exponential back-off (see
[WWDC26: Secure your apps with App Attest]({{ links.ios_app_attest_wwdc26 }}), chapter _Attestation_). Throttling typically surfaces as `DCError.serverUnavailable`;
rare HTTP 3xx/4xx responses can also map to `DCError.invalidKey`, which is not a documented throttling indicator
([Apple engineer, August 2026]({{ links.ios_app_attest_rate_limits }})). For `serverUnavailable`, retry later with the same key and `clientDataHash`
(see [API Docs]({{ links.ios_app_attest_server_unavailable }})).

Keep the attested key count low: Apple's fraud metric approximates the number of distinct keys attested for your app
on a device within 30 days (see [Assessing Fraud Risk]({{ links.ios_assessing_fraud_risk }})). Daily full attestations using new keys can therefore
increase this metric even for legitimate devices. It is a risk signal for the back-end, not a published rejection quota.

## Verification Pitfalls to Avoid

Warden Supreme handles these checks in its integrated flow. Custom implementations must account for them explicitly.

- **Wrong nonce computation**: Use `nonce = SHA256( authenticatorData || SHA256(challengeBytes) )`. Do not swap order or
  hash the whole CBOR.
- **Ignoring environment**: Production vs Sandbox must match your deployment stage.
- **Trusting system roots**: Pin to **Apple’s App Attest** roots; don’t accept arbitrary Apple CAs.
- **Skipping counter checks**: The **monotonic counter** is your continuity signal; enforce strictly increasing values.
- **Leaking key material**: Never transmit or store private keys. Persist only the **public key** and minimal metadata.
- **Time Drift**: Out-of-sync clocks between clients and server can cause the PKIX validation part to fail.
  See also [Clock Drifts and Temporal Validity](quirks.md#clock-drifts-and-temporal-validity).

## References and Libraries

See the consolidated [References](../refs.md):

- [DeviceCheck / App Attest overview]({{ links.ios_devicecheck }})
- [Validating apps that connect to your server]({{ links.ios_validating_apps }})
- [Attestation Object Validation Guide]({{ links.ios_attestation_validation }})
- [Preparing to Use App Attest]({{ links.ios_preparing_app_attest }})
- [DeviceCheck / App Attest library (Kotlin)]({{ links.github_veehaitch_devicecheck_appattest }})
