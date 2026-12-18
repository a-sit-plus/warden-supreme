package at.asitplus.attestation.data

import at.asitplus.attestation.android.AndroidRevocationList

/**
 * Google's attestation revocation list as fetched on 2026-12-15, committed under roboto's `src/commonTest/revocation`
 * (see `generateRevocationSnapshot` in roboto's build script), so that verifications in the tests do not depend on the
 * network. Only roboto's `RevocationTests` exercise the HTTP loader.
 */
val GOOGLE_REVOCATION_SNAPSHOT: AndroidRevocationList by lazy {
    AndroidRevocationList.deserialize(GOOGLE_REVOCATION_SNAPSHOT_JSON)
}

/** Revocation configuration for tests: serves [GOOGLE_REVOCATION_SNAPSHOT] from memory. */
val TEST_REVOCATION: List<AndroidRevocationList.Loader.Configuration<*>>
    get() = listOf(AndroidRevocationList.InMemoryLoader.Configuration(GOOGLE_REVOCATION_SNAPSHOT))
