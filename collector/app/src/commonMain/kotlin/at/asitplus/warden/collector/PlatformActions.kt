package at.asitplus.warden.collector

import androidx.compose.runtime.Composable
import at.asitplus.warden.collector.shared.CollectorPlatform

/** Platform integrations that have no common Compose equivalent. */
interface PlatformActions {
    /** The platform the app runs on, which decides the offered profiles and the policy help. */
    val platform: CollectorPlatform

    /** Version code of the installed app, or a sentinel on platforms without Android packages. */
    val appVersionCode: Long

    /**
     * Whether this device can create attested ML-DSA keys, which decides if the ML-DSA profiles are offered.
     * Computed once; it is cheap and has no side effects.
     */
    val mlDsaSupported: Boolean

    /**
     * Why this device cannot attest keys at all (e.g. no App Attest on the iOS simulator), or null if it can.
     * The app then shows this instead of submitting an attestation the backend can only reject.
     */
    val attestationUnavailableReason: String?

    /** Shows a short, transient message (a real Toast on Android; no-op where unsupported). */
    fun toast(message: String)

    /** Opens [url] in the system browser. */
    fun openUrl(url: String)
}

@Composable
expect fun rememberPlatformActions(): PlatformActions
