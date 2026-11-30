package at.asitplus.warden.collector

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import platform.Foundation.NSURL
import platform.UIKit.UIApplication

@Composable
actual fun rememberPlatformActions(): PlatformActions = remember {
    object : PlatformActions {
        override val appVersionCode: Long = Long.MAX_VALUE

        // ML-DSA is to be switched on for iOS 26+ (CryptoKit Secure Enclave, already implemented in Warden) once the
        // collector round-trips on iOS; the backend currently assumes Android key attestation.
        override val mlDsaSupported: Boolean = false

        override fun toast(message: String) {
            // iOS has no toast; the iOS target here is build-only.
        }

        override fun openUrl(url: String) {
            NSURL.URLWithString(url)?.let { UIApplication.sharedApplication.openURL(it) }
        }
    }
}
