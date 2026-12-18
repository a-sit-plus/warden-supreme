package at.asitplus.warden.collector

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.sign.mldsa.isSupportedByCryptoKit
import at.asitplus.warden.collector.shared.CollectorPlatform
import platform.DeviceCheck.DCAppAttestService
import platform.Foundation.NSURL
import platform.UIKit.UIApplication

@Composable
actual fun rememberPlatformActions(): PlatformActions = remember {
    object : PlatformActions {
        override val platform = CollectorPlatform.IOS

        override val appVersionCode: Long = Long.MAX_VALUE

        // Attested ML-DSA keys are CryptoKit Secure Enclave keys: iOS 26 and later, on devices with a Secure Enclave.
        override val mlDsaSupported: Boolean =
            MlDsaParameterSet.ML_DSA_87.isSupportedByCryptoKit(secureEnclave = true)

        // The simulator (and some older devices) cannot attest App Attest keys; Supreme would create the key without
        // attestation, which the backend rejects.
        override val attestationUnavailableReason: String? =
            if (DCAppAttestService.sharedService.isSupported()) null
            else "App Attest is unavailable on this device. It needs a real iPhone or iPad, not the simulator."

        override fun toast(message: String) {
            // iOS has no toast.
        }

        override fun openUrl(url: String) {
            NSURL.URLWithString(url)?.let { UIApplication.sharedApplication.openURL(it) }
        }
    }
}
