package at.asitplus.warden.collector

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.net.Uri
import android.widget.Toast
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import at.asitplus.warden.collector.shared.CollectorPlatform

@Composable
actual fun rememberPlatformActions(): PlatformActions {
    val context = LocalContext.current
    return remember(context) {
        object : PlatformActions {
            override val platform = CollectorPlatform.ANDROID

            override val attestationUnavailableReason: String? = null

            override val appVersionCode: Long =
                context.packageManager.getPackageInfo(context.packageName, 0).longVersionCode

            // ML-DSA needs Android 17 (API 37) and KeyMint 5, as KeyGenParameterSpec's documentation prescribes.
            override val mlDsaSupported: Boolean =
                Build.VERSION.SDK_INT >= ANDROID_17_API_LEVEL &&
                        context.packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, KEYMINT_5_FEATURE_VERSION)

            override fun toast(message: String) {
                Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
            }

            override fun openUrl(url: String) {
                context.startActivity(
                    Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }
        }
    }
}

/** Android 17; the app still compiles against API 36. */
private const val ANDROID_17_API_LEVEL = 37

/** [PackageManager.FEATURE_HARDWARE_KEYSTORE] version of KeyMint 5. */
private const val KEYMINT_5_FEATURE_VERSION = 500
