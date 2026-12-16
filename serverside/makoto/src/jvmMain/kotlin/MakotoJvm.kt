@file:JvmMultifileClass
@file:JvmName("MakotoKt")

package at.asitplus.attestation

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import kotlin.time.toKotlinDuration
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

/*
 * Factories of Makoto with java.time types for Kotlin callers. Java has constructors instead.
 */

/**
 * Creates a [Makoto] for Android and iOS with `java.time` types.
 *
 * @param iosAttestationConfigurationJ IOS AppAttest configuration.  See [IosAttestationConfiguration] for details.
 * @param androidAttestationConfigurationJ Configuration for Android key attestation. See [AndroidAttestationConfiguration]
 * @param verificationTimeOffsetJ allows for fine-grained clock drift compensation (this duration is added to the certificate
 * validity checks); can be negative. [AndroidAttestationConfiguration] also supports setting a verification time offset.
 * For the sake of consistency and intelligibility, **only** set this offset globally and not inside [androidAttestationConfigurationJ].
 * @param javaClock a clock to set the time of verification (used for certificate validity checks)
 */
@JvmSynthetic // Java has the constructors
fun Makoto(
    iosAttestationConfigurationJ: IosAttestationConfiguration,
    androidAttestationConfigurationJ: AndroidAttestationConfiguration,
    verificationTimeOffsetJ: java.time.Duration,
    javaClock: java.time.Clock = java.time.Clock.systemUTC(),
): Makoto = Makoto(
    androidAttestationConfiguration = androidAttestationConfigurationJ,
    iosAttestationConfiguration = iosAttestationConfigurationJ,
    clock = javaClock.toKotlinClock(),
    verificationTimeOffset = verificationTimeOffsetJ.toKotlinDuration(),
)

/**
 * Creates an Android-only [Makoto] with `java.time` types.
 *
 * @param androidAttestationConfigurationJ Configuration for Android key attestation. See [AndroidAttestationConfiguration]
 * @param verificationTimeOffsetJ allows for fine-grained clock drift compensation (this duration is added to the certificate
 * validity checks); can be negative. [AndroidAttestationConfiguration] also supports setting a verification time offset.
 * For the sake of consistency and intelligibility, **only** set this offset globally.
 * @param javaClock a clock to set the time of verification (used for certificate validity checks)
 */
@JvmSynthetic // Java has the constructors
fun Makoto(
    androidAttestationConfigurationJ: AndroidAttestationConfiguration,
    verificationTimeOffsetJ: java.time.Duration,
    javaClock: java.time.Clock = java.time.Clock.systemUTC(),
): Makoto = Makoto(
    androidAttestationConfiguration = androidAttestationConfigurationJ,
    clock = javaClock.toKotlinClock(),
    verificationTimeOffset = verificationTimeOffsetJ.toKotlinDuration(),
)

/**
 * Creates an iOS-only [Makoto] with `java.time` types.
 *
 * @param iosAttestationConfigurationJ IOS AppAttest configuration.  See [IosAttestationConfiguration] for details.
 * @param verificationTimeOffsetJ allows for fine-grained clock drift compensation (this duration is added to the certificate
 * validity checks); can be negative.
 * @param javaClock a clock to set the time of verification (used for certificate validity checks)
 */
@JvmSynthetic // Java has the constructors
fun Makoto(
    iosAttestationConfigurationJ: IosAttestationConfiguration,
    verificationTimeOffsetJ: java.time.Duration,
    javaClock: java.time.Clock = java.time.Clock.systemUTC(),
): Makoto = Makoto(
    iosAttestationConfiguration = iosAttestationConfigurationJ,
    clock = javaClock.toKotlinClock(),
    verificationTimeOffset = verificationTimeOffsetJ.toKotlinDuration(),
)
