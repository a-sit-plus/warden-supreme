@file:JvmName("AndroidAttestationConfigurationJca")

package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.toPublicKey
import java.security.PublicKey
import java.time.YearMonth

/** Creates a [PatchLevel] from a `java.time` [YearMonth]. */
@JvmName("fromYearMonth")
@JvmOverloads
operator fun PatchLevel.Companion.invoke(yearMonth: YearMonth, maxFuturePatchLevelMonths: Int? = 1) =
    PatchLevel(yearMonth.year, yearMonth.month.value, maxFuturePatchLevelMonths)

/** This patch level as `java.time` [YearMonth]. */
val PatchLevel.asYearMonth: YearMonth get() = YearMonth.of(year, month)

@Deprecated("Use trustedRootOverrides with explicit hardware or software roots.")
@JvmName("overrideTrustedRootKeys")
@Suppress("DEPRECATION")
fun AndroidAttestationConfiguration.AppData.Builder.trustedRootOverrides(trustedRoots: Set<PublicKey>) =
    trustedRootOverrides(trustedRoots.map<PublicKey, TrustedRoot> { TrustedRoot.PublicKey(it.toPublicKey()) }.toSet())

/**
 * @see AndroidAttestationConfiguration.hardwareTrustedRoots
 */
@JvmName("hardwareAttestationTrustAnchorPublicKeys")
fun AndroidAttestationConfiguration.Builder.hardwareAttestationTrustAnchors(anchors: Set<PublicKey>) =
    hardwareTrustedRoots(anchors.map<PublicKey, TrustedRoot> { TrustedRoot.PublicKey(it.toPublicKey()) }.toSet())

/**
 * adds a single hardware attestation trust anchor
 * @see AndroidAttestationConfiguration.hardwareTrustedRoots
 */
@JvmName("addHardwareAttestationTrustAnchorPublicKey")
fun AndroidAttestationConfiguration.Builder.addHardwareAttestationTrustAnchor(anchor: PublicKey) =
    addHardwareTrustedRoot(TrustedRoot.PublicKey(anchor.toPublicKey()))

/**
 * @see AndroidAttestationConfiguration.softwareTrustedRoots
 */
@JvmName("softwareAttestationTrustAnchorPublicKeys")
fun AndroidAttestationConfiguration.Builder.softwareAttestationTrustAnchors(anchors: Set<PublicKey>) =
    softwareTrustedRoots(anchors.map<PublicKey, TrustedRoot> { TrustedRoot.PublicKey(it.toPublicKey()) }.toSet())

/**
 * adds a single software attestation trust anchor
 * @see AndroidAttestationConfiguration.softwareTrustedRoots
 */
@JvmName("addSoftwareAttestationTrustAnchorPublicKey")
fun AndroidAttestationConfiguration.Builder.addSoftwareAttestationTrustAnchor(anchor: PublicKey) =
    addSoftwareTrustedRoot(TrustedRoot.PublicKey(anchor.toPublicKey()))
