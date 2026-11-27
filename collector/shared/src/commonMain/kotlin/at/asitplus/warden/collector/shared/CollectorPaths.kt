package at.asitplus.warden.collector.shared

import at.asitplus.attestation.supreme.KeyConstraints
import at.asitplus.attestation.supreme.WardenDefaults
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import kotlinx.serialization.Serializable

/**
 * Contract shared between the collector app (client) and the collector backend (verifier).
 *
 * Keeping the endpoint paths here guarantees both sides agree, since
 * [at.asitplus.warden.collector.shared] depends on `supreme-common`, the app adds `supreme-client`
 * and the backend adds `supreme-verifier`.
 *
 * Both sides use real system time; the verifier's default `verificationTimeOffset` leeway absorbs
 * normal client/server clock skew.
 */
object CollectorPaths {

    /** GET endpoint the app fetches the attestation challenge from. */
    const val CHALLENGE_PATH: String = "/api/v1/challenge"

    /** GET endpoint exposing the version code of the bundled Android app. */
    const val VERSION_PATH: String = "/api/v1/version"

    /** Download path of the release APK embedded in the backend. */
    const val DOWNLOAD_PATH: String = "/collector.apk"

    /** POST endpoint the app submits the attestation proof to (embedded in the challenge by the backend). */
    const val ATTEST_PATH: String = "/api/v1/attest"

    const val GET_STATEMENTS_PATH: String = "/api/v2/debug-statements"
    const val DEBUG_STATEMENTS_ARCHIVE_PATH: String = "/debug-statements.zip"

    const val ROOT_PATH: String = "/"
    const val HEALTH_PATH: String = "/health"
    const val FAVICON_PATH: String = "/favicon.png"
    const val LOGO_PATH: String = "/logo.png"
    const val STYLESHEET_PATH: String = "/collector.css"
    const val APK_QR_PATH: String = "/collector-apk-qr.svg"
    const val FILES_PATH: String = "/files"

    const val OLD_FACTORY_CERTIFICATES_CHALLENGE_PATH: String = "/api/v1/old-factory-certs/challenge"
    const val OLD_FACTORY_CERTIFICATES_ATTEST_PATH: String = "/api/v1/old-factory-certs/attest"
    const val UNLOCKED_BOOTLOADER_CHALLENGE_PATH: String = "/api/v1/unlocked-bootloader/challenge"
    const val UNLOCKED_BOOTLOADER_ATTEST_PATH: String = "/api/v1/unlocked-bootloader/attest"
    const val GRAPHENE_OS_CHALLENGE_PATH: String = "/api/v1/grapheneos/challenge"
    const val GRAPHENE_OS_ATTEST_PATH: String = "/api/v1/grapheneos/attest"
    const val STRONGBOX_ONLY_CHALLENGE_PATH: String = "/api/v1/strongbox/challenge"
    const val STRONGBOX_ONLY_ATTEST_PATH: String = "/api/v1/strongbox/attest"

    const val ML_DSA_87_CHALLENGE_PATH: String = "/api/v1/ml-dsa-87/challenge"
    const val ML_DSA_87_ATTEST_PATH: String = "/api/v1/ml-dsa-87/attest"
    const val ML_DSA_87_OLD_FACTORY_CERTIFICATES_CHALLENGE_PATH: String = "/api/v1/ml-dsa-87/old-factory-certs/challenge"
    const val ML_DSA_87_OLD_FACTORY_CERTIFICATES_ATTEST_PATH: String = "/api/v1/ml-dsa-87/old-factory-certs/attest"
    const val ML_DSA_87_UNLOCKED_BOOTLOADER_CHALLENGE_PATH: String = "/api/v1/ml-dsa-87/unlocked-bootloader/challenge"
    const val ML_DSA_87_UNLOCKED_BOOTLOADER_ATTEST_PATH: String = "/api/v1/ml-dsa-87/unlocked-bootloader/attest"
    const val ML_DSA_87_GRAPHENE_OS_CHALLENGE_PATH: String = "/api/v1/ml-dsa-87/grapheneos/challenge"
    const val ML_DSA_87_GRAPHENE_OS_ATTEST_PATH: String = "/api/v1/ml-dsa-87/grapheneos/attest"

    /** Browser script of the collected-attestations report (renders the "Key" column). */
    const val REPORT_SCRIPT_PATH: String = "/collector-report.js"
}

/** The type of key a [CollectorProfile] requests, as conveyed by its challenge's key constraints. */
enum class CollectorKeyType(
    /** Suffix of the profile labels. */
    val label: String,
    val keyConstraints: KeyConstraints,
) {
    /** ECDSA on P-256; what every collector profile requested before ML-DSA support. */
    EC("EC", WardenDefaults.KeyConstraints.p256Signer),

    /** ML-DSA-87; requires Android 17 (API 37) with KeyMint 5, or iOS 26 with a Secure Enclave. */
    ML_DSA_87("ML-DSA-87", KeyConstraints(KeyConstraints.AlgorithmParameters.MLDSA(MlDsaParameterSet.ML_DSA_87))),
}

/** The platform an attestation comes from: Android key attestation or Apple App Attest. */
@Serializable
enum class CollectorPlatform(val label: String) {
    ANDROID("Android"),
    IOS("iOS"),
}

private val ALL_PLATFORMS = setOf(CollectorPlatform.ANDROID, CollectorPlatform.IOS)
private val ANDROID_ONLY = setOf(CollectorPlatform.ANDROID)

private const val DEFAULT_DESCRIPTION = "Requires timely certificate chains, a locked bootloader, and OEM verified boot."
private const val OLD_FACTORY_CERTIFICATES_DESCRIPTION = "Accepts expired factory-provisioned certificate chains, but otherwise keeps the default policy."
private const val UNLOCKED_BOOTLOADER_DESCRIPTION = "Accepts expired factory-provisioned chains and unlocked bootloaders; verified boot state and boot-key checks are skipped."
private const val ML_DSA_87_SENTENCE = " The attested key is an ML-DSA-87 (post-quantum) signing key."

/**
 * Every attestation profile the collector offers: a verification policy combined with the type of key to attest.
 *
 * The app and the backend both compile this list in, so they always agree; the backend publishes nothing. The EC
 * entries keep the paths of the released app, so installed APKs keep working. There is no StrongBox-only ML-DSA
 * profile, since ML-DSA keys are never requested in StrongBox.
 *
 * Only the default profiles apply to iOS: the other policies relax or tighten Android-specific checks (factory
 * certificates, bootloader, verified boot keys, StrongBox), which App Attest does not have. [platforms] lists where a
 * profile is offered; the backend rejects attestations from other platforms.
 */
enum class CollectorProfile(
    val label: String,
    val shortLabel: String,
    val description: String,
    val keyType: CollectorKeyType,
    val challengePath: String,
    val attestPath: String,
    /** The platforms this profile applies to. */
    val platforms: Set<CollectorPlatform> = ANDROID_ONLY,
) {
    DEFAULT_EC(
        "Default EC",
        "Default · EC",
        DEFAULT_DESCRIPTION,
        CollectorKeyType.EC,
        CollectorPaths.CHALLENGE_PATH,
        CollectorPaths.ATTEST_PATH,
        ALL_PLATFORMS,
    ),
    DEFAULT_ML_DSA_87(
        "Default ML-DSA-87",
        "Default · ML-DSA-87",
        DEFAULT_DESCRIPTION + ML_DSA_87_SENTENCE,
        CollectorKeyType.ML_DSA_87,
        CollectorPaths.ML_DSA_87_CHALLENGE_PATH,
        CollectorPaths.ML_DSA_87_ATTEST_PATH,
        ALL_PLATFORMS,
    ),
    OLD_FACTORY_CERTIFICATES_EC(
        "Trust old factory certs EC",
        "Old certs · EC",
        OLD_FACTORY_CERTIFICATES_DESCRIPTION,
        CollectorKeyType.EC,
        CollectorPaths.OLD_FACTORY_CERTIFICATES_CHALLENGE_PATH,
        CollectorPaths.OLD_FACTORY_CERTIFICATES_ATTEST_PATH,
    ),
    OLD_FACTORY_CERTIFICATES_ML_DSA_87(
        "Trust old factory certs ML-DSA-87",
        "Old certs · ML-DSA-87",
        OLD_FACTORY_CERTIFICATES_DESCRIPTION + ML_DSA_87_SENTENCE,
        CollectorKeyType.ML_DSA_87,
        CollectorPaths.ML_DSA_87_OLD_FACTORY_CERTIFICATES_CHALLENGE_PATH,
        CollectorPaths.ML_DSA_87_OLD_FACTORY_CERTIFICATES_ATTEST_PATH,
    ),
    UNLOCKED_BOOTLOADER_EC(
        "Unlocked Bootloader EC",
        "Unlocked · EC",
        UNLOCKED_BOOTLOADER_DESCRIPTION,
        CollectorKeyType.EC,
        CollectorPaths.UNLOCKED_BOOTLOADER_CHALLENGE_PATH,
        CollectorPaths.UNLOCKED_BOOTLOADER_ATTEST_PATH,
    ),
    UNLOCKED_BOOTLOADER_ML_DSA_87(
        "Unlocked Bootloader ML-DSA-87",
        "Unlocked · ML-DSA-87",
        UNLOCKED_BOOTLOADER_DESCRIPTION + ML_DSA_87_SENTENCE,
        CollectorKeyType.ML_DSA_87,
        CollectorPaths.ML_DSA_87_UNLOCKED_BOOTLOADER_CHALLENGE_PATH,
        CollectorPaths.ML_DSA_87_UNLOCKED_BOOTLOADER_ATTEST_PATH,
    ),
    GRAPHENE_OS_EC(
        "Strongbox-only and GrapheneOS EC",
        "GrapheneOS · EC",
        "Accepts only strongbox-capable devices, but trusts expired factory-provisioned chains and locked devices using OEM verified boot or a pinned GrapheneOS verified boot key.",
        CollectorKeyType.EC,
        CollectorPaths.GRAPHENE_OS_CHALLENGE_PATH,
        CollectorPaths.GRAPHENE_OS_ATTEST_PATH,
    ),
    GRAPHENE_OS_ML_DSA_87(
        "GrapheneOS ML-DSA-87",
        "GrapheneOS · ML-DSA-87",
        "Trusts expired factory-provisioned chains and locked devices using OEM verified boot or a pinned GrapheneOS verified boot key. StrongBox is not required." + ML_DSA_87_SENTENCE,
        CollectorKeyType.ML_DSA_87,
        CollectorPaths.ML_DSA_87_GRAPHENE_OS_CHALLENGE_PATH,
        CollectorPaths.ML_DSA_87_GRAPHENE_OS_ATTEST_PATH,
    ),
    STRONGBOX_ONLY_EC(
        "StrongBox only EC",
        "StrongBox · EC",
        "Uses the default policy and additionally requires the attested key to be backed by StrongBox.",
        CollectorKeyType.EC,
        CollectorPaths.STRONGBOX_ONLY_CHALLENGE_PATH,
        CollectorPaths.STRONGBOX_ONLY_ATTEST_PATH,
    ),
}

/**
 * The profiles the app offers on [platform], in declaration order: those that apply to [platform], and of them the
 * ML-DSA ones only if the device can create attested ML-DSA keys ([mlDsaSupported]).
 */
fun collectorProfilesFor(platform: CollectorPlatform, mlDsaSupported: Boolean): List<CollectorProfile> =
    CollectorProfile.entries.filter {
        platform in it.platforms && (mlDsaSupported || it.keyType == CollectorKeyType.EC)
    }
