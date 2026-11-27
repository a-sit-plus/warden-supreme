import at.asitplus.attestation.supreme.KeyConstraints
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.warden.collector.shared.CollectorKeyType
import at.asitplus.warden.collector.shared.CollectorPlatform
import at.asitplus.warden.collector.shared.CollectorProfile
import at.asitplus.warden.collector.shared.collectorProfilesFor
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class CollectorProfileTest {

    @Test
    fun nineProfilesWithUniquePaths() {
        assertEquals(9, CollectorProfile.entries.size)
        val paths = CollectorProfile.entries.flatMap { listOf(it.challengePath, it.attestPath) }
        assertEquals(paths.size, paths.toSet().size, "paths must be unique")
        assertEquals(5, CollectorProfile.entries.count { it.keyType == CollectorKeyType.EC })
        assertEquals(4, CollectorProfile.entries.count { it.keyType == CollectorKeyType.ML_DSA_87 })
        assertTrue(CollectorProfile.entries.none { it.name.startsWith("STRONGBOX_ONLY") && it.keyType == CollectorKeyType.ML_DSA_87 })
    }

    @Test
    fun ecPathsAreThoseOfTheReleasedApp() {
        assertEquals(
            listOf(
                "/api/v1/challenge" to "/api/v1/attest",
                "/api/v1/old-factory-certs/challenge" to "/api/v1/old-factory-certs/attest",
                "/api/v1/unlocked-bootloader/challenge" to "/api/v1/unlocked-bootloader/attest",
                "/api/v1/grapheneos/challenge" to "/api/v1/grapheneos/attest",
                "/api/v1/strongbox/challenge" to "/api/v1/strongbox/attest",
            ),
            CollectorProfile.entries.filter { it.keyType == CollectorKeyType.EC }.map { it.challengePath to it.attestPath },
        )
    }

    @Test
    fun mlDsaPathsLiveUnderTheirOwnPrefix() {
        CollectorProfile.entries.filter { it.keyType == CollectorKeyType.ML_DSA_87 }.forEach {
            assertTrue(it.challengePath.startsWith("/api/v1/ml-dsa-87/"), it.challengePath)
            assertTrue(it.attestPath.startsWith("/api/v1/ml-dsa-87/"), it.attestPath)
        }
    }

    @Test
    fun labelsAndOrdering() {
        CollectorProfile.entries.forEach {
            assertTrue(it.label.endsWith(" " + it.keyType.label), it.label)
            assertTrue(it.shortLabel.endsWith(" " + it.keyType.label), it.shortLabel)
        }
        assertEquals(
            listOf(
                "DEFAULT_EC", "DEFAULT_ML_DSA_87",
                "OLD_FACTORY_CERTIFICATES_EC", "OLD_FACTORY_CERTIFICATES_ML_DSA_87",
                "UNLOCKED_BOOTLOADER_EC", "UNLOCKED_BOOTLOADER_ML_DSA_87",
                "GRAPHENE_OS_EC", "GRAPHENE_OS_ML_DSA_87",
                "STRONGBOX_ONLY_EC",
            ),
            CollectorProfile.entries.map { it.name },
        )
    }

    @Test
    fun keyTypesCarryTheirConstraints() {
        val ec = assertIs<KeyConstraints.AlgorithmParameters.EC>(CollectorKeyType.EC.keyConstraints.algorithmParameters)
        assertEquals(ECCurve.SECP_256_R_1, ec.curve)
        val mlDsa = assertIs<KeyConstraints.AlgorithmParameters.MLDSA>(CollectorKeyType.ML_DSA_87.keyConstraints.algorithmParameters)
        assertEquals(MlDsaParameterSet.ML_DSA_87, mlDsa.parameterSet)
    }

    @Test
    fun onlyTheDefaultProfilesApplyToIos() {
        assertEquals(
            listOf(CollectorProfile.DEFAULT_EC, CollectorProfile.DEFAULT_ML_DSA_87),
            CollectorProfile.entries.filter { CollectorPlatform.IOS in it.platforms },
        )
        CollectorProfile.entries.forEach { assertTrue(CollectorPlatform.ANDROID in it.platforms, it.name) }
    }

    @Test
    fun profilesAreFilteredByPlatformAndMlDsaSupport() {
        assertEquals(CollectorProfile.entries, collectorProfilesFor(CollectorPlatform.ANDROID, mlDsaSupported = true))
        assertEquals(
            CollectorProfile.entries.filter { it.keyType == CollectorKeyType.EC },
            collectorProfilesFor(CollectorPlatform.ANDROID, mlDsaSupported = false),
        )
        assertEquals(
            listOf(CollectorProfile.DEFAULT_EC, CollectorProfile.DEFAULT_ML_DSA_87),
            collectorProfilesFor(CollectorPlatform.IOS, mlDsaSupported = true),
        )
        assertEquals(listOf(CollectorProfile.DEFAULT_EC), collectorProfilesFor(CollectorPlatform.IOS, mlDsaSupported = false))
    }
}
