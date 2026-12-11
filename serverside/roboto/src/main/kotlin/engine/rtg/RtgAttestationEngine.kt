package at.asitplus.attestation.android.engine

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.attestation.android.AttestationKeyDescription.SecurityLevel
import at.asitplus.attestation.android.AuthorizationList.RootOfTrust.VerifiedBootState
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import com.google.android.attestation.AttestationApplicationId
import com.google.android.attestation.AuthorizationList
import com.google.android.attestation.ParsedAttestationRecord
import com.google.android.attestation.RootOfTrust
import com.ionspin.kotlin.bignum.integer.BigInteger
import kotlin.jvm.optionals.getOrNull
import kotlin.time.Instant
import kotlin.time.toKotlinInstant

/**
 * Android attestation engine as reliable as a radioisotope thermoelectric generator (RTG).
 * Uses the legacy attestation parser from Google, patched for resilience
 */
sealed class RtgAttestationEngine(
    attestationConfiguration: AndroidAttestationConfiguration,
    verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean,
    hardware: Boolean,
    revocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
) : AndroidAttestationEngine<ParsedAttestationRecord, AuthorizationList>(attestationConfiguration, verifyChallenge, hardware) {

    override val certChainValidator = JcaCertChainValidator(attestationConfiguration, revocationCheckers)

    override val CertificateChain.attestationRecord: ParsedAttestationRecord
        get() = ParsedAttestationRecord.createParsedAttestationRecord(map { it.toJcaCertificateBlocking() })

    override val ParsedAttestationRecord.attestationSecLevel: SecurityLevel
        get() = attestationSecurityLevel().toSecurityLevel()

    override val ParsedAttestationRecord.challenge: ByteArray
        get() = this.attestationChallenge().toByteArray()

    override val ParsedAttestationRecord.createdAt: Instant?
        get() = (teeEnforced().creationDateTime().getOrNull() ?: softwareEnforced().creationDateTime()
            .getOrNull())?.toKotlinInstant()

    override val ParsedAttestationRecord.keymasterSecLevel: SecurityLevel
        get() = keymasterSecurityLevel().toSecurityLevel()

    private fun ParsedAttestationRecord.SecurityLevel.toSecurityLevel(): SecurityLevel = when (this) {
        ParsedAttestationRecord.SecurityLevel.SOFTWARE -> SecurityLevel.SOFTWARE
        ParsedAttestationRecord.SecurityLevel.TRUSTED_ENVIRONMENT -> SecurityLevel.TRUSTED_ENVIRONMENT
        ParsedAttestationRecord.SecurityLevel.STRONG_BOX -> SecurityLevel.STRONGBOX
    }

    override val AuthorizationList.androidVersion: Result<BigInteger>?
        get() = catchingUnwrapped { BigInteger(osVersion().get()) }

    override val AuthorizationList.appIdForDiagnostics: AttestationApplicationId?
        get() = catchingUnwrapped { attestationApplicationId().get() }.getOrNull()

    @Throws(Throwable::class)
    override fun AuthorizationList.findMatchingPackageVersions(packageName: String): List<UInt> =
        attestationApplicationId().get().packageInfos().filter { it.packageName() == packageName }
            .map { it.version().toUInt() }

    override val AuthorizationList.verifiedBootState: VerifiedBootState?
        get() = when (catchingUnwrapped { rootOfTrust().get() }.getOrNull()?.verifiedBootState()) {
            RootOfTrust.VerifiedBootState.VERIFIED -> VerifiedBootState.Verified
            RootOfTrust.VerifiedBootState.SELF_SIGNED -> VerifiedBootState.SelfSigned
            RootOfTrust.VerifiedBootState.UNVERIFIED -> VerifiedBootState.Unverified
            RootOfTrust.VerifiedBootState.FAILED -> VerifiedBootState.Failed
            null -> null
        }

    override val AuthorizationList.verifiedBootKeyDigest: ByteArray?
        get() = catchingUnwrapped {  rootOfTrust()?.get()}.getOrNull()?.verifiedBootKey()?.toByteArray()

    override val AuthorizationList.hasRootOfTrust: Boolean get() = rootOfTrust() != null

    override val AuthorizationList.isDeviceLocked: Boolean
        get() = catchingUnwrapped {
            rootOfTrust().get().deviceLocked()
        }.getOrElse { false }

    override val AuthorizationList.operatingSystemPatchLevel: kotlinx.datetime.YearMonth?
        get() = catchingUnwrapped {
            osPatchLevel().get().let {
                kotlinx.datetime.YearMonth(it.year, it.monthValue)
            }
        }.getOrNull()

    override val AuthorizationList.rollbackResistant: Boolean get() = rollbackResistance()

    @get:Throws(Throwable::class)
    override val AuthorizationList.signerFingerprints: Set<ByteArray>?
        get() = attestationApplicationId().get().signatureDigests().map { it.toByteArray() }.toSet()


    class Hardware internal constructor(
        attestationConfiguration: AndroidAttestationConfiguration,
        verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean,
        revocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
    ) : RtgAttestationEngine(attestationConfiguration, verifyChallenge, hardware = true, revocationCheckers) {
        constructor(
            attestationConfiguration: AndroidAttestationConfiguration,
            verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean,
        ) : this(attestationConfiguration, verifyChallenge, attestationConfiguration.revocationCheckers())
    }

    class Software internal constructor(
        attestationConfiguration: AndroidAttestationConfiguration,
        verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean,
        revocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
    ) : RtgAttestationEngine(attestationConfiguration, verifyChallenge, hardware = false, revocationCheckers) {
        constructor(
            attestationConfiguration: AndroidAttestationConfiguration,
            verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean,
        ) : this(attestationConfiguration, verifyChallenge, attestationConfiguration.revocationCheckers())
    }
}
