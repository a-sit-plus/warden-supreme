@file:JvmMultifileClass
@file:JvmName("RobotoKt")

package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.KmmResult
import at.asitplus.attestation.android.engine.AndroidAttestationEngine
import at.asitplus.attestation.android.engine.closeLoaders
import at.asitplus.attestation.android.engine.revocationCheckers
import at.asitplus.attestation.android.exceptions.AttestationValueException // supreme-common has one in this package, which beats a star import
import at.asitplus.attestation.android.exceptions.*
import at.asitplus.attestation.wardenVersion
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.jvm.JvmMultifileClass
import kotlin.jvm.JvmName
import kotlin.jvm.JvmOverloads
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * The object identifier containing the remote key provisioning extension.
 */
const val OID_RKP = "1.3.6.1.4.1.11129.2.1.30"


/**
 * Verifies an Android attestation with the engines enabled in [attestationConfiguration].
 *
 * When multiple engines are enabled, verification succeeds if any one engine accepts the attestation. In particular,
 * enabling software attestation accepts software-only attestations as a fallback even while hardware attestation remains
 * enabled. Keep software attestation disabled when hardware backing is required.
 */
class Roboto
@JvmOverloads
constructor(
    val attestationConfiguration: AndroidAttestationConfiguration,
    private val verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean = { expected, actual -> expected contentEquals actual }
) : AutoCloseable {
    companion object Companion {

        /**
         * Version String of the current Warden Supreme release
         */
        val version: String = wardenVersion

        private const val MAX_REVOCATION_SNAPSHOTS = 100
    }

    private class RevocationSnapshot(
        val challenge: ByteArray,
        val revocationLists: List<ConfigWithList>,
    )

    // The latest snapshots, oldest first. Updated by compare-and-set on immutable lists, so it is safe to use from
    // several threads without locking.
    @OptIn(ExperimentalAtomicApi::class)
    private val revocationSnapshots = AtomicReference(emptyList<RevocationSnapshot>())

    @OptIn(ExperimentalAtomicApi::class)
    internal fun rememberRevocationLists(challenge: ByteArray, revocationLists: List<ConfigWithList>) {
        if (revocationLists.isEmpty()) return
        val snapshot = RevocationSnapshot(challenge.copyOf(), revocationLists)
        while (true) {
            val current = revocationSnapshots.load()
            if (revocationSnapshots.compareAndSet(current, (current + snapshot).takeLast(MAX_REVOCATION_SNAPSHOTS))) return
        }
    }

    @OptIn(ExperimentalAtomicApi::class)
    fun revocationListsForChallenge(challenge: ByteArray): List<ConfigWithList> {
        while (true) {
            val current = revocationSnapshots.load()
            val snapshot = current.firstOrNull { it.challenge.contentEquals(challenge) } ?: return emptyList()
            if (revocationSnapshots.compareAndSet(current, current - snapshot)) return snapshot.revocationLists
        }
    }


    // Shared by all engines, so that revocation list caches and HTTP clients exist only once.
    internal val revocationCheckers = attestationConfiguration.revocationCheckers()

    private val engines =
        mutableListOf<AndroidAttestationEngine<*, *>>().apply {
            if (!attestationConfiguration.disableHardwareAttestation)
                add(createEngine(software = false, attestationConfiguration, verifyChallenge, revocationCheckers))
            if (attestationConfiguration.enableSoftwareAttestation)
                add(createEngine(software = true, attestationConfiguration, verifyChallenge, revocationCheckers))
        }

    /**
     * Closes the revocation list loaders created from [attestationConfiguration] (see
     * [AndroidRevocationList.Loader.close]), including their HTTP clients.
     *
     * A [Roboto] is meant to be created once and used for the lifetime of a service. Call this when the service stops.
     * This instance must not be used for verification afterwards. It may be called more than once.
     */
    override fun close() = revocationCheckers.closeLoaders()

    init {
        if (engines.isEmpty()) throw ConfigurationException("Neither hardware nor software attestation enabled")
        // Fail fast on misconfiguration (e.g., missing trust anchors) instead of deferring to first verification call.
        engines.forEach { it.trustAnchors }
    }


    suspend fun collectDebugInfo(
        certificates: CertificateChain,
        expectedChallenge: ByteArray,
        verificationDate: Instant = Clock.System.now(),
    ) = AndroidDebugAttestationStatement(
        this, attestationConfiguration, verificationDate, expectedChallenge, certificates,
    )

    /**
     * Verifies Android Key attestation Implements in accordance with https://developer.android.com/training/articles/security-key-attestation.
     * Checks are performed according to the properties set in the [attestationConfiguration].
     *
     * @See [AndroidAttestationConfiguration] for details on what is and is not checked.
     *
     *
     * @return `KmmResult<CertificateChain>`. Failures contain a subclass of [AndroidAttestationException]:
     * * AttestationValueException if a property fails to verify according to the current configuration
     * * RevocationException if a certificate has been revoked
     * * CertificateInvalidException if certificates fail to verify
     *
     */
    @JvmName("verifyAttestation")
    suspend fun verify(
        certificates: CertificateChain,
        verificationDate: Instant = Clock.System.now(),
        expectedChallenge: ByteArray
    ): KmmResult<CertificateChain> = catching {
        var revocationLists = emptyList<ConfigWithList>()
        val results = engines.map {
            catchingUnwrapped {
                it.verifyAttestation(
                    certificates,
                    verificationDate,
                    expectedChallenge,
                ) { revocationLists = it }
            }
        }
        rememberRevocationLists(expectedChallenge, revocationLists)
        if (results.filter { it.isFailure }.size == engines.size) {
            //if time is off, then we need to treat is separately
            results.firstOrNull {
                (it.exceptionOrNull() is CertificateInvalidException &&
                        (it.exceptionOrNull() as CertificateInvalidException).reason == CertificateInvalidException.Reason.TIME)
                        || (it.exceptionOrNull() is RevocationException)
            }?.exceptionOrNull()?.let { throw it }

            throw results.asReversed()
                .mapNotNull { it.exceptionOrNull() }
                .firstOrNull { it !is CertificateInvalidException.OtherMatchingRoot }
                ?: results.last().exceptionOrNull()!!
        } else certificates
    }

    /** Blocking [verify] for Java callers. */
    @JvmName("verifyBlocking")
    @JvmOverloads
    @Throws(AttestationValueException::class, CertificateInvalidException::class, RevocationException::class)
    internal fun verifyBlockingForJava(
        certificates: List<JavaCertificate>,
        verificationDate: JavaInstant = javaInstantNow(),
        expectedChallenge: ByteArray,
    ): KmmResult<List<JavaCertificate>> = verifyForJava(certificates, verificationDate.toKotlin(), expectedChallenge)

    /** Blocking [collectDebugInfo] for Java callers. */
    @JvmName("collectDebugInfoBlocking")
    @JvmOverloads
    internal fun collectDebugInfoBlockingForJava(
        certificates: List<JavaCertificate>,
        expectedChallenge: ByteArray,
        verificationDate: JavaInstant = javaInstantNow(),
    ): AndroidDebugAttestationStatement = collectDebugInfoForJava(certificates, expectedChallenge, verificationDate.toKotlin())

    /** Blocking [collectDebugInfo] for Java callers. */
    @JvmName("collectDebugInfo")
    internal fun collectDebugInfoForJavaAt(
        certificates: List<JavaCertificate>, expectedChallenge: ByteArray, verificationDate: JavaInstant,
    ): AndroidDebugAttestationStatement = collectDebugInfoForJava(certificates, expectedChallenge, verificationDate.toKotlin())

    /** Blocking [collectDebugInfo] for Java callers. */
    @JvmName("collectDebugInfo")
    internal fun collectDebugInfoForJavaAt(
        certificates: List<JavaCertificate>, expectedChallenge: ByteArray, verificationDate: JavaDate,
    ): AndroidDebugAttestationStatement = collectDebugInfoForJava(certificates, expectedChallenge, verificationDate.toKotlin())
}

/**
 * Creates the engine verifying hardware or [software] attestations. Only the JVM has the RTG engine and honours
 * [AndroidAttestationConfiguration.supremeParser]; other targets always use the Supreme engine.
 */
internal expect fun createEngine(
    software: Boolean,
    configuration: AndroidAttestationConfiguration,
    verifyChallenge: (expected: ByteArray, actual: ByteArray) -> Boolean,
    revocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
): AndroidAttestationEngine<*, *>
