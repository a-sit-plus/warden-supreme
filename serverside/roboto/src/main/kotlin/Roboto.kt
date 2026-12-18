package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.KmmResult
import at.asitplus.attestation.android.engine.AndroidAttestationEngine
import at.asitplus.attestation.android.engine.RtgAttestationEngine
import at.asitplus.attestation.android.engine.SupremeAttestationEngine
import at.asitplus.attestation.android.engine.closeLoaders
import at.asitplus.attestation.android.engine.revocationCheckers
import at.asitplus.attestation.android.exceptions.*
import at.asitplus.attestation.android.exceptions.AttestationValueException
import at.asitplus.attestation.wardenVersion
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.toKmpCertificate
import kotlinx.coroutines.runBlocking
import java.security.cert.X509Certificate
import java.util.*
import java.util.concurrent.LinkedBlockingDeque
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.time.toJavaInstant
import kotlin.time.toKotlinInstant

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
    }

    private class RevocationSnapshot(
        val challenge: ByteArray,
        val revocationLists: List<ConfigWithList>,
    )

    private val revocationSnapshots = LinkedBlockingDeque<RevocationSnapshot>(100)

    internal fun rememberRevocationLists(challenge: ByteArray, revocationLists: List<ConfigWithList>) {
        if (revocationLists.isEmpty()) return
        val snapshot = RevocationSnapshot(challenge.copyOf(), revocationLists)
        if (!revocationSnapshots.offerLast(snapshot)) {
            revocationSnapshots.pollFirst()
            revocationSnapshots.offerLast(snapshot)
        }
    }

    fun revocationListsForChallenge(challenge: ByteArray): List<ConfigWithList> {
        val snapshot = revocationSnapshots.firstOrNull { it.challenge.contentEquals(challenge) } ?: return emptyList()
        revocationSnapshots.remove(snapshot)
        return snapshot.revocationLists
    }


    // Shared by all engines, so that revocation list caches and HTTP clients exist only once.
    internal val revocationCheckers = attestationConfiguration.revocationCheckers()

    private val engines =
        mutableListOf<AndroidAttestationEngine<*, *>>().apply {
            if (!attestationConfiguration.disableHardwareAttestation) add(
                if (attestationConfiguration.supremeParser)
                    SupremeAttestationEngine.Hardware(attestationConfiguration, verifyChallenge, revocationCheckers)
                else RtgAttestationEngine.Hardware(attestationConfiguration, verifyChallenge, revocationCheckers)
            )
            if (attestationConfiguration.enableSoftwareAttestation) add(
                if (attestationConfiguration.supremeParser)
                    SupremeAttestationEngine.Software(attestationConfiguration, verifyChallenge, revocationCheckers)
                else RtgAttestationEngine.Software(attestationConfiguration, verifyChallenge, revocationCheckers)
            )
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


    /**
     * **Java-Friendly method**
     *
     * Packs
     * * the current configuration
     * * the passed attestation proof
     * * the passed date
     *
     * into a serializable data structure for easy debugging
     */
    @Suppress("DEPRECATION")
    @JvmName("collectDebugInfo")
    internal fun collectDebugInfoJ(
        certificates: List<X509Certificate>,
        expectedChallenge: ByteArray,
        verificationDate: Date = Date(),
    ) = collectDebugInfoBlocking(certificates, expectedChallenge, verificationDate.toInstant().toKotlinInstant())

    /**
     * **Java-Friendly method**
     *
     * Packs
     * * the current configuration
     * * the passed attestation proof
     * * the passed date
     *
     * into a serializable data structure for easy debugging
     */
    @Suppress("DEPRECATION")
    @JvmName("collectDebugInfo")
    internal fun collectDebugInfoJ(
        certificates: List<X509Certificate>,
        expectedChallenge: ByteArray,
        verificationDate: java.time.Instant = java.time.Instant.now(),
    ) = collectDebugInfoBlocking(certificates, expectedChallenge, verificationDate.toKotlinInstant())

    /**
     * Packs
     * * the current configuration
     * * the passed attestation proof
     * * the passed date
     *
     * into a serializable data structure for easy debugging
     */
    @Deprecated(
        "Use the overload taking a Signum CertificateChain.",
        ReplaceWith("collectDebugInfo(certificates.map { it.toKmpCertificate() }, expectedChallenge, verificationDate)", "at.asitplus.signum.indispensable.toKmpCertificate"),
    )
    @JvmName("collectDebugInfoSuspending")
    suspend fun collectDebugInfo(
        certificates: List<X509Certificate>,
        expectedChallenge: ByteArray,
        verificationDate: Instant = Clock.System.now(),
    ) = collectDebugInfo(
        certificates.map { it.toKmpCertificate() },
        expectedChallenge,
        verificationDate,
    )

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
     * @return `KmmResult<List<X509Certificate>>`. Failures contain a subclass of [AndroidAttestationException]:
     * * AttestationValueException if a property fails to verify according to the current configuration
     * * RevocationException if a certificate has been revoked
     * * CertificateInvalidException if certificates fail to verify
     *
     */
    @Deprecated(
        "Use the overload taking a Signum CertificateChain.",
        ReplaceWith("verify(certificates.map { it.toKmpCertificate() }, verificationDate, expectedChallenge)", "at.asitplus.signum.indispensable.toKmpCertificate"),
    )
    @Throws(AttestationValueException::class, CertificateInvalidException::class, RevocationException::class)
    suspend fun verify(
        certificates: List<X509Certificate>,
        verificationDate: Instant = Clock.System.now(),
        expectedChallenge: ByteArray,
    ): KmmResult<List<X509Certificate>> = catching {
        verify(certificates.map { it.toKmpCertificate() }, verificationDate, expectedChallenge).getOrThrow()
        certificates
    }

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

    /**
     * Java-friendly version of [verify]
     */
    @Suppress("DEPRECATION")
    @JvmName("verifyBlocking")
    @JvmOverloads
    @Throws(AttestationValueException::class, CertificateInvalidException::class, RevocationException::class)
    internal fun verifyBlocking(
        certificates: List<X509Certificate>,
        verificationDate: java.time.Instant = Clock.System.now().toJavaInstant(),
        expectedChallenge: ByteArray
    ): KmmResult<List<X509Certificate>> =
        runBlocking { verify(certificates, verificationDate.toKotlinInstant(), expectedChallenge) }

    /**
     * Java-friendly version of [collectDebugInfo]
     */
    @Suppress("DEPRECATION")
    @JvmName("collectDebugInfoBlocking")
    @JvmOverloads
    internal fun collectDebugInfoBlocking(
    certificates: List<X509Certificate>,
    expectedChallenge: ByteArray,
    verificationDate: java.time.Instant = Clock.System.now().toJavaInstant(),
    ) = runBlocking { collectDebugInfo(certificates, expectedChallenge, verificationDate.toKotlinInstant()) }
}

/**
 * Blocking version of [Roboto.verifyAttestation]
 */
@Deprecated(
    "Use the overload taking a Signum CertificateChain.",
    ReplaceWith("verifyBlocking(certificates.map { it.toKmpCertificate() }, verificationDate, expectedChallenge)", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
@Suppress("DEPRECATION")
@Throws(AttestationValueException::class, CertificateInvalidException::class, RevocationException::class)
fun Roboto.verifyBlocking(
    certificates: List<X509Certificate>,
    verificationDate: Instant = Clock.System.now(),
    expectedChallenge: ByteArray
): KmmResult<List<X509Certificate>> = runBlocking { verify(certificates, verificationDate, expectedChallenge) }

@JvmName("verifyAttestationBlocking")
fun Roboto.verifyBlocking(
    certificates: CertificateChain,
    verificationDate: Instant = Clock.System.now(),
    expectedChallenge: ByteArray,
): KmmResult<CertificateChain> = runBlocking { verify(certificates, verificationDate, expectedChallenge) }

/**
 * Blocking version of [Roboto.collectDebugInfo]
 */
@Deprecated(
    "Use the overload taking a Signum CertificateChain.",
    ReplaceWith("collectDebugInfoBlocking(certificates.map { it.toKmpCertificate() }, expectedChallenge, verificationDate)", "at.asitplus.signum.indispensable.toKmpCertificate"),
)
@Suppress("DEPRECATION")
fun Roboto.collectDebugInfoBlocking(
    certificates: List<X509Certificate>,
    expectedChallenge: ByteArray,
    verificationDate: Instant = Clock.System.now(),
) = runBlocking { collectDebugInfo(certificates, expectedChallenge, verificationDate) }

@JvmName("collectAttestationDebugInfoBlocking")
fun Roboto.collectDebugInfoBlocking(
    certificates: CertificateChain,
    expectedChallenge: ByteArray,
    verificationDate: Instant = Clock.System.now(),
) = runBlocking { collectDebugInfo(certificates, expectedChallenge, verificationDate) }
