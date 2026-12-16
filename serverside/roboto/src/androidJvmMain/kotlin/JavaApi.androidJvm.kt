package at.asitplus.attestation.android

import at.asitplus.KmmResult
import at.asitplus.attestation.android.exceptions.AttestationValueException
import at.asitplus.attestation.android.exceptions.CertificateInvalidException
import at.asitplus.attestation.android.exceptions.RevocationException
import at.asitplus.catching
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.toPublicKey
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import java.math.BigInteger
import java.security.PublicKey
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.YearMonth
import java.util.Date
import javax.security.auth.x500.X500Principal
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.time.toKotlinInstant

/*
 * Everything public is for Kotlin and Java callers alike. `internal` functions with an explicit `@JvmName` are for Java callers
 * only: Kotlin does not see them, because it has suspending functions or extensions for the same purpose. Their Kotlin name is the
 * Java name with the suffix `ForJava`.
 *
 * Java methods that block where Kotlin has a suspending function are called `…Blocking`. Older names without the suffix are deprecated.
 */

actual sealed class RobotoJavaApi actual constructor() {
    private val roboto get() = this as Roboto

    /** [Roboto.collectDebugInfo] for JCA certificates. */
    @Deprecated(
        "Use the overload taking a Signum CertificateChain.",
        ReplaceWith("collectDebugInfo(certificates.map { it.toKmpCertificate() }, expectedChallenge, verificationDate)", "at.asitplus.signum.indispensable.toKmpCertificate"),
    )
    @JvmName("collectDebugInfoSuspending")
    suspend fun collectDebugInfo(
        certificates: List<X509Certificate>,
        expectedChallenge: ByteArray,
        verificationDate: Instant = Clock.System.now(),
    ): AndroidDebugAttestationStatement =
        roboto.collectDebugInfo(certificates.map { it.toKmpCertificate() }, expectedChallenge, verificationDate)

    /**
     * [Roboto.verify] for JCA certificates.
     *
     * @return the certificates passed in, or a failure as described for [Roboto.verify]
     */
    @Deprecated(
        "Use the overload taking a Signum CertificateChain.",
        ReplaceWith("verify(certificates.map { it.toKmpCertificate() }, verificationDate, expectedChallenge)", "at.asitplus.signum.indispensable.toKmpCertificate"),
    )
    @Throws(AttestationValueException::class, CertificateInvalidException::class, RevocationException::class, CancellationException::class)
    suspend fun verify(
        certificates: List<X509Certificate>,
        verificationDate: Instant = Clock.System.now(),
        expectedChallenge: ByteArray,
    ): KmmResult<List<X509Certificate>> = catching {
        roboto.verify(certificates.map { it.toKmpCertificate() }, verificationDate, expectedChallenge).getOrThrow()
        certificates
    }

    /** Blocking [Roboto.verify] for Java callers. */
    @JvmName("verifyBlocking")
    @JvmOverloads
    @Suppress("DEPRECATION")
    @Throws(AttestationValueException::class, CertificateInvalidException::class, RevocationException::class)
    internal fun verifyBlockingForJava(
        certificates: List<X509Certificate>,
        verificationDate: java.time.Instant = java.time.Instant.now(),
        expectedChallenge: ByteArray,
    ): KmmResult<List<X509Certificate>> =
        runBlocking { verify(certificates, verificationDate.toKotlinInstant(), expectedChallenge) }

    /** Blocking [Roboto.collectDebugInfo] for Java callers. */
    @JvmName("collectDebugInfoBlocking")
    @JvmOverloads
    @Suppress("DEPRECATION")
    internal fun collectDebugInfoBlockingForJava(
        certificates: List<X509Certificate>,
        expectedChallenge: ByteArray,
        verificationDate: java.time.Instant = java.time.Instant.now(),
    ): AndroidDebugAttestationStatement =
        runBlocking { collectDebugInfo(certificates, expectedChallenge, verificationDate.toKotlinInstant()) }

    /** Former name of `collectDebugInfoBlocking` for Java callers. */
    @Deprecated("This blocks. Use collectDebugInfoBlocking. This name will be hidden from Java in a future release.")
    @JvmName("collectDebugInfo")
    internal fun collectDebugInfoForJava(
        certificates: List<X509Certificate>, expectedChallenge: ByteArray, verificationDate: java.time.Instant,
    ): AndroidDebugAttestationStatement = collectDebugInfoBlockingForJava(certificates, expectedChallenge, verificationDate)

    /** Former name of `collectDebugInfoBlocking` for Java callers, taking a [Date]. */
    @Deprecated("This blocks. Use collectDebugInfoBlocking with date.toInstant(). This name will be hidden from Java in a future release.")
    @JvmName("collectDebugInfo")
    internal fun collectDebugInfoForJava(
        certificates: List<X509Certificate>, expectedChallenge: ByteArray, verificationDate: Date,
    ): AndroidDebugAttestationStatement =
        collectDebugInfoBlockingForJava(certificates, expectedChallenge, verificationDate.toInstant())
}

actual sealed class PatchLevelJavaApi actual constructor() {
    /** This patch level as `java.time` [YearMonth]. */
    val asYearMonth: YearMonth get() = (this as PatchLevel).let { YearMonth.of(it.year, it.month) }
}

actual sealed class PatchLevelJavaFactories actual constructor() {
    /** Creates a [PatchLevel] from a `java.time` [YearMonth]. */
    operator fun invoke(yearMonth: YearMonth, maxFuturePatchLevelMonths: Int? = 1): PatchLevel =
        PatchLevel(yearMonth.year, yearMonth.monthValue, maxFuturePatchLevelMonths)
}

actual sealed class ConfigurationBuilderJavaApi actual constructor() {
    private val builder get() = this as AndroidAttestationConfiguration.Builder

    /**
     * @see AndroidAttestationConfiguration.hardwareTrustedRoots
     */
    @JvmName("hardwareAttestationTrustAnchorPublicKeys")
    fun hardwareAttestationTrustAnchors(anchors: Set<PublicKey>): AndroidAttestationConfiguration.Builder =
        builder.hardwareTrustedRoots(anchors.toTrustedRoots())

    /**
     * adds a single hardware attestation trust anchor
     * @see AndroidAttestationConfiguration.hardwareTrustedRoots
     */
    @JvmName("addHardwareAttestationTrustAnchorPublicKey")
    fun addHardwareAttestationTrustAnchor(anchor: PublicKey): AndroidAttestationConfiguration.Builder =
        builder.addHardwareTrustedRoot(TrustedRoot.PublicKey(anchor.toPublicKey()))

    /**
     * @see AndroidAttestationConfiguration.softwareTrustedRoots
     */
    @JvmName("softwareAttestationTrustAnchorPublicKeys")
    fun softwareAttestationTrustAnchors(anchors: Set<PublicKey>): AndroidAttestationConfiguration.Builder =
        builder.softwareTrustedRoots(anchors.toTrustedRoots())

    /**
     * adds a single software attestation trust anchor
     * @see AndroidAttestationConfiguration.softwareTrustedRoots
     */
    @JvmName("addSoftwareAttestationTrustAnchorPublicKey")
    fun addSoftwareAttestationTrustAnchor(anchor: PublicKey): AndroidAttestationConfiguration.Builder =
        builder.addSoftwareTrustedRoot(TrustedRoot.PublicKey(anchor.toPublicKey()))
}

actual sealed class AppDataBuilderJavaApi actual constructor() {
    @Deprecated("Use trustedRootOverrides with explicit hardware or software roots.")
    @JvmName("overrideTrustedRootKeys")
    @Suppress("DEPRECATION")
    fun trustedRootOverrides(trustedRoots: Set<PublicKey>): AndroidAttestationConfiguration.AppData.Builder =
        (this as AndroidAttestationConfiguration.AppData.Builder).trustedRootOverrides(trustedRoots.toTrustedRoots())
}

private fun Set<PublicKey>.toTrustedRoots(): Set<TrustedRoot> = mapTo(linkedSetOf()) { TrustedRoot.PublicKey(it.toPublicKey()) }

actual sealed class RevocationListJavaApi actual constructor() {
    private val list get() = this as AndroidRevocationList

    fun isExpired(now: java.time.Instant): Boolean = list.isExpired(now.toKotlinInstant())

    /**
     * Checks if a device with the given serial number is either revoked or suspended.
     *
     * @param serialNumber The unique serial number of the certificate being checked.
     * @return `true` if the serial number exists in the revocation list, indicating
     *         that the device has been revoked or suspended; `false` otherwise.
     */
    fun isRevokedOrSuspended(serialNumber: BigInteger): Boolean = list.isRevokedOrSuspended(serialNumber.toHex())

    /**
     * Retrieves a revocation entry corresponding to the provided serial number.
     *
     * @param serialNumber The unique serial number of the certificate or device in `BigInteger` format.
     *                     It will be normalized before lookup.
     * @return The corresponding [AndroidRevocationList.Entry] from the revocation list if it exists, or `null` if no match is found.
     */
    fun find(serialNumber: BigInteger): AndroidRevocationList.Entry? = list.find(serialNumber.toHex())

    private fun BigInteger.toHex() = toString(16).lowercase()
}

actual sealed class RevocationEntryJavaApi actual constructor() {
    fun isExpired(now: java.time.Instant): Boolean = (this as AndroidRevocationList.Entry).isExpired(now.toKotlinInstant())
}

actual sealed interface RevocationListLoaderJavaApi {
    /**
     * Loads an [AndroidRevocationList] in a blocking manner.
     *
     * @see AndroidRevocationList.Loader.load
     */
    @Throws(Throwable::class)
    fun loadBlocking(now: Instant): AndroidRevocationList =
        (this as AndroidRevocationList.Loader).let { loader -> runBlocking { loader.load(now) } }
}

actual sealed interface TrustedRootJavaApi {
    /** [TrustedRoot.publicKey] as JCA key. JCA types are second-class: prefer [TrustedRoot.publicKey]. */
    val jcaPublicKey: PublicKey get() = (this as TrustedRoot).publicKey.toJcaPublicKey()

    /** [TrustedRoot.trustAnchor] as JCA trust anchor. JCA types are second-class: prefer [TrustedRoot.trustAnchor]. */
    val jcaTrustAnchor: TrustAnchor get() = (this as TrustedRoot).trustAnchor.toJcaTrustAnchor()
}

actual sealed class TrustedRootPublicKeyJavaApi actual constructor() {
    /** [TrustedRoot.PublicKey.caName] as JCA principal. JCA types are second-class: prefer [TrustedRoot.PublicKey.caName]. */
    val jcaCaName: X500Principal? get() = (this as TrustedRoot.PublicKey).caName?.toX500Principal()
}

actual sealed class TrustedRootCertificateJavaApi actual constructor() {
    /** [TrustedRoot.Certificate.certificate] as JCA certificate. JCA types are second-class: prefer [TrustedRoot.Certificate.certificate]. */
    val jcaCertificate: X509Certificate get() = (this as TrustedRoot.Certificate).value.toJcaCertificateBlocking()
}

actual sealed class TrustedRootJavaFactories actual constructor() {
    @Deprecated(
        "Use the factory that takes a Signum public key and name.",
        ReplaceWith(
            "TrustedRoot(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })",
            "at.asitplus.attestation.android.TrustedRoot",
            "at.asitplus.signum.indispensable.toPublicKey",
            "at.asitplus.signum.indispensable.fromAsn1",
            "at.asitplus.signum.indispensable.pki.Name",
        ),
    )
    operator fun invoke(publicKey: PublicKey, caName: X500Principal? = null): TrustedRoot.PublicKey =
        TrustedRoot.PublicKey(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })

    @Deprecated(
        "Use the factory that takes a Signum certificate.",
        ReplaceWith(
            "TrustedRoot(cert.toKmpCertificate())",
            "at.asitplus.attestation.android.TrustedRoot",
            "at.asitplus.signum.indispensable.toKmpCertificate",
        ),
    )
    operator fun invoke(cert: X509Certificate): TrustedRoot.Certificate = TrustedRoot.Certificate(cert.toKmpCertificate())
}

actual sealed class TrustedRootPublicKeyJavaFactories actual constructor() {
    @Deprecated(
        "Use the constructor that takes a Signum public key and name.",
        ReplaceWith(
            "TrustedRoot.PublicKey(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })",
            "at.asitplus.attestation.android.TrustedRoot",
            "at.asitplus.signum.indispensable.toPublicKey",
            "at.asitplus.signum.indispensable.fromAsn1",
            "at.asitplus.signum.indispensable.pki.Name",
        ),
    )
    operator fun invoke(publicKey: PublicKey, caName: X500Principal? = null): TrustedRoot.PublicKey =
        TrustedRoot.PublicKey(publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) })

    @Deprecated(
        "Use the factory that takes a Signum public key and name.",
        ReplaceWith(
            "TrustedRoot.PublicKey(publicKey.toPublicKey(), " +
                "caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity)",
            "at.asitplus.attestation.android.TrustedRoot",
            "at.asitplus.signum.indispensable.toPublicKey",
            "at.asitplus.signum.indispensable.fromAsn1",
            "at.asitplus.signum.indispensable.pki.Name",
        ),
    )
    operator fun invoke(
        publicKey: PublicKey, caName: X500Principal? = null, enforceFactoryProvisionedChainValidity: Boolean,
    ): TrustedRoot.PublicKey =
        TrustedRoot.PublicKey.AndroidSpecific(
            publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity
        )
}

actual sealed class AndroidSpecificPublicKeyJavaFactories actual constructor() {
    @Deprecated(
        "Use the constructor that takes a Signum public key and name.",
        ReplaceWith(
            "TrustedRoot.PublicKey.AndroidSpecific(publicKey.toPublicKey(), " +
                "caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity)",
            "at.asitplus.attestation.android.TrustedRoot",
            "at.asitplus.signum.indispensable.toPublicKey",
            "at.asitplus.signum.indispensable.fromAsn1",
            "at.asitplus.signum.indispensable.pki.Name",
        ),
    )
    operator fun invoke(
        publicKey: PublicKey, caName: X500Principal? = null, enforceFactoryProvisionedChainValidity: Boolean,
    ): TrustedRoot.PublicKey.AndroidSpecific =
        TrustedRoot.PublicKey.AndroidSpecific(
            publicKey.toPublicKey(), caName?.let { Name.fromAsn1(it.encoded) }, enforceFactoryProvisionedChainValidity
        )
}

actual sealed class TrustedRootCertificateJavaFactories actual constructor() {
    @Deprecated(
        "Use the constructor that takes a Signum certificate.",
        ReplaceWith(
            "TrustedRoot.Certificate(certificate.toKmpCertificate())",
            "at.asitplus.attestation.android.TrustedRoot",
            "at.asitplus.signum.indispensable.toKmpCertificate",
        ),
    )
    operator fun invoke(certificate: X509Certificate): TrustedRoot.Certificate = TrustedRoot.Certificate(certificate.toKmpCertificate())

    @Deprecated(
        "Use the factory that takes a Signum certificate.",
        ReplaceWith(
            "TrustedRoot.Certificate(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)",
            "at.asitplus.attestation.android.TrustedRoot",
            "at.asitplus.signum.indispensable.toKmpCertificate",
        ),
    )
    operator fun invoke(certificate: X509Certificate, enforceFactoryProvisionedChainValidity: Boolean): TrustedRoot.Certificate =
        TrustedRoot.Certificate.AndroidSpecific(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)
}

actual sealed class AndroidSpecificCertificateJavaFactories actual constructor() {
    @Deprecated(
        "Use the constructor that takes a Signum certificate.",
        ReplaceWith(
            "TrustedRoot.Certificate.AndroidSpecific(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)",
            "at.asitplus.attestation.android.TrustedRoot",
            "at.asitplus.signum.indispensable.toKmpCertificate",
        ),
    )
    operator fun invoke(certificate: X509Certificate, enforceFactoryProvisionedChainValidity: Boolean): TrustedRoot.Certificate.AndroidSpecific =
        TrustedRoot.Certificate.AndroidSpecific(certificate.toKmpCertificate(), enforceFactoryProvisionedChainValidity)
}

actual sealed class DebugAttestationStatementJavaFactories actual constructor() {
    @Deprecated(
        "Use the overload that takes a CertificateChain.",
        ReplaceWith(
            "AndroidDebugAttestationStatement(verifier, configuration, verificationTime, challenge, " +
                "attestationStatement.map { it.toKmpCertificate() })",
            "at.asitplus.attestation.android.AndroidDebugAttestationStatement",
            "at.asitplus.signum.indispensable.toKmpCertificate",
        ),
    )
    suspend operator fun invoke(
        verifier: Roboto, configuration: AndroidAttestationConfiguration, verificationTime: Instant,
        challenge: ByteArray, attestationStatement: List<X509Certificate>,
    ): AndroidDebugAttestationStatement = AndroidDebugAttestationStatement(
        verifier, configuration, verificationTime, challenge, attestationStatement.map { it.toKmpCertificate() },
    )
}
