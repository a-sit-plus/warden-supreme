@file:OptIn(at.asitplus.signum.indispensable.pki.ExperimentalPkiApi::class)

package at.asitplus.attestation.android.engine

import at.asitplus.KmmResult
import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.attestation.android.AttestationKeyDescription.SecurityLevel
import at.asitplus.attestation.android.ConfigWithList
import at.asitplus.attestation.android.GOOGLE_DEFAULT_HARDWARE_TRUST_ANCHORS
import at.asitplus.attestation.android.GOOGLE_SOFTWARE_TRUST_ANCHORS_UNTIL_A12
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.android.exceptions.AttestationValueException
import at.asitplus.attestation.android.exceptions.CertificateInvalidException
import at.asitplus.attestation.android.exceptions.RevocationException
import at.asitplus.attestation.android.isRemoteKeyProvisioned
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.CertificateTimeValidityException
import at.asitplus.signum.indispensable.pki.validate.AnchoredCertificateChain
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Instant

data class CertificateChainValidation(
    /**
     * The [verdict] is a [KmmResult], because encountering a revoked certificate during validation will error out.
     * Hence, we need a way to retain errors while also returning the snapshot of the revocation list(s) used for the verification.
     */
    val verdict: KmmResult<SecurityLevel?>,
    val revocationLists: List<ConfigWithList>,
)

/**
 * Validates a leaf-first Android attestation certificate chain.
 *
 * The order of checks and the resulting errors are fixed here; implementations only provide the
 * cryptographic primitives ([checkValidityAt], [checkSignedBy]), the whole-path check ([validatePath]) and the
 * [securityLevel] derivation:
 * 0. reject chains of more than [MAX_CHAIN_LENGTH] certificates, with a certificate twice, or with a self-signed
 *    certificate below the root, before any signature is verified
 * 1. resolve the root against the trust anchors and verify its signature
 * 2. resolve whether validity periods are enforced and check the root's validity
 * 3. from root to leaf: check validity and signature of each certificate, then its revocation status
 * 4. validate the whole path
 * 5. enforce remote key provisioning, if required
 */
abstract class CertChainValidator internal constructor(
    protected val attestationConfiguration: AndroidAttestationConfiguration,
    private val lazyRevocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
) : AutoCloseable {
    constructor(attestationConfiguration: AndroidAttestationConfiguration) :
        this(attestationConfiguration, attestationConfiguration.revocationCheckers())

    val revocationCheckers: List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>
        by lazyRevocationCheckers

    /**
     * Closes the revocation list loaders used by this validator (see [AndroidRevocationList.Loader.close]),
     * including their HTTP clients. The validator must not be used afterwards. Loaders that were never created are
     * not created by this call.
     *
     * Loaders shared with other validators (as within a [at.asitplus.attestation.android.Roboto]) are closed for
     * all of them.
     */
    override fun close() = lazyRevocationCheckers.closeLoaders()

    companion object {
        /** The most certificates a chain may hold. Devices send up to five; the rest is headroom. */
        const val MAX_CHAIN_LENGTH = 10
    }

    /** Throws if this certificate is not valid at [date]. */
    @Throws(Throwable::class)
    protected abstract fun Certificate.checkValidityAt(date: Instant)

    /** Throws if this certificate's signature does not verify under [issuerKey]. */
    @Throws(Throwable::class, CancellationException::class)
    protected abstract suspend fun Certificate.checkSignedBy(issuerKey: PublicKey)

    /**
     * Validates this whole chain, after the individual certificates have been checked.
     * [AnchoredCertificateChain.validationPath] runs from the root (included) to the leaf, and
     * [AnchoredCertificateChain.trustAnchor] is the anchor the root was resolved against.
     * Any failure is reported as [CertificateInvalidException] by the caller.
     */
    @Throws(Throwable::class)
    protected abstract fun AnchoredCertificateChain.validatePath(date: Instant, enforceValidity: Boolean)

    protected abstract fun CertificateChain.securityLevel(): SecurityLevel?

    @Throws(CertificateInvalidException::class, RevocationException::class, CancellationException::class)
    suspend fun CertificateChain.verify(
        verificationDate: Instant,
        actualTrustAnchors: Collection<TrustedRoot>,
        requireRKP: Boolean,
    ): CertificateChainValidation {
        var revocationLists = emptyList<ConfigWithList>()
        val verdict = catching {
            val date = Instant.fromEpochMilliseconds(verificationDate.toEpochMilliseconds())
            checkShape()
            val root = last()
            val trustedRoot = catchingUnwrapped { resolveRoot(actualTrustAnchors) }.getOrElse {
                throw it as? CertificateInvalidException ?: CertificateInvalidException.InvalidRoot(
                    root.verificationFailureMessage(date), cause = it, reason = it.reason(),
                    certificateChain = this, invalidCertificate = root,
                )
            }
            val enforceValidity = isRemoteKeyProvisioned() ||
                ((trustedRoot as? TrustedRoot.AndroidSpecific)?.enforceFactoryProvisionedChainValidity
                    ?: attestationConfiguration.enforceFactoryProvisionedChainValidity)

            if (enforceValidity) catchingUnwrapped { root.checkValidityAt(date) }.getOrElse {
                throw CertificateInvalidException.InvalidRoot(
                    root.verificationFailureMessage(date), cause = it, reason = CertificateInvalidException.Reason.TIME,
                    certificateChain = this, invalidCertificate = root,
                )
            }

            // Loaded on first use, so an unavailable list surfaces at the first revocation check, after that
            // certificate's signature check, and is then reused for the rest of the chain.
            var revocation: List<ConfigWithList>? = null
            for (index in lastIndex - 1 downTo 0) {
                val certificate = get(index)
                catchingUnwrapped {
                    if (enforceValidity && !(index == 0 && attestationConfiguration.ignoreLeafValidity))
                        certificate.checkValidityAt(date)
                    certificate.checkSignedBy(get(index + 1).publicKey)
                }.getOrElse {
                    throw CertificateInvalidException(
                        "Certificate ${certificate.tbsCertificate.serialNumber} could not be verified", cause = it,
                        reason = it.reason(), certificateChain = this, invalidCertificate = certificate,
                    )
                }
                if (revocationCheckers.isNotEmpty()) checkRevocation(certificate,
                    revocation ?: loadRevocationLists(date).also { revocation = it; revocationLists = it })
            }

            catchingUnwrapped {
                AnchoredCertificateChain(this, trustedRoot.trustAnchor).validatePath(date, enforceValidity)
            }.getOrElse {
                throw CertificateInvalidException(
                    "PKIX cert path validation failed", cause = it, reason = it.reason(),
                    certificateChain = this, invalidCertificate = null,
                )
            }

            if (requireRKP && !isRemoteKeyProvisioned()) throw AttestationValueException(
                "Certificate chain does not contain a remotely-provisioned attestation certificate",
                reason = AttestationValueException.Reason.SEC_LEVEL, expectedValue = true, actualValue = false,
            )
            securityLevel()
        }
        return CertificateChainValidation(verdict, revocationLists)
    }

    /**
     * Rejects chains that no device produces, before any signature is verified: each verified signature costs CPU, and
     * the chain comes from the client. A device's chain holds up to five certificates, so [MAX_CHAIN_LENGTH] leaves
     * headroom. Only the root may be signed by its own key. Without these checks, copies of a public root, which
     * verify under one another, would each cost a signature check.
     */
    private fun CertificateChain.checkShape() {
        if (size > MAX_CHAIN_LENGTH) throw CertificateInvalidException(
            "Certificate chain holds $size certificates, more than $MAX_CHAIN_LENGTH",
            certificateChain = this, invalidCertificate = null, reason = CertificateInvalidException.Reason.TRUST,
        )
        val encoded = map { it.asn1.toDer() }
        encoded.forEachIndexed { index, certificate ->
            if ((0 until index).any { encoded[it].contentEquals(certificate) }) throw CertificateInvalidException(
                "Certificate ${get(index).tbsCertificate.serialNumber} appears more than once in the chain",
                certificateChain = this, invalidCertificate = get(index), reason = CertificateInvalidException.Reason.TRUST,
            )
        }
        val keys = map { it.publicKey.asn1.toDer() }
        for (index in 0 until lastIndex) if (keys[index].contentEquals(keys[index + 1])) throw CertificateInvalidException(
            "Certificate ${get(index).tbsCertificate.serialNumber} is signed by its own key, but only the root may be self-signed",
            certificateChain = this, invalidCertificate = get(index), reason = CertificateInvalidException.Reason.TRUST,
        )
    }

    private suspend fun CertificateChain.resolveRoot(roots: Collection<TrustedRoot>): TrustedRoot {
        val root = last()
        val rootKey = root.publicKey.asn1.toDer()
        val trusted = roots.filterIsInstance<TrustedRoot.Certificate>().firstOrNull { root.asn1.toDer().contentEquals(it.derEncoded) }
            ?: roots.filterIsInstance<TrustedRoot.PublicKey>().firstOrNull { rootKey.contentEquals(it.derEncoded) }
            ?: throw when {
                GOOGLE_DEFAULT_HARDWARE_TRUST_ANCHORS.any { rootKey.contentEquals(it.publicKey.asn1.toDer()) } ->
                    CertificateInvalidException.OtherMatchingRoot(
                        "No matching root certificate. Found a default HARDWARE Root", certificateChain = this,
                        invalidCertificate = root, rootCertStage = CertificateInvalidException.OtherMatchingRoot.Stage.HARDWARE,
                    )

                GOOGLE_SOFTWARE_TRUST_ANCHORS_UNTIL_A12.any { rootKey.contentEquals(it.publicKey.asn1.toDer()) } ->
                    CertificateInvalidException.OtherMatchingRoot(
                        "No matching root certificate. Found a default SOFTWARE (pre-Android-13) Root", certificateChain = this,
                        invalidCertificate = root, rootCertStage = CertificateInvalidException.OtherMatchingRoot.Stage.SOFTWARE,
                    )

                else -> CertificateInvalidException.NoMatchingRoot(
                    "No matching root certificate. Found an unknown Root", certificateChain = this, invalidCertificate = root,
                )
            }
        root.checkSignedBy(trusted.publicKey)
        return trusted
    }

    private suspend fun loadRevocationLists(date: Instant): List<ConfigWithList> = catchingUnwrapped {
        revocationCheckers.map { (config, loader) -> ConfigWithList(config, loader.load(date)) }
    }.getOrElse { throw RevocationException.ListUnavailable("Could not init revocation list", it) }

    private fun CertificateChain.checkRevocation(certificate: Certificate, lists: List<ConfigWithList>) {
        val serial = certificate.tbsCertificate.serialNumber.toString(16).lowercase()
        lists.forEach { snapshot ->
            snapshot.list.find(serial)?.let { entry ->
                throw RevocationException.Revoked(
                    "Certificate ${certificate.tbsCertificate.serialNumber} revoked", certificateChain = this,
                    revokedCertificate = certificate, entry = entry,
                )
            }
        }
    }

    private fun Throwable.reason(): CertificateInvalidException.Reason =
        if (generateSequence(this) { it.cause }.any { isTimeFailure(it) }) CertificateInvalidException.Reason.TIME
        else CertificateInvalidException.Reason.TRUST

    /**
     * Whether [throwable], raised by one of the checks of this validator, reports a certificate outside its validity
     * period. Implementations whose checks raise other exception types for this extend it.
     */
    protected open fun isTimeFailure(throwable: Throwable): Boolean = throwable is CertificateTimeValidityException

    private fun Certificate.verificationFailureMessage(date: Instant): String =
        "could not verify root certificate (valid from: ${tbsCertificate.validFrom.toDiagnosticString()} " +
            "to ${tbsCertificate.validUntil.toDiagnosticString()}), verification date: ${date.toDiagnosticString()}"
}

/**
 * Renders [this] for diagnostic messages. The JVM and Android keep the legacy `java.util.Date` rendering
 * (local time zone), other targets use ISO 8601.
 */
internal expect fun Instant.toDiagnosticString(): String

internal fun AndroidAttestationConfiguration.revocationCheckers() = lazy { revocation.map { it to it.createLoader() } }

/**
 * Closes the loaders, if they were ever created. All of them are closed even if some fail to; the first failure is then
 * thrown, with the others suppressed.
 */
internal fun Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>.closeLoaders() {
    if (!isInitialized()) return
    value.mapNotNull { (_, loader) -> catchingUnwrapped { loader.close() }.exceptionOrNull() }
        .reduceOrNull { first, next -> first.apply { if (next !== first) addSuppressed(next) } }
        ?.let { throw it }
}
