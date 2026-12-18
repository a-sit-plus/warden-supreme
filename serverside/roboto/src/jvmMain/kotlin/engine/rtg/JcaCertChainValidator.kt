@file:OptIn(at.asitplus.signum.indispensable.pki.ExperimentalPkiApi::class)

package at.asitplus.attestation.android.engine

import at.asitplus.attestation.android.*
import at.asitplus.attestation.android.AttestationKeyDescription.SecurityLevel
import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.validate.AnchoredCertificateChain
import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toKmpCertificate
import com.android.keyattestation.verifier.SecurityLevel as JvmSecurityLevel
import com.android.keyattestation.verifier.provider.KeyAttestationCertPath
import com.android.keyattestation.verifier.provider.KeyAttestationProvider
import java.security.Security
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.PKIXParameters
import java.security.cert.X509Certificate
import java.util.Date
import kotlin.time.Instant
import kotlin.time.toKotlinInstant

/** Validates Android attestation chains using the JCA and Google's `KeyAttestation` cert path validator. */
class JcaCertChainValidator : CertChainValidator {

    constructor(attestationConfiguration: AndroidAttestationConfiguration) : super(attestationConfiguration)

    internal constructor(
        attestationConfiguration: AndroidAttestationConfiguration,
        revocationCheckers: Lazy<List<Pair<AndroidRevocationList.Loader.Configuration<*>, AndroidRevocationList.Loader>>>,
    ) : super(attestationConfiguration, revocationCheckers)

    companion object {
        init {
            Security.addProvider(KeyAttestationProvider())
        }
    }

    private val keyAttestationCertPathValidator = CertPathValidator.getInstance("KeyAttestation")

    /** Java certificate compatibility boundary. */
    @Deprecated("Use verify with a Signum certificate chain.")
    suspend fun List<X509Certificate>.verifyCertificateChain(
        verificationDate: Date,
        actualTrustAnchors: Collection<TrustedRoot>,
        requireRKP: Boolean,
    ): CertificateChainValidation = catching { map { it.toKmpCertificate() } }.fold(
        onSuccess = { it.verify(verificationDate.toInstant().toKotlinInstant(), actualTrustAnchors, requireRKP) },
        onFailure = { CertificateChainValidation(KmmResult.failure(it), emptyList()) },
    )

    override fun Certificate.checkValidityAt(date: Instant) =
        toJcaCertificateBlocking().checkValidity(Date(date.toEpochMilliseconds()))

    override suspend fun Certificate.checkSignedBy(issuerKey: PublicKey) =
        toJcaCertificateBlocking().verify(issuerKey.toJcaPublicKey())

    /** Double-checks against Google's validator to rule out manipulations of the certificate chain. */
    override fun AnchoredCertificateChain.validatePath(date: Instant, enforceValidity: Boolean) {
        // Google's validator expects the leaf-first chain including the root.
        val chain = validationPath.toList().asReversed().map { it.toJcaCertificateBlocking() }
        // The KeyAttestation validator always checks validity. Hand it certificates without validity periods wherever
        // the resolved policy disabled validity checks.
        val pkixChain = chain.mapIndexed { i, certificate ->
            if (!enforceValidity || (i == 0 && attestationConfiguration.ignoreLeafValidity)) EternalX509Certificate(certificate)
            else certificate
        }
        keyAttestationCertPathValidator.validate(
            KeyAttestationCertPath(pkixChain),
            PKIXParameters(setOf(trustAnchor.toJcaTrustAnchor(chain.last().issuerX500Principal))).apply {
                this.date = Date(date.toEpochMilliseconds())
                // revocation is checked against Google's revocation list as per the official documentation
                isRevocationEnabled = false
            }
        )
    }

    override fun CertificateChain.securityLevel(): SecurityLevel? =
        KeyAttestationCertPath(map { it.toJcaCertificateBlocking() }).securityLevel()?.toSecurityLevel()

    override fun isTimeFailure(throwable: Throwable): Boolean = super.isTimeFailure(throwable) ||
        throwable is CertificateExpiredException ||
        throwable is CertificateNotYetValidException ||
        (throwable is CertPathValidatorException && (throwable.reason == CertPathValidatorException.BasicReason.EXPIRED ||
            throwable.reason == CertPathValidatorException.BasicReason.NOT_YET_VALID))
}

private fun JvmSecurityLevel.toSecurityLevel(): SecurityLevel = when (this) {
    JvmSecurityLevel.SOFTWARE -> SecurityLevel.SOFTWARE
    JvmSecurityLevel.TRUSTED_ENVIRONMENT -> SecurityLevel.TRUSTED_ENVIRONMENT
    JvmSecurityLevel.STRONG_BOX -> SecurityLevel.STRONGBOX
}

/** JCA-based types carry the `Jca` prefix. */
@Deprecated("Renamed: JCA-based types carry the Jca prefix.", ReplaceWith("JcaCertChainValidator"))
typealias JvmCertChainValidator = JcaCertChainValidator
