@file:JvmName("AndroidDebugAttestationStatementJca")

package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.toKmpCertificate
import java.security.cert.X509Certificate
import kotlin.time.Instant

@Deprecated(
    "Use the overload that takes a CertificateChain.",
    ReplaceWith(
        "AndroidDebugAttestationStatement(verifier, configuration, verificationTime, challenge, " +
            "attestationStatement.map { it.toKmpCertificate() })",
        "at.asitplus.attestation.android.AndroidDebugAttestationStatement",
        "at.asitplus.signum.indispensable.toKmpCertificate",
    ),
)
suspend operator fun AndroidDebugAttestationStatement.Companion.invoke(
    verifier: Roboto, configuration: AndroidAttestationConfiguration, verificationTime: Instant,
    challenge: ByteArray, attestationStatement: List<X509Certificate>,
) = invoke(verifier, configuration, verificationTime, challenge, attestationStatement.map { it.toKmpCertificate() })
