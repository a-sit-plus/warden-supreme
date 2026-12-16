@file:JvmName("AttestationResultJca")

package at.asitplus.attestation

import at.asitplus.signum.indispensable.toJcaCertificateBlocking
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toKmpCertificate
import com.google.android.attestation.ParsedAttestationRecord
import java.security.PublicKey
import java.security.cert.X509Certificate
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

/** [AttestationResult.Android.attestationCertificateChain] as JCA certificates. JCA types are second-class: prefer [AttestationResult.Android.attestationCertificateChain]. */
val AttestationResult.Android.jcaAttestationCertificateChain: List<X509Certificate>
    get() = attestationCertificateChain.map { it.toJcaCertificateBlocking() }

/** [AttestationResult.Android.attestationCertificateClosestToRoot] as JCA certificate. JCA types are second-class: prefer [AttestationResult.Android.attestationCertificateClosestToRoot]. */
val AttestationResult.Android.jcaAttestationCertificateClosestToRoot: X509Certificate
    get() = attestationCertificateClosestToRoot.toJcaCertificateBlocking()

/** [AttestationResult.Android.leafCertificate] as JCA certificate. JCA types are second-class: prefer [AttestationResult.Android.leafCertificate]. */
val AttestationResult.Android.jcaLeafCertificate: X509Certificate
    get() = leafCertificate.toJcaCertificateBlocking()

/** Note: this will fail when using the [NoopAttestationService] with an unparsable chain! */
@Deprecated(
    "Uses legacy Google parser, will be removed at some point (no ETA yet)",
    replaceWith = ReplaceWith("androidAttestationExtension")
)
@Suppress("DEPRECATION")
val AttestationResult.Android.attestationRecord: ParsedAttestationRecord
    get() = ParsedAttestationRecord.createParsedAttestationRecord(jcaAttestationCertificateChain)

/** Creates a result from JCA certificates. JCA types are second-class: prefer the constructor taking a Signum certificate chain. */
fun AttestationResult.Android.Verified.Companion.fromJcaCertificateChain(
    attestationCertificateChain: List<X509Certificate>,
): AttestationResult.Android.Verified =
    AttestationResult.Android.Verified(attestationCertificateChain.map { it.toKmpCertificate() })

/** Keeps `Verified(List<X509Certificate>)` compiling in Kotlin; the constructor now takes a Signum chain. */
@Deprecated(
    "JCA types are second-class. Use the constructor taking Signum certificates or fromJcaCertificateChain.",
    ReplaceWith("AttestationResult.Android.Verified.fromJcaCertificateChain(attestationCertificateChain)"),
)
@JvmSynthetic
operator fun AttestationResult.Android.Verified.Companion.invoke(
    attestationCertificateChain: List<X509Certificate>,
): AttestationResult.Android.Verified = fromJcaCertificateChain(attestationCertificateChain)

/**
 * Converts a Signum key attestation to the legacy JCA representation.
 * For Android, the key is taken from the JCA leaf certificate, so it is the same JCA key type legacy integrations received.
 */
fun KeyAttestation<SignumPublicKey>.toJcaKeyAttestation(): KeyAttestation<PublicKey> = KeyAttestation(
    attestedPublicKey?.let { key -> (details as? AttestationResult.Android)?.jcaLeafCertificate?.publicKey ?: key.toJcaPublicKey() },
    details,
)
