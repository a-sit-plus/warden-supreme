package at.asitplus.attestation

import at.asitplus.catchingUnwrapped
import org.bouncycastle.cert.X509CertificateHolder

/**
 * Parses an App Attest attestation statement with BouncyCastle before the App Attest library reads it.
 *
 * Nothing in the statement is authenticated at that point. The library hands each certificate in `x5c` to the JDK's
 * `CertificateFactory`, which follows indefinite-length BER recursively and without a limit: a few thousand levels
 * overflow the stack, and the `StackOverflowError` escapes verification, because fatal errors are never caught.
 * BouncyCastle stops at a nesting depth of 64 (the system property `org.bouncycastle.asn1.max_cons_depth`) with an
 * ordinary exception. So every certificate it accepts is shallow enough for the JDK, too. The receipt is parsed only by
 * BouncyCastle, here and in the library; parsing it here rejects a malformed receipt before any check runs.
 */
internal object AppAttestPreParser {

    /** Apple sends the credential certificate and one intermediate; the rest is headroom for changes on Apple's side. */
    const val MAX_CERTIFICATES = 10

    /**
     * Parses all certificates and the receipt of [attestationObject].
     *
     * @return the credential certificate, the first in `x5c`
     * @throws AttestationException.Content if `x5c` is empty or holds more than [MAX_CERTIFICATES] certificates, or if a
     * certificate or the receipt does not parse
     */
    @Throws(AttestationException.Content::class)
    fun preParse(attestationObject: AttestationObject): X509CertificateHolder = catchingUnwrapped {
        val x5c = attestationObject.attStmt.x5c
        require(x5c.size in 1..MAX_CERTIFICATES) {
            "x5c holds ${x5c.size} certificates instead of 1 to $MAX_CERTIFICATES"
        }
        val certificates = x5c.mapIndexed { index, encoded ->
            catchingUnwrapped { X509CertificateHolder(encoded) }
                .getOrElse { throw IllegalArgumentException("Certificate $index in x5c does not parse: ${it.message}", it) }
        }
        catchingUnwrapped { attestationObject.attStmt.receipt.readAsSignedData() }
            .exceptionOrNull()?.let { throw IllegalArgumentException("The receipt does not parse: ${it.message}", it) }
        certificates.first()
    }.getOrElse {
        val message = "Malformed App Attest attestation statement. ${it.message}"
        throw AttestationException.Content.iOS(
            message,
            IosAttestationException(message, it, IosAttestationException.Reason.APP_UNEXPECTED)
        )
    }
}
