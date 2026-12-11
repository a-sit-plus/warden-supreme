package at.asitplus.attestation.data

import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import kotlin.io.encoding.Base64
import kotlin.time.Instant

/** Decodes like `java.util.Base64.getMimeDecoder()`: line breaks and other non-alphabet characters are skipped. */
internal val mimeDecoder = Base64.Mime.withPadding(Base64.PaddingOption.PRESENT_OPTIONAL)

class AttestationData(
    val name: String, challengeB64: String, val attestationProofB64: List<String>,
    isoDate: String,
    val pubKeyB64: String? = null,
    val packageOverride: String? = null,
    val isProductionOverride: Boolean? = null
) {

    val verificationDate: Instant = Instant.parse(isoDate)

    val challenge by lazy { mimeDecoder.decode(challengeB64) }
}

/** The recorded attestation certificate chain, leaf first. */
val AttestationData.certificateChain: CertificateChain
    get() = attestationProofB64.map { Certificate.fromAsn1(mimeDecoder.decode(it)) }
