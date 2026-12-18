package at.asitplus.attestation.supreme

import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.WardenDebugAttestationStatement
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.jsonEncoded
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.util.Date
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

private open class NoopCallbacks : JavaAttestationVerifier.Callbacks {
    override fun onChallengeValidated(challenge: AttestationChallenge, proof: AttestationProof) {}
    override fun onPreAttestationError(error: PreAttestationError): String? = null
    override fun onAttestationError(error: AttestationResult.Error, debugInfo: WardenDebugAttestationStatement): String? = null
    override fun onAttestationSuccess(verified: AttestationResult.Verified, publicKey: PublicKey) {}
    override fun additionalVerifications(
        challenge: AttestationChallenge,
        proof: AttestationProof,
        verified: AttestationResult.Verified,
    ): AttestationResponse.Failure? = null

    override fun certificateIssuer(verified: AttestationResult.Verified, proof: AttestationProof): List<Certificate> =
        emptyList()
}

private fun cborHead(majorType: Int, value: Int): ByteArray {
    val major = majorType shl 5
    return when {
        value < 24 -> byteArrayOf((major or value).toByte())
        value < 0x100 -> byteArrayOf((major or 24).toByte(), value.toByte())
        value < 0x10000 -> byteArrayOf((major or 25).toByte(), (value shr 8).toByte(), value.toByte())
        else -> byteArrayOf(
            (major or 26).toByte(), (value ushr 24).toByte(), (value shr 16).toByte(), (value shr 8).toByte(), value.toByte()
        )
    }
}

private fun cborText(text: String) = text.encodeToByteArray().let { cborHead(3, it.size) + it }
private fun cborBytes(bytes: ByteArray) = cborHead(2, bytes.size) + bytes

/** An App Attest attestation object with the given statement, encoded by hand: Jackson is not on this test classpath. */
private fun appAttestObject(x5c: List<ByteArray>, receipt: ByteArray, authData: ByteArray): ByteArray =
    cborHead(5, 3) +
            cborText("fmt") + cborText("apple-appattest") +
            cborText("attStmt") + cborHead(5, 2) +
            cborText("x5c") + cborHead(4, x5c.size) + x5c.fold(byteArrayOf()) { acc, it -> acc + cborBytes(it) } +
            cborText("receipt") + cborBytes(receipt) +
            cborText("authData") + cborBytes(authData)

/** `30 80` repeated [levels] times, then the matching end-of-contents octets: indefinite-length BER, nested [levels] deep. */
private fun indefiniteNesting(levels: Int): ByteArray =
    ByteArray(2 * levels) { if (it % 2 == 0) 0x30 else 0x80.toByte() } + ByteArray(2 * levels)

private fun selfSignedCertificate(): ByteArray {
    val keys = generateEcKeyPair()
    return JcaX509v3CertificateBuilder(
        X500Name("CN=crafted"), BigInteger.ONE, Date(0), Date(4_102_444_800_000), X500Name("CN=crafted"), keys.public,
    ).build(JcaContentSignerBuilder("SHA256withECDSA").build(keys.private)).encoded
}

/**
 * A proof for a challenge this verifier issued, whose App Attest intermediate certificate is indefinite-length BER
 * nested 60 000 levels deep. Nothing in it is signed by Apple; no device is needed to produce it.
 */
private fun craftedAppAttestProof(verifier: JavaAttestationVerifier): AttestationProof {
    val challenge = verifier.issueChallenge(attestationEndpoint).get(10, TimeUnit.SECONDS)
    val keyPair = generateEcKeyPair()
    val clientData = IosHomebrewAttestation.ClientData(keyPair.public.toPublicKey(), challenge.nonce).prepareDigestInput()
    val attestationObject = appAttestObject(
        x5c = listOf(selfSignedCertificate(), indefiniteNesting(60_000)),
        receipt = byteArrayOf(0, 0, 0),
        authData = ByteArray(37),
    )
    return AttestationProof.Signed(
        createCsr(challenge, IosHomebrewAttestation(attestationObject, clientData).jsonEncoded, keyPair)
    )
}

val JavaAttestationVerifierFatalErrorTest by matrixSuite {

    "A crafted App Attest proof completes the future with a failure" {
        JavaAttestationVerifier(verifierConfiguration).use { verifier ->
            verifier.verifyAttestation(craftedAppAttestProof(verifier), NoopCallbacks())
                .get(30, TimeUnit.SECONDS)
                .shouldBeInstanceOf<AttestationResponse.Failure>()
        }
    }

    "A fatal error thrown by a callback completes the future exceptionally, and is still rethrown" {
        // The default handler is JVM-wide, and other threads (HTTP clients, the shared dispatcher) may hit it while it is
        // replaced. So the handler only claims the instance thrown below, and passes everything else on unchanged.
        val fatal = StackOverflowError("thrown by a callback")
        val rethrown = CompletableFuture<Throwable>()
        val previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            when {
                throwable === fatal -> rethrown.complete(throwable)
                previousHandler != null -> previousHandler.uncaughtException(thread, throwable)
                // what the JVM does without a default handler; the thread group would call this handler again
                else -> System.err.print("Exception in thread \"${thread.name}\" ").also { throwable.printStackTrace() }
            }
        }
        try {
            JavaAttestationVerifier(verifierConfiguration).use { verifier ->
                val callbacks = object : NoopCallbacks() {
                    override fun onChallengeValidated(challenge: AttestationChallenge, proof: AttestationProof) =
                        throw fatal
                }
                shouldThrow<ExecutionException> {
                    verifier.verifyAttestation(craftedAppAttestProof(verifier), callbacks).get(10, TimeUnit.SECONDS)
                }.cause shouldBeSameInstanceAs fatal
            }
            rethrown.get(10, TimeUnit.SECONDS) shouldBeSameInstanceAs fatal
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(previousHandler)
        }
    }

    "A CancellationException thrown by a callback completes the future" {
        JavaAttestationVerifier(verifierConfiguration).use { verifier ->
            val callbacks = object : NoopCallbacks() {
                // what a Java callback gets from get() or join() on a future that someone cancelled
                override fun onChallengeValidated(challenge: AttestationChallenge, proof: AttestationProof) =
                    throw CancellationException("thrown by a callback")
            }
            shouldThrow<CancellationException> {
                verifier.verifyAttestation(craftedAppAttestProof(verifier), callbacks).get(10, TimeUnit.SECONDS)
            }
        }
    }
}
