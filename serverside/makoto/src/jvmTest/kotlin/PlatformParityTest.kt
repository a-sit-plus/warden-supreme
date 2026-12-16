import at.asitplus.attestation.APPLE_DEFAULT_TRUSTED_ROOTS
import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.parseIosVersion
import at.asitplus.testballoon.matrix.matrixSuite
import ch.veehait.devicecheck.appattest.attestation.AttestationValidator
import ch.veehait.devicecheck.appattest.receipt.ReceiptValidator
import io.github.z4kn4fein.semver.Version
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import kotlin.time.toKotlinDuration

/** Makoto's common code copies two constants from the JVM-only App Attest library. They must not drift apart. */
val PlatformParityTest by matrixSuite {
    test("Apple's roots are those of the App Attest library") {
        val roots = APPLE_DEFAULT_TRUSTED_ROOTS.single()
        roots.attestationRoot.jcaTrustAnchor.trustedCert shouldBe
                AttestationValidator.APPLE_APP_ATTEST_ROOT_CA_BUILTIN_TRUST_ANCHOR.trustedCert
        roots.receiptRoot.jcaTrustAnchor.trustedCert shouldBe
                ReceiptValidator.APPLE_PUBLIC_ROOT_CA_G3_BUILTIN_TRUST_ANCHOR.trustedCert
    }

    test("iOS versions may omit trailing zeros") {
        parseIosVersion("16") shouldBe Version(16, 0, 0)
        parseIosVersion("16.0") shouldBe Version(16, 0, 0)
        parseIosVersion("17.5.1") shouldBe Version(17, 5, 1)
        listOf("not-a-version", "v16", "").forEach { shouldThrowAny { parseIosVersion(it) } }
    }

    test("the default validity builds on the library's recommended receipt age") {
        IosAttestationConfiguration.DEFAULT_VALIDITY_SECONDS shouldBe
                (ReceiptValidator.APPLE_RECOMMENDED_MAX_AGE.toKotlinDuration() + Makoto.DEFAULT_TIME_OFFSET).inWholeSeconds
    }
}
