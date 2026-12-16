package examples.docs

import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.generator.androidAttestationIssuer
import at.asitplus.attestation.supreme.SupremeConfiguration
import at.asitplus.signum.indispensable.asn1
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.io.encoding.Base64
import kotlin.time.Instant

/** Loads every configuration excerpt shown in the manual. */
val ConfigFragments by matrixSuite {

    val app = """
        applications:
          - packageName: at.asitplus.attestation_client
            signerFingerprints:
              - 4a c9 ad ee 7a a0 c5 56 02 ac e2 28 bc ac e1 1b 41 2c c8 b4 aa 8c 08 96 41 8e dd 94 d7 5e 0e e6
    """.trimIndent()

    fun android(fragment: String) = AndroidAttestationConfiguration.fromYamlString("$app\n$fragment")

    "fixed clock" {
        val fragment = """
            # --8<-- [start:config-fixed-clock]
            clock:
              type: fixed # (1)
              instant: '2025-01-10T12:34:56.789Z' # (2)
            # --8<-- [end:config-fixed-clock]
        """.trimIndent()

        SupremeConfiguration.fromYamlString("ios: null\nandroid:\n${app.prependIndent("  ")}\n$fragment").clock
            .shouldBeInstanceOf<SupremeConfiguration.Clock.Fixed>()
            .instant shouldBe Instant.parse("2025-01-10T12:34:56.789Z")
    }

    "trusted roots" {
        // The manual shows dots instead of the Base64 bodies. They are filled in, in order, before parsing.
        val fragment = """
            # --8<-- [start:config-trusted-roots]
            # Generic certificate root: uses enforceFactoryProvisionedChainValidity.
            hardwareTrustedRoots:
              - |
                -----BEGIN CERTIFICATE-----
                ...
                -----END CERTIFICATE-----

            # Android-specific public-key root: overrides the global setting for factory-provisioned chains.
            softwareTrustedRoots:
              - - false
                - CN=Example Attestation Root
                - |
                  -----BEGIN PUBLIC KEY-----
                  ...
                  -----END PUBLIC KEY-----
            # --8<-- [end:config-trusted-roots]
        """.trimIndent()

        val root = androidAttestationIssuer { factoryProvisioned() }.rootCertificate
        val configuration = android(
            fragment
                .replaceFirst("...", Base64.encode(root.asn1.toDer()))
                .replaceFirst("...", Base64.encode(root.publicKey.asn1.toDer()))
        )

        configuration.hardwareTrustedRoots shouldBe setOf(TrustedRoot.Certificate(root))
        configuration.softwareTrustedRoots.single().let {
            it.publicKey shouldBe root.publicKey
            it.shouldBeInstanceOf<TrustedRoot.AndroidSpecific>().enforceFactoryProvisionedChainValidity shouldBe false
        }
    }

    "custom HTTP revocation list" {
        val fragment = """
            # --8<-- [start:config-http-revocation]
            revocation:
              - type: http
                url: 'https://superstrict.revocation.example.org/json'
                fallbackRevocationListValiditySeconds: 60
                preferHeaderBasedExpiry: false
                proxyConfig:
                  type: HTTP
                  url: 'https://localhost:2345'
            # --8<-- [end:config-http-revocation]
        """.trimIndent()

        android(fragment).revocation.shouldHaveSize(1).single()
            .shouldBeInstanceOf<AndroidRevocationList.HttpLoader.Configuration>()
            .proxyConfig.shouldNotBeNull()
    }

    "disabled revocation checks" {
        val fragment = """
            # --8<-- [start:config-revocation-disabled]
            revocation: DISABLED
            # --8<-- [end:config-revocation-disabled]
        """.trimIndent()

        android(fragment).revocation.shouldBeEmpty()
    }
}
