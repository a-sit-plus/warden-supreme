package at.asitplus.attestation.android

import at.asitplus.attestation.data.certificateChain
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.signum.indispensable.pki.Name
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlin.time.Instant

/** Covers the code that moved to commonMain with the KMP port, so it is regression-tested on every target. */
val MultiplatformTests by matrixSuite {

    "configuration JSON" - {
        val config = AndroidAttestationConfiguration(
            listOf(
                AndroidAttestationConfiguration.AppData(
                    "at.asitplus.example",
                    setOf("NLl2LE1skNSEMZQMV73nMUJYsmQg7+Fqx/cnTw0zCtU=".decodeBase64ToArray()),
                    patchLevelOverride = PatchLevel(2024, 7),
                )
            ),
            androidVersion = 11000,
            revocation = emptyList(),
        )

        "round-trips" {
            AndroidAttestationConfiguration.fromJsonString(config.toJsonString()) shouldBe config
            AndroidAttestationConfiguration.fromJsonObject(config.toJsonElement()) shouldBe config
        }

        "defaults to the Supreme parser" {
            config.supremeParser shouldBe true
        }

        "writes the revocation sentinel" {
            config.toJsonElement()["revocation"].toString() shouldBe "\"DISABLED\""
        }
    }

    "patch level as single int" {
        PatchLevel(2024, 7).asSingleInt shouldBe 202407
        PatchLevel(987, 12).asSingleInt shouldBe 98712
        PatchLevel.fromSingleInt(202407) shouldBe PatchLevel(2024, 7)
    }

    data(
        "HTTP dates",
        listOf(
            "Tue, 03 Jun 2008 11:05:30 GMT" to Instant.parse("2008-06-03T11:05:30Z"),
            "3 Jun 2008 11:05 GMT" to Instant.parse("2008-06-03T11:05:00Z"),
            "tue, 03 jun 2008 11:05:30 gmt" to Instant.parse("2008-06-03T11:05:30Z"),
            "Tue, 3 Jun 2008 13:05:30 +0200" to Instant.parse("2008-06-03T11:05:30Z"),
            "Wed, 03 Jun 2008 11:05:30 GMT" to null, // wrong day of week
            "Tue, 03 Foo 2008 11:05:30 GMT" to null,
            "2008-06-03T11:05:30Z" to null,
        ),
        nameFn = { _, (value, _) -> value },
    ) test { (value, expected) ->
        AndroidRevocationList.HttpLoader.parseHttpDateInstant(value) shouldBe expected
    }

    "revocation list JSON" {
        val list = AndroidRevocationList.deserialize(
            """{"entries":{"2c8cdddfd5e03bfc":{"status":"REVOKED","reason":"KEY_COMPROMISE"},
               |"c8966fcb2fbb0d7a":{"status":"SUSPENDED","expires":"2030-01-01"}}}""".trimMargin()
        )
        list.isRevokedOrSuspended("2c8cdddfd5e03bfc") shouldBe true
        list.find("c8966fcb2fbb0d7a")?.expires shouldBe Instant.parse("2030-01-01T00:00:00Z")
        list.find("deadbeef") shouldBe null
    }

    "typed RKP provisioning info" {
        sammy14.certificateChain.getRkpData() shouldBe RkpProvisioningInfo(certificatesIssued = 128)
        sammy14.certificateChain.getNumberOfRemotelyProvisionedCertificates() shouldBe 128
    }

    "CA names use Signum's name matching and string forms" {
        val name = Name.fromString("CN=Test Root,O=Example")
        name shouldBe Name.fromString("cn=test  root,o=EXAMPLE")
        name shouldNotBe Name.fromString("CN=Other Root,O=Example")
        Name.fromString(name.toRfc2253String()) shouldBe name
        // RFC 1779 forms that configs written through JCA may contain.
        Name.fromString("OID.2.5.4.5=1234, CN=Test Root") shouldBe Name.fromString("2.5.4.5=1234,CN=Test Root")
    }
}
