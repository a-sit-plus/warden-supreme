package at.asitplus.attestation.android

import at.asitplus.attestation.data.TEST_REVOCATION
import at.asitplus.attestation.android.exceptions.AndroidAttestationException
import at.asitplus.attestation.android.exceptions.AttestationValueException
import at.asitplus.attestation.android.exceptions.CertificateInvalidException
import at.asitplus.attestation.data.FakeAttestations
import at.asitplus.attestation.data.BootState
import at.asitplus.testballoon.matrix.*
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import java.time.YearMonth
import java.time.ZoneOffset
import java.util.*
import kotlin.random.Random
import kotlin.time.Instant
import kotlin.time.toKotlinInstant

val FakeAttestationTests by matrixSuite {

    "Fake Attestation Test" - {
        val challenge = "42".encodeToByteArray()
        val packageName = "fa.ke.it.till.you.make.it"
        val signatureDigest = Random.nextBytes(32)
        val appVersion = 5
        val androidVersion = 11
        val patchLevel = PatchLevel(2021, 8)

        val attestationProof = FakeAttestations.createAttestation(
            challenge = challenge,
            packageName = packageName,
            signatureDigest = signatureDigest,
            appVersion = appVersion,
            androidVersion = androidVersion,
            androidPatchLevel = patchLevel.asSingleInt,
        )
        data("supreme Parser", listOf(false, true), nameFn = { _, value -> "supreme Parser = $value" }) - { supreme ->

            val checker = Roboto(
                AndroidAttestationConfiguration(
                    AndroidAttestationConfiguration.AppData(
                        packageName = packageName,
                        signerFingerprints = setOf(signatureDigest),
                        appVersion = appVersion
                    ),
                    androidVersion = androidVersion,
                    patchLevel = patchLevel,
                    requireStrongBox = false,
                    allowBootloaderUnlock = false,
                    ignoreLeafValidity = false,
                    hardwareTrustedRoots = setOf(TrustedRoot.PublicKey(attestationProof.last().publicKey)),
                    supremeParser = supreme,
                    revocation = TEST_REVOCATION,
                )
            )

            "Bug 77" {
                val borkedAttestation = FakeAttestations.createAttestation(
                    challenge = challenge,
                    packageName = packageName,
                    signatureDigest = signatureDigest,
                    appVersion = appVersion,
                    androidVersion = androidVersion,
                    vendorPatchLevel = 0,
                )

                Roboto(
                    AndroidAttestationConfiguration(
                        AndroidAttestationConfiguration.AppData(
                            packageName = packageName,
                            signerFingerprints = setOf(signatureDigest),
                            appVersion = appVersion
                        ),
                        androidVersion = androidVersion,
                        patchLevel = patchLevel,
                        requireStrongBox = false,
                        allowBootloaderUnlock = false,
                        ignoreLeafValidity = false,
                        hardwareTrustedRoots = setOf(TrustedRoot.PublicKey(borkedAttestation.last().publicKey)),
                        supremeParser = supreme,
                        revocation = TEST_REVOCATION,
                    )
                ).verify(
                    certificates = borkedAttestation,
                    expectedChallenge = challenge
                ).getOrThrow()
            }


            "should work when the fake cert is configured as trust anchor" {
                checker.verify(
                    certificates = attestationProof,
                    expectedChallenge = challenge
                ).getOrThrow()
            }

            "verified boot key policies" - {
                val oemBootKey = Random.nextBytes(32)
                val customBootKey = Random.nextBytes(32)
                val verifiedAttestation = FakeAttestations.createAttestation(
                    challenge = challenge,
                    packageName = packageName,
                    signatureDigest = signatureDigest,
                    appVersion = appVersion,
                    androidVersion = androidVersion,
                    androidPatchLevel = patchLevel.asSingleInt,
                    verifiedBootKey = oemBootKey,
                    verifiedBootState = BootState.VERIFIED,
                )
                val selfSignedAttestation = FakeAttestations.createAttestation(
                    challenge = challenge,
                    packageName = packageName,
                    signatureDigest = signatureDigest,
                    appVersion = appVersion,
                    androidVersion = androidVersion,
                    androidPatchLevel = patchLevel.asSingleInt,
                    verifiedBootKey = customBootKey,
                    verifiedBootState = BootState.SELF_SIGNED,
                )

                fun checkerFor(
                    certificates: List<java.security.cert.X509Certificate>,
                    keys: Set<VerifiedBootKey>,
                    appKeys: Set<VerifiedBootKey>? = null
                ) = Roboto(
                    AndroidAttestationConfiguration(
                        AndroidAttestationConfiguration.AppData(
                            packageName = packageName,
                            signerFingerprints = setOf(signatureDigest),
                            appVersion = appVersion,
                            verifiedBootKeys = appKeys
                        ),
                        androidVersion = androidVersion,
                        patchLevel = patchLevel,
                        allowBootloaderUnlock = false,
                        ignoreLeafValidity = false,
                        hardwareTrustedRoots = setOf(TrustedRoot.PublicKey(certificates.last().publicKey)),
                        verifiedBootKeys = keys,
                        supremeParser = supreme,
                        revocation = TEST_REVOCATION,
                    )
                )

                "OEM-only accepts VERIFIED" {
                    checkerFor(
                        verifiedAttestation,
                        linkedSetOf(VerifiedBootKey.OEM)
                    ).verify(certificates = verifiedAttestation, expectedChallenge = challenge).getOrThrow()
                }

                "OEM-only rejects SELF_SIGNED" {
                    shouldThrow<AttestationValueException> {
                        checkerFor(
                            selfSignedAttestation,
                            linkedSetOf(VerifiedBootKey.OEM)
                        ).verify(certificates = selfSignedAttestation, expectedChallenge = challenge).getOrThrow()
                    }
                }

                "custom-only accepts matching SELF_SIGNED and rejects VERIFIED" {
                    checkerFor(
                        selfSignedAttestation,
                        linkedSetOf(VerifiedBootKey.Digest(customBootKey))
                    ).verify(certificates = selfSignedAttestation, expectedChallenge = challenge).getOrThrow()

                    shouldThrow<AttestationValueException> {
                        checkerFor(
                            verifiedAttestation,
                            linkedSetOf(VerifiedBootKey.Digest(customBootKey))
                        ).verify(certificates = verifiedAttestation, expectedChallenge = challenge).getOrThrow()
                    }.actualValue shouldBe AuthorizationList.RootOfTrust.VerifiedBootState.Verified
                }

                "OEM plus custom accepts both" {
                    val policy = linkedSetOf(VerifiedBootKey.OEM, VerifiedBootKey.Digest(customBootKey))
                    checkerFor(verifiedAttestation, policy).verify(
                        certificates = verifiedAttestation,
                        expectedChallenge = challenge
                    ).getOrThrow()
                    checkerFor(selfSignedAttestation, policy).verify(
                        certificates = selfSignedAttestation,
                        expectedChallenge = challenge
                    ).getOrThrow()
                }

                "app-specific verified boot keys override global policy" {
                    checkerFor(
                        selfSignedAttestation,
                        linkedSetOf(VerifiedBootKey.OEM),
                        linkedSetOf(VerifiedBootKey.Digest(customBootKey))
                    ).verify(certificates = selfSignedAttestation, expectedChallenge = challenge).getOrThrow()
                }
            }

            "patch levels from the future" - {

                val yearMonth = YearMonth.of(patchLevel.year, patchLevel.month)
                val verificationDate = yearMonth
                    .atDay(1)
                    .atStartOfDay(ZoneOffset.UTC)
                    .toInstant().toKotlinInstant()


                "within default tolerance" {

                    val attestationProof = FakeAttestations.createAttestation(
                        challenge = challenge,
                        packageName = packageName,
                        signatureDigest = signatureDigest,
                        appVersion = appVersion,
                        androidVersion = androidVersion,
                        androidPatchLevel = patchLevel.asSingleInt,
                        creationTime = Date(verificationDate.toEpochMilliseconds()),
                    )

                    Roboto(
                        AndroidAttestationConfiguration(
                            AndroidAttestationConfiguration.AppData(
                                packageName = packageName,
                                signerFingerprints = setOf(signatureDigest),
                                appVersion = appVersion
                            ),
                            androidVersion = androidVersion,
                            patchLevel = patchLevel,
                            requireStrongBox = false,
                            allowBootloaderUnlock = false,
                            ignoreLeafValidity = false,
                            hardwareTrustedRoots = setOf(TrustedRoot.PublicKey(attestationProof.last().publicKey)),
                            supremeParser = supreme,
                            revocation = TEST_REVOCATION,
                        )
                    ).verify(
                        certificates = attestationProof,
                        expectedChallenge = challenge,
                        verificationDate = verificationDate
                    ).getOrThrow()
                }

                "intolerant towards the future" {

                    val attestationProof = FakeAttestations.createAttestation(
                        challenge = challenge,
                        packageName = packageName,
                        signatureDigest = signatureDigest,
                        appVersion = appVersion,
                        androidVersion = androidVersion,
                        androidPatchLevel = patchLevel.asSingleInt + 1, // advance one month
                        creationTime = Date(verificationDate.toEpochMilliseconds()),
                    )

                    Roboto(
                        AndroidAttestationConfiguration(
                            AndroidAttestationConfiguration.AppData(
                                packageName = packageName,
                                signerFingerprints = setOf(signatureDigest),
                                appVersion = appVersion
                            ),
                            androidVersion = androidVersion,
                            patchLevel = patchLevel, // HERE we use the default patch level that allows 1 month into the future
                            requireStrongBox = false,
                            allowBootloaderUnlock = false,
                            ignoreLeafValidity = false,
                            hardwareTrustedRoots = setOf(TrustedRoot.PublicKey(attestationProof.last().publicKey)),
                            supremeParser = supreme,
                            revocation = TEST_REVOCATION,
                        )
                    ).verify(
                        certificates = attestationProof,
                        expectedChallenge = challenge,
                        verificationDate = verificationDate
                    ).getOrThrow()

                    shouldThrow<AttestationValueException> {
                        Roboto(
                            AndroidAttestationConfiguration(
                                AndroidAttestationConfiguration.AppData(
                                    packageName = packageName,
                                    signerFingerprints = setOf(signatureDigest),
                                    appVersion = appVersion
                                ),
                                androidVersion = androidVersion,
                                //here we don't allow patch levels from the future
                                patchLevel = PatchLevel(
                                    patchLevel.year,
                                    patchLevel.month,
                                    maxFuturePatchLevelMonths = 0
                                ),
                                requireStrongBox = false,
                                allowBootloaderUnlock = false,
                                ignoreLeafValidity = false,
                                hardwareTrustedRoots = setOf(TrustedRoot.PublicKey(attestationProof.last().publicKey)),
                                supremeParser = supreme,
                                revocation = TEST_REVOCATION,
                            )
                        ).verify(
                            certificates = attestationProof,
                            expectedChallenge = challenge,

                            verificationDate = verificationDate
                        ).getOrThrow()
                    }


                    //now we verify for the same month without tolerance. this should work
                    val attestationProofSameMonth = FakeAttestations.createAttestation(
                        challenge = challenge,
                        packageName = packageName,
                        signatureDigest = signatureDigest,
                        appVersion = appVersion,
                        androidVersion = androidVersion,
                        androidPatchLevel = patchLevel.asSingleInt,
                        creationTime = Date(verificationDate.toEpochMilliseconds()),
                    )

                    Roboto(
                        AndroidAttestationConfiguration(
                            AndroidAttestationConfiguration.AppData(
                                packageName = packageName,
                                signerFingerprints = setOf(signatureDigest),
                                appVersion = appVersion
                            ),
                            androidVersion = androidVersion,
                            //here we don't allow patch levels from the future
                            patchLevel = PatchLevel(patchLevel.year, patchLevel.month, maxFuturePatchLevelMonths = 0),
                            requireStrongBox = false,
                            allowBootloaderUnlock = false,
                            ignoreLeafValidity = false,
                            hardwareTrustedRoots = setOf(TrustedRoot.PublicKey(attestationProofSameMonth.last().publicKey)),
                            supremeParser = supreme,
                            revocation = TEST_REVOCATION,
                        )
                    ).verify(
                        certificates = attestationProofSameMonth,
                        expectedChallenge = challenge,

                        verificationDate = verificationDate
                    ).getOrThrow()
                }

                "ignore future patch levels" {
                    val attestationProof = FakeAttestations.createAttestation(
                        challenge = challenge,
                        packageName = packageName,
                        signatureDigest = signatureDigest,
                        appVersion = appVersion,
                        androidVersion = androidVersion,
                        androidPatchLevel = patchLevel.asSingleInt + 300,
                        creationTime = Date(verificationDate.toEpochMilliseconds()),
                    )

                    Roboto(
                        AndroidAttestationConfiguration(
                            AndroidAttestationConfiguration.AppData(
                                packageName = packageName,
                                signerFingerprints = setOf(signatureDigest),
                                appVersion = appVersion
                            ),
                            androidVersion = androidVersion,
                            patchLevel = PatchLevel(
                                patchLevel.year,
                                patchLevel.month,
                                maxFuturePatchLevelMonths = null
                            ),
                            requireStrongBox = false,
                            allowBootloaderUnlock = false,
                            ignoreLeafValidity = false,
                            hardwareTrustedRoots = setOf(TrustedRoot.PublicKey(attestationProof.last().publicKey)),
                            supremeParser = supreme,
                            revocation = TEST_REVOCATION,
                        )
                    ).verify(
                        certificates = attestationProof,
                        expectedChallenge = challenge,

                        verificationDate = verificationDate
                    ).getOrThrow()
                }

            }

            "but not with a real cert from a real device" - {

                val checker = Roboto(
                    AndroidAttestationConfiguration(
                        AndroidAttestationConfiguration.AppData(
                            packageName = packageName,
                            signerFingerprints = setOf(signatureDigest),
                            appVersion = appVersion
                        ),
                        androidVersion = androidVersion,
                        patchLevel = patchLevel,
                        requireStrongBox = false,
                        allowBootloaderUnlock = false,
                        ignoreLeafValidity = false,
                        supremeParser = supreme,
                        revocation = TEST_REVOCATION,
                    )
                )

                "as-is" {
                    shouldThrow<CertificateInvalidException> {
                        checker.verify(attestationProof, expectedChallenge = challenge).getOrThrow()
                    }.reason shouldBe CertificateInvalidException.Reason.TRUST
                }
                "unless overridden" {
                    val checker = Roboto(
                        AndroidAttestationConfiguration(
                            AndroidAttestationConfiguration.AppData(
                                packageName = packageName,
                                signerFingerprints = setOf(signatureDigest),
                                appVersion = appVersion,
                                trustedRootOverrides = AndroidAttestationConfiguration.TrustedRootOverrides(
                                    hardware = setOf(TrustedRoot.PublicKey(attestationProof.last().publicKey))
                                )
                            ),
                            androidVersion = androidVersion,
                            patchLevel = patchLevel,
                            requireStrongBox = false,
                            allowBootloaderUnlock = false,
                            ignoreLeafValidity = false,
                            supremeParser = supreme,
                            revocation = TEST_REVOCATION,
                        )
                    )
                    checker.verify(
                        certificates = attestationProof,
                        expectedChallenge = challenge
                    ).getOrThrow()
                }

                "as-is" {
                    shouldThrow<CertificateInvalidException> {
                        checker.verify(attestationProof, expectedChallenge = challenge).getOrThrow()
                    }.reason shouldBe CertificateInvalidException.Reason.TRUST
                }
                "empty app trust anchor overrides are rejected at construction" {
                    shouldThrow<AndroidAttestationException> {
                        AndroidAttestationConfiguration.AppData(
                            packageName = packageName,
                            signerFingerprints = setOf(signatureDigest),
                            appVersion = appVersion,
                            deprecatedSecurityLevelUnawareTrustedRootOverrides = emptySet()
                        )
                    }.message.orEmpty() shouldContain "attestation would always fail"
                }

            }

            "and the fake attestation must not verify against the google root key" {
                val trustedChecker = Roboto(
                    AndroidAttestationConfiguration(
                        applications = listOf(
                            AndroidAttestationConfiguration.AppData(
                                packageName = packageName,
                                signerFingerprints = setOf(signatureDigest),
                                appVersion = appVersion,
                            )
                        ),
                        androidVersion = androidVersion,
                        patchLevel = patchLevel,
                        requireStrongBox = false,
                        allowBootloaderUnlock = false,
                        ignoreLeafValidity = false,
                        attestationStatementValiditySeconds = 300,
                        supremeParser = supreme,
                        revocation = TEST_REVOCATION,
                    )
                )
                shouldThrow<CertificateInvalidException> {
                    trustedChecker.verify(
                        certificates = attestationProof,
                        expectedChallenge = challenge
                    ).getOrThrow()
                }.reason shouldBe CertificateInvalidException.Reason.TRUST
            }


            "ignore-non-RKP timely validity" - {
                "baseline OK" - {
                    val trustedChecker = Roboto(
                        AndroidAttestationConfiguration(
                            applications = listOf(
                                AndroidAttestationConfiguration.AppData(
                                    packageName = packageName,
                                    signerFingerprints = setOf(signatureDigest),
                                    appVersion = appVersion,
                                )
                            ),
                            androidVersion = androidVersion,
                            patchLevel = patchLevel,
                            requireStrongBox = false,
                            allowBootloaderUnlock = false,
                            ignoreLeafValidity = false,
                            attestationStatementValiditySeconds = 300,
                            supremeParser = supreme,
                            hardwareTrustedRoots = setOf(TrustedRoot.Certificate(attestationProof.last())),
                            revocation = TEST_REVOCATION,
                        )
                    )

                    "timely valid" {
                        trustedChecker.verify(
                            certificates = attestationProof,
                            expectedChallenge = challenge
                        ).getOrThrow() shouldBe attestationProof
                    }
                    "timely invalid" {
                        shouldThrow<CertificateInvalidException> {
                            trustedChecker.verify(
                                certificates = attestationProof,
                                expectedChallenge = challenge,
                                verificationDate = Instant.DISTANT_FUTURE
                            ).getOrThrow() shouldBe attestationProof
                        }
                    }
                }

                "enforce false, baseline no change" - {
                    val trustedChecker = Roboto(
                        AndroidAttestationConfiguration(
                            applications = listOf(
                                AndroidAttestationConfiguration.AppData(
                                    packageName = packageName,
                                    signerFingerprints = setOf(signatureDigest),
                                    appVersion = appVersion,
                                )
                            ),
                            androidVersion = androidVersion,
                            patchLevel = patchLevel,
                            requireStrongBox = false,
                            allowBootloaderUnlock = false,
                            ignoreLeafValidity = false,
                            attestationStatementValiditySeconds = null,
                            enforceFactoryProvisionedChainValidity = false,
                            supremeParser = supreme,
                            hardwareTrustedRoots = setOf(TrustedRoot.Certificate(attestationProof.last())),
                            revocation = TEST_REVOCATION,
                        )
                    )

                    "OK" {
                        trustedChecker.verify(
                            certificates = attestationProof,
                            expectedChallenge = challenge
                        ).getOrThrow() shouldBe attestationProof
                    }


                    "Still OK in distant future" {
                        trustedChecker.verify(
                            certificates = attestationProof,
                            expectedChallenge = challenge,
                            verificationDate = Instant.DISTANT_FUTURE
                        ).getOrThrow() shouldBe attestationProof
                    }
                }
            }
        }
    }
}
