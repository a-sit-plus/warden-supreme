package at.asitplus.attestation

import at.asitplus.catchingUnwrapped
import ch.veehait.devicecheck.appattest.AppleAppAttest
import ch.veehait.devicecheck.appattest.assertion.AssertionException
import ch.veehait.devicecheck.appattest.attestation.AttestationValidator
import ch.veehait.devicecheck.appattest.common.App
import ch.veehait.devicecheck.appattest.common.AppleAppAttestEnvironment
import ch.veehait.devicecheck.appattest.receipt.ReceiptException
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.dataformat.cbor.CBORFactory
import com.fasterxml.jackson.module.kotlin.registerKotlinModule
import org.bouncycastle.cert.X509CertificateHolder
import java.security.MessageDigest
import java.security.cert.CertPathValidatorException
import java.security.interfaces.ECPublicKey
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.toJavaDuration

actual typealias ValidatedAttestation = ch.veehait.devicecheck.appattest.attestation.ValidatedAttestation

actual typealias Assertion = ch.veehait.devicecheck.appattest.assertion.Assertion

actual typealias AssertionChallengeValidator = ch.veehait.devicecheck.appattest.assertion.AssertionChallengeValidator

internal val appAttestReader = ObjectMapper(CBORFactory())
    .registerKotlinModule()
    .readerFor(AttestationObject::class.java)

internal val assertionReader = ObjectMapper(CBORFactory())
    .registerKotlinModule()
    .readerFor(AssertionEnvelope::class.java)

internal actual fun createIosAttestationVerifier(
    configuration: IosAttestationConfiguration?,
    clock: Clock,
    verificationTimeOffset: Duration,
): IosAttestationVerifier =
    JvmIosAttestationVerifier(configuration?.let { IosSetup(it, clock, verificationTimeOffset) })

internal actual fun parseAssertionWithoutVerification(assertion: ByteArray): Result<Assertion> {
    val envelope = assertionReader.readValue<AssertionEnvelope>(assertion)
    return catchingUnwrapped { Assertion(envelope.signature, envelope.authenticatorDataParsed()) }
}

internal actual fun ValidatedAttestation.describe(iosVersion: ParsedVersions): String =
    "Verified(${certificate.publicKey.algorithm} public key: ${certificate.publicKey.encoded.encodeBase64()}, " +
            "iOS version: (semVer=${iosVersion.first}, buildNumber=[${iosVersion.second}]), app: ${receipt.payload.appId}"

/** Maps the App Attest library's assertion errors to Warden's. */
operator fun AttestationException.Content.iOS.Companion.invoke(cause: AssertionException) = AttestationException.Content.iOS(
    cause.message,
    cause = IosAttestationException(
        cause.message,
        cause,
        reason = when (cause) {
            is AssertionException.InvalidAuthenticatorData -> when (cause.message) {
                "Assertion counter is not greater than the counter saved counter" -> IosAttestationException.Reason.SIG_CTR
                "App ID hash does not match RP ID hash" -> IosAttestationException.Reason.IDENTIFIER
                else -> IosAttestationException.Reason.APP_UNEXPECTED
            }

            is AssertionException.InvalidChallenge -> IosAttestationException.Reason.CHALLENGE
            is AssertionException.InvalidSignature -> IosAttestationException.Reason.APP_UNEXPECTED
        }
    )
)

private class JvmIosAttestationVerifier(private val iosSetup: IosSetup?) : IosAttestationVerifier {

    private fun findMatchingConfiguration(validatedAttestation: ValidatedAttestation) =
        iosSetup?.iosApps?.entries
            ?.find { (_, attest) -> attest.app.appIdentifier == validatedAttestation.receipt.payload.appId.value }?.value
            ?: throw AttestationException.Configuration(
                Platform.IOS, "No matching app for ${validatedAttestation.receipt.payload.appId.value} found",
                cause = NullPointerException()
            )


    // This function assumes expectedChallenge as the complete client data and passes the
    // same bytes below as both referenceClientData and expectedChallenge, so the assertion validator callback has no
    // challenge to extract or compare. Returning true skips only that redundant comparison:
    // validateAssertion() still hashes expectedChallenge, reconstructs the signed assertion data,
    // and verifies its signature with the attested public key. A different challenge therefore
    // produces different signed data and fails signature verification.
    private val noopAssertionChallengeValidator = object : AssertionChallengeValidator {
        override fun validate(
            assertionObj: Assertion,
            clientData: ByteArray,
            attestationPublicKey: ECPublicKey,
            challenge: ByteArray,
        ) = true
    }
    override fun validateAssertionOverChallenge(
        validatedAttestation: ValidatedAttestation,
        assertion: ByteArray,
        expectedChallenge: ByteArray,
        lastSeenCounter: Long,
        maxCounterAdvance: Long
    ): Result<Assertion> {
        return with(noopAssertionChallengeValidator) {
            validateAssertion(
                validatedAttestation,
                assertion,
                expectedChallenge,
                expectedChallenge,
                lastSeenCounter, maxCounterAdvance
            )
        }
    }

    context(validator: AssertionChallengeValidator)
    override fun validateAssertion(
        validatedAttestation: ValidatedAttestation,
        assertion: ByteArray,
        referenceClientData: ByteArray,
        expectedChallenge: ByteArray,
        lastSeenCounter: Long,
        maxCounterAdvance: Long
    ): Result<Assertion> = catchingUnwrapped {
        findMatchingConfiguration(validatedAttestation).let { attest ->
            catchingUnwrapped {
                attest.createAssertionValidator(validator).validate(
                    assertion,
                    referenceClientData,
                    validatedAttestation.receipt.payload.attestationCertificate.value.publicKey as ECPublicKey,
                    lastSeenCounter,
                    expectedChallenge
                ).also { assertion ->
                    if (assertion.authenticatorData.signCount -lastSeenCounter > maxCounterAdvance) {
                        val msg =
                            "iOS Assertion counter is ${assertion.authenticatorData.signCount}, but should be at most have advanced by $maxCounterAdvance since $lastSeenCounter"
                        throw AttestationException.Content.iOS(
                            msg,
                            IosAttestationException(msg, reason = IosAttestationException.Reason.SIG_CTR)
                        )
                    }
                }
            }.getOrElse {
                throw when (it) {
                    is AssertionException -> AttestationException.Content.iOS(it)
                    is AttestationException -> throw it
                    else -> AttestationException.Content.iOS(
                        it.message,
                        IosAttestationException(reason = IosAttestationException.Reason.APP_UNEXPECTED)
                    )
                }
            }
        }
    }

    override fun verifyAttestation(
        attestationObject: ByteArray,
        expectedChallenge: ByteArray,
        assertionData: AssertionData?,
        counter: Long,
    ): AttestationResult = catchingUnwrapped {
        if (iosSetup == null) throw AttestationException.Configuration(
            Platform.IOS,
            message = "iOS Attestation is not configured",
            IllegalArgumentException()
        )
        log.debug("Verifying iOS attestation")

        val parsedAttestationCert =
            X509CertificateHolder(appAttestReader.readValue<AttestationObject>(attestationObject).attStmt.x5c.first())

        val results = iosSetup.attestationValidators.map { (app, validators) ->

            //this exception is a also encompasses trust anchor mismatches
            var res: Result<ValidatedAttestation> = Result.failure(ReceiptException.InvalidCertificateChain(""))
            validators.forEach { attestationValidator ->
                //check for trust-anchor mismatch
                if (res.isFailure && (res.exceptionOrNull() is ReceiptException.InvalidCertificateChain)) {
                    res = catchingUnwrapped {
                        attestationValidator.validate(
                            attestationObject = attestationObject,
                            keyIdBase64 = MessageDigest.getInstance("SHA-256")
                                .digest(parsedAttestationCert.subjectPublicKeyInfo.publicKeyData.bytes)
                                .encodeBase64(),
                            serverChallenge = expectedChallenge,
                        )
                    }
                }
                //else we NOOP through the rest of the configured validators (and thus through configured trust anchors)
                //if a trust anchor mismatched, the above if clause is tried with the next validator in line
            }
            //and app to result, so we get the one successful result (if any)
            app to res
        }

        if (results.filter { (_, result) -> result.isFailure }.size == results.size)
            throw results.first().second.exceptionOrNull()!!

        val result: Pair<IosAttestationConfiguration.AppData, ValidatedAttestation> =
            results.first { (_, result) -> result.isSuccess }.let { (app, res) -> app to res.getOrNull()!! }


        val notBefore =
            result.second.receipt.payload.notBefore?.value ?: result.second.receipt.payload.creationTime.value
        if (notBefore > iosSetup.appAttestClock.instant())
            throw AttestationException.Content.iOS(
                message = "Attestation statement created after ${iosSetup.appAttestClock.instant()}: $notBefore",
                cause = IosAttestationException(reason = IosAttestationException.Reason.STATEMENT_TIME)
            )

        val iosVersion = result.first.iosVersionOverride ?: iosSetup.iosVersion

        var parsedVersion: ParsedVersions = null to null
        iosVersion?.let { configuredVersion ->
            parsedVersion = result.second.certificate.appAttestOsVersions()
            catchingUnwrapped {
                if (configuredVersion > parsedVersion) {
                    val explanation =
                        "Parsed iOS versions (${parsedVersion.first}, ${parsedVersion.second}) < $configuredVersion"

                    return AttestationResult.Error(
                        explanation,
                        AttestationException.Content.iOS(
                            explanation,
                            cause = IosAttestationException(
                                explanation,
                                reason = IosAttestationException.Reason.OS_VERSION
                            )
                        )
                    )
                }
            }.getOrElse {
                (it.message ?: "Error comparing iOS Versions").let { msg ->
                    return AttestationResult.Error(
                        msg,
                        AttestationException.Content.iOS(
                            msg,
                            cause = IosAttestationException(
                                msg,
                                cause = it,
                                reason = IosAttestationException.Reason.OS_VERSION
                            )
                        )
                    )
                }
            }
        }

        return assertionData?.let { assertionData ->
            catchingUnwrapped {
                val challengeWasValidatedByAttestation = object : AssertionChallengeValidator {
                    override fun validate(
                        assertionObj: Assertion,
                        clientData: ByteArray,
                        attestationPublicKey: ECPublicKey,
                        challenge: ByteArray,
                    ): Boolean = true // challenge is bound by the fresh attestation; assertion must have counter 1
                }
                val assertion = with(challengeWasValidatedByAttestation) {
                    validateAssertion(
                        validatedAttestation = result.second,
                        assertion = assertionData.assertion,
                        referenceClientData = assertionData.clientData,
                        expectedChallenge = expectedChallenge,
                        lastSeenCounter = counter,
                        maxCounterAdvance = Long.MAX_VALUE,
                    )
                }.getOrThrow()
                return if (assertion.authenticatorData.signCount != 1L) "iOS Assertion counter is ${assertion.authenticatorData.signCount}, but should be 1".let { msg ->
                    AttestationResult.Error(
                        msg,
                        AttestationException.Content.iOS(
                            msg,
                            cause = IosAttestationException(msg, reason = IosAttestationException.Reason.SIG_CTR)
                        )
                    )
                }
                else AttestationResult.IOS.Verified(
                    result.second,
                    parsedVersion,
                    assertionData.clientData to assertion,
                )
            }.getOrElse {
                AttestationResult.Error(
                    it.message ?: "iOS Assertion validation error due to ${it::class.simpleName}",
                    encapsulateIosAttestationException(it)

                )
            }
        } ?: AttestationResult.IOS.Verified(result.second, parsedVersion, null)

    }.getOrElse {
        AttestationResult.Error(
            it.message ?: "iOS Attestation failed due to ${it::class.simpleName}",
            encapsulateIosAttestationException(it)
        )
    }

    private fun encapsulateIosAttestationException(it: Throwable): AttestationException {
        /*@formatter:off*/
        return it as? AttestationException.Configuration ?: if (it is ch.veehait.devicecheck.appattest.attestation.AttestationException) {
            /*@formatter:on*/
            when (it) {
                is ch.veehait.devicecheck.appattest.attestation.AttestationException.InvalidAuthenticatorData -> {
                    AttestationException.Content.iOS(
                        cause = IosAttestationException(
                            cause = it,
                            reason = if (it.message?.startsWith("App ID does not match RP ID hash") == true ||
                                it.message?.startsWith("AAGUID does match neither") == true
                            ) IosAttestationException.Reason.IDENTIFIER else IosAttestationException.Reason.APP_UNEXPECTED
                        )
                    )
                }

                is ch.veehait.devicecheck.appattest.attestation.AttestationException.InvalidCertificateChain -> {
                    var ex = it.cause
                    while (ex !is CertPathValidatorException) {
                        if (ex == null) return AttestationException.Certificate.Trust.iOS(cause = it)
                        ex = ex.cause
                    }
                    if ((ex.reason == CertPathValidatorException.BasicReason.NOT_YET_VALID) || (ex.reason == CertPathValidatorException.BasicReason.EXPIRED))
                        AttestationException.Certificate.Time.iOS(cause = ex)
                    else AttestationException.Certificate.Trust.iOS(cause = ex)
                }

                is ch.veehait.devicecheck.appattest.attestation.AttestationException.InvalidFormatException,
                is ch.veehait.devicecheck.appattest.attestation.AttestationException.InvalidPublicKey ->
                    AttestationException.Content.iOS(
                        cause = IosAttestationException(
                            cause = it,
                            reason = IosAttestationException.Reason.APP_UNEXPECTED
                        )
                    )

                is ch.veehait.devicecheck.appattest.attestation.AttestationException.InvalidNonce ->
                    AttestationException.Content.iOS(
                        it.message,
                        IosAttestationException(it.message, it, IosAttestationException.Reason.CHALLENGE)
                    )

                is ch.veehait.devicecheck.appattest.attestation.AttestationException.InvalidReceipt -> {
                    var ex = it.cause
                    while (ex !is ReceiptException.InvalidPayload) {
                        if (ex == null) return AttestationException.Content.iOS(
                            cause = IosAttestationException(
                                cause = it,
                                reason = IosAttestationException.Reason.APP_UNEXPECTED
                            )
                        )
                        ex = ex.cause
                    }
                    if (ex.message?.startsWith("Receipt's creation time is after") == true)
                        AttestationException.Content.iOS(
                            cause = IosAttestationException(
                                cause = ex,
                                reason = IosAttestationException.Reason.STATEMENT_TIME
                            ),
                        )
                    else AttestationException.Content.iOS(
                        cause = IosAttestationException(
                            cause = it,
                            reason = IosAttestationException.Reason.APP_UNEXPECTED
                        )
                    )
                }
            }
        } else it as? AttestationException
            ?: AttestationException.Content.iOS(
                cause = IosAttestationException(
                    cause = it,
                    reason = IosAttestationException.Reason.APP_UNEXPECTED
                )
            )
    }
}

private class IosSetup(
    iosAttestationConfiguration: IosAttestationConfiguration,
    clock: Clock,
    verificationTimeOffset: Duration
) {
    val appAttestClock: java.time.Clock = java.time.Clock.offset(
        clock.toJavaClock(),
        verificationTimeOffset.toJavaDuration()
    )
    val iosApps: Map<IosAttestationConfiguration.AppData, AppleAppAttest> =
        iosAttestationConfiguration.applications.associateWith { appData ->
            AppleAppAttest(
                app = App(appData.teamIdentifier, appData.bundleIdentifier),
                appleAppAttestEnvironment = if (appData.sandbox) AppleAppAttestEnvironment.DEVELOPMENT else AppleAppAttestEnvironment.PRODUCTION,
            )
        }


    val attestationValidators: Map<IosAttestationConfiguration.AppData, List<AttestationValidator>> =
        iosApps.map { (cfg, app) ->

            val anchors = cfg.trustedRootOverrides ?: iosAttestationConfiguration.trustedRoots
            cfg to anchors.map { trustAnchor ->
                app.createAttestationValidator(
                    clock = appAttestClock,
                    receiptValidator = app.createReceiptValidator(
                        clock = appAttestClock,
                        maxAge = iosAttestationConfiguration.attestationStatementValiditySeconds.seconds.toJavaDuration(),
                        trustAnchor = trustAnchor.receiptRoot.jcaTrustAnchor
                    ),
                    trustAnchor = trustAnchor.attestationRoot.jcaTrustAnchor,
                )
            }
        }.toMap()
    val iosVersion: IosAttestationConfiguration.OsVersions? = iosAttestationConfiguration.iosVersion
}
