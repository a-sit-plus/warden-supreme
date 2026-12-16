@file:JvmMultifileClass
@file:JvmName("MakotoKt")

package at.asitplus.attestation


import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.Signum
import at.asitplus.signum.supreme.installSupremeMlDsa


import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.Roboto
import at.asitplus.attestation.android.exceptions.AttestationValueException
import at.asitplus.attestation.android.exceptions.CertificateInvalidException
import at.asitplus.attestation.android.exceptions.RevocationException
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.Attestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey
import at.asitplus.signum.indispensable.equalsCryptographically
import kotlin.jvm.JvmMultifileClass
import kotlin.jvm.JvmName
import kotlin.jvm.JvmOverloads
import kotlin.math.max
import kotlin.math.min
import kotlin.time.*
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Default, functional Android and Apple App and Key Attestation in all its glory.
 *
 * Once configured, this class provides a streamlined interface for mobile client attestation
 *
 * @param androidAttestationConfiguration Configuration for Android key attestation.
 * See [AndroidAttestationConfiguration]
 * for details.
 * @param iosAttestationConfiguration IOS AppAttest configuration.  See [IosAttestationConfiguration] for details.
 * @param clock a clock to set the time of verification (used for certificate validity checks)
 * @param verificationTimeOffset allows for fine-grained clock drift compensation (this offsets the certificate validity duration checks and attestation statement validity checks); can be negative. **Note that this is a real offset, shifting the time window of validity, not extending it!**
 *
 * @throws IllegalArgumentException if neither Android nor iOS attestation configuration is provided
 */
@OptIn(ExperimentalTime::class)
class Makoto
@Throws(IllegalArgumentException::class) private constructor(
    val iosAttestationConfiguration: IosAttestationConfiguration?,
    val androidAttestationConfiguration: AndroidAttestationConfiguration?,
    val clock: Clock = Clock.System,
    val verificationTimeOffset: Duration = DEFAULT_TIME_OFFSET
) : AttestationService() {

    init {
        // ML-DSA keys (iOS ClientData v2, Android leaf keys) decode through Signum's providers
        Signum.installSupremeMlDsa()
        require(androidAttestationConfiguration != null || iosAttestationConfiguration != null) { "At least one attestation configuration (iOS or Android) must be provided" }
    }

    /**
     * Default, functional Android and Apple App and Key Attestation in all its glory.
     *
     * Once configured, this class provides a streamlined interface for mobile client attestation
     *
     * @param androidAttestationConfiguration Configuration for Android key attestation.
     * See [AndroidAttestationConfiguration]
     * for details.
     * @param iosAttestationConfiguration IOS AppAttest configuration.  See [IosAttestationConfiguration] for details.
     * @param clock a clock to set the time of verification (used for certificate validity checks)
     * @param verificationTimeOffset allows for fine-grained clock drift compensation (this offsets the certificate validity duration checks and attestation statement validity checks); can be negative. **Note that this is a real offset, shifting the time window of validity, not extending it!**
     *
     * @throws IllegalArgumentException if neither Android nor iOS attestation configuration is provided
     */
    constructor(
        androidAttestationConfiguration: AndroidAttestationConfiguration,
        iosAttestationConfiguration: IosAttestationConfiguration,
        clock: Clock = Clock.System,
        verificationTimeOffset: Duration = DEFAULT_TIME_OFFSET
    ) : this(iosAttestationConfiguration, androidAttestationConfiguration, clock, verificationTimeOffset)

    /**
     * Android-only App and Key Attestation
     *
     * Once configured, this class provides a streamlined interface for mobile client attestation
     *
     * @param androidAttestationConfiguration Configuration for Android key attestation.
     * See [AndroidAttestationConfiguration]
     * for details.
     * @param clock a clock to set the time of verification (used for certificate validity checks)
     * @param verificationTimeOffset allows for fine-grained clock drift compensation (this offsets the certificate validity duration checks and attestation statement validity checks); can be negative. **Note that this is a real offset, shifting the time window of validity, not extending it!**
     *
     * @throws IllegalArgumentException if neither Android nor iOS attestation configuration is provided
     */
    constructor(
        androidAttestationConfiguration: AndroidAttestationConfiguration,
        clock: Clock = Clock.System,
        verificationTimeOffset: Duration = DEFAULT_TIME_OFFSET
    ) : this(iosAttestationConfiguration = null, androidAttestationConfiguration, clock, verificationTimeOffset)


    /**
     * iOS-only and Apple App and Key Attestation.
     *
     * Once configured, this class provides a streamlined interface for mobile client attestation
     *
     * @param iosAttestationConfiguration IOS AppAttest configuration.  See [IosAttestationConfiguration] for details.
     * @param clock a clock to set the time of verification (used for certificate validity checks)
     * @param verificationTimeOffset allows for fine-grained clock drift compensation (this offsets the certificate validity duration checks and attestation statement validity checks); can be negative. **Note that this is a real offset, shifting the time window of validity, not extending it!**
     *
     * @throws IllegalArgumentException if neither Android nor iOS attestation configuration is provided
     */
    constructor(
        iosAttestationConfiguration: IosAttestationConfiguration,
        clock: Clock = Clock.System,
        verificationTimeOffset: Duration = DEFAULT_TIME_OFFSET
    ) : this(iosAttestationConfiguration, androidAttestationConfiguration = null, clock, verificationTimeOffset)

    /**
     * Combined Android and iOS attestation with the system clock and [DEFAULT_TIME_OFFSET].
     *
     * On the JVM, there are also variants that accept a `java.time` offset and clock.
     *
     * @throws IllegalArgumentException if neither Android nor iOS attestation configuration is provided
     */
    @Throws(IllegalArgumentException::class)
    constructor(
        iosAttestationConfiguration: IosAttestationConfiguration,
        androidAttestationConfiguration: AndroidAttestationConfiguration,
    ) : this(iosAttestationConfiguration, androidAttestationConfiguration, Clock.System, DEFAULT_TIME_OFFSET)

    /** Android-only attestation with the system clock and [DEFAULT_TIME_OFFSET]. */
    @Throws(IllegalArgumentException::class)
    constructor(androidAttestationConfiguration: AndroidAttestationConfiguration) :
            this(null, androidAttestationConfiguration, Clock.System, DEFAULT_TIME_OFFSET)

    /** iOS-only attestation with the system clock and [DEFAULT_TIME_OFFSET]. */
    @Throws(IllegalArgumentException::class)
    constructor(iosAttestationConfiguration: IosAttestationConfiguration) :
            this(iosAttestationConfiguration, null, Clock.System, DEFAULT_TIME_OFFSET)

    /**
     * Combined Android and iOS attestation, for Java callers. Kotlin callers use the `Makoto` factory function of the JVM sources, which takes the same parameters.
     *
     * @param verificationTimeOffset allows for fine-grained clock drift compensation (this duration is added to the certificate validity checks); can be negative.
     * @param javaClock a clock to set the time of verification; the system clock if omitted
     */
    @JvmOverloads
    internal constructor(
        iosAttestationConfiguration: IosAttestationConfiguration,
        androidAttestationConfiguration: AndroidAttestationConfiguration,
        verificationTimeOffset: JavaDuration,
        javaClock: JavaClock? = null,
    ) : this(iosAttestationConfiguration, androidAttestationConfiguration, javaClock?.toKotlin() ?: Clock.System, verificationTimeOffset.toKotlin())

    /**
     * Android-only attestation, for Java callers. Kotlin callers use the `Makoto` factory function of the JVM sources, which takes the same parameters.
     *
     * @param verificationTimeOffset allows for fine-grained clock drift compensation (this duration is added to the certificate validity checks); can be negative.
     * @param javaClock a clock to set the time of verification; the system clock if omitted
     */
    @JvmOverloads
    internal constructor(
        androidAttestationConfiguration: AndroidAttestationConfiguration,
        verificationTimeOffset: JavaDuration,
        javaClock: JavaClock? = null,
    ) : this(null, androidAttestationConfiguration, javaClock?.toKotlin() ?: Clock.System, verificationTimeOffset.toKotlin())

    /**
     * iOS-only attestation, for Java callers. Kotlin callers use the `Makoto` factory function of the JVM sources, which takes the same parameters.
     *
     * @param verificationTimeOffset allows for fine-grained clock drift compensation (this duration is added to the certificate validity checks); can be negative.
     * @param javaClock a clock to set the time of verification; the system clock if omitted
     */
    @JvmOverloads
    internal constructor(
        iosAttestationConfiguration: IosAttestationConfiguration,
        verificationTimeOffset: JavaDuration,
        javaClock: JavaClock? = null,
    ) : this(iosAttestationConfiguration, null, javaClock?.toKotlin() ?: Clock.System, verificationTimeOffset.toKotlin())

    private val androidAttestationVerifier: Roboto? = androidAttestationConfiguration?.let { cfg ->
        val androidOffset = catchingUnwrapped {
            verificationTimeOffset.inWholeSeconds.plusExact(cfg.verificationSecondsOffset)
        }.getOrElse { throw AttestationException.Configuration(Platform.ANDROID, "Offset too large!", cause = it) }

        val correctlyOffsetAndroidConfig =
            androidAttestationConfiguration.copy(verificationSecondsOffset = androidOffset)

        catchingUnwrapped { Roboto(correctlyOffsetAndroidConfig) { expected, actual -> expected contentEquals actual } }.getOrElse {
            throw AttestationException.Configuration(Platform.ANDROID, it.message, cause = it)
        }

    }

    /**
     * Closes the Android revocation list loaders created from [androidAttestationConfiguration], including their
     * HTTP clients (see [Roboto.close]).
     *
     * A [Makoto] is meant to be created once and used for the lifetime of a service. Call this when the service stops.
     * This instance must not be used for verification afterwards. It may be called more than once.
     */
    override fun close() {
        androidAttestationVerifier?.close()
    }

    internal fun revocationListsFor(attestationProof: List<ByteArray>, challenge: ByteArray) =
        if (attestationProof.size > 2) androidAttestationVerifier?.revocationListsForChallenge(challenge).orEmpty()
        else emptyList()

    private fun revocationListsFor(attestationProof: Attestation, challenge: ByteArray) =
        if (attestationProof is AndroidKeystoreAttestation)
            androidAttestationVerifier?.revocationListsForChallenge(challenge).orEmpty()
        else emptyList()

    private val iosVerifier = catchingUnwrapped {
        createIosAttestationVerifier(iosAttestationConfiguration, clock, verificationTimeOffset)
    }.getOrElse { throw AttestationException.Configuration(Platform.IOS, it.message, it) }

    /**
     * The shortest attestation validity duration over Android and iOS configuration.
     * Useful to get the shortest sensible nonce validity duration
     */
    val shortestValidityDuration: Duration? = shortestDurationInternal(
        iosAttestationConfiguration?.attestationStatementValiditySeconds,
        androidAttestationConfiguration?.attestationStatementValiditySeconds
    )


    /**
     * The longest attestation validity duration over Android and iOS configuration.
     * Useful to get the longest sensible nonce validity duration
     */
    val longestValidityDuration: Duration? = longestDurationInternal(
        iosAttestationConfiguration?.attestationStatementValiditySeconds,
        androidAttestationConfiguration?.attestationStatementValiditySeconds
    )

    override val ios = object : IOS {
        override fun verifyAppAttestation(attestationObject: ByteArray, challenge: ByteArray) =
            iosVerifier.verifyAttestation(attestationObject, challenge, assertionData = null, counter = 0L)

        override fun verifyCombined(
            attestationObject: ByteArray,
            assertionFromDevice: ByteArray,
            referenceClientData: ByteArray,
            challenge: ByteArray,
        ) = iosVerifier.verifyAttestation(
            attestationObject,
            challenge,
            assertionData = AssertionData(assertionFromDevice, referenceClientData),
            0
        )


        override fun validateAssertionOverChallenge(
            validatedAttestation: ValidatedAttestation,
            assertion: ByteArray,
            expectedChallenge: ByteArray,
            lastSeenCounter: Long,
            maxCounterAdvance: Long
        ): Result<Assertion> = iosVerifier.validateAssertionOverChallenge(
            validatedAttestation, assertion, expectedChallenge, lastSeenCounter, maxCounterAdvance
        )

        context(validator: AssertionChallengeValidator)
        override fun validateAssertion(
            validatedAttestation: ValidatedAttestation,
            assertion: ByteArray,
            referenceClientData: ByteArray,
            expectedChallenge: ByteArray,
            lastSeenCounter: Long,
            maxCounterAdvance: Long
        ): Result<Assertion> = iosVerifier.validateAssertion(
            validatedAttestation, assertion, referenceClientData, expectedChallenge, lastSeenCounter, maxCounterAdvance
        )
    }

    override val android = object : Android {
        override suspend fun verifyKeyAttestation(certificates: CertificateChain, expectedChallenge: ByteArray) =
            verifyAndroidKeyAttestation(expectedChallenge, certificates.size) { certificates }

    }

    /**
     * Collects a debug dump of an attestation call.
     * Use this if you called ```verifyAttestation(
     *               attestationProof: List<ByteArray>,
     *               challenge: ByteArray,
     *               clientData: ByteArray?
     *           ): AttestationResult```
     *
     *  The resulting [WardenDebugAttestationStatement] features JSON-based`.serialize()` and `deserialize()` methods
     */
    @JvmName("collectKeyAttestationLegacy")
    fun collectDebugInfo(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        clientData: ByteArray? = null
    ) = WardenDebugAttestationStatement(
        method = WardenDebugAttestationStatement.Method.LEGACY,
        androidAttestationConfiguration = androidAttestationConfiguration,
        iosAttestationConfiguration = iosAttestationConfiguration,
        genericAttestationProof = attestationProof,
        challenge = challenge,
        clientData = clientData,
        verificationTime = clock.now(),
        verificationTimeOffset = verificationTimeOffset,
        revocationLists = revocationListsFor(attestationProof, challenge),
        version = version
    )


    /**
     * Collects a debug dump of an attestation call.
     * Use this if you called  ```verifyKeyAttestation(
     *         attestationProof: List<ByteArray>,
     *         challenge: ByteArray,
     *         encodedPublicKey: ByteArray
     *     ): KeyAttestation<PublicKey>```
     *
     *  The resulting [WardenDebugAttestationStatement] features JSON-based`.serialize()` and `deserialize()` methods
     */
    @Suppress("UNUSED")
    fun collectDebugInfo(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        rawPublicKey: ByteArray
    ) = WardenDebugAttestationStatement(
        method = WardenDebugAttestationStatement.Method.KEY_ATTESTATION_LEGACY_RAW,
        androidAttestationConfiguration = androidAttestationConfiguration,
        iosAttestationConfiguration = iosAttestationConfiguration,
        genericAttestationProof = attestationProof,
        challenge = challenge,
        clientData = rawPublicKey,
        verificationTime = clock.now(),
        verificationTimeOffset = verificationTimeOffset,
        revocationLists = revocationListsFor(attestationProof, challenge),
        version = version
    )

    /**
     * Collects a debug dump of an attestation call.
     * Use this if you called ```verifyKeyAttestation(
     *         attestationProof: Attestation,
     *         challenge: ByteArray
     *     ): KeyAttestation<PublicKey>```
     *
     *  The resulting [WardenDebugAttestationStatement] features JSON-based`.serialize()` and `deserialize()` methods
     */
    fun collectDebugInfo(
        attestationProof: Attestation,
        challenge: ByteArray
    ) = WardenDebugAttestationStatement(
        method = WardenDebugAttestationStatement.Method.SUPREME,
        androidAttestationConfiguration = androidAttestationConfiguration,
        iosAttestationConfiguration = iosAttestationConfiguration,
        keyAttestation = attestationProof,
        challenge = challenge,
        verificationTime = clock.now(),
        verificationTimeOffset = verificationTimeOffset,
        revocationLists = revocationListsFor(attestationProof, challenge),
        version = version
    )

    /** [collectDebugInfo] for Java callers. Kotlin callers use the extension of the same name. */
    @JvmName("collectDebugInfo")
    internal fun collectDebugInfoForJava(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        publicKey: JavaPublicKey,
    ): WardenDebugAttestationStatement = collectLegacyDebugInfoForJava(attestationProof, challenge, publicKey)

    override suspend fun verifyAttestation(
        attestationProof: List<ByteArray>,
        challenge: ByteArray,
        clientData: ByteArray?
    ): AttestationResult {
        log.debug("attestation proof length: ${attestationProof.size}")
        return if (attestationProof.isEmpty())
            IllegalArgumentException().encapsulateToUnknown("Attestation proof is empty")
        else if (attestationProof.size > 2) verifyAttestationAndroid(challenge, attestationProof.size) {
            attestationProof.parseCertificates()
        }.let {
            if (it is AttestationResult.Android) clientData?.let { encodedKey ->
                val attestedLeafKey = it.attestationCertificateChain.requireLeafAttestationCertificateForKeyBinding().fold(
                    onSuccess = { leaf -> leaf.publicKey },
                    onFailure = { return it.toAttestationResultError() }
                )
                val claimedKey = catchingUnwrapped { SignumPublicKey.fromAsn1(encodedKey) }.getOrNull()
                if (claimedKey == null || !attestedLeafKey.equalsCryptographically(claimedKey)) {
                    "Attested public key does not match provided public key".let { msg ->
                        AttestationResult.Error(
                            msg, AttestationException.Content.Android(
                                msg,
                                AttestationValueException(
                                    msg, reason = AttestationValueException.Reason.APP_UNEXPECTED,
                                    expectedValue = encodedKey,
                                    actualValue = attestedLeafKey.asn1.toDer()
                                )
                            )
                        )
                    }
                } else it
            } ?: it
            else it
        }
        else {
            catchingUnwrapped {
                iosVerifier.verifyAttestation(
                    attestationProof.first(),
                    challenge,
                    clientData?.let { AssertionData(attestationProof[1], it) },
                    counter = 0L
                )

            }.getOrElse {
                //if attestationProof contains no assertion, but clientData is set, for example
                log.warn("Could not verify attestation proof: ${attestationProof.map { it.encodeBase64() }}")
                return if (it is IndexOutOfBoundsException)
                    it.encapsulateToUnknown("Invalid length of attestation proof: ${it.message}")
                else it.encapsulateToUnknown(
                    "Could not verify client integrity due to internal error: " +
                            "${it::class.simpleName}${it.message?.let { ". $it" }}"
                )
            }
        }
    }

    override suspend fun verifyKeyAttestation(
        attestationProof: Attestation,
        challenge: ByteArray
    ): KeyAttestation<SignumPublicKey> = when (attestationProof) {
        is IosHomebrewAttestation -> {
            if (IosHomebrewAttestation.ClientData(
                    attestationProof.parsedClientData.publicKey,
                    challenge
                ) != attestationProof.parsedClientData
            )
                KeyAttestation(
                    null, AttestationResult.Error(
                        "Challenge mismatch",
                        AttestationException.Content.iOS(cause = IosAttestationException(reason = IosAttestationException.Reason.CHALLENGE))
                    )
                )
            else iosVerifier.verifyAttestation(
                attestationProof.attestation,
                attestationProof.clientDataJSON,
                assertionData = null,
                counter = 0L,
            ).let { KeyAttestation(if (it is AttestationResult.Error) null else attestationProof.parsedClientData.publicKey, it) }
        }

        is AndroidKeystoreAttestation -> attestationProof.rawCertificateChain.let { encoded ->
            verifyAndroidKeyAttestation(challenge, encoded.size) { encoded.parseCertificates() }
        }

        //Signum will remove IosLegacyHomebrewAttestation in new version
        else -> KeyAttestation(
            null, AttestationResult.Error(
                "${attestationProof::class.simpleName} is unsupported",
                AttestationException.Content.Unknown(
                    "${attestationProof::class.simpleName} is unsupported",
                    cause = IllegalArgumentException()
                )
            )
        )
    }

    /**
     * Verifies [Android Key Attestation](https://developer.android.com/training/articles/security-key-attestation) based
     * the provided certificate chain (the leaf ist the attestation certificate, the root must be one of the
     * [Google Hardware Attestation Root certificates](https://developer.android.com/training/articles/security-key-attestation#root_certificate)).
     *
     * Warden Supreme intentionally does not support chains based on Android's `ATTEST_KEY` purpose, where an
     * attested key creates certificates or subordinate keys below itself. Supporting that safely would make
     * certificate-chain validation more complex and requires thorough investigation to ensure length-extension-style
     * attacks remain prohibited. Hence, key binding only works when the leaf certificate is itself the attestation
     * certificate.
     *
     * The supplied chain runs from the attestation certificate up to a Google Hardware Attestation Root certificate.
     * @param expectedChallenge the challenge to be verified against
     *
     * @return [AttestationResult.Android] on success [AttestationResult.Error] in case attestation failed
     */
    /** Verifies an Android key attestation and binds the leaf's key. See [verifyAttestationAndroid] for the arguments. */
    private suspend fun verifyAndroidKeyAttestation(
        expectedChallenge: ByteArray,
        certificateCount: Int,
        readCertificates: () -> CertificateChain,
    ): KeyAttestation<SignumPublicKey> =
        when (val result = verifyAttestationAndroid(expectedChallenge, certificateCount, readCertificates)) {
            is AttestationResult.Android -> result.attestationCertificateChain.requireLeafAttestationCertificateForKeyBinding().fold(
                onSuccess = { leaf -> KeyAttestation(leaf.publicKey, result) },
                onFailure = { KeyAttestation(null, it.toAttestationResultError()) },
            )
            else -> KeyAttestation(null, result)
        }

    /**
     * Parses DER-encoded certificates, leaving out those that fail to parse.
     * [verifyAttestationAndroid] reports a chain that lost certificates this way as unparsable.
     */
    private fun List<ByteArray>.parseCertificates(): CertificateChain =
        mapNotNull { catchingUnwrapped { Certificate.fromAsn1(it) }.getOrNull() }

    private suspend fun verifyAttestationAndroid(
        expectedChallenge: ByteArray,
        certificateCount: Int,
        readCertificates: () -> CertificateChain,
    ): AttestationResult {
        var certificates: CertificateChain = emptyList()
        return catchingUnwrapped {
            if (androidAttestationVerifier == null) throw AttestationException.Configuration(
                Platform.ANDROID,
                message = "Android Attestation is not configured",
                IllegalArgumentException()
            )
            log.debug("Verifying Android attestation")
            if (certificateCount == 0) return AttestationResult.Error(
                "Android attestation proof is empty",
                AttestationException.Content.Unknown(
                    "Android attestation proof is empty",
                    IllegalArgumentException()
                )
            )
            certificates = readCertificates()
            if (certificates.size != certificateCount)
                return AttestationResult.Error(
                    "Could not parse Android attestation certificate chain",
                    AttestationException.Content.Android(
                        "Could not parse Android attestation certificate chain",
                        cause = AttestationValueException(
                            "At least one certificate failed to parse",
                            reason = AttestationValueException.Reason.APP_UNEXPECTED,
                            expectedValue = certificateCount,
                            actualValue = certificates.size
                        )
                    )
                )

            //throws exception on fail, so if we get past it -> all green
            androidAttestationVerifier.verify(certificates, clock.now(), expectedChallenge).getOrThrow()

            AttestationResult.Android.Verified(certificates)
        }.getOrElse {
            AttestationResult.Error(
                "Android Attestation Error: " + (it.message ?: it::class.simpleName),
                it.toAndroidAttestationException(certificates),
            )
        }
    }

    /** Maps the cause of a failed Android verification of [certificates] to the matching [AttestationException]. */
    private fun Throwable.toAndroidAttestationException(certificates: CertificateChain): AttestationException = when (this) {
        is AttestationException.Configuration -> this
        is CertificateInvalidException ->
            if (reason == CertificateInvalidException.Reason.TIME) AttestationException.Certificate.Time.Android(cause = this)
            else AttestationException.Certificate.Trust.Android(cause = this)

        is RevocationException -> AttestationException.Certificate.Trust.Android(message, this)
        else if isPlatformCertificateException() -> AttestationException.Certificate.Trust.Android(
            cause = CertificateInvalidException(
                message = message ?: "",
                cause = this,
                reason = CertificateInvalidException.Reason.TRUST,
                certificateChain = certificates,
                invalidCertificate = null
            )
        )

        is AttestationValueException -> AttestationException.Content.Android(cause = this, message = message)
        else -> AttestationException.Content.Android(
            cause = AttestationValueException(
                message = message,
                cause = this,
                reason = AttestationValueException.Reason.APP_UNEXPECTED,
                expectedValue = "",
                actualValue = null
            )
        )
    }

    inline fun <T : Any, R> KeyAttestation<T>.foldTyped(
        onError: (AttestationResult.Error) -> R,
        onSuccess: (T, AttestationResult.Verified) -> R
    ): R = if (isSuccess) onSuccess(attestedPublicKey!!, details as AttestationResult.Verified)
    else onError(details as AttestationResult.Error)

    companion object {
        /**
         * Sane default to account for clock drifts seen in practice
         */
        val DEFAULT_TIME_OFFSET = 5.minutes

        /**
         * Nomen est omen; takes two durations in seconds (with the second one nullable) and returns the shorter one
         * as [Duration]
         */
        fun shortestDuration(firstInSeconds: Long, secondInSeconds: Long?): Duration =
            if (secondInSeconds == null) firstInSeconds.seconds
            else min(secondInSeconds, firstInSeconds).seconds

        /**
         * Nomen est omen; takes two durations in seconds (with the second one nullable) and returns the shorter one
         * as [Duration]
         */
        fun longestDuration(firstInSeconds: Long, secondInSeconds: Long?): Duration =
            if (secondInSeconds == null) firstInSeconds.seconds
            else max(secondInSeconds, firstInSeconds).seconds

        private fun shortestDurationInternal(firstInSeconds: Long?, secondInSeconds: Long?): Duration? {
            if (firstInSeconds == null && secondInSeconds == null) return null

            return if (secondInSeconds == null) shortestDuration(firstInSeconds!!, secondInSeconds)
            else shortestDuration(secondInSeconds, firstInSeconds)
        }

        private fun longestDurationInternal(firstInSeconds: Long?, secondInSeconds: Long?): Duration? {
            if (firstInSeconds == null && secondInSeconds == null) return null

            return if (secondInSeconds == null) longestDuration(firstInSeconds!!, secondInSeconds)
            else longestDuration(secondInSeconds, firstInSeconds)
        }

        /**
         * Version String of the current Warden Supreme release
         */
        val version: String = wardenVersion

    }

}

/** Warden Supreme binds a key only if the leaf certificate itself carries the attestation (no `ATTEST_KEY` chains). */
internal fun CertificateChain.requireLeafAttestationCertificateForKeyBinding(): Result<Certificate> =
    catchingUnwrapped {
        val attestationIndex = attestationClosestToRoot()?.index
            ?: throw IllegalStateException("No Android attestation extension present in certificate chain")
        if (attestationIndex != 0) {
            val msg = "Android key binding requires the leaf certificate to carry the attestation extension"
            throw AttestationException.Content.Android(
                msg,
                AttestationValueException(
                    msg,
                    reason = AttestationValueException.Reason.APP_UNEXPECTED,
                    expectedValue = "Attestation extension on leaf certificate",
                    actualValue = "Attestation extension on non-leaf certificate"
                )
            )
        }
        first()
    }

internal fun Throwable.toAttestationResultError(): AttestationResult.Error = when (this) {
    is AttestationException -> AttestationResult.Error(message ?: this::class.simpleName.toString(), this)
    else -> AttestationResult.Error(
        message ?: this::class.simpleName.toString(),
        AttestationException.Content.Unknown(message, this)
    )
}

/** Adds without silently wrapping around. */
private fun Long.plusExact(other: Long): Long = (this + other).also {
    if (((this xor it) and (other xor it)) < 0) throw ArithmeticException("long overflow")
}
