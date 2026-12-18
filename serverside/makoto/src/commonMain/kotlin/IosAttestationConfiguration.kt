package at.asitplus.attestation

import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.attestation.android.TrustedRoot
import kotlinx.serialization.modules.plus
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.json.*
import io.github.z4kn4fein.semver.Version
import kotlin.jvm.JvmOverloads
import kotlin.time.Duration.Companion.minutes


/**
 * Configuration class for Apple App Attestation
 */
@Serializable
data class IosAttestationConfiguration @JvmOverloads constructor(

    /**
     * List of applications that can be attested
     */
    val applications: List<AppData>,

    /**
     * Optional parameter. If present, the iOS version of the attested app must be greater or equal to this parameter
     * Uses [SemVer](https://semver.org/) syntax. Can be overridden for individual apps.
     *
     * @see AppData.iosVersionOverride
     */
    val iosVersion: OsVersions? = null,

    /**
     * The maximum age an attestation statement is considered valid. Defaults to [DEFAULT_VALIDITY_SECONDS]
     */
    val attestationStatementValiditySeconds: Long = DEFAULT_VALIDITY_SECONDS,

    /**
     * Manually specify the trust anchors.
     * Apple's trust anchors come in pairs: a [TrustedRootPair.attestationRoot] and a [TrustedRootPair.receiptRoot].
     * Defaults to the Apples trust anchors available in [APPLE_DEFAULT_TRUSTED_ROOTS].
     * Overriding this set is useful for automated end-to-end tests, for example.
     * Note that currently only Certificates are supported as trust anchors, no raw public keys
     */
    val trustedRoots: Set<TrustedRootPair> = APPLE_DEFAULT_TRUSTED_ROOTS,

    /**
     * Allows attaching custom configuration properties to this configuration.
     * Sensible for extending it with custom configs while still relying on the configuration parser.
     */
    val customProperties: Map<String, String> = emptyMap(),

    ) : AttestationConfiguration {

    init { Signum.installSupreme() }


    @JvmOverloads
    constructor(
        singleApp: AppData,
        iosVersion: OsVersions? = null,
        attestationStatementValiditySeconds: Long = (APPLE_RECOMMENDED_RECEIPT_MAX_AGE + Makoto.DEFAULT_TIME_OFFSET).inWholeSeconds,
        trustedRoots: Set<TrustedRootPair> = APPLE_DEFAULT_TRUSTED_ROOTS,
        customProperties: Map<String, String> = emptyMap()
    ) : this(
        listOf(singleApp),
        iosVersion,
        attestationStatementValiditySeconds,
        trustedRoots,
        customProperties
    )

    init {
        if (trustedRoots.isEmpty())
            throw AttestationException.Configuration(
                Platform.IOS,
                "No trust anchors configured",
                IllegalArgumentException()
            )

        if ((trustedRoots + applications.flatMap { it.trustedRootOverrides.orEmpty() }).any { rootPair ->
                rootPair.attestationRoot is TrustedRoot.AndroidSpecific ||
                        rootPair.receiptRoot is TrustedRoot.AndroidSpecific
            }
        ) {
            throw AttestationException.Configuration(
                Platform.IOS,
                "Android-specific trusted roots are not supported for iOS App Attest",
                IllegalArgumentException(),
            )
        }


        if (applications.isEmpty())
            throw AttestationException.Configuration(Platform.IOS, "No apps configured", IllegalArgumentException())

        if (attestationStatementValiditySeconds < 0)
            throw AttestationException.Configuration(
                Platform.IOS,
                "Attestation statement validity must not be negative",
                IllegalArgumentException()
            )
    }

    /**
     * Container class for iOS versions. Necessary, iOS versions used to always be encoded into attestation statements using
     * [SemVer](https://semver.org/) syntax. Newer iPhones, however, use a hex string representation of the build number instead.
     * Since it makes rarely sense to only check for SemVer not for a hex-encoded build number (i.e only accept older iPhones),
     * encapsulating both variants into a dedicated type ensures that either both or neither are set.
     */
    @Serializable
    data class OsVersions(
        /**
         * [SemVer](https://semver.org/)-formatted iOS version number.
         * This property is a simple string, because it plays nicely when externalising configuration to files, since
         * it doesn't require a custom deserializer/decoder.
         */
        private val semVer: String,

        /**
         * String representation of an iOS build number. As per [TidBITS.com](https://tidbits.com/2020/07/08/how-to-decode-apple-version-and-build-numbers/):
         * @see BuildNumber
         */
        private val buildNumber: String,

        ) : Comparable<Any> {

        /**
         * Parsed and normalised iOS build number. As per [TidBITS.com](https://tidbits.com/2020/07/08/how-to-decode-apple-version-and-build-numbers/):
         * @see BuildNumber
         */
        @Transient
        val normalisedBuildNumber: BuildNumber = runCatching { BuildNumber(buildNumber) }.getOrElse { ex ->
            throw AttestationException.Configuration(
                Platform.IOS,
                "Illegal iOS build number $buildNumber",
                ex
            )
        }

        /**
         * [SemVer](https://semver.org/)-formatted iOS version number.
         */
        @Transient
        val semVerParsed: Version =
            runCatching { parseIosVersion(semVer) }.getOrElse { ex ->
                throw AttestationException.Configuration(
                    Platform.IOS,
                    "Illegal iOS version number $semVer",
                    ex
                )
            }

        override fun toString(): String =
            "iOS Versions (semVer=$semVerParsed, buildNumber: $normalisedBuildNumber)"

        override fun compareTo(other: Any): Int {
            return when (other) {
                is BuildNumber -> normalisedBuildNumber.compareTo(other)
                is Version -> semVerParsed.compareTo(other)
                is Pair<*, *> -> {
                    if ((other.first is Version || other.first is Version?) && (other.second is BuildNumber || other.second is BuildNumber?)) {
                        other.first?.let { return semVerParsed.compareTo(it as Version) }
                            ?: other.second?.let { normalisedBuildNumber.compareTo(it as BuildNumber) }
                            ?: throw UnsupportedOperationException("No Parsed iOS Version present.")
                    } else throw UnsupportedOperationException("Cannot compare OsVersions to ${other::class.simpleName}")
                }

                else -> throw UnsupportedOperationException("Cannot compare OsVersions to ${other::class.simpleName}")
            }
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is OsVersions) return false

            if (semVer != other.semVer) return false
            if (buildNumber != other.buildNumber) return false

            return true
        }

        override fun hashCode(): Int {
            var result = semVer.hashCode()
            result = 31 * result + buildNumber.hashCode()
            return result
        }
    }


    /**
     * Specifies a to-be attested app
     */
    @Serializable
    data class AppData @JvmOverloads constructor(
        /**
         * Nomen est omen
         */
        val teamIdentifier: String,

        /**
         * Nomen est omen
         */
        val bundleIdentifier: String,

        /**
         * Specifies whether the to-be-attested app targets a production or sandbox environment
         */
        val sandbox: Boolean = false,

        /**
         * Optional parameter. If present, overrides the globally configured iOS version for this app.
         */
        val iosVersionOverride: OsVersions? = null,

        /**
         * Optional parameter. IF present, takes precedence over the globally configured trust anchors.
         */
        val trustedRootOverrides: Set<TrustedRootPair>? = null,

        /**
         * Allows attaching custom configuration properties to this configuration.
         * Sensible for extending it with custom configs while still relying on the configuration parser.
         */
        val customProperties: Map<String, String> = emptyMap(),
    ) {

        init {
            require(teamIdentifier.length == 10) { "Team identifier must be exactly 10 characters long" }
        }

        /**
         * Builder for more Java-friendliness
         * @param teamIdentifier nomen est omen
         * @param bundleIdentifier nomen est omen
         */
        @Suppress("UNUSED")
        class Builder(private val teamIdentifier: String, private val bundleIdentifier: String) {
            private var sandbox = false
            private var iosVersionOverride: OsVersions? = null
            private var trustedRootOverrides: Set<TrustedRootPair>? = null
            private var customProperties: Map<String, String> = emptyMap()

            /**
             * @see AppData.sandbox
             */
            fun sandbox(sandbox: Boolean) = apply { this.sandbox = sandbox }

            /**
             * @see AppData.iosVersionOverride
             */
            fun iosVersionOverride(version: OsVersions) = apply { iosVersionOverride = version }

            /**
             * @see AppData.trustedRootOverrides
             */
            fun trustedRootOverrides(trustAnchors: Set<TrustedRootPair>) =
                apply { trustedRootOverrides = trustAnchors }


            /**
             * @see AppData.customProperties
             */
            fun customProperties(properties: Map<String, String>) = apply { customProperties = properties }

            fun build() = AppData(
                teamIdentifier,
                bundleIdentifier,
                sandbox,
                iosVersionOverride,
                trustedRootOverrides,
                customProperties
            )
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is AppData) return false

            if (sandbox != other.sandbox) return false
            if (teamIdentifier != other.teamIdentifier) return false
            if (bundleIdentifier != other.bundleIdentifier) return false
            if (iosVersionOverride != other.iosVersionOverride) return false
            if (customProperties != other.customProperties) return false
            if (trustedRootOverrides?.map { it.toString() } != other.trustedRootOverrides?.map { it.toString() }) return false

            return true
        }

        override fun hashCode(): Int {
            var result = sandbox.hashCode()
            result = 31 * result + teamIdentifier.hashCode()
            result = 31 * result + bundleIdentifier.hashCode()
            result = 31 * result + (iosVersionOverride?.hashCode() ?: 0)
            result = 31 * result + (trustedRootOverrides?.hashCode() ?: 0)
            result = 31 * result + (customProperties?.hashCode() ?: 0)
            return result
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is IosAttestationConfiguration) return false

        if (attestationStatementValiditySeconds != other.attestationStatementValiditySeconds) return false
        if (applications != other.applications) return false
        if (iosVersion != other.iosVersion) return false
        if (customProperties != other.customProperties) return false
        if (trustedRoots.map { it.toString() } != other.trustedRoots.map { it.toString() }) return false

        return true
    }

    override fun hashCode(): Int {
        var result = attestationStatementValiditySeconds
        result = 31 * result + applications.hashCode()
        result = 31 * result + (iosVersion?.hashCode() ?: 0)
        return result.toInt()
    }


    @ConfigurationSerializationApi
    override val reader: AttestationConfiguration.Reader<IosAttestationConfiguration> get() = Companion

    companion object : AttestationConfiguration.Reader<IosAttestationConfiguration> {

        init { Signum.installSupreme() }

        @ConfigurationSerializationApi
        override val serializer get() = serializer()

        @ConfigurationSerializationApi
        override val serializersModule get() = AndroidRevocationList.loaderRegistry.modules.reduce { acc, e -> acc + e }

        /** The maximum age of a receipt recommended by Apple (five minutes) + [Makoto.DEFAULT_TIME_OFFSET] **/
        val DEFAULT_VALIDITY_SECONDS: Long =
            (APPLE_RECOMMENDED_RECEIPT_MAX_AGE + Makoto.DEFAULT_TIME_OFFSET).inWholeSeconds
    }
}

typealias ParsedVersions = Pair<Version?, BuildNumber?>

/**
 * Parses an iOS version. Apple omits trailing zeros (`16`, `16.0`), and so do configurations. Missing numbers are zero.
 * Non-strict parsing also allows a leading `v`, which is no iOS version.
 */
internal fun parseIosVersion(version: String): Version {
    require(!version.startsWith('v')) { "Invalid version: $version" }
    return Version.parse(version, strict = false)
}

/**
 * iOS build number. As per [TidBITS.com](https://tidbits.com/2020/07/08/how-to-decode-apple-version-and-build-numbers/):
 *
 * An Apple build number also has three parts:
 *
 * *  Major version: Within Apple, the major version is called the build train.
 * *  Minor version: For iOS and its descendants, the minor version tracks with the minor release; for macOS, it tracks with patch releases.
 * *  Daily build version: The daily build indicates how many times Apple has built the source code for the release since the previous public release.
 * *  Optional mastering counter; only relevant for internal builds an betas
 *
 * While this last bit about the daily build number is phrased somewhat fuzzy, it really is a strictly increasing decimal number.
 */
class BuildNumber private constructor(
    val buildTrain: UInt,
    val minorVersion: String,
    val buildVer: UInt,
    val masteringCounter: String? = null
) : Comparable<BuildNumber> {


    constructor(buildNumber: String) : this(parseBuildNumber(buildNumber))

    private constructor(boxed: Pair<Triple<UInt, String, UInt>, String?>) : this(
        boxed.first.first,
        boxed.first.second,
        boxed.first.third,
        boxed.second
    )


    /**
     * Integer representation of the build number. Converts [buildTrain] into a hex number, concatenates it with [minorVersion] radix-36-parsed
     * to a hex number and concatenates it with an end-padded hex-representation of [buildVer].
     * This results in a [UInt] whose MSBs are always set for correct and straight-forward comparison of build numbers.
     * The implementation is inefficient but comprehensible.
     */
    val semVerRepresentation: Version = Version(
        buildTrain.toInt(),
        minor = minorVersion.toInt(36),
        patch = buildVer.toInt(),
        preRelease = masteringCounter
    )

    override fun compareTo(other: BuildNumber): Int = semVerRepresentation.compareTo(other.semVerRepresentation)

    override fun toString() = "$buildTrain$minorVersion$buildVer ($semVerRepresentation)"

    companion object {
        private fun parseBuildNumber(stringRepresentation: String): Pair<Triple<UInt, String, UInt>, String?> {
            val buildTrain = stringRepresentation.takeWhile { it.isDigit() }

            val minorVersion = stringRepresentation.substring(buildTrain.length).takeWhile { it.isLetter() }
            val masteringCounter = stringRepresentation.takeLastWhile { it.isLetter() }
            val buildVer = stringRepresentation.substring(
                buildTrain.length + minorVersion.length,
                stringRepresentation.length - masteringCounter.length
            ).toUInt(10)

            return Triple(
                buildTrain.toUInt(10),
                minorVersion,
                buildVer
            ) to masteringCounter.let { if (it.isEmpty()) null else it }
        }
    }
}

/**
 * Represents a pair of trusted root entities for Apple's AppAttest ecosystem.
 */
@Serializable
data class TrustedRootPair(val attestationRoot: TrustedRoot, val receiptRoot: TrustedRoot)


/** Maximum age Apple recommends for receipts. Equals the App Attest library's `ReceiptValidator.APPLE_RECOMMENDED_MAX_AGE`. */
private val APPLE_RECOMMENDED_RECEIPT_MAX_AGE = 5.minutes

/**
 * Represents a default tuple of trusted root certificates specific to Apple's ecosystem.
 *
 * `APPLE_DEFAULT_TRUSTED_ROOTS` pairs two `TrustedRoot.Certificate` instances:
 *
 * - The root certificate used for Apple App Attest (_Apple App Attestation Root CA_).
 * - The root certificate used for Apple receipt validation (_Apple Root CA - G3_).
 *
 * Both are available from [Apple PKI](https://www.apple.com/certificateauthority/).
 */
val APPLE_DEFAULT_TRUSTED_ROOTS: Set<TrustedRootPair> = linkedSetOf(
    TrustedRootPair(
        attestationRoot = appleRoot(
            """
            -----BEGIN CERTIFICATE-----
            MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
            JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
            QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
            Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
            biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
            bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
            NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
            Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
            MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
            CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
            53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
            oyFraWVIyd/dganmrduC1bmTBGwD
            -----END CERTIFICATE-----
            """
        ),
        receiptRoot = appleRoot(
            """
            -----BEGIN CERTIFICATE-----
            MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9v
            dCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UE
            CgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2
            WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmlj
            YXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqG
            SM49AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtfTjjTuxxE
            tX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517IDvYuVTZXpmkOlEKMaNC
            MEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySrMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P
            AQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3m
            eoyhpmvOwgPUnPWTxnS4at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkL
            F1vLUagM6BgD56KyKA==
            -----END CERTIFICATE-----
            """
        ),
    )
)

private fun appleRoot(pem: String) = TrustedRoot.Certificate(Certificate.fromAsn1(pem.trimIndent()))
