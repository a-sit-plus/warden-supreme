package at.asitplus.warden

import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.WardenDebugAttestationStatement
import at.asitplus.attestation.android.VerifiedBootKey
import at.asitplus.attestation.android.parseHex
import at.asitplus.attestation.fromYamlFile
import at.asitplus.attestation.supreme.*
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.toBigInteger
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.warden.collector.shared.CollectorKeyType
import at.asitplus.warden.collector.shared.CollectorPaths
import at.asitplus.warden.collector.shared.CollectorPlatform
import at.asitplus.warden.collector.shared.CollectorProfile
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.*
import io.ktor.server.http.content.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.utils.io.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.datetime.TimeZone
import kotlinx.io.asSource
import kotlinx.io.buffered
import kotlinx.serialization.SerializationStrategy
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.encoding.encodeStructure
import kotlinx.serialization.json.*
import kotlinx.serialization.json.io.decodeFromSource
import kotlinx.serialization.json.io.encodeToSink
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.Semaphore
import kotlin.ArithmeticException
import kotlin.ByteArray
import kotlin.IllegalArgumentException
import kotlin.OptIn
import kotlin.String
import kotlin.also
import kotlin.byteArrayOf
import kotlin.collections.associateWith
import kotlin.collections.component1
import kotlin.collections.component2
import kotlin.collections.copy
import kotlin.collections.forEach
import kotlin.collections.getValue
import kotlin.collections.joinToString
import kotlin.collections.linkedSetOf
import kotlin.collections.listOf
import kotlin.collections.map
import kotlin.collections.mapTo
import kotlin.collections.mapValues
import kotlin.collections.plus
import kotlin.collections.set
import kotlin.collections.setOf
import kotlin.collections.single
import kotlin.error
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively
import kotlin.let
import kotlin.plus
import kotlin.random.Random
import kotlin.require
import kotlin.requireNotNull
import kotlin.sequences.Sequence
import kotlin.sequences.forEachIndexed
import kotlin.sequences.onEach
import kotlin.sequences.plus
import kotlin.text.decodeToString
import kotlin.text.ifBlank
import kotlin.text.plus
import kotlin.text.toLong
import kotlin.text.toString
import kotlin.text.trim
import kotlin.text.trimEnd
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.use

// JsonElement serialization otherwise converts numeric literals to Long/Double and can lose precision.
private fun JsonElement.preserveLiterals(): JsonElement = when (this) {
    is JsonObject -> JsonObject(mapValues { it.value.preserveLiterals() })
    is JsonArray -> JsonArray(map { it.preserveLiterals() })
    is JsonPrimitive -> if (isString || this == JsonNull) this else JsonUnquotedLiteral(content)
}

private object DebugStatementsSerializer : SerializationStrategy<Sequence<File>> {
    override val descriptor = ListSerializer(JsonElement.serializer()).descriptor

    override fun serialize(encoder: Encoder, value: Sequence<File>) {
        encoder.encodeStructure(descriptor) {
            value.forEachIndexed { index, file ->
                // ponytail: one decoded statement at a time; kotlinx.serialization has no public token-copy API.
                val statement = file.inputStream().asSource().buffered().use { source ->
                    Json.decodeFromSource<JsonElement>(source).preserveLiterals()
                }
                encodeSerializableElement(descriptor, index, JsonElement.serializer(), statement)
            }
        }
    }
}

/**
 * Loads the [SupremeConfiguration] (bundled `supreme.yaml`, or the path in `collector.supremeConfig`).
 * Verification runs on real system time (`clock: system`); the default `verificationTimeOffset`
 * leeway absorbs normal client/server clock skew.
 */
private fun Application.loadConfiguration(): SupremeConfiguration {
    val configuredPath = environment.config.propertyOrNull("collector.supremeConfig")?.getString()
    return if (configuredPath != null) SupremeConfiguration.fromYamlFile(configuredPath)
    else SupremeConfiguration.fromYamlString(
        this::class.java.classLoader.getResourceAsStream("supreme.yaml")
            ?.readBytes()?.decodeToString()
            ?: error("supreme.yaml not found on the classpath")
    )
}

private val grapheneOsVerifiedBootKeys = setOf(
    "d8f879d10419eddc9fcda6280718be763f6bf12299e1f72df3ea8ad8a8eb7f80",
    "55a2d44103e56d5ec65496399c417987ba77730e6488fc60ba058d09fc3caee3",
    "141d7fc32af7958a416f2661b37cf6f27bfb376fb5ce616aeaa27a82c7a04f74",
    "4e8ee8f717754052198ca6d2d3aaa232e2461b4293c0d6f297e519cc778de093",
    "3f7415ea26f5df5b14ea6d153256071a7a1af9ce7b0970b7311cc463c7ea02c7",
    "0508de44ee00bfb49ece32c418af1896391abde0f05b64f41bc9a2dfb589445b",
    "af4d2c6e62be0fec54f0271b9776ff061dd8392d9f51cf6ab1551d346679e24c",
    "55d3c2323db91bb91f20d38d015e85112d038f6b6b5738fe352c1a80dba57023",
    "f729cab861da1b83fdfab402fc9480758f2ae78ee0b61c1f2137dd1ab7076e86",
    "9e6a8f3e0d761a780179f93acd5721ba1ab7c8c537c7761073c0a754b0e932de",
    "096b8bd6d44527a24ac1564b308839f67e78202185cbff9cfdcb10e63250bc5e",
    "896db2d09d84e1d6bb747002b8a114950b946e5825772a9d48ba7eb01d118c1c",
    "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233",
    "ee0c9dfef6f55a878538b0dbf7e78e3bc3f1a13c8c44839b095fe26dd5fe2842",
    "94df136e6c6aa08dc26580af46f36419b5f9baf46039db076f5295b91aaff230",
    "508d75dea10c5cbc3e7632260fc0b59f6055a8a49dd84e693b6d8899edbb01e4",
    "bc1c0dd95664604382bb888412026422742eb333071ea0b2d19036217d49182f",
    "3efe5392be3ac38afb894d13de639e521675e62571a8a9b3ef9fc8c44fd17fa1",
    "08c860350a9600692d10c8512f7b8e80707757468e8fbfeea2a870c0a83d6031",
    "439b76524d94c40652ce1bf0d8243773c634d2f99ba3160d8d02aa5e29ff925c",
    "f0a890375d1405e62ebfd87e8d3f475f948ef031bbf9ddd516d5f600a23677e8",
).mapTo(linkedSetOf()) { VerifiedBootKey.Digest(it.parseHex()) }

/**
 * The verification policy of [profile]. EC and ML-DSA twins share their trust settings, except that the GrapheneOS
 * ML-DSA profile does not require StrongBox (ML-DSA keys are never requested in StrongBox).
 */
internal fun SupremeConfiguration.forCollectorProfile(profile: CollectorProfile): SupremeConfiguration {
    val base = requireNotNull(android) { "Collector requires an Android attestation configuration" }
    val configured = when (profile) {
        CollectorProfile.DEFAULT_EC, CollectorProfile.DEFAULT_ML_DSA_87 -> base
        CollectorProfile.OLD_FACTORY_CERTIFICATES_EC, CollectorProfile.OLD_FACTORY_CERTIFICATES_ML_DSA_87 ->
            base.copy(enforceFactoryProvisionedChainValidity = false)

        CollectorProfile.UNLOCKED_BOOTLOADER_EC, CollectorProfile.UNLOCKED_BOOTLOADER_ML_DSA_87 -> base.copy(
            enforceFactoryProvisionedChainValidity = false,
            allowBootloaderUnlock = true,
        )

        CollectorProfile.GRAPHENE_OS_EC -> base.copy(
            enforceFactoryProvisionedChainValidity = false,
            allowBootloaderUnlock = false,
            requireStrongBox = true,
            verifiedBootKeys = base.verifiedBootKeys + grapheneOsVerifiedBootKeys,
        )

        CollectorProfile.GRAPHENE_OS_ML_DSA_87 -> base.copy(
            enforceFactoryProvisionedChainValidity = false,
            allowBootloaderUnlock = false,
            verifiedBootKeys = base.verifiedBootKeys + grapheneOsVerifiedBootKeys,
        )

        CollectorProfile.STRONGBOX_ONLY_EC -> base.copy(requireStrongBox = true)
    }
    return ios?.let {
        SupremeConfiguration(
            android = configured,
            ios = it,
            clock = clock,
            verificationTimeOffset = verificationTimeOffset,
            attestationProofOID = attestationProofOID,
            genericDeviceNameOID = genericDeviceNameOID,
            defaultKeyConstraints = defaultKeyConstraints,
            dataAuth = dataAuthentication,
            toBeAttestedAttributes = toBeAttestedAttributes,
            maxAttestationPayloadBytes = maxAttestationPayloadBytes,
            challengeVersion = challengeVersion,
        )
    } ?: SupremeConfiguration(
        android = configured,
        clock = clock,
        verificationTimeOffset = verificationTimeOffset,
        attestationProofOID = attestationProofOID,
        genericDeviceNameOID = genericDeviceNameOID,
        defaultKeyConstraints = defaultKeyConstraints,
        dataAuth = dataAuthentication,
        toBeAttestedAttributes = toBeAttestedAttributes,
        maxAttestationPayloadBytes = maxAttestationPayloadBytes,
        challengeVersion = challengeVersion,
    )
}

private val PublicKey.collectorKeyType: CollectorKeyType?
    get() = when {
        this is EcdsaPublicKey && curve == ECCurve.SECP_256_R_1 -> CollectorKeyType.EC
        this is MlDsaPublicKey && parameterSet == MlDsaParameterSet.ML_DSA_87 -> CollectorKeyType.ML_DSA_87
        else -> null
    }

private val PublicKey.displayName: String
    get() = when (this) {
        is EcdsaPublicKey -> "EC ${curve.wardenName}"
        is MlDsaPublicKey -> parameterSet.jcaName
        else -> this::class.simpleName ?: "unknown key"
    }

private val CollectorKeyType.displayName: String
    get() = when (this) {
        CollectorKeyType.EC -> "EC P-256"
        CollectorKeyType.ML_DSA_87 -> "ML-DSA-87"
    }

/**
 * Warden's verifier does not enforce key constraints, so the collector checks that the attested key is of the type
 * [profile] requested. Returns a [AttestationResponse.Failure.Type.CONTENT] failure on a mismatch.
 */
internal fun checkCollectorKeyType(profile: CollectorProfile, proof: AttestationProof): AttestationResponse.Failure? {
    val key = proof.tbsCsr.publicKey
    return if (key.collectorKeyType == profile.keyType) null
    else AttestationResponse.Failure(
        AttestationResponse.Failure.Type.CONTENT,
        "requested ${profile.keyType.displayName}, got ${key.displayName}",
    )
}

/** The platform of a verified attestation, or null for anything other than Android and iOS (e.g. NOOP results). */
internal val AttestationResult.collectorPlatform: CollectorPlatform?
    get() = when (this) {
        is AttestationResult.Android -> CollectorPlatform.ANDROID
        is AttestationResult.IOS -> CollectorPlatform.IOS
        else -> null
    }

/**
 * Only the default profiles apply to iOS; the others relax or tighten Android-specific checks. Returns a
 * [AttestationResponse.Failure.Type.CONTENT] failure if [verified] comes from a platform [profile] does not apply to,
 * so not even a tampered client can record iOS attestations under Android policies.
 */
internal fun checkCollectorPlatform(
    profile: CollectorProfile,
    verified: AttestationResult.Verified
): AttestationResponse.Failure? {
    val platform = (verified as AttestationResult).collectorPlatform
    return if (platform == null || platform in profile.platforms) null
    else AttestationResponse.Failure(
        AttestationResponse.Failure.Type.CONTENT,
        "${profile.label} is ${profile.platforms.joinToString(" and ") { it.label }}-only",
    )
}

/**
 * The debug statement of a successful verification; the verifier only builds one on failure. Android statements are
 * rebuilt from the verified chain, iOS ones from the submitted [attestation] and its client data's challenge (the nonce
 * App Attest verification checked). Null if the submitted attestation is not an App Attest one.
 */
internal fun Makoto.successStatement(
    verified: AttestationResult.Verified,
    attestation: Attestation?,
): WardenDebugAttestationStatement? = when (verified) {
    is AttestationResult.Android.Verified -> collectDebugInfo(
        AndroidKeystoreAttestation(verified.attestationCertificateChain),
        verified.androidAttestationExtension.attestationChallenge,
    )

    is AttestationResult.IOS.Verified -> (attestation as? IosHomebrewAttestation)?.let {
        collectDebugInfo(it, it.parsedClientData.challenge)
    }
}

fun Application.configureRouting() = configureCollectorRouting(loadConfiguration())

/**
 * Registers all collector routes. Tests call this directly with their own [configuration] and [nonceGenerator];
 * production uses [configureRouting].
 */
@OptIn(ExperimentalPathApi::class)
internal fun Application.configureCollectorRouting(
    configuration: SupremeConfiguration,
    nonceGenerator: NonceGenerator = WardenDefaults.nonceGenerator,
) {
    val verifiers = CollectorProfile.entries.associateWith {
        AttestationVerifier(configuration.forCollectorProfile(it), nonceGenerator)
    }
    val publicBaseUrl = System.getenv("BASE_URL")?.ifBlank { null }
        ?: System.getenv("SLIPLANE_DOMAIN")?.ifBlank { null }?.let { "https://$it" }
        ?: environment.config.propertyOrNull("collector.publicBaseUrl")?.getString()
        ?: "http://10.0.2.2:8080"
    val outputDir = File(
        System.getenv("OUTPUT_DIR")?.ifBlank { null }
            ?: environment.config.propertyOrNull("collector.outputDir")?.getString()
            ?: "./collected-proofs"
    )
    val store = CollectorStore(outputDir)
    // ponytail: two simultaneous exports; rate limiting belongs at the reverse proxy.
    val debugStatementExports = Semaphore(2)
    monitor.subscribe(ApplicationStopped) {
        store.close()
        verifiers.values.forEach { catchingUnwrapped { it.close() } }
    }
    val collectorVersionCode = this::class.java.classLoader.getResource("collector-version.txt")
        ?.readText()?.trim() ?: error("collector-version.txt not found on the classpath")

    routing {

        get(CollectorPaths.HEALTH_PATH) {
            try {
                withContext(Dispatchers.IO) {
                    val id =
                        "${Clock.System.now().toEpochMilliseconds()}-${Random.nextInt(0x10000, 0x100000).toString(16)}"
                    val probeDir = Files.createDirectory(File(outputDir, id).toPath())
                    try {
                        val proof = probeDir.resolve("proof.der")
                        try {
                            Files.write(proof, byteArrayOf(0))
                        } finally {
                            Files.deleteIfExists(proof)
                        }
                    } finally {
                        probeDir.deleteRecursively()
                    }
                }
            } catch (exception: IOException) {
                log.warn(
                    "Attestation storage health check failed; status=503; path={}; userAgent={}; reason={}",
                    outputDir.absolutePath,
                    call.request.headers[HttpHeaders.UserAgent],
                    exception.toString(),
                )
                call.respondText("Attestation storage unavailable", status = HttpStatusCode.ServiceUnavailable)
                return@get
            }
            log.info(
                "Attestation storage health check succeeded; status=200; userAgent={}",
                call.request.headers[HttpHeaders.UserAgent],
            )
            call.respondText("OK")
        }

        get(CollectorPaths.VERSION_PATH) {
            call.respondText(collectorVersionCode)
        }

        CollectorProfile.entries.forEach { profile ->
            val verifier = verifiers.getValue(profile)
            get(profile.challengePath) {
                call.respond(
                    verifier.issueChallenge(
                        publicBaseUrl.trimEnd('/') + profile.attestPath,
                        timeZone = TimeZone.currentSystemDefault(),
                        keyConstraints = profile.keyType.keyConstraints,
                    )
                )
            }

            // The app submits the DER-encoded proof (octet-stream). We verify, persist the collected
            // attestation (WARDEN debug statement + metadata), and — on success — issue a short-lived
            // certificate chain over the attested key and return it as JSON.
            post(profile.attestPath) {
                val proofBytes = call.receive<ByteArray>()
                log.info("Received attestation proof; profile={}; bytes={}", profile.name, proofBytes.size)
                val proof = verifier.decodeAttestationProof(proofBytes).getOrThrow()

                val submittedAt = Clock.System.now().toEpochMilliseconds()
                val deviceName = catchingUnwrapped {
                    proof.tbsCsr.deviceNameForOid(verifier.genericDeviceNameOID ?: WardenDefaults.OIDs.DEVICE_NAME)
                }.getOrNull()

                // The WARDEN debug statement for this submission — captured on either outcome.
                var statement: String? = null
                // The successful verification result, which the stored columns prefer over unverified parsing.
                var verification: AttestationResult? = null

                val response = verifier.verifyAttestation(
                    proof,
                    onPreAttestationError = { throwable?.message },
                    onAttestationError = { debugInfo ->
                        catchingUnwrapped { statement = debugInfo.serializeCompact() }
                        explanation
                    },
                    additionalVerifications = { attestationProof, result ->
                        checkCollectorPlatform(profile, result) ?: checkCollectorKeyType(profile, attestationProof)
                    },
                    onAttestationSuccess = { _ ->
                        verification = this as AttestationResult
                        // No debug statement is auto-built on success — build one from the verified attestation.
                        catchingUnwrapped {
                            val attestation =
                                proof.tbsCsr.attestationStatementForOid(verifier.attestationProofOID).getOrNull()
                            statement = verifier.makoto.successStatement(this, attestation)?.serializeCompact()
                        }
                    },
                    certificateIssuer = { received ->
                        val tbsCsr = received.tbsCsr
                        Signer.Ephemeral { ec { } }.let { signer ->
                            signer.sign(
                                TbsCertificate(
                                    serialNumber = Asn1Integer.fromUnsignedByteArray(
                                        byteArrayOf(1) + Random.nextBytes(
                                            19
                                        )
                                    ).toBigInteger(),
                                    publicKey = tbsCsr.publicKey,
                                    signatureAlgorithm = signer.signatureAlgorithm,
                                    validFrom = Clock.System.now(),
                                    validUntil = Clock.System.now() + 10.days,
                                    issuerName = Name(
                                        listOf(
                                            RelativeDistinguishedName(
                                                X500AttributeTypeAndValue.CommonName(Asn1String.UTF8("WARDEN Supreme Collector"))
                                            )
                                        )
                                    ),
                                    subjectName = tbsCsr.subjectName,
                                )
                            ).let { listOf(it) }
                        }
                    },
                )

                val verified = response is AttestationResponse.Success
                val result = if (verified) "Verified"
                else (response as AttestationResponse.Failure).let { "${it.kind}: ${it.explanation ?: "attestation failed"}" }

                // Extract columns and emit all download artifacts to disk now — the report and downloads
                // just read files afterwards (no per-request regeneration).
                response.info["id"] = store.collect(
                    submittedAtEpochMs = submittedAt,
                    deviceName = deviceName,
                    result = result,
                    verified = verified,
                    statement = statement,
                    proofBytes = proofBytes,
                    verification = verification,
                )


                call.respond(response)
            }
        }

        // Human-readable report of everything collected so far.
        get(CollectorPaths.ROOT_PATH) {
            call.respondFile(store.indexHtml)
        }

        get(CollectorPaths.FAVICON_PATH) {
            call.respondResource("warden.png")
        }
        get(CollectorPaths.LOGO_PATH) {
            call.respondResource("supreme-horz.png")
        }
        get(CollectorPaths.STYLESHEET_PATH) {
            call.respondResource("collector.css")
        }
        get(CollectorPaths.APK_QR_PATH) {
            call.respondResource("collector-apk-qr.svg")
        }
        get(CollectorPaths.DOWNLOAD_PATH) {
            call.respondResource("collector.apk")
        }
        get(CollectorPaths.REPORT_SCRIPT_PATH) {
            call.respondResource("collector-report.js")
        }
        get(CollectorPaths.DEBUG_STATEMENTS_ARCHIVE_PATH) {
            call.response.header(HttpHeaders.ContentDisposition, "attachment; filename=\"debug-statements.zip\"")
            call.respondFile(store.debugStatementsArchive())
        }

        get(CollectorPaths.GET_STATEMENTS_PATH) {
            val (from, to) = try {
                listOf("from", "to").map { name ->
                    call.request.queryParameters.getAll(name)?.let { values ->
                        require(values.size == 1)
                        Math.multiplyExact(values.single().toLong(), 1000L)
                    }
                }.also { (from, to) -> require(from == null || to == null || from <= to) }
            } catch (_: IllegalArgumentException) {
                call.respondText(
                    "Expected optional integer epoch seconds with from <= to",
                    status = HttpStatusCode.BadRequest
                )
                return@get
            } catch (_: ArithmeticException) {
                call.respondText("Timestamp is out of range", status = HttpStatusCode.BadRequest)
                return@get
            }
            if (!debugStatementExports.tryAcquire()) {
                call.respondText("Too many concurrent exports", status = HttpStatusCode.TooManyRequests)
                return@get
            }
            try {
                call.respondBytesWriter(ContentType.Application.Json) {
                    withContext(Dispatchers.IO) {
                        val context = currentCoroutineContext()
                        val files = store.debugStatements(from, to).onEach { context.ensureActive() }
                        asSink().buffered().use { sink ->
                            Json.encodeToSink(DebugStatementsSerializer, files, sink)
                        }
                    }
                }
            } finally {
                debugStatementExports.release()
            }
        }

        // Downloads (chain.der, proof.der, debug-statement.json, attestation.json) are the files
        // written per submission under the output directory — served directly, no download routes.
        staticFiles(CollectorPaths.FILES_PATH, outputDir)
    }
}
