@file:OptIn(ExperimentalTime::class)

package at.asitplus.warden

import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.KeyAttestation
import at.asitplus.attestation.WardenDebugAttestationStatement
import at.asitplus.attestation.android.*
import at.asitplus.attestation.appAttestOsVersions
import at.asitplus.attestation.parseToCertificate
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.warden.collector.shared.AppAttestObject
import at.asitplus.warden.collector.shared.CollectorPaths
import at.asitplus.warden.collector.shared.CollectorPlatform
import at.asitplus.warden.collector.shared.androidAttestationJson
import at.asitplus.warden.collector.shared.toReadableJson
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.html.*
import kotlinx.html.stream.appendHTML
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.*
import org.slf4j.LoggerFactory
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentSkipListMap
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.random.Random
import kotlin.time.ExperimentalTime
import kotlin.time.Instant

private val json = Json { ignoreUnknownKeys = true }
private val prettyJson = Json { prettyPrint = true }
private val logger = LoggerFactory.getLogger(CollectorStore::class.java)

/**
 * One collected attestation, fully pre-extracted at collection time so the report never re-parses.
 * Column values are extracted once (each defensively) from the attestation; the downloadable
 * artifacts (proof.der, chain.der, key.der, debug-statement.json, attestation.json) are written to the same
 * per-submission directory and served statically. [attestationJson] backs the collapsible tree.
 *
 * [platform] is null in records written before iOS support; the report then infers Android from [hasChain].
 * Columns that do not apply to a platform (bootloader, provisioning and package version on iOS) stay null.
 */
@Serializable
data class CollectedRecord(
    val submittedAtEpochMs: Long,
    val deviceName: String? = null,
    val result: String,
    val verified: Boolean,
    val securityLevel: String? = null,
    val osAndPatch: String? = null,
    val avb: String? = null,
    val packageName: String? = null,
    val packageVersion: String? = null,
    val certValidityStart: String,
    val certValidityEnd: String,
    val provisioning: String? = null,
    val createdOnDevice: String? = null,
    val attestationJson: JsonElement? = null,
    val hasChain: Boolean = false,
    val hasStatement: Boolean = false,
    val hasAttestationJson: Boolean = false,
    val platform: CollectorPlatform? = null,
    /** Whether `key.der` holds the attested key's SubjectPublicKeyInfo (DER). */
    val hasKey: Boolean = false,
)

/** Filesystem store: one directory per collected attestation under [dir]. */
class CollectorStore(private val dir: File) : AutoCloseable {

    val fileMutex = Mutex()

    val indexHtml = File(dir, "index.html")

    // ponytail: rebuild from directory names at startup; no persistent index to maintain.
    private val statements = ConcurrentSkipListMap<Pair<Long, String>, File>(
        compareBy<Pair<Long, String>> { it.first }.thenBy { it.second }
    )

    private sealed interface ArchiveCommand {
        data object StatementsChanged : ArchiveCommand
        data class Get(val result: CompletableDeferred<File>) : ArchiveCommand
    }

    private val debugStatementsArchive = File(dir, CollectorPaths.DEBUG_STATEMENTS_ARCHIVE_PATH.removePrefix("/"))
    private val archiveCommands = Channel<ArchiveCommand>(Channel.UNLIMITED)
    private val archiveRequests = Channel<Unit>(Channel.CONFLATED)
    private val archiveScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    init {
        Files.createDirectories(dir.toPath())
        runBlocking { replayStoredStatements() }
        runBlocking { refreshReport() }
        archiveScope.launch { runArchiveWorker() }
    }

    /**
     * Writes all artifacts for one submission to `<dir>/<id>/` and returns the id. Extraction and
     * file emission happen once, here — the report and downloads just read files afterwards.
     */
    suspend fun collect(
        submittedAtEpochMs: Long,
        deviceName: String?,
        result: String,
        verified: Boolean,
        statement: String?,
        proofBytes: ByteArray,
        verification: AttestationResult? = null,
    ): String {
        val id = "$submittedAtEpochMs-${Random.nextInt(0x10000, 0x100000).toString(16)}"
        val recordDir = File(dir, id)
        try {
            Files.createDirectories(recordDir.toPath())
            File(recordDir, "proof.der").writeBytes(proofBytes)

            val debugStatement = statement?.let(WardenDebugAttestationStatement::deserializeCompact)
            debugStatement?.let { File(recordDir, "debug-statement.json").writeText(it.serialize()) }
            writeDerivedFiles(
                recordDir = recordDir,
                submittedAtEpochMs = submittedAtEpochMs,
                deviceName = deviceName,
                result = result,
                verified = verified,
                statement = debugStatement,
                verification = verification,
            )
            if (debugStatement != null) {
                statements[submittedAtEpochMs to id] = File(recordDir, "debug-statement.json")
                archiveCommands.trySend(ArchiveCommand.StatementsChanged)
            }
            logger.info("Stored attestation proof; success=true; path={}", recordDir.absolutePath)
            try {
                refreshReport()
            } catch (exception: Exception) {
                logger.error("Failed to refresh collected report; retaining previous HTML", exception)
            }
            return id
        } catch (exception: Exception) {
            logger.warn(
                "Stored attestation proof; success=false; path={}; reason={}",
                recordDir.absolutePath,
                exception.toString(),
            )
            throw exception
        }
    }

    private suspend fun refreshReport() {
        val records = list()
        val temporary = File.createTempFile("index-", ".html", dir)
        try {
            temporary.bufferedWriter().use { writer ->
                writer.write("<!DOCTYPE html>\n")
                writer.appendHTML().html { renderCollectedReport(records) }
            }
            fileMutex.withLock {
                Files.move(
                    temporary.toPath(),
                    indexHtml.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } finally {
            temporary.delete()
        }
    }

    /** Bounds are epoch milliseconds, lower inclusive and upper exclusive. No file reads or sorting. */
    fun debugStatements(from: Long? = null, to: Long? = null): Sequence<File> {
        require(from == null || to == null || from <= to)
        val lower = from?.let { it to "" }
        val upper = to?.let { it to "" }
        val matching = when {
            lower != null && upper != null -> statements.subMap(lower, true, upper, false)
            lower != null -> statements.tailMap(lower, true)
            upper != null -> statements.headMap(upper, false)
            else -> statements
        }
        return matching.values.asSequence()
    }

    /** Requests one ZIP build; concurrent requests await the already-running build instead of scheduling another. */
    suspend fun debugStatementsArchive(): File {
        val result = CompletableDeferred<File>()
        archiveCommands.send(ArchiveCommand.Get(result))
        return result.await()
    }

    private suspend fun runArchiveWorker() {
        var dirty = true
        val waiters = mutableListOf<CompletableDeferred<File>>()
        try {
            while (currentCoroutineContext().isActive) {
                select<Unit> {
                    archiveCommands.onReceive { command ->
                        when (command) {
                            ArchiveCommand.StatementsChanged -> dirty = true
                            is ArchiveCommand.Get -> {
                                if (!dirty && debugStatementsArchive.isFile) {
                                    command.result.complete(debugStatementsArchive)
                                } else {
                                    waiters += command.result
                                    archiveRequests.trySend(Unit)
                                }
                            }
                        }
                    }
                    archiveRequests.onReceive {
                        runCatching { buildDebugStatementsArchive() }
                            .onSuccess { archive ->
                                dirty = false
                                waiters.forEach { it.complete(archive) }
                            }
                            .onFailure { failure -> waiters.forEach { it.completeExceptionally(failure) } }
                        waiters.clear()
                    }
                }
            }
        } finally {
            waiters.forEach { it.cancel() }
        }
    }

    private fun buildDebugStatementsArchive(): File {
        val statements = dir.listFiles { file -> file.isDirectory }
            ?.sortedBy { it.name }
            ?.mapNotNull { recordDir ->
                if (!File(recordDir, "record.json").isFile) return@mapNotNull null
                File(recordDir, "debug-statement.json").takeIf { it.isFile }
                    ?.let { recordDir.name to it }
            }
            ?: emptyList()

        val temporary = File.createTempFile("debug-statements-", ".zip", dir)
        try {
            ZipOutputStream(temporary.outputStream().buffered()).use { zip ->
                statements.forEach { (recordId, statement) ->
                    zip.putNextEntry(ZipEntry("$recordId/debug-statement.json"))
                    statement.inputStream().buffered().use { it.copyTo(zip) }
                    zip.closeEntry()
                }
            }
            Files.move(
                temporary.toPath(),
                debugStatementsArchive.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
            logger.info(
                "Generated debug statements archive; statements={}; path={}",
                statements.size,
                debugStatementsArchive.absolutePath,
            )
            return debugStatementsArchive
        } finally {
            temporary.delete()
        }
    }

    override fun close() {
        archiveScope.cancel()
    }

    private suspend fun replayStoredStatements() {
        dir.listFiles { file -> file.isDirectory }?.forEach { recordDir ->
            val statementFile = File(recordDir, "debug-statement.json")
            if (!statementFile.isFile) return@forEach
            val timestamp = recordDir.name.substringBeforeLast('-').toLongOrNull()
            if (timestamp != null && File(recordDir, "record.json").isFile) {
                statements[timestamp to recordDir.name] = statementFile
            }

            try {
                val oldRecord = catchingUnwrapped {
                    json.decodeFromString<CollectedRecord>(File(recordDir, "record.json").readText())
                }.getOrNull()
                val statement = WardenDebugAttestationStatement.deserialize(statementFile.readText())
                val replay = statement.replay()
                val replayResult = when (replay) {
                    is KeyAttestation<*> -> replay.details
                    is AttestationResult -> replay
                    else -> error("Unsupported replay result ${replay::class.qualifiedName}")
                }
                val verified = replayResult is AttestationResult.Verified
                val result = if (verified) "Verified"
                else "TRUST: ${(replayResult as AttestationResult.Error).explanation}"

                writeDerivedFiles(
                    recordDir = recordDir,
                    submittedAtEpochMs = oldRecord?.submittedAtEpochMs
                        ?: recordDir.name.substringBefore('-').toLong(),
                    deviceName = oldRecord?.deviceName,
                    result = result,
                    verified = verified,
                    statement = statement,
                    verification = replayResult,
                )
            } catch (exception: Exception) {
                if (exception is CancellationException) throw exception
                logger.error(
                    "Failed to replay stored attestation; retaining existing files; path={}; reason={}",
                    recordDir.absolutePath,
                    exception.toString(),
                )
            }
        }
    }

    /**
     * Writes chain.der, key.der, attestation.json and record.json for one submission from its [statement], or deletes
     * those derived files that do not apply. [verification] is the verification or replay result, if any; verified iOS
     * values come from it, everything else is parsed from the statement without verification, as for failed submissions.
     */
    private fun writeDerivedFiles(
        recordDir: File,
        submittedAtEpochMs: Long,
        deviceName: String?,
        result: String,
        verified: Boolean,
        statement: WardenDebugAttestationStatement?,
        verification: AttestationResult?,
    ) {
        val derived = when (val attestation = statement?.keyAttestation) {
            is AndroidKeystoreAttestation -> androidDerivedValues(attestation)
            is IosHomebrewAttestation -> iosDerivedValues(attestation, verification as? AttestationResult.IOS.Verified)
            else -> DerivedValues()
        }

        val hasChain = recordDir.writeOrDelete("chain.der", derived.chain)
        val hasKey = recordDir.writeOrDelete("key.der", derived.key)
        val attestationJson = derived.attestationJson
        val hasAttestationJson = recordDir.writeOrDelete(
            "attestation.json",
            attestationJson?.let { prettyJson.encodeToString(JsonElement.serializer(), it).encodeToByteArray() },
        )

        val record = derived.record.copy(
            submittedAtEpochMs = submittedAtEpochMs,
            deviceName = deviceName,
            result = result,
            verified = verified,
            attestationJson = attestationJson,
            hasChain = hasChain,
            hasStatement = statement != null,
            hasAttestationJson = hasAttestationJson,
            hasKey = hasKey,
        )
        File(recordDir, "record.json").writeText(json.encodeToString(record))
    }

    fun list(): List<Pair<String, CollectedRecord>> =
        dir.listFiles { f -> f.isDirectory }
            ?.mapNotNull { d ->
                catchingUnwrapped {
                    d.name to json.decodeFromString<CollectedRecord>(
                        File(
                            d,
                            "record.json"
                        ).readText()
                    )
                }.getOrNull()
            }
            ?.sortedByDescending { it.second.submittedAtEpochMs }
            ?: emptyList()
}

// --- extraction helpers ------------------------------------------------------------------------

/** What one attestation contributes to its record and derived files; [record] carries the platform's columns. */
private class DerivedValues(
    val chain: ByteArray? = null,
    val key: ByteArray? = null,
    val attestationJson: JsonElement? = null,
    val record: CollectedRecord = CollectedRecord(
        submittedAtEpochMs = 0,
        result = "",
        verified = false,
        certValidityStart = NA,
        certValidityEnd = NA,
    ),
)

/** Writes [content] to [name] in this directory, or deletes [name] if there is no content or writing fails. */
private fun File.writeOrDelete(name: String, content: ByteArray?): Boolean {
    val file = File(this, name)
    val written = content != null && catchingUnwrapped { file.writeBytes(content) }.isSuccess
    if (!written) file.delete()
    return written
}

private fun androidDerivedValues(attestation: AndroidKeystoreAttestation): DerivedValues {
    val chain: CertificateChain = attestation.certificateChain
    val extension = catchingUnwrapped { chain.androidAttestationExtension }.getOrNull()
    val hw = extension?.hardwareEnforced
    val sw = extension?.softwareEnforced
    return DerivedValues(
        chain = catchingUnwrapped {
            ByteArrayOutputStream().use { out -> chain.forEach { out.write(it.asn1.toDer()) }; out.toByteArray() }
        }.getOrNull(),
        // the leaf's subjectPublicKeyInfo, byte for byte
        key = catchingUnwrapped {
            org.bouncycastle.asn1.x509.Certificate.getInstance(chain.leaf.asn1.toDer()).subjectPublicKeyInfo.encoded
        }.getOrNull(),
        attestationJson = catchingUnwrapped { chain.androidAttestationJson() }.getOrNull(),
        record = CollectedRecord(
            submittedAtEpochMs = 0,
            result = "",
            verified = false,
            platform = CollectorPlatform.ANDROID,
            securityLevel = extract { extension?.attestationSecurityLevel?.display() },
            osAndPatch = extract {
                val version = (hw?.osVersion?.getOrNull()
                    ?: sw?.osVersion?.getOrNull())?.let { "${it.major}.${it.minor}.${it.sub}" }
                val patch = hw?.osPatchLevelLenient?.toString() ?: sw?.osPatchLevelLenient?.toString()
                listOfNotNull(version, patch).joinToString(" / ")
            },
            avb = extract { (hw?.rootOfTrust?.getOrNull() ?: sw?.rootOfTrust?.getOrNull())?.let { avbStatus(it) } },
            packageName = extract { sw?.attestationApplicationId?.getOrNull()?.packageInfos?.firstOrNull()?.packageName },
            packageVersion = extract { sw?.attestationApplicationId?.getOrNull()?.packageInfos?.firstOrNull()?.version?.toString() },
            certValidityStart = extract { "${chain.leaf.tbsCertificate.validFrom}" } ?: NA,
            certValidityEnd = extract { "${chain.leaf.tbsCertificate.validUntil}" } ?: NA,
            provisioning = extract {
                if (extension?.keyMintSecurityLevel != AttestationKeyDescription.SecurityLevel.SOFTWARE) provisioning(chain)
                else "SOFTWARE"
            },
            createdOnDevice = extract { sw?.creationDateTime?.getOrNull()?.timestamp?.toString() },
        ),
    )
}

/**
 * iOS columns. App Attest keys always live in the Secure Enclave; the iOS version and build come from the credential
 * certificate (also for failed submissions); App ID and creation time from the verified receipt, or else from the
 * unverified one. App Attest attests no app version, and has no bootloader or provisioning equivalent.
 */
private fun iosDerivedValues(attestation: IosHomebrewAttestation, verified: AttestationResult.IOS.Verified?): DerivedValues {
    val parsed = catchingUnwrapped { AppAttestObject.parse(attestation.attestation) }.getOrNull()
    val credentialCertificate = verified?.attestation?.certificate
        ?: parsed?.let { catchingUnwrapped { it.credentialCertificate.parseToCertificate() }.getOrNull() }
    val receipt = verified?.attestation?.receipt?.payload
    return DerivedValues(
        chain = parsed?.x5c?.fold(byteArrayOf()) { acc, it -> acc + it },
        key = catchingUnwrapped { attestation.parsedClientData.publicKey.asn1.toDer() }.getOrNull(),
        attestationJson = catchingUnwrapped { attestation.toReadableJson() }.getOrNull(),
        record = CollectedRecord(
            submittedAtEpochMs = 0,
            result = "",
            verified = false,
            platform = CollectorPlatform.IOS,
            securityLevel = "Secure Enclave",
            osAndPatch = extract {
                credentialCertificate?.appAttestOsVersions()?.let { (version, build) ->
                    val buildNumber = build?.run { "$buildTrain$minorVersion$buildVer${masteringCounter ?: ""}" }
                    listOfNotNull(version?.toString(), buildNumber).joinToString(" / ")
                }
            },
            packageName = extract { receipt?.appId?.value ?: parsed?.parsedReceipt?.appId },
            certValidityStart = extract { credentialCertificate?.notBefore?.toInstant()?.toString() } ?: NA,
            certValidityEnd = extract { credentialCertificate?.notAfter?.toInstant()?.toString() } ?: NA,
            createdOnDevice = extract { receipt?.creationTime?.value?.toString() ?: parsed?.parsedReceipt?.creationTime },
        ),
    )
}

/** Runs an extraction step defensively; blank/failed → null (rendered as "—"). */
private inline fun extract(block: () -> String?): String? =
    catchingUnwrapped { block() }.getOrNull()?.takeUnless { it.isBlank() }

private fun AttestationKeyDescription.SecurityLevel.display(): String = when (this) {
    AttestationKeyDescription.SecurityLevel.SOFTWARE -> "Software"
    AttestationKeyDescription.SecurityLevel.TRUSTED_ENVIRONMENT -> "TEE"
    AttestationKeyDescription.SecurityLevel.STRONGBOX -> "StrongBox"
}

private fun avbStatus(rootOfTrust: AuthorizationList.RootOfTrust): String = when (rootOfTrust.verifiedBootState) {
    AuthorizationList.RootOfTrust.VerifiedBootState.Verified -> "locked"
    AuthorizationList.RootOfTrust.VerifiedBootState.SelfSigned -> "self-signed"
    else -> "unlocked"
}

private fun provisioning(chain: CertificateChain): String {
    val factory = CertificateFactory.getInstance("X.509")
    val jca =
        chain.map { factory.generateCertificate(ByteArrayInputStream(it.asn1.toDer())) as X509Certificate }
    return if (jca.isRemoteKeyProvisioned()) "RKP" else "factory-provisioned"
}

// --- report rendering (kotlinx.html DSL — type-safe, auto-escaping) -----------------------------

private const val NA = "—"

private val columns = listOf(
    "Platform", "Device", "Key", "Security", "Result", "OS / patch", "Bootloader", "Package",
    "Cert validity", "Provisioning", "Created (device)", "Submitted (server)",
    "Chain", "Proof", "Debug Statement", "Attestation",
)

fun HTML.renderCollectedReport(records: List<Pair<String, CollectedRecord>>) {
    attributes["lang"] = "en"
    head {
        meta(charset = "utf-8")
        meta(name = "viewport", content = "width=device-width, initial-scale=1")
        title { +"Warden Supreme — Public Attestation Testing Service" }
        link {
            rel = "stylesheet"
            href = CollectorPaths.STYLESHEET_PATH
            type = "text/css"
        }
        link {
            rel = "icon"
            href = CollectorPaths.FAVICON_PATH
            type = "image/png"
            sizes = "any"
        }
    }
    body {
        canvas { id = "sky" }
        header {
            div("header-main") {
                h1 {
                    img(
                        alt = "Warden Supreme",
                        src = CollectorPaths.LOGO_PATH
                    )
                    span {
                        +"Public Attestation Testing Service"
                    }
                }
                div("header-meta") {
                    div("count") { +"${records.size} collected" }

                    span {
                        a {
                            href = "https://a-sit-plus.github.io/warden-supreme/latest/collector/"
                            target = "_blank"
                            +"Learn more"
                        }
                    }
                    span {
                        classes += "download"
                        a {
                            href = "https://a-sit-plus.github.io/warden-supreme/"
                            target = "_blank"
                            +"About Warden Supreme"
                        }
                    }
                    if (records.any { it.second.hasStatement }) {
                        span {
                            classes += "download"
                            a {
                                href = CollectorPaths.DEBUG_STATEMENTS_ARCHIVE_PATH
                                +"⬇ Download all debug statements ⬇"
                            }
                        }
                    }
                }
            }
            a(classes = "qr") {
                href = CollectorPaths.DOWNLOAD_PATH
                target = "_blank"
                img(
                    alt = "QR code to download the Collector APK",
                    src = CollectorPaths.APK_QR_PATH
                )
                span { +"Click or scan to download APK" }
            }
        }

        section("intro") {
            p {
                +"This opt-in service lets you create an attestation on a test device, verify it with Warden Supreme, "
                +"and inspect how it was processed. Submitted attestation statements, verification results, metadata, "
                +"and diagnostic artifacts are retained and published here to establish a diverse real-world test dataset."
            }
            p("notice") {
                strong {
                    +"The Attestation Collector app and this public service are completely separate from applications "
                    +"and services that integrate Warden Supreme. Integrating Warden Supreme does not register with, "
                    +"connect to, or transmit data to this service. The service receives data only when someone "
                    +"deliberately submits an attestation using the Attestation Collector app."
                }
            }
            ol {
                li { +"Download and install the Attestation Collector APK." }
                li { +"Open the app and select Attest to create and submit an attestation statement." }
                li {
                    +"Review the verification result, metadata, parsed attestation, and raw diagnostic data in the "
                    +"public table below."
                }
            }
            p {
                +"On iOS, the app attests its keys with Apple App Attest. It comes from TestFlight or from a source "
                +"build signed with your own Apple Team ID; attestations only verify on a backend that trusts the "
                +"app's Team ID and App Attest environment. App Attest needs a real iPhone or iPad, not the simulator. "
                +"iOS offers the default policy only, with an EC key, or an ML-DSA-87 key on iOS 26 and later."
            }
            p("warning") {
                strong {
                    +"Never configure a production deployment to send attestations to this service. This is a public "
                    +"testing endpoint: submitted attestation data and diagnostic artifacts may be stored and published."
                }
            }
        }

        if (records.isEmpty()) {
            p("empty") { +"No attestations collected yet." }
        } else div("scroll") {
            table {
                thead { tr { columns.forEach { th { +it } } } }
                tbody { records.forEach { (id, record) -> reportRow(id, record) } }
            }
        }
        footer {
            +"Copyright © 2026 A-SIT Plus · "
            a {
                href = "https://plus.a-sit.at/imprint.html"
                target = "_blank"
                +"Imprint"
            }
            span { +" · (Yes, we know it looks like a GeoCities page. There are no mistakes, just happy accidents.)" }
        }
        script { unsafe { +starfieldJs } }
        script { unsafe { +chainExplorerJs } }
        // Fills the "Key" column in the browser from each row's key.der (see the collector-report module).
        script {
            src = CollectorPaths.REPORT_SCRIPT_PATH
            defer = true
        }
    }
}

/**
 * Draws a static starfield once onto `#sky` (repainted only on resize), matching the app's night sky:
 * cyan-white dots with brightness-varied radius/opacity. No animation — it is just a backdrop.
 */
private val starfieldJs = """
  (function () {
    var c = document.getElementById('sky'), x = c.getContext('2d'), stars = [];
    function build() {
      var w = c.width = window.innerWidth, h = c.height = window.innerHeight;
      var n = Math.round(w * h / 5000);
      stars = [];
      for (var i = 0; i < n; i++) {
        var b = Math.random();
        stars.push({ x: Math.random() * w, y: Math.random() * h, r: 0.3 + 0.6 * b, a: 0.2 + 0.7 * b });
      }
      draw();
    }
    function draw() {
      x.clearRect(0, 0, c.width, c.height);
      for (var i = 0; i < stars.length; i++) {
        var s = stars[i];
        x.beginPath();
        x.fillStyle = 'rgba(223,246,255,' + s.a.toFixed(3) + ')';
        x.arc(s.x, s.y, s.r, 0, 6.2832);
        x.fill();
      }
    }
    window.addEventListener('resize', build);
    build();
  })();
""".trimIndent()

/** Fetches and base64url-encodes a chain in the browser before opening it in the ASN.1 viewer. */
private val chainExplorerJs = """
  (function () {
    var viewerUrl = 'https://a-sit-plus.github.io/awesn1/viewer/#';
    function base64Url(bytes) {
      var binary = '', chunkSize = 0x8000;
      for (var i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
      }
      return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    document.addEventListener('click', function (event) {
      var link = event.target.closest('a.chain-explore');
      if (!link) return;
      event.preventDefault();
      var tab = window.open('about:blank', '_blank');
      if (!tab) return;
      tab.opener = null;
      fetch(link.href)
        .then(function (response) {
          if (!response.ok) throw new Error('Could not load chain.der');
          return response.arrayBuffer();
        })
        .then(function (buffer) { tab.location.replace(viewerUrl + base64Url(new Uint8Array(buffer))); })
        .catch(function () { tab.close(); });
    });
  })();
""".trimIndent()

/** Records from before iOS support carry no platform; those with a chain are Android. */
private val CollectedRecord.platformLabel: String
    get() = platform?.label ?: if (hasChain) CollectorPlatform.ANDROID.label else NA

private fun TBODY.reportRow(id: String, r: CollectedRecord) = tr {
    td { +r.platformLabel }
    td { +(r.deviceName ?: NA) }
    // Rendered in the browser by collector-report.js from the attested key's SubjectPublicKeyInfo in key.der.
    if (r.hasKey) td("key") { attributes["data-key"] = "${CollectorPaths.FILES_PATH}/$id/key.der" }
    else td("key") { +NA }
    td { +(r.securityLevel ?: NA) }
    td(classes = "result " + if (r.verified) "ok" else "bad") {
        div("rw") {
            attributes["title"] = r.result; +r.result
        }
    }
    td { +(r.osAndPatch ?: NA) }
    td { +(r.avb ?: NA) }
    td { +((r.packageName ?: NA) + ", v" + (r.packageVersion ?: NA)) }
    td("mono") { +(r.certValidityStart); br {}; +(r.certValidityEnd) }
    td { +(r.provisioning ?: NA) }
    td("mono") { +(r.createdOnDevice ?: NA) }
    td("mono") { +Instant.fromEpochMilliseconds(r.submittedAtEpochMs).toString() }
    td {
        if (r.hasChain) {
            a("${CollectorPaths.FILES_PATH}/$id/chain.der", classes = "chain-download") { +"Download" }
            a("${CollectorPaths.FILES_PATH}/$id/chain.der", classes = "chain-explore") {
                target = "_blank"
                +"Explore"
            }
        } else +NA
    }
    td { a("${CollectorPaths.FILES_PATH}/$id/proof.der") { +"proof.der" } }
    td { if (r.hasStatement) a("${CollectorPaths.FILES_PATH}/$id/debug-statement.json") { +"debug-statement.json" } else +NA }
    td("att") {
        val attestation = r.attestationJson
        if (attestation == null) +NA
        else details("tree") {
            summary { +"view" }
            if (r.hasAttestationJson) span("jsonlink") { a("${CollectorPaths.FILES_PATH}/$id/attestation.json") { +"download json" } }
            jsonTree(attestation, rootOpen = true)
        }
    }
}

/** Renders a [JsonElement] as a collapsible tree (objects/arrays as <details>, collapsed by default). */
private fun FlowContent.jsonTree(element: JsonElement, name: String? = null, rootOpen: Boolean = false) {
    when (element) {
        is JsonObject -> jsonContainer(name, element.entries.map { it.key to it.value }, "{", "}", rootOpen)
        is JsonArray -> jsonContainer(name, element.map { null to it }, "[", "]", rootOpen)
        is JsonNull -> jsonLeaf(name, "null", "z")
        is JsonPrimitive ->
            if (element.isString) jsonLeaf(name, "\"${element.content}\"", "s") else jsonLeaf(
                name,
                element.content,
                "n"
            )
    }
}

private fun FlowContent.jsonContainer(
    name: String?,
    children: List<Pair<String?, JsonElement>>,
    open: String,
    close: String,
    rootOpen: Boolean,
) = details {
    if (rootOpen) attributes["open"] = "true"
    summary {
        if (name != null) span("k") { +"\"$name\": " }
        +"$open … $close  (${children.size})"
    }
    div("ch") { children.forEach { (childName, child) -> jsonTree(child, childName) } }
}

private fun FlowContent.jsonLeaf(name: String?, value: String, cls: String) = div("leaf") {
    if (name != null) span("k") { +"\"$name\": " }
    span(cls) { +value }
}
