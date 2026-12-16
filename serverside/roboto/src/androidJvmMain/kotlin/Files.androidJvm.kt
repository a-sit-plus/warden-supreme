package at.asitplus.attestation.android

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.BasicFileAttributes
import kotlin.time.Instant

internal actual fun fileLastModified(path: String): Instant? =
    File(path).lastModified().takeIf { it != 0L }?.let { Instant.fromEpochMilliseconds(it) }

internal actual fun fileCreated(path: String): Instant? =
    Files.readAttributes(Paths.get(path), BasicFileAttributes::class.java).creationTime().toMillis()
        .takeIf { it != 0L }?.let { Instant.fromEpochMilliseconds(it) }
