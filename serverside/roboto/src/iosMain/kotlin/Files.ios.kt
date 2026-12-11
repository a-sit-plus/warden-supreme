package at.asitplus.attestation.android

import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSDate
import platform.Foundation.NSFileCreationDate
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileModificationDate
import platform.Foundation.timeIntervalSince1970
import kotlin.time.Instant

@OptIn(ExperimentalForeignApi::class)
private fun fileDate(path: String, attribute: Any?): Instant? =
    (NSFileManager.defaultManager.attributesOfItemAtPath(path, null)?.get(attribute) as? NSDate)
        ?.let { Instant.fromEpochMilliseconds((it.timeIntervalSince1970 * 1000).toLong()) }

internal actual fun fileLastModified(path: String): Instant? = fileDate(path, NSFileModificationDate)

internal actual fun fileCreated(path: String): Instant? = fileDate(path, NSFileCreationDate)
