@file:JvmName("AndroidRevocationListJvm")

package at.asitplus.attestation.android

import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.BasicFileAttributes
import kotlin.time.Instant
import kotlin.time.toKotlinInstant

fun AndroidRevocationList.isExpired(now: java.time.Instant) = isExpired(now.toKotlinInstant())

fun AndroidRevocationList.Entry.isExpired(now: java.time.Instant) = isExpired(now.toKotlinInstant())

/**
 * Checks if a device with the given serial number is either revoked or suspended.
 *
 * @param serialNumber The unique serial number of the certificate being checked.
 * @return `true` if the serial number exists in the revocation list, indicating
 *         that the device has been revoked or suspended; `false` otherwise.
 */
fun AndroidRevocationList.isRevokedOrSuspended(serialNumber: BigInteger): Boolean =
    isRevokedOrSuspended(serialNumber.toString(16).lowercase())

/**
 * Retrieves a revocation entry corresponding to the provided serial number.
 *
 * @param serialNumber The unique serial number of the certificate or device in `BigInteger` format.
 *                     It will be normalized before lookup.
 * @return The corresponding [AndroidRevocationList.Entry] from the revocation list if it exists, or `null` if no match is found.
 */
fun AndroidRevocationList.find(serialNumber: BigInteger): AndroidRevocationList.Entry? =
    find(serialNumber.toString(16).lowercase())

internal actual fun fileLastModified(path: String): Instant? =
    File(path).lastModified().takeIf { it != 0L }?.let { Instant.fromEpochMilliseconds(it) }

internal actual fun fileCreated(path: String): Instant? =
    Files.readAttributes(Paths.get(path), BasicFileAttributes::class.java).creationTime().toMillis()
        .takeIf { it != 0L }?.let { Instant.fromEpochMilliseconds(it) }
