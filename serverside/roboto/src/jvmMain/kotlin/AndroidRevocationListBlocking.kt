@file:JvmName("AndroidRevocationListBlocking")

package at.asitplus.attestation.android

import kotlinx.coroutines.runBlocking
import kotlin.time.Instant

/**
 * Loads an [AndroidRevocationList] in a blocking manner.
 *
 * @see AndroidRevocationList.Loader.load
 */
@Throws(Throwable::class)
fun AndroidRevocationList.Loader.loadBlocking(now: Instant): AndroidRevocationList = runBlocking { load(now) }
