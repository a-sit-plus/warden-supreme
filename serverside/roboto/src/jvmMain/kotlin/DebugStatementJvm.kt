@file:JvmName("DebugStatementKt")

package at.asitplus.attestation

import kotlinx.coroutines.runBlocking

/**
 * Replays the debug statement, reconstructing or reprocessing it as per the underlying attestation verifier's logic.
 * This method is typically used to regenerate or analyse the statement for debugging or auditing purposes.
 *
 * @return An instance of type R representing the result of the replay operation.
 */
fun <R : Any> DebugStatement<R>.replayBlocking() = runBlocking { replay() }
