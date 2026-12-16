@file:Suppress("DEPRECATION")

package at.asitplus.attestation

import at.asitplus.signum.indispensable.Attestation
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.toKotlinDuration
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

internal actual typealias JavaPublicKey = java.security.PublicKey
internal actual typealias JavaDuration = java.time.Duration
internal actual typealias JavaClock = java.time.Clock

internal actual fun JavaDuration.toKotlin(): Duration = toKotlinDuration()

internal actual fun JavaClock.toKotlin(): Clock = toKotlinClock()

internal actual fun AttestationService.verifyForJava(
    proof: Attestation,
    challenge: ByteArray,
): KeyAttestation<SignumPublicKey> = verifyKeyAttestationBlocking(proof, challenge)

internal actual fun AttestationService.verifyJcaForJava(
    proof: Attestation,
    challenge: ByteArray,
): KeyAttestation<JavaPublicKey> = verifyKeyAttestationBlocking(challenge, proof)

internal actual fun <T : JavaPublicKey> AttestationService.verifyLegacyForJava(
    proof: List<ByteArray>,
    challenge: ByteArray,
    keyToBeAttested: T,
): KeyAttestation<T> = verifyKeyAttestationBlocking(proof, challenge, keyToBeAttested)

internal actual fun Makoto.collectLegacyDebugInfoForJava(
    proof: List<ByteArray>,
    challenge: ByteArray,
    publicKey: JavaPublicKey,
): WardenDebugAttestationStatement = collectDebugInfo(proof, challenge, publicKey)
