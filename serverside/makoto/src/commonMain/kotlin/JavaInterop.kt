package at.asitplus.attestation

import at.asitplus.signum.indispensable.Attestation
import kotlin.time.Clock
import kotlin.time.Duration
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

/*
 * Placeholders for the Java types that Java back-ends pass to constructors and methods of common classes.
 *
 * Common code knows nothing about them but their names. On the JVM they are type aliases of the real types.
 *
 * Common classes accept them only in `internal` constructors, and in `internal` functions with an explicit `@JvmName`. Java can
 * call both, because their names are not mangled. Kotlin callers do not see them and use the functions of the same name
 * in the JVM sources. Roboto does the same.
 */

/** `java.security.PublicKey` */
internal expect interface JavaPublicKey

/** `java.time.Duration` */
internal expect class JavaDuration

/** `java.time.Clock` */
internal expect abstract class JavaClock

internal expect fun JavaDuration.toKotlin(): Duration

internal expect fun JavaClock.toKotlin(): Clock

/** Blocks, like every function below: Java has no coroutines. */
internal expect fun AttestationService.verifyForJava(proof: Attestation, challenge: ByteArray): KeyAttestation<SignumPublicKey>

internal expect fun AttestationService.verifyJcaForJava(proof: Attestation, challenge: ByteArray): KeyAttestation<JavaPublicKey>

internal expect fun <T : JavaPublicKey> AttestationService.verifyLegacyForJava(
    proof: List<ByteArray>,
    challenge: ByteArray,
    keyToBeAttested: T,
): KeyAttestation<T>

internal expect fun Makoto.collectLegacyDebugInfoForJava(
    proof: List<ByteArray>,
    challenge: ByteArray,
    publicKey: JavaPublicKey,
): WardenDebugAttestationStatement
