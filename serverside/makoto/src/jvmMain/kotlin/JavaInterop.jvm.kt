package at.asitplus.attestation

import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.toKmpCertificate
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.toKotlinDuration

internal actual typealias JavaCertificate = java.security.cert.X509Certificate
internal actual typealias JavaDuration = java.time.Duration
internal actual typealias JavaClock = java.time.Clock

internal actual fun JavaDuration.toKotlin(): Duration = toKotlinDuration()

internal actual fun JavaClock.toKotlin(): Clock = toKotlinClock()

internal actual fun JavaCertificate.toSignum(): Certificate = toKmpCertificate()
