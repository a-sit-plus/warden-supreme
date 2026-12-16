package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

// Nobody can create instances of these types, so nothing below can ever be called.

internal actual abstract class JavaCertificate private constructor() {
    actual abstract override fun toString(): String
}

internal actual interface JavaPublicKey
internal actual class JavaPrincipal private constructor()
internal actual class JavaYearMonth private constructor()
private fun unavailable(): Nothing = throw UnsupportedOperationException("Java types exist only on the JVM and Android")

internal actual fun JavaCertificate.toSignum(): Certificate = unavailable()
internal actual fun JavaPublicKey.toSignum(): SignumPublicKey = unavailable()
internal actual fun JavaPrincipal.toSignum(): Name = unavailable()

internal actual val JavaYearMonth.yearNumber: Int get() = unavailable()
internal actual val JavaYearMonth.monthNumber: Int get() = unavailable()
