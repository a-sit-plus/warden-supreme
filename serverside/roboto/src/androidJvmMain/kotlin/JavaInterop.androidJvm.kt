package at.asitplus.attestation.android

import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.indispensable.PublicKey as SignumPublicKey

internal actual typealias JavaCertificate = java.security.cert.X509Certificate
internal actual typealias JavaPublicKey = java.security.PublicKey
internal actual typealias JavaPrincipal = javax.security.auth.x500.X500Principal
internal actual typealias JavaYearMonth = java.time.YearMonth

internal actual fun JavaCertificate.toSignum(): Certificate = toKmpCertificate()
internal actual fun JavaPublicKey.toSignum(): SignumPublicKey = toPublicKey()
internal actual fun JavaPrincipal.toSignum(): Name = Name.fromAsn1(encoded)

internal actual val JavaYearMonth.yearNumber: Int get() = year
internal actual val JavaYearMonth.monthNumber: Int get() = monthValue
