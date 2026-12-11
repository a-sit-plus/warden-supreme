package at.asitplus.attestation.android.engine

import java.util.Date
import kotlin.time.Instant

internal actual fun Instant.toDiagnosticString(): String = Date(toEpochMilliseconds()).toString()
