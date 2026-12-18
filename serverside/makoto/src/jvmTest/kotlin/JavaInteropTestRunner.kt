package at.asitplus.attestation

import JavaInteropTest
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import kotlin.time.Duration.Companion.minutes

val JavaInteropTestRunner by matrixSuite {

    "testDefaults" { JavaInteropTest.testDefaults() }
    "testAttestationCallsJavaFriendliness" { JavaInteropTest.testAttestationCallsJavaFriendliness() }
    "java.time constructors and debug info" {
        JavaInteropTest.testJavaTimeAndDebugInfo().verificationTimeOffset shouldBe (-3).minutes
    }

}