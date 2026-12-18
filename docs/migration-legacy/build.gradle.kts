plugins {
    kotlin("multiplatform") version "2.4.10"
    kotlin("plugin.serialization") version "2.4.10"
    id("com.android.kotlin.multiplatform.library") version "9.1.1"
}

val wardenVersion = "1.2.0"
val ktorVersion = "3.5.2"

kotlin {
    jvmToolchain(17)
    jvm()
    // The client needs a real device, so its legacy examples are compiled, but not run.
    android {
        namespace = "at.asitplus.attestation.legacy"
        compileSdk = 36
        minSdk = 30
    }

    sourceSets {
        androidMain.dependencies {
            implementation("at.asitplus.warden:supreme-client:$wardenVersion")
        }
        jvmTest.dependencies {
            implementation("at.asitplus.warden:supreme-verifier:$wardenVersion")
            implementation("at.asitplus.warden:generator:$wardenVersion")
            implementation("io.ktor:ktor-server-test-host:$ktorVersion")
            implementation("io.ktor:ktor-server-content-negotiation:$ktorVersion")
            implementation("io.ktor:ktor-serialization-kotlinx-json:$ktorVersion")
            implementation(kotlin("test"))
            implementation("io.kotest:kotest-assertions-core:6.0.4")
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
        }
    }
}
