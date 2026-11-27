import at.asitplus.gradle.serialization

plugins {
    kotlin("multiplatform")
    kotlin("plugin.serialization")
    id("com.android.kotlin.multiplatform.library")
    id("at.asitplus.gradle.conventions")
}

val artifactVersion: String by extra
val groupId: String by extra
group = groupId
version = artifactVersion

kotlin {
    jvm()
    iosArm64()
    iosSimulatorArm64()
    android {
        namespace = "at.asitplus.warden.collector.shared"
        packaging {
            resources.excludes.add("/META-INF/{AL2.0,LGPL2.1}")
            resources.excludes.add("META-INF/LICENSE.md")
        }
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":supreme-common"))
            implementation(serialization("json"))
        }
        jvmTest.dependencies {
            implementation(kotlin("test"))
        }
        // The real App Attest sample (ios-appattest.json) that supreme-verifier's tests use.
        jvmTest.get().resources.srcDir("../../supreme/verifier/src/jvmTest/resources")
    }
}
