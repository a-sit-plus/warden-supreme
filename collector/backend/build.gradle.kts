import at.asitplus.gradle.datetime
import at.asitplus.gradle.ktor
import at.asitplus.gradle.serialization
import org.gradle.language.jvm.tasks.ProcessResources

plugins {
    kotlin("jvm")
    kotlin("plugin.serialization")
    alias(libs.plugins.ktor)
    id("de.infix.testBalloon")
    id("at.asitplus.gradle.conventions")
}

val artifactVersion: String by extra
val groupId: String by extra
group = groupId
version = artifactVersion

application {
    mainClass = "io.ktor.server.cio.EngineMain"
}

val collectorVersionCode = providers.gradleProperty("collector.versionCode")
val generatedCollectorVersion = layout.buildDirectory.file("generated/collector-resources/collector-version.txt")
val generateCollectorVersion = tasks.register("generateCollectorVersion") {
    inputs.property("collectorVersionCode", collectorVersionCode)
    outputs.file(generatedCollectorVersion)
    doLast {
        generatedCollectorVersion.get().asFile.apply {
            parentFile.mkdirs()
            writeText(collectorVersionCode.get())
        }
    }
}

dependencies {
    implementation(project(":collector-shared"))
    implementation(project(":supreme-verifier"))
    implementation(datetime())

    implementation(ktor("server-core"))
    implementation(ktor("server-cio"))
    implementation(ktor("server-config-yaml"))
    implementation(ktor("server-content-negotiation"))
    implementation(ktor("server-html-builder"))
    implementation(ktor("serialization-kotlinx-json"))
    implementation(libs.logback.classic)
    implementation(serialization("json-io"))
    // Makoto's App Attest OS versions (ParsedVersions) expose SemVer, which Makoto only has as an implementation dependency.
    implementation(libs.semver)

    testImplementation(ktor("server-test-host"))
    testImplementation(project(":generator"))
}

kotlin {
    sourceSets.test {
        // Share roboto's test-only fake attestation chains (FakeAttestations), as supreme-verifier's jvmTest does.
        kotlin.srcDir("../../serverside/roboto/src/commonTest/kotlin/data")
        kotlin.srcDir("../../serverside/roboto/src/jvmTest/kotlin/data")
        // The committed revocation list the shared TEST_REVOCATION serves (see roboto's generateRevocationSnapshot).
        kotlin.srcDir("../../serverside/roboto/build/generated/revocationSnapshot/kotlin")
    }
}
tasks.named("compileTestKotlin") { dependsOn(":roboto:generateRevocationSnapshot") }

sourceSets.test {
    // The real App Attest sample (ios-appattest.json) that supreme-verifier's tests use.
    resources.srcDir("../../supreme/verifier/src/jvmTest/resources")
}

sourceSets.main {
    resources.exclude("collector-version.txt", "collector-android-release.apk", "collector-report.js")
}

tasks.named<ProcessResources>("processResources") {
    dependsOn(":collector-android:assembleRelease", ":collector-report:jsBrowserDistribution", generateCollectorVersion)
    from(project(":collector-android").layout.buildDirectory.file("outputs/apk/release/collector-android-release.apk")) {
        rename { "collector.apk" }
    }
    // Production bundle of the report's "Key" column script, served at CollectorPaths.REPORT_SCRIPT_PATH.
    from(project(":collector-report").layout.buildDirectory.dir("dist/js/productionExecutable")) {
        include("collector-report.js")
    }
    from(generatedCollectorVersion)
}
