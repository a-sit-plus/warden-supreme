import at.asitplus.gradle.*
import org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest
import java.io.BufferedWriter
import java.io.FileWriter
import java.nio.file.Files
import kotlin.io.path.extension
import kotlin.io.path.readText
import kotlin.io.path.writeText

val artifactVersion: String by extra
val groupId: String by extra
group = groupId
version = artifactVersion

plugins {
    kotlin("multiplatform")
    kotlin("plugin.serialization")
    id("com.android.kotlin.multiplatform.library")
    id("maven-publish")
    id("org.jetbrains.dokka")
    id("signing")
    id("de.infix.testBalloon")
    id("at.asitplus.gradle.conventions")
    alias(libs.plugins.sbombastic)
}


sbombastic {
    manualDependency("android-key-attestation") {
        version.set("5c108835e7b5a44fafa3cc934f45eed01a850cfa")
        vcsUrls.set(listOf("https://github.com/google/android-key-attestation"))
        supplierName.set("Google LLC")
        supplierUrls.set(listOf("https://source.android.com"))
        supplierContactName.set("Google")
        supplierEmail.set("security@google.com")
    }
    manualDependency("keyattestation") {
        version.set("a83ff03aa1c1c03ab5090bfcdc352aa8ff5eeb60")
        vcsUrls.set(listOf("https://github.com/android/keyattestation"))
        supplierName.set("Google LLC")
        supplierUrls.set(listOf("https://source.android.com"))
        supplierContactName.set("Google")
        supplierEmail.set("security@google.com")
    }
}


val generatedSrcDir = "${project.layout.projectDirectory.dir("src")}/generated/kotlin"
File(generatedSrcDir).mkdirs()
File("$generatedSrcDir/wardenVersion.kt").writer().apply {

    write(
        """
package at.asitplus.attestation

internal val wardenVersion: String = """" + "$version\"\n"
    )
    close()
}

/* Google's attestation libraries are compiled directly into the JVM target. Some of their files are replaced by
   patched copies in src/jvmMain/java, others are adjusted in place. */
val googleJavaSources = "${project.rootDir}/dependencies/android-key-attestation/src/main/java"
val googleKotlinSources = "${project.rootDir}/dependencies/keyattestation/src/main/kotlin/"

File("$googleJavaSources/com/google/android/attestation/AuthorizationList.java").let { if (it.exists()) it.delete() }
File("$googleKotlinSources/VerifierCli.kt").let { if (it.exists()) it.delete() }
File("$googleJavaSources/com/google/android/attestation/RootOfTrust.java").let { if (it.exists()) it.delete() }
//not because we patched functionally, but to have it extend and interface
File("$googleJavaSources/com/google/android/attestation/ParsedAttestationRecord.java").let { if (it.exists()) it.delete() }

//relax check, from factory provisioned, to non-rkp, so we can test better
File("$googleKotlinSources/provider/KeyAttestationCertPathValidator.kt").let { certPathChecker ->
    val lines = certPathChecker.readText(Charsets.UTF_8).lines().map {
        if (it.contains("if (certPath.provisioningMethod() == ProvisioningMethod.FACTORY_PROVISIONED)"))
            it.replace(
                "if (certPath.provisioningMethod() == ProvisioningMethod.FACTORY_PROVISIONED)",
                "if (certPath.provisioningMethod() != ProvisioningMethod.REMOTELY_PROVISIONED)"
            )
        else it
    }
    BufferedWriter(FileWriter(certPathChecker, Charsets.UTF_8, false)).use { writer ->
        lines.forEach { writer.write(it); writer.newLine() }
    }
}

listOf("import androidx.annotation.RequiresApi", "@RequiresApi(24)").forEach { target ->
    Files.walk(File(googleKotlinSources).toPath()).use { paths ->
        paths
            .filter { Files.isRegularFile(it) && it.extension == "kt" }
            .forEach { path ->
                val original = path.readText()
                val updated = original.replace(target, "")
                if (updated != original) {
                    path.writeText(updated)
                }
            }
    }
}

/* Google's attestation revocation list, committed so that the tests do not depend on the network. Only
 * RevocationTests exercise the HTTP loader. The JSON is too large for a single string constant, so it is split into
 * chunks. To refresh it:
 * curl -o src/commonTest/revocation/google-attestation-status.json https://android.googleapis.com/attestation/status
 */
val generateRevocationSnapshot by tasks.registering {
    val input = layout.projectDirectory.file("src/commonTest/revocation/google-attestation-status.json")
    val outputDir = layout.buildDirectory.dir("generated/revocationSnapshot/kotlin")
    inputs.file(input)
    outputs.dir(outputDir)
    doLast {
        val chunks = input.asFile.readText().chunked(16_000).joinToString(",\n") { chunk ->
            val escaped = chunk.replace("\\", "\\\\").replace("\"", "\\\"").replace("$", "\\$")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
            "    \"$escaped\""
        }
        outputDir.get().file("GoogleRevocationSnapshot.kt").asFile.apply {
            parentFile.mkdirs()
            writeText(
                "package at.asitplus.attestation.data\n\n" +
                        "/** Generated from src/commonTest/revocation/google-attestation-status.json. */\n" +
                        "internal val GOOGLE_REVOCATION_SNAPSHOT_JSON: String = listOf(\n$chunks\n).joinToString(\"\")\n"
            )
        }
    }
}

kotlin {
    jvm()
    iosArm64()
    iosSimulatorArm64()
    android {
        namespace = "at.asitplus.warden.roboto"
        // commonTest runs on a device (not as host tests), so the Android stack (OkHttp, the platform's trust store) is
        // exercised as in production.
        withDeviceTestBuilder {
            sourceSetTreeName = "test"
        }.configure {
            instrumentationRunnerArguments["timeout_msec"] = "2400000"
            managedDevices {
                localDevices {
                    create("pixelAVD").apply {
                        device = "Pixel 4"
                        apiLevel = 30
                        systemImageSource = "aosp-atd"
                    }
                }
            }
        }
        packaging {
            resources.excludes.add("/META-INF/{AL2.0,LGPL2.1}")
            resources.excludes.add("win32-x86-64/attach_hotspot_windows.dll")
            resources.excludes.add("win32-x86/attach_hotspot_windows.dll")
            resources.excludes.add("META-INF/versions/9/OSGI-INF/MANIFEST.MF")
            resources.excludes.add("META-INF/licenses/*")
            resources.excludes.add("META-INF/LICENSE.md")
        }
    }

    sourceSets {
        all {
            languageSettings.optIn("kotlin.ExperimentalUnsignedTypes")
        }

        commonMain {
            kotlin.srcDir(generatedSrcDir)
            dependencies {
                api(libs.signum)
                api(libs.supreme)
                api(project(":supreme-common"))
                api(datetime())
                implementation(ktor("client-core"))
                implementation(ktor("client-content-negotiation"))
                implementation(ktor("serialization-kotlinx-json"))
                implementation(serialization("cbor"))
                implementation(libs.kotlinx.io.core)
                implementation(coroutines())
            }
        }

        androidMain.dependencies {
            implementation(ktor("client-okhttp"))
        }

        iosMain.dependencies {
            implementation(ktor("client-darwin"))
        }

        jvmMain {
            kotlin.srcDir(googleKotlinSources)
            kotlin.exclude("testing/**")
            dependencies {
                api(bouncycastle("bcpkix", "jdk18on"))
                implementation(ktor("client-cio"))
                api(libs.guava)
                implementation(libs.autovalue.annotations)
                implementation(libs.coroutines.guava)
                implementation(libs.cbor)
                implementation(libs.gson)
                implementation(libs.errorprone.annotations)
                implementation(libs.protobuf.javalite)
                api(libs.protobuf.kotlinlite)
                implementation(libs.yamltk)
                //to expose clock to Java
                api("org.jetbrains.kotlin:kotlin-stdlib:${project.extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinMultiplatformExtension>().coreLibrariesVersion}")
            }
        }

        commonTest {
            /* cursed workaround for including this very same source directory in another project when using this
            project for composite builds */
            kotlin.srcDir("src/commonTest/kotlin/data")
            kotlin.srcDir(generateRevocationSnapshot)
        }

        jvmTest {
            kotlin.srcDir("src/jvmTest/kotlin/data")
            resources.srcDirs(
                rootProject.layout.projectDirectory.dir("dependencies").dir("android-key-attestation").dir("src")
                    .dir("test").dir("resources"),
                "src/jvmTest/resources"
            )
            dependencies {
                // The fake attestation chains in src/jvmTest/kotlin/data are issued by the generator module.
                implementation(project(":generator"))
                implementation(libs.slf4j.reload4j)
                implementation("io.netty:netty-all:4.1.94.Final")
                implementation("commons-cli:commons-cli:1.4")
                implementation("ch.qos.logback:logback-classic:1.2.3")
                implementation("ch.qos.logback:logback-access:1.2.3")
                implementation(ktor("client-mock"))
            }
        }
    }
}

// Java sources of the JVM target: Google's library plus our patched copies, and the HTTP proxy used by the tests.
sourceSets.named("jvmMain") {
    java {
        srcDirs(googleJavaSources)
        exclude(
            "com/android/example/",
            "com/google/android/attestation/CertificateRevocationStatus.java",
            "testing"
        )
    }
}
sourceSets.named("jvmTest") {
    java.srcDirs("${project.rootDir}/dependencies/http-proxy/src/main/java")
}
dependencies {
    "jvmMainAnnotationProcessor"(libs.autovalue.value)
}

setupDokka(
    baseUrl = "https://github.com/a-sit-plus/warden-supreme/tree/main/serverside",
)
val javadocRedirectJar = tasks.named<Jar>("javadocRedirectJar")

publishing {
    publications {
        withType<MavenPublication> {
            artifact(javadocRedirectJar)
            pom {
                name.set("Warden roboto")
                description.set("Server-Side Android Attestation Library")
                url.set("https://github.com/a-sit-plus/warden-supreme")
                licenses {
                    license {
                        name.set("The Apache License, Version 2.0")
                        url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        id.set("JesusMcCloud")
                        name.set("Bernd Prünster")
                        email.set("bernd.pruenster@a-sit.at")
                    }
                    developer {
                        id.set("nodh")
                        name.set("Christian Kollmann")
                        email.set("christian.kollmann@a-sit.at")
                    }
                }
                scm {
                    connection.set("scm:git:git@github.com:a-sit-plus/warden-supreme.git")
                    developerConnection.set("scm:git:git@github.com:a-sit-plus/warden-supreme.git")
                    url.set("https://github.com/a-sit-plus/warden-supreme")
                }
            }
        }
    }
    repositories {
        mavenLocal {
            signing.isRequired = false
        }
        maven {
            url = uri(rootProject.layout.projectDirectory.dir("repo"))
            this.name = "local"
            if (System.getenv("SIGN_LOCAL_REPO_ARTEFACTS")?.ifBlank { "false" } != "true") {
                logger.lifecycle("  > NOT signing locally published maven artefacts!")
                signing {
                    isRequired = false
                }
            } else logger.lifecycle("  > Signing locally published maven artefacts!")
        }
    }
}


// As in Signum's Supreme module: by default, Kotlin/Native runs simulator tests via `simctl spawn --standalone`, where the
// simulator's trustd is unreachable, so every TLS trust evaluation fails (OSStatus -26276, surfacing as
// NSURLErrorDomain -1202) and Google's revocation list cannot be fetched. Run on a booted simulator instead; boot it on
// demand and shut it down afterwards only if this task booted it.
val iosSimulatorBootedByTests = mutableSetOf<String>()
val shutdownIosSimulator by tasks.registering {
    doLast {
        iosSimulatorBootedByTests.forEach { device ->
            providers.exec {
                commandLine("xcrun", "simctl", "shutdown", device)
                isIgnoreExitValue = true
            }.result.get()
        }
        iosSimulatorBootedByTests.clear()
    }
}
tasks.withType<KotlinNativeSimulatorTest>().configureEach {
    standalone.set(false)
    doFirst {
        val device = device.get()
        val booted = providers.exec {
            commandLine("xcrun", "simctl", "boot", device)
            isIgnoreExitValue = true
        }.result.get().exitValue == 0
        if (booted) iosSimulatorBootedByTests += device
        providers.exec {
            commandLine("xcrun", "simctl", "bootstatus", device, "-b")
        }.result.get().assertNormalExitValue()
    }
    finalizedBy(shutdownIosSimulator)
}

signing {
    val signingKeyId: String? by project
    val signingKey: String? by project
    val signingPassword: String? by project
    useInMemoryPgpKeys(signingKeyId, signingKey, signingPassword)
    sign(publishing.publications)
}
