import at.asitplus.gradle.*

plugins {
    kotlin("multiplatform")
    kotlin("plugin.serialization")
    id("com.android.kotlin.multiplatform.library")
    id("org.jetbrains.dokka")
    id("maven-publish")
    id("signing")
    id("de.infix.testBalloon")
    id("at.asitplus.gradle.conventions")
    alias(libs.plugins.sbombastic)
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
        namespace = "at.asitplus.warden.supreme.common"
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

        commonMain.dependencies {
            api(libs.mldsa.operations) // brings Signum's indispensable, indispensable-mldsa and supreme
            api(libs.signum.pkix) // has no ML-DSA variant, and supreme-mldsa does not bring it
            api(serialization("json"))
            api(datetime())
        }

        jvmMain.dependencies {
            api(libs.yamltk)
            api(bouncycastle("bcprov", "jdk18on"))
        }

        jvmTest.dependencies {
            implementation(serialization("cbor"))
            implementation(libs.schemakenerator.core)
            implementation(libs.schemakenerator.serialization)
            implementation(libs.schemakenerator.jsonschema)
            implementation(project(":roboto"))
        }
    }
}

setupDokka(
    baseUrl = "https://github.com/a-sit-plus/warden-supreme/tree/main/supreme",
)
val javadocRedirectJar = tasks.named<Jar>("javadocRedirectJar")

dokka.dokkaSourceSets.named("commonMain") {
    // Dokka 2.2.0 crashes while translating context-parameter property getters: Kotlin/dokka#4519.
    sourceRoots.setFrom(fileTree("src/commonMain/kotlin") {
        exclude("AttestedAttributesAccessor.kt")
    })
}

dokka.dokkaSourceSets.named("commonMain") {
    // Dokka 2.2.0 crashes while translating context-parameter property getters: Kotlin/dokka#4519.
    sourceRoots.setFrom(fileTree("src/commonMain/kotlin") {
        exclude("AttestedAttributesAccessor.kt")
    })
}

publishing {
    publications {
        withType<MavenPublication> {
            artifact(javadocRedirectJar)
            pom {
                name.set("Warden Supreme Commons")
                description.set("Attestation datatypes and utilities; part of the WARDEN Supreme integrated key attestation suite")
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
            }else
                logger.lifecycle("  > Signing locally published maven artefacts!")
        }
    }
}

signing {
    val signingKeyId: String? by project
    val signingKey: String? by project
    val signingPassword: String? by project
    useInMemoryPgpKeys(signingKeyId, signingKey, signingPassword)
    sign(publishing.publications)
}
