import at.asitplus.gradle.coroutines
import at.asitplus.gradle.ktor
import at.asitplus.gradle.setupDokka

plugins {
    kotlin("multiplatform")
    kotlin("plugin.serialization")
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
    // Everything but the Java adapter, YAML, and the Ktor helper lives in commonMain, which must not use JVM API. The compiler only
    // enforces this with a second target, so CI adds one:
    // ./gradlew -Pwarden.checkCommonCode=true :supreme-verifier:compileCommonMainKotlinMetadata
    jvm()
    if (providers.gradleProperty("warden.checkCommonCode").orNull == "true") iosArm64()

    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    sourceSets {
        all {
            languageSettings.optIn("kotlin.ExperimentalUnsignedTypes")
        }

        commonTest.dependencies {
            implementation(ktor("server-netty"))
            implementation(ktor("serialization-kotlinx-json"))
            implementation(ktor("server-content-negotiation"))
            implementation(ktor("server-test-host"))
            implementation(libs.mldsa.operations)
        }

        commonMain.dependencies {
            api(project(":makoto"))
            api(project(":supreme-common"))
            implementation(coroutines())
        }

        jvmMain.dependencies {
            // respondAttestation(...) for Ktor servers; only used when the application is a Ktor server anyway.
            compileOnly(ktor("server-core"))
            implementation(libs.yamltk)
        }

        jvmTest {
            // Share roboto's test-only fake attestation chains (FakeAttestations) so the fake
            // attestation chains used here stay in lock-step with the ones roboto/makoto verify.
            kotlin.srcDir("../../serverside/roboto/src/commonTest/kotlin/data")
            kotlin.srcDir("../../serverside/roboto/src/jvmTest/kotlin/data")
            // The committed revocation list the shared TEST_REVOCATION serves (see roboto's generateRevocationSnapshot).
            kotlin.srcDir("../../serverside/roboto/build/generated/revocationSnapshot/kotlin")
            dependencies {
                implementation(project(":generator"))
                implementation(project(":config-hoplite"))
                implementation(libs.hoplite.core)
                implementation(libs.hoplite.yaml)
                implementation(libs.hoplite.json)
            }
        }
    }
}

tasks.matching { it.name == "compileTestKotlinJvm" }.configureEach { dependsOn(":roboto:generateRevocationSnapshot") }

setupDokka(
    baseUrl = "https://github.com/a-sit-plus/warden-supreme/tree/main/supreme",
)
val javadocRedirectJar = tasks.named<Jar>("javadocRedirectJar")

publishing {
    publications {
        withType<MavenPublication> {
            if (this.name != "relocation") artifact(javadocRedirectJar)
            pom {
                name.set("Warden Supreme Verifier")
                description.set("Server-Side attestation verifier; part of the WARDEN Supreme integrated key attestation suite")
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
