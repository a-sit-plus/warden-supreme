import at.asitplus.gradle.bouncycastle
import at.asitplus.gradle.coroutines
import at.asitplus.gradle.datetime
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


val generatedSrcDir = "${project.layout.projectDirectory.dir("src")}/generated/kotlin"
File(generatedSrcDir).mkdirs()
File("$generatedSrcDir/wardenVersion.kt").writer().apply {

    write(
        """
package at.asitplus.attestation

internal val wardenVersion: String = """" + "$version\"\n")
    close()
}

kotlin {
    // The JVM is the only target for now: App Attest verification builds on a JVM-only library. Everything else lives in
    // commonMain, which must not use JVM API. The compiler only enforces this with a second target, so CI adds one:
    // ./gradlew -Pwarden.checkCommonCode=true :makoto:compileCommonMainKotlinMetadata
    jvm()
    if (providers.gradleProperty("warden.checkCommonCode").orNull == "true") iosArm64()

    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    sourceSets {
        commonMain {
            kotlin.srcDir(generatedSrcDir)
            dependencies {
                api(project(":roboto"))
                api(datetime())
                api(libs.semver) // ParsedVersions and BuildNumber expose Version
            }
        }

        jvmMain.dependencies {
            api(bouncycastle("bcpkix", "jdk18on"))
            api(libs.devicecheck)
            implementation(coroutines())
            implementation(libs.jackson.cbor)
            implementation(libs.slf4j.api)
            implementation(libs.jackson.kotlin)
            implementation(libs.yamltk)
        }

        jvmTest {
            // Shared fake attestation chains; they are issued by the generator module (see dependencies).
            kotlin.srcDir("../roboto/src/commonTest/kotlin/data")
            kotlin.srcDir("../roboto/src/jvmTest/kotlin/data")
            // The committed revocation list the shared TEST_REVOCATION serves (see roboto's generateRevocationSnapshot).
            kotlin.srcDir("../roboto/build/generated/revocationSnapshot/kotlin")
            dependencies {
                implementation(project(":generator"))
                implementation(libs.slf4j.reload4j)
                implementation(kotlin("reflect"))
                implementation("org.junit.jupiter:junit-jupiter:5.7.1")
            }
        }
    }
}
tasks.matching { it.name == "compileTestKotlinJvm" }.configureEach { dependsOn(":roboto:generateRevocationSnapshot") }

setupDokka(
    baseUrl = "https://github.com/a-sit-plus/warden-supreme/tree/main/serverside",
)
val javadocRedirectJar = tasks.named<Jar>("javadocRedirectJar")

publishing {
    publications {
        withType<MavenPublication> {
            artifact(javadocRedirectJar)
            pom {
                name.set("Warden makoto")
                description.set("Server-Side Android+iOS Attestation Library")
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
