plugins {
    kotlin("multiplatform")
}

val artifactVersion: String by extra
val groupId: String by extra
group = groupId
version = artifactVersion

repositories {
    mavenCentral()
}

/**
 * Browser script of the collected-attestations report: renders the "Key" column from each row's key.der.
 * Its production bundle is embedded into the backend jar (see :collector-backend) and served at
 * CollectorPaths.REPORT_SCRIPT_PATH.
 */
kotlin {
    js {
        outputModuleName = "collector-report"
        browser {
            commonWebpackConfig { outputFileName = "collector-report.js" }
            // Tests run on Node.js (no headless browser required).
            testTask { enabled = false }
        }
        nodejs()
        binaries.executable()
    }

    sourceSets {
        commonMain.dependencies {
            implementation(libs.awesn1.crypto)
            implementation(libs.awesn1.oids)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
    }
}
