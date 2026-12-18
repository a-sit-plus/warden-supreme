rootProject.name = "Warden-Supreme"
pluginManagement {
    repositories {
        maven {
            url = uri("https://raw.githubusercontent.com/a-sit-plus/gradle-conventions-plugin/mvn/repo")
            name = "aspConventions"
        }
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

include("makoto")
include("makoto-diag")
include("roboto")
include("roboto-diag")
include("generator")
project(":makoto").projectDir = file("serverside/makoto")
project(":roboto").projectDir = file("serverside/roboto")
project(":roboto-diag").projectDir = file("utils/roboto-diag")
project(":makoto-diag").projectDir = file("utils/makoto-diag")
project(":generator").projectDir = file("utils/generator")

include("supreme-verifier")
include("supreme-common")
include("supreme-client")
include("supreme-client-swift")
project(":supreme-verifier").projectDir = file("supreme/verifier")
project(":supreme-common").projectDir = file("supreme/common")
project(":supreme-client").projectDir = file("supreme/client")
project(":supreme-client-swift").projectDir = file("supreme/client-swift")

include("config-hoplite")
project(":config-hoplite").projectDir = file("supreme/config-hoplite")
include("config-spring")
project(":config-spring").projectDir = file("supreme/config-spring")

include("collector-shared")
include("collector-app")
include("collector-backend")
include("collector-android")
include("collector-report")
project(":collector-shared").projectDir = file("collector/shared")
project(":collector-app").projectDir = file("collector/app")
project(":collector-backend").projectDir = file("collector/backend")
project(":collector-android").projectDir = file("collector/androidApp")
project(":collector-report").projectDir = file("collector/report")

/*
val signumFile = file("../signum/build.gradle.kts")
if (signumFile.exists()) {
    logger.warn("Detected signum in ${signumFile.absolutePath}.")
    logger.warn("Including signum as composite build.")
    includeBuild("../signum")
}
*/