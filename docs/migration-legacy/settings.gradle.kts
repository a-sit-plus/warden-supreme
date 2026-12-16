// Standalone build for the Warden Supreme 1.2.0 snippets of the migration guide.
// It must never include the root build, so that the published 1.2.0 artefacts are used.
pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}
dependencyResolutionManagement {
    repositories {
        // No mavenLocal(): locally published Warden Supreme builds must not shadow the released version.
        google()
        mavenCentral()
    }
}
rootProject.name = "warden-migration-legacy"
