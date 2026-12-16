#!/usr/bin/env bash
# CI only: stops the Gradle and Kotlin daemons that a compile step leaves behind.
#
# Each daemon may grow to 8 GB (org.gradle.jvmargs, which the Kotlin daemon inherits), but the runner has 16 GB in
# total. Without this, the daemons starve the emulator and the runner dies ("lost communication with the server").
# Matched by name, because `gradlew --stop` only reaches daemons of its own Gradle version.
set -uo pipefail

if [ "${CI:-}" != "true" ]; then
  echo "This script is for CI, as it stops all Gradle and Kotlin daemons." >&2
  exit 1
fi

pkill -f org.gradle.launcher.daemon.bootstrap.GradleDaemon || true
pkill -f org.jetbrains.kotlin.daemon.KotlinCompileDaemon || true
