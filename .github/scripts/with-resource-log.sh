#!/usr/bin/env bash
# Runs the given command and logs the available memory and disk space every 15 seconds while it runs. If the runner
# dies, the log shows whether it ran out of either.
set -euo pipefail

(while true; do
  awk '/^MemTotal:/ {total = $2} /^MemAvailable:/ {available = $2}
    END {printf "[resources] available %d of %d MB, ", available / 1024, total / 1024}' /proc/meminfo
  echo "disk free $(df -Ph . | awk 'NR == 2 {print $4}')"
  sleep 15
done) &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT

"$@"
