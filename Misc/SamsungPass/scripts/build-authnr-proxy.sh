#!/usr/bin/env bash
# Compile the root SemAuthnrService proxy dex bundled in the module.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANDROID_JAR="${ANDROID_JAR:-/home/yamada/Android/Sdk/platforms/android-30/android.jar}"
WORK="$(mktemp -d -t authnr-proxy-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

javac -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -cp "$ANDROID_JAR" \
    -d "$WORK" "$ROOT/android/AuthnrProxy.java" 2>/dev/null
mkdir -p "$WORK/dex"
d8 --output "$WORK/dex" --lib "$ANDROID_JAR" "$WORK"/*.class >/dev/null 2>&1
cp "$WORK/dex/classes.dex" "$ROOT/prebuilt/authnr-proxy.dex"
echo "Built $ROOT/prebuilt/authnr-proxy.dex"
