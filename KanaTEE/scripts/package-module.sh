#!/usr/bin/env bash
# Build and assemble a flashable Magisk/KernelSU module tree in dist/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/dist/kanatee-module"
TARGET="$ROOT/target/armv7-linux-androideabi/release"

"$ROOT/scripts/build-android.sh"

rm -rf "$OUT"
mkdir -p "$OUT"
cp "$ROOT/android/module/module.prop" "$ROOT/android/module/post-fs-data.sh" \
   "$ROOT/android/module/service.sh" "$ROOT/android/module/sepolicy.rule" "$OUT/"
cp "$TARGET/kanateed" "$OUT/kanateed"
cp "$TARGET/libkeymaster_kana.so" "$OUT/libkeymaster_kana.so"
cp "$TARGET/kanatee-keymaster-service" "$OUT/vendor.kanatee.hardware.keymaster@3.0-service"

chmod 0755 "$OUT/post-fs-data.sh" "$OUT/service.sh" "$OUT/kanateed" "$OUT/vendor.kanatee.hardware.keymaster@3.0-service"
chmod 0644 "$OUT/module.prop" "$OUT/sepolicy.rule" "$OUT/libkeymaster_kana.so"

echo "Core tree: $OUT (root Build.sh assembles the final flashable module)"
