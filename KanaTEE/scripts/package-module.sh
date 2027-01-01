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
cp "$TARGET/libgatekeeper_kana.so" "$OUT/libgatekeeper_kana.so"
cp "$TARGET/libkeymaster_kana.so" "$OUT/libkeymaster_kana.so"
cp "$TARGET/kanatee-keymaster-service" "$OUT/vendor.kanatee.hardware.keymaster@3.0-service"

chmod 0755 "$OUT/post-fs-data.sh" "$OUT/service.sh" "$OUT/kanateed" "$OUT/vendor.kanatee.hardware.keymaster@3.0-service"
chmod 0644 "$OUT/module.prop" "$OUT/sepolicy.rule" "$OUT/libgatekeeper_kana.so" "$OUT/libkeymaster_kana.so"

echo "Module tree: $OUT"
echo "Install: adb push \"$OUT\" /data/local/tmp/ && adb shell su -c 'rm -rf /data/adb/modules/kanatee && cp -r /data/local/tmp/kanatee-module /data/adb/modules/kanatee && chown -R root:root /data/adb/modules/kanatee'"
