#!/usr/bin/env bash
# Build the SM-J610F-Biometrics modules and optionally install them to the device.
#
# Module templates live in TemplateModule/; compiled flashable modules are
# assembled into modules/ (gitignored).
#
# FLASH_TO_DEVICE=1 installs every compiled module under modules/ into
# /data/adb/modules and reboots the device.
# FLASH_TO_DEVICE=0 only builds the modules.
FLASH_TO_DEVICE=1

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE_DIR="$ROOT/TemplateModule"
MODULES_DIR="$ROOT/modules"
KANA_MODULE_SRC="$ROOT/KanaTEE/dist/kanatee-module"
TARGET_MODULE_ID="biometrics_fix_sm_j610f"
KANA_MODULE_DST="$MODULES_DIR/$TARGET_MODULE_ID"
PIN_DIR="$ROOT/PIN"
FINGERPRINT_DIR="$ROOT/FingerprintHAL"
FACE_DIR="$ROOT/FaceHAL"
SAMSUNG_PASS_DIR="$ROOT/Misc/SamsungPass"

echo "=== Building KanaTEE module ==="
"$ROOT/KanaTEE/scripts/package-module.sh"

echo "=== Building PIN implementation ==="
"$PIN_DIR/scripts/build-android.sh"

echo "=== Building FingerprintHAL ==="
"$FINGERPRINT_DIR/scripts/build-android.sh"

echo "=== Building FaceHAL ==="
"$FACE_DIR/scripts/build-android.sh"

echo "=== Assembling $MODULES_DIR ==="
rm -rf "$MODULES_DIR"
mkdir -p "$MODULES_DIR"

for template_dir in "$TEMPLATE_DIR"/*; do
    [ -d "$template_dir" ] || continue
    [ -f "$template_dir/module.prop" ] || continue
    cp -a "$template_dir" "$MODULES_DIR/$(basename "$template_dir")"
done

# Copy KanaTEE core files into the template module, keeping the template's
# module.prop as the final module identity.
for item in "$KANA_MODULE_SRC"/*; do
    [ "$(basename "$item")" = "module.prop" ] && continue
    cp -a "$item" "$KANA_MODULE_DST/"
done

# Overlay component-owned artifacts and Android hooks into the single module.
cp "$PIN_DIR/dist/libgatekeeper_kana.so" "$KANA_MODULE_DST/libgatekeeper_kana.so"
cp "$PIN_DIR/android/pin-post-fs-data.sh" "$KANA_MODULE_DST/pin-post-fs-data.sh"
cp "$PIN_DIR/android/pin-service.sh" "$KANA_MODULE_DST/pin-service.sh"

cp "$FINGERPRINT_DIR/dist/fingerprint.default.so" "$KANA_MODULE_DST/fingerprint.default.so"
cp "$FINGERPRINT_DIR/android/prebuilt/libbauthserver.so" "$KANA_MODULE_DST/libbauthserver.so"
cp "$FINGERPRINT_DIR/android/prebuilt/libbauthtzcommon.so" "$KANA_MODULE_DST/libbauthtzcommon.so"
cp "$FINGERPRINT_DIR/android/fingerprint-post-fs-data.sh" "$KANA_MODULE_DST/fingerprint-post-fs-data.sh"
cp "$FINGERPRINT_DIR/android/fingerprint-service.sh" "$KANA_MODULE_DST/fingerprint-service.sh"

cp "$FACE_DIR/dist/face.default.so" "$KANA_MODULE_DST/face.default.so"
cp "$FACE_DIR/android/prebuilt/libsecfr_engine.so" "$KANA_MODULE_DST/libsecfr_engine.so"
cp "$FACE_DIR/android/prebuilt/libFaceService.so" "$KANA_MODULE_DST/libFaceService.so"
cp "$FACE_DIR/android/face-post-fs-data.sh" "$KANA_MODULE_DST/face-post-fs-data.sh"
cp "$FACE_DIR/android/face-service.sh" "$KANA_MODULE_DST/face-service.sh"

cp "$SAMSUNG_PASS_DIR/prebuilt/AuthFramework.apk" "$KANA_MODULE_DST/AuthFramework.apk"
cp "$SAMSUNG_PASS_DIR/prebuilt/authnr-proxy.dex" "$KANA_MODULE_DST/authnr-proxy.dex"
cp "$SAMSUNG_PASS_DIR/android/samsungpass-post-fs-data.sh" "$KANA_MODULE_DST/samsungpass-post-fs-data.sh"
cp "$SAMSUNG_PASS_DIR/android/samsungpass-service.sh" "$KANA_MODULE_DST/samsungpass-service.sh"
cp "$SAMSUNG_PASS_DIR/scripts/patch-packages-xml.sh" "$KANA_MODULE_DST/samsungpass-patch-packages-xml.sh"

{
    printf '\n'
    cat "$PIN_DIR/android/sepolicy.rule"
    printf '\n'
    cat "$FINGERPRINT_DIR/android/sepolicy.rule"
    printf '\n'
    cat "$FACE_DIR/android/sepolicy.rule"
} >> "$KANA_MODULE_DST/sepolicy.rule"

# Normalize permissions for every assembled module.
for module_dir in "$MODULES_DIR"/*; do
    [ -d "$module_dir" ] || continue
    [ -f "$module_dir/module.prop" ] || continue
    chmod 0755 "$module_dir/post-fs-data.sh" 2>/dev/null || true
    chmod 0755 "$module_dir"/*-post-fs-data.sh 2>/dev/null || true
    chmod 0755 "$module_dir"/samsungpass-patch-packages-xml.sh 2>/dev/null || true
    chmod 0755 "$module_dir/service.sh" 2>/dev/null || true
    chmod 0755 "$module_dir"/*-service.sh 2>/dev/null || true
    chmod 0755 "$module_dir/kanateed" 2>/dev/null || true
    chmod 0755 "$module_dir/vendor.kanatee.hardware.keymaster@3.0-service" 2>/dev/null || true
    chmod 0644 "$module_dir"/*.so 2>/dev/null || true
    chmod 0644 "$module_dir/AuthFramework.apk" 2>/dev/null || true
    chmod 0644 "$module_dir/authnr-proxy.dex" 2>/dev/null || true
    chmod 0644 "$module_dir/module.prop" 2>/dev/null || true
    chmod 0644 "$module_dir/sepolicy.rule" 2>/dev/null || true
done

echo "=== Built modules ==="
for module_dir in "$MODULES_DIR"/*; do
    [ -d "$module_dir" ] || continue
    [ -f "$module_dir/module.prop" ] || continue
    module_id="$(sed -n 's/^id=//p' "$module_dir/module.prop" | head -n 1)"
    printf '  %-20s -> %s\n' "$module_id" "$module_dir"
done

if [ "$FLASH_TO_DEVICE" -eq 0 ]; then
    echo "FLASH_TO_DEVICE=0: build only (set FLASH_TO_DEVICE=1 to install and reboot)."
    exit 0
fi

if [ "$FLASH_TO_DEVICE" -ne 1 ]; then
    echo "error: FLASH_TO_DEVICE must be 1 or 0" >&2
    exit 1
fi

echo "=== Checking adb device ==="
if ! adb get-state 2>/dev/null | grep -qx 'device'; then
    echo "error: no adb device in 'device' state" >&2
    exit 1
fi

# Remove the old split module id superseded by the consolidated module.
adb shell "su -c 'rm -rf /data/adb/modules/kanatee /data/adb/modules_update/kanatee'" >/dev/null 2>&1 || true

for module_dir in "$MODULES_DIR"/*; do
    [ -d "$module_dir" ] || continue
    [ -f "$module_dir/module.prop" ] || continue
    module_id="$(sed -n 's/^id=//p' "$module_dir/module.prop" | head -n 1)"
    [ -n "$module_id" ] || {
        echo "error: missing id= in $module_dir/module.prop" >&2
        exit 1
    }

    echo "=== Flashing module '$module_id' ==="
    adb shell "rm -rf /data/local/tmp/$module_id" >/dev/null
    adb push "$module_dir" "/data/local/tmp/$module_id" >/dev/null
    adb shell "su -c '
        rm -rf /data/adb/modules/$module_id
        cp -a /data/local/tmp/$module_id /data/adb/modules/$module_id
        rm -rf /data/local/tmp/$module_id
        chown -R root:root /data/adb/modules/$module_id
        chmod 0755 /data/adb/modules/$module_id/post-fs-data.sh 2>/dev/null || true
        chmod 0755 /data/adb/modules/$module_id/*-post-fs-data.sh 2>/dev/null || true
        chmod 0755 /data/adb/modules/$module_id/samsungpass-patch-packages-xml.sh 2>/dev/null || true
        chmod 0755 /data/adb/modules/$module_id/service.sh 2>/dev/null || true
        chmod 0755 /data/adb/modules/$module_id/*-service.sh 2>/dev/null || true
        for f in /data/adb/modules/$module_id/kanateed \
                 /data/adb/modules/$module_id/vendor.kanatee.hardware.keymaster@3.0-service; do
            [ -f \"\$f\" ] && chmod 0755 \"\$f\"
        done
        chmod 0644 /data/adb/modules/$module_id/*.so 2>/dev/null || true
        chmod 0644 /data/adb/modules/$module_id/AuthFramework.apk 2>/dev/null || true
        chmod 0644 /data/adb/modules/$module_id/authnr-proxy.dex 2>/dev/null || true
        chmod 0644 /data/adb/modules/$module_id/module.prop 2>/dev/null || true
        chmod 0644 /data/adb/modules/$module_id/sepolicy.rule 2>/dev/null || true
    '"
done

echo "=== Rebooting device ==="
adb reboot
echo "Done: modules installed and reboot requested."
