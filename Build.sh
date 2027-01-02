#!/usr/bin/env bash
# Build the SM-J610F-Biometrics modules and optionally install them to the device.
#
# Static module files (module.prop, install hooks, sepolicy rules) live in
# TemplateModule/. Compiled artifacts are added to modules/<module-id>/ under
# component directories, with all shared libraries grouped in libs/.
#
# FLASH_TO_DEVICE=1 installs every compiled module under modules/ into
# /data/adb/modules and reboots the device.
# FLASH_TO_DEVICE=0 only builds the modules (also usable via BUILD_ONLY=1).
FLASH_TO_DEVICE=1
if [ "${BUILD_ONLY:-0}" = "1" ]; then
    FLASH_TO_DEVICE=0
fi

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
TIMAPATCH_DIR="$ROOT/Misc/TIMAPatch"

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

# Start from the static template (module.prop, root hooks, component hooks,
# sepolicy.rule).
for template_dir in "$TEMPLATE_DIR"/*; do
    [ -d "$template_dir" ] || continue
    [ -f "$template_dir/module.prop" ] || continue
    cp -a "$template_dir" "$MODULES_DIR/$(basename "$template_dir")"
done

mkdir -p \
    "$KANA_MODULE_DST/KanaTEE" \
    "$KANA_MODULE_DST/libs" \
    "$KANA_MODULE_DST/SamsungPass" \
    "$KANA_MODULE_DST/TIMAPatch"

# KanaTEE executables and service files.
cp "$KANA_MODULE_SRC/kanateed" "$KANA_MODULE_DST/KanaTEE/kanateed"
cp "$KANA_MODULE_SRC/vendor.kanatee.hardware.keymaster@3.0-service" \
   "$KANA_MODULE_DST/KanaTEE/vendor.kanatee.hardware.keymaster@3.0-service"
cp "$KANA_MODULE_SRC/libkeymaster_kana.so" "$KANA_MODULE_DST/libs/libkeymaster_kana.so"

# Component libraries (all .so files grouped under libs/).
cp "$PIN_DIR/dist/libgatekeeper_kana.so" "$KANA_MODULE_DST/libs/libgatekeeper_kana.so"

cp "$FINGERPRINT_DIR/dist/fingerprint.default.so" \
   "$KANA_MODULE_DST/libs/fingerprint.default.so"
cp "$FINGERPRINT_DIR/android/prebuilt/libbauthserver.so" \
   "$KANA_MODULE_DST/libs/libbauthserver.so"
cp "$FINGERPRINT_DIR/android/prebuilt/libbauthtzcommon.so" \
   "$KANA_MODULE_DST/libs/libbauthtzcommon.so"

cp "$FACE_DIR/dist/face.default.so" "$KANA_MODULE_DST/libs/face.default.so"
cp "$FACE_DIR/android/prebuilt/libsecfr_engine.so" \
   "$KANA_MODULE_DST/libs/libsecfr_engine.so"
cp "$FACE_DIR/android/prebuilt/libFaceService.so" \
   "$KANA_MODULE_DST/libs/libFaceService.so"

# Samsung Pass payload.
cp "$SAMSUNG_PASS_DIR/prebuilt/AuthFramework.apk" \
   "$KANA_MODULE_DST/SamsungPass/AuthFramework.apk"
cp "$SAMSUNG_PASS_DIR/prebuilt/authnr-proxy.dex" \
   "$KANA_MODULE_DST/SamsungPass/authnr-proxy.dex"

# TIMA PKM client patch.
cp "$TIMAPATCH_DIR/prebuilt/libtlc_tima_pkm.so" \
   "$KANA_MODULE_DST/TIMAPatch/libtlc_tima_pkm.so"

# Normalize permissions for every assembled module.
for module_dir in "$MODULES_DIR"/*; do
    [ -d "$module_dir" ] || continue
    [ -f "$module_dir/module.prop" ] || continue

    chmod 0755 "$module_dir/post-fs-data.sh" "$module_dir/service.sh" 2>/dev/null || true
    for hook in "$module_dir"/*/*.sh; do
        [ -f "$hook" ] && chmod 0755 "$hook"
    done
    chmod 0755 "$module_dir/KanaTEE/kanateed" \
                "$module_dir/KanaTEE/vendor.kanatee.hardware.keymaster@3.0-service" \
                2>/dev/null || true
    chmod 0644 "$module_dir"/libs/*.so 2>/dev/null || true
    chmod 0644 "$module_dir"/SamsungPass/*.apk \
               "$module_dir"/SamsungPass/*.dex \
               "$module_dir"/TIMAPatch/*.so 2>/dev/null || true
    chmod 0644 "$module_dir/module.prop" "$module_dir/sepolicy.rule" 2>/dev/null || true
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
        set -e
        mkdir -p /data/adb/modules
        rm -rf /data/adb/modules/$module_id /data/adb/modules_update/$module_id
        cp -a /data/local/tmp/$module_id /data/adb/modules/$module_id
        rm -rf /data/local/tmp/$module_id
        chown -R root:root /data/adb/modules/$module_id
        chmod 0755 /data/adb/modules/$module_id/post-fs-data.sh \
                   /data/adb/modules/$module_id/service.sh 2>/dev/null || true
        for hook in /data/adb/modules/$module_id/*/*.sh; do
            [ -f \"\$hook\" ] && chmod 0755 \"\$hook\"
        done
        chmod 0755 /data/adb/modules/$module_id/KanaTEE/kanateed \
                   /data/adb/modules/$module_id/KanaTEE/vendor.kanatee.hardware.keymaster@3.0-service \
                   2>/dev/null || true
        chmod 0644 /data/adb/modules/$module_id/libs/*.so 2>/dev/null || true
        chmod 0644 /data/adb/modules/$module_id/SamsungPass/*.apk \
                   /data/adb/modules/$module_id/SamsungPass/*.dex \
                   /data/adb/modules/$module_id/TIMAPatch/*.so 2>/dev/null || true
        chmod 0644 /data/adb/modules/$module_id/module.prop \
                   /data/adb/modules/$module_id/sepolicy.rule 2>/dev/null || true
    '"
done

echo "=== Rebooting device ==="
adb reboot
echo "Done: modules installed and reboot requested."
