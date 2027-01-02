#!/system/bin/sh
# Mount the Rust face HAL over the stock /system face HAL shim.
MODDIR="${1:-$(cd "${0%/*}/.." && pwd)}"
LOG=/data/adb/face-error.log

mount_system() {
    src="$1"
    dst="$2"
    if [ -f "$src" ] && [ -e "$dst" ]; then
        chown root:root "$src"
        chmod 0644 "$src"
        chcon u:object_r:system_lib_file:s0 "$src" 2>/dev/null || true
        mount --bind "$src" "$dst"
    else
        echo "face: missing $src or $dst" >> "$LOG"
    fi
}

mount_system "$MODDIR/libs/face.default.so" "/system/lib/hw/face.default.so"
mount_system "$MODDIR/libs/libsecfr_engine.so" "/system/lib/libsecfr_engine.so"
mount_system "$MODDIR/libs/libFaceService.so" "/system/lib/libFaceService.so"
