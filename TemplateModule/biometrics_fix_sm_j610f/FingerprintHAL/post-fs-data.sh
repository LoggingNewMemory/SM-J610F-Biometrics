#!/system/bin/sh
# Mount the Rust fingerprint HAL and the legacy vendor-HAT-compatible libraries.
MODDIR="${1:-$(cd "${0%/*}/.." && pwd)}"
LOG=/data/adb/fingerprint-error.log

mount_one() {
    src="$1"
    dst="$2"
    if [ -f "$src" ] && [ -e "$dst" ]; then
        chown root:root "$src"
        chmod 0644 "$src"
        chcon u:object_r:vendor_file:s0 "$src" 2>/dev/null || true
        mount --bind "$src" "$dst"
    else
        echo "fingerprint: missing $src or $dst" >> "$LOG"
    fi
}

# Rust legacy HAL replacement over the stock fingerprint.default.so shim.
mount_one "$MODDIR/libs/fingerprint.default.so" "/vendor/lib/hw/fingerprint.default.so"

# Vendor sensor/TEE backend libraries patched for the Knox-tripped device.
mount_one "$MODDIR/libs/libbauthserver.so" "/vendor/lib/libbauthserver.so"
mount_one "$MODDIR/libs/libbauthtzcommon.so" "/vendor/lib/libbauthtzcommon.so"
