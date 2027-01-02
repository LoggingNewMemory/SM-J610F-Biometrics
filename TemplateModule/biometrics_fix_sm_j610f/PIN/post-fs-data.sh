#!/system/bin/sh
# Bind-mount the PIN Gatekeeper HAL over the broken MDFPP module.
MODDIR="${1:-$(cd "${0%/*}/.." && pwd)}"

SRC="$MODDIR/libs/libgatekeeper_kana.so"
DST="/vendor/lib/hw/gatekeeper.mdfpp.so"

if [ -f "$SRC" ] && [ -e "$DST" ]; then
    chown root:root "$SRC"
    chmod 0644 "$SRC"
    chcon u:object_r:vendor_file:s0 "$SRC" 2>/dev/null || true
    mount --bind "$SRC" "$DST"
else
    echo "pin: missing $SRC or $DST" > /data/adb/pin-error.log
fi
