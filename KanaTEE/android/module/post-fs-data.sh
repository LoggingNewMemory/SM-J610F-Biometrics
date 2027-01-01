#!/system/bin/sh
# Bind-mount the KanaTEE Gatekeeper HAL over the broken MDFPP module.
MODDIR=${0%/*}

SRC="$MODDIR/libgatekeeper_kana.so"
DST="/vendor/lib/hw/gatekeeper.mdfpp.so"

if [ -f "$SRC" ] && [ -e "$DST" ]; then
    chown root:root "$SRC"
    chmod 0644 "$SRC"
    chcon u:object_r:vendor_file:s0 "$SRC" 2>/dev/null || true
    mount --bind "$SRC" "$DST"
else
    echo "kanatee: missing $SRC or $DST" > /data/adb/kanatee-error.log
fi
