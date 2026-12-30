#!/system/bin/sh
MODDIR=${0%/*}

# Bind-mount patched android.hardware.keymaster@3.0-impl.so so the "default"
# instance uses the built-in pure-software keymaster instead of the broken
# Knox/MDFPP TEE keymaster.
SRC="$MODDIR/android.hardware.keymaster@3.0-impl.so"
DST="/vendor/lib/hw/android.hardware.keymaster@3.0-impl.so"
chcon u:object_r:vendor_file:s0 "$SRC" 2>/dev/null
chmod 0644 "$SRC"
mount --bind "$SRC" "$DST"

# keymaster starts in early_hal before post-fs-data, and keystore connects at
# boot; restart both so they load the patched implementation.
setprop ctl.restart vendor.keymaster-3-0 2>/dev/null || true
sleep 1
setprop ctl.restart keystore 2>/dev/null || true
