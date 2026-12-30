#!/system/bin/sh
MODDIR=${0%/*}

# 1) Lock-screen credential fix: bind-mount the patched Keymaster HAL so the
#    "default" instance uses Android's built-in pure-software Keymaster instead
#    of the broken Knox/MDFPP TEE path.
KM_SRC="$MODDIR/android.hardware.keymaster@3.0-impl.so"
KM_DST="/vendor/lib/hw/android.hardware.keymaster@3.0-impl.so"
chcon u:object_r:vendor_file:s0 "$KM_SRC" 2>/dev/null
chmod 0644 "$KM_SRC"
mount --bind "$KM_SRC" "$KM_DST"

# 2) Fingerprint fix: bind-mount patched libbauthserver/libbauthtzcommon so the
#    HAL refreshes the TEE HAT key and bypasses the Knox-tripped HAT check.
for name in libbauthserver.so libbauthtzcommon.so; do
    SRC="$MODDIR/$name"
    DST="/vendor/lib/$name"
    chcon u:object_r:vendor_file:s0 "$SRC" 2>/dev/null
    chmod 0644 "$SRC"
    mount --bind "$SRC" "$DST"
done

# Keymaster starts in early_hal before post-fs-data, and keystore connects at
# boot; restart both so they load the patched implementation.
setprop ctl.restart vendor.keymaster-3-0 2>/dev/null || true
sleep 1
setprop ctl.restart keystore 2>/dev/null || true

# vendor.fps_hal is class late_start and starts after post-fs-data; the
# fingerprint library bind mounts above are already in place before it loads.
# Keep the stock TEE Gatekeeper active: it provides the hardware auth token
# challenge used by the fingerprint flow.
