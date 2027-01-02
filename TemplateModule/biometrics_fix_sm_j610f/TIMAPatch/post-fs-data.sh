#!/system/bin/sh
# TIMA PKM bypass:
# Replace /system/lib/libtlc_tima_pkm.so with a patched copy whose
# TIMA_PKM_measure_kernel result reports success instead of MSG=kern_modified.
# This prevents PKMService from broadcasting TIMA_STATUS=3, which triggers the
# Security Notice "Unauthorized actions have been detected".
MODDIR="${1:-$(cd "${0%/*}/.." && pwd)}"
LOG=/data/adb/tima-patch-error.log
SRC="$MODDIR/TIMAPatch/libtlc_tima_pkm.so"

if [ ! -f "$SRC" ]; then
    echo "timapatch: missing $SRC" >> "$LOG"
    exit 0
fi

chown root:root "$SRC"
chmod 0644 "$SRC"
chcon u:object_r:system_file:s0 "$SRC" 2>/dev/null || true

mounted=0
for DST in /system/lib/libtlc_tima_pkm.so /system/lib64/libtlc_tima_pkm.so; do
    [ -e "$DST" ] || continue
    mount --bind "$SRC" "$DST"
    mounted=1
done

if [ "$mounted" -eq 0 ]; then
    echo "timapatch: libtlc_tima_pkm.so destination not found" >> "$LOG"
    exit 0
fi

# On this ROM persist.sys.zygote.early=true starts zygote early enough that
# system_server may map the stock libtlc_tima_pkm.so just before this
# post-fs-data hook runs. Restart zygote once now so system_server re-opens the
# patched library before boot completes.
if [ "$(getprop init.svc.zygote)" = "running" ]; then
    setprop ctl.restart zygote
fi
