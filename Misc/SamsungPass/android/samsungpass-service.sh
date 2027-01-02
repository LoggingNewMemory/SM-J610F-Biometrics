#!/system/bin/sh
# Start the root SemAuthnrService proxy used by patched AuthFramework.
MODDIR=${0%/*}
LOG=/data/local/tmp/authnr-proxy.log
PIDFILE=/data/adb/authnr-proxy.pid

if [ -f "$PIDFILE" ]; then
    OLD_PID="$(cat "$PIDFILE" 2>/dev/null)"
    [ -n "$OLD_PID" ] && kill "$OLD_PID" 2>/dev/null || true
    rm -f "$PIDFILE"
fi

if [ -f "$MODDIR/authnr-proxy.dex" ]; then
    nohup app_process -Djava.class.path="$MODDIR/authnr-proxy.dex" /system/bin AuthnrProxy \
        >>"$LOG" 2>&1 &
    echo $! > "$PIDFILE"
fi
