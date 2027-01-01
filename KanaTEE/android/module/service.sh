#!/system/bin/sh
# Start kanateed late (after /data is ready) and repoint Android at it.
MODDIR=${0%/*}
STATE_DIR=/data/vendor/kana-tee
SOCKET="$STATE_DIR/control.sock"
LOG=/data/local/tmp/kanateed.log

mkdir -p "$STATE_DIR"
chown root:system "$STATE_DIR"
chmod 0750 "$STATE_DIR"

chown root:root "$MODDIR/kanateed"
chmod 0755 "$MODDIR/kanateed"
chcon u:object_r:vendor_file:s0 "$MODDIR/kanateed" 2>/dev/null || true

pkill -f "kanateed --state-dir $STATE_DIR" 2>/dev/null || true
rm -f "$SOCKET"

nohup "$MODDIR/kanateed" --state-dir "$STATE_DIR" --socket "$SOCKET" \
    >>"$LOG" 2>&1 &

i=0
while [ ! -S "$SOCKET" ] && [ "$i" -lt 50 ]; do
    sleep 0.1
    i=$((i + 1))
done

if [ -S "$SOCKET" ]; then
    # Reload the HIDL Gatekeeper service so it dlopens our HAL, then let
    # gatekeeperd reconnect to the new IGatekeeper instance.
    setprop ctl.restart vendor.gatekeeper-1-0 2>/dev/null || true
    sleep 1
    setprop ctl.restart gatekeeperd 2>/dev/null || true
    echo "kanateed: service ready on $SOCKET"
else
    echo "kanateed: failed to create $SOCKET"
fi
