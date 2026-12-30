#!/system/bin/sh
MODDIR=${0%/*}

# Bind-mount patched gatekeeperd (4-byte patch: skip IGatekeeper::getService()
# so gatekeeperd immediately falls back to built-in AOSP SoftGateKeeper).
chcon u:object_r:gatekeeperd_exec:s0 "$MODDIR/gatekeeperd" 2>/dev/null
chmod 0755 "$MODDIR/gatekeeperd"
mount --bind "$MODDIR/gatekeeperd" /system/bin/gatekeeperd
# /data is mounted nosuid; clear nosuid on the bind mount so init can perform
# the SELinux domain transition to gatekeeperd.
mount -o remount,bind,suid /system/bin/gatekeeperd

# Keep broken MDFPP gatekeeper HAL stopped
stop vendor.gatekeeper-1-0 2>/dev/null || true
setprop ctl.restart gatekeeperd 2>/dev/null || true
