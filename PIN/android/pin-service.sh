#!/system/bin/sh
# Called by the KanaTEE module service script after kanateed is ready.
# Reload the Gatekeeper HIDL service so it dlopens the PIN HAL, then let
# gatekeeperd reconnect to the new IGatekeeper instance.

setprop ctl.restart vendor.gatekeeper-1-0 2>/dev/null || true
sleep 1
setprop ctl.restart gatekeeperd 2>/dev/null || true
