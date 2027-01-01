#!/system/bin/sh
# Called by the KanaTEE module service script after kanateed is ready.
# Restart the fingerprint HIDL service so it loads the Rust HAL and connects to
# KanaTEE's HAT authority on first use.

setprop ctl.restart vendor.fps_hal 2>/dev/null || true
