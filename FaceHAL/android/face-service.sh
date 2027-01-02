#!/system/bin/sh
# Called by the KanaTEE module service script after kanateed is ready.
# Restart faced so it loads the Rust face HAL and can use KanaTEE HAT.

setprop ctl.restart faced 2>/dev/null || true
