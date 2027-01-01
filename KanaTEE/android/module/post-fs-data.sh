#!/system/bin/sh
# Run component post-fs-data hooks shipped alongside the KanaTEE module
# (for example PIN and FingerprintHAL bind mounts).
MODDIR=${0%/*}

for hook in "$MODDIR"/*-post-fs-data.sh; do
    [ -x "$hook" ] && "$hook"
done
