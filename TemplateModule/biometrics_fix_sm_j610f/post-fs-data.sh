#!/system/bin/sh
# Run component post-fs-data hooks shipped in their subdirectories.
MODDIR=${0%/*}

for hook in "$MODDIR"/*/*-post-fs-data.sh; do
    [ -x "$hook" ] && "$hook" "$MODDIR"
done
