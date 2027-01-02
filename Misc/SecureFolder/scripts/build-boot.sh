#!/usr/bin/env bash
# Build the VaniCho kernel and repack Tools/boot-custom.img with stock DTBs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
KERNEL_DIR="${KERNEL_DIR:-$ROOT/../VaniCho-Kernel-SM-J610F}"

if [ ! -d "$KERNEL_DIR/.git" ]; then
    echo "error: kernel repo not found: $KERNEL_DIR" >&2
    exit 1
fi

"$ROOT/../Tools/Build.sh"
USE_STOCK_DTB=1 "$ROOT/../Tools/Prep.sh"
echo "Built boot image: $ROOT/../Tools/boot-custom.img"
