#!/usr/bin/env bash
# Apply the Secure Folder SDP/DLP kernel patch to VaniCho-Kernel-SM-J610F.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
KERNEL_DIR="${KERNEL_DIR:-$ROOT/../VaniCho-Kernel-SM-J610F}"
PATCH="$ROOT/Misc/SecureFolder/kernel/0001-restore-samsung-sdp-dlp.patch"

if [ ! -d "$KERNEL_DIR/.git" ]; then
    echo "error: kernel repo not found: $KERNEL_DIR" >&2
    exit 1
fi

if git -C "$KERNEL_DIR" apply --reverse --check "$PATCH" 2>/dev/null; then
    echo "SDP/DLP kernel patch is already applied."
    exit 0
fi

git -C "$KERNEL_DIR" apply --check "$PATCH"
git -C "$KERNEL_DIR" apply "$PATCH"
echo "Applied SDP/DLP kernel patch to $KERNEL_DIR"
