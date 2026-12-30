#!/usr/bin/env python3
"""Patch stock /system/bin/gatekeeperd (SM-J610F Android 10).

4-byte ARM/Thumb patch at file offset 26908 that skips
IGatekeeper::getService() so gatekeeperd falls back to AOSP SoftGateKeeper.

Usage:
    ./patch_gatekeeperd.py STOCK_FILE [OUTPUT_FILE]
"""

import hashlib
import sys
from pathlib import Path

STOCK_SHA256 = "0571dbfa7e7b6c5e9d2eb88663b921c05195e9eff0e08b80f12e7602a23a117e"
PATCH_OFFSET = 26908
OLD_BYTES = bytes.fromhex("07f028e8")
NEW_BYTES = bytes.fromhex("00210160")


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(f"usage: {sys.argv[0]} STOCK_FILE [OUTPUT_FILE]", file=sys.stderr)
        return 2

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2]) if len(sys.argv) == 3 else Path("gatekeeperd")

    data = bytearray(src.read_bytes())
    digest = hashlib.sha256(data).hexdigest()
    if digest != STOCK_SHA256:
        print(f"error: unexpected stock SHA-256: {digest}", file=sys.stderr)
        print(f"expected: {STOCK_SHA256}", file=sys.stderr)
        return 1

    if data[PATCH_OFFSET:PATCH_OFFSET + 4] != OLD_BYTES:
        print(f"error: unexpected bytes at offset {PATCH_OFFSET}", file=sys.stderr)
        return 1

    data[PATCH_OFFSET:PATCH_OFFSET + 4] = NEW_BYTES
    dst.write_bytes(data)
    dst.chmod(0o755)
    print(f"wrote {dst} (sha256 {hashlib.sha256(data).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
