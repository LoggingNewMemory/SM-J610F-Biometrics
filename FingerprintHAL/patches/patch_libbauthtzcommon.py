#!/usr/bin/env python3
"""Patch stock /vendor/lib/libbauthtzcommon.so (SM-J610F Android 10).

Makes BAuth_Hat_OP() return success immediately, bypassing the fingerprint
TA's IntegrityCheckAuthToken failure (error 28) caused by the Knox-tripped
Keymaster/Gatekeeper HAT key mismatch.

Usage:
    ./patch_libbauthtzcommon.py STOCK_FILE [OUTPUT_FILE]
"""

import hashlib
import sys
from pathlib import Path

STOCK_SHA256 = "eb8f98db50445e631f0ad98e31bf27453e0867af7e2eee409ff55699b63b3252"
PATCH_OFFSET = 0x4188
OLD_BYTES = bytes.fromhex("2de9f04f")  # Thumb: push.w {r4-r11, lr}
NEW_BYTES = bytes.fromhex("00207047")  # Thumb: movs r0, #0 ; bx lr


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(f"usage: {sys.argv[0]} STOCK_FILE [OUTPUT_FILE]", file=sys.stderr)
        return 2

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2]) if len(sys.argv) == 3 else Path("libbauthtzcommon.so")

    data = bytearray(src.read_bytes())
    digest = hashlib.sha256(data).hexdigest()
    if digest != STOCK_SHA256:
        print(f"error: unexpected stock SHA-256: {digest}", file=sys.stderr)
        print(f"expected: {STOCK_SHA256}", file=sys.stderr)
        return 1

    if data[PATCH_OFFSET:PATCH_OFFSET + 4] != OLD_BYTES:
        print(f"error: unexpected bytes at offset 0x{PATCH_OFFSET:x}", file=sys.stderr)
        return 1

    data[PATCH_OFFSET:PATCH_OFFSET + 4] = NEW_BYTES
    dst.write_bytes(data)
    dst.chmod(0o644)
    print(f"wrote {dst} (sha256 {hashlib.sha256(data).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
