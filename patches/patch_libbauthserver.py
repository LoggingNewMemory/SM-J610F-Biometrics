#!/usr/bin/env python3
"""Patch stock /vendor/lib/libbauthserver.so (SM-J610F Android 10).

Replaces the conditional branch in send_hat_hmackey() with a NOP so the HAL
always calls BAuth_GetK_From_KM() to fetch and install the HAT HMAC key into
the fingerprint TA (dual fp). On this Knox-tripped device the fast path can
return success without actually refreshing the key.

Usage:
    ./patch_libbauthserver.py STOCK_FILE [OUTPUT_FILE]
"""

import hashlib
import sys
from pathlib import Path

STOCK_SHA256 = "38d19449ba4a5ca9cef5e7277c7e07aa590881d3506651c2badd2a93f2e30e62"
PATCH_OFFSET = 0x3833E
OLD_BYTES = bytes.fromhex("c0b1")  # Thumb: cbz r0, 0x38372
NEW_BYTES = bytes.fromhex("00bf")  # Thumb: nop


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(f"usage: {sys.argv[0]} STOCK_FILE [OUTPUT_FILE]", file=sys.stderr)
        return 2

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2]) if len(sys.argv) == 3 else Path("libbauthserver.so")

    data = bytearray(src.read_bytes())
    digest = hashlib.sha256(data).hexdigest()
    if digest != STOCK_SHA256:
        print(f"error: unexpected stock SHA-256: {digest}", file=sys.stderr)
        print(f"expected: {STOCK_SHA256}", file=sys.stderr)
        return 1

    if data[PATCH_OFFSET:PATCH_OFFSET + 2] != OLD_BYTES:
        print(f"error: unexpected bytes at offset 0x{PATCH_OFFSET:x}", file=sys.stderr)
        return 1

    data[PATCH_OFFSET:PATCH_OFFSET + 2] = NEW_BYTES
    dst.write_bytes(data)
    dst.chmod(0o644)
    print(f"wrote {dst} (sha256 {hashlib.sha256(data).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
