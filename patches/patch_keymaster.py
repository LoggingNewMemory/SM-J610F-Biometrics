#!/usr/bin/env python3
"""Patch stock android.hardware.keymaster@3.0-impl.so (SM-J610F Android 10).

Changes the first HIDL device-name comparison literal from "softwareonly"
(0xfffff77f) to "default" (0xfffff7d3), making the default Keymaster service
take the built-in pure-software keymaster path instead of Samsung MDFPP.

Usage:
    ./patch_keymaster.py STOCK_FILE [OUTPUT_FILE]
"""

import hashlib
import sys
from pathlib import Path

STOCK_SHA256 = "3d29be930577f83b4c203a110d8ffc3c4a5b3ef2d0bd836e1bf8f877f1a88473"
PATCH_OFFSET = 0x115C
OLD_BYTES = bytes.fromhex("7ff7ffff")
NEW_BYTES = bytes.fromhex("d3f7ffff")


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(f"usage: {sys.argv[0]} STOCK_FILE [OUTPUT_FILE]", file=sys.stderr)
        return 2

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2]) if len(sys.argv) == 3 else Path("android.hardware.keymaster@3.0-impl.so")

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
