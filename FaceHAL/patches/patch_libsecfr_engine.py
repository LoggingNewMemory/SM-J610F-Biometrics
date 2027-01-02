#!/usr/bin/env python3
"""Patch stock /system/lib/libsecfr_engine.so (SM-J610F Android 10).

The vendor sec_fr TA rejects KanaTEE-signed enrollment HAT tokens because its
TEE HAT key belongs to the broken Knox stack. Redirect
sec_fr_engine_init_enroll() to the vendor's interim-enroll command, which does
not require a framework HAT token, while FaceService still treats the session
as a normal enrollment and stores a regular template.

Entry trampoline replacing sec_fr_engine_init_enroll:
    ldr r1, [sp, #0]   ; store path
    ldr r2, [sp, #4]   ; path length
    mov r0, r3         ; gid
    b   sec_fr_engine_init_interim_enroll

Usage:
    ./patch_libsecfr_engine.py STOCK_FILE [OUTPUT_FILE]
"""

import hashlib
import sys
from pathlib import Path

STOCK_SHA256 = "734bcae2a866fac76c81b72e4cbcc9c6657fc922eb1d3c9b8ef907600158b8c4"
PATCH_OFFSET = 0x176C
OLD_BYTES = bytes.fromhex("2de9f04f87b00746")  # Thumb prologue of init_enroll
NEW_BYTES = bytes.fromhex("0099019a184635e1")  # trampoline to init_interim_enroll


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(f"usage: {sys.argv[0]} STOCK_FILE [OUTPUT_FILE]", file=sys.stderr)
        return 2

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2]) if len(sys.argv) == 3 else Path("libsecfr_engine.so")

    data = bytearray(src.read_bytes())
    digest = hashlib.sha256(data).hexdigest()
    if digest != STOCK_SHA256:
        print(f"error: unexpected stock SHA-256: {digest}", file=sys.stderr)
        print(f"expected: {STOCK_SHA256}", file=sys.stderr)
        return 1

    if data[PATCH_OFFSET:PATCH_OFFSET + 8] != OLD_BYTES:
        print(f"error: unexpected bytes at offset 0x{PATCH_OFFSET:x}", file=sys.stderr)
        return 1

    data[PATCH_OFFSET:PATCH_OFFSET + 8] = NEW_BYTES
    dst.write_bytes(data)
    dst.chmod(0o644)
    print(f"wrote {dst} (sha256 {hashlib.sha256(data).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
