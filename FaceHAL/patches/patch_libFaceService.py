#!/usr/bin/env python3
"""Patch stock /system/lib/libFaceService.so (SM-J610F Android 10).

Face TA authentication normally expects the template's embedded user id to be
"user_<gid>". Interim-enrollment templates are created with an extra suffix
("user_<gid>_bIxB") so the TA can tell them apart; the stock authenticate path
therefore rejects the template on load.

Redirect FaceService::authenticate()'s call from
sec_fr_engine_init_authenticate() to sec_fr_engine_init_interim_enroll(). That
sets the TA's expected user id to the interim form, allowing the interim
template to load and match. Lock-screen face auth uses secure level 4, whose
TA parameters are all zero and match the init defaults.

Usage:
    ./patch_libFaceService.py STOCK_FILE [OUTPUT_FILE]
"""

import hashlib
import sys
from pathlib import Path

STOCK_SHA256 = "b9410d88184c681d15d0d24941bca13ba33634ceff85eacda93e910183f4cdc1"
PATCH_OFFSET = 0x3BD0
# blx sec_fr_engine_init_authenticate@plt
OLD_BYTES = bytes.fromhex("fef752ef")
# blx sec_fr_engine_init_interim_enroll@plt
NEW_BYTES = bytes.fromhex("fef7feee")


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(f"usage: {sys.argv[0]} STOCK_FILE [OUTPUT_FILE]", file=sys.stderr)
        return 2

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2]) if len(sys.argv) == 3 else Path("libFaceService.so")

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
