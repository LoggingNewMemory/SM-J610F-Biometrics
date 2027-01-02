#!/usr/bin/env python3
"""Patch Samsung's TIMA PKM client so kernel measurement reports success.

On this device `PKMService` (in system_server) loads
`/system/lib/libtlc_tima_pkm.so` through `libandroid_servers.so` and calls
`TIMA_PKM_measure_kernel()`.  On a modified/custom kernel the TIMA PKM trustlet
returns `MSG=kern_modified;`, which `PKMService` turns into a
`samsung.intent.action.knox.TIMA_NOTIFICATION` broadcast (`TIMA_STATUS=3`) and
SecurityLogAgent shows the "Unauthorized actions have been detected" notice.

Disabling CONFIG_TIMA in the kernel does not stop the trustlet measurement, so
patch the client result instead: in `TIMA_PKM_measure_kernel_TLC()` force the
response status to 0 and clear the result string before returning.

The patch replaces the 12-byte response-handling block at file offset 0x15f4.
"""
import hashlib
import sys
from pathlib import Path

PATCH_OFFSET = 0x15F4
PATCH_LENGTH = 12
ORIGINAL = bytes.fromhex("e868b0f5007f19d10026d5e7")
PATCHED = bytes.fromhex("00262e61ee6000bf00bfd5e7")
EXPECTED_STOCK_SHA256 = (
    "d4ce49ae6327822038951b2a9f5ff01baaa720659ac2c380d55cd135857edd05"
)


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} <stock-libtlc_tima_pkm.so> <output.so>")

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])
    data = bytearray(src.read_bytes())

    stock_sha = hashlib.sha256(data).hexdigest()
    if stock_sha != EXPECTED_STOCK_SHA256:
        print(f"warning: unexpected stock library sha256 {stock_sha}", file=sys.stderr)

    current = bytes(data[PATCH_OFFSET:PATCH_OFFSET + PATCH_LENGTH])
    if current == ORIGINAL:
        data[PATCH_OFFSET:PATCH_OFFSET + PATCH_LENGTH] = PATCHED
    elif current == PATCHED:
        print("library already patched")
    else:
        raise SystemExit(
            "unexpected bytes at 0x15f4: "
            f"{current.hex()} (expected {ORIGINAL.hex()})"
        )

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    print(f"patched {src} -> {dst}")
    print(f"sha256: {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
