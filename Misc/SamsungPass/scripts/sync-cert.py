#!/usr/bin/env python3
"""Refresh embedded AuthFramework certificate/signature/version values in hooks."""
import re
import sys
from pathlib import Path

if len(sys.argv) not in (4, 5):
    raise SystemExit(f"usage: {sys.argv[0]} <hook> <cert-hex> <sig2> [version-code]")
path, cert, sig2 = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
version = sys.argv[4] if len(sys.argv) == 5 else None
text = path.read_text()
text, n = re.subn(r'CERT_HEX="[0-9a-f]+"', f'CERT_HEX="{cert}"', text, count=1)
if not n:
    raise SystemExit(f"CERT_HEX not found in {path}")
if 'SPASS_SIG2="' in text:
    text, n = re.subn(r'SPASS_SIG2="[0-9a-f]+"', f'SPASS_SIG2="{sig2}"', text, count=1)
    if not n:
        raise SystemExit(f"SPASS_SIG2 not found in {path}")
if version is not None and 'AUTHFW_VERSION="' in text:
    text, n = re.subn(r'AUTHFW_VERSION="[0-9]*"', f'AUTHFW_VERSION="{version}"', text, count=1)
    if not n:
        raise SystemExit(f"AUTHFW_VERSION not found in {path}")
path.write_text(text)
