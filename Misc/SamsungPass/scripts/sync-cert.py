#!/usr/bin/env python3
"""Refresh embedded AuthFramework certificate hex and signature hash in hooks."""
import re
import sys
from pathlib import Path

if len(sys.argv) != 4:
    raise SystemExit(f"usage: {sys.argv[0]} <hook> <cert-hex> <sig2>")
path, cert, sig2 = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
text, n = re.subn(r'CERT_HEX="[0-9a-f]+"', f'CERT_HEX="{cert}"', text, count=1)
if not n:
    raise SystemExit(f"CERT_HEX not found in {path}")
if 'SPASS_SIG2="' in text:
    text, n = re.subn(r'SPASS_SIG2="[0-9a-f]+"', f'SPASS_SIG2="{sig2}"', text, count=1)
    if not n:
        raise SystemExit(f"SPASS_SIG2 not found in {path}")
path.write_text(text)
