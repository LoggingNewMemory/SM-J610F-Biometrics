#!/usr/bin/env bash
# Build the patched TIMA PKM client from the stock library.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STOCK="$ROOT/stock/libtlc_tima_pkm.so"
OUT="$ROOT/prebuilt/libtlc_tima_pkm.so"

python3 "$ROOT/scripts/patch-libtlc-tima-pkm.py" "$STOCK" "$OUT"
