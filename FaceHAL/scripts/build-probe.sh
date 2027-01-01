#!/usr/bin/env bash
# Build the on-device ABI probe (32-bit ARM, API 29).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API="${ANDROID_API:-29}"

find_ndk() {
  local candidate
  for candidate in \
    "${ANDROID_NDK_HOME:-}" \
    "${ANDROID_NDK_ROOT:-}" \
    "$HOME/Android/Sdk/ndk/27.1.12297006" \
    "$HOME/Android/Sdk/ndk/28.2.13676358" \
    "$HOME/Android/Sdk/ndk/30.0.15729638" \
    /opt/android-ndk; do
    [ -n "$candidate" ] || continue
    if [ -x "$candidate/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi${API}-clang" ]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

NDK="$(find_ndk || true)"
if [ -z "$NDK" ]; then
  echo "Android NDK not found." >&2
  exit 1
fi

CLANG="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi${API}-clang"
mkdir -p "$ROOT/dist"
"$CLANG" -O2 -Wall -Wextra -o "$ROOT/dist/face_probe" "$ROOT/tools/face_probe.c" -ldl
echo "built $ROOT/dist/face_probe"
