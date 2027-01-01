#!/usr/bin/env bash
# Cross-compile the legacy face HAL for SM-J610F (armeabi-v7a, API 29).
#
# Usage:
#   scripts/build-android.sh            # vendor backend (libFaceService.so)
#   scripts/build-android.sh --mock     # in-memory backend for ABI probes
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API="${ANDROID_API:-29}"
MOCK=0
if [ "${1:-}" = "--mock" ]; then
  MOCK=1
fi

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
  echo "Android NDK with armv7a-linux-androideabi${API}-clang not found." >&2
  echo "Set ANDROID_NDK_HOME to an NDK install." >&2
  exit 1
fi

TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
CLANG="$TOOLCHAIN/armv7a-linux-androideabi${API}-clang"

export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$CLANG"
export CC_armv7_linux_androideabi="$CLANG"
export AR_armv7_linux_androideabi="$TOOLCHAIN/llvm-ar"

cd "$ROOT"
if [ "$MOCK" -eq 1 ]; then
  cargo build --release --target armv7-linux-androideabi -p face-hal-abi --features mock-backend
  OUT="dist/face-mock.so"
else
  cargo build --release --target armv7-linux-androideabi -p face-hal-abi
  OUT="dist/face.default.so"
fi

mkdir -p dist
cp target/armv7-linux-androideabi/release/libface_hal_abi.so "$OUT"
echo "built $ROOT/$OUT"
