#!/usr/bin/env bash
# Cross-compile kanateed for SM-J610F (armeabi-v7a, Android API 29).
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
  echo "Android NDK with armv7a-linux-androideabi${API}-clang not found." >&2
  echo "Set ANDROID_NDK_HOME to an NDK install." >&2
  exit 1
fi

TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
CLANG="$TOOLCHAIN/armv7a-linux-androideabi${API}-clang"
AR="$TOOLCHAIN/llvm-ar"

if [ ! -x "$CLANG" ]; then
  echo "NDK clang not found: $CLANG" >&2
  exit 1
fi

export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$CLANG"
export CC_armv7_linux_androideabi="$CLANG"
export AR_armv7_linux_androideabi="$AR"

cd "$ROOT"
cargo build --release --target armv7-linux-androideabi -p kanateed -p kana-gatekeeper-hal -p kana-keymaster-hal -p kana-keymaster-service

echo "Built: $ROOT/target/armv7-linux-androideabi/release/kanateed"
echo "Built: $ROOT/target/armv7-linux-androideabi/release/libgatekeeper_kana.so"
echo "Built: $ROOT/target/armv7-linux-androideabi/release/libkeymaster_kana.so"
echo "Built: $ROOT/target/armv7-linux-androideabi/release/kanatee-keymaster-service"
