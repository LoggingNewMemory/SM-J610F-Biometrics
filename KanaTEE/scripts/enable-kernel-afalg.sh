#!/usr/bin/env bash
# Enable the Linux kernel user-space crypto API (AF_ALG) in VaniCho kernel.
# Run from anywhere; edits both the persistent defconfig and the active .config.
set -euo pipefail

KERNEL_DIR="${1:-/home/yamada/CODE/OprekJ6/VaniCho-Kernel-SM-J610F}"
DEFCONFIG="$KERNEL_DIR/arch/arm/configs/j6primelte_defconfig"
DOTCONFIG="$KERNEL_DIR/.config"

enable_option() {
  local file="$1" symbol="$2"
  if grep -q "^${symbol}=" "$file"; then
    sed -i "s|^${symbol}=.*|${symbol}=y|" "$file"
  elif grep -q "^# ${symbol} is not set" "$file"; then
    sed -i "s|^# ${symbol} is not set|${symbol}=y|" "$file"
  else
    echo "${symbol}=y" >> "$file"
  fi
}

for symbol in \
  CONFIG_CRYPTO_USER \
  CONFIG_CRYPTO_USER_API \
  CONFIG_CRYPTO_USER_API_HASH \
  CONFIG_CRYPTO_USER_API_SKCIPHER; do
  enable_option "$DEFCONFIG" "$symbol"
  [ -f "$DOTCONFIG" ] && enable_option "$DOTCONFIG" "$symbol"
done

echo "AF_ALG options enabled in:"
echo "  $DEFCONFIG"
[ -f "$DOTCONFIG" ] && echo "  $DOTCONFIG"
