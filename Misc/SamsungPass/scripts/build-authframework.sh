#!/usr/bin/env bash
# Rebuild the patched Samsung AuthFramework APK and refresh embedded cert hex.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APKTOOL="${APKTOOL:-/home/yamada/CODE/ReverseEngineer/apktool_3.0.3.jar}"
KEYSTORE="${KEYSTORE:-$ROOT/keys/samsungpass-release.jks}"
KEYSTORE_PASS="${KEYSTORE_PASS:-samsungpass}"
KEY_ALIAS="${KEY_ALIAS:-samsungpass}"
STOCK_APK="${1:-}"

if [ -z "$STOCK_APK" ]; then
    STOCK_APK="$(mktemp -t AuthFramework-stock-XXXXXX.apk)"
    trap 'rm -f "$STOCK_APK"' EXIT
    adb pull /system/priv-app/AuthFramework/AuthFramework.apk "$STOCK_APK" >/dev/null
fi

WORK="$(mktemp -d -t authframework-build-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

java -jar "$APKTOOL" d -f "$STOCK_APK" -o "$WORK/decoded" >/dev/null
python3 "$ROOT/scripts/patch-authframework.py" "$WORK/decoded"
java -jar "$APKTOOL" b "$WORK/decoded" -o "$WORK/unsigned.apk" >/dev/null

zipalign -f -p 4 "$WORK/unsigned.apk" "$WORK/aligned.apk"
apksigner sign \
    --ks "$KEYSTORE" --ks-pass "pass:$KEYSTORE_PASS" \
    --key-pass "pass:$KEYSTORE_PASS" --ks-key-alias "$KEY_ALIAS" \
    --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled false \
    --out "$WORK/AuthFramework.apk" "$WORK/aligned.apk"
apksigner verify --verbose "$WORK/AuthFramework.apk" >/dev/null

cp "$WORK/AuthFramework.apk" "$ROOT/prebuilt/AuthFramework.apk"

# Refresh the embedded certificate hex in the module hooks.
CERT_HEX="$(keytool -exportcert -keystore "$KEYSTORE" -storepass "$KEYSTORE_PASS" -alias "$KEY_ALIAS" 2>/dev/null \
    | openssl x509 -inform DER -outform DER 2>/dev/null \
    | od -An -tx1 -v | tr -d ' \n')"
SIG2="$(printf %s "$CERT_HEX" | sha256sum | cut -d' ' -f1)"
PROJECT_ROOT="$(cd "$ROOT/../.." && pwd)"
TEMPLATE_SPASS="$PROJECT_ROOT/TemplateModule/biometrics_fix_sm_j610f/SamsungPass"
for script in "$TEMPLATE_SPASS/samsungpass-patch-packages-xml.sh" "$TEMPLATE_SPASS/post-fs-data.sh"; do
    python3 "$ROOT/scripts/sync-cert.py" "$script" "$CERT_HEX" "$SIG2"
done

echo "Built $ROOT/prebuilt/AuthFramework.apk"
