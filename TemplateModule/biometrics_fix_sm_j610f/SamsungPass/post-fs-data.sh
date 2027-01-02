#!/system/bin/sh
# Samsung Pass root-detection bypass:
#  - map the patched AuthFramework certificate to seinfo=platform in SELinux MAC
#  - mount patched AuthFramework over the stock APK
#  - update its recorded signing certificate in packages.xml before PackageManager scans
MODDIR="${1:-$(cd "${0%/*}/.." && pwd)}"
LOG=/data/adb/samsungpass-error.log
AUTHFW_VERSION="2147483647"
SPASS_SIG2="af9d7836bcdc7837826000b30121f827290beaf37981bcd3dfd3210a9f3f4f12"
CERT_HEX="3082034030820228a003020102020900fec08aa1ba3d3fbe300d06092a864886f70d01010c0500304d310b30090603550406130249443110300e060355040a13074b616e615445453110300e060355040b13074f7072656b4a36311a30180603550403131153616d73756e67506173732050617463683020170d3237303130323033353235325a180f32303534303532303033353235325a304d310b30090603550406130249443110300e060355040a13074b616e615445453110300e060355040b13074f7072656b4a36311a30180603550403131153616d73756e675061737320506174636830820122300d06092a864886f70d01010105000382010f003082010a0282010100ca2b6fd14ab0a03fba63dead232e848f6760b2f0003bc68bc63e67d0b33b72d24b7e9bdd64426901512049f926cf2974fc7a0df805cfdb52dbba9c8002f84b4c9e9e9e2b5aef8d9898902fffe8bce454a91f88b39d6bb0b46d748d64722a2c952a6159f6b8662a054cee7aa2a80ae9494ac1f5d32b72c11410993b3506bb07219dc13a28199ae730140df09dd0e0a8f93d43ca7a0f43f7d8a84ddeceaa6c90a9e23b97f046ba2fff72dc757a612c11d85f196c05476a08d48091a825562ba394dfa5a84cd13eb8afb105d01766939541f723afd9650c958780a8e34042a30d8220d123a8d24965fa7722f61e53ca99b1dc8c8ca4ff2cf252b84183fff4564fdb0203010001a321301f301d0603551d0e041604140d1dceb8f9362c4eda766382ad58ed1481aa94aa300d06092a864886f70d01010c05000382010100a6b4c316c6662e236bfc67ab9bfe08b7686661e481a210786e9559eb6869e7a4a98d086553c00ebf19d3f46af75109e618cc3ea69fbaa3b8bbe5540997314cb45c68ad89424f4424473411be6b1c0f6d1498caecf45c31b9d6d89246d309d56ed37f8852cada9905228fa8d994120597f6af630d5307f51fa7bece159ceefe6e328539727759895244949484e1032750f4c4fc752818418e2414f1e26aa442d6f9187bab5ba722203b215cb255dd2661a37af1de7308a662ab95e2a8cb664e1de4e484194f2bb544582cde68438b9106d4aeb9e18f0fe63fd36f747ec9bdd1b423605912fca454424e6cafa9bace76869140936492a96b6f50601e6a999ec95c"

# The patched APK advertises AUTHFW_VERSION (very high) so update checks skip
# it. If a newer stock AuthFramework was installed anyway (e.g. updated system
# app under /data/app), continue and overlay our patched APK so the bypass
# keeps working. Log the override for diagnostics.
AUTHFW_VERSION_CODE=""
for xml in /data/system/packages.xml /data/system/packages.xml.mbak; do
    [ -f "$xml" ] || continue
    AUTHFW_VERSION_CODE="$(grep -m 1 '<package name="com.samsung.android.authfw"' "$xml" 2>/dev/null | sed -n 's/.* version="\([0-9]*\)".*/\1/p')"
    [ -n "$AUTHFW_VERSION_CODE" ] && break
done
if [ -n "$AUTHFW_VERSION_CODE" ] && [ "$AUTHFW_VERSION_CODE" != "$AUTHFW_VERSION" ]; then
    echo "samsungpass: overriding installed AuthFramework version $AUTHFW_VERSION_CODE with patched $AUTHFW_VERSION" >> "$LOG"
fi

# Give our re-signed AuthFramework the platform seinfo that the original
# Samsung-signed APK had. Without this zygote cannot set its SELinux context.
MAC_SRC="/system/etc/selinux/plat_mac_permissions.xml"
MAC_TMP="/data/adb/samsungpass-plat_mac_permissions.xml"
if [ -f "$MAC_SRC" ]; then
    if ! grep -q "$CERT_HEX" "$MAC_SRC" 2>/dev/null; then
        sed "s#</policy>#<signer signature=\"$CERT_HEX\"><seinfo value=\"platform\"/></signer></policy>#" "$MAC_SRC" > "$MAC_TMP"
        chown root:root "$MAC_TMP"
        chmod 0644 "$MAC_TMP"
        chcon u:object_r:mac_perms_file:s0 "$MAC_TMP" 2>/dev/null || true
        mount --bind "$MAC_TMP" "$MAC_SRC"
    fi
else
    echo "samsungpass: missing $MAC_SRC" >> "$LOG"
fi

SRC="$MODDIR/SamsungPass/AuthFramework.apk"
SYSTEM_DST="/system/priv-app/AuthFramework/AuthFramework.apk"

if [ -f "$SRC" ]; then
    chown root:root "$SRC"
    chmod 0644 "$SRC"
    chcon u:object_r:system_file:s0 "$SRC" 2>/dev/null || true
    mounted=0
    if [ -e "$SYSTEM_DST" ]; then
        mount --bind "$SRC" "$SYSTEM_DST"
        mounted=1
    fi
    # If the system app was updated, PackageManager loads the APK from
    # /data/app. Overlay the patched APK there too so the updated package keeps
    # the root-detection bypass automatically.
    for DST in \
        /data/app/com.samsung.android.authfw-*/base.apk \
        /data/app/~~*/com.samsung.android.authfw-*/base.apk; do
        [ -f "$DST" ] || continue
        mount --bind "$SRC" "$DST"
        mounted=1
    done
    [ "$mounted" -eq 1 ] || echo "samsungpass: missing AuthFramework APK destination" >> "$LOG"
else
    echo "samsungpass: missing $SRC" >> "$LOG"
fi

# Samsung Account validates caller APK signatures against a cached server list.
# Teach its local cache about our re-signed AuthFramework certificate and keep
# the server list from refreshing over it.
BB=""
for candidate in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /system/bin/busybox; do
    [ -x "$candidate" ] && BB="$candidate" && break
done
SACC_XML="/data/user/0/com.osp.app.signin/files/package_info.xml"
SACC_PREFS="/data/user/0/com.osp.app.signin/shared_prefs/com.osp.app.signin_preferences.xml"
if [ -n "$BB" ] && [ -f "$SACC_XML" ]; then
    if ! grep -q "$SPASS_SIG2" "$SACC_XML" 2>/dev/null; then
        TMP="/data/local/tmp/samsungpass-package_info.tmp"
        "$BB" awk -v sig="$SPASS_SIG2" '
            /<package><!\[CDATA\[com\.samsung\.android\.authfw\]\]<\/package>/ { in_pkg = 1 }
            in_pkg && /<signature2>/ {
                sub(/<signature2><!\[CDATA\[[0-9a-f]+\]\]><\/signature2>/, "<signature2><![CDATA[" sig "]]></signature2>")
                in_pkg = 0
            }
            { print }
        ' "$SACC_XML" > "$TMP" && cat "$TMP" > "$SACC_XML"
        rm -f "$TMP"
    fi
fi
if [ -f "$SACC_PREFS" ]; then
    TMP="/data/local/tmp/samsungpass-sacc-prefs.tmp"
    sed 's#\(name="key_last_server_app_list_request_time" value="\)[0-9]*\("\)#\19999999999999\2#' \
        "$SACC_PREFS" > "$TMP" && cat "$TMP" > "$SACC_PREFS"
    rm -f "$TMP"
fi

for xml in /data/system/packages.xml /data/system/packages.xml.mbak; do
    if [ -f "$xml" ]; then
        "$MODDIR/SamsungPass/samsungpass-patch-packages-xml.sh" "$xml" || \
            echo "samsungpass: failed to patch $xml" >> "$LOG"
    fi
done
