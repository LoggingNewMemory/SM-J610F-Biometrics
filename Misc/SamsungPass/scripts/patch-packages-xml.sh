#!/system/bin/sh
# Update PackageManager's recorded signature for com.samsung.android.authfw
# before system_server scans packages. The re-signed AuthFramework APK uses
# our certificate; this keeps uid 1201, shared-user permissions and app data.
XML="$1"
CERT_HEX="3082034030820228a003020102020900fec08aa1ba3d3fbe300d06092a864886f70d01010c0500304d310b30090603550406130249443110300e060355040a13074b616e615445453110300e060355040b13074f7072656b4a36311a30180603550403131153616d73756e67506173732050617463683020170d3237303130323033353235325a180f32303534303532303033353235325a304d310b30090603550406130249443110300e060355040a13074b616e615445453110300e060355040b13074f7072656b4a36311a30180603550403131153616d73756e675061737320506174636830820122300d06092a864886f70d01010105000382010f003082010a0282010100ca2b6fd14ab0a03fba63dead232e848f6760b2f0003bc68bc63e67d0b33b72d24b7e9bdd64426901512049f926cf2974fc7a0df805cfdb52dbba9c8002f84b4c9e9e9e2b5aef8d9898902fffe8bce454a91f88b39d6bb0b46d748d64722a2c952a6159f6b8662a054cee7aa2a80ae9494ac1f5d32b72c11410993b3506bb07219dc13a28199ae730140df09dd0e0a8f93d43ca7a0f43f7d8a84ddeceaa6c90a9e23b97f046ba2fff72dc757a612c11d85f196c05476a08d48091a825562ba394dfa5a84cd13eb8afb105d01766939541f723afd9650c958780a8e34042a30d8220d123a8d24965fa7722f61e53ca99b1dc8c8ca4ff2cf252b84183fff4564fdb0203010001a321301f301d0603551d0e041604140d1dceb8f9362c4eda766382ad58ed1481aa94aa300d06092a864886f70d01010c05000382010100a6b4c316c6662e236bfc67ab9bfe08b7686661e481a210786e9559eb6869e7a4a98d086553c00ebf19d3f46af75109e618cc3ea69fbaa3b8bbe5540997314cb45c68ad89424f4424473411be6b1c0f6d1498caecf45c31b9d6d89246d309d56ed37f8852cada9905228fa8d994120597f6af630d5307f51fa7bece159ceefe6e328539727759895244949484e1032750f4c4fc752818418e2414f1e26aa442d6f9187bab5ba722203b215cb255dd2661a37af1de7308a662ab95e2a8cb664e1de4e484194f2bb544582cde68438b9106d4aeb9e18f0fe63fd36f747ec9bdd1b423605912fca454424e6cafa9bace76869140936492a96b6f50601e6a999ec95c"

[ -f "$XML" ] || exit 0

# Already updated (or PackageManager already rewrote packages.xml with our cert).
if grep -q "$CERT_HEX" "$XML" 2>/dev/null; then
    exit 0
fi

BB=""
for candidate in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /system/bin/busybox; do
    [ -x "$candidate" ] && BB="$candidate" && break
done
[ -n "$BB" ] || exit 1
AWK="$BB awk"

AUTHFW_LINE=$($BB grep -n '<package name="com.samsung.android.authfw"' "$XML" | head -n 1 | cut -d: -f1)
[ -n "$AUTHFW_LINE" ] || exit 0

# Cert indexes below K are defined before the authfw package entry. Insert the
# new signature at index K and shift all later cert indexes by one.
K=$($AWK -v end="$AUTHFW_LINE" 'NR < end && /<cert index="[0-9]+" key="/ { n++ } END { print n + 0 }' "$XML")

# A bare awk variable can only hold limited data; CERT_HEX is passed via env.
TMP="${XML}.spass-tmp"
CERT_HEX="$CERT_HEX" $AWK -v K="$K" '
function shift_cert(line,    m, pre, idx, rest) {
    if (match(line, /<cert index="[0-9]+"/)) {
        pre = substr(line, 1, RSTART - 1)
        m = substr(line, RSTART, RLENGTH)
        rest = substr(line, RSTART + RLENGTH)
        idx = m
        gsub(/[^0-9]/, "", idx)
        idx = idx + 0
        if (idx >= K) {
            return pre "<cert index=\"" (idx + 1) "\"" rest
        }
    }
    return line
}
BEGIN { in_auth = 0; in_spass = 0; hex = ENVIRON["CERT_HEX"] }
/<package name="com\.samsung\.android\.authfw"/ { in_auth = 1 }
in_auth {
    if ($0 ~ /<proper-signing-keyset/) {
        next
    }
    if ($0 ~ /<cert index="[0-9]+" \/>/) {
        sub(/<cert index="[0-9]+" \/>/, "<cert index=\"" K "\" key=\"" hex "\" />")
        print
        next
    }
    if ($0 ~ /<\/package>/) {
        in_auth = 0
    }
    print
    next
}
/<shared-user name="android\.uid\.spass"/ { in_spass = 1 }
in_spass {
    if ($0 ~ /<cert index="[0-9]+" \/>/) {
        sub(/<cert index="[0-9]+" \/>/, "<cert index=\"" K "\" />")
        print
        in_spass = 0
        next
    }
    if ($0 ~ /<\/shared-user>/) {
        in_spass = 0
    }
    print
    next
}
{
    print shift_cert($0)
}
' "$XML" > "$TMP" || { rm -f "$TMP"; exit 1; }

mv "$TMP" "$XML"
chown system:system "$XML" 2>/dev/null || true
chmod 0660 "$XML" 2>/dev/null || true
chcon u:object_r:system_data_file:s0 "$XML" 2>/dev/null || true
