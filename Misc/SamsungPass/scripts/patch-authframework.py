#!/usr/bin/env python3
"""Patch Samsung AuthFramework smali/manifest to bypass the Knox/warranty root check.

Designed to keep working across AuthFramework updates: stable, non-obfuscated
entry points are required; obfuscated helper methods are patched when found and
otherwise skipped. The SemAuthnrService binding string is located by scanning
all smali files, so its obfuscated wrapper class may move between versions.
"""
import re
import sys
from pathlib import Path

SERVICE_ALIAS = "KanaAuthnrProxy1"  # same length as SemAuthnrService (16 bytes)
# Report a very high version so Samsung Pass / Galaxy Store update checks do
# not keep offering an update that cannot be installed over our signature.
PATCHED_VERSION_CODE = "2147483647"
PATCHED_VERSION_NAME = "99.99.99.99"


def replace_method(text: str, signature: str, new_method: str) -> str:
    pattern = re.compile(
        r"^\.method\b[^\n]*" + re.escape(signature) + r"[^\n]*\n.*?^\.end method[ \t]*$",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(text)
    if not match:
        raise SystemExit(f"method not found: {signature}")
    return text[: match.start()] + new_method.rstrip() + text[match.end() :]


def smali_files(root: Path):
    for directory in sorted(root.glob("smali*")):
        if directory.is_dir():
            yield from directory.rglob("*.smali")


def find_method_file(root: Path, signature: str, preferred: list[str], required: bool = True,
                     allow_scan: bool = True):
    for rel in preferred:
        path = root / rel
        if path.is_file() and signature in path.read_text(encoding="utf-8", errors="ignore"):
            return path
    if not allow_scan:
        if required:
            raise SystemExit(f"method not found: {signature} (preferred files missing)")
        return None
    pattern = re.compile(
        r"^\.method\b[^\n]*" + re.escape(signature) + r"[^\n]*$",
        re.MULTILINE,
    )
    matches = []
    for path in smali_files(root):
        if pattern.search(path.read_text(encoding="utf-8", errors="ignore")):
            matches.append(path)
    if len(matches) == 1:
        return matches[0]
    if matches:
        # Prefer the class named after AuthFwApp/TzUtil when ambiguous.
        for path in matches:
            if path.stem in {"AuthFwApp", "AuthFwApp$1", "TzUtil"}:
                return path
        return matches[0]
    if required:
        raise SystemExit(f"method not found in any smali file: {signature}")
    return None


def patch_method_overrides(root: Path, signature: str, new_method: str, preferred: list[str],
                           required: bool = True, allow_scan: bool = True) -> None:
    path = find_method_file(root, signature, preferred, required=required, allow_scan=allow_scan)
    if path is None:
        print(f"skipped optional method: {signature}")
        return
    text = path.read_text(encoding="utf-8")
    text = replace_method(text, signature, new_method)
    path.write_text(text, encoding="utf-8")
    print(f"patched {path.relative_to(root)}::{signature}")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <decompiled-AuthFramework-dir>")
    root = Path(sys.argv[1])

    patch_method_overrides(
        root,
        "isOnTamperedDev()Z",
        """
.method public static isOnTamperedDev()Z
    .locals 1

    const/4 v0, 0x0

    return v0
.end method
""",
        ["smali/com/samsung/android/authfw/AuthFwApp.smali"],
    )

    patch_method_overrides(
        root,
        "run()V",
        """
.method public run()V
    .locals 0

    return-void
.end method
""",
        ["smali/com/samsung/android/authfw/AuthFwApp$1.smali"],
        required=False,
        allow_scan=False,
    )

    patch_method_overrides(
        root,
        "isDeviceTampered()Ljava/lang/Boolean;",
        """
.method public static isDeviceTampered()Ljava/lang/Boolean;
    .locals 1

    const/4 v0, 0x0

    invoke-static {v0}, Ljava/lang/Boolean;->valueOf(Z)Ljava/lang/Boolean;

    move-result-object v0

    return-object v0
.end method
""",
        ["smali/com/samsung/android/authfw/common/tz/TzUtil.smali"],
    )

    # These two helpers are obfuscated and may move/rename in an update. The
    # stable patches above already force isOnTamperedDev() false, but keep
    # patching the known helpers when present.
    patch_method_overrides(
        root,
        "b()Z",
        """
.method public static b()Z
    .locals 1

    const/4 v0, 0x0

    return v0
.end method
""",
        ["smali/com/samsung/android/authfw/samsungpass/common/l/b.smali"],
        required=False,
        allow_scan=False,
    )

    patch_method_overrides(
        root,
        "c()Z",
        """
.method public static c()Z
    .locals 1

    const/4 v0, 0x0

    return v0
.end method
""",
        ["smali/com/samsung/android/authfw/samsungpass/common/l/c.smali"],
        required=False,
        allow_scan=False,
    )

    # Route SemAuthnrService calls through the root proxy started by the module,
    # restoring access to services that require REQUEST_AUTHNR_SERVICE. The
    # replacement name has the same byte length so it also fits any in-place DEX
    # patch tools later. Allow re-patching an already patched APK so the build
    # script stays idempotent when it pulls the active (overlaid) APK.
    patched_lookup = False
    already_aliased = False
    for path in smali_files(root):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if '"SemAuthnrService"' in text:
            text = text.replace('"SemAuthnrService"', f'"{SERVICE_ALIAS}"')
            path.write_text(text, encoding="utf-8")
            print(f"patched SemAuthnrService lookup in {path.relative_to(root)}")
            patched_lookup = True
        if f'"{SERVICE_ALIAS}"' in text:
            already_aliased = True
    if not patched_lookup:
        if not already_aliased:
            raise SystemExit("SemAuthnrService lookup not found in any smali file")
        print("SemAuthnrService lookup already routes to proxy")

    # Re-signing changes the APK certificate. AuthFramework's custom
    # signature-level permissions are used by Samsung Pass and other Samsung
    # system apps, so keep them grantable after the re-sign.
    manifest = root / "AndroidManifest.xml"
    text = manifest.read_text(encoding="utf-8")

    def lower_custom_permission(match: re.Match[str]) -> str:
        element = match.group(0)
        if 'android:name="com.samsung.android.' not in element:
            return element
        return re.sub(
            r'android:protectionLevel="signature(?:\|[^"]*)?"',
            'android:protectionLevel="normal"',
            element,
        )

    text, count = re.subn(r"<permission\b[^>]*>", lower_custom_permission, text)
    manifest.write_text(text, encoding="utf-8")
    print(f"patched AndroidManifest.xml ({count} permission elements scanned)")

    # Spoof the package version so Samsung Pass and Galaxy Store treat this
    # build as newer than any available AuthFramework update. This also makes
    # the APK's built-in fwupdate check skip self-installing an embedded APK.
    yml = root / "apktool.yml"
    ytext = yml.read_text(encoding="utf-8")
    ytext, n1 = re.subn(r"^(\s*versionCode:\s*).*$", rf"\g<1>{PATCHED_VERSION_CODE}",
                        ytext, count=1, flags=re.MULTILINE)
    ytext, n2 = re.subn(r"^(\s*versionName:\s*).*$", rf"\g<1>{PATCHED_VERSION_NAME}",
                        ytext, count=1, flags=re.MULTILINE)
    if not n1 or not n2:
        raise SystemExit("versionCode/versionName not found in apktool.yml")
    yml.write_text(ytext, encoding="utf-8")
    print(f"patched version metadata -> {PATCHED_VERSION_CODE} / {PATCHED_VERSION_NAME}")

    # An updated stock APK may carry a bundled AuthFramework-release.apk asset
    # used for self-updates. Remove it so the app cannot replace our patched
    # install with a stock Samsung-signed APK.
    bundled = root / "assets" / "AuthFramework-release.apk"
    if bundled.exists():
        bundled.unlink()
        print("removed bundled AuthFramework-release.apk self-update asset")


if __name__ == "__main__":
    main()
