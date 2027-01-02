#!/usr/bin/env python3
"""Patch Samsung AuthFramework smali/manifest to bypass the Knox/warranty root check."""
import re
import sys
from pathlib import Path


def replace_method(text: str, signature: str, new_method: str) -> str:
    pattern = re.compile(
        r"^\.method\b[^\n]*" + re.escape(signature) + r"[^\n]*\n.*?^\.end method[ \t]*$",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(text)
    if not match:
        raise SystemExit(f"method not found: {signature}")
    return text[: match.start()] + new_method.rstrip() + text[match.end() :]


def patch_file(root: Path, rel: str, replacements: dict[str, str]) -> None:
    path = root / rel
    text = path.read_text(encoding="utf-8")
    for signature, body in replacements.items():
        text = replace_method(text, signature, body)
    path.write_text(text, encoding="utf-8")
    print(f"patched {rel}")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <decompiled-AuthFramework-dir>")
    root = Path(sys.argv[1])

    patch_file(root, "smali/com/samsung/android/authfw/AuthFwApp.smali", {
        "isOnTamperedDev()Z": """
.method public static isOnTamperedDev()Z
    .locals 1

    const/4 v0, 0x0

    return v0
.end method
""",
    })

    patch_file(root, "smali/com/samsung/android/authfw/AuthFwApp$1.smali", {
        "run()V": """
.method public run()V
    .locals 0

    return-void
.end method
""",
    })

    patch_file(root, "smali/com/samsung/android/authfw/common/tz/TzUtil.smali", {
        "isDeviceTampered()Ljava/lang/Boolean;": """
.method public static isDeviceTampered()Ljava/lang/Boolean;
    .locals 1

    const/4 v0, 0x0

    invoke-static {v0}, Ljava/lang/Boolean;->valueOf(Z)Ljava/lang/Boolean;

    move-result-object v0

    return-object v0
.end method
""",
    })

    patch_file(root, "smali/com/samsung/android/authfw/samsungpass/common/l/b.smali", {
        "b()Z": """
.method public static b()Z
    .locals 1

    const/4 v0, 0x0

    return v0
.end method
""",
    })

    patch_file(root, "smali/com/samsung/android/authfw/samsungpass/common/l/c.smali", {
        "c()Z": """
.method public static c()Z
    .locals 1

    const/4 v0, 0x0

    return v0
.end method
""",
    })


    # Route SemAuthnrService calls through the root proxy started by the module,
    # restoring access to services that require REQUEST_AUTHNR_SERVICE.
    wrapper = root / "smali_classes2/c/h/a/b/a/f.smali"
    text = wrapper.read_text(encoding="utf-8")
    if '"SemAuthnrService"' not in text:
        raise SystemExit("SemAuthnrService lookup not found")
    text = text.replace('"SemAuthnrService"', '"KanaAuthnrService"')
    wrapper.write_text(text, encoding="utf-8")
    print("patched SemAuthnrService lookup")

    # Re-signing changes the APK certificate. AuthFramework's custom
    # signature-level permissions are used by Samsung Pass and other Samsung
    # system apps, so keep them grantable after the re-sign.
    manifest = root / "AndroidManifest.xml"
    text = manifest.read_text(encoding="utf-8")

    def lower_custom_permission(match: re.Match[str]) -> str:
        element = match.group(0)
        if 'android:name="com.samsung.android.' not in element:
            return element
        return element.replace(
            'android:protectionLevel="signature"',
            'android:protectionLevel="normal"',
        )

    text, count = re.subn(r"<permission\b[^>]*>", lower_custom_permission, text)
    manifest.write_text(text, encoding="utf-8")
    print(f"patched AndroidManifest.xml ({count} permission elements scanned)")


if __name__ == "__main__":
    main()
