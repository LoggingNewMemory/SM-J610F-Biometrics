# Samsung Pass fix (SM-J610F)

## Problem

Samsung Pass `2.0.03.9` / AuthFramework `2.0.07.6` showed:

```text
Your device has been rooted. Samsung Pass cannot be used on rooted devices for security reasons.
```

Despite the wording, this is the **Knox warranty-bit / TEE tamper check**, not a simple `su` binary scan.

## Root cause

In `com.samsung.android.authfw` (`AuthFramework.apk`):

1. `AuthFwApp.onCreate()` starts a thread that calls `TzUtil.isDeviceTampered()`.
2. `TzUtil.isDeviceTampered()` runs two checks through Samsung TrustZone:
   - `TlvIsDeviceTamperedCommand` through `SemAuthnrService`/Trustonic TEE -> `"this device is tampered"`.
   - ICCC soft-integrity check -> `"The value of Warranty Bit is insecure.(16448)"`.
3. Both checks fail on a Knox-tripped device, so `AuthFwApp.markTampered()` sets the tampered flag.
4. Samsung Pass precondition `com.samsung.android.authfw.samsungpass.common.n.g.a(Context)` checks:
   - `common.l.b.b()` -> `FrameworkUtils.r()` -> `AuthFwApp.isOnTamperedDev()` -> `true`
   - then logs `RootingDetected` / `The device has been rooted` and blocks the app.
5. The public `Pass.isRootedDevice()` reads state flag `0x80` (`TAMPERED_DEVICE`), which `StateChecker` also sets from `isOnTamperedDev()`.

## Fix

`AuthFramework.apk` is patched and re-signed, then overlaid over the stock system APK by the `biometrics_fix_sm_j610f` module.

Patched classes (`scripts/patch-authframework.py`):

| Class | Method | Replacement |
| --- | --- | --- |
| `AuthFwApp` | `isOnTamperedDev()` | always `false` |
| `AuthFwApp$1` | `run()` | no-op (skip startup TEE/ICCC tamper check) |
| `TzUtil` | `isDeviceTampered()` | always `false` |
| `common.l.b` | `b()` | always `false` (binary checker result) |
| `common.l.c` | `c()` | always `false` (hooking API check) |

AuthFramework's custom signature-level permissions are changed to `normal` in the patched manifest so other Samsung system apps can keep using them after the re-sign.

### Root SemAuthnrService proxy

Re-signing AuthFramework also drops the platform-signature permission
`com.samsung.android.permission.REQUEST_AUTHNR_SERVICE`. Samsung Pass uses
`SemAuthnrService` (the TrustZone TA host) heavily, so without this permission
sign-in crashes with `SecurityException: df denied`.

The module therefore ships `authnr-proxy.dex` (`AuthnrProxy.java`), a tiny
`app_process` running as root that:

- looks up the real `SemAuthnrService` binder as uid `0`
- registers a forwarding binder named `KanaAuthnrProxy1`
- passes the original Parcel and file descriptors straight through to the real
  service

The patched `c.h.a.b.a.f` service lookup asks for `KanaAuthnrProxy1` instead
of `SemAuthnrService`, and `samsungpass-service.sh` starts the proxy after boot.
This preserves TEE TA operations (including `ParcelFileDescriptor` TA loading)
without touching `services.jar`.

### Surviving Samsung Pass / AuthFramework updates

Galaxy Store updates can replace `com.samsung.android.samsungpass` (the launcher)
and may also update `com.samsung.android.authfw` (AuthFramework). The module
handles this as follows:

- `build-authframework.sh` now asks the device for the **currently active**
  `com.samsung.android.authfw` APK via `pm path` and patches that APK instead of
  always pulling the old `/system/priv-app/AuthFramework/AuthFramework.apk`.
- `patch-authframework.py` locates the stable methods and the
  `"SemAuthnrService"` lookup dynamically across all smali files; the
  obfuscated `l/b`/`l/c` helpers are patched only if present, so an update that
  renames them still works.
- The patched APK reports `versionCode 2147483647` / `versionName 99.99.99.99`
  so Samsung Pass and Galaxy Store update checks see it as newer than any
  available AuthFramework release and do not keep prompting for an update that
  cannot pass the signature check. Any bundled
  `assets/AuthFramework-release.apk` self-update payload is removed during the
  build.
- The generated `post-fs-data.sh` no longer skips patching when the recorded
  version differs. When a newer AuthFramework was installed anyway (for
  example an updated system-app APK under `/data/app`), the hook still
  bind-mounts the patched APK over its active `base.apk` and logs the override
  to `/data/adb/samsungpass-error.log`, so the root-detection bypass survives.
- Updates to `com.samsung.android.samsungpass` (the launcher stub) need no
  module changes: the module does not modify that APK, and it keeps forwarding
  to the patched AuthFramework.

If you want to incorporate a newer AuthFramework version (rather than keep the
currently patched one), pass a stock APK directly to the build script (the
active APK on a patched device is already overlaid, so the default pull may
return the old patched build):

```sh
SM-J610F-Biometrics/Misc/SamsungPass/scripts/build-authframework.sh /path/to/stock/AuthFramework.apk
SM-J610F-Biometrics/Build.sh
```

PackageManager's signature check normally prevents a Samsung-signed
AuthFramework update from replacing the patched APK while the module is active;
combined with the version shield, Galaxy Store should not offer one. If an
update is installed while the module is disabled, enabling the module again
overlays the patched APK and restores the bypass on the next boot.

### Signing / package metadata

The APK is signed with the project key:

```text
keys/samsungpass-release.jks
alias: samsungpass
password: samsungpass
```

Because this changes the APK signing certificate, the module's post-fs-data hook does four things before `system_server` scans packages:

1. **SELinux MAC permission map** — adds our certificate as `<seinfo value="platform"/>` to a patched copy of `/system/etc/selinux/plat_mac_permissions.xml` and bind-mounts it. Without this the package gets `seinfo=untrusted` and zygote cannot start it as `platform_app`.
2. **APK overlay** — bind-mounts `AuthFramework.apk` over `/system/priv-app/AuthFramework/AuthFramework.apk`.
3. **PackageManager signature record** — updates `/data/system/packages.xml` (and `.mbak`) with the new certificate while preserving:
   - package `com.samsung.android.authfw`
   - shared user `android.uid.spass` / uid `1201`
   - existing data directory, KNOX/Pass settings and app permissions
   - the signature certificate indices are renumbered around the inserted cert; the script is idempotent and skips once the certificate is already present.
4. **Samsung Account caller-signature cache** — Samsung Account (`com.osp.app.signin`) validates the caller's certificate against a cached server allow-list before issuing an access token. Without this step Samsung Pass fails with `SAC_0205 The signature of this application is not registered with the server.` The hook adds our certificate's SHA-256 (`SPASS_SIG2`) to the `com.samsung.android.authfw` entries in `/data/user/0/com.osp.app.signin/files/package_info.xml` and sets `key_last_server_app_list_request_time` far into the future so the server list does not overwrite the local cache.

The stock `AuthFramework.apk` is left untouched under `/system`; removing the module + restoring the backed-up `packages.xml` (and Samsung Account cache) reverts the change.

## Module files

- `prebuilt/AuthFramework.apk` — patched and signed AuthFramework (version-shielded)
- `prebuilt/authnr-proxy.dex` — root `SemAuthnrService` forwarding proxy
- `android/AuthnrProxy.java` — proxy source
- `TemplateModule/biometrics_fix_sm_j610f/SamsungPass/samsungpass-patch-packages-xml.sh` — device-side `packages.xml` signature updater
- `scripts/patch-authframework.py` — smali/manifest patcher
- `scripts/build-authframework.sh` — rebuilds the patched APK from the stock APK and refreshes the embedded certificate hex/signature hash
- `scripts/build-authnr-proxy.sh` — builds the root proxy dex
- `scripts/sync-cert.py` — helper used by the build script to update embedded certificate values in the module hooks
- `keys/samsungpass-release.jks` — signing key for the patched APK

Rebuild:

```sh
Misc/SamsungPass/scripts/build-authframework.sh
SM-J610F-Biometrics/Build.sh
```

## Notes

- The real TrustZone TA and ICCC services are still present and used by Samsung Pass; only the Java tamper-reporting result is neutralized, so real Samsung Pass TEE operations remain functional.
- `TzUtil.isDeviceTampered` is no longer called on startup by the patched `AuthFwApp$1`.
- Tested with uid `1201` and SELinux `seinfo=platform`, process domain `platform_app`; Samsung Pass now reaches the Samsung account verification screen instead of the root warning.
- Samsung Account's local signature cache is patched in place rather than re-signing Samsung Account itself, so Samsung Account and its login server state remain untouched.
- PIN unlock crash note: KanaTEE's `HwAuthToken` wire encoding was corrected to match AOSP `hidlVec2AuthToken`/`authToken2HidlVec` (challenge/user_id/authenticator_id little-endian, authenticator_type/timestamp big-endian). Previously the nonzero Gatekeeper SID was byte-swapped, causing `getAuthToken failed: -5` and `KeyPermanentlyInvalidatedException` during PIN unlock while face/fingerprint (user_id 0) still worked. The same layout fix was applied to the FingerprintHAL and FaceHAL token mirrors.
