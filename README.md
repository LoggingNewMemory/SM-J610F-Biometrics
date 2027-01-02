# SM-J610F-Biometrics

KanaTEE-based replacement of the broken Knox/TrustZone Gatekeeper, Keymaster,
and biometric paths for the Samsung Galaxy J6+ (`SM-J610F`, Android 10/API 29,
armeabi-v7a).

Author: **Kana Wesley Yamada**

## Components

| Directory | Responsibility |
| --- | --- |
| `KanaTEE/` | Software TEE backend: `kanateed`, crypto/sealing/HAT, Gatekeeper backend, Keymaster HAL + HIDL 3.0 service, JSON API |
| `PIN/` | Android-facing PIN/Pattern/Password Gatekeeper HAL (`libgatekeeper_kana.so`) and Android hooks/SELinux rules |
| `FingerprintHAL/` | Legacy fingerprint HAL in Rust (vendor `libbauthserver.so` sensor/TEE backend + KanaTEE HAT verification/re-signing) and Android integration |
| `FaceHAL/` | Legacy face HAL in Rust (vendor `libFaceService.so`/patched `libsecfr_engine.so` backend + KanaTEE HAT verification/re-signing) and Android integration |
| `TemplateModule/` | Static module template: `module.prop`, root hooks, component hooks, and SELinux policy rules |
| `patches/` | Historical legacy patch scripts not used by the current module build |

The single flashable device module is `biometrics_fix_sm_j610f` (**Biometrics Fix
SM-J610F**). Root `Build.sh` copies `TemplateModule/biometrics_fix_sm_j610f/`
and adds compiled payloads into `modules/biometrics_fix_sm_j610f/` (gitignored):

```text
TemplateModule/biometrics_fix_sm_j610f/
├── module.prop, post-fs-data.sh, service.sh, sepolicy.rule
├── PIN/, FingerprintHAL/, FaceHAL/    # component hooks
├── SamsungPass/                       # Samsung Pass hooks
└── TIMAPatch/                         # TIMA PKM client patch hook

modules/biometrics_fix_sm_j610f/
├── module.prop, post-fs-data.sh, service.sh, sepolicy.rule
├── KanaTEE/    # kanateed and Keymaster service
├── PIN/, FingerprintHAL/, FaceHAL/, SamsungPass/, TIMAPatch/  # hooks + payload
└── libs/       # all .so binaries
```

## Build and flash

```sh
./Build.sh                 # FLASH_TO_DEVICE=1: build, install modules, reboot
# change the FLASH_TO_DEVICE line at the top of Build.sh to 0 to build only
```

Workspace tests:

```sh
(cd KanaTEE && cargo test --workspace)
(cd PIN && cargo test --workspace)
(cd FingerprintHAL && cargo test --workspace)
(cd FaceHAL && cargo test --workspace)
```

## Current device status

- **PIN / Pattern / Password**: enrolled and verified through KanaTEE Gatekeeper
  (`hardware_backed=true` handles), with PIN surviving reboot.
- **Keystore master key**: Samsung `encrypt_password_hwkey_v2` wrap/unwrap is
  handled by KanaTEE Keymaster (`libskeymaster3device.so` + vendor hook);
  `.masterkey` creation and post-reboot decryption work.
- **Fingerprint HAL**: Rust `fingerprint.default.so` is bind-mounted over the
  stock shim. It uses the patched vendor `libbauthserver.so` /
  `libbauthtzcommon.so` for the Egis ET523 sensor/TEE backend, verifies
  enrollment HAT tokens with KanaTEE `hat.verify`, and re-signs authentication
  tokens with `hat.resign`. The fingerprint HIDL service reports zero HAL deaths
  and detects the ET523 sensor. Fingerprint enrollment succeeded on device
  (`count=1`, HAL deaths `0`).
- **Face HAL**: Rust `face.default.so` + patched `libsecfr_engine.so` and
  `libFaceService.so` are bind-mounted over the stock system face HAL/engine.
  The Rust HAL verifies enrollment HAT tokens via KanaTEE `hat.verify` and
  re-signs auth tokens via `hat.resign`; the patched engine routes enrollment
  and authentication through the vendor interim-enroll path (no dead TEE HAT
  dependency), so FaceService stores and loads an interim template.
- The obsolete AOSP software Keymaster bind-mount and the old split `kanatee`
  module id are retired; all fixes ship together under `biometrics_fix_sm_j610f`.

## TIMA Security Notice fix

`Misc/TIMAPatch/` patches `/system/lib/libtlc_tima_pkm.so` (TIMA PKM client)
so kernel measurement reports success instead of `MSG=kern_modified`, preventing
PKMService/SecurityLogAgent from showing "Unauthorized actions have been
detected". See `Misc/TIMAPatch/README.md`.

## Known limits

- KanaTEE Keymaster supports AES-GCM, AES-CBC/PKCS#7, and HMAC-SHA256; RSA/EC,
  attestation, export, and full auth-token enforcement are still incomplete.
- Old Keystore blobs created by the stock KNOX Keymaster may still fail.
- The Egis fingerprint sensor/TEE matcher and Samsung face camera/TEE matcher
  remain vendor stacks; KanaTEE owns the normal-world HAT verify/re-sign path.
- A physical-face enrollment/authentication pass after the FaceHAL deployment
  still needs manual testing in front of the camera.

## License

GPL-3.0 — see `LICENSE`. Stock Samsung binaries remain the property of Samsung.
