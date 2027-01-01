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
| `FaceHAL/` | Legacy face HAL workspace (mock/vendor skeleton) |
| `TemplateModule/` | Optional future module templates (currently empty) |
| `patches/` | Historical legacy patch scripts not used by the current module build |

The single flashable device module is `kanatee`. Root `Build.sh` builds KanaTEE,
PIN, and FingerprintHAL, then overlays the component binaries, Android hooks,
and SELinux rules into `modules/kanatee/` (gitignored).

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
  and detects the ET523 sensor.
- The legacy `biometrics_fix_sm_j610f` module and obsolete AOSP software
  Keymaster bind-mount are retired; the old module was removed from the device.

## Known limits

- KanaTEE Keymaster supports AES-256-GCM and HMAC-SHA256 only; RSA/EC,
  attestation, export, and full auth-token enforcement are still incomplete.
- Old Keystore blobs created by the stock KNOX Keymaster may still fail.
- A physical-finger enrollment/authentication pass after the Rust HAL deployment
  still needs manual testing on the sensor; the Egis sensor/TEE matcher remains
  the vendor stack.
- FaceHAL is not yet connected to KanaTEE HAT or deployed.

## License

GPL-3.0 — see `LICENSE`. Stock Samsung binaries remain the property of Samsung.
