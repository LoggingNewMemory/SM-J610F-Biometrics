# SM-J610F-Biometrics

Lock-screen credential and fingerprint fix for the Samsung Galaxy J6+ (`SM-J610F`) on Android 10 when the Knox fuse is blown / the bootloader is unlocked.

On a Knox-tripped device, Samsung's MDFPP Keymaster and Gatekeeper paths can fail, leaving the phone unable to save a lock credential and making fingerprint enrollment fail during hardware-auth-token verification. This project replaces the broken Keymaster path with Android's built-in software implementation and patches the fingerprint HAL libraries to bypass the broken HAT verification path.

Author: **Kana Wesley Yamada**

## Tested on

- Device: Samsung Galaxy J6+ (`SM-J610F`)
- Android: 10 / Q (SDK 29)
- Build: `J610FXXS8CVK1`
- Root: KernelSU (`su`), SELinux enforcing
- Bootloader: unlocked, Knox fuse blown

## What was broken

### Lock screen credential

Setting a lock credential failed inside `SyntheticPasswordCrypto` with:

```text
java.lang.RuntimeException: Failed to decrypt blob
Caused by: android.security.KeyStoreException: -62
```

Keymaster logged:

```text
keymaster_swd: Device is compromized: fuse loc=5,status=0,sw_fuse_blown=1
keymaster_swd: swd_upgrade_key() returns 0
keymaster2_mdfpp: exit upgrade_key function, returned 0
keymaster_worker: begin : error in result
```

Because the MDFPP Keymaster path was failing, the synthetic-password blob could not be encrypted/decrypted, so `locksettings set-pin` appeared to succeed but the credential was never persisted.

### Fingerprint enrollment

Fingerprint enrollment failed with:

```text
BAuth_Hat_OP fail rv : 28
return value from qsapp is wrong : 28
```

The fingerprint TrustZone TA rejected the hardware-auth-token HMAC from the Knox-tripped device. QSEE still enforces TA signatures, so the signed `dualfp.b02` image cannot be patched. The fix instead patches the normal-world HAL libraries:

- `libbauthserver.so`: forces `send_hat_hmackey()` to fetch and install the HAT key from TEE Keymaster via `BAuth_GetK_From_KM()`.
- `libbauthtzcommon.so`: makes `BAuth_Hat_OP()` return success, bypassing the failing TA check in the HAL.

The stock TEE Gatekeeper is left intact and must remain enabled.

## Module

Module templates live in `TemplateModule/`. Run `./Build.sh` to build the compiled flashable modules into `modules/` (gitignored); set `FLASH_TO_DEVICE=1` to install them to `/data/adb/modules/` and reboot, or install `TemplateModule/biometrics_fix_sm_j610f/` manually into `/data/adb/modules/`.

Module metadata:

- Name: **Biometrics Fix SM-J610F**
- ID: `biometrics_fix_sm_j610f`
- Author: **Kana Wesley Yamada**
- Description: `Fix Biometrics on SM-J610F. Please see GitHub for infos and how to`

What it does in `post-fs-data.sh`:

- Bind-mounts the patched `android.hardware.keymaster@3.0-impl.so` over `/vendor/lib/hw/android.hardware.keymaster@3.0-impl.so` so the `default` Keymaster instance uses the built-in pure-software Keymaster path instead of Samsung's MDFPP/TrustZone implementation.
- Bind-mounts the patched `libbauthserver.so` and `libbauthtzcommon.so` over the stock files in `/vendor/lib/`.
- Restarts `vendor.keymaster-3-0` and `keystore` during `post-fs-data`, because Keymaster starts in `early_hal` before module scripts run.
- Leaves the stock TEE `vendor.gatekeeper-1-0` and `gatekeeperd` running.

### Manual installation

With root via KernelSU/Magisk:

```sh
adb push TemplateModule/biometrics_fix_sm_j610f /data/local/tmp/

adb shell su -c '
  rm -rf /data/adb/modules/biometrics_fix_sm_j610f
  cp -r /data/local/tmp/biometrics_fix_sm_j610f /data/adb/modules/biometrics_fix_sm_j610f
  chown -R root:root /data/adb/modules/biometrics_fix_sm_j610f
  chmod 755 /data/adb/modules/biometrics_fix_sm_j610f/post-fs-data.sh
  chmod 644 /data/adb/modules/biometrics_fix_sm_j610f/module.prop
  chmod 644 /data/adb/modules/biometrics_fix_sm_j610f/*.so
'
```

Then reboot.

## Verify

After reboot:

```sh
adb shell su -c 'mount | grep -E "keymaster@3.0-impl|libbauthserver|libbauthtzcommon"'
adb shell su -c 'dumpsys fingerprint | head -40'
```

You can set/change the credential normally in **Settings → Lock screen → Screen lock type**, and enroll fingerprints in **Settings → Biometrics and security → Fingerprints**.

If a stale synthetic-password state remains from earlier failed attempts, clear the old `sp-handle` row / `/data/system_de/0/spblob/*` / `*synthetic_password_*` keystore files before setting a fresh credential.

## Patches

The patched binaries can be rebuilt from the stock files of the matching firmware. See `patches/`:

- `patches/patch_keymaster.py` — patches `android.hardware.keymaster@3.0-impl.so` (offset `0x115c`, `0xfffff77f` → `0xfffff7d3`).
- `patches/patch_libbauthserver.py` — patches `libbauthserver.so` (offset `0x3833e`, `c0 b1` → `00 bf`).
- `patches/patch_libbauthtzcommon.py` — patches `libbauthtzcommon.so` (offset `0x4188`, `2d e9 f0 4f` → `00 20 70 47`).

The scripts verify the SHA-256 of the stock input before patching.

## Notes

- This module is specific to the SM-J610F Android 10 vendor/system binaries listed above. Other models/builds may use different offsets.
- The module bind-mounts files from `/data/adb/modules`; do not disable or remove it while relying on the lock credential or enrolled fingerprints.
- Stock Samsung binaries remain the property of Samsung; this repository only provides the patches, module scripts, and build documentation.

## Support

- [SociaBuzz (Global)](https://sociabuzz.com/kanagawa_yamada/tribe)
- [QRIS (Local/ID)](https://github.com/user-attachments/assets/52d65172-16c5-4408-a8be-b2afd955676f)
- [PayPal](https://www.paypal.me/KanagawaYamada)

## License

GPL-3.0 — see [LICENSE](LICENSE).
