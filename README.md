# SM-J610F-Biometrics

Lock-screen credential fix for the Samsung Galaxy J6+ (`SM-J610F`) on Android 10 when the Knox fuse is blown / the bootloader is unlocked.

On a Knox-tripped device, Samsung's MDFPP Keymaster and Gatekeeper HALs can fail, leaving the phone unable to save a PIN, password, or pattern. This project replaces those broken paths with Android's built-in software implementations using KernelSU/Magisk modules.

Author: **Kana Wesley Yamada**

## Tested on

- Device: Samsung Galaxy J6+ (`SM-J610F`)
- Android: 10 / Q (SDK 29)
- Build: `J610FXXS8CVK1`
- Root: KernelSU (`su`), SELinux enforcing
- Bootloader: unlocked, Knox fuse blown

## What was broken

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

Because the MDFPP Keymaster path was failing, the synthetic-password blob could not be encrypted/decrypted, so `locksettings set-pin` appeared to succeed but the credential was never persisted. The MDFPP Gatekeeper HAL was also unusable.

## Modules

Install both module directories into `/data/adb/modules/` and reboot:

- `modules/soft_keymaster/`
  - Bind-mounts a patched `android.hardware.keymaster@3.0-impl.so` over the stock vendor library.
  - Patches the Keymaster implementation so the `default` instance takes the built-in pure-software Keymaster path (`libpuresoftkeymasterdevice.so`) instead of loading Samsung's MDFPP/TrustZone implementation.
  - Restarts `vendor.keymaster-3-0` and `keystore` during `post-fs-data`, because Keymaster starts in `early_hal` before module scripts run.
- `modules/soft_gatekeeper_aosp/`
  - Bind-mounts a patched `gatekeeperd` that skips `IGatekeeper::getService()` and uses AOSP's built-in software Gatekeeper fallback.
  - Remounts the bind mount with `suid` (`mount -o remount,bind,suid`) so SELinux allows init's domain transition to `gatekeeperd` even though the file comes from `/data` (mounted `nosuid`).
  - Stops the broken `vendor.gatekeeper-1-0` HAL service.

### Manual installation

With root via KernelSU/Magisk:

```sh
adb push modules/soft_keymaster /data/local/tmp/
adb push modules/soft_gatekeeper_aosp /data/local/tmp/

adb shell su -c '
  rm -rf /data/adb/modules/soft_keymaster /data/adb/modules/soft_gatekeeper_aosp
  cp -r /data/local/tmp/soft_keymaster /data/adb/modules/soft_keymaster
  cp -r /data/local/tmp/soft_gatekeeper_aosp /data/adb/modules/soft_gatekeeper_aosp
  chown -R root:root /data/adb/modules/soft_keymaster /data/adb/modules/soft_gatekeeper_aosp
  chmod 755 /data/adb/modules/soft_keymaster/post-fs-data.sh
  chmod 755 /data/adb/modules/soft_gatekeeper_aosp/post-fs-data.sh
  chmod 755 /data/adb/modules/soft_gatekeeper_aosp/gatekeeperd
  chmod 644 /data/adb/modules/soft_keymaster/android.hardware.keymaster@3.0-impl.so
'
```

Then reboot.

## Verify

After reboot:

```sh
adb shell su -c 'locksettings set-pin --user 0 1234'
adb shell su -c 'locksettings verify --old 1234'
adb shell su -c 'locksettings set-password --old 1234 --user 0 testpass'
adb shell su -c 'locksettings verify --old testpass'
adb shell su -c 'locksettings clear --old testpass --user 0'
```

You can also set the credential normally in **Settings → Lock screen → Screen lock type**.

If a stale synthetic-password state remains from earlier failed attempts, clear the old `sp-handle` row / `/data/system_de/0/spblob/*` / `*synthetic_password_*` keystore files before setting a fresh credential.

## Patches

The patched binaries can be rebuilt from the stock files of the matching firmware. See `patches/`:

- `patches/patch_keymaster.py` — patches `android.hardware.keymaster@3.0-impl.so` (offset `0x115c`, `0xfffff77f` → `0xfffff7d3`).
- `patches/patch_gatekeeperd.py` — patches `gatekeeperd` (offset `26908`, `07 f0 28 e8` → `00 21 01 60`).

The scripts verify the SHA-256 of the stock input before patching.

## Notes

- These modules are specific to the SM-J610F Android 10 vendor/system binaries listed above. Other models/builds may use different offsets.
- The modules bind-mount files from `/data/adb/modules`; do not disable or remove the modules while relying on the lock credential.
- Stock Samsung binaries remain the property of Samsung; this repository only provides the patches, module scripts, and build documentation.

## Support

- [SociaBuzz (Global)](https://sociabuzz.com/kanagawa_yamada/tribe)
- [QRIS (Local/ID)](https://github.com/user-attachments/assets/52d65172-16c5-4408-a8be-b2afd955676f)
- [PayPal](https://www.paypal.me/KanagawaYamada)

## License

GPL-3.0 — see [LICENSE](LICENSE).
