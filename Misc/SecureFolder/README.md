# Secure Folder (SM-J610F)

Secure Folder creation failed on the Knox-tripped device for two separate
reasons:

1. **Kernel SDP/DLP support was missing.** `sdp_cryptod` could not open its
   SDP netlink socket, `/dev/dek_evt`, `/dev/sdp_mm`, `/dev/sdp_dlp` did not
   exist, and `SdpManagerService` / `KnoxFileHandler` could not create the DE
   storage for the Knox profile. The kernel source contained Samsung's SDP
   files, but the build integration and `CONFIG_SDP` / `CONFIG_DLP` options
   were missing from `vanicho_defconfig` and the restored ecryptfs changes.

2. **Stale/corrupt keystore KNOX database.** `keystore`'s `libskeymaster`
   failed to decrypt its Secure Objects DB (`KM_ERROR_VERIFICATION_FAILED`),
   causing `SyntheticPasswordCrypto.installKnoxKey()` to fail with
   `KeyStoreException: error code 101` and aborting profile creation.
   Removing the stale `/data/misc/keystore/{edbk,edbk_digest,secure_objects.db}`
   files lets keystore recreate them.

## Kernel fix

`kernel/0001-restore-samsung-sdp-dlp.patch` applies to the sibling
`VaniCho-Kernel-SM-J610F` tree at its current `vanicho-main` HEAD. It:

- restores the Samsung ecryptfs SDP integration files from commit
  `d9458685f8d8^`
- restores the Knox SDP/DLP Kconfig/Makefile integration
- enables `CONFIG_SDP=y`, `CONFIG_DLP=y` in `vanicho_defconfig`

Apply and build:

```sh
./Misc/SecureFolder/scripts/apply-kernel-fix.sh
./Misc/SecureFolder/scripts/build-boot.sh
```

**Important:** the boot image must be repacked with the stock DTBs:

```sh
USE_STOCK_DTB=1 ./Tools/Prep.sh
```

`build-boot.sh` does this automatically. Repacking with the kernel tree's
`zImage-dtb` caused a bootloop on this device; stock DTBs are required.

The patched kernel reports:

```text
CONFIG_ECRYPT_FS=y
CONFIG_SDP=y
CONFIG_DLP=y
```

and after boot:

```text
init.svc.sdp_cryptod = running
/dev/dek_evt, /dev/sdp_mm, /dev/sdp_dlp, /dev/socket/sdp present
```

## KanaTEE Keymaster AES key-size support

After the kernel fix, `KnoxFileHandler.storeEcryptFSKey()` progressed further
but failed importing the per-user ecryptfs wrapping key:

```text
KeyStoreException: Failed to import secret key. Keystore error code: -6
```

`-6` is `KM_ERROR_UNSUPPORTED_KEY_SIZE`. `KeyProtector` generates an AES-128
key in userspace and imports it into the TEE keystore, while KanaTEE Keymaster
only accepted AES-256 keys. KanaTEE now supports AES-128/192/256 key material
on import (and HMAC keys of 128/192/256/512 bits) through:

- `KanaTEE/crates/kana-tee-core/src/crypto/` (generic `aes_gcm_seal/open`)
- `KanaTEE/crates/kana-tee-core/src/keymaster.rs` (variable material length)
- `KanaTEE/crates/keymaster-hal/src/service.rs` (Keymaster HAL import path)

## Verified on device

With the SDP/DLP kernel and AES-128 import support:

```text
UserInfo{150:50020020} serialNo=150
State: RUNNING_UNLOCKED
Has profile owner: true
KNOX attributes: 10000000 <PREMIUM>

SF_CREATION: ContainerCreator END
ContainerCreator: onPostExecute : result : 150
KnoxLog: setup complete. to securefolder.
KnoxNameSetting: onCreationComplete() called. result : 150
```

The Secure Folder profile is created and the setup wizard proceeds to
`SetupWizardSecuritySettingActivity`.

Known remaining limitation inside Secure Folder: KanaTEE Keymaster currently
supports AES-GCM and HMAC-SHA256 only. Apps that generate AES-CBC or RSA/EC
keys (for example Google Play Services / Finsky) receive
`KM_ERROR_UNSUPPORTED_*` and may misbehave inside the folder; this does not
block Secure Folder creation.

## Keystore DB cleanup

If Secure Folder still fails at `installKnoxKey` / `SodInsert`, remove the
stale Secure Objects DB (back it up first) and restart keystore:

```sh
adb shell su -c '
  mkdir -p /data/local/tmp/keystore-backup
  cp -a /data/misc/keystore/edbk* /data/misc/keystore/secure_objects.db \
        /data/local/tmp/keystore-backup/ 2>/dev/null
  rm -f /data/misc/keystore/edbk /data/misc/keystore/edbk_digest \
        /data/misc/keystore/secure_objects.db
  setprop ctl.restart keystore
'
```

Failed Secure Folder attempts can leave partial users (`150`, `151`) in
`dumpsys user`; they are cleaned on reboot once the partial profile is
discarded.
