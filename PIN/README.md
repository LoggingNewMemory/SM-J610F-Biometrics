# PIN

PIN / Pattern / Password lock-screen credential implementation for the
Knox-tripped Samsung Galaxy J6+ (`SM-J610F`, Android 10, armeabi-v7a).

This directory owns the Android-facing Gatekeeper HAL and Android module
integration. The credential backend itself stays in KanaTEE
(`KanaTEE/crates/kana-tee-core/src/gatekeeper.rs` and the `kanateed` JSON API)
because it shares KanaTEE's HAT and MasterKey hierarchy.

## Layout

```
PIN/
├── crates/gatekeeper-hal/   legacy Android Gatekeeper HAL
│   └── src/lib.rs           HMI + gatekeeper_device_t -> kanateed JSON API
├── android/
│   ├── TemplateModule/biometrics_fix_sm_j610f/PIN/post-fs-data.sh  bind-mounts libgatekeeper_kana.so over MDFPP
│   ├── TemplateModule/biometrics_fix_sm_j610f/PIN/service.sh       restarts Gatekeeper HIDL + gatekeeperd
│   └── sepolicy.rule        Gatekeeper -> kanateed socket rules
├── scripts/build-android.sh # builds dist/libgatekeeper_kana.so
└── Cargo.toml               workspace
```

Android converts PIN, Pattern, and Password into credential bytes before
calling Gatekeeper, so all three credential types use this one HAL. The HAL
is a thin ABI adapter over the KanaTEE daemon:

```text
android.hardware.gatekeeper@1.0-service
        └─ libgatekeeper_kana.so (PIN)
              └─ /data/vendor/kana-tee/control.sock (kanateed / KanaTEE backend)
```

The Android module still packages Gatekeeper and Keymaster together as the
single `kanatee` module. The repository root `Build.sh` builds KanaTEE and
PIN separately, then overlays `libgatekeeper_kana.so`, `TemplateModule/biometrics_fix_sm_j610f/PIN/post-fs-data.sh`,
`TemplateModule/biometrics_fix_sm_j610f/PIN/service.sh`, and the PIN SELinux rules into the assembled `kanatee`
module.

## Build & test

```sh
cd /home/yamada/CODE/OprekJ6/SM-J610F-Biometrics/PIN
cargo test --workspace            # HAL ABI + KanaTEE daemon round-trip
scripts/build-android.sh          # dist/libgatekeeper_kana.so
```

From the repository root, `./Build.sh` builds both workspaces and the
flashable modules (with `FLASH_TO_DEVICE` controlling install/reboot).
