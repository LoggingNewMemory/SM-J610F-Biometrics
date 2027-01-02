# FingerprintHAL

Rust replacement for the legacy Samsung fingerprint HAL
(`/vendor/lib/hw/fingerprint.default.so`) used by
`vendor.samsung.hardware.biometrics.fingerprint@3.0-service` on the
Knox-tripped SM-J610F (Android 10 / API 29, armeabi-v7a).

The workspace implements the exact legacy HAL ABI recovered from the stock
binary, a clean platform-independent domain layer, and a runtime adapter for
the vendor `libbauthserver.so` (`ss_fingerprint_*`) stack that is currently
functional on the device.

## Workspace

| Crate | Responsibility |
| --- | --- |
| `crates/fingerprint-hal-core` | Platform-free contracts, state machine, mock backend, HAT token type, and the C-layout notification message. |
| `crates/fingerprint-hal-vendor` | `FingerprintBackend` adapter that resolves and calls `libbauthserver.so` (`ss_*`) at runtime. |
| `crates/fingerprint-hal-kana` | `HatAuthority` adapter over KanaTEE's JSON socket (`hat.verify`, `hat.resign`). |
| `crates/fingerprint-hal-abi` | `cdylib` exporting `HMI` (`hw_module_t`) and the Samsung `fingerprint_device_t` callback table; composes vendor backend with `HatProtectedBackend`. |

### Design

The HAL follows the repository's OOP rules:

- `FingerprintBackend` is the narrow contract for the engine behind the HAL
  (`open`, `close`, `set_notify`, `pre_enroll`, `enroll`, `post_enroll`,
  `get_authenticator_id`, `cancel`, `enumerate`, `remove`, `set_active_group`,
  `authenticate`, `request`). The mock backend, vendor backend, and future
  native sensor/matcher backend all implement it.
- `EventSink` / `Notifier` invert the dependency: backends emit
  `FingerprintEvent`s and never know about the Android callback struct.
- `FingerprintService` owns lifecycle and input validation; callers always go
  through it instead of manipulating backend state directly.
- `HwAuthToken` encapsulates the packed 69-byte `hw_auth_token_t` and keeps
  big-endian field access in one place.
- `wire::encode_event` / `wire::decode_event` are the only translation points
  between Rust events and the C `fingerprint_msg_t` layout.

## Reverse-engineered ABI

Ghidra programs live under `/Fingerprint` (`fingerprint.default.so`,
`libbauthserver.so`, `libbauthserver` callers, HIDL service, Egis sensor lib).
The stock `fingerprint.default.so` has ELF `.text` at `0x1000` and `.data` at
`0x2000`; Ghidra's image base differs by `0x10000` from ELF vaddrs.

### Module (`HMI`)

Stock `.data` at ELF `0x2008`, size `0x80`:

| Offset | Field | Stock value |
| --- | --- | --- |
| `0x00` | `tag` | `0x48574d54` (`HARDWARE_MODULE_TAG`) |
| `0x04` | `module_api_version` (`u16`) | `0x0300` |
| `0x06` | `hal_api_version` (`u16`) | `0x0100` |
| `0x08` | `id` | `"fingerprint"` (`0x805`) |
| `0x0c` | `name` | `"Demo Fingerprint HAL"` (`0x7f0`) |
| `0x10` | `author` | `"The Android Open Source Project"` (`0x834`) |
| `0x14` | `methods` | pointer to `{ open = 0x1014 }` at `0x2004` |
| `0x18` | `dso` | `0` |
| `0x1c..0x80` | `reserved[25]` | zero |

`module->methods->open(module, id, &device)` (ELF `0x1014`) checks
`device != NULL` (returns `-EINVAL` otherwise), allocates `0x80` bytes, zeros
`+0x0c..0x80`, fills the device table, stores the module pointer at `+0x08`,
calls `ss_fingerprint_open`, and publishes the device pointer.

### Device (`fingerprint_device_t`)

`hw_device_t` is `0x40` bytes. The Samsung device adds a stored notify pointer
at `+0x40` before `set_notify`, unlike AOSP's flat layout, and has 4 tail
reserved words after `request`:

| Offset | Field | Calling convention / notes |
| --- | --- | --- |
| `0x00` | `tag` | `0x48574454` |
| `0x04` | `version` | `0x300` (checked by the HIDL service) |
| `0x08` | `module` | `const hw_module_t *` |
| `0x0c..0x3c` | `reserved[12]` | zero |
| `0x3c` | `close` | `int(hw_device_t *)`; stock calls `ss_fingerprint_close`, frees device, returns `0` (or `-1` for NULL) |
| `0x40` | notify storage | stock `set_notify` saves the callback here |
| `0x44` | `set_notify` | `int(dev, fingerprint_notify_t)` |
| `0x48` | `pre_enroll` | `uint64_t(dev)` |
| `0x4c` | `enroll` | `int(dev, const hw_auth_token_t *, uint32_t gid, uint32_t timeout)` |
| `0x50` | `post_enroll` | `int(dev)` |
| `0x54` | `get_auth_id` | `uint64_t(dev)` |
| `0x58` | `cancel` | `int(dev)` |
| `0x5c` | `enumerate` | `int(dev)` |
| `0x60` | `remove` | `int(dev, uint32_t gid, uint32_t fid)` |
| `0x64` | `set_active_group` | `int(dev, uint32_t gid, const char *store_path)` |
| `0x68` | `authenticate` | `int(dev, uint64_t operation_id, uint32_t gid)` |
| `0x6c` | `request` (`sehRequest`) | `int(dev, uint32_t op, uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len, uint32_t arg)` |
| `0x70..0x80` | reserved tail | zero |

The stock wrapper forwards the calls as follows (verified from thumb
disassembly; AAPCS aligns the 64-bit `operation_id` in `r2:r3`):

- `pre_enroll` -> `ss_fingerprint_pre_enroll()`
- `enroll(hat, gid, timeout)` -> `ss_fingerprint_enroll(hat, gid, timeout)`
- `authenticate(operation_id, gid)` -> `ss_fingerprint_authenticate(operation_id, gid)`
- `request(op, in, in_len, out, out_len, arg)` -> `ss_fingerprint_request(...)`
- `set_notify(notify)` stores `notify` at `dev+0x40` and calls
  `ss_set_notify_callback(notify)`

### Notification message (`fingerprint_msg_t`)

Recovered from the HIDL service's `notify()` dispatch:

| Offset | Field |
| --- | --- |
| `0x00` | `type: i32` |
| `0x04` | padding |
| `0x08` | union start (8-byte aligned in the vendor build) |
| `0x08` | error: `error: u32`; acquired: `acquired_info: u32` |
| `0x08`/`0x0c`/`0x10` | enroll/remove/enumerate: `gid`, `fid`, `remaining` |
| `0x08`/`0x0c`/`0x10` | authenticated: `gid`, `fid`, `hw_auth_token_t` (69 bytes packed) |

Types: `-1` error, `1` acquired, `3` enroll, `4` remove, `5` authenticated,
`6` enumerate. The Rust layout in `fingerprint-hal-core/src/wire.rs` is tested
against these offsets.

### Vendor library (`libbauthserver.so`)

Exports used by the adapter:

```text
ss_fingerprint_open()
ss_fingerprint_close()
ss_fingerprint_pre_enroll() -> u64
ss_fingerprint_enroll(const hw_auth_token_t *, u32 gid, u32 timeout) -> int
ss_fingerprint_post_enroll() -> int
ss_fingerprint_get_auth_id() -> u64
ss_fingerprint_cancel() -> int
ss_fingerprint_enumerate() -> int
ss_fingerprint_remove(u32 gid, u32 fid) -> int
ss_fingerprint_set_active_group(u32 gid, const char *path) -> int
ss_fingerprint_authenticate(u64 operation_id, u32 gid) -> int
ss_fingerprint_request(u32 op, const u8 *in, u32 in_len, u8 *out, u32 out_len, u32 arg) -> int
ss_set_notify_callback(fingerprint_notify_t)
```

`fingerprint-hal-vendor` loads `libbauthserver.so` with `dlopen` (trying the
plain soname and `/vendor/lib/libbauthserver.so`) and resolves all symbols
with `dlsym`. The vendor notify callback has no user-data argument, so the
active `EventSink` is published in a process-global slot while the backend is
open and cleared on close. The callback decodes `fingerprint_msg_t` through
`fingerprint-hal-core::wire`.

### Device/TEE context

- Legacy HIDL service discovers the module with `hw_get_module("fingerprint")`
  and accepts devices whose `version` word is `0x300`.
- Sensor is Egis ET523 at `/dev/esfp0`; low-level capture/matching runs in TEE
  (`libbauthtzcommon.so` / `authhat` QSEECom app), so this workspace keeps the
  vendor `libbauthserver.so` backend for now instead of reimplementing the
  matcher.
- Templates live under
  `/data/vendor/biometrics/fp/User_<id>/User_<id>_<fid>tmpl.dat`.
- The `hw_auth_token_t` is 69 bytes:
  `version:1 || challenge:u64 BE || user_id:u64 BE || authenticator_id:u64 BE ||
  authenticator_type:u32 BE || timestamp:u64 BE || hmac[32]`, with
  `authenticator_type = 2` (`HW_AUTH_BIOMETRIC`).
- The patched `libbauthserver.so`/`libbauthtzcommon.so` now live in
  `android/prebuilt/` and are mounted by this workspace's module hook.

## Android integration and KanaTEE HAT

`android/` now owns the Android-facing integration that used to live in the
legacy `biometrics_fix_sm_j610f` template:

- `TemplateModule/biometrics_fix_sm_j610f/FingerprintHAL/post-fs-data.sh` bind-mounts the Rust
  `fingerprint.default.so` over the stock HAL shim and the patched vendor
  libraries (`libbauthserver.so`, `libbauthtzcommon.so`) over `/vendor/lib/`.
- `TemplateModule/biometrics_fix_sm_j610f/FingerprintHAL/service.sh` restarts `vendor.fps_hal` after KanaTEE is
  ready.
- `android/sepolicy.rule` grants `hal_fingerprint_default` access to the
  KanaTEE control socket.
- `android/prebuilt/` carries the patched SM-J610F vendor libraries.
  `patches/patch_libbauthserver.py` and `patches/patch_libbauthtzcommon.py`
  regenerate them from the matching stock firmware binaries.

The Rust HAL composes `VendorBackend` with `HatProtectedBackend` and
`fingerprint-hal-kana::KanaTeeHat` on Android:

- `enroll()` checks the framework-issued `hw_auth_token_t` against KanaTEE's
  `hat.verify` API.
- `Authenticated` notify events are re-signed through KanaTEE's `hat.resign`
  API, so the framework receives a token signed by the shared KanaTEE HAT key.
- The vendor `libbauthserver.so` stack remains responsible for the physical
  sensor/TEE fingerprint matching; the legacy libraries still bypass the dead
  TEE HAT check on this Knox-tripped device.

The root `Build.sh` builds this workspace and overlays `fingerprint.default.so`,
the patched vendor libraries, hooks, and SELinux rules into the single
`kanatee` module.

## Build and test

Host unit tests (layout, token encoding, event/wire round-trip, service state
machine, mock lifecycle):

```sh
cargo test --workspace
```

ARMv7 device builds (NDK `armv7a-linux-androideabi29-clang`):

```sh
scripts/build-android.sh          # dist/fingerprint.default.so (vendor backend)
scripts/build-android.sh --mock   # dist/fingerprint-mock.so (in-memory backend)
scripts/build-probe.sh            # dist/hal_probe (on-device ABI probe)
```

The probe mirrors the HIDL service's `dlopen`/`HMI`/`open` flow, validates
metadata and device layout, drives `set_notify`/`pre_enroll`/`enroll`/
`authenticate`/`request`/`close`, and checks notifications:

```sh
adb push dist/fingerprint-mock.so dist/hal_probe /data/local/tmp/
adb shell 'chmod 755 /data/local/tmp/hal_probe && \
  /data/local/tmp/hal_probe /data/local/tmp/fingerprint-mock.so'
```

Result on the SM-J610F (API 29): `HAL probe OK (events=4)`.

The vendor build is bind-mounted over
`/vendor/lib/hw/fingerprint.default.so` by the `kanatee` module. On the
SM-J610F (API 29) the fingerprint HIDL service loads the Rust HAL, reports
zero HAL deaths, and opens the Egis ET523 sensor through the patched vendor
backend. A live HAL smoke probe verified KanaTEE `hat.issue` / `hat.verify` /
`hat.resign` and enrollment with a KanaTEE-signed token.

## Next steps

1. Complete an on-device physical-finger enrollment/authentication pass
   (requires touching the sensor) and verify the re-signed biometric token in
   Keymaster/auth flows.
2. If full TZ replacement is desired later, add a native Egis `/dev/esfp0`
   sensor backend (column interrupt via `poll`, ioctl `0x40186b00`) and a
   template matcher behind the existing `FingerprintBackend` contract.
