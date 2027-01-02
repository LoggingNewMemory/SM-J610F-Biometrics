# FaceHAL

Rust replacement for the legacy Samsung face-unlock HAL
(`/system/lib/hw/face.default.so`) loaded by `/system/bin/faced` on the
Knox-tripped SM-J610F (Android 10 / API 29, armeabi-v7a).

The workspace implements the exact legacy HAL ABI recovered from the stock
binary, a clean platform-independent domain layer, and a runtime adapter for
the system `libFaceService.so` (`ss_face_*`) stack that is currently functional
on the device.

## Workspace

| Crate | Responsibility |
| --- | --- |
| `crates/face-hal-core` | Platform-free contracts, state machine, mock backend, HAT token type, and the C-layout notification message. |
| `crates/face-hal-vendor` | `FaceBackend` adapter that resolves and calls `libFaceService.so` (`ss_face_*`) at runtime. |
| `crates/face-hal-kana` | `HatAuthority` adapter over KanaTEE's JSON socket (`hat.verify`, `hat.resign`). |
| `crates/face-hal-abi` | `cdylib` exporting `HMI` (`hw_module_t`) and the Samsung `face_device_t` callback table; composes vendor backend with `HatProtectedBackend`. |

### Design

The HAL follows the repository's OOP rules:

- `FaceBackend` is the narrow contract for the engine behind the HAL (`open`,
  `close`, `set_notify`, `pre_enroll`, `enroll`, `post_enroll`,
  `get_authenticator_id`, `cancel`, `enumerate`, `cancel_enumeration`,
  `remove`, `set_active_group`, `authenticate`, `request`,
  `process_front_image`). The mock backend, vendor backend, and a future
  native sensor/matcher backend all implement it.
- `EventSink` / `Notifier` invert the dependency: backends emit `FaceEvent`s
  and never know about the Android callback struct.
- `FaceService` owns lifecycle and input validation; callers always go through
  it instead of manipulating backend state directly.
- `HwAuthToken` encapsulates the packed 69-byte `hw_auth_token_t` and keeps
  big-endian field access in one place.
- `wire::encode_event` / `wire::decode_event` are the only translation points
  between Rust events and the C `face_msg_t` layout. `EncodedEvent` owns the
  optional wrapped-object buffer while the callback is running.

## Reverse-engineered ABI

Ghidra programs live under `/Face` (`face.default.so`, `libFaceService.so`,
`faced`, `vendor.samsung.hardware.biometrics.face@1.0.so`,
`libsecfr_engine.so`). Ghidra's image base differs by `0x10000` from ELF
vaddrs.

### Stack

- `system/bin/faced` runs as `system` from `late_start` and registers the
  `com.samsung.android.bio.face.IFaceDaemon` binder service. It owns the
  legacy HAL device.
- `face.default.so` (`HWMT` module id `face`, device version `0x200`) is a
  thin shim over `libFaceService.so`.
- `libFaceService.so` owns `FaceService` / `FaceServiceStorage` /
  `FaceServiceCallback` and exports the C `ss_face_*` wrappers.
- `libsecfr_engine.so` performs camera/TEE work and links
  `libQSEEComAPI_system.so`; it exports `sec_fr_engine_*`,
  `AuthHat_SessionOpen` / `AuthHat_SessionClose`, and uses the `authhat`
  QSEECom path. That TEE path is out of scope for this step, which is why the
  vendor `libFaceService.so` backend is retained.

### Module (`HMI`)

Stock `.data` at ELF `0x4008`, size `0x80`:

| Offset | Field | Stock value |
| --- | --- | --- |
| `0x00` | `tag` | `0x48574d54` (`HARDWARE_MODULE_TAG`) |
| `0x04` | `module_api_version` (`u16`) | `0x0200` |
| `0x06` | `hal_api_version` (`u16`) | `0x0100` |
| `0x08` | `id` | `"face"` (`0x28a8`) |
| `0x0c` | `name` | `"Samsung Face Recognition HAL"` (`0x28ad`) |
| `0x10` | `author` | `"The Android Open Source Project"` (`0x28ca`) |
| `0x14` | `methods` | pointer to `{ open = 0x0b45 }` at `0x4004` |
| `0x18` | `dso` | `0` |
| `0x1c..0x80` | `reserved[25]` | zero |

`faced` calls `hw_get_module("face", &module)`, then
`module->methods->open(module, NULL, &device)`. The stock `open` returns
`-EINVAL` if `&device` is NULL, allocates `0x88` bytes, fills the device table,
stores the module pointer at `+0x08`, and calls `ss_face_open()`.

### Device (`face_device_t`)

`hw_device_t` is `0x40` bytes. The Samsung face device is `0x88` bytes with a
stored notify pointer at `+0x40` (stock `set_notify` writes it there and
`faced` verifies the stored pointer equals its callback):

| Offset | Field | Calling convention / notes |
| --- | --- | --- |
| `0x00` | `tag` | `0x48574454` |
| `0x04` | `version` | `0x200` (`faced` logs a warning unless this is `0x200`) |
| `0x08` | `module` | `const hw_module_t *` |
| `0x0c..0x3c` | `reserved[12]` | zero |
| `0x3c` | `close` | `int(hw_device_t *)`; stock calls `ss_face_close`, frees device, returns `0` (or `-1` for NULL) |
| `0x40` | notify storage | callback pointer written by `set_notify` |
| `0x44` | `set_notify` | `int(dev, face_notify_t)` |
| `0x48` | `pre_enroll` | `uint64_t(dev)` (returns the challenge) |
| `0x4c` | `enroll` | `int(dev, const hw_auth_token_t *hat, uint32_t gid, uint32_t timeout, uint32_t flag)` |
| `0x50` | `post_enroll` | `int(dev)` |
| `0x54` | `get_auth_id` | `uint64_t(dev)` |
| `0x58` | `cancel` | `int(dev)` |
| `0x5c` | `enumerate` | `int(dev)` |
| `0x60` | `cancelEnumeration` | `int(dev)` |
| `0x64` | `remove` | `int(dev, uint32_t gid, uint32_t fid)` |
| `0x68` | `set_active_group` | `int(dev, uint32_t gid, const char *store_path)` |
| `0x6c` | `authenticate` | `int(dev, uint64_t operation_id, uint32_t gid, uint32_t secure_level, const uint8_t *data, uint32_t data_len)` |
| `0x70` | `request` | `int(dev, uint32_t cmd, uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len, uint32_t arg)` |
| `0x74` | `processFrontImage` | `int(dev, const uint8_t *data, int data_len, int width, int height, int rotation, int format)` |
| `0x78..0x88` | reserved tail | zero |

AAPCS notes confirmed from the stock shim:

- `authenticate` passes `operation_id` in `r2:r3` (skipping `r1` for 8-byte
  alignment); `gid`, `secure_level`, `data`, `data_len` follow on the stack.
- `enroll` takes `hat` in `r1`, `gid` in `r2`, `timeout` in `r3`, `flag` on
  the stack. `hat` may be NULL when `flag == 1` (interim enrollment).
- `request` and `processFrontImage` forward their parameters one-to-one to
  `ss_face_request` / `ss_face_processFrontImage` without `dev`.
- `processFrontImage` vendor code fixes engine dimensions to 640x480 and only
  consumes `rotation` and `format` from the metadata; the HAL still exposes
  the full signature.

### Notification message (`face_msg_t`)

Recovered from `FaceServiceCallback` (`sendError`, `sendAcquired`,
`sendTemplateEnrolling`, `sendRemoved`, `sendAuthenticated`,
`sendBroadCastEvent`, `sendonEnumerate`) and `faced`'s
`FaceDaemonProxy::hal_notify_callback`:

| Offset | Field |
| --- | --- |
| `0x00` | `type: i32` |
| `0x04` | padding |
| `0x08` | union start |
| `-1` | error: `error u32` at `+0x08` |
| `1` | acquired: `acquired_info u32` at `+0x08` |
| `3` | enrolling: `gid u32 +0x08`, `fid u32 +0x0c`, `progress u32 +0x10`, padding `+0x14`, `timestamp u64 +0x18` |
| `4` | removed: `gid u32 +0x08`, `fid u32 +0x0c` |
| `5` | authenticated: `gid +0x08`, `fid +0x0c`, `hw_auth_token_t` (69 bytes) `+0x10`, padding to `+0x58`, `wrapped_object ptr +0x58`, `wrapped_object_length u32 +0x5c` |
| `6` | broadcast: `face_broadcast_event u32 +0x08` (`1` = authentication start, `2` = stop) |
| `7` | enumerated: `gid +0x08`, `fid +0x0c`, `remaining +0x10` |

The overall message is `0x60` bytes on 32-bit ARM. `faced` reads the wrapped
object pointer/length immediately inside the callback, so the Rust wire layer
copies wrapped bytes into a `Vec` during decode and keeps an encoded `Vec`
alive until the callback returns.

### Vendor library (`libFaceService.so`)

Exports used by the adapter:

```text
ss_face_open() -> int
ss_face_close() -> int
ss_face_pre_enroll() -> u64
ss_face_enroll(const hw_auth_token_t *, u32 gid, u32 timeout, u32 flag) -> int
ss_face_post_enroll() -> int
ss_face_get_auth_id() -> u64
ss_face_cancel() -> int
ss_face_enumerate() -> int
ss_face_cancelEnumeration() -> int
ss_face_remove(u32 gid, u32 fid) -> int
ss_face_set_active_group(u32 gid, const char *path) -> int
ss_face_authenticate(u64 operation_id, u32 gid, u32 secure_level, const u8 *data, u32 data_len) -> int
ss_face_request(u32 cmd, const u8 *in, u32 in_len, u8 *out, u32 out_len, u32 arg) -> int
ss_face_processFrontImage(const u8 *data, int data_len, int width, int height, int rotation, int format) -> int
ss_set_notify_callback(face_notify_t)
```

`face-hal-vendor` loads `libFaceService.so` with `dlopen` (trying the plain
soname and `/system/lib/libFaceService.so`) and resolves all symbols with
`dlsym`. The vendor notify callback has no user-data argument, so the active
`EventSink` is published in a process-global slot while the backend is open
and cleared on close.

`FaceService::request` command values recovered from the switch table:

| Value | Meaning |
| --- | --- |
| `0x0b` | enumerate face IDs into the output buffer (one byte per entry, bounded by `out_len`) |
| `0x0c` | `SEC_FR_REQUEST_SESSION_OPEN` |
| `0x0d` | `SEC_FR_REQUEST_IS_SESSION_CLOSED` (returns 1 when engine state is 0) |
| `0x0e` | `SEC_FR_REQUEST_SESSION_CLOSE` |
| `0x0f` | `SEC_FR_REQUEST_MIGRATE_INTERIM_TEMPLATE` |
| `0x10` | `SEC_FR_REQUEST_UPDATE_SECUREID` |
| `0x3ec` | `SEC_FR_REQUEST_GET_CPU_FREQ` |

### Storage and TEE context

- `FaceServiceStorage` stores per-face templates as `<store_path>/<fid>tmpl.dat`,
  secure user id as `<store_path>/sid.dat`, and interim enroll data as
  `<store_path>/.<id>intm.dat`. Enrolled face IDs are numeric prefixes of
  `*tmpl.dat` entries in the store directory.
- `FaceService::enroll` requires `gid == mActiveGroup`, `flag <= 1`, a non-NULL
  HAT when `flag == 0`, and a valid store path. `authenticate` requires the same
  active group and sends an error event (`0x3ec`) when no templates exist.
- `hw_auth_token_t` is 69 bytes, identical to the fingerprint/Gatekeeper token:
  `version:1 || challenge:u64 BE || user_id:u64 BE || authenticator_id:u64 BE ||
  authenticator_type:u32 BE || timestamp:u64 BE || hmac[32]`, with
  `authenticator_type = 2` (`HW_AUTH_BIOMETRIC`).
- Engine state machine in `FaceService`: `0x870` mode (`1` enroll, `2`
  interim enroll, `3` authenticate), `0x874` engine-open flag, `0x86c`
  consecutive no-match count (5 triggers a failed authentication callback).

## Build and test

Host unit tests (layout, token encoding, event/wire round-trip, service state
machine, mock lifecycle):

```sh
cargo test --workspace
```

ARMv7 device builds (NDK `armv7a-linux-androideabi29-clang`):

```sh
scripts/build-android.sh          # dist/face.default.so (vendor backend)
scripts/build-android.sh --mock   # dist/face-mock.so (in-memory backend)
scripts/build-probe.sh            # dist/face_probe (on-device ABI probe)
```

The probe mirrors `faced`'s `dlopen`/`HMI`/`open` flow, validates module and
device metadata, verifies the stored callback at `dev+0x40`, drives
`pre_enroll`, `set_active_group`, `enroll` + `processFrontImage`,
`authenticate` + `processFrontImage`, `enumerate`, `request`, `cancel`, and
`close`:

```sh
adb push dist/face-mock.so dist/face_probe /data/local/tmp/
adb shell 'chmod 755 /data/local/tmp/face_probe && \
  /data/local/tmp/face_probe /data/local/tmp/face-mock.so'
```

Observed result on the SM-J610F (API 29):

```text
HMI tag=0x48574d54 module_api=0x0200 hal_api=0x0100 id=face name=KanaTEE Face HAL
device tag=0x48574454 version=0x200
pre_enroll=1
notify type=3
enroll gid=0 fid=1 progress=100 timestamp=0
notify type=1
notify type=5
auth gid=0 fid=1 token_version=0 challenge=42 wrapped_len=12
notify type=7
FACE HAL probe OK (events=4)
```

## Android integration and KanaTEE HAT

`android/` owns the Android-facing integration for the `kanatee` module:

- `TemplateModule/biometrics_fix_sm_j610f/FaceHAL/post-fs-data.sh` bind-mounts the Rust `face.default.so` over
  `/system/lib/hw/face.default.so`, the patched
  `android/prebuilt/libsecfr_engine.so` over `/system/lib/libsecfr_engine.so`,
  and the patched `android/prebuilt/libFaceService.so` over
  `/system/lib/libFaceService.so`.
- `TemplateModule/biometrics_fix_sm_j610f/FaceHAL/service.sh` restarts `faced` after KanaTEE is ready.
- `android/sepolicy.rule` grants `faced` access to KanaTEE's control socket.
- `patches/patch_libsecfr_engine.py` regenerates the patched
  `libsecfr_engine.so` from the matching stock firmware binary.
- `patches/patch_libFaceService.py` regenerates the patched
  `libFaceService.so`; it redirects authentication initialization to the
  interim-enroll command so the TA's expected user id matches the interim
  template.

The Rust HAL composes `VendorBackend` with `HatProtectedBackend` and
`face-hal-kana::KanaTeeHat` on Android:

- `enroll()` verifies the framework-issued `hw_auth_token_t` through KanaTEE's
  `hat.verify` API.
- `Authenticated` notify events are re-signed through KanaTEE's `hat.resign`
  API so `faced` receives a token signed by the shared KanaTEE HAT key.
- The vendor `libFaceService.so` / `libsecfr_engine.so` stack remains the
  camera and TEE face-matcher backend. The patched `libsecfr_engine.so`
  redirects normal `sec_fr_engine_init_enroll()` to the vendor's interim-enroll
  command, which does not require the dead Knox TEE HAT token. The patched
  `libFaceService.so` initializes authentication through the same interim path
  so the TA's expected user id matches the interim template. KanaTEE remains
  the normal-world HAT authority for framework tokens and authentication
  tokens.

The root `Build.sh` builds this workspace and overlays `face.default.so`,
`libsecfr_engine.so`, `libFaceService.so`, hooks, and SELinux rules into the
single `kanatee` module.

## Next steps

1. Complete an on-device physical-face enrollment/authentication pass and
   verify the re-signed face token in Keymaster/auth flows.
2. If full TEE replacement is desired later, add an Egis/camera frame and
   matcher backend behind `FaceBackend` instead of delegating to
   `libFaceService.so`.
