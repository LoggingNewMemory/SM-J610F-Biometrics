# KNOX / eFuse failure analysis (SM-J610F, build J610FXXS8CVK1)

Loaded into Ghidra project `J6Oprek`, folder `/KNOX` (ARM 32-bit EABI5):

| Binary | Recovered functions | Role |
|---|---|---|
| `libknox_km.so` | 113 | SDP/SKMM v2 KEK creation/verification (`CreateKEK*`, `VerifyKEK*`, `ChangePwdAndGetDEK*`, payload I/O under `/data/system/users/<id>/KEK_*`) |
| `libknox_keyutils.so` | 23 | Tiny KNOX key add/search helper |
| `libknox_encryption.so` | 223 | KNOX file encryption layer |
| `libknox_filemanager.so` | 475 | KNOX secure file manager |
| `libskeymaster.so` | 540 | Samsung Keymaster DB/operations (`knox_secure_db.cpp`, `SKeymasterOperation`, SOD params) |
| `libskeymaster3device.so` | 208 | SKeymaster3Device HIDL Keymaster 3/4 device |
| `libkeymaster3device.so` (vendor) | 1055 | AOSP Keymaster 3 device helpers |
| `libgatekeeper.so` | 90 | Gatekeeper protocol (Enroll/Verify/MintAuthToken/Throttle) |
| `libbauthtzcommon.so` | 145 | Biometric auth ↔ QSEE TA bridge (`BAuth_Hat_OP`, `BAuth_GetK_From_KM`, `BAuth_Enroll_*`, `BAuth_Identify_*`) |
| `libTeeClient.so` | 1850 | Trustonic TEE client (GPD) |
| `vendor.trustonic.tee@1.0.so` | 858 | Trustonic `ITee` / `ITuiCallback` HIDL HAL |
| `libtlc_tz_keystore.so` | 160 | TLC/TZ keystore wrap/unwrap + FIPS paths |

## What the device actually shows

- `ro.boot.warranty_bit = 1` and `ro.vendor.boot.warranty_bit = 1` → Knox warranty fuse blown.
- `security.securehw.available = false`, `security.securenvm.available = false`.
- `vendor.gatekeeper-1-0` loads `/vendor/lib/hw/gatekeeper.mdfpp.so`, which talks to
  the QSEE TrustZone TA (`libQSEEComAPI.so`, `/dev/qseecom`) from Samsung's
  `skeymaster/v2.0/gatekeeper_mdfpp` tree.
- `gatekeeperd` verify history (`dumpsys android.service.gatekeeper.IGateKeeperService`)
  records `verify: ret=-1` repeatedly for UID 0 while `enroll` returned `ret=0`:
  the lockscreen PIN verification path is failing inside the MDFPP TEE path.
- Fingerprint: `fingerprint.default.so` → `libbauthserver.so` → `libbauthtzcommon.so`
  → QSEE TA. The TA rejects the Hardware Auth Token (HAT) when the fuse is blown:
  `BAuth_Hat_OP fail rv : 28` / `return value from qsapp is wrong : 28`.
  Sensor itself is live (`/dev/esfp0`, Egis ET523, calibration pass).
- Face: `faced` runs, `face.default.so` → `libFaceService.so` → `libsecfr_engine.so`
  → `libQSEEComAPI_system.so` (`mdfpp`), so face unlock depends on the same
  broken MDFPP/keymaster state for unlock auth.
- Note: `/vendor/lib/libbauthtzcommon.so` and `/vendor/lib/hw/android.hardware.keymaster@3.0-impl.so`
  pulled from the device are the **patched bind-mounted versions** from the
  `biometrics_fix_sm_j610f` module (timestamps 2026-12-30 22:45). Ghidra shows
  `BAuth_Hat_OP` as a bare `return 0`. Pull stock copies from the firmware image
  if stock control flow is needed.

## Consequence for KanaTEE

The parts KanaTEE must replace in software:

1. **Gatekeeper** — enroll/verify password, throttling, mint `hw_auth_token_t`
   signed with the HAT key (PIN unlock).
2. **HAT signing key** — shared between gatekeeper/keymaster/biometrics so the
   fingerprint HAL no longer needs the dead TEE TA for HAT verification.
3. **Keymaster/keystore** — AES-GCM + HMAC keys, sealed at rest under a root key
   (synthetic-password blobs, keystore blobs).
4. **KNOX/SDP KEK** — optional later: key-wrapping hierarchy above keymaster.

Kernel note: `VaniCho-Kernel-SM-J610F` currently has
`# CONFIG_CRYPTO_USER is not set`, `# CONFIG_CRYPTO_USER_API_HASH is not set`,
`# CONFIG_CRYPTO_USER_API_SKCIPHER is not set`, so AF_ALG is unavailable on the
device until re-enabled (`scripts/enable-kernel-afalg.sh`). `KernelCrypto`
falls back to the in-process RustCrypto backend automatically.
