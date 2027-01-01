# KanaTEE

Software Trusted Execution Environment for the Knox-tripped Samsung Galaxy J6+
(`SM-J610F`, Android 10, armeabi-v7a). Replaces the dead Trustonic/QSEE-backed
KNOX paths (Gatekeeper/PIN, Keymaster/keystore, HAT signing for biometrics)
with a self-contained Rust service.

Design rules follow `Skill/OOPBasic.md`: contracts first, composition over
inheritance, small single-responsibility modules, private state, no God objects.

## Layout

```
KanaTEE/
├── crates/
│   ├── kana-tee-core/          library crate (no Android dependencies)
│   │   └── src/
│   │       ├── crypto/         CryptoProvider contract
│   │       │   ├── mod.rs      trait + HKDF/PBKDF2 derived on top of HMAC
│   │       │   ├── software.rs RustCrypto backend
│   │       │   └── kernel.rs   AF_ALG (kernel crypto) backend + fallback
│   │       ├── sealing.rs      MasterKey, MasterKeyProvider, FileMasterKey,
│   │       │                   Sealer / AesGcmSealer, SealedBlob
│   │       ├── keyring.rs      KeyHierarchy (HKDF purpose subkeys)
│   │       ├── hat.rs          password_handle_t / hw_auth_token_t + signer
│   │       ├── gatekeeper.rs   GateKeeperService / SoftwareGatekeeper + throttle
│   │       ├── keymaster.rs    KeymasterService / SoftwareKeymaster + key store
│   │       ├── api.rs          transport-agnostic JSON request dispatcher
│   │       ├── error.rs        KanaError
│   │       └── hex.rs          hex codec
│   ├── kana-tee-client/        newline-JSON Unix-socket client
│   ├── gatekeeper-hal/         cdylib: legacy Android Gatekeeper HAL
│   │                           (exports HMI, forwards to kanateed)
│   ├── keymaster-hal/          cdylib: legacy Keymaster 2 HAL module
│   │                           (libkeymaster_kana.so, backed by kanateed)
│   ├── keymaster-service/      standalone HIDL 3.0 service binary
│   │                           (registers IKeymasterDevice/<instance>)
│   └── kanateed/               daemon binary: composition root + Unix socket
├── android/
│   ├── kanatee.rc, kanatee.te  init + SELinux draft
│   └── module/                 Magisk/KernelSU module (bind-mounts HAL, starts daemon)
├── scripts/
│   ├── build-android.sh        armv7-linux-androideabi build (NDK clang)
│   ├── package-module.sh       build + assemble dist/kanatee-module
│   └── enable-kernel-afalg.sh  enable CONFIG_CRYPTO_USER_API_* in VaniCho
└── docs/KNOX-analysis.md       Ghidra findings + device evidence
```

## Component wiring

```
KernelCrypto / SoftwareCrypto  ──implements──▶ CryptoProvider
        │
        ├─ FileMasterKey ──▶ MasterKey ──▶ KeyHierarchy ──derive("kana.*.v1")
        │                                        │
        │                       ┌────────────────┼─────────────────┐
        │                  gatekeeper key    HAT key          keymaster key
        │                       │             │                    │
        │            SoftwareGatekeeper ◀─ AuthTokenSigner   AesGcmSealer
        │                       │                                  │
        │                  GateKeeperService              SoftwareKeymaster
        │                       └───────────────┬──────────────────┘
        │                                       ▼
        │                              KanaTeeApi ◀── Unix socket ◀── kanateed
        │                                                               ▲
        └──────────────────────────────────────────────────────────┐    │
                                                                   ▼    │
                        android.hardware.gatekeeper@1.0-service ── libgatekeeper_kana.so
                                                                    (HMI → kanateed)

vendor.kanatee.hardware.keymaster@3.0-service ── dlopen libkeymaster_kana.so (Keymaster 2 HAL)
                                                └─ keymaster2ng::CreateKeymasterDevice
                                                   └─ registerAsService("default")
```

## Current capabilities

- **Crypto**: SHA-256, HMAC-SHA256, HKDF-SHA256, PBKDF2-HMAC-SHA256, AES-256-GCM.
  `KernelCrypto` uses AF_ALG sockets when available and falls back silently to
  `SoftwareCrypto` (rustcrypto) otherwise. Kernel `random` via `getrandom(2)`.
- **Gatekeeper**: AOSP-compatible `password_handle_t` v2 (58 bytes) and
  `hw_auth_token_t` (69 bytes, HMAC over 37 bytes), failure throttling and
  lockout with boot-time clock.
- **Keymaster**: AES-256-GCM and HMAC-SHA256 keys with purpose checks,
  individual files sealed under an HKDF-derived key, atomic writes (0600).
  JSON ops cover random-nonce encrypt/decrypt, raw GCM encrypt/decrypt with a
  caller nonce, HMAC sign/verify, import, delete and delete-all.
- **Keymaster HAL**: `libkeymaster_kana.so` implements the legacy
  `keymaster2_device_t` ABI (`configure`, `generate_key`,
  `get_key_characteristics`, `import_key`, `upgrade_key`, `delete_key`,
  `delete_all_keys`, `begin`, `update`, `finish`, `abort`) and forwards key
  material/crypto to `kanateed`.
- **Keymaster HIDL service**: **`vendor.kanatee.hardware.keymaster@3.0-service`**
  (init name `vendor.kanatee.keymaster-3-0`) is a standalone Rust binary that
  loads `libkeymaster_kana.so`, wraps it with the platform's
  `keymaster2ng::CreateKeymasterDevice`, and registers
  `android.hardware.keymaster@3.0::IKeymasterDevice/default` without patching
  the stock `android.hardware.keymaster@3.0-impl.so`.
- **Client library**: `KanaTeeClient` speaks the newline-delimited JSON protocol
  over the Unix socket (timeouts, hex helpers, service-error mapping).
- **Gatekeeper HAL**: `libgatekeeper_kana.so` exports the 32-bit AOSP `HMI`
  module and `gatekeeper_device_t` methods (`enroll`, `verify`, `delete_user`,
  `delete_all_users`), allocates outputs with `malloc` for framework `free()`.
- **Daemon**: `kanateed` serves JSON over a 0600 (Android: 0660 root:system)
  Unix socket, supports `--state-dir`, `--socket`, `--selftest`, `--version`.
- **Packaging**: `scripts/package-module.sh` produces `dist/kanatee-module/`
  with `post-fs-data.sh` (bind-mount HAL over `gatekeeper.mdfpp.so`) and
  `service.sh` (start daemon, restart gatekeeper service).

## Build & test

```sh
cd /home/yamada/CODE/OprekJ6/SM-J610F-Biometrics/KanaTEE
cargo test --workspace                 # 14 tests (11 core, 2 client, 1 HAL)
cargo run -p kanateed -- --selftest    # end-to-end enroll/verify + key roundtrip
./scripts/build-android.sh             # armv7 binaries + libgatekeeper_kana.so
./scripts/package-module.sh            # dist/kanatee-module/
```

Verified on the SM-J610F (Android 10): `kanateed --selftest` passes and a
native harness calling the Gatekeeper HAL over `dlopen` completes
enroll → verify(correct) → verify(wrong rejected) → delete → close.

## Daemon protocol (JSON lines)

```json
{"op":"ping"}
{"op":"gatekeeper.enroll","uid":0,"password_hex":"31323334"}
{"op":"gatekeeper.verify","uid":0,"challenge":42,"handle_hex":"...","password_hex":"31323334"}
{"op":"gatekeeper.delete_user","uid":0}
{"op":"gatekeeper.delete_all"}
{"op":"keymaster.generate","algorithm":"aes256gcm","purposes":["encrypt","decrypt"]}
{"op":"keymaster.encrypt","key_id":"...","aad_hex":"","plaintext_hex":"..."}
{"op":"keymaster.decrypt","key_id":"...","aad_hex":"","ciphertext_hex":"..."}
{"op":"keymaster.sign","key_id":"...","data_hex":"..."}
{"op":"keymaster.verify","key_id":"...","data_hex":"...","signature_hex":"..."}
{"op":"keymaster.encrypt_raw","key_id":"...","nonce_hex":"...","aad_hex":"","plaintext_hex":"..."}
{"op":"keymaster.decrypt_raw","key_id":"...","nonce_hex":"...","aad_hex":"","ciphertext_hex":"..."}
{"op":"keymaster.import","algorithm":"aes256gcm","purposes":["encrypt","decrypt"],"key_hex":"..."}
{"op":"keymaster.delete","key_id":"..."}
{"op":"keymaster.delete_all"}
```

Every response is `{"ok":true,...}` or `{"ok":false,"error":"..."}`.

## Keymaster naming and verification

- Service binary: `vendor.kanatee.hardware.keymaster@3.0-service`
- Init service name: `vendor.kanatee.keymaster-3-0`
- Legacy HAL module: `/vendor/lib/libkeymaster_kana.so` (or module directory)
- Registered HIDL name: `android.hardware.keymaster@3.0::IKeymasterDevice/default`
- The service instance can be overridden with `KANATEE_KEYMASTER_INSTANCE`
  (useful for safe testing, e.g. `kana_test`) and the HAL module path with
  `KANATEE_KEYMASTER_MODULE`.

Verified on the SM-J610F (Android 10) with a temporary `kanateed` state dir:

- Standalone service loaded `libkeymaster_kana.so`, wrapped it with
  `libkeymaster3device.so`, registered `IKeymasterDevice/kana_test`, and was
  visible in `lshal`.
- An on-device C probe drove the legacy Keymaster 2 HAL through configure →
  AES-256-GCM generate → begin/update/finish encrypt → begin/finish decrypt →
  delete-all → close successfully against `kanateed`.

The live `vendor.keymaster-3-0` service was left untouched during validation.
The module's `service.sh` now contains the draft handoff that stops the stock
service, starts the KanaTEE service, and restarts `keystore`; install it only
after verifying SELinux rules with `dmesg | grep avc`.

## Next milestones

1. **Keymaster completeness**: asymmetric RSA/ECDSA, attestation, import/export
   formats, persistent operation/access-control policy, and HAT auth-token
   enforcement (currently auth-token tags are recorded but not enforced).
2. **Biometric HAT integration**: expose `hat.issue` / `hat.verify` in the
   KanaTEE API and route fingerprint/face HAT authority through KanaTEE so the
   HALs no longer depend on the broken TEE HAT path.
3. **Install on device**: push `dist/kanatee-module/`, verify SELinux rules
   against `dmesg | grep avc`, confirm `gatekeeper.mdfpp.so` bind mount, and
   exercise lock-screen credential creation with the standalone Keymaster
   service active.
4. **Kernel AF_ALG**: `scripts/enable-kernel-afalg.sh` + rebuild VaniCho boot
   image so hashing/HMAC run in-kernel (AES-GCM still needs `algif_aead`).

## Known caveats

- `android/module/sepolicy.rule` is a draft: the exact domain of `kanateed`
  under KernelSU/Magisk and the resulting socket label must be checked on device.
- The Gatekeeper HAL currently connects per call and has no persistent failure
  counter across daemon restarts (in-memory throttle resets with the process).
- The Keymaster HAL currently supports AES-256-GCM and HMAC-SHA256; RSA/EC,
  attestation and symmetric export return unsupported errors. The standalone
  HIDL service has not yet been made the live default service on the device.
