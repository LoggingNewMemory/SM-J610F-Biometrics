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
```

## Current capabilities

- **Crypto**: SHA-256, HMAC-SHA256, HKDF-SHA256, PBKDF2-HMAC-SHA256, AES-256-GCM.
  `KernelCrypto` uses AF_ALG sockets when available and falls back silently to
  `SoftwareCrypto` (rustcrypto) otherwise. Kernel `random` via `getrandom(2)`.
- **Gatekeeper**: AOSP-compatible `password_handle_t` v2 (58 bytes) and
  `hw_auth_token_t` (69 bytes, HMAC over 37 bytes), failure throttling and
  lockout with boot-time clock.
- **Keymaster subset**: AES-256-GCM and HMAC-SHA256 keys with purpose checks,
  individual files sealed under an HKDF-derived key, atomic writes (0600).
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
{"op":"keymaster.delete","key_id":"..."}
```

Every response is `{"ok":true,...}` or `{"ok":false,"error":"..."}`.

## Next milestones

1. **Keymaster HIDL bridge**: implement Keymaster 2/3 protocol or wire a thin
   shim so `android.hardware.keymaster@3.0-service` uses KanaTEE keys instead of
   the AOSP software fallback (largest remaining KanaTEE piece).
2. **Biometric HAT integration**: rebuild `libbauthtzcommon.so` (`BAuth_Hat_OP`,
   `BAuth_GetK_From_KM`) in Rust against KanaTEE's HAT signer/keys so the
   fingerprint path no longer needs the TA-side bypass; then touch `faced`.
3. **Install on device**: push `dist/kanatee-module/`, verify SELinux rules
   against `dmesg | grep avc`, confirm `gatekeeper.mdfpp.so` bind mount.
4. **Kernel AF_ALG**: `scripts/enable-kernel-afalg.sh` + rebuild VaniCho boot
   image so hashing/HMAC run in-kernel (AES-GCM still needs `algif_aead`).
5. **Keymaster enhancements**: asymmetric attestation, RSA/ECDSA, key
   characteristics, import/export, persistent throttle/delete state.

## Known caveats

- `android/module/sepolicy.rule` is a draft: the exact domain of `kanateed`
  under KernelSU/Magisk and the resulting socket label must be checked on device.
- The Gatekeeper HAL currently connects per call and has no persistent failure
  counter across daemon restarts (in-memory throttle resets with the process).
- The Keymaster service is a subset; Android's `keystore` still uses the stock
  AOSP software keymaster fallback until milestone 1 lands.
