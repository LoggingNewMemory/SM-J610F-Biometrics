use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use subtle::ConstantTimeEq;

use crate::crypto::CryptoProvider;
use crate::error::{KanaError, Result};
use crate::hat::{AuthTokenSigner, HwAuthToken, PasswordHandle, HANDLE_VERSION, HW_AUTH_PASSWORD};
use crate::sealing::MasterKey;

/// Time source so throttling can be tested deterministically.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
        if rc != 0 {
            return 0;
        }
        (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
    }
}

#[derive(Clone, Copy, Debug)]
pub struct GatekeeperPolicy {
    pub max_failures: u32,
    pub timeout_ms: u64,
}

impl Default for GatekeeperPolicy {
    fn default() -> Self {
        Self {
            max_failures: 5,
            timeout_ms: 30_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyOutcome {
    pub token: HwAuthToken,
    pub request_reenroll: bool,
}

pub trait GateKeeperService: Send + Sync {
    fn enroll(
        &self,
        uid: u32,
        current: Option<(&PasswordHandle, &[u8])>,
        desired_password: &[u8],
    ) -> Result<PasswordHandle>;

    fn verify(
        &self,
        uid: u32,
        challenge: u64,
        handle: &PasswordHandle,
        password: &[u8],
    ) -> Result<VerifyOutcome>;

    fn delete_user(&self, uid: u32) -> Result<()>;

    fn delete_all_users(&self) -> Result<()>;
}

#[derive(Debug, Default)]
struct FailureState {
    fail_count: u32,
    last_failure_ms: u64,
}

/// Software Gatekeeper backed by KanaTEE keys.
pub struct SoftwareGatekeeper {
    crypto: Arc<dyn CryptoProvider>,
    signing_key: MasterKey,
    tokens: AuthTokenSigner,
    clock: Arc<dyn Clock>,
    policy: GatekeeperPolicy,
    state: Mutex<HashMap<u32, FailureState>>,
}

impl SoftwareGatekeeper {
    pub fn new(
        crypto: Arc<dyn CryptoProvider>,
        signing_key: MasterKey,
        hat_key: MasterKey,
        clock: Arc<dyn Clock>,
        policy: GatekeeperPolicy,
    ) -> Self {
        let tokens = AuthTokenSigner::new(crypto.clone(), hat_key);
        Self {
            crypto,
            signing_key,
            tokens,
            clock,
            policy,
            state: Mutex::new(HashMap::new()),
        }
    }

    fn compute_signature(&self, handle: &PasswordHandle, password: &[u8]) -> Result<[u8; 32]> {
        let input = handle.signing_input(password);
        self.crypto.hmac_sha256(self.signing_key.expose(), &input)
    }

    fn signature_matches(&self, handle: &PasswordHandle, password: &[u8]) -> Result<bool> {
        let expected = self.compute_signature(handle, password)?;
        Ok(bool::from(expected.ct_eq(&handle.signature)))
    }

    fn random_u64(&self) -> Result<u64> {
        let mut bytes = [0u8; 8];
        self.crypto.fill_random(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Returns retry delay when currently locked out.
    fn lockout_remaining(&self, uid: u32, now_ms: u64) -> Option<u64> {
        let state = self.state.lock().unwrap();
        let record = state.get(&uid)?;
        if record.fail_count < self.policy.max_failures {
            return None;
        }
        let elapsed = now_ms.saturating_sub(record.last_failure_ms);
        if elapsed < self.policy.timeout_ms {
            Some(self.policy.timeout_ms - elapsed)
        } else {
            None
        }
    }

    fn record_failure(&self, uid: u32, now_ms: u64) -> u32 {
        let mut state = self.state.lock().unwrap();
        let record = state.entry(uid).or_default();
        if now_ms.saturating_sub(record.last_failure_ms) >= self.policy.timeout_ms {
            record.fail_count = 0;
        }
        record.fail_count = record.fail_count.saturating_add(1);
        record.last_failure_ms = now_ms;
        self.policy.max_failures.saturating_sub(record.fail_count)
    }

    fn reset_failures(&self, uid: u32) {
        self.state.lock().unwrap().remove(&uid);
    }
}

impl GateKeeperService for SoftwareGatekeeper {
    fn enroll(
        &self,
        uid: u32,
        current: Option<(&PasswordHandle, &[u8])>,
        desired_password: &[u8],
    ) -> Result<PasswordHandle> {
        if desired_password.is_empty() {
            return Err(KanaError::InvalidInput("password must not be empty"));
        }

        let user_id = match current {
            Some((handle, current_password)) => {
                if handle.version != HANDLE_VERSION {
                    return Err(KanaError::Unsupported(
                        "unsupported password handle version",
                    ));
                }
                if !self.signature_matches(handle, current_password)? {
                    return Err(KanaError::AuthFailed {
                        attempts_remaining: 0,
                    });
                }
                handle.user_id
            }
            None => {
                let sid = self.random_u64()?;
                if sid == 0 {
                    ((uid as u64) << 32) | 0x5a5a_a5a5
                } else {
                    sid
                }
            }
        };

        let mut handle = PasswordHandle {
            version: HANDLE_VERSION,
            user_id,
            flags: 0,
            salt: self.random_u64()?,
            signature: [0u8; 32],
            // Handles are issued through the Gatekeeper HAL. `gatekeeperd`
            // routes verification back to the HAL only when this flag is set;
            // otherwise it treats the handle as legacy software Gatekeeper and
            // bypasses KanaTEE, causing verify to fail.
            hardware_backed: true,
        };
        handle.signature = self.compute_signature(&handle, desired_password)?;
        self.reset_failures(uid);
        Ok(handle)
    }

    fn verify(
        &self,
        uid: u32,
        challenge: u64,
        handle: &PasswordHandle,
        password: &[u8],
    ) -> Result<VerifyOutcome> {
        let now = self.clock.now_ms();
        if let Some(retry_after_ms) = self.lockout_remaining(uid, now) {
            return Err(KanaError::LockedOut { retry_after_ms });
        }
        if handle.version != HANDLE_VERSION {
            return Err(KanaError::Unsupported(
                "unsupported password handle version",
            ));
        }

        if !self.signature_matches(handle, password)? {
            let attempts_remaining = self.record_failure(uid, now);
            return Err(KanaError::AuthFailed { attempts_remaining });
        }

        self.reset_failures(uid);
        let token = self
            .tokens
            .issue(HW_AUTH_PASSWORD, challenge, handle.user_id, 0, now)?;
        Ok(VerifyOutcome {
            token,
            request_reenroll: false,
        })
    }

    fn delete_user(&self, uid: u32) -> Result<()> {
        self.reset_failures(uid);
        Ok(())
    }

    fn delete_all_users(&self) -> Result<()> {
        self.state.lock().unwrap().clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SoftwareCrypto;

    struct FixedClock(Mutex<u64>);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            *self.0.lock().unwrap()
        }
    }
    impl FixedClock {
        fn advance(&self, ms: u64) {
            *self.0.lock().unwrap() += ms;
        }
    }

    fn service(clock: Arc<FixedClock>) -> SoftwareGatekeeper {
        let crypto: Arc<dyn CryptoProvider> = Arc::new(SoftwareCrypto::new());
        SoftwareGatekeeper::new(
            crypto,
            MasterKey::from_bytes([11u8; 32]),
            MasterKey::from_bytes([22u8; 32]),
            clock,
            GatekeeperPolicy {
                max_failures: 2,
                timeout_ms: 1_000,
            },
        )
    }

    #[test]
    fn enroll_verify_and_update_password() {
        let clock = Arc::new(FixedClock(Mutex::new(100)));
        let gk = service(clock);

        let handle = gk.enroll(0, None, b"1234").unwrap();
        assert!(handle.hardware_backed);
        let outcome = gk.verify(0, 77, &handle, b"1234").unwrap();
        assert_eq!(outcome.token.challenge, 77);
        assert_eq!(outcome.token.authenticator_type, HW_AUTH_PASSWORD);

        let updated = gk.enroll(0, Some((&handle, b"1234")), b"5678").unwrap();
        assert!(gk.verify(0, 1, &updated, b"5678").is_ok());
        assert!(gk.verify(0, 1, &updated, b"1234").is_err());
    }

    #[test]
    fn throttles_after_max_failures_then_recovers() {
        let clock = Arc::new(FixedClock(Mutex::new(100)));
        let gk = service(clock.clone());
        let handle = gk.enroll(0, None, b"1234").unwrap();

        assert!(matches!(
            gk.verify(0, 1, &handle, b"wrong"),
            Err(KanaError::AuthFailed {
                attempts_remaining: 1
            })
        ));
        assert!(matches!(
            gk.verify(0, 1, &handle, b"wrong"),
            Err(KanaError::AuthFailed {
                attempts_remaining: 0
            })
        ));
        assert!(matches!(
            gk.verify(0, 1, &handle, b"1234"),
            Err(KanaError::LockedOut { .. })
        ));

        clock.advance(1_001);
        assert!(gk.verify(0, 1, &handle, b"1234").is_ok());
    }
}
