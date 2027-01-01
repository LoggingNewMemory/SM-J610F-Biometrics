use std::sync::{Arc, Mutex};

use fingerprint_hal_core::{
    FingerprintEvent, FingerprintService, HalError, HatAuthority, HatProtectedBackend,
    HwAuthToken, MockBackend, Notifier,
};

struct FakeAuthority {
    verify_result: bool,
    signed_hmac: [u8; 32],
}

impl HatAuthority for FakeAuthority {
    fn verify(&self, _token: &HwAuthToken) -> Result<bool, HalError> {
        Ok(self.verify_result)
    }

    fn resign(&self, token: &HwAuthToken) -> Result<HwAuthToken, HalError> {
        Ok(HwAuthToken::signed(
            token.challenge(),
            token.user_id(),
            token.authenticator_id(),
            token.authenticator_type(),
            token.timestamp(),
            self.signed_hmac,
        ))
    }
}

#[derive(Default)]
struct Recorder {
    events: Arc<Mutex<Vec<FingerprintEvent>>>,
}
impl Notifier for Recorder {
    fn notify(&self, event: &FingerprintEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

#[test]
fn verifies_enrollment_hat_and_resigns_auth_tokens() {
    let authority = Arc::new(FakeAuthority {
        verify_result: true,
        signed_hmac: [0x77; 32],
    });
    let mut service = FingerprintService::new(Box::new(HatProtectedBackend::new(
        MockBackend::new(),
        authority,
    )));
    service.open().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    service
        .set_notify(Box::new(Recorder {
            events: events.clone(),
        }))
        .unwrap();

    let hat = HwAuthToken::unsigned(1, 0, 0, 1, 0);
    service.set_active_group(0, "/data/vendor/biometrics/fp").unwrap();
    service.enroll(hat.as_bytes(), 0, 30).unwrap();
    service.authenticate(42, 0).unwrap();

    let events = events.lock().unwrap();
    let auth = events
        .iter()
        .find_map(|event| match event {
            FingerprintEvent::Authenticated { token, .. } => token.as_ref(),
            _ => None,
        })
        .unwrap();
    assert_eq!(auth.hmac(), &[0x77; 32]);
    assert_eq!(auth.challenge(), 42);
}

#[test]
fn rejects_enrollment_when_hat_verification_fails() {
    let authority = Arc::new(FakeAuthority {
        verify_result: false,
        signed_hmac: [0; 32],
    });
    let mut service = FingerprintService::new(Box::new(HatProtectedBackend::new(
        MockBackend::new(),
        authority,
    )));
    service.open().unwrap();
    let hat = HwAuthToken::unsigned(1, 0, 0, 1, 0);
    assert!(service.enroll(hat.as_bytes(), 0, 30).is_err());
}
