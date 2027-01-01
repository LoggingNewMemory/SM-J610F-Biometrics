use std::sync::{Arc, Mutex};

use fingerprint_hal_core::hat::HW_AUTH_BIOMETRIC;
use fingerprint_hal_core::{
    AcquiredInfo, FingerprintError, FingerprintEvent, FingerprintService, HwAuthToken, MockBackend,
    Notifier,
};

#[derive(Default)]
struct RecordingNotifier {
    events: Arc<Mutex<Vec<FingerprintEvent>>>,
}

impl Notifier for RecordingNotifier {
    fn notify(&self, event: &FingerprintEvent) {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(event.clone());
    }
}

fn service_with_recorder() -> (FingerprintService, Arc<Mutex<Vec<FingerprintEvent>>>) {
    let mut service = FingerprintService::new(Box::new(MockBackend::new()));
    service.open().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    service
        .set_notify(Box::new(RecordingNotifier {
            events: events.clone(),
        }))
        .unwrap();
    (service, events)
}

#[test]
fn lifecycle_and_validation() {
    let mut service = FingerprintService::new(Box::new(MockBackend::new()));
    assert!(service.pre_enroll().is_err());
    service.open().unwrap();
    assert_eq!(service.pre_enroll().unwrap(), 1);
    assert_eq!(service.pre_enroll().unwrap(), 2);
    assert!(service.set_active_group(0, "").is_err());
    service.set_active_group(0, "/data/vendor/biometrics/fp").unwrap();
    assert!(service.enroll(&[0u8; 68], 0, 30).is_err());
    service.close().unwrap();
    assert!(service.pre_enroll().is_err());
}

#[test]
fn enroll_authenticate_enumerate_remove_events() {
    let (mut service, events) = service_with_recorder();
    let hat = HwAuthToken::unsigned(42, 0, 0, HW_AUTH_BIOMETRIC, 0);

    service.enroll(hat.as_bytes(), 0, 30).unwrap();
    service.enumerate().unwrap();
    service.authenticate(99, 0).unwrap();
    service.remove(0, 1).unwrap();

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded[0], FingerprintEvent::Acquired(AcquiredInfo::Good));
    assert_eq!(
        recorded[1],
        FingerprintEvent::Enroll {
            gid: 0,
            fid: 1,
            remaining: 0
        }
    );
    assert_eq!(
        recorded[2],
        FingerprintEvent::Enumerated {
            gid: 0,
            fid: 1,
            remaining: 0
        }
    );
    assert_eq!(recorded[3], FingerprintEvent::Acquired(AcquiredInfo::Good));
    match &recorded[4] {
        FingerprintEvent::Authenticated { gid, fid, token } => {
            assert_eq!(*gid, 0);
            assert_eq!(*fid, 1);
            let token = token.unwrap();
            assert_eq!(token.challenge(), 99);
            assert_eq!(token.user_id(), 0);
            assert_eq!(token.authenticator_type(), HW_AUTH_BIOMETRIC);
        }
        other => panic!("unexpected event: {other:?}"),
    }
    assert_eq!(
        recorded[5],
        FingerprintEvent::Removed {
            gid: 0,
            fid: 1,
            remaining: 0
        }
    );

    service.authenticate(100, 0).unwrap();
    assert_eq!(
        events.lock().unwrap().last().unwrap(),
        &FingerprintEvent::Error(FingerprintError::UnableToProcess)
    );
}

#[test]
fn vendor_request_extension_roundtrip() {
    let (mut service, _events) = service_with_recorder();
    let input = [1u8, 2, 3, 4];
    let mut output = [0u8; 8];
    let written = service.request(0, &input, &mut output, 7).unwrap();
    assert_eq!(written, 4);
    assert_eq!(&output[..4], &input);
}
