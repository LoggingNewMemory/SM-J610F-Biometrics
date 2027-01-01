use std::sync::{Arc, Mutex};

use face_hal_core::hat::HW_AUTH_BIOMETRIC;
use face_hal_core::{
    AcquiredInfo, FaceError, FaceEvent, FaceService, HwAuthToken, MockBackend, Notifier,
};

#[derive(Default)]
struct RecordingNotifier {
    events: Arc<Mutex<Vec<FaceEvent>>>,
}

impl Notifier for RecordingNotifier {
    fn notify(&self, event: &FaceEvent) {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(event.clone());
    }
}

fn service_with_recorder() -> (FaceService, Arc<Mutex<Vec<FaceEvent>>>) {
    let mut service = FaceService::new(Box::new(MockBackend::new()));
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
    let mut service = FaceService::new(Box::new(MockBackend::new()));
    assert!(service.pre_enroll().is_err());
    service.open().unwrap();
    assert_eq!(service.pre_enroll().unwrap(), 1);
    assert_eq!(service.pre_enroll().unwrap(), 2);
    assert!(service.set_active_group(0, "").is_err());
    service
        .set_active_group(0, "/data/vendor/biometrics/face")
        .unwrap();

    let hat = HwAuthToken::unsigned(42, 0, 0, HW_AUTH_BIOMETRIC, 0);
    assert!(service.enroll(None, 0, 30, 0).is_err());
    assert_eq!(service.enroll(None, 0, 30, 1).unwrap(), ());
    service.post_enroll().unwrap();
    service.enroll(Some(&hat), 0, 30, 0).unwrap();
    service
        .process_front_image(&[7u8; 16], 640, 480, 0, 0)
        .unwrap();

    service.close().unwrap();
    assert!(service.pre_enroll().is_err());
}

#[test]
fn enroll_authenticate_events() {
    let (mut service, events) = service_with_recorder();
    let hat = HwAuthToken::unsigned(42, 0, 0, HW_AUTH_BIOMETRIC, 0);

    let challenge = service.pre_enroll().unwrap();
    assert_eq!(challenge, 1);
    service
        .set_active_group(0, "/data/vendor/biometrics/face")
        .unwrap();
    service.enroll(Some(&hat), 0, 30, 0).unwrap();
    assert_eq!(
        service
            .process_front_image(&[1u8; 8], 640, 480, 0, 0)
            .unwrap(),
        0
    );

    assert_eq!(
        events.lock().unwrap()[0],
        FaceEvent::Enrolling {
            gid: 0,
            fid: 1,
            progress: 100,
            timestamp: 0
        }
    );

    service.authenticate(99, 0, 2, &[1, 2, 3]).unwrap();
    assert_eq!(
        service
            .process_front_image(&[2u8; 8], 640, 480, 0, 0)
            .unwrap(),
        0
    );

    let recorded = events.lock().unwrap().clone();
    assert_eq!(
        recorded[1],
        FaceEvent::Acquired(AcquiredInfo::from_raw(0x3e9))
    );
    match &recorded[2] {
        FaceEvent::Authenticated {
            gid,
            fid,
            token,
            wrapped_object,
        } => {
            assert_eq!(*gid, 0);
            assert_eq!(*fid, 1);
            assert_eq!(*wrapped_object, b"mock-wrapped");
            let token = token.unwrap();
            assert_eq!(token.challenge(), 99);
            assert_eq!(token.user_id(), 0);
            assert_eq!(token.authenticator_type(), HW_AUTH_BIOMETRIC);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    service.enumerate().unwrap();
    assert_eq!(
        events.lock().unwrap()[3],
        FaceEvent::Enumerated {
            gid: 0,
            fid: 1,
            remaining: 0
        }
    );

    service.remove(0, 1).unwrap();
    assert_eq!(
        events.lock().unwrap()[4],
        FaceEvent::Removed { gid: 0, fid: 1 }
    );

    service.authenticate(100, 0, 0, &[]).unwrap();
    assert_eq!(
        events.lock().unwrap().last().unwrap(),
        &FaceEvent::Error(FaceError::VENDOR_ERROR)
    );
}

#[test]
fn vendor_request_extension_roundtrip() {
    let (mut service, _events) = service_with_recorder();
    let input = [1u8, 2, 3, 4];
    let mut output = [0u8; 8];
    let written = service.request(0x0b, &input, &mut output, 7).unwrap();
    assert_eq!(written, 4);
    assert_eq!(&output[..4], &input);
}
