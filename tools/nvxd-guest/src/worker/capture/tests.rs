use super::*;

#[test]
fn admission_stays_closed_until_explicitly_opened() {
    let mut admission = Admission::default();
    assert!(!admission.is_closed());
    admission.close().unwrap();
    assert_eq!(
        admission.close().unwrap_err().kind(),
        io::ErrorKind::ResourceBusy
    );
    assert!(admission.is_closed());
    admission.open();
    assert!(!admission.is_closed());
    admission.close().unwrap();
}

#[test]
fn capture_stages_and_time_violations_keep_the_product_exit_codes() {
    for (stage, expected) in [
        (CaptureStage::Fence, 21),
        (CaptureStage::Mounts, 22),
        (CaptureStage::BootChecks, 23),
        (CaptureStage::CaptureChecks, 24),
        (CaptureStage::Suppression, 25),
        (CaptureStage::GenerationId, 26),
        (CaptureStage::Capture, 27),
        (CaptureStage::Release, 28),
        (CaptureStage::Repair, 29),
    ] {
        assert_eq!(stage_status(stage), expected);
        assert_eq!(failure_status(stage, None), expected);
    }
    assert_eq!(failure_status(CaptureStage::Capture, Some(193)), 193);
    assert_eq!(failure_status(CaptureStage::Capture, Some(195)), 195);
    assert_eq!(failure_status(CaptureStage::Mounts, Some(193)), 22);
}
