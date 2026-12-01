//! Test-only process isolation helpers retained by the vendored guest subsystem.
//!
//! The upstream `managed_agent` module was removed from NVX's public guest API in 0.2. The
//! vendored guest implementation still has process-global tests that need the same harness, so
//! the helper lives locally and is never compiled into a product build.

/// Runs a process-global test in a dedicated test-harness subprocess.
///
/// Returns `true` in the parent after the isolated run succeeds and `false` in the child that
/// should execute the test body.
pub(crate) fn isolate_process_test(marker: &str, test: &str) -> bool {
    if std::env::var_os(marker).is_some() {
        return false;
    }
    let status = std::process::Command::new(
        std::env::current_exe().expect("the test executable has a path"),
    )
    .args(["--exact", test, "--nocapture", "--include-ignored"])
    .env(marker, "1")
    .status()
    .expect("the isolated test process starts");
    assert!(status.success(), "the isolated test process failed");
    true
}
