use super::*;
use std::cell::RefCell;

fn share(id: &str) -> plan::Share {
    plan::Share {
        mount: plan::Mount {
            id: id.to_owned(),
            host_path: id.to_owned(),
            read_only: false,
            guest_path: None,
        },
        child: format!("old-{id}"),
        source_target: format!("/sessions/old/{id}"),
        target: format!("/workspace/{id}"),
    }
}

fn info() -> SessionInfo {
    SessionInfo {
        workspace: PathBuf::from("workspace"),
        last_activity: Instant::now(),
        prefix: "old".to_owned(),
        workspace_guest: "/sessions/old/workspace".to_owned(),
        workspace_share: Some(share("workspace")),
        shares: vec![share("data")],
        guest_session: Some(17),
    }
}

#[test]
fn deferred_cleanup_waits_only_for_the_closed_sessions_execution_ids() {
    let cleanup = PendingSessionCleanup {
        session: "a".to_owned(),
        info: info(),
        running: vec!["old-a".to_owned()],
        generation: 4,
        queued_at: Instant::now(),
    };
    assert!(!cleanup.ready(4, &["old-a".to_owned(), "peer".to_owned()]));
    assert!(cleanup.ready(4, &["peer".to_owned(), "reopened-a".to_owned()]));
    assert!(
        !cleanup.ready(5, &[]),
        "a stale record must not clean a replacement VM"
    );
}

#[test]
fn cleanup_destroys_the_original_namespace_before_revoking_all_exports() {
    let calls = RefCell::new(Vec::new());
    cleanup_isolated_session(
        info(),
        |id| {
            calls.borrow_mut().push(format!("close:{id}"));
            Ok(())
        },
        |share| {
            calls.borrow_mut().push(format!("remove:{}", share.child));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        *calls.borrow(),
        ["close:17", "remove:old-data", "remove:old-workspace"]
    );
}

#[test]
fn namespace_failure_does_not_revoke_exports_under_a_live_keeper() {
    let result = cleanup_isolated_session(
        info(),
        |_| Err("keeper close failed".to_owned()),
        |_| panic!("revoked a live namespace"),
    );
    assert_eq!(result, Err("keeper close failed".to_owned()));
}

#[test]
fn export_failure_is_returned_for_fail_closed_vm_retirement() {
    let calls = RefCell::new(Vec::new());
    let result = cleanup_isolated_session(
        info(),
        |_| Ok(()),
        |share| {
            calls.borrow_mut().push(share.child.clone());
            Err("source still reachable".to_owned())
        },
    );
    assert_eq!(result, Err("source still reachable".to_owned()));
    assert_eq!(*calls.borrow(), ["old-data"]);
}

#[test]
fn deferred_cleanup_fences_retirement_until_io_finishes() {
    let count = AtomicUsize::new(0);
    {
        let _guard = ClosingGuestSession::begin(&count);
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
    assert_eq!(count.load(Ordering::SeqCst), 0);
}
