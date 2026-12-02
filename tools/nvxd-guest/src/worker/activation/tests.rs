use super::*;
use crate::base::guest::apply::NetworkError;
use crate::base::guest::entry;
use crate::base::guest::root::{Error as RootError, Role};
use std::io;

fn restore(now: Instant) -> GuestRestore {
    GuestRestore::with_resources(
        guest_restore::ExpectedResources {
            cpus: 2,
            memory: 1 << 30,
        },
        Some(now),
        ACTIVATION_TIMEOUT,
        now,
    )
}

#[test]
fn packet_restore_failures_keep_the_product_status_contract() {
    let now = Instant::now();
    let missing = restore(now).accept(now, None).unwrap_err();
    assert_eq!(failure_status(&missing), status::ACTIVATION_RECORD);
    let malformed = restore(now).accept(now, Some(b"invalid")).unwrap_err();
    assert_eq!(failure_status(&malformed), status::ACTIVATION_RECORD);
    let early = restore(now)
        .input(now, GuestRestoreInput::Request)
        .unwrap_err();
    assert_eq!(failure_status(&early), status::ACTIVATION_PROTOCOL);
    let expired = restore(now).tick(now + ACTIVATION_TIMEOUT).unwrap_err();
    assert_eq!(failure_status(&expired), status::ACTIVATION_DEADLINE);
    let completion = restore(now).complete(now, Ok(())).unwrap_err();
    assert_eq!(failure_status(&completion), status::ACTIVATION_ORDER);
    let start = restore(now).start().unwrap_err();
    assert_eq!(failure_status(&start), status::ACTIVATION_ORDER);
}

#[test]
fn typed_application_failures_preserve_root_workload_export_and_network_classes() {
    let errors = [
        (
            ApplyError::Gpt(RootError::Missing {
                role: Role::Distro,
                mmio: 0,
            }),
            status::ACTIVATION_ROOT,
        ),
        (
            ApplyError::Account {
                error: entry::Error::Root(io::Error::other("account")),
                teardown: None,
            },
            status::ACTIVATION_WORKLOAD,
        ),
        (
            ApplyError::MachineId {
                error: io::Error::other("machine id"),
                teardown: None,
            },
            status::ACTIVATION_WORKLOAD,
        ),
        (
            ApplyError::View {
                error: entry::Error::Root(io::Error::other("view")),
                teardown: None,
            },
            status::ACTIVATION_WORKLOAD,
        ),
        (
            ApplyError::Export {
                error: RootError::Missing {
                    role: Role::Distro,
                    mmio: 0,
                },
                teardown: None,
            },
            status::ACTIVATION_EXPORT,
        ),
        (
            ApplyError::Network {
                error: NetworkError::Gateway,
                teardown: None,
            },
            status::ACTIVATION_NETWORK,
        ),
    ];
    for (error, expected) in errors {
        assert_eq!(
            cause_status(&GuestRestoreCause::Failed(Box::new(error))),
            expected
        );
    }
    assert_eq!(
        cause_status(&GuestRestoreCause::Failed(Box::new(io::Error::other(
            "unknown"
        )))),
        status::ACTIVATION_ROOT
    );
}

#[test]
fn resets_before_ready_are_acknowledged_without_opening_admission() {
    let now = Instant::now();
    let mut activation = restore(now);
    for _ in 0..2 {
        assert!(matches!(
            activation.input(now, GuestRestoreInput::Reset).unwrap(),
            GuestRestoreAction::Acknowledge
        ));
        assert_eq!(activation.deadline(), Some(now + ACTIVATION_TIMEOUT));
        assert!(activation.established().is_none());
    }
}

fn packet() -> Vec<u8> {
    use nvx::guest_restore::{Configuration, Image, RestoreSection, TransactionId, Upper};
    use nvx::protocol::root::OverlayMode;
    use nvx::protocol::view::{MachineIdMode, View};
    GuestRestoreRecord::new(
        Some(RestoreSection {
            transaction: TransactionId::from_bytes([1; 16]),
        }),
        Configuration {
            image: Image::Erofs { uuid: None },
            upper: Upper::Tmpfs {
                max_memory_percent: 50,
            },
            overlay: OverlayMode::UntrustedLowers,
            export: None,
            mappings: 0,
            network: None,
            view: View {
                hostname: b"clone".to_vec(),
                machine_id: MachineIdMode::Image,
            },
            resources: guest_restore::ExpectedResources {
                cpus: 2,
                memory: 1 << 30,
            },
        },
    )
    .unwrap()
    .encode()
}

fn clone_state() -> CloneState {
    let now = Instant::now();
    let mut fence = Admission::default();
    fence.close().unwrap();
    CloneState::new(
        restore(now),
        fence,
        super::super::capture::root_template(&crate::root::RootConfig::default(), None),
        Some(now),
        None,
    )
}

/// Only application and cgroup lookup are legal while applying a packet, before host requests.
struct PacketRoot(Option<Result<Option<Identity>, ApplyError>>);

impl super::super::EntryOperations for PacketRoot {
    fn prepare(&mut self, _: &super::super::Entrance) -> Result<entry::Prepared, entry::Error> {
        panic!("packet application must not admit a workload")
    }
    fn spawn(
        &mut self,
        _: crate::base::guest::spawn::Command,
        _: entry::Prepared,
    ) -> io::Result<crate::base::guest::spawn::Spawned> {
        panic!("packet application must not spawn a workload")
    }
}

impl RootOperations for PacketRoot {
    fn command_line(&mut self) -> Result<Vec<u8>, String> {
        panic!("not a cold boot")
    }
    fn bootstrap(&mut self, _: &crate::root::RootConfig) -> Result<(), String> {
        panic!("not a cold boot")
    }
    fn assemble(
        &mut self,
        _: &crate::root::RootConfig,
        _: &crate::base::protocol::root::RootLayout,
    ) -> Result<(), String> {
        panic!("not a cold boot")
    }
    fn mount_export(
        &mut self,
        _: &crate::base::protocol::export::HostExport,
    ) -> Result<(), String> {
        panic!("not a cold boot")
    }
    fn map(
        &mut self,
        _: &[crate::base::guest::mappings::Mapping],
    ) -> Result<(), super::super::MapError> {
        panic!("not ready")
    }
    fn cgroups(&self) -> Option<Layout> {
        None
    }
    fn probe(&mut self, _: &Probe) -> Result<Facts, String> {
        panic!("not ready")
    }
    fn teardown(&mut self) -> Result<(), String> {
        panic!("not a teardown")
    }
    fn announcer(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        None
    }
    fn announcer_ended(&mut self) -> Option<String> {
        None
    }
    fn apply(
        &mut self,
        _: &GuestRestoreRecord,
        _: &RootTemplate,
        deadline: Option<Instant>,
    ) -> Result<Option<Identity>, ApplyError> {
        assert!(deadline.is_some());
        self.0.take().expect("each record applies once")
    }
}

#[test]
fn real_packet_application_keeps_typed_failure_status_and_admission_closed() {
    let errors = [
        (
            ApplyError::Gpt(RootError::Missing {
                role: Role::Distro,
                mmio: 0,
            }),
            status::ACTIVATION_ROOT,
        ),
        (
            ApplyError::Account {
                error: entry::Error::Root(io::Error::other("account")),
                teardown: None,
            },
            status::ACTIVATION_WORKLOAD,
        ),
        (
            ApplyError::Export {
                error: RootError::Missing {
                    role: Role::Distro,
                    mmio: 0,
                },
                teardown: None,
            },
            status::ACTIVATION_EXPORT,
        ),
        (
            ApplyError::Network {
                error: NetworkError::Gateway,
                teardown: None,
            },
            status::ACTIVATION_NETWORK,
        ),
    ];
    for (error, expected) in errors {
        let mut clone = clone_state();
        let mut operations = PacketRoot(Some(Err(error)));
        let result = clone.apply_packet(&mut operations, &mut Executions::new(), Some(&packet()));
        assert_eq!(result.unwrap().status(), expected);
        assert!(operations.0.is_none(), "application must actually run");
        assert!(clone.fence.is_closed());
        assert!(!clone.is_ready());
        assert!(
            clone.applied.is_none(),
            "terminal failure transfers ownership of its error"
        );
    }
}

#[test]
fn successful_packet_keeps_identity_and_view_until_ready_opens_admission() {
    let mut clone = clone_state();
    let mut operations = PacketRoot(Some(Ok(Some(Identity::new(1000, 1001)))));
    let mut executions = Executions::new();
    assert!(
        clone
            .apply_packet(&mut operations, &mut executions, Some(&packet()))
            .is_none()
    );
    let applied = clone.applied.as_ref().unwrap();
    let identity = applied.result.as_ref().unwrap().as_ref().unwrap();
    assert_eq!((identity.uid(), identity.gid()), (1000, 1001));
    assert_eq!(applied.hostname, b"clone");
    assert!(clone.fence.is_closed());
    assert!(!clone.is_ready());
    let ready = clone
        .activation
        .input(Instant::now(), GuestRestoreInput::Ready)
        .unwrap();
    assert!(matches!(ready, GuestRestoreAction::Ready(_)));
    clone.become_ready(&mut executions);
    assert!(!clone.fence.is_closed());
    assert!(clone.is_ready());
    assert!(clone.applied.is_none());
}
