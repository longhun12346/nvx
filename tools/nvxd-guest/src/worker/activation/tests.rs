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

#[test]
fn ready_retries_and_later_sessions_reuse_the_actual_packet_application() {
    use std::os::unix::net::UnixStream;

    let (stream, _peer) = UnixStream::pair().unwrap();
    let mut connection = Connection::new(stream).unwrap();
    let mut clone = clone_state();
    let mut operations = PacketRoot(Some(Ok(Some(Identity::new(1000, 1001)))));
    let mut executions = Executions::new();
    let early = clone
        .handle(
            &mut operations,
            &mut executions,
            &mut connection,
            Instant::now(),
            Message::Activate(Vec::new()),
        )
        .unwrap();
    assert!(matches!(early, Step::Continue(ref replies) if replies.is_empty()));
    assert!(clone.fence.is_closed());
    assert!(
        clone
            .apply_packet(&mut operations, &mut executions, Some(&packet()))
            .is_none()
    );
    assert!(operations.0.is_none());
    let mut established = None;
    for later_session in [false, false, true, true] {
        if later_session {
            assert!(matches!(
                clone
                    .activation
                    .input(Instant::now(), GuestRestoreInput::Reset)
                    .unwrap(),
                GuestRestoreAction::Acknowledge
            ));
        }
        let ready = clone
            .handle(
                &mut operations,
                &mut executions,
                &mut connection,
                Instant::now(),
                Message::Activate(Vec::new()),
            )
            .unwrap();
        let Step::Continue(mut replies) = ready else {
            panic!("Ready must continue the actual worker")
        };
        assert_eq!(replies.len(), 1);
        let Message::Ready(bytes) = replies.remove(0) else {
            panic!("Ready must report the established activation")
        };
        if let Some(expected) = &established {
            assert_eq!(&bytes, expected);
        } else {
            established = Some(bytes);
        }
        assert!(clone.is_ready());
        assert!(!clone.fence.is_closed());
        assert!(clone.applied.is_none());
        assert!(
            operations.0.is_none(),
            "Ready must not apply the packet again"
        );
    }
}

#[test]
fn failed_packet_application_is_terminal_for_retries_and_host_messages() {
    use std::os::unix::net::UnixStream;

    let (stream, _peer) = UnixStream::pair().unwrap();
    let mut connection = Connection::new(stream).unwrap();
    let mut clone = clone_state();
    let mut operations = PacketRoot(Some(Err(ApplyError::Network {
        error: NetworkError::Gateway,
        teardown: None,
    })));
    let mut executions = Executions::new();
    assert!(
        clone
            .apply_packet(&mut operations, &mut executions, Some(&packet()))
            .is_some()
    );
    assert!(
        clone
            .apply_packet(&mut operations, &mut executions, Some(&packet()))
            .is_some()
    );
    for message in [
        Message::Activate(Vec::new()),
        Message::Activate(packet()),
        Message::Ping,
    ] {
        let result = clone
            .handle(
                &mut operations,
                &mut executions,
                &mut connection,
                Instant::now(),
                message,
            )
            .unwrap();
        assert!(matches!(result, Step::End(..)));
        assert!(operations.0.is_none());
        assert!(clone.fence.is_closed());
        assert!(!clone.is_ready());
    }
}

#[test]
fn nonempty_old_activate_and_requests_before_ready_end_the_actual_worker() {
    use std::os::unix::net::UnixStream;

    for applied in [false, true] {
        for message in [Message::Activate(packet()), Message::Ping, Message::Start] {
            let (stream, _peer) = UnixStream::pair().unwrap();
            let mut connection = Connection::new(stream).unwrap();
            let mut clone = clone_state();
            let mut operations = PacketRoot(Some(Ok(Some(Identity::new(1000, 1001)))));
            let mut executions = Executions::new();
            if applied {
                assert!(
                    clone
                        .apply_packet(&mut operations, &mut executions, Some(&packet()))
                        .is_none()
                );
            }
            let mut ended = None;
            for request in [message, Message::Activate(Vec::new())] {
                let result = clone
                    .handle(
                        &mut operations,
                        &mut executions,
                        &mut connection,
                        Instant::now(),
                        request,
                    )
                    .unwrap();
                let Step::End(replies, worked) = result else {
                    panic!("an early request must end the worker, not continue or become ready")
                };
                assert!(replies.is_empty());
                assert_eq!(worked.status(), status::ACTIVATION_PROTOCOL);
                if let Some(expected) = &ended {
                    assert_eq!(
                        &worked, expected,
                        "failure must stay terminal on Ready retry"
                    );
                } else {
                    ended = Some(worked);
                }
                assert_eq!(operations.0.is_none(), applied);
                assert!(executions.is_empty());
                assert!(clone.fence.is_closed());
                assert!(!clone.is_ready());
            }
            // Every EntryOperations method of PacketRoot panics: an unexpected preparation
            // or spawn cannot masquerade as a passing rejection.
        }
    }
}

/// Counts the actual worker's entry calls and real forks. Entry isolation itself is not
/// exercised here: as in executions::tests::Unentered, the child keeps this test's root and
/// identity. The captured identity and view are checked at the real entry boundary.
struct ExecutingPacketRoot {
    packet: PacketRoot,
    applications: usize,
    entrances: Vec<super::super::Entrance>,
    spawned: Vec<u32>,
}

impl super::super::EntryOperations for ExecutingPacketRoot {
    fn prepare(
        &mut self,
        entrance: &super::super::Entrance,
    ) -> Result<entry::Prepared, entry::Error> {
        assert_eq!(
            (entrance.identity.uid(), entrance.identity.gid()),
            (1000, 1001)
        );
        assert_eq!(
            entrance.identity.account_mode(),
            entry::AccountMode::Existing
        );
        assert!(entrance.identity.supplementary_groups().is_empty());
        assert_eq!(entrance.identity.capability_set().bits(), 0);
        assert_eq!(entrance.hostname, b"clone");
        assert_eq!(entrance.publication, entry::Publication::Unpublished);
        self.entrances.push(entrance.clone());
        Ok(entry::Prepared::simulated(None))
    }

    fn spawn(
        &mut self,
        command: crate::base::guest::spawn::Command,
        _prepared: entry::Prepared,
    ) -> io::Result<crate::base::guest::spawn::Spawned> {
        let spawned = command.spawn()?;
        self.spawned.push(spawned.id());
        Ok(spawned)
    }
}

impl RootOperations for ExecutingPacketRoot {
    fn command_line(&mut self) -> Result<Vec<u8>, String> {
        self.packet.command_line()
    }
    fn bootstrap(&mut self, config: &crate::root::RootConfig) -> Result<(), String> {
        self.packet.bootstrap(config)
    }
    fn assemble(
        &mut self,
        config: &crate::root::RootConfig,
        layout: &crate::base::protocol::root::RootLayout,
    ) -> Result<(), String> {
        self.packet.assemble(config, layout)
    }
    fn mount_export(
        &mut self,
        export: &crate::base::protocol::export::HostExport,
    ) -> Result<(), String> {
        self.packet.mount_export(export)
    }
    fn map(
        &mut self,
        mappings: &[crate::base::guest::mappings::Mapping],
    ) -> Result<(), super::super::MapError> {
        self.packet.map(mappings)
    }
    fn cgroups(&self) -> Option<Layout> {
        self.packet.cgroups()
    }
    fn probe(&mut self, probe: &Probe) -> Result<Facts, String> {
        self.packet.probe(probe)
    }
    fn teardown(&mut self) -> Result<(), String> {
        self.packet.teardown()
    }
    fn announcer(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.packet.announcer()
    }
    fn announcer_ended(&mut self) -> Option<String> {
        self.packet.announcer_ended()
    }
    fn apply(
        &mut self,
        record: &GuestRestoreRecord,
        template: &RootTemplate,
        deadline: Option<Instant>,
    ) -> Result<Option<Identity>, ApplyError> {
        assert_eq!(template.workload_identity, Some((1000, 1001)));
        self.applications += 1;
        self.packet.apply(record, template, deadline)
    }
}

/// The real NVXS transport's peer; parses DATA messages without blocking.
struct ExecutionBroker {
    stream: std::os::unix::net::UnixStream,
    parser: crate::base::protocol::nvxs::RecordParser,
    decoder: crate::frame::Decoder,
}

impl ExecutionBroker {
    fn reset(&mut self, connection: &mut Connection<std::os::unix::net::UnixStream>, epoch: u64) {
        use super::super::connection::Received;
        use crate::base::protocol::nvxs::{RecordType, encode_record};

        let mut reset = Vec::new();
        encode_record(RecordType::Reset, &[0x5c; 16], epoch, 0, &[], &mut reset).unwrap();
        self.stream.write_all(&reset).unwrap();
        assert!(matches!(
            connection.receive().unwrap(),
            Some(Received::Reset)
        ));
    }

    fn messages(&mut self) -> Vec<Message> {
        use crate::base::protocol::nvxs::RecordType;

        let mut messages = Vec::new();
        let mut bytes = [0; 4096];
        loop {
            let count = match self.stream.read(&mut bytes) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return messages,
                Err(error) => panic!("cannot read the worker's stream: {error}"),
            };
            assert_ne!(count, 0, "the worker must keep the established connection");
            let mut rest = &bytes[..count];
            while !rest.is_empty() {
                let (consumed, record) = self.parser.push(rest).unwrap();
                assert!(consumed > 0);
                rest = &rest[consumed..];
                if let Some(record) =
                    record.filter(|record| record.record_type() == RecordType::Data)
                {
                    let mut payload = record.payload();
                    while !payload.is_empty() {
                        let (consumed, message) = self.decoder.push(payload).unwrap();
                        assert!(consumed > 0);
                        payload = &payload[consumed..];
                        messages.extend(message);
                    }
                }
            }
        }
    }

    fn terminal(
        &mut self,
        executions: &mut Executions,
        connection: &mut Connection<std::os::unix::net::UnixStream>,
        expected: crate::base::exec::Key,
    ) -> crate::base::exec::Outcome {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // Executions, not the test, owns collection of the real child status.
            executions.run(Instant::now(), connection).unwrap();
            connection.flush().unwrap();
            for message in self.messages() {
                if let Some(Ok(crate::exec::GuestMessage::Terminal(key, outcome))) =
                    crate::exec::GuestMessage::decode(&message)
                {
                    assert_eq!(key, expected);
                    return outcome;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the real child must end within five seconds"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn admitted_requests_spawn_once_each_and_reset_ready_reuses_the_packet() {
    use crate::base::exec::{Key, Limits, Status, Timers, Window};
    use crate::exec::{AccountMode, HostMessage, Start};
    use std::os::unix::net::UnixStream;

    let (stream, peer) = UnixStream::pair().unwrap();
    let mut connection = Connection::new(stream).unwrap();
    let mut broker = ExecutionBroker {
        stream: peer,
        parser: crate::base::protocol::nvxs::RecordParser::new(),
        decoder: crate::frame::Decoder::new(),
    };
    broker.reset(&mut connection, 1);
    broker.stream.set_nonblocking(true).unwrap();
    let mut clone = clone_state();
    clone.template.workload_identity = Some((1000, 1001));
    let mut operations = ExecutingPacketRoot {
        packet: PacketRoot(Some(Ok(Some(Identity::new(1000, 1001))))),
        applications: 0,
        entrances: Vec::new(),
        spawned: Vec::new(),
    };
    let mut executions = Executions::new();
    assert!(clone.reset().is_none());
    assert!(
        clone
            .apply_packet(&mut operations, &mut executions, Some(&packet()))
            .is_none()
    );
    assert_eq!(operations.applications, 1);
    assert!(operations.entrances.is_empty());
    assert!(operations.spawned.is_empty());

    let make_start = |key| {
        let limits = Limits::new(16 * 1024, Window::frames(4), Window::frames(8)).unwrap();
        let timers = Timers::new(Duration::from_millis(300), Duration::from_secs(5));
        Start::new(key, limits, timers, [&b"/bin/true"[..]])
    };
    let mut established = None;
    for request in 1..=2 {
        if request > 1 {
            broker.reset(&mut connection, request);
            executions.reset(Instant::now());
            assert!(clone.reset().is_none());
        }
        for _ in 0..2 {
            let result = clone
                .handle(
                    &mut operations,
                    &mut executions,
                    &mut connection,
                    Instant::now(),
                    Message::Activate(Vec::new()),
                )
                .unwrap();
            let Step::Continue(replies) = result else {
                panic!("Ready and its retry must continue")
            };
            let [Message::Ready(bytes)] = replies.as_slice() else {
                panic!("the actual worker must return one established Ready")
            };
            if let Some(expected) = &established {
                assert_eq!(bytes, expected);
            } else {
                established = Some(bytes.clone());
            }
        }
        assert!(clone.is_ready());
        assert!(!clone.fence.is_closed());
        assert_eq!(operations.applications, 1);
        assert_eq!(operations.spawned.len(), request as usize - 1);
        if request == 1 {
            let result = clone
                .handle(
                    &mut operations,
                    &mut executions,
                    &mut connection,
                    Instant::now(),
                    Message::Start,
                )
                .unwrap();
            assert!(matches!(result, Step::Continue(replies) if replies == [Message::Started]));

            // The real contract refuses a host-supplied identity when capture already chose
            // one; it does not silently override a numeric root request.
            let rejected = Key::new(99, 1);
            let identity = crate::exec::Identity {
                account: AccountMode::Numeric,
                ..crate::exec::Identity::new(0, 0)
            };
            let result = clone
                .handle(
                    &mut operations,
                    &mut executions,
                    &mut connection,
                    Instant::now(),
                    HostMessage::Start(make_start(rejected).with_identity(identity)).encode(),
                )
                .unwrap();
            assert!(matches!(result, Step::Continue(replies) if replies.is_empty()));
            let outcome = broker.terminal(&mut executions, &mut connection, rejected);
            let failure = outcome
                .launch_failure()
                .expect("identity conflict must be refused");
            assert_eq!(failure.stage(), 0);
            assert_eq!(failure.error(), libc::EINVAL);
            assert_eq!(outcome.status(), None);
            assert_eq!(outcome.cause(), None);
            assert!(operations.entrances.is_empty());
            assert!(operations.spawned.is_empty());
        }
        let key = Key::new(request, 1);
        let result = clone
            .handle(
                &mut operations,
                &mut executions,
                &mut connection,
                Instant::now(),
                HostMessage::Start(make_start(key)).encode(),
            )
            .unwrap();
        assert!(matches!(result, Step::Continue(replies) if replies.is_empty()));
        let outcome = broker.terminal(&mut executions, &mut connection, key);
        assert_eq!(outcome.status(), Some(Status::Exited(0)));
        assert_eq!(outcome.cause(), None);
        assert_eq!(outcome.launch_failure(), None);
        assert!(executions.is_empty());
        assert_eq!(operations.applications, 1);
        assert_eq!(operations.entrances.len(), request as usize);
        assert_eq!(operations.spawned.len(), request as usize);
    }
    assert_ne!(operations.spawned[0], operations.spawned[1]);
    assert_eq!(operations.entrances[0], operations.entrances[1]);
}

#[test]
fn the_activation_timeout_covers_the_wait_for_both_devices() {
    let config = crate::root::RootConfig::default();
    assert!(ACTIVATION_TIMEOUT >= 2 * config.device_timeout);
    assert_eq!(
        super::super::capture::root_template(&config, None).timeout,
        config.device_timeout
    );
}

#[test]
fn the_activation_probe_reports_events_relative_to_the_repair_acknowledgement() {
    let acknowledged = Instant::now();
    let after = |micros| acknowledged + Duration::from_micros(micros);
    let timeline = Timeline {
        acknowledged: Some(acknowledged),
        repair_delay: None,
        reset: Some(after(10)),
        message: Some(after(250)),
        ready: Some(after(4_000)),
        started: Some(after(4_100)),
        execution: None,
    };
    let mut expected = Facts::new();
    for (key, value) in [
        ("acknowledged", "yes"),
        ("repair-delay", "none"),
        ("reset", "10"),
        ("message", "250"),
        ("ready", "4000"),
        ("started", "4100"),
        ("execution", "none"),
    ] {
        expected.push(key, value);
    }
    assert_eq!(timeline.facts(), expected);
    assert_eq!(
        timeline.answer(&Message::Probe(ACTIVATION_PROBE.as_bytes().to_vec())),
        Some(Message::Report(expected.encode()))
    );
    assert_eq!(
        timeline.answer(&Message::Probe(b"activation now".to_vec())),
        Some(Message::ProbeFailed(
            b"the activation probe takes no arguments".to_vec()
        ))
    );
    for message in [
        Message::Probe(b"mounts".to_vec()),
        Message::Probe(b"activations".to_vec()),
        Message::Ping,
    ] {
        assert_eq!(timeline.answer(&message), None);
    }
    let early = Timeline {
        acknowledged: Some(after(100)),
        ..timeline
    };
    assert_eq!(early.facts().get("reset"), Some("before"));
    assert_eq!(early.facts().get("message"), Some("150"));
    let unacknowledged = Timeline {
        acknowledged: None,
        ..timeline
    };
    assert_eq!(unacknowledged.facts().get("acknowledged"), Some("none"));
    assert_eq!(unacknowledged.facts().get("reset"), Some("unknown"));
    assert_eq!(unacknowledged.facts().get("execution"), Some("none"));
    let delayed = Timeline {
        repair_delay: Some(Duration::from_millis(8_000)),
        ..timeline
    };
    assert_eq!(delayed.facts().get("repair-delay"), Some("8000000"));
}
