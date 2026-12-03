//! Tests of the product's actual `apply_with` implementation with NVX 0.2 records.
//! Kernel operations are recorded, while account files and entry validation are real.
//! The opt-in kernel test uses a private mount namespace and never silently skips.

use super::*;
use std::error::Error as _;
use std::net::Ipv6Addr;
use std::os::unix::fs::symlink;

use crate::base::guest::entry::AccountError;
use crate::base::guest::sys::{self, Errno, Mode, MountFlags, OpenFlags};
use nvx::guest::restore::{GuestRestore, GuestRestoreAction, GuestRestoreInput};
use nvx::guest_restore::{
    ExpectedResources, Export, ExportKind, Image, Network, RestoreSection, TransactionId, Upper,
};
use nvx::protocol::view::View as RecordView;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Effect {
    Reread(Device),
    Assemble(Assembly),
    Account(Identity),
    Generate(PathBuf),
    Export(String, Access),
    Resolver(PathBuf, IpAddr),
    Announce(Ipv4Addr),
    Bind(View),
    Stop,
    Close,
    Remove,
    Teardown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Fault {
    #[default]
    None,
    Reread,
    Assemble,
    Generate,
    Export,
    Resolver,
    Announce,
    Bind,
    MachineIdBind,
    ResolverBind,
    ResolverRollback,
    Remove,
}

struct RecordingSystem {
    image: tempfile::TempDir,
    effects: Vec<Effect>,
    deadlines: Vec<Option<Instant>>,
    fault: Fault,
}

impl RecordingSystem {
    fn new(fault: Fault) -> Self {
        let image = tempfile::tempdir().unwrap();
        fs::create_dir(image.path().join("etc")).unwrap();
        fs::write(
            image.path().join("etc/passwd"),
            b"root:x:0:0::/root:/bin/sh\nworkload:x:1000:1001::/home/workload:/bin/sh\n",
        )
        .unwrap();
        fs::write(
            image.path().join("etc/group"),
            b"root:x:0:\nworkload:x:1001:\n",
        )
        .unwrap();
        Self {
            image,
            effects: Vec::new(),
            deadlines: Vec::new(),
            fault,
        }
    }
}

impl System for RecordingSystem {
    type Root = PathBuf;
    type Export = ();
    type Binds = ();
    type Announcer = ();

    fn reread(
        &mut self,
        device: Device,
        _: Duration,
        deadline: Option<Instant>,
    ) -> Result<(), root::Error> {
        self.effects.push(Effect::Reread(device));
        self.deadlines.push(deadline);
        if self.fault == Fault::Reread {
            return Err(root::Error::Device {
                role: root::Role::Distro,
                step: root::DeviceStep::Reread,
                device: "/dev/vda".into(),
                error: Errno::EBUSY.into(),
            });
        }
        Ok(())
    }

    fn assemble(
        &mut self,
        assembly: &Assembly,
        deadline: Option<Instant>,
    ) -> Result<PathBuf, AssemblyError> {
        self.effects.push(Effect::Assemble(assembly.clone()));
        self.deadlines.push(deadline);
        if self.fault == Fault::Assemble {
            return Err(root::assemble(&Assembly {
                runtime: "relative".into(),
                ..assembly.clone()
            })
            .unwrap_err());
        }
        Ok(self.image.path().to_owned())
    }

    fn account(&mut self, root: &PathBuf, identity: &Identity) -> Result<(), entry::Error> {
        self.effects.push(Effect::Account(identity.clone()));
        check_account(root, identity)
    }

    fn generate(&mut self, path: &Path) -> io::Result<MachineId> {
        self.effects.push(Effect::Generate(path.to_owned()));
        if self.fault == Fault::Generate {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(MachineId::Generated(path.to_owned()))
    }

    fn mount_export(
        &mut self,
        _: &mut PathBuf,
        tag: &str,
        access: Access,
    ) -> Result<(), root::Error> {
        self.effects.push(Effect::Export(tag.to_owned(), access));
        if self.fault == Fault::Export {
            return Err(root::Error::Mount {
                mount: root::Mount::Export {
                    tag: tag.to_owned(),
                },
                error: Errno::ENOENT.into(),
            });
        }
        Ok(())
    }

    fn close(&mut self, (): ()) {
        self.effects.push(Effect::Close);
    }

    fn write_resolver(&mut self, path: &Path, server: IpAddr) -> io::Result<()> {
        self.effects.push(Effect::Resolver(path.to_owned(), server));
        if self.fault == Fault::Resolver {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(())
    }

    fn announce(&mut self, gateway: Ipv4Addr) -> Result<(), StartError> {
        self.effects.push(Effect::Announce(gateway));
        if self.fault == Fault::Announce {
            return Err(StartError::Spawn(io::Error::other("announcer refused")));
        }
        Ok(())
    }

    fn stop(&mut self, (): ()) {
        self.effects.push(Effect::Stop);
    }

    fn bind(&mut self, root: &PathBuf, view: &View) -> Result<(), entry::Error> {
        self.effects.push(Effect::Bind(view.clone()));
        view.entry(root).check()?;
        match self.fault {
            Fault::Bind => Err(entry::Error::Hostname),
            Fault::MachineIdBind => {
                Err(entry::Error::MachineId(mappings::MappingError::TargetKind))
            }
            Fault::ResolverBind => Err(entry::Error::Resolver(mappings::MappingError::MountPoint)),
            Fault::ResolverRollback => Err(entry::Error::Rollback {
                error: Box::new(entry::Error::Resolver(mappings::MappingError::TargetKind)),
                teardown: mappings::TeardownError::of(
                    "/etc/machine-id",
                    mappings::MappingError::MountPoint,
                ),
            }),
            _ => Ok(()),
        }
    }

    fn remove(&mut self, (): ()) -> Result<(), mappings::TeardownError> {
        self.effects.push(Effect::Remove);
        if self.fault == Fault::Remove {
            return Err(mappings::TeardownError::of(
                "/etc/machine-id",
                mappings::MappingError::MountPoint,
            ));
        }
        Ok(())
    }

    fn teardown(&mut self, _: PathBuf) -> Result<(), TeardownError> {
        self.effects.push(Effect::Teardown);
        Ok(())
    }
}

fn configuration() -> Configuration {
    Configuration {
        image: Image::Erofs {
            uuid: Some(nvx::uuid::Uuid::from_bytes([0x5a; 16])),
        },
        upper: Upper::Tmpfs {
            max_memory_percent: 50,
        },
        overlay: boot_root::OverlayMode::UntrustedLowers,
        export: Some(Export {
            kind: ExportKind::Aggregate,
        }),
        mappings: 3,
        network: Some(Network {
            dns: Some("10.0.0.1".parse().unwrap()),
            publication: Publication::Published,
            proxy: Some("http://10.0.0.1:3128".to_owned()),
        }),
        view: RecordView {
            hostname: b"clone".to_vec(),
            machine_id: MachineIdMode::Generated,
        },
        resources: ExpectedResources {
            cpus: 2,
            memory: 1 << 30,
        },
    }
}

fn record(configuration: Configuration) -> GuestRestoreRecord {
    let encoded = GuestRestoreRecord::new(
        Some(RestoreSection {
            transaction: TransactionId::from_bytes([0x22; 16]),
        }),
        configuration,
    )
    .unwrap()
    .encode();
    GuestRestoreRecord::decode(&encoded).unwrap()
}

fn template() -> RootTemplate {
    RootTemplate {
        workload_identity: Some((1000, 1001)),
        runtime: "/run/nvx".into(),
        distro: Device {
            mmio: crate::base::protocol::root::DISTRO_MMIO_BASE,
            sectors: Some(8),
        },
        scratch: Device {
            mmio: crate::base::protocol::root::SCRATCH_MMIO_BASE,
            sectors: Some(16),
        },
        timeout: Duration::from_secs(5),
        filesystem_tag: "microvm".to_owned(),
        gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
    }
}

fn expected_view() -> View {
    View {
        identity: Identity::new(1000, 1001),
        hostname: b"clone".to_vec(),
        machine_id: MachineId::Generated(PathBuf::from("/run/nvx").join(MACHINE_ID_FILE)),
        resolver: Some(PathBuf::from("/run/nvx").join(RESOLVER_FILE)),
    }
}

#[test]
fn invalid_or_expired_packets_cannot_reach_product_application() {
    let now = Instant::now();
    let timeout = Duration::from_secs(10);
    let valid = record(configuration()).encode();
    let cold = GuestRestoreRecord::new(None, configuration())
        .unwrap()
        .encode();
    let mut mismatched = configuration();
    mismatched.resources.cpus += 1;
    let mismatched = record(mismatched).encode();
    for (bytes, at) in [
        (Some(&valid[..valid.len() - 1]), now),
        (Some(valid.as_slice()), now + timeout),
        (None, now),
        (Some(cold.as_slice()), now),
        (Some(mismatched.as_slice()), now),
    ] {
        let mut restore =
            GuestRestore::with_resources(configuration().resources, Some(now), timeout, now);
        let mut system = RecordingSystem::new(Fault::None);
        if let Ok(accepted) = restore.accept(at, bytes) {
            let _ = apply_with(&mut system, &accepted, &template(), Some(now + timeout));
            panic!("an invalid or expired packet was accepted");
        }
        assert!(
            system.effects.is_empty(),
            "an invalid packet reached the application"
        );
    }
    let mut restore =
        GuestRestore::with_resources(configuration().resources, Some(now), timeout, now);
    assert!(restore.input(now, GuestRestoreInput::Request).is_err());
}

#[test]
fn a_packet_applies_every_product_effect_in_order_and_admission_waits_for_ready() {
    let now = Instant::now();
    let mut restore = GuestRestore::with_resources(
        configuration().resources,
        Some(now),
        Duration::from_secs(10),
        now,
    );
    let bytes = record(configuration()).encode();
    let accepted = restore.accept(now, Some(&bytes)).unwrap();
    let mut system = RecordingSystem::new(Fault::None);
    let applied = apply_with(&mut system, &accepted, &template(), restore.deadline()).unwrap();
    assert_eq!(
        system.effects,
        [
            Effect::Assemble(assembly(&template(), &configuration())),
            Effect::Account(Identity::new(1000, 1001)),
            Effect::Generate(PathBuf::from("/run/nvx").join(MACHINE_ID_FILE)),
            Effect::Export("microvm".to_owned(), Access::ReadWrite),
            Effect::Resolver(
                PathBuf::from("/run/nvx").join(RESOLVER_FILE),
                "10.0.0.1".parse().unwrap()
            ),
            Effect::Announce(Ipv4Addr::new(10, 0, 0, 1)),
            Effect::Bind(expected_view()),
        ]
    );
    assert_eq!(applied.identity, Some(Identity::new(1000, 1001)));
    assert_eq!(applied.proxy.as_deref(), Some("http://10.0.0.1:3128"));
    restore.complete(now, Ok(())).unwrap();
    assert!(restore.established().is_none());
    assert!(matches!(
        restore.input(now, GuestRestoreInput::Ready).unwrap(),
        GuestRestoreAction::Ready(_)
    ));
    assert!(restore.established().is_some());
    assert_eq!(
        system
            .effects
            .iter()
            .filter(|e| matches!(e, Effect::Generate(_)))
            .count(),
        1
    );
}

#[test]
fn assembly_uses_record_image_upper_overlay_and_trusted_template_identity() {
    for cap in [1, 50, 90] {
        let mut config = configuration();
        config.upper = Upper::Tmpfs {
            max_memory_percent: cap,
        };
        let assembled = assembly(&template(), &config);
        assert_eq!(
            assembled.upper,
            root::Upper::Tmpfs {
                max_memory_percent: Some(cap)
            }
        );
        assert_eq!(assembled.overlay, root::OverlayMode::UntrustedLowers);
        assert_eq!(assembled.distro, template().distro);
        assert_eq!(assembled.timeout, template().timeout);
        assert!(
            matches!(assembled.image, root::Image::Erofs { uuid: Some(uuid) } if uuid.as_bytes() == &[0x5a; 16])
        );
    }
    for trusted in [Some((1000, 1001)), None] {
        let mut system = RecordingSystem::new(Fault::None);
        let captured = RootTemplate {
            workload_identity: trusted,
            ..template()
        };
        let applied = apply_with(&mut system, &record(configuration()), &captured, None).unwrap();
        assert_eq!(
            applied.identity,
            trusted.map(|(uid, gid)| Identity::new(uid, gid))
        );
        assert_eq!(
            system
                .effects
                .iter()
                .filter(|effect| matches!(effect, Effect::Account(_)))
                .count(),
            usize::from(trusted.is_some())
        );
    }
}

#[test]
fn every_legacy_image_upper_overlay_and_identity_combination_keeps_its_product_inputs() {
    use crate::base::guest::entry::{AccountMode, Capabilities};
    use crate::base::uuid::Uuid as BaseUuid;

    let captured = template();
    let uuid = nvx::uuid::Uuid::from_bytes([0x5a; 16]);
    let guid = nvx::uuid::Uuid::from_bytes([0xd1; 16]);
    let images = [
        (
            Image::Erofs { uuid: None },
            root::Image::Erofs { uuid: None },
            false,
        ),
        (
            Image::Erofs { uuid: Some(uuid) },
            root::Image::Erofs {
                uuid: Some(BaseUuid::from_bytes([0x5a; 16])),
            },
            false,
        ),
        (
            Image::Gpt {
                disk_guid: None,
                first_partition_bound: 4096,
            },
            root::Image::Gpt {
                expected: Expected::new(),
                first_partition_bound: 4096,
            },
            true,
        ),
        (
            Image::Gpt {
                disk_guid: Some(guid),
                first_partition_bound: 4096,
            },
            root::Image::Gpt {
                expected: Expected::new().disk_guid(BaseUuid::from_bytes([0xd1; 16])),
                first_partition_bound: 4096,
            },
            true,
        ),
    ];
    let uppers = [
        (
            Upper::Tmpfs {
                max_memory_percent: 50,
            },
            root::Upper::Tmpfs {
                max_memory_percent: Some(50),
            },
        ),
        (
            Upper::Scratch {
                journal: boot_root::Journal::Allowed,
            },
            root::Upper::Scratch {
                device: captured.scratch,
                journal: root::Journal::Allowed,
            },
        ),
        (
            Upper::Scratch {
                journal: boot_root::Journal::Forbidden,
            },
            root::Upper::Scratch {
                device: captured.scratch,
                journal: root::Journal::Forbidden,
            },
        ),
    ];
    for (image, root_image, reread) in images {
        for (upper, root_upper) in &uppers {
            for (overlay, root_overlay) in [
                (
                    boot_root::OverlayMode::TrustedLowers,
                    root::OverlayMode::TrustedLowers,
                ),
                (
                    boot_root::OverlayMode::UntrustedLowers,
                    root::OverlayMode::UntrustedLowers,
                ),
            ] {
                for trusted_identity in [None, Some((1000, 1001))] {
                    let mut config = configuration();
                    config.image = image.clone();
                    config.upper = *upper;
                    config.overlay = overlay;
                    config.export = None;
                    config.mappings = 0;
                    config.network = None;
                    config.view.machine_id = MachineIdMode::Image;
                    let captured = RootTemplate {
                        workload_identity: trusted_identity,
                        ..template()
                    };
                    let mut system = RecordingSystem::new(Fault::None);
                    let applied =
                        apply_with(&mut system, &record(config), &captured, None).unwrap();
                    let expected = Assembly {
                        runtime: captured.runtime.clone(),
                        distro: captured.distro,
                        image: root_image.clone(),
                        upper: *root_upper,
                        overlay: root_overlay,
                        timeout: captured.timeout,
                    };
                    let identity = trusted_identity.map(|(uid, gid)| Identity::new(uid, gid));
                    let mut effects = Vec::new();
                    if reread {
                        effects.push(Effect::Reread(captured.distro));
                    }
                    effects.push(Effect::Assemble(expected));
                    effects.extend(identity.clone().map(Effect::Account));
                    effects.push(Effect::Bind(View {
                        identity: identity.clone().unwrap_or_else(|| Identity::new(0, 0)),
                        hostname: b"clone".to_vec(),
                        machine_id: MachineId::Image,
                        resolver: None,
                    }));
                    assert_eq!(system.effects, effects);
                    assert_eq!(applied.identity, identity);
                    if let Some(identity) = applied.identity {
                        assert!(identity.supplementary_groups().is_empty());
                        assert_eq!(identity.capability_set(), Capabilities::EMPTY);
                        assert_eq!(identity.account_mode(), AccountMode::Existing);
                    }
                }
            }
        }
    }

    let mut changed = configuration();
    changed.mappings = 7;
    changed.resources = ExpectedResources {
        cpus: 8,
        memory: 1 << 33,
    };
    let mut first = RecordingSystem::new(Fault::None);
    let mut second = RecordingSystem::new(Fault::None);
    apply_with(&mut first, &record(configuration()), &captured, None).unwrap();
    apply_with(&mut second, &record(changed), &captured, None).unwrap();
    assert_eq!(first.effects, second.effects);
}

#[test]
fn a_gpt_reread_precedes_assembly_and_shares_its_deadline() {
    let mut config = configuration();
    config.image = Image::Gpt {
        disk_guid: Some(nvx::uuid::Uuid::from_bytes([0xd1; 16])),
        first_partition_bound: 4096,
    };
    config.upper = Upper::Scratch {
        journal: boot_root::Journal::Forbidden,
    };
    let deadline = Some(Instant::now() + Duration::from_secs(10));
    let mut system = RecordingSystem::new(Fault::None);
    apply_with(&mut system, &record(config.clone()), &template(), deadline).unwrap();
    assert_eq!(system.effects[0], Effect::Reread(template().distro));
    assert_eq!(
        system.effects[1],
        Effect::Assemble(assembly(&template(), &config))
    );
    assert_eq!(system.deadlines, [deadline, deadline]);
    let mut refused = RecordingSystem::new(Fault::Reread);
    assert!(matches!(
        apply_with(&mut refused, &record(config), &template(), deadline),
        Err(ApplyError::Gpt(_))
    ));
    assert_eq!(refused.effects, [Effect::Reread(template().distro)]);
}

#[test]
fn absent_or_inconsistent_workload_accounts_fail_before_generating_or_mounting() {
    type Refusal = fn(&AccountError) -> bool;
    let passwd = b"workload:x:1000:1001::/home/workload:/bin/sh\n".as_slice();
    let group = b"workload:x:1001:\n".as_slice();
    let cases: [(&[u8], &[u8], Refusal); 4] = [
        (b"root:x:0:0::/root:/bin/sh\n".as_slice(), group, |error| {
            matches!(error, AccountError::Missing)
        }),
        (
            b"workload:x:1000:999::/home/workload:/bin/sh\n".as_slice(),
            group,
            |error| matches!(error, AccountError::PrimaryGroup(999)),
        ),
        (passwd, b"root:x:0:\n", |error| {
            matches!(error, AccountError::Group)
        }),
        (b"workload:x:1000:1001::home:/bin/sh\n", group, |error| {
            matches!(error, AccountError::Home)
        }),
    ];
    for (passwd, group, refusal) in cases {
        let mut system = RecordingSystem::new(Fault::None);
        fs::write(system.image.path().join("etc/passwd"), passwd).unwrap();
        fs::write(system.image.path().join("etc/group"), group).unwrap();
        let error =
            apply_with(&mut system, &record(configuration()), &template(), None).unwrap_err();
        let ApplyError::Account {
            error: entry::Error::Account(account),
            teardown: None,
        } = error
        else {
            panic!("{error}");
        };
        assert!(refusal(&account), "{account}");
        assert_eq!(system.effects.len(), 3);
        assert_eq!(
            system.effects[1],
            Effect::Account(Identity::new(1000, 1001))
        );
        assert_eq!(system.effects[2], Effect::Teardown);
    }
    let mut missing = RecordingSystem::new(Fault::None);
    fs::remove_file(missing.image.path().join("etc/passwd")).unwrap();
    assert!(matches!(
        apply_with(&mut missing, &record(configuration()), &template(), None),
        Err(ApplyError::Account {
            error: entry::Error::Account(AccountError::Read(entry::Database::Passwd, _)),
            teardown: None,
        })
    ));
    assert_eq!(missing.effects.last(), Some(&Effect::Teardown));

    let mut without_identity = RecordingSystem::new(Fault::None);
    fs::remove_file(without_identity.image.path().join("etc/passwd")).unwrap();
    fs::remove_file(without_identity.image.path().join("etc/group")).unwrap();
    let captured = RootTemplate {
        workload_identity: None,
        ..template()
    };
    let applied = apply_with(
        &mut without_identity,
        &record(configuration()),
        &captured,
        None,
    )
    .unwrap();
    assert!(applied.identity.is_none());
    assert!(
        !without_identity
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::Account(_)))
    );
}

#[test]
fn assembly_failure_is_final_and_has_no_account_generation_or_teardown() {
    let mut system = RecordingSystem::new(Fault::Assemble);
    assert!(matches!(
        apply_with(&mut system, &record(configuration()), &template(), None),
        Err(ApplyError::Assembly(_))
    ));
    assert_eq!(
        system.effects,
        [Effect::Assemble(assembly(&template(), &configuration()))]
    );
}

#[test]
fn image_and_generated_machine_ids_and_hostnames_reach_the_runtime_view() {
    for mode in [MachineIdMode::Image, MachineIdMode::Generated] {
        let mut config = configuration();
        config.view.machine_id = mode;
        let mut system = RecordingSystem::new(Fault::None);
        let applied = apply_with(&mut system, &record(config), &template(), None).unwrap();
        assert_eq!(applied.hostname, b"clone");
        let expected = if mode == MachineIdMode::Image {
            MachineId::Image
        } else {
            expected_view().machine_id
        };
        assert_eq!(applied.machine_id, expected);
        assert_eq!(
            system
                .effects
                .iter()
                .filter(|e| matches!(e, Effect::Generate(_)))
                .count(),
            usize::from(mode == MachineIdMode::Generated)
        );
        assert!(system.effects.iter().any(|e| matches!(e, Effect::Bind(view) if view.hostname == b"clone" && view.machine_id == applied.machine_id)));
    }
}

#[test]
fn generation_and_view_failures_keep_their_classes_and_cleanup_order() {
    for fault in [
        Fault::Generate,
        Fault::Bind,
        Fault::MachineIdBind,
        Fault::ResolverBind,
        Fault::ResolverRollback,
    ] {
        let mut system = RecordingSystem::new(fault);
        let error =
            apply_with(&mut system, &record(configuration()), &template(), None).unwrap_err();
        assert!(matches!(
            (&error, fault),
            (ApplyError::MachineId { .. }, Fault::Generate)
                | (ApplyError::View { .. }, Fault::Bind)
                | (
                    ApplyError::View {
                        error: entry::Error::MachineId(_),
                        ..
                    },
                    Fault::MachineIdBind
                )
                | (
                    ApplyError::Network {
                        error: NetworkError::Bind(_),
                        ..
                    },
                    Fault::ResolverBind
                )
                | (
                    ApplyError::Network {
                        error: NetworkError::Bind(entry::Error::Rollback { .. }),
                        ..
                    },
                    Fault::ResolverRollback
                )
        ));
        assert!(error.source().is_some());
        assert_eq!(system.effects.last(), Some(&Effect::Teardown));
        if matches!(
            fault,
            Fault::Bind | Fault::MachineIdBind | Fault::ResolverBind | Fault::ResolverRollback
        ) {
            assert_eq!(
                &system.effects[system.effects.len() - 3..],
                [Effect::Stop, Effect::Close, Effect::Teardown]
            );
        }
    }
}

#[test]
fn both_export_shapes_mount_the_templates_device_without_changing_caller_inputs() {
    for kind in [ExportKind::Directory, ExportKind::Aggregate] {
        let mut config = configuration();
        config.export = Some(Export { kind });
        config.mappings = 1;
        let before = config.clone();
        let mut system = RecordingSystem::new(Fault::None);
        let applied = apply_with(&mut system, &record(config.clone()), &template(), None).unwrap();
        assert!(applied.export.is_some());
        assert_eq!(config, before);
        assert!(
            system
                .effects
                .contains(&Effect::Export("microvm".to_owned(), Access::ReadWrite))
        );
    }
}

#[test]
fn dns_proxy_and_publication_are_independent_record_settings() {
    for dns in [
        None,
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ] {
        for publication in [Publication::Published, Publication::Unpublished] {
            let mut config = configuration();
            config.network.as_mut().unwrap().dns = dns;
            config.network.as_mut().unwrap().publication = publication;
            let mut system = RecordingSystem::new(Fault::None);
            let applied = apply_with(&mut system, &record(config), &template(), None).unwrap();
            assert_eq!(applied.resolver.is_some(), dns.is_some());
            assert_eq!(applied.proxy.as_deref(), Some("http://10.0.0.1:3128"));
            assert_eq!(
                applied.announcer.is_some(),
                publication == Publication::Published
            );
            assert_eq!(
                system
                    .effects
                    .iter()
                    .filter(|e| matches!(e, Effect::Resolver(_, _)))
                    .count(),
                usize::from(dns.is_some())
            );
        }
    }
}

#[test]
fn absent_export_network_dns_and_proxy_do_not_create_product_effects() {
    for network in [
        None,
        Some(Network {
            dns: None,
            publication: Publication::Unpublished,
            proxy: None,
        }),
        Some(Network {
            dns: None,
            publication: Publication::Unpublished,
            proxy: Some("http://10.0.0.1:3128".to_owned()),
        }),
    ] {
        let mut config = configuration();
        config.export = None;
        config.mappings = 0;
        config.network = network.clone();
        config.view.machine_id = MachineIdMode::Image;
        let mut system = RecordingSystem::new(Fault::None);
        let gatewayless = RootTemplate {
            gateway: None,
            ..template()
        };
        let applied = apply_with(&mut system, &record(config), &gatewayless, None).unwrap();
        assert!(applied.export.is_none());
        assert!(applied.resolver.is_none());
        assert!(applied.announcer.is_none());
        assert_eq!(applied.proxy, network.and_then(|network| network.proxy));
        assert!(!system.effects.iter().any(|effect| matches!(
            effect,
            Effect::Generate(_)
                | Effect::Export(_, _)
                | Effect::Resolver(_, _)
                | Effect::Announce(_)
        )));
    }
}

#[test]
fn export_resolver_and_announcer_failures_close_the_export_before_teardown() {
    for fault in [Fault::Export, Fault::Resolver, Fault::Announce] {
        let mut system = RecordingSystem::new(fault);
        let error =
            apply_with(&mut system, &record(configuration()), &template(), None).unwrap_err();
        assert!(matches!(
            (&error, fault),
            (ApplyError::Export { .. }, Fault::Export)
                | (
                    ApplyError::Network { .. },
                    Fault::Resolver | Fault::Announce
                )
        ));
        assert!(error.source().is_some());
        assert_eq!(system.effects.last(), Some(&Effect::Teardown));
        assert_eq!(
            system.effects.contains(&Effect::Close),
            fault != Fault::Export
        );
        assert!(!system.effects.iter().any(|e| matches!(e, Effect::Bind(_))));
    }
    let mut system = RecordingSystem::new(Fault::None);
    let no_gateway = RootTemplate {
        gateway: None,
        ..template()
    };
    assert!(matches!(
        apply_with(&mut system, &record(configuration()), &no_gateway, None),
        Err(ApplyError::Network {
            error: NetworkError::Gateway,
            ..
        })
    ));
    assert_eq!(
        &system.effects[system.effects.len() - 2..],
        [Effect::Close, Effect::Teardown]
    );
}

#[test]
fn teardown_removes_runtime_binds_before_root_even_when_bind_removal_fails() {
    for fault in [Fault::None, Fault::Remove] {
        for has_announcer in [false, true] {
            for has_export in [false, true] {
                let mut system = RecordingSystem::new(fault);
                let applied =
                    apply_with(&mut system, &record(configuration()), &template(), None).unwrap();
                let before = system.effects.len();
                let outcome = teardown_with(
                    &mut system,
                    has_announcer.then_some(()),
                    has_export.then_some(()),
                    applied.binds,
                    applied.root,
                );
                assert_eq!(outcome.is_err(), fault == Fault::Remove);
                let mut expected = Vec::new();
                if has_announcer {
                    expected.push(Effect::Stop);
                }
                if has_export {
                    expected.push(Effect::Close);
                }
                expected.extend([Effect::Remove, Effect::Teardown]);
                assert_eq!(&system.effects[before..], expected);
                if let Err(error) = outcome {
                    assert!(error.root().is_none());
                    let binds = error.binds().unwrap();
                    assert_eq!(binds.failures().len(), 1);
                    assert_eq!(binds.failures()[0].target(), Path::new("/etc/machine-id"));
                    assert_eq!(error.to_string(), binds.to_string());
                }
            }
        }
    }
}

#[test]
fn live_resolver_bytes_permissions_and_existing_files_or_symlinks_are_checked() {
    for server in [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("resolv.conf");
        sys::with_thread_umask(0o077, || write_resolver_file(&path, server)).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!("nameserver {server}\n")
        );
        let absent = directory.path().join("absent");
        let dangling = directory.path().join("dangling");
        symlink(&absent, &dangling).unwrap();
        assert_eq!(
            write_resolver_file(&dangling, server).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(!absent.exists());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o444
        );
        assert_eq!(
            write_resolver_file(&path, server).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let link = directory.path().join("link");
        symlink(&path, &link).unwrap();
        assert_eq!(
            write_resolver_file(&link, server).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!("nameserver {server}\n")
        );
    }
}

#[test]
fn real_application_refuses_invalid_runtime_or_missing_gpt_device_before_mounting() {
    let relative = RootTemplate {
        runtime: "relative".into(),
        ..template()
    };
    assert!(matches!(
        apply(&record(configuration()), &relative, None),
        Err(ApplyError::Assembly(_))
    ));
    let mut config = configuration();
    config.image = Image::Gpt {
        disk_guid: None,
        first_partition_bound: 4096,
    };
    let immediate = RootTemplate {
        timeout: Duration::ZERO,
        ..relative
    };
    let error = apply(&record(config), &immediate, None).unwrap_err();
    let ApplyError::Gpt(root::Error::Missing { role, mmio }) = error else {
        panic!("without an NVX MMIO device, GPT lookup must report the missing distro: {error:?}")
    };
    assert_eq!(role, root::Role::Distro);
    assert_eq!(mmio, immediate.distro.mmio);
    let error = ApplyError::Account {
        error: entry::Error::Account(AccountError::Missing),
        teardown: None,
    };
    assert!(error.to_string().contains("workload identity"));
    assert!(error.source().unwrap().to_string().contains("passwd"));
}

#[test]
fn runtime_view_checks_hostnames_and_mount_roots_without_needing_privileges() {
    let directory = tempfile::tempdir().unwrap();
    let view = View {
        machine_id: MachineId::Image,
        resolver: None,
        ..expected_view()
    };
    view.entry(directory.path()).check().unwrap();
    for hostname in [Vec::new(), vec![b'h'; 65], b"a\0b".to_vec()] {
        let invalid = View {
            hostname,
            ..view.clone()
        };
        assert!(matches!(
            invalid.entry(directory.path()).check(),
            Err(entry::Error::Hostname)
        ));
    }
    view.entry(directory.path())
        .bind_runtime()
        .unwrap()
        .remove()
        .unwrap();
    for bound in [
        View {
            machine_id: expected_view().machine_id,
            ..view.clone()
        },
        View {
            resolver: Some("/run/nvx/resolv.conf".into()),
            ..view.clone()
        },
        expected_view(),
    ] {
        assert!(matches!(
            bound.entry(directory.path()).bind_runtime(),
            Err(entry::Error::Root(_))
        ));
    }
}

#[test]
fn application_error_descriptions_and_sources_keep_the_legacy_product_contract() {
    let missing = root::Error::Missing {
        role: root::Role::Distro,
        mmio: 0,
    };
    let refusal = missing.to_string();
    let error = ApplyError::Gpt(missing);
    assert_eq!(
        error.to_string(),
        format!("the reread of the GPT disk's partition table failed: {refusal}")
    );
    assert_eq!(error.source().unwrap().to_string(), refusal);

    let mut system = RecordingSystem::new(Fault::Assemble);
    let error = apply_with(&mut system, &record(configuration()), &template(), None).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("the root's assembly failed: {}", error.source().unwrap())
    );

    let error = ApplyError::Account {
        error: entry::Error::Account(AccountError::Missing),
        teardown: None,
    };
    assert_eq!(
        error.to_string(),
        "the root refuses the workload identity: the account is unavailable: no passwd entry has the user ID"
    );
    assert_eq!(
        error.source().unwrap().to_string(),
        "the account is unavailable: no passwd entry has the user ID"
    );
    assert!(format!("{error:?}").starts_with("Account { error: Account(Missing)"));

    let exists = io::Error::from(io::ErrorKind::AlreadyExists).to_string();
    let error = ApplyError::MachineId {
        error: io::ErrorKind::AlreadyExists.into(),
        teardown: None,
    };
    assert_eq!(
        error.to_string(),
        format!("the workload's machine ID cannot be generated: {exists}")
    );
    assert_eq!(error.source().unwrap().to_string(), exists);

    let error = ApplyError::View {
        error: entry::Error::Hostname,
        teardown: None,
    };
    assert_eq!(
        error.to_string(),
        "the workload's hostname or machine ID cannot be set: the hostname is invalid"
    );
    assert_eq!(
        error.source().unwrap().to_string(),
        "the hostname is invalid"
    );

    let unmounted = root::Error::Mount {
        mount: root::Mount::Export {
            tag: "microvm".into(),
        },
        error: Errno::ENOENT.into(),
    };
    let refusal = unmounted.to_string();
    let error = ApplyError::Export {
        error: unmounted,
        teardown: None,
    };
    assert_eq!(
        error.to_string(),
        format!("the host export cannot be mounted: {refusal}")
    );
    assert_eq!(error.source().unwrap().to_string(), refusal);

    let error = ApplyError::Network {
        error: NetworkError::Write(io::ErrorKind::AlreadyExists.into()),
        teardown: None,
    };
    assert_eq!(
        error.to_string(),
        format!(
            "the network settings cannot be applied: the resolver file cannot be written: {exists}"
        )
    );
    assert_eq!(
        error.source().unwrap().source().unwrap().to_string(),
        exists
    );

    let unbound = entry::Error::Resolver(mappings::MappingError::TargetKind);
    let refusal = unbound.to_string();
    let error = ApplyError::Network {
        error: NetworkError::Bind(unbound),
        teardown: None,
    };
    assert_eq!(
        error.to_string(),
        format!("the network settings cannot be applied: {refusal}")
    );
    assert_eq!(
        error.source().unwrap().source().unwrap().to_string(),
        mappings::MappingError::TargetKind.to_string()
    );

    let error = ApplyError::Network {
        error: NetworkError::Gateway,
        teardown: None,
    };
    assert_eq!(
        error.to_string(),
        "the network settings cannot be applied: the network publishes the workload's listeners, but the template names no IPv4 gateway to announce them to"
    );
    assert!(error.source().unwrap().source().is_none());

    let denied = io::Error::from(Errno::EACCES).to_string();
    let error = ApplyError::Network {
        error: NetworkError::Announcer(StartError::Bind(Errno::EACCES.into())),
        teardown: None,
    };
    assert_eq!(
        error.to_string(),
        format!(
            "the network settings cannot be applied: the announcer's socket cannot be bound to a privileged source port: {denied}"
        )
    );
    assert_eq!(
        error.source().unwrap().source().unwrap().to_string(),
        denied
    );

    let now = Instant::now();
    let mut restore = GuestRestore::with_resources(
        configuration().resources,
        Some(now),
        Duration::from_secs(10),
        now,
    );
    let accepted = restore
        .accept(now, Some(&record(configuration()).encode()))
        .unwrap();
    let mut system = RecordingSystem::new(Fault::None);
    fs::write(system.image.path().join("etc/passwd"), b"").unwrap();
    let error = apply_with(&mut system, &accepted, &template(), restore.deadline()).unwrap_err();
    let failure = restore.complete(now, Err(Box::new(error))).unwrap_err();
    assert!(failure.source().unwrap().is::<ApplyError>());
    assert_eq!(
        failure.to_string(),
        "the activation failed in its activating state: the record's application failed: the \
         root refuses the workload identity: the account is unavailable: no passwd entry has the \
         user ID"
    );
}

#[test]
#[ignore = "needs root and Linux 6.8 or later; fails rather than silently skipping"]
fn live_machine_id_and_resolver_binds_keep_root_busy_until_explicit_removal() {
    assert!(nix::unistd::geteuid().is_root(), "this gate requires root");
    sys::enter_private_mount_namespace().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let root_path = directory.path().join("root");
    let runtime = directory.path().join("runtime");
    fs::create_dir(&root_path).unwrap();
    fs::create_dir(&runtime).unwrap();
    let root = sys::path_c_string(&root_path).unwrap();
    sys::mount(
        Some(c"tmpfs"),
        &root,
        Some(c"tmpfs"),
        MountFlags::empty(),
        Some(c"mode=0755"),
    )
    .unwrap();
    fs::create_dir(root_path.join("etc")).unwrap();
    let original_id = b"0123456789abcdef0123456789abcdef\n";
    let original_resolver = b"nameserver 192.0.2.53\n";
    fs::write(root_path.join("etc/machine-id"), original_id).unwrap();
    fs::write(root_path.join("etc/resolv.conf"), original_resolver).unwrap();
    let status = sys::file_status(
        &sys::open(
            &root,
            OpenFlags::O_PATH | OpenFlags::O_CLOEXEC,
            Mode::empty(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(status.mount_root, "kernel must support unique mount IDs");
    let mut system = LiveSystem;
    let generated_path = runtime.join(MACHINE_ID_FILE);
    let machine_id = system.generate(&generated_path).unwrap();
    let generated = fs::read(&generated_path).unwrap();
    assert_eq!(generated.len(), original_id.len());
    assert_ne!(generated, original_id);
    assert_eq!(
        system.generate(&generated_path).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    let resolver_path = runtime.join(RESOLVER_FILE);
    system
        .write_resolver(&resolver_path, "10.0.0.1".parse().unwrap())
        .unwrap();
    let view = View {
        machine_id,
        resolver: Some(resolver_path),
        ..expected_view()
    };
    let binds = view.entry(&root_path).bind_runtime().unwrap();
    for (path, expected) in [
        ("etc/machine-id", generated.as_slice()),
        ("etc/resolv.conf", b"nameserver 10.0.0.1\n".as_slice()),
    ] {
        let target = root_path.join(path);
        assert_eq!(fs::read(&target).unwrap(), expected);
        assert_eq!(
            fs::OpenOptions::new()
                .write(true)
                .open(&target)
                .unwrap_err()
                .raw_os_error(),
            Some(Errno::EROFS as i32)
        );
    }
    assert_eq!(sys::unmount(&root), Err(Errno::EBUSY));
    system.remove(binds).unwrap();
    assert_eq!(
        fs::read(root_path.join("etc/machine-id")).unwrap(),
        original_id
    );
    assert_eq!(
        fs::read(root_path.join("etc/resolv.conf")).unwrap(),
        original_resolver
    );
    sys::unmount(&root).unwrap();
}
