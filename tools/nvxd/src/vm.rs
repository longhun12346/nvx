//! The sidecar's VM: launched through NVX's host VM API with the runtime adapter's guest agent, and
//! served by one thread that owns the launched process, its control session and the serving loop.
//!
//! The thread carries the execution messages between the host and the guest and reports the
//! executions' output and end through an [`Events`] callback. Commands reach it through a channel.
//!
//! The serving loop preserves the sidecar's shared-VM, session, mount, cancellation and
//! backpressure semantics.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nvx::host::config::{
    BlockGeometry, Boot, Capacity, CaptureConfig, ConsoleAttachment, DiskCapture, Invariants,
    LayeredRoot, NetworkConfig, RootConfig as NvxRootConfig, UpperConfig,
    VmConfig as NvxVmConfig,
};
use nvx::host::network::{Access, NetworkPolicy};
use nvx::host::filesystem::{Bind, ExportChild, ExportPlan, Owner};
use nvx::host::runtime::{ArtifactIdentity, Hypervisor};
use nvx::host::vm::{self, VmDir};
use nvx::host::restore::{RestoreAction, RestoreEvidence, RestoreInput, RestorePhase};
use nvx::guest_restore::{GuestRestoreRecord, TransactionId};
use nvx::protocol::root::{OverlayMode, RootImage};
use nvx::protocol::view::{MachineIdMode, View};
use runtime_adapter::base::exec::peer::{Event as PeerEvent, Peer};
use runtime_adapter::base::exec::{Cause, Key, Limits, Outcome, Status, Stream, Timers, Window};
use runtime_adapter::exec::{GuestMessage, HostMessage, Start};
use runtime_adapter::frame::Message;
use runtime_adapter::host::{self as adapter_host, Client};
use runtime_adapter::initramfs;
use runtime_adapter::root::{Listeners, RootConfig as AdapterRootConfig};
use runtime_adapter::runtime::{self as adapter_runtime, Artifacts, Runtime as AdapterRuntime};
use runtime_adapter::snapshot as adapter_snapshot;

use crate::live;

const START_TIMEOUT: Duration = Duration::from_secs(60);
const SESSION_TIMEOUT: Duration = Duration::from_secs(30);
/// Shutdown must not inherit a normal session's long reply wait from a stalled guest.
const STOP_GUEST_TIMEOUT: Duration = Duration::from_secs(1);
/// The verified VMM process must confirm exit even after the graceful guest stop failed.
const STOP_PROCESS_TIMEOUT: Duration = Duration::from_secs(5);
const EXEC_CHUNK: u32 = 16 * 1024;
const EXEC_INPUT_FRAMES: u32 = 4;
const EXEC_OUTPUT_FRAMES: u32 = 8;
const EXEC_GRACE: Duration = Duration::from_secs(1);
const EXEC_SETTLEMENT: Duration = Duration::from_secs(5);
/// How long the serving thread waits for a guest message before it looks at its commands again.
const WAKE: Duration = Duration::from_millis(20);

/// Everything a VM is launched with.
#[derive(Clone, Debug)]
pub struct VmConfig {
    /// Incremented before spawn, released only after a confirmed exit or a clean spawn failure.
    pub live_processes: Arc<AtomicUsize>,
    /// The OpenVMM executable.
    pub openvmm: PathBuf,
    /// The guest kernel (`vmlinux`).
    pub kernel: PathBuf,
    /// NVX's base initramfs, which the VM boots a copy of with the guest agent in it.
    pub initrd: PathBuf,
    /// The guest agent (static musl executable).
    pub guest_agent: PathBuf,
    /// The EROFS image of the root.
    pub distro: PathBuf,
    pub hypervisor: Hypervisor,
    /// The directory of the sandbox's store; created if needed.
    pub store: PathBuf,
    /// An optional NVX 0.2 snapshot directory to restore instead of cold booting.
    pub snapshot: Option<PathBuf>,
    pub memory_mib: u32,
    /// Fixed for this VM's lifetime; one of 1, 2, 4 or 8.
    pub processors: u32,
    /// Maximum simultaneous isolated sessions. The guest also enforces this storage-budget divisor.
    pub session_capacity: u64,
    /// Passed to OpenVMM as `--cpu-profile`.
    pub cpu_profile: String,
    pub guest_build: String,
    /// An empty directory the aggregate virtio-fs device is created with: OpenVMM makes the device,
    /// and with it the export channel, only for at least one export. Sessions' workspaces and
    /// mounts are exported through the channel later.
    pub anchor: PathBuf,
    /// The VM's generation, which every export request names.
    pub generation: u64,
    /// The pipe name `Vm::launch` chooses for the export channel.
    pub control_pipe: String,
    /// The VM's network device and policy, or `None` for a guest with loopback only.
    pub network: Option<NetworkConfig>,
}

/// Captures a platform snapshot and publishes it at `destination`.
///
/// Capture VMs are separate from the shared workload VM. They have no filesystem export and use a
/// deny-all network policy, so the resulting snapshot contains only the trusted boot state.
pub fn capture_snapshot(config: &VmConfig, destination: &std::path::Path) -> Result<(), (String, String)> {
    if config.snapshot.is_some() {
        return Err(failure(
            "E_BACKEND_START",
            "a capture cannot restore another snapshot",
        ));
    }
    if destination.exists() {
        return Err(failure(
            "E_SNAPSHOT_EXISTS",
            format!("the snapshot destination {} already exists", destination.display()),
        ));
    }
    let warm = warm_assets(config)?;
    vm::create_private_dir(&config.store).map_err(|e| classify(&e))?;
    let capture_dir = config.store.join("capture");
    vm::create_private_dir(&capture_dir).map_err(|e| classify(&e))?;
    let dir = VmDir::open(&capture_dir).map_err(|e| classify(&e))?;
    let settings = bootstrap_config(config).encode();
    let image = dir.path().join("capture-initramfs");
    std::fs::copy(&warm.initramfs, &image)
        .and_then(|_| initramfs::append_bootstrap(&image, &settings))
        .map_err(|error| failure("E_BACKEND_START_ASSET", error))?;
    let runtime = warm.runtime.launch(&image, config.hypervisor, Some(config.cpu_profile.clone()), Vec::new());
    let geometry = capture_geometry(&config.distro)?;
    let capture = CaptureConfig {
        disks: DiskCapture::Fresh {
            image: geometry,
            scratch: BlockGeometry {
                length: 64 * 1024 * 1024,
                ..geometry
            },
        },
        processors: Capacity {
            boot: u64::from(config.processors),
            capacity: u64::from(config.processors),
        },
        memory: Capacity {
            boot: u64::from(config.memory_mib),
            capacity: u64::from(config.memory_mib),
        },
        invariants: bootstrap_invariants(config)?,
    };
    let vm_config = NvxVmConfig {
        processors: config.processors,
        memory_mib: u64::from(config.memory_mib),
        root: NvxRootConfig::Blockless,
        view: View {
            hostname: b"nvxd-capture".to_vec(),
            machine_id: MachineIdMode::Image,
        },
        network: config.network.as_ref().map(|network| NetworkConfig {
            guest_network: network.guest_network,
            policy: NetworkPolicy::new(Access::Deny),
        }),
        filesystem: None,
        console: ConsoleAttachment::Disconnected,
        boot: Some(Boot {
            command_line: "nvx_sandbox=1".to_owned(),
            memory_capacity_mib: None,
            capture: Some(capture),
        }),
    };
    vm_config.check_command_line().map_err(|e| classify(&e))?;
    let prepared = vm::create(&runtime, &vm_config, None, &dir).map_err(|e| classify(&e))?;
    let context = prepared.capture_context().cloned().ok_or_else(|| {
        failure("E_BACKEND_START", "capture preparation returned no capture context")
    })?;
    let launched = spawn_recorded(config, &dir, prepared)?;
    let deadline = Instant::now() + START_TIMEOUT;
    let exited = match launched.process.wait(deadline) {
        Ok(Some(exited)) => exited,
        result => {
            let problem = match result {
                Err(error) => failure("E_BACKEND_START", format!("cannot wait for capture: {error}")),
                _ => failure("E_BACKEND_START_TIMEOUT", "the capture VM did not exit before its deadline"),
            };
            let now = Instant::now();
            vm::stop(&launched.process, &launched.outputs, |_| false, now, now + SESSION_TIMEOUT)
                .map_err(|error| failure("E_BACKEND_STOP", format!(
                    "{}; could not confirm exit of capture {:?} in {}: {error}",
                    problem.1, launched.process.reference(), dir.path().display()
                )))?;
            config.live_processes.fetch_sub(1, Ordering::SeqCst);
            return Err(problem);
        }
    };
    config.live_processes.fetch_sub(1, Ordering::SeqCst);
    drop(launched);
    adapter_snapshot::finish_capture(&dir, &context, &exited).map_err(|e| classify(&e))?;
    adapter_snapshot::publish_capture(&dir, destination).map_err(|e| classify(&e))?;
    std::fs::remove_dir_all(&capture_dir).map_err(|error| {
        failure(
            "E_BACKEND_STOP",
            format!("cannot remove capture VM directory {}: {error}", capture_dir.display()),
        )
    })?;
    Ok(())
}

fn capture_geometry(path: &std::path::Path) -> Result<BlockGeometry, (String, String)> {
    let length = std::fs::metadata(path)
        .map_err(|error| failure("E_BACKEND_START_ASSET", format!("cannot read {}: {error}", path.display())))?
        .len();
    if length == 0 || !length.is_multiple_of(512) {
        return Err(failure(
            "E_BACKEND_START_ASSET",
            format!("capture image {} needs a nonzero multiple of 512 bytes", path.display()),
        ));
    }
    Ok(BlockGeometry {
        length,
        logical_block_size: 512,
        physical_block_size: 4096,
    })
}

/// A request for the serving thread.
pub enum Command {
    Exec {
        id: String,
        arguments: Vec<Vec<u8>>,
        working_directory: Option<Vec<u8>>,
        environment: Vec<Vec<u8>>,
        timeout: Option<Duration>,
        resources: Resources,
        /// The isolated guest session the execution runs in, if any.
        session: Option<u64>,
        reply: Sender<Result<(), String>>,
    },
    /// Sends a session request (open, close, bind, unbind); the guest answers `SessionOk` or
    /// `SessionFailed`.
    Session { message: Message, reply: Sender<Result<(), String>> },
    /// Binds a child of the host export at a target in the guest root.
    Mount { source: String, target: String, read_only: bool, reply: Sender<Result<(), String>> },
    /// Unmounts a target that a `Mount` bound.
    Unmount { target: String, reply: Sender<Result<(), String>> },
    /// Cancels an execution by the name it was started with.
    Cancel { id: String },
    /// Ends the VM.
    Stop,
}

/// The resource limits of one execution as the guest applies them; 0 in a field means none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Resources {
    /// The most memory the execution's processes use together, in bytes.
    pub memory_bytes: u64,
    /// The share of one processor, in percent (it may exceed 100).
    pub cpu_percent: u64,
    /// The most processes and threads.
    pub pids: u64,
}

impl Resources {
    fn any(&self) -> bool {
        self.memory_bytes > 0 || self.cpu_percent > 0 || self.pids > 0
    }
}

/// What the serving thread reports about an execution.
pub enum Event {
    Output { id: String, stderr: bool, bytes: Vec<u8> },
    Exit { id: String, outcome: ExitOutcome },
    /// The VM is gone (its process ended or the control session broke), not stopped by us. Sent
    /// once, after the `Exit` events of the executions it took with it.
    Lost { detail: String },
}

/// What the launched VM's process is, for memory control and port checks.
#[derive(Clone, Copy, Debug)]
pub struct VmProcess {
    pub pid: u32,
    pub start_time: u64,
}

/// How an execution ended, in the vocabulary of the sidecar's `exec.exit` event.
pub struct ExitOutcome {
    /// `exited`, `signaled`, `cancelled`, `timeout` or `lost`.
    pub kind: &'static str,
    pub code: Option<i64>,
    pub truncated: bool,
    /// Why the program did not start, if it did not.
    pub launch_failure: Option<String>,
    /// `oom` when the kernel killed the execution because it reached its own memory limit, `vmOom`
    /// when it did because the guest ran out of memory, empty otherwise.
    pub detail: &'static str,
}

/// A running VM: the channel to its serving thread and the thread.
pub struct Vm {
    commands: Sender<Command>,
    thread: std::sync::Mutex<Option<JoinHandle<Result<(), (String, String)>>>>,
    process: VmProcess,
    control: Arc<live::Channel>,
}

impl Vm {
    /// Launches the VM and waits until its guest is ready for executions. `events` is called, on
    /// the serving thread, for every event of every execution.
    pub fn launch(
        config: VmConfig,
        events: impl Fn(Event) -> bool + Send + 'static,
    ) -> Result<Vm, (String, String)> {
        let mut config = config;
        let nonce = {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos() as u64);
            nanos ^ (u64::from(std::process::id()) << 40) ^ config.generation.rotate_left(17)
        };
        let pipe = live::pipe_name(nonce);
        config.control_pipe = pipe.clone();
        let control = Arc::new(live::Channel::new(pipe, config.generation));
        let (commands, receiver) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<VmProcess, (String, String)>>();
        let thread = std::thread::Builder::new()
            .name("nvxd-vm".to_owned())
            .spawn(move || serve(config, receiver, ready_tx, events))
            .map_err(|error| ("E_BACKEND_START".to_owned(), error.to_string()))?;
        match ready_rx.recv() {
            Ok(Ok(process)) => Ok(Vm {
                commands,
                thread: std::sync::Mutex::new(Some(thread)),
                process,
                control,
            }),
            Ok(Err(failure)) => {
                let _ = thread.join();
                Err(failure)
            }
            Err(_) => Err((
                "E_BACKEND_START".to_owned(),
                "the VM thread ended before it reported".to_owned(),
            )),
        }
    }

    /// Starts an execution; returns once the guest has been sent the start.
    pub fn exec(
        &self,
        id: String,
        arguments: Vec<Vec<u8>>,
        working_directory: Option<Vec<u8>>,
        environment: Vec<Vec<u8>>,
        timeout: Option<Duration>,
        resources: Resources,
        session: Option<u64>,
    ) -> Result<(), String> {
        let (reply, answer) = mpsc::channel();
        self.commands
            .send(Command::Exec {
                id,
                arguments,
                working_directory,
                environment,
                timeout,
                resources,
                session,
                reply,
            })
            .map_err(|_| "the VM is gone".to_owned())?;
        answer
            .recv_timeout(SESSION_TIMEOUT)
            .map_err(|_| "the VM did not answer".to_owned())?
    }

    fn session_request(&self, message: Message) -> Result<(), String> {
        let (reply, answer) = mpsc::channel();
        self.commands
            .send(Command::Session { message, reply })
            .map_err(|_| "the VM is gone".to_owned())?;
        answer.recv_timeout(SESSION_TIMEOUT).unwrap_or_else(|_| Err("the VM did not answer".to_owned()))
    }

    /// Creates the isolated guest session `id` over the workspace mounted at the root path
    /// `workspace`, with the VM's own network if `share_network`.
    pub fn session_open(&self, id: u64, workspace: &str, share_network: bool) -> Result<(), String> {
        let nl = char::from(10u8);
        let body = format!("{id}{nl}{}{nl}{workspace}", u8::from(share_network));
        self.session_request(Message::SessionOpen(body.into_bytes()))
    }

    /// Destroys the isolated guest session `id`.
    pub fn session_close(&self, id: u64) -> Result<(), String> {
        self.session_request(Message::SessionClose(id.to_string().into_bytes()))
    }

    /// Attaches the root path `source` to the session `id` at `target`.
    pub fn session_bind(&self, id: u64, source: &str, target: &str, read_only: bool) -> Result<(), String> {
        let nl = char::from(10u8);
        let body = format!("{id}{nl}{}{nl}{source}{nl}{target}", if read_only { "ro" } else { "rw" });
        self.session_request(Message::SessionBind(body.into_bytes()))
    }

    /// Strictly detaches the session mount at `target`.
    pub fn session_unbind(&self, id: u64, target: &str) -> Result<(), String> {
        let nl = char::from(10u8);
        self.session_request(Message::SessionUnbind(format!("{id}{nl}{target}").into_bytes()))
    }

    /// Exports the host directory `host` as the aggregate child `child` and binds it at `target` in
    /// the guest root. On a failure of the guest's bind the export is taken back. The failure is a
    /// code and a message.
    pub fn mount_add(
        &self,
        session: &str,
        mount: &str,
        child: &str,
        host: &str,
        target: &str,
        read_only: bool,
    ) -> Result<(), (String, String)> {
        self.control.add(session, mount, child, host, read_only).map_err(|reason| {
            let limit = reason.contains("mapping-limit") || reason.contains("256 children");
            let code = if limit { "E_WORKSPACE_MOUNT_LIMIT" } else { "E_WORKSPACE_MOUNT_FAILED" };
            (code.to_owned(), reason)
        })?;
        let (reply, answer) = mpsc::channel();
        let sent = self.commands.send(Command::Mount {
            source: child.to_owned(),
            target: target.to_owned(),
            read_only,
            reply,
        });
        let bound = match sent {
            Ok(()) => answer.recv_timeout(SESSION_TIMEOUT).unwrap_or_else(|_| Err("the VM did not answer".to_owned())),
            Err(_) => Err("the VM is gone".to_owned()),
        };
        if let Err(problem) = bound {
            // The export exists before the guest's bind; a bind that failed must not leave a child.
            let _ = self.control.remove(session, mount, child);
            return Err(("E_WORKSPACE_MOUNT_FAILED".to_owned(), problem));
        }
        Ok(())
    }

    /// Unmounts `target` in the guest, then stops exporting `child`. A target the guest has
    /// unmounted already counts as unmounted, so that a retry after a failed second step succeeds.
    pub fn mount_remove(
        &self,
        session: &str,
        mount: &str,
        child: &str,
        target: &str,
    ) -> Result<(), (String, String)> {
        let (reply, answer) = mpsc::channel();
        let sent = self.commands.send(Command::Unmount { target: target.to_owned(), reply });
        let unbound = match sent {
            Ok(()) => answer.recv_timeout(SESSION_TIMEOUT).unwrap_or_else(|_| Err("the VM did not answer".to_owned())),
            Err(_) => Err("the VM is gone".to_owned()),
        };
        if let Err(problem) = unbound {
            // umount2 reports EINVAL for a path that is no mount point any more.
            if !problem.contains("Invalid argument") && !problem.contains("EINVAL") {
                return Err(("E_WORKSPACE_MOUNT_FAILED".to_owned(), problem));
            }
        }
        self.control
            .remove(session, mount, child)
            .map_err(|reason| ("E_WORKSPACE_MOUNT_FAILED".to_owned(), reason))
    }

    /// The VMM process of this VM.
    pub fn process(&self) -> VmProcess {
        self.process
    }

    /// Asks for the cancellation of an execution; its `Exit` event reports how it ended.
    pub fn cancel(&self, id: &str) {
        let _ = self.commands.send(Command::Cancel { id: id.to_owned() });
    }

    /// Ends the VM and waits for its thread.
    pub fn stop(&self) -> Result<(), (String, String)> {
        let _ = self.commands.send(Command::Stop);
        let thread = self.thread.lock().unwrap().take();
        if let Some(thread) = thread {
            return thread.join().unwrap_or_else(|_| Err(failure("E_BACKEND_STOP", "the VM thread panicked")));
        }
        Ok(())
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn failure(code: &str, message: impl std::fmt::Display) -> (String, String) {
    (code.to_owned(), message.to_string())
}

/// Classifies a launch failure the way the sidecar's protocol names them.
fn classify(error: &nvx::Error) -> (String, String) {
    let message = error.to_string();
    let code = crate::protocol::classify_start_failure(Some(error.kind()), &message);
    (code.to_owned(), message)
}

fn classify_adapter(error: &runtime_adapter::error::Error) -> (String, String) {
    ("E_BACKEND_START_ASSET".to_owned(), error.to_string())
}

fn serve(
    config: VmConfig,
    commands: Receiver<Command>,
    ready: Sender<Result<VmProcess, (String, String)>>,
    events: impl Fn(Event) -> bool,
) -> Result<(), (String, String)> {
    let outcome = launch_and_serve(&config, &commands, &ready, &events);
    if let Err(problem) = &outcome {
        let _ = ready.send(Err(problem.clone()));
    }
    outcome
}

fn spawn_recorded(config: &VmConfig, dir: &VmDir, prepared: vm::Prepared) -> Result<vm::Launched, (String, String)> {
    let record = dir.path().join("process.json");
    let mut file = std::fs::File::create_new(&record).map_err(|e| failure("E_BACKEND_START", e))?;
    config.live_processes.fetch_add(1, Ordering::SeqCst);
    let launched = vm::spawn(prepared).map_err(|e| {
        if e.kind() != nvx::ErrorKind::StillRunning {
            config.live_processes.fetch_sub(1, Ordering::SeqCst);
        }
        classify(&e)
    })?;
    let identity = launched.process.reference();
    if let Err(error) = serde_json::to_writer(&mut file, identity)
        .map_err(std::io::Error::other)
        .and_then(|_| file.sync_all())
    {
        let now = Instant::now();
        vm::stop(&launched.process, &launched.outputs, |_| false, now, now + SESSION_TIMEOUT)
            .map_err(|stop| failure("E_BACKEND_STOP", format!("cannot record {identity:?}: {error}; {stop}")))?;
        config.live_processes.fetch_sub(1, Ordering::SeqCst);
        return Err(failure("E_BACKEND_START", format!("cannot write {}: {error}", record.display())));
    }
    Ok(launched)
}

/// Guest RAM kept out of the executions' shared cgroup: the kernel, the agent, the page tables and
/// the runtime files.
const WORKLOAD_RESERVE_MIB: u64 = 96;

/// Private filesystem quota, shared by all writable directories of one isolated session.
pub fn session_storage_mib(memory_mib: u32, capacity: u64) -> u64 {
    u64::from(memory_mib).saturating_sub(WORKLOAD_RESERVE_MIB).max(64) / 2 / capacity
}

/// The most processes all executions together may have; the VM's own process limit is the bound.
const WORKLOAD_PIDS_MAX: u64 = 32768;

/// Prints how long each phase of a launch took when NVXD_TRACE_PHASES is set.
struct Phases(Option<Instant>);

impl Phases {
    fn new() -> Self {
        Phases(std::env::var_os("NVXD_TRACE_PHASES").map(|_| Instant::now()))
    }

    fn mark(&self, name: &str) {
        if let Some(start) = self.0 {
            eprintln!("nvxd: phase {name} at {:.1} ms", start.elapsed().as_secs_f64() * 1000.0);
        }
    }
}

fn launch_and_serve(
    config: &VmConfig,
    commands: &Receiver<Command>,
    ready: &Sender<Result<VmProcess, (String, String)>>,
    events: &impl Fn(Event) -> bool,
) -> Result<(), (String, String)> {
    let phases = Phases::new();
    let warm = warm_assets(config)?;
    phases.mark("warm assets (digests and composed initramfs)");
    let snapshot = config
        .snapshot
        .as_deref()
        .map(adapter_snapshot::open)
        .transpose()
        .map_err(|e| classify(&e))?;
    if let Some(snapshot) = &snapshot {
        if snapshot.key().invariants() != &bootstrap_invariants(config)? {
            return Err(failure("E_BACKEND_START_ASSET", "snapshot bootstrap settings differ from the requested workload limits or session capacity"));
        }
    }
    let runtime = warm.runtime.launch(
        &warm.initramfs,
        config.hypervisor,
        Some(config.cpu_profile.clone()),
        vec!["--microvm-virtiofs-control".into(), live::spec(&config.control_pipe).into()],
    );
    std::fs::create_dir_all(&config.anchor)
        .map_err(|e| failure("E_BACKEND_START", format!("cannot create {}: {e}", config.anchor.display())))?;
    // This anchor is created below the private, link-checked state directory. ExportPlan
    // requires a local drive spelling on Windows; canonicalize adds a verbatim prefix.
    let anchor = std::path::absolute(&config.anchor).map_err(|e| {
        failure(
            "E_BACKEND_START",
            format!("cannot resolve export anchor {}: {e}", config.anchor.display()),
        )
    })?;
    let distro_sectors = std::fs::metadata(&config.distro)
        .map_err(|e| failure("E_BACKEND_START_ASSET", format!("cannot read {}: {e}", config.distro.display())))?
        .len()
        .div_ceil(512);
    let export = ExportPlan {
        children: vec![ExportChild {
            root: anchor,
            file: false,
            writable: true,
            denied: Vec::new(),
            allowed: Vec::new(),
            write: Vec::new(),
        }],
        binds: vec![Bind {
            child: 0,
            source: String::new(),
            target: "/mnt/anchor".to_owned(),
            read_only: false,
        }],
        owner: Owner::Vmm,
    };
    export
        .check(nvx::host::filesystem::ReservedTargets::CONTAINER_ROOT)
        .map_err(|e| classify(&e))?;
    let root = NvxRootConfig::Layered(LayeredRoot {
        image: config.distro.clone(),
        format: RootImage::erofs(Some(warm.erofs_identity)),
        gpt_first_partition_bound: None,
        upper: UpperConfig::Ram {
            max_memory_percent: 50,
        },
        overlay: OverlayMode::TrustedLowers,
    });
    let boot = Boot {
        command_line: "nvx_sandbox=1".to_owned(),
        memory_capacity_mib: None,
        capture: None,
    };
    let vm_config = NvxVmConfig {
        processors: config.processors,
        memory_mib: u64::from(config.memory_mib),
        root,
        view: View {
            hostname: b"nvxd".to_vec(),
            machine_id: MachineIdMode::Generated,
        },
        network: config.network.clone(),
        filesystem: Some(export),
        console: ConsoleAttachment::Disconnected,
        boot: if snapshot.is_some() { None } else { Some(boot) },
    };
    if let Some(parent) = config.store.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| failure("E_BACKEND_START", format!("cannot create {}: {e}", parent.display())))?;
    }
    vm::create_private_dir(&config.store).map_err(|e| classify(&e))?;
    let vm_dir = VmDir::open(&config.store).map_err(|e| classify(&e))?;
    let mut prepared =
        vm::create(&runtime, &vm_config, snapshot.as_ref(), &vm_dir).map_err(|e| classify(&e))?;
    let restore_record = if snapshot.is_some() {
        let mut bytes = [0; TransactionId::LEN];
        getrandom::fill(&mut bytes).map_err(|e| failure("E_BACKEND_START", e))?;
        let transaction = TransactionId::from_bytes(bytes);
        Some(
            adapter_snapshot::supply_restore_record(&mut prepared, transaction)
                .map_err(|e| classify(&e))?,
        )
    } else {
        None
    };
    phases.mark("vm prepared");
    let deadline = Instant::now() + START_TIMEOUT;
    let mut launched = spawn_recorded(config, &vm_dir, prepared)?;
    phases.mark("openvmm started");
    let process = launched.process.reference().clone();
    let outcome = (|| {
        let adapter_config = adapter_root_config(config, &vm_config, distro_sectors);
        let mut client = if let Some(record) = restore_record.as_ref() {
            let client = restore_guest(
                &mut launched,
                record,
                &config.guest_build,
                deadline,
            )?;
            phases.mark("guest restore ready");
            client
        } else {
            let connection = launched.connect(deadline).map_err(|e| {
                failure(
                    "E_BACKEND_START_CONTROL",
                    format!("cannot connect to the VM: {e}"),
                )
            })?;
            phases.mark("connected");
            let mut client = Client::new(connection);
            adapter_host::ready(&mut client, &adapter_config, &config.guest_build, deadline)
                .map_err(|e| {
                    failure(
                        "E_BACKEND_START_CONTROL",
                        format!("the guest did not assemble the root: {e}"),
                    )
                })
                .and_then(|_| {
                    phases.mark("guest root assembled");
                    Ok(())
                })
                .map(|()| client)?
        };
        let table = vm_config.mapping_table();
        let setup = adapter_host::start_sandbox(&mut client, &table, deadline).map_err(|e| {
            failure(
                "E_BACKEND_START_CONTROL",
                format!("the guest did not start the sandbox: {e}"),
            )
        });
        if setup.is_ok() {
            phases.mark("sandbox started");
            let _ = ready.send(Ok(VmProcess {
                pid: process.pid,
                start_time: process.start_time,
            }));
            pump(&mut client, commands, events, config.generation);
        }
        let _ = client.stop(Instant::now() + STOP_GUEST_TIMEOUT);
        setup
    })();
    let stop = vm::stop(
        &launched.process,
        &launched.outputs,
        |_| false,
        Instant::now(),
        Instant::now() + STOP_PROCESS_TIMEOUT,
    );
    if stop.is_ok() {
        config.live_processes.fetch_sub(1, Ordering::SeqCst);
    }
    match (outcome, stop) {
        (Err(problem), Ok(_)) => Err(problem),
        (Err((code, message)), Err(error)) => Err(failure(
            "E_BACKEND_START",
            format!("{code}: {message}; could not stop the VM: {error}"),
        )),
        (Ok(()), Ok(_)) => Ok(()),
        (Ok(()), Err(error)) => Err(failure(
            "E_BACKEND_STOP",
            format!("the VM did not stop cleanly: {error}"),
        )),
    }
}

/// Drives NVX 0.2's packet-supplied restore handshake before the adapter's mapping and Start
/// messages. The first request on every restored control session is the empty Activate frame.
fn restore_guest(
    launched: &mut vm::Launched,
    record: &GuestRestoreRecord,
    build: &str,
    deadline: Instant,
) -> Result<Client, (String, String)> {
    let mut machine = adapter_snapshot::restore_machine(record);
    machine.input(RestoreInput::Spawned(launched.process.reference().clone()));
    let mut client = None;
    let mut attempts = 0;
    while let Some(action) = machine.next_action() {
        let (phase, result) = match action {
            RestoreAction::AwaitReadyEvent => {
                const EVENT_LEN: usize = b"OPENVMM_RESTORE_READY_V1\n".len();
                let listener = launched.ready.as_mut().ok_or_else(|| {
                    failure("E_BACKEND_START_CONTROL", "missing restore-ready listener")
                })?;
                let mut event = Vec::new();
                let result = loop {
                    if Instant::now() >= deadline {
                        break Ok(RestoreInput::Expired);
                    }
                    match listener.receive(&launched.process, &mut event, EVENT_LEN + 1, remaining(deadline)) {
                        Ok(false) => break Ok(RestoreInput::ReadyEvent(event)),
                        Ok(true) if event.len() >= EVENT_LEN => break Ok(RestoreInput::ReadyEvent(event)),
                        Ok(true) => (),
                        Err(error) => break Err((RestoreEvidence::Io, Box::new(error) as RestoreCause)),
                    }
                };
                (RestorePhase::ReadyEvent, result)
            }
            RestoreAction::Connect => {
                attempts += 1;
                let result = launched.connect(deadline).map(|connection| {
                    client = Some(Client::new(connection));
                    RestoreInput::Connected
                }).map_err(restore_connection_error);
                (RestorePhase::Connect, result)
            }
            RestoreAction::RequestReady => {
                let connection = client.as_mut().expect("Connected precedes RequestReady");
                let result = match adapter_host::activate(connection, build, deadline) {
                    Ok(ready) => ready.activation().map(RestoreInput::GuestReady).ok_or_else(|| {
                        (RestoreEvidence::Malformed, Box::new(std::io::Error::other("guest reported cold readiness")) as RestoreCause)
                    }),
                    Err(adapter_host::OrderError::Client(adapter_host::ClientError::Session(error))) => Err(restore_connection_error(error)),
                    Err(error) => Err((RestoreEvidence::Malformed, Box::new(error) as RestoreCause)),
                };
                (RestorePhase::Ready, result)
            }
            RestoreAction::Done => return Ok(client.expect("Ready arrived on a connection")),
            RestoreAction::Fail(error) => return Err(failure("E_BACKEND_START_CONTROL", error.message)),
            _ => return Err(failure("E_BACKEND_START_CONTROL", "unsupported restore action")),
        };
        machine.input(match result {
            Ok(input) => input,
            Err((evidence, source)) => match launched.process.has_exited() {
                Ok(true) => match nvx::host::report::read(&launched.outputs.outcome) {
                    Ok(report) => RestoreInput::Exited(report),
                    Err(error) => RestoreInput::OperationFailed { phase, evidence: RestoreEvidence::ReportUnreadable, source: Some(Box::new(error)) },
                },
                Err(error) => RestoreInput::OperationFailed { phase, evidence: RestoreEvidence::Io, source: Some(Box::new(error)) },
                Ok(false) if evidence == RestoreEvidence::Expired || Instant::now() >= deadline => RestoreInput::Expired,
                Ok(false) if evidence == RestoreEvidence::Reset && attempts < 3 => {
                    client = None;
                    RestoreInput::SessionLost
                }
                Ok(false) => RestoreInput::OperationFailed { phase, evidence, source: Some(source) },
            },
        });
    }
    Err(failure("E_BACKEND_START_CONTROL", "restore machine ended without a result"))
}

type RestoreCause = Box<dyn std::error::Error + Send + Sync>;

fn restore_connection_error(error: vm::ConnectionError) -> (RestoreEvidence, RestoreCause) {
    use vm::ConnectionErrorKind::*;
    let evidence = match error.kind() {
        Closed | Reset => RestoreEvidence::Reset,
        TimedOut => RestoreEvidence::Expired,
        PeerMismatch => RestoreEvidence::PeerMismatch,
        Protocol | Rejected => RestoreEvidence::Malformed,
        Exited => RestoreEvidence::Exited,
        _ => RestoreEvidence::Io,
    };
    (evidence, Box::new(error))
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn bootstrap_invariants(config: &VmConfig) -> Result<Invariants, (String, String)> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bootstrap_config(config).encode());
    Invariants::new().with("nvxd.bootstrap.sha256", &format!("{digest:x}")).map_err(|e| classify(&e))
}

fn bootstrap_config(config: &VmConfig) -> AdapterRootConfig {
    let mut root = AdapterRootConfig::default();
    root.workload_memory_max =
        Some((u64::from(config.memory_mib).saturating_sub(WORKLOAD_RESERVE_MIB)).max(64) << 20);
    root.workload_pids_max = Some(WORKLOAD_PIDS_MAX);
    root.session_capacity = Some(config.session_capacity);
    root.workload_identity = Some((65534, 65534));
    root
}

fn adapter_root_config(config: &VmConfig, vm: &NvxVmConfig, distro_sectors: u64) -> AdapterRootConfig {
    let mut root = bootstrap_config(config);
    root.distro_sectors = Some(distro_sectors);
    root.mapping_count = u32::try_from(vm.mapping_table().len()).unwrap_or(u32::MAX);
    root.listeners = Some(if config.network.as_ref().is_some_and(|network| {
        network.policy.host_loopback == nvx::host::network::HostLoopback::Allow
    }) {
        Listeners::Published
    } else {
        Listeners::Unpublished
    });
    root
}

/// SHA-256 identity of an artifact. The digest is deliberately computed from file contents on
/// every warm lookup: deployment assets may be replaced in place while preserving size and
/// timestamps, and those metadata values are not an identity boundary.
fn artifact_identity(path: &std::path::Path) -> Result<ArtifactIdentity, (String, String)> {
    let digest = artifact_digest(path)?;
    ArtifactIdentity::sha256(&digest).map_err(|e| classify(&e))
}

fn artifact_digest(path: &std::path::Path) -> Result<String, (String, String)> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let asset = |e: &dyn std::fmt::Display| {
        failure("E_BACKEND_START_ASSET", format!("cannot read {}: {e}", path.display()))
    };
    let mut file = std::fs::File::open(path).map_err(|e| asset(&e))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let count = file.read(&mut buffer).map_err(|e| asset(&e))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// What a launch needs that depends only on the contents of the artifacts: the runtime identity
/// (digests of OpenVMM, the kernel and the composed initramfs), the EROFS identity and the initramfs
/// with the guest agent in it. Nothing here is
/// per VM, so it is computed once per process, in parallel, and shared by every launch, including
/// the capability check's.
pub struct Warm {
    runtime: AdapterRuntime,
    erofs_identity: nvx::uuid::Uuid,
    initramfs: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct WarmKey {
    inputs: Vec<(PathBuf, String)>,
    guest_build: String,
    directory: PathBuf,
}
type WarmCell = Arc<std::sync::OnceLock<Result<Arc<Warm>, (String, String)>>>;

fn warm_key(config: &VmConfig) -> Result<WarmKey, (String, String)> {
    let inputs = std::thread::scope(|scope| {
        let hashes: Vec<_> = [&config.openvmm, &config.kernel, &config.initrd, &config.guest_agent, &config.distro]
            .into_iter()
            .map(|path| scope.spawn(move || artifact_digest(path).map(|digest| (path.clone(), digest))))
            .collect();
        hashes.into_iter().map(joined).collect::<Result<Vec<_>, _>>()
    })?;
    Ok(WarmKey {
        inputs,
        guest_build: config.guest_build.clone(),
        directory: config.store.parent().unwrap_or(&config.store).join("warm"),
    })
}

impl WarmKey {
    /// Each asset set gets its own immutable composed archive. Another warm entry must never
    /// overwrite an archive that an earlier runtime identity still references.
    fn initramfs_path(&self) -> PathBuf {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        for (path, digest) in &self.inputs {
            let path = path.to_string_lossy();
            hash.update((path.len() as u64).to_le_bytes());
            hash.update(path.as_bytes());
            hash.update(digest.as_bytes());
        }
        hash.update(self.guest_build.as_bytes());
        self.directory.join(format!("initramfs-{:x}.cpio.gz", hash.finalize()))
    }
}

fn warm_assets(config: &VmConfig) -> Result<Arc<Warm>, (String, String)> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static WARM: OnceLock<Mutex<HashMap<WarmKey, WarmCell>>> = OnceLock::new();
    let key = warm_key(config)?;
    let cell = {
        let mut cache = WARM.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap();
        cache.entry(key.clone()).or_default().clone()
    };
    cell.get_or_init(|| compute_warm(config, &key).map(Arc::new)).clone()
}

/// Starts computing the warm assets in the background, so that the first launch finds them done.
pub fn prewarm(config: &VmConfig) -> Option<JoinHandle<()>> {
    let mut config = config.clone();
    // Workload/probe launches get children of the configured store. Match their parent here:
    // the output directory is part of the cache key, so warming the parent's warm/ is useless.
    config.store = config.store.join("prewarm");
    std::thread::Builder::new().name("nvxd-prewarm".to_owned()).spawn(move || {
        let _ = warm_assets(&config);
    }).ok()
}

fn joined<T>(
    handle: std::thread::ScopedJoinHandle<'_, Result<T, (String, String)>>,
) -> Result<T, (String, String)> {
    handle.join().unwrap_or_else(|_| Err(failure("E_BACKEND_START", "a prewarm thread panicked")))
}

fn compute_warm(config: &VmConfig, key: &WarmKey) -> Result<Warm, (String, String)> {
    let dir = &key.directory;
    std::fs::create_dir_all(&dir)
        .map_err(|e| failure("E_BACKEND_START", format!("cannot create {}: {e}", dir.display())))?;
    let initramfs_path = key.initramfs_path();
    let artifacts = Artifacts::new(&config.openvmm, &config.kernel, &config.initrd);
    artifacts.probe().map_err(|e| classify_adapter(&e))?;
    let (openvmm, kernel, image, composed) = std::thread::scope(|scope| {
        let openvmm = scope.spawn(|| artifact_identity(&config.openvmm));
        let kernel = scope.spawn(|| artifact_identity(&config.kernel));

        let image = scope.spawn(|| -> Result<nvx::uuid::Uuid, (String, String)> {
            let identity = erofs_uuid(&config.distro)?;
            Ok(identity)
        });
        let composed = scope.spawn(|| {
            initramfs::write(&config.initrd, &config.guest_agent, None, &initramfs_path).map_err(|error| {
                failure("E_BACKEND_START_ASSET", format!("cannot write the initramfs of the guest agent: {error}"))
            })
        });
        (joined(openvmm), joined(kernel), joined(image), joined(composed))
    });
    let (openvmm, kernel) = (openvmm?, kernel?);
    let erofs_identity = image?;
    composed?;
    if &warm_key(config)? != key {
        return Err(failure("E_BACKEND_START_ASSET", "runtime assets changed while composing the initramfs"));
    }
    let initrd = artifact_identity(&initramfs_path)?;
    let initrd_digest = initrd
        .as_str()
        .strip_prefix("sha256:")
        .unwrap_or(initrd.as_str());
    let identity =
        adapter_runtime::identity(openvmm, kernel, initrd_digest, &config.guest_build)
            .map_err(|e| classify_adapter(&e))?;
    Ok(Warm {
        runtime: AdapterRuntime { artifacts, identity },
        erofs_identity,
        initramfs: initramfs_path,
    })
}

/// Reads the filesystem UUID of an EROFS image from its superblock (offset 1024 + 48).
fn erofs_uuid(path: &std::path::Path) -> Result<nvx::uuid::Uuid, (String, String)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).map_err(|e| failure("E_BACKEND_START_ASSET", format!("cannot read {}: {e}", path.display())))?;
    file.seek(SeekFrom::Start(1024 + 48))
        .and_then(|_| {
            let mut bytes = [0u8; 16];
            file.read_exact(&mut bytes).map(|()| bytes)
        })
        .map(nvx::uuid::Uuid::from_bytes)
        .map_err(|e| failure("E_BACKEND_START_ASSET", format!("cannot read the UUID of {}: {e}", path.display())))
}

/// The host's side of one execution: NVX's peer, a streaming sink that hands output to the
/// caller as it arrives (and withholds the peer's credit while the caller cannot take it, which
/// is the backpressure), and the peer's events.
struct Running {
    name: String,
    key: Key,
    peer: Peer,
    finished: Option<Outcome>,
    chunk: usize,
    /// What the guest said killed the execution, before its terminal record.
    oom: &'static str,
}

impl Running {
    fn new(name: String, start: &Start, timers: Timers, now: Instant) -> Self {
        Self {
            name,
            key: start.key,
            peer: Peer::new(start.key, start.limits, timers, now),
            finished: None,
            chunk: start.limits.chunk(),
            oom: "",
        }
    }

    /// Takes every step the sink and the peer can take at `now`; returns the peer's messages for
    /// the guest.
    fn serve(&mut self, now: Instant, events: &impl Fn(Event) -> bool) -> Vec<Message> {
        for stream in Stream::ALL {
            loop {
                let pending = self.peer.pending_output(stream);
                if pending.is_empty() {
                    break;
                }
                let length = pending.len();
                let taken = events(Event::Output {
                    id: self.name.clone(),
                    stderr: matches!(stream, Stream::Stderr),
                    bytes: pending.to_vec(),
                });
                if !taken {
                    // The caller is not reading: leave the bytes in the peer, which grants the
                    // guest no credit for them, and try again next round.
                    break;
                }
                self.peer.consumed(stream, length);
            }
        }
        self.peer.tick(now);
        let mut buffer = vec![0; self.chunk];
        let mut messages = Vec::new();
        while let Some(message) = self.peer.next_message(&mut buffer) {
            if let Some(message) = HostMessage::from_peer(self.key, message, &buffer) {
                messages.push(message.encode());
            }
        }
        while let Some(event) = self.peer.next_event() {
            if let PeerEvent::Finished(outcome) = event {
                self.finished = Some(outcome);
            }
        }
        messages
    }
}

fn limits() -> Limits {
    Limits::new(EXEC_CHUNK, Window::frames(EXEC_INPUT_FRAMES), Window::frames(EXEC_OUTPUT_FRAMES))
        .expect("limits with no empty window")
        .shared_output()
}

fn pump(
    client: &mut Client,
    commands: &Receiver<Command>,
    events: &impl Fn(Event) -> bool,
    generation: u64,
) {
    let base = {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos() as u64);
        now ^ (u64::from(std::process::id()) << 32)
    };
    let mut next = 1u64;
    let mut running: BTreeMap<u64, Running> = BTreeMap::new();
    let mut mounting: VecDeque<Sender<Result<(), String>>> = VecDeque::new();
    loop {
        // New commands first.
        loop {
            match commands.try_recv() {
                Ok(Command::Stop) | Err(mpsc::TryRecvError::Disconnected) => return,
                Ok(Command::Mount { source, target, read_only, reply }) => {
                    let nl = char::from(10u8);
                    let mode = if read_only { "ro" } else { "rw" };
                    let body = format!("{source}{nl}{target}{nl}{mode}").into_bytes();
                    match client.send(&Message::MountAdd(body), Some(Instant::now() + SESSION_TIMEOUT)) {
                        Ok(()) => mounting.push_back(reply),
                        Err(error) => {
                            let _ = reply.send(Err(error.to_string()));
                        }
                    }
                }
                Ok(Command::Unmount { target, reply }) => {
                    match client.send(&Message::MountRemove(target.into_bytes()), Some(Instant::now() + SESSION_TIMEOUT)) {
                        Ok(()) => mounting.push_back(reply),
                        Err(error) => {
                            let _ = reply.send(Err(error.to_string()));
                        }
                    }
                }
                Ok(Command::Session { message, reply }) => {
                    match client.send(&message, Some(Instant::now() + SESSION_TIMEOUT)) {
                        Ok(()) => mounting.push_back(reply),
                        Err(error) => {
                            let _ = reply.send(Err(error.to_string()));
                        }
                    }
                }
                Ok(Command::Cancel { id }) => {
                    let now = Instant::now();
                    for entry in running.values_mut().filter(|entry| entry.name == id) {
                        entry.peer.cancel(now);
                    }
                }
                Ok(Command::Exec { id, arguments, working_directory, environment, timeout, resources, session, reply }) => {
                    let key = Key::new(base.wrapping_add(next), generation);
                    next += 1;
                    let mut timers = Timers::new(EXEC_GRACE, EXEC_SETTLEMENT);
                    if let Some(timeout) = timeout {
                        timers = timers.timeout(timeout);
                    }
                    let mut start = Start::new(key, limits(), timers, arguments);
                    if let Some(directory) = working_directory {
                        start = start.with_working_directory(directory);
                    }
                    if !environment.is_empty() {
                        start = start.with_environment(environment);
                    }
                    let answer = Start::decode(&start.encode())
                        .map_err(|e| e.problem().to_owned())
                        .and_then(|_| {
                            if let Some(session) = session {
                                let nl = char::from(10u8);
                                client
                                    .send(
                                        &Message::ExecSession(format!("{}{nl}{session}", key.id()).into_bytes()),
                                        Some(Instant::now() + SESSION_TIMEOUT),
                                    )
                                    .map_err(|e| e.to_string())?;
                            }
                            // The limits go first: the guest keeps them for the start that follows.
                            if resources.any() {
                                let nl = char::from(10u8);
                                let body = format!(
                                    "{}{nl}{}{nl}{}{nl}{}",
                                    key.id(),
                                    resources.memory_bytes,
                                    resources.cpu_percent,
                                    resources.pids
                                );
                                client
                                    .send(&Message::ExecLimits(body.into_bytes()), Some(Instant::now() + SESSION_TIMEOUT))
                                    .map_err(|e| e.to_string())?;
                            }
                            client
                                .send(&Message::ExecStart(start.encode()), Some(Instant::now() + SESSION_TIMEOUT))
                                .map_err(|e| e.to_string())
                        });
                    if answer.is_ok() {
                        running.insert(key.id(), Running::new(id, &start, timers, Instant::now()));
                    }
                    let _ = reply.send(answer);
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        // What each peer has to say to the guest.
        let now = Instant::now();
        let send_deadline = now + SESSION_TIMEOUT;
        for entry in running.values_mut() {
            for message in entry.serve(now, events) {
                if client.send(&message, Some(send_deadline)).is_err() {
                    lose_all(&mut running, events, "the control session ended while sending");
                    return;
                }
            }
        }
        report(&mut running, events);
        let wake = running
            .values()
            .filter_map(|entry| entry.peer.deadline())
            .fold(now + WAKE, Instant::min);
        match client.receive(Some(wake)) {
            Ok(Message::Mounted) => {
                if let Some(reply) = mounting.pop_front() {
                    let _ = reply.send(Ok(()));
                }
            }
            Ok(Message::MountFailed(body)) | Ok(Message::SessionFailed(body)) => {
                if let Some(reply) = mounting.pop_front() {
                    let _ = reply.send(Err(String::from_utf8_lossy(&body).into_owned()));
                }
            }
            Ok(Message::SessionOk) => {
                if let Some(reply) = mounting.pop_front() {
                    let _ = reply.send(Ok(()));
                }
            }
            Ok(Message::ExecOom(body)) => {
                // The execution's id, a newline, then `oom` or `vmOom`, ahead of its terminal record.
                let text = String::from_utf8_lossy(&body).into_owned();
                if let Some((id, class)) = text.split_once(char::from(10u8)) {
                    if let Some(entry) = id.parse::<u64>().ok().and_then(|id| running.get_mut(&id)) {
                        entry.oom = match class {
                            "oom" => "oom",
                            "vmOom" => "vmOom",
                            _ => "",
                        };
                    }
                }
            }
            Ok(message) => {
                if let Some(Ok(decoded)) = GuestMessage::decode(&message) {
                    if let Some(entry) = running.get_mut(&decoded.key().id()) {
                        let _ = decoded.deliver(&mut entry.peer, Instant::now());
                    }
                }
            }
            Err(error) if error.is_timed_out() => {}
            Err(error) => {
                lose_all(&mut running, events, &format!("the control session ended: {error}"));
                return;
            }
        }
    }
}

/// Reports the end of finished executions.
fn report(running: &mut BTreeMap<u64, Running>, events: &impl Fn(Event) -> bool) {
    let done: Vec<u64> = running
        .iter()
        .filter(|(_, entry)| entry.finished.is_some())
        .map(|(id, _)| *id)
        .collect();
    for id in done {
        if let Some(entry) = running.remove(&id) {
            if let Some(outcome) = entry.finished {
                events(Event::Exit { id: entry.name, outcome: describe(&outcome, entry.oom) });
            }
        }
    }
}

fn describe(outcome: &Outcome, oom: &'static str) -> ExitOutcome {
    let truncated = Stream::ALL.into_iter().any(|stream| outcome.is_truncated(stream));
    let launch_failure = outcome
        .launch_failure()
        .map(|failure| format!("{} {}", failure.stage(), failure.error()));
    let (kind, code) = match (outcome.status(), outcome.cause()) {
        (_, Some(Cause::TimedOut)) => ("timeout", None),
        (_, Some(Cause::Cancelled)) => ("cancelled", None),
        (Some(Status::Exited(code)), _) => ("exited", Some(i64::from(code))),
        (Some(Status::Signaled(signal)), _) => ("signaled", Some(i64::from(signal))),
        _ => ("lost", None),
    };
    let detail = if kind == "signaled" { oom } else { "" };
    ExitOutcome { kind, code, truncated, launch_failure, detail }
}

fn lose_all(running: &mut BTreeMap<u64, Running>, events: &impl Fn(Event) -> bool, detail: &str) {
    for (_, entry) in std::mem::take(running) {
        let _ = events(Event::Exit {
            id: entry.name,
            outcome: ExitOutcome { kind: "lost", code: None, truncated: false, launch_failure: None, detail: "" },
        });
    }
    let _ = events(Event::Lost { detail: detail.to_owned() });
}

#[allow(dead_code)]
fn _unused(_: RecvTimeoutError) {}

#[cfg(test)]
mod tests;
