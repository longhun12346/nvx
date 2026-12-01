//! The runtime of the host program's VMs: NVX's OpenVMM, kernel and base initramfs, the initramfs
//! that the host program composes from it with the guest agent, see [`crate::initramfs`], and
//! their runtime identity, which `nvx` compares with that of a VM it reattaches to or restores.
//!
//! The runtime identity names each artifact by the SHA-256 digest of its contents, and the
//! composed initramfs by the base initramfs's digest and the guest agent's build, since the host
//! composes it again for each VM directory; its compatibility identity names the contracts of the
//! product's guests, which [`crate::contract::compatibility`] joins. `nvx` 0.2 identifies no
//! artifacts itself: a deployment names them, as the product's release metadata does.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use nvx::host::runtime::{
    ArtifactIdentity, Hypervisor, LaunchOptions, Runtime as NvxRuntime, RuntimeIdentity,
};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// The runtime artifacts that a host program's VMs boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifacts {
    /// The OpenVMM executable.
    pub openvmm: PathBuf,
    /// The guest kernel, `vmlinux`.
    pub kernel: PathBuf,
    /// NVX's base initramfs, to which the host appends the guest agent.
    pub initramfs: PathBuf,
}

impl Artifacts {
    /// The artifacts at these paths.
    pub fn new(openvmm: impl Into<PathBuf>, kernel: impl Into<PathBuf>, initramfs: impl Into<PathBuf>) -> Self {
        Self {
            openvmm: openvmm.into(),
            kernel: kernel.into(),
            initramfs: initramfs.into(),
        }
    }

    /// Checks that every artifact is a regular file that this process can read.
    ///
    /// Fails with [`ErrorKind::Unavailable`](nvx::ErrorKind::Unavailable) for a missing artifact,
    /// and with [`ErrorKind::Io`](nvx::ErrorKind::Io) for one that cannot be read.
    pub fn probe(&self) -> Result<()> {
        for (name, path) in [
            ("OpenVMM", &self.openvmm),
            ("kernel", &self.kernel),
            ("initramfs", &self.initramfs),
        ] {
            let metadata = std::fs::metadata(path).map_err(|error| {
                let what = format!("the {name} artifact {}", path.display());
                match error.kind() {
                    io::ErrorKind::NotFound => Error::unavailable(format!("{what} is missing")),
                    _ => Error::io(format!("cannot read {what}")).with_source(error),
                }
            })?;
            if !metadata.is_file() {
                return Err(Error::unavailable(format!(
                    "the {name} artifact {} is not a regular file",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

/// The runtime of a host program's VMs: its artifacts, and their runtime identity.
#[derive(Debug, Clone)]
pub struct Runtime {
    /// The artifacts.
    pub artifacts: Artifacts,
    /// The runtime identity, with the guest agent's build in the initramfs's and in the
    /// compatibility identity.
    pub identity: RuntimeIdentity,
}

impl Runtime {
    /// Returns the runtime of `artifacts` with the guest agent of the build `guest_build`,
    /// hashing each artifact, as [`digest_file`] does.
    pub fn of(artifacts: Artifacts, guest_build: &str) -> Result<Self> {
        let identity = identity(
            ArtifactIdentity::sha256(&digest_file(&artifacts.openvmm)?)?,
            ArtifactIdentity::sha256(&digest_file(&artifacts.kernel)?)?,
            &digest_file(&artifacts.initramfs)?,
            guest_build,
        )?;
        Ok(Self { artifacts, identity })
    }

    /// Returns `nvx`'s runtime of a VM that boots the composed initramfs at `initramfs`, on
    /// `hypervisor`, with the CPU profile `cpu_profile`, if any, and the OpenVMM arguments of the
    /// caller's own `vmm_arguments`, which every launch appends after its own.
    pub fn launch(
        &self,
        initramfs: &Path,
        hypervisor: Hypervisor,
        cpu_profile: Option<String>,
        vmm_arguments: Vec<std::ffi::OsString>,
    ) -> NvxRuntime {
        NvxRuntime {
            openvmm: self.artifacts.openvmm.clone(),
            kernel: self.artifacts.kernel.clone(),
            initramfs: initramfs.to_owned(),
            identity: self.identity.clone(),
            hypervisor,
            cpu_profile,
            windows_breakaway: false,
            options: LaunchOptions {
                vmm_arguments,
                ..LaunchOptions::default()
            },
        }
    }
}

/// Returns the runtime identity of a VM whose OpenVMM is `openvmm`, whose kernel is `kernel`,
/// and whose initramfs is NVX's base initramfs of the SHA-256 digest `initramfs`, with the guest
/// agent of the build `guest_build` appended.
pub fn identity(
    openvmm: ArtifactIdentity,
    kernel: ArtifactIdentity,
    initramfs: &str,
    guest_build: &str,
) -> Result<RuntimeIdentity> {
    let initramfs = ArtifactIdentity::new(format!(
        "{}+nvxd-guest/{guest_build}",
        ArtifactIdentity::sha256(initramfs)?.as_str()
    ))?;
    Ok(RuntimeIdentity::new(
        openvmm,
        kernel,
        initramfs,
        crate::contract::compatibility(guest_build)?,
    ))
}

/// Returns the SHA-256 digest of the file at `path`, in lowercase hexadecimal.
///
/// Fails with [`ErrorKind::Io`](nvx::ErrorKind::Io) if the file cannot be read.
pub fn digest_file(path: &Path) -> Result<String> {
    let read = |error| Error::io(format!("cannot read {}", path.display())).with_source(error);
    let mut file = File::open(path).map_err(read)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let count = file.read(&mut buffer).map_err(read)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}
