//! The versions of the contracts between the product's host program and the guests that it boots,
//! which it names in each VM's runtime identity.
//!
//! `nvx` 0.2 declares none of them: a VM's runtime identity holds whatever compatibility
//! identity its caller names, and compares it without interpreting it. These follow the
//! versions of OpenVMM's microVM that the product pins, `feature/microvm/dev` as of NVX
//! `a6ec7d47` with the product's patches, so that a guest of a build of earlier versions is never
//! driven as one of these.

/// The microVM ABI of the OpenVMM that the product pins, `MICROVM_ABI_VERSION` of its
/// `openvmm_defs::microvm`.
pub const MICROVM_ABI_VERSION: u64 = 1;
/// Version of the boot contract between the product's host program and its guest agent: the
/// microVM ABI, the kernel command-line tokens of a layered root, the agent's root, and the
/// initramfs that injects the agent. Version 5 boots on OpenVMM's v4 microVM, as NVX's own
/// guests do from that version.
pub const BOOT_CONTRACT_VERSION: u64 = 5;
/// Version of the NVXS control session.
pub const CONTROL_SESSION_PROTOCOL_VERSION: u64 = 1;
/// Revision of the control contract of OpenVMM's control console, which carries the session.
pub const CONTROL_CONTRACT_REVISION: &str = "nvx-microvm-v2-control-v2";

/// The compatibility identity of the product's VMs:
/// `nvxd-boot-vB+nvxs-vS+R+agent-G`, of the boot contract, the control session, the control
/// contract, and the guest agent's build `guest_build`.
#[cfg(feature = "host")]
pub fn compatibility(guest_build: &str) -> nvx::Result<nvx::host::runtime::CompatibilityIdentity> {
    nvx::host::runtime::CompatibilityIdentity::new(format!(
        "nvxd-boot-v{BOOT_CONTRACT_VERSION}+nvxs-v{CONTROL_SESSION_PROTOCOL_VERSION}+\
         {CONTROL_CONTRACT_REVISION}+agent-{guest_build}"
    ))
}
