//! The parts of NVX's `nvx-rs` 0.1.0-alpha.3 library that the product's guest agent and host
//! program are built on, kept here since `nvx` 0.2 removed them from its public API.
//!
//! `nvx` 0.2 builds no guest space and runs no executions: its
//! [guest-agent guidelines](../../../../doc/guest-agent-guidelines.md) leave both to each init
//! agent, and name nvx-init's code as reference code that another agent adapts. The product's
//! agent was built on the 0.1 mechanisms that nvx-init has since replaced, so this module keeps
//! them, from NVX revision `aa86d858` (`nvx-rs/src`), unchanged except that `crate::` paths
//! name `crate::base::`:
//!
//! - [`exec`]: the execution engine, with its credit-based flow control, the host's [`exec::peer`]
//!   and the guest's [`exec::runner`];
//! - [`activation`]: the activation record of a layered root;
//! - [`gpt`]: the strict GPT reader of layered disks;
//! - [`protocol`]: the control and NVXS session formats, and the boot tokens of a layered root;
//! - [`guest`]: the layered root, the workload's entry, the spawner, the execution cgroups, the
//!   execution binding, the mapper, and the guest's NVXS connection, over the system interface of
//!   `guest::sys`.
//!
//! The wire formats are those of `nvx` 0.2 too: NVXS records, outer frames and the boot tokens
//! that both read are the same, which the product's tests check against the VMs that it boots.
//! What `nvx` 0.2 keeps public and the product uses, such as the network policy, the VM's launch
//! and its connection, comes from `nvx` itself.

#![allow(dead_code, unused_imports, clippy::all)]

pub mod activation;
pub mod exec;
pub mod gpt;
#[cfg(all(feature = "guest", target_os = "linux"))]
pub mod guest;
pub mod protocol;
pub mod uuid;

#[cfg(test)]
pub(crate) mod tests;
