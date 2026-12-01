//! The guest side of NVX's `nvx-rs` 0.1.0-alpha.3 on which the product's guest agent runs: the
//! layered root, the workload's entry, the spawner, the execution cgroups and binding, the mapper
//! and the guest's NVXS connection. See [`crate::base`].

#![deny(unsafe_code)]

mod gpt;
mod parse;
#[allow(unsafe_code)]
mod sys;

pub mod apply;
pub mod cgroup;
pub mod entry;
pub mod exec;
pub mod ingress;
pub mod mappings;
pub mod nvxs;
pub mod process;
pub mod root;
pub mod spawn;

#[cfg(test)]
pub(crate) mod managed_agent;
