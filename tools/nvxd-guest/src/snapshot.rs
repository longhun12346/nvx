//! Host-side snapshot and restore primitives for the adapter.
//!
//! This module is the adapter-facing seam for NVX 0.2 snapshots. It keeps snapshot directories
//! owned by the caller, delegates strict validation and capture finalization to
//! [`nvx::host::snapshot`], and exposes the caller-driven [`nvx::host::restore::RestoreMachine`]
//! without bringing back the removed sandbox-store API.

use std::path::Path;

use nvx::guest_restore::{GuestRestoreRecord, TransactionId};
use nvx::host::process::Exited;
use nvx::host::restore::RestoreMachine;
use nvx::host::snapshot::{
    self, CaptureContext, CapturedSnapshot, Snapshot, SnapshotKey,
};
use nvx::host::vm::{Prepared, VmDir};

/// Opens and strictly validates a private NVX 0.2 snapshot directory.
pub fn open(path: &Path) -> nvx::Result<Snapshot> {
    Snapshot::open(path)
}

/// Finishes an exited capture and writes the snapshot key and description beside OpenVMM's files.
///
/// The caller must retain the VM directory and `CaptureContext` until this succeeds. The returned
/// metadata can then be moved into a private immutable snapshot directory.
pub fn finish_capture(
    directory: &VmDir,
    context: &CaptureContext,
    exited: &Exited,
) -> nvx::Result<CapturedSnapshot> {
    snapshot::finish_capture(directory, context, exited)
}

/// Publishes a finished capture into a private, immutable snapshot directory.
pub fn publish_capture(directory: &VmDir, destination: &Path) -> nvx::Result<()> {
    snapshot::publish_capture(directory, destination)
}

/// Returns the checked compatibility key of an opened snapshot.
pub fn key(snapshot: &Snapshot) -> &SnapshotKey {
    snapshot.key()
}

/// Builds the guest-restore record for a prepared snapshot restore and supplies it to OpenVMM.
///
/// This is the NVX 0.2 replacement for sending a clone activation record as the first control
/// message. OpenVMM delivers the supplied bytes in the restore packet before the guest runs.
pub fn supply_restore_record(
    prepared: &mut Prepared,
    transaction: TransactionId,
) -> nvx::Result<GuestRestoreRecord> {
    let record = prepared.guest_restore_record(transaction)?;
    prepared.supply_activation_record(&record.encode())?;
    Ok(record)
}

/// Creates the caller-driven restore state machine for a guest-restore record.
pub fn restore_machine(record: &GuestRestoreRecord) -> RestoreMachine {
    RestoreMachine::new(record)
}
