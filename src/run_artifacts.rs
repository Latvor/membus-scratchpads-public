//! Managed local run output with durable admission and consumption receipts in Membus.
//!
//! Give the store a private local directory and use one Membus authority for that directory.
//! Publish through this API so admission precedes any file write. Run a reap on a regular
//! cadence for each managed run. Reaping unlinks eligible payloads in place.
//!
//! A run may be leased to one or more session holders of the same owner. A lease binds the
//! run to the session until that session records an explicit closure witness; idleness,
//! process exit or an absent holder never end it. Garbage collection never touches a run
//! that any open (active or idle) or unknown session leases.
//!
//! [`ArtifactRun`] is the one handle. Its operations are grouped by concern:
//!
//! - `publication`: provision a budget, publish, read back, acknowledge consumption and reap.
//! - `leases`: bind the run to session holders and read their closure state.
//! - `telemetry`: read-only footprint and dry-run reclaim reports.
//! - `reclamation`: the lock-held survey and removal used by scratch garbage collection.
//!
//! Supporting modules hold the budget and receipt types (`policy`), the stored record schema
//! (`records`), Membus access (`store`), the per-run lock (`run_lock`) and the rules for files
//! in the run directory (`files`).

use std::path::{Path, PathBuf};

use membus::Client;

use crate::{digest, identifier, json, Result};

mod files;
mod leases;
mod policy;
mod publication;
mod reclamation;
mod records;
mod run_lock;
mod store;
mod telemetry;

pub(crate) use files::bind_root;
pub use leases::RunLease;
pub(crate) use policy::now_ms;
pub use policy::{Consumption, RunPolicy, RunUsage};
pub use publication::{Artifact, ReapResult};
pub use reclamation::{ReclaimCategory, RunStanding};
pub(crate) use reclamation::{ReclaimablePayload, Reclaimed};
pub(crate) use records::{ARTIFACT_PREFIX, LEASE_PREFIX, RUN_PREFIX};
pub(crate) use store::{decode, map_membus_err, run_binding, scan_all};
pub use telemetry::{DirectoryFootprint, RunTelemetry};

/// One run in a private, locally mounted artifact root. The root must already exist.
///
/// The per-run lock is shared by local callers and must remain in place. The run ID,
/// owner, root and policy remain bound for the life of the run. Artifact IDs are exact
/// strings and never act as filesystem paths.
pub struct ArtifactRun {
    client: Client,
    namespace: String,
    run_key: Vec<u8>,
    artifact_prefix: String,
    lease_prefix: String,
    directory: PathBuf,
    root_binding: String,
    owner: String,
}

impl ArtifactRun {
    pub fn new(
        client: Client,
        namespace: &str,
        root: &Path,
        run_id: &str,
        owner: &str,
    ) -> Result<Self> {
        identifier(run_id)?;
        identifier(owner)?;
        let (root, root_binding) = bind_root(root)?;
        let run_hash = digest(&json(&(namespace, run_id))?);
        Ok(Self::bound(
            client,
            namespace,
            &root,
            root_binding,
            &run_hash,
            owner,
        ))
    }

    /// Address an existing run by its hash under an already canonical, validated root.
    pub(crate) fn bound(
        client: Client,
        namespace: &str,
        root: &Path,
        root_binding: String,
        run_hash: &str,
        owner: &str,
    ) -> Self {
        Self {
            client,
            namespace: namespace.into(),
            run_key: format!("{RUN_PREFIX}{run_hash}").into_bytes(),
            artifact_prefix: format!("{ARTIFACT_PREFIX}{run_hash}/"),
            lease_prefix: format!("{LEASE_PREFIX}{run_hash}/"),
            directory: root.join(run_hash),
            root_binding,
            owner: owner.into(),
        }
    }
}
