//! Record schema a run keeps in Membus: key prefixes, the run record and artifact records.

use serde::{Deserialize, Serialize};

use super::policy::{Consumption, RunUsage};
use crate::disk_telemetry::RetentionClass;

/// Key prefix of every run record in a namespace. The suffix is the run hash.
pub(crate) const RUN_PREFIX: &str = "artifact-run/v1/";
/// Key prefix of run leases. The suffix is the run hash, then the session token digest.
pub(crate) const LEASE_PREFIX: &str = "run-lease/v1/";
/// Key prefix of artifact records. The suffix is the run hash, then the artifact ID digest.
pub(crate) const ARTIFACT_PREFIX: &str = "run-artifact/v1/";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunRecord {
    pub(super) owner: String,
    pub(super) root_binding: String,
    pub(super) usage: RunUsage,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArtifactRecord {
    pub(super) id: String,
    pub(super) bytes: u64,
    pub(super) state: ArtifactState,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum ArtifactState {
    Writing,
    Ready(String),
    Consumed(String, Consumption),
    Removing(Option<Consumption>),
    Removed(Consumption),
    /// Reclaimed from an orphaned run. Written, with the budget release, before the unlink.
    Orphaned(OrphanReceipt),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OrphanReceipt {
    /// Digest of every leased session and its explicit closure witness.
    pub(super) evidence: String,
    pub(super) reclaimed_at_ms: u64,
    /// The consumption receipt the payload carried, kept so a consumer's replay still matches.
    pub(super) consumption: Option<Consumption>,
}

/// An artifact record read by a prefix scan, with the time of its latest write.
pub(super) struct ScannedArtifact {
    pub(super) written_at_ms: u64,
    pub(super) record: ArtifactRecord,
}

impl ArtifactRecord {
    /// `None` for tombstones. Unconsumed payloads are unfinished and are always retained.
    pub(super) fn class(
        &self,
        written_at_ms: u64,
        now: u64,
        idle_after_ms: u64,
    ) -> Option<RetentionClass> {
        match &self.state {
            ArtifactState::Writing | ArtifactState::Removing(None) => Some(RetentionClass::Active),
            ArtifactState::Ready(_) => Some(RetentionClass::unfinished(
                written_at_ms,
                now,
                idle_after_ms,
            )),
            ArtifactState::Consumed(..) | ArtifactState::Removing(Some(_)) => {
                Some(RetentionClass::OwnerCompleted)
            }
            ArtifactState::Removed(_) | ArtifactState::Orphaned(_) => None,
        }
    }

    pub(super) fn tombstone(&self) -> bool {
        matches!(
            self.state,
            ArtifactState::Removed(_) | ArtifactState::Orphaned(_)
        )
    }

    pub(super) fn consumption(&self) -> Option<&Consumption> {
        match &self.state {
            ArtifactState::Consumed(_, receipt) | ArtifactState::Removing(Some(receipt)) => {
                Some(receipt)
            }
            _ => None,
        }
    }

    pub(super) fn payload_expected(&self) -> bool {
        matches!(
            self.state,
            ArtifactState::Ready(_) | ArtifactState::Consumed(..)
        )
    }
}
