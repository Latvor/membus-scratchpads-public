//! Read-only reports on one run: its footprint by retention class, and a dry-run reclaim plan.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::files::io_error;
use super::policy::{expired, RunUsage};
use super::records::ArtifactState;
use super::run_lock::{blocking, LOCK_FILE};
use super::ArtifactRun;
use crate::disk_telemetry::{
    watermark, Footprint, ReclaimCandidate, ReclaimPlan, WatermarkAdvisory,
};
use crate::{digest, Error, Result};

/// Regular files observed in the run directory, compared with the run's artifact records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryFootprint {
    /// Every regular file, including the run lock and untracked files.
    pub file_count: u64,
    pub file_bytes: u64,
    /// Entries that no live artifact record names. Reported, never removed.
    pub untracked_entries: u64,
    pub untracked_bytes: u64,
    /// Ready or consumed artifacts whose payload file is absent.
    pub missing_payloads: u64,
}

/// Read-only footprint of one run (loop), classified by retention.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunTelemetry {
    pub usage: RunUsage,
    /// Logical payload bytes of live artifact records by retention class.
    pub footprint: Footprint,
    pub directory: DirectoryFootprint,
    /// Removed artifacts kept as consumption receipts. They hold no payload bytes.
    pub tombstones: u64,
    pub watermark: WatermarkAdvisory,
    pub observed_at_ms: u64,
}

impl ArtifactRun {
    /// Measure the run without changing it. Holds the run lock so records and files agree.
    pub async fn footprint(
        &self,
        idle_after_ms: u64,
        warn_below_bytes: u64,
    ) -> Result<RunTelemetry> {
        let lock = self.lock(false).await?;
        let (_, run) = self.run().await?;
        let artifacts = self.scan().await?;
        let now = crate::disk_telemetry::now_ms()?;
        let mut footprint = Footprint::default();
        let mut tombstones = 0u64;
        let mut expected = BTreeMap::new();
        for item in &artifacts {
            let record = &item.record;
            match record.class(item.written_at_ms, now, idle_after_ms) {
                Some(class) => footprint.add(class, record.bytes)?,
                None => tombstones += 1,
            }
            if !record.tombstone() {
                expected.insert(digest(record.id.as_bytes()), record.payload_expected());
            }
        }
        let directory = self.directory.clone();
        let (_lock, (observed, advisory)) = blocking(lock, move || {
            let observed = observe_directory(&directory, &expected)?;
            Ok((observed, watermark(&directory, warn_below_bytes)?))
        })
        .await?;
        Ok(RunTelemetry {
            usage: run.usage,
            footprint,
            directory: observed,
            tombstones,
            watermark: advisory,
            observed_at_ms: now,
        })
    }

    /// Dry-run reclaim report. Candidates are only artifacts with an explicit consumption
    /// receipt; each becomes eligible at its receipt's deadline. Nothing is unlinked.
    pub async fn reclaim_plan(&self, warn_below_bytes: u64) -> Result<ReclaimPlan> {
        let lock = self.lock(false).await?;
        self.run().await?;
        let artifacts = self.scan().await?;
        let now = crate::disk_telemetry::now_ms()?;
        let mut plan = ReclaimPlan::new(
            "an explicit reap unlinks each eligible candidate's payload and releases its budget",
            now,
        );
        for item in artifacts {
            let record = item.record;
            let idle_after = crate::disk_telemetry::DEFAULT_IDLE_AFTER_MS;
            let Some(class) = record.class(item.written_at_ms, now, idle_after) else {
                continue;
            };
            match record.consumption() {
                Some(receipt) => plan.offer(ReclaimCandidate {
                    evidence: format!("consumption:{}", receipt.reference),
                    eligible_at_ms: receipt.expires_at_ms,
                    eligible_now: matches!(record.state, ArtifactState::Removing(_))
                        || expired(receipt, now),
                    bytes: record.bytes,
                    id: record.id,
                })?,
                None => plan.retained.add(class, record.bytes)?,
            }
        }
        let directory = self.directory.clone();
        let (_lock, advisory) =
            blocking(lock, move || watermark(&directory, warn_below_bytes)).await?;
        plan.watermark = Some(advisory);
        Ok(plan)
    }
}

/// Sum regular files in the run directory and compare names with live artifact records.
/// `expected` maps payload file names to whether the payload must be present.
fn observe_directory(
    directory: &Path,
    expected: &BTreeMap<String, bool>,
) -> Result<DirectoryFootprint> {
    let mut observed = DirectoryFootprint::default();
    let mut present = BTreeSet::new();
    for entry in fs::read_dir(directory).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let metadata = entry.path().symlink_metadata().map_err(io_error)?;
        let bytes = if metadata.is_file() {
            metadata.len()
        } else {
            0
        };
        if metadata.is_file() {
            observed.file_count += 1;
            observed.file_bytes = observed
                .file_bytes
                .checked_add(bytes)
                .ok_or(Error::Corrupt)?;
        }
        if name == LOCK_FILE {
            continue;
        }
        if expected.contains_key(&name) && metadata.is_file() {
            present.insert(name);
        } else {
            observed.untracked_entries += 1;
            observed.untracked_bytes += bytes;
        }
    }
    observed.missing_payloads = expected
        .iter()
        .filter(|(name, required)| **required && !present.contains(*name))
        .count() as u64;
    Ok(observed)
}
