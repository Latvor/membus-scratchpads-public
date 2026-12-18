//! Read-only scratchpad disk telemetry, retention classes and free-space watermark advisories.
//!
//! Nothing in this module writes a record, unlinks a file, reaps, reconciles or ends a hold.
//! Retention classes are labels for operators. An idle-unfinished scratchpad is retained
//! exactly like an active one and no automatic path ever deletes it. A scratchpad becomes
//! owner-completed only through an explicit owner closure witness or consumption receipt, and
//! only owner-completed scratchpads can appear as reclaim candidates. Reclaim plans are dry
//! runs: they report what an explicit reconcile or reap would release and change nothing.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::v2_resident::{DocumentV2, ScratchpadsV2};
use crate::watermark_policy::WatermarkPolicy;
use crate::{Error, Holder, Result};

/// Time without a write after which an unfinished scratchpad is reported as idle (1 hour).
pub const DEFAULT_IDLE_AFTER_MS: u64 = 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionClass {
    /// Unfinished and written within the idle interval, or an in-flight write reservation.
    Active,
    /// Unfinished with no write within the idle interval. Retained without limit and never
    /// deleted by any automatic path.
    IdleUnfinished,
    /// An explicit owner closure witness or consumption receipt is recorded.
    OwnerCompleted,
}

impl RetentionClass {
    /// Class of an unfinished scratchpad from its last write. Never yields `OwnerCompleted`.
    pub fn unfinished(written_at_ms: u64, now_ms: u64, idle_after_ms: u64) -> Self {
        if now_ms.saturating_sub(written_at_ms) >= idle_after_ms {
            Self::IdleUnfinished
        } else {
            Self::Active
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassTotals {
    pub count: u64,
    pub bytes: u64,
}

impl ClassTotals {
    pub(crate) fn add(&mut self, bytes: u64) -> Result<()> {
        self.count = self.count.checked_add(1).ok_or(Error::Corrupt)?;
        self.bytes = self.bytes.checked_add(bytes).ok_or(Error::Corrupt)?;
        Ok(())
    }
}

/// Exact byte footprint split by retention class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Footprint {
    pub active: ClassTotals,
    pub idle_unfinished: ClassTotals,
    pub owner_completed: ClassTotals,
    pub total: ClassTotals,
}

impl Footprint {
    pub fn add(&mut self, class: RetentionClass, bytes: u64) -> Result<()> {
        match class {
            RetentionClass::Active => self.active.add(bytes)?,
            RetentionClass::IdleUnfinished => self.idle_unfinished.add(bytes)?,
            RetentionClass::OwnerCompleted => self.owner_completed.add(bytes)?,
        }
        self.total.add(bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatermarkLevel {
    Ok,
    Warning,
}

/// Free space of the volume holding a path. Advisory only: it never triggers deletion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatermarkAdvisory {
    pub path: PathBuf,
    /// Bytes available to the calling user on the volume.
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub warn_below_bytes: u64,
    pub level: WatermarkLevel,
}

impl WatermarkAdvisory {
    /// Warns when available space dips strictly below the floor.
    pub fn assess(path: &Path, available_bytes: u64, total_bytes: u64, warn_below: u64) -> Self {
        let level = if available_bytes < warn_below {
            WatermarkLevel::Warning
        } else {
            WatermarkLevel::Ok
        };
        Self {
            path: path.to_path_buf(),
            available_bytes,
            total_bytes,
            warn_below_bytes: warn_below,
            level,
        }
    }
}

/// Read the free space of the volume containing `path` and compare it with the alert
/// threshold that `policy` sets for that volume.
pub fn policy_watermark(path: &Path, policy: &WatermarkPolicy) -> Result<WatermarkAdvisory> {
    watermark(path, policy.warn_below_bytes(path))
}

/// Read the free space of the volume containing `path` and compare it with the floor.
pub fn watermark(path: &Path, warn_below_bytes: u64) -> Result<WatermarkAdvisory> {
    let unavailable = |err: std::io::Error| Error::Unavailable(err.to_string());
    // Volume lookup alone can resolve a path that does not exist.
    path.metadata().map_err(unavailable)?;
    let stats = fs4::statvfs(path).map_err(unavailable)?;
    Ok(WatermarkAdvisory::assess(
        path,
        stats.available_space(),
        stats.total_space(),
        warn_below_bytes,
    ))
}

/// One owner-completed scratchpad that an explicit owner operation would release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimCandidate {
    pub id: String,
    pub bytes: u64,
    /// The explicit owner closure witness or consumption receipt that makes it a candidate.
    pub evidence: String,
    pub eligible_at_ms: u64,
    pub eligible_now: bool,
}

/// Dry-run reclaim report. Producing it changes no record and no file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimPlan {
    pub dry_run: bool,
    /// What the explicit owner operation would do for each candidate.
    pub effect: String,
    pub candidates: Vec<ReclaimCandidate>,
    pub reclaimable_now_bytes: u64,
    pub reclaimable_later_bytes: u64,
    /// Every scratchpad that is not a candidate, by class. These are never reclaimed here.
    pub retained: Footprint,
    pub watermark: Option<WatermarkAdvisory>,
    pub observed_at_ms: u64,
}

impl ReclaimPlan {
    pub(crate) fn new(effect: &str, observed_at_ms: u64) -> Self {
        Self {
            dry_run: true,
            effect: effect.into(),
            candidates: Vec::new(),
            reclaimable_now_bytes: 0,
            reclaimable_later_bytes: 0,
            retained: Footprint::default(),
            watermark: None,
            observed_at_ms,
        }
    }

    pub(crate) fn offer(&mut self, candidate: ReclaimCandidate) -> Result<()> {
        let slot = if candidate.eligible_now {
            &mut self.reclaimable_now_bytes
        } else {
            &mut self.reclaimable_later_bytes
        };
        *slot = slot.checked_add(candidate.bytes).ok_or(Error::Corrupt)?;
        self.candidates.push(candidate);
        Ok(())
    }
}

/// A document currently held by the observed holder through an open pin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldScratchpad {
    pub doc_id: String,
    /// Document owner claim, attributing cross-owner attachments explicitly.
    #[serde(default)]
    pub owner_claim: String,
    pub class: RetentionClass,
    /// Exact CAS body length referenced by the current edition.
    pub body_bytes: u64,
    /// Exact stored metadata record length.
    pub metadata_bytes: u64,
    /// Count of permanent per-document update replay receipts stored for this document.
    #[serde(default)]
    pub update_receipts: u64,
    /// Exact stored byte total of those permanent update replay receipts.
    #[serde(default)]
    pub update_receipt_bytes: u64,
    pub written_at_ms: u64,
    /// Open pins on the same document held by other holders.
    pub other_open_pins: u64,
    /// True only when every pin is closed or its holder has an explicit closure witness,
    /// so an explicit reconcile would seal the document.
    pub reconcile_would_seal: bool,
}

/// Per-session (or per-alias) footprint of held scratchpads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTelemetry {
    pub holder: Holder,
    pub class: RetentionClass,
    pub closure_ref: Option<String>,
    pub holder_written_at_ms: u64,
    pub footprint: Footprint,
    pub scratchpads: Vec<HeldScratchpad>,
    pub observed_at_ms: u64,
}

pub(crate) fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| duration.as_millis().try_into().ok())
        .ok_or_else(|| Error::Unavailable("invalid system clock".into()))
}

/// Measure every document `holder` holds through an open pin. Reads only.
///
/// A holder with an explicit closure witness is owner-completed. Otherwise each document is
/// active or idle-unfinished by its last write, and both are retained.
pub async fn session_telemetry(
    core: &ScratchpadsV2,
    holder: &Holder,
    idle_after_ms: u64,
) -> Result<SessionTelemetry> {
    let (closure_ref, holder_stat) = core.holder_closure_stat(holder).await?;
    let observed_at_ms = now_ms()?;
    let mut footprint = Footprint::default();
    let mut scratchpads = Vec::new();
    for doc_id in held_doc_ids(core, holder).await? {
        let (snapshot, stat) = core.document_stat(&doc_id).await?;
        let doc = &snapshot.record.value;
        if doc.sealed || !holds_open_pin(doc, holder) {
            continue;
        }
        let class = match closure_ref {
            Some(_) => RetentionClass::OwnerCompleted,
            None => RetentionClass::unfinished(stat.written_at_ms, observed_at_ms, idle_after_ms),
        };
        let reconcile_would_seal = closure_ref.is_some() && seal_ready(core, doc).await?;
        let (update_receipts, update_receipt_bytes) = core.update_receipt_stats(&doc_id).await?;
        let bytes = doc
            .body_len
            .checked_add(stat.stored_bytes)
            .and_then(|total| total.checked_add(update_receipt_bytes))
            .ok_or(Error::Corrupt)?;
        footprint.add(class, bytes)?;
        scratchpads.push(HeldScratchpad {
            doc_id,
            owner_claim: doc.owner_claim.clone(),
            class,
            body_bytes: doc.body_len,
            metadata_bytes: stat.stored_bytes,
            update_receipts,
            update_receipt_bytes,
            written_at_ms: stat.written_at_ms,
            other_open_pins: doc
                .pins
                .iter()
                .filter(|p| p.closure_ref.is_none() && p.holder != *holder)
                .count() as u64,
            reconcile_would_seal,
        });
    }
    let class = if closure_ref.is_some() {
        RetentionClass::OwnerCompleted
    } else if footprint.active.count > 0 {
        RetentionClass::Active
    } else {
        RetentionClass::unfinished(holder_stat.written_at_ms, observed_at_ms, idle_after_ms)
    };
    Ok(SessionTelemetry {
        holder: holder.clone(),
        class,
        closure_ref,
        holder_written_at_ms: holder_stat.written_at_ms,
        footprint,
        scratchpads,
        observed_at_ms,
    })
}

/// Dry-run reclaim report for one holder. Candidates are only documents held by a holder with
/// an explicit closure witness whose every other pin is also closed or witnessed closed.
pub async fn session_reclaim_plan(core: &ScratchpadsV2, holder: &Holder) -> Result<ReclaimPlan> {
    let telemetry = session_telemetry(core, holder, DEFAULT_IDLE_AFTER_MS).await?;
    let mut plan = ReclaimPlan::new(
        "an explicit reconcile seals each candidate and releases its body reference; \
         the pinned Membus API keeps CF_BLOB bodies resident",
        telemetry.observed_at_ms,
    );
    for pad in telemetry.scratchpads {
        let bytes = pad
            .body_bytes
            .saturating_add(pad.metadata_bytes)
            .saturating_add(pad.update_receipt_bytes);
        match (&telemetry.closure_ref, pad.reconcile_would_seal) {
            (Some(witness), true) => plan.offer(ReclaimCandidate {
                id: pad.doc_id,
                bytes: pad.body_bytes,
                evidence: format!("holder-closure:{witness}"),
                eligible_at_ms: telemetry.observed_at_ms,
                eligible_now: true,
            })?,
            _ => plan.retained.add(pad.class, bytes)?,
        }
    }
    Ok(plan)
}

fn holds_open_pin(doc: &DocumentV2, holder: &Holder) -> bool {
    doc.pins
        .iter()
        .any(|p| p.holder == *holder && p.closure_ref.is_none())
}

/// Every pin is closed or its holder carries an explicit closure witness. An unknown or open
/// holder keeps the document retained.
async fn seal_ready(core: &ScratchpadsV2, doc: &DocumentV2) -> Result<bool> {
    for pin in doc.pins.iter().filter(|p| p.closure_ref.is_none()) {
        match core.holder_closure_stat(&pin.holder).await {
            Ok((Some(_), _)) => {}
            Ok((None, _)) | Err(Error::UnknownHolder) => return Ok(false),
            Err(err) => return Err(err),
        }
    }
    Ok(true)
}

/// Enumerate all of the holder's open-pin documents under one server-pinned MVCC snapshot.
async fn held_doc_ids(core: &ScratchpadsV2, holder: &Holder) -> Result<Vec<String>> {
    Ok(core.list_all_held_by_holder(holder).await?.doc_ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watermark_policy::BUILT_IN_FREE_SPACE;

    #[test]
    fn unfinished_class_turns_idle_at_the_interval_and_never_completes() {
        assert_eq!(
            RetentionClass::unfinished(1_000, 1_999, 1_000),
            RetentionClass::Active
        );
        assert_eq!(
            RetentionClass::unfinished(1_000, 2_000, 1_000),
            RetentionClass::IdleUnfinished
        );
        // A write stamped after the observation is active, not an underflow.
        assert_eq!(
            RetentionClass::unfinished(5_000, 1_000, 1),
            RetentionClass::Active
        );
        assert_eq!(
            RetentionClass::unfinished(0, u64::MAX, u64::MAX),
            RetentionClass::IdleUnfinished
        );
    }

    #[test]
    fn footprint_totals_each_class_and_refuses_overflow() {
        let mut footprint = Footprint::default();
        footprint.add(RetentionClass::Active, 3).unwrap();
        footprint.add(RetentionClass::IdleUnfinished, 5).unwrap();
        footprint.add(RetentionClass::OwnerCompleted, 7).unwrap();
        footprint.add(RetentionClass::IdleUnfinished, 11).unwrap();
        assert_eq!(footprint.active, ClassTotals { count: 1, bytes: 3 });
        assert_eq!(
            footprint.idle_unfinished,
            ClassTotals {
                count: 2,
                bytes: 16
            }
        );
        assert_eq!(
            footprint.owner_completed,
            ClassTotals { count: 1, bytes: 7 }
        );
        assert_eq!(
            footprint.total,
            ClassTotals {
                count: 4,
                bytes: 26
            }
        );
        assert_eq!(
            footprint.add(RetentionClass::Active, u64::MAX),
            Err(Error::Corrupt)
        );
    }

    #[test]
    fn watermark_warns_only_strictly_below_the_floor() {
        let path = Path::new("D:\\");
        let floor = BUILT_IN_FREE_SPACE.alert_below_bytes;
        let at = WatermarkAdvisory::assess(path, floor, u64::MAX, floor);
        assert_eq!(at.level, WatermarkLevel::Ok);
        let below = WatermarkAdvisory::assess(path, floor - 1, u64::MAX, floor);
        assert_eq!(below.level, WatermarkLevel::Warning);
        assert_eq!(below.warn_below_bytes, 700_000_000_000);
    }

    #[test]
    fn watermark_reads_the_volume_of_an_existing_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        let advisory = watermark(dir.path(), 0).unwrap();
        assert!(advisory.total_bytes > 0);
        assert!(advisory.available_bytes <= advisory.total_bytes);
        assert_eq!(advisory.level, WatermarkLevel::Ok);
        assert_eq!(
            watermark(dir.path(), u64::MAX).unwrap().level,
            WatermarkLevel::Warning
        );
        assert!(watermark(&dir.path().join("absent"), 0).is_err());
    }

    #[test]
    fn policy_watermark_uses_the_policy_alert_for_the_volume() {
        let dir = tempfile::TempDir::new().unwrap();
        let policy = WatermarkPolicy::built_in();
        let advisory = policy_watermark(dir.path(), &policy).unwrap();
        assert_eq!(
            advisory.warn_below_bytes,
            BUILT_IN_FREE_SPACE.alert_below_bytes
        );
        assert!(policy_watermark(&dir.path().join("absent"), &policy).is_err());
    }

    #[test]
    fn reclaim_plan_splits_now_and_later_bytes() {
        let mut plan = ReclaimPlan::new("effect", 10);
        let candidate = |id: &str, bytes, now| ReclaimCandidate {
            id: id.into(),
            bytes,
            evidence: "consumption:r".into(),
            eligible_at_ms: 10,
            eligible_now: now,
        };
        plan.offer(candidate("a", 4, true)).unwrap();
        plan.offer(candidate("b", 6, false)).unwrap();
        assert!(plan.dry_run);
        assert_eq!(
            (plan.reclaimable_now_bytes, plan.reclaimable_later_bytes),
            (4, 6)
        );
        assert_eq!(
            plan.offer(candidate("c", u64::MAX, true)),
            Err(Error::Corrupt)
        );
    }
}
