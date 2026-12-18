//! Lock-held classification and removal of reclaimable payloads for scratch garbage
//! collection. A run leased by an open or unknown session is never touched; a run whose
//! every lease is explicitly closed becomes an orphan once its retention has passed.

use std::time::Duration;

use membus::ExpectedVersion;
use serde::{Deserialize, Serialize};

use super::files::{payload_len, unlink};
use super::leases::Leases;
use super::policy::{expired, now_ms, Consumption};
use super::records::{ArtifactRecord, ArtifactState, OrphanReceipt, ScannedArtifact};
use super::run_lock::blocking;
use super::ArtifactRun;
use crate::disk_telemetry::{ClassTotals, RetentionClass};
use crate::{digest, Error, Result, Token};

/// Why a payload may be reclaimed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReclaimCategory {
    /// A consumer explicitly acknowledged the payload and its retention deadline has passed.
    #[default]
    ConsumedExpired,
    /// Every session that leases the run carries an explicit closure witness, nothing was
    /// written after the last closure, and the run's retention has passed since it.
    Orphaned,
}

/// How garbage collection treats a whole run, decided from its leases under the run lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStanding {
    /// No session leases the run. Only expired consumptions are candidates.
    Unleased,
    /// An open (active or idle) or unknown session leases the run. Nothing is a candidate.
    LiveSession,
    /// Every leased session is closed, but the run was written after the last closure or its
    /// retention has not yet passed. Only expired consumptions are candidates.
    ClosedPending,
    /// Every leased session is closed and the run qualifies as an orphan.
    Orphaned,
}

/// A reclaimable payload observed under its run lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReclaimablePayload {
    pub id: String,
    pub category: ReclaimCategory,
    /// Logical bytes charged to the run budget. Zero for a residue whose budget is released.
    pub logical_bytes: u64,
    /// The explicit receipt or closure digest that makes the payload eligible.
    pub evidence: String,
    pub eligible_at_ms: u64,
    /// Exact length of the regular payload file, or `None` when it is already absent.
    pub file_bytes: Option<u64>,
}

/// Read-only classification of one run for garbage collection.
#[derive(Debug)]
pub(crate) struct RunSurvey {
    pub standing: RunStanding,
    /// Sessions that lease the run, in key order.
    pub leases: Vec<Token>,
    /// Latest write of any record that is not a tombstone.
    pub last_write_ms: Option<u64>,
    pub candidates: Vec<ReclaimablePayload>,
    /// In-flight write reservations and unconsumed payloads written within the idle interval.
    pub active: ClassTotals,
    /// Unconsumed payloads with no write within the idle interval. Always retained.
    pub idle_unfinished: ClassTotals,
    /// Consumed payloads still inside their retention window.
    pub unexpired: ClassTotals,
    /// Every payload of a run leased by a live session, whatever its state.
    pub live_session: ClassTotals,
}

/// Result of one lock-held reclamation attempt.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reclaimed {
    /// The payload was fenced, unlinked and tombstoned. `None` when no file remained.
    Removed { file_bytes: Option<u64> },
    /// An orphan tombstone and budget release committed durably, then unlinking the payload
    /// file failed. The caller must account the released budget before failing the collection.
    UnlinkFailedAfterBudgetRelease(Error),
    /// The run or record no longer carries the surveyed evidence, so nothing was touched.
    Changed,
    /// Another holder kept the run lock for the whole wait, so nothing was touched.
    Contended,
}

impl ArtifactRun {
    /// Classify the run and every artifact under the run lock, and measure each candidate
    /// payload file. Writes no record and unlinks nothing. A run leased by a live session
    /// yields no candidate. A non-regular payload entry fails closed. Returns `None`, having
    /// read nothing, when another holder keeps the run lock for all of `lock_wait`.
    pub(crate) async fn survey(
        &self,
        idle_after_ms: u64,
        now: u64,
        lock_wait: Duration,
    ) -> Result<Option<RunSurvey>> {
        let Some(lock) = self.lock_within(lock_wait).await? else {
            return Ok(None);
        };
        let (_, run) = self.run().await?;
        let leases = self.leases().await?;
        let state = self.lease_state(&leases).await?;
        let artifacts = self.scan().await?;
        let last_write_ms = last_write(&artifacts);
        let orphan = orphan(&state, run.usage.policy.retention_ms, last_write_ms, now);
        let standing = match (&state, &orphan) {
            (Leases::None, _) => RunStanding::Unleased,
            (Leases::Live, _) => RunStanding::LiveSession,
            (Leases::Closed { .. }, None) => RunStanding::ClosedPending,
            (Leases::Closed { .. }, Some(_)) => RunStanding::Orphaned,
        };
        let mut survey = RunSurvey {
            standing,
            leases: leases.into_iter().map(|lease| lease.session).collect(),
            last_write_ms,
            candidates: Vec::new(),
            active: ClassTotals::default(),
            idle_unfinished: ClassTotals::default(),
            unexpired: ClassTotals::default(),
            live_session: ClassTotals::default(),
        };
        for item in artifacts {
            let record = item.record;
            if standing == RunStanding::LiveSession {
                if !record.tombstone() {
                    survey.live_session.add(record.bytes)?;
                }
                continue;
            }
            let (category, logical_bytes, evidence, eligible_at_ms) = match &record.state {
                // A removal already fenced by an earlier reap only awaits its unlink.
                ArtifactState::Removing(Some(receipt)) => (
                    ReclaimCategory::ConsumedExpired,
                    record.bytes,
                    consumption_evidence(receipt),
                    receipt.expires_at_ms,
                ),
                ArtifactState::Consumed(_, receipt) if expired(receipt, now) => (
                    ReclaimCategory::ConsumedExpired,
                    record.bytes,
                    consumption_evidence(receipt),
                    receipt.expires_at_ms,
                ),
                ArtifactState::Writing | ArtifactState::Removing(None) => {
                    survey.active.add(record.bytes)?;
                    continue;
                }
                ArtifactState::Removed(_) => continue,
                // An orphan reclamation that stopped after its record only awaits its unlink.
                ArtifactState::Orphaned(receipt) => (
                    ReclaimCategory::Orphaned,
                    0,
                    orphan_evidence(&receipt.evidence),
                    receipt.reclaimed_at_ms,
                ),
                ArtifactState::Ready(_) | ArtifactState::Consumed(..) => match &orphan {
                    Some((evidence, eligible_at_ms)) => (
                        ReclaimCategory::Orphaned,
                        record.bytes,
                        orphan_evidence(evidence),
                        *eligible_at_ms,
                    ),
                    None => {
                        let totals = match &record.state {
                            ArtifactState::Consumed(..) => &mut survey.unexpired,
                            _ => match RetentionClass::unfinished(
                                item.written_at_ms,
                                now,
                                idle_after_ms,
                            ) {
                                RetentionClass::Active => &mut survey.active,
                                RetentionClass::IdleUnfinished => &mut survey.idle_unfinished,
                                RetentionClass::OwnerCompleted => return Err(Error::Corrupt),
                            },
                        };
                        totals.add(record.bytes)?;
                        continue;
                    }
                },
            };
            survey.candidates.push(ReclaimablePayload {
                id: record.id,
                category,
                logical_bytes,
                evidence,
                eligible_at_ms,
                file_bytes: None,
            });
        }
        let directory = self.directory.clone();
        let (_lock, mut survey) = blocking(lock, move || {
            for payload in &mut survey.candidates {
                payload.file_bytes = payload_len(&directory.join(digest(payload.id.as_bytes())))?;
            }
            Ok(survey)
        })
        .await?;
        // A finished orphan tombstone with no file left has nothing to reclaim.
        survey
            .candidates
            .retain(|c| c.logical_bytes != 0 || c.file_bytes.is_some());
        Ok(Some(survey))
    }

    /// Remove one surveyed payload only if, under the run lock, no live session leases the
    /// run and the record still carries the surveyed evidence and logical size. Anything else
    /// is left untouched. Leases are taken under the same lock, so the check cannot race one.
    /// A lock another holder keeps for all of `lock_wait` also leaves the payload untouched.
    pub(crate) async fn reclaim(
        &self,
        payload: &ReclaimablePayload,
        lock_wait: Duration,
    ) -> Result<Reclaimed> {
        let Some(_lock) = self.lock_within(lock_wait).await? else {
            return Ok(Reclaimed::Contended);
        };
        let (run_version, mut run) = self.run().await?;
        let state = self.lease_state(&self.leases().await?).await?;
        if matches!(state, Leases::Live) {
            return Ok(Reclaimed::Changed);
        }
        let Some((version, record)) = self.load_artifact(&payload.id).await? else {
            return Ok(Reclaimed::Changed);
        };
        let now = now_ms()?;
        if payload.category == ReclaimCategory::ConsumedExpired {
            let receipt = match &record.state {
                ArtifactState::Consumed(_, receipt) if expired(receipt, now) => receipt.clone(),
                ArtifactState::Removing(Some(receipt)) => receipt.clone(),
                _ => return Ok(Reclaimed::Changed),
            };
            if consumption_evidence(&receipt) != payload.evidence
                || record.bytes != payload.logical_bytes
            {
                return Ok(Reclaimed::Changed);
            }
            let (_, file_bytes) = self
                .remove(&mut run, run_version, version, record, Some(receipt))
                .await?;
            return Ok(Reclaimed::Removed { file_bytes });
        }
        if let ArtifactState::Orphaned(receipt) = &record.state {
            // The tombstone and budget release are durable; only the unlink remains.
            if payload.logical_bytes != 0 || orphan_evidence(&receipt.evidence) != payload.evidence
            {
                return Ok(Reclaimed::Changed);
            }
            let file_bytes = unlink(&self.payload(&record.id))?;
            return Ok(Reclaimed::Removed { file_bytes });
        }
        let artifacts = self.scan().await?;
        let retention_ms = run.usage.policy.retention_ms;
        let Some((evidence, _)) = orphan(&state, retention_ms, last_write(&artifacts), now) else {
            return Ok(Reclaimed::Changed);
        };
        if orphan_evidence(&evidence) != payload.evidence || record.bytes != payload.logical_bytes {
            return Ok(Reclaimed::Changed);
        }
        let consumption = match record.state {
            ArtifactState::Ready(_) => None,
            ArtifactState::Consumed(_, receipt) => Some(receipt),
            _ => return Ok(Reclaimed::Changed),
        };
        run.usage.charged_bytes = run
            .usage
            .charged_bytes
            .checked_sub(record.bytes)
            .ok_or(Error::Corrupt)?;
        let tombstone = ArtifactRecord {
            state: ArtifactState::Orphaned(OrphanReceipt {
                evidence,
                reclaimed_at_ms: now,
                consumption,
            }),
            ..record
        };
        let key = self.artifact_key(&tombstone.id)?;
        // Record the decision before the unlink; a stop in between leaves only a residue.
        self.update_pair(
            run_version,
            &run,
            &key,
            ExpectedVersion::Version(version),
            Some(&tombstone),
        )
        .await?;
        match unlink(&self.payload(&tombstone.id)) {
            Ok(file_bytes) => Ok(Reclaimed::Removed { file_bytes }),
            Err(err) => Ok(Reclaimed::UnlinkFailedAfterBudgetRelease(err)),
        }
    }
}

/// Latest write of any record that is not a tombstone.
fn last_write(artifacts: &[ScannedArtifact]) -> Option<u64> {
    artifacts
        .iter()
        .filter(|item| !item.record.tombstone())
        .map(|item| item.written_at_ms)
        .max()
}

/// Closure evidence and eligibility time when the run is an orphan now: every leased session
/// is closed, no live record was written after the last closure, and the run's retention has
/// passed since that closure.
fn orphan(
    leases: &Leases,
    retention_ms: u64,
    last_write_ms: Option<u64>,
    now: u64,
) -> Option<(String, u64)> {
    let Leases::Closed {
        closed_at_ms,
        evidence,
    } = leases
    else {
        return None;
    };
    if last_write_ms.is_some_and(|written| written > *closed_at_ms) {
        return None;
    }
    let eligible_at_ms = closed_at_ms.checked_add(retention_ms)?;
    (now >= eligible_at_ms).then(|| (evidence.clone(), eligible_at_ms))
}

fn consumption_evidence(receipt: &Consumption) -> String {
    format!("consumption:{}", receipt.reference)
}

fn orphan_evidence(evidence: &str) -> String {
    format!("orphan:{evidence}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn closed(at: u64) -> Leases {
        Leases::Closed {
            closed_at_ms: at,
            evidence: "e".into(),
        }
    }

    #[test]
    fn only_runs_whose_every_lease_is_closed_can_be_orphans() {
        assert_eq!(orphan(&Leases::None, 0, None, u64::MAX), None);
        assert_eq!(orphan(&Leases::Live, 0, None, u64::MAX), None);
        assert_eq!(
            orphan(&closed(10), 0, None, 10),
            Some(("e".to_string(), 10))
        );
    }

    #[test]
    fn orphans_wait_for_retention_after_the_last_closure() {
        assert_eq!(orphan(&closed(10), 5, Some(3), 14), None);
        assert_eq!(
            orphan(&closed(10), 5, Some(3), 15),
            Some(("e".to_string(), 15))
        );
        // A deadline past the clock's range never arrives.
        assert_eq!(orphan(&closed(10), u64::MAX, None, u64::MAX), None);
    }

    #[test]
    fn a_write_after_the_last_closure_keeps_the_run() {
        assert_eq!(orphan(&closed(10), 0, Some(11), u64::MAX), None);
        assert_eq!(
            orphan(&closed(10), 0, Some(10), u64::MAX),
            Some(("e".to_string(), 10))
        );
    }
}
