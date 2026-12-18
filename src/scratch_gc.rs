//! Watermark-targeted garbage collection of settled run artifact payloads.
//!
//! A collection covers every run that the calling owner holds in one scratch root. A payload
//! is a candidate only in one of two categories:
//!
//! - **consumed-expired**: an explicit consumption receipt has passed its retention deadline
//!   (or an earlier reap already fenced its removal);
//! - **orphaned**: every session that leases the run carries an explicit closure witness,
//!   nothing in the run was written after the last closure, and the run's retention has
//!   passed since that closure.
//!
//! A run that any open session leases, active or idle, or whose leased session is unknown,
//! is never touched: none of its payloads is a candidate, whatever its state, and the
//! lock-held re-check before each removal refuses it again. Unleased and closed runs keep
//! unconsumed payloads (active or idle), in-flight write reservations and consumed payloads
//! inside their retention window. Runs of other owners, untracked files, run locks,
//! directories and held scratchpad documents are never removed.
//!
//! Selection is deterministic. Candidates are ordered by eligibility time, run hash and
//! artifact ID. The free-space deficit is the target (700 GB by default) minus the space
//! available on the root's volume, read once before selection. The shortest prefix of the
//! ordered candidates whose measured payload bytes cover the deficit is selected; nothing is
//! selected when the target is already met. A dry run reports exactly that selection and
//! changes nothing. An execution re-checks every selected payload under its run lock,
//! removes it, stops at the first error, and stores a structured reclamation receipt in
//! Membus under its operation ID.
//!
//! The collector waits a bounded time for each run lock. A run whose lock another holder
//! keeps for the whole wait is listed in the receipt as contended and left untouched, and
//! the collection continues with the other runs. A later collection classifies it again.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use membus::{
    Ack, Client, ExpectedVersion, IndexedMutation, LeaseGrant, LeaseGuard, MembusError,
    MutationOp, VersionGuard, WriteMutation,
};
use serde::{Deserialize, Serialize};

use crate::disk_telemetry::{watermark, ClassTotals, RetentionClass, DEFAULT_IDLE_AFTER_MS};
use crate::run_artifacts::{
    bind_root, decode, map_membus_err, now_ms, run_binding, scan_all, ArtifactRun, ReclaimCategory,
    ReclaimablePayload, Reclaimed, RunStanding, RUN_PREFIX,
};
use crate::v2_resident::ScratchpadsV2;
use crate::watermark_policy::BUILT_IN_FREE_SPACE;
use crate::{digest, identifier, json, Capacity, Error, Result, Token};

/// Receipt schema version.
pub const GC_RECEIPT_FORMAT: u32 = 3;

/// Key prefix of stored reclamation receipts.
pub const GC_RECEIPT_PREFIX: &str = "scratch-gc/v1/";

/// Default bound on the wait for one run lock before the run is reported as contended.
pub const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(5);

/// Default TTL of the exclusive Membus lease guarding an in-flight `execute` operation ID.
pub const DEFAULT_CLAIM_TTL: Duration = Duration::from_secs(30);

/// Safe upper bound for a serialized `GcRecord` (below Membus's 16 MiB value limit).
const MAX_GC_RECORD_BYTES: usize = 15 * 1024 * 1024;

/// Conservative per-item JSON budget used to avoid exceeding [`MAX_GC_RECORD_BYTES`].
const ESTIMATED_ITEM_BYTES: usize = 384;

static NEXT_CLAIM_SEQ: AtomicU64 = AtomicU64::new(1);

const BYTES_PER_GB: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GcMode {
    /// Report the selection. No record is written and no file is unlinked.
    DryRun,
    /// Remove the selection and store the receipt.
    Execute,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GcOutcome {
    /// Available space already met the target, so nothing was selected.
    TargetAlreadyMet,
    /// The reclaimed (or, for a dry run, selected) bytes cover the deficit.
    TargetReached,
    /// Eligible payloads covered the deficit at survey time, but skips during removal
    /// (`changed`, `contended`, or receipt size bound) left the deficit uncovered.
    TargetShortBySkips,
    /// Every eligible payload together does not cover the deficit.
    TargetUnreachable,
    /// The execution stopped at its first error. Completed removals stay durable.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcPolicy {
    /// Free space to reach on the scratch root's volume, in bytes.
    pub target_free_bytes: u64,
    /// Unconsumed payloads and sessions without a write for this long are reported as idle.
    /// Active and idle are both always retained; the interval only labels them.
    pub idle_after_ms: u64,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            target_free_bytes: BUILT_IN_FREE_SPACE.alert_below_bytes,
            idle_after_ms: DEFAULT_IDLE_AFTER_MS,
        }
    }
}

/// Space on the volume holding the scratch root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSpace {
    pub available_bytes: u64,
    pub total_bytes: u64,
}

/// Reads the space of the volume holding a path.
pub type FreeSpaceProbe = Arc<dyn Fn(&Path) -> Result<VolumeSpace> + Send + Sync>;

/// Called with each candidate immediately before an execution attempts its lock-held re-check
/// and removal (including items that subsequently end `Changed` or `Contended`).
pub type RemovalObserver = Arc<dyn Fn(&GcItem) + Send + Sync>;

/// Probe the real volume through the operating system.
pub fn volume_probe() -> FreeSpaceProbe {
    Arc::new(|path| {
        let advisory = watermark(path, 0)?;
        Ok(VolumeSpace {
            available_bytes: advisory.available_bytes,
            total_bytes: advisory.total_bytes,
        })
    })
}

/// Exact decimal gigabytes of a byte count, as a string with nine fractional digits.
pub fn decimal_gb(bytes: u64) -> String {
    format!("{}.{:09}", bytes / BYTES_PER_GB, bytes % BYTES_PER_GB)
}

/// One selected payload. In a dry run it would be removed; in an execution it was removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcItem {
    /// Run hash, which is also the run's directory name under the scratch root.
    pub run: String,
    pub id: String,
    #[serde(default)]
    pub category: ReclaimCategory,
    /// The explicit consumption receipt or session closure digest that makes it eligible.
    pub evidence: String,
    pub eligible_at_ms: u64,
    /// Logical bytes charged to the run budget.
    pub logical_bytes: u64,
    /// Exact length of the payload file, or `None` when it was already absent.
    pub file_bytes: Option<u64>,
}

/// Payload totals of one reclamation category.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryTotals {
    pub count: u64,
    pub logical_bytes: u64,
    /// Exact bytes of the measured payload files.
    pub file_bytes: u64,
    /// `file_bytes` in exact decimal gigabytes.
    pub file_gb: String,
}

impl Default for CategoryTotals {
    fn default() -> Self {
        Self {
            count: 0,
            logical_bytes: 0,
            file_bytes: 0,
            file_gb: decimal_gb(0),
        }
    }
}

impl CategoryTotals {
    fn add(&mut self, logical_bytes: u64, file_bytes: Option<u64>) -> Result<()> {
        self.count = self.count.checked_add(1).ok_or(Error::Corrupt)?;
        self.logical_bytes = checked(self.logical_bytes, logical_bytes)?;
        self.file_bytes = checked(self.file_bytes, file_bytes.unwrap_or(0))?;
        self.file_gb = decimal_gb(self.file_bytes);
        Ok(())
    }
}

/// Payload totals per reclamation category.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryReport {
    pub consumed_expired: CategoryTotals,
    pub orphaned: CategoryTotals,
    pub total: CategoryTotals,
}

impl CategoryReport {
    fn add(&mut self, category: ReclaimCategory, logical: u64, file: Option<u64>) -> Result<()> {
        match category {
            ReclaimCategory::ConsumedExpired => self.consumed_expired.add(logical, file)?,
            ReclaimCategory::Orphaned => self.orphaned.add(logical, file)?,
        }
        self.total.add(logical, file)
    }
}

/// Session holders registered by the owner, plus leased sessions with no readable holder.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCounts {
    /// Open, with a holder or leased-run write within the idle interval.
    pub active: u64,
    /// Open, with no holder or leased-run write within the idle interval. Still protected.
    pub idle: u64,
    /// Ended by an explicit closure witness.
    pub closed: u64,
    /// Named by a lease but not registered to this owner. Treated as live.
    pub unknown: u64,
}

impl SessionCounts {
    /// Sessions whose leased runs a collection never touches.
    pub fn protected(&self) -> u64 {
        self.active + self.idle + self.unknown
    }
}

/// The owner's runs in this root, by standing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunCounts {
    pub unleased: u64,
    /// Leased by a live session: never touched.
    pub live_session: u64,
    pub closed_pending: u64,
    pub orphaned: u64,
}

/// Scratchpads left in place, as counts and logical bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcSkips {
    /// In-flight write reservations and unconsumed payloads written within the idle interval.
    pub active: ClassTotals,
    /// Unconsumed payloads with no write within the idle interval.
    pub idle_unfinished: ClassTotals,
    /// Consumed payloads still inside their retention window.
    pub unexpired: ClassTotals,
    /// Every payload of a run leased by a live (active, idle or unknown) session.
    #[serde(default)]
    pub live_session: ClassTotals,
    /// Eligible payloads not needed to reach the target.
    pub beyond_target: ClassTotals,
    /// Selected payloads whose run or record changed before the lock-held re-check.
    pub changed: ClassTotals,
    /// Selected payloads left in place because another holder kept their run lock for the
    /// whole lock wait at removal.
    #[serde(default)]
    pub contended: ClassTotals,
    /// Runs in this scratch root that belong to another owner. They are never opened.
    pub foreign_runs: u64,
}

/// Structured reclamation receipt. Execution receipts are stored in Membus.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReceipt {
    pub format: u32,
    pub mode: GcMode,
    /// Operation ID of an execution. Dry runs have none.
    pub op_id: Option<String>,
    pub namespace: String,
    pub owner: String,
    pub root_binding: String,
    /// True when the scratch root was verified to be on the operator's guarded volume.
    #[serde(default)]
    pub volume_guarded: bool,
    pub policy: GcPolicy,
    pub outcome: GcOutcome,
    pub error: Option<String>,
    pub runs_scanned: u64,
    #[serde(default)]
    pub runs: RunCounts,
    /// Hashes of runs whose lock another holder kept for the whole lock wait, in the order
    /// they were met. Runs contended at survey time were not classified, selected or removed
    /// and their leases are not counted in `sessions`. Runs whose lock was taken after the
    /// survey and remained held at removal are also appended once, with their skipped payloads
    /// counted in `skipped.contended`.
    #[serde(default)]
    pub contended_runs: Vec<String>,
    #[serde(default)]
    pub sessions: SessionCounts,
    /// Active, idle and unknown sessions: their leased runs are never touched.
    #[serde(default)]
    pub protected_live_sessions: u64,
    pub pre_available_bytes: u64,
    pub total_bytes: u64,
    /// Target minus the space available before selection, or zero.
    pub deficit_bytes: u64,
    /// Every eligible payload, selected or not, per category.
    #[serde(default)]
    pub reclaimable: CategoryReport,
    /// Selected payloads (dry run) or removed payloads (execution), per category.
    #[serde(default)]
    pub selected: CategoryReport,
    /// Selected payloads in removal order.
    pub items: Vec<GcItem>,
    /// Payload files unlinked (projected for a dry run).
    pub files_removed: u64,
    /// Exact bytes of the unlinked payload files (projected for a dry run).
    pub bytes_reclaimed: u64,
    #[serde(default)]
    pub bytes_reclaimed_gb: String,
    /// Logical bytes returned to run budgets (projected for a dry run).
    pub budget_released_bytes: u64,
    /// Selected payloads whose file was already absent.
    pub missing_payloads: u64,
    pub skipped: GcSkips,
    /// Space available before selection plus the reclaimed bytes.
    pub projected_available_bytes: u64,
    /// Free-space gain the reclaimed bytes account for.
    #[serde(default)]
    pub projected_free_space_delta_bytes: u64,
    /// Space measured after the collection, when the volume could be read.
    pub post_available_bytes: Option<u64>,
    /// `post_available_bytes` in whole decimal gigabytes, rounded down.
    pub post_free_gb: Option<u64>,
    /// Measured change in available space: post minus pre. Other writers on the volume also
    /// move it, and a dry run reports only their effect.
    #[serde(default)]
    pub free_space_delta_bytes: Option<i64>,
    /// True when the measured post-collection space meets the target.
    pub target_met: bool,
    pub started_at_ms: u64,
    /// The one clock reading every run and session was classified with. Zero when the
    /// collection stopped before its survey.
    #[serde(default)]
    pub surveyed_at_ms: u64,
    pub finished_at_ms: u64,
}

impl GcReceipt {
    /// Number of payloads that a dry run or execution kept because they are still live.
    pub fn skipped_live(&self) -> u64 {
        self.skipped.active.count
            + self.skipped.idle_unfinished.count
            + self.skipped.live_session.count
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GcRequest {
    namespace: String,
    root_binding: String,
    owner: String,
    op_id: String,
    policy: GcPolicy,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GcProgress {
    #[serde(default)]
    surveyed: bool,
    #[serde(default)]
    pre_available_bytes: u64,
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    deficit_bytes: u64,
    #[serde(default)]
    items: Vec<GcItem>,
    #[serde(default)]
    files_removed: u64,
    #[serde(default)]
    bytes_reclaimed: u64,
    #[serde(default)]
    budget_released_bytes: u64,
    #[serde(default)]
    missing_payloads: u64,
    #[serde(default)]
    selected: CategoryReport,
    #[serde(default)]
    skipped_changed: ClassTotals,
    #[serde(default)]
    skipped_contended: ClassTotals,
    #[serde(default)]
    contended_runs: Vec<String>,
}

impl GcProgress {
    fn from_receipt(receipt: &GcReceipt, surveyed: bool) -> Self {
        Self {
            surveyed,
            pre_available_bytes: receipt.pre_available_bytes,
            total_bytes: receipt.total_bytes,
            deficit_bytes: receipt.deficit_bytes,
            items: receipt.items.clone(),
            files_removed: receipt.files_removed,
            bytes_reclaimed: receipt.bytes_reclaimed,
            budget_released_bytes: receipt.budget_released_bytes,
            missing_payloads: receipt.missing_payloads,
            selected: receipt.selected.clone(),
            skipped_changed: receipt.skipped.changed,
            skipped_contended: receipt.skipped.contended,
            contended_runs: receipt.contended_runs.clone(),
        }
    }

    fn apply_to(&self, receipt: &mut GcReceipt) -> Result<()> {
        if self.surveyed {
            receipt.pre_available_bytes = self.pre_available_bytes;
            receipt.total_bytes = self.total_bytes;
            receipt.projected_available_bytes = self.pre_available_bytes;
            receipt.deficit_bytes = self.deficit_bytes;
        }
        for item in &self.items {
            receipt
                .reclaimable
                .add(item.category, item.logical_bytes, item.file_bytes)?;
        }
        receipt.items = self.items.clone();
        receipt.files_removed = self.files_removed;
        receipt.bytes_reclaimed = self.bytes_reclaimed;
        receipt.bytes_reclaimed_gb = decimal_gb(self.bytes_reclaimed);
        receipt.budget_released_bytes = self.budget_released_bytes;
        receipt.missing_payloads = self.missing_payloads;
        receipt.selected = self.selected.clone();
        receipt.skipped.changed = self.skipped_changed;
        receipt.skipped.contended = self.skipped_contended;
        receipt.contended_runs = self.contended_runs.clone();
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum GcState {
    /// Written before anything is removed under an exclusive Membus lease. Concurrent
    /// callers with the same operation ID are refused with `Error::PendingConflict` while
    /// the lease is live; once expired after a crash, a replay adopts the checkpointed
    /// removals and finishes the collection.
    Started {
        started_at_ms: u64,
        #[serde(default)]
        claimant: String,
        #[serde(default)]
        lease_generation: u64,
        #[serde(default)]
        progress: Box<GcProgress>,
    },
    Finished(Box<GcReceipt>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GcRecord {
    request: GcRequest,
    state: GcState,
}

struct OpClaim {
    key: Vec<u8>,
    request: GcRequest,
    claimant: String,
    grant: LeaseGrant,
    ttl_ms: u64,
}

struct OpCheckpoint {
    claim: OpClaim,
    started_at_ms: u64,
    version: u64,
    surveyed: bool,
    next_renew: tokio::time::Instant,
}

impl OpCheckpoint {
    fn new(claim: OpClaim, started_at_ms: u64, version: u64, surveyed: bool) -> Self {
        let half = Duration::from_millis((claim.ttl_ms / 2).max(1));
        Self {
            claim,
            started_at_ms,
            version,
            surveyed,
            next_renew: tokio::time::Instant::now() + half,
        }
    }

    async fn renew_if_needed(&mut self, client: &Client, namespace: &str) -> Result<()> {
        if tokio::time::Instant::now() >= self.next_renew {
            let renewed = client
                .renew_lease(
                    namespace,
                    &self.claim.grant.resource,
                    &self.claim.grant.holder,
                    self.claim.grant.generation,
                    &self.claim.grant.token,
                    self.claim.ttl_ms,
                )
                .await
                .map_err(map_gc_membus_err)?;
            self.claim.grant = renewed;
            let half = Duration::from_millis((self.claim.ttl_ms / 2).max(1));
            self.next_renew = tokio::time::Instant::now() + half;
        }
        Ok(())
    }

    async fn save(&mut self, gc: &ScratchGc, receipt: &GcReceipt) -> Result<()> {
        self.renew_if_needed(&gc.client, &gc.namespace).await?;
        let started = GcRecord {
            request: self.claim.request.clone(),
            state: GcState::Started {
                started_at_ms: self.started_at_ms,
                claimant: self.claim.claimant.clone(),
                lease_generation: self.claim.grant.generation,
                progress: Box::new(GcProgress::from_receipt(receipt, self.surveyed)),
            },
        };
        self.version = gc
            .store_leased(
                &self.claim.key,
                ExpectedVersion::Version(self.version),
                &self.claim.grant,
                &started,
            )
            .await?;
        Ok(())
    }
}

fn map_gc_membus_err(err: MembusError) -> Error {
    match err {
        MembusError::LeaseHeld { .. } => Error::PendingConflict,
        other => map_membus_err(other),
    }
}

fn unique_claimant(started_at_ms: u64) -> String {
    let seq = NEXT_CLAIM_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("gc-{}-{started_at_ms}-{seq}", std::process::id())
}

struct Candidate {
    run: String,
    payload: ReclaimablePayload,
}

impl Candidate {
    fn item(&self, file_bytes: Option<u64>) -> GcItem {
        GcItem {
            run: self.run.clone(),
            id: self.payload.id.clone(),
            category: self.payload.category,
            evidence: self.payload.evidence.clone(),
            eligible_at_ms: self.payload.eligible_at_ms,
            logical_bytes: self.payload.logical_bytes,
            file_bytes,
        }
    }
}

/// Garbage collector for one owner's runs in one scratch root.
pub struct ScratchGc {
    client: Client,
    namespace: String,
    root: PathBuf,
    root_binding: String,
    owner: String,
    probe: FreeSpaceProbe,
    observer: Option<RemovalObserver>,
    volume_guarded: bool,
    lock_wait: Duration,
    claim_ttl: Duration,
}

impl ScratchGc {
    pub fn new(client: Client, namespace: &str, root: &Path, owner: &str) -> Result<Self> {
        identifier(owner)?;
        let (root, root_binding) = bind_root(root)?;
        Ok(Self {
            client,
            namespace: namespace.into(),
            root,
            root_binding,
            owner: owner.into(),
            probe: volume_probe(),
            observer: None,
            volume_guarded: false,
            lock_wait: DEFAULT_LOCK_WAIT,
            claim_ttl: DEFAULT_CLAIM_TTL,
        })
    }

    /// Bound the wait for each run lock. A run whose lock stays held for the whole wait is
    /// reported as contended and left untouched.
    pub fn with_lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    /// Set the TTL of the exclusive Membus lease guarding an in-flight `execute` operation ID.
    pub fn with_claim_ttl(mut self, ttl: Duration) -> Self {
        self.claim_ttl = ttl.max(Duration::from_millis(1));
        self
    }

    /// Replace the volume probe, for example to model a volume in tests.
    pub fn with_probe(mut self, probe: FreeSpaceProbe) -> Self {
        self.probe = probe;
        self
    }

    /// Observe each candidate immediately before an execution attempts its lock-held re-check
    /// and removal (including items that subsequently end `Changed` or `Contended`).
    pub fn with_removal_observer(mut self, observer: RemovalObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Refuse to operate unless the scratch root lives on the same volume as `volume`, any
    /// existing path on the volume the operator intends to reclaim.
    pub fn with_volume_guard(mut self, volume: &Path) -> Result<Self> {
        if volume_identity(&self.root)? != volume_identity(volume)? {
            return Err(Error::Invalid(
                "the scratch root is not on the guarded volume".into(),
            ));
        }
        self.volume_guarded = true;
        Ok(self)
    }

    /// Report what an execution with the same policy would remove. Changes nothing.
    pub async fn dry_run(&self, policy: GcPolicy) -> Result<GcReceipt> {
        let mut receipt = self.begin(GcMode::DryRun, None, policy)?;
        self.collect(&mut receipt, None).await?;
        self.finish(&mut receipt)?;
        Ok(receipt)
    }

    /// Remove eligible payloads until the deficit is covered and store the receipt under
    /// `op_id`.
    ///
    /// A replay after completion with the same request returns the stored receipt and removes
    /// nothing more; a different request under the same ID is refused. While an execution is
    /// still live under its exclusive Membus lease, a concurrent call with the same ID fails
    /// with [`Error::PendingConflict`] without surveying. If a prior attempt crashed and its
    /// lease expired, a replay adopts the durably checkpointed removals and finishes the
    /// collection so the final receipt accounts for every removal performed under `op_id`.
    /// A failed execution returns and stores a receipt with [`GcOutcome::Failed`] that lists
    /// every removal and durable budget release completed before the error.
    pub async fn execute(&self, op_id: &str, policy: GcPolicy) -> Result<GcReceipt> {
        identifier(op_id)?;
        let request = GcRequest {
            namespace: self.namespace.clone(),
            root_binding: self.root_binding.clone(),
            owner: self.owner.clone(),
            op_id: op_id.into(),
            policy,
        };
        let (key, claim_resource) = self.receipt_keys(op_id)?;
        if let Some(finished) = self.read_finished(&key, &request).await? {
            return Ok(finished);
        }
        let receipt = self.begin(GcMode::Execute, Some(op_id), policy)?;
        let claimant = unique_claimant(receipt.started_at_ms);
        let ttl_ms = self.claim_ttl.as_millis().clamp(1, u64::MAX as u128) as u64;
        let grant = match self
            .client
            .acquire_lease(&self.namespace, &claim_resource, &claimant, ttl_ms)
            .await
        {
            Ok(grant) => grant,
            Err(MembusError::LeaseHeld { .. }) => {
                if let Some(finished) = self.read_finished(&key, &request).await? {
                    return Ok(finished);
                }
                return Err(Error::PendingConflict);
            }
            Err(err) => return Err(map_gc_membus_err(err)),
        };
        let release_resource = grant.resource.clone();
        let release_holder = grant.holder.clone();
        let release_gen = grant.generation;
        let release_token = grant.token.clone();
        let claim = OpClaim {
            key,
            request,
            claimant,
            grant,
            ttl_ms,
        };
        let outcome = self.execute_claimed(claim, receipt).await;
        let _ = self
            .client
            .release_lease(
                &self.namespace,
                &release_resource,
                &release_holder,
                release_gen,
                &release_token,
            )
            .await;
        outcome
    }

    async fn read_finished(
        &self,
        key: &[u8],
        request: &GcRequest,
    ) -> Result<Option<GcReceipt>> {
        match self.client.get(&self.namespace, key).await {
            Ok(Some(row)) => {
                let (_, record): (_, GcRecord) = decode(&row)?;
                if record.request != *request {
                    return Err(Error::OperationMismatch);
                }
                match record.state {
                    GcState::Finished(stored) => Ok(Some(*stored)),
                    GcState::Started { .. } => Ok(None),
                }
            }
            Ok(None) => Ok(None),
            Err(err) => Err(map_membus_err(err)),
        }
    }

    async fn execute_claimed(
        &self,
        claim: OpClaim,
        mut receipt: GcReceipt,
    ) -> Result<GcReceipt> {
        let (version, started_at_ms, surveyed) =
            match self.client.get(&self.namespace, &claim.key).await {
                Ok(Some(row)) => {
                    let (version, record): (_, GcRecord) = decode(&row)?;
                    if record.request != claim.request {
                        return Err(Error::OperationMismatch);
                    }
                    match record.state {
                        GcState::Finished(stored) => return Ok(*stored),
                        GcState::Started {
                            started_at_ms,
                            progress,
                            ..
                        } => {
                            receipt.started_at_ms = started_at_ms;
                            progress.apply_to(&mut receipt)?;
                            let surveyed = progress.surveyed;
                            let adopted = GcRecord {
                                request: claim.request.clone(),
                                state: GcState::Started {
                                    started_at_ms,
                                    claimant: claim.claimant.clone(),
                                    lease_generation: claim.grant.generation,
                                    progress,
                                },
                            };
                            let new_ver = self
                                .store_leased(
                                    &claim.key,
                                    ExpectedVersion::Version(version),
                                    &claim.grant,
                                    &adopted,
                                )
                                .await?;
                            (new_ver, started_at_ms, surveyed)
                        }
                    }
                }
                Ok(None) => {
                    let started_at_ms = receipt.started_at_ms;
                    let started = GcRecord {
                        request: claim.request.clone(),
                        state: GcState::Started {
                            started_at_ms,
                            claimant: claim.claimant.clone(),
                            lease_generation: claim.grant.generation,
                            progress: Box::default(),
                        },
                    };
                    let new_ver = self
                        .store_leased(
                            &claim.key,
                            ExpectedVersion::Absent,
                            &claim.grant,
                            &started,
                        )
                        .await?;
                    (new_ver, started_at_ms, false)
                }
                Err(err) => return Err(map_membus_err(err)),
            };
        let mut checkpoint = OpCheckpoint::new(claim, started_at_ms, version, surveyed);
        if let Err(err) = self.collect(&mut receipt, Some(&mut checkpoint)).await {
            receipt.outcome = GcOutcome::Failed;
            receipt.error = Some(err.to_string());
        }
        if let Err(err) = self.finish(&mut receipt) {
            receipt.outcome = GcOutcome::Failed;
            receipt.error.get_or_insert(err.to_string());
        }
        checkpoint
            .renew_if_needed(&self.client, &self.namespace)
            .await?;
        let finished = GcRecord {
            request: checkpoint.claim.request.clone(),
            state: GcState::Finished(Box::new(receipt.clone())),
        };
        self.store_leased(
            &checkpoint.claim.key,
            ExpectedVersion::Version(checkpoint.version),
            &checkpoint.claim.grant,
            &finished,
        )
        .await?;
        Ok(receipt)
    }

    fn begin(&self, mode: GcMode, op_id: Option<&str>, policy: GcPolicy) -> Result<GcReceipt> {
        let started_at_ms = now_ms()?;
        Ok(GcReceipt {
            format: GC_RECEIPT_FORMAT,
            mode,
            op_id: op_id.map(Into::into),
            namespace: self.namespace.clone(),
            owner: self.owner.clone(),
            root_binding: self.root_binding.clone(),
            volume_guarded: self.volume_guarded,
            policy,
            outcome: GcOutcome::TargetAlreadyMet,
            error: None,
            runs_scanned: 0,
            runs: RunCounts::default(),
            contended_runs: Vec::new(),
            sessions: SessionCounts::default(),
            protected_live_sessions: 0,
            pre_available_bytes: 0,
            total_bytes: 0,
            deficit_bytes: 0,
            reclaimable: CategoryReport::default(),
            selected: CategoryReport::default(),
            items: Vec::new(),
            files_removed: 0,
            bytes_reclaimed: 0,
            bytes_reclaimed_gb: decimal_gb(0),
            budget_released_bytes: 0,
            missing_payloads: 0,
            skipped: GcSkips::default(),
            projected_available_bytes: 0,
            projected_free_space_delta_bytes: 0,
            post_available_bytes: None,
            post_free_gb: None,
            free_space_delta_bytes: None,
            target_met: false,
            started_at_ms,
            surveyed_at_ms: 0,
            finished_at_ms: started_at_ms,
        })
    }

    /// Survey, select and (for an execution) remove. Progress stays in `receipt` on error.
    async fn collect(
        &self,
        receipt: &mut GcReceipt,
        mut checkpoint: Option<&mut OpCheckpoint>,
    ) -> Result<()> {
        let prior_surveyed = checkpoint.as_ref().is_some_and(|cp| cp.surveyed);
        if !prior_surveyed {
            let space = (self.probe)(&self.root)?;
            receipt.pre_available_bytes = space.available_bytes;
            receipt.total_bytes = space.total_bytes;
            receipt.projected_available_bytes = space.available_bytes;
            receipt.deficit_bytes = receipt
                .policy
                .target_free_bytes
                .saturating_sub(space.available_bytes);
        }
        let mut candidates = self.survey(receipt).await?;
        candidates.sort_by(|a, b| {
            (a.payload.eligible_at_ms, &a.run, &a.payload.id).cmp(&(
                b.payload.eligible_at_ms,
                &b.run,
                &b.payload.id,
            ))
        });
        for c in &candidates {
            let p = &c.payload;
            receipt
                .reclaimable
                .add(p.category, p.logical_bytes, p.file_bytes)?;
        }
        if let Some(cp) = checkpoint.as_deref_mut() {
            if !cp.surveyed {
                cp.surveyed = true;
                cp.save(self, receipt).await?;
            }
        }
        match receipt.mode {
            GcMode::DryRun => {
                let sizes: Vec<u64> = candidates
                    .iter()
                    .map(|c| c.payload.file_bytes.unwrap_or(0))
                    .collect();
                let selected = select(&sizes, receipt.deficit_bytes);
                for skipped in &candidates[selected..] {
                    receipt
                        .skipped
                        .beyond_target
                        .add(skipped.payload.logical_bytes)?;
                }
                candidates.truncate(selected);
                for candidate in candidates {
                    let file_bytes = candidate.payload.file_bytes;
                    record_removal(receipt, candidate.item(file_bytes))?;
                }
            }
            GcMode::Execute => {
                let mut record_bound_reached = false;
                for candidate in candidates {
                    if receipt.bytes_reclaimed >= receipt.deficit_bytes || record_bound_reached {
                        receipt
                            .skipped
                            .beyond_target
                            .add(candidate.payload.logical_bytes)?;
                        continue;
                    }
                    if near_record_limit(receipt)? {
                        record_bound_reached = true;
                        receipt
                            .skipped
                            .beyond_target
                            .add(candidate.payload.logical_bytes)?;
                        continue;
                    }
                    if let Some(observer) = &self.observer {
                        observer(&candidate.item(candidate.payload.file_bytes));
                    }
                    let run = self.run(&candidate.run);
                    match run.reclaim(&candidate.payload, self.lock_wait).await? {
                        Reclaimed::Removed { file_bytes } => {
                            record_removal(receipt, candidate.item(file_bytes))?;
                            if let Some(cp) = checkpoint.as_deref_mut() {
                                cp.save(self, receipt).await?;
                            }
                        }
                        Reclaimed::UnlinkFailedAfterBudgetRelease(err) => {
                            record_budget_release_only(receipt, candidate.item(None))?;
                            if let Some(cp) = checkpoint.as_deref_mut() {
                                cp.save(self, receipt).await?;
                            }
                            return Err(err);
                        }
                        Reclaimed::Changed => {
                            receipt
                                .skipped
                                .changed
                                .add(candidate.payload.logical_bytes)?;
                        }
                        Reclaimed::Contended => {
                            receipt
                                .skipped
                                .contended
                                .add(candidate.payload.logical_bytes)?;
                            if !receipt.contended_runs.contains(&candidate.run) {
                                receipt.contended_runs.push(candidate.run);
                            }
                        }
                    }
                }
            }
        }
        receipt.outcome = if receipt.deficit_bytes == 0 {
            GcOutcome::TargetAlreadyMet
        } else if receipt.bytes_reclaimed >= receipt.deficit_bytes {
            GcOutcome::TargetReached
        } else if receipt.reclaimable.total.file_bytes >= receipt.deficit_bytes {
            GcOutcome::TargetShortBySkips
        } else {
            GcOutcome::TargetUnreachable
        };
        Ok(())
    }

    /// Classify every run of this owner in this root and every session holder the owner
    /// registered. Fails closed before any removal.
    async fn survey(&self, receipt: &mut GcReceipt) -> Result<Vec<Candidate>> {
        let now = now_ms()?;
        receipt.surveyed_at_ms = now;
        let idle_after_ms = receipt.policy.idle_after_ms;
        let mut candidates = Vec::new();
        // Sessions whose leased run had a write within the idle interval.
        let mut recent = BTreeSet::new();
        let mut leased = BTreeSet::new();
        let rows = scan_all(&self.client, &self.namespace, RUN_PREFIX.as_bytes()).await?;
        for row in rows {
            let run_hash = row
                .key
                .strip_prefix(RUN_PREFIX.as_bytes())
                .and_then(|hash| std::str::from_utf8(hash).ok())
                .filter(|hash| is_run_hash(hash))
                .ok_or(Error::Corrupt)?
                .to_string();
            let (owner, root_binding) = run_binding(&row)?;
            if root_binding != self.root_binding {
                continue;
            }
            if owner != self.owner {
                receipt.skipped.foreign_runs += 1;
                continue;
            }
            receipt.runs_scanned += 1;
            let run = self.run(&run_hash);
            let Some(survey) = run.survey(idle_after_ms, now, self.lock_wait).await? else {
                // A held lock never stops the survey of the other runs.
                receipt.contended_runs.push(run_hash);
                continue;
            };
            let counter = match survey.standing {
                RunStanding::Unleased => &mut receipt.runs.unleased,
                RunStanding::LiveSession => &mut receipt.runs.live_session,
                RunStanding::ClosedPending => &mut receipt.runs.closed_pending,
                RunStanding::Orphaned => &mut receipt.runs.orphaned,
            };
            *counter += 1;
            let wrote_recently = survey.last_write_ms.is_some_and(|written| {
                RetentionClass::unfinished(written, now, idle_after_ms) == RetentionClass::Active
            });
            for session in survey.leases {
                if wrote_recently {
                    recent.insert(session.clone());
                }
                leased.insert(session);
            }
            let skipped = &mut receipt.skipped;
            merge(&mut skipped.active, survey.active)?;
            merge(&mut skipped.idle_unfinished, survey.idle_unfinished)?;
            merge(&mut skipped.unexpired, survey.unexpired)?;
            merge(&mut skipped.live_session, survey.live_session)?;
            candidates.extend(survey.candidates.into_iter().map(|payload| Candidate {
                run: run_hash.clone(),
                payload,
            }));
        }
        receipt.sessions = self
            .count_sessions(now, idle_after_ms, &recent, &leased)
            .await?;
        receipt.protected_live_sessions = receipt.sessions.protected();
        Ok(candidates)
    }

    /// Classify the owner's session holders. Sessions named by a lease but not registered to
    /// this owner are unknown, which retains their runs exactly like an open session.
    async fn count_sessions(
        &self,
        now: u64,
        idle_after_ms: u64,
        recent: &BTreeSet<Token>,
        leased: &BTreeSet<Token>,
    ) -> Result<SessionCounts> {
        let core = ScratchpadsV2::new(
            self.client.clone(),
            self.namespace.clone(),
            Capacity::default(),
        );
        let owned: BTreeMap<Token, _> = core
            .session_holders()
            .await?
            .into_iter()
            .filter(|(holder, _)| holder.owner_claim == self.owner)
            .map(|(holder, stat)| (holder.token, (holder.closure_ref, stat.written_at_ms)))
            .collect();
        let mut counts = SessionCounts::default();
        for (token, (closure_ref, written_at_ms)) in &owned {
            let slot = if closure_ref.is_some() {
                &mut counts.closed
            } else if recent.contains(token)
                || RetentionClass::unfinished(*written_at_ms, now, idle_after_ms)
                    == RetentionClass::Active
            {
                &mut counts.active
            } else {
                &mut counts.idle
            };
            *slot += 1;
        }
        counts.unknown = leased.iter().filter(|t| !owned.contains_key(*t)).count() as u64;
        Ok(counts)
    }

    fn run(&self, run_hash: &str) -> ArtifactRun {
        ArtifactRun::bound(
            self.client.clone(),
            &self.namespace,
            &self.root,
            self.root_binding.clone(),
            run_hash,
            &self.owner,
        )
    }

    /// Measure the volume after the collection and stamp the receipt.
    fn finish(&self, receipt: &mut GcReceipt) -> Result<()> {
        receipt.projected_available_bytes = receipt
            .pre_available_bytes
            .saturating_add(receipt.bytes_reclaimed);
        receipt.projected_free_space_delta_bytes = receipt.bytes_reclaimed;
        receipt.bytes_reclaimed_gb = decimal_gb(receipt.bytes_reclaimed);
        receipt.finished_at_ms = now_ms()?.max(receipt.started_at_ms);
        let space = (self.probe)(&self.root)?;
        receipt.post_available_bytes = Some(space.available_bytes);
        receipt.post_free_gb = Some(space.available_bytes / BYTES_PER_GB);
        let delta = i128::from(space.available_bytes) - i128::from(receipt.pre_available_bytes);
        receipt.free_space_delta_bytes = Some(delta.clamp(i64::MIN.into(), i64::MAX.into()) as i64);
        receipt.target_met = space.available_bytes >= receipt.policy.target_free_bytes;
        Ok(())
    }

    fn receipt_keys(&self, op_id: &str) -> Result<(Vec<u8>, String)> {
        let scope = json(&(&self.namespace, &self.root_binding, &self.owner, op_id))?;
        let hash = digest(&scope);
        let key = format!("{GC_RECEIPT_PREFIX}{hash}").into_bytes();
        let claim = format!("{GC_RECEIPT_PREFIX}claim/{hash}");
        Ok((key, claim))
    }

    async fn store_leased(
        &self,
        key: &[u8],
        expected: ExpectedVersion,
        grant: &LeaseGrant,
        record: &GcRecord,
    ) -> Result<u64> {
        let value = json(record)?;
        let guards = vec![VersionGuard {
            namespace: self.namespace.clone(),
            key: key.to_vec(),
            expected,
        }];
        let lease_guards = vec![LeaseGuard::from_grant(grant)];
        let mutations = vec![IndexedMutation {
            mutation: WriteMutation {
                namespace: self.namespace.clone(),
                key: key.to_vec(),
                op: MutationOp::Put { value },
            },
            indexes: None,
            search_op: None,
        }];
        let commit = self
            .client
            .commit_indexed_tx_with_leases(guards, lease_guards, mutations, Ack::Flush)
            .await
            .map_err(map_gc_membus_err)?;
        commit.versions.first().copied().ok_or(Error::Corrupt)
    }
}

/// Length of the shortest prefix of `sizes` whose sum reaches `deficit`, or all of them.
/// Nothing is selected when there is no deficit.
pub fn select(sizes: &[u64], deficit: u64) -> usize {
    let mut covered = 0u64;
    for (index, size) in sizes.iter().enumerate() {
        if covered >= deficit {
            return index;
        }
        covered = covered.saturating_add(*size);
    }
    sizes.len()
}

/// Identity of the volume holding an existing path: the drive or share on Windows, the
/// device number elsewhere.
pub fn volume_identity(path: &Path) -> Result<String> {
    let unavailable = |err: std::io::Error| Error::Unavailable(err.to_string());
    let canonical = path.canonicalize().map_err(unavailable)?;
    #[cfg(windows)]
    {
        prefix_identity(&canonical)
            .ok_or_else(|| Error::Invalid("path has no drive or share prefix".into()))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(canonical.metadata().map_err(unavailable)?.dev().to_string())
    }
}

/// Drive letter or share of an absolute Windows path, normalized for comparison.
#[cfg(windows)]
fn prefix_identity(path: &Path) -> Option<String> {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return None;
    };
    Some(match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
            format!("{}:", drive.to_ascii_uppercase() as char)
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => format!(
            r"\\{}\{}",
            server.to_string_lossy().to_uppercase(),
            share.to_string_lossy().to_uppercase()
        ),
        _ => prefix.as_os_str().to_string_lossy().to_uppercase(),
    })
}

fn record_removal(receipt: &mut GcReceipt, item: GcItem) -> Result<()> {
    match item.file_bytes {
        Some(bytes) => {
            receipt.files_removed += 1;
            receipt.bytes_reclaimed = checked(receipt.bytes_reclaimed, bytes)?;
        }
        None => receipt.missing_payloads += 1,
    }
    receipt.budget_released_bytes = checked(receipt.budget_released_bytes, item.logical_bytes)?;
    receipt
        .selected
        .add(item.category, item.logical_bytes, item.file_bytes)?;
    receipt.items.push(item);
    Ok(())
}

/// Record a durable orphan tombstone budget release whose subsequent file unlink failed,
/// without claiming the file was unlinked or missing.
fn record_budget_release_only(receipt: &mut GcReceipt, item: GcItem) -> Result<()> {
    receipt.budget_released_bytes = checked(receipt.budget_released_bytes, item.logical_bytes)?;
    receipt
        .selected
        .add(item.category, item.logical_bytes, None)?;
    receipt.items.push(item);
    Ok(())
}

fn near_record_limit(receipt: &GcReceipt) -> Result<bool> {
    if receipt.items.len().saturating_mul(ESTIMATED_ITEM_BYTES) < MAX_GC_RECORD_BYTES / 2 {
        return Ok(false);
    }
    Ok(json(receipt)?.len().saturating_add(4096) >= MAX_GC_RECORD_BYTES)
}

fn checked(total: u64, more: u64) -> Result<u64> {
    total.checked_add(more).ok_or(Error::Corrupt)
}

fn merge(total: &mut ClassTotals, more: ClassTotals) -> Result<()> {
    total.count = checked(total.count, more.count)?;
    total.bytes = checked(total.bytes, more.bytes)?;
    Ok(())
}

fn is_run_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_takes_the_shortest_covering_prefix() {
        assert_eq!(select(&[10, 20, 30], 0), 0);
        assert_eq!(select(&[10, 20, 30], 1), 1);
        assert_eq!(select(&[10, 20, 30], 10), 1);
        assert_eq!(select(&[10, 20, 30], 11), 2);
        assert_eq!(select(&[10, 20, 30], 60), 3);
        assert_eq!(select(&[10, 20, 30], u64::MAX), 3);
        // An absent payload frees nothing, so it never ends the prefix by itself.
        assert_eq!(select(&[0, 0, 5], 1), 3);
        assert_eq!(select(&[u64::MAX, 1], u64::MAX), 1);
        assert_eq!(select(&[], 5), 0);
    }

    #[test]
    fn default_policy_targets_seven_hundred_decimal_gigabytes() {
        let policy = GcPolicy::default();
        assert_eq!(policy.target_free_bytes, 700 * BYTES_PER_GB);
        assert_eq!(policy.idle_after_ms, DEFAULT_IDLE_AFTER_MS);
    }

    #[test]
    fn decimal_gigabytes_are_exact() {
        assert_eq!(decimal_gb(0), "0.000000000");
        assert_eq!(decimal_gb(3), "0.000000003");
        assert_eq!(decimal_gb(1_500_000_000), "1.500000000");
        assert_eq!(decimal_gb(700 * BYTES_PER_GB), "700.000000000");
        assert_eq!(decimal_gb(u64::MAX), "18446744073.709551615");
    }

    #[test]
    fn run_hashes_are_exact_lowercase_sha256_hex() {
        assert!(is_run_hash(&digest(b"run")));
        assert!(!is_run_hash(&digest(b"run").to_uppercase()));
        assert!(!is_run_hash("../escape"));
        assert!(!is_run_hash(&digest(b"run")[1..]));
    }

    #[test]
    fn protected_sessions_are_active_idle_and_unknown() {
        let counts = SessionCounts {
            active: 2,
            idle: 3,
            closed: 7,
            unknown: 1,
        };
        assert_eq!(counts.protected(), 6);
    }

    #[cfg(windows)]
    #[test]
    fn volume_prefixes_compare_by_drive_or_share() {
        let id = |p: &str| prefix_identity(Path::new(p));
        assert_eq!(id(r"\\?\d:\scratch"), id(r"\\?\D:\other"));
        assert_eq!(id(r"\\?\D:\scratch"), id(r"D:\scratch"));
        assert_ne!(id(r"\\?\C:\scratch"), id(r"\\?\D:\scratch"));
        assert_eq!(
            id(r"\\?\UNC\server.example\share-a\a"),
            id(r"\\SERVER.EXAMPLE\SHARE-A\b"),
            "verbatim and plain UNC name the same share"
        );
        assert_ne!(id(r"\\server.example\share-a\a"), id(r"\\server.example\share-b\a"));
        assert_eq!(id(r"relative\path"), None);
    }

    #[test]
    fn volume_guard_identity_matches_within_one_directory_tree() {
        let dir = tempfile::TempDir::new().unwrap();
        let child = dir.path().join("child");
        std::fs::create_dir(&child).unwrap();
        assert_eq!(
            volume_identity(dir.path()).unwrap(),
            volume_identity(&child).unwrap()
        );
        assert!(volume_identity(&dir.path().join("absent")).is_err());
    }

    #[test]
    fn removals_count_files_bytes_categories_and_missing_payloads() {
        let gc_item = |file_bytes, category| GcItem {
            run: "r".into(),
            id: "a".into(),
            category,
            evidence: "consumption:x".into(),
            eligible_at_ms: 1,
            logical_bytes: 4,
            file_bytes,
        };
        let mut receipt = GcReceipt {
            format: GC_RECEIPT_FORMAT,
            mode: GcMode::Execute,
            op_id: None,
            namespace: String::new(),
            owner: String::new(),
            root_binding: String::new(),
            volume_guarded: false,
            policy: GcPolicy::default(),
            outcome: GcOutcome::TargetAlreadyMet,
            error: None,
            runs_scanned: 0,
            runs: RunCounts::default(),
            contended_runs: Vec::new(),
            sessions: SessionCounts::default(),
            protected_live_sessions: 0,
            pre_available_bytes: 0,
            total_bytes: 0,
            deficit_bytes: 0,
            reclaimable: CategoryReport::default(),
            selected: CategoryReport::default(),
            items: Vec::new(),
            files_removed: 0,
            bytes_reclaimed: 0,
            bytes_reclaimed_gb: decimal_gb(0),
            budget_released_bytes: 0,
            missing_payloads: 0,
            skipped: GcSkips::default(),
            projected_available_bytes: 0,
            projected_free_space_delta_bytes: 0,
            post_available_bytes: None,
            post_free_gb: None,
            free_space_delta_bytes: None,
            target_met: false,
            started_at_ms: 0,
            surveyed_at_ms: 0,
            finished_at_ms: 0,
        };
        record_removal(
            &mut receipt,
            gc_item(Some(4), ReclaimCategory::ConsumedExpired),
        )
        .unwrap();
        record_removal(&mut receipt, gc_item(None, ReclaimCategory::Orphaned)).unwrap();
        assert_eq!(
            (
                receipt.files_removed,
                receipt.bytes_reclaimed,
                receipt.budget_released_bytes,
                receipt.missing_payloads,
                receipt.items.len()
            ),
            (1, 4, 8, 1, 2)
        );
        assert_eq!(receipt.selected.consumed_expired.file_bytes, 4);
        assert_eq!(receipt.selected.orphaned.count, 1);
        assert_eq!(receipt.selected.orphaned.file_bytes, 0);
        assert_eq!(receipt.selected.total.count, 2);
        assert_eq!(receipt.selected.total.file_gb, "0.000000004");
        receipt.bytes_reclaimed = u64::MAX;
        assert_eq!(
            record_removal(
                &mut receipt,
                gc_item(Some(1), ReclaimCategory::ConsumedExpired)
            ),
            Err(Error::Corrupt)
        );
    }
}
