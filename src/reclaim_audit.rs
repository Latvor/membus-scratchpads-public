//! Dry-run reclamation audit: a free-space watermark report and an independent proof that a
//! collection leaves every live session untouched.
//!
//! [`ReclaimAudit::dry_run`] captures every record of the namespace and every entry below the
//! scratch root, runs one [`ScratchGc::dry_run`], captures both again, and hands the two
//! captures and the receipt to [`verify`]. The verifier re-derives every decision from the
//! first capture alone. It decodes the stored records with its own readers and shares no
//! classification or selection code with the collector, so a fault in either one shows up as a
//! disagreement.
//!
//! Let `L` be the live sessions: the owner's session holders without an explicit closure
//! witness, active and idle alike, plus every leased session the owner has no readable holder
//! for. Let `P` be every record and file of a run in the root that a live session leases. The
//! audit holds only when all of these hold:
//!
//! 1. the dry run's selection `S` is disjoint from `P`: `|S ∩ P| = 0`;
//! 2. `S` equals the verifier's own selection, the shortest prefix of its eligible payloads in
//!    (eligibility time, run hash, artifact ID) order whose file bytes cover the deficit;
//! 3. every count and byte total in the receipt equals the verifier's;
//! 4. every record of the namespace and every entry below the root is identical before and
//!    after the dry run, so the dry run wrote, stored and removed nothing;
//! 5. every published payload of a run in `P` still matches its published SHA-256; and
//! 6. each session in `L` has the same footprint digest before and after: its holder record,
//!    its leased runs' records, leases and file contents, and the scratchpad documents it pins.
//!
//! A dry run that could not take a run lock within its wait lists that run as contended. The
//! verifier has no model of what the run would have contributed, so the audit fails; run it
//! again once the holder releases the lock.
//!
//! Eligibility only grows with time for a fixed state, and the receipt records the one clock
//! reading the collector classified with, so the verifier evaluates at exactly that instant.
//!
//! A capture hashes the content of every file in a run leased by a live session and records the
//! length and modification time of every other entry. Links and junctions are recorded, never
//! followed. A writer that changes the namespace or the root during the audit fails check 4;
//! run the audit again.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use membus::Client;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::disk_telemetry::WatermarkLevel;
use crate::run_artifacts::{
    bind_root, scan_all, Consumption, ReclaimCategory, RunLease, ARTIFACT_PREFIX, LEASE_PREFIX,
    RUN_PREFIX,
};
use crate::scratch_gc::{
    decimal_gb, volume_identity, CategoryTotals, FreeSpaceProbe, GcItem, GcMode, GcOutcome,
    GcPolicy, GcReceipt, GcSkips, RunCounts, ScratchGc, SessionCounts, GC_RECEIPT_PREFIX,
};
use crate::{digest, json, Error, Holder, Pin, Record, Result, SessionHolder, Token};

/// Audit report schema version.
pub const AUDIT_FORMAT: u32 = 1;

const HOLDER_PREFIX: &[u8] = b"holder/";
const DOCUMENT_PREFIX: &[u8] = b"doc/";
const UPDATE_PREFIX: &[u8] = b"update/";
/// Run lock filename excluded from content hashing so the oracle stays independent of
/// `run_artifacts::run_lock` and does not trip Windows mandatory byte-range locks.
const RUN_LOCK_FILE: &[u8] = b".lock";
/// Windows `FILE_ATTRIBUTE_REPARSE_POINT`: symbolic links and junctions.
#[cfg(windows)]
const REPARSE_POINT: u32 = 0x400;

/// How the dry run treated a live session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionClass {
    /// Open, with a holder or leased-run write within the idle interval.
    Active,
    /// Open, with no holder or leased-run write within the idle interval.
    Idle,
    /// Leased by a run but without a holder registered to the owner.
    Unknown,
}

/// One verified property of the dry run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub holds: bool,
    pub detail: String,
}

/// Footprint of one live session before and after the dry run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionProof {
    pub session: Token,
    pub class: SessionClass,
    /// Hashes of the runs in this root that the session leases.
    pub leased_runs: Vec<String>,
    /// Artifact records in those runs that are not tombstones.
    pub payloads: u64,
    /// Logical bytes of those artifacts.
    pub payload_bytes: u64,
    /// Regular files in those runs' directories, including run locks.
    pub files: u64,
    pub file_bytes: u64,
    /// Scratchpad documents the session pins open.
    pub held_documents: u64,
    /// Permanent per-document update receipts attached to those held documents.
    #[serde(default)]
    pub update_receipts: u64,
    /// Selected payloads in runs the session leases. Zero when untouched.
    pub selected: u64,
    pub digest_before: String,
    pub digest_after: String,
    /// The digests are equal and nothing the session leases was selected.
    pub untouched: bool,
}

/// Size and digest of one captured state before and after the dry run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureDigests {
    pub entries_before: u64,
    pub entries_after: u64,
    pub digest_before: String,
    pub digest_after: String,
}

/// Outcome of checking a dry run against the independent oracle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    /// Every check holds.
    pub verified: bool,
    /// The clock reading the collector classified with, and the verifier evaluated at.
    pub surveyed_at_ms: u64,
    /// Runs in the root leased by at least one live session, of any owner.
    pub live_runs: u64,
    /// Selected payloads in those runs. Zero when verified.
    pub live_payloads_selected: u64,
    /// Published payloads of live runs whose content was compared with the published SHA-256.
    pub live_payloads_verified: u64,
    pub live_sessions: Vec<SessionProof>,
    pub namespace: CaptureDigests,
    pub scratch_root: CaptureDigests,
    /// Files whose content was hashed in each capture.
    pub content_hashed_files: u64,
    pub checks: Vec<Check>,
}

/// Free space on the scratch root's volume against the target, with what reclamation adds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatermarkReport {
    /// Drive or share on Windows, device number elsewhere.
    pub volume: String,
    /// `warning` when available space is strictly below the target.
    pub level: WatermarkLevel,
    pub target_free_bytes: u64,
    pub target_free_gb: String,
    pub available_bytes: u64,
    pub available_gb: String,
    pub total_bytes: u64,
    pub deficit_bytes: u64,
    pub deficit_gb: String,
    /// File bytes of every eligible payload, selected or not.
    pub eligible_bytes: u64,
    pub eligible_gb: String,
    /// File bytes an execution with the same policy would free.
    pub selected_bytes: u64,
    pub selected_gb: String,
    pub projected_available_bytes: u64,
    pub projected_available_gb: String,
    /// Deficit left after the selection.
    pub shortfall_bytes: u64,
    pub shortfall_gb: String,
    /// The selection alone would bring the volume to the target.
    pub target_reachable: bool,
}

impl WatermarkReport {
    pub fn new(volume: String, receipt: &GcReceipt) -> Self {
        let target = receipt.policy.target_free_bytes;
        let available = receipt.pre_available_bytes;
        let deficit = target.saturating_sub(available);
        let eligible = receipt.reclaimable.total.file_bytes;
        let selected = receipt.bytes_reclaimed;
        let projected = available.saturating_add(selected);
        let shortfall = deficit.saturating_sub(selected);
        Self {
            volume,
            level: if available < target {
                WatermarkLevel::Warning
            } else {
                WatermarkLevel::Ok
            },
            target_free_bytes: target,
            target_free_gb: decimal_gb(target),
            available_bytes: available,
            available_gb: decimal_gb(available),
            total_bytes: receipt.total_bytes,
            deficit_bytes: deficit,
            deficit_gb: decimal_gb(deficit),
            eligible_bytes: eligible,
            eligible_gb: decimal_gb(eligible),
            selected_bytes: selected,
            selected_gb: decimal_gb(selected),
            projected_available_bytes: projected,
            projected_available_gb: decimal_gb(projected),
            shortfall_bytes: shortfall,
            shortfall_gb: decimal_gb(shortfall),
            target_reachable: shortfall == 0,
        }
    }
}

/// Watermark report, verification and the dry run's receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub format: u32,
    /// Same as `verification.verified`.
    pub verified: bool,
    pub watermark: WatermarkReport,
    pub verification: Verification,
    pub receipt: GcReceipt,
}

/// Dry-run audit of one owner's runs in one scratch root.
pub struct ReclaimAudit {
    client: Client,
    namespace: String,
    root: PathBuf,
    gc: ScratchGc,
}

impl ReclaimAudit {
    pub fn new(client: Client, namespace: &str, root: &Path, owner: &str) -> Result<Self> {
        let gc = ScratchGc::new(client.clone(), namespace, root, owner)?;
        let (root, _) = bind_root(root)?;
        Ok(Self {
            client,
            namespace: namespace.into(),
            root,
            gc,
        })
    }

    /// Replace the volume probe, for example to model a volume in tests.
    pub fn with_probe(self, probe: FreeSpaceProbe) -> Self {
        Self {
            gc: self.gc.with_probe(probe),
            ..self
        }
    }

    /// Bound the dry run's wait for each run lock. See [`ScratchGc::with_lock_wait`].
    pub fn with_lock_wait(self, wait: Duration) -> Self {
        Self {
            gc: self.gc.with_lock_wait(wait),
            ..self
        }
    }

    /// Refuse to audit unless the scratch root is on the same volume as `volume`.
    pub fn with_volume_guard(self, volume: &Path) -> Result<Self> {
        Ok(Self {
            gc: self.gc.with_volume_guard(volume)?,
            ..self
        })
    }

    /// Capture, dry-run, capture again and verify. Writes no record and removes no file.
    pub async fn dry_run(&self, policy: GcPolicy) -> Result<AuditReport> {
        let before = Capture::take(&self.client, &self.namespace, &self.root).await?;
        let receipt = self.gc.dry_run(policy).await?;
        let after = Capture::take(&self.client, &self.namespace, &self.root).await?;
        let verification = verify(&before, &after, &receipt)?;
        Ok(AuditReport {
            format: AUDIT_FORMAT,
            verified: verification.verified,
            watermark: WatermarkReport::new(volume_identity(&self.root)?, &receipt),
            verification,
            receipt,
        })
    }
}

/// One stored record edition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Edition {
    version: u64,
    written_at_ms: u64,
    sha256: String,
    #[serde(skip)]
    value: Vec<u8>,
}

/// One entry below the scratch root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Entry {
    Directory {
        modified_ns: Option<u64>,
    },
    File {
        bytes: u64,
        modified_ns: Option<u64>,
        /// Content digest, for files of runs leased by a live session.
        sha256: Option<String>,
    },
    /// A link, junction or other non-regular entry. Never followed.
    Other {
        bytes: u64,
        modified_ns: Option<u64>,
    },
    /// An entry that vanished or could not be read under contention during capture.
    Unreadable {
        error: String,
    },
}

/// Every record of a namespace and every entry below a scratch root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capture {
    namespace: String,
    root_binding: String,
    records: BTreeMap<Vec<u8>, Edition>,
    /// Paths relative to the root, components joined by `/`.
    entries: BTreeMap<Vec<u8>, Entry>,
}

impl Capture {
    /// Read the state. Changes nothing.
    pub async fn take(client: &Client, namespace: &str, root: &Path) -> Result<Self> {
        let (root, root_binding) = bind_root(root)?;
        let records: BTreeMap<_, _> = scan_all(client, namespace, b"")
            .await?
            .into_iter()
            .map(|row| {
                let edition = Edition {
                    version: row.meta.version,
                    written_at_ms: row.meta.ts_ms,
                    sha256: digest(&row.value),
                    value: row.value,
                };
                (row.key, edition)
            })
            .collect();
        let hashed = Model::read(&records, &root_binding)?.live_runs();
        let entries = tokio::task::spawn_blocking(move || walk(&root, &hashed))
            .await
            .map_err(|err| Error::Unavailable(err.to_string()))??;
        Ok(Self {
            namespace: namespace.into(),
            root_binding,
            records,
            entries,
        })
    }

    fn records_digest(&self) -> Result<String> {
        let lines: Vec<_> = self
            .records
            .iter()
            .map(|(key, edition)| (hex(key), edition))
            .collect();
        Ok(digest(&json(&lines)?))
    }

    fn entries_digest(&self) -> Result<String> {
        let lines: Vec<_> = self
            .entries
            .iter()
            .map(|(path, entry)| (hex(path), entry))
            .collect();
        Ok(digest(&json(&lines)?))
    }

    fn hashed_files(&self) -> u64 {
        self.entries
            .values()
            .filter(|entry| matches!(entry, Entry::File { sha256: Some(_), .. }))
            .count() as u64
    }

    fn unreadable_entries(&self) -> u64 {
        self.entries
            .values()
            .filter(|entry| matches!(entry, Entry::Unreadable { .. }))
            .count() as u64
    }
}

/// Record every entry below `root`. Hashes the content of files inside the `hashed` run
/// directories except the run lock file itself. Links and junctions are recorded and never
/// followed. Transient per-entry `NotFound` and lock-violation errors are recorded as
/// `Entry::Unreadable` rather than aborting the capture.
fn walk(root: &Path, hashed: &BTreeSet<String>) -> Result<BTreeMap<Vec<u8>, Entry>> {
    let mut entries = BTreeMap::new();
    let mut pending = vec![(root.to_path_buf(), Vec::new())];
    while let Some((directory, prefix)) = pending.pop() {
        let dir_entries = match fs::read_dir(&directory) {
            Ok(iter) => iter,
            Err(err) if !prefix.is_empty() && is_transient_or_lock(&err) => {
                entries.insert(
                    prefix,
                    Entry::Unreadable {
                        error: err.to_string(),
                    },
                );
                continue;
            }
            Err(err) => return Err(io_error(err)),
        };
        for item in dir_entries {
            let item = match item {
                Ok(item) => item,
                Err(err) if is_transient_or_lock(&err) => {
                    let mut key = prefix.clone();
                    if !key.is_empty() {
                        key.push(b'/');
                    }
                    key.extend_from_slice(b"<unreadable-dir-entry>");
                    entries.insert(
                        key,
                        Entry::Unreadable {
                            error: err.to_string(),
                        },
                    );
                    continue;
                }
                Err(err) => return Err(io_error(err)),
            };
            let mut relative: Vec<u8> = prefix.clone();
            if !relative.is_empty() {
                relative.push(b'/');
            }
            relative.extend_from_slice(item.file_name().as_encoded_bytes());
            let path = item.path();
            let metadata = match path.symlink_metadata() {
                Ok(metadata) => metadata,
                Err(err) if is_transient_or_lock(&err) => {
                    entries.insert(
                        relative,
                        Entry::Unreadable {
                            error: err.to_string(),
                        },
                    );
                    continue;
                }
                Err(err) => return Err(io_error(err)),
            };
            let modified_ns = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .and_then(|elapsed| u64::try_from(elapsed.as_nanos()).ok());
            let entry = if is_link(&metadata) || !(metadata.is_dir() || metadata.is_file()) {
                Entry::Other {
                    bytes: metadata.len(),
                    modified_ns,
                }
            } else if metadata.is_dir() {
                pending.push((path, relative.clone()));
                Entry::Directory { modified_ns }
            } else {
                let sha256 = match relative.split(|b| *b == b'/').collect::<Vec<_>>()[..] {
                    [run, name]
                        if name == RUN_LOCK_FILE
                            && std::str::from_utf8(run).is_ok_and(|r| hashed.contains(r)) =>
                    {
                        None
                    }
                    [run, _, ..] if std::str::from_utf8(run).is_ok_and(|r| hashed.contains(r)) => {
                        match hash_file(&path) {
                            Ok(digest) => Some(digest),
                            Err(err) if is_transient_or_lock(&err) => {
                                entries.insert(
                                    relative,
                                    Entry::Unreadable {
                                        error: err.to_string(),
                                    },
                                );
                                continue;
                            }
                            Err(err) => return Err(io_error(err)),
                        }
                    }
                    _ => None,
                };
                Entry::File {
                    bytes: metadata.len(),
                    modified_ns,
                    sha256,
                }
            };
            entries.insert(relative, entry);
        }
    }
    Ok(entries)
}

fn is_transient_or_lock(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_SHARING_VIOLATION (32) and ERROR_LOCK_VIOLATION (33).
        if matches!(err.raw_os_error(), Some(32 | 33)) {
            return true;
        }
    }
    false
}

fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return true;
        }
    }
    metadata.file_type().is_symlink()
}

fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            return Ok(format!("{:x}", hash.finalize()));
        }
        hash.update(&buffer[..count]);
    }
}

fn io_error(err: std::io::Error) -> Error {
    Error::Unavailable(err.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// The verifier's own readers of the stored layout. They tolerate fields they do not use, and
// fail closed on any record they cannot read.

#[derive(Deserialize)]
struct RunView {
    owner: String,
    root_binding: String,
    usage: UsageView,
}

#[derive(Deserialize)]
struct UsageView {
    policy: PolicyView,
}

#[derive(Deserialize)]
struct PolicyView {
    retention_ms: u64,
}

#[derive(Deserialize)]
struct PayloadView {
    id: String,
    bytes: u64,
    state: Value,
}

#[derive(Deserialize)]
struct OrphanView {
    evidence: String,
    reclaimed_at_ms: u64,
}

#[derive(Deserialize)]
struct PinsView {
    doc_id: String,
    pins: Vec<Pin>,
}

fn decode<T: DeserializeOwned>(value: &[u8]) -> Result<T> {
    serde_json::from_slice(value).map_err(|_| Error::Corrupt)
}

fn decode_value<T: DeserializeOwned>(value: &Value) -> Result<T> {
    T::deserialize(value).map_err(|_| Error::Corrupt)
}

/// Lifecycle stage of one artifact record.
enum Stage {
    /// A write reservation, or the removal of one, still in flight.
    InFlight,
    Ready {
        sha256: String,
    },
    Consumed {
        sha256: String,
        receipt: Consumption,
    },
    /// A consumed payload whose removal an earlier reap already fenced.
    Fenced(Consumption),
    Removed,
    Orphaned {
        evidence: String,
        reclaimed_at_ms: u64,
    },
}

impl Stage {
    fn read(state: &Value) -> Result<Self> {
        if state.as_str() == Some("Writing") {
            return Ok(Self::InFlight);
        }
        let object = state.as_object().filter(|o| o.len() == 1);
        let (tag, body) = object
            .and_then(|o| o.iter().next())
            .ok_or(Error::Corrupt)?;
        Ok(match (tag.as_str(), body) {
            ("Ready", Value::String(sha256)) => Self::Ready {
                sha256: sha256.clone(),
            },
            ("Consumed", Value::Array(pair)) => match &pair[..] {
                [Value::String(sha256), receipt] => Self::Consumed {
                    sha256: sha256.clone(),
                    receipt: decode_value(receipt)?,
                },
                _ => return Err(Error::Corrupt),
            },
            ("Removing", Value::Null) => Self::InFlight,
            ("Removing", receipt) => Self::Fenced(decode_value(receipt)?),
            ("Removed", _) => Self::Removed,
            ("Orphaned", receipt) => {
                let orphan: OrphanView = decode_value(receipt)?;
                Self::Orphaned {
                    evidence: orphan.evidence,
                    reclaimed_at_ms: orphan.reclaimed_at_ms,
                }
            }
            _ => return Err(Error::Corrupt),
        })
    }

    fn tombstone(&self) -> bool {
        matches!(self, Self::Removed | Self::Orphaned { .. })
    }
}

struct HolderState {
    owner: String,
    closure: Option<String>,
    written_at_ms: u64,
}

struct Payload {
    id: String,
    bytes: u64,
    written_at_ms: u64,
    stage: Stage,
}

struct RunState {
    owner: String,
    retention_ms: u64,
    /// Leased sessions in key order.
    leases: Vec<Token>,
    payloads: Vec<Payload>,
}

impl RunState {
    /// Latest write of a record that is not a tombstone.
    fn last_write(&self) -> Option<u64> {
        self.payloads
            .iter()
            .filter(|p| !p.stage.tombstone())
            .map(|p| p.written_at_ms)
            .max()
    }
}

enum Standing {
    Unleased,
    Live,
    /// Every leased session is closed: latest closure time and the closure evidence.
    Closed {
        closed_at_ms: u64,
        evidence: String,
    },
}

/// Holders and every run bound to one scratch root, read from captured records.
struct Model {
    holders: BTreeMap<Token, HolderState>,
    runs: BTreeMap<String, RunState>,
}

impl Model {
    fn read(records: &BTreeMap<Vec<u8>, Edition>, root_binding: &str) -> Result<Self> {
        let mut holders = BTreeMap::new();
        for (key, edition) in with_prefix(records, HOLDER_PREFIX) {
            let holder = decode::<Record<SessionHolder>>(&edition.value)?.value;
            if *key != holder.token.key("holder")?.into_bytes() {
                return Err(Error::Corrupt);
            }
            let state = HolderState {
                owner: holder.owner_claim,
                closure: holder.closure_ref,
                written_at_ms: edition.written_at_ms,
            };
            holders.insert(holder.token, state);
        }
        let mut runs = BTreeMap::new();
        for (key, edition) in with_prefix(records, RUN_PREFIX.as_bytes()) {
            let hash = std::str::from_utf8(&key[RUN_PREFIX.len()..])
                .ok()
                .filter(|hash| is_run_hash(hash))
                .ok_or(Error::Corrupt)?;
            let run: RunView = decode(&edition.value)?;
            if run.root_binding != root_binding {
                continue;
            }
            let state = RunState {
                owner: run.owner,
                retention_ms: run.usage.policy.retention_ms,
                leases: read_leases(records, hash)?,
                payloads: read_payloads(records, hash)?,
            };
            runs.insert(hash.to_string(), state);
        }
        Ok(Self { holders, runs })
    }

    /// An absent, foreign-owner, or open holder keeps its leased runs live.
    fn live(&self, owner: &str, session: &Token) -> bool {
        self.holders
            .get(session)
            .is_none_or(|holder| holder.owner != owner || holder.closure.is_none())
    }

    fn live_runs(&self) -> BTreeSet<String> {
        self.runs
            .iter()
            .filter(|(_, run)| run.leases.iter().any(|s| self.live(&run.owner, s)))
            .map(|(hash, _)| hash.clone())
            .collect()
    }

    fn standing(&self, run: &RunState) -> Result<Standing> {
        if run.leases.is_empty() {
            return Ok(Standing::Unleased);
        }
        let mut closed_at_ms = 0;
        let mut witnesses = Vec::with_capacity(run.leases.len());
        for session in &run.leases {
            let Some((holder, witness)) = self
                .holders
                .get(session)
                .filter(|holder| holder.owner == run.owner)
                .and_then(|holder| Some((holder, holder.closure.as_ref()?)))
            else {
                return Ok(Standing::Live);
            };
            closed_at_ms = closed_at_ms.max(holder.written_at_ms);
            witnesses.push((session, witness));
        }
        Ok(Standing::Closed {
            closed_at_ms,
            evidence: format!("sessions-closed-sha256:{}", digest(&json(&witnesses)?)),
        })
    }
}

fn with_prefix<'a>(
    records: &'a BTreeMap<Vec<u8>, Edition>,
    prefix: &'a [u8],
) -> impl Iterator<Item = (&'a Vec<u8>, &'a Edition)> {
    records
        .range(prefix.to_vec()..)
        .take_while(move |(key, _)| key.starts_with(prefix))
}

fn read_leases(records: &BTreeMap<Vec<u8>, Edition>, hash: &str) -> Result<Vec<Token>> {
    let prefix = format!("{LEASE_PREFIX}{hash}/");
    with_prefix(records, prefix.as_bytes())
        .map(|(key, edition)| {
            let lease: RunLease = decode(&edition.value)?;
            let expected = format!("{prefix}{}", digest(&json(&lease.session)?));
            if *key != expected.into_bytes() {
                return Err(Error::Corrupt);
            }
            Ok(lease.session)
        })
        .collect()
}

fn read_payloads(records: &BTreeMap<Vec<u8>, Edition>, hash: &str) -> Result<Vec<Payload>> {
    let prefix = format!("{ARTIFACT_PREFIX}{hash}/");
    with_prefix(records, prefix.as_bytes())
        .map(|(key, edition)| {
            let view: PayloadView = decode(&edition.value)?;
            if *key != format!("{prefix}{}", digest(view.id.as_bytes())).into_bytes() {
                return Err(Error::Corrupt);
            }
            Ok(Payload {
                stage: Stage::read(&view.state)?,
                id: view.id,
                bytes: view.bytes,
                written_at_ms: edition.written_at_ms,
            })
        })
        .collect()
}

fn is_run_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn payload_path(run: &str, id: &str) -> Vec<u8> {
    format!("{run}/{}", digest(id.as_bytes())).into_bytes()
}

/// What the collector must report for one owner at one instant, derived independently.
#[derive(Default)]
struct Expected {
    runs: RunCounts,
    runs_scanned: u64,
    sessions: SessionCounts,
    live_sessions: BTreeMap<Token, SessionClass>,
    /// Every eligible payload in removal order.
    candidates: Vec<GcItem>,
    /// Everything left in place, except `beyond_target`, which depends on the deficit.
    skipped: GcSkips,
}

fn expect(
    model: &Model,
    owner: &str,
    now: u64,
    idle_after_ms: u64,
    entries: &BTreeMap<Vec<u8>, Entry>,
) -> Result<Expected> {
    let active = |written: u64| now.saturating_sub(written) < idle_after_ms;
    let mut expected = Expected::default();
    let mut recent = BTreeSet::new();
    let mut leased = BTreeSet::new();
    for (hash, run) in &model.runs {
        if run.owner != owner {
            expected.skipped.foreign_runs += 1;
            continue;
        }
        expected.runs_scanned += 1;
        let last_write = run.last_write();
        for session in &run.leases {
            if last_write.is_some_and(active) {
                recent.insert(session.clone());
            }
            leased.insert(session.clone());
        }
        let standing = model.standing(run)?;
        let orphan = match &standing {
            Standing::Closed {
                closed_at_ms,
                evidence,
            } if last_write.is_none_or(|written| written <= *closed_at_ms) => closed_at_ms
                .checked_add(run.retention_ms)
                .filter(|eligible_at| now >= *eligible_at)
                .map(|eligible_at| (format!("orphan:{evidence}"), eligible_at)),
            _ => None,
        };
        let counter = match (&standing, &orphan) {
            (Standing::Unleased, _) => &mut expected.runs.unleased,
            (Standing::Live, _) => &mut expected.runs.live_session,
            (Standing::Closed { .. }, None) => &mut expected.runs.closed_pending,
            (Standing::Closed { .. }, Some(_)) => &mut expected.runs.orphaned,
        };
        *counter += 1;
        let skipped = &mut expected.skipped;
        for payload in &run.payloads {
            if matches!(standing, Standing::Live) {
                if !payload.stage.tombstone() {
                    skipped.live_session.add(payload.bytes)?;
                }
                continue;
            }
            let consumed = |receipt: &Consumption| {
                (
                    ReclaimCategory::ConsumedExpired,
                    payload.bytes,
                    format!("consumption:{}", receipt.reference),
                    receipt.expires_at_ms,
                )
            };
            let eligible = match &payload.stage {
                Stage::Fenced(receipt) => consumed(receipt),
                Stage::Consumed { receipt, .. } if now >= receipt.expires_at_ms => {
                    consumed(receipt)
                }
                Stage::InFlight => {
                    skipped.active.add(payload.bytes)?;
                    continue;
                }
                Stage::Removed => continue,
                Stage::Orphaned {
                    evidence,
                    reclaimed_at_ms,
                } => (
                    ReclaimCategory::Orphaned,
                    0,
                    format!("orphan:{evidence}"),
                    *reclaimed_at_ms,
                ),
                Stage::Ready { .. } | Stage::Consumed { .. } => match &orphan {
                    Some((evidence, eligible_at)) => (
                        ReclaimCategory::Orphaned,
                        payload.bytes,
                        evidence.clone(),
                        *eligible_at,
                    ),
                    None => {
                        let totals = match &payload.stage {
                            Stage::Consumed { .. } => &mut skipped.unexpired,
                            _ if active(payload.written_at_ms) => &mut skipped.active,
                            _ => &mut skipped.idle_unfinished,
                        };
                        totals.add(payload.bytes)?;
                        continue;
                    }
                },
            };
            let (category, logical_bytes, evidence, eligible_at_ms) = eligible;
            let file_bytes = match entries.get(&payload_path(hash, &payload.id)) {
                None | Some(Entry::Unreadable { .. }) => None,
                Some(Entry::File { bytes, .. }) => Some(*bytes),
                Some(_) => return Err(Error::Corrupt),
            };
            if logical_bytes != 0 || file_bytes.is_some() {
                expected.candidates.push(GcItem {
                    run: hash.clone(),
                    id: payload.id.clone(),
                    category,
                    evidence,
                    eligible_at_ms,
                    logical_bytes,
                    file_bytes,
                });
            }
        }
    }
    expected.candidates.sort_by(|a, b| {
        (a.eligible_at_ms, &a.run, &a.id).cmp(&(b.eligible_at_ms, &b.run, &b.id))
    });
    for (session, holder) in model.holders.iter().filter(|(_, h)| h.owner == owner) {
        let class = if holder.closure.is_some() {
            expected.sessions.closed += 1;
            continue;
        } else if recent.contains(session) || active(holder.written_at_ms) {
            expected.sessions.active += 1;
            SessionClass::Active
        } else {
            expected.sessions.idle += 1;
            SessionClass::Idle
        };
        expected.live_sessions.insert(session.clone(), class);
    }
    for session in leased {
        if model.holders.get(&session).is_none_or(|h| h.owner != owner) {
            expected.sessions.unknown += 1;
            expected
                .live_sessions
                .insert(session, SessionClass::Unknown);
        }
    }
    Ok(expected)
}

/// Length of the shortest prefix whose file bytes reach `deficit`, or every candidate.
fn covering_prefix(candidates: &[GcItem], deficit: u64) -> usize {
    let mut covered = 0u64;
    for (taken, item) in candidates.iter().enumerate() {
        if covered >= deficit {
            return taken;
        }
        covered = covered.saturating_add(item.file_bytes.unwrap_or(0));
    }
    candidates.len()
}

/// Count, logical bytes and file bytes of `items`, optionally of one category.
fn totals(items: &[GcItem], category: Option<ReclaimCategory>) -> Result<(u64, u64, u64)> {
    let mut sums = (0u64, 0u64, 0u64);
    for item in items.iter().filter(|i| category.is_none_or(|c| i.category == c)) {
        sums.0 += 1;
        sums.1 = sums.1.checked_add(item.logical_bytes).ok_or(Error::Corrupt)?;
        sums.2 = (sums.2)
            .checked_add(item.file_bytes.unwrap_or(0))
            .ok_or(Error::Corrupt)?;
    }
    Ok(sums)
}

/// The reported category totals equal those of `items`, with exact decimal strings.
fn category_totals_match(
    reported: [&CategoryTotals; 3],
    items: &[GcItem],
) -> Result<bool> {
    let categories = [
        Some(ReclaimCategory::ConsumedExpired),
        Some(ReclaimCategory::Orphaned),
        None,
    ];
    for (totals_reported, category) in reported.into_iter().zip(categories) {
        let (count, logical, file) = totals(items, category)?;
        if (
            totals_reported.count,
            totals_reported.logical_bytes,
            totals_reported.file_bytes,
            totals_reported.file_gb.as_str(),
        ) != (count, logical, file, decimal_gb(file).as_str())
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Digest and counts of everything one session's protection covers in a capture.
struct Footprint {
    digest: String,
    runs: Vec<String>,
    payloads: u64,
    payload_bytes: u64,
    files: u64,
    file_bytes: u64,
    documents: u64,
    update_receipts: u64,
}

fn footprint(capture: &Capture, model: &Model, session: &Token) -> Result<Footprint> {
    let mut lines = Vec::new();
    let holder_key = session.key("holder")?.into_bytes();
    if let Some(edition) = capture.records.get(&holder_key) {
        lines.push(line("record", &holder_key, edition)?);
    }
    let mut print = Footprint {
        digest: String::new(),
        runs: Vec::new(),
        payloads: 0,
        payload_bytes: 0,
        files: 0,
        file_bytes: 0,
        documents: 0,
        update_receipts: 0,
    };
    let leased = model
        .runs
        .iter()
        .filter(|(_, run)| run.leases.contains(session));
    for (hash, run) in leased {
        print.runs.push(hash.clone());
        for payload in run.payloads.iter().filter(|p| !p.stage.tombstone()) {
            print.payloads += 1;
            print.payload_bytes = print.payload_bytes.saturating_add(payload.bytes);
        }
        for prefix in [RUN_PREFIX, LEASE_PREFIX, ARTIFACT_PREFIX] {
            let scope = format!("{prefix}{hash}");
            for (key, edition) in with_prefix(&capture.records, scope.as_bytes()) {
                lines.push(line("record", key, edition)?);
            }
        }
        let directory = hash.as_bytes();
        let below = capture.entries.iter().filter(|(path, _)| {
            path.strip_prefix(directory)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
        });
        for (path, entry) in below {
            if let Entry::File { bytes, .. } = entry {
                print.files += 1;
                print.file_bytes = print.file_bytes.saturating_add(*bytes);
            }
            lines.push(line("entry", path, entry)?);
        }
    }
    let holder = Holder::Session(session.clone());
    for (key, edition) in with_prefix(&capture.records, DOCUMENT_PREFIX) {
        let view = decode::<Record<PinsView>>(&edition.value)?.value;
        if view
            .pins
            .iter()
            .any(|pin| pin.holder == holder && pin.closure_ref.is_none())
        {
            print.documents += 1;
            lines.push(line("record", key, edition)?);
            let mut receipt_prefix = UPDATE_PREFIX.to_vec();
            receipt_prefix.extend_from_slice(digest(view.doc_id.as_bytes()).as_bytes());
            receipt_prefix.push(b'/');
            for (receipt_key, receipt_edition) in with_prefix(&capture.records, &receipt_prefix) {
                print.update_receipts += 1;
                lines.push(line("record", receipt_key, receipt_edition)?);
            }
        }
    }
    print.digest = digest(&json(&lines)?);
    Ok(print)
}

/// One footprint line: what it is, its key or path, and its fingerprint.
fn line(kind: &'static str, key: &[u8], print: &impl Serialize) -> Result<(&'static str, String, Value)> {
    let print = serde_json::to_value(print).map_err(|_| Error::Corrupt)?;
    Ok((kind, hex(key), print))
}

/// Published payloads of live runs whose captured content matches the published SHA-256, and
/// those that do not.
fn published_payloads(
    model: &Model,
    live_runs: &BTreeSet<String>,
    entries: &BTreeMap<Vec<u8>, Entry>,
) -> (u64, Vec<String>) {
    let mut verified = 0;
    let mut failures = Vec::new();
    for hash in live_runs {
        for payload in &model.runs[hash].payloads {
            let published = match &payload.stage {
                Stage::Ready { sha256 } | Stage::Consumed { sha256, .. } => sha256,
                _ => continue,
            };
            match entries.get(&payload_path(hash, &payload.id)) {
                Some(Entry::File {
                    sha256: Some(actual),
                    ..
                }) if actual == published => verified += 1,
                _ => failures.push(format!("{hash}/{}", payload.id)),
            }
        }
    }
    (verified, failures)
}

#[derive(Default)]
struct Checks(Vec<Check>);

impl Checks {
    fn add(&mut self, name: &str, holds: bool, detail: String) {
        self.0.push(Check {
            name: name.into(),
            holds,
            detail,
        });
    }
}

fn changed_keys<K: Ord, V: PartialEq>(before: &BTreeMap<K, V>, after: &BTreeMap<K, V>) -> u64 {
    let added = after.keys().filter(|k| !before.contains_key(*k)).count();
    let other = before
        .iter()
        .filter(|(k, v)| after.get(*k) != Some(*v))
        .count();
    (added + other) as u64
}

/// Check a dry run's receipt against the state captured before and after it.
///
/// Every expectation is derived from `before` alone, at the receipt's survey instant. The
/// result holds only if every check holds. Returns an error only when a capture cannot be read.
pub fn verify(before: &Capture, after: &Capture, receipt: &GcReceipt) -> Result<Verification> {
    let model = Model::read(&before.records, &before.root_binding)?;
    let model_after = Model::read(&after.records, &after.root_binding)?;
    let now = receipt.surveyed_at_ms;
    let policy = receipt.policy;
    let owner = receipt.owner.as_str();
    let mut expected = expect(&model, owner, now, policy.idle_after_ms, &before.entries)?;
    let deficit = policy.target_free_bytes.saturating_sub(receipt.pre_available_bytes);
    let taken = covering_prefix(&expected.candidates, deficit);
    let (selected, beyond) = expected.candidates.split_at(taken);
    for item in beyond {
        expected.skipped.beyond_target.add(item.logical_bytes)?;
    }
    let live_runs = model.live_runs();
    let live_selected = receipt
        .items
        .iter()
        .filter(|item| live_runs.contains(&item.run))
        .count() as u64;
    let (intact, damaged) = published_payloads(&model, &live_runs, &before.entries);
    let mut checks = Checks::default();
    checks.add(
        "receipt_is_a_clean_dry_run",
        receipt.mode == GcMode::DryRun
            && receipt.op_id.is_none()
            && receipt.error.is_none()
            && receipt.outcome != GcOutcome::Failed,
        format!("mode {:?}, outcome {:?}", receipt.mode, receipt.outcome),
    );
    checks.add(
        "captures_match_the_receipt_scope",
        [before, after].iter().all(|c| {
            c.namespace == receipt.namespace && c.root_binding == receipt.root_binding
        }),
        format!("namespace {}, root binding {}", receipt.namespace, receipt.root_binding),
    );
    checks.add(
        "survey_clock_within_the_dry_run",
        receipt.started_at_ms <= now && now <= receipt.finished_at_ms,
        format!(
            "{} <= {now} <= {}",
            receipt.started_at_ms, receipt.finished_at_ms
        ),
    );
    // The verifier cannot model a run the collector could not lock, so it refuses the audit.
    checks.add(
        "no_run_lock_contended",
        receipt.contended_runs.is_empty(),
        format!("{} runs contended", receipt.contended_runs.len()),
    );
    let records_changed = changed_keys(&before.records, &after.records);
    checks.add(
        "namespace_unchanged",
        records_changed == 0,
        format!(
            "{records_changed} of {} records added, changed or removed",
            before.records.len()
        ),
    );
    let stored = after
        .records
        .keys()
        .filter(|k| k.starts_with(GC_RECEIPT_PREFIX.as_bytes()) && !before.records.contains_key(*k))
        .count();
    checks.add(
        "no_receipt_stored",
        stored == 0,
        format!("{stored} new collection receipts"),
    );
    let entries_changed = changed_keys(&before.entries, &after.entries);
    let unreadable_before = before.unreadable_entries();
    let unreadable_after = after.unreadable_entries();
    checks.add(
        "scratch_root_unchanged",
        entries_changed == 0 && unreadable_before == 0 && unreadable_after == 0,
        if unreadable_before == 0 && unreadable_after == 0 {
            format!(
                "{entries_changed} of {} entries added, changed or removed",
                before.entries.len()
            )
        } else {
            format!(
                "{entries_changed} of {} entries added, changed or removed; \
                 {unreadable_before} unreadable before, {unreadable_after} unreadable after",
                before.entries.len()
            )
        },
    );
    checks.add(
        "selection_disjoint_from_live_sessions",
        live_selected == 0,
        format!(
            "{live_selected} of {} selected payloads are in the {} runs leased by live sessions",
            receipt.items.len(),
            live_runs.len()
        ),
    );
    checks.add(
        "selection_matches_independent_oracle",
        receipt.items == selected,
        format!(
            "receipt selects {}, oracle selects {} of {} eligible",
            receipt.items.len(),
            selected.len(),
            expected.candidates.len()
        ),
    );
    let reclaimable = &receipt.reclaimable;
    let picked = &receipt.selected;
    let (count, logical, file) = totals(selected, None)?;
    let missing = selected.iter().filter(|i| i.file_bytes.is_none()).count() as u64;
    checks.add(
        "byte_totals_match",
        category_totals_match(
            [
                &reclaimable.consumed_expired,
                &reclaimable.orphaned,
                &reclaimable.total,
            ],
            &expected.candidates,
        )? && category_totals_match(
            [&picked.consumed_expired, &picked.orphaned, &picked.total],
            selected,
        )? && (
            receipt.files_removed,
            receipt.bytes_reclaimed,
            receipt.budget_released_bytes,
            receipt.missing_payloads,
        ) == (count - missing, file, logical, missing),
        format!("{file} selected file bytes ({}), {logical} logical", decimal_gb(file)),
    );
    let outcome = if deficit == 0 {
        GcOutcome::TargetAlreadyMet
    } else if file >= deficit {
        GcOutcome::TargetReached
    } else {
        GcOutcome::TargetUnreachable
    };
    checks.add(
        "deficit_and_outcome_match",
        receipt.deficit_bytes == deficit && receipt.outcome == outcome,
        format!("deficit {deficit} bytes, outcome {outcome:?}"),
    );
    checks.add(
        "run_standings_match",
        receipt.runs == expected.runs && receipt.runs_scanned == expected.runs_scanned,
        format!("{:?}", expected.runs),
    );
    checks.add(
        "session_classes_match",
        receipt.sessions == expected.sessions
            && receipt.protected_live_sessions == expected.sessions.protected(),
        format!("{:?}", expected.sessions),
    );
    checks.add(
        "retained_totals_match",
        receipt.skipped == expected.skipped,
        format!(
            "live-session payloads {:?}, idle-unfinished {:?}",
            expected.skipped.live_session, expected.skipped.idle_unfinished
        ),
    );
    checks.add(
        "live_payloads_match_published_sha256",
        damaged.is_empty(),
        format!("{intact} intact, {} missing or changed", damaged.len()),
    );
    let mut proofs = Vec::with_capacity(expected.live_sessions.len());
    for (session, class) in &expected.live_sessions {
        let was = footprint(before, &model, session)?;
        let now_print = footprint(after, &model_after, session)?;
        let chosen = receipt
            .items
            .iter()
            .filter(|item| was.runs.contains(&item.run))
            .count() as u64;
        proofs.push(SessionProof {
            session: session.clone(),
            class: *class,
            untouched: chosen == 0 && was.digest == now_print.digest,
            leased_runs: was.runs,
            payloads: was.payloads,
            payload_bytes: was.payload_bytes,
            files: was.files,
            file_bytes: was.file_bytes,
            held_documents: was.documents,
            update_receipts: was.update_receipts,
            selected: chosen,
            digest_before: was.digest,
            digest_after: now_print.digest,
        });
    }
    let untouched = proofs.iter().filter(|p| p.untouched).count();
    checks.add(
        "every_live_session_untouched",
        untouched == proofs.len(),
        format!("{untouched} of {} live sessions untouched", proofs.len()),
    );
    let checks = checks.0;
    Ok(Verification {
        verified: checks.iter().all(|check| check.holds),
        surveyed_at_ms: now,
        live_runs: live_runs.len() as u64,
        live_payloads_selected: live_selected,
        live_payloads_verified: intact,
        live_sessions: proofs,
        namespace: CaptureDigests {
            entries_before: before.records.len() as u64,
            entries_after: after.records.len() as u64,
            digest_before: before.records_digest()?,
            digest_after: after.records_digest()?,
        },
        scratch_root: CaptureDigests {
            entries_before: before.entries.len() as u64,
            entries_after: after.entries.len() as u64,
            digest_before: before.entries_digest()?,
            digest_after: after.entries_digest()?,
        },
        content_hashed_files: before.hashed_files(),
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(eligible_at_ms: u64, file_bytes: Option<u64>) -> GcItem {
        GcItem {
            run: "r".into(),
            id: eligible_at_ms.to_string(),
            category: ReclaimCategory::ConsumedExpired,
            evidence: "consumption:x".into(),
            eligible_at_ms,
            logical_bytes: 1,
            file_bytes,
        }
    }

    #[test]
    fn covering_prefix_is_the_shortest_reaching_the_deficit() {
        let items = [item(1, Some(10)), item(2, None), item(3, Some(30))];
        assert_eq!(covering_prefix(&items, 0), 0);
        assert_eq!(covering_prefix(&items, 10), 1);
        assert_eq!(covering_prefix(&items, 11), 3);
        assert_eq!(covering_prefix(&items, u64::MAX), 3);
        assert_eq!(covering_prefix(&[], 1), 0);
    }

    #[test]
    fn stages_read_every_stored_lifecycle_state() {
        let receipt = serde_json::json!({
            "reference": "r", "consumed_at_ms": 1, "expires_at_ms": 2
        });
        let read = |value: Value| Stage::read(&value);
        assert!(matches!(read("Writing".into()), Ok(Stage::InFlight)));
        assert!(matches!(
            read(serde_json::json!({ "Removing": null })),
            Ok(Stage::InFlight)
        ));
        assert!(matches!(
            read(serde_json::json!({ "Ready": "aa" })),
            Ok(Stage::Ready { sha256 }) if sha256 == "aa"
        ));
        assert!(matches!(
            read(serde_json::json!({ "Consumed": ["aa", receipt.clone()] })),
            Ok(Stage::Consumed { receipt, .. }) if receipt.expires_at_ms == 2
        ));
        assert!(matches!(
            read(serde_json::json!({ "Removing": receipt.clone() })),
            Ok(Stage::Fenced(_))
        ));
        assert!(matches!(
            read(serde_json::json!({ "Removed": receipt })),
            Ok(Stage::Removed)
        ));
        assert!(matches!(
            read(serde_json::json!({
                "Orphaned": { "evidence": "e", "reclaimed_at_ms": 3, "consumption": null }
            })),
            Ok(Stage::Orphaned { reclaimed_at_ms: 3, .. })
        ));
        for corrupt in [
            serde_json::json!("Ready"),
            serde_json::json!({ "Ready": 1 }),
            serde_json::json!({ "Consumed": ["aa"] }),
            serde_json::json!({ "Ready": "aa", "Removed": null }),
            serde_json::json!({ "Unknown": null }),
        ] {
            assert!(matches!(read(corrupt), Err(Error::Corrupt)));
        }
    }

    #[test]
    fn watermark_report_splits_deficit_selection_and_shortfall() {
        let gb = 1_000_000_000u64;
        let mut receipt: GcReceipt = serde_json::from_value(serde_json::json!({
            "format": 3, "mode": "dry_run", "op_id": null, "namespace": "n", "owner": "o",
            "root_binding": "b", "policy": { "target_free_bytes": 700 * gb, "idle_after_ms": 1 },
            "outcome": "target_unreachable", "error": null, "runs_scanned": 0,
            "pre_available_bytes": 669 * gb, "total_bytes": 4000 * gb,
            "deficit_bytes": 31 * gb, "items": [], "files_removed": 0,
            "bytes_reclaimed": 5 * gb, "budget_released_bytes": 0, "missing_payloads": 0,
            "skipped": {
                "active": { "count": 0, "bytes": 0 },
                "idle_unfinished": { "count": 0, "bytes": 0 },
                "unexpired": { "count": 0, "bytes": 0 },
                "beyond_target": { "count": 0, "bytes": 0 },
                "changed": { "count": 0, "bytes": 0 },
                "foreign_runs": 0
            },
            "projected_available_bytes": 674 * gb, "post_available_bytes": null,
            "post_free_gb": null, "target_met": false, "started_at_ms": 0,
            "finished_at_ms": 0
        }))
        .unwrap();
        receipt.reclaimable.total.file_bytes = 8 * gb;
        let report = WatermarkReport::new("D:".into(), &receipt);
        assert_eq!(report.level, WatermarkLevel::Warning);
        assert_eq!(report.deficit_gb, "31.000000000");
        assert_eq!(report.eligible_gb, "8.000000000");
        assert_eq!(report.projected_available_gb, "674.000000000");
        assert_eq!(report.shortfall_gb, "26.000000000");
        assert!(!report.target_reachable);
        receipt.pre_available_bytes = 700 * gb;
        let met = WatermarkReport::new("D:".into(), &receipt);
        assert_eq!((met.level, met.deficit_bytes), (WatermarkLevel::Ok, 0));
        assert!(met.target_reachable);
    }

    #[test]
    fn changed_keys_counts_additions_changes_and_removals() {
        let before = BTreeMap::from([(1, "a"), (2, "b"), (3, "c")]);
        let after = BTreeMap::from([(1, "a"), (2, "x"), (4, "d")]);
        assert_eq!(changed_keys(&before, &before), 0);
        assert_eq!(changed_keys(&before, &after), 3);
    }
}
