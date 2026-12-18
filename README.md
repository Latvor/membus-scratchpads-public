# membus-scratchpads

Rust library and local `scratch` CLI for held documents with explicit owner-closure
witness semantics over `membus` v2. Every holder has an exact ID and caller-owned
generation. Only an explicit owner closure witness or authorized unpin can end a
hold. An absent holder, process exit, idle interval, session unregister, or old
generation never does.

## Hard Retention Invariant

**Unsealed held scratchpads NEVER expire by TTL and are NEVER automatically deleted.**
An idle or unknown holder MUST remain retained until an explicit owner-closure
witness is recorded and reconciled. Cold archival via `membus::TieringManager` may
ONLY ever apply to explicitly sealed closure artifacts, never unsealed holds.

## Disk Telemetry and Reclaim Plans

`disk_telemetry` and `scratch footprint|reclaim-plan|disk-watermark` (plus
`scratch artifact footprint|reclaim-plan`) only read. They report exact bytes per
session holder and per artifact run, labelled active, idle-unfinished or
owner-completed. Idle-unfinished scratchpads stay retained and are never reclaim
candidates. A reclaim plan is a dry run that lists only scratchpads with an explicit
owner closure witness or consumption receipt; the explicit reconcile or reap does
any release. The watermark advises when available space drops below the alert
threshold of the volume holding the measured path, and deletes nothing.

### Watermark thresholds

Thresholds come from the platform's `oulipoly-membus-storage-watermarks/1` profile
(`watermark_policy::StorageWatermarks`), so they change without a release here:

- `--watermark-config FILE` names the profile explicitly; otherwise the
  `MEMBUS_STORAGE_WATERMARKS` environment variable does.
- A named profile must be readable and valid, or the command fails. The whole
  profile is rejected for an unknown format, a release pin that is not this
  repository, notice/alert/critical thresholds that do not strictly decrease
  above zero (`notice > alert > critical >= 1`), inconsistent wear budgets
  (`service_life_years` above 10, `daily_write_budget_gb * 365 * service_life_years > rated_tbw * 1000`,
  or invalid percentage bands), duplicate volumes, a scratchpads volume that is
  not listed, or a scratchpads-volume alert below 700 GB. Fields this crate does
  not read are accepted.
- A path is matched to a volume by drive letter. Paths on unlisted volumes, and
  hosts without drive letters, use the scratchpads volume's thresholds.
- Only when no profile is named do the built-in thresholds apply: notice below
  1 TB, alert below 700 GB, critical below 400 GB (decimal bytes).
- `--warn-free-bytes N` (and `--target-free-bytes N` for `gc` and `audit`) sets
  an explicit floor instead and cannot be combined with `--watermark-config`.

The warning floor of `disk-watermark` and `artifact footprint|reclaim-plan`, and
the default free-space target of `artifact gc|audit`, are the volume's alert
threshold.

## Watermark-Targeted Artifact GC

`scratch_gc::ScratchGc` and `scratch artifact gc` collect every run the caller owns
in one scratch root. Exactly one explicit mode is required: `--dry-run` reports the
selection and changes no file and no record; `--execute --op-id ID` removes it.

```text
scratch artifact lease RUN --session ID GENERATION [artifact flags]
scratch artifact gc --dry-run [--target-free-bytes N | --watermark-config FILE] [--idle-after-ms N] [--require-volume PATH] [artifact flags]
scratch artifact gc --execute --op-id ID [--target-free-bytes N | --watermark-config FILE] [--idle-after-ms N] [--require-volume PATH] [artifact flags]
```

### Run leases

`ArtifactRun::lease` (`scratch artifact lease`) binds a run to an open session holder
that the run's owner registered. The lease commits under the run lock with a version
guard on the holder's open edition, so a concurrent closure refuses it. Only the
session's explicit owner-closure witness ends its protection; idleness, process exit or
an absent holder never do. A run may hold several leases.

### Candidates

A payload is a candidate in exactly one of two categories:

- **consumed-expired**: an explicit consumption receipt has passed its retention
  deadline, or an earlier reap already fenced its removal.
- **orphaned**: every session that leases the run carries an explicit closure witness,
  no live record in the run was written after the last closure, and the run's retention
  has passed since that closure. Its record becomes an orphan tombstone, written with
  the budget release before the unlink, which keeps the ID, refuses a new publish or
  read, and keeps any consumer's receipt replayable.

Each run has one standing: `unleased` (only consumed-expired candidates), `live_session`
(no candidates at all), `closed_pending` (closed sessions, but written after closure or
still inside retention: only consumed-expired candidates) or `orphaned`.

### Live-session protection

A run leased by any open session, active or idle, or by a session whose holder cannot
be read, is never touched. None of its payloads is a candidate, whatever its state,
including expired consumptions. The guarantee rests on four facts, each checked by
the integration tests in `tests/reclamation.rs`:

1. Collection unlinks a payload only through `ArtifactRun::reclaim`, which takes the run
   lock and re-reads every lease and every leased session's closure first. If any leased
   session is open or unknown, it returns without reading or writing the payload.
2. Leases are written under the same run lock, so a lease committed after selection is
   seen by that re-check (`a_lease_taken_after_selection_stops_every_removal_in_that_run`).
3. A session's closure witness is terminal and is only ever set by the owner's explicit
   close. No interval, absence or generation change sets it, so an idle session reads as
   open in every re-check (`active_and_idle_sessions_are_never_touched`).
4. Held scratchpad documents and their bodies are outside the collector's reach: it
   unlinks only run payload files.

Randomized scenarios compare every removal with an independent oracle and check that
every other file stays byte-identical. Dry runs are compared against a full namespace
snapshot to show they write nothing
(`randomized_scenarios_never_touch_runs_leased_by_live_sessions`). Unleased and closed
runs keep unconsumed payloads (active or idle), in-flight write reservations and
consumed payloads inside their retention window. Other owners' runs, untracked files,
run locks and directories are never removed. The receipt counts each of them.

### Selection, volume guard and report

Candidates are ordered by eligibility time, run hash and artifact ID. A dry run
selects the shortest prefix whose measured file bytes cover the deficit to
`--target-free-bytes` (default: the scratch root volume's alert threshold, see
[Watermark thresholds](#watermark-thresholds)). Nothing is selected when the
volume already meets the target. `--require-volume PATH` refuses before any read
or removal unless the scratch root is on the same volume (drive or share on
Windows, device elsewhere) as `PATH`. Execution re-checks each candidate under
its run lock, continues past `changed` or `contended` skips down the ordered
candidates until the deficit is covered or candidates run out, and stops at the
first error. When eligible payloads covered the deficit at survey time but skips
left it uncovered, the receipt reports `target_short_by_skips` (never
`target_unreachable`).

The collector waits at most five seconds for each run lock (`ScratchGc::with_lock_wait`
changes the bound). A run whose lock another holder keeps for the whole wait is never
classified, selected or removed. Its hash is listed in `contended_runs` and the survey
moves on to the other runs. A payload whose run lock stays held at removal is left in
place, its run is appended once to `contended_runs`, and it is counted in
`skipped.contended`. A later collection classifies the run again. A reclamation audit
whose dry run lists a contended run fails its `no_run_lock_contended` check.

The JSON report has a fixed field order. It gives run counts by standing, the owner's
sessions (`active`, `idle`, `closed`, `unknown`) and `protected_live_sessions`. It gives
`reclaimable` and `selected` totals per category in exact bytes and exact decimal GB
strings, files removed, bytes reclaimed, budget released, skipped counts per class
(including `live_session` and `contended`), the contended runs and pre- and
post-collection free space. It reports the free-space change both as projected from the
reclaimed bytes and as measured on the volume. Execution receipts are stored in Membus
under `scratch-gc/v1/`. While an execution is live under an exclusive Membus lease for
its operation ID, a concurrent call with the same operation ID fails with
`PendingConflict` without surveying. Removals and durable orphan budget releases are
checkpointed to the `Started` record; if an execution crashes and its lease expires, a
replay adopts the checkpointed removals and finishes the collection so the stored
`Finished` receipt accounts for every removal under that operation ID. A replay after
completion returns the stored receipt.

## Architecture

### `v2_resident::ScratchpadsV2` (`membus.scratchpads/2`)

Built directly on the `membus` v2 revision pinned in `Cargo.toml`:

- **Single-Tx Atomic Create & Pin (`commit_indexed_tx` + `VersionGuard` + `Ack::Flush`):**
  Every referenced `holder` (and open bound sessions for an `Alias`) is guarded as
  open inside the exact same RocksDB `OptimisticTransactionDB` commit as `doc/<id>`.
  If a holder closes concurrently, RocksDB atomically rejects the commit with
  `Error::Conflict`, eliminating v1's 3-step `pin_intent` 2PC and postcheck
  split-brain states.
- **Content-Addressed Binary Bodies (`CF_BLOB`):**
  Raw binary payloads (up to 16 MiB) are persisted via `put_cas_blob` / `get_cas_blob`
  with native SHA-256 verification and readback length/digest checks, eliminating
  v1's 4x JSON `[u8]` integer-array inflation and 64 KiB cap. Document metadata
  records `body_sha256` and `body_len`, failing closed with `Error::Corrupt` on
  tamper or missing blobs. A body flush precedes the guarded metadata commit.
  A losing metadata write can leave a CAS body resident and its attempt charged.
  The pinned Membus API provides no reference-aware reclamation for these bodies.
- **Holder Attachment & Authorization:** Cross-owner holder attachment is permitted on
  `Create` and `Pin` so a document owner can retain a scratchpad on behalf of another
  session or sharing alias; only the holder's own `owner_claim` / `owner_scope` may
  `Unpin` or close the hold. `disk_telemetry::HeldScratchpad` records each document's
  `owner_claim` so footprint attribution identifies foreign attachments explicitly.
- **Durable Update Replay & Retention:** New updates store a digest-only receipt under
  `update/<sha256(doc_id)>/<sha256(op_id)>` alongside the document and its index changes
  in the same transaction. Replaying the same document, operation ID, and payload returns
  the original version even after another update or seal. Update receipts are retained
  permanently as replay evidence (like sealed document records and GC receipts), use one
  new-key allowance per update, and are counted in `disk_telemetry` footprints and
  `reclaim_audit` live-session footprints. Records written before per-document receipt
  keys retain their legacy receipt and last-operation replay.
- **Reverse Holder-to-Document Edges (`idx_edge`):**
  Every `Create`, `Update`, `Pin`, `Unpin`, and `Reconcile` atomically maintains
  bidirectional `holder --holds--> doc` (and `session --binds--> alias`) graph edges
  in `idx_edge("holder_doc")`, enabling O(degree) enumeration when a holder closes.
  `list_all_held_by_holder`, `list_all_aliases_for_session`, `open_read_snapshot`,
  `disk_telemetry`, and `scratch held-by` drain every page under one server-pinned
  MVCC snapshot so unrelated namespace writes never conflict. Standalone page calls
  (`list_held_by_holder` / `list_aliases_for_session`) remain available with opaque
  snapshot-bound cursors.
- **Resident Contract:** See [the frozen v2 resident contract](docs/RESIDENT-CONTRACT.json),
  printed by `scratch contract --v2` with exact SHA-256
  `c36bcfb1e0820b38c95239f0643dbc01894f2604d74beebff0b68b4f5a2f4edd`. The CLI accepts
  this digest and retains the frozen v1 digest below as a compatibility token.

### Pure Offline `Core<B: Backend>` (`membus.scratchpads/1`)

The pure offline `Backend` trait, `Core<B>`, and frozen v1 protocol extraction
remain preserved for deterministic offline contract verification. See
[the frozen protocol extraction](docs/CORE-CONTRACT.json),
source and receiving results, and
operating limits. The protocol extraction's exact SHA-256 is
`d537f9e8bed9ac4d274c0b5a63d9ab72bea5c7648d364f12fffd72939a2485a8`.

## Verification

On Windows, use Git, Python 3.10 or newer, PowerShell 7, and a Rust toolchain
with Clippy. Set `EVAL_LAUNCHER_SCRATCH` to a private directory outside the
checkout on the same volume. Keep that setting for verification and push.

```powershell
python -B tools/verify.py install-hook
lineup run --uses cpu=8,mem=8 -- python -B tools/verify.py verify
git push origin main
```

The installed pre-push adapter requires a successful Windows receipt for each
outgoing commit and passes Git's original arguments and ref tuples to any hook
already present in the checkout. Initial refs require the same full-tree
verification as updates, and deletions still go through the existing hook.
Receipts and command logs are written under the configured scratch directory.

For verification before commit, stage the complete candidate and pass
`verify --staged` to the same lineup command. After committing, run
`python -B tools/verify.py bind-staged` to attach the result to a clean commit
with the exact tested tree and parent.

The Windows runner scans Cargo manifests and lockfiles for prohibited embedded-database
dependencies, validates the checked-in semantic profile and baseline, runs
locked Clippy for all targets with warnings denied, and runs the full locked
Cargo test suite.

## Semantic Quality Controls

This repository declares architectural layer boundaries, hotspot budgets, circular dependency counts, lint suppression hygiene, and write-target isolation in `semantic-profile.json`, with the recorded measurements in `semantic-baseline.json`.

To validate the stored profile and baseline for consistency (schema, layer declarations, budgets, and that every production file is layered), run from the repository root:

```powershell
pwsh -NoProfile -File tools/check-semantic-controls.ps1
```

The baseline was measured by the maintainers' own analysis tooling, which this edition does not distribute; the check above does not require it.
