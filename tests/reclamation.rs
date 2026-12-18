//! Integration tests for lease-protected disk reclamation against a real `membus` v2 resident
//! and temporary scratch roots.
//!
//! Covers:
//! 1. Leases bind a run only to an open session the run's owner registered.
//! 2. Zero touch: no run leased by an active or idle session loses a byte or a record, whatever
//!    its payload states, and held scratchpad documents stay readable.
//! 3. Orphans: runs whose every leased session is explicitly closed, with no later write and
//!    with retention passed since the closure, are reclaimed with durable tombstones.
//! 4. A lease taken between selection and removal stops the removal.
//! 5. Randomized scenarios checked against an independent oracle.
//! 6. Dry runs change no file and no record; the CLI guards the volume and reports categories.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use membus::{
    Client, Endpoint, MembusServer, RocksDbStorage, ScanOptions, ServerConfig, ServerHandle,
    SignalBroker, SignalConfig, SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};
use membus_scratchpads::{
    digest,
    disk_telemetry::ClassTotals,
    run_artifacts::{ArtifactRun, ReclaimCategory, RunPolicy},
    scratch_gc::{
        FreeSpaceProbe, GcOutcome, GcPolicy, GcReceipt, RemovalObserver, RunCounts, ScratchGc,
        SessionCounts, VolumeSpace,
    },
    v2_resident::{ScratchpadsV2, DEFAULT_NAMESPACE},
    Action, Capacity, Error, Holder, Request, Token,
};
use tempfile::TempDir;

const OWNER: &str = "owner";
const HOUR_MS: u64 = 3_600_000;
/// Capacity of the modelled volume: comfortably above the 700 GB default target.
const CAPACITY: u64 = 750_000_000_000;
const EVERYTHING: u64 = u64::MAX;

struct TestEnv {
    _dir: TempDir,
    server_handle: ServerHandle,
}

impl TestEnv {
    async fn start() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::clone(&ring) as Arc<dyn SignalPublisher>,
            )
            .expect("open rocksdb"),
        );
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            ring,
            signal_cfg,
        ));
        let server = MembusServer::new(
            storage as Arc<dyn StorageEngine>,
            broker,
            ServerConfig::default(),
        );
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let server_handle = server.bind_tcp(addr).await.expect("bind tcp");
        Self {
            _dir: dir,
            server_handle,
        }
    }

    fn endpoint(&self) -> Endpoint {
        self.server_handle.endpoint().clone()
    }

    async fn client(&self) -> Client {
        Client::connect(&self.endpoint()).await.expect("connect")
    }

    async fn sessions(&self, namespace: &str) -> Sessions {
        Sessions(ScratchpadsV2::new(
            self.client().await,
            namespace,
            Capacity::owned_pilot(64 * 1024 * 1024, 64 * 1024 * 1024, 4096),
        ))
    }

    async fn open(
        &self,
        namespace: &str,
        root: &Path,
        run: &str,
        owner: &str,
        retention_ms: u64,
    ) -> ArtifactRun {
        let run =
            ArtifactRun::new(self.client().await, namespace, root, run, owner).expect("run handle");
        let policy = RunPolicy {
            disk_budget_bytes: 4096,
            artifact_limit: 16,
            retention_ms,
        };
        run.init(policy).await.expect("init run");
        run
    }

    async fn gc(&self, namespace: &str, root: &Path) -> ScratchGc {
        ScratchGc::new(self.client().await, namespace, root, OWNER)
            .expect("gc")
            .with_probe(modelled_volume(root))
    }
}

/// Session holders driven through the scratchpad resident's own explicit operations.
struct Sessions(ScratchpadsV2);

impl Sessions {
    async fn register(&self, owner: &str, id: &str) -> Token {
        let token = Token::new(id, "g1");
        self.0
            .execute(&Request {
                op_id: format!("register-{id}"),
                caller: owner.into(),
                action: Action::HolderRegister {
                    token: token.clone(),
                    registration_ref: format!("registration/{id}"),
                },
            })
            .await
            .expect("register session");
        token
    }

    /// Record the explicit owner closure witness that ends the session.
    async fn close(&self, owner: &str, token: &Token) {
        let expected = self.0.holder(token).await.expect("holder").version;
        self.0
            .execute(&Request {
                op_id: format!("close-{}", token.id),
                caller: owner.into(),
                action: Action::HolderClose {
                    token: token.clone(),
                    expected,
                    closure_ref: format!("closure/{}", token.id),
                },
            })
            .await
            .expect("close session");
    }
}

/// Exact bytes of every regular file below `path`.
fn tree_bytes(path: &Path) -> u64 {
    tree(path).values().map(|bytes| bytes.len() as u64).sum()
}

/// Contents of every regular file below `path`.
fn tree(path: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(path).expect("read dir") {
        let entry = entry.expect("entry");
        let metadata = entry.path().symlink_metadata().expect("metadata");
        if metadata.is_dir() {
            files.extend(tree(&entry.path()));
        } else if metadata.is_file() {
            files.insert(entry.path(), fs::read(entry.path()).expect("read file"));
        }
    }
    files
}

/// Every record in the namespace with its version and value.
async fn records(client: &Client, namespace: &str) -> Vec<(Vec<u8>, u64, Vec<u8>)> {
    let mut rows = Vec::new();
    let mut options = ScanOptions::default();
    loop {
        let page = client
            .scan_prefix(namespace, b"", options.clone(), None)
            .await
            .expect("scan namespace");
        rows.extend(
            page.records
                .into_iter()
                .map(|row| (row.key, row.meta.version, row.value)),
        );
        match page.next_cursor {
            Some(cursor) => options.after_key = Some(cursor),
            None => return rows,
        }
    }
}

/// A volume of fixed capacity whose only contents are the files under the scratch root, so
/// free space moves by exactly the bytes the collection unlinks.
fn modelled_volume(root: &Path) -> FreeSpaceProbe {
    let root = root.to_path_buf();
    Arc::new(move |_| {
        Ok(VolumeSpace {
            available_bytes: CAPACITY - tree_bytes(&root),
            total_bytes: CAPACITY,
        })
    })
}

fn run_hash(namespace: &str, run: &str) -> String {
    digest(&serde_json::to_vec(&(namespace, run)).unwrap())
}

fn payload(namespace: &str, root: &Path, run: &str, id: &str) -> PathBuf {
    root.join(run_hash(namespace, run))
        .join(digest(id.as_bytes()))
}

async fn put(run: &ArtifactRun, inputs: &Path, id: &str, bytes: &[u8]) {
    let source = inputs.join(digest(format!("{id}/{}", bytes.len()).as_bytes()));
    fs::write(&source, bytes).unwrap();
    run.publish(id, File::open(&source).unwrap()).await.unwrap();
}

async fn put_consumed(run: &ArtifactRun, inputs: &Path, id: &str, bytes: &[u8]) {
    put(run, inputs, id, bytes).await;
    run.consume(id, &format!("receiver/{id}")).await.unwrap();
}

fn policy(idle_after_ms: u64) -> GcPolicy {
    GcPolicy {
        target_free_bytes: EVERYTHING,
        idle_after_ms,
    }
}

fn removed(receipt: &GcReceipt) -> BTreeSet<(String, String)> {
    receipt
        .items
        .iter()
        .map(|item| (item.run.clone(), item.id.clone()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lease_binds_only_open_sessions_registered_by_the_run_owner() {
    let env = TestEnv::start().await;
    let root = TempDir::new().unwrap();
    let sessions = env.sessions(DEFAULT_NAMESPACE).await;
    let open = sessions.register(OWNER, "open").await;
    let theirs = sessions.register("someone-else", "theirs").await;
    let closed = sessions.register(OWNER, "closed").await;
    sessions.close(OWNER, &closed).await;
    let run = env
        .open(DEFAULT_NAMESPACE, root.path(), "run", OWNER, 0)
        .await;

    let lease = run.lease(&open).await.unwrap();
    assert_eq!(lease.session, open);
    assert_eq!(run.lease(&open).await.unwrap(), lease, "exact retry");
    assert_eq!(run.lease(&theirs).await, Err(Error::Unauthorized));
    assert_eq!(run.lease(&closed).await, Err(Error::HolderClosed));
    assert_eq!(
        run.lease(&Token::new("never", "g1")).await,
        Err(Error::UnknownHolder)
    );
    assert_eq!(run.leases().await.unwrap(), std::slice::from_ref(&lease));
    // A handle of another owner cannot lease or read the run.
    let foreign = ArtifactRun::new(
        env.client().await,
        DEFAULT_NAMESPACE,
        root.path(),
        "run",
        "someone-else",
    )
    .unwrap();
    assert_eq!(foreign.lease(&theirs).await, Err(Error::Unauthorized));
    // Closing the session does not remove its lease; it only ends its protection.
    sessions.close(OWNER, &open).await;
    assert_eq!(run.leases().await.unwrap(), [lease]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_and_idle_sessions_are_never_touched() {
    let env = TestEnv::start().await;
    let ns = DEFAULT_NAMESPACE;
    let root = TempDir::new().unwrap();
    let inputs = TempDir::new().unwrap();
    let sessions = env.sessions(ns).await;
    let first = sessions.register(OWNER, "first").await;
    let second = sessions.register(OWNER, "second").await;
    let ended = sessions.register(OWNER, "ended").await;
    // Retention zero: every consumption below is already past its deadline.
    let one = env.open(ns, root.path(), "one", OWNER, 0).await;
    let two = env.open(ns, root.path(), "two", OWNER, 0).await;
    let shared = env.open(ns, root.path(), "shared", OWNER, 0).await;
    let unleased = env.open(ns, root.path(), "unleased", OWNER, 0).await;
    one.lease(&first).await.unwrap();
    two.lease(&second).await.unwrap();
    shared.lease(&ended).await.unwrap();
    shared.lease(&second).await.unwrap();
    for (run, tag) in [(&one, 1u8), (&two, 2), (&shared, 3)] {
        put_consumed(run, inputs.path(), "settled", &[tag; 11]).await;
        put(run, inputs.path(), "pending", &[tag; 5]).await;
    }
    put_consumed(&unleased, inputs.path(), "settled", &[9; 13]).await;
    put(&unleased, inputs.path(), "pending", &[9; 3]).await;
    sessions.close(OWNER, &ended).await;
    // A held scratchpad document of a live session.
    sessions
        .0
        .execute(&Request {
            op_id: "create-note".into(),
            caller: OWNER.into(),
            action: Action::Create {
                doc_id: "note".into(),
                holder: Holder::Session(second.clone()),
                body_bytes: b"keep me".to_vec(),
            },
        })
        .await
        .unwrap();
    let usage_before = [
        one.usage().await.unwrap(),
        two.usage().await.unwrap(),
        shared.usage().await.unwrap(),
    ];
    let gc = env.gc(ns, root.path()).await;
    let client = env.client().await;

    // Both labels protect equally: sessions written within the interval are active, and with
    // a zero interval every open session is idle.
    for (idle_after_ms, expected) in [
        (
            EVERYTHING,
            SessionCounts {
                active: 2,
                idle: 0,
                closed: 1,
                unknown: 0,
            },
        ),
        (
            0,
            SessionCounts {
                active: 0,
                idle: 2,
                closed: 1,
                unknown: 0,
            },
        ),
    ] {
        let files = tree(root.path());
        let stored = records(&client, ns).await;
        let dry = gc.dry_run(policy(idle_after_ms)).await.unwrap();
        assert_eq!(tree(root.path()), files, "a dry run unlinks nothing");
        assert_eq!(
            records(&client, ns).await,
            stored,
            "a dry run writes nothing"
        );
        assert_eq!(dry.sessions, expected);
        assert_eq!(dry.protected_live_sessions, 2);
        assert_eq!(
            dry.runs,
            RunCounts {
                unleased: 1,
                live_session: 3,
                closed_pending: 0,
                orphaned: 0,
            }
        );
        assert_eq!(
            dry.skipped.live_session,
            ClassTotals {
                count: 6,
                bytes: 3 * (11 + 5)
            }
        );
        let unleased_hash = run_hash(ns, "unleased");
        assert_eq!(
            removed(&dry),
            BTreeSet::from([(unleased_hash, "settled".to_string())])
        );
        assert_eq!(dry.reclaimable.consumed_expired.file_bytes, 13);
        assert_eq!(dry.reclaimable.orphaned.count, 0);
    }

    let files = tree(root.path());
    let executed = gc.execute("sweep", policy(0)).await.unwrap();
    assert_eq!(executed.outcome, GcOutcome::TargetUnreachable);
    assert_eq!((executed.files_removed, executed.bytes_reclaimed), (1, 13));
    assert_eq!(executed.skipped.changed, ClassTotals::default());
    assert_eq!(executed.protected_live_sessions, 2);
    // Every file except the one settled, unleased payload is byte-identical.
    let mut expected = files.clone();
    expected.remove(&payload(ns, root.path(), "unleased", "settled"));
    assert_eq!(tree(root.path()), expected);
    let usage_after = [
        one.usage().await.unwrap(),
        two.usage().await.unwrap(),
        shared.usage().await.unwrap(),
    ];
    assert_eq!(usage_after, usage_before);
    for run in [&one, &two, &shared] {
        run.copy_to("pending", std::io::sink()).await.unwrap();
    }
    let note = sessions.0.get_document_with_body("note").await.unwrap();
    assert_eq!(note.body_bytes.as_deref(), Some(&b"keep me"[..]));
    // Explicit reaps by the owner are unaffected: the live run still settles its own output.
    assert_eq!(one.reap().await.unwrap().expired, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orphaned_runs_of_explicitly_closed_sessions_are_reclaimed_with_tombstones() {
    let env = TestEnv::start().await;
    let ns = DEFAULT_NAMESPACE;
    let root = TempDir::new().unwrap();
    let inputs = TempDir::new().unwrap();
    let sessions = env.sessions(ns).await;
    let done = sessions.register(OWNER, "done").await;
    let waiting = sessions.register(OWNER, "waiting").await;
    let resumed = sessions.register(OWNER, "resumed").await;
    let orphan = env.open(ns, root.path(), "orphan", OWNER, 0).await;
    let grace = env.open(ns, root.path(), "grace", OWNER, HOUR_MS).await;
    let late = env.open(ns, root.path(), "late", OWNER, 0).await;
    orphan.lease(&done).await.unwrap();
    grace.lease(&waiting).await.unwrap();
    late.lease(&resumed).await.unwrap();
    put(&orphan, inputs.path(), "draft", &[1; 17]).await;
    put_consumed(&orphan, inputs.path(), "sent", &[2; 7]).await;
    put(&grace, inputs.path(), "draft", &[3; 9]).await;
    put(&late, inputs.path(), "draft", &[4; 6]).await;
    for session in [&done, &waiting, &resumed] {
        sessions.close(OWNER, session).await;
    }
    // A write after the last closure shows the run is still in use.
    put(&late, inputs.path(), "after", &[5; 4]).await;
    let gc = env.gc(ns, root.path()).await;

    let dry = gc.dry_run(policy(0)).await.unwrap();
    assert_eq!(
        dry.runs,
        RunCounts {
            unleased: 0,
            live_session: 0,
            closed_pending: 2,
            orphaned: 1,
        }
    );
    assert_eq!(dry.sessions.closed, 3);
    assert_eq!(dry.protected_live_sessions, 0);
    assert_eq!(dry.reclaimable.orphaned.file_bytes, 17);
    assert_eq!(dry.reclaimable.consumed_expired.file_bytes, 7);
    assert_eq!(dry.reclaimable.total.file_gb, "0.000000024");
    assert_eq!(
        dry.skipped.idle_unfinished,
        ClassTotals {
            count: 3,
            bytes: 9 + 6 + 4
        }
    );

    let executed = gc.execute("orphans", policy(0)).await.unwrap();
    assert_eq!(executed.items, dry.items);
    let categories: BTreeMap<_, _> = executed
        .items
        .iter()
        .map(|item| (item.id.as_str(), (item.category, item.evidence.as_str())))
        .collect();
    assert_eq!(categories["draft"].0, ReclaimCategory::Orphaned);
    assert!(categories["draft"]
        .1
        .starts_with("orphan:sessions-closed-sha256:"));
    assert_eq!(
        categories["sent"],
        (
            ReclaimCategory::ConsumedExpired,
            "consumption:receiver/sent"
        )
    );
    assert_eq!(executed.selected.orphaned.file_bytes, 17);
    assert_eq!(executed.bytes_reclaimed_gb, "0.000000024");
    assert_eq!(executed.free_space_delta_bytes, Some(24));
    assert_eq!(executed.projected_free_space_delta_bytes, 24);
    assert!(!payload(ns, root.path(), "orphan", "draft").exists());
    assert!(!payload(ns, root.path(), "orphan", "sent").exists());
    assert_eq!(orphan.usage().await.unwrap().charged_bytes, 0);
    // Tombstones keep the IDs: the payloads are gone, and consumers' replays still match.
    assert_eq!(
        orphan.copy_to("draft", std::io::sink()).await,
        Err(Error::DocumentGone)
    );
    assert_eq!(
        orphan.consume("draft", "receiver/draft").await,
        Err(Error::DocumentGone)
    );
    assert!(orphan.consume("sent", "receiver/sent").await.is_ok());
    put_again_is_refused(&orphan, inputs.path()).await;
    assert_eq!(orphan.reap().await.unwrap().released_bytes, 0);
    // The pending runs keep everything.
    for (run, id, bytes) in [
        ("grace", "draft", &[3u8; 9][..]),
        ("late", "draft", &[4; 6]),
        ("late", "after", &[5; 4]),
    ] {
        assert_eq!(fs::read(payload(ns, root.path(), run, id)).unwrap(), bytes);
    }
    // A second pass finds nothing more.
    let again = gc.execute("orphans-2", policy(0)).await.unwrap();
    assert!(again.items.is_empty());
    assert_eq!(again.runs.orphaned, 1);
}

async fn put_again_is_refused(run: &ArtifactRun, inputs: &Path) {
    let source = inputs.join("again");
    fs::write(&source, [1; 17]).unwrap();
    assert_eq!(
        run.publish("draft", File::open(&source).unwrap()).await,
        Err(Error::DocumentGone)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_orphan_residue_left_between_record_and_unlink_is_finished_later() {
    let env = TestEnv::start().await;
    let ns = DEFAULT_NAMESPACE;
    let root = TempDir::new().unwrap();
    let inputs = TempDir::new().unwrap();
    let sessions = env.sessions(ns).await;
    let done = sessions.register(OWNER, "done").await;
    let run = env.open(ns, root.path(), "run", OWNER, 0).await;
    run.lease(&done).await.unwrap();
    put(&run, inputs.path(), "draft", &[1; 12]).await;
    sessions.close(OWNER, &done).await;
    let gc = env.gc(ns, root.path()).await;
    let file = payload(ns, root.path(), "run", "draft");
    let original = fs::read(&file).unwrap();
    gc.execute("first", policy(0)).await.unwrap();
    assert!(!file.exists());
    // Model a stop after the tombstone commit: the directory entry is back.
    fs::write(&file, &original).unwrap();
    let residue = gc.dry_run(policy(0)).await.unwrap();
    assert_eq!(residue.items.len(), 1);
    assert_eq!(residue.items[0].category, ReclaimCategory::Orphaned);
    assert_eq!(residue.items[0].logical_bytes, 0);
    let finished = gc.execute("second", policy(0)).await.unwrap();
    assert_eq!((finished.files_removed, finished.bytes_reclaimed), (1, 12));
    assert_eq!(finished.budget_released_bytes, 0);
    assert!(!file.exists());
    assert_eq!(run.usage().await.unwrap().charged_bytes, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_taken_after_selection_stops_every_removal_in_that_run() {
    let env = TestEnv::start().await;
    let ns = DEFAULT_NAMESPACE;
    let root = TempDir::new().unwrap();
    let inputs = TempDir::new().unwrap();
    let sessions = env.sessions(ns).await;
    let done = sessions.register(OWNER, "done").await;
    let run = env.open(ns, root.path(), "run", OWNER, 0).await;
    run.lease(&done).await.unwrap();
    put(&run, inputs.path(), "a", &[1; 8]).await;
    put_consumed(&run, inputs.path(), "b", &[2; 6]).await;
    sessions.close(OWNER, &done).await;
    let files = tree(root.path());

    // Between selection and the first removal a new session resumes the run.
    let fired = Arc::new(AtomicBool::new(false));
    let observer: RemovalObserver = {
        let fired = Arc::clone(&fired);
        let endpoint = env.endpoint();
        let root = root.path().to_path_buf();
        Arc::new(move |_| {
            if fired.swap(true, Ordering::SeqCst) {
                return;
            }
            let endpoint = endpoint.clone();
            let root = root.clone();
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async move {
                    let client = Client::connect(&endpoint).await.unwrap();
                    let sessions = Sessions(ScratchpadsV2::new(
                        client.clone(),
                        DEFAULT_NAMESPACE,
                        Capacity::owned_pilot(1 << 20, 1 << 20, 64),
                    ));
                    let resumed = sessions.register(OWNER, "resumed").await;
                    ArtifactRun::new(client, DEFAULT_NAMESPACE, &root, "run", OWNER)
                        .unwrap()
                        .lease(&resumed)
                        .await
                        .unwrap();
                })
            });
        })
    };
    let gc = env
        .gc(ns, root.path())
        .await
        .with_removal_observer(observer);
    let dry = gc.dry_run(policy(0)).await.unwrap();
    assert_eq!(dry.items.len(), 2);
    assert!(!fired.load(Ordering::SeqCst), "dry runs remove nothing");

    let executed = gc.execute("raced", policy(0)).await.unwrap();
    assert!(fired.load(Ordering::SeqCst));
    assert!(executed.items.is_empty());
    assert_eq!(
        executed.skipped.changed,
        ClassTotals {
            count: 2,
            bytes: 14
        }
    );
    assert_eq!(tree(root.path()), files);
    assert_eq!(run.usage().await.unwrap().charged_bytes, 14);
    let after = gc.dry_run(policy(0)).await.unwrap();
    assert_eq!(after.runs.live_session, 1);
    assert!(after.items.is_empty());
    assert_eq!(after.protected_live_sessions, 1);
}

/// Small deterministic generator for reproducible scenarios.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

struct PlannedRun {
    name: String,
    retention_ms: u64,
    leases: Vec<usize>,
    /// (artifact ID, contents, consumed)
    payloads: Vec<(String, Vec<u8>, bool)>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn randomized_scenarios_never_touch_runs_leased_by_live_sessions() {
    let env = TestEnv::start().await;
    let client = env.client().await;
    for seed in 1..=16u64 {
        let mut rng = XorShift(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let ns = format!("scenario-{seed}");
        let root = TempDir::new().unwrap();
        let inputs = TempDir::new().unwrap();
        let sessions = env.sessions(&ns).await;
        let mut tokens = Vec::new();
        let mut closing = Vec::new();
        for index in 0..1 + rng.next(3) {
            tokens.push(sessions.register(OWNER, &format!("s{index}")).await);
            closing.push(rng.next(2) == 0);
        }
        let mut plan = Vec::new();
        for index in 0..1 + rng.next(4) {
            let planned = PlannedRun {
                name: format!("r{index}"),
                retention_ms: if rng.next(3) == 0 { HOUR_MS } else { 0 },
                leases: (0..tokens.len()).filter(|_| rng.next(2) == 0).collect(),
                payloads: (0..1 + rng.next(3))
                    .map(|k| {
                        let len = 1 + rng.next(32) as usize;
                        let fill = rng.next(256) as u8;
                        (format!("p{k}"), vec![fill; len], rng.next(2) == 0)
                    })
                    .collect(),
            };
            let run = env
                .open(&ns, root.path(), &planned.name, OWNER, planned.retention_ms)
                .await;
            for &session in &planned.leases {
                run.lease(&tokens[session]).await.unwrap();
            }
            for (id, bytes, consumed) in &planned.payloads {
                if *consumed {
                    put_consumed(&run, inputs.path(), id, bytes).await;
                } else {
                    put(&run, inputs.path(), id, bytes).await;
                }
            }
            plan.push(planned);
        }
        // A run of another owner in the same root is never opened.
        let theirs = env
            .open(&ns, root.path(), "theirs", "someone-else", 0)
            .await;
        put_consumed(&theirs, inputs.path(), "x", &[7; 5]).await;
        for (token, close) in tokens.iter().zip(&closing) {
            if *close {
                sessions.close(OWNER, token).await;
            }
        }

        // Independent oracle.
        let mut expected = BTreeSet::new();
        let mut counts = RunCounts::default();
        for run in &plan {
            let live = run.leases.iter().any(|&s| !closing[s]);
            let hash = run_hash(&ns, &run.name);
            let removable = |consumed: bool| match (live, run.leases.is_empty()) {
                (true, _) => false,
                (false, true) => consumed && run.retention_ms == 0,
                (false, false) => run.retention_ms == 0,
            };
            match (live, run.leases.is_empty(), run.retention_ms) {
                (true, _, _) => counts.live_session += 1,
                (false, true, _) => counts.unleased += 1,
                (false, false, 0) => counts.orphaned += 1,
                (false, false, _) => counts.closed_pending += 1,
            }
            for (id, _, consumed) in &run.payloads {
                if removable(*consumed) {
                    expected.insert((hash.clone(), id.clone()));
                }
            }
        }
        let open = closing.iter().filter(|close| !**close).count() as u64;
        let idle_after_ms = if rng.next(2) == 0 { 0 } else { EVERYTHING };

        let gc = env.gc(&ns, root.path()).await;
        let files = tree(root.path());
        let stored = records(&client, &ns).await;
        let dry = gc.dry_run(policy(idle_after_ms)).await.unwrap();
        assert_eq!(tree(root.path()), files, "seed {seed}");
        assert_eq!(records(&client, &ns).await, stored, "seed {seed}");
        let executed = gc.execute("sweep", policy(idle_after_ms)).await.unwrap();

        for receipt in [&dry, &executed] {
            assert_eq!(removed(receipt), expected, "seed {seed}");
            assert_eq!(receipt.runs, counts, "seed {seed}");
            assert_eq!(receipt.skipped.foreign_runs, 1, "seed {seed}");
            assert_eq!(receipt.protected_live_sessions, open, "seed {seed}");
            assert_eq!(
                receipt.sessions.closed,
                tokens.len() as u64 - open,
                "seed {seed}"
            );
            let (active, idle) = if idle_after_ms == 0 {
                (0, open)
            } else {
                (open, 0)
            };
            assert_eq!(
                (receipt.sessions.active, receipt.sessions.idle),
                (active, idle),
                "seed {seed}"
            );
        }
        assert_eq!(executed.items, dry.items, "seed {seed}");
        assert_eq!(executed.skipped.changed, ClassTotals::default());
        // Exactly the oracle's payloads are gone; every other file is byte-identical.
        let mut remaining = files.clone();
        for (hash, id) in &expected {
            remaining.remove(&root.path().join(hash).join(digest(id.as_bytes())));
        }
        assert_eq!(tree(root.path()), remaining, "seed {seed}");
        let reclaimed: u64 = files.len() as u64 - remaining.len() as u64;
        assert_eq!(executed.files_removed, reclaimed, "seed {seed}");
        assert_eq!(
            executed.free_space_delta_bytes,
            Some(executed.bytes_reclaimed as i64),
            "seed {seed}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reclamation_cli_leases_guards_the_volume_and_prints_a_deterministic_report() {
    use std::process::Command;

    let env = TestEnv::start().await;
    let ns = DEFAULT_NAMESPACE;
    let root = TempDir::new().unwrap();
    let inputs = TempDir::new().unwrap();
    let owner = "cli-owner";
    let sessions = env.sessions(ns).await;
    let session = sessions.register(owner, "cli-session").await;
    let run = env.open(ns, root.path(), "cli", owner, 0).await;
    put(&run, inputs.path(), "draft", b"\x00\xff\n").await;
    let file = payload(ns, root.path(), "cli", "draft");
    let Endpoint::Tcp(address) = env.endpoint() else {
        panic!("expected loopback test endpoint");
    };
    let invoke = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_scratch"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        command
            .arg("artifact")
            .args(args)
            .args([
                "--endpoint",
                &format!("tcp://{address}"),
                "--contract-digest",
            ])
            .arg(membus_scratchpads::contract_digest())
            .arg("--scratch-root")
            .arg(root.path())
            .args(["--caller", owner])
            .output()
            .unwrap()
    };
    let leased = invoke(&["lease", "cli", "--session", "cli-session", "g1"]);
    assert!(leased.status.success(), "{leased:?}");
    let lease: serde_json::Value = serde_json::from_slice(&leased.stdout).unwrap();
    assert_eq!(lease["session"]["id"], "cli-session");
    assert_eq!(invoke(&["lease", "cli"]).status.code(), Some(2));

    let guard = root.path().to_str().unwrap();
    let max = u64::MAX.to_string();
    let dry_args = [
        "gc",
        "--dry-run",
        "--idle-after-ms",
        "0",
        "--target-free-bytes",
        &max,
        "--require-volume",
        guard,
    ];
    let first = invoke(&dry_args);
    assert!(first.status.success(), "{first:?}");
    let second = invoke(&dry_args);
    let text = String::from_utf8(first.stdout.clone()).unwrap();
    assert!(text.starts_with(r#"{"format":3,"mode":"dry_run","op_id":null,"#));
    // The clock and the real volume's free space are inputs that other writers move; every
    // other field depends only on the stored state, which the dry runs do not change.
    let without_readings = |raw: &[u8]| {
        let mut value: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let object = value.as_object_mut().unwrap();
        for reading in [
            "started_at_ms",
            "surveyed_at_ms",
            "finished_at_ms",
            "pre_available_bytes",
            "deficit_bytes",
            "projected_available_bytes",
            "post_available_bytes",
            "post_free_gb",
            "free_space_delta_bytes",
            "total_bytes",
        ] {
            assert!(object.remove(reading).is_some(), "{reading}");
        }
        value
    };
    assert_eq!(
        without_readings(&first.stdout),
        without_readings(&second.stdout)
    );
    let report: GcReceipt = serde_json::from_slice(&first.stdout).unwrap();
    assert!((report.started_at_ms..=report.finished_at_ms).contains(&report.surveyed_at_ms));
    assert!(report.volume_guarded);
    assert_eq!(report.runs.live_session, 1);
    assert_eq!(report.sessions.idle, 1);
    assert_eq!(report.protected_live_sessions, 1);
    assert!(report.items.is_empty());
    assert_eq!(
        report.skipped.live_session,
        ClassTotals { count: 1, bytes: 3 }
    );
    assert!(file.exists());
    let mut audit_args = dry_args;
    audit_args[0] = "audit";
    let audit = invoke(&audit_args);
    assert!(audit.status.success(), "{audit:?}");
    let audit: membus_scratchpads::reclaim_audit::AuditReport =
        serde_json::from_slice(&audit.stdout).unwrap();
    assert!(audit.verified, "{:?}", audit.verification.checks);
    assert_eq!(audit.verification.live_payloads_selected, 0);
    assert_eq!(audit.verification.live_payloads_verified, 1);
    assert!(audit.verification.live_sessions[0].untouched);

    // A guard path that does not resolve refuses before any work.
    let missing = root.path().join("missing");
    let refused = invoke(&[
        "gc",
        "--execute",
        "--op-id",
        "guarded",
        "--require-volume",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stdout.is_empty());
    assert!(file.exists());

    sessions.close(owner, &session).await;
    let executed = invoke(&[
        "gc",
        "--execute",
        "--op-id",
        "cli-orphans",
        "--target-free-bytes",
        &max,
        "--require-volume",
        guard,
    ]);
    assert!(executed.status.success(), "{executed:?}");
    let receipt: GcReceipt = serde_json::from_slice(&executed.stdout).unwrap();
    assert_eq!(receipt.selected.orphaned.count, 1);
    assert_eq!(receipt.selected.orphaned.file_bytes, 3);
    assert_eq!(receipt.selected.orphaned.file_gb, "0.000000003");
    assert_eq!(receipt.sessions.closed, 1);
    assert_eq!(receipt.protected_live_sessions, 0);
    assert!(receipt.free_space_delta_bytes.is_some());
    assert!(!file.exists());
    let replay = invoke(&[
        "gc",
        "--execute",
        "--op-id",
        "cli-orphans",
        "--target-free-bytes",
        &max,
        "--require-volume",
        guard,
    ]);
    assert_eq!(replay.stdout, executed.stdout);
}
