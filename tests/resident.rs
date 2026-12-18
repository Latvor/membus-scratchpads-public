//! Self-contained `membus` v2 integration tests for `membus-scratchpads` (`v2_resident`).
//!
//! Covers:
//! 1. Concurrent `Pin` / `Create` vs `HolderClose` atomic `VersionGuard` races (zero split-brain).
//! 2. >64 KiB binary body `CF_BLOB` CAS round-trip + tamper fail-closed (`Error::Corrupt`).
//! 3. `idx_edge` `list_held_by_holder` & `list_aliases_for_session` O(degree) enumeration and
//!    reconciliation across multi-holder pins/unpins/closures.
//! 4. Explicit retention of idle & unknown unsealed holds (hard owner-closure witness invariant).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use membus::{
    Ack, Client, Endpoint, ExpectedVersion, MembusServer, RocksDbStorage, ServerConfig,
    ServerHandle, SignalBroker, SignalConfig, SignalPublisher, SignalRing, StorageConfig,
    StorageEngine,
};
use membus_scratchpads::{
    disk_telemetry::{
        session_reclaim_plan, session_telemetry, ClassTotals, RetentionClass, WatermarkAdvisory,
        WatermarkLevel,
    },
    document_key,
    run_artifacts::{
        ArtifactRun, Consumption, DirectoryFootprint, ReapResult, RunPolicy, RunUsage,
    },
    v2_resident::{DocumentV2, ScratchpadsV2, DEFAULT_NAMESPACE},
    Action, Capacity, Error, Holder, Record, Request, Token, MAX_BODY,
};
use tempfile::TempDir;
use tokio::sync::Barrier;

struct TestEnv {
    _dir: TempDir,
    storage: Arc<RocksDbStorage>,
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
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            broker,
            ServerConfig::default(),
        );
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let server_handle = server.bind_tcp(addr).await.expect("bind tcp");
        Self {
            _dir: dir,
            storage,
            server_handle,
        }
    }

    fn endpoint(&self) -> Endpoint {
        self.server_handle.endpoint().clone()
    }

    async fn connect(&self) -> ScratchpadsV2 {
        let client = Client::connect(&self.endpoint())
            .await
            .expect("connect client");
        ScratchpadsV2::with_default_namespace(
            client,
            Capacity::owned_pilot(64 * 1024 * 1024, 64 * 1024 * 1024, 4096),
        )
    }
}

fn req(op_id: &str, action: Action) -> Request {
    Request {
        op_id: op_id.into(),
        caller: "owner-scope".into(),
        action,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn artifact_cli_budget_and_consumption_reap_use_durable_run_state() {
    use std::process::Command;

    let env = TestEnv::start().await;
    let root = TempDir::new().unwrap();
    let input = TempDir::new().unwrap();
    let source = input.path().join("input");
    let bytes = b"\x00\xff\n";
    std::fs::write(&source, bytes).unwrap();
    let Endpoint::Tcp(address) = env.endpoint() else {
        panic!("expected loopback test endpoint");
    };
    let invoke = |args: &[&str], caller: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_scratch"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        command
            .args(["artifact"])
            .args(args)
            .args([
                "--endpoint",
                &format!("tcp://{address}"),
                "--contract-digest",
            ])
            .arg(membus_scratchpads::contract_digest())
            .arg("--scratch-root")
            .arg(root.path())
            .args(["--caller", caller])
            .output()
            .unwrap()
    };
    let owner = "run-owner";
    let run = "run";
    let first = "../output";
    let second = "other";
    let put = |id| {
        invoke(
            &["put", run, id, "--artifact-file", source.to_str().unwrap()],
            owner,
        )
    };
    let usage =
        || serde_json::from_slice::<RunUsage>(&invoke(&["usage", run], owner).stdout).unwrap();
    let reap =
        || serde_json::from_slice::<ReapResult>(&invoke(&["reap", run], owner).stdout).unwrap();
    let init = invoke(
        &[
            "init",
            run,
            "--disk-budget-bytes",
            "3",
            "--artifact-limit",
            "2",
            "--retention-ms",
            "0",
        ],
        owner,
    );
    assert!(init.status.success(), "{:?}", init);
    let published = put(first);
    assert!(published.status.success(), "{:?}", published);
    assert_eq!(published.stdout, put(first).stdout);
    assert_eq!(usage().charged_bytes, 3);
    assert_eq!(usage().artifact_count, 1);
    let refused = put(second);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&refused.stderr).trim(), "Capacity");
    assert_eq!(reap(), ReapResult::default());
    assert_eq!(invoke(&["get", run, first], owner).stdout, bytes);
    assert_eq!(
        invoke(&["get", run, first], "other-owner").status.code(),
        Some(1)
    );

    let run_name =
        membus_scratchpads::digest(&serde_json::to_vec(&(DEFAULT_NAMESPACE, run)).unwrap());
    let run_dir = root.path().join(run_name);
    let payload = run_dir.join(membus_scratchpads::digest(first.as_bytes()));
    assert_eq!(std::fs::read(&payload).unwrap(), bytes);
    let untouched = run_dir.join("unregistered");
    std::fs::write(&untouched, b"untouched").unwrap();
    let consume = || {
        invoke(
            &["consume", run, first, "--consumption-ref", "receiver/1"],
            owner,
        )
    };
    let receipt = consume();
    assert!(receipt.status.success(), "{:?}", receipt);
    let parsed: Consumption = serde_json::from_slice(&receipt.stdout).unwrap();
    assert_eq!(parsed.expires_at_ms, parsed.consumed_at_ms);
    assert_eq!(invoke(&["get", run, first], owner).status.code(), Some(1));
    assert_eq!(
        reap(),
        ReapResult {
            expired: 1,
            abandoned: 0,
            released_bytes: 3
        }
    );
    assert!(!payload.exists());
    assert_eq!(std::fs::read(untouched).unwrap(), b"untouched");
    assert_eq!(reap(), ReapResult::default());
    assert_eq!(receipt.stdout, consume().stdout);
    assert_eq!(
        invoke(
            &["consume", run, first, "--consumption-ref", "receiver/2"],
            owner
        )
        .status
        .code(),
        Some(1)
    );
    assert_eq!(put(first).status.code(), Some(1));
    assert_eq!(usage().charged_bytes, 0);
    assert!(put(second).status.success());
}

#[tokio::test]
async fn artifact_admission_serializes_independent_clients_and_preserves_unexpired_payload() {
    use std::fs::File;

    let env = TestEnv::start().await;
    let files = TempDir::new().unwrap();
    let root = TempDir::new().unwrap();
    let path = files.path().join("payload");
    std::fs::write(&path, b"1234").unwrap();
    let open_run = |client, root: &std::path::Path| {
        ArtifactRun::new(client, DEFAULT_NAMESPACE, root, "case", "owner").unwrap()
    };
    let a = open_run(Client::connect(&env.endpoint()).await.unwrap(), root.path());
    let b = open_run(Client::connect(&env.endpoint()).await.unwrap(), root.path());
    let policy = RunPolicy {
        disk_budget_bytes: 4,
        artifact_limit: 5,
        retention_ms: 3_600_000,
    };
    a.init(policy).await.unwrap();
    let (first, second) = tokio::join!(
        a.publish("first", File::open(&path).unwrap()),
        b.publish("second", File::open(&path).unwrap()),
    );
    let winner = match (first, second) {
        (Ok(winner), Err(Error::Capacity)) | (Err(Error::Capacity), Ok(winner)) => winner,
        pair => panic!("expected one admission: {pair:?}"),
    };
    assert_eq!(a.init(policy).await.unwrap().artifact_count, 1);
    assert_eq!(
        b.init(RunPolicy {
            disk_budget_bytes: 5,
            ..policy
        })
        .await,
        Err(Error::OperationMismatch)
    );
    assert_eq!(
        open_run(
            Client::connect(&env.endpoint()).await.unwrap(),
            files.path()
        )
        .usage()
        .await,
        Err(Error::Conflict)
    );
    let receipt = b.consume(&winner.id, "receipt").await.unwrap();
    assert_eq!(receipt.expires_at_ms - receipt.consumed_at_ms, 3_600_000);
    assert_eq!(a.consume(&winner.id, "receipt").await.unwrap(), receipt);
    assert_eq!(a.reap().await.unwrap(), ReapResult::default());
    assert_eq!(a.usage().await.unwrap().charged_bytes, 4);
    let output = files.path().join("delivered");
    a.copy_to(&winner.id, File::create(&output).unwrap())
        .await
        .unwrap();
    assert_eq!(std::fs::read(output).unwrap(), b"1234");
}

#[tokio::test]
async fn artifact_reap_recovers_reservations_and_retries_failed_unlinks() {
    use std::fs::{self, File};

    let env = TestEnv::start().await;
    let root = TempDir::new().unwrap();
    let files = TempDir::new().unwrap();
    let client = Client::connect(&env.endpoint()).await.unwrap();
    let run = ArtifactRun::new(
        client.clone(),
        DEFAULT_NAMESPACE,
        root.path(),
        "case",
        "owner",
    )
    .unwrap();
    let policy = RunPolicy {
        disk_budget_bytes: 4,
        artifact_limit: 2,
        retention_ms: 0,
    };
    run.init(policy).await.unwrap();
    let run_hash =
        membus_scratchpads::digest(&serde_json::to_vec(&(DEFAULT_NAMESPACE, "case")).unwrap());
    let id = "reserved";
    let file_hash = membus_scratchpads::digest(id.as_bytes());
    let directory = root.path().join(&run_hash);
    let payload_path = directory.join(&file_hash);
    let run_key = format!("artifact-run/v1/{run_hash}");
    let artifact_key = format!("run-artifact/v1/{run_hash}/{file_hash}");

    // Reproduce a crash after a durable reservation and a partial file write.
    let stored = client
        .get(DEFAULT_NAMESPACE, run_key.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let mut row: serde_json::Value = serde_json::from_slice(&stored.value).unwrap();
    row["usage"]["charged_bytes"] = 4.into();
    row["usage"]["artifact_count"] = 1.into();
    client
        .cas(
            DEFAULT_NAMESPACE,
            run_key.as_bytes(),
            &serde_json::to_vec(&row).unwrap(),
            Ack::Flush,
            ExpectedVersion::Version(stored.meta.version),
        )
        .await
        .unwrap();
    client
        .put(
            DEFAULT_NAMESPACE,
            artifact_key.as_bytes(),
            br#"{"id":"reserved","bytes":4,"state":"Writing"}"#,
            Ack::Flush,
        )
        .await
        .unwrap();
    fs::write(&payload_path, b"12").unwrap();
    assert_eq!(
        run.reap().await.unwrap(),
        ReapResult {
            expired: 0,
            abandoned: 1,
            released_bytes: 4
        }
    );
    assert!(!payload_path.exists());
    assert_eq!(run.usage().await.unwrap().artifact_count, 0);

    let source = files.path().join("input");
    fs::write(&source, b"1234").unwrap();
    run.publish(id, File::open(&source).unwrap()).await.unwrap();
    run.consume(id, "received").await.unwrap();
    fs::remove_file(&payload_path).unwrap();
    fs::create_dir(&payload_path).unwrap();
    assert_eq!(run.reap().await, Err(Error::Corrupt));
    assert!(payload_path.is_dir());
    assert_eq!(run.usage().await.unwrap().charged_bytes, 4);
    fs::remove_dir(&payload_path).unwrap();
    assert_eq!(
        run.reap().await.unwrap(),
        ReapResult {
            expired: 1,
            abandoned: 0,
            released_bytes: 4
        }
    );
    assert_eq!(run.usage().await.unwrap().charged_bytes, 0);
}

#[tokio::test]
async fn delayed_update_replay_returns_original_receipt_and_keeps_later_body() {
    let env = TestEnv::start().await;
    let core = env.connect().await;
    let token = Token::new("held", "g1");
    core.execute(&req("register", Action::HolderRegister {
        token: token.clone(), registration_ref: "registered".into(),
    })).await.unwrap();
    let created = core.execute(&req("create", Action::Create {
        doc_id: "note".into(), holder: Holder::Session(token), body_bytes: vec![0],
    })).await.unwrap();
    let update = |id, expected, byte| req(id, Action::Update {
        doc_id: "note".into(), expected, body_bytes: vec![byte],
    });
    let a = update("update-a", created.version, 1);
    // Read the state through a second client, as after a lost response.
    let _ = core.execute(&a).await.unwrap();
    let other = env.connect().await;
    let a_version = other.document("note").await.unwrap().version;
    assert_eq!(other.execute(&a).await.unwrap().version, a_version);
    let b = update("update-b", a_version, 2);
    let b_receipt = other.execute(&b).await.unwrap();
    let allowance = core.capacity.remaining().unwrap();
    assert_eq!(core.execute(&a).await.unwrap().version, a_version);
    assert_eq!(core.execute(&update("update-a", created.version, 3)).await, Err(Error::OperationMismatch));
    assert_eq!(core.capacity.remaining().unwrap(), allowance);
    let current = core.get_document_with_body("note").await.unwrap();
    assert_eq!(current.snapshot.version, b_receipt.version);
    assert_eq!(current.body_bytes, Some(vec![2]));
}

#[tokio::test]
async fn closing_a_prior_holder_generation_leaves_the_new_generation_open() {
    let env = TestEnv::start().await;
    let first = env.connect().await;
    let second = env.connect().await;
    let old = Token::new("session", "old");
    let new = Token::new("session", "new");
    let register = |op, token: &Token| {
        req(op, Action::HolderRegister {
            token: token.clone(),
            registration_ref: "registered".into(),
        })
    };
    let old_version = first.execute(&register("register-old", &old)).await.unwrap().version;
    let new_version = second.execute(&register("register-new", &new)).await.unwrap().version;
    let close = |op, token: &Token, expected| {
        req(op, Action::HolderClose {
            token: token.clone(),
            expected,
            closure_ref: "holder-closed".into(),
        })
    };
    let unknown = Token::new("session", "unknown");
    assert_eq!(
        first.execute(&close("unknown-close", &unknown, old_version)).await,
        Err(Error::UnknownHolder)
    );
    let finished = first.execute(&close("close-old", &old, old_version)).await.unwrap();
    assert_eq!(
        second.execute(&close("stale-close", &old, old_version)).await,
        Err(Error::Conflict)
    );
    assert_eq!(
        second.execute(&close("close-old", &old, old_version)).await.unwrap().version,
        finished.version
    );
    let create = |op: &str, token| {
        req(op, Action::Create {
            doc_id: op.into(),
            holder: Holder::Session(token),
            body_bytes: vec![1],
        })
    };
    assert_eq!(first.execute(&create("old-note", old)).await, Err(Error::HolderClosed));
    assert_eq!(second.holder(&new).await.unwrap().version, new_version);
    assert!(second.execute(&create("new-note", new)).await.is_ok());
}

#[tokio::test]
async fn concurrent_holder_edge_insert_requires_pagination_restart() {
    let env = TestEnv::start().await;
    let reader = env.connect().await;
    let writer = env.connect().await;
    let token = Token::new("held", "g1");
    writer.execute(&req("register", Action::HolderRegister {
        token: token.clone(), registration_ref: "registered".into(),
    })).await.unwrap();
    let holder = Holder::Session(token.clone());
    let create = |name: &str| req(name, Action::Create {
        doc_id: name.into(), holder: holder.clone(), body_bytes: Vec::new(),
    });
    for name in ["bravo", "delta"] {
        writer.execute(&create(name)).await.unwrap();
    }
    let first = reader.list_held_by_holder(&holder, None, 1).await.unwrap();
    assert_eq!(first.doc_ids, ["bravo"]);
    assert!(first.truncated);
    let stable = reader.list_held_by_holder(&holder, first.next_cursor.clone(), 1).await.unwrap();
    assert_eq!(stable.doc_ids, ["delta"]);
    assert_eq!(stable.snapshot_seq, first.snapshot_seq);
    writer.execute(&create("alpha")).await.unwrap();
    assert_eq!(reader.list_held_by_holder(&holder, first.next_cursor, 1).await, Err(Error::Conflict));
    let restarted = reader.list_held_by_holder(&holder, None, 10).await.unwrap();
    assert!(restarted.snapshot_seq > first.snapshot_seq);
    assert_eq!(restarted.doc_ids, ["alpha", "bravo", "delta"]);
}

#[tokio::test]
async fn concurrent_pin_vs_close_holder_atomic_version_guard_zero_split_brain() {
    let env = TestEnv::start().await;
    let setup = env.connect().await;

    // Register permanent anchor holder so the document stays unsealed across race rounds.
    let anchor = Token::new("anchor", "g1");
    setup
        .execute(&req(
            "reg-anchor",
            Action::HolderRegister {
                token: anchor.clone(),
                registration_ref: "anchor-reg".into(),
            },
        ))
        .await
        .expect("register anchor");

    setup
        .execute(&req(
            "create-race-doc",
            Action::Create {
                doc_id: "race-doc".into(),
                holder: Holder::Session(anchor.clone()),
                body_bytes: b"shared concurrent body".to_vec(),
            },
        ))
        .await
        .expect("create race-doc");

    let mut pin_wins = 0usize;
    let mut close_wins = 0usize;

    for round in 0..24usize {
        let racer = Token::new(&format!("racer-{round}"), "g1");
        let hv = setup
            .execute(&req(
                &format!("reg-racer-{round}"),
                Action::HolderRegister {
                    token: racer.clone(),
                    registration_ref: format!("reg-{round}"),
                },
            ))
            .await
            .expect("register racer")
            .version;

        let doc_ver = setup.document("race-doc").await.expect("doc").version;

        let ep = env.endpoint();
        let barrier = Arc::new(Barrier::new(2));

        let b1 = Arc::clone(&barrier);
        let ep1 = ep.clone();
        let r1 = racer.clone();
        let t_pin = tokio::spawn(async move {
            let client = Client::connect(&ep1).await.expect("pin client");
            let core = ScratchpadsV2::with_default_namespace(
                client,
                Capacity::owned_pilot(16 * 1024 * 1024, 16 * 1024 * 1024, 64),
            );
            b1.wait().await;
            core.execute(&req(
                &format!("pin-racer-{round}"),
                Action::Pin {
                    doc_id: "race-doc".into(),
                    expected: doc_ver,
                    holder: Holder::Session(r1),
                },
            ))
            .await
        });

        let b2 = Arc::clone(&barrier);
        let r2 = racer.clone();
        let t_close = tokio::spawn(async move {
            let client = Client::connect(&ep).await.expect("close client");
            let core = ScratchpadsV2::with_default_namespace(
                client,
                Capacity::owned_pilot(16 * 1024 * 1024, 16 * 1024 * 1024, 64),
            );
            b2.wait().await;
            core.execute(&req(
                &format!("close-racer-{round}"),
                Action::HolderClose {
                    token: r2,
                    expected: hv,
                    closure_ref: format!("close-witness-{round}"),
                },
            ))
            .await
        });

        let (pin_res, close_res) = tokio::join!(t_pin, t_close);
        let pin_res = pin_res.expect("pin join");
        let close_res = close_res.expect("close join");

        // HolderClose MUST always succeed (no competing close on racer).
        assert!(close_res.is_ok(), "round {round}: close failed {close_res:?}");

        let doc_after = setup.document("race-doc").await.expect("doc after");
        let pin_present = doc_after
            .record
            .value
            .pins
            .iter()
            .any(|p| p.holder == Holder::Session(racer.clone()));

        match pin_res {
            Ok(_) => {
                // Pin committed STRICTLY BEFORE HolderClose (guarded holder open in same RocksDB tx).
                assert!(pin_present, "round {round}: committed pin missing");
                pin_wins += 1;
            }
            Err(Error::Conflict | Error::HolderClosed) => {
                // RocksDB VersionGuard atomically rejected the pin; ZERO split-brain pin persisted!
                assert!(
                    !pin_present,
                    "round {round}: split-brain! rejected pin left entry on doc"
                );
                let held = setup
                    .list_held_by_holder(&Holder::Session(racer.clone()), None, 10)
                    .await
                    .expect("list held");
                assert!(
                    held.doc_ids.is_empty(),
                    "round {round}: rejected pin leaked idx_edge"
                );
                close_wins += 1;
            }
            Err(other) => panic!("round {round}: unexpected pin error {other:?}"),
        }
    }

    assert_eq!(pin_wins + close_wins, 24);

    // Deterministic guard check: closing the sole bound session of an Alias rejects Create(Alias)!
    let s_only = Token::new("alias-sole-session", "g1");
    let sv = setup
        .execute(&req(
            "reg-sole",
            Action::HolderRegister {
                token: s_only.clone(),
                registration_ref: "sole-reg".into(),
            },
        ))
        .await
        .expect("reg sole")
        .version;
    let alias_tok = Token::new("alias-race", "a1");
    setup
        .execute(&req(
            "create-alias-race",
            Action::AliasCreate {
                token: alias_tok.clone(),
                bound_sessions: vec![s_only.clone()],
            },
        ))
        .await
        .expect("create alias");
    setup
        .execute(&req(
            "close-sole",
            Action::HolderClose {
                token: s_only,
                expected: sv,
                closure_ref: "sole-closed".into(),
            },
        ))
        .await
        .expect("close sole");

    // Even before AliasReconcile runs, creating a doc under an alias whose bound sessions are all closed fails closed!
    let err = setup
        .execute(&req(
            "create-under-closed-alias-member",
            Action::Create {
                doc_id: "never-created".into(),
                holder: Holder::Alias(alias_tok),
                body_bytes: b"must not persist".to_vec(),
            },
        ))
        .await
        .expect_err("must reject alias with no open bound session");
    assert_eq!(err, Error::HolderClosed);
    assert_eq!(setup.document("never-created").await, Err(Error::NotFound));
}

#[tokio::test]
async fn large_binary_cas_blob_round_trip_and_tamper_fail_closed() {
    let env = TestEnv::start().await;
    let core = env.connect().await;

    let h = Token::new("blob-owner", "g1");
    let hv = core
        .execute(&req(
            "reg-blob-owner",
            Action::HolderRegister {
                token: h.clone(),
                registration_ref: "blob-reg".into(),
            },
        ))
        .await
        .expect("register")
        .version;

    // 256 KiB arbitrary binary payload (4x larger than v1's 64 KiB cap!).
    let body_v1: Vec<u8> = (0..(256 * 1024))
        .map(|i: usize| ((i.wrapping_mul(37)) ^ (i >> 7)) as u8)
        .collect();
    assert!(body_v1.len() > MAX_BODY * 3);

    let created = core
        .execute(&req(
            "create-big-bin",
            Action::Create {
                doc_id: "big-binary".into(),
                holder: Holder::Session(h.clone()),
                body_bytes: body_v1.clone(),
            },
        ))
        .await
        .expect("create >64KiB binary doc");

    // Verify metadata stored in CF_KV is tiny (no JSON [u8] array inflation!).
    let dk = document_key("big-binary").expect("dk");
    let raw_kv = env
        .storage
        .get(DEFAULT_NAMESPACE, dk.as_bytes())
        .expect("storage get")
        .expect("exists");
    assert!(
        raw_kv.value.len() < 2048,
        "CF_KV metadata bloated: {} bytes",
        raw_kv.value.len()
    );

    // Hydrate full binary body and verify byte-exact equality.
    let hydrated = core
        .get_document_with_body("big-binary")
        .await
        .expect("hydrate v1");
    assert_eq!(hydrated.body_bytes.as_deref(), Some(body_v1.as_slice()));
    assert_eq!(hydrated.snapshot.record.value.body_len, body_v1.len() as u64);
    assert_eq!(hydrated.snapshot.record.value.body_revision, 1);

    // Update to a 320 KiB binary payload.
    let body_v2: Vec<u8> = (0..(320 * 1024))
        .map(|i: usize| ((i.wrapping_mul(131)) ^ 0xA5) as u8)
        .collect();
    let updated = core
        .execute(&req(
            "update-big-bin",
            Action::Update {
                doc_id: "big-binary".into(),
                expected: created.version,
                body_bytes: body_v2.clone(),
            },
        ))
        .await
        .expect("update 320KiB binary doc");

    let hydrated2 = core
        .get_document_with_body("big-binary")
        .await
        .expect("hydrate v2");
    assert_eq!(hydrated2.body_bytes.as_deref(), Some(body_v2.as_slice()));
    assert_eq!(hydrated2.snapshot.record.value.body_revision, 2);

    // Tamper test 1: corrupt `body_len` in stored metadata -> fails closed with Error::Corrupt!
    let orig_rec: Record<DocumentV2> = serde_json::from_slice(&raw_kv.value).expect("orig json");
    let cur_raw = env
        .storage
        .get(DEFAULT_NAMESPACE, dk.as_bytes())
        .expect("get cur")
        .expect("cur");
    let mut bad_len_rec: Record<DocumentV2> = serde_json::from_slice(&cur_raw.value).expect("cur json");
    bad_len_rec.value.body_len = bad_len_rec.value.body_len.saturating_sub(1);
    env.storage
        .put(
            DEFAULT_NAMESPACE,
            dk.as_bytes(),
            &serde_json::to_vec(&bad_len_rec).expect("enc"),
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .expect("write tampered len");
    assert_eq!(
        core.get_document_with_body("big-binary").await,
        Err(Error::Corrupt)
    );

    // Tamper test 2: point `body_sha256` to a nonexistent CAS digest -> fails closed with Error::Corrupt!
    let mut missing_sha_rec = bad_len_rec.clone();
    missing_sha_rec.value.body_len = body_v2.len() as u64;
    missing_sha_rec.value.body_sha256 = Some("00".repeat(32));
    env.storage
        .put(
            DEFAULT_NAMESPACE,
            dk.as_bytes(),
            &serde_json::to_vec(&missing_sha_rec).expect("enc"),
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .expect("write missing sha");
    assert_eq!(
        core.get_document_with_body("big-binary").await,
        Err(Error::Corrupt)
    );

    // Restore valid record, close holder, reconcile -> seals cleanly and clears body_sha256.
    let _ = orig_rec;
    let restored = env
        .storage
        .put(
            DEFAULT_NAMESPACE,
            dk.as_bytes(),
            &cur_raw.value,
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .expect("restore valid record");
    assert!(restored.versions[0] > updated.version);

    core.execute(&req(
        "close-blob-owner",
        Action::HolderClose {
            token: h,
            expected: hv,
            closure_ref: "explicit-blob-owner-close".into(),
        },
    ))
    .await
    .expect("close holder");

    let sealed_out = core
        .execute(&req(
            "seal-big-bin",
            Action::Reconcile {
                doc_id: "big-binary".into(),
                expected: restored.versions[0],
            },
        ))
        .await
        .expect("reconcile seal");
    assert!(sealed_out.sealed);

    let sealed_doc = core
        .get_document_with_body("big-binary")
        .await
        .expect("read sealed");
    assert!(sealed_doc.snapshot.record.value.sealed);
    assert!(sealed_doc.snapshot.record.value.body_sha256.is_none());
    assert_eq!(sealed_doc.snapshot.record.value.body_len, 0);
    assert!(sealed_doc.body_bytes.is_none());
}

#[tokio::test]
async fn idx_edge_list_held_by_holder_reconciliation_across_multi_holder_pins_and_unpins() {
    let env = TestEnv::start().await;
    let core = env.connect().await;

    let h1 = Token::new("H1", "g1");
    let h2 = Token::new("H2", "g1");
    let h3 = Token::new("H3", "g1");
    let mut h_vers = Vec::new();
    for (i, tok) in [&h1, &h2, &h3].into_iter().enumerate() {
        let out = core
            .execute(&req(
                &format!("reg-h{}", i + 1),
                Action::HolderRegister {
                    token: tok.clone(),
                    registration_ref: format!("reg-{}", i + 1),
                },
            ))
            .await
            .expect("register holder");
        h_vers.push(out.version);
    }

    // Create Alias A1 bound to [H1, H2].
    let a1 = Token::new("A1", "ag1");
    let a1_ver = core
        .execute(&req(
            "create-a1",
            Action::AliasCreate {
                token: a1.clone(),
                bound_sessions: vec![h1.clone(), h2.clone()],
            },
        ))
        .await
        .expect("create alias")
        .version;

    // Verify O(degree) session -> alias edges.
    let h1_aliases = core
        .list_aliases_for_session(&h1, None, 10)
        .await
        .expect("h1 aliases");
    assert_eq!(h1_aliases.aliases, vec![a1.clone()]);

    // Create 3 documents:
    // - doc-1: held by H1, H2
    // - doc-2: held by H1, H2, A1
    // - doc-3: held by H1, H3
    let d1_v = core
        .execute(&req(
            "create-d1",
            Action::Create {
                doc_id: "doc-1".into(),
                holder: Holder::Session(h1.clone()),
                body_bytes: b"doc1".to_vec(),
            },
        ))
        .await
        .expect("create d1")
        .version;
    core.execute(&req(
        "pin-d1-h2",
        Action::Pin {
            doc_id: "doc-1".into(),
            expected: d1_v,
            holder: Holder::Session(h2.clone()),
        },
    ))
    .await
    .expect("pin d1 h2");

    let d2_v = core
        .execute(&req(
            "create-d2",
            Action::Create {
                doc_id: "doc-2".into(),
                holder: Holder::Session(h1.clone()),
                body_bytes: b"doc2".to_vec(),
            },
        ))
        .await
        .expect("create d2")
        .version;
    let d2_v = core
        .execute(&req(
            "pin-d2-h2",
            Action::Pin {
                doc_id: "doc-2".into(),
                expected: d2_v,
                holder: Holder::Session(h2.clone()),
            },
        ))
        .await
        .expect("pin d2 h2")
        .version;
    let d2_v = core
        .execute(&req(
            "pin-d2-a1",
            Action::Pin {
                doc_id: "doc-2".into(),
                expected: d2_v,
                holder: Holder::Alias(a1.clone()),
            },
        ))
        .await
        .expect("pin d2 a1")
        .version;

    let d3_v = core
        .execute(&req(
            "create-d3",
            Action::Create {
                doc_id: "doc-3".into(),
                holder: Holder::Session(h1.clone()),
                body_bytes: b"doc3".to_vec(),
            },
        ))
        .await
        .expect("create d3")
        .version;
    core.execute(&req(
        "pin-d3-h3",
        Action::Pin {
            doc_id: "doc-3".into(),
            expected: d3_v,
            holder: Holder::Session(h3.clone()),
        },
    ))
    .await
    .expect("pin d3 h3");

    // Paginate `list_held_by_holder(H1)` with limit=1 -> collects all 3 docs cleanly.
    let mut h1_docs = BTreeSet::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let p = core
            .list_held_by_holder(&Holder::Session(h1.clone()), cursor, 1)
            .await
            .expect("list H1 page");
        pages += 1;
        for d in p.doc_ids {
            h1_docs.insert(d);
        }
        if !p.truncated {
            break;
        }
        cursor = p.next_cursor;
    }
    assert_eq!(pages, 3);
    assert_eq!(
        h1_docs,
        ["doc-1", "doc-2", "doc-3"]
            .into_iter()
            .map(String::from)
            .collect()
    );

    // Explicit Unpin of H2 from doc-2 atomically retracts H2's edge for doc-2.
    core.execute(&req(
        "unpin-d2-h2",
        Action::Unpin {
            doc_id: "doc-2".into(),
            expected: d2_v,
            holder: Holder::Session(h2.clone()),
            closure_ref: "explicit-unpin-h2".into(),
        },
    ))
    .await
    .expect("unpin d2 h2");

    let h2_held = core
        .list_held_by_holder(&Holder::Session(h2.clone()), None, 10)
        .await
        .expect("list H2");
    assert_eq!(h2_held.doc_ids, vec!["doc-1".to_owned()]);

    // Close H1, then use O(degree) `list_held_by_holder(H1)` to reconcile every doc held by H1!
    core.execute(&req(
        "close-h1",
        Action::HolderClose {
            token: h1.clone(),
            expected: h_vers[0],
            closure_ref: "h1-closed".into(),
        },
    ))
    .await
    .expect("close H1");

    let to_reconcile = core
        .list_held_by_holder(&Holder::Session(h1.clone()), None, 10)
        .await
        .expect("enumerate H1 docs");
    assert_eq!(to_reconcile.doc_ids.len(), 3);

    for doc_id in &to_reconcile.doc_ids {
        let cur_v = core.document(doc_id).await.expect("doc").version;
        let out = core
            .execute(&req(
                &format!("reconcile-after-h1-{doc_id}"),
                Action::Reconcile {
                    doc_id: doc_id.clone(),
                    expected: cur_v,
                },
            ))
            .await
            .expect("reconcile");
        // Every doc still has another open holder (H2, A1, or H3), so NONE may seal!
        assert!(!out.sealed, "{doc_id} sealed prematurely");
    }

    // H1 now has ZERO reverse edges remaining!
    let h1_after = core
        .list_held_by_holder(&Holder::Session(h1.clone()), None, 10)
        .await
        .expect("H1 empty");
    assert!(h1_after.doc_ids.is_empty());

    // Close H2 -> reconcile A1 -> reconcile doc-1 and doc-2 -> both seal & retract all edges!
    core.execute(&req(
        "close-h2",
        Action::HolderClose {
            token: h2.clone(),
            expected: h_vers[1],
            closure_ref: "h2-closed".into(),
        },
    ))
    .await
    .expect("close H2");
    core.execute(&req(
        "reconcile-a1",
        Action::AliasReconcile {
            token: a1.clone(),
            expected: a1_ver,
        },
    ))
    .await
    .expect("reconcile A1");
    assert!(core
        .list_aliases_for_session(&h1, None, 10)
        .await
        .expect("h1 aliases empty")
        .aliases
        .is_empty());

    for doc_id in ["doc-1", "doc-2"] {
        let cur_v = core.document(doc_id).await.expect("doc").version;
        let out = core
            .execute(&req(
                &format!("seal-{doc_id}"),
                Action::Reconcile {
                    doc_id: doc_id.into(),
                    expected: cur_v,
                },
            ))
            .await
            .expect("seal doc");
        assert!(out.sealed, "{doc_id} must seal once all holders closed");
    }
    assert!(core
        .list_held_by_holder(&Holder::Alias(a1), None, 10)
        .await
        .expect("A1 empty")
        .doc_ids
        .is_empty());

    // doc-3 is still held by H3 and remains unsealed!
    assert_eq!(
        core.list_held_by_holder(&Holder::Session(h3), None, 10)
            .await
            .expect("H3 held")
            .doc_ids,
        vec!["doc-3".to_owned()]
    );
    assert!(!core.document("doc-3").await.expect("doc-3").record.value.sealed);
}

#[tokio::test]
async fn explicit_retention_of_idle_and_unknown_unsealed_holds_invariant() {
    let env = TestEnv::start().await;
    let core = env.connect().await;

    let idle_tok = Token::new("idle-session", "g1");
    core.execute(&req(
        "reg-idle",
        Action::HolderRegister {
            token: idle_tok.clone(),
            registration_ref: "idle-reg".into(),
        },
    ))
    .await
    .expect("register idle");

    let payload = b"critical unsealed scratchpad owned by idle session".to_vec();
    let created = core
        .execute(&req(
            "create-idle-doc",
            Action::Create {
                doc_id: "idle-doc".into(),
                holder: Holder::Session(idle_tok.clone()),
                body_bytes: payload.clone(),
            },
        ))
        .await
        .expect("create idle-doc");

    // Simulate idle duration + repeated reconciliations: MUST NEVER expire or seal!
    tokio::time::sleep(Duration::from_millis(75)).await;
    for i in 0..3 {
        let out = core
            .execute(&req(
                &format!("idle-reconcile-{i}"),
                Action::Reconcile {
                    doc_id: "idle-doc".into(),
                    expected: created.version,
                },
            ))
            .await
            .expect("idle reconcile");
        assert!(!out.sealed);
        assert_eq!(out.version, created.version);
    }

    let hydrated = core
        .get_document_with_body("idle-doc")
        .await
        .expect("hydrate idle");
    assert!(!hydrated.snapshot.record.value.sealed);
    assert_eq!(hydrated.body_bytes.as_deref(), Some(payload.as_slice()));

    // Even if the holder record goes missing (UnknownHolder), Reconcile MUST retain the doc unsealed!
    let hk = format!(
        "holder/{}-{}/{}-{}",
        idle_tok.id.len(),
        idle_tok
            .id
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        idle_tok.generation.len(),
        idle_tok
            .generation
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    env.storage
        .remove(DEFAULT_NAMESPACE, hk.as_bytes(), Ack::Flush, ExpectedVersion::Any)
        .expect("simulate missing holder record");
    assert_eq!(core.holder(&idle_tok).await, Err(Error::UnknownHolder));

    let after_unknown = core
        .execute(&req(
            "reconcile-unknown-holder",
            Action::Reconcile {
                doc_id: "idle-doc".into(),
                expected: created.version,
            },
        ))
        .await
        .expect("reconcile with unknown holder");
    assert!(
        !after_unknown.sealed,
        "UnknownHolder MUST NEVER seal or delete an unsealed scratchpad!"
    );
    assert_eq!(
        core.get_document_with_body("idle-doc")
            .await
            .expect("still readable")
            .body_bytes
            .as_deref(),
        Some(payload.as_slice())
    );
}

#[tokio::test]
async fn capacity_refusal_writes_zero_cas_blobs_on_create_and_update() {
    use sha2::{Digest, Sha256};

    let env = TestEnv::start().await;
    let admin = env.connect().await;

    let h = Token::new("cap-holder", "g1");
    admin
        .execute(&req(
            "reg-cap-holder",
            Action::HolderRegister {
                token: h.clone(),
                registration_ref: "cap-reg".into(),
            },
        ))
        .await
        .expect("register holder");

    // 1. Default zero-allowance Capacity refuses Create BEFORE writing any CF_BLOB!
    let zero_client = Client::connect(&env.endpoint()).await.expect("connect");
    let zero_core = ScratchpadsV2::with_default_namespace(zero_client, Capacity::default());

    let create_payload = b"unique-create-payload-must-never-hit-cf-blob".to_vec();
    let create_sha: [u8; 32] = Sha256::digest(&create_payload).into();
    let create_err = zero_core
        .execute(&req(
            "refused-create",
            Action::Create {
                doc_id: "refused-doc".into(),
                holder: Holder::Session(h.clone()),
                body_bytes: create_payload,
            },
        ))
        .await
        .expect_err("default capacity must refuse Create");
    assert_eq!(create_err, Error::Capacity);
    assert!(
        !env.storage
            .has_cas_blob(DEFAULT_NAMESPACE, &create_sha)
            .expect("has_cas_blob"),
        "refused Create leaked CAS blob into CF_BLOB"
    );

    // 2. Create a valid doc with admin, then refuse Update under zero-allowance Capacity BEFORE writing CF_BLOB!
    let created = admin
        .execute(&req(
            "valid-create",
            Action::Create {
                doc_id: "valid-doc".into(),
                holder: Holder::Session(h),
                body_bytes: b"initial".to_vec(),
            },
        ))
        .await
        .expect("valid create");

    let update_payload = b"unique-update-payload-must-never-hit-cf-blob".to_vec();
    let update_sha: [u8; 32] = Sha256::digest(&update_payload).into();
    let update_err = zero_core
        .execute(&req(
            "refused-update",
            Action::Update {
                doc_id: "valid-doc".into(),
                expected: created.version,
                body_bytes: update_payload,
            },
        ))
        .await
        .expect_err("default capacity must refuse Update");
    assert_eq!(update_err, Error::Capacity);
    assert!(
        !env.storage
            .has_cas_blob(DEFAULT_NAMESPACE, &update_sha)
            .expect("has_cas_blob"),
        "refused Update leaked CAS blob into CF_BLOB"
    );
}

async fn stored_len(core: &ScratchpadsV2, doc_id: &str) -> u64 {
    core.client()
        .get(DEFAULT_NAMESPACE, document_key(doc_id).unwrap().as_bytes())
        .await
        .unwrap()
        .unwrap()
        .value
        .len() as u64
}

#[tokio::test]
async fn session_footprint_classifies_holds_and_reclaim_plan_reads_only() {
    let env = TestEnv::start().await;
    let core = env.connect().await;
    let (a, b) = (Token::new("session-a", "g1"), Token::new("session-b", "g1"));
    for (op, token) in [("register-a", &a), ("register-b", &b)] {
        let register = Action::HolderRegister {
            token: token.clone(),
            registration_ref: "registered".into(),
        };
        core.execute(&req(op, register)).await.unwrap();
    }
    let (holder_a, holder_b) = (Holder::Session(a.clone()), Holder::Session(b.clone()));
    let solo_body = vec![7u8; MAX_BODY + 4];
    let create = |doc: &str, body: &[u8]| Action::Create {
        doc_id: doc.into(),
        holder: holder_a.clone(),
        body_bytes: body.to_vec(),
    };
    core.execute(&req("create-solo", create("solo", &solo_body)))
        .await
        .unwrap();
    let shared = core
        .execute(&req("create-shared", create("shared", b"shared")))
        .await
        .unwrap();
    let pin = Action::Pin {
        doc_id: "shared".into(),
        expected: shared.version,
        holder: holder_b.clone(),
    };
    core.execute(&req("pin-shared", pin)).await.unwrap();
    let solo_bytes = solo_body.len() as u64 + stored_len(&core, "solo").await;
    let shared_bytes = 6 + stored_len(&core, "shared").await;

    let active = session_telemetry(&core, &holder_a, u64::MAX).await.unwrap();
    assert_eq!(active.class, RetentionClass::Active);
    assert_eq!(
        active.footprint.active,
        ClassTotals {
            count: 2,
            bytes: solo_bytes + shared_bytes
        }
    );
    assert_eq!(active.footprint.total, active.footprint.active);
    // Enumeration follows encoded document keys, so compare as a set.
    let pads: BTreeSet<_> = active
        .scratchpads
        .iter()
        .map(|p| (p.doc_id.as_str(), p.body_bytes, p.other_open_pins))
        .collect();
    let expected = [("shared", 6, 1), ("solo", MAX_BODY as u64 + 4, 0)];
    assert_eq!(pads, BTreeSet::from(expected));

    // An idle, unfinished holder is labelled idle and is never a reclaim candidate.
    let idle = session_telemetry(&core, &holder_a, 0).await.unwrap();
    assert_eq!(idle.class, RetentionClass::IdleUnfinished);
    assert_eq!(idle.footprint.idle_unfinished, active.footprint.active);
    let open_plan = session_reclaim_plan(&core, &holder_a).await.unwrap();
    assert!(open_plan.dry_run && open_plan.candidates.is_empty());
    assert_eq!(open_plan.retained.total.count, 2);
    assert_eq!(
        session_telemetry(&core, &Holder::Session(Token::new("ghost", "g1")), 0).await,
        Err(Error::UnknownHolder)
    );

    let closing = Action::HolderClose {
        token: a.clone(),
        expected: core.holder(&a).await.unwrap().version,
        closure_ref: "a-done".into(),
    };
    core.execute(&req("close-a", closing)).await.unwrap();
    let before = [
        core.document("solo").await.unwrap(),
        core.document("shared").await.unwrap(),
    ];
    let completed = session_telemetry(&core, &holder_a, 0).await.unwrap();
    assert_eq!(completed.class, RetentionClass::OwnerCompleted);
    assert_eq!(completed.closure_ref.as_deref(), Some("a-done"));
    assert_eq!(completed.footprint.owner_completed.count, 2);
    let sealable: BTreeSet<_> = completed
        .scratchpads
        .iter()
        .map(|p| (p.doc_id.as_str(), p.reconcile_would_seal))
        .collect();
    assert_eq!(
        sealable,
        BTreeSet::from([("shared", false), ("solo", true)])
    );

    let plan = session_reclaim_plan(&core, &holder_a).await.unwrap();
    assert!(plan.dry_run);
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.candidates[0].id, "solo");
    assert_eq!(plan.candidates[0].evidence, "holder-closure:a-done");
    assert_eq!(plan.reclaimable_now_bytes, MAX_BODY as u64 + 4);
    assert_eq!(plan.retained.owner_completed.count, 1);
    assert!(session_reclaim_plan(&core, &holder_b)
        .await
        .unwrap()
        .candidates
        .is_empty());

    // Producing telemetry and plans changed no document and released no body.
    let after = [
        core.document("solo").await.unwrap(),
        core.document("shared").await.unwrap(),
    ];
    assert_eq!(before, after);
    let body = core.get_document_with_body("solo").await.unwrap();
    assert_eq!(body.body_bytes.as_deref(), Some(solo_body.as_slice()));

    // Only the explicit reconcile seals the candidate it named.
    let reconcile = Action::Reconcile {
        doc_id: "solo".into(),
        expected: after[0].version,
    };
    let sealed = core
        .execute(&req("reconcile-solo", reconcile))
        .await
        .unwrap();
    assert!(sealed.sealed);
    let remaining = session_telemetry(&core, &holder_a, 0).await.unwrap();
    assert_eq!(remaining.scratchpads.len(), 1);
    assert_eq!(remaining.scratchpads[0].doc_id, "shared");
}

#[tokio::test]
async fn run_footprint_and_reclaim_plan_offer_only_consumed_payloads_and_change_nothing() {
    use std::fs::{self, File};

    let env = TestEnv::start().await;
    let root = TempDir::new().unwrap();
    let files = TempDir::new().unwrap();
    let open = |run: &'static str, retention_ms| {
        let endpoint = env.endpoint();
        let root = root.path().to_path_buf();
        async move {
            let client = Client::connect(&endpoint).await.unwrap();
            let run = ArtifactRun::new(client, DEFAULT_NAMESPACE, &root, run, "owner").unwrap();
            let policy = RunPolicy {
                disk_budget_bytes: 64,
                artifact_limit: 8,
                retention_ms,
            };
            run.init(policy).await.unwrap();
            run
        }
    };
    let source = |name: &str, bytes: &[u8]| {
        let path = files.path().join(name);
        fs::write(&path, bytes).unwrap();
        File::open(path).unwrap()
    };
    let run_dir = |run: &str| {
        let hash =
            membus_scratchpads::digest(&serde_json::to_vec(&(DEFAULT_NAMESPACE, run)).unwrap());
        root.path().join(hash)
    };

    let run = open("loop", 0).await;
    run.publish("consumed", source("c", b"0123456789"))
        .await
        .unwrap();
    run.publish("unfinished", source("u", b"abcd"))
        .await
        .unwrap();
    run.consume("consumed", "receiver/1").await.unwrap();
    let directory = run_dir("loop");
    fs::write(directory.join("stray"), b"xyz").unwrap();
    let lock_bytes = fs::metadata(directory.join(".lock")).unwrap().len();

    let active = run.footprint(u64::MAX, 0).await.unwrap();
    assert_eq!(active.footprint.active, ClassTotals { count: 1, bytes: 4 });
    assert_eq!(active.footprint.idle_unfinished, ClassTotals::default());
    assert_eq!(
        active.footprint.owner_completed,
        ClassTotals {
            count: 1,
            bytes: 10
        }
    );
    assert_eq!(active.usage.charged_bytes, active.footprint.total.bytes);
    assert_eq!(
        active.directory,
        DirectoryFootprint {
            file_count: 4,
            file_bytes: 10 + 4 + 3 + lock_bytes,
            untracked_entries: 1,
            untracked_bytes: 3,
            missing_payloads: 0,
        }
    );
    assert_eq!(active.watermark.level, WatermarkLevel::Ok);
    let idle = run.footprint(0, u64::MAX).await.unwrap();
    assert_eq!(
        idle.footprint.idle_unfinished,
        ClassTotals { count: 1, bytes: 4 }
    );
    assert_eq!(idle.watermark.level, WatermarkLevel::Warning);

    let plan = run.reclaim_plan(0).await.unwrap();
    assert!(plan.dry_run);
    let offered: Vec<_> = plan
        .candidates
        .iter()
        .map(|c| (c.id.as_str(), c.bytes, c.evidence.as_str(), c.eligible_now))
        .collect();
    assert_eq!(offered, [("consumed", 10, "consumption:receiver/1", true)]);
    assert_eq!(
        (plan.reclaimable_now_bytes, plan.reclaimable_later_bytes),
        (10, 0)
    );
    assert_eq!(plan.retained.total, ClassTotals { count: 1, bytes: 4 });
    assert!(plan.watermark.is_some());

    // The dry run unlinked nothing and kept the budget charged.
    let unchanged = run.footprint(u64::MAX, 0).await.unwrap();
    assert_eq!(
        (unchanged.footprint, unchanged.directory, unchanged.usage),
        (active.footprint, active.directory, active.usage)
    );

    // An explicit reap releases exactly what the plan offered and keeps the rest.
    assert_eq!(
        run.reap().await.unwrap().released_bytes,
        plan.reclaimable_now_bytes
    );
    let reaped = run.footprint(0, 0).await.unwrap();
    assert_eq!(reaped.tombstones, 1);
    assert_eq!(reaped.footprint.owner_completed, ClassTotals::default());
    assert_eq!(
        reaped.footprint.idle_unfinished,
        ClassTotals { count: 1, bytes: 4 }
    );
    assert_eq!(reaped.directory.untracked_bytes, 3);
    assert!(run.reclaim_plan(0).await.unwrap().candidates.is_empty());

    // A consumption inside its retention window is offered only for later.
    let later = open("loop-later", 3_600_000).await;
    later.publish("held", source("h", b"12345")).await.unwrap();
    later.publish("gone", source("g", b"67")).await.unwrap();
    later.consume("held", "receiver/2").await.unwrap();
    let gone = run_dir("loop-later").join(membus_scratchpads::digest(b"gone"));
    fs::remove_file(gone).unwrap();
    let plan = later.reclaim_plan(0).await.unwrap();
    assert_eq!(
        (plan.reclaimable_now_bytes, plan.reclaimable_later_bytes),
        (0, 5)
    );
    assert!(!plan.candidates[0].eligible_now);
    let observed = later.footprint(0, 0).await.unwrap();
    assert_eq!(observed.directory.missing_payloads, 1);
    assert_eq!(later.reap().await.unwrap(), ReapResult::default());
}

#[test]
fn telemetry_cli_reports_watermark_advisory_without_failing() {
    use std::process::Command;

    let dir = TempDir::new().unwrap();
    let invoke = |warn: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_scratch"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        command
            .args(["disk-watermark", "--path"])
            .arg(dir.path())
            .args(["--warn-free-bytes", warn])
            .output()
            .unwrap()
    };
    let low = invoke(&u64::MAX.to_string());
    assert!(low.status.success(), "{low:?}");
    assert!(String::from_utf8_lossy(&low.stderr).starts_with("advisory: "));
    let advisory: WatermarkAdvisory = serde_json::from_slice(&low.stdout).unwrap();
    assert_eq!(advisory.level, WatermarkLevel::Warning);
    let fine = invoke("0");
    assert!(fine.status.success() && fine.stderr.is_empty(), "{fine:?}");
    let advisory: WatermarkAdvisory = serde_json::from_slice(&fine.stdout).unwrap();
    assert_eq!(advisory.level, WatermarkLevel::Ok);
    assert_eq!(advisory.warn_below_bytes, 0);
}

/// Drive letter of the volume holding `path`, matching how profiles name volumes.
fn volume_name(path: &std::path::Path) -> String {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let resolved = path.canonicalize().unwrap();
        if let Some(Component::Prefix(prefix)) = resolved.components().next() {
            if let Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) = prefix.kind() {
                return (drive.to_ascii_uppercase() as char).to_string();
            }
        }
    }
    let _ = path;
    "D".into()
}

/// A storage-watermarks profile listing a valid >=700 GB scratchpads volume plus the volume
/// holding `path`, alerting below `alert`.
fn watermark_profile(path: &std::path::Path, alert: u64) -> String {
    let volume = volume_name(path);
    let scratch_vol = if volume == "Z" { "Y" } else { "Z" };
    serde_json::json!({
        "format": "oulipoly-membus-storage-watermarks/1",
        "membus_scratchpads": {
            "repository": "membus-scratchpads",
            "commit": "9c51736a0000000000000000000000000000beef"
        },
        "volumes": {
            scratch_vol: {
                "tier": "hot",
                "free_space": {
                    "notice_below_bytes": 1_000_000_000_000u64,
                    "alert_below_bytes": 700_000_000_000u64,
                    "critical_below_bytes": 400_000_000_000u64
                },
                "wear": {
                    "rated_tbw": 2400,
                    "service_life_years": 5,
                    "daily_write_budget_gb": 1300,
                    "percentage_used_notice": 70,
                    "percentage_used_alert": 85
                }
            },
            volume: {
                "tier": "cold",
                "free_space": {
                    "notice_below_bytes": alert.saturating_add(1),
                    "alert_below_bytes": alert,
                    "critical_below_bytes": alert - 1
                },
                "wear": {
                    "rated_tbw": 2880,
                    "service_life_years": 5,
                    "daily_write_budget_gb": 400,
                    "percentage_used_notice": 70,
                    "percentage_used_alert": 85
                }
            }
        },
        "scratchpads": { "volume": scratch_vol, "root": "${MEMBUS_SCRATCHPAD_ROOT}" }
    })
    .to_string()
}

fn disk_watermark_cli(
    path: &std::path::Path,
    flags: &[&std::ffi::OsStr],
    env_profile: Option<&std::path::Path>,
) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_scratch"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    command.env_remove("MEMBUS_STORAGE_WATERMARKS");
    if let Some(profile) = env_profile {
        command.env("MEMBUS_STORAGE_WATERMARKS", profile);
    }
    command
        .args(["disk-watermark", "--path"])
        .arg(path)
        .args(flags)
        .output()
        .unwrap()
}

#[test]
fn disk_watermark_cli_follows_edits_to_the_storage_profile() {
    let dir = TempDir::new().unwrap();
    let profile = dir.path().join("membus-storage-watermarks.json");
    let config: [&std::ffi::OsStr; 2] = ["--watermark-config".as_ref(), profile.as_os_str()];

    std::fs::write(&profile, watermark_profile(dir.path(), u64::MAX - 1)).unwrap();
    let low = disk_watermark_cli(dir.path(), &config, None);
    assert!(low.status.success(), "{low:?}");
    assert!(String::from_utf8_lossy(&low.stderr).starts_with("advisory: "));
    let advisory: WatermarkAdvisory = serde_json::from_slice(&low.stdout).unwrap();
    assert_eq!(advisory.level, WatermarkLevel::Warning);
    assert_eq!(advisory.warn_below_bytes, u64::MAX - 1);

    // The same binary picks up a lowered alert threshold from the edited profile.
    std::fs::write(&profile, watermark_profile(dir.path(), 2)).unwrap();
    let fine = disk_watermark_cli(dir.path(), &config, None);
    assert!(fine.status.success() && fine.stderr.is_empty(), "{fine:?}");
    let advisory: WatermarkAdvisory = serde_json::from_slice(&fine.stdout).unwrap();
    assert_eq!(advisory.level, WatermarkLevel::Ok);
    assert_eq!(advisory.warn_below_bytes, 2);

    // The environment variable names the profile when no flag does.
    let from_env = disk_watermark_cli(dir.path(), &[], Some(&profile));
    assert!(from_env.status.success(), "{from_env:?}");
    let advisory: WatermarkAdvisory = serde_json::from_slice(&from_env.stdout).unwrap();
    assert_eq!(advisory.warn_below_bytes, 2);
}

#[test]
fn disk_watermark_cli_fails_closed_on_unusable_profiles() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("absent.json");
    let corrupt = dir.path().join("corrupt.json");
    std::fs::write(&corrupt, "{\"format\": ").unwrap();
    let inverted = dir.path().join("inverted.json");
    let mut value: serde_json::Value =
        serde_json::from_str(&watermark_profile(dir.path(), 1_000)).unwrap();
    let volume = volume_name(dir.path());
    value["volumes"][&volume]["free_space"]["critical_below_bytes"] = 5_000.into();
    std::fs::write(&inverted, value.to_string()).unwrap();

    for profile in [&missing, &corrupt, &inverted] {
        let flags: [&std::ffi::OsStr; 2] = ["--watermark-config".as_ref(), profile.as_os_str()];
        for output in [
            disk_watermark_cli(dir.path(), &flags, None),
            disk_watermark_cli(dir.path(), &[], Some(profile)),
        ] {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(output.stdout.is_empty(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("storage watermarks"),
                "{output:?}"
            );
        }
    }

    // An explicit floor and an explicit profile are ambiguous together.
    let both = disk_watermark_cli(
        dir.path(),
        &[
            "--watermark-config".as_ref(),
            corrupt.as_os_str(),
            "--warn-free-bytes".as_ref(),
            "0".as_ref(),
        ],
        None,
    );
    assert_eq!(both.status.code(), Some(2), "{both:?}");
    assert!(both.stdout.is_empty());
}

#[test]
fn disk_watermark_cli_uses_built_in_thresholds_only_when_unconfigured() {
    let dir = TempDir::new().unwrap();
    let output = disk_watermark_cli(dir.path(), &[], None);
    assert!(output.status.success(), "{output:?}");
    let advisory: WatermarkAdvisory = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        advisory.warn_below_bytes,
        membus_scratchpads::watermark_policy::BUILT_IN_FREE_SPACE.alert_below_bytes
    );
    assert_eq!(advisory.warn_below_bytes, 700_000_000_000);
}

#[test]
fn disk_watermark_cli_rejects_producer_forbidden_mutations() {
    let dir = TempDir::new().unwrap();
    let volume = volume_name(dir.path());
    let base: serde_json::Value =
        serde_json::from_str(&watermark_profile(dir.path(), 1_000_000_000_000)).unwrap();
    let scratch_vol = base["scratchpads"]["volume"].as_str().unwrap().to_owned();

    type ProfileMutation = (&'static str, fn(&mut serde_json::Value, &str, &str));
    let mutations: [ProfileMutation; 4] = [
        ("critical-zero.json", |v, volume, _| {
            v["volumes"][volume]["free_space"] = serde_json::json!({
                "notice_below_bytes": 2,
                "alert_below_bytes": 1,
                "critical_below_bytes": 0,
            });
        }),
        ("endurance-overrun.json", |v, _, scratch_vol| {
            v["volumes"][scratch_vol]["wear"]["rated_tbw"] = 1.into();
        }),
        ("service-life-over-10.json", |v, _, scratch_vol| {
            v["volumes"][scratch_vol]["wear"]["service_life_years"] = 11.into();
        }),
        ("scratch-alert-below-700gb.json", |v, _, scratch_vol| {
            v["volumes"][scratch_vol]["free_space"] = serde_json::json!({
                "notice_below_bytes": 1_000_000_000_000u64,
                "alert_below_bytes": 2u64,
                "critical_below_bytes": 1u64,
            });
        }),
    ];

    for (name, mutate) in mutations {
        let mut mutated = base.clone();
        mutate(&mut mutated, &volume, &scratch_vol);
        let path = dir.path().join(name);
        std::fs::write(&path, mutated.to_string()).unwrap();
        let flags: [&std::ffi::OsStr; 2] = ["--watermark-config".as_ref(), path.as_os_str()];
        let out = disk_watermark_cli(dir.path(), &flags, None);
        assert_eq!(out.status.code(), Some(1), "expected rejection for {name}: {out:?}");
        assert!(out.stdout.is_empty(), "{name}");
    }
}

#[tokio::test]
async fn replay_after_seal_cross_owner_attribution_and_update_receipt_footprint() {
    let env = TestEnv::start().await;
    let core = env.connect().await;

    let alice_tok = Token::new("alice-session", "g1");
    let alice_holder = Holder::Session(alice_tok.clone());
    core.execute(&Request {
        op_id: "reg-alice".into(),
        caller: "alice".into(),
        action: Action::HolderRegister {
            token: alice_tok.clone(),
            registration_ref: "alice-reg".into(),
        },
    })
    .await
    .unwrap();

    // Cross-owner attachment: mallory creates a document held by alice's open session.
    let create_req = Request {
        op_id: "mallory-create".into(),
        caller: "mallory".into(),
        action: Action::Create {
            doc_id: "shared-note".into(),
            holder: alice_holder.clone(),
            body_bytes: b"v1".to_vec(),
        },
    };
    let created = core.execute(&create_req).await.unwrap();
    // Mallory cannot unpin alice's holder.
    assert_eq!(
        core.execute(&Request {
            op_id: "mallory-unpin".into(),
            caller: "mallory".into(),
            action: Action::Unpin {
                doc_id: "shared-note".into(),
                expected: created.version,
                holder: alice_holder.clone(),
                closure_ref: "unauthorized".into(),
            },
        })
        .await,
        Err(Error::Unauthorized)
    );

    // Two updates produce two permanent per-document receipts counted in telemetry.
    let u1_req = Request {
        op_id: "upd-1".into(),
        caller: "mallory".into(),
        action: Action::Update {
            doc_id: "shared-note".into(),
            expected: created.version,
            body_bytes: b"second-body".to_vec(),
        },
    };
    let u1 = core.execute(&u1_req).await.unwrap();
    let u2 = core
        .execute(&Request {
            op_id: "upd-2".into(),
            caller: "mallory".into(),
            action: Action::Update {
                doc_id: "shared-note".into(),
                expected: u1.version,
                body_bytes: b"third-body".to_vec(),
            },
        })
        .await
        .unwrap();

    let telemetry = session_telemetry(&core, &alice_holder, u64::MAX)
        .await
        .unwrap();
    assert_eq!(telemetry.scratchpads.len(), 1);
    let pad = &telemetry.scratchpads[0];
    assert_eq!(pad.doc_id, "shared-note");
    assert_eq!(pad.owner_claim, "mallory");
    assert_eq!(pad.update_receipts, 2);
    assert_eq!(pad.update_receipt_bytes, 128);
    assert_eq!(
        telemetry.footprint.total.bytes,
        pad.body_bytes + pad.metadata_bytes + pad.update_receipt_bytes
    );

    // Close alice's holder and seal the document; both Create and Update replays succeed with sealed=true.
    let hv = core.holder(&alice_tok).await.unwrap().version;
    core.execute(&Request {
        op_id: "close-alice".into(),
        caller: "alice".into(),
        action: Action::HolderClose {
            token: alice_tok,
            expected: hv,
            closure_ref: "alice-done".into(),
        },
    })
    .await
    .unwrap();
    let sealed = core
        .execute(&Request {
            op_id: "seal-shared".into(),
            caller: "reconciler".into(),
            action: Action::Reconcile {
                doc_id: "shared-note".into(),
                expected: u2.version,
            },
        })
        .await
        .unwrap();
    assert!(sealed.sealed);

    let replayed_create = core.execute(&create_req).await.unwrap();
    assert_eq!(replayed_create.version, sealed.version);
    assert!(replayed_create.sealed);
    let replayed_u1 = core.execute(&u1_req).await.unwrap();
    assert_eq!(replayed_u1.version, u1.version);
    assert!(replayed_u1.sealed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_snapshot_enumeration_succeeds_past_64_and_256_under_unrelated_namespace_writes() {
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};

    let env = TestEnv::start().await;
    let core = env.connect().await;
    let tok = Token::new("high-degree", "g1");
    let holder = Holder::Session(tok.clone());
    core.execute(&req(
        "reg-high-degree",
        Action::HolderRegister {
            token: tok.clone(),
            registration_ref: "reg".into(),
        },
    ))
    .await
    .unwrap();

    // 300 held documents spans multiple CLI (64) and telemetry (256) pages.
    let doc_count = 300usize;
    let mut expected_ids = BTreeSet::new();
    for i in 0..doc_count {
        let doc_id = format!("doc-{i:04}");
        core.execute(&req(
            &format!("create-{i:04}"),
            Action::Create {
                doc_id: doc_id.clone(),
                holder: holder.clone(),
                body_bytes: b"x".to_vec(),
            },
        ))
        .await
        .unwrap();
        expected_ids.insert(doc_id);
    }

    // Background writer continuously advances the global published_seq in an unrelated namespace.
    let stop = Arc::new(AtomicBool::new(false));
    let bg_stop = Arc::clone(&stop);
    let bg_client = Client::connect(&env.endpoint()).await.unwrap();
    let writer = tokio::spawn(async move {
        let mut n = 0u64;
        while !bg_stop.load(Ordering::Relaxed) {
            let key = format!("noise/{n}");
            let _ = bg_client
                .put("unrelated-ns", key.as_bytes(), b"v", Ack::Flush)
                .await;
            n += 1;
        }
        n
    });

    // Multi-page enumeration, telemetry, and reclaim plan complete with zero Conflict errors.
    let all = core.list_all_held_by_holder(&holder).await.unwrap();
    assert!(!all.truncated);
    assert!(all.next_cursor.is_none());
    assert_eq!(all.doc_ids.iter().cloned().collect::<BTreeSet<_>>(), expected_ids);

    let telemetry = session_telemetry(&core, &holder, u64::MAX).await.unwrap();
    assert_eq!(telemetry.scratchpads.len(), doc_count);
    let plan = session_reclaim_plan(&core, &holder).await.unwrap();
    assert_eq!(plan.retained.total.count, doc_count as u64);

    // CLI `scratch held-by` drains all 300 documents in one invocation with truncated=false.
    let Endpoint::Tcp(address) = env.endpoint() else {
        panic!("expected tcp endpoint");
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratch"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd
        .args([
            "held-by",
            "--holder-session",
            "high-degree",
            "g1",
            "--endpoint",
            &format!("tcp://{address}"),
            "--contract-digest",
            &membus_scratchpads::v2_resident::contract_v2_digest(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let page: membus_scratchpads::v2_resident::HeldDocPage =
        serde_json::from_slice(&out.stdout).unwrap();
    assert!(!page.truncated);
    assert!(page.next_cursor.is_none());
    assert_eq!(
        page.doc_ids.into_iter().collect::<BTreeSet<_>>(),
        expected_ids
    );

    stop.store(true, Ordering::Relaxed);
    let writes = writer.await.unwrap();
    assert!(writes > 0, "background writer must advance global seq during test");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_contract_v2_and_status_reads_metadata_without_hydrating_body() {
    use std::process::Command;

    let env = TestEnv::start().await;
    let core = env.connect().await;
    let tok = Token::new("stat-holder", "g1");
    core.execute(&req(
        "reg-stat",
        Action::HolderRegister {
            token: tok.clone(),
            registration_ref: "reg".into(),
        },
    ))
    .await
    .unwrap();
    core.execute(&req(
        "create-stat",
        Action::Create {
            doc_id: "stat-doc".into(),
            holder: Holder::Session(tok),
            body_bytes: b"secret-body-bytes".to_vec(),
        },
    ))
    .await
    .unwrap();

    let mut contract_cmd = Command::new(env!("CARGO_BIN_EXE_scratch"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        contract_cmd.creation_flags(0x0800_0000);
    }
    let contract_out = contract_cmd.args(["contract", "--v2"]).output().unwrap();
    assert!(contract_out.status.success(), "{contract_out:?}");
    let expected_line = format!(
        "{} {}",
        membus_scratchpads::v2_resident::PROTOCOL_V2,
        membus_scratchpads::v2_resident::contract_v2_digest()
    );
    assert_eq!(String::from_utf8_lossy(&contract_out.stdout).trim(), expected_line);

    let Endpoint::Tcp(address) = env.endpoint() else {
        panic!("expected tcp endpoint");
    };
    let mut status_cmd = Command::new(env!("CARGO_BIN_EXE_scratch"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        status_cmd.creation_flags(0x0800_0000);
    }
    let status_out = status_cmd
        .args([
            "status",
            "stat-doc",
            "--endpoint",
            &format!("tcp://{address}"),
            "--contract-digest",
            &membus_scratchpads::v2_resident::contract_v2_digest(),
        ])
        .output()
        .unwrap();
    assert!(status_out.status.success(), "{status_out:?}");
    let status: membus_scratchpads::v2_resident::DocumentStatus =
        serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status.snapshot.record.value.doc_id, "stat-doc");
    assert_eq!(status.snapshot.record.value.body_len, 17);
    assert!(status.stat.stored_bytes > 0);
}
