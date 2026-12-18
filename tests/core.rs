use membus_scratchpads::*;
mod common;
use common::{associations_match, expected_pin};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct State {
    next: u64,
    map: BTreeMap<String, (u64, Vec<u8>)>,
    writes: usize,
}
#[derive(Clone, Default)]
struct Memory {
    state: Arc<Mutex<State>>,
    fail_after_doc: bool,
    fail_postcheck: bool,
    close_after_doc: Option<Token>,
    close_before_alias: Option<Token>,
    close_after_alias: Option<Token>,
    fail_after_alias: bool,
}
fn close_fixture_token(s: &mut State, token: Token) {
    let hk = s.map.iter().find_map(|(k, (_, b))| {
        if !k.starts_with("holder/") { return None; }
        let r: Record<SessionHolder> = serde_json::from_slice(b).unwrap();
        (r.value.token == token).then_some(k.clone())
    }).unwrap();
    let mut r: Record<SessionHolder> = serde_json::from_slice(&s.map[&hk].1).unwrap();
    r.value.closure_ref = Some("located-owner-retirement".into()); r.revision += 1;
    s.next += 1; let n = s.next;
    s.map.insert(hk, (n, serde_json::to_vec(&r).unwrap()));
}
impl Backend for Memory {
    fn get(&mut self, k: &str) -> Result<Option<(u64, Vec<u8>)>> {
        if self.fail_postcheck
            && k.starts_with("holder/")
            && self
                .state
                .lock()
                .unwrap()
                .map
                .keys()
                .any(|k| k.starts_with("doc/"))
        {
            self.fail_postcheck = false;
            return Err(Error::Unavailable("injected postcheck outage".into()));
        }
        Ok(self.state.lock().unwrap().map.get(k).cloned())
    }
    fn cas(&mut self, k: &str, expected: u64, bytes: &[u8], _op: &str) -> Result<u64> {
        let mut s = self.state.lock().unwrap();
        if k.starts_with("alias/") {
            if let Some(t) = self.close_before_alias.take() { close_fixture_token(&mut s, t); }
        }
        if s.map.get(k).map_or(0, |v| v.0) != expected {
            return Err(Error::Conflict);
        }
        s.next += 1;
        let n = s.next;
        s.writes += 1;
        s.map.insert(k.into(), (n, bytes.to_vec()));
        if k.starts_with("alias/") {
            if let Some(t) = self.close_after_alias.take() { close_fixture_token(&mut s, t); }
            if self.fail_after_alias { self.fail_after_alias = false; return Err(Error::Uncertain("alias committed reply lost".into())); }
        }
        if k.starts_with("doc/") {
            if let Some(t) = self.close_after_doc.take() {
                let hk = s
                    .map
                    .keys()
                    .find(|k| {
                        k.starts_with("holder/")
                            && k.ends_with(&format!(
                                "{}-{}",
                                t.generation.len(),
                                t.generation
                                    .as_bytes()
                                    .iter()
                                    .map(|b| format!("{b:02x}"))
                                    .collect::<String>()
                            ))
                    })
                    .unwrap()
                    .clone();
                let mut r: Record<SessionHolder> = serde_json::from_slice(&s.map[&hk].1).unwrap();
                assert_eq!(r.value.token, t);
                r.value.closure_ref = Some("located-owner-retirement".into());
                r.revision += 1;
                s.next += 1;
                let hn = s.next;
                s.map.insert(hk, (hn, serde_json::to_vec(&r).unwrap()));
            }
            if self.fail_after_doc {
                self.fail_after_doc = false;
                return Err(Error::Uncertain("committed reply lost".into()));
            }
        }
        Ok(n)
    }
}
fn budget() -> Capacity {
    Capacity::owned_pilot(64 * 1048576, 64 * 1048576, 4096)
}
fn core(m: Memory) -> Core<Memory> {
    Core::new(m, budget(), &contract_digest()).unwrap()
}
fn req(id: &str, caller: &str, action: Action) -> Request {
    Request {
        op_id: id.into(),
        caller: caller.into(),
        action,
    }
}
fn register(c: &mut Core<Memory>, t: &Token, who: &str) -> u64 {
    c.execute(&req(
        &format!("register-{}-{}", t.id, t.generation),
        who,
        Action::HolderRegister {
            token: t.clone(),
            registration_ref: "explicit-registration".into(),
        },
    ))
    .unwrap()
    .version
}
fn close(c: &mut Core<Memory>, t: &Token, who: &str) {
    let expected = c.holder(t).unwrap().version;
    c.execute(&req(
        &format!("close-{}-{}", t.id, t.generation),
        who,
        Action::HolderClose {
            token: t.clone(),
            expected,
            closure_ref: "owner:finished-act".into(),
        },
    ))
    .unwrap();
}
fn create(c: &mut Core<Memory>, id: &str, h: Holder) -> u64 {
    c.execute(&req(
        &format!("create-{id}"),
        "owner",
        Action::Create {
            doc_id: id.into(),
            holder: h,
            body_bytes: b"held note".to_vec(),
        },
    ))
    .unwrap()
    .version
}
fn reconcile(c: &mut Core<Memory>, id: &str, op: &str) -> Outcome {
    let expected = c.document(id).unwrap().version;
    c.execute(&req(
        op,
        "reconciler",
        Action::Reconcile {
            doc_id: id.into(),
            expected,
        },
    ))
    .unwrap()
}
#[test]
fn exact_closure_seals_without_reuse_and_get_never_writes() {
    let mut c = core(Memory::default());
    let t = Token::new("session/utf8-é", "generation-a");
    register(&mut c, &t, "owner");
    create(&mut c, "D", Holder::Session(t.clone()));
    let before = c.backend.state.lock().unwrap().writes;
    for _ in 0..8 {
        assert_eq!(
            c.document("D").unwrap().record.value.body_bytes,
            Some(b"held note".to_vec())
        );
    }
    assert_eq!(before, c.backend.state.lock().unwrap().writes);
    // Neither wall-clock age nor process membership is an input to any core operation.
    assert!(!reconcile(&mut c, "D", "unknown-liveness-is-not-close").sealed);
    close(&mut c, &t, "owner");
    assert!(reconcile(&mut c, "D", "capture-close").sealed);
    let sealed = c.document("D").unwrap();
    assert!(sealed.record.value.body_bytes.is_none());
    assert!(reconcile(&mut c, "D", "duplicate-event").sealed);
    assert_eq!(
        c.execute(&req(
            "recreate",
            "owner",
            Action::Create {
                doc_id: "D".into(),
                holder: Holder::Session(t),
                body_bytes: vec![]
            }
        )),
        Err(Error::DocumentGone)
    );
}
#[test]
fn alias_a_b_lifetime_new_generation_and_independent_pin() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1");
    let b = Token::new("B", "1");
    register(&mut c, &a, "owner");
    register(&mut c, &b, "other");
    let alias = Token::new("display-label", "old");
    c.execute(&req(
        "alias-create",
        "scope",
        Action::AliasCreate {
            token: alias.clone(),
            bound_sessions: vec![a.clone(), b.clone()],
        },
    ))
    .unwrap();
    create(&mut c, "D", Holder::Alias(alias.clone()));
    close(&mut c, &a, "owner");
    let av = c.alias(&alias).unwrap().version;
    c.execute(&req(
        "reconcile-alias-a",
        "reconciler",
        Action::AliasReconcile {
            token: alias.clone(),
            expected: av,
        },
    ))
    .unwrap();
    assert!(c.alias(&alias).unwrap().record.value.closure_ref.is_none());
    assert!(!reconcile(&mut c, "D", "after-a").sealed);
    close(&mut c, &b, "other");
    let av = c.alias(&alias).unwrap().version;
    c.execute(&req(
        "reconcile-alias-b",
        "reconciler",
        Action::AliasReconcile {
            token: alias.clone(),
            expected: av,
        },
    ))
    .unwrap();
    assert!(reconcile(&mut c, "D", "after-b").sealed);
    // Reusing a presentation ID with another generation cannot reuse the old holder lifetime.
    let fresh = Token::new("A", "2");
    register(&mut c, &fresh, "owner");
    let newalias = Token::new("display-label", "new");
    c.execute(&req(
        "new-alias",
        "scope",
        Action::AliasCreate {
            token: newalias.clone(),
            bound_sessions: vec![fresh.clone()],
        },
    ))
    .unwrap();
    let v = create(&mut c, "new-D", Holder::Alias(newalias.clone()));
    c.execute(&req(
        "independent",
        "owner",
        Action::Pin {
            doc_id: "new-D".into(),
            expected: v,
            holder: Holder::Session(fresh.clone()),
        },
    ))
    .unwrap();
    let av = c.alias(&newalias).unwrap().version;
    c.execute(&req(
        "final-unbind",
        "scope",
        Action::AliasUnbind {
            token: newalias,
            expected: av,
            session: fresh,
            closure_ref: "explicit-unbind".into(),
        },
    ))
    .unwrap();
    assert!(!reconcile(&mut c, "new-D", "old-event-and-new-alias-close").sealed);
}
#[test]
fn unknown_exact_token_retains_existing_data_and_refuses_new_pin() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1");
    register(&mut c, &a, "owner");
    create(&mut c, "D", Holder::Session(a.clone()));
    let hk = c
        .backend
        .state
        .lock()
        .unwrap()
        .map
        .keys()
        .find(|k| k.starts_with("holder/"))
        .unwrap()
        .clone();
    c.backend.state.lock().unwrap().map.remove(&hk);
    assert!(!reconcile(&mut c, "D", "missing-membership").sealed);
    assert!(c.document("D").unwrap().record.value.body_bytes.is_some());
    let expected = c.document("D").unwrap().version;
    assert_eq!(
        c.execute(&req(
            "missing-pin",
            "owner",
            Action::Pin {
                doc_id: "D".into(),
                expected,
                holder: Holder::Session(Token::new("A", "old"))
            }
        )),
        Err(Error::UnknownHolder)
    );
}
#[test]
fn unrelated_caller_cannot_unpin_or_close_another_owners_holder_or_alias() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1");
    let hv = register(&mut c, &a, "other");
    let dv = create(&mut c, "D", Holder::Session(a.clone()));
    assert_eq!(
        c.execute(&req(
            "bad-unpin",
            "owner",
            Action::Unpin {
                doc_id: "D".into(),
                expected: dv,
                holder: Holder::Session(a.clone()),
                closure_ref: "fake".into()
            }
        )),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        c.execute(&req(
            "bad-close",
            "owner",
            Action::HolderClose {
                token: a.clone(),
                expected: hv,
                closure_ref: "fake".into()
            }
        )),
        Err(Error::Unauthorized)
    );
    let alias = Token::new("share", "1");
    let av = c
        .execute(&req(
            "alias",
            "scope",
            Action::AliasCreate {
                token: alias.clone(),
                bound_sessions: vec![a],
            },
        ))
        .unwrap()
        .version;
    assert_eq!(
        c.execute(&req(
            "bad-alias-close",
            "owner",
            Action::AliasClose {
                token: alias,
                expected: av,
                closure_ref: "fake".into()
            }
        )),
        Err(Error::Unauthorized)
    );
}
#[test]
fn postcheck_closes_racing_pin_before_reporting_holder_closed_and_retains_body() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1");
    register(&mut c, &a, "owner");
    c.backend.close_after_doc = Some(a.clone());
    let r = req(
        "create-race",
        "owner",
        Action::Create {
            doc_id: "D".into(),
            holder: Holder::Session(a),
            body_bytes: b"retain".to_vec(),
        },
    );
    assert_eq!(c.execute(&r), Err(Error::CreationUncertainClosed));
    let d = c.document("D").unwrap().record.value;
    assert!(d.body_bytes.is_some());
    assert!(d.pins[0].closure_ref.is_some());
    assert!(reconcile(&mut c, "D", "later-explicit-reconcile").sealed);
}
#[test]
fn lost_reply_and_postcheck_interruption_resume_from_fixed_intent_without_reapplying() {
    for fail_after in [true, false] {
        let mut c = core(Memory::default());
        let a = Token::new("A", "1");
        register(&mut c, &a, "owner");
        c.backend.fail_after_doc = fail_after;
        c.backend.fail_postcheck = !fail_after;
        let r = req(
            "same-op",
            "owner",
            Action::Create {
                doc_id: "D".into(),
                holder: Holder::Session(a.clone()),
                body_bytes: b"opaque".to_vec(),
            },
        );
        assert!(matches!(c.execute(&r), Err(Error::Uncertain(_))));
        let dv = c.document("D").unwrap().version;
        assert!(!c.intent("same-op").unwrap().record.value.completed);
        let m = c.backend.clone();
        let mut restarted = core(m);
        assert_eq!(restarted.execute(&r).unwrap().version, dv);
        assert!(restarted.intent("same-op").unwrap().record.value.completed);
        assert_eq!(
            restarted.document("D").unwrap().record.value.body_revision,
            1
        );
        let mut different = r.clone();
        different.caller = "impostor".into();
        assert_eq!(restarted.execute(&different), Err(Error::OperationMismatch));
    }
}
#[test]
fn closure_during_interrupted_pin_is_repaired_from_exact_known_intent() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1");
    register(&mut c, &a, "owner");
    c.backend.fail_after_doc = true;
    let r = req(
        "interrupted",
        "owner",
        Action::Create {
            doc_id: "D".into(),
            holder: Holder::Session(a.clone()),
            body_bytes: b"retain".to_vec(),
        },
    );
    assert!(matches!(c.execute(&r), Err(Error::Uncertain(_))));
    close(&mut c, &a, "owner");
    let pending = c.intent("interrupted").unwrap().record.value.request;
    assert_eq!(c.execute(&pending), Err(Error::CreationUncertainClosed));
    assert!(c.document("D").unwrap().record.value.body_bytes.is_some());
    assert!(reconcile(&mut c, "D", "finish").sealed);
}
#[test]
fn seal_races_pin_or_update_through_expected_revision() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1");
    let b = Token::new("B", "1");
    register(&mut c, &a, "owner");
    register(&mut c, &b, "owner");
    let old = create(&mut c, "D", Holder::Session(a.clone()));
    close(&mut c, &a, "owner");
    c.execute(&req(
        "pin-wins",
        "owner",
        Action::Pin {
            doc_id: "D".into(),
            expected: old,
            holder: Holder::Session(b.clone()),
        },
    ))
    .unwrap();
    assert_eq!(
        c.execute(&req(
            "stale-seal",
            "reconciler",
            Action::Reconcile {
                doc_id: "D".into(),
                expected: old
            }
        )),
        Err(Error::Conflict)
    );
    assert!(!reconcile(&mut c, "D", "fresh-reconcile").sealed);
    close(&mut c, &b, "owner");
    let before = c.document("D").unwrap().version;
    assert!(reconcile(&mut c, "D", "seal-wins").sealed);
    assert!(matches!(
        c.execute(&req(
            "late-update",
            "owner",
            Action::Update {
                doc_id: "D".into(),
                expected: before,
                body_bytes: b"new".to_vec()
            }
        )),
        Err(Error::Conflict | Error::DocumentGone)
    ));
    assert_eq!(
        c.execute(&req(
            "late-pin",
            "owner",
            Action::Pin {
                doc_id: "D".into(),
                expected: before,
                holder: Holder::Session(Token::new("fresh", "1"))
            }
        )),
        Err(Error::DocumentGone)
    );
}
#[test]
fn growth_pressure_preserves_body_and_dedicated_close_allowance_remains_usable() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1");
    register(&mut c, &a, "owner");
    let r = req(
        "large-body",
        "owner",
        Action::Create {
            doc_id: "D".into(),
            holder: Holder::Session(a.clone()),
            body_bytes: vec![255; MAX_BODY],
        },
    );
    c.execute(&r).unwrap();
    c.capacity = Capacity::owned_pilot(0, 2 * 1048576, 0);
    let before = c.document("D").unwrap();
    assert_eq!(
        c.execute(&req(
            "growth-refusal",
            "owner",
            Action::Update {
                doc_id: "D".into(),
                expected: before.version,
                body_bytes: vec![1; MAX_BODY]
            }
        )),
        Err(Error::Capacity)
    );
    assert_eq!(before, c.document("D").unwrap());
    close(&mut c, &a, "owner");
    c.capacity = Capacity::default();
    assert_eq!(
        c.execute(&req(
            "no-close-reserve",
            "reconciler",
            Action::Reconcile {
                doc_id: "D".into(),
                expected: before.version
            }
        )),
        Err(Error::Capacity)
    );
    assert_eq!(before, c.document("D").unwrap());
    c.capacity = Capacity::owned_pilot(0, 2 * 1048576, 0);
    assert!(reconcile(&mut c, "D", "qualified-close-allowance").sealed);
}
#[test]
fn malformed_boundaries_and_contract_mismatch_refuse_before_write() {
    assert_eq!(contract_digest(), CONTRACT_SHA256);
    assert!(matches!(
        Core::new(Memory::default(), budget(), "not-the-frozen-digest"),
        Err(Error::Incompatible)
    ));
    let mut c = core(Memory::default());
    let writes = c.backend.state.lock().unwrap().writes;
    assert!(matches!(
        c.execute(&req(
            "",
            "owner",
            Action::HolderRegister {
                token: Token::new("S", "1"),
                registration_ref: "ref".into()
            }
        )),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        document_key(&"a".repeat(201)),
        Err(Error::Invalid(_))
    ));
    assert!(serde_json::from_str::<Request>(
        r#"{"op_id":"x","caller":"owner","action":{"operation":"process_death","id":"S"}}"#
    )
    .is_err());
    assert_eq!(writes, c.backend.state.lock().unwrap().writes);
}

#[test]
fn alias_binding_checks_prior_lifetime_and_only_the_new_binding_after_commit() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1"); let b = Token::new("B", "1"); let fresh = Token::new("C", "1");
    for t in [&a, &b, &fresh] { register(&mut c, t, "owner"); }
    let alias = Token::new("share", "1");
    let v = c.execute(&req("alias-AB", "scope", Action::AliasCreate { token: alias.clone(), bound_sessions: vec![a.clone(), b.clone()] })).unwrap().version;
    close(&mut c, &a, "owner");
    let bind = req("bind-C", "scope", Action::AliasBind { token: alias.clone(), expected: v, session: fresh.clone() });
    let committed = c.execute(&bind).unwrap();
    assert_eq!(c.execute(&bind).unwrap(), committed); // Closed A is not uncertainty about C.
    assert!(c.alias(&alias).unwrap().record.value.bound_sessions.contains(&fresh));

    let late = Token::new("late", "1");
    let av = c.execute(&req("late-alias", "scope", Action::AliasCreate { token: late.clone(), bound_sessions: vec![b.clone()] })).unwrap().version;
    close(&mut c, &b, "owner");
    let before = c.backend.state.lock().unwrap().writes;
    assert_eq!(c.execute(&req("too-late", "scope", Action::AliasBind { token: late.clone(), expected: av, session: fresh.clone() })), Err(Error::HolderClosed));
    assert_eq!(before, c.backend.state.lock().unwrap().writes);
    let closed = c.execute(&req("reconcile-late", "reconciler", Action::AliasReconcile { token: late.clone(), expected: av })).unwrap();
    assert_eq!(c.execute(&req("after-reconciled-close", "scope", Action::AliasBind { token: late.clone(), expected: closed.version, session: fresh.clone() })), Err(Error::HolderClosed));
    let next_generation = Token::new("late", "2");
    c.execute(&req("next-generation", "scope", Action::AliasCreate { token: next_generation.clone(), bound_sessions: vec![fresh] })).unwrap();
    assert!(c.alias(&next_generation).unwrap().record.value.closure_ref.is_none());
}

#[test]
fn alias_overlapping_close_bind_new_member_close_and_identical_recovery() {
    for schedule in ["last-old-closes-during-bind", "new-closes-postcommit", "lost-reply"] {
        let mut c = core(Memory::default());
        let old = Token::new("old", "1"); let new = Token::new("new", "1");
        register(&mut c, &old, "owner"); register(&mut c, &new, "owner");
        let alias = Token::new("share", "1");
        let av = c.execute(&req("alias", "scope", Action::AliasCreate { token: alias.clone(), bound_sessions: vec![old.clone()] })).unwrap().version;
        match schedule {
            "last-old-closes-during-bind" => c.backend.close_before_alias = Some(old.clone()),
            "new-closes-postcommit" => c.backend.close_after_alias = Some(new.clone()),
            _ => c.backend.fail_after_alias = true,
        }
        let r = req("bind", "scope", Action::AliasBind { token: alias.clone(), expected: av, session: new.clone() });
        let outcome = c.execute(&r);
        if schedule == "new-closes-postcommit" {
            assert_eq!(outcome, Err(Error::CreationUncertainClosed));
            assert_eq!(c.execute(&r), Err(Error::CreationUncertainClosed));
        } else if schedule == "lost-reply" {
            assert!(matches!(outcome, Err(Error::Uncertain(_))));
            assert!(c.execute(&r).is_ok());
        } else {
            // Admission saw an open old holder; its closure overlaps the binding operation.
            assert!(outcome.is_ok());
            assert!(c.holder(&old).unwrap().record.value.closure_ref.is_some());
        }
        let current = c.alias(&alias).unwrap();
        assert!(current.record.value.bound_sessions.contains(&new));
        assert!(current.record.value.closure_ref.is_none());
    }
}

#[test]
fn pin_129_refuses_without_document_intent_or_allowance_change() {
    let mut c = core(Memory::default()); let initial = Token::new("pin-0", "1");
    register(&mut c, &initial, "owner"); create(&mut c, "D", Holder::Session(initial));
    for i in 1..MAX_PINS {
        let t = Token::new(&format!("pin-{i}"), "1"); register(&mut c, &t, "owner");
        let expected = c.document("D").unwrap().version;
        c.execute(&req(&format!("pin-operation-{i}"), "owner", Action::Pin { doc_id: "D".into(), expected, holder: Holder::Session(t) })).unwrap();
    }
    let extra = Token::new("pin-129", "1"); register(&mut c, &extra, "owner");
    let before = c.document("D").unwrap();
    let writes = c.backend.state.lock().unwrap().writes;
    let allowance = c.capacity.remaining().unwrap();
    assert_eq!(c.execute(&req("overflow", "owner", Action::Pin { doc_id: "D".into(), expected: before.version, holder: Holder::Session(extra) })), Err(Error::Capacity));
    assert_eq!(c.document("D").unwrap(), before);
    assert_eq!(c.intent("overflow"), Err(Error::NotFound));
    assert_eq!(writes, c.backend.state.lock().unwrap().writes);
    assert_eq!(allowance, c.capacity.remaining().unwrap());
}

#[test]
fn successful_update_has_exact_payload_revision_and_seal_retains_original_create_intent() {
    let mut c = core(Memory::default()); let t = Token::new("S", "1"); register(&mut c, &t, "owner");
    let v = create(&mut c, "D", Holder::Session(t.clone()));
    c.execute(&req("update", "owner", Action::Update { doc_id: "D".into(), expected: v, body_bytes: vec![0,255,13,10] })).unwrap();
    let updated = c.document("D").unwrap().record.value;
    assert_eq!(updated.body_bytes, Some(vec![0,255,13,10])); assert_eq!(updated.body_revision, 2);
    close(&mut c, &t, "owner"); assert!(reconcile(&mut c, "D", "seal").sealed);
    let i = c.intent("create-D").unwrap(); assert!(i.record.value.completed);
    let Action::Create { body_bytes, .. } = i.record.value.request.action else { panic!("wrong intent") };
    assert_eq!(body_bytes, b"held note");
}

#[test]
fn metadata_overflow_and_unknown_alias_admission_have_no_fresh_write() {
    let mut c = core(Memory::default()); let t = Token::new("initial", "1");
    register(&mut c, &t, "owner"); create(&mut c, "D", Holder::Session(t.clone()));
    let mut refused = false;
    for i in 1..MAX_PINS {
        let extra = Token::new(&format!("{i:03}{}", "\0".repeat(197)), &"\0".repeat(200));
        c.execute(&req(&format!("large-register-{i}"), "owner", Action::HolderRegister { token: extra.clone(), registration_ref: "ref".into() })).unwrap();
        let before = c.document("D").unwrap(); let writes = c.backend.state.lock().unwrap().writes;
        let allowance = c.capacity.remaining().unwrap(); let op = format!("metadata-pin-{i}");
        let outcome = c.execute(&req(&op, "owner", Action::Pin { doc_id: "D".into(), expected: before.version, holder: Holder::Session(extra) }));
        if outcome == Err(Error::Capacity) {
            assert!(before.record.value.pins.len() < MAX_PINS);
            assert_eq!(before, c.document("D").unwrap()); assert_eq!(c.intent(&op), Err(Error::NotFound));
            assert_eq!(writes, c.backend.state.lock().unwrap().writes);
            assert_eq!(allowance, c.capacity.remaining().unwrap()); refused = true; break;
        }
        outcome.unwrap();
    }
    assert!(refused, "encoded metadata bound must be exercised independently of pin count");
    let alias = Token::new("unknown-share", "1");
    let av = c.execute(&req("unknown-alias", "scope", Action::AliasCreate { token: alias.clone(), bound_sessions: vec![t.clone()] })).unwrap().version;
    let missing = c.backend.state.lock().unwrap().map.iter().find_map(|(k,(_,b))| {
        if !k.starts_with("holder/") { return None; }
        let r: Record<SessionHolder> = serde_json::from_slice(b).unwrap(); (r.value.token == t).then_some(k.clone())
    }).unwrap();
    c.backend.state.lock().unwrap().map.remove(&missing);
    let fresh = Token::new("fresh", "1"); register(&mut c, &fresh, "owner");
    let writes = c.backend.state.lock().unwrap().writes;
    assert_eq!(c.execute(&req("unknown-prior-members", "scope", Action::AliasBind { token: alias.clone(), expected: av, session: fresh })), Err(Error::UnknownHolder));
    assert_eq!(c.alias(&alias).unwrap().version, av); assert_eq!(writes, c.backend.state.lock().unwrap().writes);
}

#[test]
fn escaped_near_limit_admission_keeps_partial_and_final_closure_encodable() {
    let mut c = core(Memory::default());
    let mut expected_pins = Vec::new();
    let mut admitted = Vec::new(); let mut refused = false;
    for i in 0..90 {
        let t = Token::new(&format!("{i:03}{}", "\0".repeat(197)), &"\0".repeat(200));
        c.execute(&req(&format!("dense-register-{i}"), "owner", Action::HolderRegister { token: t.clone(), registration_ref: "ref".into() })).unwrap();
        let action = if i == 0 { Action::Create { doc_id: "dense".into(), holder: Holder::Session(t.clone()), body_bytes: vec![255;MAX_BODY] } }
            else { Action::Pin { doc_id: "dense".into(), expected: c.document("dense").unwrap().version, holder: Holder::Session(t.clone()) } };
        let op = format!("dense-pin-{i}"); let writes = c.backend.state.lock().unwrap().writes; let allowance = c.capacity.remaining().unwrap();
        let before = c.document("dense").ok();
        let request = req(&op, "owner", action);
        let pin = expected_pin(&request);
        match c.execute(&request) {
            Ok(_) => { admitted.push(t); expected_pins.push(pin); },
            Err(Error::Capacity) => {
                assert!(i > 0); assert_eq!(c.document("dense").ok(), before);
                assert_eq!(c.intent(&op), Err(Error::NotFound)); assert_eq!(writes,c.backend.state.lock().unwrap().writes);
                assert_eq!(allowance,c.capacity.remaining().unwrap()); refused = true; break;
            }
            Err(e) => panic!("unexpected admission: {e:?}"),
        }
    }
    assert!(admitted.len() > 1);
    assert!(associations_match(&c.document("dense").unwrap().record.value.pins, &expected_pins));
    println!("dense admitted pins={}, open encoded bytes={}, growth refused={refused}",admitted.len(),serde_json::to_vec(&c.document("dense").unwrap().record).unwrap().len());
    let witness = "\0".repeat(200);
    c.capacity = Capacity::owned_pilot(0, 8*1048576, 0);
    for (i,t) in admitted.iter().enumerate() {
        let expected = c.holder(t).unwrap().version;
        c.execute(&req(&format!("dense-close-{i}"), "owner", Action::HolderClose { token:t.clone(), expected, closure_ref:witness.clone() })).unwrap();
        expected_pins[i].closure_ref = Some(witness.clone());
        if i == 0 {
            let p = reconcile(&mut c,"dense","partial-closure"); assert!(!p.sealed);
            let d = c.document("dense").unwrap(); assert_eq!(d.record.value.body_bytes,Some(vec![255;MAX_BODY]));
            assert!(associations_match(&d.record.value.pins, &expected_pins));
        }
    }
    let expected = c.document("dense").unwrap().version;
    // Maximal escaped operation identity also expands the changing record envelope.
    let out = c.execute(&req(&"\0".repeat(200),"reconciler",Action::Reconcile{doc_id:"dense".into(),expected})).unwrap();
    assert!(out.sealed,"all admitted holds must remain representable at closure");
    let sealed = c.document("dense").unwrap(); assert!(sealed.record.value.body_bytes.is_none());
    assert!(associations_match(&sealed.record.value.pins, &expected_pins));
    // Synthetic oracle control, not an observed production mutation.
    let mut collapsed = sealed.record.value.pins.clone();
    collapsed[1].holder = collapsed[0].holder.clone();
    assert!(!associations_match(&collapsed, &expected_pins));
    assert!(serde_json::to_vec(&sealed.record).unwrap().len() <= MAX_METADATA);
    assert!(refused,"the prior 90-pin expansion witness must now refuse growth before the unsafe range");
}

#[test]
fn issued_association_oracle_distinguishes_generations_witnesses_and_provenance() {
    let mut c = core(Memory::default());
    let old = Token::new("same-id", "old");
    let new = Token::new("same-id", "new");
    let alias = Token::new("same-id", "new");
    register(&mut c, &old, "owner"); register(&mut c, &new, "owner");
    c.execute(&req("association-alias", "scope", Action::AliasCreate {
        token: alias.clone(), bound_sessions: vec![new.clone()],
    })).unwrap();
    let mut expected_pins = Vec::new();
    for (i, holder) in [Holder::Session(old.clone()), Holder::Session(new.clone()), Holder::Alias(alias.clone())].into_iter().enumerate() {
        let action = if i == 0 {
            Action::Create { doc_id: "associations".into(), holder, body_bytes: b"retained".to_vec() }
        } else {
            Action::Pin { doc_id: "associations".into(), expected: c.document("associations").unwrap().version, holder }
        };
        let request = req(&format!("association-pin-{i}"), "owner", action);
        let pin = expected_pin(&request);
        c.execute(&request).unwrap(); expected_pins.push(pin);
    }
    assert!(associations_match(&c.document("associations").unwrap().record.value.pins, &expected_pins));
    let version = c.holder(&old).unwrap().version;
    c.execute(&req("close-old-association", "owner", Action::HolderClose {
        token: old, expected: version, closure_ref: "old-generation-owner-close".into(),
    })).unwrap();
    expected_pins[0].closure_ref = Some("old-generation-owner-close".into());
    assert!(!reconcile(&mut c, "associations", "association-partial").sealed);
    let partial = c.document("associations").unwrap();
    assert_eq!(partial.record.value.body_bytes, Some(b"retained".to_vec()));
    assert!(associations_match(&partial.record.value.pins, &expected_pins));
    let version = c.holder(&new).unwrap().version;
    c.execute(&req("close-new-association", "owner", Action::HolderClose {
        token: new, expected: version, closure_ref: "new-generation-owner-close".into(),
    })).unwrap();
    let version = c.alias(&alias).unwrap().version;
    c.execute(&req("close-alias-association", "scope", Action::AliasClose {
        token: alias, expected: version, closure_ref: "alias-scope-close".into(),
    })).unwrap();
    expected_pins[1].closure_ref = Some("new-generation-owner-close".into());
    expected_pins[2].closure_ref = Some("alias-scope-close".into());
    assert!(reconcile(&mut c, "associations", "association-final").sealed);
    let sealed = c.document("associations").unwrap();
    assert!(associations_match(&sealed.record.value.pins, &expected_pins));
    // Deliberately altered copies qualify only the oracle, not production behavior.
    let original = sealed.record.value.pins;
    let mut altered = original.clone(); altered[1].holder = altered[0].holder.clone();
    assert!(!associations_match(&altered, &expected_pins));
    let mut altered = original.clone(); let witness = altered[0].closure_ref.clone();
    altered[0].closure_ref = altered[1].closure_ref.clone(); altered[1].closure_ref = witness;
    assert!(!associations_match(&altered, &expected_pins));
    let mut altered = original.clone(); altered[0].op_id.push('x');
    assert!(!associations_match(&altered, &expected_pins));
    let mut altered = original.clone(); altered[0].payload_digest.push('0');
    assert!(!associations_match(&altered, &expected_pins));
    let mut altered = original.clone(); altered.pop();
    assert!(!associations_match(&altered, &expected_pins));
    let mut altered = original.clone(); altered.push(original[0].clone());
    assert!(!associations_match(&altered, &expected_pins));
    let mut reordered = original; reordered.reverse();
    assert!(associations_match(&reordered, &expected_pins));
}

#[test]
fn closure_space_supports_unpin_postcheck_body_rewrite_and_alias_close_envelope() {
    let witness = "\0".repeat(200);
    let mut c = core(Memory::default()); let a = Token::new("A","1"); let b = Token::new("B","1");
    register(&mut c,&a,"owner"); register(&mut c,&b,"owner");
    let v = c.execute(&req("large-create","owner",Action::Create{doc_id:"D".into(),holder:Holder::Session(a.clone()),body_bytes:vec![255;MAX_BODY]})).unwrap().version;
    let pin = req("interrupted-pin","owner",Action::Pin{doc_id:"D".into(),expected:v,holder:Holder::Session(b.clone())});
    c.backend.fail_after_doc = true; assert!(matches!(c.execute(&pin),Err(Error::Uncertain(_))));
    let hv = c.holder(&b).unwrap().version;
    c.execute(&req("close-B-wide","owner",Action::HolderClose{token:b,expected:hv,closure_ref:witness.clone()})).unwrap();
    c.capacity = Capacity::owned_pilot(0,4*1048576,0);
    assert_eq!(c.execute(&pin),Err(Error::HolderClosed));
    let d = c.document("D").unwrap(); assert_eq!(d.record.value.body_bytes,Some(vec![255;MAX_BODY]));
    assert_eq!(d.record.value.pins[1].closure_ref.as_deref(),Some(witness.as_str()));
    c.execute(&req(&"\0".repeat(200),"owner",Action::Unpin{doc_id:"D".into(),expected:d.version,holder:Holder::Session(a),closure_ref:witness.clone()})).unwrap();
    assert!(c.document("D").unwrap().record.value.body_bytes.is_some());
    assert!(reconcile(&mut c,"D","seal-after-unpin").sealed);

    let mut c = core(Memory::default()); let alias = Token::new("dense-alias","1"); let mut version = 0; let mut bound = 0;
    for i in 0..MAX_PINS {
        let t = Token::new(&format!("{i:03}{}","\0".repeat(197)),&"\0".repeat(200));
        c.execute(&req(&format!("alias-holder-{i}"),"owner",Action::HolderRegister{token:t.clone(),registration_ref:"ref".into()})).unwrap();
        let action = if i==0 {Action::AliasCreate{token:alias.clone(),bound_sessions:vec![t]}} else {Action::AliasBind{token:alias.clone(),expected:version,session:t}};
        let writes = c.backend.state.lock().unwrap().writes; let allowance = c.capacity.remaining().unwrap();
        match c.execute(&req(&format!("dense-bind-{i}"),"scope",action)) {
            Ok(out) => {version=out.version;bound+=1;},
            Err(Error::Capacity) => { assert_eq!(c.alias(&alias).unwrap().version,version);assert_eq!(writes,c.backend.state.lock().unwrap().writes);assert_eq!(allowance,c.capacity.remaining().unwrap());break; },
            Err(e) => panic!("unexpected alias admission: {e:?}"),
        }
    }
    assert!(bound>1 && bound<MAX_PINS);
    c.execute(&req(&"\0".repeat(200),"scope",Action::AliasClose{token:alias.clone(),expected:version,closure_ref:witness.clone()})).unwrap();
    let closed = c.alias(&alias).unwrap();assert_eq!(closed.record.value.closure_ref,Some(witness));
    assert!(serde_json::to_vec(&closed.record).unwrap().len()<=MAX_METADATA);
}

#[test]
fn legacy_record_keeps_actual_encodable_closure_without_retroactive_growth_promise() {
    let mut c=core(Memory::default());let mut pins=Vec::new();
    for i in 0..90 {
        let t=Token::new(&format!("{i:03}{}","\0".repeat(197)),&"\0".repeat(200));
        c.execute(&req(&format!("legacy-holder-{i}"),"owner",Action::HolderRegister{token:t.clone(),registration_ref:"ref".into()})).unwrap();
        pins.push(Pin{holder:Holder::Session(t),closure_ref:None,op_id:format!("legacy-pin-{i}"),payload_digest:"0".repeat(64)});
    }
    // Read-compatibility fixture with the former admitted record shape, not a migration.
    let record=Record{protocol:PROTOCOL.into(),record_kind:"document".into(),revision:1,last_op_id:"legacy".into(),payload_digest:"0".repeat(64),
        value:Document{doc_id:"legacy".into(),owner_claim:"owner".into(),body_bytes:Some(vec![1]),body_revision:1,pins:pins.clone(),sealed:false}};
    let bytes=serde_json::to_vec(&record).unwrap();assert!(bytes.len()<MAX_METADATA);
    c.backend.cas(&document_key("legacy").unwrap(),0,&bytes,"fixture").unwrap();
    for (i,p) in pins.into_iter().enumerate() {
        let Holder::Session(t)=p.holder else {panic!("session")};let expected=c.holder(&t).unwrap().version;
        c.execute(&req(&format!("legacy-close-{i}"),"owner",Action::HolderClose{token:t,expected,closure_ref:"owner-act".into()})).unwrap();
    }
    assert!(reconcile(&mut c,"legacy","legacy-seal").sealed);
}

#[test]
fn cli_rejects_invalid_flags_before_connecting_pipe() {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_scratch"));
    cmd.args([
        "get",
        "doc1",
        "--pipe",
        r"\\.\pipe\membus-scratchpads-nonexistent-cli-test",
        "--contract-digest",
        &contract_digest(),
        "--growth-bytes",
        "100",
    ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        "option --growth-bytes is not valid for this command"
    );
}

#[test]
fn v1_core_refuses_create_and_pin_through_finished_unreconciled_alias() {
    let mut c = core(Memory::default());
    let a = Token::new("A", "1");
    let b = Token::new("B", "1");
    register(&mut c, &a, "owner");
    register(&mut c, &b, "owner");
    let alias = Token::new("finished-alias", "1");
    c.execute(&req(
        "create-alias",
        "scope",
        Action::AliasCreate {
            token: alias.clone(),
            bound_sessions: vec![a.clone()],
        },
    ))
    .unwrap();
    let existing_v = create(&mut c, "existing", Holder::Session(b));
    // Close the sole bound session without reconciling the alias.
    close(&mut c, &a, "owner");

    let writes_before = c.backend.state.lock().unwrap().writes;
    let allowance_before = c.capacity.remaining().unwrap();
    assert_eq!(
        c.execute(&req(
            "create-via-finished-alias",
            "owner",
            Action::Create {
                doc_id: "never-created".into(),
                holder: Holder::Alias(alias.clone()),
                body_bytes: b"rejected".to_vec(),
            },
        )),
        Err(Error::HolderClosed)
    );
    assert_eq!(
        c.execute(&req(
            "pin-via-finished-alias",
            "owner",
            Action::Pin {
                doc_id: "existing".into(),
                expected: existing_v,
                holder: Holder::Alias(alias.clone()),
            },
        )),
        Err(Error::HolderClosed)
    );
    assert_eq!(c.backend.state.lock().unwrap().writes, writes_before);
    assert_eq!(c.capacity.remaining().unwrap(), allowance_before);
    assert_eq!(c.document("never-created"), Err(Error::NotFound));

    // When the alias's sole bound session record is unknown, Create also refuses with UnknownHolder.
    let missing_hk = c
        .backend
        .state
        .lock()
        .unwrap()
        .map
        .iter()
        .find_map(|(k, (_, bytes))| {
            if !k.starts_with("holder/") {
                return None;
            }
            let r: Record<SessionHolder> = serde_json::from_slice(bytes).unwrap();
            (r.value.token == a).then_some(k.clone())
        })
        .unwrap();
    c.backend.state.lock().unwrap().map.remove(&missing_hk);
    assert_eq!(
        c.execute(&req(
            "create-via-unknown-alias-member",
            "owner",
            Action::Create {
                doc_id: "never-created-2".into(),
                holder: Holder::Alias(alias),
                body_bytes: b"rejected".to_vec(),
            },
        )),
        Err(Error::UnknownHolder)
    );
    assert_eq!(c.backend.state.lock().unwrap().writes, writes_before);
    assert_eq!(c.capacity.remaining().unwrap(), allowance_before);
}

#[test]
fn replaying_completed_create_or_pin_after_seal_succeeds_matching_v2() {
    let mut c = core(Memory::default());
    let s1 = Token::new("S1", "1");
    let s2 = Token::new("S2", "1");
    register(&mut c, &s1, "owner");
    register(&mut c, &s2, "owner");
    let create_req = req(
        "create-replay-after-seal",
        "owner",
        Action::Create {
            doc_id: "sealed-replay".into(),
            holder: Holder::Session(s1.clone()),
            body_bytes: b"body".to_vec(),
        },
    );
    let created = c.execute(&create_req).unwrap();
    let pin_req = req(
        "pin-replay-after-seal",
        "owner",
        Action::Pin {
            doc_id: "sealed-replay".into(),
            expected: created.version,
            holder: Holder::Session(s2.clone()),
        },
    );
    c.execute(&pin_req).unwrap();
    close(&mut c, &s1, "owner");
    close(&mut c, &s2, "owner");
    let sealed = reconcile(&mut c, "sealed-replay", "seal-doc");
    assert!(sealed.sealed);

    // Exact replay of already-applied Create or Pin after seal returns Ok(sealed=true).
    let replayed_create = c.execute(&create_req).unwrap();
    assert_eq!(replayed_create.version, sealed.version);
    assert!(replayed_create.sealed);
    let replayed_pin = c.execute(&pin_req).unwrap();
    assert_eq!(replayed_pin.version, sealed.version);
    assert!(replayed_pin.sealed);

    // Same op_id with altered payload still refuses with OperationMismatch.
    let mut altered = create_req.clone();
    altered.caller = "impostor".into();
    assert_eq!(c.execute(&altered), Err(Error::OperationMismatch));

    // A fresh Create with a new op_id still returns DocumentGone.
    assert_eq!(
        c.execute(&req(
            "fresh-create-after-seal",
            "owner",
            Action::Create {
                doc_id: "sealed-replay".into(),
                holder: Holder::Session(s1),
                body_bytes: b"new".to_vec(),
            },
        )),
        Err(Error::DocumentGone)
    );
}
