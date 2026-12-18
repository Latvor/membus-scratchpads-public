//! Holder JSON decoding: supported forms round-trip, unknown members are refused before any
//! write, corrupt stored records are refused without charging capacity, and completed
//! requests replay idempotently after an explicit unpin.
use membus_scratchpads::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Default)]
struct Memory {
    records: BTreeMap<String, (u64, Vec<u8>)>,
    writes: u64,
}
impl Backend for Memory {
    fn get(&mut self, key: &str) -> Result<Option<(u64, Vec<u8>)>> {
        Ok(self.records.get(key).cloned())
    }
    fn cas(&mut self, key: &str, expected: u64, bytes: &[u8], _: &str) -> Result<u64> {
        if self.records.get(key).map_or(0, |r| r.0) != expected {
            return Err(Error::Conflict);
        }
        self.writes += 1;
        self.records.insert(key.into(), (self.writes, bytes.to_vec()));
        Ok(self.writes)
    }
}
fn fixture(kind: &str) -> (Core<Memory>, Request) {
    let mut core = Core::new(
        Memory::default(),
        Capacity::owned_pilot(1048576, 1048576, 16),
        CONTRACT_SHA256,
    ).unwrap();
    let token = Token::new("S", "1");
    core.execute(&Request {
        op_id: "register".into(),
        caller: "owner".into(),
        action: Action::HolderRegister {
            token: token.clone(),
            registration_ref: "registration".into(),
        },
    }).unwrap();
    let holder = if kind == "session" {
        Holder::Session(token)
    } else {
        let alias = Token::new("A", "1");
        core.execute(&Request {
            op_id: "alias".into(),
            caller: "owner".into(),
            action: Action::AliasCreate {
                token: alias.clone(),
                bound_sessions: vec![token],
            },
        }).unwrap();
        Holder::Alias(alias)
    };
    (core, Request {
        op_id: "create".into(),
        caller: "owner".into(),
        action: Action::Create {
            doc_id: "note".into(),
            holder,
            body_bytes: vec![42],
        },
    })
}

/// Key of the one stored holder or alias record of `kind` whose value names `token`.
fn token_key(core: &Core<Memory>, kind: &str, token: &Token) -> String {
    let prefix = format!("{kind}/");
    let wanted = serde_json::to_value(token).unwrap();
    let mut keys = core.backend.records.iter().filter_map(|(key, (_, bytes))| {
        let record: Value = serde_json::from_slice(bytes).unwrap();
        (key.starts_with(&prefix) && record["value"]["token"] == wanted).then(|| key.clone())
    });
    let key = keys.next().expect("stored record for token");
    assert!(keys.next().is_none(), "one stored {kind} record per token");
    key
}

#[test]
fn holder_json_preserves_supported_forms() {
    for (kind, holder) in [
        ("session", Holder::Session(Token::new("S", "1"))),
        ("alias", Holder::Alias(Token::new("S", "1"))),
    ] {
        let canonical = format!(r#"{{"kind":"{kind}","token":{{"id":"S","generation":"1"}}}}"#);
        assert_eq!(serde_json::to_string(&holder).unwrap(), canonical);
        assert_eq!(serde_json::from_str::<Holder>(&canonical).unwrap(), holder);
        let reordered = format!(r#"{{"token":{{"generation":"1","id":"S"}},"kind":"{kind}"}}"#);
        assert_eq!(serde_json::from_str::<Holder>(&reordered).unwrap(), holder);
    }
}

#[test]
fn holder_json_refuses_unknown_members_in_any_position() {
    let mut accepted = Vec::new();
    for kind in ["session", "alias"] {
        let tag = format!(r#""kind":"{kind}""#);
        let token = r#""token":{"id":"S","generation":"1"}"#;
        let extra = r#""unrecognized":true"#;
        for members in [
            format!("{extra},{tag},{token}"),
            format!("{tag},{extra},{token}"),
            format!("{tag},{token},{extra}"),
            format!("{token},{extra},{tag}"),
        ] {
            let input = format!("{{{members}}}");
            let decoded = serde_json::from_str::<Holder>(&input);
            println!("holder input={input} decoded={decoded:?}");
            if decoded.is_ok() { accepted.push(input); }
        }
    }
    assert!(accepted.is_empty(), "unknown Holder members accepted: {accepted:?}");
}

#[test]
fn holder_json_request_refuses_before_create_writes() {
    let mut accepted = Vec::new();
    for kind in ["session", "alias"] {
        let (mut core, request) = fixture(kind);
        let mut input = serde_json::to_value(&request).unwrap();
        input["action"]["holder"]["unrecognized"] = json!(true);
        let before_writes = core.backend.writes;
        let before_capacity = core.capacity.remaining().unwrap();
        let decoded = serde_json::from_slice::<Request>(&serde_json::to_vec(&input).unwrap());
        match decoded {
            Ok(decoded) => {
                assert_eq!(decoded, request);
                assert_eq!(digest(&serde_json::to_vec(&decoded).unwrap()), digest(&serde_json::to_vec(&request).unwrap()));
                core.execute(&decoded).unwrap();
                assert_eq!(core.document("note").unwrap().record.value.body_bytes, Some(vec![42]));
                assert!(core.intent("create").unwrap().record.value.completed);
                println!("{kind}: unsupported Create accepted with unchanged typed digest; backend writes={}", core.backend.writes - before_writes);
                accepted.push(kind);
            }
            Err(error) => println!("{kind}: Create refused at decoding: {error}"),
        }
        if !accepted.contains(&kind) {
            assert_eq!(core.backend.writes, before_writes);
            assert_eq!(core.capacity.remaining().unwrap(), before_capacity);
            assert!(matches!(core.document("note"), Err(Error::NotFound)));
            assert!(matches!(core.intent("create"), Err(Error::NotFound)));
        }
    }
    assert!(accepted.is_empty(), "unsupported Create holders accepted: {accepted:?}");
}

#[test]
fn holder_json_stored_records_refuse_unknown_members() {
    let mut accepted = Vec::new();
    for kind in ["session", "alias"] {
        let (mut core, request) = fixture(kind);
        core.execute(&request).unwrap();
        for (record_kind, key, pointer) in [
            ("document", document_key("note").unwrap(), "/value/pins/0/holder"),
            ("pin_intent", intent_key("create").unwrap(), "/value/request/action/holder"),
        ] {
            let (version, bytes) = core.backend.records.get(&key).unwrap().clone();
            let mut input: Value = serde_json::from_slice(&bytes).unwrap();
            input.pointer_mut(pointer).unwrap()["unrecognized"] = json!(true);
            let changed = serde_json::to_vec(&input).unwrap();
            core.backend.records.insert(key.clone(), (version, changed.clone()));
            let before_writes = core.backend.writes;
            let result = if record_kind == "document" {
                core.document("note").map(|s| serde_json::to_value(s.record).unwrap())
            } else {
                core.intent("create").map(|s| serde_json::to_value(s.record).unwrap())
            };
            println!("{kind}/{record_kind}: load={result:?}");
            if let Ok(reencoded) = &result {
                assert_eq!(reencoded, &serde_json::from_slice::<Value>(&bytes).unwrap());
                accepted.push(format!("{kind}/{record_kind}"));
            } else {
                assert_eq!(result, Err(Error::Corrupt));
            }
            assert_eq!(core.backend.writes, before_writes);
            assert_eq!(core.backend.records[&key].1, changed);
            core.backend.records.insert(key, (version, bytes));
        }
    }
    assert!(accepted.is_empty(), "unsupported stored holders accepted: {accepted:?}");
}

#[test]
fn pin_and_replay_refuse_corrupt_stored_records_without_charging_capacity() {
    let (mut core, create_req) = fixture("session");
    let s2 = Token::new("S2", "1");
    core.execute(&Request {
        op_id: "reg-s2".into(),
        caller: "owner".into(),
        action: Action::HolderRegister {
            token: s2.clone(),
            registration_ref: "reg2".into(),
        },
    })
    .unwrap();
    let created = core.execute(&create_req).unwrap();

    // Corrupt the stored document (sealed: true with body_bytes: Some(...))
    let dk = document_key("note").unwrap();
    let (ver, raw) = core.backend.records.get(&dk).unwrap().clone();
    let mut bad: Value = serde_json::from_slice(&raw).unwrap();
    bad["value"]["sealed"] = json!(true);
    let bad_bytes = serde_json::to_vec(&bad).unwrap();
    core.backend.records.insert(dk.clone(), (ver, bad_bytes.clone()));

    let writes_before = core.backend.writes;
    let cap_before = core.capacity.remaining().unwrap();
    let pin_res = core.execute(&Request {
        op_id: "pin-corrupt".into(),
        caller: "owner".into(),
        action: Action::Pin {
            doc_id: "note".into(),
            expected: created.version,
            holder: Holder::Session(s2.clone()),
        },
    });
    assert_eq!(pin_res, Err(Error::Corrupt));
    assert_eq!(core.backend.writes, writes_before);
    assert_eq!(core.capacity.remaining().unwrap(), cap_before);
    assert_eq!(core.backend.records[&dk].1, bad_bytes);

    // Also check mismatched doc_id on unsealed document
    let mut bad_id: Value = serde_json::from_slice(&raw).unwrap();
    bad_id["value"]["doc_id"] = json!("other-doc");
    let bad_id_bytes = serde_json::to_vec(&bad_id).unwrap();
    core.backend.records.insert(dk.clone(), (ver, bad_id_bytes.clone()));
    let pin_res2 = core.execute(&Request {
        op_id: "pin-corrupt-id".into(),
        caller: "owner".into(),
        action: Action::Pin {
            doc_id: "note".into(),
            expected: created.version,
            holder: Holder::Session(s2.clone()),
        },
    });
    assert_eq!(pin_res2, Err(Error::Corrupt));
    assert_eq!(core.backend.writes, writes_before);
    assert_eq!(core.capacity.remaining().unwrap(), cap_before);

    // Corrupt holder token mismatch on HolderRegister replay
    let hk = token_key(&core, "holder", &s2);
    let (hver, hraw) = core.backend.records.get(&hk).unwrap().clone();
    let mut bad_holder: Value = serde_json::from_slice(&hraw).unwrap();
    bad_holder["value"]["token"]["id"] = json!("OTHER");
    core.backend
        .records
        .insert(hk.clone(), (hver, serde_json::to_vec(&bad_holder).unwrap()));
    let hreg = core.execute(&Request {
        op_id: "reg-s2".into(),
        caller: "owner".into(),
        action: Action::HolderRegister {
            token: s2.clone(),
            registration_ref: "reg2".into(),
        },
    });
    assert_eq!(hreg, Err(Error::Corrupt));

    // Corrupt alias token mismatch on AliasCreate replay
    let (mut acore, _) = fixture("alias");
    let atok = Token::new("A", "1");
    let ak = token_key(&acore, "alias", &atok);
    let (aver, araw) = acore.backend.records.get(&ak).unwrap().clone();
    let mut bad_alias: Value = serde_json::from_slice(&araw).unwrap();
    bad_alias["value"]["token"]["id"] = json!("WRONG-ALIAS");
    acore
        .backend
        .records
        .insert(ak, (aver, serde_json::to_vec(&bad_alias).unwrap()));
    let acre = acore.execute(&Request {
        op_id: "alias".into(),
        caller: "owner".into(),
        action: Action::AliasCreate {
            token: atok,
            bound_sessions: vec![Token::new("S", "1")],
        },
    });
    assert_eq!(acre, Err(Error::Corrupt));
}

#[test]
fn replaying_completed_create_or_pin_after_explicit_unpin_is_idempotent() {
    let (mut core, create_req) = fixture("session");
    let s1 = Token::new("S", "1");
    let s2 = Token::new("S2", "1");
    core.execute(&Request {
        op_id: "reg-s2".into(),
        caller: "owner".into(),
        action: Action::HolderRegister {
            token: s2.clone(),
            registration_ref: "reg2".into(),
        },
    })
    .unwrap();
    let created = core.execute(&create_req).unwrap();
    let pin_req = Request {
        op_id: "pin-s2".into(),
        caller: "owner".into(),
        action: Action::Pin {
            doc_id: "note".into(),
            expected: created.version,
            holder: Holder::Session(s2.clone()),
        },
    };
    let pinned = core.execute(&pin_req).unwrap();
    // Open holder s2 explicitly unpins its pin (document remains open via s1)
    let unpinned = core
        .execute(&Request {
            op_id: "unpin-s2".into(),
            caller: "owner".into(),
            action: Action::Unpin {
                doc_id: "note".into(),
                expected: pinned.version,
                holder: Holder::Session(s2),
                closure_ref: "explicit-unpin".into(),
            },
        })
        .unwrap();
    // Replaying the already-completed Pin while s2 is still open must NOT falsely return HolderClosed
    let replayed = core.execute(&pin_req).unwrap();
    assert_eq!(replayed.version, unpinned.version);
    assert!(!replayed.sealed);

    // Open holder s1 explicitly unpins too (not yet reconciled/sealed); replaying Create must also succeed idempotently
    let unpinned_s1 = core
        .execute(&Request {
            op_id: "unpin-s1".into(),
            caller: "owner".into(),
            action: Action::Unpin {
                doc_id: "note".into(),
                expected: unpinned.version,
                holder: Holder::Session(s1),
                closure_ref: "explicit-unpin-s1".into(),
            },
        })
        .unwrap();
    let replayed_create = core.execute(&create_req).unwrap();
    assert_eq!(replayed_create.version, unpinned_s1.version);
    assert!(!replayed_create.sealed);
}
