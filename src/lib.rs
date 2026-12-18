//! Exact-ID scratch documents. Only explicit owner closure witnesses can end holds.
//! The v2 resident adapter (`v2_resident`) builds directly on `membus` v2 atomic
//! transactions, `CF_BLOB` CAS bodies, and `idx_edge` reverse holder-to-document edges.
pub mod disk_telemetry;
pub mod reclaim_audit;
pub mod run_artifacts;
pub mod scratch_gc;
pub mod v2_resident;
pub mod watermark_policy;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

pub const PROTOCOL: &str = "membus.scratchpads/1";
pub const CONTRACT: &[u8] = include_bytes!("../docs/CORE-CONTRACT.json");
pub const CONTRACT_SHA256: &str =
    "d537f9e8bed9ac4d274c0b5a63d9ab72bea5c7648d364f12fffd72939a2485a8";
pub const MAX_BODY: usize = 65536;
pub const MAX_PINS: usize = 128;
pub const MAX_RECORD: usize = 1048576;
pub const MAX_METADATA: usize = 262144;
const MAX_ID_BYTES: usize = 200;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    Invalid(String),
    UnknownHolder,
    HolderClosed,
    CreationUncertainClosed,
    DocumentGone,
    NotFound,
    Unauthorized,
    Conflict,
    PendingConflict,
    Capacity,
    Uncertain(String),
    Unavailable(String),
    ReconciliationRequired,
    OperationMismatch,
    Incompatible,
    Corrupt,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn contract_digest() -> String {
    digest(CONTRACT)
}
pub(crate) fn json<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::Corrupt)
}
pub(crate) fn identifier(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > MAX_ID_BYTES {
        Err(Error::Invalid(
            "ID/claim/reference must contain 1..200 UTF-8 bytes".into(),
        ))
    } else {
        Ok(())
    }
}
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
fn key(kind: &str, parts: &[&str]) -> Result<String> {
    let mut out = kind.to_string();
    for p in parts {
        identifier(p)?;
        out.push('/');
        out.push_str(&format!("{}-{}", p.len(), hex(p)));
    }
    if out.len() > 1024 {
        return Err(Error::Invalid("key exceeds KV bound".into()));
    }
    Ok(out)
}
pub fn document_key(id: &str) -> Result<String> {
    key("doc", &[id])
}
pub fn intent_key(id: &str) -> Result<String> {
    key("intent", &[id])
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub id: String,
    pub generation: String,
}
impl Token {
    pub fn new(id: &str, generation: &str) -> Self {
        Self {
            id: id.into(),
            generation: generation.into(),
        }
    }
    pub(crate) fn validate(&self) -> Result<()> {
        identifier(&self.id)?;
        identifier(&self.generation)
    }
    pub(crate) fn key(&self, kind: &str) -> Result<String> {
        self.validate()?;
        key(kind, &[&self.id, &self.generation])
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "token", rename_all = "snake_case", deny_unknown_fields)]
pub enum Holder {
    Session(Token),
    Alias(Token),
}
impl Holder {
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::Session(t) | Self::Alias(t) => t.validate(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHolder {
    pub token: Token,
    pub owner_claim: String,
    pub registration_ref: String,
    pub closure_ref: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alias {
    pub token: Token,
    pub owner_scope: String,
    pub bound_sessions: Vec<Token>,
    pub closure_ref: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub holder: Holder,
    pub closure_ref: Option<String>,
    pub op_id: String,
    pub payload_digest: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub doc_id: String,
    pub owner_claim: String,
    pub body_bytes: Option<Vec<u8>>,
    pub body_revision: u64,
    pub pins: Vec<Pin>,
    pub sealed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record<T> {
    pub protocol: String,
    pub record_kind: String,
    pub revision: u64,
    pub last_op_id: String,
    pub payload_digest: String,
    pub value: T,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot<T> {
    pub version: u64,
    pub record: Record<T>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    HolderRegister {
        token: Token,
        registration_ref: String,
    },
    HolderClose {
        token: Token,
        expected: u64,
        closure_ref: String,
    },
    AliasCreate {
        token: Token,
        bound_sessions: Vec<Token>,
    },
    AliasBind {
        token: Token,
        expected: u64,
        session: Token,
    },
    AliasUnbind {
        token: Token,
        expected: u64,
        session: Token,
        closure_ref: String,
    },
    AliasClose {
        token: Token,
        expected: u64,
        closure_ref: String,
    },
    AliasReconcile {
        token: Token,
        expected: u64,
    },
    Create {
        doc_id: String,
        holder: Holder,
        body_bytes: Vec<u8>,
    },
    Update {
        doc_id: String,
        expected: u64,
        body_bytes: Vec<u8>,
    },
    Pin {
        doc_id: String,
        expected: u64,
        holder: Holder,
    },
    Unpin {
        doc_id: String,
        expected: u64,
        holder: Holder,
        closure_ref: String,
    },
    Reconcile {
        doc_id: String,
        expected: u64,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub op_id: String,
    pub caller: String,
    pub action: Action,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub request: Request,
    pub completed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub version: u64,
    pub sealed: bool,
    pub index_coverage: String,
}

/// Committed flush reads and revision CAS only. A transport error after send is uncertain.
/// Implementations must never replace a failed durable operation with local state.
pub trait Backend {
    fn get(&mut self, key: &str) -> Result<Option<(u64, Vec<u8>)>>;
    fn cas(&mut self, key: &str, expected: u64, value: &[u8], op_id: &str) -> Result<u64>;
}

/// A caller's explicitly provisioned, exclusive pilot allowance, shared across its cores.
/// This is conservative logical-byte accounting, not a reservation in the resident store.
/// A store owner must provision/enforce the underlying reserve before installed adoption.
/// Default admission refuses every write. Growth can never spend closure allowance.
#[derive(Clone, Default)]
pub struct Capacity(Arc<Mutex<Allowance>>);
#[derive(Default)]
struct Allowance {
    growth: u64,
    closure: u64,
    keys: u64,
}
impl Capacity {
    pub fn owned_pilot(growth: u64, closure: u64, new_keys: u64) -> Self {
        Self(Arc::new(Mutex::new(Allowance {
            growth,
            closure,
            keys: new_keys,
        })))
    }
    /// Remaining local growth bytes, closure bytes and new keys. No resident guarantee.
    pub fn remaining(&self) -> Result<(u64, u64, u64)> {
        let a = self.0.lock().map_err(|_| Error::Capacity)?;
        Ok((a.growth, a.closure, a.keys))
    }
    pub(crate) fn charge(&self, bytes: usize, new_key: bool, closure: bool) -> Result<()> {
        let mut a = self.0.lock().map_err(|_| Error::Capacity)?;
        // Includes the body-sized rewrite plus conservative KV framing/key allowance.
        let cost = bytes as u64 + 4096;
        if new_key && a.keys == 0 {
            return Err(Error::Capacity);
        }
        let left = if closure {
            &mut a.closure
        } else {
            &mut a.growth
        };
        if *left < cost {
            return Err(Error::Capacity);
        }
        *left -= cost;
        if new_key {
            a.keys -= 1;
        }
        // Uncertain/refused attempts stay charged; capacity is never inferred recovered.
        Ok(())
    }
}
pub struct Core<B: Backend> {
    pub backend: B,
    pub capacity: Capacity,
}

enum WritePhase<'a> {
    Growth(&'a str),
    Closure(&'a str),
}

impl<B: Backend> Core<B> {
    pub fn new(backend: B, capacity: Capacity, selected_digest: &str) -> Result<Self> {
        if selected_digest != CONTRACT_SHA256 || contract_digest() != CONTRACT_SHA256 {
            return Err(Error::Incompatible);
        }
        Ok(Self { backend, capacity })
    }
    fn load<T: DeserializeOwned>(&mut self, k: &str, kind: &str) -> Result<Option<Snapshot<T>>> {
        let Some((version, bytes)) = self.backend.get(k)? else {
            return Ok(None);
        };
        if bytes.len() > MAX_RECORD {
            return Err(Error::Corrupt);
        }
        let record: Record<T> = serde_json::from_slice(&bytes).map_err(|_| Error::Corrupt)?;
        if record.protocol != PROTOCOL
            || record.record_kind != kind
            || record.revision == 0
            || version == 0
        {
            return Err(Error::Incompatible);
        }
        Ok(Some(Snapshot { version, record }))
    }
    fn put<T: Serialize>(
        &mut self,
        k: &str,
        kind: &str,
        old: Option<&Snapshot<T>>,
        value: T,
        req: &Request,
        phase: WritePhase<'_>,
    ) -> Result<u64> {
        let (phase, closure) = match phase {
            WritePhase::Growth(phase) => (phase, false),
            WritePhase::Closure(phase) => (phase, true),
        };
        let bytes = Self::encoded(kind, old, &value, req, !closure)?;
        self.capacity.charge(bytes.len(), old.is_none(), closure)?;
        // Phase identities are deterministic, stable across reconnect/epoch/dedup expiry.
        let op = digest(&json(&(&req.op_id, phase))?);
        self.backend
            .cas(k, old.map_or(0, |o| o.version), &bytes, &op)
    }
    fn encoded<T: Serialize>(kind: &str, old: Option<&Snapshot<T>>, value: &T, req: &Request, reserve_closure: bool) -> Result<Vec<u8>> {
        let revision = old.map_or(Ok(1), |o| o.record.revision.checked_add(1).ok_or(Error::Capacity))?;
        let record = Record {
            protocol: PROTOCOL.into(),
            record_kind: kind.into(),
            revision,
            last_op_id: req.op_id.clone(),
            payload_digest: digest(&json(req)?),
            value,
        };
        let bytes = json(&record)?;
        if bytes.len() > MAX_RECORD {
            return Err(Error::Capacity);
        }
        let current = serde_json::to_value(&record).map_err(|_| Error::Corrupt)?;
        Self::check_encoded_bounds(kind, &current)?;
        if !reserve_closure { return Ok(bytes); }
        // Reserve representation space, not resident bytes: every legal closure
        // reference and operation ID can contain 200 six-byte JSON escapes.
        // Actual values/evidence remain unchanged; this template is never stored.
        let mut closed = current;
        let widest = serde_json::Value::String("\0".repeat(MAX_ID_BYTES));
        closed["last_op_id"] = widest.clone();
        closed["revision"] = serde_json::Value::from(u64::MAX);
        match kind {
            "document" => {
                closed["value"]["body_revision"] = serde_json::Value::from(u64::MAX);
                for p in closed["value"]["pins"].as_array_mut().ok_or(Error::Corrupt)? {
                    if p["closure_ref"].is_null() { p["closure_ref"] = widest.clone(); }
                }
            }
            "holder" | "alias" => closed["value"]["closure_ref"] = widest,
            "pin_intent" => (),
            _ => return Err(Error::Incompatible),
        }
        Self::check_encoded_bounds(kind, &closed)?;
        Ok(bytes)
    }
    fn check_encoded_bounds(kind: &str, value: &serde_json::Value) -> Result<()> {
        if json(value)?.len() > MAX_RECORD { return Err(Error::Capacity); }
        let mut metadata = value.clone();
        if kind == "document" { metadata["value"]["body_bytes"] = serde_json::Value::Null; }
        if kind == "pin_intent" && metadata["value"]["request"]["action"]["operation"] == "create" {
            metadata["value"]["request"]["action"]["body_bytes"] = serde_json::Value::Null;
        }
        if json(&metadata)?.len() > MAX_METADATA { return Err(Error::Capacity); }
        Ok(())
    }
    fn replay<T>(&self, s: &Snapshot<T>, req: &Request) -> Result<bool> {
        if s.record.last_op_id != req.op_id {
            return Ok(false);
        }
        if s.record.payload_digest != digest(&json(req)?) {
            return Err(Error::OperationMismatch);
        }
        Ok(true)
    }
    fn validate_document(id: &str, d: &Document) -> Result<()> {
        if d.doc_id != id
            || d.pins.is_empty()
            || d.pins.len() > MAX_PINS
            || d.sealed != d.body_bytes.is_none()
            || d.body_bytes.as_ref().is_some_and(|b| b.len() > MAX_BODY)
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    pub fn document(&mut self, id: &str) -> Result<Snapshot<Document>> {
        let s: Snapshot<Document> = self
            .load(&document_key(id)?, "document")?
            .ok_or(Error::NotFound)?;
        Self::validate_document(id, &s.record.value)?;
        Ok(s)
    }
    pub fn holder(&mut self, token: &Token) -> Result<Snapshot<SessionHolder>> {
        let s: Snapshot<SessionHolder> = self
            .load(&token.key("holder")?, "holder")?
            .ok_or(Error::UnknownHolder)?;
        if s.record.value.token != *token {
            return Err(Error::Corrupt);
        }
        Ok(s)
    }
    pub fn alias(&mut self, token: &Token) -> Result<Snapshot<Alias>> {
        let s: Snapshot<Alias> = self
            .load(&token.key("alias")?, "alias")?
            .ok_or(Error::UnknownHolder)?;
        if s.record.value.token != *token {
            return Err(Error::Corrupt);
        }
        Ok(s)
    }
    pub fn intent(&mut self, op_id: &str) -> Result<Snapshot<Intent>> {
        self.load(&intent_key(op_id)?, "pin_intent")?
            .ok_or(Error::NotFound)
    }
    fn state(&mut self, h: &Holder) -> Result<(String, Option<String>)> {
        h.validate()?;
        match h {
            Holder::Session(t) => {
                let s = self.holder(t)?;
                Ok((s.record.value.owner_claim, s.record.value.closure_ref))
            }
            Holder::Alias(t) => {
                let s = self.alias(t)?;
                Ok((s.record.value.owner_scope, s.record.value.closure_ref))
            }
        }
    }
    fn require_open(&mut self, h: &Holder) -> Result<()> {
        h.validate()?;
        match h {
            Holder::Session(t) => {
                if self.holder(t)?.record.value.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                Ok(())
            }
            Holder::Alias(t) => {
                let a = self.alias(t)?;
                if a.record.value.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                // An unreconciled alias whose bound sessions all ended cannot admit a new hold.
                self.alias_has_open_member(&a.record.value)
            }
        }
    }
    fn outcome(version: u64, sealed: bool) -> Outcome {
        Outcome {
            version,
            sealed,
            index_coverage: "exact_id_only;event_reaper_absent".into(),
        }
    }
    fn expect(actual: u64, expected: u64) -> Result<()> {
        if actual != expected {
            Err(Error::Conflict)
        } else {
            Ok(())
        }
    }
    /// Execute a scratchpad operation against the offline core.
    ///
    /// Cross-owner holder attachment is permitted on `Create` and `Pin` so a document owner
    /// can retain a document on behalf of a sharing session or alias; only the holder's own
    /// `owner_claim` / `owner_scope` may later `Unpin`, `HolderClose`, or `AliasClose`.
    pub fn execute(&mut self, req: &Request) -> Result<Outcome> {
        identifier(&req.op_id)?;
        identifier(&req.caller)?;
        match &req.action {
            Action::Create {
                doc_id,
                holder,
                body_bytes,
            } => self.pin(req, doc_id, 0, holder, Some(body_bytes)),
            Action::Pin {
                doc_id,
                expected,
                holder,
            } => self.pin(req, doc_id, *expected, holder, None),
            Action::HolderRegister {
                token,
                registration_ref,
            } => {
                identifier(registration_ref)?;
                let k = token.key("holder")?;
                if let Some(s) = self.load::<SessionHolder>(&k, "holder")? {
                    if s.record.value.token != *token {
                        return Err(Error::Corrupt);
                    }
                    if self.replay(&s, req)? {
                        return Ok(Self::outcome(s.version, false));
                    }
                    return Err(Error::Conflict);
                }
                let v = SessionHolder {
                    token: token.clone(),
                    owner_claim: req.caller.clone(),
                    registration_ref: registration_ref.clone(),
                    closure_ref: None,
                };
                let n = self.put(&k, "holder", None, v, req, WritePhase::Growth("holder"))?;
                Ok(Self::outcome(n, false))
            }
            Action::HolderClose {
                token,
                expected,
                closure_ref,
            } => self.close_holder(req, token, *expected, closure_ref),
            Action::AliasCreate {
                token,
                bound_sessions,
            } => self.create_alias(req, token, bound_sessions),
            Action::AliasBind {
                token,
                expected,
                session,
            } => self.bind_alias(req, token, *expected, session),
            Action::AliasClose {
                token,
                expected,
                closure_ref,
            } => self.close_or_unbind_alias(req, token, *expected, closure_ref, None),
            Action::AliasUnbind {
                token,
                expected,
                session,
                closure_ref,
            } => self.close_or_unbind_alias(req, token, *expected, closure_ref, Some(session)),
            Action::AliasReconcile { token, expected } => self.reconcile_alias(req, token, *expected),
            Action::Update {
                doc_id,
                expected,
                body_bytes,
            } => {
                if body_bytes.len() > MAX_BODY {
                    return Err(Error::Capacity);
                }
                let s = self.document(doc_id)?;
                if s.record.value.owner_claim != req.caller {
                    return Err(Error::Unauthorized);
                }
                if self.replay(&s, req)? {
                    return Ok(Self::outcome(s.version, s.record.value.sealed));
                }
                Self::expect(s.version, *expected)?;
                if s.record.value.sealed {
                    return Err(Error::DocumentGone);
                }
                let mut v = s.record.value.clone();
                v.body_bytes = Some(body_bytes.clone());
                v.body_revision = v.body_revision.checked_add(1).ok_or(Error::Capacity)?;
                let n = self.put(
                    &document_key(doc_id)?,
                    "document",
                    Some(&s),
                    v,
                    req,
                    WritePhase::Growth("document"),
                )?;
                Ok(Self::outcome(n, false))
            }
            Action::Unpin {
                doc_id,
                expected,
                holder,
                closure_ref,
            } => {
                identifier(closure_ref)?;
                if self.state(holder)?.0 != req.caller {
                    return Err(Error::Unauthorized);
                }
                let s = self.document(doc_id)?;
                if self.replay(&s, req)? {
                    return Ok(Self::outcome(s.version, s.record.value.sealed));
                }
                Self::expect(s.version, *expected)?;
                if s.record.value.sealed {
                    return Err(Error::DocumentGone);
                }
                let mut v = s.record.value.clone();
                let p = v
                    .pins
                    .iter_mut()
                    .find(|p| p.holder == *holder)
                    .ok_or(Error::NotFound)?;
                if p.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                p.closure_ref = Some(closure_ref.clone());
                let n = self.put(
                    &document_key(doc_id)?,
                    "document",
                    Some(&s),
                    v,
                    req,
                    WritePhase::Closure("document"),
                )?;
                Ok(Self::outcome(n, false))
            }
            Action::Reconcile { doc_id, expected } => self.reconcile(req, doc_id, *expected),
        }
    }

    fn close_holder(
        &mut self,
        req: &Request,
        token: &Token,
        expected: u64,
        closure_ref: &str,
    ) -> Result<Outcome> {
        identifier(closure_ref)?;
        let s = self.holder(token)?;
        if s.record.value.owner_claim != req.caller {
            return Err(Error::Unauthorized);
        }
        if self.replay(&s, req)? {
            return Ok(Self::outcome(s.version, false));
        }
        Self::expect(s.version, expected)?;
        if s.record.value.closure_ref.is_some() {
            return Err(Error::HolderClosed);
        }
        let mut v = s.record.value.clone();
        v.closure_ref = Some(closure_ref.to_owned());
        let n = self.put(
            &token.key("holder")?,
            "holder",
            Some(&s),
            v,
            req,
            WritePhase::Closure("holder"),
        )?;
        Ok(Self::outcome(n, false))
    }

    fn create_alias(
        &mut self,
        req: &Request,
        token: &Token,
        bound_sessions: &[Token],
    ) -> Result<Outcome> {
        if bound_sessions.is_empty() || bound_sessions.len() > MAX_PINS {
            return Err(Error::Invalid("alias bound set".into()));
        }
        let mut bound = bound_sessions.to_vec();
        bound.sort();
        bound.dedup();
        if bound.len() != bound_sessions.len() {
            return Err(Error::Invalid("duplicate binding".into()));
        }
        let k = token.key("alias")?;
        let prior = self.load::<Alias>(&k, "alias")?;
        if let Some(s) = prior {
            if s.record.value.token != *token {
                return Err(Error::Corrupt);
            }
            if self.replay(&s, req)? {
                return self.alias_postcheck(s.version, &s.record.value);
            }
            return Err(Error::Conflict);
        }
        for t in &bound {
            self.require_open(&Holder::Session(t.clone()))?;
        }
        let v = Alias {
            token: token.clone(),
            owner_scope: req.caller.clone(),
            bound_sessions: bound,
            closure_ref: None,
        };
        let n = self.put(&k, "alias", None, v.clone(), req, WritePhase::Growth("alias"))?;
        self.alias_postcheck(n, &v)
    }

    fn bind_alias(
        &mut self,
        req: &Request,
        token: &Token,
        expected: u64,
        session: &Token,
    ) -> Result<Outcome> {
        let s = self.alias(token)?;
        if s.record.value.owner_scope != req.caller {
            return Err(Error::Unauthorized);
        }
        if self.replay(&s, req)? {
            return self.binding_postcheck(token, session);
        }
        Self::expect(s.version, expected)?;
        if s.record.value.closure_ref.is_some() {
            return Err(Error::HolderClosed);
        }
        // An unreconciled marker is not authority to extend a finished generation.
        self.alias_has_open_member(&s.record.value)?;
        self.require_open(&Holder::Session(session.clone()))?;
        let mut v = s.record.value.clone();
        if v.bound_sessions.contains(session) {
            return Err(Error::Conflict);
        }
        if v.bound_sessions.len() >= MAX_PINS {
            return Err(Error::Capacity);
        }
        v.bound_sessions.push(session.clone());
        v.bound_sessions.sort();
        let n = self.put(
            &token.key("alias")?,
            "alias",
            Some(&s),
            v.clone(),
            req,
            WritePhase::Growth("alias"),
        )?;
        let _ = n;
        self.binding_postcheck(token, session)
    }

    fn close_or_unbind_alias(
        &mut self,
        req: &Request,
        token: &Token,
        expected: u64,
        closure_ref: &str,
        session: Option<&Token>,
    ) -> Result<Outcome> {
        identifier(closure_ref)?;
        let s = self.alias(token)?;
        if s.record.value.owner_scope != req.caller {
            return Err(Error::Unauthorized);
        }
        if self.replay(&s, req)? {
            return Ok(Self::outcome(s.version, false));
        }
        Self::expect(s.version, expected)?;
        if s.record.value.closure_ref.is_some() {
            return Err(Error::HolderClosed);
        }
        let mut v = s.record.value.clone();
        if let Some(session) = session {
            if !v.bound_sessions.contains(session) {
                return Err(Error::NotFound);
            }
            v.bound_sessions.retain(|t| t != session);
            if v.bound_sessions.is_empty() {
                v.closure_ref = Some(closure_ref.to_owned());
            }
        } else {
            v.closure_ref = Some(closure_ref.to_owned());
        }
        let n = self.put(
            &token.key("alias")?,
            "alias",
            Some(&s),
            v,
            req,
            WritePhase::Closure("alias"),
        )?;
        Ok(Self::outcome(n, false))
    }

    fn reconcile_alias(&mut self, req: &Request, token: &Token, expected: u64) -> Result<Outcome> {
        let s = self.alias(token)?;
        if self.replay(&s, req)? {
            return Ok(Self::outcome(s.version, false));
        }
        Self::expect(s.version, expected)?;
        if s.record.value.closure_ref.is_some() {
            return Ok(Self::outcome(s.version, false));
        }
        let mut refs = Vec::new();
        for t in &s.record.value.bound_sessions {
            match self.state(&Holder::Session(t.clone())) {
                Ok((_, Some(w))) => refs.push((t.clone(), w)),
                Ok((_, None)) | Err(Error::UnknownHolder) => {
                    return Ok(Self::outcome(s.version, false))
                }
                Err(e) => return Err(e),
            }
        }
        if refs.is_empty() {
            return Err(Error::Corrupt);
        }
        let mut v = s.record.value.clone();
        v.closure_ref = Some(format!("bound-closures-sha256:{}", digest(&json(&refs)?)));
        // Exact bound tokens and their durable witnesses remain in their holder keys.
        let n = self.put(
            &token.key("alias")?,
            "alias",
            Some(&s),
            v,
            req,
            WritePhase::Closure("alias"),
        )?;
        Ok(Self::outcome(n, false))
    }

    fn alias_postcheck(&mut self, version: u64, alias: &Alias) -> Result<Outcome> {
        // A binding racing explicit holder closure cannot be returned as a verified live binding.
        for t in &alias.bound_sessions {
            match self.require_open(&Holder::Session(t.clone())) {
                Ok(()) => (),
                Err(Error::HolderClosed) => return Err(Error::CreationUncertainClosed),
                Err(e) => return Err(Error::Uncertain(format!("alias postcheck: {e}"))),
            }
        }
        Ok(Self::outcome(version, false))
    }
    fn alias_has_open_member(&mut self, alias: &Alias) -> Result<()> {
        let mut unknown = false;
        for t in &alias.bound_sessions {
            match self.state(&Holder::Session(t.clone())) {
                Ok((_, None)) => return Ok(()),
                Ok((_, Some(_))) => (),
                Err(Error::UnknownHolder) => unknown = true,
                Err(e) => return Err(e),
            }
        }
        Err(if unknown { Error::UnknownHolder } else { Error::HolderClosed })
    }
    fn binding_postcheck(&mut self, token: &Token, session: &Token) -> Result<Outcome> {
        let checked = (|| {
            let current = self.alias(token)?;
            if current.record.value.closure_ref.is_some() { return Err(Error::HolderClosed); }
            if !current.record.value.bound_sessions.contains(session) { return Err(Error::ReconciliationRequired); }
            match self.require_open(&Holder::Session(session.clone())) {
                Ok(()) => Ok(Self::outcome(current.version, false)),
                Err(Error::HolderClosed) => Err(Error::CreationUncertainClosed),
                Err(e) => Err(e),
            }
        })();
        match checked {
            Ok(v) => Ok(v),
            Err(e @ (Error::HolderClosed | Error::CreationUncertainClosed | Error::ReconciliationRequired)) => Err(e),
            Err(e) => Err(Error::Uncertain(format!("binding committed; exact-token postcheck unresolved: {e}"))),
        }
    }
    fn pin(
        &mut self,
        req: &Request,
        doc_id: &str,
        expected: u64,
        holder: &Holder,
        body: Option<&Vec<u8>>,
    ) -> Result<Outcome> {
        holder.validate()?;
        let dk = document_key(doc_id)?;
        if body.is_some_and(|b| b.len() > MAX_BODY) {
            return Err(Error::Capacity);
        }
        let ik = intent_key(&req.op_id)?;
        let hash = digest(&json(req)?);
        let mut intent = self.load::<Intent>(&ik, "pin_intent")?;
        if let Some(i) = &intent {
            if i.record.value.request != *req {
                return Err(Error::OperationMismatch);
            }
        }
        let existing = self.load::<Document>(&dk, "document")?;
        if let Some(s) = &existing {
            Self::validate_document(doc_id, &s.record.value)?;
        }
        let matching_pin = existing
            .as_ref()
            .and_then(|s| s.record.value.pins.iter().find(|p| p.op_id == req.op_id));
        if let Some(p) = matching_pin {
            if p.holder != *holder || p.payload_digest != hash {
                return Err(Error::OperationMismatch);
            }
            if intent.as_ref().is_some_and(|i| i.record.value.completed) {
                let s = existing.as_ref().expect("existing document for matched pin");
                return Ok(Self::outcome(s.version, s.record.value.sealed));
            }
        }
        let applied = matching_pin.is_some();
        if existing.as_ref().is_some_and(|s| s.record.value.sealed) {
            return Err(Error::DocumentGone);
        }
        if !applied {
            self.require_open(holder)?;
            Self::expect(existing.as_ref().map_or(0, |s| s.version), expected)?;
            if body.is_some() && existing.is_some() {
                return Err(Error::Conflict);
            }
            if body.is_none() && existing.is_none() {
                return Err(Error::NotFound);
            }
            if intent.as_ref().is_some_and(|i| i.record.value.completed) {
                return Err(Error::ReconciliationRequired);
            }
            let mut v = match &existing {
                Some(s) => s.record.value.clone(),
                None => Document {
                    doc_id: doc_id.into(),
                    owner_claim: req.caller.clone(),
                    body_bytes: body.cloned(),
                    body_revision: 1,
                    pins: Vec::new(),
                    sealed: false,
                },
            };
            if let Some(p) = v.pins.iter_mut().find(|p| p.holder == *holder) {
                if p.closure_ref.is_none() {
                    return Err(Error::Conflict);
                }
                *p = Pin {
                    holder: holder.clone(),
                    closure_ref: None,
                    op_id: req.op_id.clone(),
                    payload_digest: hash.clone(),
                };
            } else {
                if v.pins.len() >= MAX_PINS {
                    return Err(Error::Capacity);
                }
                v.pins.push(Pin {
                    holder: holder.clone(),
                    closure_ref: None,
                    op_id: req.op_id.clone(),
                    payload_digest: hash.clone(),
                });
            }
            // Pure deterministic admission precedes every fresh intent or allowance charge.
            Self::encoded("document", existing.as_ref(), &v, req, true)?;
            if intent.is_none() {
                let pending = Intent { request: req.clone(), completed: false };
                Self::encoded("pin_intent", None, &pending, req, true)?;
                let n = self.put(&ik, "pin_intent", None, pending, req, WritePhase::Growth("intent-create"))?;
                intent = self.load(&ik, "pin_intent")?;
                if intent.as_ref().map(|i| i.version) != Some(n) {
                    return Err(Error::ReconciliationRequired);
                }
            }
            self.put(
                &dk,
                "document",
                existing.as_ref(),
                v,
                req,
                WritePhase::Growth("document"),
            )?;
        }
        // Durable intent survives any interruption between CAS and this exact-token postcheck.
        let finished = (|| {
            match self.state(holder) {
                Ok((_, Some(w))) => {
                    let s = self.document(doc_id)?;
                    if s.record.value.sealed {
                        return Err(Error::DocumentGone);
                    }
                    let mut v = s.record.value.clone();
                    let p = v
                        .pins
                        .iter_mut()
                        .find(|p| p.holder == *holder && p.op_id == req.op_id)
                        .ok_or(Error::ReconciliationRequired)?;
                    if p.closure_ref.is_none() {
                        p.closure_ref = Some(w);
                        self.put(
                            &dk,
                            "document",
                            Some(&s),
                            v,
                            req,
                            WritePhase::Closure(&format!("postcheck-{}", s.version)),
                        )?;
                    }
                    return Err(if body.is_some() {
                        Error::CreationUncertainClosed
                    } else {
                        Error::HolderClosed
                    });
                }
                Ok((_, None)) => (),
                Err(e) => {
                    return Err(Error::Uncertain(format!(
                        "pin committed; postcheck unresolved: {e}"
                    )))
                }
            }
            let s = self.document(doc_id)?;
            if s.record.value.sealed {
                return Err(Error::DocumentGone);
            }
            let p = s
                .record
                .value
                .pins
                .iter()
                .find(|p| p.holder == *holder && p.op_id == req.op_id)
                .ok_or(Error::ReconciliationRequired)?;
            if p.closure_ref.is_some() {
                if applied && intent.as_ref().is_some_and(|i| i.record.value.completed) {
                    return Ok(Self::outcome(s.version, false));
                }
                return Err(Error::HolderClosed);
            }
            let i = intent.ok_or(Error::ReconciliationRequired)?;
            if !i.record.value.completed {
                self.put(
                    &ik,
                    "pin_intent",
                    Some(&i),
                    Intent {
                        request: req.clone(),
                        completed: true,
                    },
                    req,
                    WritePhase::Growth("intent-complete"),
                )?;
            }
            Ok(Self::outcome(s.version, false))
        })();
        match finished {
            Ok(v) => Ok(v),
            Err(
                e @ (Error::HolderClosed
                | Error::CreationUncertainClosed
                | Error::DocumentGone
                | Error::ReconciliationRequired),
            ) => Err(e),
            Err(e) => Err(Error::Uncertain(format!(
                "document CAS applied; reconcile exact pin intent: {e}"
            ))),
        }
    }
    fn reconcile(&mut self, req: &Request, id: &str, expected: u64) -> Result<Outcome> {
        let s = self.document(id)?;
        if self.replay(&s, req)? || s.record.value.sealed {
            return Ok(Self::outcome(s.version, s.record.value.sealed));
        }
        Self::expect(s.version, expected)?;
        let mut v = s.record.value.clone();
        for p in &mut v.pins {
            if p.closure_ref.is_some() {
                continue;
            }
            match self.state(&p.holder) {
                Ok((_, Some(w))) => p.closure_ref = Some(w),
                Ok((_, None)) | Err(Error::UnknownHolder) => (), // Unknown is retention, never closure.
                Err(e) => return Err(e),
            }
        }
        if v.pins.iter().all(|p| p.closure_ref.is_some()) {
            v.sealed = true;
            v.body_bytes = None;
        }
        if v == s.record.value {
            return Ok(Self::outcome(s.version, false));
        }
        let sealed = v.sealed;
        let n = self.put(
            &document_key(id)?,
            "document",
            Some(&s),
            v,
            req,
            WritePhase::Closure("document"),
        )?;
        Ok(Self::outcome(n, sealed))
    }
}
