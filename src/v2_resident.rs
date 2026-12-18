//! `membus` v2 native backend & core (`ScratchpadsV2`).
//!
//! Upgrades scratchpad persistence onto `membus` v2 primitives:
//! - **Single-Tx Atomic Create & Pin (`commit_indexed_tx` + `VersionGuard` + `Ack::Flush`):**
//!   Every referenced `holder` (and open bound sessions for an `Alias`) is guarded as open
//!   inside the exact same RocksDB `OptimisticTransactionDB` commit as `doc/<id>`. Concurrent
//!   holder closure atomically rejects with `Error::Conflict`, eliminating v1's 3-step
//!   `pin_intent` 2PC and postcheck split-brain states.
//! - **Content-Addressed Binary Bodies (`CF_BLOB` `put_cas_blob` / `get_cas_blob`):**
//!   Stores raw binary bodies up to [`MAX_BODY_V2`] directly in `CF_BLOB` (SHA-256 verified
//!   natively and on readback; eliminates 4x JSON `[u8]` inflation and the 64 KiB cap) while
//!   recording `body_sha256` and `body_len` in [`DocumentV2`] metadata. Fails closed with
//!   [`Error::Corrupt`] on digest or length mismatch.
//! - **Reverse Holder->Doc Edges (`idx_edge`):**
//!   Maintains bidirectional `holder --holds--> doc` (and `session --binds--> alias`) graph
//!   edges atomically on every mutation, enabling O(degree) [`ScratchpadsV2::list_held_by_holder`]
//!   enumeration when a holder closes.
//! - **Explicit Owner-Closure Witness Invariant:**
//!   Unsealed held scratchpads NEVER have TTL auto-expiry or automatic deletion. An idle or
//!   unknown holder remains retained until explicit owner closure witness or authorized unpin.
//!   Cold tiering (`TieringManager`) may ONLY ever apply to explicitly sealed closure artifacts,
//!   never unsealed holds.

use membus::{
    Ack, Client, ClientSnapshot, ExpectedVersion, GraphDirection, GraphEdgeEntry, GraphEdgeRecord,
    IndexMutations, IndexedMutation, MembusError, MutationOp, NeighborPage, NeighborQueryOptions,
    ScanOptions, StoredRecord, VersionGuard, WriteMutation,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    digest, document_key, identifier, json, Action, Alias, Capacity, Error, Holder, Outcome, Pin,
    Record, Request, Result, SessionHolder, Snapshot, Token, MAX_METADATA, MAX_PINS, MAX_RECORD,
};

#[cfg(test)]
tokio::task_local! {
    static UPDATE_PAUSE: (std::sync::Arc<tokio::sync::Notify>, std::sync::Arc<tokio::sync::Notify>);
}

/// Wire/storage protocol identifier for `membus` v2 scratchpad records.
pub const PROTOCOL_V2: &str = "membus.scratchpads/2";

/// Frozen `membus.scratchpads/2` resident and CLI contract document.
pub const CONTRACT_V2: &[u8] = include_bytes!("../docs/RESIDENT-CONTRACT.json");

/// Exact SHA-256 hex digest of [`CONTRACT_V2`].
pub const CONTRACT_V2_SHA256: &str =
    "c36bcfb1e0820b38c95239f0643dbc01894f2604d74beebff0b68b4f5a2f4edd";

/// Compute the SHA-256 hex digest of [`CONTRACT_V2`].
pub fn contract_v2_digest() -> String {
    digest(CONTRACT_V2)
}

/// Key prefix of durable update replay receipts (`update/<sha256(doc_id)>/<sha256(op_id)>`).
pub const UPDATE_RECEIPT_PREFIX: &str = "update/";

/// Default membus namespace for scratchpad records and CAS blobs.
pub const DEFAULT_NAMESPACE: &str = "scratch";

/// Graph secondary index ID for `holder --holds--> doc` and `session --binds--> alias` edges.
pub const IDX_HOLDER_DOC: &str = "holder_doc";

/// Graph edge relation label from a live holder (session or alias) to a held document.
pub const REL_HOLDS: &[u8] = b"holds";

/// Graph edge relation label from a bound session to an active sharing alias.
pub const REL_BINDS: &[u8] = b"binds";

/// Maximum binary body size stored in `CF_BLOB` (16 MiB, matching membus v2 value limit).
pub const MAX_BODY_V2: usize = 16 * 1024 * 1024;

/// Maximum page limit for O(degree) neighbor enumeration.
pub const MAX_NEIGHBOR_LIMIT: usize = 256;

/// Default page limit for neighbor enumeration when caller passes 0.
pub const DEFAULT_NEIGHBOR_LIMIT: usize = 64;

/// Metadata-only document record stored in `CF_KV` under `doc/<len>-<hex>`.
///
/// Raw binary bodies live in `CF_BLOB` addressed by `body_sha256` (eliminating JSON `[u8]`
/// array inflation). When `sealed == true`, `body_sha256` is `None` and `body_len == 0`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentV2 {
    pub doc_id: String,
    pub owner_claim: String,
    pub body_sha256: Option<String>,
    pub body_len: u64,
    pub body_revision: u64,
    pub pins: Vec<Pin>,
    pub sealed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use membus::{
        MembusServer, RocksDbStorage, ServerConfig, SignalBroker, SignalConfig, SignalPublisher,
        SignalRing, StorageConfig, StorageEngine,
    };
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::{sync::Notify, time::timeout};

    #[tokio::test]
    async fn metadata_conflict_after_flush_retains_only_winner_metadata_and_charges_loser() {
        let dir = tempfile::TempDir::new().unwrap();
        let cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                ring.clone() as Arc<dyn SignalPublisher>,
            )
            .unwrap(),
        );
        let broker = Arc::new(SignalBroker::new(
            storage.clone() as Arc<dyn StorageEngine>,
            ring,
            cfg,
        ));
        let server = MembusServer::new(
            storage.clone() as Arc<dyn StorageEngine>,
            broker,
            ServerConfig::default(),
        );
        let handle = server
            .bind_tcp("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let client = Client::connect(handle.endpoint()).await.unwrap();
        let winner = ScratchpadsV2::with_default_namespace(
            client.clone(),
            Capacity::owned_pilot(65536, 0, 8),
        );
        let loser = ScratchpadsV2::with_default_namespace(
            client.clone(),
            Capacity::owned_pilot(65536, 0, 8),
        );
        let req = |op: &str, action| Request {
            op_id: op.into(),
            caller: "owner".into(),
            action,
        };
        let token = Token::new("holder", "generation");
        let holder = Holder::Session(token.clone());
        winner
            .execute(&req(
                "register",
                Action::HolderRegister {
                    token,
                    registration_ref: "witness".into(),
                },
            ))
            .await
            .unwrap();
        let initial = winner
            .execute(&req(
                "create",
                Action::Create {
                    doc_id: "note".into(),
                    holder: holder.clone(),
                    body_bytes: b"initial".to_vec(),
                },
            ))
            .await
            .unwrap();
        let update = |body: &[u8]| Action::Update {
            doc_id: "note".into(),
            expected: initial.version,
            body_bytes: body.to_vec(),
        };
        let losing_body = b"losing uploaded bytes";
        let losing_sha: [u8; 32] = Sha256::digest(losing_body).into();
        let losing_request = req("loser", update(losing_body));
        let flushed = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let allowance = loser.capacity.clone();
        let before = allowance.remaining().unwrap();
        let pause = (flushed.clone(), resume.clone());
        let pending = tokio::spawn(
            UPDATE_PAUSE.scope(pause, async move { loser.execute(&losing_request).await }),
        );
        timeout(Duration::from_secs(5), flushed.notified())
            .await
            .unwrap();
        assert_eq!(
            client
                .get_cas_blob(DEFAULT_NAMESPACE, losing_sha)
                .await
                .unwrap()
                .as_deref(),
            Some(losing_body.as_slice())
        );
        let accepted = winner
            .execute(&req("winner", update(b"winning bytes")))
            .await
            .unwrap();
        resume.notify_one();
        assert_eq!(
            timeout(Duration::from_secs(5), pending)
                .await
                .unwrap()
                .unwrap(),
            Err(Error::Conflict)
        );
        let body = winner.get_document_with_body("note").await.unwrap();
        assert_eq!(body.snapshot.version, accepted.version);
        assert_eq!(
            body.body_bytes.as_deref(),
            Some(b"winning bytes".as_slice())
        );
        assert_eq!(
            winner
                .list_held_by_holder(&holder, None, 10)
                .await
                .unwrap()
                .doc_ids,
            ["note"]
        );
        let after = allowance.remaining().unwrap();
        assert!(after.0 < before.0);
        assert_eq!((after.1, after.2), (before.1, before.2 - 1));
        assert!(client
            .has_cas_blob(DEFAULT_NAMESPACE, losing_sha)
            .await
            .unwrap());
        drop(winner);
        drop(client);
        handle.shutdown().await;
        drop(server);
        drop(storage);
        // A fresh resident opening the same private files still finds the body.
        let ring = Arc::new(SignalRing::new(cfg));
        let reopened = RocksDbStorage::open(dir.path(), StorageConfig::default(), ring).unwrap();
        assert!(reopened
            .has_cas_blob(DEFAULT_NAMESPACE, &losing_sha)
            .unwrap());
    }
}

/// Exact stored size and write time of one resident metadata edition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredStat {
    /// Exact byte length of the stored metadata record value.
    pub stored_bytes: u64,
    /// Membus write time of this edition, in Unix epoch milliseconds.
    pub written_at_ms: u64,
}

/// Metadata-only document view paired with its stored size and write time (no `CF_BLOB` read).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentStatus {
    pub snapshot: Snapshot<DocumentV2>,
    pub stat: StoredStat,
}

/// Hydrated v2 document metadata paired with its verified raw binary body (if unsealed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentBody {
    pub snapshot: Snapshot<DocumentV2>,
    pub body_bytes: Option<Vec<u8>>,
}

/// Paginated O(degree) result returned by [`ScratchpadsV2::list_held_by_holder`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldDocPage {
    pub doc_ids: Vec<String>,
    pub next_cursor: Option<Vec<u8>>,
    pub truncated: bool,
    pub snapshot_seq: u64,
}

/// Paginated O(degree) result returned by [`ScratchpadsV2::list_aliases_for_session`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundAliasPage {
    pub aliases: Vec<Token>,
    pub next_cursor: Option<Vec<u8>>,
    pub truncated: bool,
    pub snapshot_seq: u64,
}

/// Server-pinned MVCC read snapshot for multi-page holder and alias enumeration at one cut.
pub struct ScratchpadsSnapshot {
    namespace: String,
    snap: ClientSnapshot,
}

impl ScratchpadsSnapshot {
    pub fn snapshot_seq(&self) -> u64 {
        self.snap.snapshot_seq()
    }

    pub async fn list_held_by_holder_page(
        &self,
        holder: &Holder,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<HeldDocPage> {
        let node = holder_node_id(holder)?;
        let page = self
            .query_page(&node, REL_HOLDS, after_cursor, limit)
            .await?;
        let doc_ids = decode_held_doc_edges(page.edges)?;
        Ok(HeldDocPage {
            doc_ids,
            next_cursor: page.next_cursor,
            truncated: page.truncated,
            snapshot_seq: page.snapshot_seq,
        })
    }

    pub async fn list_aliases_for_session_page(
        &self,
        session: &Token,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<BoundAliasPage> {
        let node = session.key("holder")?.into_bytes();
        let page = self
            .query_page(&node, REL_BINDS, after_cursor, limit)
            .await?;
        let aliases = decode_bound_alias_edges(page.edges)?;
        Ok(BoundAliasPage {
            aliases,
            next_cursor: page.next_cursor,
            truncated: page.truncated,
            snapshot_seq: page.snapshot_seq,
        })
    }

    async fn query_page(
        &self,
        node: &[u8],
        relation: &[u8],
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<NeighborPage> {
        let page = self
            .snap
            .query_neighbors(
                &self.namespace,
                IDX_HOLDER_DOC,
                node,
                NeighborQueryOptions {
                    direction: GraphDirection::Out,
                    rel_filter: Some(relation.to_vec()),
                    after_cursor,
                    limit: clamp_neighbor_limit(limit),
                    max_bytes: None,
                },
            )
            .await
            .map_err(map_membus_err)?;
        if page.truncated && page.next_cursor.is_none() {
            return Err(Error::Corrupt);
        }
        Ok(page)
    }

    pub async fn close(self) -> Result<()> {
        self.snap.close().await.map_err(map_membus_err)
    }
}

fn clamp_neighbor_limit(limit: usize) -> usize {
    if limit == 0 {
        DEFAULT_NEIGHBOR_LIMIT
    } else {
        limit.min(MAX_NEIGHBOR_LIMIT)
    }
}

fn decode_held_doc_edges(edges: Vec<GraphEdgeRecord>) -> Result<Vec<String>> {
    let mut doc_ids = Vec::with_capacity(edges.len());
    for edge in edges {
        let doc_id = String::from_utf8(edge.meta).map_err(|_| Error::Corrupt)?;
        if edge.dst_id != doc_node_id(&doc_id)? {
            return Err(Error::Corrupt);
        }
        doc_ids.push(doc_id);
    }
    Ok(doc_ids)
}

fn decode_bound_alias_edges(edges: Vec<GraphEdgeRecord>) -> Result<Vec<Token>> {
    let mut aliases = Vec::with_capacity(edges.len());
    for edge in edges {
        let tok: Token = serde_json::from_slice(&edge.meta).map_err(|_| Error::Corrupt)?;
        if edge.dst_id != tok.key("alias")?.into_bytes() {
            return Err(Error::Corrupt);
        }
        aliases.push(tok);
    }
    Ok(aliases)
}

/// Encode the canonical graph node ID for a [`Holder`] (`holder/...` or `alias/...`).
pub fn holder_node_id(holder: &Holder) -> Result<Vec<u8>> {
    holder.validate()?;
    match holder {
        Holder::Session(t) => Ok(t.key("holder")?.into_bytes()),
        Holder::Alias(t) => Ok(t.key("alias")?.into_bytes()),
    }
}

/// Encode the canonical graph node ID for a document (`doc/...`).
pub fn doc_node_id(doc_id: &str) -> Result<Vec<u8>> {
    Ok(document_key(doc_id)?.into_bytes())
}

/// Key prefix covering every per-document durable update receipt for `doc_id`.
pub fn update_receipt_prefix(doc_id: &str) -> Result<Vec<u8>> {
    identifier(doc_id)?;
    Ok(format!("{UPDATE_RECEIPT_PREFIX}{}/", digest(doc_id.as_bytes())).into_bytes())
}

fn update_receipt_key(doc_id: &str, op_id: &str) -> Result<Vec<u8>> {
    identifier(doc_id)?;
    identifier(op_id)?;
    Ok(format!(
        "{UPDATE_RECEIPT_PREFIX}{}/{}",
        digest(doc_id.as_bytes()),
        digest(op_id.as_bytes())
    )
    .into_bytes())
}

fn legacy_update_receipt_key(doc_id: &str, op_id: &str) -> Result<Vec<u8>> {
    Ok(format!("{UPDATE_RECEIPT_PREFIX}{}", digest(&json(&(doc_id, op_id))?)).into_bytes())
}

fn map_membus_err(err: MembusError) -> Error {
    match err {
        MembusError::Conflict { .. } | MembusError::TxConflict(_) => Error::Conflict,
        MembusError::Corruption(_) => Error::Corrupt,
        MembusError::InvalidArgument(msg) => Error::Invalid(msg),
        MembusError::NotFound(_) => Error::NotFound,
        MembusError::FrameTooLarge { .. } => Error::Capacity,
        MembusError::Busy { reason, .. } => Error::Unavailable(reason),
        MembusError::Closed | MembusError::Io(_) => Error::Uncertain(err.to_string()),
        other => Error::Unavailable(other.to_string()),
    }
}

/// Decode one stored v2 record of `kind` with the exact size and write time of its edition.
fn decode_stored<T: DeserializeOwned>(
    stored: &StoredRecord,
    kind: &str,
) -> Result<(Snapshot<T>, StoredStat)> {
    if stored.value.len() > MAX_RECORD {
        return Err(Error::Corrupt);
    }
    let record: Record<T> = serde_json::from_slice(&stored.value).map_err(|_| Error::Corrupt)?;
    if record.protocol != PROTOCOL_V2
        || record.record_kind != kind
        || record.revision == 0
        || stored.meta.version == 0
    {
        return Err(Error::Incompatible);
    }
    let stat = StoredStat {
        stored_bytes: stored.value.len() as u64,
        written_at_ms: stored.meta.ts_ms,
    };
    let snapshot = Snapshot {
        version: stored.meta.version,
        record,
    };
    Ok((snapshot, stat))
}

fn parse_sha256_hex(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 {
        return Err(Error::Corrupt);
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (slot, chunk) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let hi = from_hex_nibble(chunk[0])?;
        let lo = from_hex_nibble(chunk[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(Error::Corrupt),
    }
}

fn format_sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn validate_document_v2(id: &str, d: &DocumentV2) -> Result<()> {
    if d.doc_id != id || d.pins.is_empty() || d.pins.len() > MAX_PINS {
        return Err(Error::Corrupt);
    }
    if d.sealed {
        if d.body_sha256.is_some() || d.body_len != 0 {
            return Err(Error::Corrupt);
        }
    } else {
        let Some(hex) = &d.body_sha256 else {
            return Err(Error::Corrupt);
        };
        parse_sha256_hex(hex)?;
        if d.body_len as usize > MAX_BODY_V2 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

fn build_doc_edges(doc: &DocumentV2) -> Result<IndexMutations> {
    if doc.sealed {
        return Ok(IndexMutations::default());
    }
    let dst = doc_node_id(&doc.doc_id)?;
    let mut edges = Vec::with_capacity(doc.pins.len());
    for pin in &doc.pins {
        if pin.closure_ref.is_none() {
            edges.push(GraphEdgeEntry {
                index_id: IDX_HOLDER_DOC.to_owned(),
                src_id: holder_node_id(&pin.holder)?,
                rel_label: REL_HOLDS.to_vec(),
                dst_id: dst.clone(),
                meta: doc.doc_id.as_bytes().to_vec(),
            });
        }
    }
    Ok(IndexMutations {
        ordered: Vec::new(),
        edges,
    })
}

fn build_alias_edges(alias: &Alias) -> Result<IndexMutations> {
    if alias.closure_ref.is_some() {
        return Ok(IndexMutations::default());
    }
    let dst = alias.token.key("alias")?.into_bytes();
    let meta = json(&alias.token)?;
    let mut edges = Vec::with_capacity(alias.bound_sessions.len());
    for session in &alias.bound_sessions {
        edges.push(GraphEdgeEntry {
            index_id: IDX_HOLDER_DOC.to_owned(),
            src_id: session.key("holder")?.into_bytes(),
            rel_label: REL_BINDS.to_vec(),
            dst_id: dst.clone(),
            meta: meta.clone(),
        });
    }
    Ok(IndexMutations {
        ordered: Vec::new(),
        edges,
    })
}

/// `membus` v2 native scratchpads engine.
///
/// Uses atomic multi-key `commit_indexed_tx` with `VersionGuard` preconditions + `Ack::Flush`,
/// `CF_BLOB` content-addressed binary bodies, and `idx_edge` reverse holder-to-document edges.
#[derive(Clone)]
pub struct ScratchpadsV2 {
    client: Client,
    namespace: String,
    pub capacity: Capacity,
}

impl ScratchpadsV2 {
    /// Create a v2 scratchpads engine targeting `namespace` with an explicit `capacity` policy.
    ///
    /// Default [`Capacity::default`] refuses all writes until provisioned via
    /// [`Capacity::owned_pilot`].
    pub fn new(client: Client, namespace: impl Into<String>, capacity: Capacity) -> Self {
        Self {
            client,
            namespace: namespace.into(),
            capacity,
        }
    }

    /// Create a v2 scratchpads engine in [`DEFAULT_NAMESPACE`].
    pub fn with_default_namespace(client: Client, capacity: Capacity) -> Self {
        Self::new(client, DEFAULT_NAMESPACE, capacity)
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    async fn load<T: DeserializeOwned>(
        &self,
        key: &str,
        kind: &str,
    ) -> Result<Option<Snapshot<T>>> {
        Ok(self.load_stat(key, kind).await?.map(|(s, _)| s))
    }

    async fn load_stat<T: DeserializeOwned>(
        &self,
        key: &str,
        kind: &str,
    ) -> Result<Option<(Snapshot<T>, StoredStat)>> {
        let Some(stored) = self
            .client
            .get(&self.namespace, key.as_bytes())
            .await
            .map_err(map_membus_err)?
        else {
            return Ok(None);
        };
        decode_stored(&stored, kind).map(Some)
    }

    /// Every registered session holder in the namespace, open or closed, with the stored stat
    /// of its current edition, in key order. Reads only.
    pub async fn session_holders(&self) -> Result<Vec<(SessionHolder, StoredStat)>> {
        let mut holders = Vec::new();
        let mut options = ScanOptions::default();
        loop {
            let page = self
                .client
                .scan_prefix(&self.namespace, b"holder/", options.clone(), None)
                .await
                .map_err(map_membus_err)?;
            for row in &page.records {
                let (snapshot, stat): (Snapshot<SessionHolder>, _) = decode_stored(row, "holder")?;
                let holder = snapshot.record.value;
                if row.key != holder.token.key("holder")?.into_bytes() {
                    return Err(Error::Corrupt);
                }
                holders.push((holder, stat));
            }
            match page.next_cursor {
                Some(cursor) if options.after_key.as_ref().is_none_or(|old| cursor > *old) => {
                    options.after_key = Some(cursor)
                }
                None if !page.truncated => return Ok(holders),
                _ => return Err(Error::Corrupt),
            }
        }
    }

    /// Read document metadata (`DocumentV2`) without hydrating the binary body from `CF_BLOB`.
    pub async fn document(&self, id: &str) -> Result<Snapshot<DocumentV2>> {
        Ok(self.document_stat(id).await?.0)
    }

    /// Read document metadata with the exact stored size and write time of the same edition.
    pub async fn document_stat(&self, id: &str) -> Result<(Snapshot<DocumentV2>, StoredStat)> {
        let (s, stat): (Snapshot<DocumentV2>, _) = self
            .load_stat(&document_key(id)?, "document")
            .await?
            .ok_or(Error::NotFound)?;
        validate_document_v2(id, &s.record.value)?;
        Ok((s, stat))
    }

    /// Read a holder's explicit closure witness with the stored stat of the same edition.
    /// An absent holder is [`Error::UnknownHolder`], which is retention and never closure.
    pub async fn holder_closure_stat(&self, h: &Holder) -> Result<(Option<String>, StoredStat)> {
        h.validate()?;
        match h {
            Holder::Session(t) => {
                let (s, stat): (Snapshot<SessionHolder>, _) = self
                    .load_stat(&t.key("holder")?, "holder")
                    .await?
                    .ok_or(Error::UnknownHolder)?;
                if s.record.value.token != *t {
                    return Err(Error::Corrupt);
                }
                Ok((s.record.value.closure_ref, stat))
            }
            Holder::Alias(t) => {
                let (s, stat): (Snapshot<Alias>, _) = self
                    .load_stat(&t.key("alias")?, "alias")
                    .await?
                    .ok_or(Error::UnknownHolder)?;
                if s.record.value.token != *t {
                    return Err(Error::Corrupt);
                }
                Ok((s.record.value.closure_ref, stat))
            }
        }
    }

    /// Read document metadata AND hydrate its SHA-256-verified raw binary body from `CF_BLOB`.
    ///
    /// Fails closed with [`Error::Corrupt`] if the CAS blob is missing for an unsealed document,
    /// its length does not match `body_len`, or its SHA-256 digest does not match `body_sha256`.
    pub async fn get_document_with_body(&self, id: &str) -> Result<DocumentBody> {
        let snapshot = self.document(id).await?;
        let doc = &snapshot.record.value;
        if doc.sealed {
            return Ok(DocumentBody {
                snapshot,
                body_bytes: None,
            });
        }
        let hex = doc.body_sha256.as_deref().ok_or(Error::Corrupt)?;
        let expected_sha = parse_sha256_hex(hex)?;
        let raw = self
            .client
            .get_cas_blob(&self.namespace, expected_sha)
            .await
            .map_err(map_membus_err)?
            .ok_or(Error::Corrupt)?;

        if raw.len() as u64 != doc.body_len {
            return Err(Error::Corrupt);
        }
        let actual_sha: [u8; 32] = Sha256::digest(&raw).into();
        if actual_sha != expected_sha {
            return Err(Error::Corrupt);
        }

        Ok(DocumentBody {
            snapshot,
            body_bytes: Some(raw),
        })
    }

    /// Read a registered session holder record.
    pub async fn holder(&self, token: &Token) -> Result<Snapshot<SessionHolder>> {
        Ok(self.holder_with_stat(token).await?.0)
    }

    /// Read a registered session holder record together with its stored size and write time.
    pub async fn holder_with_stat(
        &self,
        token: &Token,
    ) -> Result<(Snapshot<SessionHolder>, StoredStat)> {
        let (s, stat): (Snapshot<SessionHolder>, _) = self
            .load_stat(&token.key("holder")?, "holder")
            .await?
            .ok_or(Error::UnknownHolder)?;
        if s.record.value.token != *token {
            return Err(Error::Corrupt);
        }
        Ok((s, stat))
    }

    /// Count and exact stored byte total of durable per-document update receipts for `doc_id`.
    /// Update receipts are retained permanently as replay evidence (even after seal).
    pub async fn update_receipt_stats(&self, doc_id: &str) -> Result<(u64, u64)> {
        let prefix = update_receipt_prefix(doc_id)?;
        let mut options = ScanOptions::default();
        let mut count = 0u64;
        let mut bytes = 0u64;
        loop {
            let page = self
                .client
                .scan_prefix(&self.namespace, &prefix, options.clone(), None)
                .await
                .map_err(map_membus_err)?;
            for row in &page.records {
                count = count.checked_add(1).ok_or(Error::Corrupt)?;
                bytes = bytes
                    .checked_add(row.value.len() as u64)
                    .ok_or(Error::Corrupt)?;
            }
            match page.next_cursor {
                Some(cursor) if options.after_key.as_ref().is_none_or(|old| cursor > *old) => {
                    options.after_key = Some(cursor);
                }
                None if !page.truncated => return Ok((count, bytes)),
                _ => return Err(Error::Corrupt),
            }
        }
    }

    /// Read a registered sharing alias record.
    pub async fn alias(&self, token: &Token) -> Result<Snapshot<Alias>> {
        let s: Snapshot<Alias> = self
            .load(&token.key("alias")?, "alias")
            .await?
            .ok_or(Error::UnknownHolder)?;
        if s.record.value.token != *token {
            return Err(Error::Corrupt);
        }
        Ok(s)
    }

    /// Open a server-pinned MVCC read snapshot for multi-page enumeration at a single exact cut.
    ///
    /// Writes to unrelated namespaces (or even to this namespace) never invalidate pages read
    /// from the same [`ScratchpadsSnapshot`].
    pub async fn open_read_snapshot(&self) -> Result<ScratchpadsSnapshot> {
        let snap = self.client.open_snapshot().await.map_err(map_membus_err)?;
        Ok(ScratchpadsSnapshot {
            namespace: self.namespace.clone(),
            snap,
        })
    }

    /// Drain every unsealed document held by `holder` under one server-pinned MVCC snapshot.
    ///
    /// Never conflicts with concurrent writes to unrelated (or the same) namespaces and refuses
    /// a truncated page with no cursor as [`Error::Corrupt`].
    pub async fn list_all_held_by_holder(&self, holder: &Holder) -> Result<HeldDocPage> {
        let snap = self.open_read_snapshot().await?;
        let snapshot_seq = snap.snapshot_seq();
        let result = async {
            let mut doc_ids = Vec::new();
            let mut cursor = None;
            loop {
                let page = snap
                    .list_held_by_holder_page(holder, cursor.clone(), MAX_NEIGHBOR_LIMIT)
                    .await?;
                doc_ids.extend(page.doc_ids);
                match page.next_cursor {
                    Some(next) if cursor.as_ref().is_none_or(|old| next != *old) => {
                        cursor = Some(next);
                    }
                    None if !page.truncated => {
                        return Ok(HeldDocPage {
                            doc_ids,
                            next_cursor: None,
                            truncated: false,
                            snapshot_seq,
                        });
                    }
                    _ => return Err(Error::Corrupt),
                }
            }
        }
        .await;
        let _ = snap.close().await;
        result
    }

    /// Drain every active sharing alias bound to `session` under one server-pinned MVCC snapshot.
    pub async fn list_all_aliases_for_session(&self, session: &Token) -> Result<BoundAliasPage> {
        let snap = self.open_read_snapshot().await?;
        let snapshot_seq = snap.snapshot_seq();
        let result = async {
            let mut aliases = Vec::new();
            let mut cursor = None;
            loop {
                let page = snap
                    .list_aliases_for_session_page(session, cursor.clone(), MAX_NEIGHBOR_LIMIT)
                    .await?;
                aliases.extend(page.aliases);
                match page.next_cursor {
                    Some(next) if cursor.as_ref().is_none_or(|old| next != *old) => {
                        cursor = Some(next);
                    }
                    None if !page.truncated => {
                        return Ok(BoundAliasPage {
                            aliases,
                            next_cursor: None,
                            truncated: false,
                            snapshot_seq,
                        });
                    }
                    _ => return Err(Error::Corrupt),
                }
            }
        }
        .await;
        let _ = snap.close().await;
        result
    }

    /// O(degree) enumeration of all unsealed documents currently held by `holder` via `idx_edge`.
    /// On `Error::Conflict`, discard prior pages and restart with no cursor, or use
    /// [`Self::list_all_held_by_holder`] / [`Self::open_read_snapshot`] for single-cut paging.
    pub async fn list_held_by_holder(
        &self,
        holder: &Holder,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<HeldDocPage> {
        let node = holder_node_id(holder)?;
        let page = self
            .neighbor_page(&node, REL_HOLDS, after_cursor, limit)
            .await?;

        let doc_ids = decode_held_doc_edges(page.edges)?;
        Ok(HeldDocPage {
            doc_ids,
            next_cursor: page.next_cursor,
            truncated: page.truncated,
            snapshot_seq: page.snapshot_seq,
        })
    }

    /// O(degree) enumeration of all active sharing aliases bound to a session `token` via `idx_edge`.
    /// On `Error::Conflict`, discard prior pages and restart with no cursor, or use
    /// [`Self::list_all_aliases_for_session`] / [`Self::open_read_snapshot`] for single-cut paging.
    pub async fn list_aliases_for_session(
        &self,
        session: &Token,
        after_cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<BoundAliasPage> {
        let node = session.key("holder")?.into_bytes();
        let page = self
            .neighbor_page(&node, REL_BINDS, after_cursor, limit)
            .await?;
        let aliases = decode_bound_alias_edges(page.edges)?;
        Ok(BoundAliasPage {
            aliases,
            next_cursor: page.next_cursor,
            truncated: page.truncated,
            snapshot_seq: page.snapshot_seq,
        })
    }

    async fn neighbor_page(
        &self,
        node: &[u8],
        relation: &[u8],
        cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<NeighborPage> {
        let clamped = clamp_neighbor_limit(limit);
        let scope: [u8; 32] = Sha256::digest(json(&(&self.namespace, node, relation))?).into();
        let after_cursor = cursor
            .as_deref()
            .map(|cursor| {
                let rest = cursor
                    .strip_prefix(b"scratch-page/1\0")
                    .ok_or(Error::Conflict)?;
                let rest = rest.strip_prefix(scope.as_slice()).ok_or(Error::Conflict)?;
                let (seq, raw) = rest.split_first_chunk::<8>().ok_or(Error::Conflict)?;
                Ok((u64::from_be_bytes(*seq), raw.to_vec()))
            })
            .transpose()?;
        let snap = self.client.open_snapshot().await.map_err(map_membus_err)?;
        let seq = snap.snapshot_seq();
        let read = if after_cursor
            .as_ref()
            .is_some_and(|(expected, _)| *expected != seq)
        {
            Err(Error::Conflict)
        } else {
            snap.query_neighbors(
                &self.namespace,
                IDX_HOLDER_DOC,
                node,
                NeighborQueryOptions {
                    direction: GraphDirection::Out,
                    rel_filter: Some(relation.to_vec()),
                    after_cursor: after_cursor.map(|(_, raw)| raw),
                    limit: clamped,
                    max_bytes: None,
                },
            )
            .await
            .map_err(map_membus_err)
        };
        let _ = snap.close().await;
        let mut page = read?;
        if page.snapshot_seq != seq {
            return Err(Error::Conflict);
        }
        if page.truncated && page.next_cursor.is_none() {
            return Err(Error::Corrupt);
        }
        page.next_cursor = page.next_cursor.map(|raw| {
            [
                b"scratch-page/1\0".as_slice(),
                &scope,
                &seq.to_be_bytes(),
                &raw,
            ]
            .concat()
        });
        Ok(page)
    }

    fn outcome(version: u64, sealed: bool) -> Outcome {
        Outcome {
            version,
            sealed,
            index_coverage: "exact_id_and_holder_doc_idx_edge;explicit_closure_only".into(),
        }
    }

    fn expect(actual: u64, expected: u64) -> Result<()> {
        if actual != expected {
            Err(Error::Conflict)
        } else {
            Ok(())
        }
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

    async fn replay_update(
        &self,
        key: &[u8],
        legacy_key: &[u8],
        payload: &[u8],
        sealed: bool,
    ) -> Result<Option<Outcome>> {
        let record = match self
            .client
            .get(&self.namespace, key)
            .await
            .map_err(map_membus_err)?
        {
            Some(record) => Some(record),
            None => self
                .client
                .get(&self.namespace, legacy_key)
                .await
                .map_err(map_membus_err)?,
        };
        let Some(record) = record else {
            return Ok(None);
        };
        if record.value != payload {
            return Err(Error::OperationMismatch);
        }
        // Membus assigns one sequence to all writes in the indexed transaction.
        Ok(Some(Self::outcome(record.meta.version, sealed)))
    }

    fn encode_record<T: Serialize>(
        kind: &str,
        old: Option<&Snapshot<T>>,
        value: &T,
        req: &Request,
    ) -> Result<Vec<u8>> {
        let revision = old.map_or(Ok(1), |o| {
            o.record.revision.checked_add(1).ok_or(Error::Capacity)
        })?;
        let record = Record {
            protocol: PROTOCOL_V2.into(),
            record_kind: kind.into(),
            revision,
            last_op_id: req.op_id.clone(),
            payload_digest: digest(&json(req)?),
            value,
        };
        let bytes = json(&record)?;
        if bytes.len() > MAX_METADATA {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }

    async fn holder_state(&self, h: &Holder) -> Result<(String, Option<String>)> {
        h.validate()?;
        match h {
            Holder::Session(t) => {
                let s = self.holder(t).await?;
                Ok((s.record.value.owner_claim, s.record.value.closure_ref))
            }
            Holder::Alias(t) => {
                let s = self.alias(t).await?;
                Ok((s.record.value.owner_scope, s.record.value.closure_ref))
            }
        }
    }

    /// Collect optimistic `VersionGuard`s proving `holder` (and any open bound session for an
    /// `Alias`) remains open at the exact commit point of `commit_indexed_tx`.
    async fn open_holder_guards(&self, h: &Holder) -> Result<Vec<VersionGuard>> {
        h.validate()?;
        match h {
            Holder::Session(t) => {
                let key = t.key("holder")?;
                let s = self.holder(t).await?;
                if s.record.value.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                Ok(vec![VersionGuard {
                    namespace: self.namespace.clone(),
                    key: key.into_bytes(),
                    expected: ExpectedVersion::Version(s.version),
                }])
            }
            Holder::Alias(t) => {
                let alias_key = t.key("alias")?;
                let a = self.alias(t).await?;
                if a.record.value.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                let mut guards = Vec::with_capacity(1 + a.record.value.bound_sessions.len());
                guards.push(VersionGuard {
                    namespace: self.namespace.clone(),
                    key: alias_key.into_bytes(),
                    expected: ExpectedVersion::Version(a.version),
                });
                let mut open_members = 0usize;
                let mut unknown_members = 0usize;
                for bound in &a.record.value.bound_sessions {
                    let hk = bound.key("holder")?;
                    match self.holder(bound).await {
                        Ok(hs) => {
                            if hs.record.value.closure_ref.is_none() {
                                open_members += 1;
                                guards.push(VersionGuard {
                                    namespace: self.namespace.clone(),
                                    key: hk.into_bytes(),
                                    expected: ExpectedVersion::Version(hs.version),
                                });
                            }
                        }
                        Err(Error::UnknownHolder) => unknown_members += 1,
                        Err(e) => return Err(e),
                    }
                }
                if open_members == 0 {
                    return Err(if unknown_members > 0 {
                        Error::UnknownHolder
                    } else {
                        Error::HolderClosed
                    });
                }
                Ok(guards)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_encoded_bytes(
        &self,
        key: &str,
        expected: ExpectedVersion,
        encoded_bytes: Vec<u8>,
        extra_guards: Vec<VersionGuard>,
        indexes: Option<IndexMutations>,
        receipt: Option<(Vec<u8>, Vec<u8>)>,
    ) -> Result<u64> {
        let mut guards = Vec::with_capacity(1 + extra_guards.len());
        guards.push(VersionGuard {
            namespace: self.namespace.clone(),
            key: key.as_bytes().to_vec(),
            expected,
        });
        guards.extend(extra_guards);

        let mutation = IndexedMutation {
            mutation: WriteMutation {
                namespace: self.namespace.clone(),
                key: key.as_bytes().to_vec(),
                op: MutationOp::Put {
                    value: encoded_bytes,
                },
            },
            indexes,
            search_op: None,
        };

        let mut mutations = vec![mutation];
        if let Some((key, value)) = receipt {
            guards.push(VersionGuard {
                namespace: self.namespace.clone(),
                key: key.clone(),
                expected: ExpectedVersion::Absent,
            });
            mutations.push(IndexedMutation {
                mutation: WriteMutation {
                    namespace: self.namespace.clone(),
                    key,
                    op: MutationOp::Put { value },
                },
                indexes: None,
                search_op: None,
            });
        }
        let commit = self
            .client
            .commit_indexed_tx(guards, mutations, Ack::Flush)
            .await
            .map_err(map_membus_err)?;

        commit.versions.first().copied().ok_or(Error::Corrupt)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_single<T: Serialize>(
        &self,
        key: &str,
        kind: &str,
        old: Option<&Snapshot<T>>,
        value: &T,
        req: &Request,
        extra_guards: Vec<VersionGuard>,
        indexes: Option<IndexMutations>,
        extra_charge_bytes: usize,
        closure: bool,
    ) -> Result<u64> {
        let bytes = Self::encode_record(kind, old, value, req)?;
        self.capacity.charge(
            bytes.len().saturating_add(extra_charge_bytes),
            old.is_none(),
            closure,
        )?;
        let expected = old.map_or(ExpectedVersion::Absent, |o| {
            ExpectedVersion::Version(o.version)
        });
        self.commit_encoded_bytes(key, expected, bytes, extra_guards, indexes, None)
            .await
    }

    async fn update_document(
        &self,
        req: &Request,
        doc_id: &str,
        expected: u64,
        body_bytes: &[u8],
    ) -> Result<Outcome> {
        if body_bytes.len() > MAX_BODY_V2 {
            return Err(Error::Capacity);
        }
        let s = self.document(doc_id).await?;
        if s.record.value.owner_claim != req.caller {
            return Err(Error::Unauthorized);
        }
        let receipt_key = update_receipt_key(doc_id, &req.op_id)?;
        let legacy_key = legacy_update_receipt_key(doc_id, &req.op_id)?;
        let payload = digest(&json(req)?).into_bytes();
        if let Some(outcome) = self
            .replay_update(&receipt_key, &legacy_key, &payload, s.record.value.sealed)
            .await?
        {
            return Ok(outcome);
        }
        if self.replay(&s, req)? {
            return Ok(Self::outcome(s.version, s.record.value.sealed));
        }
        Self::expect(s.version, expected)?;
        if s.record.value.sealed {
            return Err(Error::DocumentGone);
        }
        // A losing metadata CAS may still leave the flushed body in the resident.
        let local_sha: [u8; 32] = Sha256::digest(body_bytes).into();
        let mut v = s.record.value.clone();
        v.body_sha256 = Some(format_sha256_hex(&local_sha));
        v.body_len = body_bytes.len() as u64;
        v.body_revision = v.body_revision.checked_add(1).ok_or(Error::Capacity)?;
        let edges = build_doc_edges(&v)?;
        let encoded = Self::encode_record("document", Some(&s), &v, req)?;
        self.capacity.charge(
            encoded
                .len()
                .saturating_add(body_bytes.len())
                .saturating_add(receipt_key.len() + payload.len() + 4096),
            true,
            false,
        )?;
        let persisted_sha = self
            .client
            .put_cas_blob(&self.namespace, body_bytes, Ack::Flush)
            .await
            .map_err(map_membus_err)?;
        if persisted_sha != local_sha {
            return Err(Error::Corrupt);
        }
        #[cfg(test)]
        if let Ok((flushed, resume)) = UPDATE_PAUSE.try_with(|p| (p.0.clone(), p.1.clone()))
        {
            flushed.notify_one();
            resume.notified().await;
        }
        let result = self
            .commit_encoded_bytes(
                &document_key(doc_id)?,
                ExpectedVersion::Version(s.version),
                encoded,
                Vec::new(),
                Some(edges),
                Some((receipt_key.clone(), payload.clone())),
            )
            .await;
        match result {
            Ok(version) => Ok(Self::outcome(version, false)),
            Err(Error::Conflict) => self
                .replay_update(&receipt_key, &legacy_key, &payload, false)
                .await?
                .ok_or(Error::Conflict),
            Err(error) => Err(error),
        }
    }

    /// Execute a scratchpad request with flushed metadata and guarded state transitions.
    ///
    /// Body writes can precede metadata publication. An update commits its receipt under
    /// `update/<sha256(doc_id)>/<sha256(op_id)>` alongside the document revision so retries
    /// recover the original outcome permanently (even after seal). Cross-owner holder
    /// attachment is permitted on `Create` and `Pin` for sharing; only the holder's own
    /// `owner_claim` / `owner_scope` may `Unpin` or close it.
    pub async fn execute(&self, req: &Request) -> Result<Outcome> {
        identifier(&req.op_id)?;
        identifier(&req.caller)?;
        match &req.action {
            Action::HolderRegister {
                token,
                registration_ref,
            } => {
                identifier(registration_ref)?;
                let k = token.key("holder")?;
                if let Some(s) = self.load::<SessionHolder>(&k, "holder").await? {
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
                let ver = self
                    .commit_single(&k, "holder", None, &v, req, Vec::new(), None, 0, false)
                    .await?;
                Ok(Self::outcome(ver, false))
            }
            Action::HolderClose {
                token,
                expected,
                closure_ref,
            } => {
                identifier(closure_ref)?;
                let s = self.holder(token).await?;
                if s.record.value.owner_claim != req.caller {
                    return Err(Error::Unauthorized);
                }
                if self.replay(&s, req)? {
                    return Ok(Self::outcome(s.version, false));
                }
                Self::expect(s.version, *expected)?;
                if s.record.value.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                let mut v = s.record.value.clone();
                v.closure_ref = Some(closure_ref.clone());
                let ver = self
                    .commit_single(
                        &token.key("holder")?,
                        "holder",
                        Some(&s),
                        &v,
                        req,
                        Vec::new(),
                        None,
                        0,
                        true,
                    )
                    .await?;
                Ok(Self::outcome(ver, false))
            }
            Action::AliasCreate {
                token,
                bound_sessions,
            } => {
                if bound_sessions.is_empty() || bound_sessions.len() > MAX_PINS {
                    return Err(Error::Invalid("alias bound set".into()));
                }
                let mut bound = bound_sessions.clone();
                bound.sort();
                bound.dedup();
                if bound.len() != bound_sessions.len() {
                    return Err(Error::Invalid("duplicate binding".into()));
                }
                let k = token.key("alias")?;
                if let Some(s) = self.load::<Alias>(&k, "alias").await? {
                    if s.record.value.token != *token {
                        return Err(Error::Corrupt);
                    }
                    if self.replay(&s, req)? {
                        return Ok(Self::outcome(s.version, false));
                    }
                    return Err(Error::Conflict);
                }
                // Guard EVERY bound session as open inside the SAME RocksDB transaction!
                let mut guards = Vec::with_capacity(bound.len());
                for t in &bound {
                    let hk = t.key("holder")?;
                    let hs = self.holder(t).await?;
                    if hs.record.value.closure_ref.is_some() {
                        return Err(Error::HolderClosed);
                    }
                    guards.push(VersionGuard {
                        namespace: self.namespace.clone(),
                        key: hk.into_bytes(),
                        expected: ExpectedVersion::Version(hs.version),
                    });
                }
                let v = Alias {
                    token: token.clone(),
                    owner_scope: req.caller.clone(),
                    bound_sessions: bound,
                    closure_ref: None,
                };
                let edges = build_alias_edges(&v)?;
                let ver = self
                    .commit_single(&k, "alias", None, &v, req, guards, Some(edges), 0, false)
                    .await?;
                Ok(Self::outcome(ver, false))
            }
            Action::AliasBind {
                token,
                expected,
                session,
            } => {
                let s = self.alias(token).await?;
                if s.record.value.owner_scope != req.caller {
                    return Err(Error::Unauthorized);
                }
                if self.replay(&s, req)? {
                    return Ok(Self::outcome(s.version, false));
                }
                Self::expect(s.version, *expected)?;
                if s.record.value.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                // Guard open existing member(s) + newly bound session inside the SAME commit!
                let mut guards = Vec::new();
                let mut open_existing = 0usize;
                let mut unknown_existing = 0usize;
                for existing in &s.record.value.bound_sessions {
                    let hk = existing.key("holder")?;
                    match self.holder(existing).await {
                        Ok(hs) => {
                            if hs.record.value.closure_ref.is_none() {
                                open_existing += 1;
                                guards.push(VersionGuard {
                                    namespace: self.namespace.clone(),
                                    key: hk.into_bytes(),
                                    expected: ExpectedVersion::Version(hs.version),
                                });
                            }
                        }
                        Err(Error::UnknownHolder) => unknown_existing += 1,
                        Err(e) => return Err(e),
                    }
                }
                if open_existing == 0 {
                    return Err(if unknown_existing > 0 {
                        Error::UnknownHolder
                    } else {
                        Error::HolderClosed
                    });
                }
                let new_hk = session.key("holder")?;
                let new_hs = self.holder(session).await?;
                if new_hs.record.value.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                guards.push(VersionGuard {
                    namespace: self.namespace.clone(),
                    key: new_hk.into_bytes(),
                    expected: ExpectedVersion::Version(new_hs.version),
                });

                let mut v = s.record.value.clone();
                if v.bound_sessions.contains(session) {
                    return Err(Error::Conflict);
                }
                if v.bound_sessions.len() >= MAX_PINS {
                    return Err(Error::Capacity);
                }
                v.bound_sessions.push(session.clone());
                v.bound_sessions.sort();
                let edges = build_alias_edges(&v)?;
                let ver = self
                    .commit_single(
                        &token.key("alias")?,
                        "alias",
                        Some(&s),
                        &v,
                        req,
                        guards,
                        Some(edges),
                        0,
                        false,
                    )
                    .await?;
                Ok(Self::outcome(ver, false))
            }
            Action::AliasClose {
                token,
                expected,
                closure_ref,
            }
            | Action::AliasUnbind {
                token,
                expected,
                closure_ref,
                ..
            } => {
                identifier(closure_ref)?;
                let s = self.alias(token).await?;
                if s.record.value.owner_scope != req.caller {
                    return Err(Error::Unauthorized);
                }
                if self.replay(&s, req)? {
                    return Ok(Self::outcome(s.version, false));
                }
                Self::expect(s.version, *expected)?;
                if s.record.value.closure_ref.is_some() {
                    return Err(Error::HolderClosed);
                }
                let mut v = s.record.value.clone();
                if let Action::AliasUnbind { session, .. } = &req.action {
                    if !v.bound_sessions.contains(session) {
                        return Err(Error::NotFound);
                    }
                    v.bound_sessions.retain(|t| t != session);
                    if v.bound_sessions.is_empty() {
                        v.closure_ref = Some(closure_ref.clone());
                    }
                } else {
                    v.closure_ref = Some(closure_ref.clone());
                }
                let edges = build_alias_edges(&v)?;
                let ver = self
                    .commit_single(
                        &token.key("alias")?,
                        "alias",
                        Some(&s),
                        &v,
                        req,
                        Vec::new(),
                        Some(edges),
                        0,
                        true,
                    )
                    .await?;
                Ok(Self::outcome(ver, false))
            }
            Action::AliasReconcile { token, expected } => {
                let s = self.alias(token).await?;
                if self.replay(&s, req)? {
                    return Ok(Self::outcome(s.version, false));
                }
                Self::expect(s.version, *expected)?;
                if s.record.value.closure_ref.is_some() {
                    return Ok(Self::outcome(s.version, false));
                }
                let mut refs = Vec::new();
                for t in &s.record.value.bound_sessions {
                    match self.holder_state(&Holder::Session(t.clone())).await {
                        Ok((_, Some(w))) => refs.push((t.clone(), w)),
                        // Unknown or open session MUST retain the alias unclosed!
                        Ok((_, None)) | Err(Error::UnknownHolder) => {
                            return Ok(Self::outcome(s.version, false));
                        }
                        Err(e) => return Err(e),
                    }
                }
                if refs.is_empty() {
                    return Err(Error::Corrupt);
                }
                let mut v = s.record.value.clone();
                v.closure_ref = Some(format!("bound-closures-sha256:{}", digest(&json(&refs)?)));
                let edges = build_alias_edges(&v)?;
                let ver = self
                    .commit_single(
                        &token.key("alias")?,
                        "alias",
                        Some(&s),
                        &v,
                        req,
                        Vec::new(),
                        Some(edges),
                        0,
                        true,
                    )
                    .await?;
                Ok(Self::outcome(ver, false))
            }
            Action::Create {
                doc_id,
                holder,
                body_bytes,
            } => {
                self.create_or_pin(req, doc_id, 0, holder, Some(body_bytes))
                    .await
            }
            Action::Pin {
                doc_id,
                expected,
                holder,
            } => {
                self.create_or_pin(req, doc_id, *expected, holder, None)
                    .await
            }
            Action::Update {
                doc_id,
                expected,
                body_bytes,
            } => self.update_document(req, doc_id, *expected, body_bytes).await,
            Action::Unpin {
                doc_id,
                expected,
                holder,
                closure_ref,
            } => {
                identifier(closure_ref)?;
                if self.holder_state(holder).await?.0 != req.caller {
                    return Err(Error::Unauthorized);
                }
                let s = self.document(doc_id).await?;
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
                let edges = build_doc_edges(&v)?;
                let ver = self
                    .commit_single(
                        &document_key(doc_id)?,
                        "document",
                        Some(&s),
                        &v,
                        req,
                        Vec::new(),
                        Some(edges),
                        0,
                        true,
                    )
                    .await?;
                Ok(Self::outcome(ver, false))
            }
            Action::Reconcile { doc_id, expected } => {
                let s = self.document(doc_id).await?;
                if self.replay(&s, req)? || s.record.value.sealed {
                    return Ok(Self::outcome(s.version, s.record.value.sealed));
                }
                Self::expect(s.version, *expected)?;
                let mut v = s.record.value.clone();
                for p in &mut v.pins {
                    if p.closure_ref.is_some() {
                        continue;
                    }
                    match self.holder_state(&p.holder).await {
                        Ok((_, Some(w))) => p.closure_ref = Some(w),
                        // HARD FOUNDER INVARIANT: Unknown or idle/open holder is retention, NEVER closure!
                        Ok((_, None)) | Err(Error::UnknownHolder) => (),
                        Err(e) => return Err(e),
                    }
                }
                if v.pins.iter().all(|p| p.closure_ref.is_some()) {
                    v.sealed = true;
                    v.body_sha256 = None;
                    v.body_len = 0;
                }
                if v == s.record.value {
                    return Ok(Self::outcome(s.version, false));
                }
                let sealed = v.sealed;
                let edges = build_doc_edges(&v)?;
                let ver = self
                    .commit_single(
                        &document_key(doc_id)?,
                        "document",
                        Some(&s),
                        &v,
                        req,
                        Vec::new(),
                        Some(edges),
                        0,
                        true,
                    )
                    .await?;
                Ok(Self::outcome(ver, sealed))
            }
        }
    }

    async fn create_or_pin(
        &self,
        req: &Request,
        doc_id: &str,
        expected: u64,
        holder: &Holder,
        body: Option<&[u8]>,
    ) -> Result<Outcome> {
        holder.validate()?;
        let dk = document_key(doc_id)?;
        if body.is_some_and(|b| b.len() > MAX_BODY_V2) {
            return Err(Error::Capacity);
        }

        let payload_hash = digest(&json(req)?);
        let existing = self.load::<DocumentV2>(&dk, "document").await?;
        if let Some(s) = &existing {
            validate_document_v2(doc_id, &s.record.value)?;
            if s.record.last_op_id == req.op_id {
                if s.record.payload_digest != payload_hash {
                    return Err(Error::OperationMismatch);
                }
                return Ok(Self::outcome(s.version, s.record.value.sealed));
            }
            if let Some(p) = s.record.value.pins.iter().find(|p| p.op_id == req.op_id) {
                if p.payload_digest != payload_hash || p.holder != *holder {
                    return Err(Error::OperationMismatch);
                }
                return Ok(Self::outcome(s.version, s.record.value.sealed));
            }
            if s.record.value.sealed {
                return Err(Error::DocumentGone);
            }
        }

        Self::expect(existing.as_ref().map_or(0, |s| s.version), expected)?;
        if body.is_some() && existing.is_some() {
            return Err(Error::Conflict);
        }
        if body.is_none() && existing.is_none() {
            return Err(Error::NotFound);
        }

        // Collect optimistic VersionGuards proving the holder (and open bound sessions)
        // stay open inside the SAME RocksDB transaction as `doc/<id>`!
        let holder_guards = self.open_holder_guards(holder).await?;

        // Build next document state and pre-check MAX_PINS, MAX_METADATA, AND Capacity
        // BEFORE performing any CF_BLOB write so refused requests write zero blobs!
        let (mut doc, pending_blob) = match (&existing, body) {
            (None, Some(bytes)) => {
                let local_sha: [u8; 32] = Sha256::digest(bytes).into();
                (
                    DocumentV2 {
                        doc_id: doc_id.to_owned(),
                        owner_claim: req.caller.clone(),
                        body_sha256: Some(format_sha256_hex(&local_sha)),
                        body_len: bytes.len() as u64,
                        body_revision: 1,
                        pins: Vec::new(),
                        sealed: false,
                    },
                    Some((bytes, local_sha)),
                )
            }
            (Some(s), None) => (s.record.value.clone(), None),
            _ => return Err(Error::Conflict),
        };

        if let Some(p) = doc.pins.iter_mut().find(|p| p.holder == *holder) {
            if p.closure_ref.is_none() {
                return Err(Error::Conflict);
            }
            *p = Pin {
                holder: holder.clone(),
                closure_ref: None,
                op_id: req.op_id.clone(),
                payload_digest: payload_hash,
            };
        } else {
            if doc.pins.len() >= MAX_PINS {
                return Err(Error::Capacity);
            }
            doc.pins.push(Pin {
                holder: holder.clone(),
                closure_ref: None,
                op_id: req.op_id.clone(),
                payload_digest: payload_hash,
            });
        }

        let edges = build_doc_edges(&doc)?;
        let encoded = Self::encode_record("document", existing.as_ref(), &doc, req)?;
        let extra_charge_bytes = pending_blob.map_or(0, |(b, _)| b.len());
        self.capacity.charge(
            encoded.len().saturating_add(extra_charge_bytes),
            existing.is_none(),
            false,
        )?;

        if let Some((bytes, local_sha)) = pending_blob {
            let persisted_sha = self
                .client
                .put_cas_blob(&self.namespace, bytes, Ack::Flush)
                .await
                .map_err(map_membus_err)?;
            if persisted_sha != local_sha {
                return Err(Error::Corrupt);
            }
        }

        let expected_ver = existing.as_ref().map_or(ExpectedVersion::Absent, |s| {
            ExpectedVersion::Version(s.version)
        });
        let ver = self
            .commit_encoded_bytes(&dk, expected_ver, encoded, holder_guards, Some(edges), None)
            .await?;
        Ok(Self::outcome(ver, false))
    }
}
