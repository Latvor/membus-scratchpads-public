//! Membus reads and guarded writes of one run's records, and the record keys they use.

use membus::{
    Ack, Client, ExpectedVersion, MembusError, MutationOp, ScanOptions, StoredRecord, VersionGuard,
    WriteMutation,
};
use serde::{de::DeserializeOwned, Serialize};

use super::records::{ArtifactRecord, RunRecord, ScannedArtifact};
use super::ArtifactRun;
use crate::{digest, identifier, json, Error, Result};

impl ArtifactRun {
    pub(super) async fn scan(&self) -> Result<Vec<ScannedArtifact>> {
        let prefix = self.artifact_prefix.as_bytes();
        let rows = scan_all(&self.client, &self.namespace, prefix).await?;
        let mut artifacts = Vec::with_capacity(rows.len());
        for row in rows {
            let (_, record): (_, ArtifactRecord) = decode(&row)?;
            if row.key != self.artifact_key(&record.id)? {
                return Err(Error::Corrupt);
            }
            artifacts.push(ScannedArtifact {
                written_at_ms: row.meta.ts_ms,
                record,
            });
        }
        Ok(artifacts)
    }

    pub(super) async fn run(&self) -> Result<(u64, RunRecord)> {
        let (version, record) = self.load(&self.run_key).await?.ok_or(Error::NotFound)?;
        self.validate_run(&record)?;
        Ok((version, record))
    }

    pub(super) fn validate_run(&self, record: &RunRecord) -> Result<()> {
        if record.owner != self.owner {
            return Err(Error::Unauthorized);
        }
        if record.root_binding != self.root_binding {
            return Err(Error::Conflict);
        }
        if record.usage.charged_bytes > record.usage.policy.disk_budget_bytes
            || record.usage.artifact_count > record.usage.policy.artifact_limit
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    pub(super) fn artifact_key(&self, id: &str) -> Result<Vec<u8>> {
        identifier(id)?;
        Ok(format!("{}{}", self.artifact_prefix, digest(id.as_bytes())).into_bytes())
    }

    pub(super) async fn load_artifact(&self, id: &str) -> Result<Option<(u64, ArtifactRecord)>> {
        let record = self.load::<ArtifactRecord>(&self.artifact_key(id)?).await?;
        if record.as_ref().is_some_and(|(_, stored)| stored.id != id) {
            return Err(Error::Corrupt);
        }
        Ok(record)
    }

    pub(super) async fn load<T: DeserializeOwned>(&self, key: &[u8]) -> Result<Option<(u64, T)>> {
        self.client
            .get(&self.namespace, key)
            .await
            .map_err(map_membus_err)?
            .as_ref()
            .map(decode)
            .transpose()
    }

    pub(super) async fn store(
        &self,
        key: &[u8],
        expected: ExpectedVersion,
        value: &impl Serialize,
    ) -> Result<u64> {
        let commit = self
            .client
            .cas(&self.namespace, key, &json(value)?, Ack::Flush, expected)
            .await
            .map_err(map_membus_err)?;
        commit.versions.first().copied().ok_or(Error::Corrupt)
    }

    /// Commit the run record and one artifact record together. `None` removes the artifact.
    pub(super) async fn update_pair(
        &self,
        version: u64,
        run: &RunRecord,
        artifact_key: &[u8],
        artifact_version: ExpectedVersion,
        artifact: Option<&ArtifactRecord>,
    ) -> Result<(u64, u64)> {
        let mutations = [
            (
                &self.run_key[..],
                ExpectedVersion::Version(version),
                Some(json(run)?),
            ),
            (
                artifact_key,
                artifact_version,
                artifact.map(json).transpose()?,
            ),
        ];
        let (guards, writes) = mutations
            .into_iter()
            .map(|(key, expected, value)| {
                (
                    VersionGuard {
                        namespace: self.namespace.clone(),
                        key: key.to_vec(),
                        expected,
                    },
                    WriteMutation {
                        namespace: self.namespace.clone(),
                        key: key.to_vec(),
                        op: value.map_or(MutationOp::Remove, |value| MutationOp::Put { value }),
                    },
                )
            })
            .unzip();
        let commit = self
            .client
            .commit_tx(guards, writes, Ack::Flush)
            .await
            .map_err(map_membus_err)?;
        match commit.versions.as_slice() {
            [run, artifact] => Ok((*run, *artifact)),
            _ => Err(Error::Corrupt),
        }
    }
}

pub(crate) fn decode<T: DeserializeOwned>(row: &StoredRecord) -> Result<(u64, T)> {
    Ok((
        row.meta.version,
        serde_json::from_slice(&row.value).map_err(|_| Error::Corrupt)?,
    ))
}

/// Owner and root binding of a stored run record, without exposing the record itself.
pub(crate) fn run_binding(row: &StoredRecord) -> Result<(String, String)> {
    let (_, record): (_, RunRecord) = decode(row)?;
    Ok((record.owner, record.root_binding))
}

pub(crate) fn map_membus_err(err: MembusError) -> Error {
    match err {
        MembusError::Conflict { .. } | MembusError::TxConflict(_) => Error::Conflict,
        MembusError::Corruption(_) => Error::Corrupt,
        MembusError::InvalidArgument(message) => Error::Invalid(message),
        // A disconnected caller cannot know whether a durable reservation settled.
        MembusError::Closed | MembusError::Io(_) => Error::Uncertain(err.to_string()),
        other => Error::Unavailable(other.to_string()),
    }
}

/// Read every record under `prefix`, failing closed on a cursor that does not advance.
pub(crate) async fn scan_all(
    client: &Client,
    namespace: &str,
    prefix: &[u8],
) -> Result<Vec<StoredRecord>> {
    let mut rows = Vec::new();
    let mut options = ScanOptions::default();
    loop {
        let page = client
            .scan_prefix(namespace, prefix, options.clone(), None)
            .await
            .map_err(map_membus_err)?;
        rows.extend(page.records);
        match page.next_cursor {
            Some(cursor) if options.after_key.as_ref().is_none_or(|old| cursor > *old) => {
                options.after_key = Some(cursor)
            }
            None if !page.truncated => return Ok(rows),
            _ => return Err(Error::Corrupt),
        }
    }
}
