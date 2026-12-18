//! A run's output lifecycle: provision the budget, publish under admission, stream a payload
//! back, acknowledge consumption, and reap expired or abandoned payloads.

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::PathBuf;

use membus::{ExpectedVersion, ScanOptions};
use serde::{Deserialize, Serialize};

use super::files::{
    ensure_absent, fingerprint, io_error, plain_path, transfer, unlink, write_payload,
};
use super::policy::{expiration, expired, now_ms, Consumption, RunPolicy, RunUsage};
use super::records::{ArtifactRecord, ArtifactState, RunRecord};
use super::run_lock::blocking;
use super::store::{decode, map_membus_err};
use super::ArtifactRun;
use crate::{digest, identifier, Error, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapResult {
    pub expired: u64,
    pub abandoned: u64,
    /// Logical bytes released from the run's budget, including abandoned reservations.
    pub released_bytes: u64,
}

impl ArtifactRun {
    /// Provision an immutable budget. An exact retry returns the current usage.
    pub async fn init(&self, policy: RunPolicy) -> Result<RunUsage> {
        if policy.disk_budget_bytes == 0 || policy.artifact_limit == 0 {
            return Err(Error::Invalid("run budgets must be positive".into()));
        }
        let mut lock = self.lock(true).await?;
        let record = match self.load::<RunRecord>(&self.run_key).await? {
            Some((_, record)) => {
                self.validate_run(&record)?;
                if record.usage.policy != policy {
                    return Err(Error::OperationMismatch);
                }
                record
            }
            None => {
                // A prior initialized directory belongs to its original resident.
                if lock.metadata().map_err(io_error)?.len() != 0 {
                    return Err(Error::Conflict);
                }
                expiration(now_ms()?, policy.retention_ms)?;
                let record = RunRecord {
                    owner: self.owner.clone(),
                    root_binding: self.root_binding.clone(),
                    usage: RunUsage {
                        policy,
                        charged_bytes: 0,
                        artifact_count: 0,
                    },
                };
                self.store(&self.run_key, ExpectedVersion::Absent, &record)
                    .await?;
                record
            }
        };
        if lock.metadata().map_err(io_error)?.len() == 0 {
            lock.write_all(b"initialized").map_err(io_error)?;
            lock.sync_all().map_err(io_error)?;
        }
        Ok(record.usage)
    }

    pub async fn usage(&self) -> Result<RunUsage> {
        Ok(self.run().await?.1.usage)
    }

    /// Reserve quota before streaming the declared number of bytes from a regular file.
    /// The source must be immutable for the duration of the call. An exact retry of a
    /// published ID returns its original identity without charging the run again.
    pub async fn publish(&self, id: &str, source: File) -> Result<Artifact> {
        let key = self.artifact_key(id)?;
        let metadata = source.metadata().map_err(io_error)?;
        if !metadata.is_file() {
            return Err(Error::Invalid(
                "artifact source must be a regular file".into(),
            ));
        }
        let bytes = metadata.len();
        let lock = self.lock(false).await?;
        let (mut run_version, mut run) = self.run().await?;
        let path = self.payload(id);
        if let Some((version, record)) = self.load_artifact(id).await? {
            match &record.state {
                ArtifactState::Ready(sha) | ArtifactState::Consumed(sha, _) => {
                    if record.bytes != bytes {
                        return Err(Error::OperationMismatch);
                    }
                    let sha = sha.clone();
                    let (_, actual) = blocking(lock, move || {
                        let actual = fingerprint(source, bytes)?;
                        if sha != actual {
                            return Err(Error::OperationMismatch);
                        }
                        plain_path(&path, false)?;
                        if fingerprint(File::open(path).map_err(io_error)?, bytes)? != sha {
                            return Err(Error::Corrupt);
                        }
                        Ok(actual)
                    })
                    .await?;
                    return Ok(Artifact {
                        id: id.into(),
                        bytes,
                        sha256: actual,
                    });
                }
                ArtifactState::Writing | ArtifactState::Removing(None) => {
                    (run_version, _) = self
                        .remove(&mut run, run_version, version, record, None)
                        .await?;
                }
                _ => return Err(Error::DocumentGone),
            }
        }
        ensure_absent(&path)?;
        run.usage.charged_bytes = run
            .usage
            .charged_bytes
            .checked_add(bytes)
            .filter(|&total| total <= run.usage.policy.disk_budget_bytes)
            .ok_or(Error::Capacity)?;
        if run.usage.artifact_count >= run.usage.policy.artifact_limit {
            return Err(Error::Capacity);
        }
        run.usage.artifact_count += 1;
        let mut record = ArtifactRecord {
            id: id.into(),
            bytes,
            state: ArtifactState::Writing,
        };
        let (_, version) = self
            .update_pair(
                run_version,
                &run,
                &key,
                ExpectedVersion::Absent,
                Some(&record),
            )
            .await?;
        let (lock, sha256) = blocking(lock, move || write_payload(&path, source, bytes)).await?;
        let _lock = lock;
        record.state = ArtifactState::Ready(sha256.clone());
        self.store(&key, ExpectedVersion::Version(version), &record)
            .await?;
        Ok(Artifact {
            id: id.into(),
            bytes,
            sha256,
        })
    }

    /// Stream an available artifact to the consumer after verifying its stored fingerprint.
    /// Successful delivery is separate from the consumer's explicit acknowledgement.
    pub async fn copy_to<W: Write + Send + 'static>(&self, id: &str, mut output: W) -> Result<()> {
        let lock = self.lock(false).await?;
        self.run().await?;
        let (_, record) = self.load_artifact(id).await?.ok_or(Error::NotFound)?;
        let sha = match record.state {
            ArtifactState::Ready(sha) => sha,
            ArtifactState::Consumed(sha, receipt) if !expired(&receipt, now_ms()?) => sha,
            ArtifactState::Writing => return Err(Error::ReconciliationRequired),
            _ => return Err(Error::DocumentGone),
        };
        let path = self.payload(id);
        blocking(lock, move || {
            plain_path(&path, false)?;
            let mut file = File::open(path).map_err(io_error)?;
            if transfer(&mut file, io::sink(), record.bytes)? != sha {
                return Err(Error::Corrupt);
            }
            file.rewind().map_err(io_error)?;
            if io::copy(&mut file.take(record.bytes), &mut output).map_err(io_error)?
                != record.bytes
            {
                return Err(Error::Corrupt);
            }
            output.flush().map_err(io_error)
        })
        .await?;
        Ok(())
    }

    /// Acknowledge exact consumption. Replay of the same receipt preserves the first deadline.
    pub async fn consume(&self, id: &str, reference: &str) -> Result<Consumption> {
        identifier(reference)?;
        let key = self.artifact_key(id)?;
        let _lock = self.lock(false).await?;
        let (_, run) = self.run().await?;
        let (version, mut record) = self.load_artifact(id).await?.ok_or(Error::NotFound)?;
        let sha = match record.state {
            ArtifactState::Ready(sha) => sha,
            ArtifactState::Consumed(_, receipt)
            | ArtifactState::Removing(Some(receipt))
            | ArtifactState::Removed(receipt) => {
                return if receipt.reference == reference {
                    Ok(receipt)
                } else {
                    Err(Error::OperationMismatch)
                };
            }
            ArtifactState::Orphaned(orphan) => {
                return match orphan.consumption {
                    Some(receipt) if receipt.reference == reference => Ok(receipt),
                    _ => Err(Error::DocumentGone),
                };
            }
            _ => return Err(Error::ReconciliationRequired),
        };
        let consumed_at_ms = now_ms()?;
        let expires_at_ms = expiration(consumed_at_ms, run.usage.policy.retention_ms)?;
        let receipt = Consumption {
            reference: reference.into(),
            consumed_at_ms,
            expires_at_ms,
        };
        record.state = ArtifactState::Consumed(sha, receipt.clone());
        self.store(&key, ExpectedVersion::Version(version), &record)
            .await?;
        Ok(receipt)
    }

    /// Delete expired payloads and recover abandoned writes for the exact run.
    /// Failed removals stay charged and are retried by the next call.
    pub async fn reap(&self) -> Result<ReapResult> {
        let _lock = self.lock(false).await?;
        let (mut run_version, mut run) = self.run().await?;
        let cutoff = now_ms()?;
        let mut result = ReapResult::default();
        let mut options = ScanOptions::default();
        loop {
            let page = self
                .client
                .scan_prefix(
                    &self.namespace,
                    self.artifact_prefix.as_bytes(),
                    options.clone(),
                    None,
                )
                .await
                .map_err(map_membus_err)?;
            for row in page.records {
                let (version, record): (_, ArtifactRecord) = decode(&row)?;
                if row.key != self.artifact_key(&record.id)? {
                    return Err(Error::Corrupt);
                }
                let receipt = match &record.state {
                    ArtifactState::Writing | ArtifactState::Removing(None) => None,
                    ArtifactState::Consumed(_, receipt) if expired(receipt, cutoff) => {
                        Some(receipt.clone())
                    }
                    ArtifactState::Removing(Some(receipt)) => Some(receipt.clone()),
                    ArtifactState::Removed(_) | ArtifactState::Orphaned(_) => {
                        // Retry the unlink if filesystem recovery restored the directory entry,
                        // or if an orphan reclamation stopped between its record and unlink.
                        unlink(&self.payload(&record.id))?;
                        continue;
                    }
                    _ => continue,
                };
                let bytes = record.bytes;
                let abandoned = receipt.is_none();
                (run_version, _) = self
                    .remove(&mut run, run_version, version, record, receipt)
                    .await?;
                result.abandoned += u64::from(abandoned);
                result.expired += u64::from(!abandoned);
                result.released_bytes += bytes;
            }
            match page.next_cursor {
                Some(cursor) if options.after_key.as_ref().is_none_or(|old| cursor > *old) => {
                    options.after_key = Some(cursor)
                }
                None if !page.truncated => return Ok(result),
                _ => return Err(Error::Corrupt),
            }
        }
    }

    /// Fence, unlink and release one payload. A receipt leaves a `Removed` tombstone that keeps
    /// the artifact ID charged; without one the abandoned record and its ID are released.
    /// Returns the new run version and the unlinked file length.
    pub(super) async fn remove(
        &self,
        run: &mut RunRecord,
        run_version: u64,
        mut version: u64,
        mut record: ArtifactRecord,
        receipt: Option<Consumption>,
    ) -> Result<(u64, Option<u64>)> {
        let key = self.artifact_key(&record.id)?;
        let expected = ExpectedVersion::Version(version);
        if !matches!(record.state, ArtifactState::Removing(_)) {
            // Fence a late publish before touching the file, even after an ambiguous reply.
            record.state = ArtifactState::Removing(receipt.clone());
            version = self.store(&key, expected, &record).await?;
        }
        let remaining = run
            .usage
            .charged_bytes
            .checked_sub(record.bytes)
            .ok_or(Error::Corrupt)?;
        let path = self.payload(&record.id);
        let unlinked = unlink(&path)?;
        run.usage.charged_bytes = remaining;
        let tombstone = match receipt {
            Some(receipt) => {
                record.state = ArtifactState::Removed(receipt);
                Some(&record)
            }
            None => {
                run.usage.artifact_count = run
                    .usage
                    .artifact_count
                    .checked_sub(1)
                    .ok_or(Error::Corrupt)?;
                None
            }
        };
        let (new_version, _) = self
            .update_pair(
                run_version,
                run,
                &key,
                ExpectedVersion::Version(version),
                tombstone,
            )
            .await?;
        Ok((new_version, unlinked))
    }

    /// Path of an artifact's payload file. The name is the digest of the artifact ID.
    pub(super) fn payload(&self, id: &str) -> PathBuf {
        self.directory.join(digest(id.as_bytes()))
    }
}
