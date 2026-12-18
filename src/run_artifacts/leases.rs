//! Session leases on a run. A lease binds the run to one open session holder of the run's
//! owner and ends only when that session records an explicit closure witness.

use membus::{Ack, ExpectedVersion, MutationOp, VersionGuard, WriteMutation};
use serde::{Deserialize, Serialize};

use super::policy::now_ms;
use super::store::{decode, map_membus_err, scan_all};
use super::ArtifactRun;
use crate::v2_resident::ScratchpadsV2;
use crate::{digest, json, Capacity, Error, Result, Token};

/// A run's binding to one session holder. It ends only by that session's explicit closure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunLease {
    pub session: Token,
    pub leased_at_ms: u64,
}

/// Lease-derived state of a run, read under its lock.
pub(super) enum Leases {
    None,
    Live,
    /// Latest closure write time and a digest of every (session, closure witness) pair.
    Closed {
        closed_at_ms: u64,
        evidence: String,
    },
}

impl ArtifactRun {
    /// Bind the run to an open session holder that the run's owner registered. The holder's
    /// open edition guards the commit, so a concurrent closure refuses the lease, and the run
    /// lock orders the lease against every reclamation. An exact retry returns the stored
    /// lease. Only the session's explicit closure witness ends it.
    pub async fn lease(&self, session: &Token) -> Result<RunLease> {
        let key = self.lease_key(session)?;
        let holder_key = session.key("holder")?.into_bytes();
        let _lock = self.lock(false).await?;
        self.run().await?;
        if let Some((_, lease)) = self.load::<RunLease>(&key).await? {
            return if lease.session == *session {
                Ok(lease)
            } else {
                Err(Error::Corrupt)
            };
        }
        let holder = self.sessions().holder(session).await?;
        if holder.record.value.owner_claim != self.owner {
            return Err(Error::Unauthorized);
        }
        if holder.record.value.closure_ref.is_some() {
            return Err(Error::HolderClosed);
        }
        let lease = RunLease {
            session: session.clone(),
            leased_at_ms: now_ms()?,
        };
        let guard = |key: Vec<u8>, expected| VersionGuard {
            namespace: self.namespace.clone(),
            key,
            expected,
        };
        let guards = vec![
            guard(holder_key, ExpectedVersion::Version(holder.version)),
            guard(key.clone(), ExpectedVersion::Absent),
        ];
        let write = WriteMutation {
            namespace: self.namespace.clone(),
            key,
            op: MutationOp::Put {
                value: json(&lease)?,
            },
        };
        self.client
            .commit_tx(guards, vec![write], Ack::Flush)
            .await
            .map_err(map_membus_err)?;
        Ok(lease)
    }

    /// Every lease of the run, in key order. Reads only.
    pub async fn leases(&self) -> Result<Vec<RunLease>> {
        let prefix = self.lease_prefix.as_bytes();
        let rows = scan_all(&self.client, &self.namespace, prefix).await?;
        rows.iter()
            .map(|row| {
                let (_, lease): (_, RunLease) = decode(row)?;
                if row.key != self.lease_key(&lease.session)? {
                    return Err(Error::Corrupt);
                }
                Ok(lease)
            })
            .collect()
    }

    /// Read each leased session's closure. An open, unknown, or foreign-owner session keeps
    /// the run live.
    pub(super) async fn lease_state(&self, leases: &[RunLease]) -> Result<Leases> {
        if leases.is_empty() {
            return Ok(Leases::None);
        }
        let sessions = self.sessions();
        let mut closed_at_ms = 0u64;
        let mut witnesses = Vec::with_capacity(leases.len());
        for lease in leases {
            match sessions.holder_with_stat(&lease.session).await {
                Ok((snapshot, stat)) => {
                    if snapshot.record.value.owner_claim != self.owner {
                        return Ok(Leases::Live);
                    }
                    let Some(witness) = snapshot.record.value.closure_ref else {
                        return Ok(Leases::Live);
                    };
                    closed_at_ms = closed_at_ms.max(stat.written_at_ms);
                    witnesses.push((&lease.session, witness));
                }
                Err(Error::UnknownHolder) => return Ok(Leases::Live),
                Err(err) => return Err(err),
            }
        }
        Ok(Leases::Closed {
            closed_at_ms,
            evidence: format!("sessions-closed-sha256:{}", digest(&json(&witnesses)?)),
        })
    }

    fn lease_key(&self, session: &Token) -> Result<Vec<u8>> {
        session.validate()?;
        Ok(format!("{}{}", self.lease_prefix, digest(&json(session)?)).into_bytes())
    }

    /// Read-only view of the session holders in this namespace.
    fn sessions(&self) -> ScratchpadsV2 {
        // The default capacity refuses every write.
        ScratchpadsV2::new(
            self.client.clone(),
            self.namespace.clone(),
            Capacity::default(),
        )
    }
}
