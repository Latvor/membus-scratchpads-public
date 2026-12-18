//! A run's immutable budget, its charged usage, consumption receipts and their deadlines.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPolicy {
    /// Maximum aggregate logical payload bytes, including unfinished reservations.
    pub disk_budget_bytes: u64,
    /// Maximum number of distinct published artifact IDs, including deletion receipts.
    pub artifact_limit: u64,
    /// Time from the first acknowledged consumption to eligibility for deletion.
    pub retention_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunUsage {
    pub policy: RunPolicy,
    pub charged_bytes: u64,
    pub artifact_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consumption {
    pub reference: String,
    pub consumed_at_ms: u64,
    pub expires_at_ms: u64,
}

pub(crate) fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| duration.as_millis().try_into().ok())
        .ok_or_else(|| Error::Unavailable("invalid system clock".into()))
}

pub(super) fn expired(receipt: &Consumption, cutoff: u64) -> bool {
    cutoff >= receipt.expires_at_ms
}

pub(super) fn expiration(consumed_at: u64, retention: u64) -> Result<u64> {
    consumed_at
        .checked_add(retention)
        .ok_or_else(|| Error::Invalid("retention deadline overflows the clock".into()))
}
