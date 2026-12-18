//! Free-space watermark thresholds loaded from the host storage-watermarks profile.
//!
//! The profile is the `oulipoly-membus-storage-watermarks/1` document published by the
//! platform configuration. It lists free-space thresholds per volume and names the volume
//! that holds the scratchpads. Thresholds change in that document, not in this crate.
//!
//! Resolution is explicit and fails closed:
//! - an explicit configuration path, or else the [`WATERMARKS_CONFIG_ENV`] variable, names
//!   the profile; once one is named it must be readable and valid, or resolution fails;
//! - only when neither is set do the built-in thresholds apply.
//!
//! Fields this crate does not read are accepted so the platform configuration can extend the
//! document without a release here. The format string is the gate for incompatible changes.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{Error, Result};

/// Format identifier of the storage-watermarks profile this crate reads.
pub const WATERMARKS_FORMAT: &str = "oulipoly-membus-storage-watermarks/1";

/// Environment variable naming the storage-watermarks profile file.
pub const WATERMARKS_CONFIG_ENV: &str = "MEMBUS_STORAGE_WATERMARKS";

/// Repository the profile's release pin must name.
pub const PINNED_REPOSITORY: &str = "membus-scratchpads";

/// Largest profile file accepted, in bytes.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Maximum accepted wear service life in years, matching the platform profile contract.
pub const MAX_SERVICE_LIFE_YEARS: u64 = 10;

/// Thresholds used when no profile is configured: notice below 1 TB, alert below 700 GB and
/// critical below 400 GB of available space (decimal units).
pub const BUILT_IN_FREE_SPACE: FreeSpaceThresholds = FreeSpaceThresholds {
    notice_below_bytes: 1_000_000_000_000,
    alert_below_bytes: 700_000_000_000,
    critical_below_bytes: 400_000_000_000,
};

/// Free-space floors of one volume. Each level applies strictly below its byte count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeSpaceThresholds {
    pub notice_below_bytes: u64,
    pub alert_below_bytes: u64,
    pub critical_below_bytes: u64,
}

impl FreeSpaceThresholds {
    /// Notice, alert and critical must strictly decrease and stay strictly positive.
    pub fn validate(&self) -> Result<()> {
        if self.notice_below_bytes > self.alert_below_bytes
            && self.alert_below_bytes > self.critical_below_bytes
            && self.critical_below_bytes >= 1
        {
            Ok(())
        } else {
            Err(Error::Invalid(format!(
                "free_space thresholds must satisfy notice ({}) > alert ({}) > critical ({}) >= 1",
                self.notice_below_bytes, self.alert_below_bytes, self.critical_below_bytes
            )))
        }
    }
}

/// Endurance budget of one volume. Validated for consistency against the platform contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WearBudget {
    pub rated_tbw: u64,
    pub service_life_years: u64,
    pub daily_write_budget_gb: u64,
    pub percentage_used_notice: u64,
    pub percentage_used_alert: u64,
}

impl WearBudget {
    pub fn validate(&self) -> Result<()> {
        if self.rated_tbw == 0 || self.service_life_years == 0 || self.daily_write_budget_gb == 0 {
            return Err(Error::Invalid(
                "wear rated_tbw, service_life_years and daily_write_budget_gb must be positive"
                    .into(),
            ));
        }
        if self.service_life_years > MAX_SERVICE_LIFE_YEARS {
            return Err(Error::Invalid(format!(
                "wear service_life_years ({}) exceeds maximum ({MAX_SERVICE_LIFE_YEARS})",
                self.service_life_years
            )));
        }
        let projected_gb =
            u128::from(self.daily_write_budget_gb) * 365 * u128::from(self.service_life_years);
        let rated_gb = u128::from(self.rated_tbw) * 1000;
        if projected_gb > rated_gb {
            return Err(Error::Invalid(format!(
                "wear daily_write_budget_gb ({}) over {} years ({projected_gb} GB) exceeds rated endurance ({rated_gb} GB)",
                self.daily_write_budget_gb, self.service_life_years
            )));
        }
        if !(0 < self.percentage_used_notice
            && self.percentage_used_notice < self.percentage_used_alert
            && self.percentage_used_alert <= 100)
        {
            return Err(Error::Invalid(format!(
                "wear percentages must satisfy 0 < notice ({}) < alert ({}) <= 100",
                self.percentage_used_notice, self.percentage_used_alert
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeProfile {
    pub tier: String,
    pub free_space: FreeSpaceThresholds,
    pub wear: WearBudget,
}

/// The scratchpads release the profile was validated against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasePin {
    pub repository: String,
    pub commit: String,
}

/// Where the scratchpads live. `root` is kept verbatim, including any `${VAR}` template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScratchpadPlacement {
    pub volume: String,
    pub root: String,
}

/// A parsed and validated `oulipoly-membus-storage-watermarks/1` document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageWatermarks {
    pub format: String,
    pub membus_scratchpads: ReleasePin,
    #[serde(deserialize_with = "unique_volumes")]
    pub volumes: BTreeMap<String, VolumeProfile>,
    pub scratchpads: ScratchpadPlacement,
}

impl StorageWatermarks {
    /// Parse and validate a profile. Any defect rejects the whole document.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        let profile: Self = serde_json::from_slice(bytes)
            .map_err(|e| Error::Invalid(format!("storage watermarks are not valid: {e}")))?;
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != WATERMARKS_FORMAT {
            return Err(Error::Invalid(format!(
                "unsupported storage watermarks format {:?}, expected {WATERMARKS_FORMAT:?}",
                self.format
            )));
        }
        if self.membus_scratchpads.repository != PINNED_REPOSITORY {
            return Err(Error::Invalid(format!(
                "release pin names {:?}, expected {PINNED_REPOSITORY:?}",
                self.membus_scratchpads.repository
            )));
        }
        if !is_object_id(&self.membus_scratchpads.commit) {
            return Err(Error::Invalid(
                "release pin commit must be a lowercase hexadecimal Git object id".into(),
            ));
        }
        if self.volumes.is_empty() {
            return Err(Error::Invalid("storage watermarks list no volumes".into()));
        }
        for (name, volume) in &self.volumes {
            let context = |err: Error| match err {
                Error::Invalid(message) => Error::Invalid(format!("volume {name:?}: {message}")),
                other => other,
            };
            if name.trim().is_empty() || volume.tier.trim().is_empty() {
                return Err(context(Error::Invalid(
                    "volume name and tier must be non-empty".into(),
                )));
            }
            volume.free_space.validate().map_err(context)?;
            volume.wear.validate().map_err(context)?;
        }
        let Some(scratch_volume) = self.volumes.get(&self.scratchpads.volume) else {
            return Err(Error::Invalid(format!(
                "scratchpads volume {:?} is not a listed volume",
                self.scratchpads.volume
            )));
        };
        if scratch_volume.free_space.alert_below_bytes < BUILT_IN_FREE_SPACE.alert_below_bytes {
            return Err(Error::Invalid(format!(
                "scratchpads volume {:?} alert_below_bytes ({}) must be at least {} bytes",
                self.scratchpads.volume,
                scratch_volume.free_space.alert_below_bytes,
                BUILT_IN_FREE_SPACE.alert_below_bytes
            )));
        }
        if self.scratchpads.root.trim().is_empty() {
            return Err(Error::Invalid("scratchpads root must be non-empty".into()));
        }
        Ok(())
    }
}

/// Where the active thresholds came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatermarkSource {
    BuiltIn,
    Config(PathBuf),
}

/// Free-space thresholds for the volumes the scratchpads touch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatermarkPolicy {
    source: WatermarkSource,
    /// Thresholds per normalized volume name. Empty for the built-in policy.
    volumes: BTreeMap<String, FreeSpaceThresholds>,
    /// Thresholds for the scratchpads volume, applied to paths on unlisted volumes.
    fallback: FreeSpaceThresholds,
}

impl WatermarkPolicy {
    /// The built-in thresholds, applied to every volume.
    pub fn built_in() -> Self {
        Self {
            source: WatermarkSource::BuiltIn,
            volumes: BTreeMap::new(),
            fallback: BUILT_IN_FREE_SPACE,
        }
    }

    /// Policy from a validated profile recorded as read from `source`.
    pub fn from_profile(profile: &StorageWatermarks, source: WatermarkSource) -> Self {
        let volumes: BTreeMap<_, _> = profile
            .volumes
            .iter()
            .map(|(name, volume)| (normalize_volume(name), volume.free_space))
            .collect();
        let fallback = volumes[&normalize_volume(&profile.scratchpads.volume)];
        Self {
            source,
            volumes,
            fallback,
        }
    }

    /// Read and validate the profile at `path`. Unreadable or invalid files are errors.
    pub fn load(path: &Path) -> Result<Self> {
        let unreadable = |err: std::io::Error| {
            Error::Unavailable(format!(
                "cannot read storage watermarks {}: {err}",
                path.display()
            ))
        };
        let file = std::fs::File::open(path).map_err(unreadable)?;
        if !file.metadata().map_err(unreadable)?.is_file() {
            return Err(Error::Invalid(format!(
                "storage watermarks {} is not a regular file",
                path.display()
            )));
        }
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(unreadable)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(Error::Invalid(format!(
                "storage watermarks {} exceed {MAX_CONFIG_BYTES} bytes",
                path.display()
            )));
        }
        let profile = StorageWatermarks::parse(&bytes).map_err(|err| match err {
            Error::Invalid(message) => Error::Invalid(format!("{}: {message}", path.display())),
            other => other,
        })?;
        Ok(Self::from_profile(
            &profile,
            WatermarkSource::Config(path.to_path_buf()),
        ))
    }

    /// Resolve the policy from an explicit path, else the environment value of
    /// [`WATERMARKS_CONFIG_ENV`], else the built-in thresholds. A named profile that cannot
    /// be loaded is an error and never falls back. An empty variable is also an error.
    pub fn resolve(explicit: Option<&Path>, env_value: Option<OsString>) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::load(path);
        }
        match env_value {
            Some(value) if value.is_empty() => Err(Error::Invalid(format!(
                "{WATERMARKS_CONFIG_ENV} is set but empty"
            ))),
            Some(value) => Self::load(Path::new(&value)),
            None => Ok(Self::built_in()),
        }
    }

    /// Resolve using the current process environment.
    pub fn from_environment(explicit: Option<&Path>) -> Result<Self> {
        Self::resolve(explicit, std::env::var_os(WATERMARKS_CONFIG_ENV))
    }

    pub fn source(&self) -> &WatermarkSource {
        &self.source
    }

    /// Thresholds of a named volume, or of the scratchpads volume when it is not listed.
    pub fn thresholds_for_volume(&self, volume: Option<&str>) -> FreeSpaceThresholds {
        volume
            .and_then(|name| self.volumes.get(&normalize_volume(name)))
            .copied()
            .unwrap_or(self.fallback)
    }

    /// Thresholds of the volume holding `path`. Volumes are matched by drive letter; a path
    /// on an unlisted volume, or one whose volume cannot be named, gets the scratchpads
    /// volume's thresholds.
    pub fn thresholds_for(&self, path: &Path) -> FreeSpaceThresholds {
        self.thresholds_for_volume(drive_letter(path).as_deref())
    }

    /// Available-space floor below which the watermark warns for `path`: its alert threshold.
    pub fn warn_below_bytes(&self, path: &Path) -> u64 {
        self.thresholds_for(path).alert_below_bytes
    }
}

impl Default for WatermarkPolicy {
    fn default() -> Self {
        Self::built_in()
    }
}

/// Volume names compare case-insensitively and without a trailing colon (`d:` is `D`).
fn normalize_volume(name: &str) -> String {
    name.trim().trim_end_matches(':').to_ascii_uppercase()
}

fn is_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Drive letter of the volume holding `path`, when the platform names volumes that way.
#[cfg(windows)]
fn drive_letter(path: &Path) -> Option<String> {
    use std::path::{Component, Prefix};
    let resolved = path.canonicalize().ok()?;
    let Some(Component::Prefix(prefix)) = resolved.components().next() else {
        return None;
    };
    match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
            Some((drive.to_ascii_uppercase() as char).to_string())
        }
        _ => None,
    }
}

#[cfg(not(windows))]
fn drive_letter(_path: &Path) -> Option<String> {
    None
}

/// Deserialize the volume map, rejecting names that repeat after normalization.
fn unique_volumes<'de, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, VolumeProfile>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Volumes;

    impl<'de> Visitor<'de> for Volumes {
        type Value = BTreeMap<String, VolumeProfile>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a map of volume names to volume profiles")
        }

        fn visit_map<A: MapAccess<'de>>(
            self,
            mut access: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut volumes = BTreeMap::new();
            let mut seen = std::collections::BTreeSet::new();
            while let Some((name, profile)) = access.next_entry::<String, VolumeProfile>()? {
                if !seen.insert(normalize_volume(&name)) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate volume {name:?}"
                    )));
                }
                volumes.insert(name, profile);
            }
            Ok(volumes)
        }
    }

    deserializer.deserialize_map(Volumes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "9c51736a0000000000000000000000000000beef";

    fn profile_json(d_alert: u64, e_alert: u64) -> String {
        format!(
            r#"{{
  "format": "oulipoly-membus-storage-watermarks/1",
  "membus_scratchpads": {{ "repository": "membus-scratchpads", "commit": "{PIN}" }},
  "volumes": {{
    "D": {{
      "tier": "hot",
      "free_space": {{
        "notice_below_bytes": 1000000000000,
        "alert_below_bytes": {d_alert},
        "critical_below_bytes": 400000000000
      }},
      "wear": {{
        "rated_tbw": 2400, "service_life_years": 5, "daily_write_budget_gb": 1300,
        "percentage_used_notice": 70, "percentage_used_alert": 85
      }}
    }},
    "E": {{
      "tier": "cold",
      "free_space": {{
        "notice_below_bytes": 1200000000000,
        "alert_below_bytes": {e_alert},
        "critical_below_bytes": 400000000000
      }},
      "wear": {{
        "rated_tbw": 2880, "service_life_years": 5, "daily_write_budget_gb": 400,
        "percentage_used_notice": 70, "percentage_used_alert": 85
      }}
    }}
  }},
  "scratchpads": {{ "volume": "D", "root": "${{MEMBUS_SCRATCHPAD_ROOT}}" }}
}}"#
        )
    }

    fn valid() -> serde_json::Value {
        serde_json::from_str(&profile_json(700_000_000_000, 800_000_000_000)).unwrap()
    }

    fn rejects(value: &serde_json::Value) -> String {
        match StorageWatermarks::parse(value.to_string().as_bytes()) {
            Err(Error::Invalid(message)) => message,
            other => panic!("expected an invalid profile, got {other:?}"),
        }
    }

    fn write(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn parses_the_platform_profile_schema() {
        let profile =
            StorageWatermarks::parse(profile_json(700_000_000_000, 800_000_000_000).as_bytes())
                .unwrap();
        assert_eq!(profile.format, WATERMARKS_FORMAT);
        assert_eq!(profile.membus_scratchpads.repository, "membus-scratchpads");
        assert_eq!(profile.scratchpads.volume, "D");
        assert_eq!(profile.scratchpads.root, "${MEMBUS_SCRATCHPAD_ROOT}");
        assert_eq!(profile.volumes["D"].tier, "hot");
        assert_eq!(profile.volumes["D"].free_space, BUILT_IN_FREE_SPACE);
        assert_eq!(
            profile.volumes["E"].free_space,
            FreeSpaceThresholds {
                notice_below_bytes: 1_200_000_000_000,
                alert_below_bytes: 800_000_000_000,
                critical_below_bytes: 400_000_000_000,
            }
        );
        assert_eq!(profile.volumes["E"].wear.rated_tbw, 2880);
    }

    #[test]
    fn loads_a_valid_profile_and_selects_thresholds_by_volume() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = write(
            &dir,
            "watermarks.json",
            profile_json(750_000_000_000, 900_000_000_000).as_bytes(),
        );
        let policy = WatermarkPolicy::load(&path).unwrap();
        assert_eq!(policy.source(), &WatermarkSource::Config(path.clone()));
        assert_eq!(
            policy.thresholds_for_volume(Some("E")).alert_below_bytes,
            900_000_000_000
        );
        assert_eq!(
            policy.thresholds_for_volume(Some("e:")).alert_below_bytes,
            900_000_000_000
        );
        assert_eq!(
            policy.thresholds_for_volume(Some("D")).alert_below_bytes,
            750_000_000_000
        );
        // Unlisted or unnamed volumes get the scratchpads volume's thresholds.
        assert_eq!(
            policy.thresholds_for_volume(Some("Q")).alert_below_bytes,
            750_000_000_000
        );
        assert_eq!(
            policy.thresholds_for_volume(None).alert_below_bytes,
            750_000_000_000
        );
    }

    #[test]
    fn warn_floor_follows_the_volume_of_an_existing_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut value = valid();
        let letter = drive_letter(dir.path()).unwrap_or_else(|| "D".into());
        let scratch_vol = if letter == "Z" { "Y" } else { "Z" };
        let volumes = value["volumes"].as_object_mut().unwrap();
        let scratch_entry = volumes["D"].clone();
        let mut measured = volumes["E"].clone();
        measured["free_space"] = serde_json::json!({
            "notice_below_bytes": 30, "alert_below_bytes": 20, "critical_below_bytes": 10
        });
        volumes.clear();
        volumes.insert(scratch_vol.into(), scratch_entry);
        volumes.insert(letter.clone(), measured);
        value["scratchpads"]["volume"] = serde_json::json!(scratch_vol);
        let path = write(&dir, "w.json", value.to_string().as_bytes());
        let policy = WatermarkPolicy::load(&path).unwrap();
        assert_eq!(policy.warn_below_bytes(dir.path()), 20);
    }

    #[test]
    fn built_in_thresholds_apply_only_when_nothing_is_configured() {
        let policy = WatermarkPolicy::resolve(None, None).unwrap();
        assert_eq!(policy, WatermarkPolicy::built_in());
        assert_eq!(policy.source(), &WatermarkSource::BuiltIn);
        assert_eq!(policy.warn_below_bytes(Path::new(".")), 700_000_000_000);
        assert_eq!(policy.thresholds_for_volume(Some("E")), BUILT_IN_FREE_SPACE);
        BUILT_IN_FREE_SPACE.validate().unwrap();
    }

    #[test]
    fn explicit_path_wins_over_the_environment() {
        let dir = tempfile::TempDir::new().unwrap();
        let chosen = write(
            &dir,
            "chosen.json",
            profile_json(750_000_000_000, 800_000_000_000).as_bytes(),
        );
        let broken = write(&dir, "broken.json", b"{");
        let policy =
            WatermarkPolicy::resolve(Some(&chosen), Some(broken.into_os_string())).unwrap();
        assert_eq!(policy.source(), &WatermarkSource::Config(chosen));
        assert_eq!(
            policy.thresholds_for_volume(Some("D")).alert_below_bytes,
            750_000_000_000
        );
    }

    #[test]
    fn environment_profile_is_loaded_when_no_path_is_given() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = write(
            &dir,
            "env.json",
            profile_json(750_000_000_000, 850_000_000_000).as_bytes(),
        );
        let policy = WatermarkPolicy::resolve(None, Some(path.clone().into_os_string())).unwrap();
        assert_eq!(policy.source(), &WatermarkSource::Config(path));
        assert_eq!(
            policy.thresholds_for_volume(Some("E")).alert_below_bytes,
            850_000_000_000
        );
    }

    #[test]
    fn configured_but_unusable_profiles_fail_closed() {
        let dir = tempfile::TempDir::new().unwrap();
        let missing = dir.path().join("absent.json");
        assert!(matches!(
            WatermarkPolicy::resolve(Some(&missing), None),
            Err(Error::Unavailable(_))
        ));
        assert!(matches!(
            WatermarkPolicy::resolve(None, Some(missing.clone().into_os_string())),
            Err(Error::Unavailable(_))
        ));
        assert!(matches!(
            WatermarkPolicy::resolve(None, Some(OsString::new())),
            Err(Error::Invalid(_))
        ));
        // A directory is not a profile.
        assert!(WatermarkPolicy::resolve(Some(dir.path()), None).is_err());
        let corrupt = write(&dir, "corrupt.json", b"{\"format\": \"oulipoly-membus");
        assert!(matches!(
            WatermarkPolicy::load(&corrupt),
            Err(Error::Invalid(_))
        ));
        let empty = write(&dir, "empty.json", b"");
        assert!(matches!(
            WatermarkPolicy::load(&empty),
            Err(Error::Invalid(_))
        ));
        let binary = write(&dir, "binary.json", &[0xff, 0xfe, 0x00, 0x7b]);
        assert!(matches!(
            WatermarkPolicy::load(&binary),
            Err(Error::Invalid(_))
        ));
        let mut oversized = valid().to_string().into_bytes();
        oversized.resize(MAX_CONFIG_BYTES as usize + 1, b' ');
        let oversized = write(&dir, "oversized.json", &oversized);
        assert!(matches!(
            WatermarkPolicy::load(&oversized),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn accepts_a_byte_order_mark_and_unknown_fields() {
        let mut value = valid();
        value["volumes"]["D"]["free_space"]["emergency_below_bytes"] = serde_json::json!(1);
        value["published_by"] = serde_json::json!("platform");
        let mut bytes = b"\xEF\xBB\xBF".to_vec();
        bytes.extend_from_slice(value.to_string().as_bytes());
        StorageWatermarks::parse(&bytes).unwrap();
    }

    #[test]
    fn rejects_inverted_or_degenerate_free_space_thresholds() {
        let set = |notice: u64, alert: u64, critical: u64| {
            let mut value = valid();
            value["volumes"]["E"]["free_space"] = serde_json::json!({
                "notice_below_bytes": notice,
                "alert_below_bytes": alert,
                "critical_below_bytes": critical,
            });
            value
        };
        assert!(rejects(&set(700, 800, 400)).contains("volume \"E\""));
        rejects(&set(1000, 300, 400));
        rejects(&set(1000, 400, 400));
        rejects(&set(700, 700, 400));
        rejects(&set(0, 0, 0));
        StorageWatermarks::parse(set(3, 2, 1).to_string().as_bytes()).unwrap();
        rejects(&set(2, 1, 0));

        // Scratchpads volume alert must never drop below the 700 GB floor.
        let mut low_scratch = valid();
        low_scratch["volumes"]["D"]["free_space"] = serde_json::json!({
            "notice_below_bytes": 1_000_000_000_000u64,
            "alert_below_bytes": 699_999_999_999u64,
            "critical_below_bytes": 400_000_000_000u64,
        });
        assert!(rejects(&low_scratch).contains("at least 700000000000 bytes"));
    }

    #[test]
    fn rejects_wrong_types_and_missing_fields() {
        type Mutation = fn(&mut serde_json::Value);
        let cases: [Mutation; 8] = [
            |v| v["volumes"]["D"]["free_space"]["alert_below_bytes"] = (-1).into(),
            |v| v["volumes"]["D"]["free_space"]["alert_below_bytes"] = 7.5e11.into(),
            |v| v["volumes"]["D"]["free_space"]["alert_below_bytes"] = "700".into(),
            |v| v["volumes"]["D"]["free_space"]["alert_below_bytes"] = serde_json::Value::Null,
            |v| {
                v["volumes"]["D"]["free_space"]
                    .as_object_mut()
                    .unwrap()
                    .remove("critical_below_bytes");
            },
            |v| {
                v["volumes"]["D"].as_object_mut().unwrap().remove("wear");
            },
            |v| {
                v.as_object_mut().unwrap().remove("scratchpads");
            },
            |v| v["volumes"] = serde_json::json!([]),
        ];
        for mutate in cases {
            let mut value = valid();
            mutate(&mut value);
            rejects(&value);
        }
        // Values past u64 are rejected rather than truncated.
        let huge = profile_json(700_000_000_000, 800_000_000_000)
            .replace("1200000000000", "18446744073709551616");
        assert!(matches!(
            StorageWatermarks::parse(huge.as_bytes()),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn rejects_profiles_that_do_not_describe_these_scratchpads() {
        let mut value = valid();
        value["format"] = "oulipoly-membus-storage-watermarks/2".into();
        assert!(rejects(&value).contains("format"));

        let mut value = valid();
        value["membus_scratchpads"]["repository"] = "membus".into();
        rejects(&value);

        for commit in ["0000000", "ABCDEF0123456789ABCDEF0123456789ABCDEF01", ""] {
            let mut value = valid();
            value["membus_scratchpads"]["commit"] = commit.into();
            rejects(&value);
        }

        let mut value = valid();
        value["scratchpads"]["volume"] = "F".into();
        assert!(rejects(&value).contains("not a listed volume"));

        let mut value = valid();
        value["scratchpads"]["root"] = " ".into();
        rejects(&value);

        let mut value = valid();
        value["volumes"] = serde_json::json!({});
        rejects(&value);

        let mut value = valid();
        value["volumes"]["E"]["tier"] = "".into();
        rejects(&value);
    }

    #[test]
    fn rejects_inconsistent_wear_budgets() {
        let set = |field: &str, number: u64| {
            let mut value = valid();
            value["volumes"]["D"]["wear"][field] = number.into();
            value
        };
        rejects(&set("rated_tbw", 0));
        rejects(&set("rated_tbw", 1));
        rejects(&set("service_life_years", 0));
        rejects(&set("service_life_years", 11));
        rejects(&set("daily_write_budget_gb", 0));
        rejects(&set("daily_write_budget_gb", 1400));
        rejects(&set("percentage_used_notice", 0));
        rejects(&set("percentage_used_notice", 85));
        rejects(&set("percentage_used_alert", 101));
    }

    #[test]
    fn rejects_duplicate_volumes_and_fields() {
        let base = profile_json(700_000_000_000, 800_000_000_000);
        let duplicate_volume = base.replacen("\"E\": {", "\"d\": {", 1);
        assert!(matches!(
            StorageWatermarks::parse(duplicate_volume.as_bytes()),
            Err(Error::Invalid(message)) if message.contains("duplicate volume")
        ));
        let duplicate_field = base.replacen(
            "\"alert_below_bytes\": 700000000000,",
            "\"alert_below_bytes\": 700000000000, \"alert_below_bytes\": 1,",
            1,
        );
        assert!(matches!(
            StorageWatermarks::parse(duplicate_field.as_bytes()),
            Err(Error::Invalid(_))
        ));
    }
}
