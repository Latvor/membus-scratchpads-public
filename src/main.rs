//! Local CLI. Reads only explicitly named input files and an explicit membus v2 endpoint.
use membus_scratchpads::{
    disk_telemetry::{self, WatermarkAdvisory, WatermarkLevel, DEFAULT_IDLE_AFTER_MS},
    reclaim_audit::ReclaimAudit,
    run_artifacts::{ArtifactRun, RunPolicy},
    scratch_gc::{GcOutcome, GcPolicy, ScratchGc},
    v2_resident::{
        contract_v2_digest, DocumentStatus, ScratchpadsV2, MAX_BODY_V2, PROTOCOL_V2,
    },
    watermark_policy::WatermarkPolicy,
    *,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

type Options = BTreeMap<String, Vec<String>>;

const HELP: &str = "scratch contract [--v2]\nscratch get DOC --pipe PIPE|--endpoint tcp://HOST:PORT --contract-digest SHA256\nscratch status DOC --pipe PIPE|--endpoint tcp://HOST:PORT --contract-digest SHA256\nscratch held-by --holder-session ID GENERATION | --holder-alias ID GENERATION --pipe PIPE|--endpoint tcp://HOST:PORT --contract-digest SHA256\nscratch create --id DOC --holder-session ID GENERATION --text-file FILE [common flags]\nscratch update|pin|unpin|reconcile DOC --expected KVREV [common flags]\nscratch holder register|close ID GENERATION [common flags]\nscratch alias create|bind|unbind|close|reconcile ID GENERATION [common flags]\nMutations require --caller CLAIM --op-id ID, expected revisions for existing records, and explicit --growth-bytes N --closure-bytes N --new-keys N for an owned isolated pilot.\nClose/unpin/unbind require --closure-ref REF. Holder register requires --registration-ref REF.\nAlias create requires --bound-session ID GENERATION; bind/unbind require --session ID GENERATION.\nExplicit owner-closure witness only: no TTL auto-expiry or automatic deletion of unsealed holds.
scratch footprint --holder-session ID GENERATION | --holder-alias ID GENERATION [--idle-after-ms N] --pipe PIPE|--endpoint tcp://HOST:PORT --contract-digest SHA256
scratch reclaim-plan --holder-session ID GENERATION | --holder-alias ID GENERATION --pipe PIPE|--endpoint tcp://HOST:PORT --contract-digest SHA256
scratch disk-watermark --path DIR [--warn-free-bytes N | --watermark-config FILE]
Footprints and reclaim plans only read. Idle-unfinished scratchpads are retained and are never reclaim candidates.
The watermark warns below the alert threshold of the volume holding the path and never deletes anything.
Thresholds come from the storage-watermarks profile named by --watermark-config FILE or, without it,
by the MEMBUS_STORAGE_WATERMARKS environment variable. A named profile that is unreadable or invalid
fails the command. Only when neither is set does the built-in alert of 700000000000 bytes apply.
--warn-free-bytes N (or --target-free-bytes N for gc and audit) overrides the profile.";

const KNOWN_FLAGS: &[&str] = &[
    "pipe",
    "endpoint",
    "contract-digest",
    "caller",
    "op-id",
    "expected",
    "growth-bytes",
    "closure-bytes",
    "new-keys",
    "id",
    "holder-session",
    "holder-alias",
    "session",
    "alias",
    "text-file",
    "registration-ref",
    "closure-ref",
    "bound-session",
    "scratch-root",
    "disk-budget-bytes",
    "artifact-limit",
    "retention-ms",
    "artifact-file",
    "consumption-ref",
    "idle-after-ms",
    "warn-free-bytes",
    "watermark-config",
    "path",
    "dry-run",
    "execute",
    "target-free-bytes",
    "require-volume",
];

const ARTIFACT_HELP: &str = "scratch artifact init RUN --disk-budget-bytes N --artifact-limit N --retention-ms N [artifact flags]
scratch artifact usage|reap RUN [artifact flags]
scratch artifact put RUN ARTIFACT --artifact-file FILE [artifact flags]
scratch artifact get RUN ARTIFACT [artifact flags]
scratch artifact consume RUN ARTIFACT --consumption-ref REF [artifact flags]
scratch artifact footprint RUN [--idle-after-ms N] [--warn-free-bytes N | --watermark-config FILE] [artifact flags]
scratch artifact reclaim-plan RUN [--warn-free-bytes N | --watermark-config FILE] [artifact flags]
scratch artifact lease RUN --session ID GENERATION [artifact flags]
scratch artifact gc --dry-run | --execute --op-id ID [--target-free-bytes N | --watermark-config FILE] [--idle-after-ms N] [--require-volume PATH] [artifact flags]
scratch artifact audit --dry-run [--target-free-bytes N | --watermark-config FILE] [--idle-after-ms N] [--require-volume PATH] [artifact flags]
Artifact flags require --scratch-root DIR --caller CLAIM --pipe PIPE|--endpoint tcp://HOST:PORT --contract-digest SHA256.
Use a private scratch root and one resident for that root. Put reserves logical payload bytes before copying.
Get writes verified bytes to stdout. A successful consumer explicitly acknowledges with consume.
Schedule reap for each run to unlink expired files and recover interrupted writes.
Lease binds a run to an open session the caller registered; only that session's explicit closure ends it.
GC covers every run the caller owns in the scratch root and requires exactly one of --dry-run or --execute.
It removes, oldest first, until the volume reaches --target-free-bytes (default: the profile alert), only
consumed payloads past their retention deadline and payloads of orphaned runs, whose every leased
session is explicitly closed with no write since and whose retention has passed since that closure.
A run leased by any open session, active or idle, is never touched. Unconsumed payloads of other
runs, in-flight, unexpired and foreign payloads are never removed. --require-volume refuses unless
the scratch root is on the same volume as PATH. --execute stores its receipt in Membus under --op-id.
Audit runs the same dry run between two captures of the namespace and scratch root, reports free
space against the target, and checks the selection against an independent oracle: nothing selected
in a run leased by a live (active, idle or unknown) session, every total exact, nothing written or
removed, and each live session's footprint digest unchanged. It exits 1 when any check fails.";

#[derive(Debug)]
enum CliError {
    Usage(String),
    Runtime(String),
}

enum Command {
    Contract,
    ContractV2,
    Help,
    Get {
        endpoint: membus::Endpoint,
        doc_id: String,
    },
    Status {
        endpoint: membus::Endpoint,
        doc_id: String,
    },
    HeldBy {
        endpoint: membus::Endpoint,
        holder: Holder,
    },
    Mutate {
        endpoint: membus::Endpoint,
        capacity: Capacity,
        request: Request,
    },
    Artifact {
        endpoint: membus::Endpoint,
        root: PathBuf,
        run: String,
        caller: String,
        operation: ArtifactOperation,
    },
    Footprint {
        endpoint: membus::Endpoint,
        holder: Holder,
        idle_after_ms: u64,
    },
    ReclaimPlan {
        endpoint: membus::Endpoint,
        holder: Holder,
    },
    DiskWatermark {
        path: PathBuf,
        warn_below: Floor,
    },
    Gc {
        endpoint: membus::Endpoint,
        root: PathBuf,
        caller: String,
        /// `None` is a dry run.
        op_id: Option<String>,
        target: Floor,
        idle_after_ms: u64,
        require_volume: Option<PathBuf>,
    },
    Audit {
        endpoint: membus::Endpoint,
        root: PathBuf,
        caller: String,
        target: Floor,
        idle_after_ms: u64,
        require_volume: Option<PathBuf>,
    },
}

/// Where a free-space floor comes from. A profile is read only when the command runs.
enum Floor {
    /// An explicit byte count from the command line.
    Bytes(u64),
    /// The alert threshold of the storage-watermarks profile for the measured volume: the
    /// named file, else the environment's profile, else the built-in thresholds.
    Profile(Option<PathBuf>),
}

impl Floor {
    /// A byte-count flag and an explicit profile are mutually exclusive.
    fn parse(options: &Options, bytes_flag: &str) -> std::result::Result<Self, String> {
        let config = options
            .contains_key("watermark-config")
            .then(|| flag(options, "watermark-config").map(PathBuf::from))
            .transpose()?;
        match (options.contains_key(bytes_flag), config) {
            (true, Some(_)) => Err(format!(
                "--{bytes_flag} and --watermark-config are mutually exclusive"
            )),
            (true, None) => number(options, bytes_flag).map(Floor::Bytes),
            (false, config) => Ok(Floor::Profile(config)),
        }
    }

    /// Bytes for the volume holding `path`. A named profile that cannot be used is an error.
    fn resolve(&self, path: &Path) -> Result<u64> {
        match self {
            Floor::Bytes(bytes) => Ok(*bytes),
            Floor::Profile(config) => {
                let policy = WatermarkPolicy::from_environment(config.as_deref())
                    .map_err(|err| Error::Invalid(format!("storage watermarks: {err}")))?;
                Ok(policy.warn_below_bytes(path))
            }
        }
    }
}

enum ArtifactOperation {
    Init(RunPolicy),
    Usage,
    Put(String, PathBuf),
    Get(String),
    Consume(String, String),
    Lease(Token),
    Reap,
    Footprint {
        idle_after_ms: u64,
        warn_below: Floor,
    },
    ReclaimPlan {
        warn_below: Floor,
    },
}

fn flag<'a>(m: &'a Options, name: &str) -> std::result::Result<&'a str, String> {
    let v = m.get(name).ok_or_else(|| format!("missing --{name}"))?;
    if v.len() != 1 {
        return Err(format!("--{name} expects one value"));
    }
    Ok(&v[0])
}
fn number(m: &Options, name: &str) -> std::result::Result<u64, String> {
    flag(m, name)?
        .parse()
        .map_err(|_| format!("--{name} must be an integer"))
}
fn number_or(m: &Options, name: &str, default: u64) -> std::result::Result<u64, String> {
    if m.contains_key(name) {
        number(m, name)
    } else {
        Ok(default)
    }
}
fn values<'a>(m: &'a Options, name: &str) -> std::result::Result<&'a [String], String> {
    m.get(name)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("missing --{name}"))
}
fn token(v: &[String]) -> std::result::Result<Token, String> {
    if v.len() != 2 {
        return Err("exact token requires ID GENERATION".into());
    }
    Ok(Token::new(&v[0], &v[1]))
}
fn holder(m: &Options) -> std::result::Result<Holder, String> {
    let session = m.get("holder-session").or_else(|| m.get("session"));
    let alias = m.get("holder-alias").or_else(|| m.get("alias"));
    if m.contains_key("holder-session") && m.contains_key("session") {
        return Err("select only one of --holder-session or --session".into());
    }
    if m.contains_key("holder-alias") && m.contains_key("alias") {
        return Err("select only one of --holder-alias or --alias".into());
    }
    match (session, alias) {
        (Some(v), None) => Ok(Holder::Session(token(v)?)),
        (None, Some(v)) => Ok(Holder::Alias(token(v)?)),
        _ => Err(
            "select one exact --holder-session ID GENERATION or --holder-alias ID GENERATION"
                .into(),
        ),
    }
}
fn validate_local_pipe_name(raw: &str) -> std::result::Result<String, String> {
    let suffix = raw.strip_prefix(r"\\.\pipe\").ok_or_else(|| {
        format!(
            "named pipe '{raw}' must use local device prefix '\\\\.\\pipe\\<name>' (remote UNC paths are refused)"
        )
    })?;
    let leaf = suffix
        .strip_prefix(r"LOCAL\")
        .or_else(|| suffix.strip_prefix(r"Local\"))
        .unwrap_or(suffix);
    if leaf.is_empty() {
        return Err("named pipe leaf name must not be empty".into());
    }
    if leaf.contains('/') || leaf.contains('\\') || leaf.contains("..") || leaf.contains('\0') {
        return Err(format!(
            "named pipe leaf '{leaf}' contains forbidden path characters"
        ));
    }
    Ok(raw.to_owned())
}

fn parse_endpoint(m: &Options) -> std::result::Result<membus::Endpoint, String> {
    match (m.get("pipe"), m.get("endpoint")) {
        (Some(_), Some(_)) => Err("specify only one of --pipe or --endpoint".into()),
        (Some(v), None) => {
            if v.len() != 1 {
                return Err("--pipe expects one value".into());
            }
            Ok(membus::Endpoint::NamedPipe(validate_local_pipe_name(
                &v[0],
            )?))
        }
        (None, Some(v)) => {
            if v.len() != 1 {
                return Err("--endpoint expects one value".into());
            }
            if let Some(addr_str) = v[0].strip_prefix("tcp://") {
                let addr: SocketAddr = addr_str
                    .parse()
                    .map_err(|e| format!("invalid tcp endpoint: {e}"))?;
                Ok(membus::Endpoint::Tcp(addr))
            } else {
                Ok(membus::Endpoint::NamedPipe(validate_local_pipe_name(
                    &v[0],
                )?))
            }
        }
        (None, None) => Err("missing --pipe or --endpoint".into()),
    }
}
fn body(m: &Options) -> std::result::Result<Vec<u8>, String> {
    use std::io::Read;
    let f = std::fs::File::open(flag(m, "text-file")?).map_err(|e| e.to_string())?;
    let mut b = Vec::new();
    f.take((MAX_BODY_V2 + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    if b.len() > MAX_BODY_V2 {
        return Err(format!("body exceeds {MAX_BODY_V2} bytes"));
    }
    Ok(b)
}

fn flag_arity(name: &str) -> Option<usize> {
    match name {
        "pipe" | "endpoint" | "contract-digest" | "caller" | "op-id" | "expected"
        | "growth-bytes" | "closure-bytes" | "new-keys" | "id" | "text-file"
        | "registration-ref" | "closure-ref" | "scratch-root" | "disk-budget-bytes"
        | "artifact-limit" | "retention-ms" | "artifact-file" | "consumption-ref"
        | "idle-after-ms" | "warn-free-bytes" | "watermark-config" | "path"
        | "target-free-bytes" | "require-volume" => Some(1),
        "dry-run" | "execute" => Some(0),
        "holder-session" | "holder-alias" | "session" | "alias" => Some(2),
        "bound-session" => None,
        _ => None,
    }
}

fn check_allowed_flags(options: &Options, allowed: &[&str]) -> std::result::Result<(), String> {
    if let Some(k) = options.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("option --{k} is not valid for this command"));
    }
    Ok(())
}

fn collect_arguments(args: &[String]) -> std::result::Result<(Vec<String>, Options), String> {
    let mut positional = Vec::new();
    let mut options: Options = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(k) = a.strip_prefix("--") {
            if !KNOWN_FLAGS.contains(&k) {
                return Err(format!("unknown --{k}"));
            }
            if options.contains_key(k) {
                return Err(format!("duplicate option --{k}"));
            }
            i += 1;
            let mut vals = Vec::new();
            if let Some(n) = flag_arity(k) {
                for _ in 0..n {
                    if i >= args.len() {
                        return Err(format!("missing value for --{k}"));
                    }
                    vals.push(args[i].clone());
                    i += 1;
                }
            } else {
                while i < args.len() {
                    if let Some(next_flag) = args[i].strip_prefix("--") {
                        if KNOWN_FLAGS.contains(&next_flag) {
                            break;
                        }
                    }
                    vals.push(args[i].clone());
                    i += 1;
                }
            }
            options.insert(k.into(), vals);
        } else {
            positional.push(a.clone());
            i += 1;
        }
    }
    Ok((positional, options))
}

fn check_positionals(positional: &[String], expected: usize) -> std::result::Result<(), String> {
    if positional.len() < expected {
        return Err("missing positional argument".into());
    }
    if positional.len() > expected {
        return Err(format!(
            "unexpected positional argument: {}",
            positional[expected]
        ));
    }
    Ok(())
}

const COMMON_MUT: &[&str] = &[
    "pipe",
    "endpoint",
    "contract-digest",
    "caller",
    "op-id",
    "growth-bytes",
    "closure-bytes",
    "new-keys",
];

fn check_mutation_flags(options: &Options, extra: &[&str]) -> std::result::Result<(), String> {
    let mut allowed = COMMON_MUT.to_vec();
    allowed.extend_from_slice(extra);
    check_allowed_flags(options, &allowed)
}

fn parse_holder_action(
    verb: &str,
    subcommand: &str,
    target: Token,
    options: &Options,
) -> std::result::Result<Action, String> {
    let expected = || number(options, "expected");
    let close_ref = || flag(options, "closure-ref").map(str::to_string);
    let action = match (verb, subcommand) {
        ("holder", "register") => {
            check_mutation_flags(options, &["registration-ref"])?;
            Action::HolderRegister {
                token: target,
                registration_ref: flag(options, "registration-ref")?.into(),
            }
        }
        ("holder", "close") => {
            check_mutation_flags(options, &["expected", "closure-ref"])?;
            Action::HolderClose {
                token: target,
                expected: expected()?,
                closure_ref: close_ref()?,
            }
        }
        ("alias", "create") => {
            check_mutation_flags(options, &["bound-session"])?;
            let v = values(options, "bound-session")?;
            if v.is_empty() || !v.len().is_multiple_of(2) {
                return Err("bound sessions require ID GENERATION pairs".into());
            }
            Action::AliasCreate {
                token: target,
                bound_sessions: v
                    .chunks(2)
                    .map(token)
                    .collect::<std::result::Result<_, _>>()?,
            }
        }
        ("alias", "bind") => {
            check_mutation_flags(options, &["expected", "session"])?;
            Action::AliasBind {
                token: target,
                expected: expected()?,
                session: token(values(options, "session")?)?,
            }
        }
        ("alias", "unbind") => {
            check_mutation_flags(options, &["expected", "session", "closure-ref"])?;
            Action::AliasUnbind {
                token: target,
                expected: expected()?,
                session: token(values(options, "session")?)?,
                closure_ref: close_ref()?,
            }
        }
        ("alias", "close") => {
            check_mutation_flags(options, &["expected", "closure-ref"])?;
            Action::AliasClose {
                token: target,
                expected: expected()?,
                closure_ref: close_ref()?,
            }
        }
        ("alias", "reconcile") => {
            check_mutation_flags(options, &["expected"])?;
            Action::AliasReconcile {
                token: target,
                expected: expected()?,
            }
        }
        _ => return Err("unsupported holder/alias operation".into()),
    };
    Ok(action)
}

fn parse_action(
    verb: &str,
    positional: &[String],
    options: &Options,
) -> std::result::Result<Action, String> {
    let expected = || number(options, "expected");
    let close_ref = || flag(options, "closure-ref").map(str::to_string);

    let action = match verb {
        "create" => {
            check_positionals(positional, 1)?;
            check_mutation_flags(
                options,
                &[
                    "id",
                    "text-file",
                    "holder-session",
                    "holder-alias",
                    "session",
                    "alias",
                ],
            )?;
            Action::Create {
                doc_id: flag(options, "id")?.into(),
                holder: holder(options)?,
                body_bytes: body(options)?,
            }
        }
        "update" => {
            check_positionals(positional, 2)?;
            check_mutation_flags(options, &["expected", "text-file"])?;
            Action::Update {
                doc_id: positional[1].clone(),
                expected: expected()?,
                body_bytes: body(options)?,
            }
        }
        "pin" => {
            check_positionals(positional, 2)?;
            check_mutation_flags(
                options,
                &[
                    "expected",
                    "holder-session",
                    "holder-alias",
                    "session",
                    "alias",
                ],
            )?;
            Action::Pin {
                doc_id: positional[1].clone(),
                expected: expected()?,
                holder: holder(options)?,
            }
        }
        "unpin" => {
            check_positionals(positional, 2)?;
            check_mutation_flags(
                options,
                &[
                    "expected",
                    "closure-ref",
                    "holder-session",
                    "holder-alias",
                    "session",
                    "alias",
                ],
            )?;
            Action::Unpin {
                doc_id: positional[1].clone(),
                expected: expected()?,
                holder: holder(options)?,
                closure_ref: close_ref()?,
            }
        }
        "reconcile" => {
            check_positionals(positional, 2)?;
            check_mutation_flags(options, &["expected"])?;
            Action::Reconcile {
                doc_id: positional[1].clone(),
                expected: expected()?,
            }
        }
        "holder" | "alias" => {
            check_positionals(positional, 4)?;
            let target = Token::new(&positional[2], &positional[3]);
            parse_holder_action(verb, &positional[1], target, options)?
        }
        _ => return Err("unsupported operation".into()),
    };
    Ok(action)
}

fn parse_artifact(
    positional: &[String],
    options: &Options,
    endpoint: membus::Endpoint,
) -> std::result::Result<Command, String> {
    let verb = positional.get(1).ok_or("missing artifact operation")?;
    if verb == "gc" {
        return parse_gc(positional, options, endpoint);
    }
    if verb == "audit" {
        return parse_audit(positional, options, endpoint);
    }
    let (count, extra): (_, &[&str]) = match verb.as_str() {
        "init" => (3, &["disk-budget-bytes", "artifact-limit", "retention-ms"]),
        "usage" | "reap" => (3, &[]),
        "put" => (4, &["artifact-file"]),
        "get" => (4, &[]),
        "consume" => (4, &["consumption-ref"]),
        "lease" => (3, &["session"]),
        "footprint" => (3, &["idle-after-ms", "warn-free-bytes", "watermark-config"]),
        "reclaim-plan" => (3, &["warn-free-bytes", "watermark-config"]),
        _ => return Err(format!("unknown artifact operation: {verb}")),
    };
    check_positionals(positional, count)?;
    let mut allowed = vec![
        "pipe",
        "endpoint",
        "contract-digest",
        "scratch-root",
        "caller",
    ];
    allowed.extend_from_slice(extra);
    check_allowed_flags(options, &allowed)?;
    let operation = match verb.as_str() {
        "init" => ArtifactOperation::Init(RunPolicy {
            disk_budget_bytes: number(options, "disk-budget-bytes")?,
            artifact_limit: number(options, "artifact-limit")?,
            retention_ms: number(options, "retention-ms")?,
        }),
        "usage" => ArtifactOperation::Usage,
        "reap" => ArtifactOperation::Reap,
        "put" => ArtifactOperation::Put(
            positional[3].clone(),
            flag(options, "artifact-file")?.into(),
        ),
        "get" => ArtifactOperation::Get(positional[3].clone()),
        "consume" => ArtifactOperation::Consume(
            positional[3].clone(),
            flag(options, "consumption-ref")?.into(),
        ),
        "lease" => ArtifactOperation::Lease(token(values(options, "session")?)?),
        "footprint" => ArtifactOperation::Footprint {
            idle_after_ms: number_or(options, "idle-after-ms", DEFAULT_IDLE_AFTER_MS)?,
            warn_below: Floor::parse(options, "warn-free-bytes")?,
        },
        "reclaim-plan" => ArtifactOperation::ReclaimPlan {
            warn_below: Floor::parse(options, "warn-free-bytes")?,
        },
        _ => unreachable!("artifact operation already validated"),
    };
    Ok(Command::Artifact {
        endpoint,
        root: flag(options, "scratch-root")?.into(),
        run: positional[2].clone(),
        caller: flag(options, "caller")?.into(),
        operation,
    })
}

/// Exactly one explicit mode. An execution needs an operation ID; a dry run refuses one.
fn parse_gc(
    positional: &[String],
    options: &Options,
    endpoint: membus::Endpoint,
) -> std::result::Result<Command, String> {
    check_positionals(positional, 2)?;
    check_allowed_flags(
        options,
        &[
            "pipe",
            "endpoint",
            "contract-digest",
            "scratch-root",
            "caller",
            "dry-run",
            "execute",
            "op-id",
            "target-free-bytes",
            "watermark-config",
            "idle-after-ms",
            "require-volume",
        ],
    )?;
    let op_id = match (
        options.contains_key("dry-run"),
        options.contains_key("execute"),
    ) {
        (true, false) if options.contains_key("op-id") => {
            return Err("--dry-run writes no receipt and takes no --op-id".into())
        }
        (true, false) => None,
        (false, true) => Some(flag(options, "op-id")?.to_string()),
        _ => return Err("gc requires exactly one of --dry-run or --execute".into()),
    };
    Ok(Command::Gc {
        endpoint,
        root: flag(options, "scratch-root")?.into(),
        caller: flag(options, "caller")?.into(),
        op_id,
        target: Floor::parse(options, "target-free-bytes")?,
        idle_after_ms: idle_after_ms(options)?,
        require_volume: require_volume(options)?,
    })
}

/// An audit is a dry run only, and says so explicitly.
fn parse_audit(
    positional: &[String],
    options: &Options,
    endpoint: membus::Endpoint,
) -> std::result::Result<Command, String> {
    check_positionals(positional, 2)?;
    check_allowed_flags(
        options,
        &[
            "pipe",
            "endpoint",
            "contract-digest",
            "scratch-root",
            "caller",
            "dry-run",
            "target-free-bytes",
            "watermark-config",
            "idle-after-ms",
            "require-volume",
        ],
    )?;
    if !options.contains_key("dry-run") {
        return Err("audit requires --dry-run".into());
    }
    Ok(Command::Audit {
        endpoint,
        root: flag(options, "scratch-root")?.into(),
        caller: flag(options, "caller")?.into(),
        target: Floor::parse(options, "target-free-bytes")?,
        idle_after_ms: idle_after_ms(options)?,
        require_volume: require_volume(options)?,
    })
}

fn idle_after_ms(options: &Options) -> std::result::Result<u64, String> {
    number_or(options, "idle-after-ms", DEFAULT_IDLE_AFTER_MS)
}

/// The collection policy for a scratch root, with its target read from the floor's source.
fn gc_policy(
    root: &Path,
    target: &Floor,
    idle_after_ms: u64,
) -> std::result::Result<GcPolicy, CliError> {
    Ok(GcPolicy {
        target_free_bytes: target
            .resolve(root)
            .map_err(|e| CliError::Runtime(e.to_string()))?,
        idle_after_ms,
    })
}

fn require_volume(options: &Options) -> std::result::Result<Option<PathBuf>, String> {
    options
        .contains_key("require-volume")
        .then(|| flag(options, "require-volume").map(PathBuf::from))
        .transpose()
}

/// Run one collection and print its receipt. A failed execution still prints its stored
/// receipt, then exits non-zero. A volume guard mismatch fails before any read or removal.
async fn run_gc(
    endpoint: membus::Endpoint,
    root: PathBuf,
    caller: String,
    op_id: Option<String>,
    policy: GcPolicy,
    require_volume: Option<PathBuf>,
) -> std::result::Result<(), CliError> {
    let runtime = |e: Error| CliError::Runtime(e.to_string());
    let client = membus::Client::connect(&endpoint)
        .await
        .map_err(|e| CliError::Runtime(e.to_string()))?;
    let mut gc =
        ScratchGc::new(client, v2_resident::DEFAULT_NAMESPACE, &root, &caller).map_err(runtime)?;
    if let Some(volume) = &require_volume {
        gc = gc.with_volume_guard(volume).map_err(runtime)?;
    }
    let receipt = match &op_id {
        Some(op_id) => gc.execute(op_id, policy).await,
        None => gc.dry_run(policy).await,
    }
    .map_err(runtime)?;
    let output = serde_json::to_string(&receipt).map_err(|e| CliError::Runtime(e.to_string()))?;
    println!("{output}");
    if receipt.outcome == GcOutcome::Failed {
        return Err(CliError::Runtime(
            receipt
                .error
                .unwrap_or_else(|| "garbage collection failed".into()),
        ));
    }
    if !receipt.target_met {
        eprintln!(
            "advisory: {} available bytes after collection, below the {} byte target",
            receipt.post_available_bytes.unwrap_or(0),
            policy.target_free_bytes
        );
    }
    Ok(())
}

/// Run one audit and print its report. A failed check still prints the report, then exits 1.
async fn run_audit(
    endpoint: membus::Endpoint,
    root: PathBuf,
    caller: String,
    policy: GcPolicy,
    require_volume: Option<PathBuf>,
) -> std::result::Result<(), CliError> {
    let runtime = |e: Error| CliError::Runtime(e.to_string());
    let client = membus::Client::connect(&endpoint)
        .await
        .map_err(|e| CliError::Runtime(e.to_string()))?;
    let mut audit = ReclaimAudit::new(client, v2_resident::DEFAULT_NAMESPACE, &root, &caller)
        .map_err(runtime)?;
    if let Some(volume) = &require_volume {
        audit = audit.with_volume_guard(volume).map_err(runtime)?;
    }
    let report = audit.dry_run(policy).await.map_err(runtime)?;
    let output = serde_json::to_string(&report).map_err(|e| CliError::Runtime(e.to_string()))?;
    println!("{output}");
    let watermark = &report.watermark;
    if watermark.level == WatermarkLevel::Warning {
        eprintln!(
            "advisory: volume {} has {} GB available, {} GB below the {} GB target; \
             reclaiming the selection would leave it {} GB short",
            watermark.volume,
            watermark.available_gb,
            watermark.deficit_gb,
            watermark.target_free_gb,
            watermark.shortfall_gb
        );
    }
    if !report.verified {
        let failed: Vec<&str> = report
            .verification
            .checks
            .iter()
            .filter(|check| !check.holds)
            .map(|check| check.name.as_str())
            .collect();
        return Err(CliError::Runtime(format!(
            "audit verification failed: {}",
            failed.join(", ")
        )));
    }
    Ok(())
}

fn parse_cli(args: &[String]) -> std::result::Result<Command, String> {
    if args.len() == 1 && args[0] == "contract" {
        return Ok(Command::Contract);
    }
    if args.len() == 2 && args[0] == "contract" && args[1] == "--v2" {
        return Ok(Command::ContractV2);
    }
    if args.is_empty() || (args.len() == 1 && args[0] == "--help") {
        return Ok(Command::Help);
    }
    let (positional, options) = collect_arguments(args)?;
    let verb = positional
        .first()
        .cloned()
        .ok_or_else(|| "missing positional argument".to_string())?;
    if verb == "disk-watermark" {
        // A local volume reading needs no resident and no contract.
        check_positionals(&positional, 1)?;
        check_allowed_flags(&options, &["path", "warn-free-bytes", "watermark-config"])?;
        return Ok(Command::DiskWatermark {
            path: flag(&options, "path")?.into(),
            warn_below: Floor::parse(&options, "warn-free-bytes")?,
        });
    }
    let selected = flag(&options, "contract-digest")?.to_string();
    if selected != contract_v2_digest() && selected != contract_digest() {
        return Err("incompatible contract digest".into());
    }
    let endpoint = parse_endpoint(&options)?;

    const READ_FLAGS: &[&str] = &["pipe", "endpoint", "contract-digest"];
    const HELD_BY_FLAGS: &[&str] = &[
        "pipe",
        "endpoint",
        "contract-digest",
        "holder-session",
        "holder-alias",
        "session",
        "alias",
    ];
    match verb.as_str() {
        "artifact" => return parse_artifact(&positional, &options, endpoint),
        "get" => {
            check_positionals(&positional, 2)?;
            check_allowed_flags(&options, READ_FLAGS)?;
            return Ok(Command::Get {
                endpoint,
                doc_id: positional[1].clone(),
            });
        }
        "status" => {
            check_positionals(&positional, 2)?;
            check_allowed_flags(&options, READ_FLAGS)?;
            return Ok(Command::Status {
                endpoint,
                doc_id: positional[1].clone(),
            });
        }
        "held-by" => {
            check_positionals(&positional, 1)?;
            check_allowed_flags(&options, HELD_BY_FLAGS)?;
            return Ok(Command::HeldBy {
                endpoint,
                holder: holder(&options)?,
            });
        }
        "footprint" => {
            check_positionals(&positional, 1)?;
            let mut allowed = HELD_BY_FLAGS.to_vec();
            allowed.push("idle-after-ms");
            check_allowed_flags(&options, &allowed)?;
            return Ok(Command::Footprint {
                endpoint,
                holder: holder(&options)?,
                idle_after_ms: number_or(&options, "idle-after-ms", DEFAULT_IDLE_AFTER_MS)?,
            });
        }
        "reclaim-plan" => {
            check_positionals(&positional, 1)?;
            check_allowed_flags(&options, HELD_BY_FLAGS)?;
            return Ok(Command::ReclaimPlan {
                endpoint,
                holder: holder(&options)?,
            });
        }
        _ => {}
    }

    let action = parse_action(&verb, &positional, &options)?;
    let capacity = Capacity::owned_pilot(
        number(&options, "growth-bytes")?,
        number(&options, "closure-bytes")?,
        number(&options, "new-keys")?,
    );
    let request = Request {
        op_id: flag(&options, "op-id")?.into(),
        caller: flag(&options, "caller")?.into(),
        action,
    };
    Ok(Command::Mutate {
        endpoint,
        capacity,
        request,
    })
}

async fn run_artifact(
    endpoint: membus::Endpoint,
    root: PathBuf,
    run: String,
    caller: String,
    operation: ArtifactOperation,
) -> Result<()> {
    let client = membus::Client::connect(&endpoint)
        .await
        .map_err(|e| Error::Unavailable(e.to_string()))?;
    let artifacts = ArtifactRun::new(client, v2_resident::DEFAULT_NAMESPACE, &root, &run, &caller)?;
    let output = match operation {
        ArtifactOperation::Init(policy) => serde_json::to_string(&artifacts.init(policy).await?),
        ArtifactOperation::Usage => serde_json::to_string(&artifacts.usage().await?),
        ArtifactOperation::Reap => serde_json::to_string(&artifacts.reap().await?),
        ArtifactOperation::Lease(session) => {
            serde_json::to_string(&artifacts.lease(&session).await?)
        }
        ArtifactOperation::Put(id, path) => {
            let file = std::fs::File::open(path).map_err(|e| Error::Unavailable(e.to_string()))?;
            serde_json::to_string(&artifacts.publish(&id, file).await?)
        }
        ArtifactOperation::Get(id) => return artifacts.copy_to(&id, std::io::stdout()).await,
        ArtifactOperation::Consume(id, reference) => {
            serde_json::to_string(&artifacts.consume(&id, &reference).await?)
        }
        ArtifactOperation::Footprint {
            idle_after_ms,
            warn_below,
        } => {
            let warn_below_bytes = warn_below.resolve(&root)?;
            let telemetry = artifacts.footprint(idle_after_ms, warn_below_bytes).await?;
            advise(&telemetry.watermark);
            serde_json::to_string(&telemetry)
        }
        ArtifactOperation::ReclaimPlan { warn_below } => {
            let plan = artifacts.reclaim_plan(warn_below.resolve(&root)?).await?;
            plan.watermark.iter().for_each(advise);
            serde_json::to_string(&plan)
        }
    };
    println!("{}", output.map_err(|_| Error::Corrupt)?);
    Ok(())
}

/// Report a low-space advisory on stderr. The command still succeeds and nothing is deleted.
fn advise(advisory: &WatermarkAdvisory) {
    if advisory.level == WatermarkLevel::Warning {
        eprintln!(
            "advisory: {} has {} bytes available, below the {} byte watermark",
            advisory.path.display(),
            advisory.available_bytes,
            advisory.warn_below_bytes
        );
    }
}

/// Run one read against a default-namespace resident and print its JSON result.
fn read_resident<T, F>(endpoint: membus::Endpoint, read: F) -> std::result::Result<(), CliError>
where
    T: serde::Serialize,
    F: AsyncFnOnce(&ScratchpadsV2) -> Result<T>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Runtime(e.to_string()))?;
    let output = rt.block_on(async move {
        let client = membus::Client::connect(&endpoint)
            .await
            .map_err(|e| CliError::Runtime(e.to_string()))?;
        let core = ScratchpadsV2::with_default_namespace(client, Capacity::default());
        let value = read(&core)
            .await
            .map_err(|e| CliError::Runtime(e.to_string()))?;
        serde_json::to_string(&value).map_err(|e| CliError::Runtime(e.to_string()))
    })?;
    println!("{output}");
    Ok(())
}

fn run() -> std::result::Result<(), CliError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = parse_cli(&args).map_err(CliError::Usage)?;
    match cmd {
        Command::Contract => {
            println!("{} {}", PROTOCOL, contract_digest());
            Ok(())
        }
        Command::ContractV2 => {
            println!("{} {}", PROTOCOL_V2, contract_v2_digest());
            Ok(())
        }
        Command::Help => {
            println!("{HELP}\n{ARTIFACT_HELP}");
            Ok(())
        }
        Command::Get { endpoint, doc_id } => read_resident(endpoint, async |core| {
            core.get_document_with_body(&doc_id).await
        }),
        Command::Status { endpoint, doc_id } => read_resident(endpoint, async |core| {
            let (snapshot, stat) = core.document_stat(&doc_id).await?;
            Ok(DocumentStatus { snapshot, stat })
        }),
        Command::HeldBy { endpoint, holder } => read_resident(endpoint, async |core| {
            core.list_all_held_by_holder(&holder).await
        }),
        Command::Mutate {
            endpoint,
            capacity,
            request,
        } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            let output = rt.block_on(async move {
                let client = membus::Client::connect(&endpoint)
                    .await
                    .map_err(|e| CliError::Runtime(e.to_string()))?;
                let core = ScratchpadsV2::with_default_namespace(client, capacity);
                let out = core
                    .execute(&request)
                    .await
                    .map_err(|e| CliError::Runtime(e.to_string()))?;
                serde_json::to_string(&out).map_err(|e| CliError::Runtime(e.to_string()))
            })?;
            println!("{output}");
            Ok(())
        }
        Command::Footprint {
            endpoint,
            holder,
            idle_after_ms,
        } => read_resident(endpoint, async |core| {
            disk_telemetry::session_telemetry(core, &holder, idle_after_ms).await
        }),
        Command::ReclaimPlan { endpoint, holder } => read_resident(endpoint, async |core| {
            disk_telemetry::session_reclaim_plan(core, &holder).await
        }),
        Command::DiskWatermark { path, warn_below } => {
            let advisory = warn_below
                .resolve(&path)
                .and_then(|warn_below_bytes| disk_telemetry::watermark(&path, warn_below_bytes))
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            advise(&advisory);
            let output =
                serde_json::to_string(&advisory).map_err(|e| CliError::Runtime(e.to_string()))?;
            println!("{output}");
            Ok(())
        }
        Command::Gc {
            endpoint,
            root,
            caller,
            op_id,
            target,
            idle_after_ms,
            require_volume,
        } => {
            let policy = gc_policy(&root, &target, idle_after_ms)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| CliError::Runtime(e.to_string()))?
                .block_on(run_gc(
                    endpoint,
                    root,
                    caller,
                    op_id,
                    policy,
                    require_volume,
                ))
        }
        Command::Audit {
            endpoint,
            root,
            caller,
            target,
            idle_after_ms,
            require_volume,
        } => {
            let policy = gc_policy(&root, &target, idle_after_ms)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| CliError::Runtime(e.to_string()))?
                .block_on(run_audit(endpoint, root, caller, policy, require_volume))
        }
        Command::Artifact {
            endpoint,
            root,
            run,
            caller,
            operation,
        } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| CliError::Runtime(e.to_string()))?;
            rt.block_on(run_artifact(endpoint, root, run, caller, operation))
                .map_err(|e| CliError::Runtime(e.to_string()))
        }
    }
}

fn main() {
    if let Err(e) = run() {
        match e {
            CliError::Usage(msg) => {
                eprintln!("{msg}");
                std::process::exit(2);
            }
            CliError::Runtime(msg) => {
                eprintln!("{msg}");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn free_space_floors_come_from_one_explicit_source() {
        let d = contract_digest();
        let artifact = |extra: &[&str]| {
            let mut args = s(&[
                "artifact",
                "gc",
                "--dry-run",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &d,
                "--scratch-root",
                "root",
                "--caller",
                "c",
            ]);
            args.extend(s(extra));
            parse_cli(&args)
        };
        match artifact(&["--watermark-config", "w.json"]) {
            Ok(Command::Gc {
                target: Floor::Profile(Some(path)),
                ..
            }) => assert_eq!(path, PathBuf::from("w.json")),
            _ => panic!("gc should read its target from the named profile"),
        }
        assert!(matches!(
            artifact(&[]),
            Ok(Command::Gc {
                target: Floor::Profile(None),
                ..
            })
        ));
        assert!(matches!(
            artifact(&["--target-free-bytes", "5"]),
            Ok(Command::Gc {
                target: Floor::Bytes(5),
                ..
            })
        ));
        assert!(artifact(&["--target-free-bytes", "5", "--watermark-config", "w.json"]).is_err());
        assert!(parse_cli(&s(&[
            "disk-watermark",
            "--path",
            ".",
            "--warn-free-bytes",
            "1",
            "--watermark-config",
            "w.json",
        ]))
        .is_err());
        assert!(matches!(
            parse_cli(&s(&[
                "disk-watermark",
                "--path",
                ".",
                "--watermark-config",
                "w.json"
            ])),
            Ok(Command::DiskWatermark {
                warn_below: Floor::Profile(Some(_)),
                ..
            })
        ));
        // A configured profile is never read while parsing.
        assert_eq!(Floor::Bytes(9).resolve(Path::new(".")).unwrap(), 9);
        assert!(
            Floor::Profile(Some(PathBuf::from("absent-watermarks.json")))
                .resolve(Path::new("."))
                .is_err()
        );
    }

    #[test]
    fn rejects_invalid_syntax_foreign_flags_and_extra_positionals_before_pipe() {
        let d = contract_digest();
        let bad_cases = [
            s(&[
                "bogus",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &d,
            ]),
            s(&[
                "get",
                "doc1",
                "extra-pos",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &d,
            ]),
            s(&[
                "get",
                "doc1",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &d,
                "--growth-bytes",
                "1024",
            ]),
            s(&[
                "get",
                "doc1",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &d,
                "--unknown-flag",
                "1",
            ]),
            s(&[
                "reconcile",
                "doc1",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &d,
                "--caller",
                "c",
                "--op-id",
                "op1",
                "--expected",
                "not-a-number",
                "--growth-bytes",
                "1",
                "--closure-bytes",
                "1",
                "--new-keys",
                "1",
            ]),
            s(&[
                "holder",
                "register",
                "S1",
                "g1",
                "extra",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &d,
                "--caller",
                "c",
                "--op-id",
                "op1",
                "--registration-ref",
                "r",
                "--growth-bytes",
                "1",
                "--closure-bytes",
                "1",
                "--new-keys",
                "1",
            ]),
        ];
        for args in &bad_cases {
            assert!(parse_cli(args).is_err(), "expected error for {args:?}");
        }
    }

    #[test]
    fn consumes_flag_values_starting_with_double_dash() {
        let d = contract_digest();
        let parsed = parse_cli(&s(&[
            "holder",
            "register",
            "S1",
            "g1",
            "--pipe",
            r"\\.\pipe\never",
            "--contract-digest",
            &d,
            "--caller",
            "c",
            "--op-id",
            "--op-like-value",
            "--registration-ref",
            "--ref-like-value",
            "--growth-bytes",
            "1024",
            "--closure-bytes",
            "1024",
            "--new-keys",
            "4",
        ]))
        .unwrap();
        match parsed {
            Command::Mutate { request, .. } => {
                assert_eq!(request.op_id, "--op-like-value");
                match request.action {
                    Action::HolderRegister {
                        registration_ref, ..
                    } => assert_eq!(registration_ref, "--ref-like-value"),
                    other => panic!("unexpected action {other:?}"),
                }
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn rejects_remote_unc_and_malformed_named_pipes() {
        let d = contract_digest();
        let bad_pipes = [
            r"\\remote.example\pipe\scratch",
            r"\\192.0.2.5\pipe\scratch",
            r"\\?\pipe\scratch",
            r"\\.\pipe\",
            r"\\.\pipe\LOCAL\",
            r"\\.\pipe\LOCAL\..\escape",
            r"\\.\pipe\LOCAL\foo\bar",
            r"\\.\pipe\foo/bar",
            r"\\.\pipe\foo\bar",
            r"\\.\pipe\..",
            r"\\.\pipe\a..b",
            "\\\\.\\pipe\\bad\0leaf",
            "relative-pipe",
        ];
        for good in [
            r"\\.\pipe\membus-v2",
            r"\\.\pipe\LOCAL\membus-v2",
            r"\\.\pipe\Local\membus-v2",
        ] {
            assert!(
                parse_cli(&s(&["get", "doc1", "--pipe", good, "--contract-digest", &d])).is_ok(),
                "--pipe must accept '{good}'"
            );
            assert!(
                parse_cli(&s(&[
                    "get",
                    "doc1",
                    "--endpoint",
                    good,
                    "--contract-digest",
                    &d
                ]))
                .is_ok(),
                "--endpoint must accept '{good}'"
            );
        }
        for bad in bad_pipes {
            assert!(
                parse_cli(&s(&["get", "doc1", "--pipe", bad, "--contract-digest", &d])).is_err(),
                "--pipe must reject '{bad}'"
            );
            assert!(
                parse_cli(&s(&[
                    "get",
                    "doc1",
                    "--endpoint",
                    bad,
                    "--contract-digest",
                    &d
                ]))
                .is_err(),
                "--endpoint must reject '{bad}'"
            );
        }
    }

    #[test]
    fn accepts_v2_contract_digest_splits_status_and_aligns_help_with_reclaim_plan_flags() {
        let v2 = contract_v2_digest();
        let v1 = contract_digest();
        assert!(matches!(parse_cli(&s(&["contract"])), Ok(Command::Contract)));
        assert!(matches!(
            parse_cli(&s(&["contract", "--v2"])),
            Ok(Command::ContractV2)
        ));
        assert!(matches!(
            parse_cli(&s(&[
                "status",
                "doc1",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &v2,
            ])),
            Ok(Command::Status { .. })
        ));
        assert!(matches!(
            parse_cli(&s(&[
                "get",
                "doc1",
                "--pipe",
                r"\\.\pipe\never",
                "--contract-digest",
                &v1,
            ])),
            Ok(Command::Get { .. })
        ));
        assert!(parse_cli(&s(&[
            "reclaim-plan",
            "--holder-session",
            "s",
            "g",
            "--idle-after-ms",
            "0",
            "--pipe",
            r"\\.\pipe\never",
            "--contract-digest",
            &v2,
        ]))
        .is_err());
        let reclaim_help_line = HELP
            .lines()
            .find(|line| line.starts_with("scratch reclaim-plan"))
            .expect("reclaim-plan help line");
        assert!(
            !reclaim_help_line.contains("--idle-after-ms"),
            "HELP must not advertise --idle-after-ms on reclaim-plan: {reclaim_help_line}"
        );
    }
}
