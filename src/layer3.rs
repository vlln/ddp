use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::crypto::{decode_hex32, hex_encode, random_hex16, sha256, Hash32, PubKey32};
use crate::error::{DdpError, Result};
use crate::layer1::{read_blob_verified, RecordRow};
use crate::layer2::{
    is_human_gate_rejected, parse_body_op, validate_and_apply_layer2_with_hook, Delegation,
    ParsedOp, Role, SpaceEntry, StateView,
};
use crate::path_safety::{glob_match, sanitize_hint};

pub(crate) const BUILTIN_OODA_TOML: &str = include_str!("../rules/ooda.toml");
pub(crate) const BUILTIN_EXECUTION_TOML: &str = include_str!("../rules/execution.toml");
pub(crate) const CHECKER_TIMEOUT_SECS: u64 = 5;
pub(crate) const MAX_CHECKER_STDOUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct SlotDef {
    pub pattern: String,
    pub writer_role: String,
    pub cardinality: String, // "once" | "many"
    #[serde(default)]
    pub requires: Vec<String>,
    pub lock_after: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct DeliveryDef {
    #[serde(default)]
    pub required_slots: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct TomlRule {
    pub name: String,
    pub allow_empty: bool,
    pub predecessors: HashMap<String, Vec<String>>,
    pub slots: Vec<SlotDef>,
    pub delivery: DeliveryDef,
}

#[derive(Debug, Clone)]
pub(crate) enum LoadedRule {
    Declarative(Arc<TomlRule>),
    ExternalChecker {
        name: String,
        exe_path: PathBuf,
        pin_hash: String,
        slot_patterns: Option<Vec<String>>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SlotHead {
    pub coord: String,
    pub hash: String,
    pub author: String,
    pub external: bool,
    #[serde(skip_serializing)]
    pub seq: i64,
}

type TomlRuleCache = Arc<std::sync::Mutex<HashMap<(String, String), Arc<TomlRule>>>>;

#[derive(Debug, Clone)]
pub struct RuleRegistry {
    builtin_toml: HashMap<String, (Arc<TomlRule>, String)>, // name -> (pre-parsed TomlRule, sha256_hex)
    toml_cache: TomlRuleCache,
    search_dirs: Vec<PathBuf>,
}

impl RuleRegistry {
    pub fn new(extra_dirs: Vec<PathBuf>) -> Self {
        let mut builtin_toml = HashMap::new();
        builtin_toml.insert(
            "ooda".to_string(),
            (
                Arc::new(parse_toml_rule(BUILTIN_OODA_TOML).expect("valid builtin ooda.toml")),
                hex_encode(&sha256(BUILTIN_OODA_TOML.as_bytes())),
            ),
        );
        builtin_toml.insert(
            "execution".to_string(),
            (
                Arc::new(
                    parse_toml_rule(BUILTIN_EXECUTION_TOML).expect("valid builtin execution.toml"),
                ),
                hex_encode(&sha256(BUILTIN_EXECUTION_TOML.as_bytes())),
            ),
        );
        Self {
            builtin_toml,
            toml_cache: Arc::new(std::sync::Mutex::new(HashMap::new())),
            search_dirs: extra_dirs,
        }
    }

    pub fn builtin_pin(&self, name: &str) -> Option<String> {
        self.builtin_toml.get(name).map(|(_, h)| h.clone())
    }

    pub fn resolve_pin_for_start(&self, name: &str) -> Result<String> {
        if let Some((_, h)) = self.builtin_toml.get(name) {
            return Ok(h.clone());
        }
        for dir in &self.search_dirs {
            let toml_path = dir.join(format!("{name}.toml"));
            if toml_path.is_file() {
                let bytes = fs::read(&toml_path)?;
                return Ok(hex_encode(&sha256(&bytes)));
            }
            let dir_toml = dir.join(name).join("rule.toml");
            if dir_toml.is_file() {
                let bytes = fs::read(&dir_toml)?;
                return Ok(hex_encode(&sha256(&bytes)));
            }
            let exe_path = dir.join(name).join("checker");
            if exe_path.is_file() {
                let bytes = fs::read(&exe_path)?;
                return Ok(hex_encode(&sha256(&bytes)));
            }
        }
        Err(DdpError::InvalidInput(format!(
            "rule/checker '{name}' not found in builtin or trusted rule directories"
        )))
    }

    /// Load a rule/checker strictly verifying SHA-256 against `expected_pin_hex` (Fail-Closed).
    pub(crate) fn load_pinned(&self, name: &str, expected_pin_hex: &str) -> Result<LoadedRule> {
        if let Some((parsed, h)) = self.builtin_toml.get(name) {
            if h == expected_pin_hex {
                return Ok(LoadedRule::Declarative(Arc::clone(parsed)));
            }
        }
        let cache_key = (name.to_string(), expected_pin_hex.to_string());
        if let Ok(cache) = self.toml_cache.lock() {
            if let Some(parsed) = cache.get(&cache_key) {
                return Ok(LoadedRule::Declarative(Arc::clone(parsed)));
            }
        }
        for dir in &self.search_dirs {
            for cand in [
                dir.join(format!("{name}.toml")),
                dir.join(name).join("rule.toml"),
            ] {
                if cand.is_file() {
                    let raw_bytes = fs::read(&cand)?;
                    let h = hex_encode(&sha256(&raw_bytes));
                    if h == expected_pin_hex {
                        let raw = String::from_utf8(raw_bytes).map_err(|e| DdpError::Layer3 {
                            code: "rule_invalid_utf8".into(),
                            hint: sanitize_hint(&format!("rule '{name}' invalid UTF-8: {e}")),
                        })?;
                        let parsed = Arc::new(parse_toml_rule(&raw)?);
                        if let Ok(mut cache) = self.toml_cache.lock() {
                            cache.insert(cache_key, Arc::clone(&parsed));
                        }
                        return Ok(LoadedRule::Declarative(parsed));
                    }
                }
            }
            let exe = dir.join(name).join("checker");
            if exe.is_file() {
                let bytes = fs::read(&exe)?;
                let h = hex_encode(&sha256(&bytes));
                if h == expected_pin_hex {
                    let manifest_path = dir.join(name).join("manifest.json");
                    let slot_patterns = if manifest_path.is_file() {
                        let mbytes = fs::read(&manifest_path)?;
                        let mval: Value = serde_json::from_slice(&mbytes).unwrap_or(Value::Null);
                        mval.get("slot_patterns")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                    } else {
                        None
                    };
                    return Ok(LoadedRule::ExternalChecker {
                        name: name.to_string(),
                        exe_path: exe,
                        pin_hash: h,
                        slot_patterns,
                    });
                }
            }
        }
        Err(DdpError::Layer3 {
            code: "rule_pin_mismatch_or_missing".into(),
            hint: sanitize_hint(&format!(
                "trusted rule/checker '{name}' matching pin {expected_pin_hex} not found (Fail-Closed)"
            )),
        })
    }
}

pub(crate) fn parse_toml_rule(raw: &str) -> Result<TomlRule> {
    let val: toml::Value = toml::from_str(raw).map_err(|e| DdpError::Layer3 {
        code: "rule_parse_error".into(),
        hint: sanitize_hint(&format!("failed to parse TOML rule: {e}")),
    })?;
    let tbl = val.as_table().ok_or_else(|| DdpError::Layer3 {
        code: "rule_parse_error".into(),
        hint: "TOML root must be a table".into(),
    })?;
    let name = tbl
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("unnamed")
        .to_string();
    let _version = tbl
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("1")
        .to_string();

    let mut allow_empty = false;
    let mut predecessors: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(pred_tbl) = tbl.get("predecessors").and_then(|v| v.as_table()) {
        for (k, v) in pred_tbl {
            if k == "allow_empty" {
                allow_empty = v.as_bool().unwrap_or(false);
            } else if let Some(arr) = v.as_array() {
                let mut pats = Vec::with_capacity(arr.len());
                for item in arr {
                    if let Some(s) = item.as_str() {
                        pats.push(s.to_string());
                    }
                }
                predecessors.insert(k.clone(), pats);
            }
        }
    }

    let mut slots: Vec<SlotDef> = Vec::new();
    let mut seen_patterns: HashSet<String> = HashSet::new();
    if let Some(slots_arr) = tbl.get("slots").and_then(|v| v.as_array()) {
        for sv in slots_arr {
            let slot: SlotDef = sv.clone().try_into().map_err(|e| DdpError::Layer3 {
                code: "rule_parse_error".into(),
                hint: sanitize_hint(&format!("invalid [[slots]] entry: {e}")),
            })?;
            if !seen_patterns.insert(slot.pattern.clone()) {
                return Err(DdpError::Layer3 {
                    code: "duplicate_slot_pattern".into(),
                    hint: sanitize_hint(&format!(
                        "duplicate [[slots]].pattern '{}' in rule '{name}'",
                        slot.pattern
                    )),
                });
            }
            let _ = Role::parse_str(&slot.writer_role)?;
            if slot.cardinality != "once" && slot.cardinality != "many" {
                return Err(DdpError::Layer3 {
                    code: "invalid_slot_cardinality".into(),
                    hint: sanitize_hint(&format!(
                        "slot '{}' cardinality must be 'once' or 'many'",
                        slot.pattern
                    )),
                });
            }
            slots.push(slot);
        }
    }

    let delivery = if let Some(dv) = tbl.get("delivery") {
        dv.clone().try_into().map_err(|e| DdpError::Layer3 {
            code: "rule_parse_error".into(),
            hint: sanitize_hint(&format!("invalid [delivery] section: {e}")),
        })?
    } else {
        DeliveryDef::default()
    };

    Ok(TomlRule {
        name,
        allow_empty,
        predecessors,
        slots,
        delivery,
    })
}

/// Collect all entries scoped to `eff_scope` (direct registers in `eff_scope` U delivered_from_child_of(eff_scope)),
/// preserving original `author` and `seq < current_seq` (Spec 03 §2.1 #2).
/// Uses `StateView::entries_by_scope` for O(|scope|) lookup with zero full-chain scan.
fn scoped_entries<'a>(state: &'a StateView, eff_scope: &Hash32) -> Vec<&'a SpaceEntry> {
    let direct = state.entries_by_scope.get(eff_scope);
    let child_del = state.child_delivered_by_parent.get(eff_scope);
    let cap = direct.map_or(0, Vec::len) + child_del.map_or(0, HashSet::len);
    if cap == 0 {
        return Vec::new();
    }
    let mut out: Vec<&'a SpaceEntry> = Vec::with_capacity(cap);
    if let Some(coords) = direct {
        for c in coords {
            if let Some(e) = state.entries_by_coord.get(c) {
                out.push(e);
            }
        }
    }
    if let Some(child_coords) = child_del {
        let mut added_child = false;
        for c in child_coords {
            if let Some(e) = state.entries_by_coord.get(c) {
                if e.produced_in_scope != *eff_scope {
                    out.push(e);
                    added_child = true;
                }
            }
        }
        if added_child {
            out.sort_by_key(|e| e.seq);
        }
    }
    out
}

/// Zero-allocation slot head metadata for declarative Layer 3a rules: pattern -> (seq, coord, author_pk).
fn compute_declarative_slot_refs<'a>(
    state: &'a StateView,
    eff_scope: &Hash32,
    slots: &'a [SlotDef],
) -> HashMap<&'a str, (i64, Hash32, PubKey32)> {
    let mut heads: HashMap<&'a str, (i64, Hash32, PubKey32)> = HashMap::with_capacity(slots.len());
    for entry in scoped_entries(state, eff_scope) {
        if let Some(slot) = slots
            .iter()
            .find(|s| glob_match(&s.pattern, &entry.item.name))
        {
            match heads.get_mut(slot.pattern.as_str()) {
                Some(cur) if entry.seq <= cur.0 => {}
                Some(cur) => *cur = (entry.seq, entry.coord, entry.author),
                None => {
                    heads.insert(
                        slot.pattern.as_str(),
                        (entry.seq, entry.coord, entry.author),
                    );
                }
            }
        }
    }
    heads
}

/// Compute slot_heads for a 3b external checker (keyed by item.name, filtered by optional `slot_patterns`, max seq).
fn compute_external_slot_heads(
    state: &StateView,
    eff_scope: &Hash32,
    slot_patterns: Option<&[String]>,
) -> BTreeMap<String, SlotHead> {
    let mut heads: BTreeMap<String, SlotHead> = BTreeMap::new();
    for entry in scoped_entries(state, eff_scope) {
        if let Some(pats) = slot_patterns {
            if !pats.iter().any(|p| glob_match(p, &entry.item.name)) {
                continue;
            }
        }
        let replace = heads
            .get(&entry.item.name)
            .map(|cur| entry.seq > cur.seq)
            .unwrap_or(true);
        if replace {
            heads.insert(
                entry.item.name.clone(),
                SlotHead {
                    coord: hex_encode(&entry.coord),
                    hash: entry.item.hash.clone(),
                    author: hex_encode(&entry.author),
                    external: entry.item.external.is_some(),
                    seq: entry.seq,
                },
            );
        }
    }
    heads
}

/// Determine whether a delegation's active rule stack allows empty `refs` on `register`.
pub(crate) fn rule_allows_empty_register(
    del: &Delegation,
    registry: &RuleRegistry,
) -> Result<bool> {
    for rname in &del.rule {
        let pin = del.rule_pins.get(rname).ok_or_else(|| DdpError::Layer3 {
            code: "missing_rule_pin".into(),
            hint: sanitize_hint(&format!("rule '{rname}' missing from delegation rule_pins")),
        })?;
        if let LoadedRule::Declarative(tr) = registry.load_pinned(rname, pin)? {
            if tr.allow_empty {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_ALL_V1: u64 = (1u64 << 13) - 1;

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[cfg(target_os = "linux")]
struct OwnedExecFd(RawFd);

#[cfg(target_os = "linux")]
impl Drop for OwnedExecFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// Probe the running kernel's Linux Landlock ABI version (`Some(abi)` when `abi >= 1`, `None` otherwise).
pub(crate) fn probe_landlock_abi() -> Option<i64> {
    #[cfg(target_os = "linux")]
    {
        let abi = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<LandlockRulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if abi >= 1 {
            Some(abi as i64)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Canonical non-secret `.ddp/` read-only paths permitted inside `ddp wrap` sandboxes.
/// Shared by both Linux Landlock and macOS Seatbelt so cross-platform policies never drift.
/// Includes `agent.key` (required by the wrapped `agent` MCP lane) and all public `*.pub` keys
/// (dynamically enumerating `env_*.pub`), while strictly excluding `human.key`, `env_*.key`,
/// and any other secret/backup files under `.ddp/keys/`.
pub struct DdpReadPolicy {
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
}

pub fn collect_ddp_read_policy(project_root: &Path) -> DdpReadPolicy {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for rel in [
        ".ddp/chain.ddp",
        ".ddp/keys/agent.key",
        ".ddp/keys/agent.pub",
        ".ddp/keys/human.pub",
    ] {
        let full = project_root.join(rel);
        if let Ok(md) = fs::symlink_metadata(&full) {
            if !md.file_type().is_symlink() {
                files.push(full);
            }
        }
    }
    let keys_dir = project_root.join(".ddp").join("keys");
    if let Ok(rd) = fs::read_dir(&keys_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with("env_") && name.ends_with(".pub") {
                if let Ok(md) = fs::symlink_metadata(&p) {
                    if !md.file_type().is_symlink() && md.is_file() {
                        files.push(p);
                    }
                }
            }
        }
    }
    files.sort();
    for rel in [".ddp/blobs", ".ddp/rules"] {
        let full = project_root.join(rel);
        if let Ok(md) = fs::symlink_metadata(&full) {
            if !md.file_type().is_symlink() && md.is_dir() {
                dirs.push(full);
            }
        }
    }
    DdpReadPolicy { files, dirs }
}

/// Build `(ro_paths, rw_paths)` for Linux Landlock enforcement in `ddp wrap`.
/// Strictly excludes `/tmp` sibling entries and `.ddp/` (except the shared read-only policy).
#[cfg(target_os = "linux")]
pub fn build_linux_landlock_allowlists(
    project_root: &Path,
    sock_dir: &Path,
    cmd_exe: Option<&Path>,
) -> (Vec<std::ffi::CString>, Vec<std::ffi::CString>) {
    use std::ffi::CString;
    let to_c = |p: &Path| CString::new(p.as_os_str().as_encoded_bytes()).ok();
    let mut ro = canonical_landlock_paths(&[
        Path::new("/usr"),
        Path::new("/lib"),
        Path::new("/lib64"),
        Path::new("/bin"),
        Path::new("/sbin"),
        Path::new("/etc"),
        Path::new("/proc"),
        Path::new("/dev"),
    ]);
    let policy = collect_ddp_read_policy(project_root);
    for p in policy.files.into_iter().chain(policy.dirs.into_iter()) {
        if let Some(cs) = to_c(&p) {
            ro.push(cs);
        }
    }
    if let Some(exe) = cmd_exe {
        if !exe.is_dir() {
            if let Some(cs) = to_c(exe) {
                ro.push(cs);
            }
        }
    }
    // Only grant RW to the private socket/TMPDIR directory and non-.ddp, non-symlink
    // top-level workspace entries. Never grant blanket `/tmp` or enumerate sibling `/tmp` dirs.
    let mut rw = canonical_landlock_paths(&[sock_dir]);
    if let Ok(rd) = fs::read_dir(project_root) {
        for entry in rd.flatten() {
            if entry.file_name() == ".ddp" {
                continue;
            }
            let entry_path = entry.path();
            if let Ok(md) = fs::symlink_metadata(&entry_path) {
                if md.file_type().is_symlink() {
                    continue;
                }
                if let Some(cs) = to_c(&entry_path) {
                    rw.push(cs);
                }
            }
        }
    }
    (ro, rw)
}

/// Probe whether macOS Seatbelt (`sandbox-exec`) can actually apply a profile.
/// Returns `false` (fail-closed) when unavailable, e.g. inside another sandbox that forbids
/// nested `sandbox_apply`. Result is cached for the process lifetime.
#[cfg(target_os = "macos")]
pub fn probe_macos_seatbelt() -> bool {
    static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        // Probe the REAL fail-closed wrap profile (deny default + dyld/socket rules), not a toy
        // "(allow default)" profile: `sandbox-exec` existing does not prove SBPL boots a process.
        let Ok(base) = std::env::temp_dir().canonicalize() else {
            return false;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!("ddp-sb-probe-{}-{nanos}", std::process::id()));
        let proj = dir.join("proj");
        let sock = dir.join("sock");
        let keys_dir = proj.join(".ddp").join("keys");
        let dummy_secret = keys_dir.join("human.key");
        if fs::create_dir_all(&keys_dir).is_err()
            || fs::create_dir_all(&sock).is_err()
            || fs::write(&dummy_secret, b"PROBE_SECRET").is_err()
        {
            let _ = fs::remove_dir_all(&dir);
            return false;
        }
        // Positive check: /usr/bin/true must boot under the real profile.
        let boot_ok = match build_macos_seatbelt_profile(&proj, &sock, Path::new("/usr/bin/true")) {
            Ok(profile) => std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "--", "/usr/bin/true"])
                .env("TMPDIR", &sock)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success()),
            Err(_) => false,
        };
        // Negative enforcement check: reading `.ddp/keys/human.key` MUST be denied.
        let deny_ok = if boot_ok {
            match build_macos_seatbelt_profile(&proj, &sock, Path::new("/bin/cat")) {
                Ok(profile) => std::process::Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", &profile, "--", "/bin/cat"])
                    .arg(&dummy_secret)
                    .env("TMPDIR", &sock)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| !s.success()),
                Err(_) => false,
            }
        } else {
            false
        };
        let _ = fs::remove_dir_all(&dir);
        boot_ok && deny_ok
    })
}

#[cfg(not(target_os = "macos"))]
pub fn probe_macos_seatbelt() -> bool {
    false
}

/// Build a fail-closed Seatbelt (SBPL) profile for `ddp wrap` on macOS.
///
/// Denies by default; allows executing `cmd_exe`, system runtime reads/mappings, read-only `.ddp`
/// chain/blobs/rules and non-secret keys, and writes to `sock_dir` and workspace files except
/// `.ddp` (enforced via explicit `deny` which overrides `allow` in SBPL). Secret keys (`human.key`,
/// `env_*.key`) are never granted read access. All paths are canonicalized before embedding because
/// Seatbelt matches resolved kernel paths (`/private/var/...`, not the `/var/...` symlink).
#[cfg(target_os = "macos")]
pub fn build_macos_seatbelt_profile(
    project_root: &Path,
    sock_dir: &Path,
    cmd_exe: &Path,
) -> Result<String> {
    use crate::error::DdpError;

    let canon = |p: &Path| -> PathBuf { fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()) };
    let project_root = canon(project_root);
    let sock_dir = canon(sock_dir);
    let cmd_exe = canon(cmd_exe);
    let project_root = project_root.as_path();
    let sock_dir = sock_dir.as_path();
    let cmd_exe = cmd_exe.as_path();

    let lit = |p: &Path| -> Result<String> {
        let s = p.to_string_lossy();
        if s.contains('"') || s.contains('\\') || s.chars().any(|c| c.is_control()) {
            return Err(DdpError::InvalidInput(format!(
                "unsafe character in Seatbelt path: {}",
                p.display()
            )));
        }
        Ok(format!("\"{s}\""))
    };

    let root_lit = lit(project_root)?;
    let sock_lit = lit(sock_dir)?;
    // Fail closed on top-level workspace entries with characters unsafe for SBPL literals/regexes.
    if let Ok(rd) = fs::read_dir(project_root) {
        for entry in rd.flatten() {
            lit(&entry.path())?;
        }
    }

    // dyld bootstrap on modern macOS needs: literal "/" lookup (libignition), file-map-executable
    // (NOT part of file-read*), file-test-existence (separate op from file-read*), and cryptex paths.
    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process-fork)".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow system-fcntl)".to_string(),
        format!(
            "(allow process-exec (subpath \"/usr/bin\") (subpath \"/bin\") (subpath \"/sbin\") (literal {}))",
            lit(cmd_exe)?
        ),
        format!(
            "(allow file-map-executable (subpath \"/usr\") (subpath \"/System\") (subpath \"/Library\") (subpath \"/private/preboot/Cryptexes\") (literal {}))",
            lit(cmd_exe)?
        ),
        "(allow file-read* file-test-existence (subpath \"/usr\") (subpath \"/System\") (subpath \"/Library\") (subpath \"/dev\") (subpath \"/private/preboot/Cryptexes\") (subpath \"/private/etc\") (subpath \"/private/var/db/timezone\") (literal \"/\"))".to_string(),
        "(allow file-read* file-write-data file-test-existence (literal \"/dev/null\") (literal \"/dev/zero\"))".to_string(),
        "(allow file-read-data file-write-data (subpath \"/dev/fd\"))".to_string(),
        format!(
            "(allow file-read-metadata file-test-existence (literal \"/etc\") (literal \"/tmp\") (literal \"/var\") (path-ancestors {root_lit}) (path-ancestors {sock_lit}))"
        ),
        // getcwd() requires read access on cwd directory itself (subpath alone excludes the root).
        format!("(allow file-read-data file-read-metadata file-test-existence (literal {root_lit}))"),
        // Allow connecting only to our private Unix domain socket (no TCP/IP outbound).
        format!("(allow network-outbound (remote unix-socket (subpath {sock_lit})))"),
    ];

    // Read access to workspace files (including files created inside the sandbox, which need
    // file-read-metadata for fstat) and the private socket dir. `.ddp/` is then denied by default
    // and re-opened strictly via the shared `collect_ddp_read_policy` allowlist (parity with
    // Linux Landlock: `agent.key` and `*.pub` allowed; `human.key`, `env_*.key`, and any
    // non-`.key` secrets/backups under `.ddp/keys/` stay denied).
    let read_targets = [
        format!("(subpath {sock_lit})"),
        format!("(literal {sock_lit})"),
        format!("(subpath {root_lit})"),
    ];
    lines.push(format!(
        "(allow file-read* file-test-existence {})",
        read_targets.join(" ")
    ));

    let ddp_dir = project_root.join(".ddp");
    let ddp_lit = lit(&ddp_dir)?;
    let keys_dir = ddp_dir.join("keys");
    let keys_lit = lit(&keys_dir)?;
    lines.push(format!(
        "(allow file-read-metadata file-test-existence (literal {ddp_lit}) (literal {keys_lit}))"
    ));

    let policy = collect_ddp_read_policy(project_root);
    let mut ddp_read_targets = Vec::new();
    let allow_set: std::collections::BTreeSet<PathBuf> =
        policy.files.iter().map(|p| canon(p)).collect();
    for f in &policy.files {
        ddp_read_targets.push(format!("(literal {})", lit(f)?));
    }
    for d in &policy.dirs {
        ddp_read_targets.push(format!("(subpath {})", lit(d)?));
    }
    if !ddp_read_targets.is_empty() {
        lines.push(format!(
            "(allow file-read* file-test-existence {})",
            ddp_read_targets.join(" ")
        ));
    }

    // SBPL `deny` ALWAYS overrides `allow` regardless of order or path specificity: a blanket
    // `(deny file-read* (subpath ".ddp"))` would make it impossible to re-open `agent.key` or
    // `chain.ddp`. Instead keep the workspace read allow and explicitly deny secrets only:
    //  - every existing non-allowlisted regular file under `.ddp/keys/` (literal, exact);
    //  - regex backstops for `human.key*` and `env_*.key*` (incl. backups) that never match
    //    `agent.key` or `*.pub`.
    // The child cannot create new files in `.ddp/keys/` because `.ddp` is write-denied below.
    let re_escape_path = |p: &Path| -> Result<String> {
        let quoted = lit(p)?;
        let s = &quoted[1..quoted.len() - 1];
        let mut out = String::new();
        for ch in s.chars() {
            if matches!(
                ch,
                '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
            ) {
                out.push('\\');
            }
            out.push(ch);
        }
        Ok(out)
    };
    let keys_re = re_escape_path(&keys_dir)?;
    let mut key_deny_filters = vec![
        format!("(regex #\"^{keys_re}/human\\.key.*$\")"),
        format!("(regex #\"^{keys_re}/env_[^/]*\\.key.*$\")"),
    ];
    if let Ok(rd) = fs::read_dir(&keys_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Ok(md) = fs::symlink_metadata(&p) {
                if md.is_file() && !md.file_type().is_symlink() && !allow_set.contains(&canon(&p)) {
                    key_deny_filters.push(format!("(literal {})", lit(&p)?));
                }
            }
        }
    }
    key_deny_filters.sort();
    key_deny_filters.dedup();
    lines.push(format!(
        "(deny file-read* file-map-executable {})",
        key_deny_filters.join(" ")
    ));

    // Workspace + scratch writes (covers creating brand-new files); explicit deny protects .ddp.
    // `file-write-times` (utimes/setattrlist timestamps) is a newer XNU op outside `file-write*`.
    lines.push(format!(
        "(allow file-write* file-write-times (subpath {sock_lit}) (literal {sock_lit}) (subpath {root_lit}))"
    ));
    lines.push(format!(
        "(deny file-write* file-write-times (subpath {ddp_lit}) (literal {ddp_lit}))"
    ));

    Ok(lines.join("\n") + "\n")
}

/// Probe the running kernel for external checker sandbox capabilities.
pub fn probe_checker_sandbox_level() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        if probe_landlock_abi().is_some() {
            return "linux-landlock-no-new-privs-killpg";
        }
        let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        if nnp >= 0 {
            return "linux-no-new-privs-rlimit-killpg";
        }
        "unsandboxed-clean-env-killpg"
    }
    #[cfg(not(target_os = "linux"))]
    {
        "unsandboxed-clean-env-killpg"
    }
}

/// Verify plugin directory is not group/world-writable and is owned by current euid or root (all Unix targets).
#[cfg(unix)]
fn verify_plugin_dir_permissions(exe_path: &Path) -> Result<()> {
    let Some(parent) = exe_path.parent() else {
        return Ok(());
    };
    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() {
        return Err(DdpError::Layer3 {
            code: "checker_dir_symlink".into(),
            hint: sanitize_hint(&format!(
                "plugin directory '{}' must not be a symlink",
                parent.display()
            )),
        });
    }
    let mode = meta.permissions().mode();
    if mode & 0o022 != 0 {
        return Err(DdpError::Layer3 {
            code: "checker_dir_insecure".into(),
            hint: sanitize_hint(&format!(
                "plugin directory '{}' must not be group/world-writable (mode {:o})",
                parent.display(),
                mode & 0o777
            )),
        });
    }
    let dir_uid = meta.uid();
    let euid = unsafe { libc::geteuid() };
    if dir_uid != 0 && dir_uid != euid {
        return Err(DdpError::Layer3 {
            code: "checker_dir_unowned".into(),
            hint: sanitize_hint(&format!(
                "plugin directory '{}' must be owned by current user ({euid}) or root (got uid {dir_uid})",
                parent.display()
            )),
        });
    }
    Ok(())
}

/// Canonicalize existing system paths (resolving distro symlinks like `/bin -> /usr/bin`)
/// and deduplicate them into `CString` entries suitable for `O_NOFOLLOW` Landlock rules.
#[cfg(target_os = "linux")]
pub(crate) fn canonical_landlock_paths(paths: &[&Path]) -> Vec<CString> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in paths {
        if let Ok(canon) = std::fs::canonicalize(p) {
            if seen.insert(canon.clone()) {
                if let Ok(cs) = CString::new(canon.as_os_str().as_bytes()) {
                    out.push(cs);
                }
            }
        }
    }
    out
}

/// Apply strict fail-closed Landlock filesystem restrictions inside `pre_exec` on Linux.
/// Returns:
/// - `Ok(false)` ONLY when the kernel does not support Landlock (`ENOSYS`/`EOPNOTSUPP`).
/// - `Ok(true)` when ruleset creation, every rule addition, `PR_SET_NO_NEW_PRIVS`, and
///   `landlock_restrict_self` all succeeded.
/// - `Err(io::Error)` on any real failure (including symlink targets via `O_NOFOLLOW` + `fstat`).
#[cfg(target_os = "linux")]
pub(crate) unsafe fn apply_linux_landlock_rules(
    ro_paths: &[CString],
    rw_paths: &[CString],
) -> std::io::Result<bool> {
    let abi = libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        std::ptr::null::<LandlockRulesetAttr>(),
        0usize,
        LANDLOCK_CREATE_RULESET_VERSION,
    );
    if abi < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
        ) {
            return Ok(false);
        }
        return Err(err);
    }
    if abi == 0 {
        return Ok(false);
    }
    let attr = LandlockRulesetAttr {
        handled_access_fs: LANDLOCK_ACCESS_FS_ALL_V1,
    };
    let ruleset_fd = libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        &attr as *const LandlockRulesetAttr,
        std::mem::size_of::<LandlockRulesetAttr>(),
        0u32,
    ) as i32;
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let file_only_mask =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;
    let ro_access =
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
    let rw_access = ro_access
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | (1u64 << 11) // LANDLOCK_ACCESS_FS_MAKE_SOCK
        | (1u64 << 12); // LANDLOCK_ACCESS_FS_MAKE_SYM

    let add_paths = |paths: &[CString], access: u64| -> std::io::Result<()> {
        for p in paths {
            let fd = libc::open(
                p.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            );
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    continue;
                }
                return Err(err);
            }
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut st) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                libc::close(fd);
                return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
            }
            // Linux Landlock rejects directory-only access flags on non-directory inodes with EINVAL.
            let effective_access = if ftype == libc::S_IFDIR {
                access
            } else {
                access & file_only_mask
            };
            if effective_access != 0 {
                let rule = LandlockPathBeneathAttr {
                    allowed_access: effective_access,
                    parent_fd: fd,
                };
                let rc = libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &rule as *const LandlockPathBeneathAttr,
                    0u32,
                );
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(fd);
                    return Err(err);
                }
            }
            libc::close(fd);
        }
        Ok(())
    };

    if let Err(e) = add_paths(ro_paths, ro_access).and_then(|_| add_paths(rw_paths, rw_access)) {
        libc::close(ruleset_fd);
        return Err(e);
    }

    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        let err = std::io::Error::last_os_error();
        libc::close(ruleset_fd);
        return Err(err);
    }
    let rc = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
    let err = if rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    libc::close(ruleset_fd);
    if let Some(e) = err {
        return Err(e);
    }
    Ok(true)
}

/// Execute the full conjunctive Layer 3 check stack with optional exact raw `body_bytes`
/// so external checkers receive byte-exact `body` blobs matching `rec.body`.
#[allow(clippy::too_many_arguments)]
pub fn run_layer3_stack_with_bytes(
    pre_state: &StateView,
    rec: &RecordRow,
    body_val: &Value,
    raw_body_bytes: Option<&[u8]>,
    op: &ParsedOp,
    registry: &RuleRegistry,
    conn: &Connection,
    blobs_dir: Option<&Path>,
) -> Result<()> {
    if rec.seq == 1 {
        return Ok(());
    }
    // Human Gate rejected short-circuit (Spec 03 §1)
    if is_human_gate_rejected(pre_state, op) {
        return Ok(());
    }

    let genesis = pre_state
        .genesis_hash
        .ok_or_else(|| DdpError::Layer2("missing genesis".into()))?;

    let eff_scope = match op {
        ParsedOp::Submit { parent_scope, .. } => parent_scope.unwrap_or(genesis),
        ParsedOp::Register { scope, .. } => *scope,
        ParsedOp::Deliver { scope, .. } => *scope,
    };

    let del = pre_state
        .delegations
        .get(&eff_scope)
        .ok_or_else(|| DdpError::Layer2("effective scope not found for Layer 3".into()))?;

    for rname in &del.rule {
        let pin = del.rule_pins.get(rname).ok_or_else(|| DdpError::Layer3 {
            code: "missing_rule_pin".into(),
            hint: sanitize_hint(&format!("rule '{rname}' missing from rule_pins")),
        })?;
        let loaded = registry.load_pinned(rname, pin)?;
        match loaded {
            LoadedRule::Declarative(tr) => {
                check_layer3a(pre_state, del, rec, op, &tr)?;
            }
            LoadedRule::ExternalChecker {
                name,
                exe_path,
                pin_hash,
                slot_patterns,
            } => {
                check_layer3b(
                    pre_state,
                    del,
                    rec,
                    body_val,
                    raw_body_bytes,
                    op,
                    &name,
                    &exe_path,
                    &pin_hash,
                    slot_patterns.as_deref(),
                    conn,
                    blobs_dir,
                )?;
            }
        }
    }
    Ok(())
}

fn check_layer3a(
    pre_state: &StateView,
    del: &Delegation,
    rec: &RecordRow,
    op: &ParsedOp,
    rule: &TomlRule,
) -> Result<()> {
    match op {
        ParsedOp::Submit { .. } => Ok(()),
        ParsedOp::Register {
            scope, kind, item, ..
        } => {
            // 1. [predecessors]
            if !rule.predecessors.is_empty() {
                let allowed_pats = rule
                    .predecessors
                    .get(kind)
                    .ok_or_else(|| DdpError::Layer3 {
                        code: "disallowed_kind".into(),
                        hint: sanitize_hint(&format!(
                            "rule '{}' does not allow kind '{}'; allowed kinds: {:?}",
                            rule.name,
                            kind,
                            rule.predecessors.keys().collect::<Vec<_>>()
                        )),
                    })?;
                if rec.refs.is_empty() && !rule.allow_empty {
                    return Err(DdpError::Layer3 {
                        code: "missing_predecessor".into(),
                        hint: sanitize_hint(&format!(
                            "rule '{}' requires predecessors for kind '{}' matching {:?}",
                            rule.name, kind, allowed_pats
                        )),
                    });
                }
                for r in &rec.refs {
                    let entry =
                        pre_state
                            .entries_by_coord
                            .get(r)
                            .ok_or_else(|| DdpError::Layer3 {
                                code: "unknown_predecessor".into(),
                                hint: "referenced predecessor not found in state".into(),
                            })?;
                    let origin_str = StateView::origin_in_scope(entry, scope, &rec.writer).as_str();
                    let matched = allowed_pats.iter().any(|pat| {
                        pat.split_once(':').is_some_and(|(o, k)| {
                            (o == "*" || o == origin_str) && (k == "*" || k == entry.kind)
                        })
                    });
                    if !matched {
                        return Err(DdpError::Layer3 {
                            code: "invalid_predecessor".into(),
                            hint: sanitize_hint(&format!(
                                "rule '{}' rejected predecessor {} ({}:{}) for kind '{}'; expected one of {:?}",
                                rule.name,
                                entry.seq,
                                origin_str,
                                entry.kind,
                                kind,
                                allowed_pats
                            )),
                        });
                    }
                }
            }

            // 2. [[slots]]
            if !rule.slots.is_empty() {
                if let Some(slot) = rule
                    .slots
                    .iter()
                    .find(|s| glob_match(&s.pattern, &item.name))
                {
                    let writer_role = pre_state
                        .role_of(&rec.writer)
                        .map(|r| r.as_str())
                        .unwrap_or("");
                    if writer_role != slot.writer_role {
                        return Err(DdpError::Layer3 {
                            code: "slot_wrong_writer_role".into(),
                            hint: sanitize_hint(&format!(
                                "slot '{}' requires writer_role '{}', got '{}'",
                                slot.pattern, slot.writer_role, writer_role
                            )),
                        });
                    }
                    let needs_slot_heads = slot.cardinality == "once"
                        || !slot.requires.is_empty()
                        || slot.lock_after.is_some();
                    if needs_slot_heads {
                        let slot_heads =
                            compute_declarative_slot_refs(pre_state, scope, &rule.slots);
                        if slot.cardinality == "once"
                            && slot_heads.contains_key(slot.pattern.as_str())
                        {
                            return Err(DdpError::Layer3 {
                                code: "slot_already_filled".into(),
                                hint: sanitize_hint(&format!(
                                    "slot '{}' has cardinality='once' and is already populated in this scope",
                                    slot.pattern
                                )),
                            });
                        }
                        for req_pat in &slot.requires {
                            if !slot_heads.contains_key(req_pat.as_str()) {
                                return Err(DdpError::Layer3 {
                                    code: "slot_missing_prerequisite".into(),
                                    hint: sanitize_hint(&format!(
                                        "slot '{}' requires prerequisite slot '{}' to be populated first",
                                        slot.pattern, req_pat
                                    )),
                                });
                            }
                        }
                        if let Some(lock_pat) = &slot.lock_after {
                            if slot_heads.contains_key(lock_pat.as_str()) {
                                return Err(DdpError::Layer3 {
                                    code: "slot_locked".into(),
                                    hint: sanitize_hint(&format!(
                                        "slot '{}' is locked because '{}' has already been written",
                                        slot.pattern, lock_pat
                                    )),
                                });
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        ParsedOp::Deliver { scope, .. } => {
            // 3. [delivery]
            if !rule.delivery.required_slots.is_empty() {
                let slot_heads = compute_declarative_slot_refs(pre_state, scope, &rule.slots);
                let ref_set: HashSet<Hash32> = rec.refs.iter().copied().collect();
                for req_pat in &rule.delivery.required_slots {
                    let &(head_seq, head_coord, head_author_pk) = slot_heads
                        .get(req_pat.as_str())
                        .ok_or_else(|| DdpError::Layer3 {
                            code: "delivery_missing_slot".into(),
                            hint: sanitize_hint(&format!(
                                "rule '{}' requires slot '{}' before delivery",
                                rule.name, req_pat
                            )),
                        })?;
                    if let Some(sdef) = rule.slots.iter().find(|s| s.pattern == *req_pat) {
                        let author_role = pre_state
                            .role_of(&head_author_pk)
                            .map(|r| r.as_str())
                            .unwrap_or("");
                        if author_role != sdef.writer_role {
                            return Err(DdpError::Layer3 {
                                code: "delivery_slot_wrong_author_role".into(),
                                hint: sanitize_hint(&format!(
                                    "slot '{}' head author role '{}' does not match required '{}'",
                                    req_pat, author_role, sdef.writer_role
                                )),
                            });
                        }
                    }
                    if !ref_set.contains(&head_coord) {
                        return Err(DdpError::Layer3 {
                            code: "delivery_slot_not_in_refs".into(),
                            hint: sanitize_hint(&format!(
                                "deliver.refs must include latest head #{} of required slot '{}'",
                                head_seq, req_pat
                            )),
                        });
                    }
                }
            }
            let _ = del;
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_layer3b(
    pre_state: &StateView,
    del: &Delegation,
    rec: &RecordRow,
    body_val: &Value,
    raw_body_bytes: Option<&[u8]>,
    op: &ParsedOp,
    checker_name: &str,
    exe_path: &Path,
    pin_hash: &str,
    slot_patterns: Option<&[String]>,
    conn: &Connection,
    blobs_dir: Option<&Path>,
) -> Result<()> {
    // Spec 03 §2.2: verify plugin directory is owner/root-only writable on all Unix targets
    #[cfg(unix)]
    verify_plugin_dir_permissions(exe_path)?;

    // Re-verify executable hash right before spawn (Fail-Closed, refuse symlinks via O_NOFOLLOW)
    let mut exe_file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(exe_path)?
        }
        #[cfg(not(unix))]
        {
            File::open(exe_path)?
        }
    };
    let mut exe_bytes = Vec::new();
    exe_file.read_to_end(&mut exe_bytes)?;
    if hex_encode(&sha256(&exe_bytes)) != pin_hash {
        return Err(DdpError::Layer3 {
            code: "checker_hash_mismatch".into(),
            hint: sanitize_hint(&format!(
                "external checker '{checker_name}' hash changed before execution"
            )),
        });
    }

    let slot_heads = compute_external_slot_heads(pre_state, &del.scope, slot_patterns);

    // Build authorized blob hash set per Spec 03 §2.2
    let mut auth_hashes: HashSet<Hash32> = HashSet::new();
    auth_hashes.insert(rec.body);
    if let ParsedOp::Register { item, .. } = op {
        if item.external.is_none() {
            auth_hashes.insert(decode_hex32(&item.hash)?);
        }
    }
    let mut ref_meta_map = serde_json::Map::new();
    for r in &rec.refs {
        if let Some(entry) = pre_state.entries_by_coord.get(r) {
            // Also authorize referenced record's body if present in DB
            if let Ok(row_body) = conn.query_row(
                "SELECT body FROM records WHERE record_hash = ?1",
                rusqlite::params![r.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            ) {
                if let Ok(bh) = <[u8; 32]>::try_from(row_body.as_slice()) {
                    auth_hashes.insert(bh);
                }
            }
            if entry.item.external.is_none() {
                auth_hashes.insert(decode_hex32(&entry.item.hash)?);
            }
            let origin = StateView::origin_in_scope(entry, &del.scope, &rec.writer);
            ref_meta_map.insert(
                hex_encode(r),
                json!({
                    "author": hex_encode(&entry.author),
                    "role": pre_state.role_of(&entry.author).map(|x| x.as_str()).unwrap_or(""),
                    "produced_in_scope": hex_encode(&entry.produced_in_scope),
                    "kind": entry.kind,
                    "origin_in_scope": origin.as_str(),
                    "name": entry.item.name,
                    "hash": entry.item.hash,
                    "size": entry.item.size,
                    "mime": entry.item.mime,
                    "external": entry.item.external.is_some(),
                }),
            );
        }
    }
    for sh in slot_heads.values() {
        if !sh.external {
            auth_hashes.insert(decode_hex32(&sh.hash)?);
        }
    }

    // 4-step blob_dir permissions: 0700 -> 0400 files -> chmod 0500 -> spawn -> chmod 0700 & rm
    let tmp_blob_dir = std::env::temp_dir().join(format!("ddp-chk-{}", random_hex16()));
    fs::create_dir(&tmp_blob_dir)?;
    fs::set_permissions(&tmp_blob_dir, fs::Permissions::from_mode(0o700))?;

    let cleanup = |dir: &Path| {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(dir);
    };

    let run_res = (|| -> Result<()> {
        for h in &auth_hashes {
            // Note: candidate body might not be in DB yet during validate_only/pre-commit
            let data = if *h == rec.body {
                if let Some(raw) = raw_body_bytes {
                    raw.to_vec()
                } else if let Ok(stored) = read_blob_verified(conn, blobs_dir, h) {
                    stored
                } else {
                    serde_json::to_vec(body_val).unwrap_or_default()
                }
            } else {
                read_blob_verified(conn, blobs_dir, h)?
            };
            let p = tmp_blob_dir.join(hex_encode(h));
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&p)?;
            f.write_all(&data)?;
        }
        fs::set_permissions(&tmp_blob_dir, fs::Permissions::from_mode(0o500))?;

        let boot = pre_state.bootstrap.as_ref().unwrap();
        let payload = json!({
            "seq": rec.seq,
            "blob_dir": tmp_blob_dir.to_string_lossy(),
            "record": {
                "prev": hex_encode(&rec.prev),
                "writer": hex_encode(&rec.writer),
                "body": hex_encode(&rec.body),
                "refs": rec.refs.iter().map(|h| hex_encode(h)).collect::<Vec<_>>(),
            },
            "body": body_val,
            "state": {
                "bootstrap": {
                    "chain_id": boot.chain_id,
                    "human": hex_encode(&boot.human),
                    "host": hex_encode(&boot.host),
                },
                "writer_role": pre_state.role_of(&rec.writer).map(|r| r.as_str()).unwrap_or(""),
                "delegation": {
                    "scope": hex_encode(&del.scope),
                    "parent_scope": del.parent_scope.map(|h| hex_encode(&h)),
                    "caller": hex_encode(&del.caller),
                    "to": hex_encode(&del.to),
                    "input_refs": del.input_refs.iter().map(|h| hex_encode(h)).collect::<Vec<_>>(),
                    "rule": del.rule,
                    "rule_pins": del.rule_pins,
                    "contract": del.contract,
                    "status": del.status,
                },
                "ref_meta": ref_meta_map,
                "slot_heads": slot_heads,
            }
        });

        #[cfg(target_os = "linux")]
        let exec_fd_guard = {
            let dup_fd = unsafe { libc::dup(exe_file.as_raw_fd()) };
            if dup_fd < 0 {
                return Err(DdpError::Layer3 {
                    code: "checker_fd_dup_failed".into(),
                    hint: sanitize_hint(&format!(
                        "failed to dup verified checker fd for '{checker_name}': {}",
                        std::io::Error::last_os_error()
                    )),
                });
            }
            // Clear FD_CLOEXEC so the kernel #! interpreter loader can open /proc/self/fd/<fd>.
            let fcntl_rc = unsafe { libc::fcntl(dup_fd, libc::F_SETFD, 0) };
            if fcntl_rc != 0 {
                unsafe {
                    libc::close(dup_fd);
                }
                return Err(DdpError::Layer3 {
                    code: "checker_fd_cloexec_failed".into(),
                    hint: sanitize_hint(&format!(
                        "failed to clear FD_CLOEXEC for '{checker_name}': {}",
                        std::io::Error::last_os_error()
                    )),
                });
            }
            OwnedExecFd(dup_fd)
        };

        struct CheckerTempDir(PathBuf);
        impl Drop for CheckerTempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let tmp_rw_dir = {
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("ddp-chk-rw-{pid}-{nanos}"));
            let mut db = fs::DirBuilder::new();
            db.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                db.mode(0o700);
            }
            db.create(&dir)?;
            CheckerTempDir(dir)
        };

        #[cfg(target_os = "linux")]
        let spawn_path = PathBuf::from(format!("/proc/self/fd/{}", exec_fd_guard.0));
        #[cfg(not(target_os = "linux"))]
        let _verified_exe_copy = {
            let copy_path = tmp_rw_dir.0.join("checker-bin");
            let mut f = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o500)
                        .open(&copy_path)?
                }
                #[cfg(not(unix))]
                {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&copy_path)?
                }
            };
            f.write_all(&exe_bytes)?;
            drop(f);
            copy_path
        };
        #[cfg(not(target_os = "linux"))]
        let spawn_path = _verified_exe_copy.clone();

        #[cfg(target_os = "linux")]
        let (ll_ro_paths, ll_rw_paths, nofile_limit) = {
            let ro_in: Vec<&Path> = vec![
                tmp_blob_dir.as_path(),
                // Execute via /proc/self/fd/<fd> requires Landlock EXECUTE on the verified
                // checker's own inode (previously covered implicitly by the broad /tmp rw rule).
                exe_path,
                Path::new("/usr"),
                Path::new("/lib"),
                Path::new("/lib64"),
                Path::new("/bin"),
                Path::new("/etc/ld.so.cache"),
                Path::new("/proc/self"),
            ];
            let ro = canonical_landlock_paths(&ro_in);
            let rw = canonical_landlock_paths(&[tmp_rw_dir.0.as_path()]);
            let limit = 64u64.max((exec_fd_guard.0 as u64).saturating_add(8));
            (ro, rw, limit)
        };

        let mut cmd = Command::new(&spawn_path);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", &tmp_rw_dir.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(move || {
                libc::setsid();
                #[cfg(target_os = "linux")]
                {
                    let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                    let rlim_core = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_CORE, &rlim_core);
                    let rlim_nofile = libc::rlimit {
                        rlim_cur: nofile_limit,
                        rlim_max: nofile_limit,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rlim_nofile);
                    apply_linux_landlock_rules(&ll_ro_paths, &ll_rw_paths)?;
                }
                Ok(())
            });
        }
        let spawn_res = cmd.spawn();
        #[cfg(target_os = "linux")]
        drop(exec_fd_guard);
        let mut child = spawn_res.map_err(|e| DdpError::Layer3 {
            code: "checker_spawn_failed".into(),
            hint: sanitize_hint(&format!("failed to spawn checker '{checker_name}': {e}")),
        })?;
        let pid = child.id() as libc::pid_t;

        // Drain stdout concurrently (bounded to 64 KiB + 1) to prevent 64 KiB POSIX pipe deadlock
        let stdout_handle = child.stdout.take().map(|out| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = out
                    .take((MAX_CHECKER_STDOUT_BYTES + 1) as u64)
                    .read_to_end(&mut buf);
                buf
            })
        });
        // Drain stderr concurrently to prevent stderr pipe deadlock
        let _stderr_handle = child.stderr.take().map(|mut err| {
            std::thread::spawn(move || {
                let mut sink = [0u8; 4096];
                while let Ok(n) = err.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            })
        });

        // Write stdin on a dedicated thread so a hanging checker that ignores >64 KiB
        // of input cannot deadlock the parent before the timeout loop runs.
        let stdin_handle = child.stdin.take().map(|mut stdin| {
            let input_bytes = serde_json::to_vec(&payload).unwrap();
            std::thread::spawn(move || {
                let _ = stdin.write_all(&input_bytes);
            })
        });

        let deadline = Instant::now() + Duration::from_secs(CHECKER_TIMEOUT_SECS);
        let mut poll_ms = 1u64;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                unsafe {
                    libc::killpg(pid, libc::SIGKILL);
                }
                let _ = child.wait();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                return Err(DdpError::Layer3 {
                    code: "checker_timeout".into(),
                    hint: sanitize_hint(&format!(
                        "external checker '{checker_name}' exceeded {CHECKER_TIMEOUT_SECS}s timeout"
                    )),
                });
            }
            std::thread::sleep(Duration::from_millis(poll_ms));
            poll_ms = (poll_ms * 2).min(10);
        };
        if let Some(h) = stdin_handle {
            let _ = h.join();
        }

        let stdout_buf = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        if stdout_buf.len() > MAX_CHECKER_STDOUT_BYTES {
            return Err(DdpError::Layer3 {
                code: "checker_output_too_large".into(),
                hint: "external checker stdout exceeded 64 KiB limit".into(),
            });
        }
        if !status.success() {
            return Err(DdpError::Layer3 {
                code: "checker_nonzero_exit".into(),
                hint: sanitize_hint(&format!(
                    "external checker '{checker_name}' exited with status {status}"
                )),
            });
        }
        let out_val: Value = serde_json::from_slice(&stdout_buf).map_err(|e| DdpError::Layer3 {
            code: "checker_invalid_json".into(),
            hint: sanitize_hint(&format!(
                "external checker '{checker_name}' returned invalid JSON: {e}"
            )),
        })?;
        let ok = out_val
            .get("ok")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| DdpError::Layer3 {
                code: "checker_invalid_output".into(),
                hint: "external checker JSON missing boolean 'ok'".into(),
            })?;
        if ok {
            Ok(())
        } else {
            let code = out_val
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("checker_refused")
                .to_string();
            let hint = sanitize_hint(
                out_val
                    .get("hint")
                    .and_then(|v| v.as_str())
                    .unwrap_or("refused by external checker"),
            );
            Err(DdpError::Layer3 { code, hint })
        }
    })();

    cleanup(&tmp_blob_dir);
    run_res
}

/// Replay and verify an entire chain across Layer 2 + Layer 3 (used by `ddp verify` and state loading).
pub fn replay_and_verify_l2_l3(
    records: &[RecordRow],
    conn: &Connection,
    blobs_dir: Option<&Path>,
    registry: &RuleRegistry,
    expected_chain_id: Option<&str>,
) -> Result<StateView> {
    let mut state = StateView::new();
    replay_records_into_state(
        &mut state,
        records,
        conn,
        blobs_dir,
        registry,
        expected_chain_id,
    )?;
    Ok(state)
}

/// Incrementally replay and verify a contiguous slice of records into an existing `StateView`.
pub(crate) fn replay_records_into_state(
    state: &mut StateView,
    records: &[RecordRow],
    conn: &Connection,
    blobs_dir: Option<&Path>,
    registry: &RuleRegistry,
    expected_chain_id: Option<&str>,
) -> Result<()> {
    for rec in records {
        let body_bytes = read_blob_verified(conn, blobs_dir, &rec.body)?;
        let (body_val, op) = parse_body_op(&body_bytes)?;

        if rec.seq == 1 {
            let exp_cid = expected_chain_id
                .filter(|s| !s.is_empty())
                .ok_or_else(|| DdpError::Layer2("missing mandatory meta.chain_id".into()))?;
            let actual_cid = body_val
                .get("meta")
                .and_then(|m| m.get("chain_id"))
                .and_then(|v| v.as_str());
            if actual_cid != Some(exp_cid) {
                return Err(DdpError::Layer2(format!(
                    "meta.chain_id '{exp_cid}' does not match #1.meta.chain_id '{actual_cid:?}'"
                )));
            }
        }

        let allow_empty = match &op {
            ParsedOp::Register { scope, .. } => {
                if let Some(del) = state.delegations.get(scope) {
                    rule_allows_empty_register(del, registry)?
                } else {
                    false
                }
            }
            _ => false,
        };

        // Validate Layer 2 first, run Layer 3 on unmodified pre_state, then apply Layer 2 in place (zero clones).
        validate_and_apply_layer2_with_hook(
            state,
            rec,
            &op,
            allow_empty,
            Some((conn, blobs_dir)),
            |pre_state| {
                run_layer3_stack_with_bytes(
                    pre_state,
                    rec,
                    &body_val,
                    Some(&body_bytes),
                    &op,
                    registry,
                    conn,
                    blobs_dir,
                )
            },
        )?;
    }
    Ok(())
}
