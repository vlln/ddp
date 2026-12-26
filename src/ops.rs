use crate::layer1::{load_records_after, verify_delta_records_l1};
use std::collections::HashMap;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use ed25519_dalek::SigningKey;
use rusqlite::{Connection, TransactionBehavior};
use serde::Serialize;
use serde_json::{json, Value};

use crate::crypto::{
    build_sign_frame, compute_record_hash, generate_keypair, hex_encode, load_key_file,
    load_pubkey_from_file, random_hex16, save_key_file, sha256, sign_frame, verify_sig_strict,
    Hash32, PubKey32, Sig64,
};
use crate::error::{DdpError, Result};
use crate::layer1::{
    blobs_dir_path, chain_db_path, get_head, get_meta, insert_record_in_tx, load_all_records,
    normalize_refs, open_readonly, open_runtime_rw, read_blob_verified, upsert_blob_inline,
    upsert_blob_local, verify_layer1, CommitLock, VerifyMode,
};
use crate::layer2::{parse_body_op, validate_and_apply_layer2_with_hook, ParsedOp, StateView};
use crate::layer3::{
    replay_and_verify_l2_l3, replay_records_into_state, rule_allows_empty_register,
    run_layer3_stack_with_bytes, RuleRegistry,
};
use crate::path_safety::{
    ingest_open_file_to_cas, open_workspace_file_nofollow, verify_ddp_dir_no_symlinks,
};

pub(crate) const RESERVED_EXEC_IDEMPOTENCY_PREFIX: &str = "ddp:exec:";

pub fn keys_dir(project_root: &Path) -> PathBuf {
    project_root.join(".ddp").join("keys")
}

pub fn rules_dir(project_root: &Path) -> PathBuf {
    project_root.join(".ddp").join("rules")
}

pub(crate) fn project_registry(project_root: Option<&Path>) -> RuleRegistry {
    project_registry_with_extra(project_root, None)
}

pub(crate) fn project_registry_with_extra(
    project_root: Option<&Path>,
    extra_rules_dir: Option<&Path>,
) -> RuleRegistry {
    let mut dirs = Vec::new();
    if let Some(extra) = extra_rules_dir {
        if extra.is_dir() {
            dirs.push(extra.to_path_buf());
        }
    }
    if let Some(env_dir) = std::env::var_os("DDP_RULES_DIR") {
        let p = PathBuf::from(env_dir);
        if p.is_dir() && !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    if let Some(root) = project_root {
        let rd = rules_dir(root);
        if rd.is_dir() && !dirs.contains(&rd) {
            dirs.push(rd);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let user_rules = PathBuf::from(home).join(".ddp").join("rules");
        if user_rules.is_dir() && !dirs.contains(&user_rules) {
            dirs.push(user_rules);
        }
    }
    RuleRegistry::new(dirs)
}

/// Find project root by walking up from `start` looking for `.ddp/chain.ddp`.
pub(crate) fn find_project_root(start: &Path) -> Result<PathBuf> {
    let mut cur = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    loop {
        if chain_db_path(&cur).is_file() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err(DdpError::NotStarted(
                "no .ddp/chain.ddp found in current or parent directories; run `ddp start` first"
                    .into(),
            ));
        }
    }
}

struct CachedRuntimeState {
    chain_id: Option<String>,
    head_seq: i64,
    head_hash: Hash32,
    state: StateView,
}

fn runtime_state_cache() -> &'static Mutex<HashMap<PathBuf, CachedRuntimeState>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedRuntimeState>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_key(project_root: &Path) -> PathBuf {
    fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf())
}

/// Take a verified in-process `StateView` for `project_root` (zero-clone):
/// - Exact `(chain_id, head_seq, head_hash)` hit -> O(1), zero SQLite scan.
/// - Monotonic forward delta (`head_seq > cached.head_seq` with same `chain_id`) -> loads & verifies ONLY `seq > cached.head_seq`.
/// - Miss / reset / fork / mismatch -> full cold Layer 2+3 replay.
type RuntimeStateLoad = (StateView, Option<(i64, Hash32)>, Option<String>);

pub(crate) fn take_or_load_runtime_state(
    conn: &Connection,
    project_root: &Path,
    blobs_dir: &Path,
    reg: &RuleRegistry,
) -> Result<RuntimeStateLoad> {
    let head = get_head(conn)?;
    let chain_id = get_meta(conn, "chain_id")?;
    let key = cache_key(project_root);

    let cached_opt = runtime_state_cache()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&key));

    if let (Some((db_seq, db_hash)), Some(mut cached)) = (head, cached_opt) {
        if cached.chain_id == chain_id {
            if cached.head_seq == db_seq && cached.head_hash == db_hash {
                return Ok((cached.state, head, chain_id));
            }
            if db_seq > cached.head_seq {
                let delta = load_records_after(conn, cached.head_seq)?;
                if !delta.is_empty()
                    && verify_delta_records_l1(cached.head_seq + 1, cached.head_hash, &delta)
                        .is_ok()
                    && delta.last().map(|r| (r.seq, r.record_hash)) == Some((db_seq, db_hash))
                    && replay_records_into_state(
                        &mut cached.state,
                        &delta,
                        conn,
                        Some(blobs_dir),
                        reg,
                        chain_id.as_deref(),
                    )
                    .is_ok()
                {
                    return Ok((cached.state, head, chain_id));
                }
            }
        }
    }

    let records = load_all_records(conn)?;
    let state = if records.is_empty() {
        StateView::new()
    } else {
        replay_and_verify_l2_l3(&records, conn, Some(blobs_dir), reg, chain_id.as_deref())?
    };
    Ok((state, head, chain_id))
}

/// Store a verified `StateView` back into the in-process runtime cache after a read or committed tx.
pub(crate) fn put_runtime_state(
    project_root: &Path,
    chain_id: Option<String>,
    head_seq: i64,
    head_hash: Hash32,
    state: StateView,
) {
    let key = cache_key(project_root);
    if let Ok(mut map) = runtime_state_cache().lock() {
        if map.len() >= 16 && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(
            key,
            CachedRuntimeState {
                chain_id,
                head_seq,
                head_hash,
                state,
            },
        );
    }
}

/// Borrow the verified runtime `StateView` for read-only callers (e.g. MCP tools) with zero `StateView::clone()`.
pub(crate) fn with_cached_runtime_state<R>(
    project_root: &Path,
    f: impl FnOnce(&StateView) -> Result<R>,
) -> Result<R> {
    verify_ddp_dir_no_symlinks(project_root)?;
    let db = chain_db_path(project_root);
    if !db.is_file() {
        return Err(DdpError::NotStarted(
            "chain not started (.ddp/chain.ddp missing); run `ddp start`".into(),
        ));
    }
    let conn = open_readonly(&db)?;
    let blobs_dir = blobs_dir_path(project_root);
    let reg = project_registry(Some(project_root));
    let (state, head, chain_id) =
        take_or_load_runtime_state(&conn, project_root, &blobs_dir, &reg)?;
    let res = f(&state);
    if let Some((hseq, hhash)) = head {
        put_runtime_state(project_root, chain_id, hseq, hhash, state);
    }
    res
}

pub fn load_verified_runtime_state(
    project_root: &Path,
) -> Result<(StateView, Vec<crate::layer1::RecordRow>)> {
    verify_ddp_dir_no_symlinks(project_root)?;
    let db = chain_db_path(project_root);
    if !db.is_file() {
        return Err(DdpError::NotStarted(
            "chain not started (.ddp/chain.ddp missing); run `ddp start`".into(),
        ));
    }
    let conn = open_readonly(&db)?;
    let blobs_dir = blobs_dir_path(project_root);
    let records = verify_layer1(&conn, &db, Some(&blobs_dir), VerifyMode::RuntimeDir, None)?;
    let chain_id = get_meta(&conn, "chain_id")?;
    let reg = project_registry(Some(project_root));
    let state =
        replay_and_verify_l2_l3(&records, &conn, Some(&blobs_dir), &reg, chain_id.as_deref())?;
    Ok((state, records))
}

pub fn load_role_key(
    project_root: &Path,
    name: &str,
    passphrase: Option<&str>,
) -> Result<SigningKey> {
    verify_ddp_dir_no_symlinks(project_root)?;
    let p = keys_dir(project_root).join(format!("{name}.key"));
    if p.exists() {
        return load_key_file(&p, passphrase);
    }
    if name == "human" {
        if let Some(service) = crate::keychain::marker_service(project_root) {
            return crate::keychain::load_human_key_for_service(&service)?.ok_or_else(|| {
                DdpError::KeyMissing(
                    "human key is marked as Keychain-managed, but its Keychain item is missing"
                        .into(),
                )
            });
        }
    }
    load_key_file(&p, passphrase)
}

pub fn load_role_pubkey(project_root: &Path, name: &str) -> Result<PubKey32> {
    verify_ddp_dir_no_symlinks(project_root)?;
    let kp = keys_dir(project_root).join(format!("{name}.key"));
    if kp.is_file() {
        return load_pubkey_from_file(&kp);
    }
    let pub_p = keys_dir(project_root).join(format!("{name}.pub"));
    if pub_p.is_file() {
        let raw = fs::read_to_string(&pub_p)?;
        return crate::crypto::decode_hex32(raw.trim());
    }
    load_pubkey_from_file(&kp)
}

/// Report the human key custody mode for a project root.
pub fn detect_human_key_mode(project_root: &Path) -> &'static str {
    let kdir = keys_dir(project_root);
    let key_path = kdir.join("human.key");
    if key_path.is_file() {
        if let Ok(mut f) = crate::path_safety::open_key_file_nofollow(&key_path) {
            let mut data = Vec::new();
            if std::io::Read::read_to_end(&mut f, &mut data).is_ok() {
                if let Ok(crate::crypto::StoredKey::Encrypted { .. }) =
                    serde_json::from_slice::<crate::crypto::StoredKey>(&data)
                {
                    return "local-encrypted";
                }
            }
        }
        return "local-plaintext";
    }
    if kdir.join("human.pub").is_file() && crate::keychain::marker_service(project_root).is_some() {
        return "keychain";
    }
    if kdir.join("human.pub").is_file() || chain_db_path(project_root).is_file() {
        "offline-external"
    } else {
        "absent"
    }
}

pub enum ExtraBlob {
    Inline(Hash32, Vec<u8>),
    Local(Hash32, u64),
}

pub(crate) fn upsert_extra_blobs(tx: &Connection, extra_blobs: &[ExtraBlob]) -> Result<()> {
    for eb in extra_blobs {
        match eb {
            ExtraBlob::Inline(h, data) => upsert_blob_inline(tx, h, data)?,
            ExtraBlob::Local(h, sz) => upsert_blob_local(tx, h, *sz)?,
        }
    }
    Ok(())
}

/// Zero-clone canonical Layer 2 + Layer 3 validation and in-place state transition inside a DB tx.
#[allow(clippy::too_many_arguments)] // all parameters are distinct transaction/state/validation inputs
pub(crate) fn validate_and_apply_l2_l3_in_tx(
    tx: &Connection,
    state: &mut StateView,
    rec: &crate::layer1::RecordRow,
    body_val: &Value,
    body_bytes: &[u8],
    parsed_op: &ParsedOp,
    reg: &RuleRegistry,
    blobs_dir: Option<&Path>,
) -> Result<()> {
    let allow_empty = match parsed_op {
        ParsedOp::Register { scope, .. } => match state.delegations.get(scope) {
            Some(del) => rule_allows_empty_register(del, reg)?,
            None => false,
        },
        _ => false,
    };
    validate_and_apply_layer2_with_hook(
        state,
        rec,
        parsed_op,
        allow_empty,
        Some((tx, blobs_dir)),
        |pre_st| {
            run_layer3_stack_with_bytes(
                pre_st,
                rec,
                body_val,
                Some(body_bytes),
                parsed_op,
                reg,
                tx,
                blobs_dir,
            )
        },
    )
}

/// Append a single record under `.ddp/commit.lock` with full idempotency, Layer 2, and Layer 3 checks.
/// If `validate_only == true`, performs all checks without writing to DB.
pub fn append_record_locked(
    project_root: &Path,
    sk: &SigningKey,
    body_val: &Value,
    raw_refs: Vec<Hash32>,
    extra_blobs: Vec<ExtraBlob>,
    validate_only: bool,
    allow_reserved_idemp_prefix: bool,
) -> Result<(i64, Hash32, bool)> {
    if let Some(sock) = crate::daemon::daemon_socket_from_env() {
        return crate::daemon::client_append_record(
            &sock,
            sk,
            body_val,
            raw_refs,
            extra_blobs,
            validate_only,
            allow_reserved_idemp_prefix,
        );
    }
    let writer = sk.verifying_key().to_bytes();
    append_record_with_signer(
        project_root,
        writer,
        body_val,
        raw_refs,
        extra_blobs,
        validate_only,
        allow_reserved_idemp_prefix,
        |_next_seq, prev, body_bytes, refs_norm| {
            let bh = sha256(body_bytes);
            let frame = build_sign_frame(prev, &writer, &bh, refs_norm)?;
            Ok(sign_frame(sk, &frame))
        },
    )
}

/// Core single-record commit path shared by direct local mode and `ddp daemon` (zero duplication).
/// `sign_fn(next_seq, prev_hash, body_bytes, refs_norm)` returns the Ed25519 signature over
/// `SignFrame` without exposing the writer's private key to the daemon.
#[allow(clippy::too_many_arguments)] // shared commit path; a params struct would duplicate every call site
pub(crate) fn append_record_with_signer<F>(
    project_root: &Path,
    writer: PubKey32,
    body_val: &Value,
    raw_refs: Vec<Hash32>,
    extra_blobs: Vec<ExtraBlob>,
    validate_only: bool,
    allow_reserved_idemp_prefix: bool,
    sign_fn: F,
) -> Result<(i64, Hash32, bool)>
where
    F: FnOnce(i64, &Hash32, &[u8], &[Hash32]) -> Result<Sig64>,
{
    verify_ddp_dir_no_symlinks(project_root)?;
    let refs = normalize_refs(raw_refs)?;
    let body_bytes = serde_json::to_vec(body_val)
        .map_err(|e| DdpError::InvalidInput(format!("failed to serialize body: {e}")))?;
    let body_hash = sha256(&body_bytes);
    let (parsed_val, parsed_op) = parse_body_op(&body_bytes)?;

    if !allow_reserved_idemp_prefix {
        let idemp_key = match &parsed_op {
            ParsedOp::Submit {
                idempotency_key, ..
            }
            | ParsedOp::Register {
                idempotency_key, ..
            }
            | ParsedOp::Deliver {
                idempotency_key, ..
            } => idempotency_key.as_deref(),
        };
        if let Some(k) = idemp_key {
            if k.starts_with(RESERVED_EXEC_IDEMPOTENCY_PREFIX) {
                return Err(DdpError::InvalidInput(format!(
                    "idempotency_key prefix '{RESERVED_EXEC_IDEMPOTENCY_PREFIX}' is reserved for ddp_exec"
                )));
            }
        }
    }

    let _lock = CommitLock::acquire(project_root)?;
    let mut conn = open_runtime_rw(project_root)?;
    let blobs_dir = blobs_dir_path(project_root);
    let reg = project_registry(Some(project_root));

    let (pre_state, pre_head, chain_id) =
        take_or_load_runtime_state(&conn, project_root, &blobs_dir, &reg)?;

    // Check idempotency BEFORE status == "open" (Spec 02 §2)
    let idemp_info = match &parsed_op {
        ParsedOp::Submit {
            parent_scope,
            idempotency_key: Some(k),
            ..
        } => {
            let norm_scope = parent_scope.or(pre_state.genesis_hash).unwrap_or([0u8; 32]);
            Some((norm_scope, k.as_str()))
        }
        ParsedOp::Register {
            scope,
            idempotency_key: Some(k),
            ..
        }
        | ParsedOp::Deliver {
            scope,
            idempotency_key: Some(k),
            ..
        } => Some((*scope, k.as_str())),
        _ => None,
    };
    if let Some((norm_scope, key)) = idemp_info {
        if let Some((existing_seq, existing_hash)) =
            pre_state.check_idempotency(norm_scope, writer, key, &body_hash, &refs)?
        {
            if let Some((hseq, hhash)) = pre_head {
                put_runtime_state(project_root, chain_id, hseq, hhash, pre_state);
            }
            return Ok((existing_seq, existing_hash, true));
        }
    }

    let (next_seq, prev_hash) = match get_head(&conn)? {
        None => (1, [0u8; 32]),
        Some((s, h)) => (s + 1, h),
    };
    let frame = build_sign_frame(&prev_hash, &writer, &body_hash, &refs)?;

    // Open write transaction so extra_blobs are visible during L2/L3 validation BEFORE requesting
    // a signature from `sign_fn` (prevents asking remote/IPC clients to sign invalid records).
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    upsert_extra_blobs(&tx, &extra_blobs)?;

    let dry_sig = [0u8; 64];
    let dry_rec = crate::layer1::RecordRow {
        seq: next_seq,
        record_hash: compute_record_hash(&frame, &dry_sig),
        prev: prev_hash,
        writer,
        body: body_hash,
        refs: refs.clone(),
        sig: dry_sig,
    };
    let mut dry_state = pre_state.clone();
    validate_and_apply_l2_l3_in_tx(
        &tx,
        &mut dry_state,
        &dry_rec,
        &parsed_val,
        &body_bytes,
        &parsed_op,
        &reg,
        Some(&blobs_dir),
    )?;

    if validate_only {
        tx.rollback()?;
        if let Some((hseq, hhash)) = pre_head {
            put_runtime_state(project_root, chain_id, hseq, hhash, pre_state);
        }
        return Ok((dry_rec.seq, dry_rec.record_hash, false));
    }

    let sig = sign_fn(next_seq, &prev_hash, &body_bytes, &refs)?;
    verify_sig_strict(&writer, &frame, &sig)?;
    let record_hash = compute_record_hash(&frame, &sig);
    let rec = crate::layer1::RecordRow {
        seq: next_seq,
        record_hash,
        prev: prev_hash,
        writer,
        body: body_hash,
        refs,
        sig,
    };
    let mut state = pre_state;
    validate_and_apply_l2_l3_in_tx(
        &tx,
        &mut state,
        &rec,
        &parsed_val,
        &body_bytes,
        &parsed_op,
        &reg,
        Some(&blobs_dir),
    )?;

    let cid_opt = if rec.seq == 1 {
        body_val
            .get("meta")
            .and_then(|m| m.get("chain_id"))
            .and_then(|v| v.as_str())
    } else {
        None
    };
    insert_record_in_tx(&tx, &rec, &body_bytes, cid_opt)?;
    tx.commit()?;
    let final_cid = if rec.seq == 1 {
        cid_opt.map(|s| s.to_string()).or(chain_id)
    } else {
        chain_id
    };
    put_runtime_state(project_root, final_cid, rec.seq, rec.record_hash, state);
    Ok((rec.seq, rec.record_hash, false))
}

#[derive(Debug, Clone)]
pub struct StartSummary {
    pub chain_id: String,
    pub genesis_seq: i64,
    pub task_scope_seq: i64,
    pub task_scope_hash: String,
    pub registered_inputs: Vec<(i64, String)>,
    pub human_key_mode: String,
}

/// Implement `ddp start` (Spec 05 §1):
/// - Generates host/human/agent/env keys if absent
/// - Signs #1 genesis submit (host -> human) with rule_pins and bootstrap.environments
/// - Registers initial `--input` files as human in #1
/// - Submits root task delegation to agent with `--checker` rules (default `["ooda"]`)
/// Custody mechanism for the project's `human` Ed25519 signing key.
#[derive(Debug, Clone, Copy)]
pub enum HumanKeyCustody<'a> {
    File { passphrase: Option<&'a str> },
    Keychain,
}

pub fn start_project(
    project_root: &Path,
    inputs: &[String],
    checkers: &[String],
    env_profile: &str,
    instructions: Option<&str>,
    human_passphrase: Option<&str>,
) -> Result<StartSummary> {
    start_project_with_custody(
        project_root,
        inputs,
        checkers,
        env_profile,
        instructions,
        HumanKeyCustody::File {
            passphrase: human_passphrase,
        },
    )
}

/// Like `start_project`, selecting explicit `HumanKeyCustody` for the `human` signing key.
/// Host/agent/env keys remain `0600` files so the four-proof `isolated-uid` claim is unchanged.
pub fn start_project_with_custody(
    project_root: &Path,
    inputs: &[String],
    checkers: &[String],
    env_profile: &str,
    instructions: Option<&str>,
    custody: HumanKeyCustody<'_>,
) -> Result<StartSummary> {
    fs::create_dir_all(project_root.join(".ddp"))?;
    verify_ddp_dir_no_symlinks(project_root)?;
    if chain_db_path(project_root).is_file() {
        return Err(DdpError::InvalidInput(
            "project chain already started (.ddp/chain.ddp already exists)".into(),
        ));
    }

    let kdir = keys_dir(project_root);
    let host_sk = get_or_create_key(&kdir.join("host.key"), None)?;
    let human_sk = match custody {
        HumanKeyCustody::Keychain => {
            if !crate::keychain::available() {
                return Err(DdpError::InvalidInput(
                    "--keychain requires macOS OS Keychain".into(),
                ));
            }
            if kdir.join("human.key").exists() {
                return Err(DdpError::InvalidInput(
                    "--keychain refuses to mix with an existing .ddp/keys/human.key; migrate via `ddp keychain import` first".into(),
                ));
            }
            let pub_path = kdir.join("human.pub");
            let sk = if crate::keychain::contains_human_key(project_root) {
                if !pub_path.is_file() {
                    return Err(DdpError::InvalidInput(
                        "an existing OS Keychain item was found for this project path without .ddp/keys/human.pub; delete it via `ddp keychain delete` before re-initializing".into(),
                    ));
                }
                let expected = fs::read_to_string(&pub_path)?;
                let existing = crate::keychain::load_human_key(project_root)?.ok_or_else(|| {
                    DdpError::KeyMissing("macOS Keychain human key disappeared during start".into())
                })?;
                if crate::crypto::hex_encode(existing.verifying_key().as_bytes()) != expected.trim()
                {
                    return Err(DdpError::InvalidInput(
                        "existing OS Keychain human key does not match .ddp/keys/human.pub".into(),
                    ));
                }
                existing
            } else {
                let generated = generate_keypair();
                crate::keychain::save_human_key(project_root, &generated)?;
                if let Err(e) = crate::keychain::write_marker(project_root) {
                    let _ = crate::keychain::delete_human_key(project_root);
                    return Err(e);
                }
                generated
            };
            if crate::keychain::marker_service(project_root).is_none() {
                crate::keychain::write_marker(project_root)?;
            }
            sk
        }
        HumanKeyCustody::File { passphrase } => {
            get_or_create_key(&kdir.join("human.key"), passphrase)?
        }
    };
    let agent_sk = get_or_create_key(&kdir.join("agent.key"), None)?;
    let env_sk = get_or_create_key(&kdir.join(format!("env_{env_profile}.key")), None)?;

    let reg = project_registry(Some(project_root));
    let mut rule_pins = BTreeMap::new();
    rule_pins.insert("ooda".to_string(), reg.resolve_pin_for_start("ooda")?);
    rule_pins.insert(
        "execution".to_string(),
        reg.resolve_pin_for_start("execution")?,
    );
    let active_rules: Vec<String> = if checkers.is_empty() {
        vec!["ooda".to_string()]
    } else {
        checkers.to_vec()
    };
    for c in &active_rules {
        if !rule_pins.contains_key(c) {
            rule_pins.insert(c.clone(), reg.resolve_pin_for_start(c)?);
        }
    }

    let chain_id = format!("ddp-{}", random_hex16());
    let host_pk_hex = hex_encode(host_sk.verifying_key().as_bytes());
    let human_pk_hex = hex_encode(human_sk.verifying_key().as_bytes());
    // Persist human.pub so the compute node retains the human public key even if human.key is moved offline.
    let _ = fs::write(kdir.join("human.pub"), format!("{human_pk_hex}\n"));
    let agent_pk_hex = hex_encode(agent_sk.verifying_key().as_bytes());
    let env_pk_hex = hex_encode(env_sk.verifying_key().as_bytes());

    let genesis_body = json!({
        "op": "submit",
        "to": human_pk_hex,
        "rule": [],
        "contract": {
            "outputs": ["**"],
            "required": [],
            "allow_passthrough": false
        },
        "meta": {
            "chain_id": chain_id,
            "bootstrap": {
                "human": human_pk_hex,
                "host": host_pk_hex,
                "environments": [{
                    "profile": env_profile,
                    "pk": env_pk_hex,
                    "tcb_claim": "dev-same-uid"
                }]
            },
            "rule_pins": rule_pins
        }
    });

    let (gen_seq, gen_hash, _) = append_record_locked(
        project_root,
        &host_sk,
        &genesis_body,
        vec![],
        vec![],
        false,
        false,
    )?;

    let blobs_dir = blobs_dir_path(project_root);
    let mut input_coords = Vec::new();
    let mut registered_inputs = Vec::new();
    for rel in inputs {
        let mut f = open_workspace_file_nofollow(project_root, rel)?;
        let ingested = ingest_open_file_to_cas(&blobs_dir, &mut f)?;
        let extra = match ingested.inline_data {
            Some(bytes) => vec![ExtraBlob::Inline(ingested.hash, bytes)],
            None => vec![ExtraBlob::Local(ingested.hash, ingested.size)],
        };
        let mime = guess_mime(rel);
        let reg_body = json!({
            "op": "register",
            "scope": hex_encode(&gen_hash),
            "kind": "input",
            "item": {
                "name": rel,
                "hash": hex_encode(&ingested.hash),
                "size": ingested.size,
                "mime": mime,
                "external": null
            },
            "meta": {}
        });
        let (seq, rh, _) = append_record_locked(
            project_root,
            &human_sk,
            &reg_body,
            vec![],
            extra,
            false,
            false,
        )?;
        input_coords.push(rh);
        registered_inputs.push((seq, rel.clone()));
    }

    let task_body = json!({
        "op": "submit",
        "to": agent_pk_hex,
        "rule": active_rules,
        "contract": {
            "outputs": ["**"],
            "required": [],
            "allow_passthrough": false
        },
        "meta": {
            "to_role": "agent",
            "instructions": instructions.unwrap_or("Root task delegation")
        }
    });
    let (task_seq, task_hash, _) = append_record_locked(
        project_root,
        &human_sk,
        &task_body,
        input_coords,
        vec![],
        false,
        false,
    )?;

    Ok(StartSummary {
        chain_id,
        genesis_seq: gen_seq,
        task_scope_seq: task_seq,
        task_scope_hash: hex_encode(&task_hash),
        registered_inputs,
        human_key_mode: detect_human_key_mode(project_root).to_string(),
    })
}

fn get_or_create_key(path: &Path, passphrase: Option<&str>) -> Result<SigningKey> {
    if path.exists() {
        load_key_file(path, passphrase)
    } else {
        let sk = generate_keypair();
        save_key_file(path, &sk, passphrase)?;
        Ok(sk)
    }
}

pub(crate) fn guess_mime(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".md") || lower.ends_with(".markdown") {
        "text/markdown"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".toml") {
        "application/toml"
    } else if lower.ends_with(".py") {
        "text/x-python"
    } else if lower.ends_with(".rs") {
        "text/x-rust"
    } else if lower.ends_with(".sh") {
        "text/x-shellscript"
    } else if lower.ends_with(".csv") {
        "text/csv"
    } else if lower.ends_with(".tex") || lower.ends_with(".bib") {
        "text/x-tex"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt") || lower.ends_with(".log") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

pub fn verify_target_path(
    target: &Path,
    expect_head: Option<&Hash32>,
    expect_target: Option<&Hash32>,
) -> Result<(StateView, Vec<crate::layer1::RecordRow>, VerifyMode)> {
    verify_target_path_with_rules(target, expect_head, expect_target, None)
}

pub fn verify_target_path_with_rules(
    target: &Path,
    expect_head: Option<&Hash32>,
    expect_target: Option<&Hash32>,
    extra_rules_dir: Option<&Path>,
) -> Result<(StateView, Vec<crate::layer1::RecordRow>, VerifyMode)> {
    let (db_path, blobs_dir, mode, reg_root) = if target.is_dir() {
        (
            chain_db_path(target),
            Some(blobs_dir_path(target)),
            VerifyMode::RuntimeDir,
            Some(target),
        )
    } else {
        (target.to_path_buf(), None, VerifyMode::OfflineBundle, None)
    };
    if !db_path.is_file() {
        return Err(DdpError::InvalidInput(format!(
            "target database not found: {}",
            db_path.display()
        )));
    }
    let conn = open_readonly(&db_path)?;
    let records = verify_layer1(&conn, &db_path, blobs_dir.as_deref(), mode, expect_head)?;
    let chain_id = get_meta(&conn, "chain_id")?;
    let reg = project_registry_with_extra(reg_root, extra_rules_dir);
    let state = replay_and_verify_l2_l3(
        &records,
        &conn,
        blobs_dir.as_deref(),
        &reg,
        chain_id.as_deref(),
    )?;
    if let Some(et) = expect_target {
        if !state.hash_to_seq.contains_key(et) {
            return Err(DdpError::Layer1(format!(
                "expected target hash {} not found in verified chain",
                hex_encode(et)
            )));
        }
    }
    Ok((state, records, mode))
}

#[derive(Debug, Clone, Serialize)]
pub struct GcReport {
    pub scanned: usize,
    pub reachable: usize,
    pub orphans: usize,
    pub removed: usize,
    pub freed_bytes: u64,
    pub dry_run: bool,
}

fn collect_hex64_refs(val: &Value, out: &mut HashSet<String>) {
    match val {
        Value::String(s) => {
            if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.insert(s.to_ascii_lowercase());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_hex64_refs(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_hex64_refs(v, out);
            }
        }
        _ => {}
    }
}

/// Offline garbage collector for unreferenced CAS blobs in `.ddp/blobs/` (Spec 04 §5 #5).
/// Acquires `.ddp/commit.lock`, computes all reachable blob hashes across the chain
/// (record body hashes plus all 64-hex sha256/blob references inside record bodies),
/// scans `.ddp/blobs/`, and removes orphan files only when `dry_run == false`.
pub fn gc_orphan_blobs(repo_root: &Path, dry_run: bool) -> Result<GcReport> {
    verify_ddp_dir_no_symlinks(repo_root)?;
    let _lock = CommitLock::acquire(repo_root)?;
    let db = chain_db_path(repo_root);
    if !db.is_file() {
        return Err(DdpError::NotStarted(
            "chain not started (.ddp/chain.ddp missing); run `ddp start`".into(),
        ));
    }
    let conn = open_readonly(&db)?;
    // Fail-closed if any active or unresolved execution fence exists (Spec 04 §5 #6).
    // Propagate any SQLite/schema error rather than defaulting to 0.
    let active_fences: i64 = conn.query_row(
        "SELECT COUNT(*) FROM fence WHERE state NOT IN ('committed', 'resolved')",
        [],
        |r| r.get(0),
    )?;
    if active_fences > 0 {
        return Err(DdpError::FenceUncertain(format!(
            "cannot run gc while {active_fences} active/uncertain fence record(s) exist; resolve fences first"
        )));
    }
    let blobs_dir = blobs_dir_path(repo_root);
    let records = load_all_records(&conn)?;

    let mut reachable: HashSet<String> = HashSet::new();
    // Union all blobs table rows with storage = 'local' into reachability (Spec 04 §5 #6).
    {
        let mut stmt =
            conn.prepare("SELECT lower(hex(hash)) FROM blobs WHERE storage = 'local'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            reachable.insert(row?);
        }
    }
    for rec in &records {
        reachable.insert(hex_encode(&rec.body));
        let body_bytes = read_blob_verified(&conn, Some(&blobs_dir), &rec.body)?;
        let val: Value = serde_json::from_slice(&body_bytes).map_err(|e| {
            DdpError::Layer1(format!(
                "corrupt record #{} body JSON during gc: {e}",
                rec.seq
            ))
        })?;
        collect_hex64_refs(&val, &mut reachable);
    }

    let mut scanned = 0usize;
    let mut orphans = 0usize;
    let mut removed = 0usize;
    let mut freed_bytes = 0u64;

    if blobs_dir.is_dir() {
        for shard_entry in fs::read_dir(&blobs_dir)? {
            let shard_entry = shard_entry?;
            let shard_path = shard_entry.path();
            let shard_meta = fs::symlink_metadata(&shard_path)?;
            if !shard_meta.is_dir() {
                continue;
            }
            for blob_entry in fs::read_dir(&shard_path)? {
                let blob_entry = blob_entry?;
                let blob_path = blob_entry.path();
                let blob_meta = fs::symlink_metadata(&blob_path)?;
                if !blob_meta.is_file() {
                    continue;
                }
                scanned += 1;
                let Some(name) = blob_path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !reachable.contains(&name.to_ascii_lowercase()) {
                    orphans += 1;
                    if !dry_run {
                        let sz = blob_meta.len();
                        fs::remove_file(&blob_path)?;
                        removed += 1;
                        freed_bytes += sz;
                    }
                }
            }
        }
    }

    Ok(GcReport {
        scanned,
        reachable: reachable.len(),
        orphans,
        removed,
        freed_bytes,
        dry_run,
    })
}

pub use crate::slice::{export_causal_slice, SliceExportReport};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PreparedApproval {
    pub version: u32,
    pub chain_id: String,
    pub next_seq: i64,
    pub prev: String,
    pub writer: String,
    pub scope: String,
    pub gate_seq: i64,
    pub gate_instructions: Option<String>,
    pub decision: String,
    pub note: Option<String>,
    pub body: Value,
    pub body_hash: String,
    pub refs: Vec<String>,
    pub sign_frame_hex: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignedApproval {
    pub request: PreparedApproval,
    pub sig: String,
}

fn decode_hex64(s: &str) -> Result<crate::crypto::Sig64> {
    let raw = hex::decode(s)
        .map_err(|e| DdpError::InvalidInput(format!("invalid 128-hex signature: {e}")))?;
    if raw.len() != 64 {
        return Err(DdpError::InvalidInput(format!(
            "expected 64-byte signature, got {} bytes",
            raw.len()
        )));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn resolve_onchain_human_pubkey(project_root: &Path, state: &StateView) -> Result<PubKey32> {
    if let Ok(pk) = load_role_pubkey(project_root, "human") {
        if state.roles.get(&pk) == Some(&crate::layer2::Role::Human) {
            return Ok(pk);
        }
    }
    let human_pks: Vec<PubKey32> = state
        .roles
        .iter()
        .filter_map(|(pk, role)| {
            if *role == crate::layer2::Role::Human {
                Some(*pk)
            } else {
                None
            }
        })
        .collect();
    if human_pks.len() == 1 {
        Ok(human_pks[0])
    } else {
        Err(DdpError::InvalidInput(
            "could not uniquely resolve human public key from .ddp/keys/ or chain state".into(),
        ))
    }
}

/// Prepare an unsigned human gate approval envelope on a compute node without accessing `human.key`.
pub fn prepare_gate_approval(
    project_root: &Path,
    scope_coord: Option<&str>,
    decision: &str,
    note: Option<&str>,
) -> Result<PreparedApproval> {
    if decision != "approved" && decision != "rejected" {
        return Err(DdpError::InvalidInput(
            "decision must be 'approved' or 'rejected'".into(),
        ));
    }
    let (state, records) = load_verified_runtime_state(project_root)?;
    let pending: Vec<_> = state
        .gates()
        .into_iter()
        .filter(|g| g.status == "pending")
        .collect();
    if pending.is_empty() {
        return Err(DdpError::InvalidInput(
            "no pending human approval gates".into(),
        ));
    }
    let gate = match scope_coord {
        Some(s) => {
            let resolved = hex_encode(&state.resolve_coord(s)?);
            pending
                .into_iter()
                .find(|g| g.scope == resolved)
                .ok_or_else(|| {
                    DdpError::InvalidInput(format!("scope {s} is not a pending human gate"))
                })?
        }
        None => {
            if pending.len() == 1 {
                pending.into_iter().next().unwrap()
            } else {
                return Err(DdpError::InvalidInput(
                    "multiple pending gates; specify --scope explicitly".into(),
                ));
            }
        }
    };

    let human_pk = resolve_onchain_human_pubkey(project_root, &state)?;
    let head = records
        .last()
        .ok_or_else(|| DdpError::NotStarted("chain has no records".into()))?;
    let chain_id = state
        .bootstrap
        .as_ref()
        .map(|b| b.chain_id.clone())
        .ok_or_else(|| DdpError::Layer2("missing chain_id in bootstrap".into()))?;

    let mut meta = serde_json::Map::new();
    meta.insert("gate_decision".into(), json!(decision));
    if let Some(n) = note {
        meta.insert("note".into(), json!(n));
    }
    let body = json!({
        "op": "deliver",
        "scope": gate.scope,
        "meta": meta
    });
    let body_bytes = serde_json::to_vec(&body)
        .map_err(|e| DdpError::InvalidInput(format!("failed to serialize body: {e}")))?;
    let body_hash = sha256(&body_bytes);
    let frame = crate::crypto::build_sign_frame(&head.record_hash, &human_pk, &body_hash, &[])?;

    Ok(PreparedApproval {
        version: 1,
        chain_id,
        next_seq: head.seq + 1,
        prev: hex_encode(&head.record_hash),
        writer: hex_encode(&human_pk),
        scope: gate.scope,
        gate_seq: gate.seq,
        gate_instructions: gate.instructions,
        decision: decision.to_string(),
        note: note.map(|s| s.to_string()),
        body,
        body_hash: hex_encode(&body_hash),
        refs: Vec::new(),
        sign_frame_hex: hex_encode(&frame),
    })
}

/// Sign a prepared approval envelope completely offline using a local `human.key`.
pub fn sign_prepared_approval(
    req: &PreparedApproval,
    key_path: &Path,
    passphrase: Option<&str>,
) -> Result<SignedApproval> {
    if req.version != 1 {
        return Err(DdpError::InvalidInput(format!(
            "unsupported prepared approval version: {}",
            req.version
        )));
    }
    let body_bytes = serde_json::to_vec(&req.body)
        .map_err(|e| DdpError::InvalidInput(format!("failed to serialize body: {e}")))?;
    let computed_body_hash = sha256(&body_bytes);
    let declared_body_hash = crate::crypto::decode_hex32(&req.body_hash)?;
    if computed_body_hash != declared_body_hash {
        return Err(DdpError::InvalidInput(
            "prepared approval body_hash mismatch against body JSON".into(),
        ));
    }
    let prev = crate::crypto::decode_hex32(&req.prev)?;
    let writer = crate::crypto::decode_hex32(&req.writer)?;
    let mut refs = Vec::with_capacity(req.refs.len());
    for r in &req.refs {
        refs.push(crate::crypto::decode_hex32(r)?);
    }
    let expected_frame =
        crate::crypto::build_sign_frame(&prev, &writer, &computed_body_hash, &refs)?;
    if hex_encode(&expected_frame) != req.sign_frame_hex {
        return Err(DdpError::InvalidInput(
            "prepared approval sign_frame_hex does not match canonical Layer 1 frame".into(),
        ));
    }
    let sk = load_key_file(key_path, passphrase)?;
    if sk.verifying_key().to_bytes() != writer {
        return Err(DdpError::InvalidInput(
            "signing key public key does not match request writer".into(),
        ));
    }
    let sig = crate::crypto::sign_frame(&sk, &expected_frame);
    Ok(SignedApproval {
        request: req.clone(),
        sig: hex_encode(&sig),
    })
}

/// Verify an offline-signed human gate approval and commit it atomically without touching `human.key`.
pub fn apply_signed_approval(
    project_root: &Path,
    signed: &SignedApproval,
) -> Result<(i64, Hash32)> {
    verify_ddp_dir_no_symlinks(project_root)?;
    let req = &signed.request;
    if req.version != 1 {
        return Err(DdpError::InvalidInput(format!(
            "unsupported signed approval version: {}",
            req.version
        )));
    }
    let body_bytes = serde_json::to_vec(&req.body)
        .map_err(|e| DdpError::InvalidInput(format!("failed to serialize body: {e}")))?;
    let body_hash = sha256(&body_bytes);
    if body_hash != crate::crypto::decode_hex32(&req.body_hash)? {
        return Err(DdpError::InvalidInput(
            "signed approval body_hash mismatch".into(),
        ));
    }
    let (parsed_val, parsed_op) = parse_body_op(&body_bytes)?;
    if !matches!(parsed_op, ParsedOp::Deliver { .. }) {
        return Err(DdpError::InvalidInput(
            "signed approval body must be a deliver operation".into(),
        ));
    }
    let prev = crate::crypto::decode_hex32(&req.prev)?;
    let writer = crate::crypto::decode_hex32(&req.writer)?;
    let mut raw_refs = Vec::with_capacity(req.refs.len());
    for r in &req.refs {
        raw_refs.push(crate::crypto::decode_hex32(r)?);
    }
    let refs = normalize_refs(raw_refs)?;
    let sig = decode_hex64(&signed.sig)?;

    let frame = crate::crypto::build_sign_frame(&prev, &writer, &body_hash, &refs)?;
    if hex_encode(&frame) != req.sign_frame_hex {
        return Err(DdpError::InvalidInput(
            "signed approval sign_frame_hex mismatch".into(),
        ));
    }
    // RFC 8032 strict Ed25519 signature verification before acquiring write lock
    crate::crypto::verify_sig_strict(&writer, &frame, &sig)?;

    let _lock = CommitLock::acquire(project_root)?;
    let mut conn = open_runtime_rw(project_root)?;
    let blobs_dir = blobs_dir_path(project_root);
    let reg = project_registry(Some(project_root));

    let (pre_state, _pre_head, chain_id) =
        take_or_load_runtime_state(&conn, project_root, &blobs_dir, &reg)?;
    if chain_id.as_deref() != Some(req.chain_id.as_str()) {
        return Err(DdpError::InvalidInput(format!(
            "signed approval chain_id mismatch (expected {:?}, got {})",
            chain_id, req.chain_id
        )));
    }
    if pre_state.roles.get(&writer) != Some(&crate::layer2::Role::Human) {
        return Err(DdpError::Layer2(
            "signed approval writer is not registered as human role".into(),
        ));
    }
    let (cur_seq, cur_head) =
        get_head(&conn)?.ok_or_else(|| DdpError::NotStarted("chain has no records".into()))?;
    if cur_seq + 1 != req.next_seq || cur_head != prev {
        return Err(DdpError::InvalidInput(format!(
            "stale approval request: chain head advanced (expected seq={}, prev={}; current head seq={}, hash={}); re-run --prepare",
            req.next_seq - 1,
            req.prev,
            cur_seq,
            hex_encode(&cur_head)
        )));
    }

    let record_hash = crate::crypto::compute_record_hash(&frame, &sig);
    let rec = crate::layer1::RecordRow {
        seq: req.next_seq,
        record_hash,
        prev,
        writer,
        body: body_hash,
        refs,
        sig,
    };

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut state = pre_state;
    validate_and_apply_l2_l3_in_tx(
        &tx,
        &mut state,
        &rec,
        &parsed_val,
        &body_bytes,
        &parsed_op,
        &reg,
        Some(&blobs_dir),
    )?;
    insert_record_in_tx(&tx, &rec, &body_bytes, None)?;
    tx.commit()?;
    put_runtime_state(project_root, chain_id, rec.seq, rec.record_hash, state);
    Ok((rec.seq, rec.record_hash))
}
