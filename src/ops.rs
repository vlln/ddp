use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use rusqlite::{Connection, TransactionBehavior};
use serde::Serialize;
use serde_json::{json, Value};

use crate::crypto::{decode_hex32, 
    generate_keypair, hex_encode, load_key_file, load_pubkey_from_file, random_hex16,
    save_key_file, sha256, Hash32, PubKey32,
};
use crate::error::{DdpError, Result};
use crate::layer1::{
    blobs_dir_path, chain_db_path, export_sliced_bundle, get_head, get_meta, insert_record_in_tx, load_all_records,
    normalize_refs, open_readonly, open_runtime_rw, read_blob_verified, sign_new_record,
    upsert_blob_inline, upsert_blob_local, verify_layer1, CommitLock, VerifyMode,
};
use crate::layer2::{
    parse_body_op, validate_and_apply_layer2, ParsedOp, StateView,
};
use crate::layer3::{
    replay_and_verify_l2_l3, rule_allows_empty_register, run_layer3_stack_with_bytes, RuleRegistry,
};
use crate::path_safety::{
    ingest_open_file_to_cas, open_workspace_file_nofollow, verify_ddp_dir_no_symlinks,
};

pub const RESERVED_EXEC_IDEMPOTENCY_PREFIX: &str = "ddp:exec:";

pub fn keys_dir(project_root: &Path) -> PathBuf {
    project_root.join(".ddp").join("keys")
}

pub fn rules_dir(project_root: &Path) -> PathBuf {
    project_root.join(".ddp").join("rules")
}

pub fn project_registry(project_root: Option<&Path>) -> RuleRegistry {
    project_registry_with_extra(project_root, None)
}

pub fn project_registry_with_extra(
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
pub fn find_project_root(start: &Path) -> Result<PathBuf> {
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

pub fn load_verified_runtime_state(project_root: &Path) -> Result<(StateView, Vec<crate::layer1::RecordRow>)> {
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
    let state = replay_and_verify_l2_l3(&records, &conn, Some(&blobs_dir), &reg, chain_id.as_deref())?;
    Ok((state, records))
}

pub fn load_role_key(project_root: &Path, name: &str, passphrase: Option<&str>) -> Result<SigningKey> {
    verify_ddp_dir_no_symlinks(project_root)?;
    let p = keys_dir(project_root).join(format!("{name}.key"));
    load_key_file(&p, passphrase)
}

pub fn load_role_pubkey(project_root: &Path, name: &str) -> Result<PubKey32> {
    verify_ddp_dir_no_symlinks(project_root)?;
    let p = keys_dir(project_root).join(format!("{name}.key"));
    load_pubkey_from_file(&p)
}

pub enum ExtraBlob {
    Inline(Hash32, Vec<u8>),
    Local(Hash32, u64),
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
    verify_ddp_dir_no_symlinks(project_root)?;
    let refs = normalize_refs(raw_refs)?;
    let body_bytes = serde_json::to_vec(body_val)
        .map_err(|e| DdpError::InvalidInput(format!("failed to serialize body: {e}")))?;
    let body_hash = sha256(&body_bytes);
    let (parsed_val, parsed_op) = parse_body_op(&body_bytes)?;

    if !allow_reserved_idemp_prefix {
        let idemp_key = match &parsed_op {
            ParsedOp::Submit { idempotency_key, .. }
            | ParsedOp::Register { idempotency_key, .. }
            | ParsedOp::Deliver { idempotency_key, .. } => idempotency_key.as_deref(),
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

    let records = load_all_records(&conn)?;
    let chain_id = get_meta(&conn, "chain_id")?;
    let pre_state = if records.is_empty() {
        StateView::new()
    } else {
        replay_and_verify_l2_l3(&records, &conn, Some(&blobs_dir), &reg, chain_id.as_deref())?
    };

    let writer = sk.verifying_key().to_bytes();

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
            return Ok((existing_seq, existing_hash, true));
        }
    }

    let (next_seq, prev_hash) = match get_head(&conn)? {
        None => (1, [0u8; 32]),
        Some((s, h)) => (s + 1, h),
    };
    let rec = sign_new_record(next_seq, prev_hash, sk, body_hash, refs)?;

    let allow_empty = match &parsed_op {
        ParsedOp::Register { scope, .. } => {
            if let Some(del) = pre_state.delegations.get(scope) {
                rule_allows_empty_register(del, &reg)?
            } else {
                false
            }
        }
        _ => false,
    };

    // Use a transaction so extra_blobs are visible during validation, and roll back if validate_only
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for eb in &extra_blobs {
        match eb {
            ExtraBlob::Inline(h, data) => upsert_blob_inline(&tx, h, data)?,
            ExtraBlob::Local(h, sz) => upsert_blob_local(&tx, h, *sz)?,
        }
    }

    let mut next_state = pre_state.clone();
    validate_and_apply_layer2(
        &mut next_state,
        &rec,
        &parsed_op,
        allow_empty,
        Some((&tx, Some(&blobs_dir))),
    )?;
    run_layer3_stack_with_bytes(
        &pre_state,
        &rec,
        &parsed_val,
        Some(&body_bytes),
        &parsed_op,
        &reg,
        &tx,
        Some(&blobs_dir),
    )?;

    if validate_only {
        tx.rollback()?;
        return Ok((rec.seq, rec.record_hash, false));
    }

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
    Ok((rec.seq, rec.record_hash, false))
}

#[derive(Debug, Clone)]
pub struct StartSummary {
    pub chain_id: String,
    pub genesis_seq: i64,
    pub task_scope_seq: i64,
    pub task_scope_hash: String,
    pub registered_inputs: Vec<(i64, String)>,
}

/// Implement `ddp start` (Spec 05 §1):
/// - Generates host/human/agent/env keys if absent
/// - Signs #1 genesis submit (host -> human) with rule_pins and bootstrap.environments
/// - Registers initial `--input` files as human in #1
/// - Submits root task delegation to agent with `--checker` rules (default `["ooda"]`)
pub fn start_project(
    project_root: &Path,
    inputs: &[String],
    checkers: &[String],
    env_profile: &str,
    instructions: Option<&str>,
    human_passphrase: Option<&str>,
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
    let human_sk = get_or_create_key(&kdir.join("human.key"), human_passphrase)?;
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

    let (gen_seq, gen_hash, _) =
        append_record_locked(project_root, &host_sk, &genesis_body, vec![], vec![], false, false)?;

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
        let (seq, rh, _) =
            append_record_locked(project_root, &human_sk, &reg_body, vec![], extra, false, false)?;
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

pub fn guess_mime(name: &str) -> &'static str {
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
    let records = verify_layer1(
        &conn,
        &db_path,
        blobs_dir.as_deref(),
        mode,
        expect_head,
    )?;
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

#[allow(dead_code)]
pub fn open_conn_for_path(target: &Path) -> Result<(Connection, Option<PathBuf>, VerifyMode)> {
    if target.is_dir() {
        let db = chain_db_path(target);
        Ok((open_readonly(&db)?, Some(blobs_dir_path(target)), VerifyMode::RuntimeDir))
    } else {
        Ok((open_readonly(target)?, None, VerifyMode::OfflineBundle))
    }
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
    let active_fences: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fence WHERE state IN ('started', 'uncertain')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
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
        let mut stmt = conn.prepare("SELECT lower(hex(hash)) FROM blobs WHERE storage = 'local'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            reachable.insert(row?);
        }
    }
    for rec in &records {
        reachable.insert(hex_encode(&rec.body));
        if let Ok(body_bytes) = read_blob_verified(&conn, Some(&blobs_dir), &rec.body) {
            if let Ok(val) = serde_json::from_slice::<Value>(&body_bytes) {
                collect_hex64_refs(&val, &mut reachable);
            }
        }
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


#[derive(Debug, Clone, Serialize)]
pub struct SliceExportReport {
    pub export_mode: String,
    pub output: String,
    pub targets: Vec<String>,
    pub records: usize,
    pub spine: usize,
    pub blobs: usize,
}

/// Export a Spec 01 §3.2 causal slice closure C(T) as a self-contained static `.ddp` bundle.
/// Computes reverse BFS over all 6 structural dependency edges so Layer 2/3 replay succeeds offline.
pub fn export_causal_slice(
    project_root: &Path,
    target_coords: &[String],
    output_path: &Path,
) -> Result<SliceExportReport> {
    if target_coords.is_empty() {
        return Err(DdpError::InvalidInput(
            "causal slice export requires at least one --targets coordinate".into(),
        ));
    }
    let (state, records) = load_verified_runtime_state(project_root)?;
    let db = chain_db_path(project_root);
    let conn = open_readonly(&db)?;
    let blobs_dir = blobs_dir_path(project_root);

    let mut target_hashes = Vec::with_capacity(target_coords.len());
    let mut target_seqs = Vec::with_capacity(target_coords.len());
    for tc in target_coords {
        let h = state.resolve_coord(tc)?;
        let seq = *state.hash_to_seq.get(&h).ok_or_else(|| {
            DdpError::InvalidInput(format!("target coordinate '{tc}' not found in chain"))
        })?;
        target_hashes.push(h);
        target_seqs.push(seq);
    }

    // Parse all record ops once and build Spec 01 §3.2 dependency indices
    let mut ops_by_seq: HashMap<i64, ParsedOp> = HashMap::with_capacity(records.len());
    let mut rec_by_seq: HashMap<i64, &crate::layer1::RecordRow> = HashMap::with_capacity(records.len());
    let mut hash_to_seq: HashMap<Hash32, i64> = HashMap::with_capacity(records.len());

    // Rule 3: first submit introducing pk into roles, and all environment introductions
    let mut first_intro_of_pk: HashMap<PubKey32, i64> = HashMap::new();
    let mut env_intro_seqs: Vec<i64> = Vec::new();
    // Rule 4: first seq making coord visible to pk, and direct child deliver(c) for (parent_scope, delivered_coord)
    let mut first_visible_to: HashMap<(PubKey32, Hash32), i64> = HashMap::new();
    let mut child_deliver_of: HashMap<(Hash32, Hash32), Vec<i64>> = HashMap::new();
    // Rule 6: registers per scope (ordered by seq) and idempotency triples
    let mut registers_in_scope: HashMap<Hash32, Vec<i64>> = HashMap::new();
    let mut idemp_by_triple: HashMap<(Hash32, PubKey32, String), Vec<i64>> = HashMap::new();
    // Scope -> submit info (parent_scope, caller)
    let mut scope_parent: HashMap<Hash32, Option<Hash32>> = HashMap::new();
    let mut scope_caller: HashMap<Hash32, PubKey32> = HashMap::new();

    let mut genesis_hash: Option<Hash32> = None;

    for rec in &records {
        rec_by_seq.insert(rec.seq, rec);
        hash_to_seq.insert(rec.record_hash, rec.seq);
        let body_bytes = read_blob_verified(&conn, Some(&blobs_dir), &rec.body)?;
        let (_val, op) = parse_body_op(&body_bytes)?;

        if rec.seq == 1 {
            genesis_hash = Some(rec.record_hash);
            if let ParsedOp::Submit { to, meta, .. } = &op {
                first_intro_of_pk.entry(rec.writer).or_insert(1);
                first_intro_of_pk.entry(*to).or_insert(1);
                if let Some(bs) = meta.get("bootstrap") {
                    for k in ["host", "human"] {
                        if let Some(s) = bs.get(k).and_then(|v| v.as_str()) {
                            if let Ok(pk) = decode_hex32(s) {
                                first_intro_of_pk.entry(pk).or_insert(1);
                            }
                        }
                    }
                    if let Some(envs) = bs.get("environments").and_then(|v| v.as_array()) {
                        for env in envs {
                            if let Some(s) = env.get("pk").and_then(|v| v.as_str()) {
                                if let Ok(pk) = decode_hex32(s) {
                                    first_intro_of_pk.entry(pk).or_insert(1);
                                }
                            }
                        }
                    }
                }
                scope_parent.insert(rec.record_hash, None);
                scope_caller.insert(rec.record_hash, rec.writer);
            }
        } else {
            match &op {
                ParsedOp::Submit {
                    parent_scope,
                    to,
                    meta,
                    idempotency_key,
                    ..
                } => {
                    let is_env_role = meta.get("to_role").and_then(|v| v.as_str()) == Some("environment");
                    if !first_intro_of_pk.contains_key(to) {
                        first_intro_of_pk.insert(*to, rec.seq);
                        if is_env_role {
                            env_intro_seqs.push(rec.seq);
                        }
                    }
                    let eff_parent = parent_scope.or(genesis_hash);
                    scope_parent.insert(rec.record_hash, eff_parent);
                    scope_caller.insert(rec.record_hash, rec.writer);
                    for r in &rec.refs {
                        first_visible_to.entry((*to, *r)).or_insert(rec.seq);
                    }
                    if let Some(k) = idempotency_key {
                        let norm = eff_parent.unwrap_or([0u8; 32]);
                        idemp_by_triple
                            .entry((norm, rec.writer, k.clone()))
                            .or_default()
                            .push(rec.seq);
                    }
                }
                ParsedOp::Register {
                    scope,
                    idempotency_key,
                    ..
                } => {
                    first_visible_to
                        .entry((rec.writer, rec.record_hash))
                        .or_insert(rec.seq);
                    registers_in_scope.entry(*scope).or_default().push(rec.seq);
                    if let Some(k) = idempotency_key {
                        idemp_by_triple
                            .entry((*scope, rec.writer, k.clone()))
                            .or_default()
                            .push(rec.seq);
                    }
                }
                ParsedOp::Deliver {
                    scope,
                    idempotency_key,
                    ..
                } => {
                    if let Some(caller) = scope_caller.get(scope).copied() {
                        for r in &rec.refs {
                            first_visible_to.entry((caller, *r)).or_insert(rec.seq);
                        }
                    }
                    if let Some(Some(parent)) = scope_parent.get(scope) {
                        for r in &rec.refs {
                            child_deliver_of
                                .entry((*parent, *r))
                                .or_default()
                                .push(rec.seq);
                        }
                    }
                    if let Some(k) = idempotency_key {
                        idemp_by_triple
                            .entry((*scope, rec.writer, k.clone()))
                            .or_default()
                            .push(rec.seq);
                    }
                }
            }
        }
        ops_by_seq.insert(rec.seq, op);
    }

    // Reverse BFS from T ∪ {#1}
    let mut keep_seqs: HashSet<i64> = HashSet::new();
    let mut queue: VecDeque<i64> = VecDeque::new();
    let enqueue = |seq: i64, keep: &mut HashSet<i64>, q: &mut VecDeque<i64>| {
        if keep.insert(seq) {
            q.push_back(seq);
        }
    };
    enqueue(1, &mut keep_seqs, &mut queue);
    for s in target_seqs {
        enqueue(s, &mut keep_seqs, &mut queue);
    }

    while let Some(cur_seq) = queue.pop_front() {
        let rec = rec_by_seq[&cur_seq];
        let op = &ops_by_seq[&cur_seq];

        // Edge 1: envelope refs
        for r in &rec.refs {
            if let Some(&rseq) = hash_to_seq.get(r) {
                enqueue(rseq, &mut keep_seqs, &mut queue);
            }
        }

        // Edge 3: first intro of writer
        if let Some(&iseq) = first_intro_of_pk.get(&rec.writer) {
            enqueue(iseq, &mut keep_seqs, &mut queue);
        }

        // Edge 4: first visibility of each ref to writer
        for r in &rec.refs {
            if let Some(&vseq) = first_visible_to.get(&(rec.writer, *r)) {
                enqueue(vseq, &mut keep_seqs, &mut queue);
            }
        }

        match op {
            ParsedOp::Submit {
                parent_scope,
                to,
                meta,
                idempotency_key,
                ..
            } => {
                // Edge 2 & 5: parent_scope (walks ancestor submit chain for rule_pins)
                let eff_parent = parent_scope.or(genesis_hash);
                if let Some(ps) = eff_parent {
                    if let Some(&pseq) = hash_to_seq.get(&ps) {
                        enqueue(pseq, &mut keep_seqs, &mut queue);
                    }
                    // Edge 4: direct child deliver(c) if any ref came from child of parent_scope
                    for r in &rec.refs {
                        if let Some(dseqs) = child_deliver_of.get(&(ps, *r)) {
                            for &dseq in dseqs {
                                if dseq < cur_seq {
                                    enqueue(dseq, &mut keep_seqs, &mut queue);
                                }
                            }
                        }
                    }
                    // Edge 6: prior registers in parent_scope (for Layer 3a/3b slot_heads on submit)
                    if let Some(rseqs) = registers_in_scope.get(&ps) {
                        for &rseq in rseqs {
                            if rseq < cur_seq {
                                enqueue(rseq, &mut keep_seqs, &mut queue);
                            }
                        }
                    }
                }
                // Edge 3: first intro of `to`, plus prior env intros if introducing an environment
                if let Some(&tseq) = first_intro_of_pk.get(to) {
                    enqueue(tseq, &mut keep_seqs, &mut queue);
                }
                if meta.get("to_role").and_then(|v| v.as_str()) == Some("environment") {
                    for &eseq in &env_intro_seqs {
                        if eseq < cur_seq {
                            enqueue(eseq, &mut keep_seqs, &mut queue);
                        }
                    }
                }
                // Edge 6: prior same idempotency triple
                if let Some(k) = idempotency_key {
                    let norm = eff_parent.unwrap_or([0u8; 32]);
                    if let Some(tseqs) = idemp_by_triple.get(&(norm, rec.writer, k.clone())) {
                        for &tseq in tseqs {
                            if tseq < cur_seq {
                                enqueue(tseq, &mut keep_seqs, &mut queue);
                            }
                        }
                    }
                }
            }
            ParsedOp::Register {
                scope,
                idempotency_key,
                ..
            }
            | ParsedOp::Deliver {
                scope,
                idempotency_key,
                ..
            } => {
                // Edge 2: scope submit record
                if let Some(&sseq) = hash_to_seq.get(scope) {
                    enqueue(sseq, &mut keep_seqs, &mut queue);
                }
                // Edge 4: direct child deliver(c) supplying any ref in this scope
                for r in &rec.refs {
                    if let Some(dseqs) = child_deliver_of.get(&(*scope, *r)) {
                        for &dseq in dseqs {
                            if dseq < cur_seq {
                                enqueue(dseq, &mut keep_seqs, &mut queue);
                            }
                        }
                    }
                }
                // Edge 6: prior registers in same scope (for [[slots]] & Layer 3b slot_heads)
                if let Some(rseqs) = registers_in_scope.get(scope) {
                    for &rseq in rseqs {
                        if rseq < cur_seq {
                            enqueue(rseq, &mut keep_seqs, &mut queue);
                        }
                    }
                }
                // Edge 6: prior same idempotency triple
                if let Some(k) = idempotency_key {
                    if let Some(tseqs) = idemp_by_triple.get(&(*scope, rec.writer, k.clone())) {
                        for &tseq in tseqs {
                            if tseq < cur_seq {
                                enqueue(tseq, &mut keep_seqs, &mut queue);
                            }
                        }
                    }
                }
            }
        }
    }

    // Collect exact blob hashes needed by kept records (body + non-external item hashes)
    let mut keep_blob_hashes: HashSet<Hash32> = HashSet::new();
    for &seq in &keep_seqs {
        let rec = rec_by_seq[&seq];
        keep_blob_hashes.insert(rec.body);
        if let ParsedOp::Register { item, .. } = &ops_by_seq[&seq] {
            if item.external.is_none() {
                keep_blob_hashes.insert(decode_hex32(&item.hash)?);
            }
        }
    }

    let (kept_records, spine_records) =
        export_sliced_bundle(project_root, output_path, &keep_seqs, &keep_blob_hashes, &target_hashes)?;

    Ok(SliceExportReport {
        export_mode: "slice".into(),
        output: output_path.display().to_string(),
        targets: target_hashes.iter().map(|h| hex_encode(h)).collect(),
        records: kept_records,
        spine: spine_records,
        blobs: keep_blob_hashes.len(),
    })
}
