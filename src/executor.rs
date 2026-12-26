use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::crypto::{
    build_sign_frame, compute_record_hash, decode_hex32, hex_encode, random_hex16, sha256,
    sign_frame, verify_sig_strict, Hash32, PubKey32, Sig64,
};
use crate::error::{DdpError, Result};
use crate::layer1::{
    blobs_dir_path, get_head, insert_record_in_tx, materialize_blob_to_file_verified,
    normalize_refs, open_runtime_rw, read_blob_verified, sign_new_record, CommitLock,
};
use crate::layer2::parse_body_op;
use crate::ops::{
    guess_mime, load_role_key, project_registry, put_runtime_state, take_or_load_runtime_state,
    upsert_extra_blobs, validate_and_apply_l2_l3_in_tx, ExtraBlob,
};
use crate::path_safety::{
    hash_open_file, ingest_open_file_to_cas, open_external_file_nofollow,
    open_sandbox_output_nofollow, try_ficlone, try_macos_fclonefileat, validate_safe_relpath,
    verify_ddp_dir_no_symlinks,
};

pub(crate) const DEFAULT_EXEC_TIMEOUT_SEC: u32 = 300;
pub(crate) const LOG_STDOUT_PATH: &str = ".ddp_logs/stdout.log";
pub(crate) const LOG_STDERR_PATH: &str = ".ddp_logs/stderr.log";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OutputPolicy {
    Explicit(Vec<String>),
    ObservedDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedFile {
    pub path: String,
    pub hash: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecWitness {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout_hash: String,
    pub stderr_hash: String,
    pub read_set: Vec<ObservedFile>,
    pub write_set: Vec<ObservedFile>,
    pub tcb_claim: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub net_isolated: bool,
}

#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub scope: Hash32,
    pub predecessors: Vec<Hash32>,
    pub argv: Vec<String>,
    pub inputs: Vec<(Hash32, String)>, // (coord, mount_relpath)
    pub outputs: OutputPolicy,
    pub env_profile: Option<String>,
    pub env_vars: BTreeMap<String, String>,
    pub timeout_sec: u32,
    pub idempotency_key: Option<String>,
    pub net_isolated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResult {
    pub submit_seq: i64,
    pub deliver_seq: i64,
    pub deliver_hash: String,
    pub registered_seqs: Vec<(i64, String)>,
    pub witness: ExecWitness,
    pub stdout_preview: String,
    pub stderr_preview: String,
    pub idempotent_hit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FenceEntry {
    pub intent_id: String,
    pub state: String,
    pub record_hash: Option<String>,
    pub updated_at: i64,
}

struct FenceLock {
    _file: File,
}

impl FenceLock {
    fn try_acquire(project_root: &Path, intent_id: &str) -> Result<Self> {
        if intent_id.is_empty()
            || intent_id.len() > 128
            || !intent_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DdpError::InvalidInput(format!(
                "invalid fence intent_id '{intent_id}'"
            )));
        }
        let locks_dir = project_root.join(".ddp").join("locks");
        fs::create_dir_all(&locks_dir)?;
        let lock_path = locks_dir.join(format!("{intent_id}.lock"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false) // flock file is empty; never truncate while another process holds the lock
            .mode(0o600)
            .open(&lock_path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(DdpError::FenceInProgress(format!(
                "intent '{intent_id}' is currently executing"
            )));
        }
        Ok(Self { _file: file })
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn compute_intent_id(scope: &Hash32, writer: &PubKey32, idemp_key: Option<&str>) -> String {
    match idemp_key {
        Some(k) => {
            let mut buf = Vec::with_capacity(64 + k.len());
            buf.extend_from_slice(scope);
            buf.extend_from_slice(writer);
            buf.extend_from_slice(k.as_bytes());
            hex_encode(&sha256(&buf))
        }
        None => format!("ephemeral-{}", random_hex16()),
    }
}

fn compute_request_hash(req: &ExecRequest, writer: &PubKey32, resolved_profile: &str) -> Hash32 {
    let mut norm_inputs: Vec<(String, String)> = req
        .inputs
        .iter()
        .map(|(h, p)| (hex_encode(h), p.clone()))
        .collect();
    norm_inputs.sort();
    let canonical = json!({
        "net_isolated": req.net_isolated,
        "scope": hex_encode(&req.scope),
        "writer": hex_encode(writer),
        "predecessors": req.predecessors.iter().map(|h| hex_encode(h)).collect::<Vec<_>>(),
        "argv": req.argv,
        "inputs": norm_inputs,
        "outputs": req.outputs,
        "env_profile": resolved_profile,
        "env_vars": req.env_vars,
        "timeout_sec": req.timeout_sec,
    });
    sha256(&serde_json::to_vec(&canonical).unwrap())
}

fn is_sensitive_env_key(k: &str) -> bool {
    let up = k.to_ascii_uppercase();
    up.contains("SECRET")
        || up.contains("PASSWORD")
        || up.contains("PASSWD")
        || up.contains("TOKEN")
        || up.contains("PRIVATE_KEY")
        || up.contains("API_KEY")
        || up == "AWS_ACCESS_KEY_ID"
}

/// Probe whether the host kernel permits unprivileged Linux user+network namespace isolation
/// (`CLONE_NEWUSER | CLONE_NEWNET`) without root privileges.
#[cfg(target_os = "linux")]
pub fn probe_linux_netns_isolation() -> bool {
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) != 0 {
                libc::_exit(1);
            }
            // Match the real pre_exec sequence: uid_map/gid_map writes can also be denied by host policy.
            let uid = libc::getuid();
            let gid = libc::getgid();
            let uid_map = format!("{uid} {uid} 1\n");
            let gid_map = format!("{gid} {gid} 1\n");
            let _ = write_proc_raw(b"/proc/self/setgroups\0", b"deny");
            let ok_uid = write_proc_raw(b"/proc/self/uid_map\0", uid_map.as_bytes()).is_ok();
            let ok_gid = write_proc_raw(b"/proc/self/gid_map\0", gid_map.as_bytes()).is_ok();
            libc::_exit(if ok_uid && ok_gid { 0 } else { 1 });
        }
        let mut status: libc::c_int = 0;
        if libc::waitpid(pid, &mut status, 0) < 0 {
            return false;
        }
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

#[cfg(not(target_os = "linux"))]
pub fn probe_linux_netns_isolation() -> bool {
    false
}

#[cfg(target_os = "linux")]
unsafe fn write_proc_raw(path: &[u8], data: &[u8]) -> std::io::Result<()> {
    let fd = libc::open(path.as_ptr() as *const libc::c_char, libc::O_WRONLY);
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let written = libc::write(fd, data.as_ptr() as *const libc::c_void, data.len());
    let err = if written < 0 {
        Some(std::io::Error::last_os_error())
    } else if (written as usize) != data.len() {
        Some(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short write to procfs",
        ))
    } else {
        None
    };
    libc::close(fd);
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Execute a command in the `wrapper-cow` sandbox with full 3-step atomic recording and flock+fence protection (Spec 04).
/// When `DDP_DAEMON_SOCK` is set, delegates execution and `environment` attestation to `ddp daemon`
/// without exposing `agent.key` to the daemon or `env.key` to the agent.
pub fn execute_controlled(project_root: &Path, req: ExecRequest) -> Result<ExecResult> {
    let agent_sk = load_role_key(project_root, "agent", None)?;
    if let Some(sock) = crate::daemon::daemon_socket_from_env() {
        return crate::daemon::client_exec_and_attest(&sock, &agent_sk, &req);
    }
    let agent_pk = agent_sk.verifying_key().to_bytes();
    execute_controlled_with_signer(
        project_root,
        req,
        agent_pk,
        None,
        None,
        |_next_seq, prev, body_bytes, refs| {
            let bh = sha256(body_bytes);
            let frame = build_sign_frame(prev, &agent_pk, &bh, refs)?;
            Ok(sign_frame(&agent_sk, &frame))
        },
    )
}

/// Shared execution & attestation core used by both direct local mode and `ddp daemon`.
pub(crate) fn execute_controlled_with_signer<F>(
    project_root: &Path,
    mut req: ExecRequest,
    agent_pk: PubKey32,
    override_tcb_claim: Option<String>,
    exec_uid_gid: Option<(u32, u32)>,
    mut sign_agent_submit: F,
) -> Result<ExecResult>
where
    F: FnMut(i64, &Hash32, &[u8], &[Hash32]) -> Result<Sig64>,
{
    verify_ddp_dir_no_symlinks(project_root)?;
    if req.argv.is_empty() || req.argv[0].is_empty() {
        return Err(DdpError::InvalidInput("argv must be non-empty".into()));
    }
    if req.timeout_sec == 0 {
        req.timeout_sec = DEFAULT_EXEC_TIMEOUT_SEC;
    }
    req.predecessors = normalize_refs(req.predecessors)?;

    // Reject duplicate / case-conflicting input mount paths and verify inputs ⊆ predecessors
    let pred_set: HashSet<Hash32> = req.predecessors.iter().copied().collect();
    let mut seen_mount_low: HashSet<String> = HashSet::new();
    for (coord, rel) in &req.inputs {
        validate_safe_relpath(rel)?;
        if rel == ".ddp_logs"
            || rel.starts_with(".ddp_logs/")
            || rel == ".ddp"
            || rel.starts_with(".ddp/")
        {
            return Err(DdpError::InvalidInput(format!(
                "input mount path '{rel}' cannot use reserved .ddp/.ddp_logs namespace"
            )));
        }
        if !pred_set.contains(coord) {
            return Err(DdpError::InvalidInput(format!(
                "input coord {} must be a subset of predecessors",
                hex_encode(coord)
            )));
        }
        if !seen_mount_low.insert(rel.to_ascii_lowercase()) {
            return Err(DdpError::InvalidInput(format!(
                "duplicate or case-conflicting input mount path '{rel}'"
            )));
        }
    }
    if let OutputPolicy::Explicit(ref outs) = req.outputs {
        for o in outs {
            validate_safe_relpath(o)?;
            if o == ".ddp_logs" || o.starts_with(".ddp_logs/") {
                return Err(DdpError::InvalidInput(format!(
                    "explicit output '{o}' cannot occupy reserved .ddp_logs/ namespace"
                )));
            }
        }
    }

    // Load current state to resolve env_profile and verify inputs exist
    let blobs_dir = blobs_dir_path(project_root);
    let reg = project_registry(Some(project_root));
    let mut conn = open_runtime_rw(project_root)?;
    let (state, pre_head, chain_id) =
        take_or_load_runtime_state(&conn, project_root, &blobs_dir, &reg)?;
    if pre_head.is_none() {
        return Err(DdpError::NotStarted("chain not started".into()));
    }

    let env_entry = state
        .resolve_env_profile(req.env_profile.as_deref())?
        .clone();
    let env_sk = load_role_key(project_root, &format!("env_{}", env_entry.profile), None)?;
    if env_sk.verifying_key().to_bytes() != env_entry.pk {
        return Err(DdpError::KeyMissing(format!(
            "environment key env_{}.key does not match registered pubkey",
            env_entry.profile
        )));
    }

    if matches!(
        std::env::var("DDP_EXEC_NET_ISOLATED").as_deref(),
        Ok("1") | Ok("true")
    ) {
        req.net_isolated = true;
    }
    let effective_net_isolated = req.net_isolated;
    let intent_id = compute_intent_id(&req.scope, &agent_pk, req.idempotency_key.as_deref());
    let request_hash = compute_request_hash(&req, &agent_pk, &env_entry.profile);

    // Step A: Non-blocking flock + atomic fence preemption (Spec 04 §5 #1)
    let _fence_lock = FenceLock::try_acquire(project_root, &intent_id)?;
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT INTO fence (intent_id, state, request_hash, record_hash, updated_at)
             VALUES (?1, 'uncertain', ?2, NULL, ?3)
             ON CONFLICT(intent_id) DO NOTHING",
            params![intent_id, request_hash.as_slice(), now_unix_secs()],
        )?;
        if inserted == 0 {
            let (fstate, f_req_hash, f_rec_hash): (String, Option<Vec<u8>>, Option<Vec<u8>>) = tx
                .query_row(
                "SELECT state, request_hash, record_hash FROM fence WHERE intent_id = ?1",
                params![intent_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            tx.rollback()?;
            match fstate.as_str() {
                "committed" => {
                    if f_req_hash.as_deref() != Some(request_hash.as_slice()) {
                        return Err(DdpError::IdempotencyConflict(
                            "committed exec fence has different request parameters".into(),
                        ));
                    }
                    let rec_h_bytes = f_rec_hash.ok_or_else(|| {
                        DdpError::FenceUncertain("committed fence missing record_hash".into())
                    })?;
                    let deliver_hash: Hash32 = rec_h_bytes.try_into().map_err(|_| {
                        DdpError::FenceUncertain("invalid fence record_hash length".into())
                    })?;
                    let deliver_seq = *state.hash_to_seq.get(&deliver_hash).unwrap_or(&0);
                    // Extract witness from deliver record body
                    let body_hash: Vec<u8> = conn.query_row(
                        "SELECT body FROM records WHERE record_hash = ?1",
                        params![deliver_hash.as_slice()],
                        |r| r.get(0),
                    )?;
                    let bh: Hash32 = body_hash.try_into().unwrap();
                    let body_bytes = read_blob_verified(&conn, Some(&blobs_dir), &bh)?;
                    let body_val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                    let witness: ExecWitness = serde_json::from_value(
                        body_val["meta"]["exec_witness"].clone(),
                    )
                    .unwrap_or(ExecWitness {
                        exit_code: 0,
                        timed_out: false,
                        stdout_hash: String::new(),
                        stderr_hash: String::new(),
                        read_set: vec![],
                        write_set: vec![],
                        tcb_claim: override_tcb_claim
                            .unwrap_or_else(|| env_entry.tcb_claim.clone()),
                        net_isolated: effective_net_isolated,
                    });
                    return Ok(ExecResult {
                        submit_seq: 0,
                        deliver_seq,
                        deliver_hash: hex_encode(&deliver_hash),
                        registered_seqs: vec![],
                        witness,
                        stdout_preview: String::new(),
                        stderr_preview: String::new(),
                        idempotent_hit: true,
                    });
                }
                "uncertain" => {
                    return Err(DdpError::FenceUncertain(format!(
                        "intent '{intent_id}' is in 'uncertain' state from a prior crash; inspect and run `ddp fence resolve {intent_id}`"
                    )));
                }
                _ => {
                    return Err(DdpError::IdempotencyConflict(format!(
                        "intent '{intent_id}' was already resolved; use a new idempotency_key"
                    )));
                }
            }
        }
        tx.commit()?;
    }

    // Helper for clean pre-spawn failure (Spec 04 §5 #2): resolve fence before returning
    let resolve_pre_spawn = |c: &Connection| {
        let _ = c.execute(
            "UPDATE fence SET state = 'resolved', updated_at = ?1 WHERE intent_id = ?2 AND state = 'uncertain'",
            params![now_unix_secs(), intent_id],
        );
    };

    // Step B: Prepare private sandbox directory & materialize read-only inputs (no hardlinks!)
    let sandbox_dir = std::env::temp_dir().join(format!("ddp-exec-{}", random_hex16()));
    let logs_tmp_dir = std::env::temp_dir().join(format!("ddp-logs-{}", random_hex16()));
    if let Err(e) = fs::create_dir(&sandbox_dir)
        .and_then(|_| fs::set_permissions(&sandbox_dir, fs::Permissions::from_mode(0o700)))
        .and_then(|_| fs::create_dir(&logs_tmp_dir))
        .and_then(|_| fs::set_permissions(&logs_tmp_dir, fs::Permissions::from_mode(0o700)))
    {
        resolve_pre_spawn(&conn);
        let _ = fs::remove_dir_all(&sandbox_dir);
        let _ = fs::remove_dir_all(&logs_tmp_dir);
        return Err(DdpError::Io(e));
    }

    let cleanup_tmp = || {
        // Restore writable perms inside sandbox before removing
        make_tree_writable(&sandbox_dir);
        let _ = fs::remove_dir_all(&sandbox_dir);
        let _ = fs::remove_dir_all(&logs_tmp_dir);
    };

    let mut read_set = Vec::new();
    let mut initial_input_paths: HashSet<String> = HashSet::new();

    for (coord, mount_rel) in &req.inputs {
        let entry = match state.entries_by_coord.get(coord) {
            Some(e) => e,
            None => {
                resolve_pre_spawn(&conn);
                cleanup_tmp();
                return Err(DdpError::InvalidInput(format!(
                    "input coord {} not found",
                    hex_encode(coord)
                )));
            }
        };
        let dst_path = sandbox_dir.join(mount_rel);
        if let Some(p) = dst_path.parent() {
            if let Err(e) = fs::create_dir_all(p) {
                resolve_pre_spawn(&conn);
                cleanup_tmp();
                return Err(DdpError::Io(e));
            }
        }
        let res = if let Some(ext) = &entry.item.external {
            // Spec 04 §3.4: verify external source with O_NOFOLLOW + SHA-256 + size match before spawn
            (|| -> Result<()> {
                let mut src = open_external_file_nofollow(project_root, &ext.source)?;
                let (h, sz) = hash_open_file(&mut src)?;
                if hex_encode(&h) != entry.item.hash || sz != entry.item.size {
                    return Err(DdpError::ExecError(format!(
                        "external input '{}' changed on disk (hash/size mismatch)",
                        entry.item.name
                    )));
                }
                if !try_macos_fclonefileat(&src, &dst_path) {
                    let mut dst = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&dst_path)?;
                    if !try_ficlone(&src, &dst) {
                        use std::io::Seek;
                        src.seek(std::io::SeekFrom::Start(0))?;
                        std::io::copy(&mut src, &mut dst)?;
                    }
                }
                fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o444))?;
                Ok(())
            })()
        } else {
            (|| -> Result<()> {
                let ih = decode_hex32(&entry.item.hash)?;
                let mut dst = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&dst_path)?;
                if let Err(e) =
                    materialize_blob_to_file_verified(&conn, Some(&blobs_dir), &ih, &mut dst)
                {
                    drop(dst);
                    let _ = fs::remove_file(&dst_path);
                    return Err(e);
                }
                drop(dst);
                fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o444))?;
                Ok(())
            })()
        };
        if let Err(e) = res {
            resolve_pre_spawn(&conn);
            cleanup_tmp();
            return Err(e);
        }
        initial_input_paths.insert(mount_rel.clone());
        read_set.push(ObservedFile {
            path: mount_rel.clone(),
            hash: entry.item.hash.clone(),
            size: entry.item.size,
        });
    }

    if let Some((hseq, hhash)) = pre_head {
        put_runtime_state(project_root, chain_id, hseq, hhash, state);
    }

    // Step C: Spawn subprocess in its own process group (from here on, fence stays 'uncertain' on crash/error)
    let stdout_file_path = logs_tmp_dir.join("stdout.log");
    let stderr_file_path = logs_tmp_dir.join("stderr.log");
    let stdout_file = match File::create(&stdout_file_path) {
        Ok(f) => f,
        Err(e) => {
            resolve_pre_spawn(&conn);
            cleanup_tmp();
            return Err(DdpError::Io(e));
        }
    };
    let stderr_file = match File::create(&stderr_file_path) {
        Ok(f) => f,
        Err(e) => {
            resolve_pre_spawn(&conn);
            cleanup_tmp();
            return Err(DdpError::Io(e));
        }
    };

    let exec_tmp_dir = logs_tmp_dir.join("tmp");
    if let Err(e) = fs::create_dir_all(&exec_tmp_dir) {
        resolve_pre_spawn(&conn);
        cleanup_tmp();
        return Err(DdpError::Io(e));
    }
    let mut cmd = Command::new(&req.argv[0]);
    cmd.args(&req.argv[1..])
        .current_dir(&sandbox_dir)
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        )
        .env("TMPDIR", &exec_tmp_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    for (k, v) in &req.env_vars {
        if !is_sensitive_env_key(k) {
            cmd.env(k, v);
        }
    }
    let drop_uid_gid = exec_uid_gid.filter(|&(u, _)| u != unsafe { libc::geteuid() });
    #[cfg(target_os = "linux")]
    let (uid_map_buf, gid_map_buf) = if effective_net_isolated {
        let (uid, gid) =
            drop_uid_gid.unwrap_or_else(|| unsafe { (libc::getuid(), libc::getgid()) });
        (
            format!("{uid} {uid} 1\n").into_bytes(),
            format!("{gid} {gid} 1\n").into_bytes(),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    #[cfg(target_os = "linux")]
    let (ll_ro_paths, ll_rw_paths) = {
        let ro = crate::layer3::canonical_landlock_paths(&[
            Path::new("/usr"),
            Path::new("/lib"),
            Path::new("/lib64"),
            Path::new("/bin"),
            Path::new("/sbin"),
            Path::new("/etc"),
            Path::new("/dev"),
            Path::new("/proc"),
        ]);
        let rw = crate::layer3::canonical_landlock_paths(&[
            sandbox_dir.as_path(),
            exec_tmp_dir.as_path(),
        ]);
        (ro, rw)
    };
    if let Some((uid, gid)) = drop_uid_gid {
        for dir in [sandbox_dir.as_path(), exec_tmp_dir.as_path()] {
            let s_c = match std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) {
                Ok(c) => c,
                Err(_) => {
                    resolve_pre_spawn(&conn);
                    cleanup_tmp();
                    return Err(DdpError::ExecError("invalid sandbox/tmp path".into()));
                }
            };
            if unsafe { libc::chown(s_c.as_ptr(), uid, gid) } != 0 {
                let err = std::io::Error::last_os_error();
                resolve_pre_spawn(&conn);
                cleanup_tmp();
                return Err(DdpError::ExecError(format!(
                    "failed to chown '{}' to {uid}:{gid}: {err}",
                    dir.display()
                )));
            }
        }
    }
    unsafe {
        cmd.pre_exec(move || {
            if let Some((uid, gid)) = drop_uid_gid {
                if libc::setgroups(0 as _, std::ptr::null()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if effective_net_isolated {
                #[cfg(target_os = "linux")]
                {
                    if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let _ = write_proc_raw(b"/proc/self/setgroups\0", b"deny");
                    write_proc_raw(b"/proc/self/uid_map\0", &uid_map_buf)?;
                    write_proc_raw(b"/proc/self/gid_map\0", &gid_map_buf)?;
                }
                #[cfg(not(target_os = "linux"))]
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "net_isolated execution requires Linux user+net namespaces",
                    ));
                }
            }
            #[cfg(target_os = "linux")]
            {
                let applied =
                    crate::layer3::apply_linux_landlock_rules(&ll_ro_paths, &ll_rw_paths)?;
                if crate::layer3::probe_landlock_abi().is_some() && !applied {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Landlock enforcement did not activate in executor pre_exec",
                    ));
                }
            }
            libc::setsid();
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            resolve_pre_spawn(&conn);
            cleanup_tmp();
            return Err(DdpError::ExecError(format!("failed to spawn command: {e}")));
        }
    };
    let pid = child.id() as libc::pid_t;
    let deadline = Instant::now() + Duration::from_secs(req.timeout_sec as u64);
    let mut timed_out = false;
    let mut poll_ms = 1u64;
    let exit_code = loop {
        match child.try_wait()? {
            Some(st) => break st.code().unwrap_or(-1),
            None => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    unsafe {
                        libc::killpg(pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    break -9;
                }
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(20);
            }
        }
    };

    // Step D: Collect outputs & logs into CAS (keep fence 'uncertain' on any post-spawn failure!)
    type CollectedExecOutputs = (
        Vec<(String, Hash32, u64, ExtraBlob)>,
        Hash32,
        u64,
        ExtraBlob,
        Hash32,
        u64,
        ExtraBlob,
        String,
        String,
    );
    let collect_res = (|| -> Result<CollectedExecOutputs> {
        let is_explicit = matches!(&req.outputs, OutputPolicy::Explicit(_));
        let mut collected_paths: Vec<String> = match &req.outputs {
            OutputPolicy::Explicit(list) => list.clone(),
            OutputPolicy::ObservedDiff => {
                let mut discovered = Vec::new();
                walk_sandbox_outputs(
                    &sandbox_dir,
                    &sandbox_dir,
                    &initial_input_paths,
                    &mut discovered,
                )?;
                discovered
            }
        };
        collected_paths.sort();
        collected_paths.dedup();

        let mut outputs_ingested = Vec::new();
        for rel in collected_paths {
            validate_safe_relpath(&rel)?;
            if rel == ".ddp_logs" || rel.starts_with(".ddp_logs/") {
                return Err(DdpError::ExecError(format!(
                    "command output '{rel}' collided with reserved .ddp_logs/ namespace"
                )));
            }
            let Some(mut f) = open_sandbox_output_nofollow(&sandbox_dir, &rel)? else {
                if is_explicit {
                    continue;
                }
                return Err(DdpError::ExecError(format!(
                    "observed command output '{rel}' vanished before ingestion"
                )));
            };
            let ing = ingest_open_file_to_cas(&blobs_dir, &mut f)?;
            let eb = match ing.inline_data {
                Some(bytes) => ExtraBlob::Inline(ing.hash, bytes),
                None => ExtraBlob::Local(ing.hash, ing.size),
            };
            outputs_ingested.push((rel, ing.hash, ing.size, eb));
        }

        let mut out_f = File::open(&stdout_file_path)?;
        let stdout_preview = read_preview(&mut out_f, 4096);
        let out_ing = ingest_open_file_to_cas(&blobs_dir, &mut out_f)?;
        let out_eb = match out_ing.inline_data {
            Some(b) => ExtraBlob::Inline(out_ing.hash, b),
            None => ExtraBlob::Local(out_ing.hash, out_ing.size),
        };

        let mut err_f = File::open(&stderr_file_path)?;
        let stderr_preview = read_preview(&mut err_f, 4096);
        let err_ing = ingest_open_file_to_cas(&blobs_dir, &mut err_f)?;
        let err_eb = match err_ing.inline_data {
            Some(b) => ExtraBlob::Inline(err_ing.hash, b),
            None => ExtraBlob::Local(err_ing.hash, err_ing.size),
        };

        Ok((
            outputs_ingested,
            out_ing.hash,
            out_ing.size,
            out_eb,
            err_ing.hash,
            err_ing.size,
            err_eb,
            stdout_preview,
            stderr_preview,
        ))
    })();

    let (
        outputs_ingested,
        stdout_hash,
        stdout_size,
        stdout_eb,
        stderr_hash,
        stderr_size,
        stderr_eb,
        stdout_preview,
        stderr_preview,
    ) = match collect_res {
        Ok(v) => v,
        Err(e) => {
            cleanup_tmp();
            return Err(e);
        }
    };

    cleanup_tmp();

    // Build ExecWitness
    let mut write_set: Vec<ObservedFile> = outputs_ingested
        .iter()
        .map(|(p, h, sz, _)| ObservedFile {
            path: p.clone(),
            hash: hex_encode(h),
            size: *sz,
        })
        .collect();
    write_set.push(ObservedFile {
        path: LOG_STDOUT_PATH.to_string(),
        hash: hex_encode(&stdout_hash),
        size: stdout_size,
    });
    write_set.push(ObservedFile {
        path: LOG_STDERR_PATH.to_string(),
        hash: hex_encode(&stderr_hash),
        size: stderr_size,
    });

    let witness = ExecWitness {
        exit_code,
        timed_out,
        stdout_hash: hex_encode(&stdout_hash),
        stderr_hash: hex_encode(&stderr_hash),
        read_set,
        write_set,
        tcb_claim: override_tcb_claim.unwrap_or_else(|| env_entry.tcb_claim.clone()),
        net_isolated: effective_net_isolated,
    };

    // Step E: Sign submit outside CommitLock/SQLite write tx (OCC loop, Spec 01 §3.1 / Spec 04 §6)
    // so a slow or stalled IPC signer never blocks concurrent writers.
    let mut submit_meta = serde_json::Map::new();
    submit_meta.insert("argv".into(), json!(req.argv));
    submit_meta.insert("env_profile".into(), json!(env_entry.profile));
    if let Some(ref k) = req.idempotency_key {
        submit_meta.insert(
            "idempotency_key".into(),
            json!(format!("ddp:exec:{k}:submit")),
        );
    }
    let submit_body = json!({
        "op": "submit",
        "parent_scope": hex_encode(&req.scope),
        "to": hex_encode(&env_entry.pk),
        "rule": ["execution"],
        "contract": {
            "outputs": ["**"],
            "required": [LOG_STDOUT_PATH, LOG_STDERR_PATH],
            "allow_passthrough": false
        },
        "meta": submit_meta
    });
    let submit_bytes = serde_json::to_vec(&submit_body).unwrap();
    let (submit_val, submit_op) = parse_body_op(&submit_bytes)?;
    let submit_bh = sha256(&submit_bytes);

    let mut all_reg_items: Vec<(String, Hash32, u64, &'static str)> = outputs_ingested
        .iter()
        .map(|(p, h, sz, _)| (p.clone(), *h, *sz, guess_mime(p)))
        .collect();
    all_reg_items.push((
        LOG_STDOUT_PATH.to_string(),
        stdout_hash,
        stdout_size,
        "text/plain",
    ));
    all_reg_items.push((
        LOG_STDERR_PATH.to_string(),
        stderr_hash,
        stderr_size,
        "text/plain",
    ));
    let log_blobs = [stdout_eb, stderr_eb];

    const MAX_EXEC_OCC_RETRIES: usize = 5;
    for _attempt in 0..MAX_EXEC_OCC_RETRIES {
        // 1. Read head snapshot and obtain agent submit signature WITHOUT holding CommitLock or write tx.
        let (snap_seq, snap_prev) = {
            let ro_conn =
                crate::layer1::open_readonly(&crate::layer1::chain_db_path(project_root))?;
            get_head(&ro_conn)?.ok_or_else(|| {
                DdpError::NotStarted("missing chain head during exec commit".into())
            })?
        };
        let submit_seq = snap_seq + 1;
        let submit_sig =
            sign_agent_submit(submit_seq, &snap_prev, &submit_bytes, &req.predecessors)?;
        let submit_frame = build_sign_frame(&snap_prev, &agent_pk, &submit_bh, &req.predecessors)?;
        verify_sig_strict(&agent_pk, &submit_frame, &submit_sig)?;
        let submit_rh = compute_record_hash(&submit_frame, &submit_sig);

        // 2. Acquire CommitLock + SQLite IMMEDIATE tx, verify head unchanged (OCC), and commit atomically.
        let _commit_lock = CommitLock::acquire(project_root)?;
        let mut conn = open_runtime_rw(project_root)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (live_seq, live_prev) = get_head(&tx)?
            .ok_or_else(|| DdpError::NotStarted("missing chain head during exec commit".into()))?;
        if live_seq != snap_seq || live_prev != snap_prev {
            drop(tx);
            drop(conn);
            drop(_commit_lock);
            continue;
        }

        let (mut cur_state, _latest_head, latest_cid) =
            take_or_load_runtime_state(&tx, project_root, &blobs_dir, &reg)?;

        for (_, _, _, eb) in &outputs_ingested {
            upsert_extra_blobs(&tx, std::slice::from_ref(eb))?;
        }
        upsert_extra_blobs(&tx, &log_blobs)?;

        let submit_rec = crate::layer1::RecordRow {
            seq: submit_seq,
            record_hash: submit_rh,
            prev: snap_prev,
            writer: agent_pk,
            body: submit_bh,
            refs: req.predecessors.clone(),
            sig: submit_sig,
        };
        validate_and_apply_l2_l3_in_tx(
            &tx,
            &mut cur_state,
            &submit_rec,
            &submit_val,
            &submit_bytes,
            &submit_op,
            &reg,
            Some(&blobs_dir),
        )?;
        insert_record_in_tx(&tx, &submit_rec, &submit_bytes, None)?;
        let mut cur_seq = submit_seq;
        let mut cur_prev = submit_rec.record_hash;
        let exec_scope = submit_rec.record_hash;

        let mut reg_coords = Vec::with_capacity(all_reg_items.len());
        let mut registered_seqs = Vec::with_capacity(all_reg_items.len());

        for (idx, (name, h, sz, mime)) in all_reg_items.iter().enumerate() {
            let mut rmeta = serde_json::Map::new();
            if let Some(ref k) = req.idempotency_key {
                rmeta.insert(
                    "idempotency_key".into(),
                    json!(format!("ddp:exec:{k}:reg:{idx}")),
                );
            }
            let rbody = json!({
                "op": "register",
                "scope": hex_encode(&exec_scope),
                "kind": "file",
                "item": {
                    "name": name,
                    "hash": hex_encode(h),
                    "size": sz,
                    "mime": mime,
                    "external": null
                },
                "meta": rmeta
            });
            let rbytes = serde_json::to_vec(&rbody).unwrap();
            let (rval, rop) = parse_body_op(&rbytes)?;
            cur_seq += 1;
            let rrec = sign_new_record(
                cur_seq,
                cur_prev,
                &env_sk,
                sha256(&rbytes),
                req.predecessors.clone(),
            )?;
            validate_and_apply_l2_l3_in_tx(
                &tx,
                &mut cur_state,
                &rrec,
                &rval,
                &rbytes,
                &rop,
                &reg,
                Some(&blobs_dir),
            )?;
            insert_record_in_tx(&tx, &rrec, &rbytes, None)?;
            cur_prev = rrec.record_hash;
            reg_coords.push(rrec.record_hash);
            registered_seqs.push((rrec.seq, name.clone()));
        }

        // 3. Deliver (environment -> agent) with ExecWitness
        let mut dmeta = serde_json::Map::new();
        dmeta.insert(
            "exec_witness".into(),
            serde_json::to_value(&witness).unwrap(),
        );
        if let Some(ref k) = req.idempotency_key {
            dmeta.insert(
                "idempotency_key".into(),
                json!(format!("ddp:exec:{k}:deliver")),
            );
        }
        let dbody = json!({
            "op": "deliver",
            "scope": hex_encode(&exec_scope),
            "meta": dmeta
        });
        let dbytes = serde_json::to_vec(&dbody).unwrap();
        let (dval, dop) = parse_body_op(&dbytes)?;
        let norm_deliver_refs = normalize_refs(reg_coords)?;
        cur_seq += 1;
        let drec = sign_new_record(
            cur_seq,
            cur_prev,
            &env_sk,
            sha256(&dbytes),
            norm_deliver_refs,
        )?;
        validate_and_apply_l2_l3_in_tx(
            &tx,
            &mut cur_state,
            &drec,
            &dval,
            &dbytes,
            &dop,
            &reg,
            Some(&blobs_dir),
        )?;
        insert_record_in_tx(&tx, &drec, &dbytes, None)?;

        // Atomic CAS guard on fence (Spec 04 §5 #3)
        let updated = tx.execute(
            "UPDATE fence SET state = 'committed', record_hash = ?1, updated_at = ?2
             WHERE intent_id = ?3 AND state = 'uncertain'",
            params![drec.record_hash.as_slice(), now_unix_secs(), intent_id],
        )?;
        if updated != 1 {
            tx.rollback()?;
            return Err(DdpError::FenceUncertain(format!(
                "fence CAS guard failed for intent '{intent_id}'"
            )));
        }
        tx.commit()?;
        put_runtime_state(
            project_root,
            latest_cid,
            drec.seq,
            drec.record_hash,
            cur_state,
        );

        return Ok(ExecResult {
            submit_seq,
            deliver_seq: drec.seq,
            deliver_hash: hex_encode(&drec.record_hash),
            registered_seqs,
            witness,
            stdout_preview,
            stderr_preview,
            idempotent_hit: false,
        });
    }

    Err(DdpError::DbBusy(format!(
        "OCC conflict exceeded {MAX_EXEC_OCC_RETRIES} retries during exec commit; fence '{intent_id}' remains uncertain"
    )))
}

pub fn list_fences(project_root: &Path) -> Result<Vec<FenceEntry>> {
    let conn = open_runtime_rw(project_root)?;
    let mut stmt = conn.prepare(
        "SELECT intent_id, state, record_hash, updated_at FROM fence ORDER BY updated_at DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        let rh: Option<Vec<u8>> = r.get(2)?;
        Ok(FenceEntry {
            intent_id: r.get(0)?,
            state: r.get(1)?,
            record_hash: rh.map(|b| hex_encode(&b)),
            updated_at: r.get(3)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn resolve_fence(project_root: &Path, intent_id: &str) -> Result<()> {
    // Non-blocking flock to ensure no active execution holds this intent_id
    let _lock = FenceLock::try_acquire(project_root, intent_id)?;
    let conn = open_runtime_rw(project_root)?;
    let cur: Option<String> = conn
        .query_row(
            "SELECT state FROM fence WHERE intent_id = ?1",
            params![intent_id],
            |r| r.get(0),
        )
        .optional()?;
    match cur.as_deref() {
        None => Err(DdpError::InvalidInput(format!(
            "fence intent '{intent_id}' not found"
        ))),
        Some("uncertain") => {
            conn.execute(
                "UPDATE fence SET state = 'resolved', updated_at = ?1 WHERE intent_id = ?2 AND state = 'uncertain'",
                params![now_unix_secs(), intent_id],
            )?;
            Ok(())
        }
        Some(other) => Err(DdpError::InvalidInput(format!(
            "fence intent '{intent_id}' is in state '{other}', not 'uncertain'"
        ))),
    }
}

fn walk_sandbox_outputs(
    root: &Path,
    cur: &Path,
    initial_inputs: &HashSet<String>,
    out: &mut Vec<String>,
) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            walk_sandbox_outputs(root, &path, initial_inputs, out)?;
        } else if !initial_inputs.contains(&rel) {
            out.push(rel);
        }
    }
    Ok(())
}

fn make_tree_writable(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if !m.file_type().is_symlink() {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
                    if m.file_type().is_dir() {
                        make_tree_writable(&p);
                    }
                }
            }
        }
    }
}

fn read_preview(f: &mut File, max_bytes: usize) -> String {
    use std::io::Seek;
    let _ = f.seek(std::io::SeekFrom::Start(0));
    let mut buf = Vec::new();
    let _ = f.take(max_bytes as u64).read_to_end(&mut buf);
    let _ = f.seek(std::io::SeekFrom::Start(0));
    String::from_utf8_lossy(&buf).to_string()
}
