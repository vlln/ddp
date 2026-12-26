use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::crypto::{
    build_sign_frame, decode_hex32, hex_encode, sha256, sign_frame, Hash32, PubKey32, Sig64,
};
use crate::error::{DdpError, Result};
use crate::executor::{execute_controlled_with_signer, ExecRequest, ExecResult, OutputPolicy};
use crate::layer1::{chain_db_path, get_head, get_meta, normalize_refs, open_readonly};
use crate::ops::{append_record_with_signer, load_role_pubkey, ExtraBlob};
use crate::path_safety::verify_ddp_dir_no_symlinks;
use crate::strict_json::parse_strict_json_object;

pub const DAEMON_SOCK_ENV: &str = "DDP_DAEMON_SOCK";
/// Max IPC frame size: 16 MiB (accommodates 4 MiB inline blob hex-encoded + JSON envelope while bounding DoS).
pub const MAX_DAEMON_FRAME_BYTES: usize = 16 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Max concurrent client worker threads (bounds thread-exhaustion DoS while preventing slowloris head-of-line blocking).
pub const MAX_DAEMON_CONCURRENT_CLIENTS: usize = 32;

/// Zero-privilege sandbox backend active for an embedded `ddp wrap` daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WrappedBackend {
    Landlock,
    Seatbelt,
}

impl WrappedBackend {
    pub fn claim(self) -> &'static str {
        match self {
            WrappedBackend::Landlock => "landlock-wrapped",
            WrappedBackend::Seatbelt => "seatbelt-wrapped",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub project_root: PathBuf,
    pub socket_path: PathBuf,
    pub allow_uids: Vec<u32>,
    pub exec_uid: Option<u32>,
    pub exec_gid: Option<u32>,
    pub wrapped_backend: Option<WrappedBackend>,
}

/// Sandbox enforcement policy for `ddp wrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapSandboxMode {
    /// Use the strongest available zero-privilege backend, or degrade honestly.
    Auto,
    /// Require Linux Landlock; fail closed otherwise.
    RequireLandlock,
    /// Require macOS Seatbelt; fail closed otherwise.
    RequireSeatbelt,
    /// Require any OS zero-privilege sandbox backend; fail closed otherwise.
    RequireSandbox,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonPing {
    pub daemon_uid: u32,
    pub peer_uid: u32,
    pub tcb_claim: String,
    pub isolated_uid_ready: bool,
    pub env_pk: String,
    pub chain_id: String,
    pub head_seq: i64,
}

pub fn daemon_socket_from_env() -> Option<PathBuf> {
    std::env::var(DAEMON_SOCK_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
pub fn get_peer_uid(stream: &UnixStream) -> Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(DdpError::Io(std::io::Error::last_os_error()));
    }
    Ok(cred.uid)
}

#[cfg(target_os = "macos")]
pub fn get_peer_uid(stream: &UnixStream) -> Result<u32> {
    let mut uid: libc::uid_t = u32::MAX;
    let mut gid: libc::gid_t = u32::MAX;
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if rc != 0 {
        return Err(DdpError::Io(std::io::Error::last_os_error()));
    }
    Ok(uid)
}

/// Evaluate honest `tcb_claim` per Spec 04 §2:
/// Returns `("isolated-uid", true)` ONLY when all 4 runtime isolation proofs hold simultaneously:
/// 1. Peer UID differs from daemon UID (`peer_uid != daemon_uid`).
/// 2. `env_<profile>.key` is a regular file owned by `daemon_uid` with mode `0600`/`0400` (unreadable by peer).
/// 3. `.ddp/chain.ddp` is owned by `daemon_uid` and not group/world-writable (`mode & 0o022 == 0`).
/// 4. Child execution drops privileges to a non-TCB UID (`exec_uid.is_some_and(|u| u != daemon_uid)`).
///
/// Otherwise honestly degrades to `("dev-same-uid", false)`.
pub fn evaluate_daemon_tcb_claim(
    project_root: &Path,
    env_profile: &str,
    daemon_uid: u32,
    peer_uid: u32,
    exec_uid: Option<u32>,
) -> (String, bool) {
    evaluate_daemon_tcb_claim_with_wrap(
        project_root,
        env_profile,
        daemon_uid,
        peer_uid,
        exec_uid,
        false,
    )
}

/// Evaluate honest `tcb_claim` including zero-privilege `ddp wrap` Landlock mode.
pub fn evaluate_daemon_tcb_claim_with_wrap(
    project_root: &Path,
    env_profile: &str,
    daemon_uid: u32,
    peer_uid: u32,
    exec_uid: Option<u32>,
    wrapped_landlock: bool,
) -> (String, bool) {
    evaluate_daemon_tcb_claim_with_backend(
        project_root,
        env_profile,
        daemon_uid,
        peer_uid,
        exec_uid,
        wrapped_landlock.then_some(WrappedBackend::Landlock),
    )
}

/// Evaluate honest `tcb_claim` including any active OS zero-privilege wrap backend:
/// - Returns `("isolated-uid", true)` ONLY when all 4 separate-UID proofs hold.
/// - Else returns `("<backend>-wrapped", false)` ONLY when launched via `ddp wrap` with
///   an enforced backend (Linux Landlock / macOS Seatbelt).
/// - Else honestly degrades to `("dev-same-uid", false)`.
pub fn evaluate_daemon_tcb_claim_with_backend(
    project_root: &Path,
    env_profile: &str,
    daemon_uid: u32,
    peer_uid: u32,
    exec_uid: Option<u32>,
    wrapped_backend: Option<WrappedBackend>,
) -> (String, bool) {
    let fallback = || match wrapped_backend {
        Some(backend) => (backend.claim().into(), false),
        None => ("dev-same-uid".into(), false),
    };
    if peer_uid == daemon_uid {
        return fallback();
    }
    let child_isolated = exec_uid.is_some_and(|u| u != daemon_uid);
    if !child_isolated {
        return fallback();
    }
    let env_key_path = project_root
        .join(".ddp/keys")
        .join(format!("env_{env_profile}.key"));
    let Ok(key_meta) = std::fs::symlink_metadata(&env_key_path) else {
        return fallback();
    };
    if !key_meta.file_type().is_file()
        || key_meta.uid() != daemon_uid
        || (key_meta.mode() & 0o077) != 0
    {
        return fallback();
    }
    let chain_path = chain_db_path(project_root);
    let Ok(chain_meta) = std::fs::symlink_metadata(&chain_path) else {
        return fallback();
    };
    if !chain_meta.file_type().is_file()
        || chain_meta.uid() != daemon_uid
        || (chain_meta.mode() & 0o022) != 0
    {
        return fallback();
    }
    ("isolated-uid".into(), true)
}

fn write_frame(stream: &mut UnixStream, val: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(val)
        .map_err(|e| DdpError::InvalidInput(format!("daemon encode error: {e}")))?;
    if bytes.len() > MAX_DAEMON_FRAME_BYTES {
        return Err(DdpError::InvalidInput(format!(
            "daemon frame size {} exceeds max {MAX_DAEMON_FRAME_BYTES}",
            bytes.len()
        )));
    }
    let len_be = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len_be)?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

fn read_frame(stream: &mut UnixStream) -> Result<Value> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_DAEMON_FRAME_BYTES {
        return Err(DdpError::InvalidInput(format!(
            "invalid daemon frame length {len} (max {MAX_DAEMON_FRAME_BYTES})"
        )));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    parse_strict_json_object(&buf)
}

fn encode_err(e: &DdpError) -> Value {
    json!({
        "ok": false,
        "error": e.to_string(),
    })
}

fn decode_sig64(hex_str: &str) -> Result<Sig64> {
    let raw = hex::decode(hex_str)
        .map_err(|e| DdpError::InvalidInput(format!("invalid sig hex: {e}")))?;
    raw.try_into()
        .map_err(|_| DdpError::InvalidInput("signature must be 64 bytes".into()))
}

fn serialize_extra_blobs(blobs: &[ExtraBlob]) -> Vec<Value> {
    blobs
        .iter()
        .map(|eb| match eb {
            ExtraBlob::Inline(h, data) => json!({
                "kind": "inline",
                "hash": hex_encode(h),
                "data_hex": hex::encode(data),
            }),
            ExtraBlob::Local(h, sz) => json!({
                "kind": "local",
                "hash": hex_encode(h),
                "size": sz,
            }),
        })
        .collect()
}

fn deserialize_extra_blobs(arr: &[Value]) -> Result<Vec<ExtraBlob>> {
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let kind = v
            .get("kind")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DdpError::InvalidInput("extra_blob missing kind".into()))?;
        let hash_hex = v
            .get("hash")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DdpError::InvalidInput("extra_blob missing hash".into()))?;
        let h = decode_hex32(hash_hex)?;
        match kind {
            "inline" => {
                let dhex = v.get("data_hex").and_then(|x| x.as_str()).ok_or_else(|| {
                    DdpError::InvalidInput("inline extra_blob missing data_hex".into())
                })?;
                let data = hex::decode(dhex).map_err(|e| {
                    DdpError::InvalidInput(format!("invalid extra_blob data_hex: {e}"))
                })?;
                if sha256(&data) != h {
                    return Err(DdpError::InvalidInput("extra_blob SHA-256 mismatch".into()));
                }
                out.push(ExtraBlob::Inline(h, data));
            }
            "local" => {
                let sz = v.get("size").and_then(|x| x.as_u64()).ok_or_else(|| {
                    DdpError::InvalidInput("local extra_blob missing size".into())
                })?;
                out.push(ExtraBlob::Local(h, sz));
            }
            other => {
                return Err(DdpError::InvalidInput(format!(
                    "unknown extra_blob kind '{other}'"
                )));
            }
        }
    }
    Ok(out)
}

/// Bind and serve the Unix-domain-socket TCB signer & executor daemon.
pub fn serve_daemon(cfg: DaemonConfig) -> Result<()> {
    verify_ddp_dir_no_symlinks(&cfg.project_root)?;
    if let Some(parent) = cfg.socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(&cfg.socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(DdpError::InvalidInput(format!(
                    "refusing to unlink non-socket path at {}",
                    cfg.socket_path.display()
                )));
            }
            std::fs::remove_file(&cfg.socket_path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DdpError::Io(e)),
    }
    let listener = UnixListener::bind(&cfg.socket_path)?;
    let d_uid = current_uid();
    let cross_uid = cfg.allow_uids.iter().any(|&u| u != d_uid);
    // Allow peer UID to connect while SO_PEERCRED enforces the exact allowlist on every connection.
    let sock_mode = if cross_uid { 0o666 } else { 0o600 };
    std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(sock_mode))?;

    let cfg = Arc::new(cfg);
    let active_workers = Arc::new(AtomicUsize::new(0));
    eprintln!(
        "ddp daemon listening on {} (daemon_uid={}, allow_uids={:?})",
        cfg.socket_path.display(),
        d_uid,
        cfg.allow_uids
    );

    struct ActiveSlotGuard(Arc<AtomicUsize>);
    impl Drop for ActiveSlotGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let prev = active_workers.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_DAEMON_CONCURRENT_CLIENTS {
                    active_workers.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let _ = write_frame(
                        &mut stream,
                        &json!({
                            "ok": false,
                            "error": format!(
                                "daemon busy: max concurrent connections ({MAX_DAEMON_CONCURRENT_CLIENTS}) reached"
                            )
                        }),
                    );
                    continue;
                }
                let guard = ActiveSlotGuard(Arc::clone(&active_workers));
                let cfg_clone = Arc::clone(&cfg);
                std::thread::spawn(move || {
                    let _slot = guard;
                    let _ = handle_client(stream, &cfg_clone, d_uid);
                });
            }
            Err(e) => {
                eprintln!("ddp daemon accept error: {e}");
            }
        }
    }
    Ok(())
}

fn handle_client(mut stream: UnixStream, cfg: &DaemonConfig, daemon_uid: u32) -> Result<()> {
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let peer_uid = get_peer_uid(&stream)?;
    if !cfg.allow_uids.contains(&peer_uid) {
        let _ = write_frame(
            &mut stream,
            &json!({
                "ok": false,
                "error": format!("SO_PEERCRED rejected unauthorized peer uid {peer_uid}")
            }),
        );
        return Ok(());
    }

    let req = match read_frame(&mut stream) {
        Ok(v) => v,
        Err(e) => {
            let _ = write_frame(&mut stream, &encode_err(&e));
            return Ok(());
        }
    };
    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    match op {
        "ping" => {
            let res = handle_ping(cfg, daemon_uid, peer_uid);
            match res {
                Ok(p) => write_frame(&mut stream, &json!({ "ok": true, "ping": p }))?,
                Err(e) => write_frame(&mut stream, &encode_err(&e))?,
            }
        }
        "append_record" => {
            let res = handle_append_record(&mut stream, cfg, &req);
            match res {
                Ok(v) => write_frame(&mut stream, &v)?,
                Err(e) => write_frame(&mut stream, &encode_err(&e))?,
            }
        }
        "exec_and_attest" => {
            // Command execution may run longer than HANDSHAKE_TIMEOUT; clear timeout during execution
            let _ = stream.set_read_timeout(None);
            let res = handle_exec_and_attest(&mut stream, cfg, daemon_uid, peer_uid, &req);
            match res {
                Ok(v) => write_frame(&mut stream, &v)?,
                Err(e) => write_frame(&mut stream, &encode_err(&e))?,
            }
        }
        other => {
            write_frame(
                &mut stream,
                &json!({ "ok": false, "error": format!("unknown daemon op '{other}'") }),
            )?;
        }
    }
    Ok(())
}

/// Resolve the active default environment profile name from `.ddp/keys/env_*.pub`
/// (preferring `"default"` if present, otherwise the sole registered profile).
fn resolve_default_env_profile(project_root: &Path) -> String {
    let keys_dir = project_root.join(".ddp").join("keys");
    if keys_dir.join("env_default.pub").is_file() || keys_dir.join("env_default.key").is_file() {
        return "default".to_string();
    }
    let mut profiles: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&keys_dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else { continue };
            let prof = name.strip_prefix("env_").and_then(|rest| {
                rest.strip_suffix(".pub")
                    .or_else(|| rest.strip_suffix(".key"))
            });
            if let Some(pr) = prof {
                if !pr.is_empty() && !profiles.iter().any(|x| x == pr) {
                    profiles.push(pr.to_string());
                }
            }
        }
    }
    profiles.sort();
    profiles
        .into_iter()
        .next()
        .unwrap_or_else(|| "default".to_string())
}

fn handle_ping(cfg: &DaemonConfig, daemon_uid: u32, peer_uid: u32) -> Result<DaemonPing> {
    let conn = open_readonly(&chain_db_path(&cfg.project_root))?;
    let chain_id = get_meta(&conn, "chain_id")?.unwrap_or_default();
    let head_seq = get_head(&conn)?.map(|(s, _)| s).unwrap_or(0);
    let default_profile = resolve_default_env_profile(&cfg.project_root);
    let env_pk = load_role_pubkey(&cfg.project_root, &format!("env_{default_profile}"))
        .map(|pk| hex_encode(&pk))
        .unwrap_or_default();
    let (tcb_claim, isolated_uid_ready) = evaluate_daemon_tcb_claim_with_backend(
        &cfg.project_root,
        &default_profile,
        daemon_uid,
        peer_uid,
        cfg.exec_uid,
        cfg.wrapped_backend,
    );
    Ok(DaemonPing {
        daemon_uid,
        peer_uid,
        tcb_claim,
        isolated_uid_ready,
        env_pk,
        chain_id,
        head_seq,
    })
}

fn handle_append_record(stream: &mut UnixStream, cfg: &DaemonConfig, req: &Value) -> Result<Value> {
    let writer_hex = req
        .get("writer")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("append_record missing writer".into()))?;
    let writer: PubKey32 = decode_hex32(writer_hex)?;
    let body_val = req
        .get("body")
        .ok_or_else(|| DdpError::InvalidInput("append_record missing body".into()))?;
    let refs_arr = req
        .get("refs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DdpError::InvalidInput("append_record missing refs".into()))?;
    let mut raw_refs = Vec::with_capacity(refs_arr.len());
    for r in refs_arr {
        let s = r
            .as_str()
            .ok_or_else(|| DdpError::InvalidInput("append_record ref must be hex string".into()))?;
        raw_refs.push(decode_hex32(s)?);
    }
    let extra_blobs = match req.get("extra_blobs").and_then(|v| v.as_array()) {
        Some(arr) => deserialize_extra_blobs(arr)?,
        None => Vec::new(),
    };
    let validate_only = req
        .get("validate_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if req
        .get("allow_reserved_idemp_prefix")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        return Err(DdpError::InvalidInput(
            "allow_reserved_idemp_prefix is forbidden over daemon IPC".into(),
        ));
    }

    let (seq, rh, idemp_hit) = append_record_with_signer(
        &cfg.project_root,
        writer,
        body_val,
        raw_refs,
        extra_blobs,
        validate_only,
        false,
        |next_seq, prev, body_bytes, _refs_norm| {
            let body_hash = sha256(body_bytes);
            write_frame(
                stream,
                &json!({
                    "ok": true,
                    "phase": "need_sig",
                    "seq": next_seq,
                    "prev": hex_encode(prev),
                    "body_hash": hex_encode(&body_hash),
                }),
            )?;
            let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
            let resp = read_frame(stream)?;
            let sig_hex = resp.get("sig").and_then(|v| v.as_str()).ok_or_else(|| {
                DdpError::InvalidInput("client sig response missing 'sig'".into())
            })?;
            decode_sig64(sig_hex)
        },
    )?;

    Ok(json!({
        "ok": true,
        "phase": "done",
        "seq": seq,
        "record_hash": hex_encode(&rh),
        "idempotent_hit": idemp_hit,
    }))
}

fn handle_exec_and_attest(
    stream: &mut UnixStream,
    cfg: &DaemonConfig,
    daemon_uid: u32,
    peer_uid: u32,
    req: &Value,
) -> Result<Value> {
    let agent_pk_hex = req
        .get("agent_pk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("exec_and_attest missing agent_pk".into()))?;
    let agent_pk = decode_hex32(agent_pk_hex)?;
    let er_val = req
        .get("request")
        .ok_or_else(|| DdpError::InvalidInput("exec_and_attest missing request".into()))?;

    let scope = decode_hex32(
        er_val
            .get("scope")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DdpError::InvalidInput("exec request missing scope".into()))?,
    )?;
    let predecessors: Vec<Hash32> = er_val
        .get("predecessors")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DdpError::InvalidInput("exec request missing predecessors".into()))?
        .iter()
        .map(|v| {
            v.as_str()
                .ok_or_else(|| DdpError::InvalidInput("predecessor must be hex string".into()))
                .and_then(decode_hex32)
        })
        .collect::<Result<Vec<_>>>()?;
    let argv: Vec<String> = er_val
        .get("argv")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DdpError::InvalidInput("exec request missing argv".into()))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| DdpError::InvalidInput("argv item must be string".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    let inputs: Vec<(Hash32, String)> = er_val
        .get("inputs")
        .and_then(|v| v.as_array())
        .unwrap_or(&Vec::new())
        .iter()
        .map(|pair| {
            let c = pair
                .get("coord")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::InvalidInput("input missing coord".into()))?;
            let p = pair
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::InvalidInput("input missing path".into()))?;
            Ok((decode_hex32(c)?, p.to_string()))
        })
        .collect::<Result<Vec<_>>>()?;
    let outputs = match er_val.get("outputs") {
        Some(Value::Array(arr)) => {
            let mut list = Vec::with_capacity(arr.len());
            for v in arr {
                list.push(
                    v.as_str()
                        .ok_or_else(|| DdpError::InvalidInput("output path must be string".into()))?
                        .to_string(),
                );
            }
            OutputPolicy::Explicit(list)
        }
        _ => OutputPolicy::ObservedDiff,
    };
    let env_profile = er_val
        .get("env_profile")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let mut env_vars = BTreeMap::new();
    if let Some(obj) = er_val.get("env_vars").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                env_vars.insert(k.clone(), s.to_string());
            }
        }
    }
    let timeout_sec = er_val
        .get("timeout_sec")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let idempotency_key = er_val
        .get("idempotency_key")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let net_isolated = er_val
        .get("net_isolated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let resolved_default = resolve_default_env_profile(&cfg.project_root);
    let profile_name = env_profile.as_deref().unwrap_or(resolved_default.as_str());
    let (honest_tcb_claim, _) = evaluate_daemon_tcb_claim_with_backend(
        &cfg.project_root,
        profile_name,
        daemon_uid,
        peer_uid,
        cfg.exec_uid,
        cfg.wrapped_backend,
    );
    let exec_uid_gid = cfg.exec_uid.map(|u| (u, cfg.exec_gid.unwrap_or(u)));

    let exec_req = ExecRequest {
        scope,
        predecessors,
        argv,
        inputs,
        outputs,
        env_profile,
        env_vars,
        timeout_sec,
        idempotency_key,
        net_isolated,
    };

    let result = execute_controlled_with_signer(
        &cfg.project_root,
        exec_req,
        agent_pk,
        Some(honest_tcb_claim),
        exec_uid_gid,
        |next_seq, prev, body_bytes, refs| {
            let body_hash = sha256(body_bytes);
            let refs_hex: Vec<String> = refs.iter().map(|h| hex_encode(h)).collect();
            write_frame(
                stream,
                &json!({
                    "ok": true,
                    "phase": "need_agent_submit_sig",
                    "seq": next_seq,
                    "prev": hex_encode(prev),
                    "body_hash": hex_encode(&body_hash),
                    "body_utf8": String::from_utf8_lossy(body_bytes),
                    "refs": refs_hex,
                }),
            )?;
            let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
            let resp = read_frame(stream)?;
            let sig_hex = resp
                .get("sig")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::InvalidInput("client submit sig missing 'sig'".into()))?;
            decode_sig64(sig_hex)
        },
    )?;

    Ok(json!({
        "ok": true,
        "phase": "done",
        "result": result,
    }))
}

// ======================= Client Side =======================

pub fn client_ping(sock: &Path) -> Result<DaemonPing> {
    let mut stream = UnixStream::connect(sock)?;
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    write_frame(&mut stream, &json!({ "op": "ping" }))?;
    let resp = read_frame(&mut stream)?;
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let msg = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("daemon ping failed");
        return Err(DdpError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            msg,
        )));
    }
    let ping_val = resp
        .get("ping")
        .cloned()
        .ok_or_else(|| DdpError::InvalidInput("daemon ping response missing 'ping'".into()))?;
    serde_json::from_value(ping_val)
        .map_err(|e| DdpError::InvalidInput(format!("invalid daemon ping payload: {e}")))
}

pub fn client_append_record(
    sock: &Path,
    sk: &SigningKey,
    body_val: &Value,
    raw_refs: Vec<Hash32>,
    extra_blobs: Vec<ExtraBlob>,
    validate_only: bool,
    allow_reserved_idemp_prefix: bool,
) -> Result<(i64, Hash32, bool)> {
    let writer = sk.verifying_key().to_bytes();
    let refs = normalize_refs(raw_refs)?;
    let body_bytes = serde_json::to_vec(body_val)
        .map_err(|e| DdpError::InvalidInput(format!("failed to serialize body: {e}")))?;
    let expected_body_hash = sha256(&body_bytes);

    let mut stream = UnixStream::connect(sock)?;
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let refs_hex: Vec<String> = refs.iter().map(|h| hex_encode(h)).collect();
    write_frame(
        &mut stream,
        &json!({
            "op": "append_record",
            "writer": hex_encode(&writer),
            "body": body_val,
            "refs": refs_hex,
            "extra_blobs": serialize_extra_blobs(&extra_blobs),
            "validate_only": validate_only,
            "allow_reserved_idemp_prefix": allow_reserved_idemp_prefix,
        }),
    )?;

    loop {
        let resp = read_frame(&mut stream)?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let msg = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("daemon append_record failed");
            return Err(DdpError::Layer2(msg.to_string()));
        }
        match resp.get("phase").and_then(|v| v.as_str()) {
            Some("need_sig") => {
                let prev = decode_hex32(
                    resp.get("prev")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| DdpError::InvalidInput("need_sig missing prev".into()))?,
                )?;
                let daemon_bh =
                    decode_hex32(resp.get("body_hash").and_then(|v| v.as_str()).ok_or_else(
                        || DdpError::InvalidInput("need_sig missing body_hash".into()),
                    )?)?;
                if daemon_bh != expected_body_hash {
                    return Err(DdpError::InvalidInput(
                        "daemon requested signature for mismatched body_hash".into(),
                    ));
                }
                let frame = build_sign_frame(&prev, &writer, &expected_body_hash, &refs)?;
                let sig = sign_frame(sk, &frame);
                write_frame(&mut stream, &json!({ "sig": hex_encode(&sig) }))?;
            }
            Some("done") => {
                let seq = resp
                    .get("seq")
                    .and_then(|v| v.as_i64())
                    .ok_or_else(|| DdpError::InvalidInput("done missing seq".into()))?;
                let rh = decode_hex32(
                    resp.get("record_hash")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| DdpError::InvalidInput("done missing record_hash".into()))?,
                )?;
                let hit = resp
                    .get("idempotent_hit")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                return Ok((seq, rh, hit));
            }
            other => {
                return Err(DdpError::InvalidInput(format!(
                    "unexpected daemon phase '{other:?}'"
                )));
            }
        }
    }
}

pub fn client_exec_and_attest(
    sock: &Path,
    agent_sk: &SigningKey,
    req: &ExecRequest,
) -> Result<ExecResult> {
    let agent_pk = agent_sk.verifying_key().to_bytes();
    let preds = normalize_refs(req.predecessors.clone())?;
    let preds_hex: Vec<String> = preds.iter().map(|h| hex_encode(h)).collect();
    let inputs_json: Vec<Value> = req
        .inputs
        .iter()
        .map(|(c, p)| json!({ "coord": hex_encode(c), "path": p }))
        .collect();
    let outputs_json = match &req.outputs {
        OutputPolicy::Explicit(list) => json!(list),
        OutputPolicy::ObservedDiff => Value::Null,
    };

    let mut stream = UnixStream::connect(sock)?;
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    // Execution can take up to timeout_sec; allow generous read timeout
    let read_wait = Duration::from_secs(req.timeout_sec.max(30) as u64 + 30);
    let _ = stream.set_read_timeout(Some(read_wait));

    write_frame(
        &mut stream,
        &json!({
            "op": "exec_and_attest",
            "agent_pk": hex_encode(&agent_pk),
            "request": {
                "scope": hex_encode(&req.scope),
                "predecessors": preds_hex,
                "argv": req.argv,
                "inputs": inputs_json,
                "outputs": outputs_json,
                "env_profile": req.env_profile,
                "env_vars": req.env_vars,
                "timeout_sec": req.timeout_sec,
                "idempotency_key": req.idempotency_key,
                "net_isolated": req.net_isolated,
            }
        }),
    )?;

    loop {
        let resp = read_frame(&mut stream)?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let msg = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("daemon exec_and_attest failed");
            return Err(DdpError::ExecError(msg.to_string()));
        }
        match resp.get("phase").and_then(|v| v.as_str()) {
            Some("need_agent_submit_sig") => {
                let prev =
                    decode_hex32(resp.get("prev").and_then(|v| v.as_str()).ok_or_else(|| {
                        DdpError::InvalidInput("need_agent_submit_sig missing prev".into())
                    })?)?;
                let body_utf8 = resp
                    .get("body_utf8")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| DdpError::InvalidInput("missing body_utf8".into()))?;
                let body_hash = sha256(body_utf8.as_bytes());
                let daemon_bh = decode_hex32(
                    resp.get("body_hash")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| DdpError::InvalidInput("missing body_hash".into()))?,
                )?;
                if body_hash != daemon_bh {
                    return Err(DdpError::ExecError(
                        "daemon submit body_hash mismatch".into(),
                    ));
                }
                // Verify EVERY security-critical field of the daemon's proposed submit body (anti-confused-deputy!)
                let parsed_body = parse_strict_json_object(body_utf8.as_bytes())?;
                let ok_op = parsed_body.get("op").and_then(|v| v.as_str()) == Some("submit");
                let ok_parent = parsed_body.get("parent_scope").and_then(|v| v.as_str())
                    == Some(hex_encode(&req.scope).as_str());
                let ok_to = parsed_body
                    .get("to")
                    .and_then(|v| v.as_str())
                    .and_then(|h| decode_hex32(h).ok())
                    .map(|pk| pk != agent_pk)
                    .unwrap_or(false);
                let ok_rule = parsed_body.get("rule") == Some(&json!(["execution"]));
                let ok_contract = parsed_body.get("contract")
                    == Some(&json!({
                        "outputs": ["**"],
                        "required": [".ddp_logs/stdout.log", ".ddp_logs/stderr.log"],
                        "allow_passthrough": false
                    }));
                let meta_obj = parsed_body.get("meta");
                let ok_argv = meta_obj
                    .and_then(|m| m.get("argv"))
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.len() == req.argv.len()
                            && a.iter()
                                .zip(req.argv.iter())
                                .all(|(x, exp)| x.as_str() == Some(exp.as_str()))
                    })
                    .unwrap_or(false);
                let ok_env_profile = match req.env_profile.as_deref() {
                    Some(exp) => {
                        meta_obj
                            .and_then(|m| m.get("env_profile"))
                            .and_then(|v| v.as_str())
                            == Some(exp)
                    }
                    None => meta_obj
                        .and_then(|m| m.get("env_profile"))
                        .and_then(|v| v.as_str())
                        .map(|s| !s.is_empty())
                        .unwrap_or(false),
                };
                let ok_idemp = match req.idempotency_key.as_deref() {
                    Some(k) => {
                        let exp = format!("ddp:exec:{k}:submit");
                        meta_obj
                            .and_then(|m| m.get("idempotency_key"))
                            .and_then(|v| v.as_str())
                            == Some(exp.as_str())
                    }
                    None => meta_obj.and_then(|m| m.get("idempotency_key")).is_none(),
                };
                if !(ok_op
                    && ok_parent
                    && ok_to
                    && ok_rule
                    && ok_contract
                    && ok_argv
                    && ok_env_profile
                    && ok_idemp)
                {
                    return Err(DdpError::ExecError(
                        "daemon proposed mismatched submit body; refusing to sign".into(),
                    ));
                }
                let frame = build_sign_frame(&prev, &agent_pk, &body_hash, &preds)?;
                let sig = sign_frame(agent_sk, &frame);
                write_frame(&mut stream, &json!({ "sig": hex_encode(&sig) }))?;
            }
            Some("done") => {
                let res_val = resp
                    .get("result")
                    .cloned()
                    .ok_or_else(|| DdpError::InvalidInput("exec done missing result".into()))?;
                return serde_json::from_value(res_val)
                    .map_err(|e| DdpError::InvalidInput(format!("invalid ExecResult: {e}")));
            }
            other => {
                return Err(DdpError::InvalidInput(format!(
                    "unexpected daemon exec phase '{other:?}'"
                )));
            }
        }
    }
}

/// Launch a wrapped command behind an embedded TCB daemon with zero-privilege OS isolation.
/// Backwards-compatible entry point defaulting to `--require-landlock` behavior on Linux
/// (auto-degrade elsewhere); use `run_wrap_with_mode` for explicit backend selection.
pub fn run_wrap(project_root: &Path, require_landlock: bool, cmd_args: &[String]) -> Result<i32> {
    run_wrap_with_mode(
        project_root,
        if require_landlock {
            WrapSandboxMode::RequireLandlock
        } else {
            WrapSandboxMode::Auto
        },
        cmd_args,
    )
}

/// Launch a wrapped command behind an embedded TCB daemon with zero-privilege OS isolation:
/// Linux Landlock (>= 5.13) or macOS Seatbelt (`sandbox-exec`). Binds a private `0700` Unix
/// socket, restricts the child to block `.ddp/keys/env_*.key` reads and `.ddp/chain.ddp`
/// writes, and forwards the exit code. Never claims `isolated-uid` from a same-UID wrap.
pub fn run_wrap_with_mode(
    project_root: &Path,
    mode: WrapSandboxMode,
    cmd_args: &[String],
) -> Result<i32> {
    if cmd_args.is_empty() {
        return Err(DdpError::InvalidInput(
            "ddp wrap requires a command after `--`".into(),
        ));
    }
    let project_root = std::fs::canonicalize(project_root)?;
    verify_ddp_dir_no_symlinks(&project_root)?;

    #[cfg(target_os = "linux")]
    let landlock_abi = crate::layer3::probe_landlock_abi();
    let backend: Option<WrappedBackend> = {
        #[cfg(target_os = "linux")]
        {
            landlock_abi.map(|_| WrappedBackend::Landlock)
        }
        #[cfg(target_os = "macos")]
        {
            crate::layer3::probe_macos_seatbelt().then_some(WrappedBackend::Seatbelt)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            None
        }
    };
    match (mode, backend) {
        (WrapSandboxMode::RequireLandlock, Some(WrappedBackend::Landlock))
        | (WrapSandboxMode::RequireSeatbelt, Some(WrappedBackend::Seatbelt))
        | (WrapSandboxMode::RequireSandbox, Some(_))
        | (WrapSandboxMode::Auto, _) => {}
        (WrapSandboxMode::RequireLandlock, _) => {
            return Err(DdpError::InvalidInput(
                "Landlock LSM is unavailable on this kernel; refusing to start with --require-landlock"
                    .into(),
            ));
        }
        (WrapSandboxMode::RequireSeatbelt, _) => {
            return Err(DdpError::InvalidInput(
                "macOS Seatbelt (sandbox-exec) is unavailable; refusing to start with --require-seatbelt"
                    .into(),
            ));
        }
        (WrapSandboxMode::RequireSandbox, None) => {
            return Err(DdpError::InvalidInput(
                "no zero-privilege OS sandbox backend is available; refusing to start with --require-sandbox"
                    .into(),
            ));
        }
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let canonical_tmp =
        std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let sock_dir = canonical_tmp.join(format!("ddp-wrap-{}-{nanos}", std::process::id()));

    // Build the Seatbelt profile before creating the socket daemon so a profile error
    // fails closed without leaking temporary files or threads. sock_dir is already canonical.
    #[cfg(target_os = "macos")]
    let seatbelt_profile = if backend == Some(WrappedBackend::Seatbelt) {
        let exe = resolve_wrap_executable(&cmd_args[0])?;
        Some(crate::layer3::build_macos_seatbelt_profile(
            &project_root,
            &sock_dir,
            &exe,
        )?)
    } else {
        None
    };
    #[cfg(not(target_os = "macos"))]
    let seatbelt_profile: Option<String> = None;

    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    std::fs::create_dir_all(&sock_dir)?;
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))?;
    let sock_path = sock_dir.join("tcb.sock");

    let listener = UnixListener::bind(&sock_path)?;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let d_uid = current_uid();
    let cfg = Arc::new(DaemonConfig {
        project_root: project_root.clone(),
        socket_path: sock_path.clone(),
        allow_uids: vec![d_uid],
        exec_uid: None,
        exec_gid: None,
        wrapped_backend: backend,
    });
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let cfg_bg = Arc::clone(&cfg);

    let daemon_thread = std::thread::spawn(move || {
        let active_workers = Arc::new(AtomicUsize::new(0));
        struct Slot(Arc<AtomicUsize>);
        impl Drop for Slot {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let prev = active_workers.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_DAEMON_CONCURRENT_CLIENTS {
                        active_workers.fetch_sub(1, Ordering::AcqRel);
                        let _ = write_frame(
                            &mut stream,
                            &json!({ "ok": false, "error": "daemon busy: max concurrent connections reached" }),
                        );
                        continue;
                    }
                    let slot = Slot(Arc::clone(&active_workers));
                    let c = Arc::clone(&cfg_bg);
                    std::thread::spawn(move || {
                        let _g = slot;
                        let _ = handle_client(stream, &c, d_uid);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    #[cfg(target_os = "linux")]
    let (ll_ro_paths, ll_rw_paths) = if backend == Some(WrappedBackend::Landlock) {
        use std::ffi::CString;
        let to_c = |p: &Path| CString::new(p.as_os_str().as_encoded_bytes()).ok();
        let mut ro = crate::layer3::canonical_landlock_paths(&[
            Path::new("/usr"),
            Path::new("/lib"),
            Path::new("/lib64"),
            Path::new("/bin"),
            Path::new("/sbin"),
            Path::new("/etc"),
            Path::new("/proc"),
            Path::new("/dev"),
        ]);
        // Allow read-only access to chain, blobs, rules, and non-env keys (explicitly EXCLUDING env_*.key & human.key)
        for rel in [
            ".ddp/chain.ddp",
            ".ddp/blobs",
            ".ddp/rules",
            ".ddp/keys/agent.key",
            ".ddp/keys/agent.pub",
            ".ddp/keys/human.pub",
            ".ddp/keys/env_default.pub",
        ] {
            let full = project_root.join(rel);
            if let Ok(md) = std::fs::symlink_metadata(&full) {
                if !md.file_type().is_symlink() {
                    if let Some(cs) = to_c(&full) {
                        ro.push(cs);
                    }
                }
            }
        }
        let canonical_tmp = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|_| std::env::temp_dir());
        let tmp_is_project_ancestor = project_root.starts_with(&canonical_tmp);
        let mut rw_paths: Vec<&Path> = vec![sock_dir.as_path()];
        if !tmp_is_project_ancestor {
            rw_paths.push(canonical_tmp.as_path());
        }
        let mut rw = crate::layer3::canonical_landlock_paths(&rw_paths);
        // Landlock is allowlist-only: granting blanket RW to /tmp when the project itself
        // lives under /tmp would also allow reading `.ddp/keys/env_*.key` and writing
        // `.ddp/chain.ddp`. In that case grant RW only to sibling temp entries (skipping
        // symlinks and any ancestor of project_root), plus the project's own top-level
        // non-.ddp entries below.
        if tmp_is_project_ancestor {
            if let Ok(entries) = std::fs::read_dir(&canonical_tmp) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if project_root.starts_with(&p) {
                        continue;
                    }
                    if let Ok(md) = std::fs::symlink_metadata(&p) {
                        if !md.file_type().is_symlink() {
                            rw.extend(to_c(&p));
                        }
                    }
                }
            }
        }
        // Grant RW to top-level workspace entries except `.ddp` and any symlinks
        // (never grant RW to project_root itself or follow top-level symlinks that could target `.ddp/`).
        if let Ok(rd) = std::fs::read_dir(&project_root) {
            for entry in rd.flatten() {
                if entry.file_name() == ".ddp" {
                    continue;
                }
                let entry_path = entry.path();
                if let Ok(md) = std::fs::symlink_metadata(&entry_path) {
                    if md.file_type().is_symlink() {
                        continue;
                    }
                    if let Some(cs) = to_c(&entry_path) {
                        rw.push(cs);
                    }
                }
            }
        }
        // Grant read+execute on the wrapped executable itself when it lives outside system
        // paths (e.g. target/debug/ddp or a user-installed tool). Without this, Landlock
        // enforcement in pre_exec makes the subsequent execve fail with EACCES. The canonical
        // file path is granted only READ_FILE|EXECUTE (no WRITE_FILE, no parent directory).
        if let Ok(exe) = resolve_wrap_executable(&cmd_args[0]) {
            if !exe.is_dir() {
                ro.extend(to_c(&exe));
            }
        }
        (ro, rw)
    } else {
        (Vec::new(), Vec::new())
    };

    let mut child_cmd = if let Some(ref profile) = seatbelt_profile {
        let mut c = std::process::Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).arg("--").args(cmd_args);
        c
    } else {
        let mut c = std::process::Command::new(&cmd_args[0]);
        c.args(&cmd_args[1..]);
        c
    };
    child_cmd
        .current_dir(&project_root)
        .env(DAEMON_SOCK_ENV, &sock_path)
        // Route child scratch/TMPDIR (e.g. doctor CoW probes, temp files) into the private
        // writable socket dir so tools never need blanket temp-dir write access.
        .env("TMPDIR", &sock_dir);

    #[cfg(target_os = "linux")]
    if backend == Some(WrappedBackend::Landlock) {
        use std::os::unix::process::CommandExt;
        unsafe {
            child_cmd.pre_exec(move || {
                // Fail-closed: if kernel advertised Landlock ABI, enforcement MUST succeed
                // before exec; otherwise abort spawn so wrapped_landlock is never falsely claimed.
                let applied =
                    crate::layer3::apply_linux_landlock_rules(&ll_ro_paths, &ll_rw_paths)?;
                if !applied {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Landlock enforcement did not activate in child pre_exec",
                    ));
                }
                Ok(())
            });
        }
    }

    let status_res = child_cmd.status();
    stop.store(true, Ordering::Release);
    let _ = daemon_thread.join();
    let _ = std::fs::remove_dir_all(&sock_dir);

    let status = status_res?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
    }
    #[cfg(not(unix))]
    {
        Ok(status.code().unwrap_or(1))
    }
}

/// Resolve `cmd_args[0]` to a canonical file path (searching `PATH` when it has no slash),
/// matching `execvp` semantics used by `sandbox-exec` and Landlock execution.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn resolve_wrap_executable(arg0: &str) -> std::io::Result<PathBuf> {
    if arg0.contains('/') {
        return std::fs::canonicalize(arg0);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(arg0);
            if cand.is_file() {
                if let Ok(c) = std::fs::canonicalize(&cand) {
                    return Ok(c);
                }
            }
        }
    }
    std::fs::canonicalize(arg0)
}
