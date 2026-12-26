use ddp::crypto::{hex_encode, sha256};
use ddp::daemon::{client_exec_and_attest, client_ping};
use ddp::executor::{ExecRequest, OutputPolicy};
use ddp::layer1::{get_head, open_runtime_rw};
use ddp::ops::{
    append_record_locked, gc_orphan_blobs, load_role_key, load_role_pubkey, start_project,
    ExtraBlob,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn ddp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ddp"))
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_daemon(root: &Path, sock: &Path) -> ChildGuard {
    let uid = unsafe { libc::geteuid() };
    let child = Command::new(ddp_bin())
        .args(["daemon", "--project"])
        .arg(root)
        .arg("--socket")
        .arg(sock)
        .args(["--allow-uid", &uid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ddp daemon");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if sock.exists() && UnixStream::connect(sock).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    ChildGuard(child)
}

fn read_ipc_frame(s: &mut UnixStream) -> Value {
    let mut len_buf = [0u8; 4];
    s.read_exact(&mut len_buf).unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).unwrap();
    serde_json::from_slice(&buf).unwrap()
}

fn write_ipc_frame(s: &mut UnixStream, v: &Value) {
    let bytes = serde_json::to_vec(v).unwrap();
    let len = (bytes.len() as u32).to_be_bytes();
    s.write_all(&len).unwrap();
    s.write_all(&bytes).unwrap();
    s.flush().unwrap();
}

fn setup_started_repo() -> (TempDir, String) {
    let td = TempDir::new().unwrap();
    let input_path = td.path().join("input.txt");
    fs::write(&input_path, b"seed input").unwrap();
    let info = start_project(
        td.path(),
        &["input.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    (td, info.task_scope_hash)
}

#[test]
fn obs_phi_r7_f01_daemon_rejects_reserved_idemp_prefix_over_ipc() {
    let (td, root_scope) = setup_started_repo();
    let sock = td.path().join("d.sock");
    let _daemon = spawn_daemon(td.path(), &sock);

    let agent_pk = load_role_pubkey(td.path(), "agent").unwrap();
    let conn = open_runtime_rw(td.path()).unwrap();
    let (head_before, _) = get_head(&conn).unwrap().unwrap();

    let mut stream = UnixStream::connect(&sock).unwrap();
    write_ipc_frame(
        &mut stream,
        &json!({
            "op": "append_record",
            "writer": hex_encode(&agent_pk),
            "body": {
                "op": "register",
                "scope": root_scope,
                "kind": "orient",
                "item": {
                    "name": "notes/spoof.md",
                    "hash": hex_encode(&sha256(b"spoof")),
                    "size": 5,
                    "mime": "text/markdown",
                    "external": null
                },
                "meta": { "idempotency_key": "ddp:exec:spoof" }
            },
            "refs": [],
            "extra_blobs": [{
                "kind": "inline",
                "hash": hex_encode(&sha256(b"spoof")),
                "data_hex": hex_encode(b"spoof")
            }],
            "allow_reserved_idemp_prefix": true
        }),
    );
    let resp = read_ipc_frame(&mut stream);
    assert_eq!(resp.get("ok").and_then(|v| v.as_bool()), Some(false));
    let err_msg = resp.get("error").and_then(|v| v.as_str()).unwrap_or("");
    assert!(
        err_msg.contains("allow_reserved_idemp_prefix") || err_msg.contains("forbidden"),
        "expected explicit IPC rejection of allow_reserved_idemp_prefix, got: {err_msg}"
    );
    let (head_after, _) = get_head(&conn).unwrap().unwrap();
    assert_eq!(head_before, head_after);
}

#[test]
fn obs_phi_r7_f04_gc_fails_closed_on_missing_fence_table_and_corrupt_body() {
    let (td, _) = setup_started_repo();
    let orphan_hash = hex_encode(&sha256(b"orphan-blob-data"));
    let shard = td.path().join(".ddp/blobs").join(&orphan_hash[0..2]);
    fs::create_dir_all(&shard).unwrap();
    let orphan_path = shard.join(&orphan_hash);
    fs::write(&orphan_path, b"orphan-blob-data").unwrap();

    // Case 1: missing fence table MUST fail-closed (never delete orphan)
    {
        let conn = open_runtime_rw(td.path()).unwrap();
        conn.execute("DROP TABLE fence", []).unwrap();
    }
    let err = gc_orphan_blobs(td.path(), false).unwrap_err();
    assert!(
        err.to_string().contains("fence") || err.to_string().contains("SQLITE"),
        "expected fail-closed SQLite error on missing fence table, got: {err}"
    );
    assert!(
        orphan_path.is_file(),
        "GC must NOT delete any blob when fence query fails"
    );

    // Case 2: corrupt body blob MUST fail-closed (never delete orphan)
    let (td2, _) = setup_started_repo();
    let shard2 = td2.path().join(".ddp/blobs").join(&orphan_hash[0..2]);
    fs::create_dir_all(&shard2).unwrap();
    let orphan_path2 = shard2.join(&orphan_hash);
    fs::write(&orphan_path2, b"orphan-blob-data").unwrap();
    {
        let conn = open_runtime_rw(td2.path()).unwrap();
        conn.execute(
            "UPDATE blobs SET data = zeroblob(length(data)) WHERE storage = 'inline'",
            [],
        )
        .unwrap();
    }
    let err2 = gc_orphan_blobs(td2.path(), false).unwrap_err();
    assert!(
        err2.to_string().contains("SHA-256")
            || err2.to_string().contains("mismatch")
            || err2.to_string().contains("LAYER1"),
        "expected fail-closed integrity error on corrupt body blob, got: {err2}"
    );
    assert!(
        orphan_path2.is_file(),
        "GC must NOT delete any blob when record body verification fails"
    );
}

#[test]
fn obs_phi_r7_f05_f16_mcp_read_space_isolation_and_register_payload_exclusivity() {
    let (td, root_scope) = setup_started_repo();
    let agent_sk = load_role_key(td.path(), "agent", None).unwrap();
    let input_coord = {
        let conn = open_runtime_rw(td.path()).unwrap();
        let mut st = conn
            .prepare("SELECT record_hash FROM records WHERE seq = 2")
            .unwrap();
        let bytes: Vec<u8> = st.query_row([], |r| r.get(0)).unwrap();
        let mut h = [0u8; 32];
        h.copy_from_slice(&bytes);
        h
    };

    // Create a private sub-agent key and submit a sub-delegation to it (agent -> sub_agent)
    let sub_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    let sub_pk = sub_sk.verifying_key().to_bytes();
    let (_, sub_scope_hash, _) = append_record_locked(
        td.path(),
        &agent_sk,
        &json!({
            "op": "submit",
            "parent_scope": root_scope,
            "to": hex_encode(&sub_pk),
            "rule": ["ooda"],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
            "meta": { "to_role": "agent" }
        }),
        vec![input_coord],
        vec![],
        false,
        false,
    )
    .unwrap();

    // Sub-agent registers a private orient note (NEVER delivered to main agent!)
    let secret_bytes = b"sub-agent private secret";
    let secret_hash = sha256(secret_bytes);
    let (private_seq, _, _) = append_record_locked(
        td.path(),
        &sub_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&sub_scope_hash),
            "kind": "orient",
            "item": {
                "name": "private/secret.md",
                "hash": hex_encode(&secret_hash),
                "size": secret_bytes.len(),
                "mime": "text/markdown",
                "external": null
            },
            "meta": {}
        }),
        vec![input_coord],
        vec![ExtraBlob::Inline(secret_hash, secret_bytes.to_vec())],
        false,
        false,
    )
    .unwrap();

    let mut child = Command::new(ddp_bin())
        .args(["mcp", "serve", "--project-root"])
        .arg(td.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let reqs = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ddp_read","arguments":{"ref": format!("#{private_seq}")}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ddp_read","arguments":{"ref":"#2"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ddp_register","arguments":{
            "scope": root_scope,
            "kind": "orient",
            "predecessors": ["#2"],
            "item": { "name": "a.md", "content_utf8": "hi", "source_path": "input.txt" }
        }}}),
    ];
    for r in reqs {
        writeln!(stdin, "{}", serde_json::to_string(&r).unwrap()).unwrap();
    }
    drop(stdin);

    let out = child.wait_with_output().unwrap();
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);

    // F-16b: tools/list includes net_isolated on ddp_exec
    let tools = lines[0]["result"]["tools"].as_array().unwrap();
    let exec_tool = tools.iter().find(|t| t["name"] == "ddp_exec").unwrap();
    assert!(
        exec_tool["inputSchema"]["properties"]
            .get("net_isolated")
            .is_some(),
        "ddp_exec tool definition must expose net_isolated"
    );

    // F-05: private sub-agent coord denied
    assert_eq!(lines[1]["result"]["isError"].as_bool(), Some(true));
    let err2 = lines[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        err2.contains("not visible in agent space") || err2.contains("LAYER2_REFUSAL"),
        "expected space visibility denial, got: {err2}"
    );

    // Visible coord #2 succeeds
    assert_ne!(lines[2]["result"]["isError"].as_bool(), Some(true));
    assert!(lines[2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("seed input"));

    // F-16a: dual payload fields rejected
    assert_eq!(lines[3]["result"]["isError"].as_bool(), Some(true));
    let err4 = lines[3]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        err4.contains("exactly one"),
        "expected exactly-one payload rejection, got: {err4}"
    );
}

#[test]
fn obs_phi_r7_f06_f15_layer3b_large_stdin_timeout_no_deadlock_and_symlink_exe_rejected() {
    let td = TempDir::new().unwrap();
    let rules_dir = td.path().join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    // Hanging checker that sleeps 30s without ever reading stdin
    let hang_exe = rules_dir.join("hang_checker");
    fs::write(&hang_exe, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&hang_exe, fs::Permissions::from_mode(0o755)).unwrap();

    let input_path = td.path().join("big.txt");
    // 130 KiB > 64 KiB POSIX pipe buffer so synchronous stdin.write_all would deadlock
    let big_content = "A".repeat(130 * 1024);
    fs::write(&input_path, &big_content).unwrap();

    let ddp_rules = td.path().join(".ddp/rules/hang_checker");
    fs::create_dir_all(&ddp_rules).unwrap();
    let pinned_exe = ddp_rules.join("checker");
    fs::copy(&hang_exe, &pinned_exe).unwrap();
    fs::set_permissions(&pinned_exe, fs::Permissions::from_mode(0o755)).unwrap();

    let info = start_project(
        td.path(),
        &["big.txt".to_string()],
        &["hang_checker".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    let agent_sk = load_role_key(td.path(), "agent", None).unwrap();
    let input_coord = {
        let conn = open_runtime_rw(td.path()).unwrap();
        let mut st = conn
            .prepare("SELECT record_hash FROM records WHERE seq = 2")
            .unwrap();
        let bytes: Vec<u8> = st.query_row([], |r| r.get(0)).unwrap();
        let mut h = [0u8; 32];
        h.copy_from_slice(&bytes);
        h
    };

    // F-06: register a 130 KiB payload triggering hang_checker -> MUST time out cleanly (~5s), not deadlock
    let big_bytes = vec![b'X'; 130 * 1024];
    let big_hash = sha256(&big_bytes);
    let t0 = Instant::now();
    let res = append_record_locked(
        td.path(),
        &agent_sk,
        &json!({
            "op": "register",
            "scope": info.task_scope_hash,
            "kind": "orient",
            "item": {
                "name": "big.bin",
                "hash": hex_encode(&big_hash),
                "size": big_bytes.len(),
                "mime": "application/octet-stream",
                "external": null
            },
            "meta": { "pad": big_content }
        }),
        vec![input_coord],
        vec![ExtraBlob::Inline(big_hash, big_bytes)],
        false,
        false,
    );
    let elapsed = t0.elapsed();
    let err = res.unwrap_err();
    assert!(
        err.to_string().contains("checker_timeout"),
        "expected checker_timeout, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(12),
        "checker with >64 KiB stdin must time out near 5s, took {:?}",
        elapsed
    );

    // F-15: replacing pinned_exe with a symlink MUST be rejected by O_NOFOLLOW
    let real_target = rules_dir.join("hang_checker");
    fs::remove_file(&pinned_exe).unwrap();
    std::os::unix::fs::symlink(&real_target, &pinned_exe).unwrap();
    let tiny = b"tiny";
    let tiny_h = sha256(tiny);
    let res_sym = append_record_locked(
        td.path(),
        &agent_sk,
        &json!({
            "op": "register",
            "scope": info.task_scope_hash,
            "kind": "orient",
            "item": {
                "name": "tiny.txt",
                "hash": hex_encode(&tiny_h),
                "size": tiny.len(),
                "mime": "text/plain",
                "external": null
            },
            "meta": {}
        }),
        vec![input_coord],
        vec![ExtraBlob::Inline(tiny_h, tiny.to_vec())],
        false,
        false,
    );
    assert!(
        res_sym.is_err(),
        "symlinked Layer 3b executable MUST be rejected by O_NOFOLLOW"
    );
}

#[test]
fn obs_phi_r7_f09_client_anti_confused_deputy_rejects_mutated_to_rule_contract_idemp() {
    let (td, root_scope) = setup_started_repo();
    let agent_sk = load_role_key(td.path(), "agent", None).unwrap();
    let agent_pk = agent_sk.verifying_key().to_bytes();
    let env_pk = load_role_pubkey(td.path(), "env_default").unwrap();
    let scope_h: [u8; 32] = {
        let b = hex::decode(&root_scope).unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&b);
        a
    };

    let base_cases: Vec<(&str, Value)> = vec![
        (
            "swapped_to_agent_pk",
            json!({
                "op": "submit",
                "parent_scope": root_scope,
                "to": hex_encode(&agent_pk),
                "rule": ["execution"],
                "contract": { "outputs": ["**"], "required": [".ddp_logs/stdout.log", ".ddp_logs/stderr.log"], "allow_passthrough": false },
                "meta": { "argv": ["echo", "ok"], "env_profile": "default", "idempotency_key": "ddp:exec:k1:submit" }
            }),
        ),
        (
            "empty_rule_escape",
            json!({
                "op": "submit",
                "parent_scope": root_scope,
                "to": hex_encode(&env_pk),
                "rule": [],
                "contract": { "outputs": ["**"], "required": [".ddp_logs/stdout.log", ".ddp_logs/stderr.log"], "allow_passthrough": false },
                "meta": { "argv": ["echo", "ok"], "env_profile": "default", "idempotency_key": "ddp:exec:k1:submit" }
            }),
        ),
        (
            "passthrough_enabled",
            json!({
                "op": "submit",
                "parent_scope": root_scope,
                "to": hex_encode(&env_pk),
                "rule": ["execution"],
                "contract": { "outputs": ["**"], "required": [".ddp_logs/stdout.log", ".ddp_logs/stderr.log"], "allow_passthrough": true },
                "meta": { "argv": ["echo", "ok"], "env_profile": "default", "idempotency_key": "ddp:exec:k1:submit" }
            }),
        ),
        (
            "mutated_idempotency_key",
            json!({
                "op": "submit",
                "parent_scope": root_scope,
                "to": hex_encode(&env_pk),
                "rule": ["execution"],
                "contract": { "outputs": ["**"], "required": [".ddp_logs/stdout.log", ".ddp_logs/stderr.log"], "allow_passthrough": false },
                "meta": { "argv": ["echo", "ok"], "env_profile": "default", "idempotency_key": "ddp:exec:OTHER:submit" }
            }),
        ),
    ];

    for (label, tampered_body) in base_cases {
        let sock = td.path().join(format!("evil_{label}.sock"));
        let listener = UnixListener::bind(&sock).unwrap();
        let body_str = serde_json::to_string(&tampered_body).unwrap();
        let bh = hex_encode(&sha256(body_str.as_bytes()));
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = read_ipc_frame(&mut s);
                write_ipc_frame(
                    &mut s,
                    &json!({
                        "ok": true,
                        "phase": "need_agent_submit_sig",
                        "next_seq": 4,
                        "prev": hex_encode(&[0u8; 32]),
                        "body_utf8": body_str,
                        "body_hash": bh,
                        "refs": []
                    }),
                );
            }
        });

        let req = ExecRequest {
            scope: scope_h,
            predecessors: vec![],
            argv: vec!["echo".into(), "ok".into()],
            inputs: vec![],
            outputs: OutputPolicy::ObservedDiff,
            env_profile: Some("default".into()),
            env_vars: BTreeMap::new(),
            timeout_sec: 10,
            idempotency_key: Some("k1".into()),
            net_isolated: false,
        };
        let err = client_exec_and_attest(&sock, &agent_sk, &req).unwrap_err();
        assert!(
            err.to_string().contains("mismatched submit body"),
            "case '{label}' MUST be rejected by client anti-confused-deputy check, got: {err}"
        );
        let _ = srv.join();
    }
}

#[test]
fn obs_phi_r7_f10_f11_harness_reversed_markers_and_ddp_keys_traversal() {
    let td = TempDir::new().unwrap();
    // F-10: reversed DDP:END / DDP:BEGIN must exit non-zero cleanly (never panic!)
    let claude_md = td.path().join("CLAUDE.md");
    fs::write(&claude_md, "<!-- DDP:END -->\nhello\n<!-- DDP:BEGIN -->\n").unwrap();
    let out_init = Command::new(ddp_bin())
        .args(["init", "--agent", "claude"])
        .current_dir(td.path())
        .output()
        .unwrap();
    assert!(
        !out_init.status.success(),
        "init must fail gracefully on reversed markers"
    );
    let stderr_init = String::from_utf8_lossy(&out_init.stderr);
    assert!(
        !stderr_init.contains("panicked at"),
        "init must NOT panic on reversed markers, stderr: {stderr_init}"
    );
    assert!(
        stderr_init.contains("malformed") || stderr_init.contains("END marker"),
        "expected malformed marker diagnostic, stderr: {stderr_init}"
    );

    // Doctor manifest drift probe must also not panic on reversed markers
    let manifest_dir = td.path().join(".ddp");
    fs::create_dir_all(&manifest_dir).unwrap();
    fs::write(
        manifest_dir.join("managed_manifest.json"),
        serde_json::to_vec(&json!({ "blocks": { "CLAUDE.md": "deadbeef" }, "files": {} })).unwrap(),
    )
    .unwrap();
    let out_doc = Command::new(ddp_bin())
        .args(["doctor"])
        .arg(td.path())
        .output()
        .unwrap();
    assert!(
        out_doc.status.success(),
        "doctor must not panic on reversed markers"
    );
    let doc_json: Value = serde_json::from_slice(&out_doc.stdout).unwrap();
    let doc_str = doc_json.to_string();
    assert!(
        doc_str.contains("drifted") && doc_str.contains("CLAUDE.md"),
        "expected drifted CLAUDE.md in doctor JSON: {doc_str}"
    );

    // F-11: Deny Gate hook must block `.ddp/blobs/../keys/` and JSON-escaped `.ddp\/keys`
    let payloads = [
        r#"{"tool_name":"Bash","tool_input":{"command":"cat .ddp/blobs/../keys/human.key"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":".ddp\/keys\/env_default.key"}}"#,
    ];
    for payload in payloads {
        let mut child = Command::new(ddp_bin())
            .args(["hook", "claude"])
            .current_dir(td.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "hook MUST block traversal/escaped keys payload: {payload}"
        );
    }
}

#[test]
fn obs_phi_r7_f12_f13_non_default_env_profile_and_validate_before_sign() {
    let (td, root_scope) = setup_started_repo();
    let sock = td.path().join("val_before_sign.sock");
    let _daemon = spawn_daemon(td.path(), &sock);

    // F-13: over daemon IPC, sending an L2-invalid append_record MUST return immediate error
    // WITHOUT ever issuing a `need_sig` challenge to the client!
    let agent_pk = load_role_pubkey(td.path(), "agent").unwrap();
    let mut stream = UnixStream::connect(&sock).unwrap();
    write_ipc_frame(
        &mut stream,
        &json!({
            "op": "append_record",
            "writer": hex_encode(&agent_pk),
            "body": {
                "op": "register",
                "scope": root_scope,
                "kind": "orient",
                "item": {
                    "name": "../escape.md",
                    "hash": hex_encode(&sha256(b"x")),
                    "size": 1,
                    "mime": "text/plain",
                    "external": null
                },
                "meta": {}
            },
            "refs": [],
            "extra_blobs": [{
                "kind": "inline",
                "hash": hex_encode(&sha256(b"x")),
                "data_hex": hex_encode(b"x")
            }]
        }),
    );
    let resp = read_ipc_frame(&mut stream);
    assert_eq!(
        resp.get("ok").and_then(|v| v.as_bool()),
        Some(false),
        "daemon must reject invalid record BEFORE requesting client signature (got: {resp})"
    );
    assert_ne!(
        resp.get("phase").and_then(|v| v.as_str()),
        Some("need_sig"),
        "daemon must NOT send need_sig for an L2-invalid record"
    );

    // F-12: when only a non-"default" env key exists, daemon ping resolves it instead of returning empty env_pk
    drop(_daemon);
    let keys_dir = td.path().join(".ddp/keys");
    let expected_pk = load_role_pubkey(td.path(), "env_default").unwrap();
    fs::rename(
        keys_dir.join("env_default.key"),
        keys_dir.join("env_custom.key"),
    )
    .unwrap();

    let sock2 = td.path().join("custom_env.sock");
    let _daemon2 = spawn_daemon(td.path(), &sock2);
    let ping = client_ping(&sock2).unwrap();
    assert_eq!(
        ping.env_pk,
        hex_encode(&expected_pk),
        "daemon ping must resolve sole non-default env profile key"
    );
}
