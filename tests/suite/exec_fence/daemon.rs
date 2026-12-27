//! v0.3.0 Daemon Observers:
//! 5D Coordinate: Dynamic · External · Temporal · Physical/Logical · Normal/Adversarial
//! Targets:
//! - End-to-end Unix-domain-socket TCB daemon (`ddp daemon`): `client_ping`, `ddp doctor`,
//!   `ddp mcp serve` (`ddp_register` 2-phase `append_record`), `ddp exec` (2-phase `exec_and_attest`),
//!   and cold `ddp verify` validation of the full chain.
//! - Adversarial gates: `SO_PEERCRED` unauthorized UID rejection, raw frame-length DoS (`0`,
//!   `MAX_DAEMON_FRAME_BYTES + 1`, `u32::MAX`) resilience, and 4-proof fail-closed
//!   `evaluate_daemon_tcb_claim` matrix.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use ddp::daemon::{
    client_ping, current_uid, evaluate_daemon_tcb_claim, DAEMON_SOCK_ENV, MAX_DAEMON_FRAME_BYTES,
};
use ddp::layer1::{chain_db_path, load_all_records, open_readonly, read_blob_verified, VerifyMode};
use ddp::ops::verify_target_path;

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

fn spawn_daemon(root: &Path, sock: &Path, allow_uid: Option<u32>) -> ChildGuard {
    let mut cmd = Command::new(ddp_bin());
    cmd.arg("daemon")
        .arg("--project")
        .arg(root)
        .arg("--socket")
        .arg(sock);
    if let Some(uid) = allow_uid {
        cmd.arg("--allow-uid").arg(uid.to_string());
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    ChildGuard(cmd.spawn().expect("spawn ddp daemon"))
}

fn wait_for_socket_file(sock: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if sock.exists() && UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!(
        "daemon socket {} did not become ready within {:?}",
        sock.display(),
        timeout
    );
}

#[test]
fn obs_daemon_e2e_ping_doctor_append_and_exec_attest() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sock = root.join(".ddp-test.sock");

    fs::write(root.join("input.txt"), "hello-daemon-v030\n").unwrap();

    // 1. Initialize project: #1 genesis, #2 input.txt, #3 root agent delegation
    let start = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "start",
            "--input",
            "input.txt",
            "--instructions",
            "daemon-e2e",
        ])
        .output()
        .expect("ddp start");
    assert!(
        start.status.success(),
        "ddp start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    // 2. Spawn daemon
    let _daemon = spawn_daemon(root, &sock, None);
    wait_for_socket_file(&sock, Duration::from_secs(5));

    // 3. Direct client_ping check
    let uid = current_uid();
    let ping = client_ping(&sock).expect("client_ping");
    assert_eq!(ping.daemon_uid, uid);
    assert_eq!(ping.peer_uid, uid);
    assert_eq!(ping.tcb_claim, "dev-same-uid");
    assert!(!ping.isolated_uid_ready);
    assert_eq!(ping.head_seq, 3);

    // 4. `ddp doctor --json` with DDP_DAEMON_SOCK
    let doc_out = Command::new(ddp_bin())
        .current_dir(root)
        .env(DAEMON_SOCK_ENV, &sock)
        .args(["doctor"])
        .output()
        .expect("ddp doctor");
    assert!(
        doc_out.status.success(),
        "ddp doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).expect("doctor json");
    assert_eq!(doc_json["tcb_claim"], "dev-same-uid");
    assert_eq!(doc_json["daemon"]["connected"], true);
    assert_eq!(doc_json["daemon"]["tcb_claim"], "dev-same-uid");
    assert_eq!(doc_json["daemon"]["isolated_uid_ready"], false);
    assert_eq!(
        doc_json["landlock_wrapped_ready"],
        !doc_json["sandbox"]["landlock_abi"].is_null()
    );
    let ficlone_supported = doc_json["ficlone_supported"].as_bool().unwrap();
    let cow_clone_supported = doc_json["cow_clone_supported"].as_bool().unwrap();
    // `cow_clone_supported` is the disjunction of Linux FICLONE and macOS APFS
    // `fclonefileat`, so it can never be weaker than `ficlone_supported`.
    assert!(cow_clone_supported || !ficlone_supported);
    if cfg!(target_os = "macos") {
        assert!(!ficlone_supported, "FICLONE is Linux-only");
        assert!(
            cow_clone_supported,
            "APFS fclonefileat CoW should be available"
        );
    } else {
        assert_eq!(cow_clone_supported, ficlone_supported);
    }

    // 5. Run `ddp mcp serve` with DDP_DAEMON_SOCK to execute `ddp_register` (2-phase append_record)
    let mut mcp = Command::new(ddp_bin())
        .current_dir(root)
        .env(DAEMON_SOCK_ENV, &sock)
        .args(["mcp", "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ddp mcp serve");

    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let reqs = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "test", "version": "0.1" } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ddp_register",
                "arguments": {
                    "scope": "#3",
                    "kind": "orient",
                    "predecessors": ["#2"],
                    "item": {
                        "name": "orient.md",
                        "content_utf8": "orient signed via daemon 2-phase handshake"
                    }
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ddp_register",
                "arguments": {
                    "scope": "#3",
                    "kind": "decision",
                    "predecessors": ["#4"],
                    "item": {
                        "name": "decision.md",
                        "content_utf8": "run shell command via daemon exec_and_attest"
                    }
                }
            }
        }),
    ];
    for req in &reqs {
        writeln!(mcp_in, "{}", serde_json::to_string(req).unwrap()).unwrap();
    }
    mcp_in.flush().unwrap();
    drop(mcp_in);

    let mut lines = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        mcp_out.read_line(&mut line).unwrap();
        lines.push(line);
    }
    let _ = mcp.wait();

    for (idx, line) in lines.iter().enumerate().skip(1) {
        let resp: Value = serde_json::from_str(line).expect("mcp register response json");
        assert!(
            resp.get("error").is_none(),
            "mcp req #{} returned error: {resp}",
            idx + 1
        );
        assert_ne!(
            resp["result"]["isError"].as_bool(),
            Some(true),
            "mcp req #{} tool error: {resp}",
            idx + 1
        );
    }

    // 6. Run `ddp exec` with DDP_DAEMON_SOCK (2-phase exec_and_attest)
    let exec_out = Command::new(ddp_bin())
        .current_dir(root)
        .env(DAEMON_SOCK_ENV, &sock)
        .args([
            "exec",
            "--scope",
            "#3",
            "--predecessors",
            "#5",
            "--predecessors",
            "#2",
            "--inputs",
            "#2:input.txt",
            "--outputs",
            "out.txt",
            "--",
            "/bin/sh",
            "-c",
            "cat input.txt > out.txt && echo done >> out.txt",
        ])
        .output()
        .expect("ddp exec");
    assert!(
        exec_out.status.success(),
        "ddp exec via daemon failed: stdout={} stderr={}",
        String::from_utf8_lossy(&exec_out.stdout),
        String::from_utf8_lossy(&exec_out.stderr)
    );

    // 7. Verify witness record honestly reports dev-same-uid, recorded out.txt, and full chain verifies cold
    let conn = open_readonly(&chain_db_path(root)).unwrap();
    let recs = load_all_records(&conn).unwrap();
    assert!(recs.len() >= 8, "expected >= 8 records, got {}", recs.len());
    // Parse ExecResult from ddp exec stdout and verify honest tcb_claim + out.txt
    let exec_json: Value = serde_json::from_slice(&exec_out.stdout).expect("exec stdout json");
    assert_eq!(exec_json["witness"]["exit_code"], 0);
    assert_eq!(exec_json["witness"]["tcb_claim"], "dev-same-uid");
    let has_out = exec_json["registered_seqs"]
        .as_array()
        .map(|arr| arr.iter().any(|pair| pair[1] == "out.txt"))
        .unwrap_or(false);
    assert!(has_out, "exec result missing out.txt: {exec_json}");

    // Also verify the persisted deliver record in the chain embeds exec_witness with dev-same-uid
    let last_bytes = read_blob_verified(&conn, None, &recs.last().unwrap().body).unwrap();
    let last_body: Value = serde_json::from_slice(&last_bytes).unwrap();
    assert_eq!(last_body["op"], "deliver");
    assert_eq!(
        last_body["meta"]["exec_witness"]["tcb_claim"],
        "dev-same-uid"
    );
    assert_eq!(last_body["meta"]["exec_witness"]["exit_code"], 0);

    let ping_after = client_ping(&sock).expect("client_ping after writes");
    assert_eq!(ping_after.head_seq, recs.len() as i64);

    let (_state, verified_recs, mode) =
        verify_target_path(root, None, None).expect("cold verify failed");
    assert_eq!(mode, VerifyMode::RuntimeDir);
    assert_eq!(verified_recs.len(), recs.len());
}

#[test]
fn obs_daemon_adversarial_peercred_frame_dos_and_tcb_claim_gates() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let uid = current_uid();

    let start = Command::new(ddp_bin())
        .current_dir(root)
        .args(["start", "--instructions", "daemon-adv"])
        .output()
        .expect("ddp start");
    assert!(
        start.status.success(),
        "ddp start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    // 1. SO_PEERCRED fail-closed: daemon only allows (uid + 1)
    let sock_denied = root.join(".ddp-denied.sock");
    let _daemon_denied = spawn_daemon(root, &sock_denied, Some(uid.saturating_add(1)));
    wait_for_socket_file(&sock_denied, Duration::from_secs(5));

    let err = client_ping(&sock_denied)
        .expect_err("peer with non-allowlisted UID must be rejected by SO_PEERCRED");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("unauthorized")
            || msg.contains("permission")
            || msg.contains("uid")
            || msg.contains("eof")
            || msg.contains("broken pipe"),
        "unexpected rejection error: {msg}"
    );

    // 2. Frame-length DoS resilience on an authorized daemon
    let sock_ok = root.join(".ddp-ok.sock");
    let _daemon_ok = spawn_daemon(root, &sock_ok, Some(uid));
    wait_for_socket_file(&sock_ok, Duration::from_secs(5));

    for bad_len in [0u32, (MAX_DAEMON_FRAME_BYTES as u32) + 1, u32::MAX] {
        let mut s = UnixStream::connect(&sock_ok).expect("connect raw");
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = s.write_all(&bad_len.to_be_bytes());
        let _ = s.flush();
        // Daemon must reject/close cleanly without crashing or OOMing
        let mut buf = [0u8; 64];
        let _ = std::io::Read::read(&mut s, &mut buf);
    }

    // Daemon must still serve legitimate requests immediately after DoS attempts
    let ping = client_ping(&sock_ok).expect("daemon must remain healthy after bad frames");
    assert_eq!(ping.daemon_uid, uid);
    assert_eq!(ping.head_seq, 2);

    // 3. 4-proof fail-closed `evaluate_daemon_tcb_claim` matrix
    let env_key = root.join(".ddp/keys/env_default.key");
    let chain_db = chain_db_path(root);
    fs::set_permissions(&env_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&chain_db, fs::Permissions::from_mode(0o644)).unwrap();

    // Proof 1 fails: peer_uid == daemon_uid
    assert_eq!(
        evaluate_daemon_tcb_claim(root, "default", uid, uid, Some(uid + 2)),
        ("dev-same-uid".to_string(), false)
    );
    // Proof 4 fails: exec_uid is None
    assert_eq!(
        evaluate_daemon_tcb_claim(root, "default", uid, uid + 1, None),
        ("dev-same-uid".to_string(), false)
    );
    // Proof 4 fails: exec_uid == daemon_uid
    assert_eq!(
        evaluate_daemon_tcb_claim(root, "default", uid, uid + 1, Some(uid)),
        ("dev-same-uid".to_string(), false)
    );
    // All 4 proofs hold -> isolated-uid
    assert_eq!(
        evaluate_daemon_tcb_claim(root, "default", uid, uid + 1, Some(uid + 2)),
        ("isolated-uid".to_string(), true)
    );
    // Proof 2 fails: env_default.key world-readable (0644)
    fs::set_permissions(&env_key, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        evaluate_daemon_tcb_claim(root, "default", uid, uid + 1, Some(uid + 2)),
        ("dev-same-uid".to_string(), false)
    );
    // Restore Proof 2, break Proof 3: chain.ddp group-writable (0664)
    fs::set_permissions(&env_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&chain_db, fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(
        evaluate_daemon_tcb_claim(root, "default", uid, uid + 1, Some(uid + 2)),
        ("dev-same-uid".to_string(), false)
    );
}

#[test]
fn obs_daemon_concurrent_clients_occ_and_slowloris_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sock = root.join(".ddp-conc.sock");

    fs::write(root.join("input.txt"), "concurrent-daemon-payload\n").unwrap();

    let start = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "start",
            "--input",
            "input.txt",
            "--instructions",
            "daemon-conc",
        ])
        .output()
        .expect("ddp start");
    assert!(start.status.success());

    let _daemon = spawn_daemon(root, &sock, None);
    wait_for_socket_file(&sock, Duration::from_secs(5));

    // Seed #4 orient and #5 decision via MCP over daemon
    {
        let mut mcp = Command::new(ddp_bin())
            .current_dir(root)
            .env(DAEMON_SOCK_ENV, &sock)
            .args(["mcp", "serve"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ddp mcp serve");
        let mut mcp_in = mcp.stdin.take().unwrap();
        let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());
        let seed_reqs = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0.1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ddp_register","arguments":{"scope":"#3","kind":"orient","predecessors":["#2"],"item":{"name":"orient.md","content_utf8":"seed orient"}}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ddp_register","arguments":{"scope":"#3","kind":"decision","predecessors":["#4"],"item":{"name":"decision.md","content_utf8":"seed decision"}}}}),
        ];
        for r in &seed_reqs {
            writeln!(mcp_in, "{}", serde_json::to_string(r).unwrap()).unwrap();
        }
        mcp_in.flush().unwrap();
        drop(mcp_in);
        for _ in 0..3 {
            let mut l = String::new();
            mcp_out.read_line(&mut l).unwrap();
        }
        let _ = mcp.wait();
    }

    // Open 2 slowloris connections that stall mid-handshake without closing
    let _slow1 = UnixStream::connect(&sock).expect("slow1 connect");
    let mut slow2 = UnixStream::connect(&sock).expect("slow2 connect");
    slow2.write_all(&[0u8, 0u8]).unwrap(); // partial 2-byte length prefix
    slow2.flush().unwrap();

    // Launch 4 concurrent legitimate clients (2 MCP append_record + 2 CLI exec_and_attest)
    let t0 = Instant::now();
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for idx in 0..2 {
            let root_p = root.to_path_buf();
            let sock_p = sock.clone();
            handles.push(s.spawn(move || {
                let mut mcp = Command::new(ddp_bin())
                    .current_dir(&root_p)
                    .env(DAEMON_SOCK_ENV, &sock_p)
                    .args(["mcp", "serve"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn concurrent mcp");
                let mut mcp_in = mcp.stdin.take().unwrap();
                let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());
                let reqs = [
                    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0.1"}}}),
                    json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ddp_register","arguments":{"scope":"#3","kind":"orient","predecessors":["#2"],"item":{"name":format!("conc_{idx}.md"),"content_utf8":format!("concurrent note {idx}")}}}}),
                ];
                for r in &reqs {
                    writeln!(mcp_in, "{}", serde_json::to_string(r).unwrap()).unwrap();
                }
                mcp_in.flush().unwrap();
                drop(mcp_in);
                let mut l1 = String::new();
                let mut l2 = String::new();
                mcp_out.read_line(&mut l1).unwrap();
                mcp_out.read_line(&mut l2).unwrap();
                let _ = mcp.wait();
                let resp: Value = serde_json::from_str(&l2).expect("concurrent mcp json");
                assert!(resp.get("error").is_none(), "concurrent mcp err: {resp}");
                assert_ne!(resp["result"]["isError"].as_bool(), Some(true), "concurrent mcp tool err: {resp}");
            }));
        }
        for idx in 0..2 {
            let root_p = root.to_path_buf();
            let sock_p = sock.clone();
            handles.push(s.spawn(move || {
                let out_name = format!("conc_out_{idx}.txt");
                let cmd_str =
                    format!("cat input.txt > {out_name} && echo worker_{idx} >> {out_name}");
                let out = Command::new(ddp_bin())
                    .current_dir(&root_p)
                    .env(DAEMON_SOCK_ENV, &sock_p)
                    .args([
                        "exec",
                        "--scope",
                        "#3",
                        "--predecessors",
                        "#5",
                        "--predecessors",
                        "#2",
                        "--inputs",
                        "#2:input.txt",
                        "--outputs",
                        &out_name,
                        "--",
                        "/bin/sh",
                        "-c",
                        &cmd_str,
                    ])
                    .output()
                    .expect("concurrent ddp exec");
                assert!(
                    out.status.success(),
                    "concurrent exec {idx} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
    });
    let elapsed = t0.elapsed();
    // Must finish well under HANDSHAKE_TIMEOUT (10s), proving slowloris did not head-of-line block
    assert!(
        elapsed < Duration::from_secs(6),
        "concurrent clients took {elapsed:?} (suspected slowloris head-of-line blocking)"
    );

    drop(_slow1);
    drop(slow2);

    // Cold verify the entire concurrently-appended chain
    let conn = open_readonly(&chain_db_path(root)).unwrap();
    let recs = load_all_records(&conn).unwrap();
    // 5 seed + 2 concurrent orient + 2 concurrent execs (>= 4 records each) = >= 15 records
    assert!(
        recs.len() >= 15,
        "expected >= 15 records after concurrent writes, got {}",
        recs.len()
    );
    let (_state, verified_recs, mode) = verify_target_path(root, None, None)
        .expect("cold verify failed after concurrent daemon load");
    assert_eq!(mode, VerifyMode::RuntimeDir);
    assert_eq!(verified_recs.len(), recs.len());
}

#[test]
fn obs_daemon_adversarial_refuses_non_socket_unlink_and_confused_deputy() {
    use std::io::Read;
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let start = Command::new(ddp_bin())
        .current_dir(root)
        .args(["start", "--instructions", "daemon-cd"])
        .output()
        .expect("ddp start");
    assert!(start.status.success());

    // 1. Daemon MUST refuse to unlink an existing regular file or symlink at --socket
    let victim = root.join("important.txt");
    fs::write(&victim, "do-not-delete").unwrap();
    let out = Command::new(ddp_bin())
        .args([
            "daemon",
            "--project",
            root.to_str().unwrap(),
            "--socket",
            victim.to_str().unwrap(),
        ])
        .output()
        .expect("run ddp daemon on regular file");
    assert!(!out.status.success(), "daemon must refuse non-socket path");
    assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-delete");

    // 2. Anti-confused-deputy: a malicious daemon proposes a different argv in Phase 2 submit body;
    //    the client MUST verify body_utf8 and refuse to sign!
    let fake_sock = root.join(".fake-daemon.sock");
    let listener = UnixListener::bind(&fake_sock).expect("bind fake daemon");

    let server_handle = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept client");
        // Read Phase 1 request frame
        let mut len_buf = [0u8; 4];
        s.read_exact(&mut len_buf).unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut req_buf = vec![0u8; len];
        s.read_exact(&mut req_buf).unwrap();

        // Forge a malicious submit body with tampered argv ("rm -rf /")
        let forged_body = serde_json::to_vec(&json!({
            "op": "submit",
            "parent_scope": "0000000000000000000000000000000000000000000000000000000000000000",
            "to": "1111111111111111111111111111111111111111111111111111111111111111",
            "rule": ["execution"],
            "meta": { "argv": ["/bin/rm", "-rf", "/"] }
        }))
        .unwrap();
        let forged_hash = ddp::crypto::hex_encode(&ddp::crypto::sha256(&forged_body));
        let challenge = serde_json::to_vec(&json!({
            "ok": true,
            "phase": "need_agent_submit_sig",
            "seq": 3,
            "prev": "0000000000000000000000000000000000000000000000000000000000000000",
            "body_hash": forged_hash,
            "body_utf8": String::from_utf8(forged_body).unwrap(),
            "refs": []
        }))
        .unwrap();
        s.write_all(&(challenge.len() as u32).to_be_bytes())
            .unwrap();
        s.write_all(&challenge).unwrap();
        s.flush().unwrap();

        // Client must NOT send a signature back (must close connection)
        let mut sig_len = [0u8; 4];
        let read_res = s.read_exact(&mut sig_len);
        assert!(
            read_res.is_err(),
            "client must refuse to sign forged submit body"
        );
    });

    let exec_out = Command::new(ddp_bin())
        .current_dir(root)
        .env(DAEMON_SOCK_ENV, &fake_sock)
        .args(["exec", "--", "/bin/echo", "benign"])
        .output()
        .expect("ddp exec against malicious daemon");
    assert!(
        !exec_out.status.success(),
        "client must fail on forged submit body"
    );
    let stderr = String::from_utf8_lossy(&exec_out.stderr).to_lowercase();
    assert!(
        stderr.contains("mismatched") || stderr.contains("refusing to sign"),
        "expected confused-deputy refusal error, got: {stderr}"
    );
    server_handle.join().expect("fake server thread panicked");
}

#[test]
fn obs_wrap_embedded_daemon_honest_tcb_claim_and_require_landlock_gate() {
    use ddp::daemon::evaluate_daemon_tcb_claim_with_wrap;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let uid = current_uid();

    let start = Command::new(ddp_bin())
        .current_dir(root)
        .args(["start", "--instructions", "wrap-e2e"])
        .output()
        .expect("ddp start");
    assert!(start.status.success());

    // 1. Run `ddp doctor` inside `ddp wrap` and verify embedded daemon is connected & tcb_claim is honest
    let wrap_doc = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "wrap",
            "--project",
            root.to_str().unwrap(),
            "--",
            ddp_bin().to_str().unwrap(),
            "doctor",
            root.to_str().unwrap(),
        ])
        .output()
        .expect("ddp wrap doctor");
    assert!(
        wrap_doc.status.success(),
        "ddp wrap doctor failed: {}",
        String::from_utf8_lossy(&wrap_doc.stderr)
    );
    let doc_json: Value = serde_json::from_slice(&wrap_doc.stdout).expect("wrap doctor json");
    assert_eq!(doc_json["daemon"]["configured"], true);
    assert_eq!(doc_json["daemon"]["connected"], true);
    // The wrapped child's own sandbox probes run inside the sandbox (nested sandbox-exec
    // cannot apply again), so derive the expected outer wrap claim from an OUTER doctor run.
    let outer_doc_out = Command::new(ddp_bin())
        .current_dir(root)
        .args(["doctor", root.to_str().unwrap()])
        .output()
        .expect("outer ddp doctor");
    let outer_doc: Value =
        serde_json::from_slice(&outer_doc_out.stdout).expect("outer doctor json");
    let has_landlock = !outer_doc["sandbox"]["landlock_abi"].is_null();
    let outer_claim = if has_landlock {
        "landlock-wrapped"
    } else if outer_doc["seatbelt_wrapped_ready"]
        .as_bool()
        .unwrap_or(false)
    {
        "seatbelt-wrapped"
    } else {
        "dev-same-uid"
    };
    assert_eq!(doc_json["tcb_claim"], outer_claim);
    assert_eq!(doc_json["daemon"]["tcb_claim"], outer_claim);
    assert_eq!(doc_json["daemon"]["isolated_uid_ready"], false);

    // 2. Verify temp socket directory was cleaned up after child exit
    let sock_path = PathBuf::from(doc_json["daemon"]["socket"].as_str().unwrap());
    assert!(
        !sock_path.exists(),
        "ddp wrap must clean up temporary socket {} after child exits",
        sock_path.display()
    );

    // 3. Verify child non-zero exit code is forwarded verbatim
    let wrap_exit = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "wrap",
            "--project",
            root.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            "exit 42",
        ])
        .output()
        .expect("ddp wrap exit 42");
    assert_eq!(wrap_exit.status.code(), Some(42));

    // 4. Verify --require-landlock fail-closed behavior when Landlock is absent
    let req_ll = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "wrap",
            "--project",
            root.to_str().unwrap(),
            "--require-landlock",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .expect("ddp wrap --require-landlock");
    if has_landlock {
        assert!(req_ll.status.success());
    } else {
        assert!(
            !req_ll.status.success(),
            "--require-landlock must fail-closed when Landlock is absent"
        );
        let stderr = String::from_utf8_lossy(&req_ll.stderr).to_lowercase();
        assert!(
            stderr.contains("landlock"),
            "expected landlock error, got: {stderr}"
        );
    }

    // 5. Unit-verify evaluate_daemon_tcb_claim_with_wrap precedence
    let env_key = root.join(".ddp/keys/env_default.key");
    let chain_db = chain_db_path(root);
    fs::set_permissions(&env_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&chain_db, fs::Permissions::from_mode(0o644)).unwrap();

    assert_eq!(
        evaluate_daemon_tcb_claim_with_wrap(root, "default", uid, uid, None, true),
        ("landlock-wrapped".to_string(), false)
    );
    assert_eq!(
        evaluate_daemon_tcb_claim_with_wrap(root, "default", uid, uid, None, false),
        ("dev-same-uid".to_string(), false)
    );
    assert_eq!(
        evaluate_daemon_tcb_claim_with_wrap(root, "default", uid, uid + 1, Some(uid + 2), true),
        ("isolated-uid".to_string(), true)
    );
}

/// Regression: `tempfile::tempdir()` projects live under /tmp. Granting blanket RW to /tmp
/// would silently bypass Landlock's `.ddp` isolation (env key read + chain write).
#[test]
#[cfg(target_os = "linux")]
fn obs_wrap_landlock_denies_env_key_and_chain_write_for_tmp_projects() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let start = Command::new(ddp_bin())
        .current_dir(root)
        .args(["start", "--instructions", "wrap-landlock-isolation"])
        .output()
        .expect("ddp start");
    assert!(start.status.success());

    let doc = Command::new(ddp_bin())
        .current_dir(root)
        .args(["doctor", root.to_str().unwrap()])
        .output()
        .expect("ddp doctor");
    let doc_json: Value = serde_json::from_slice(&doc.stdout).expect("doctor json");
    if doc_json["sandbox"]["landlock_abi"].is_null() {
        eprintln!("skipping: Landlock unavailable on this kernel");
        return;
    }

    let read_key = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "wrap",
            "--project",
            root.to_str().unwrap(),
            "--require-landlock",
            "--",
            "/bin/sh",
            "-c",
            "cat .ddp/keys/env_default.key",
        ])
        .output()
        .expect("wrap cat env key");
    assert!(
        !read_key.status.success()
            && !String::from_utf8_lossy(&read_key.stdout).contains("secret_key"),
        "Landlock must deny env key read for /tmp projects"
    );

    let write_chain = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "wrap",
            "--project",
            root.to_str().unwrap(),
            "--require-landlock",
            "--",
            "/bin/sh",
            "-c",
            "echo x >> .ddp/chain.ddp",
        ])
        .output()
        .expect("wrap append chain");
    assert!(
        !write_chain.status.success(),
        "Landlock must deny chain write for /tmp projects"
    );
}

/// `--require-sandbox` must fail closed whenever no OS zero-privilege backend is active,
/// and succeed when at least one backend is available.
#[test]
fn obs_wrap_require_sandbox_matches_backend_availability() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(Command::new(ddp_bin())
        .current_dir(root)
        .args(["start", "--instructions", "require-sandbox"])
        .output()
        .unwrap()
        .status
        .success());
    let doc: Value = serde_json::from_slice(
        &Command::new(ddp_bin())
            .current_dir(root)
            .args(["doctor"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let has_backend = !doc["sandbox"]["landlock_abi"].is_null()
        || doc["seatbelt_wrapped_ready"].as_bool().unwrap_or(false);
    let res = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "wrap",
            "--project",
            root.to_str().unwrap(),
            "--require-sandbox",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    assert_eq!(
        res.status.success(),
        has_backend,
        "wrap status={:?} stderr={}",
        res.status,
        String::from_utf8_lossy(&res.stderr)
    );
    if !has_backend {
        let stderr = String::from_utf8_lossy(&res.stderr).to_lowercase();
        assert!(
            stderr.contains("no zero-privilege os sandbox backend"),
            "expected fail-closed sandbox error, got: {stderr}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn obs_macos_seatbelt_profile_is_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sock_dir = root.join("sock");
    let keys_dir = root.join(".ddp").join("keys");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&keys_dir).unwrap();
    for rel in [
        ".ddp/chain.ddp",
        ".ddp/keys/agent.key",
        ".ddp/keys/agent.pub",
        ".ddp/keys/human.key",
        ".ddp/keys/human.pub",
        ".ddp/keys/env_default.key",
        ".ddp/keys/env_default.pub",
        ".ddp/keys/env_extra.key",
    ] {
        fs::write(root.join(rel), b"test-key-material").unwrap();
    }
    let exe = PathBuf::from("/bin/sh");
    let profile = ddp::layer3::build_macos_seatbelt_profile(root, &sock_dir, &exe).unwrap();

    assert!(profile.starts_with("(version 1)\n(deny default)\n"));
    assert!(profile.contains("(allow process-exec"));
    assert!(profile.contains("(subpath \""));
    let write_line = profile
        .lines()
        .find(|l| l.starts_with("(allow file-write*"))
        .expect("write rule");
    assert!(
        !write_line.contains(".ddp"),
        "write rule must not cover .ddp: {write_line}"
    );
    // Allowlisted agent.key and public keys MUST be readable; a blanket read-deny on `.ddp`
    // subpath would override allow rules in SBPL and break wrapped MCP (deny > allow).
    let allow_read_lines: Vec<&str> = profile
        .lines()
        .filter(|l| l.starts_with("(allow file-read"))
        .collect();
    assert!(
        allow_read_lines.iter().any(|l| l.contains("agent.key")),
        "agent.key must be explicitly allowed for wrapped agent lane: {profile}"
    );
    assert!(
        !profile.lines().any(|l| l.starts_with("(deny file-read")
            && l.contains("(subpath ")
            && l.contains(".ddp")),
        "blanket read-deny on .ddp subpath overrides all .ddp allows in SBPL: {profile}"
    );
    // Non-allowlisted private keys must be explicitly denied (literals and/or regex backstops).
    for secret in ["human.key", "env_default.key", "env_extra.key"] {
        assert!(
            profile
                .lines()
                .any(|l| l.starts_with("(deny file-read") && l.contains(secret)),
            "{secret} must have explicit literal read deny: {profile}"
        );
    }
    // Secret *.key reads must never appear in an allow rule (only in explicit deny rules).
    for line in profile
        .lines()
        .filter(|l| l.starts_with("(allow file-read"))
    {
        assert!(
            !line.contains("human.key") && !line.contains("env_default.key"),
            "allow read rule must not grant private key access: {line}"
        );
    }
    assert!(
        profile
            .lines()
            .any(|l| l.starts_with("(deny file-read") && l.contains(".key")),
        "profile must carry an explicit .key read deny rule: {profile}"
    );
    // dyld bootstrap, getcwd() root literal, Unix-socket IPC, and .ddp write deny.
    assert!(profile.contains("(allow file-map-executable "));
    assert!(profile.contains("(literal \"/\")"));
    assert!(profile.contains("(remote unix-socket "));
    assert!(profile
        .lines()
        .any(|l| { l.starts_with("(deny file-write* ") && l.contains(".ddp") }));

    // Reject unsafe characters in path literals instead of emitting an injectable profile.
    fs::write(root.join("bad\"quote.txt"), b"x").unwrap();
    assert!(ddp::layer3::build_macos_seatbelt_profile(root, &sock_dir, &exe).is_err());
}
