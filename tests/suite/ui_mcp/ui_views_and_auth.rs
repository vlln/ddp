use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use ddp::crypto::{hex_encode, load_key_file, save_key_file, sha256};
use ddp::layer1::{blobs_dir_path, open_runtime_rw, upsert_blob_inline, upsert_blob_local};
use ddp::mcp::dispatch_tool;
use ddp::ops::{keys_dir, start_project, verify_target_path};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ddp")
}

fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn wait_for_port(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("UI server did not bind port {port} in time");
}

fn http_raw_bytes(port: u16, req: &str) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response header separator");
    let hdr = String::from_utf8_lossy(&buf[..split]).into_owned();
    let body = buf[split + 4..].to_vec();
    (hdr, body)
}

fn spawn_ui(root: &Path, port: u16, extra_args: &[&str]) -> Child {
    let mut cmd = Command::new(bin());
    cmd.args(["ui", root.to_str().unwrap(), "--port", &port.to_string()]);
    for a in extra_args {
        cmd.arg(a);
    }
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_port(port);
    child
}

fn kill_and_wait(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    let target = name.to_ascii_lowercase();
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().to_ascii_lowercase() == target {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn assert_blob_security_headers(headers: &str) {
    assert_eq!(
        header_value(headers, "X-Content-Type-Options").as_deref(),
        Some("nosniff"),
        "missing/wrong X-Content-Type-Options in headers:\n{headers}"
    );
    assert_eq!(
        header_value(headers, "Content-Security-Policy").as_deref(),
        Some("default-src 'none'; sandbox"),
        "missing/wrong CSP in headers:\n{headers}"
    );
}

#[test]
fn ui_blob_preview_security_sniffing_truncation_and_validation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("note.txt"), b"hello blob\n").unwrap();
    start_project(
        root,
        &["note.txt".to_string()],
        &[],
        "default",
        Some("blob test"),
        None,
    )
    .unwrap();

    // Insert test blobs into DB / local CAS
    let conn = open_runtime_rw(root).unwrap();
    let blobs_dir = blobs_dir_path(root);

    let png_bytes: Vec<u8> = vec![
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H', b'D',
        b'R',
    ];
    let png_hash = sha256(&png_bytes);
    upsert_blob_inline(&conn, &png_hash, &png_bytes).unwrap();

    let html_bytes = b"<!DOCTYPE html><html><script>alert(1)</script></html>".to_vec();
    let html_hash = sha256(&html_bytes);
    upsert_blob_inline(&conn, &html_hash, &html_bytes).unwrap();

    let svg_bytes =
        b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>".to_vec();
    let svg_hash = sha256(&svg_bytes);
    upsert_blob_inline(&conn, &svg_hash, &svg_bytes).unwrap();

    let json_bytes = br#"{"hello":"world","n":42}"#.to_vec();
    let json_hash = sha256(&json_bytes);
    upsert_blob_inline(&conn, &json_hash, &json_bytes).unwrap();

    // Local CAS blob > 2 MiB text (2 MiB + 128 bytes)
    let large_text = vec![b'A'; 2 * 1024 * 1024 + 128];
    let large_hash = sha256(&large_text);
    let large_hex = hex_encode(&large_hash);
    let shard_dir = blobs_dir.join(&large_hex[0..2]);
    fs::create_dir_all(&shard_dir).unwrap();
    fs::write(shard_dir.join(&large_hex), &large_text).unwrap();
    upsert_blob_local(&conn, &large_hash, large_text.len() as u64).unwrap();
    drop(conn);

    let port = pick_free_port();
    let ui = spawn_ui(root, port, &[]);

    // 1. Valid PNG blob
    let (hdr, body) = http_raw_bytes(
        port,
        &format!(
            "GET /api/blob/{} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n",
            hex_encode(&png_hash)
        ),
    );
    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "png status: {hdr}");
    assert_eq!(
        header_value(&hdr, "Content-Type").as_deref(),
        Some("image/png")
    );
    assert_blob_security_headers(&hdr);
    assert_eq!(body, png_bytes);

    // 2. HTML blob neutralized to text/plain
    let (hdr, body) = http_raw_bytes(
        port,
        &format!(
            "GET /api/blob/{} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n",
            hex_encode(&html_hash)
        ),
    );
    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "html status: {hdr}");
    assert_eq!(
        header_value(&hdr, "Content-Type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_blob_security_headers(&hdr);
    assert_eq!(body, html_bytes);

    // 3. SVG blob neutralized to text/plain
    let (hdr, body) = http_raw_bytes(
        port,
        &format!(
            "GET /api/blob/{} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n",
            hex_encode(&svg_hash)
        ),
    );
    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "svg status: {hdr}");
    assert_eq!(
        header_value(&hdr, "Content-Type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_blob_security_headers(&hdr);
    assert_eq!(body, svg_bytes);

    // 4. JSON blob served as application/json
    let (hdr, body) = http_raw_bytes(
        port,
        &format!(
            "GET /api/blob/{} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n",
            hex_encode(&json_hash)
        ),
    );
    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "json status: {hdr}");
    assert_eq!(
        header_value(&hdr, "Content-Type").as_deref(),
        Some("application/json")
    );
    assert_blob_security_headers(&hdr);
    assert_eq!(body, json_bytes);

    // 5. Large local CAS text blob truncated cleanly at 2 MiB
    let (hdr, body) = http_raw_bytes(
        port,
        &format!(
            "GET /api/blob/{large_hex} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        hdr.starts_with("HTTP/1.1 200 OK"),
        "large text status: {hdr}"
    );
    assert_eq!(
        header_value(&hdr, "Content-Type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        header_value(&hdr, "X-DDP-Truncated").as_deref(),
        Some("true")
    );
    assert_eq!(
        header_value(&hdr, "X-DDP-Original-Size").as_deref(),
        Some(large_text.len().to_string().as_str())
    );
    assert_blob_security_headers(&hdr);
    assert_eq!(body.len(), 2 * 1024 * 1024);

    // 6. Invalid / traversal / uppercase hashes return 400
    for bad in [
        "../../etc/passwd",
        "not-a-hash",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "deadbeef",
        "0000000000000000000000000000000000000000000000000000000000000000/extra",
    ] {
        let (hdr, _) = http_raw_bytes(
            port,
            &format!("GET /api/blob/{bad} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            hdr.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for {bad}, got: {hdr}"
        );
        assert_blob_security_headers(&hdr);
    }

    // 7. Missing valid 64-hex hash returns 404
    let missing = "f".repeat(64);
    let (hdr, _) = http_raw_bytes(
        port,
        &format!("GET /api/blob/{missing} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(
        hdr.starts_with("HTTP/1.1 404 Not Found"),
        "expected 404 for missing hash, got: {hdr}"
    );
    assert_blob_security_headers(&hdr);

    kill_and_wait(ui);
}

#[test]
fn ui_encrypted_human_key_approval_flow() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("artifact.txt"), b"important result\n").unwrap();
    let start = start_project(
        root,
        &["artifact.txt".to_string()],
        &[],
        "default",
        Some("encrypted gate test"),
        None,
    )
    .unwrap();
    let task_scope = start.task_scope_hash;
    let seed_seq = format!("#{}", start.registered_inputs[0].0);

    // Create an open human approval gate
    let gate_res = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": task_scope,
            "to": "human",
            "refs": [seed_seq],
            "rule": [],
            "instructions": "Approve artifact?"
        }),
    )
    .unwrap();
    let gate_val: Value = serde_json::from_str(gate_res[0]["text"].as_str().unwrap()).unwrap();
    let gate_scope = gate_val["scope"].as_str().unwrap().to_string();

    // Encrypt human.key in-place using Argon2id + ChaCha20-Poly1305
    let human_key_path = keys_dir(root).join("human.key");
    let human_sk = load_key_file(&human_key_path, None).unwrap();
    let passphrase = "correct-horse-battery-staple";
    save_key_file(&human_key_path, &human_sk, Some(passphrase)).unwrap();

    let port = pick_free_port();
    let ui = spawn_ui(root, port, &[]);

    // 1. /api/graph reports human_key_encrypted: true
    let (hdr, body) = http_raw_bytes(
        port,
        &format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(hdr.starts_with("HTTP/1.1 200 OK"));
    let graph: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(graph["human_key_encrypted"], true);

    // Extract CSRF token from /
    let (_, idx_bytes) = http_raw_bytes(
        port,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    let idx_html = String::from_utf8(idx_bytes).unwrap();
    let tok_marker = "const TOKEN = \"";
    let tok_start = idx_html.find(tok_marker).unwrap() + tok_marker.len();
    let tok_end = idx_html[tok_start..].find('"').unwrap() + tok_start;
    let token = &idx_html[tok_start..tok_end];

    let post_approve = |payload: &Value| -> (String, Value) {
        let s = serde_json::to_string(payload).unwrap();
        let req = format!(
            "POST /api/approve HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Content-Type: application/json\r\n\
             X-DDP-Token: {token}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{s}",
            s.len()
        );
        let (h, b) = http_raw_bytes(port, &req);
        let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        (h, v)
    };

    // 2. Missing passphrase -> 400 + passphrase_required: true
    let (hdr, resp) = post_approve(&json!({ "scope": gate_scope, "decision": "approved" }));
    assert!(
        hdr.starts_with("HTTP/1.1 400 Bad Request"),
        "missing pass status: {hdr}"
    );
    assert_eq!(resp["passphrase_required"], true, "resp: {resp}");

    // 3. Wrong passphrase -> 400 + wrong_passphrase: true
    let (hdr, resp) = post_approve(&json!({
        "scope": gate_scope,
        "decision": "approved",
        "passphrase": "wrong-password"
    }));
    assert!(
        hdr.starts_with("HTTP/1.1 400 Bad Request"),
        "wrong pass status: {hdr}"
    );
    assert_eq!(resp["wrong_passphrase"], true, "resp: {resp}");

    // 4. Correct passphrase -> 200 OK & appends valid signed decision record
    let (hdr, resp) = post_approve(&json!({
        "scope": gate_scope,
        "decision": "approved",
        "passphrase": passphrase
    }));
    assert!(
        hdr.starts_with("HTTP/1.1 200 OK"),
        "right pass status: {hdr}, resp: {resp}"
    );
    assert_eq!(resp["ok"], true);

    kill_and_wait(ui);

    // Verify chain integrity and gate status on disk
    let (state, _, _) = verify_target_path(root, None, None).unwrap();
    let gates = state.gates();
    assert_eq!(gates.len(), 1);
    assert_eq!(gates[0].status, "approved");
}

#[test]
fn offhost_human_approval_e2e_adversarial_and_ui_port_zero() {
    let compute_dir = tempfile::tempdir().unwrap();
    let laptop_dir = tempfile::tempdir().unwrap();
    let root = compute_dir.path();
    fs::write(root.join("data.txt"), b"experiment-input").unwrap();

    let passphrase = "laptop-only-passphrase";
    let start = start_project(
        root,
        &["data.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("Run off-host gate test"),
        Some(passphrase),
    )
    .unwrap();

    // Move human.key off the compute node to the trusted laptop; keep only human.pub on compute node
    let node_human_key = root.join(".ddp/keys/human.key");
    let laptop_human_key = laptop_dir.path().join("human.key");
    fs::copy(&node_human_key, &laptop_human_key).unwrap();
    fs::remove_file(&node_human_key).unwrap();
    assert!(!node_human_key.exists());
    assert!(root.join(".ddp/keys/human.pub").is_file());

    // Doctor must report ok=true and human_key_mode=offline-external
    let doc = Command::new(bin())
        .args(["doctor", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(doc.status.success());
    let doc_json: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["ok"], true);
    assert_eq!(doc_json["human_key_mode"], "offline-external");

    // Agent opens a pending human gate
    let agent_sk = ddp::ops::load_role_key(root, "agent", None).unwrap();
    let human_pk_hex = hex_encode(&ddp::ops::load_role_pubkey(root, "human").unwrap());
    let gate_body = json!({
        "op": "submit",
        "parent_scope": start.task_scope_hash,
        "to": human_pk_hex,
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": { "instructions": "Approve GPU deployment" }
    });
    ddp::ops::append_record_locked(root, &agent_sk, &gate_body, vec![], vec![], false, false)
        .unwrap();

    // Direct local approve on compute node MUST fail because human.key is absent
    let local_fail = Command::new(bin())
        .args(["approve", root.to_str().unwrap(), "--decision", "approved"])
        .output()
        .unwrap();
    assert!(
        !local_fail.status.success(),
        "compute node without human.key must not approve locally"
    );

    // Step 1: Compute node prepares unsigned approval JSON
    let prep = Command::new(bin())
        .args([
            "approve",
            root.to_str().unwrap(),
            "--decision",
            "approved",
            "--note",
            "verified on laptop",
            "--prepare",
        ])
        .output()
        .unwrap();
    assert!(
        prep.status.success(),
        "--prepare failed: {}",
        String::from_utf8_lossy(&prep.stderr)
    );
    let prep_bytes = prep.stdout.clone();
    let mut tampered_prep: Value = serde_json::from_slice(&prep_bytes).unwrap();

    // Adversarial A: tampered body rejected by offline --sign
    tampered_prep["body"]["meta"]["gate_decision"] = json!("rejected");
    let mut bad_sign = Command::new(bin())
        .env("DDP_PASSPHRASE", passphrase)
        .args([
            "approve",
            "--sign",
            "-",
            "--key",
            laptop_human_key.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad_sign
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&serde_json::to_vec(&tampered_prep).unwrap())
        .unwrap();
    let bad_sign_out = bad_sign.wait_with_output().unwrap();
    assert!(
        !bad_sign_out.status.success(),
        "tampered body must be rejected by --sign"
    );

    // Adversarial B: wrong key rejected by offline --sign
    let wrong_key = laptop_dir.path().join("wrong.key");
    let wrong_sk = ddp::crypto::generate_keypair();
    ddp::crypto::save_key_file(&wrong_key, &wrong_sk, None).unwrap();
    let mut wrong_sign = Command::new(bin())
        .args([
            "approve",
            "--sign",
            "-",
            "--key",
            wrong_key.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wrong_sign
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&prep_bytes)
        .unwrap();
    let wrong_sign_out = wrong_sign.wait_with_output().unwrap();
    assert!(
        !wrong_sign_out.status.success(),
        "wrong signing key must be rejected"
    );

    // Step 2: Trusted laptop signs prepared approval via stdin pipe
    let mut sign_child = Command::new(bin())
        .env("DDP_PASSPHRASE", passphrase)
        .args([
            "approve",
            "--sign",
            "-",
            "--key",
            laptop_human_key.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sign_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&prep_bytes)
        .unwrap();
    let sign_out = sign_child.wait_with_output().unwrap();
    assert!(
        sign_out.status.success(),
        "--sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let signed_bytes = sign_out.stdout.clone();

    // Adversarial C: 1-byte tampered signature rejected by --apply-sig
    let mut bad_sig_val: Value = serde_json::from_slice(&signed_bytes).unwrap();
    let orig_sig = bad_sig_val["sig"].as_str().unwrap().to_string();
    let flipped = if let Some(rest) = orig_sig.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", &orig_sig[1..])
    };
    bad_sig_val["sig"] = json!(flipped);
    let mut bad_apply = Command::new(bin())
        .args(["approve", root.to_str().unwrap(), "--apply-sig", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad_apply
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&serde_json::to_vec(&bad_sig_val).unwrap())
        .unwrap();
    let bad_apply_out = bad_apply.wait_with_output().unwrap();
    assert!(
        !bad_apply_out.status.success(),
        "tampered signature must be rejected"
    );

    // Step 3: Compute node verifies and commits the genuine offline signature
    let mut apply_child = Command::new(bin())
        .args(["approve", root.to_str().unwrap(), "--apply-sig", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    apply_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&signed_bytes)
        .unwrap();
    let apply_out = apply_child.wait_with_output().unwrap();
    assert!(
        apply_out.status.success(),
        "--apply-sig failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_json: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
    assert_eq!(apply_json["ok"], true);
    assert_eq!(apply_json["mode"], "offline-external");

    // Adversarial D: Replay of the same signed approval must fail (stale head)
    let mut replay = Command::new(bin())
        .args(["approve", root.to_str().unwrap(), "--apply-sig", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    replay
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&signed_bytes)
        .unwrap();
    let replay_out = replay.wait_with_output().unwrap();
    assert!(
        !replay_out.status.success(),
        "replayed signed approval must fail with stale head"
    );

    // Full chain verification passes
    let (state, _, _) = verify_target_path(root, None, None).unwrap();
    assert_eq!(state.gates()[0].status, "approved");

    // UI --port 0 dynamically binds an ephemeral port and reports verified + offline-external
    let mut ui = Command::new(bin())
        .args(["ui", root.to_str().unwrap(), "--port", "0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr_reader = std::io::BufReader::new(ui.stderr.take().unwrap());
    let mut line = String::new();
    std::io::BufRead::read_line(&mut stderr_reader, &mut line).unwrap();
    let marker = "http://127.0.0.1:";
    let idx = line.find(marker).expect("expected listening URL in stderr");
    let port_str: String = line[idx + marker.len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let port: u16 = port_str.parse().expect("parse ephemeral port");
    assert!(port > 0);
    wait_for_port(port);

    let (hdr, body) = http_raw_bytes(
        port,
        &format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "graph hdr: {hdr}");
    let graph: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(graph["verified"], true);
    assert_eq!(graph["human_key_mode"], "offline-external");

    kill_and_wait(ui);
}

#[test]
fn ui_offline_bundle_rules_dir_fail_closed_and_verified() {
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();

    // Install external Layer 3b plugin `paper-repro` into .ddp/rules/paper-repro
    let plugin_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/paper-repro");
    let rules_dir = root.join(".ddp/rules");
    let plugin_dst = rules_dir.join("paper-repro");
    std::fs::create_dir_all(&plugin_dst).unwrap();
    for entry in std::fs::read_dir(&plugin_src).unwrap() {
        let e = entry.unwrap();
        let dst = plugin_dst.join(e.file_name());
        std::fs::copy(e.path(), &dst).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = e.metadata().unwrap().permissions().mode();
            std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(mode & 0o755)).unwrap();
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&rules_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&plugin_dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    std::fs::write(root.join("seed.txt"), b"seed input").unwrap();
    let summary = start_project(
        root,
        &["seed.txt".to_string()],
        &["paper-repro".to_string()],
        "default",
        Some("repro test"),
        None,
    )
    .unwrap();
    let (init_state, _, _) = verify_target_path(root, None, None).unwrap();
    let seed_hash = *init_state
        .seq_to_hash
        .get(&summary.registered_inputs[0].0)
        .unwrap();
    // Append one register record inside the delegation so external checker replay is triggered
    let agent_sk = ddp::ops::load_role_key(root, "agent", None).unwrap();
    let item_bytes = br#"{"targets":["T1"]}"#.to_vec();
    let item_hash = ddp::crypto::sha256(&item_bytes);
    let body = serde_json::json!({
        "op": "register",
        "scope": summary.task_scope_hash,
        "kind": "file",
        "item": {
            "name": "targets.json",
            "storage": "inline",
            "hash": ddp::crypto::hex_encode(&item_hash),
            "size": item_bytes.len(),
            "mime": "application/json"
        }
    });
    ddp::ops::append_record_locked(
        root,
        &agent_sk,
        &body,
        vec![seed_hash],
        vec![ddp::ops::ExtraBlob::Inline(item_hash, item_bytes)],
        false,
        false,
    )
    .unwrap();

    // Copy bundle into an isolated directory with NO .ddp/rules so missing --rules-dir MUST fail closed
    let offline_dir = tempfile::TempDir::new().unwrap();
    let bundle = offline_dir.path().join("audit_offline.ddp");
    ddp::layer1::export_delivery_bundle(root, &bundle).unwrap();

    // Helper to spawn `ddp ui` on ephemeral port 0
    let spawn_ui = |extra_args: &[&str]| -> (std::process::Child, u16) {
        let mut cmd = Command::new(bin());
        cmd.current_dir(offline_dir.path())
            .args(["ui", bundle.to_str().unwrap(), "--port", "0"])
            .args(extra_args)
            .env_remove("DDP_RULES_DIR")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let mut reader = std::io::BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
        let marker = "http://127.0.0.1:";
        let idx = line.find(marker).expect("listening URL in stderr");
        let port_str: String = line[idx + marker.len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let port: u16 = port_str.parse().unwrap();
        wait_for_port(port);
        (child, port)
    };

    // 1. Without --rules-dir (and without DDP_RULES_DIR): must fail-closed (500)
    let (ui_no_rules, port1) = spawn_ui(&[]);
    let (hdr1, _body1) = http_raw_bytes(
        port1,
        &format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port1}\r\nConnection: close\r\n\r\n"),
    );
    kill_and_wait(ui_no_rules);
    assert!(
        hdr1.starts_with("HTTP/1.1 500"),
        "offline bundle with external checker must fail closed without --rules-dir, got: {hdr1}"
    );

    // 2. With --rules-dir: must verify and return 200 OK with verified=true & read_only=true
    let (ui_with_rules, port2) = spawn_ui(&["--rules-dir", rules_dir.to_str().unwrap()]);
    let (hdr2, body2) = http_raw_bytes(
        port2,
        &format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nConnection: close\r\n\r\n"),
    );
    kill_and_wait(ui_with_rules);
    assert!(
        hdr2.starts_with("HTTP/1.1 200 OK"),
        "graph hdr with --rules-dir: {hdr2}"
    );
    let graph: Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!(graph["verified"], true);
    assert_eq!(graph["read_only"], true);
    assert_eq!(graph["export_mode"], "full");
}

#[test]
fn ui_local_approve_validates_decision_and_preserves_note() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let start = start_project(
        root,
        &[],
        &[],
        "default",
        Some("Approve validation test"),
        None,
    )
    .unwrap();

    let agent_sk = ddp::ops::load_role_key(root, "agent", None).unwrap();
    let human_pk_hex = hex_encode(&ddp::ops::load_role_pubkey(root, "human").unwrap());
    let gate_body = json!({
        "op": "submit",
        "parent_scope": start.task_scope_hash,
        "to": human_pk_hex,
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": { "instructions": "Approve audit signoff" }
    });
    let (_seq, gate_hash, _) =
        ddp::ops::append_record_locked(root, &agent_sk, &gate_body, vec![], vec![], false, false)
            .unwrap();
    let gate_scope = hex_encode(&gate_hash);

    let port = pick_free_port();
    let ui = spawn_ui(root, port, &[]);
    let (hdr_idx, body_idx) = http_raw_bytes(
        port,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(hdr_idx.starts_with("HTTP/1.1 200 OK"));
    let html = String::from_utf8(body_idx).unwrap();
    let tok_marker = "const TOKEN = \"";
    let tok_start = html.find(tok_marker).unwrap() + tok_marker.len();
    let tok_end = html[tok_start..].find('"').unwrap() + tok_start;
    let token = &html[tok_start..tok_end];

    let post_approve = |payload: &Value| -> (String, Value) {
        let s = serde_json::to_string(payload).unwrap();
        let req = format!(
            "POST /api/approve HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Content-Type: application/json\r\n\
             X-DDP-Token: {token}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{s}",
            s.len()
        );
        let (h, b) = http_raw_bytes(port, &req);
        let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        (h, v)
    };

    // 1. Invalid decision strings MUST be rejected with 400 and leave gate pending
    for bad in ["", "maybe", "APPROVED"] {
        let (hdr, resp) = post_approve(&json!({ "scope": gate_scope, "decision": bad }));
        assert!(
            hdr.starts_with("HTTP/1.1 400 Bad Request"),
            "bad={bad} got {hdr} {resp}"
        );
    }

    // 2. Valid decision with note MUST succeed and persist note on chain
    let (hdr, resp) = post_approve(&json!({
        "scope": gate_scope,
        "decision": "approved",
        "note": "Verified repro logs and patches"
    }));
    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "got {hdr} {resp}");
    assert_eq!(resp["ok"], true);

    kill_and_wait(ui);

    let (state, _, _) = verify_target_path(root, None, None).unwrap();
    let gates = state.gates();
    assert_eq!(gates.len(), 1);
    assert_eq!(gates[0].status, "approved");

    let conn = ddp::layer1::open_readonly(&ddp::layer1::chain_db_path(root)).unwrap();
    let recs = ddp::layer1::load_all_records(&conn).unwrap();
    let last_bytes =
        ddp::layer1::read_blob_verified(&conn, None, &recs.last().unwrap().body).unwrap();
    let last_body: Value = serde_json::from_slice(&last_bytes).unwrap();
    assert_eq!(last_body["meta"]["note"], "Verified repro logs and patches");
}

#[test]
fn obs_runtime_state_cache_external_delta_and_ui_incremental_graph() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("seed.txt"), b"delta-seed").unwrap();

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("Verify incremental RuntimeStateCache and UI graph delta"),
        None,
    )
    .unwrap();

    let port = pick_free_port();
    let ui = spawn_ui(root, port, &[]);

    let fetch_graph = || -> (String, Value, Vec<u8>) {
        let (hdr, body) = http_raw_bytes(
            port,
            &format!(
                "GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
        );
        let val: Value = serde_json::from_slice(&body).unwrap();
        (hdr, val, body)
    };

    // 1. Cold load + warm exact-hit on UI graph cache
    let (hdr1, g1, raw1) = fetch_graph();
    assert!(hdr1.starts_with("HTTP/1.1 200 OK"), "cold status: {hdr1}");
    assert_eq!(g1["nodes"].as_array().unwrap().len(), 3);
    let (hdr2, _g2, raw2) = fetch_graph();
    assert!(hdr2.starts_with("HTTP/1.1 200 OK"), "warm status: {hdr2}");
    assert_eq!(
        raw1, raw2,
        "warm hit must return identical serialized graph bytes"
    );

    // 2. External writer appends 2 records while UI server stays alive
    let agent_sk = ddp::ops::load_role_key(root, "agent", None).unwrap();
    let seed_coord = g1["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["seq"] == 2)
        .unwrap()["hash"]
        .as_str()
        .unwrap()
        .to_string();
    let mut seed_ref = [0u8; 32];
    for i in 0..32 {
        seed_ref[i] = u8::from_str_radix(&seed_coord[i * 2..i * 2 + 2], 16).unwrap();
    }
    let ori_bytes = b"orient analysis".to_vec();
    let ori_hash_bytes = ddp::crypto::sha256(&ori_bytes);
    let ori_hash = hex_encode(&ori_hash_bytes);
    let ori_body = json!({
        "op": "register",
        "scope": start.task_scope_hash,
        "kind": "orient",
        "item": { "name": "ori.txt", "hash": ori_hash, "size": ori_bytes.len(), "mime": "text/plain" },
        "meta": {}
    });
    let (seq4, ori_rec_hash, _) = ddp::ops::append_record_locked(
        root,
        &agent_sk,
        &ori_body,
        vec![seed_ref],
        vec![ddp::ops::ExtraBlob::Inline(ori_hash_bytes, ori_bytes)],
        false,
        false,
    )
    .unwrap();
    assert_eq!(seq4, 4);

    let dec_bytes = b"decision plan".to_vec();
    let dec_hash_bytes = ddp::crypto::sha256(&dec_bytes);
    let dec_hash = hex_encode(&dec_hash_bytes);
    let dec_body = json!({
        "op": "register",
        "scope": start.task_scope_hash,
        "kind": "decision",
        "item": { "name": "dec.txt", "hash": dec_hash, "size": dec_bytes.len(), "mime": "text/plain" },
        "meta": {}
    });
    let (seq5, dec_rec_hash, _) = ddp::ops::append_record_locked(
        root,
        &agent_sk,
        &dec_body,
        vec![ori_rec_hash],
        vec![ddp::ops::ExtraBlob::Inline(dec_hash_bytes, dec_bytes)],
        false,
        false,
    )
    .unwrap();
    assert_eq!(seq5, 5);

    // 3. UI server must catch up via verified forward delta (3 -> 5 nodes)
    let (hdr3, g3, _) = fetch_graph();
    assert!(hdr3.starts_with("HTTP/1.1 200 OK"), "delta status: {hdr3}");
    let nodes3 = g3["nodes"].as_array().unwrap();
    assert_eq!(
        nodes3.len(),
        5,
        "UI incremental delta must reflect both new records"
    );
    let ori_hex = hex_encode(&ori_rec_hash);
    let dec_hex = hex_encode(&dec_rec_hash);
    assert!(
        nodes3.iter().any(|n| n["hash"] == ori_hex),
        "orient node missing after delta"
    );
    assert!(
        nodes3.iter().any(|n| n["hash"] == dec_hex),
        "decision node missing after delta"
    );

    // 4. Separate external MCP subprocess appends seq 6 -> in-process RuntimeStateCache catches up on seq 7
    let mut mcp = Command::new(bin())
        .current_dir(root)
        .args(["mcp", "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp.stdin.as_mut().unwrap();
        let init_req = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
        });
        let reg_req = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "ddp_register",
                "arguments": {
                    "scope": start.task_scope_hash,
                    "kind": "orient",
                    "item": { "name": "ext.txt", "content_utf8": "from external mcp" },
                    "predecessors": [seed_coord]
                }
            }
        });
        writeln!(stdin, "{init_req}").unwrap();
        writeln!(stdin, "{reg_req}").unwrap();
    }
    let mcp_out = mcp.wait_with_output().unwrap();
    assert!(
        mcp_out.status.success(),
        "external mcp failed: {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );

    // In-process writer (whose RuntimeStateCache is still at seq 5) appends seq 7 via verified delta catch-up
    let ori2_bytes = b"after external mcp".to_vec();
    let ori2_hash_bytes = ddp::crypto::sha256(&ori2_bytes);
    let ori2_hash = hex_encode(&ori2_hash_bytes);
    let ori2_body = json!({
        "op": "register",
        "scope": start.task_scope_hash,
        "kind": "orient",
        "item": { "name": "ori2.txt", "hash": ori2_hash, "size": ori2_bytes.len(), "mime": "text/plain" },
        "meta": {}
    });
    let (seq7, _, _) = ddp::ops::append_record_locked(
        root,
        &agent_sk,
        &ori2_body,
        vec![seed_ref],
        vec![ddp::ops::ExtraBlob::Inline(ori2_hash_bytes, ori2_bytes)],
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        seq7, 7,
        "in-process RuntimeStateCache must catch up past external seq 6 to seq 7"
    );

    // UI must also catch up to all 7 nodes
    let (hdr4, g4, _) = fetch_graph();
    assert!(hdr4.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(g4["nodes"].as_array().unwrap().len(), 7);

    kill_and_wait(ui);

    // Cold offline verification must confirm all 7 records
    let (_state, recs, _) = verify_target_path(root, None, None).unwrap();
    assert_eq!(recs.len(), 7);
}

#[test]
fn obs_mcp_and_ui_graph_expose_writer_label_and_env_profile() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("seed.txt"), b"seed").unwrap();

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &[],
        "gpu-sandbox",
        Some("Identity label UI test"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);

    // 1. MCP ddp_submit must reject non-string to_label
    let sub_sk = ddp::crypto::generate_keypair();
    let sub_pk = sub_sk.verifying_key().to_bytes();
    let sub_pk_hex = hex_encode(&sub_pk);
    let bad_res = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope,
            "to": sub_pk_hex,
            "to_role": "agent",
            "to_label": 42,
            "refs": [],
            "rule": []
        }),
    );
    assert!(
        bad_res.is_err(),
        "non-string to_label must be rejected by MCP"
    );

    // 2. MCP ddp_submit with valid to_label succeeds and binds label in StateView
    let seed_seq = format!("#{}", start.registered_inputs[0].0);
    let (_, init_recs, _) = verify_target_path(root, None, None).unwrap();
    let seed_hash = init_recs
        .iter()
        .find(|r| r.seq == start.registered_inputs[0].0)
        .unwrap()
        .record_hash;
    let sub_res = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope,
            "to": sub_pk_hex,
            "to_role": "agent",
            "to_label": "sub-agent-alpha",
            "refs": [seed_seq],
            "rule": ["ooda"]
        }),
    )
    .unwrap();
    let sub_json: Value = serde_json::from_str(sub_res[0]["text"].as_str().unwrap()).unwrap();
    let sub_scope_hash = sub_json["scope"].as_str().unwrap().to_string();

    // Have sub-agent register one item so it appears as a writer node in /api/graph
    let item_bytes = b"sub-agent output".to_vec();
    let item_hash_bytes = sha256(&item_bytes);
    let item_body = json!({
        "op": "register",
        "scope": sub_scope_hash,
        "kind": "orient",
        "item": {
            "name": "sub.txt",
            "hash": hex_encode(&item_hash_bytes),
            "size": item_bytes.len(),
            "mime": "text/plain"
        },
        "meta": {}
    });
    ddp::ops::append_record_locked(
        root,
        &sub_sk,
        &item_body,
        vec![seed_hash],
        vec![ddp::ops::ExtraBlob::Inline(item_hash_bytes, item_bytes)],
        false,
        false,
    )
    .unwrap();

    // Verify StateView label directly
    let (state, _, _) = verify_target_path(root, None, None).unwrap();
    assert_eq!(state.label_of(&sub_pk), Some("sub-agent-alpha"));

    // 3. Start UI server and inspect /api/graph for writer, writer_label, env_profile
    let port = pick_free_port();
    let ui = Command::new(bin())
        .args(["ui", root.to_str().unwrap(), "--port", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(port);

    let (hdr, body) = http_raw_bytes(
        port,
        &format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    kill_and_wait(ui);

    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "unexpected hdr: {hdr}");
    let g: Value = serde_json::from_slice(&body).unwrap();
    let nodes = g["nodes"].as_array().unwrap();
    let sub_node = nodes
        .iter()
        .find(|n| n["writer"].as_str() == Some(sub_pk_hex.as_str()))
        .expect("sub-agent node must appear in /api/graph");
    assert_eq!(sub_node["writer_role"].as_str(), Some("agent"));
    assert_eq!(sub_node["writer_label"].as_str(), Some("sub-agent-alpha"));
    assert!(sub_node["env_profile"].is_null());
}
