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
    start_project(root, &["note.txt".to_string()], &[], "default", Some("blob test"), None).unwrap();

    // Insert test blobs into DB / local CAS
    let conn = open_runtime_rw(root).unwrap();
    let blobs_dir = blobs_dir_path(root);

    let png_bytes: Vec<u8> = vec![
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H', b'D', b'R',
    ];
    let png_hash = sha256(&png_bytes);
    upsert_blob_inline(&conn, &png_hash, &png_bytes).unwrap();

    let html_bytes = b"<!DOCTYPE html><html><script>alert(1)</script></html>".to_vec();
    let html_hash = sha256(&html_bytes);
    upsert_blob_inline(&conn, &html_hash, &html_bytes).unwrap();

    let svg_bytes = b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>".to_vec();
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
    assert_eq!(header_value(&hdr, "Content-Type").as_deref(), Some("image/png"));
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
    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "large text status: {hdr}");
    assert_eq!(
        header_value(&hdr, "Content-Type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(header_value(&hdr, "X-DDP-Truncated").as_deref(), Some("true"));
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
    assert!(hdr.starts_with("HTTP/1.1 400 Bad Request"), "missing pass status: {hdr}");
    assert_eq!(resp["passphrase_required"], true, "resp: {resp}");

    // 3. Wrong passphrase -> 400 + wrong_passphrase: true
    let (hdr, resp) = post_approve(&json!({
        "scope": gate_scope,
        "decision": "approved",
        "passphrase": "wrong-password"
    }));
    assert!(hdr.starts_with("HTTP/1.1 400 Bad Request"), "wrong pass status: {hdr}");
    assert_eq!(resp["wrong_passphrase"], true, "resp: {resp}");

    // 4. Correct passphrase -> 200 OK & appends valid signed decision record
    let (hdr, resp) = post_approve(&json!({
        "scope": gate_scope,
        "decision": "approved",
        "passphrase": passphrase
    }));
    assert!(hdr.starts_with("HTTP/1.1 200 OK"), "right pass status: {hdr}, resp: {resp}");
    assert_eq!(resp["ok"], true);

    kill_and_wait(ui);

    // Verify chain integrity and gate status on disk
    let (state, _, _) = verify_target_path(root, None, None).unwrap();
    let gates = state.gates();
    assert_eq!(gates.len(), 1);
    assert_eq!(gates[0].status, "approved");
}
