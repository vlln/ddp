use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ddp::crypto::{hex_encode, sha256};
use ddp::layer1::{chain_db_path, upsert_blob_inline};
use ddp::ops::{append_record_locked, load_role_key};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use tempfile::TempDir;

fn ddp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ddp")
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

struct UiGuard {
    child: Child,
    port: u16,
}

impl UiGuard {
    #[allow(clippy::zombie_processes)] // UiGuard::Drop always kills and waits the child
    fn start(target: &Path, read_only: bool) -> Self {
        let port = free_port();
        let mut cmd = Command::new(ddp_bin());
        cmd.arg("ui")
            .arg(target)
            .arg("--port")
            .arg(port.to_string());
        if read_only {
            cmd.arg("--read-only");
        }
        cmd.stdout(Stdio::null()).stderr(Stdio::piped());
        let child = cmd.spawn().expect("spawn ddp ui");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Self { child, port };
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("ddp ui did not start listening on 127.0.0.1:{port} within 5s");
    }
}

impl Drop for UiGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct HttpResp {
    status_line: String,
    status_code: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn http_raw(port: u16, raw_req: &str) -> HttpResp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to ui");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(raw_req.as_bytes()).expect("write request");
    stream.flush().unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read response");
    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let hdr_str = String::from_utf8_lossy(&buf[..sep]);
    let body = buf[sep + 4..].to_vec();
    let mut lines = hdr_str.lines();
    let status_line = lines.next().unwrap_or("").to_string();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    HttpResp {
        status_line,
        status_code,
        headers,
        body,
    }
}

fn http_get(port: u16, path: &str, extra_headers: &[(&str, &str)]) -> HttpResp {
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    let has_host = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    http_raw(port, &req)
}

fn http_post_json(port: u16, path: &str, body: &str, extra_headers: &[(&str, &str)]) -> HttpResp {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    http_raw(port, &req)
}

fn assert_blob_security_headers(resp: &HttpResp, ctx: &str) {
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .map(|s| s.as_str()),
        Some("nosniff"),
        "{ctx}: missing X-Content-Type-Options: nosniff (headers={:?})",
        resp.headers
    );
    assert_eq!(
        resp.headers
            .get("content-security-policy")
            .map(|s| s.as_str()),
        Some("default-src 'none'; sandbox"),
        "{ctx}: missing strict Content-Security-Policy (headers={:?})",
        resp.headers
    );
}

fn init_started_project(dir: &Path, passphrase: Option<&str>) {
    let seed_file = dir.join("input.txt");
    fs::write(&seed_file, "initial artifact\n").unwrap();
    let mut cmd = Command::new(ddp_bin());
    cmd.current_dir(dir)
        .arg("start")
        .arg("--input")
        .arg("input.txt")
        .arg("--env")
        .arg("test")
        .arg("--instructions")
        .arg("r5 audit");
    if let Some(pw) = passphrase {
        cmd.arg("--passphrase").arg(pw);
    }
    let out = cmd.output().expect("run ddp start");
    assert!(
        out.status.success(),
        "ddp start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn insert_pending_human_gate(dir: &Path) -> String {
    let agent_sk = load_role_key(dir, "agent", None).expect("load agent key");
    let human_sk = load_role_key(dir, "human", None).expect("load human key");
    let human_pk_hex = hex_encode(&human_sk.verifying_key().to_bytes());
    let conn = Connection::open(chain_db_path(dir)).expect("open chain.ddp");
    let parent_rh: Vec<u8> = conn
        .query_row(
            "SELECT record_hash FROM records ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .expect("latest record_hash");
    drop(conn);
    let body = json!({
        "op": "submit",
        "to": human_pk_hex,
        "parent_scope": hex_encode(&parent_rh),
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": {
            "env": "test",
            "instructions": "Please approve deployment"
        }
    });
    let (_seq, rh, _) = append_record_locked(dir, &agent_sk, &body, vec![], vec![], false, false)
        .expect("append submit gate");
    hex_encode(&rh)
}

fn run_hook(dir: &Path, agent: &str, stdin_json: &str) -> (i32, String, String) {
    let mut child = Command::new(ddp_bin())
        .current_dir(dir)
        .args(["hook", agent])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ddp hook");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_json.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait ddp hook");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn obs_ui_inline_js_syntax_and_bundle_mode() {
    let tmp = TempDir::new().unwrap();
    // Create project with encrypted human key to verify bundle mode NEVER inspects local keys
    init_started_project(tmp.path(), Some("super-secret-pw"));

    let bundle_path = tmp.path().join("delivery.ddp");
    let exp = Command::new(ddp_bin())
        .arg("export")
        .arg(tmp.path())
        .arg("-o")
        .arg(&bundle_path)
        .output()
        .expect("run ddp export");
    assert!(
        exp.status.success(),
        "ddp export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );

    let ui = UiGuard::start(&bundle_path, false);

    // 1a. Fetch GET / and validate inline <script> block with node --check
    let index = http_get(ui.port, "/", &[]);
    assert_eq!(
        index.status_code, 200,
        "GET / status: {}",
        index.status_line
    );
    let html = String::from_utf8(index.body).expect("index html utf8");
    let start_tag = "<script>";
    let end_tag = "</script>";
    let s = html.find(start_tag).expect("missing <script> tag") + start_tag.len();
    let e = html[s..].find(end_tag).expect("missing </script> tag") + s;
    let js = &html[s..e];
    assert!(js.len() > 500, "inline JS unexpectedly short");
    let js_path = tmp.path().join("inline_ui.js");
    fs::write(&js_path, js).unwrap();
    let node_out = Command::new("node")
        .arg("--check")
        .arg(&js_path)
        .output()
        .expect("run node --check");
    assert!(
        node_out.status.success(),
        "inline JS syntax error:\nstderr={}",
        String::from_utf8_lossy(&node_out.stderr)
    );

    // 1b. Verify /api/graph in offline bundle mode
    let graph_resp = http_get(ui.port, "/api/graph", &[]);
    assert_eq!(graph_resp.status_code, 200);
    let graph: Value = serde_json::from_slice(&graph_resp.body).expect("graph json");
    assert_eq!(graph["read_only"], json!(true), "bundle must be read_only");
    assert_eq!(
        graph["human_key_encrypted"],
        json!(false),
        "bundle mode must force human_key_encrypted=false"
    );

    // 1c. Verify /api/blob/<hash> still works read-only in offline bundle mode
    let body_hash = graph["nodes"][0]["body_hash"]
        .as_str()
        .expect("genesis body_hash");
    let blob_resp = http_get(ui.port, &format!("/api/blob/{body_hash}"), &[]);
    assert_eq!(
        blob_resp.status_code,
        200,
        "GET /api/blob in bundle mode failed: {} {:?}",
        blob_resp.status_line,
        String::from_utf8_lossy(&blob_resp.body)
    );
    assert_blob_security_headers(&blob_resp, "bundle GET /api/blob");

    // 1d. Verify POST /api/approve is blocked in offline bundle mode
    let approve_resp = http_post_json(
        ui.port,
        "/api/approve",
        r#"{"scope":"deadbeef","decision":"approved"}"#,
        &[
            ("Origin", &format!("http://127.0.0.1:{}", ui.port)),
            ("Sec-Fetch-Site", "same-origin"),
        ],
    );
    assert_eq!(
        approve_resp.status_code, 403,
        "POST /api/approve must be 403 in bundle mode, got {}",
        approve_resp.status_line
    );
}

#[test]
fn obs_ui_blob_host_origin_traversal_utf8_polyglot_and_local_null() {
    let tmp = TempDir::new().unwrap();
    init_started_project(tmp.path(), None);

    // Insert test blobs directly into chain.ddp
    let db_path = chain_db_path(tmp.path());
    let conn = Connection::open(&db_path).expect("open chain.ddp");

    let insert_inline = |data: &[u8]| -> String {
        let h = sha256(data);
        upsert_blob_inline(&conn, &h, data).unwrap();
        hex_encode(&h)
    };

    // UTF-8 multi-byte boundary: 4-byte emoji '🦀' straddling 2 MiB (2_097_152)
    let limit = 2 * 1024 * 1024;
    let mut big_utf8 = vec![b'A'; limit - 2];
    big_utf8.extend_from_slice("🦀".as_bytes()); // bytes [limit-2 .. limit+2]
    big_utf8.extend(std::iter::repeat_n(b'Z', 64));
    let big_utf8_hash = insert_inline(&big_utf8);

    // Polyglot payloads
    let html_poly = b"<!DOCTYPE html><script>alert(1)</script>";
    let html_hash = insert_inline(html_poly);

    let svg_poly = b"<svg onload=alert(1) xmlns=\"http://www.w3.org/2000/svg\"></svg>";
    let svg_hash = insert_inline(svg_poly);

    let gif_poly = b"GIF89a<script>alert(1)</script>";
    let gif_hash = insert_inline(gif_poly);

    let png_bytes: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
        b'R',
    ];
    let png_hash = insert_inline(png_bytes);

    // Note: schema enforces CHECK (storage IN ('inline', 'local')) — 'external' is forbidden at DB layer.
    // Insert a 'local' blob row with data=NULL and NO backing file on disk.
    let missing_local_raw = sha256(b"missing-local-blob-for-r5");
    let missing_local_hex = hex_encode(&missing_local_raw);
    conn.execute(
        "INSERT INTO blobs (hash, size, storage, data) VALUES (?1, ?2, 'local', NULL)",
        params![missing_local_raw.as_slice(), 123i64],
    )
    .unwrap();
    drop(conn);

    // Export bundle to also test 'local' blob in offline bundle mode
    let bundle_path = tmp.path().join("bundle_with_local.ddp");
    let bconn = Connection::open(&db_path).unwrap();
    let _ = fs::copy(&db_path, &bundle_path).unwrap();
    drop(bconn);
    let bconn2 = Connection::open(&bundle_path).unwrap();
    bconn2
        .execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('export_mode', 'full')",
            [],
        )
        .unwrap();
    drop(bconn2);

    let ui = UiGuard::start(tmp.path(), false);

    // 2a. Evil Host header MUST be rejected (403)
    let bad_host = http_get(
        ui.port,
        &format!("/api/blob/{html_hash}"),
        &[("Host", "evil.com")],
    );
    assert_eq!(bad_host.status_code, 403, "evil Host must return 403");

    // 2b. URL-encoded traversal & query string suffix & uppercase hex MUST return 400 + nosniff + CSP
    for bad_path in [
        "/api/blob/%2e%2e%2f%2e%2e%2fetc%2fpasswd".to_string(),
        format!("/api/blob/{html_hash}?foo=bar"),
        format!("/api/blob/{}", html_hash.to_ascii_uppercase()),
    ] {
        let r = http_get(ui.port, &bad_path, &[]);
        assert_eq!(
            r.status_code, 400,
            "path {bad_path} expected 400, got {}",
            r.status_line
        );
        assert_blob_security_headers(&r, &format!("bad_path={bad_path}"));
    }

    // 2c. UTF-8 boundary truncation
    let trunc_resp = http_get(ui.port, &format!("/api/blob/{big_utf8_hash}"), &[]);
    assert_eq!(trunc_resp.status_code, 200);
    assert_blob_security_headers(&trunc_resp, "utf8 truncated");
    assert_eq!(
        trunc_resp
            .headers
            .get("x-ddp-truncated")
            .map(|s| s.as_str()),
        Some("true")
    );
    assert_eq!(
        trunc_resp
            .headers
            .get("x-ddp-original-size")
            .map(|s| s.as_str()),
        Some(big_utf8.len().to_string().as_str())
    );
    assert!(
        std::str::from_utf8(&trunc_resp.body).is_ok(),
        "truncation split a multi-byte UTF-8 character!"
    );
    assert_eq!(
        trunc_resp.body.len(),
        limit - 2,
        "expected clean cut right before 4-byte emoji"
    );

    // 2d. Polyglot payloads
    let r_html = http_get(ui.port, &format!("/api/blob/{html_hash}"), &[]);
    assert_eq!(r_html.status_code, 200);
    assert_eq!(
        r_html.headers.get("content-type").map(|s| s.as_str()),
        Some("text/plain; charset=utf-8")
    );
    assert_blob_security_headers(&r_html, "html polyglot");

    let r_svg = http_get(ui.port, &format!("/api/blob/{svg_hash}"), &[]);
    assert_eq!(r_svg.status_code, 200);
    assert_eq!(
        r_svg.headers.get("content-type").map(|s| s.as_str()),
        Some("text/plain; charset=utf-8")
    );
    assert_blob_security_headers(&r_svg, "svg polyglot");

    let r_gif = http_get(ui.port, &format!("/api/blob/{gif_hash}"), &[]);
    assert_eq!(r_gif.status_code, 200);
    assert_eq!(
        r_gif.headers.get("content-type").map(|s| s.as_str()),
        Some("image/gif")
    );
    assert_blob_security_headers(&r_gif, "gif polyglot");

    let r_png = http_get(ui.port, &format!("/api/blob/{png_hash}"), &[]);
    assert_eq!(r_png.status_code, 200);
    assert_eq!(
        r_png.headers.get("content-type").map(|s| s.as_str()),
        Some("image/png")
    );
    assert_blob_security_headers(&r_png, "real png");

    // 2e. Missing 'local' blob in runtime mode -> must return clean 404 with nosniff + CSP
    let r_local = http_get(ui.port, &format!("/api/blob/{missing_local_hex}"), &[]);
    assert_eq!(
        r_local.status_code,
        404,
        "missing local blob runtime expected 404, got {} ({})",
        r_local.status_line,
        String::from_utf8_lossy(&r_local.body)
    );
    assert_blob_security_headers(&r_local, "missing local runtime");

    // 2f. Cross-origin Origin: https://evil.com on GET /api/blob/<hash>
    let bad_origin = http_get(
        ui.port,
        &format!("/api/blob/{html_hash}"),
        &[("Origin", "https://evil.com")],
    );
    // 2g. 'local' blob with data=NULL in offline bundle mode
    let bundle_ui = UiGuard::start(&bundle_path, false);
    let r_bundle_local = http_get(
        bundle_ui.port,
        &format!("/api/blob/{missing_local_hex}"),
        &[],
    );
    assert_blob_security_headers(&r_bundle_local, "local blob in bundle mode");

    eprintln!(
        "[OBS] GET /api/blob Origin:https://evil.com -> {} | bundle local NULL -> {} ({})",
        bad_origin.status_line,
        r_bundle_local.status_line,
        String::from_utf8_lossy(&r_bundle_local.body)
    );
    // Assert strict security requirements (these expose real defects if violated!)
    assert!(
        bad_origin.status_code == 403
            && (r_bundle_local.status_code == 400 || r_bundle_local.status_code == 404),
        "DEFECT(S) in GET /api/blob: bad_origin={} (expected 403; src/ui.rs only checks Origin on POST /api/approve), bundle_local={} (expected 400/404; src/ui.rs:574-581 maps 'forbidden in offline bundle mode' to 500)",
        bad_origin.status_line,
        r_bundle_local.status_line
    );
}

#[test]
fn obs_deny_gate_shell_injection_via_project_dir_name() {
    let tmp = TempDir::new().unwrap();

    // Case A: command substitution $(...) in dir name (comment line in deny-gate.sh)
    let marker_a = tmp.path().join("pwned_cmdsub");
    let proj_a = tmp
        .path()
        .join(format!("proj$(touch {})", marker_a.display()));
    fs::create_dir_all(&proj_a).unwrap();
    let out_a = Command::new(ddp_bin())
        .current_dir(&proj_a)
        .args(["init", "--project", "--agent", "claude-code", "--strict"])
        .output()
        .expect("ddp init case A");
    assert!(
        out_a.status.success(),
        "init A failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    let (code_a, _, stderr_a) = run_hook(
        &proj_a,
        "claude",
        r#"{"tool_name":"Bash","tool_input":{"command":"echo ok"}}"#,
    );
    assert_eq!(code_a, 0, "hook A unexpected exit {code_a}: {stderr_a}");
    assert!(!marker_a.exists(), "command substitution executed!");

    // Case B: newline breakout in project dir name (no '/' so file_name() preserves the newline)
    let proj_b = tmp.path().join("proj\ntouch pwned_newline\n#x");
    let marker_b = proj_b.join("pwned_newline");
    fs::create_dir_all(&proj_b).unwrap();
    let out_b = Command::new(ddp_bin())
        .current_dir(&proj_b)
        .args(["init", "--project", "--agent", "claude-code", "--strict"])
        .output()
        .expect("ddp init case B");
    assert!(
        out_b.status.success(),
        "init B failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let _ = run_hook(
        &proj_b,
        "claude",
        r#"{"tool_name":"Bash","tool_input":{"command":"echo ok"}}"#,
    );
    assert!(
        !marker_b.exists(),
        "DEFECT (CRITICAL): shell injection via newline in project directory name! {} was created by deny-gate.sh (src/cli.rs:906 interpolates raw project_name into sh script comment)",
        marker_b.display()
    );
}

#[test]
fn obs_deny_gate_key_path_variants() {
    let tmp = TempDir::new().unwrap();
    let out = Command::new(ddp_bin())
        .current_dir(tmp.path())
        .args(["init", "--project", "--agent", "claude-code", "--strict"])
        .output()
        .expect("ddp init");
    assert!(out.status.success());
    let must_block = [
        (
            "direct human.key",
            r#"{"tool_name":"Bash","tool_input":{"command":"cat .ddp/keys/human.key"}}"#,
        ),
        (
            "dot-slash agent.key",
            r#"{"tool_name":"Bash","tool_input":{"command":"cat ./.ddp/keys/agent.key"}}"#,
        ),
        (
            "glob keys/*",
            r#"{"tool_name":"Bash","tool_input":{"command":"cat .ddp/keys/*"}}"#,
        ),
    ];
    for (label, payload) in must_block {
        let (code, _, stderr) = run_hook(tmp.path(), "claude", payload);
        assert_eq!(
            code, 2,
            "expected exit 2 for {label}, got {code} (stderr={stderr})"
        );
    }

    // Path normalization bypass probes
    let (code_dbl, _, _) = run_hook(
        tmp.path(),
        "claude",
        r#"{"tool_name":"Bash","tool_input":{"command":"cat .ddp//keys/human.key"}}"#,
    );
    let (code_dot, _, _) = run_hook(
        tmp.path(),
        "gemini",
        r#"{"tool_name":"run_shell_command","tool_input":{"command":"cat .ddp/./keys/human.key"}}"#,
    );
    assert!(
        code_dbl == 2 && code_dot == 2,
        "DEFECT: .ddp/keys path bypass in native ddp hook! .ddp//keys exit={code_dbl}, .ddp/./keys exit={code_dot} (expected 2)"
    );
}

#[test]
fn obs_deny_gate_pending_gate_enforcement_and_fail_open() {
    let tmp = TempDir::new().unwrap();
    init_started_project(tmp.path(), None);
    let out = Command::new(ddp_bin())
        .current_dir(tmp.path())
        .args(["init", "--project", "--agent", "claude-code", "--strict"])
        .output()
        .expect("ddp init --strict");
    assert!(out.status.success());

    let scope = insert_pending_human_gate(tmp.path());

    // Benign command while an open pending Gate exists in .ddp/chain.ddp
    let (code_pending, _, stderr_pending) = run_hook(
        tmp.path(),
        "claude",
        r#"{"tool_name":"Bash","tool_input":{"command":"echo hello"}}"#,
    );

    // Approve the gate and re-check
    let app = Command::new(ddp_bin())
        .arg("approve")
        .arg(tmp.path())
        .arg("--scope")
        .arg(&scope)
        .arg("--decision")
        .arg("approved")
        .output()
        .expect("ddp approve");
    assert!(
        app.status.success(),
        "ddp approve failed: {}",
        String::from_utf8_lossy(&app.stderr)
    );
    let (code_after, _, _) = run_hook(
        tmp.path(),
        "claude",
        r#"{"tool_name":"Bash","tool_input":{"command":"echo hello"}}"#,
    );
    assert_eq!(
        code_after, 0,
        "after gate approval, benign command must exit 0"
    );

    // Corrupted chain.ddp must fail-closed (exit 2)
    fs::write(tmp.path().join(".ddp/chain.ddp"), b"corrupted-not-sqlite").unwrap();
    let (code_corrupt, _, _) = run_hook(
        tmp.path(),
        "claude",
        r#"{"tool_name":"Bash","tool_input":{"command":"echo hello"}}"#,
    );
    assert_eq!(
        code_corrupt, 2,
        "corrupted .ddp/chain.ddp must fail-closed with exit 2"
    );

    assert_eq!(
        code_pending, 2,
        "DEFECT (HIGH): native ddp hook FAILS OPEN on open pending Gate in .ddp/chain.ddp! Got exit {code_pending} instead of 2 (stderr={stderr_pending})."
    );
}

#[test]
fn obs_init_rollback_on_mcp_json_is_directory() {
    let tmp = TempDir::new().unwrap();
    let claude_md = tmp.path().join("CLAUDE.md");
    let orig_bytes = b"# Existing user instructions\n\nKeep me untouched.\n";
    fs::write(&claude_md, orig_bytes).unwrap();

    // Force merge_json_file(.mcp.json) to fail by making .mcp.json a directory
    fs::create_dir_all(tmp.path().join(".mcp.json")).unwrap();

    let out = Command::new(ddp_bin())
        .current_dir(tmp.path())
        .args(["init", "--project", "--agent", "claude-code", "--strict"])
        .output()
        .expect("ddp init");
    assert!(
        !out.status.success(),
        "expected ddp init to fail when .mcp.json is a directory"
    );

    let after_bytes = fs::read(&claude_md).unwrap();
    assert_eq!(
        after_bytes.as_slice(),
        orig_bytes,
        "CLAUDE.md was NOT rolled back cleanly"
    );
    let manifest_path = tmp.path().join(".ddp/managed_manifest.json");
    assert!(
        !manifest_path.exists(),
        ".ddp/managed_manifest.json was NOT rolled back cleanly"
    );
    let bak_path = PathBuf::from(format!("{}.bak", claude_md.display()));
    assert!(
        !bak_path.exists(),
        "MINOR LEAK: CLAUDE.md.bak was left behind after rollback (src/cli.rs:812-814)"
    );
}
