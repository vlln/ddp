use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use ddp::crypto::{generate_keypair, hex_encode, sha256};
use ddp::error::DdpError;
use ddp::executor::{execute_controlled, ExecRequest, OutputPolicy};
use ddp::layer1::{
    insert_record_in_tx, load_all_records, open_runtime_rw, sign_new_record, upsert_blob_inline,
};
use ddp::layer2::{parse_body_op, validate_and_apply_layer2, StateView};
use ddp::layer3::{replay_and_verify_l2_l3, RuleRegistry};
use ddp::ops::start_project;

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

fn http_raw(port: u16, req: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn setup_started_project(root: &Path) -> (String, String) {
    let input = root.join("paper.txt");
    fs::write(&input, b"seed paper content\n").unwrap();
    let start_info = start_project(
        root,
        &["paper.txt".to_string()],
        &[],
        "default",
        Some("round3 test"),
        None,
    )
    .unwrap();
    let root_scope = start_info.task_scope_hash;
    let seed_coord = start_info.registered_inputs[0].1.clone();
    (root_scope, seed_coord)
}

fn kill_and_wait(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// 1. MCP stdio JSON-RPC 2.0 protocol robustness (Dynamic · External · Temporal · Physical/Logical · Adversarial).
#[test]
fn obs_r3_1_mcp_stdio_framing_malformed_and_invalid_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (root_scope, _seed_coord) = setup_started_project(root);

    let mut child = Command::new(bin())
        .args(["mcp", "serve", "--project-root", root.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let mut read_line_json = || -> Value {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read stdout line");
        assert!(n > 0, "unexpected EOF from mcp serve");
        serde_json::from_str(line.trim()).expect("stdout line must be valid JSON-RPC")
    };

    // (a) Fragmented / partial-line delivery of `initialize`
    let init_msg = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let c1 = &init_msg[..18];
    let c2 = &init_msg[18..40];
    let c3 = &init_msg[40..];
    stdin.write_all(c1.as_bytes()).unwrap();
    stdin.flush().unwrap();
    std::thread::sleep(Duration::from_millis(25));
    stdin.write_all(c2.as_bytes()).unwrap();
    stdin.flush().unwrap();
    std::thread::sleep(Duration::from_millis(25));
    stdin.write_all(c3.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();

    let init_resp = read_line_json();
    assert_eq!(init_resp["jsonrpc"], "2.0");
    assert_eq!(init_resp["id"], 1);
    assert!(init_resp["result"]["protocolVersion"].is_string());

    // (b) Malformed JSON -> -32700 Parse error with id: null
    stdin.write_all(b"{not valid json\n").unwrap();
    stdin.flush().unwrap();
    let parse_err = read_line_json();
    assert_eq!(parse_err["id"], Value::Null);
    assert_eq!(parse_err["error"]["code"], -32700);

    // (c) Notification (no id) must produce NO response; next tools/list response must arrive immediately
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
        .unwrap();
    stdin.flush().unwrap();
    let list_resp = read_line_json();
    assert_eq!(list_resp["id"], 2, "notification must not emit a response");
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 6);

    // (d) Unknown method -> -32601 Method not found
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"foo/bar\"}\n")
        .unwrap();
    stdin.flush().unwrap();
    let meth_err = read_line_json();
    assert_eq!(meth_err["id"], 99);
    assert_eq!(meth_err["error"]["code"], -32601);

    // (e) Unknown tool -> isError: true + INVALID_INPUT
    let unk_tool = json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": { "name": "ddp_nonexistent", "arguments": {} }
    });
    writeln!(stdin, "{unk_tool}").unwrap();
    stdin.flush().unwrap();
    let tool_err = read_line_json();
    assert_eq!(tool_err["id"], 100);
    assert_eq!(tool_err["result"]["isError"], true);
    let err_txt = tool_err["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_txt.contains("INVALID_INPUT"), "got: {err_txt}");

    // (f) Invalid params for ddp_read, ddp_register, ddp_exec
    for (id, name, args) in [
        (101, "ddp_read", json!({})),
        (102, "ddp_register", json!({ "scope": root_scope })),
        (
            103,
            "ddp_exec",
            json!({ "scope": root_scope, "predecessors": [], "argv": [], "inputs": {} }),
        ),
    ] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        });
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let resp = read_line_json();
        assert_eq!(resp["id"], id);
        assert_eq!(
            resp["result"]["isError"], true,
            "{name} invalid params must error"
        );
    }

    // (g) Clean EOF without panic or hang
    drop(stdin);
    let status = child.wait().expect("wait for mcp serve EOF exit");
    let mut stderr_buf = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr_buf)
        .unwrap();
    assert!(
        status.success(),
        "mcp serve should exit 0 on EOF, got {status}, stderr={stderr_buf}"
    );
    assert!(
        !stderr_buf.contains("panicked"),
        "panic on stderr: {stderr_buf}"
    );
}

/// 2. `ddp_exec` idempotency replay vs mismatched args + sandbox path/symlink/hardlink escape guards.
#[test]
fn obs_r3_2_mcp_exec_idempotency_replay_vs_mismatch_and_sandbox_escape() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (root_scope_hex, _seed_name) = setup_started_project(root);
    let (st, _) = ddp::ops::load_verified_runtime_state(root).unwrap();
    let scope: [u8; 32] = hex_decode_32(&root_scope_hex);
    let seed: [u8; 32] = st.resolve_coord("#2").unwrap();

    // (a) Initial controlled execution with idempotency_key
    let req = ExecRequest {
        scope,
        predecessors: vec![seed],
        argv: vec!["sh".into(), "-c".into(), "cat paper.txt > out.txt".into()],
        inputs: vec![(seed, "paper.txt".into())],
        outputs: OutputPolicy::ObservedDiff,
        env_profile: None,
        env_vars: BTreeMap::new(),
        timeout_sec: 15,
        net_isolated: false,
        idempotency_key: Some("r3-exec-k1".into()),
    };
    let r1 = execute_controlled(root, req.clone()).unwrap();
    assert!(!r1.idempotent_hit);
    assert_eq!(r1.witness.exit_code, 0);

    let conn = open_runtime_rw(root).unwrap();
    let count_after_first = load_all_records(&conn).unwrap().len();
    drop(conn);

    // (b) Exact idempotency replay returns same deliver_hash/seq without appending records
    let r2 = execute_controlled(root, req.clone()).unwrap();
    assert!(r2.idempotent_hit, "identical replay must hit idempotency");
    assert_eq!(r2.deliver_hash, r1.deliver_hash);
    assert_eq!(r2.deliver_seq, r1.deliver_seq);

    let conn = open_runtime_rw(root).unwrap();
    let count_after_replay = load_all_records(&conn).unwrap().len();
    drop(conn);
    assert_eq!(
        count_after_replay, count_after_first,
        "idempotent replay must not append records"
    );

    // (c) Same idempotency_key with mismatched argv -> IdempotencyConflict
    let mut mismatch = req.clone();
    mismatch.argv = vec!["sh".into(), "-c".into(), "echo different > out.txt".into()];
    let err = execute_controlled(root, mismatch).unwrap_err();
    assert!(
        matches!(err, DdpError::IdempotencyConflict(_)),
        "expected IdempotencyConflict, got {err:?}"
    );

    // (d) Sandbox input path escape attempts rejected pre-spawn
    for bad_path in [
        "../escape.txt",
        "/etc/passwd",
        ".ddp/keys/agent.key",
        ".ddp_logs/stdout.log",
    ] {
        let bad_req = ExecRequest {
            scope,
            predecessors: vec![seed],
            argv: vec!["true".into()],
            inputs: vec![(seed, bad_path.into())],
            outputs: OutputPolicy::ObservedDiff,
            env_profile: None,
            env_vars: BTreeMap::new(),
            timeout_sec: 5,
            net_isolated: false,
            idempotency_key: Some(format!("r3-bad-{bad_path}")),
        };
        assert!(
            execute_controlled(root, bad_req).is_err(),
            "input mount path '{bad_path}' must be rejected"
        );
    }

    // (e) Output symlink escape rejected post-spawn (no record committed)
    let conn = open_runtime_rw(root).unwrap();
    let count_before_sym = load_all_records(&conn).unwrap().len();
    drop(conn);

    let sym_req = ExecRequest {
        scope,
        predecessors: vec![seed],
        argv: vec![
            "sh".into(),
            "-c".into(),
            "ln -s /etc/passwd leak.txt".into(),
        ],
        inputs: vec![(seed, "paper.txt".into())],
        outputs: OutputPolicy::ObservedDiff,
        env_profile: None,
        env_vars: BTreeMap::new(),
        timeout_sec: 10,
        net_isolated: false,
        idempotency_key: Some("r3-sym-escape".into()),
    };
    let sym_err = execute_controlled(root, sym_req).unwrap_err();
    assert!(
        sym_err.to_string().contains("symlink"),
        "expected symlink rejection, got {sym_err}"
    );

    // (f) Output hardlink rejected post-spawn (no record committed)
    let hl_req = ExecRequest {
        scope,
        predecessors: vec![seed],
        argv: vec!["sh".into(), "-c".into(), "ln paper.txt hard.txt".into()],
        inputs: vec![(seed, "paper.txt".into())],
        outputs: OutputPolicy::ObservedDiff,
        env_profile: None,
        env_vars: BTreeMap::new(),
        timeout_sec: 10,
        net_isolated: false,
        idempotency_key: Some("r3-hardlink-escape".into()),
    };
    let hl_err = execute_controlled(root, hl_req).unwrap_err();
    assert!(
        hl_err.to_string().contains("hardlink"),
        "expected hardlink rejection, got {hl_err}"
    );

    let conn = open_runtime_rw(root).unwrap();
    let count_after_escapes = load_all_records(&conn).unwrap().len();
    assert_eq!(
        count_after_escapes, count_before_sym,
        "symlink/hardlink escape attempts must not commit records"
    );
}

/// 3. UI localhost HTTP security invariants: Host DNS-rebinding, CSRF matrix, read-only enforcement, malformed HTTP.
#[test]
fn obs_r3_3_ui_host_rebinding_csrf_readonly_and_malformed_http() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_root_scope, _seed_coord) = setup_started_project(root);

    // Start runtime UI
    let port = pick_free_port();
    let ui_child = Command::new(bin())
        .args(["ui", root.to_str().unwrap(), "--port", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(port);

    // (a) DNS-rebinding & missing Host header -> 403 Forbidden
    for bad_host in [
        Some(format!("localhost.evil.com:{port}")),
        Some(format!("127.0.0.1.evil.com:{port}")),
        Some("evil.com".to_string()),
        None,
    ] {
        let req = match bad_host {
            Some(h) => format!("GET /api/graph HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n"),
            None => "GET /api/graph HTTP/1.1\r\nConnection: close\r\n\r\n".to_string(),
        };
        let resp = http_raw(port, &req);
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "Host bypass must return 403, got: {}",
            resp.lines().next().unwrap_or("")
        );
    }

    // (b) Valid localhost / 127.0.0.1 Host headers -> 200 OK
    for good_host in [format!("127.0.0.1:{port}"), format!("localhost:{port}")] {
        let resp = http_raw(
            port,
            &format!("GET /api/graph HTTP/1.1\r\nHost: {good_host}\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "valid host {good_host} failed: {resp}"
        );
    }

    // Extract CSRF token from index HTML
    let html = http_raw(
        port,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    let token = html
        .split("const TOKEN = \"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("runtime UI HTML must embed CSRF token");
    assert!(!token.is_empty());

    // (c) CSRF policy matrix on POST /api/approve
    let body = r#"{"scope":"deadbeef","decision":"approved"}"#;
    let csrf_cases: Vec<(&str, String)> = vec![
        (
            "missing token",
            format!(
                "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        ),
        (
            "empty token",
            format!(
                "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nX-DDP-Token: \r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        ),
        (
            "wrong token",
            format!(
                "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nX-DDP-Token: wrong-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        ),
        (
            "wrong origin",
            format!(
                "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nX-DDP-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        ),
        (
            "missing sec-fetch-site",
            format!(
                "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nX-DDP-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        ),
        (
            "wrong content-type",
            format!(
                "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: text/plain\r\nX-DDP-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        ),
    ];
    for (label, raw_req) in csrf_cases {
        let resp = http_raw(port, &raw_req);
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "CSRF case '{label}' must return 403, got: {}",
            resp.lines().next().unwrap_or("")
        );
    }

    // (d) Malformed HTTP request line leaves server healthy
    let _ = http_raw(port, "GARBAGE\r\n\r\n");
    let _ = http_raw(port, "");
    let alive = http_raw(
        port,
        &format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(
        alive.starts_with("HTTP/1.1 200 OK"),
        "server must remain healthy after malformed HTTP"
    );

    kill_and_wait(ui_child);

    // (e) Read-only mode strips token and rejects POST /api/approve with 403
    let ro_port = pick_free_port();
    let ro_child = Command::new(bin())
        .args([
            "ui",
            root.to_str().unwrap(),
            "--port",
            &ro_port.to_string(),
            "--read-only",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(ro_port);

    let ro_html = http_raw(
        ro_port,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{ro_port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(
        ro_html.contains("const TOKEN = \"\";"),
        "read-only UI must not embed CSRF token"
    );
    let ro_post = http_raw(
        ro_port,
        &format!(
            "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{ro_port}\r\nOrigin: http://127.0.0.1:{ro_port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(
        ro_post.starts_with("HTTP/1.1 403 Forbidden") && ro_post.contains("read-only"),
        "read-only POST /api/approve must return 403, got: {ro_post}"
    );
    kill_and_wait(ro_child);
}

/// 4. Layer 2 double-deliver on closed scope, cross-scope predecessor/ref isolation, non-existent/forward seq refs.
#[test]
fn obs_r3_4_layer2_double_deliver_cross_scope_and_forward_refs() {
    let dir = tempfile::tempdir().unwrap();
    let conn = open_runtime_rw(dir.path()).unwrap();
    let reg = RuleRegistry::new(vec![]);

    let host_sk = generate_keypair();
    let human_sk = generate_keypair();
    let agent_sk = generate_keypair();

    let host_pk = hex_encode(host_sk.verifying_key().as_bytes());
    let human_pk = hex_encode(human_sk.verifying_key().as_bytes());
    let agent_pk = hex_encode(agent_sk.verifying_key().as_bytes());

    let mut state = StateView::new();

    // #1 genesis
    let b1 = serde_json::to_vec(&json!({
        "op": "submit",
        "to": human_pk,
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": {
            "chain_id": "r3-l2-test",
            "bootstrap": { "human": human_pk, "host": host_pk, "environments": [] },
            "rule_pins": { "ooda": reg.builtin_pin("ooda").unwrap() }
        }
    }))
    .unwrap();
    let r1 = sign_new_record(1, [0u8; 32], &host_sk, sha256(&b1), vec![]).unwrap();
    let (_, op1) = parse_body_op(&b1).unwrap();
    validate_and_apply_layer2(&mut state, &r1, &op1, false, None).unwrap();
    insert_record_in_tx(&conn, &r1, &b1, Some("r3-l2-test")).unwrap();

    // #2 human registers input a.txt in #1
    let a = b"alpha";
    let ah = sha256(a);
    upsert_blob_inline(&conn, &ah, a).unwrap();
    let b2 = serde_json::to_vec(&json!({
        "op": "register",
        "scope": hex_encode(&r1.record_hash),
        "kind": "input",
        "item": { "name": "a.txt", "hash": hex_encode(&ah), "size": a.len(), "mime": "text/plain", "external": null },
        "meta": {}
    }))
    .unwrap();
    let r2 = sign_new_record(2, r1.record_hash, &human_sk, sha256(&b2), vec![]).unwrap();
    let (_, op2) = parse_body_op(&b2).unwrap();
    validate_and_apply_layer2(&mut state, &r2, &op2, false, Some((&conn, None))).unwrap();

    // #3 Scope A (rule=[]) to agent, #4 Scope B (rule=[]) to agent
    let mk_submit = |seq: i64, prev: [u8; 32], instr: &str| {
        let b = serde_json::to_vec(&json!({
            "op": "submit",
            "to": agent_pk,
            "rule": [],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
            "meta": { "to_role": "agent", "instructions": instr }
        }))
        .unwrap();
        let r = sign_new_record(seq, prev, &human_sk, sha256(&b), vec![r2.record_hash]).unwrap();
        (b, r)
    };
    let (b3, r3) = mk_submit(3, r2.record_hash, "scope A");
    let (_, op3) = parse_body_op(&b3).unwrap();
    validate_and_apply_layer2(&mut state, &r3, &op3, false, None).unwrap();

    let (b4, r4) = mk_submit(4, r3.record_hash, "scope B");
    let (_, op4) = parse_body_op(&b4).unwrap();
    validate_and_apply_layer2(&mut state, &r4, &op4, false, None).unwrap();

    // #5 agent registers a_out.txt in Scope A
    let ao = b"alpha out";
    let aoh = sha256(ao);
    upsert_blob_inline(&conn, &aoh, ao).unwrap();
    let b5 = serde_json::to_vec(&json!({
        "op": "register",
        "scope": hex_encode(&r3.record_hash),
        "kind": "file",
        "item": { "name": "a_out.txt", "hash": hex_encode(&aoh), "size": ao.len(), "mime": "text/plain", "external": null },
        "meta": {}
    }))
    .unwrap();
    let r5 = sign_new_record(
        5,
        r4.record_hash,
        &agent_sk,
        sha256(&b5),
        vec![r2.record_hash],
    )
    .unwrap();
    let (_, op5) = parse_body_op(&b5).unwrap();
    validate_and_apply_layer2(&mut state, &r5, &op5, false, Some((&conn, None))).unwrap();

    // (a) Cross-scope predecessor violation: register in Scope B referencing #5 from Scope A
    let bo = b"beta out";
    let boh = sha256(bo);
    upsert_blob_inline(&conn, &boh, bo).unwrap();
    let b_cross = serde_json::to_vec(&json!({
        "op": "register",
        "scope": hex_encode(&r4.record_hash),
        "kind": "file",
        "item": { "name": "b_out.txt", "hash": hex_encode(&boh), "size": bo.len(), "mime": "text/plain", "external": null },
        "meta": {}
    }))
    .unwrap();
    let r_cross = sign_new_record(
        6,
        r5.record_hash,
        &agent_sk,
        sha256(&b_cross),
        vec![r5.record_hash],
    )
    .unwrap();
    let (_, op_cross) = parse_body_op(&b_cross).unwrap();
    let err_cross = validate_and_apply_layer2(
        &mut state.clone(),
        &r_cross,
        &op_cross,
        false,
        Some((&conn, None)),
    )
    .unwrap_err();
    assert!(
        err_cross
            .to_string()
            .contains("does not belong to current scope"),
        "got: {err_cross}"
    );

    // (b) Cross-scope deliver violation: deliver #5 (from Scope A) in Scope B
    let b_del_b = serde_json::to_vec(&json!({
        "op": "deliver",
        "scope": hex_encode(&r4.record_hash),
        "meta": {}
    }))
    .unwrap();
    let r_del_b = sign_new_record(
        6,
        r5.record_hash,
        &agent_sk,
        sha256(&b_del_b),
        vec![r5.record_hash],
    )
    .unwrap();
    let (_, op_del_b) = parse_body_op(&b_del_b).unwrap();
    let err_del_b = validate_and_apply_layer2(&mut state.clone(), &r_del_b, &op_del_b, false, None)
        .unwrap_err();
    assert!(
        err_del_b.to_string().contains("foreign scope"),
        "got: {err_del_b}"
    );

    // (c) Non-existent / forward seq refs rejected
    assert!(
        state.resolve_coord("#999").is_err(),
        "forward/unknown #999 must fail"
    );
    let fake_ref = [0xab; 32];
    let r_fwd = sign_new_record(
        6,
        r5.record_hash,
        &agent_sk,
        sha256(&b_cross),
        vec![fake_ref],
    )
    .unwrap();
    let err_fwd = validate_and_apply_layer2(
        &mut state.clone(),
        &r_fwd,
        &op_cross,
        false,
        Some((&conn, None)),
    )
    .unwrap_err();
    assert!(
        err_fwd.to_string().contains("not visible in writer space"),
        "got: {err_fwd}"
    );

    // (d) First deliver closes Scope A
    let b6 = serde_json::to_vec(&json!({
        "op": "deliver",
        "scope": hex_encode(&r3.record_hash),
        "meta": {}
    }))
    .unwrap();
    let r6 = sign_new_record(
        6,
        r5.record_hash,
        &agent_sk,
        sha256(&b6),
        vec![r5.record_hash],
    )
    .unwrap();
    let (_, op6) = parse_body_op(&b6).unwrap();
    validate_and_apply_layer2(&mut state, &r6, &op6, false, None).unwrap();

    // (e) Double-deliver on closed Scope A -> rejected
    let r7_dup = sign_new_record(
        7,
        r6.record_hash,
        &agent_sk,
        sha256(&b6),
        vec![r5.record_hash],
    )
    .unwrap();
    let err_dup =
        validate_and_apply_layer2(&mut state.clone(), &r7_dup, &op6, false, None).unwrap_err();
    assert!(
        err_dup.to_string().contains("already closed"),
        "got: {err_dup}"
    );

    // (f) Register on closed Scope A -> rejected
    let r7_reg = sign_new_record(
        7,
        r6.record_hash,
        &agent_sk,
        sha256(&b5),
        vec![r2.record_hash],
    )
    .unwrap();
    let err_reg = validate_and_apply_layer2(
        &mut state.clone(),
        &r7_reg,
        &op5,
        false,
        Some((&conn, None)),
    )
    .unwrap_err();
    assert!(
        err_reg.to_string().contains("already closed"),
        "got: {err_reg}"
    );
}

/// 5. Layer 3b external checker failure modes: malformed JSON, missing `ok`, nonzero exit, missing exe, stderr flood.
#[test]
fn obs_r3_5_layer3b_malformed_json_nonzero_exit_missing_exe_and_stderr_flood() {
    let dir = tempfile::tempdir().unwrap();
    let plugins_dir = dir.path().join("plugins");
    fs::create_dir_all(&plugins_dir).unwrap();

    let mk_plugin = |name: &str, script: &str| -> (String, std::path::PathBuf) {
        let pdir = plugins_dir.join(name);
        fs::create_dir_all(&pdir).unwrap();
        let exe = pdir.join("checker");
        fs::write(&exe, script.as_bytes()).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let pin = hex_encode(&sha256(script.as_bytes()));
        (pin, exe)
    };

    let (pin_bad_json, _) = mk_plugin("bad_json", "#!/bin/sh\nprintf '{not json'\n");
    let (pin_no_ok, _) = mk_plugin("no_ok", "#!/bin/sh\nprintf '{\"status\":\"pass\"}'\n");
    let (pin_nonzero, _) = mk_plugin("nonzero", "#!/bin/sh\nprintf '{\"ok\":true}'\nexit 7\n");
    let (pin_missing, exe_missing) =
        mk_plugin("missing_exe", "#!/bin/sh\nprintf '{\"ok\":true}'\n");
    let (pin_stderr, _) = mk_plugin(
        "stderr_flood",
        "#!/bin/sh\ni=0\nwhile [ $i -lt 512 ]; do\n  printf '%0512d' 0 >&2\n  i=$((i+1))\ndone\nprintf '{\"ok\":true}'\n",
    );

    let reg = RuleRegistry::new(vec![plugins_dir.clone()]);

    let run_with_plugin = |pname: &str, pin: &str| {
        let d = tempfile::tempdir().unwrap();
        let conn = open_runtime_rw(d.path()).unwrap();
        let host_sk = generate_keypair();
        let human_sk = generate_keypair();
        let agent_sk = generate_keypair();
        let host_pk = hex_encode(host_sk.verifying_key().as_bytes());
        let human_pk = hex_encode(human_sk.verifying_key().as_bytes());
        let agent_pk = hex_encode(agent_sk.verifying_key().as_bytes());

        let b1 = serde_json::to_vec(&json!({
            "op": "submit",
            "to": human_pk,
            "rule": [],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
            "meta": {
                "chain_id": "r3-l3b",
                "bootstrap": { "human": human_pk, "host": host_pk, "environments": [] },
                "rule_pins": { pname: pin }
            }
        }))
        .unwrap();
        let r1 = sign_new_record(1, [0u8; 32], &host_sk, sha256(&b1), vec![]).unwrap();
        insert_record_in_tx(&conn, &r1, &b1, Some("r3-l3b")).unwrap();

        let seed = b"seed";
        let sh = sha256(seed);
        upsert_blob_inline(&conn, &sh, seed).unwrap();
        let b_seed = serde_json::to_vec(&json!({
            "op": "register",
            "scope": hex_encode(&r1.record_hash),
            "kind": "input",
            "item": { "name": "seed.txt", "hash": hex_encode(&sh), "size": seed.len(), "mime": "text/plain", "external": null },
            "meta": {}
        }))
        .unwrap();
        let r_seed =
            sign_new_record(2, r1.record_hash, &human_sk, sha256(&b_seed), vec![]).unwrap();
        insert_record_in_tx(&conn, &r_seed, &b_seed, None).unwrap();

        let b2 = serde_json::to_vec(&json!({
            "op": "submit",
            "to": agent_pk,
            "rule": [pname],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
            "meta": { "to_role": "agent" }
        }))
        .unwrap();
        let r2 = sign_new_record(
            3,
            r_seed.record_hash,
            &human_sk,
            sha256(&b2),
            vec![r_seed.record_hash],
        )
        .unwrap();
        insert_record_in_tx(&conn, &r2, &b2, None).unwrap();

        let item = b"payload";
        let ih = sha256(item);
        upsert_blob_inline(&conn, &ih, item).unwrap();
        let b3 = serde_json::to_vec(&json!({
            "op": "register",
            "scope": hex_encode(&r2.record_hash),
            "kind": "file",
            "item": { "name": "x.txt", "hash": hex_encode(&ih), "size": item.len(), "mime": "text/plain", "external": null },
            "meta": {}
        }))
        .unwrap();
        let r3 = sign_new_record(
            4,
            r2.record_hash,
            &agent_sk,
            sha256(&b3),
            vec![r_seed.record_hash],
        )
        .unwrap();
        insert_record_in_tx(&conn, &r3, &b3, None).unwrap();

        let all = load_all_records(&conn).unwrap();
        replay_and_verify_l2_l3(&all, &conn, None, &reg, Some("r3-l3b"))
    };

    // Delete missing_exe right before verifying
    fs::remove_file(&exe_missing).unwrap();

    match run_with_plugin("bad_json", &pin_bad_json).unwrap_err() {
        DdpError::Layer3 { code, .. } => assert_eq!(code, "checker_invalid_json"),
        other => panic!("expected checker_invalid_json, got {other:?}"),
    }
    match run_with_plugin("no_ok", &pin_no_ok).unwrap_err() {
        DdpError::Layer3 { code, .. } => assert_eq!(code, "checker_invalid_output"),
        other => panic!("expected checker_invalid_output, got {other:?}"),
    }
    match run_with_plugin("nonzero", &pin_nonzero).unwrap_err() {
        DdpError::Layer3 { code, .. } => assert_eq!(code, "checker_nonzero_exit"),
        other => panic!("expected checker_nonzero_exit, got {other:?}"),
    }
    match run_with_plugin("missing_exe", &pin_missing).unwrap_err() {
        DdpError::Layer3 { code, .. } => assert_eq!(code, "rule_pin_mismatch_or_missing"),
        other => panic!("expected rule_pin_mismatch_or_missing, got {other:?}"),
    }

    // Stderr flood (256 KiB) must NOT deadlock and must succeed cleanly
    let _ = run_with_plugin("stderr_flood", &pin_stderr)
        .expect("stderr flood checker should drain concurrently without deadlock");
}

fn hex_decode_32(s: &str) -> [u8; 32] {
    ddp::crypto::decode_hex32(s).unwrap()
}

#[test]
fn obs_r3_6_mcp_non_object_env_vars_and_ui_xss_413_hardening() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("paper.md"), b"hello").unwrap();
    let start = start_project(
        root,
        &["paper.md".to_string()],
        &["ooda".to_string()],
        "default",
        Some("test"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let paper_seq = format!("#{}", start.registered_inputs[0].0);

    // 1. Non-object JSON-RPC 2.0 values MUST return -32600 instead of being silently dropped
    let mut mcp = Command::new(bin())
        .args(["mcp", "serve", "--project-root", root.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp.stdin.take().unwrap();
        stdin
            .write_all(
                b"42\n[]\n\"hello\"\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\n",
            )
            .unwrap();
    }
    let out = mcp.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 3 -32600 errors + 1 tools/list response: {lines:?}"
    );
    for err_line in &lines[..3] {
        assert_eq!(
            err_line["error"]["code"], -32600,
            "expected -32600: {err_line}"
        );
        assert_eq!(err_line["id"], Value::Null);
    }
    assert_eq!(lines[3]["id"], 7);

    // 2. Non-string env_vars in MCP ddp_exec MUST return InvalidInput (not silently dropped)
    let bad_env = ddp::mcp::dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": scope,
            "predecessors": [paper_seq],
            "argv": ["true"],
            "inputs": {},
            "env_vars": { "BAD_NUM": 123 }
        }),
    );
    assert!(bad_env.is_err());
    assert!(
        bad_env
            .unwrap_err()
            .to_string()
            .contains("must be a string"),
        "expected string type error for env_vars"
    );

    // 3. UI HTML template uses zero innerHTML / inline onclick on dynamic data, and POST > 64 KiB returns 413
    let port = pick_free_port();
    let mut ui = Command::new(bin())
        .args(["ui", root.to_str().unwrap(), "--port", &port.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_port(port);

    let index_resp = http_raw(
        port,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(index_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(
        !index_resp.contains(".innerHTML"),
        "UI template must not use innerHTML sinks"
    );
    assert!(
        !index_resp.contains("onclick=\"decide("),
        "UI template must not interpolate scope into inline onclick attributes"
    );

    // Extract CSRF token from index HTML
    let tok_marker = "const TOKEN = \"";
    let tok_start = index_resp.find(tok_marker).unwrap() + tok_marker.len();
    let tok_end = index_resp[tok_start..].find('"').unwrap() + tok_start;
    let token = &index_resp[tok_start..tok_end];

    let oversize_req = format!(
        "POST /api/approve HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Origin: http://127.0.0.1:{port}\r\n\
         Sec-Fetch-Site: same-origin\r\n\
         Content-Type: application/json\r\n\
         X-DDP-Token: {token}\r\n\
         Content-Length: 70000\r\n\
         Connection: close\r\n\r\n"
    );
    let oversize_resp = http_raw(port, &oversize_req);
    assert!(
        oversize_resp.starts_with("HTTP/1.1 413 Payload Too Large"),
        "expected 413 Payload Too Large, got: {oversize_resp}"
    );

    let _ = ui.kill();
    let _ = ui.wait();
}
