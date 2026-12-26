//! phi-metrology Round 4 Observers:
//! 5D Coordinate: Dynamic · External · Temporal · Physical/Logical · Normal/Adversarial
//! Targets:
//! - CLI lifecycle: `ddp init` / `--dry-run` / `--uninstall` / `--strict` & `ddp doctor` (Spec 04 §4.2, Spec 05 §1–2)
//! - CLI fence lifecycle: `ddp fence list` & `ddp fence resolve` after real `SIGKILL` (Spec 04 §5 #1 & #4)
//! - Multi-process concurrent OCC stress (`ddp exec` x4 + `ddp approve` x1 racing on `.ddp/chain.ddp`) (Spec 01 §3.1, Spec 05)
//! - Live UI SSE (`/events`) push/disconnect/reconnect & HTTP header/slowloris DoS bounds (Spec 05 §4)

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use ddp::layer1::VerifyMode;
use ddp::mcp::dispatch_tool;
use ddp::ops::{start_project, verify_target_path};

fn ddp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ddp"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn wait_for_port(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("UI server did not start listening on 127.0.0.1:{port} within {timeout:?}");
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_ddp(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(ddp_bin())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn ddp binary")
}

// ============================================================================
// 1. CLI init / --dry-run / --uninstall / --strict & doctor
// ============================================================================

#[test]
fn obs_r4_init_claude_and_gemini_preserve_user_keys_idempotent_and_uninstall() {
    // Claude Code adapter
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mcp_path = root.join(".mcp.json");
    let claude_md = root.join("CLAUDE.md");

    fs::write(
        &mcp_path,
        serde_json::to_string_pretty(&json!({
            "userCustomKey": "keep-me",
            "mcpServers": {
                "other": { "command": "other-mcp", "args": [] }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(&claude_md, "# My Project Rules\nKeep this line.\n").unwrap();

    // --dry-run MUST NOT modify files
    let dry = run_ddp(root, &["init", "--agent", "claude-code", "--dry-run"]);
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let before_mcp = fs::read_to_string(&mcp_path).unwrap();
    assert!(!before_mcp.contains("\"ddp\""), "dry-run mutated .mcp.json");
    let before_md = fs::read_to_string(&claude_md).unwrap();
    assert!(
        !before_md.contains("DDP:BEGIN"),
        "dry-run mutated CLAUDE.md"
    );

    // First init
    let init1 = run_ddp(root, &["init", "--agent", "claude-code"]);
    assert!(
        init1.status.success(),
        "init1 failed: {}",
        String::from_utf8_lossy(&init1.stderr)
    );
    assert!(
        root.join(".mcp.json.bak").is_file(),
        "Spec 05 §2 requires .bak backup before overwriting"
    );
    assert!(
        root.join("CLAUDE.md.bak").is_file(),
        "Spec 05 §2 requires .bak backup before overwriting"
    );

    let mcp_val: Value = serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
    assert_eq!(
        mcp_val["userCustomKey"], "keep-me",
        "user top-level key lost"
    );
    assert_eq!(
        mcp_val["mcpServers"]["other"]["command"], "other-mcp",
        "unrelated mcpServer lost"
    );
    assert_eq!(
        mcp_val["mcpServers"]["ddp"]["command"], "ddp",
        "ddp mcpServer missing"
    );

    let md1 = fs::read_to_string(&claude_md).unwrap();
    assert!(
        md1.contains("Keep this line."),
        "user content outside managed block lost"
    );
    assert_eq!(md1.matches("<!-- DDP:BEGIN -->").count(), 1);

    // Second init (idempotency)
    let init2 = run_ddp(root, &["init", "--agent", "claude-code"]);
    assert!(init2.status.success());
    let md2 = fs::read_to_string(&claude_md).unwrap();
    assert_eq!(md1, md2, "second init was not idempotent on CLAUDE.md");
    assert_eq!(
        md2.matches("<!-- DDP:BEGIN -->").count(),
        1,
        "duplicate managed block created"
    );

    // Gemini CLI adapter
    let gdir = root.join(".gemini");
    fs::create_dir_all(&gdir).unwrap();
    let g_settings = gdir.join("settings.json");
    let g_md = gdir.join("GEMINI.md");
    fs::write(
        &g_settings,
        serde_json::to_string_pretty(&json!({
            "theme": "dark",
            "mcpServers": { "existing": { "command": "foo" } }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(&g_md, "Gemini user rule.\n").unwrap();
    let g_init = run_ddp(root, &["init", "--agent", "gemini-cli"]);
    assert!(g_init.status.success());
    let g_val: Value = serde_json::from_str(&fs::read_to_string(&g_settings).unwrap()).unwrap();
    assert_eq!(g_val["theme"], "dark");
    assert_eq!(g_val["mcpServers"]["existing"]["command"], "foo");
    assert_eq!(g_val["mcpServers"]["ddp"]["command"], "ddp");
    assert!(fs::read_to_string(&g_md)
        .unwrap()
        .contains("Gemini user rule."));

    // --uninstall MUST remove DDP entries while preserving unrelated user keys
    let uninst = run_ddp(root, &["init", "--agent", "claude-code", "--uninstall"]);
    assert!(uninst.status.success());
    let md_after = fs::read_to_string(&claude_md).unwrap();
    assert!(
        !md_after.contains("DDP:BEGIN"),
        "uninstall left DDP managed block in CLAUDE.md"
    );
    assert!(
        md_after.contains("Keep this line."),
        "uninstall damaged user content in CLAUDE.md"
    );

    let mcp_after: Value = serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
    assert_eq!(
        mcp_after["userCustomKey"], "keep-me",
        "uninstall damaged user key in .mcp.json"
    );
    assert!(
        mcp_after["mcpServers"].get("ddp").is_none(),
        "DEFECT: `ddp init --agent claude-code --uninstall` left `mcpServers.ddp` in .mcp.json (only removed CLAUDE.md block)"
    );
}

#[test]
fn obs_r4_init_codex_strict_and_doctor_honesty() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let out = run_ddp(root, &["init", "--agent", "codex", "--strict"]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("soft_rule_only") && stderr.contains("strict_unsupported"),
        "expected honest strict_unsupported report for codex, got stderr: {stderr}"
    );
    let stdout: Value = serde_json::from_slice(&out.stdout).expect("codex init prints JSON config");
    assert_eq!(stdout["mcpServers"]["ddp"]["command"], "ddp");

    let doc = run_ddp(root, &["doctor", root.to_str().unwrap()]);
    assert!(doc.status.success());
    let doc_json: Value = serde_json::from_slice(&doc.stdout).expect("doctor outputs JSON");
    assert_eq!(doc_json["tcb_claim"], "dev-same-uid");
    assert_eq!(doc_json["ddp_dir_safe"], true);
    let codex_cap = doc_json["host_capabilities"]["codex_cursor_generic"]
        .as_str()
        .unwrap_or("");
    assert!(
        codex_cap.contains("soft_rule_only") && codex_cap.contains("strict_unsupported"),
        "doctor did not honestly report codex_cursor_generic capability: {doc_json}"
    );
}

#[test]
fn obs_r4_init_user_edit_outside_managed_block_vs_inside_managed_block() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let claude_md = root.join("CLAUDE.md");

    let r1 = run_ddp(root, &["init", "--agent", "claude-code"]);
    assert!(r1.status.success());

    // User adds custom note outside block AND edits inside managed block
    let original = fs::read_to_string(&claude_md).unwrap();
    let edited = format!(
        "# User Header\n\n{}",
        original.replace(
            "Active checkers:",
            "USER_CUSTOM_EDIT_INSIDE_BLOCK Active checkers:"
        )
    );
    fs::write(&claude_md, &edited).unwrap();

    // Re-run init without --force
    let r2 = run_ddp(root, &["init", "--agent", "claude-code"]);
    let after = fs::read_to_string(&claude_md).unwrap();
    assert!(
        after.contains("# User Header"),
        "content outside managed block must be preserved"
    );
    assert!(
        !r2.status.success(),
        "`ddp init` without --force MUST fail on manual edits inside the managed block"
    );
    assert!(
        after.contains("USER_CUSTOM_EDIT_INSIDE_BLOCK"),
        "manual edits inside managed block must not be overwritten without --force"
    );
}

// ============================================================================
// 2. CLI `ddp fence list` & `ddp fence resolve` (real SIGKILL)
// ============================================================================

#[test]
fn obs_r4_fence_list_resolve_after_real_sigkill() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"seed").unwrap();
    start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();

    // Spawn real `ddp exec` that sleeps, then SIGKILL it after it has registered the uncertain fence.
    let mut child = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "exec",
            "--idempotency-key",
            "crash-key-r4",
            "--",
            "/bin/sh",
            "-c",
            "sleep 30",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ddp exec");

    // Poll `ddp fence list` until the `uncertain` row appears, then SIGKILL the child
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut intent_id: Option<String> = None;
    while Instant::now() < deadline {
        let out = run_ddp(root, &["fence", "list", root.to_str().unwrap()]);
        if out.status.success() {
            let entries: Value = serde_json::from_slice(&out.stdout).unwrap_or(json!([]));
            if let Some(arr) = entries.as_array() {
                if let Some(first) = arr.iter().find(|e| e["state"] == "uncertain") {
                    intent_id = first["intent_id"].as_str().map(|s| s.to_string());
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let intent_id = intent_id.expect("uncertain fence row never appeared during live ddp exec");
    // SIGKILL the running process (kernel releases flock immediately; DB row stays 'uncertain')
    child.kill().expect("SIGKILL ddp exec");
    let _ = child.wait();

    // 1. `ddp fence list` still reports the uncertain entry
    let list_out = run_ddp(root, &["fence", "list", root.to_str().unwrap()]);
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let entry = list_json
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["intent_id"] == intent_id)
        .expect("uncertain fence missing after SIGKILL");
    assert_eq!(entry["state"], "uncertain");

    // 2. Re-running with same idempotency_key while uncertain MUST fail (FENCE_UNCERTAIN, never auto-replay)
    let retry_uncertain = run_ddp(
        root,
        &[
            "exec",
            "--idempotency-key",
            "crash-key-r4",
            "--",
            "echo",
            "must-not-run",
        ],
    );
    assert!(
        !retry_uncertain.status.success(),
        "uncertain fence must never auto-replay"
    );
    let err_u = String::from_utf8_lossy(&retry_uncertain.stderr);
    assert!(
        err_u.to_ascii_lowercase().contains("uncertain"),
        "expected FENCE_UNCERTAIN error message, got: {err_u}"
    );

    // 3. `ddp fence resolve <intent_id>` moves state to resolved
    let res_out = run_ddp(
        root,
        &[
            "fence",
            "resolve",
            &intent_id,
            "--root",
            root.to_str().unwrap(),
        ],
    );
    assert!(
        res_out.status.success(),
        "fence resolve failed: {}",
        String::from_utf8_lossy(&res_out.stderr)
    );
    let res_json: Value = serde_json::from_slice(&res_out.stdout).unwrap();
    assert_eq!(res_json["state"], "resolved");

    // 3b. Re-read persisted DB state via `ddp fence list` to confirm state actually transitioned to 'resolved'
    let list_after = run_ddp(root, &["fence", "list", root.to_str().unwrap()]);
    assert!(list_after.status.success());
    let list_after_json: Value = serde_json::from_slice(&list_after.stdout).unwrap();
    let entry_after = list_after_json
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["intent_id"] == intent_id)
        .expect("resolved fence row missing from fence list");
    assert_eq!(
        entry_after["state"], "resolved",
        "persisted fence state in SQLite did not transition to 'resolved'"
    );

    // 4. Subsequent `ddp exec` reusing the resolved idempotency_key MUST be rejected
    let retry_resolved = run_ddp(
        root,
        &[
            "exec",
            "--idempotency-key",
            "crash-key-r4",
            "--",
            "echo",
            "must-not-run-2",
        ],
    );
    assert!(
        !retry_resolved.status.success(),
        "resolved idempotency_key must be rejected and never silently re-executed"
    );
    let err_r = String::from_utf8_lossy(&retry_resolved.stderr);
    assert!(
        err_r.contains("IDEMPOTENCY_CONFLICT") || err_r.to_ascii_lowercase().contains("resolved"),
        "expected IDEMPOTENCY_CONFLICT/resolved rejection, got: {err_r}"
    );

    // 5. A fresh idempotency_key succeeds cleanly
    let fresh = run_ddp(
        root,
        &[
            "exec",
            "--idempotency-key",
            "fresh-key-r4",
            "--",
            "echo",
            "fresh-ok",
        ],
    );
    assert!(
        fresh.status.success(),
        "fresh key exec failed: {}",
        String::from_utf8_lossy(&fresh.stderr)
    );
}

// ============================================================================
// 3. Multi-Process Concurrent OCC Stress
// ============================================================================

#[test]
fn obs_r4_multiprocess_concurrent_exec_and_approve_occ() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"shared-seed").unwrap();
    let start = start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let in_seq = format!("#{}", start.registered_inputs[0].0);

    // Submit one pending human approval gate so `ddp approve` races with parallel `ddp exec` processes
    let gate_res = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope,
            "to": "human",
            "refs": [in_seq],
            "instructions": "Concurrent gate test"
        }),
    )
    .expect("submit human gate");
    let gate_text = gate_res[0]["text"].as_str().expect("mcp text block");
    let gate_json: Value = serde_json::from_str(gate_text).expect("parse gate json");
    let gate_seq = gate_json["seq"].as_str().expect("gate seq").to_string();

    // Spawn 4 parallel `ddp exec` OS processes + 1 parallel `ddp approve` OS process
    let mut children: Vec<(&str, Child)> = Vec::new();
    for i in 0..4 {
        let cmd = Command::new(ddp_bin())
            .current_dir(root)
            .args([
                "exec",
                "--scope",
                &scope,
                "--predecessors",
                &in_seq,
                "--idempotency-key",
                &format!("mp-exec-{i}"),
                "--",
                "/bin/sh",
                "-c",
                &format!("echo worker-{i} > out_{i}.txt"),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn parallel ddp exec");
        children.push(("exec", cmd));
    }
    let approve_child = Command::new(ddp_bin())
        .current_dir(root)
        .args([
            "approve",
            root.to_str().unwrap(),
            "--scope",
            &gate_seq,
            "--decision",
            "approved",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn parallel ddp approve");
    children.push(("approve", approve_child));

    for (kind, ch) in children {
        let out = ch.wait_with_output().expect("wait child");
        assert!(
            out.status.success(),
            "parallel {kind} process failed under OCC contention:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Verify full chain integrity via both Rust API and compiled CLI `ddp verify`
    let (_, recs, mode) = verify_target_path(root, None, None).unwrap();
    assert_eq!(mode, VerifyMode::RuntimeDir);
    for (idx, rec) in recs.iter().enumerate() {
        assert_eq!(rec.seq, (idx + 1) as i64, "gap detected in chain sequence");
    }

    let verify_out = run_ddp(root, &["verify", root.to_str().unwrap()]);
    assert!(
        verify_out.status.success(),
        "ddp verify failed after multi-process stress: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let vj: Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(vj["ok"], true);
    assert_eq!(vj["records"], recs.len());
}

// ============================================================================
// 4. Live UI SSE (`/events`) Disconnect/Reconnect & HTTP Header DoS
// ============================================================================

#[test]
fn obs_r4_ui_sse_push_disconnect_reconnect_and_graph() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"ui-seed").unwrap();
    let start = start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let in_seq = format!("#{}", start.registered_inputs[0].0);

    let port = free_port();
    let _ui = ChildGuard(
        Command::new(ddp_bin())
            .args(["ui", root.to_str().unwrap(), "--port", &port.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ddp ui"),
    );
    wait_for_port(port, Duration::from_secs(5));

    // Client 1: connect to /events
    let mut sse1 = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sse1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sse1.write_all(
        format!("GET /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut r1 = BufReader::new(sse1.try_clone().unwrap());
    let mut status = String::new();
    r1.read_line(&mut status).unwrap();
    assert!(status.contains("200 OK"), "unexpected SSE status: {status}");

    // Read headers until blank line, then initial data frame
    let first_data;
    loop {
        let mut line = String::new();
        r1.read_line(&mut line).unwrap();
        if line.starts_with("data:") {
            first_data = line;
            break;
        }
    }
    assert!(
        first_data.contains("head_seq"),
        "missing initial SSE head_seq: {first_data}"
    );

    // Append a new record while client 1 is connected
    dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [in_seq],
            "item": { "name": "notes/sse.md", "content_utf8": "live update" }
        }),
    )
    .unwrap();

    // Client 1 MUST receive the updated head_seq event
    let mut second_data = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let mut line = String::new();
        match r1.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) if line.starts_with("data:") => {
                second_data = line;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(
        second_data.contains("\"head_seq\":4"),
        "expected SSE push head_seq:4, got: {second_data:?}"
    );

    // Abruptly drop client 1 mid-stream
    drop(r1);
    drop(sse1);

    // Reconnect client 2 to /events AND hit /api/graph
    let mut sse2 = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sse2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    sse2.write_all(
        format!("GET /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut r2 = BufReader::new(sse2);
    let mut s2 = String::new();
    r2.read_line(&mut s2).unwrap();
    assert!(s2.contains("200 OK"), "reconnect SSE failed: {s2}");

    let mut g = TcpStream::connect(("127.0.0.1", port)).unwrap();
    g.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    g.write_all(
        format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut g_resp = String::new();
    g.read_to_string(&mut g_resp).unwrap();
    assert!(g_resp.contains("200 OK") && g_resp.contains("notes/sse.md"));
}

#[test]
fn obs_r4_ui_http_header_dos_and_slowloris_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"dos-seed").unwrap();
    start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();

    let port = free_port();
    let _ui = ChildGuard(
        Command::new(ddp_bin())
            .args(["ui", root.to_str().unwrap(), "--port", &port.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ddp ui"),
    );
    wait_for_port(port, Duration::from_secs(5));

    let mut defects: Vec<String> = Vec::new();

    // A. Oversized single header line (> 64 KiB)
    let mut big = TcpStream::connect(("127.0.0.1", port)).unwrap();
    big.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let junk = "A".repeat(128 * 1024);
    let _ = big.write_all(
        format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Junk: {junk}\r\n\r\n")
            .as_bytes(),
    );
    let mut big_resp = String::new();
    let big_res = big.read_to_string(&mut big_resp);
    let big_status = big_resp.lines().next().unwrap_or("<empty>").to_string();
    let big_rejected = match &big_res {
        Ok(0) => true,
        Ok(_) => {
            big_status.contains("431") || big_status.contains("400") || big_status.contains("413")
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
            big_status.contains("431") || big_status.contains("400") || big_status.contains("413")
        }
        Err(_) => false,
    };
    if !big_rejected {
        defects.push(format!(
            "Probe A (128 KiB header): not rejected (res={big_res:?}, status={big_status:?})"
        ));
    }

    // B. Header count flooding (500 headers)
    let mut flood = TcpStream::connect(("127.0.0.1", port)).unwrap();
    flood
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut req = format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for i in 0..500 {
        req.push_str(&format!("X-H{i}: v{i}\r\n"));
    }
    req.push_str("\r\n");
    let _ = flood.write_all(req.as_bytes());
    let mut flood_resp = String::new();
    let flood_res = flood.read_to_string(&mut flood_resp);
    let flood_status = flood_resp.lines().next().unwrap_or("<empty>").to_string();
    let flood_rejected = match &flood_res {
        Ok(0) => true,
        Ok(_) => flood_status.contains("431") || flood_status.contains("400"),
        Err(_) => false,
    };
    if !flood_rejected {
        defects.push(format!(
            "Probe B (500 headers): not rejected (res={flood_res:?}, status={flood_status:?})"
        ));
    }

    // C. Incomplete/slow HTTP request must time out instead of blocking worker thread indefinitely
    let mut slow = TcpStream::connect(("127.0.0.1", port)).unwrap();
    slow.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    slow.write_all(b"GET /api/graph HTTP/1.1\r\n").unwrap();
    slow.flush().unwrap();

    // Healthy concurrent request must still succeed immediately
    let mut ok_client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    ok_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    ok_client
        .write_all(
            format!(
                "GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mut ok_resp = String::new();
    ok_client.read_to_string(&mut ok_resp).unwrap();
    assert!(
        ok_resp.contains("200 OK"),
        "healthy request blocked by slowloris client"
    );

    let mut slow_buf = [0u8; 64];
    let slow_res = slow.read(&mut slow_buf);
    let slow_closed_or_408 = match slow_res {
        Ok(0) => true,
        Ok(n) => String::from_utf8_lossy(&slow_buf[..n]).starts_with("HTTP/1.1 408"),
        Err(_) => false,
    };
    if !slow_closed_or_408 {
        defects.push(format!(
            "Probe C (slow/incomplete request): held open past 6s without read timeout (res={slow_res:?})"
        ));
    }

    assert!(
        defects.is_empty(),
        "UI HTTP DoS defects detected:\n- {}",
        defects.join("\n- ")
    );
}
