use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ddp")
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn http_raw(port: u16, req: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp
}

fn wait_for_port(port: u16) {
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("port {port} did not open in time");
}

#[test]
fn blackbox_cli_mcp_stdio_and_ui_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Pre-existing user content in CLAUDE.md must survive `ddp init` and `--uninstall`
    fs::write(root.join("CLAUDE.md"), "# My Project\nKeep this line.\n").unwrap();
    fs::write(root.join("data.txt"), b"21\n").unwrap();

    // 1. CLI: ddp init --agent claude-code
    let out = Command::new(bin())
        .current_dir(root)
        .args(["init", "--agent", "claude-code", "--checker", "ooda"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let claude_md = fs::read_to_string(root.join("CLAUDE.md")).unwrap();
    assert!(claude_md.contains("Keep this line."));
    assert!(claude_md.contains("<!-- DDP:BEGIN -->"));
    let mcp_json: Value =
        serde_json::from_str(&fs::read_to_string(root.join(".mcp.json")).unwrap()).unwrap();
    assert_eq!(mcp_json["mcpServers"]["ddp"]["command"], "ddp");

    // 2. CLI: ddp start --input data.txt --checker ooda
    let out = Command::new(bin())
        .current_dir(root)
        .args([
            "start",
            "--input",
            "data.txt",
            "--checker",
            "ooda",
            "--instructions",
            "Compute 21*2",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let start_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(start_json["ok"], true);
    let task_scope = start_json["task_scope_seq"].as_str().unwrap().to_string();
    let data_seq = format!(
        "#{}",
        start_json["registered_inputs"][0][0].as_i64().unwrap()
    );

    // 3. CLI: ddp doctor
    let out = Command::new(bin())
        .current_dir(root)
        .args(["doctor"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["chain_started"], true);

    // 4. Real stdio MCP subprocess: `ddp mcp serve --project-root <root>`
    let mut mcp_child = Command::new(bin())
        .args(["mcp", "serve", "--project-root", root.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut mcp_in = mcp_child.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap());

    let mut rpc = |req: Value| -> Value {
        writeln!(mcp_in, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        mcp_in.flush().unwrap();
        let mut line = String::new();
        mcp_out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    // initialize
    let r = rpc(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    assert_eq!(r["result"]["serverInfo"]["name"], "ddp");

    // tools/list -> exact 6 atomic tools
    let r = rpc(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}));
    assert_eq!(r["result"]["tools"].as_array().unwrap().len(), 6);

    // ddp_register orient
    let r = rpc(json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params": {
            "name": "ddp_register",
            "arguments": {
                "scope": task_scope,
                "kind": "orient",
                "predecessors": [data_seq],
                "item": { "name": "notes/orient.md", "content_utf8": "Observed data.txt=21" }
            }
        }
    }));
    assert_eq!(r["result"]["isError"], false, "orient failed: {r}");
    let orient_res: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let orient_seq = orient_res["seq"].as_str().unwrap().to_string();

    // ddp_read orient
    let r = rpc(json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params": { "name": "ddp_read", "arguments": { "ref": orient_seq } }
    }));
    assert_eq!(r["result"]["isError"], false);
    let read_res: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(read_res["content"], "Observed data.txt=21");

    // ddp_register decision
    let r = rpc(json!({
        "jsonrpc":"2.0","id":5,"method":"tools/call",
        "params": {
            "name": "ddp_register",
            "arguments": {
                "scope": task_scope,
                "kind": "decision",
                "predecessors": [orient_seq],
                "item": { "name": "decisions/01.md", "content_utf8": "Run sh to double 21" }
            }
        }
    }));
    assert_eq!(r["result"]["isError"], false);
    let dec_res: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let dec_seq = dec_res["seq"].as_str().unwrap().to_string();

    // 5. CLI: ddp exec (using --decision sugar + --inputs + -- <cmd>)
    let out = Command::new(bin())
        .current_dir(root)
        .args([
            "exec",
            "--scope",
            &task_scope,
            "--predecessors",
            &data_seq,
            "--decision",
            &dec_seq,
            "--inputs",
            &format!("{data_seq}:in/data.txt"),
            "--idempotency-key",
            "cli-exec-1",
            "--",
            "sh",
            "-c",
            "val=$(cat in/data.txt); mkdir -p out; echo $((val * 2)) > out/result.txt",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ddp exec failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exec_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(exec_json["witness"]["exit_code"], 0);
    let result_seq = exec_json["registered_seqs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p[1] == "out/result.txt")
        .map(|p| format!("#{}", p[0].as_i64().unwrap()))
        .unwrap();

    // 6. MCP: ddp_submit Human Gate, then CLI: ddp approve --decision approved
    let r = rpc(json!({
        "jsonrpc":"2.0","id":6,"method":"tools/call",
        "params": {
            "name": "ddp_submit",
            "arguments": {
                "parent_scope": task_scope,
                "to": "human",
                "refs": [result_seq],
                "rule": [],
                "instructions": "Approve 42?"
            }
        }
    }));
    assert_eq!(r["result"]["isError"], false, "gate submit failed: {r}");

    let out = Command::new(bin())
        .current_dir(root)
        .args(["approve", "--decision", "approved"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "approve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let appr_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(appr_json["gate_decision"], "approved");

    // 7. MCP: ddp_deliver to close root task
    let r = rpc(json!({
        "jsonrpc":"2.0","id":7,"method":"tools/call",
        "params": {
            "name": "ddp_deliver",
            "arguments": { "scope": task_scope, "refs": [result_seq] }
        }
    }));
    assert_eq!(r["result"]["isError"], false, "deliver failed: {r}");
    drop(mcp_in);
    let mcp_status = mcp_child.wait().unwrap();
    assert!(mcp_status.success());

    // 8. CLI: ddp export -> ddp verify --expect-head -> ddp unpack --target
    let bundle_path = root.join("delivery.ddp");
    let out = Command::new(bin())
        .args([
            "export",
            root.to_str().unwrap(),
            "-o",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin())
        .args(["verify", bundle_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ver: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ver["ok"], true);
    assert_eq!(ver["mode"], "offline_bundle");
    let head_hash = ver["head_hash"].as_str().unwrap().to_string();

    // Verify with --expect-head
    let out = Command::new(bin())
        .args([
            "verify",
            bundle_path.to_str().unwrap(),
            "--expect-head",
            &head_hash,
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Unpack --target
    let unpack_dir = root.join("unpacked_cli");
    let out = Command::new(bin())
        .args([
            "unpack",
            bundle_path.to_str().unwrap(),
            "-o",
            unpack_dir.to_str().unwrap(),
            "--target",
            &task_scope,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "unpack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(unpack_dir.join("out/result.txt"))
            .unwrap()
            .trim(),
        "42"
    );

    // 9. Real HTTP / SSE / Host-whitelist / CSRF check on `ddp ui` (runtime dir)
    let port = pick_free_port();
    let mut ui_child = Command::new(bin())
        .args(["ui", root.to_str().unwrap(), "--port", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(port);

    // Host whitelist rejects evil.com
    let bad_host = http_raw(
        port,
        "GET /api/graph HTTP/1.1\r\nHost: evil.com:4321\r\n\r\n",
    );
    assert!(
        bad_host.starts_with("HTTP/1.1 403"),
        "expected 403 for bad Host, got: {bad_host}"
    );

    // Valid Host returns 200 JSON with nodes & approved gate
    let ok_graph = http_raw(
        port,
        &format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(
        ok_graph.starts_with("HTTP/1.1 200"),
        "expected 200, got: {ok_graph}"
    );
    let body_idx = ok_graph.find("\r\n\r\n").unwrap() + 4;
    let gjson: Value = serde_json::from_str(&ok_graph[body_idx..]).unwrap();
    assert_eq!(gjson["read_only"], false);
    assert_eq!(gjson["gates"][0]["status"], "approved");

    // POST /api/approve without CSRF token/Origin/Sec-Fetch-Site -> 403
    let csrf_fail = http_raw(
        port,
        &format!(
            "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert!(
        csrf_fail.starts_with("HTTP/1.1 403"),
        "expected 403 CSRF, got: {csrf_fail}"
    );

    // SSE /events streams initial head_seq
    {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(format!("GET /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
            .unwrap();
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).unwrap();
        let chunk = String::from_utf8_lossy(&buf[..n]);
        assert!(
            chunk.contains("text/event-stream"),
            "expected SSE header, got: {chunk}"
        );
    }

    let _ = ui_child.kill();
    let _ = ui_child.wait();

    // 10. `ddp ui` on offline delivery.ddp must enforce read_only=true and reject POST /api/approve
    let bport = pick_free_port();
    let mut bui_child = Command::new(bin())
        .args([
            "ui",
            bundle_path.to_str().unwrap(),
            "--port",
            &bport.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(bport);

    let bgraph = http_raw(
        bport,
        &format!("GET /api/graph HTTP/1.1\r\nHost: 127.0.0.1:{bport}\r\n\r\n"),
    );
    assert!(bgraph.starts_with("HTTP/1.1 200"));
    let bi = bgraph.find("\r\n\r\n").unwrap() + 4;
    let bgjson: Value = serde_json::from_str(&bgraph[bi..]).unwrap();
    assert_eq!(bgjson["read_only"], true);

    let bpost = http_raw(
        bport,
        &format!(
            "POST /api/approve HTTP/1.1\r\nHost: 127.0.0.1:{bport}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert!(bpost.starts_with("HTTP/1.1 403"));

    let _ = bui_child.kill();
    let _ = bui_child.wait();

    // 11. CLI: ddp init --uninstall preserves user content outside managed block
    let out = Command::new(bin())
        .current_dir(root)
        .args(["init", "--agent", "claude-code", "--uninstall"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let claude_after = fs::read_to_string(root.join("CLAUDE.md")).unwrap();
    assert!(claude_after.contains("Keep this line."));
    assert!(!claude_after.contains("<!-- DDP:BEGIN -->"));
}
