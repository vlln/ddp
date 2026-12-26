use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rusqlite::Connection;
use serde_json::{json, Value};

fn parse_seq(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        return n;
    }
    v.as_str()
        .expect("seq string or i64")
        .trim_start_matches('#')
        .parse()
        .expect("valid seq int")
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ddp"))
}

fn run_cli(args: &[&str], cwd: Option<&Path>) -> std::process::Output {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    cmd.output().expect("failed to run ddp binary")
}

struct McpClient {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn spawn(root: &Path) -> Self {
        let mut child = Command::new(bin())
            .args(["mcp", "serve", "--project-root"])
            .arg(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ddp mcp serve");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut c = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let _ = c.call(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "v020-test", "version": "0.2.0" }
            }),
        );
        c
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        writeln!(self.stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("valid json-rpc response")
    }

    fn tool(&mut self, name: &str, args: Value) -> Value {
        let resp = self.call("tools/call", json!({ "name": name, "arguments": args }));
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("unexpected MCP response for {name}: {resp}"));
        let parsed: Value = serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("invalid tool JSON for {name}: {e} ({text})"));
        assert!(
            resp["result"]["isError"] != Value::Bool(true),
            "MCP tool {name} returned error: {parsed}"
        );
        parsed
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn v020_causal_slice_strips_noisy_branches_and_rejected_gate_and_verifies_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("proj");
    fs::create_dir_all(&root).unwrap();
    let seed_file = root.join("dataset.txt");
    fs::write(&seed_file, "value=42\n").unwrap();

    // Start project with ooda checker and initial input dataset.txt
    let out = run_cli(
        &[
            "start",
            "--input",
            "dataset.txt",
            "--checker",
            "ooda",
            "--instructions",
            "v0.2 causal slice verification",
        ],
        Some(&root),
    );
    assert!(
        out.status.success(),
        "ddp start failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let start_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let root_scope = start_json["task_scope_hash"].as_str().unwrap().to_string();

    let mut mcp = McpClient::spawn(&root);

    // Find initial input seq via ddp_list
    let input_seq = start_json["registered_inputs"][0][0].as_i64().unwrap();

    // OODA: orient -> decision
    let orient = mcp.tool(
        "ddp_register",
        json!({
            "scope": root_scope,
            "kind": "orient",
            "predecessors": [format!("#{input_seq}")],
            "item": {
                "name": "orient.md",
                "content_utf8": "Dataset contains value=42.",
                "mime": "text/markdown"
            }
        }),
    );
    let orient_seq = parse_seq(&orient["seq"]);

    let decision = mcp.tool(
        "ddp_register",
        json!({
            "scope": root_scope,
            "kind": "decision",
            "predecessors": [format!("#{orient_seq}")],
            "item": {
                "name": "decision.md",
                "content_utf8": "Run python script to parse dataset.txt and emit final_metric.json.",
                "mime": "text/markdown"
            }
        }),
    );
    let decision_seq = parse_seq(&decision["seq"]);

    // 3 noisy exploratory ddp_exec runs producing large (64 KiB) unreferenced blobs in child scopes
    for i in 0..3 {
        let _ = mcp.tool(
            "ddp_exec",
            json!({
                "scope": root_scope,
                "predecessors": [format!("#{decision_seq}")],
                "argv": [
                    "python3",
                    "-c",
                    format!("open('noise_{i}.bin','wb').write(bytes([65+{i}])*65536)")
                ],
                "inputs": {},
                "outputs": [format!("noise_{i}.bin")]
            }),
        );
    }

    // Real experiment exec producing the kept artifact
    let real_exec = mcp.tool(
        "ddp_exec",
        json!({
            "scope": root_scope,
            "predecessors": [format!("#{decision_seq}"), format!("#{input_seq}")],
            "argv": [
                "python3",
                "-c",
                "val = open('dataset.txt').read().strip(); open('final_metric.json','w').write('{\"raw\":\"'+val+'\",\"metric\":42}\\n')"
            ],
            "inputs": { format!("#{input_seq}"): "dataset.txt" },
            "outputs": ["final_metric.json"]
        }),
    );
    let metric_seq = real_exec["registered_seqs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o[1].as_str() == Some("final_metric.json"))
        .expect("final_metric.json output")[0]
        .as_str()
        .unwrap()
        .trim_start_matches('#')
        .parse::<i64>()
        .unwrap();

    // First human gate -> REJECTED (entire child gate branch is unreferenced by final delivery)
    let gate_rej = mcp.tool(
        "ddp_submit",
        json!({
            "parent_scope": root_scope,
            "to": "human",
            "refs": [format!("#{metric_seq}")],
            "instructions": "Draft review #1 (to be rejected)"
        }),
    );
    let gate_rej_seq = parse_seq(&gate_rej["seq"]);
    let rej_out = run_cli(
        &[
            "approve",
            root.to_str().unwrap(),
            "--scope",
            &format!("#{gate_rej_seq}"),
            "--decision",
            "rejected",
            "--note",
            "needs clearer conclusion",
        ],
        None,
    );
    assert!(
        rej_out.status.success(),
        "reject failed: {}",
        String::from_utf8_lossy(&rej_out.stderr)
    );

    // Final report file referencing decision_seq + metric_seq (OODA: orient -> decision -> file)
    let orient2 = mcp.tool(
        "ddp_register",
        json!({
            "scope": root_scope,
            "kind": "orient",
            "predecessors": [format!("#{metric_seq}")],
            "item": {
                "name": "orient_final.md",
                "content_utf8": "Verified final_metric.json equals 42.",
                "mime": "text/markdown"
            }
        }),
    );
    let orient2_seq = parse_seq(&orient2["seq"]);

    let dec2 = mcp.tool(
        "ddp_register",
        json!({
            "scope": root_scope,
            "kind": "decision",
            "predecessors": [format!("#{orient2_seq}")],
            "item": {
                "name": "dec_final.md",
                "content_utf8": "Write final report.md and request human approval.",
                "mime": "text/markdown"
            }
        }),
    );
    let dec2_seq = parse_seq(&dec2["seq"]);

    let final_art = mcp.tool(
        "ddp_register",
        json!({
            "scope": root_scope,
            "kind": "file",
            "predecessors": [format!("#{dec2_seq}")],
            "item": {
                "name": "report.md",
                "content_utf8": "# Final Report\nMetric is 42.\n",
                "mime": "text/markdown"
            }
        }),
    );
    let final_art_seq = parse_seq(&final_art["seq"]);

    // Second human gate -> APPROVED
    let gate_ok = mcp.tool(
        "ddp_submit",
        json!({
            "parent_scope": root_scope,
            "to": "human",
            "refs": [format!("#{final_art_seq}")],
            "instructions": "Final approval review"
        }),
    );
    let gate_ok_seq = parse_seq(&gate_ok["seq"]);
    let ok_out = run_cli(
        &[
            "approve",
            root.to_str().unwrap(),
            "--scope",
            &format!("#{gate_ok_seq}"),
            "--decision",
            "approved",
            "--note",
            "approved for release",
        ],
        None,
    );
    assert!(
        ok_out.status.success(),
        "approve failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // Deliver root scope with final_art_seq
    let delivered = mcp.tool(
        "ddp_deliver",
        json!({
            "scope": root_scope,
            "refs": [format!("#{final_art_seq}")]
        }),
    );
    let deliver_seq = parse_seq(&delivered["seq"]);
    let deliver_hash = delivered["coord"].as_str().unwrap().to_string();
    drop(mcp);

    // Export FULL vs SLICE targeting deliver_seq
    let full_path = tmp.path().join("full.ddp");
    let slice_path = tmp.path().join("slice.ddp");

    let full_out = run_cli(
        &[
            "export",
            root.to_str().unwrap(),
            "--full",
            "-o",
            full_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        full_out.status.success(),
        "full export failed: {}",
        String::from_utf8_lossy(&full_out.stderr)
    );

    let slice_out = run_cli(
        &[
            "export",
            root.to_str().unwrap(),
            "--targets",
            &format!("#{deliver_seq}"),
            "-o",
            slice_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        slice_out.status.success(),
        "slice export failed: {}",
        String::from_utf8_lossy(&slice_out.stderr)
    );
    let slice_json: Value = serde_json::from_slice(&slice_out.stdout).unwrap();
    assert_eq!(slice_json["export_mode"], "slice");
    let kept_records = slice_json["records"].as_u64().unwrap();
    let spine_records = slice_json["spine"].as_u64().unwrap();
    assert!(
        spine_records >= 10,
        "expected >=10 stripped records (3 noisy exec branches + rejected gate), got {spine_records}"
    );
    assert_eq!(
        kept_records + spine_records,
        deliver_seq as u64,
        "records + spine must partition 1..=head_seq"
    );

    // File size check: slice.ddp must strip >=150 KB of noisy blobs vs full.ddp
    let full_size = fs::metadata(&full_path).unwrap().len();
    let slice_size = fs::metadata(&slice_path).unwrap().len();
    assert!(
        slice_size + 150_000 < full_size,
        "expected slice.ddp ({slice_size} B) to strip >=150 KB vs full.ddp ({full_size} B)"
    );

    // Offline verify full.ddp and slice.ddp with --expect-head and --expect-target
    let verify_full = run_cli(&["verify", full_path.to_str().unwrap()], None);
    assert!(verify_full.status.success());
    let vf_json: Value = serde_json::from_slice(&verify_full.stdout).unwrap();
    let true_head_hash = vf_json["head_hash"].as_str().unwrap().to_string();
    assert_eq!(vf_json["export_mode"], "full");
    assert_eq!(vf_json["spine"], 0);

    let verify_slice = run_cli(
        &[
            "verify",
            slice_path.to_str().unwrap(),
            "--expect-head",
            &true_head_hash,
            "--expect-target",
            &deliver_hash,
        ],
        None,
    );
    assert!(
        verify_slice.status.success(),
        "verify slice failed: {}",
        String::from_utf8_lossy(&verify_slice.stderr)
    );
    let vs_json: Value = serde_json::from_slice(&verify_slice.stdout).unwrap();
    assert_eq!(vs_json["ok"], true);
    assert_eq!(vs_json["export_mode"], "slice");
    assert_eq!(vs_json["records"], kept_records);
    assert_eq!(vs_json["spine"], spine_records);
    assert_eq!(vs_json["head_seq"], deliver_seq);
    assert_eq!(vs_json["head_hash"], true_head_hash);

    // Unpack final artifact from slice.ddp and verify exact content
    let unpack_dir = tmp.path().join("unpacked");
    let unpack_out = run_cli(
        &[
            "unpack",
            slice_path.to_str().unwrap(),
            "--target",
            &format!("#{deliver_seq}"),
            "-o",
            unpack_dir.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        unpack_out.status.success(),
        "unpack slice failed: {}",
        String::from_utf8_lossy(&unpack_out.stderr)
    );
    let report_bytes = fs::read_to_string(unpack_dir.join("report.md")).unwrap();
    assert_eq!(report_bytes, "# Final Report\nMetric is 42.\n");

    // Tail-in-spine check: slice an EARLIER target (#metric_seq < deliver_seq)
    // Head record (#deliver_seq) now lives in `spine`, yet verify must pass and report true head!
    let early_slice = tmp.path().join("early_slice.ddp");
    let early_out = run_cli(
        &[
            "export",
            root.to_str().unwrap(),
            "--targets",
            &format!("#{metric_seq}"),
            "-o",
            early_slice.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        early_out.status.success(),
        "early slice export failed: {}",
        String::from_utf8_lossy(&early_out.stderr)
    );
    let verify_early = run_cli(
        &[
            "verify",
            early_slice.to_str().unwrap(),
            "--expect-head",
            &true_head_hash,
        ],
        None,
    );
    assert!(
        verify_early.status.success(),
        "verify early slice (head in spine) failed: {}",
        String::from_utf8_lossy(&verify_early.stderr)
    );
    let ve_json: Value = serde_json::from_slice(&verify_early.stdout).unwrap();
    assert_eq!(ve_json["head_seq"], deliver_seq);
    assert_eq!(ve_json["head_hash"], true_head_hash);
    assert_eq!(ve_json["export_mode"], "slice");
}

#[test]
fn v020_spine_adversarial_tamper_suite_all_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("proj_tamper");
    fs::create_dir_all(&root).unwrap();

    fs::write(root.join("seed.txt"), "seed\n").unwrap();
    let out = run_cli(
        &[
            "start",
            "--input",
            "seed.txt",
            "--instructions",
            "spine tamper tests",
        ],
        Some(&root),
    );
    assert!(
        out.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let start_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let root_scope = start_json["task_scope_hash"].as_str().unwrap().to_string();
    let seed_seq = start_json["registered_inputs"][0][0].as_i64().unwrap();

    let mut mcp = McpClient::spawn(&root);
    // Create a noisy exec branch (will land in spine) + a clean final register
    let _noise = mcp.tool(
        "ddp_exec",
        json!({
            "scope": root_scope,
            "predecessors": [format!("#{seed_seq}")],
            "argv": ["python3", "-c", "open('n.txt','w').write('noise')"],
            "inputs": {},
            "outputs": ["n.txt"]
        }),
    );
    let final_reg = mcp.tool(
        "ddp_register",
        json!({
            "scope": root_scope,
            "kind": "orient",
            "predecessors": [format!("#{seed_seq}")],
            "item": { "name": "ok.txt", "content_utf8": "ok", "mime": "text/plain" }
        }),
    );
    let target_seq = parse_seq(&final_reg["seq"]);
    drop(mcp);

    let base_slice = tmp.path().join("base_slice.ddp");
    let exp = run_cli(
        &[
            "export",
            root.to_str().unwrap(),
            "--targets",
            &format!("#{target_seq}"),
            "-o",
            base_slice.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        exp.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let exp_json: Value = serde_json::from_slice(&exp.stdout).unwrap();
    assert!(exp_json["spine"].as_u64().unwrap() >= 3);

    // Sanity: base slice verifies cleanly
    assert!(run_cli(&["verify", base_slice.to_str().unwrap()], None)
        .status
        .success());

    // Case 1: Flip 1 bit in spine.record_hash -> prev discontinuity
    {
        let p = tmp.path().join("t1_flip_hash.ddp");
        fs::copy(&base_slice, &p).unwrap();
        let conn = Connection::open(&p).unwrap();
        let (seq, mut rh): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT seq, record_hash FROM spine ORDER BY seq ASC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        rh[0] ^= 0x01;
        conn.execute(
            "UPDATE spine SET record_hash = ?1 WHERE seq = ?2",
            rusqlite::params![rh, seq],
        )
        .unwrap();
        drop(conn);
        let res = run_cli(&["verify", p.to_str().unwrap()], None);
        assert!(
            !res.status.success(),
            "Case 1 (flip spine.record_hash) must fail closed"
        );
    }

    // Case 2: Delete 1 row from spine -> seq gap / head_seq mismatch
    {
        let p = tmp.path().join("t2_delete_spine.ddp");
        fs::copy(&base_slice, &p).unwrap();
        let conn = Connection::open(&p).unwrap();
        let seq: i64 = conn
            .query_row("SELECT seq FROM spine ORDER BY seq ASC LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        conn.execute("DELETE FROM spine WHERE seq = ?1", [seq])
            .unwrap();
        drop(conn);
        let res = run_cli(&["verify", p.to_str().unwrap()], None);
        assert!(
            !res.status.success(),
            "Case 2 (delete spine row) must fail closed"
        );
    }

    // Case 3: Duplicate a seq in both records and spine -> overlap forbidden
    {
        let p = tmp.path().join("t3_overlap.ddp");
        fs::copy(&base_slice, &p).unwrap();
        let conn = Connection::open(&p).unwrap();
        let (seq, rh, prev): (i64, Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT seq, record_hash, prev FROM records WHERE seq > 1 LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO spine (seq, record_hash, prev) VALUES (?1, ?2, ?3)",
            rusqlite::params![seq, rh, prev],
        )
        .unwrap();
        drop(conn);
        let res = run_cli(&["verify", p.to_str().unwrap()], None);
        assert!(
            !res.status.success(),
            "Case 3 (records ∩ spine overlap) must fail closed"
        );
    }

    // Case 4: Move #1 genesis into spine -> genesis-in-spine forbidden
    {
        let p = tmp.path().join("t4_genesis_in_spine.ddp");
        fs::copy(&base_slice, &p).unwrap();
        let conn = Connection::open(&p).unwrap();
        let (rh, prev): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT record_hash, prev FROM records WHERE seq = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        conn.execute("DELETE FROM records WHERE seq = 1", [])
            .unwrap();
        conn.execute(
            "INSERT INTO spine (seq, record_hash, prev) VALUES (1, ?1, ?2)",
            rusqlite::params![rh, prev],
        )
        .unwrap();
        drop(conn);
        let res = run_cli(&["verify", p.to_str().unwrap()], None);
        assert!(
            !res.status.success(),
            "Case 4 (genesis in spine) must fail closed"
        );
    }

    // Case 5: Set meta.export_mode = 'full' while spine is non-empty -> forbidden
    {
        let p = tmp.path().join("t5_full_with_spine.ddp");
        fs::copy(&base_slice, &p).unwrap();
        let conn = Connection::open(&p).unwrap();
        conn.execute(
            "UPDATE meta SET value = 'full' WHERE key = 'export_mode'",
            [],
        )
        .unwrap();
        drop(conn);
        let res = run_cli(&["verify", p.to_str().unwrap()], None);
        assert!(
            !res.status.success(),
            "Case 5 (export_mode=full with non-empty spine) must fail closed"
        );
    }

    // Case 6: Records row referencing a hash that exists only in spine -> stripped-ref forbidden
    {
        let p = tmp.path().join("t6_ref_into_spine.ddp");
        fs::copy(&base_slice, &p).unwrap();
        let conn = Connection::open(&p).unwrap();
        let spine_hash: Vec<u8> = conn
            .query_row(
                "SELECT record_hash FROM spine ORDER BY seq ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE records SET refs = ?1 WHERE seq = ?2",
            rusqlite::params![spine_hash, target_seq],
        )
        .unwrap();
        drop(conn);
        let res = run_cli(&["verify", p.to_str().unwrap()], None);
        assert!(
            !res.status.success(),
            "Case 6 (record ref pointing to stripped spine hash) must fail closed"
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("stripped spine") || stderr.contains("references unknown"),
            "expected stripped-spine ref error, got: {stderr}"
        );
    }
}
