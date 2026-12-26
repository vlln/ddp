use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use ddp::mcp::dispatch_tool;
use ddp::ops::start_project;
use serde_json::{json, Value};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ddp"))
}

fn call_tool(root: &Path, name: &str, args: Value) -> Value {
    let blocks = dispatch_tool(root, name, &args).expect("mcp tool should succeed");
    serde_json::from_str(blocks[0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn v021_skill_md_injects_external_checker_manifest_and_ooda_loop_tip() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // Install paper-repro plugin manifest into .ddp/rules/paper-repro
    let plugin_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/paper-repro");
    let plugin_dst = root.join(".ddp/rules/paper-repro");
    fs::create_dir_all(&plugin_dst).unwrap();
    fs::copy(plugin_src.join("checker"), plugin_dst.join("checker")).unwrap();
    fs::set_permissions(
        plugin_dst.join("checker"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::copy(
        plugin_src.join("manifest.json"),
        plugin_dst.join("manifest.json"),
    )
    .unwrap();

    let out = Command::new(bin())
        .current_dir(root)
        .args([
            "init",
            "--strict",
            "--agent",
            "claude-code",
            "--checker",
            "ooda",
            "--checker",
            "paper-repro",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ddp init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let skill_md = fs::read_to_string(root.join(".claude/skills/ddp/SKILL.md")).unwrap();
    assert!(
        skill_md.contains("## External Checker Contracts"),
        "SKILL.md should contain External Checker Contracts section"
    );
    assert!(
        skill_md.contains("paper-repro")
            && skill_md.contains("targets.json")
            && skill_md.contains("scope.json")
            && skill_md.contains("results/*.json"),
        "SKILL.md should include paper-repro manifest summary and slot_patterns:\n{skill_md}"
    );
    assert!(
        skill_md.contains("external:*") && skill_md.contains("ddp_exec"),
        "SKILL.md should document OODA ddp_exec external:* origin loop tip"
    );
}

#[test]
fn v021_mcp_list_filters_read_pagination_seq_refs_and_tex_mime() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let tex_content = "A".repeat(250);
    fs::write(root.join("paper.tex"), &tex_content).unwrap();

    let start = start_project(
        root,
        &["paper.tex".to_string()],
        &["ooda".to_string()],
        "default",
        Some("v0.2.1 UX polish test"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let tex_seq = format!("#{}", start.registered_inputs[0].0);

    // 1. Verify .tex gets text/x-tex MIME
    let initial_list = call_tool(root, "ddp_list", json!({ "scope": scope }));
    let tex_item = initial_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "paper.tex")
        .unwrap();
    assert_eq!(tex_item["mime"], "text/x-tex");

    // 2. Verify ddp_read pagination helpers (total_chars, truncated, next_offset)
    let page1 = call_tool(
        root,
        "ddp_read",
        json!({ "ref": tex_seq, "mode": "text", "offset": 0, "limit": 100 }),
    );
    assert_eq!(page1["total_chars"], 250);
    assert_eq!(page1["returned_chars"], 100);
    assert_eq!(page1["truncated"], true);
    assert_eq!(page1["next_offset"], 100);

    let page_last = call_tool(
        root,
        "ddp_read",
        json!({ "ref": tex_seq, "mode": "text", "offset": 200, "limit": 100 }),
    );
    assert_eq!(page_last["total_chars"], 250);
    assert_eq!(page_last["returned_chars"], 50);
    assert_eq!(page_last["truncated"], false);
    assert!(page_last["next_offset"].is_null());

    // 3. Orient -> Decision -> ddp_exec (verify submit_ref / deliver_ref / registered_refs)
    let orient = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope, "kind": "orient", "predecessors": [tex_seq],
            "item": { "name": "orient.md", "content_utf8": "Read paper.tex." }
        }),
    );
    let dec = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope, "kind": "decision", "predecessors": [orient["seq"]],
            "item": { "name": "dec.md", "content_utf8": "Run quick python script." }
        }),
    );
    let exec_res = call_tool(
        root,
        "ddp_exec",
        json!({
            "scope": scope,
            "predecessors": [dec["seq"]],
            "argv": ["python3", "-c", "open('out.txt','w').write('hello'); print('hi')"],
            "inputs": {},
            "outputs": ["out.txt"]
        }),
    );
    let submit_seq = exec_res["submit_seq"].as_str().unwrap();
    let deliver_seq = exec_res["deliver_seq"].as_str().unwrap();
    assert!(
        submit_seq.starts_with('#'),
        "submit_seq must be #N: {submit_seq}"
    );
    assert!(
        deliver_seq.starts_with('#'),
        "deliver_seq must be #N: {deliver_seq}"
    );
    assert!(
        exec_res.get("submit_ref").is_none(),
        "legacy submit_ref removed in 0.4.0"
    );
    assert!(
        exec_res.get("deliver_ref").is_none(),
        "legacy deliver_ref removed in 0.4.0"
    );
    assert!(
        exec_res.get("registered_refs").is_none(),
        "legacy registered_refs removed in 0.4.0"
    );
    let reg_seqs = exec_res["registered_seqs"].as_array().unwrap();
    assert!(
        reg_seqs
            .iter()
            .any(|r| r[0].as_str().unwrap().starts_with('#') && r[1] == "out.txt"),
        "registered_seqs should contain #N formatted seq for out.txt: {reg_seqs:?}"
    );

    // 4. Verify ddp_list exclude_logs=true hides .ddp_logs/* and kind filter works
    let all_items = call_tool(root, "ddp_list", json!({ "scope": scope }))["items"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        all_items
            .iter()
            .any(|i| i["name"].as_str().unwrap().starts_with(".ddp_logs/")),
        "unfiltered list should include .ddp_logs/*"
    );

    let no_logs = call_tool(
        root,
        "ddp_list",
        json!({ "scope": scope, "exclude_logs": true }),
    )["items"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        no_logs
            .iter()
            .all(|i| !i["name"].as_str().unwrap().starts_with(".ddp_logs/")),
        "exclude_logs=true must filter out .ddp_logs/*"
    );
    assert!(no_logs.len() < all_items.len());

    let only_decisions = call_tool(
        root,
        "ddp_list",
        json!({ "scope": scope, "kind": "decision" }),
    )["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(only_decisions.len(), 1);
    assert_eq!(only_decisions[0]["name"], "dec.md");

    // 5. Open a human gate and verify ddp_list(scope="gates") uses unified seq="#N" (no seq_ref)
    let gate = call_tool(
        root,
        "ddp_submit",
        json!({ "parent_scope": scope, "to": "human", "refs": [dec["seq"]], "instructions": "Review" }),
    );
    let gates = call_tool(root, "ddp_list", json!({ "scope": "gates" }));
    let g0 = &gates.as_array().unwrap()[0];
    assert_eq!(g0["seq"], gate["seq"]);
    assert!(
        g0.get("seq_ref").is_none(),
        "legacy seq_ref removed in 0.4.0"
    );
}

#[test]
fn p0_agent_first_revision_loop_and_default_unpack_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("README.md"), "# Demo\n").unwrap();

    // 1. ddp init generates SKILL.md with Delivery & Revision Discipline
    let init_out = Command::new(bin())
        .current_dir(root)
        .args(["init", "--project", "--agent", "claude", "--strict"])
        .output()
        .unwrap();
    assert!(init_out.status.success());
    let skill_md = fs::read_to_string(root.join(".claude/skills/ddp/SKILL.md")).unwrap();
    assert!(
        skill_md.contains("## Delivery & Revision Discipline")
            && skill_md.contains("Do NOT call `ddp_deliver` on a first draft"),
        "SKILL.md must instruct Agent to keep scope open across user revisions:\n{skill_md}"
    );

    // 2. ddp start + draft v1 + user-requested revision v2 inside the same open scope + final deliver
    let start = start_project(
        root,
        &["README.md".to_string()],
        &["ooda".to_string()],
        "default",
        Some("draft -> revise -> deliver"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let seed = format!("#{}", start.registered_inputs[0].0);

    let o1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [seed],
            "item": { "name": "notes/o1.md", "content_utf8": "draft plan" }
        }),
    );
    let d1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "decision",
            "predecessors": [o1["seq"]],
            "item": { "name": "notes/d1.md", "content_utf8": "produce v1" }
        }),
    );
    let v1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [d1["seq"]],
            "item": { "name": "report.md", "content_utf8": "v1 draft" }
        }),
    );

    // User asks for a revision while scope is still open
    let o2 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [o1["seq"]],
            "item": { "name": "notes/o2.md", "content_utf8": "revise v1 per user feedback" }
        }),
    );
    let d2 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "decision",
            "predecessors": [o2["seq"]],
            "item": { "name": "notes/d2.md", "content_utf8": "produce v2 final" }
        }),
    );
    let v2 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [d2["seq"]],
            "item": { "name": "report.md", "content_utf8": "v2 final approved" }
        }),
    );
    let _ = v1;

    // User confirms -> Agent calls ddp_deliver with v2
    let del = call_tool(
        root,
        "ddp_deliver",
        json!({ "scope": scope, "refs": [v2["seq"]] }),
    );
    let del_seq = del["seq"].as_str().unwrap().to_string();

    // 3. Export both --full and --targets slice, then run `ddp unpack <bundle> -o ./out` WITHOUT --target
    let full_bundle = tmp.path().join("delivery.ddp");
    let slice_bundle = tmp.path().join("slice.ddp");
    assert!(Command::new(bin())
        .args([
            "export",
            root.to_str().unwrap(),
            "--full",
            "-o",
            full_bundle.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin())
        .args([
            "export",
            root.to_str().unwrap(),
            "--targets",
            &del_seq,
            "-o",
            slice_bundle.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());

    let out_full = tmp.path().join("out_full");
    let u_full = Command::new(bin())
        .args([
            "unpack",
            full_bundle.to_str().unwrap(),
            "-o",
            out_full.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        u_full.status.success(),
        "default unpack on full bundle with deliver must succeed: {}",
        String::from_utf8_lossy(&u_full.stderr)
    );
    assert_eq!(
        fs::read_to_string(out_full.join("report.md")).unwrap(),
        "v2 final approved"
    );

    let out_slice = tmp.path().join("out_slice");
    let u_slice = Command::new(bin())
        .args([
            "unpack",
            slice_bundle.to_str().unwrap(),
            "-o",
            out_slice.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        u_slice.status.success(),
        "default unpack on sliced bundle must succeed: {}",
        String::from_utf8_lossy(&u_slice.stderr)
    );
    assert_eq!(
        fs::read_to_string(out_slice.join("report.md")).unwrap(),
        "v2 final approved"
    );
}
