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
    fs::set_permissions(plugin_dst.join("checker"), fs::Permissions::from_mode(0o755)).unwrap();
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
    let submit_seq = exec_res["submit_seq"].as_i64().unwrap();
    let deliver_seq = exec_res["deliver_seq"].as_i64().unwrap();
    assert_eq!(exec_res["submit_ref"], format!("#{submit_seq}"));
    assert_eq!(exec_res["deliver_ref"], format!("#{deliver_seq}"));
    let reg_refs = exec_res["registered_refs"].as_array().unwrap();
    assert!(
        reg_refs.iter().any(|r| r[0].as_str().unwrap().starts_with('#') && r[1] == "out.txt"),
        "registered_refs should contain #N formatted seq for out.txt: {reg_refs:?}"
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

    // 5. Open a human gate and verify ddp_list(scope="gates") includes seq_ref="#N"
    let gate = call_tool(
        root,
        "ddp_submit",
        json!({ "parent_scope": scope, "to": "human", "refs": [dec["seq"]], "instructions": "Review" }),
    );
    let gates = call_tool(root, "ddp_list", json!({ "scope": "gates" }));
    let g0 = &gates.as_array().unwrap()[0];
    assert_eq!(g0["seq_ref"], gate["seq"]);
}
