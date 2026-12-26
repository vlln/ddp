//! End-to-end proof of "1 use case = 1 plugin, zero kernel edits" using `plugins/paper-repro`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{json, Value};

use ddp::layer1::export_delivery_bundle;
use ddp::mcp::dispatch_tool;
use ddp::ops::{append_record_locked, load_role_key, start_project, verify_target_path};
use ddp::unpack::{unpack_bundle, UnpackScope};

#[test]
fn paper_repro_plugin_full_workflow_zero_kernel_changes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Install `plugins/paper-repro` into project `.ddp/rules/paper-repro`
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

    fs::write(
        root.join("paper.md"),
        b"# Paper\nFigure 1 shows mean=42.0\n",
    )
    .unwrap();
    fs::write(root.join("raw.csv"), b"40\n42\n44\n").unwrap();

    let start = start_project(
        root,
        &["paper.md".to_string(), "raw.csv".to_string()],
        &["ooda".to_string(), "paper-repro".to_string()],
        "default",
        Some("Reproduce Figure 1 and Table 1"),
        None,
    )
    .unwrap();
    let paper_seq = format!("#{}", start.registered_inputs[0].0);
    let csv_seq = format!("#{}", start.registered_inputs[1].0);
    let scope = format!("#{}", start.task_scope_seq);

    // 1. Orient -> Decision -> targets.json
    let o = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope, "kind": "orient", "predecessors": [paper_seq, csv_seq],
            "item": { "name": "notes/orient.md", "content_utf8": "Identified fig1 and table1." }
        }),
    )
    .unwrap();
    let o_seq = serde_json::from_str::<Value>(o[0]["text"].as_str().unwrap()).unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    let d1 = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope, "kind": "decision", "predecessors": [o_seq],
            "item": { "name": "decisions/01.md", "content_utf8": "Record targets and scope." }
        }),
    )
    .unwrap();
    let d1_seq = serde_json::from_str::<Value>(d1[0]["text"].as_str().unwrap()).unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    let targets = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope, "kind": "file", "predecessors": [d1_seq],
            "item": {
                "name": "targets.json",
                "content_utf8": "{\"targets\": [\"fig1\", \"table1\"]}"
            }
        }),
    )
    .unwrap();
    let targets_seq = serde_json::from_str::<Value>(targets[0]["text"].as_str().unwrap()).unwrap()
        ["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Adversarial: scope.json omitting `table1` MUST be rejected with `scope_unaccounted_target`!
    let bad_scope = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope, "kind": "file", "predecessors": [d1_seq],
            "item": {
                "name": "scope.json",
                "content_utf8": "{\"included\": [\"fig1\"], \"excluded\": {}}"
            }
        }),
    );
    assert!(bad_scope.is_err());
    assert!(bad_scope
        .unwrap_err()
        .to_string()
        .contains("scope_unaccounted_target"));

    // 3. Valid scope.json accounting for both fig1 (included) and table1 (excluded)
    let sc = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope, "kind": "file", "predecessors": [d1_seq],
            "item": {
                "name": "scope.json",
                "content_utf8": "{\"included\": [\"fig1\"], \"excluded\": {\"table1\": \"requires proprietary GPU cluster\"}}"
            }
        }),
    )
    .unwrap();
    let sc_seq = serde_json::from_str::<Value>(sc[0]["text"].as_str().unwrap()).unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Attempting to deliver before results/fig1.json exists -> MUST fail (`delivery_missing_result`)
    let early_del = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": scope, "refs": [targets_seq, sc_seq] }),
    );
    assert!(early_del.is_err());
    assert!(early_del
        .unwrap_err()
        .to_string()
        .contains("delivery_missing_result"));

    // 5. Run ddp_exec to compute mean from raw.csv and emit results/fig1.json
    let exec = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": scope,
            "predecessors": [csv_seq, d1_seq],
            "argv": [
                "python3", "-c",
                "import json, os; vals=[float(x) for x in open('in/raw.csv')]; os.makedirs('results', exist_ok=True); open('results/fig1.json','w').write(json.dumps({'target_id':'fig1','mean':sum(vals)/len(vals)}))"
            ],
            "inputs": { (&csv_seq): "in/raw.csv" },
            "idempotency_key": "repro-fig1"
        }),
    )
    .unwrap();
    let exec_v: Value = serde_json::from_str(exec[0]["text"].as_str().unwrap()).unwrap();
    let fig1_seq = exec_v["registered_seqs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p[1] == "results/fig1.json")
        .map(|p| p[0].as_str().unwrap().to_string())
        .unwrap();

    // 6. Human Gate sign-off
    let gate = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope, "to": "human", "refs": [fig1_seq], "rule": [],
            "instructions": "Verify fig1 mean == 42.0"
        }),
    )
    .unwrap();
    let gate_scope = serde_json::from_str::<Value>(gate[0]["text"].as_str().unwrap()).unwrap()
        ["scope"]
        .as_str()
        .unwrap()
        .to_string();
    let human_sk = load_role_key(root, "human", None).unwrap();
    append_record_locked(
        root,
        &human_sk,
        &json!({ "op": "deliver", "scope": gate_scope, "meta": { "gate_decision": "approved" } }),
        vec![],
        vec![],
        false,
        false,
    )
    .unwrap();

    // 7. Deliver targets.json + scope.json + results/fig1.json -> PASS!
    let del = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": scope, "refs": [targets_seq, sc_seq, fig1_seq] }),
    )
    .unwrap();
    let del_v: Value = serde_json::from_str(del[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(del_v["status"], "closed");

    // 8. Export static bundle + verify runtime & offline (install trusted checker in temp HOME for offline verify)
    let bundle = root.join("paper_delivery.ddp");
    export_delivery_bundle(root, &bundle).unwrap();
    verify_target_path(root, None, None).unwrap();

    // Unpack with trusted plugin installed in HOME/.ddp/rules/paper-repro
    let fake_home = tempfile::tempdir().unwrap();
    let home_plugin = fake_home.path().join(".ddp/rules/paper-repro");
    fs::create_dir_all(&home_plugin).unwrap();
    fs::copy(plugin_src.join("checker"), home_plugin.join("checker")).unwrap();
    fs::set_permissions(
        home_plugin.join("checker"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::copy(
        plugin_src.join("manifest.json"),
        home_plugin.join("manifest.json"),
    )
    .unwrap();

    let prev_home = std::env::var("HOME").ok();
    std::env::set_var("HOME", fake_home.path());
    let out_dir = root.join("unpacked_paper");
    let unpack_res = unpack_bundle(&bundle, &out_dir, UnpackScope::Target(scope), false);
    if let Some(h) = prev_home {
        std::env::set_var("HOME", h);
    }
    let summary = unpack_res.unwrap();
    assert_eq!(summary.files_written, 3);
    let fig1_json: Value =
        serde_json::from_str(&fs::read_to_string(out_dir.join("results/fig1.json")).unwrap())
            .unwrap();
    assert_eq!(fig1_json["mean"], 42.0);
}
