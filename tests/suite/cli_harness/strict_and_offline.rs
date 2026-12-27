use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use ddp::layer1::export_delivery_bundle;
use ddp::mcp::{dispatch_tool, tool_definitions};
use ddp::ops::{start_project, verify_target_path_with_rules};
use ddp::unpack::{unpack_bundle_with_rules, UnpackScope};
use serde_json::json;

fn ddp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ddp")
}

#[test]
fn v011_offline_verify_and_unpack_with_rules_dir_and_env() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Install external Layer 3b checker under .ddp/rules/toy3b/checker
    let rules_root = root.join(".ddp/rules");
    let chk_dir = rules_root.join("toy3b");
    fs::create_dir_all(&chk_dir).unwrap();
    let chk_path = chk_dir.join("checker");
    fs::write(
        &chk_path,
        "#!/bin/sh\ncat >/dev/null\necho '{\"ok\": true}'\n",
    )
    .unwrap();
    fs::set_permissions(&chk_path, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(root.join("in.txt"), b"seed-data").unwrap();
    let start = start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string(), "toy3b".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    let in_seq = format!("#{}", start.registered_inputs[0].0);
    let scope = format!("#{}", start.task_scope_seq);

    let o = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [in_seq],
            "item": { "name": "orient.md", "content_utf8": "ok" }
        }),
    )
    .unwrap();
    let o_seq = serde_json::from_str::<serde_json::Value>(o[0]["text"].as_str().unwrap()).unwrap()
        ["seq"]
        .as_str()
        .unwrap()
        .to_string();

    let d = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "decision",
            "predecessors": [o_seq],
            "item": { "name": "decision.md", "content_utf8": "ok" }
        }),
    )
    .unwrap();
    let d_seq = serde_json::from_str::<serde_json::Value>(d[0]["text"].as_str().unwrap()).unwrap()
        ["seq"]
        .as_str()
        .unwrap()
        .to_string();

    let f = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [d_seq],
            "item": { "name": "out/result.txt", "content_utf8": "verified-42" }
        }),
    )
    .unwrap();
    let f_seq = serde_json::from_str::<serde_json::Value>(f[0]["text"].as_str().unwrap()).unwrap()
        ["seq"]
        .as_str()
        .unwrap()
        .to_string();

    let deliv = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": scope, "refs": [f_seq] }),
    )
    .unwrap();
    let deliv_seq = serde_json::from_str::<serde_json::Value>(deliv[0]["text"].as_str().unwrap())
        .unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // Export bundle to a separate directory with NO .ddp/rules
    let audit_dir = tempfile::tempdir().unwrap();
    let bundle = audit_dir.path().join("delivery.ddp");
    export_delivery_bundle(root, &bundle).unwrap();

    // 1. Without --rules-dir and without DDP_RULES_DIR: MUST Fail-Closed
    let fail_out = Command::new(ddp_bin())
        .env_remove("DDP_RULES_DIR")
        .args(["verify", bundle.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !fail_out.status.success(),
        "offline bundle without trusted rules dir must Fail-Closed"
    );

    // 2. With --rules-dir: verify and unpack both succeed
    verify_target_path_with_rules(&bundle, None, None, Some(&rules_root)).unwrap();
    let cli_ok = Command::new(ddp_bin())
        .env_remove("DDP_RULES_DIR")
        .args([
            "verify",
            "--rules-dir",
            rules_root.to_str().unwrap(),
            bundle.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_ok.status.success(),
        "ddp verify --rules-dir failed: {}",
        String::from_utf8_lossy(&cli_ok.stderr)
    );

    // 3. With DDP_RULES_DIR env: verify succeeds
    let env_ok = Command::new(ddp_bin())
        .env("DDP_RULES_DIR", &rules_root)
        .args(["verify", bundle.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        env_ok.status.success(),
        "DDP_RULES_DIR ddp verify failed: {}",
        String::from_utf8_lossy(&env_ok.stderr)
    );

    // 4. Unpack with --rules-dir extracts exact artifact
    let unpack_out = audit_dir.path().join("unpacked");
    let summary = unpack_bundle_with_rules(
        &bundle,
        &unpack_out,
        UnpackScope::Target(deliv_seq),
        false,
        Some(&rules_root),
    )
    .unwrap();
    assert_eq!(summary.files_written, 1);
    assert_eq!(
        fs::read_to_string(unpack_out.join("out/result.txt")).unwrap(),
        "verified-42"
    );
}

#[test]
fn v011_strict_mode_blocks_deliver_while_child_human_gate_pending_and_approve_note() {
    strict_deliver_gate_flow_for_agent("claude-code");
}

#[test]
fn v011_strict_mode_blocks_deliver_for_pi_harness() {
    strict_deliver_gate_flow_for_agent("pi");
}

fn strict_deliver_gate_flow_for_agent(agent: &str) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"seed").unwrap();

    // Enable strict mode via `ddp init --strict`
    let init = Command::new(ddp_bin())
        .current_dir(root)
        .args(["init", "--agent", agent, "--strict"])
        .output()
        .unwrap();
    assert!(init.status.success());
    assert!(ddp::harness::is_strict_mode_enabled(root));

    let start = start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    let in_seq = format!("#{}", start.registered_inputs[0].0);
    let scope = format!("#{}", start.task_scope_seq);

    let o = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [in_seq],
            "item": { "name": "orient.md", "content_utf8": "ok" }
        }),
    )
    .unwrap();
    let o_seq = serde_json::from_str::<serde_json::Value>(o[0]["text"].as_str().unwrap()).unwrap()
        ["seq"]
        .as_str()
        .unwrap()
        .to_string();

    let d = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "decision",
            "predecessors": [o_seq],
            "item": { "name": "decision.md", "content_utf8": "ok" }
        }),
    )
    .unwrap();
    let d_seq = serde_json::from_str::<serde_json::Value>(d[0]["text"].as_str().unwrap()).unwrap()
        ["seq"]
        .as_str()
        .unwrap()
        .to_string();

    let f = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [d_seq],
            "item": { "name": "report.txt", "content_utf8": "done" }
        }),
    )
    .unwrap();
    let f_seq = serde_json::from_str::<serde_json::Value>(f[0]["text"].as_str().unwrap()).unwrap()
        ["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // Open child human gate
    let gate = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope,
            "to": "human",
            "refs": [f_seq],
            "rule": [],
            "instructions": "Please approve report"
        }),
    )
    .unwrap();
    let gate_seq = serde_json::from_str::<serde_json::Value>(gate[0]["text"].as_str().unwrap())
        .unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // Attempting to close parent scope while child gate is pending MUST fail in strict mode
    let blocked = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": scope, "refs": [f_seq] }),
    );
    assert!(
        blocked.is_err(),
        "strict mode must refuse closing parent scope with pending child human gate"
    );
    assert!(
        blocked.unwrap_err().to_string().contains("pending"),
        "error should explain pending human gate"
    );

    // Approve gate with --note
    let app = Command::new(ddp_bin())
        .args([
            "approve",
            "--scope",
            &gate_seq,
            "--decision",
            "approved",
            "--note",
            "Looks great",
            root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        app.status.success(),
        "ddp approve --note failed: {}",
        String::from_utf8_lossy(&app.stderr)
    );

    // Now closing parent scope succeeds
    dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": scope, "refs": [f_seq] }),
    )
    .unwrap();
}

#[test]
fn v011_mcp_tool_definitions_expose_item_and_inputs_schemas() {
    let defs = tool_definitions();
    let arr = defs.as_array().unwrap();
    let reg = arr.iter().find(|t| t["name"] == "ddp_register").unwrap();
    let item_props = reg["inputSchema"]["properties"]["item"]["properties"]
        .as_object()
        .unwrap();
    assert!(item_props.contains_key("content_utf8"));
    assert!(item_props.contains_key("source_path"));
    assert!(item_props.contains_key("external"));

    let exec = arr.iter().find(|t| t["name"] == "ddp_exec").unwrap();
    let inputs_desc = exec["inputSchema"]["properties"]["inputs"]["description"]
        .as_str()
        .unwrap();
    assert!(inputs_desc.contains("predecessors"));
    assert!(inputs_desc.contains("sandbox_relpath"));
}
