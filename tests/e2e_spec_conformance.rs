use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use ddp::crypto::{hex_encode, sha256};
use ddp::executor::{list_fences, resolve_fence};
use ddp::layer1::{export_delivery_bundle, open_runtime_rw, VerifyMode};
use ddp::mcp::dispatch_tool;
use ddp::ops::{append_record_locked, load_role_key, start_project, verify_target_path};
use ddp::unpack::{unpack_bundle, UnpackScope};

#[test]
fn e2e_full_lifecycle_exec_gate_export_verify_unpack() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Create initial workspace input
    fs::write(root.join("data.txt"), b"21\n").unwrap();

    // 1. ddp start
    let start = start_project(
        root,
        &["data.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("Double the number in data.txt"),
        None,
    )
    .unwrap();
    assert_eq!(start.genesis_seq, 1);
    assert_eq!(start.registered_inputs.len(), 1);
    let data_seq = format!("#{}", start.registered_inputs[0].0);
    let task_scope = format!("#{}", start.task_scope_seq);

    // 2. MCP ddp_list (items + environments + gates)
    let list_blocks = dispatch_tool(root, "ddp_list", &json!({ "scope": task_scope })).unwrap();
    let list_val: serde_json::Value =
        serde_json::from_str(list_blocks[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(list_val["total"].as_u64().unwrap(), 1);

    let env_blocks = dispatch_tool(root, "ddp_list", &json!({ "scope": "environments" })).unwrap();
    let envs: serde_json::Value =
        serde_json::from_str(env_blocks[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envs.as_array().unwrap().len(), 1);
    assert_eq!(envs[0]["profile"], "default");

    // 3. Adversarial: OODA must refuse registering `file` directly from external input
    let bad_reg = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": task_scope,
            "kind": "file",
            "predecessors": [data_seq],
            "item": { "name": "out/bad.txt", "content_utf8": "cheating" }
        }),
    );
    assert!(bad_reg.is_err());
    assert_eq!(bad_reg.unwrap_err().code(), "LAYER3_REFUSAL");

    // 4. Valid OODA: orient -> decision
    let orient_blocks = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": task_scope,
            "kind": "orient",
            "predecessors": [data_seq],
            "item": { "name": "notes/orient.md", "content_utf8": "Input is 21." },
            "idempotency_key": "orient-1"
        }),
    )
    .unwrap();
    let orient_val: serde_json::Value =
        serde_json::from_str(orient_blocks[0]["text"].as_str().unwrap()).unwrap();
    let orient_seq = orient_val["seq"].as_str().unwrap().to_string();

    // Idempotent retry on register returns same seq
    let orient_retry = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": task_scope,
            "kind": "orient",
            "predecessors": [data_seq],
            "item": { "name": "notes/orient.md", "content_utf8": "Input is 21." },
            "idempotency_key": "orient-1"
        }),
    )
    .unwrap();
    let orient_retry_val: serde_json::Value =
        serde_json::from_str(orient_retry[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(orient_retry_val["idempotent_hit"], true);
    assert_eq!(orient_retry_val["seq"], orient_seq);

    let dec_blocks = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": task_scope,
            "kind": "decision",
            "predecessors": [orient_seq],
            "item": { "name": "decisions/01.md", "content_utf8": "Multiply input by 2 via sh." }
        }),
    )
    .unwrap();
    let dec_val: serde_json::Value =
        serde_json::from_str(dec_blocks[0]["text"].as_str().unwrap()).unwrap();
    let dec_seq = dec_val["seq"].as_str().unwrap().to_string();

    // 5. Controlled execution via ddp_exec (wrapper-cow)
    let exec_blocks = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": task_scope,
            "predecessors": [data_seq, dec_seq],
            "argv": ["sh", "-c", "val=$(cat in/data.txt); mkdir -p out; echo $((val * 2)) > out/answer.txt; echo done"],
            "inputs": { (&data_seq): "in/data.txt" },
            "idempotency_key": "run-1"
        }),
    )
    .unwrap();
    let exec_val: serde_json::Value =
        serde_json::from_str(exec_blocks[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(exec_val["witness"]["exit_code"], 0);
    assert_eq!(exec_val["idempotent_hit"], false);

    // Find answer.txt seq from registered_seqs
    let answer_seq = exec_val["registered_seqs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pair| pair[1] == "out/answer.txt")
        .map(|pair| format!("#{}", pair[0].as_i64().unwrap()))
        .unwrap();

    // Idempotent retry on ddp_exec returns idempotent_hit=true
    let exec_retry = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": task_scope,
            "predecessors": [data_seq, dec_seq],
            "argv": ["sh", "-c", "val=$(cat in/data.txt); mkdir -p out; echo $((val * 2)) > out/answer.txt; echo done"],
            "inputs": { (&data_seq): "in/data.txt" },
            "idempotency_key": "run-1"
        }),
    )
    .unwrap();
    let exec_retry_val: serde_json::Value =
        serde_json::from_str(exec_retry[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(exec_retry_val["idempotent_hit"], true);

    // Changed args with same idempotency_key -> IDEMPOTENCY_CONFLICT
    let exec_conflict = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": task_scope,
            "predecessors": [data_seq, dec_seq],
            "argv": ["sh", "-c", "echo different"],
            "inputs": { (&data_seq): "in/data.txt" },
            "idempotency_key": "run-1"
        }),
    );
    assert!(exec_conflict.is_err());
    assert_eq!(exec_conflict.unwrap_err().code(), "IDEMPOTENCY_CONFLICT");

    // 6. Human Gate (submit -> reject with exempt required, then submit -> approve)
    let gate_rej_blocks = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": task_scope,
            "to": "human",
            "refs": [answer_seq],
            "rule": [],
            "contract": { "outputs": ["ok/**"], "required": ["ok/signed.txt"], "allow_passthrough": false },
            "instructions": "Please approve answer"
        }),
    )
    .unwrap();
    let gate_rej_val: serde_json::Value =
        serde_json::from_str(gate_rej_blocks[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(gate_rej_val["status"], "pending");
    let gate_rej_scope = gate_rej_val["scope"].as_str().unwrap().to_string();

    // Human rejects without supplying ok/signed.txt (exempted by Spec 02 §2.3 #3)
    let human_sk = load_role_key(root, "human", None).unwrap();
    append_record_locked(
        root,
        &human_sk,
        &json!({
            "op": "deliver",
            "scope": gate_rej_scope,
            "meta": { "gate_decision": "rejected" }
        }),
        vec![],
        vec![],
        false,
        false,
    )
    .unwrap();

    // 7. Anti-laundering: agent cannot deliver parent input data_seq when allow_passthrough=false
    let bad_deliver = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": task_scope, "refs": [data_seq] }),
    );
    assert!(bad_deliver.is_err());
    assert_eq!(bad_deliver.unwrap_err().code(), "LAYER2_REFUSAL");

    // 8. Valid deliver of environment-produced answer.txt (delivered_from_child_of)
    let del_blocks = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": task_scope, "refs": [answer_seq] }),
    )
    .unwrap();
    let del_val: serde_json::Value =
        serde_json::from_str(del_blocks[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(del_val["status"], "closed");

    // 9. Export static offline delivery bundle & verify
    let bundle_path = root.join("delivery.ddp");
    export_delivery_bundle(root, &bundle_path).unwrap();

    let (st, recs, mode) = verify_target_path(&bundle_path, None, None).unwrap();
    assert_eq!(mode, VerifyMode::OfflineBundle);
    assert!(recs.len() >= 10);
    assert_eq!(st.gates().len(), 1);
    assert_eq!(st.gates()[0].status, "rejected");

    // 10. Unpack --target (closed task scope) and verify exact contents
    let unpack_dir = root.join("unpacked");
    let summary = unpack_bundle(
        &bundle_path,
        &unpack_dir,
        UnpackScope::Target(task_scope.clone()),
        false,
    )
    .unwrap();
    assert_eq!(summary.files_written, 1);
    let content = fs::read_to_string(unpack_dir.join("out/answer.txt")).unwrap();
    assert_eq!(content.trim(), "42");

    // Unpack --all-records
    let unpack_all = root.join("unpacked_all");
    let summary_all =
        unpack_bundle(&bundle_path, &unpack_all, UnpackScope::AllRecords, false).unwrap();
    assert!(summary_all.files_written >= 5);
}

#[test]
fn adversarial_security_and_layer3b_checker() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Install a Layer 3b one-shot stateless checker script under .ddp/rules/custom3b/checker
    let chk_dir = root.join(".ddp/rules/custom3b");
    fs::create_dir_all(&chk_dir).unwrap();
    let script = r#"#!/bin/sh
cat > /dev/null
echo '{"ok": true}'
"#;
    let chk_path = chk_dir.join("checker");
    fs::write(&chk_path, script).unwrap();
    fs::set_permissions(&chk_path, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(root.join("input.txt"), b"hello").unwrap();

    let start = start_project(
        root,
        &["input.txt".to_string()],
        &["ooda".to_string(), "custom3b".to_string()],
        "default",
        Some("Test 3b"),
        None,
    )
    .unwrap();
    let data_seq = format!("#{}", start.registered_inputs[0].0);
    let task_scope = format!("#{}", start.task_scope_seq);

    // Register orient passes both Layer 3a (ooda) and Layer 3b (custom3b subprocess)
    dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": task_scope,
            "kind": "orient",
            "predecessors": [data_seq],
            "item": { "name": "notes/o.md", "content_utf8": "ok" }
        }),
    )
    .unwrap();

    // Reserved ddp:exec: idempotency_key prefix rejected on direct ddp_register
    let bad_prefix = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": task_scope,
            "kind": "orient",
            "predecessors": [data_seq],
            "item": { "name": "notes/o2.md", "content_utf8": "ok" },
            "idempotency_key": "ddp:exec:spoof"
        }),
    );
    assert!(bad_prefix.is_err());

    // Path traversal / .ddp/keys/ access via source_path rejected
    let bad_keys = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": task_scope,
            "kind": "orient",
            "predecessors": [data_seq],
            "item": { "name": "stolen.key", "source_path": ".ddp/keys/human.key" }
        }),
    );
    assert!(bad_keys.is_err());

    // Symlink inside workspace rejected by O_NOFOLLOW
    std::os::unix::fs::symlink(root.join(".ddp/keys/human.key"), root.join("evil_link.txt"))
        .unwrap();
    let bad_sym = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": task_scope,
            "kind": "orient",
            "predecessors": [data_seq],
            "item": { "name": "evil.txt", "source_path": "evil_link.txt" }
        }),
    );
    assert!(bad_sym.is_err());

    // Fence crash simulation & manual resolve
    let conn = open_runtime_rw(root).unwrap();
    let req_h = sha256(b"crashed");
    conn.execute(
        "INSERT INTO fence (intent_id, state, request_hash, record_hash, updated_at) VALUES ('crash-1', 'uncertain', ?1, NULL, 100)",
        rusqlite::params![req_h.as_slice()],
    )
    .unwrap();
    let fences = list_fences(root).unwrap();
    assert_eq!(fences.len(), 1);
    assert_eq!(fences[0].state, "uncertain");
    resolve_fence(root, "crash-1").unwrap();
    let fences2 = list_fences(root).unwrap();
    assert_eq!(fences2[0].state, "resolved");

    let _ = hex_encode(&req_h);
}
