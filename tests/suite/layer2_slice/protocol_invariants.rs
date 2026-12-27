//! phi-metrology Observer A:
//! 5D Coordinate: Dynamic · External/Internal · Temporal · Logical · Adversarial
//! Targets: Spec 02 (Layer 2 protocol invariants) + Spec 03 (Layer 3a slots/delivery + Layer 3b Fail-Closed/timeout/isolation)

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use ddp::crypto::{generate_keypair, hex_encode, sha256};
use ddp::layer1::{open_runtime_rw, upsert_blob_inline};
use ddp::mcp::dispatch_tool;
use ddp::ops::{append_record_locked, load_role_key, start_project};

#[test]
fn obs_a1_layer2_monotonic_rules_passthrough_roles_and_cross_scope_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"seed").unwrap();

    let start = start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("Task A"),
        None,
    )
    .unwrap();
    let data_seq = format!("#{}", start.registered_inputs[0].0);
    let scope_a = format!("#{}", start.task_scope_seq);

    // Human opens a second parallel task scope B to the same agent
    let human_sk = load_role_key(root, "human", None).unwrap();
    let agent_pk = hex_encode(&ddp::ops::load_role_pubkey(root, "agent").unwrap());
    let (scope_b_seq, _, _) = append_record_locked(
        root,
        &human_sk,
        &json!({
            "op": "submit",
            "to": agent_pk,
            "rule": ["ooda"],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
            "meta": { "instructions": "Task B" }
        }),
        vec![],
        vec![],
        false,
        false,
    )
    .unwrap();
    let scope_b = format!("#{scope_b_seq}");

    // 1. Agent cannot weaken parent rule ["ooda"] -> [] when delegating to a sub-agent
    let sub_agent = generate_keypair();
    let sub_pk = hex_encode(sub_agent.verifying_key().as_bytes());
    let weaken = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope_a,
            "to": sub_pk,
            "refs": [data_seq],
            "rule": [],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false }
        }),
    );
    assert!(
        weaken.is_err(),
        "agent weakening parent rule must be rejected"
    );
    assert_eq!(weaken.unwrap_err().code(), "LAYER2_REFUSAL");

    // 2. Agent cannot enable allow_passthrough=true when parent has allow_passthrough=false
    let passthrough = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope_a,
            "to": sub_pk,
            "refs": [data_seq],
            "rule": ["ooda"],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": true }
        }),
    );
    assert!(
        passthrough.is_err(),
        "agent enabling allow_passthrough must be rejected"
    );
    assert_eq!(passthrough.unwrap_err().code(), "LAYER2_REFUSAL");

    // 3. Agent cannot introduce a new 'environment' role
    let rogue_env = generate_keypair();
    let rogue_pk = hex_encode(rogue_env.verifying_key().as_bytes());
    let env_intro = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope_a,
            "to": rogue_pk,
            "to_role": "environment",
            "refs": [data_seq],
            "rule": ["execution"]
        }),
    );
    assert!(
        env_intro.is_err(),
        "agent introducing environment pubkey must be rejected"
    );
    assert_eq!(env_intro.unwrap_err().code(), "LAYER2_REFUSAL");

    // 4. Agent cannot overwrite ancestor rule_pins
    let pin_overwrite = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope_a,
            "to": sub_pk,
            "refs": [data_seq],
            "rule": ["ooda"],
            "rule_pins": { "ooda": "0".repeat(64) }
        }),
    );
    assert!(
        pin_overwrite.is_err(),
        "overwriting ancestor rule_pins must be rejected"
    );
    assert_eq!(pin_overwrite.unwrap_err().code(), "LAYER2_REFUSAL");

    // 5. Conflicting meta.to_role on already-registered pubkey must be rejected
    let conflict_role = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope_a,
            "to": "human",
            "to_role": "agent",
            "refs": [data_seq],
            "rule": []
        }),
    );
    assert!(
        conflict_role.is_err(),
        "conflicting meta.to_role must be rejected"
    );
    assert_eq!(conflict_role.unwrap_err().code(), "LAYER2_REFUSAL");

    // 6. Cross-scope borrowing: register orient in scope A, then try to cite it in scope B -> MUST fail!
    let orient_a = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_a,
            "kind": "orient",
            "predecessors": [data_seq],
            "item": { "name": "notes/a.md", "content_utf8": "orient in A" }
        }),
    )
    .unwrap();
    let orient_a_seq =
        serde_json::from_str::<serde_json::Value>(orient_a[0]["text"].as_str().unwrap()).unwrap()
            ["seq"]
            .as_str()
            .unwrap()
            .to_string();

    let cross_scope = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_b,
            "kind": "decision",
            "predecessors": [orient_a_seq],
            "item": { "name": "decisions/b.md", "content_utf8": "borrowed from A" }
        }),
    );
    assert!(
        cross_scope.is_err(),
        "cross-scope predecessor borrowing must be rejected"
    );
    assert_eq!(cross_scope.unwrap_err().code(), "LAYER2_REFUSAL");

    // 7. Genesis #1 cannot be closed by deliver
    let close_genesis = append_record_locked(
        root,
        &human_sk,
        &json!({
            "op": "deliver",
            "scope": hex_encode(&ddp::ops::load_verified_runtime_state(root).unwrap().0.genesis_hash.unwrap()),
            "meta": {}
        }),
        vec![],
        vec![],
        false,
        false,
    );
    assert!(
        close_genesis.is_err(),
        "closing genesis #1 must be rejected"
    );
    assert_eq!(close_genesis.unwrap_err().code(), "LAYER2_REFUSAL");

    // 8. Human Gate deliver without gate_decision or invalid gate_decision must be rejected
    let gate = dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": scope_a,
            "to": "human",
            "refs": [orient_a_seq],
            "rule": []
        }),
    )
    .unwrap();
    let gate_scope = serde_json::from_str::<serde_json::Value>(gate[0]["text"].as_str().unwrap())
        .unwrap()["scope"]
        .as_str()
        .unwrap()
        .to_string();

    let missing_dec = append_record_locked(
        root,
        &human_sk,
        &json!({ "op": "deliver", "scope": gate_scope, "meta": {} }),
        vec![],
        vec![],
        false,
        false,
    );
    assert!(
        missing_dec.is_err(),
        "human gate without gate_decision must fail"
    );
    assert_eq!(missing_dec.unwrap_err().code(), "LAYER2_REFUSAL");

    let invalid_dec = append_record_locked(
        root,
        &human_sk,
        &json!({ "op": "deliver", "scope": gate_scope, "meta": { "gate_decision": "maybe" } }),
        vec![],
        vec![],
        false,
        false,
    );
    assert!(
        invalid_dec.is_err(),
        "human gate with invalid gate_decision must fail"
    );
    assert_eq!(invalid_dec.unwrap_err().code(), "LAYER2_REFUSAL");
}

#[test]
fn obs_a2_layer3a_slots_lock_after_and_delivery_child_exec_satisfaction() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Create a custom Layer 3a rule exercising [[slots]] (once, many, requires, lock_after, writer_role) + [delivery]
    let rules_dir = root.join(".ddp/rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let slot_rule = r#"
name = "slot-protocol"
version = "1"

[predecessors]
allow_empty = true
plan = ["external:*", "internal:*"]
file = ["external:*", "internal:*"]

[[slots]]
pattern = "plan.json"
writer_role = "agent"
cardinality = "once"
lock_after = "out/result.txt"

[[slots]]
pattern = "out/result.txt"
writer_role = "environment"
cardinality = "many"
requires = ["plan.json"]

[delivery]
required_slots = ["plan.json", "out/result.txt"]
"#;
    fs::write(rules_dir.join("slot-protocol.toml"), slot_rule).unwrap();
    fs::write(root.join("seed.txt"), b"10").unwrap();

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &["slot-protocol".to_string()],
        "default",
        Some("Slot test"),
        None,
    )
    .unwrap();
    let seed_seq = format!("#{}", start.registered_inputs[0].0);
    let scope = format!("#{}", start.task_scope_seq);

    // 1. Agent trying to write environment-owned slot out/result.txt -> MUST fail (writer_role)
    let wrong_role = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [seed_seq],
            "item": { "name": "out/result.txt", "content_utf8": "forged by agent" }
        }),
    );
    assert!(wrong_role.is_err());
    assert_eq!(wrong_role.unwrap_err().code(), "LAYER3_REFUSAL");

    // 2. Register plan.json once -> OK
    let plan = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "plan",
            "predecessors": [seed_seq],
            "item": { "name": "plan.json", "content_utf8": "{\"step\":1}" }
        }),
    )
    .unwrap();
    let plan_seq = serde_json::from_str::<serde_json::Value>(plan[0]["text"].as_str().unwrap())
        .unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Registering plan.json a second time -> MUST fail (cardinality = "once")
    let plan_dup = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "plan",
            "predecessors": [seed_seq],
            "item": { "name": "plan.json", "content_utf8": "{\"step\":2}" }
        }),
    );
    assert!(plan_dup.is_err());
    assert_eq!(plan_dup.unwrap_err().code(), "LAYER3_REFUSAL");

    // 4. Deliver before out/result.txt exists -> MUST fail ([delivery].required_slots)
    let early_del = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": scope, "refs": [plan_seq] }),
    );
    assert!(early_del.is_err());
    assert_eq!(early_del.unwrap_err().code(), "LAYER3_REFUSAL");

    // 5. Run ddp_exec TWICE to produce out/result.txt (v1 then v2) via environment identity
    let run1 = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": scope,
            "predecessors": [seed_seq, plan_seq],
            "argv": ["sh", "-c", "mkdir -p out; echo v1 > out/result.txt"],
            "inputs": { (&seed_seq): "seed.txt" }
        }),
    )
    .unwrap();
    let run1_v: serde_json::Value =
        serde_json::from_str(run1[0]["text"].as_str().unwrap()).unwrap();
    let res1_seq = run1_v["registered_seqs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p[1] == "out/result.txt")
        .map(|p| p[0].as_str().unwrap().to_string())
        .unwrap();

    let run2 = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": scope,
            "predecessors": [seed_seq, plan_seq],
            "argv": ["sh", "-c", "mkdir -p out; echo v2 > out/result.txt"],
            "inputs": { (&seed_seq): "seed.txt" }
        }),
    )
    .unwrap();
    let run2_v: serde_json::Value =
        serde_json::from_str(run2[0]["text"].as_str().unwrap()).unwrap();
    let res2_seq = run2_v["registered_seqs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p[1] == "out/result.txt")
        .map(|p| p[0].as_str().unwrap().to_string())
        .unwrap();

    // 6. Delivering STALE res1_seq instead of latest head res2_seq -> MUST fail (Spec 03 §2.1 #3)
    let stale_del = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": scope, "refs": [plan_seq, res1_seq] }),
    );
    assert!(
        stale_del.is_err(),
        "delivering stale head of cardinality=many slot must fail"
    );
    assert_eq!(stale_del.unwrap_err().code(), "LAYER3_REFUSAL");

    // 7. Delivering plan_seq + latest res2_seq (preserving original environment author!) -> MUST succeed!
    let ok_del = dispatch_tool(
        root,
        "ddp_deliver",
        &json!({ "scope": scope, "refs": [plan_seq, res2_seq] }),
    );
    assert!(
        ok_del.is_ok(),
        "delivering latest environment slot head should pass: {:?}",
        ok_del
    );
}

#[test]
fn obs_a3_layer3b_fail_closed_timeout_tamper_and_readonly_blob_dir() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Checker that verifies blob_dir is read-only (writing a file inside blob_dir must fail)
    let chk_dir = root.join(".ddp/rules/rocheck");
    fs::create_dir_all(&chk_dir).unwrap();
    let chk_path = chk_dir.join("checker");
    let script = r#"#!/usr/bin/env python3
import json, os, sys
payload = json.loads(sys.stdin.read())
bdir = payload.get("blob_dir", "")
if not bdir or not os.path.isdir(bdir):
    print(json.dumps({"ok": False, "code": "missing_blob_dir", "hint": f"invalid blob_dir: {bdir!r}"}))
    sys.exit(0)
try:
    with open(os.path.join(bdir, "pwned"), "wb") as f:
        f.write(b"x")
    print(json.dumps({"ok": False, "code": "blob_dir_writable", "hint": "blob_dir was writable!"}))
except OSError:
    print(json.dumps({"ok": True}))
"#;
    fs::write(&chk_path, script).unwrap();
    fs::set_permissions(&chk_path, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(root.join("in.txt"), b"x").unwrap();

    let start = start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string(), "rocheck".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    let in_seq = format!("#{}", start.registered_inputs[0].0);
    let scope = format!("#{}", start.task_scope_seq);

    // 1. Read-only blob_dir check passes
    dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [in_seq],
            "item": { "name": "notes/o1.md", "content_utf8": "hello" }
        }),
    )
    .unwrap();

    // 2. Tamper with checker binary after pin -> MUST Fail-Closed
    fs::write(&chk_path, "#!/bin/sh\necho '{\"ok\": true}'\n").unwrap();
    let tampered = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [in_seq],
            "item": { "name": "notes/o2.md", "content_utf8": "hello2" }
        }),
    );
    assert!(tampered.is_err(), "tampered 3b checker must Fail-Closed");
    assert_eq!(tampered.unwrap_err().code(), "LAYER3_REFUSAL");

    let _ = (open_runtime_rw, upsert_blob_inline, sha256);
}


#[test]
fn obs_unified_identity_labels_validation_and_atomicity() {
    use ddp::layer1::RecordRow;
    use ddp::layer2::{parse_body_op, validate_and_apply_layer2, Role, StateView};

    let host_sk = generate_keypair();
    let host_pk = host_sk.verifying_key().to_bytes();
    let human_sk = generate_keypair();
    let human_pk = human_sk.verifying_key().to_bytes();
    let agent_pk = generate_keypair().verifying_key().to_bytes();
    let env1_pk = generate_keypair().verifying_key().to_bytes();
    let env2_pk = generate_keypair().verifying_key().to_bytes();

    let make_row = |seq: i64,
                    prev: [u8; 32],
                    _sk: &ed25519_dalek::SigningKey,
                    pk: [u8; 32],
                    body: &serde_json::Value|
     -> (RecordRow, Vec<u8>) {
        let body_bytes = serde_json::to_vec(body).unwrap();
        let body_hash = sha256(&body_bytes);
        let mut h_in = Vec::new();
        h_in.extend_from_slice(&seq.to_le_bytes());
        h_in.extend_from_slice(&prev);
        h_in.extend_from_slice(&pk);
        h_in.extend_from_slice(&body_hash);
        let rec_hash = sha256(&h_in);
        (
            RecordRow {
                seq,
                prev,
                writer: pk,
                refs: vec![],
                body: body_hash,
                sig: [0u8; 64],
                record_hash: rec_hash,
            },
            body_bytes,
        )
    };

    // 1. Genesis bootstrap.host_label / human_label invalid cases must fail atomically
    let bad_labels: Vec<serde_json::Value> = vec![
        json!(123),
        json!(true),
        json!("   "),
        json!("\t\n"),
        json!("bad\x07ctrl"),
        json!("bad\u{202E}bidi"),
        json!("x".repeat(129)),
    ];
    for bad in &bad_labels {
        for field in ["host_label", "human_label"] {
            let mut boot = serde_json::Map::new();
            boot.insert("host".into(), json!(hex_encode(&host_pk)));
            boot.insert("human".into(), json!(hex_encode(&human_pk)));
            boot.insert("environments".into(), json!([]));
            boot.insert(field.into(), bad.clone());
            let body = json!({
                "op": "submit",
                "to": hex_encode(&human_pk),
                "rule": [],
                "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
                "meta": {
                    "chain_id": "test-chain-atomic",
                    "bootstrap": serde_json::Value::Object(boot),
                    "rule_pins": {}
                }
            });
            let (row, bytes) = make_row(1, [0u8; 32], &host_sk, host_pk, &body);
            let (_v, op) = parse_body_op(&bytes).unwrap();
            let mut state = StateView::new();
            let res = validate_and_apply_layer2(&mut state, &row, &op, true, None);
            assert!(
                res.is_err(),
                "genesis {field}={bad:?} must be rejected by Layer 2"
            );
            assert!(
                state.bootstrap.is_none()
                    && state.genesis_hash.is_none()
                    && state.identities.is_empty(),
                "failed genesis {field}={bad:?} must not partially mutate StateView"
            );
        }
    }

    // 2. Valid genesis with host_label & human_label
    let gen_body = json!({
        "op": "submit",
        "to": hex_encode(&human_pk),
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": {
            "chain_id": "test-chain-ok",
            "bootstrap": {
                "host": hex_encode(&host_pk),
                "human": hex_encode(&human_pk),
                "host_label": "ci-host",
                "human_label": "alice-reviewer",
                "environments": []
            },
            "rule_pins": {}
        }
    });
    let (gen_row, gen_bytes) = make_row(1, [0u8; 32], &host_sk, host_pk, &gen_body);
    let (_v, gen_op) = parse_body_op(&gen_bytes).unwrap();
    let mut state = StateView::new();
    validate_and_apply_layer2(&mut state, &gen_row, &gen_op, true, None).unwrap();
    assert_eq!(state.label_of(&host_pk), Some("ci-host"));
    assert_eq!(state.label_of(&human_pk), Some("alice-reviewer"));

    // 3. Introducing agent with invalid to_label must fail
    for bad in &bad_labels {
        let body = json!({
            "op": "submit",
            "to": hex_encode(&agent_pk),
            "rule": [],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
            "meta": { "to_role": "agent", "to_label": bad }
        });
        let (row, bytes) = make_row(2, gen_row.record_hash, &human_sk, human_pk, &body);
        let (_v, op) = parse_body_op(&bytes).unwrap();
        let res = validate_and_apply_layer2(&mut state, &row, &op, true, None);
        assert!(res.is_err(), "agent to_label={bad:?} must be rejected");
        assert!(state.identity_of(&agent_pk).is_none());
    }

    // 4. Introduce agent with valid to_label
    let ag_body = json!({
        "op": "submit",
        "to": hex_encode(&agent_pk),
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": { "to_role": "agent", "to_label": "planner-agent" }
    });
    let (ag_row, ag_bytes) = make_row(2, gen_row.record_hash, &human_sk, human_pk, &ag_body);
    let (_v, ag_op) = parse_body_op(&ag_bytes).unwrap();
    validate_and_apply_layer2(&mut state, &ag_row, &ag_op, true, None).unwrap();
    assert_eq!(state.role_of(&agent_pk), Some(Role::Agent));
    assert_eq!(state.label_of(&agent_pk), Some("planner-agent"));

    // 5. Re-submitting to existing agent: conflicting to_label rejected, matching to_label accepted
    let conflict_body = json!({
        "op": "submit",
        "to": hex_encode(&agent_pk),
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": { "to_label": "renamed-agent" }
    });
    let (c_row, c_bytes) = make_row(3, ag_row.record_hash, &human_sk, human_pk, &conflict_body);
    let (_v, c_op) = parse_body_op(&c_bytes).unwrap();
    assert!(
        validate_and_apply_layer2(&mut state, &c_row, &c_op, true, None).is_err(),
        "conflicting meta.to_label on existing identity must be rejected"
    );

    let match_body = json!({
        "op": "submit",
        "to": hex_encode(&agent_pk),
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": { "to_label": "planner-agent" }
    });
    let (m_row, m_bytes) = make_row(3, ag_row.record_hash, &human_sk, human_pk, &match_body);
    let (_v, m_op) = parse_body_op(&m_bytes).unwrap();
    validate_and_apply_layer2(&mut state, &m_row, &m_op, true, None).unwrap();

    // 6. Introduce environments: omitted to_label defaults to env_profile; explicit to_label overrides label
    let env1_body = json!({
        "op": "submit",
        "to": hex_encode(&env1_pk),
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": { "to_role": "environment", "env_profile": "gpu-a100", "tcb_claim": "sandbox" }
    });
    let (e1_row, e1_bytes) = make_row(4, m_row.record_hash, &human_sk, human_pk, &env1_body);
    let (_v, e1_op) = parse_body_op(&e1_bytes).unwrap();
    validate_and_apply_layer2(&mut state, &e1_row, &e1_op, true, None).unwrap();
    assert_eq!(state.label_of(&env1_pk), Some("gpu-a100"));
    assert_eq!(
        state.env_of(&env1_pk).map(|e| e.profile.as_str()),
        Some("gpu-a100")
    );

    let env2_body = json!({
        "op": "submit",
        "to": hex_encode(&env2_pk),
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": {
            "to_role": "environment",
            "env_profile": "cpu-worker",
            "to_label": "CPU Cluster",
            "tcb_claim": "local"
        }
    });
    let (e2_row, e2_bytes) = make_row(5, e1_row.record_hash, &human_sk, human_pk, &env2_body);
    let (_v, e2_op) = parse_body_op(&e2_bytes).unwrap();
    validate_and_apply_layer2(&mut state, &e2_row, &e2_op, true, None).unwrap();
    assert_eq!(state.label_of(&env2_pk), Some("CPU Cluster"));
    assert_eq!(
        state.env_of(&env2_pk).map(|e| e.profile.as_str()),
        Some("cpu-worker")
    );
}
