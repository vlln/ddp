use std::fs;
use std::path::Path;

use ddp::crypto::{hex_encode, sha256, Hash32};
use ddp::ops::{
    append_record_locked, load_role_key, start_project, verify_target_path,
    verify_target_path_with_rules, ExtraBlob,
};
use ddp::slice::export_causal_slice;
use serde_json::json;

fn copy_code_audit_plugin(project_root: &Path) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/code-audit");
    let dst = project_root.join(".ddp/rules/code-audit");
    fs::create_dir_all(&dst).unwrap();
    for fname in ["rule.toml", "manifest.json", "SKILL.md"] {
        fs::copy(src.join(fname), dst.join(fname)).unwrap();
    }
}

#[test]
fn code_audit_declarative_plugin_full_workflow_zero_kernel_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&proj).unwrap();

    // Stage target source code to audit
    let src_file = proj.join("auth.rs");
    fs::write(
        &src_file,
        b"pub fn verify_token(t: &str) -> bool { !t.is_empty() }\n",
    )
    .unwrap();

    // Install pure Layer 3a plugin (zero external executable, zero kernel changes)
    copy_code_audit_plugin(&proj);

    start_project(
        &proj,
        &["auth.rs".to_string()],
        &["ooda".to_string(), "code-audit".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();

    let agent_sk = load_role_key(&proj, "agent", None).unwrap();
    let env_sk = load_role_key(&proj, "env_default", None).unwrap();
    let env_pk_hex = hex_encode(&env_sk.verifying_key().to_bytes());

    let (init_state, _, _) = verify_target_path(&proj, None, None).unwrap();
    let root_scope: Hash32 = init_state
        .delegations
        .values()
        .find(|d| d.parent_scope.is_some())
        .unwrap()
        .scope;
    let input_ref = init_state.delegations[&root_scope].input_refs[0];

    // Orient -> Decision
    let orient_bytes = b"Reviewed auth.rs surface\n".to_vec();
    let orient_hash = sha256(&orient_bytes);
    let (_, orient_rec, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "orient",
            "item": {
                "name": "orient/01.md",
                "hash": hex_encode(&orient_hash),
                "size": orient_bytes.len(),
                "mime": "text/markdown",
                "external": null
            },
            "meta": {}
        }),
        vec![input_ref],
        vec![ExtraBlob::Inline(orient_hash, orient_bytes)],
        false,
        false,
    )
    .unwrap();

    let dec_bytes = b"Plan: draft threat model, then findings, then PoC\n".to_vec();
    let dec_hash = sha256(&dec_bytes);
    let (_, dec_rec, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "decision",
            "item": {
                "name": "decisions/01.md",
                "hash": hex_encode(&dec_hash),
                "size": dec_bytes.len(),
                "mime": "text/markdown",
                "external": null
            },
            "meta": {}
        }),
        vec![orient_rec],
        vec![ExtraBlob::Inline(dec_hash, dec_bytes)],
        false,
        false,
    )
    .unwrap();

    // 1. Negative test: registering audit/findings.json before audit/threat-model.md MUST fail
    let findings_bytes = b"{\"findings\":[{\"id\":\"F1\",\"severity\":\"high\"}]}\n".to_vec();
    let findings_hash = sha256(&findings_bytes);
    let err = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "file",
            "item": {
                "name": "audit/findings.json",
                "hash": hex_encode(&findings_hash),
                "size": findings_bytes.len(),
                "mime": "application/json",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(findings_hash, findings_bytes.clone())],
        false,
        false,
    )
    .unwrap_err();
    assert!(
        format!("{err}").contains("threat-model.md"),
        "expected missing prerequisite threat-model.md refusal, got: {err}"
    );

    // 2. Register audit/threat-model.md
    let tm_bytes = b"# Threat Model\nAttacker supplies arbitrary bearer tokens.\n".to_vec();
    let tm_hash = sha256(&tm_bytes);
    let (_, tm_rec, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "file",
            "item": {
                "name": "audit/threat-model.md",
                "hash": hex_encode(&tm_hash),
                "size": tm_bytes.len(),
                "mime": "text/markdown",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(tm_hash, tm_bytes)],
        false,
        false,
    )
    .unwrap();

    // 3. Register audit/findings.json (now allowed)
    let (_, findings_rec, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "file",
            "item": {
                "name": "audit/findings.json",
                "hash": hex_encode(&findings_hash),
                "size": findings_bytes.len(),
                "mime": "application/json",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(findings_hash, findings_bytes)],
        false,
        false,
    )
    .unwrap();

    // 4. Negative test: retroactive edit to audit/threat-model.md MUST be refused (cardinality/lock_after)
    let tm2_bytes = b"# Tampered Threat Model\n".to_vec();
    let tm2_hash = sha256(&tm2_bytes);
    let err_lock = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "file",
            "item": {
                "name": "audit/threat-model.md",
                "hash": hex_encode(&tm2_hash),
                "size": tm2_bytes.len(),
                "mime": "text/markdown",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(tm2_hash, tm2_bytes)],
        false,
        false,
    )
    .unwrap_err();
    assert!(
        format!("{err_lock}").contains("once") || format!("{err_lock}").contains("locked"),
        "expected once/locked refusal on second threat-model.md, got: {err_lock}"
    );

    // 5. Negative test: Agent forging audit/repro-01.log MUST be refused (writer_role = environment)
    let repro_bytes = b"PoC exit_code=0 verified\n".to_vec();
    let repro_hash = sha256(&repro_bytes);
    let err_role = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "file",
            "item": {
                "name": "audit/repro-01.log",
                "hash": hex_encode(&repro_hash),
                "size": repro_bytes.len(),
                "mime": "text/plain",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(repro_hash, repro_bytes.clone())],
        false,
        false,
    )
    .unwrap_err();
    assert!(
        format!("{err_role}").contains("environment") || format!("{err_role}").contains("role"),
        "expected writer_role=environment refusal for agent repro log, got: {err_role}"
    );

    // 6. Legitimate environment-authored PoC log via execution child delegation
    let (_, exec_scope, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "submit",
            "parent_scope": hex_encode(&root_scope),
            "to": env_pk_hex,
            "rule": ["execution"],
            "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
            "meta": {}
        }),
        vec![dec_rec],
        vec![],
        false,
        false,
    )
    .unwrap();

    let (_, repro_rec, _) = append_record_locked(
        &proj,
        &env_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&exec_scope),
            "kind": "file",
            "item": {
                "name": "audit/repro-01.log",
                "hash": hex_encode(&repro_hash),
                "size": repro_bytes.len(),
                "mime": "text/plain",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(repro_hash, repro_bytes)],
        false,
        false,
    )
    .unwrap();

    append_record_locked(
        &proj,
        &env_sk,
        &json!({
            "op": "deliver",
            "scope": hex_encode(&exec_scope),
            "meta": {}
        }),
        vec![repro_rec],
        vec![],
        false,
        false,
    )
    .unwrap();

    // 7. Negative test: deliver before audit/signoff.md MUST fail
    let mut partial_refs = vec![tm_rec, findings_rec, repro_rec];
    partial_refs.sort();
    let err_deliv = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "deliver",
            "scope": hex_encode(&root_scope),
            "meta": {}
        }),
        partial_refs,
        vec![],
        false,
        false,
    )
    .unwrap_err();
    assert!(
        format!("{err_deliv}").contains("signoff.md"),
        "expected missing required slot signoff.md refusal, got: {err_deliv}"
    );

    // 8. Register audit/signoff.md and deliver
    let signoff_bytes = b"# Audit Sign-off\nAll findings reproduced.\n".to_vec();
    let signoff_hash = sha256(&signoff_bytes);
    let (_, signoff_rec, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "file",
            "item": {
                "name": "audit/signoff.md",
                "hash": hex_encode(&signoff_hash),
                "size": signoff_bytes.len(),
                "mime": "text/markdown",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(signoff_hash, signoff_bytes)],
        false,
        false,
    )
    .unwrap();

    let mut final_refs = vec![tm_rec, findings_rec, repro_rec, signoff_rec];
    final_refs.sort();
    let (deliv_seq, _, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "deliver",
            "scope": hex_encode(&root_scope),
            "meta": {}
        }),
        final_refs,
        vec![],
        false,
        false,
    )
    .unwrap();

    // 9. Export causal slice and verify offline using external plugins/ dir (zero project-local trust)
    let slice_path = tmp.path().join("code_audit_slice.ddp");
    export_causal_slice(&proj, &[format!("#{deliv_seq}")], &slice_path).unwrap();

    // Fail-closed without --rules-dir
    assert!(
        verify_target_path(&slice_path, None, None).is_err(),
        "offline verify must fail-closed when declarative plugin rule.toml is not supplied"
    );

    // Pass with --rules-dir pointing to repo plugins/
    let plugins_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins");
    let (_state, _recs, _mode) =
        verify_target_path_with_rules(&slice_path, None, None, Some(&plugins_dir)).unwrap();
}
