use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use ddp::crypto::{hex_encode, sha256, Hash32};
use ddp::layer1::{open_readonly, read_blob_verified};
use ddp::layer2::{parse_body_op, ParsedOp, Role};
use ddp::ops::{append_record_locked, load_role_key, start_project, verify_target_path, ExtraBlob};
use serde_json::json;

fn tla_role(role: Role) -> &'static str {
    match role {
        Role::Host => "Host",
        Role::Human => "Human",
        Role::Agent => "Agent",
        Role::Environment => "Env",
    }
}

fn tla_rule(rules: &[String]) -> &'static str {
    if rules.iter().any(|r| r == "ooda") {
        "ooda"
    } else if rules.iter().any(|r| r == "execution") {
        "execution"
    } else {
        "none"
    }
}

fn tla_kind(role: Role, kind: &str) -> &'static str {
    match role {
        Role::Environment => "exec_out",
        Role::Human | Role::Host => "input",
        Role::Agent => match kind {
            "orient" => "orient",
            "decision" => "decision",
            "file" => "file",
            _ => "file",
        },
    }
}

fn format_seq_set(seqs: &[i64]) -> String {
    let inner: Vec<String> = seqs.iter().map(|s| s.to_string()).collect();
    format!("{{{}}}", inner.join(", "))
}

/// Runs a real end-to-end Rust Layer 1/2/3 workflow (genesis -> input -> root ooda submit ->
/// orient -> decision -> file -> child env execution submit/register/deliver -> final multi-ref deliver),
/// verifies the live SQLite chain, and exports the exact verified trace as a TLA+ TraceData module
/// when `DDP_EXPORT_TRACE_PATH` is set.
#[test]
fn export_verified_rust_trace_for_tlc() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&proj).unwrap();

    let input_path = proj.join("seed.txt");
    fs::write(&input_path, b"seed input data for trace check\n").unwrap();

    start_project(
        &proj,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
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

    // #4: Agent registers orient referencing #2 (input)
    let orient_bytes = b"orient analysis\n".to_vec();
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

    // #5: Agent registers decision referencing #4 (orient)
    let dec_bytes = b"decision plan\n".to_vec();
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

    // #6: Agent registers file referencing #5 (decision)
    let file_bytes = b"print('ok')\n".to_vec();
    let file_hash = sha256(&file_bytes);
    let (_, file_rec, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&root_scope),
            "kind": "file",
            "item": {
                "name": "scripts/run.py",
                "hash": hex_encode(&file_hash),
                "size": file_bytes.len(),
                "mime": "text/x-python",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(file_hash, file_bytes)],
        false,
        false,
    )
    .unwrap();

    // #7: Agent submits child execution delegation to Env referencing #5 (decision)
    let (_, exec_scope, _) = append_record_locked(
        &proj,
        &agent_sk,
        &json!({
            "op": "submit",
            "parent_scope": hex_encode(&root_scope),
            "to": env_pk_hex,
            "rule": ["execution"],
            "contract": {
                "outputs": ["**"],
                "required": [],
                "allow_passthrough": false
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![],
        false,
        false,
    )
    .unwrap();

    // #8: Env registers execution output referencing #5 (from scope input_refs)
    let out_bytes = b"{\"ok\":true}\n".to_vec();
    let out_hash = sha256(&out_bytes);
    let (_, out_rec, _) = append_record_locked(
        &proj,
        &env_sk,
        &json!({
            "op": "register",
            "scope": hex_encode(&exec_scope),
            "kind": "file",
            "item": {
                "name": "results/out.json",
                "hash": hex_encode(&out_hash),
                "size": out_bytes.len(),
                "mime": "application/json",
                "external": null
            },
            "meta": {}
        }),
        vec![dec_rec],
        vec![ExtraBlob::Inline(out_hash, out_bytes)],
        false,
        false,
    )
    .unwrap();

    // #9: Env delivers #8 and closes exec_scope
    append_record_locked(
        &proj,
        &env_sk,
        &json!({
            "op": "deliver",
            "scope": hex_encode(&exec_scope),
            "meta": {}
        }),
        vec![out_rec],
        vec![],
        false,
        false,
    )
    .unwrap();

    // #10: Agent delivers both #6 (self-produced) and #8 (child-delivered) and closes root_scope
    let mut final_refs = vec![file_rec, out_rec];
    final_refs.sort();
    append_record_locked(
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

    // Verify full chain and project records #2..#10 into TLA+ TraceData module
    let (state, records, _) = verify_target_path(&proj, None, None).unwrap();
    assert_eq!(records.len(), 10);

    let hash_to_seq: HashMap<Hash32, i64> = state
        .seq_to_hash
        .iter()
        .map(|(&seq, &h)| (h, seq))
        .collect();
    let db_path = proj.join(".ddp/chain.ddp");
    let conn = open_readonly(&db_path).unwrap();

    let mut entries: Vec<String> = Vec::new();
    for rec in records.iter().filter(|r| r.seq > 1) {
        let body_bytes = read_blob_verified(&conn, Some(&proj), &rec.body).unwrap();
        let (_, parsed) = parse_body_op(&body_bytes).unwrap();
        let writer_role = state.role_of(&rec.writer).unwrap();
        let mut ref_seqs: Vec<i64> = rec.refs.iter().map(|h| hash_to_seq[h]).collect();
        ref_seqs.sort();
        let refs_tla = format_seq_set(&ref_seqs);

        let entry = match parsed {
            ParsedOp::Submit {
                parent_scope,
                to,
                rule,
                ..
            } => {
                let to_role = state.role_of(&to).unwrap();
                let parent_seq = parent_scope.map(|p| hash_to_seq[&p]).unwrap_or(1);
                format!(
                    "    [op |-> \"submit\", writer |-> \"{}\", to |-> \"{}\", parent |-> {}, rule |-> \"{}\", scope |-> 0, kind |-> \"input\", refs |-> {}]",
                    tla_role(writer_role),
                    tla_role(to_role),
                    parent_seq,
                    tla_rule(&rule),
                    refs_tla
                )
            }
            ParsedOp::Register { scope, kind, .. } => {
                let scope_seq = hash_to_seq[&scope];
                format!(
                    "    [op |-> \"register\", writer |-> \"{}\", to |-> \"{}\", parent |-> 0, rule |-> \"none\", scope |-> {}, kind |-> \"{}\", refs |-> {}]",
                    tla_role(writer_role),
                    tla_role(writer_role),
                    scope_seq,
                    tla_kind(writer_role, &kind),
                    refs_tla
                )
            }
            ParsedOp::Deliver { scope, .. } => {
                let scope_seq = hash_to_seq[&scope];
                format!(
                    "    [op |-> \"deliver\", writer |-> \"{}\", to |-> \"Human\", parent |-> 0, rule |-> \"none\", scope |-> {}, kind |-> \"input\", refs |-> {}]",
                    tla_role(writer_role),
                    scope_seq,
                    refs_tla
                )
            }
        };
        entries.push(entry);
    }

    assert_eq!(entries.len(), 9);
    let tla_module = format!(
        "---------------------------- MODULE TraceData ----------------------------\n\
         Trace == <<\n\
         {}\n\
         >>\n\
         ===========================================================================\n",
        entries.join(",\n")
    );

    if let Ok(out_path) = std::env::var("DDP_EXPORT_TRACE_PATH") {
        let p = PathBuf::from(out_path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, &tla_module).unwrap();
    }
}
