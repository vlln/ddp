use std::fs;
use std::os::unix::fs::PermissionsExt;

use ddp::crypto::{generate_keypair, hex_encode, sha256};
use ddp::error::DdpError;
use ddp::layer1::{
    blobs_dir_path, insert_record_in_tx, load_all_records, open_runtime_rw, sign_new_record,
    upsert_blob_inline, upsert_blob_local,
};
use ddp::layer2::parse_body_op;
use ddp::layer3::{probe_checker_sandbox_level, replay_and_verify_l2_l3, RuleRegistry};
use ddp::ops::{append_record_locked, gc_orphan_blobs, load_role_key, start_project};
use serde_json::json;
use tempfile::tempdir;

fn make_register_body_with_note(note: &str) -> Vec<u8> {
    let scope = hex_encode(&[0x11u8; 32]);
    let hash = hex_encode(&[0x22u8; 32]);
    serde_json::to_vec(&json!({
        "op": "register",
        "scope": scope,
        "kind": "input",
        "item": {
            "name": "data/sample.bin",
            "hash": hash,
            "size": 100,
            "mime": "application/octet-stream",
            "external": {
                "source": "/tmp/sample.bin",
                "note": note
            }
        },
        "meta": {}
    }))
    .unwrap()
}

#[test]
fn b1_1_external_note_rejects_control_and_bidi_chars() {
    // ASCII control char \x07 (BEL)
    let err_ctrl = parse_body_op(&make_register_body_with_note("bad\x07note"))
        .expect_err("external.note with ASCII control char must be rejected");
    assert!(
        err_ctrl.to_string().contains("item.external.note"),
        "expected item.external.note error, got: {err_ctrl}"
    );

    // Unicode Bidi override \u{202E} (RLO)
    let err_bidi = parse_body_op(&make_register_body_with_note("safe\u{202E}fdp.exe"))
        .expect_err("external.note with Unicode Bidi override must be rejected");
    assert!(
        err_bidi.to_string().contains("item.external.note"),
        "expected item.external.note error, got: {err_bidi}"
    );

    // Clean note still succeeds
    parse_body_op(&make_register_body_with_note("raw telemetry capture v1"))
        .expect("clean external.note should be accepted");
}

#[test]
fn b1_2_genesis_idempotency_key_retry_returns_same_record() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let reg = RuleRegistry::new(vec![]);

    let host_sk = generate_keypair();
    let human_sk = generate_keypair();
    let host_pk = hex_encode(host_sk.verifying_key().as_bytes());
    let human_pk = hex_encode(human_sk.verifying_key().as_bytes());

    let genesis_body = json!({
        "op": "submit",
        "to": human_pk,
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": {
            "chain_id": "gen-idemp-chain",
            "idempotency_key": "genesis-key-1",
            "bootstrap": {
                "human": human_pk,
                "host": host_pk,
                "environments": []
            },
            "rule_pins": {
                "ooda": reg.builtin_pin("ooda").unwrap(),
                "execution": reg.builtin_pin("execution").unwrap()
            }
        }
    });

    let (seq1, hash1, hit1) =
        append_record_locked(root, &host_sk, &genesis_body, vec![], vec![], false, false)
            .expect("initial genesis commit should succeed");
    assert_eq!(seq1, 1);
    assert!(!hit1);

    // Retry with identical genesis body and idempotency_key
    let (seq2, hash2, hit2) =
        append_record_locked(root, &host_sk, &genesis_body, vec![], vec![], false, false)
            .expect("genesis idempotency retry should return existing record");
    assert_eq!(seq2, seq1);
    assert_eq!(hash2, hash1);
    assert!(hit2, "retry must report idempotent hit = true");

    // Different genesis body reusing same idempotency_key must conflict
    let mut altered = genesis_body.clone();
    altered["meta"]["chain_id"] = json!("different-chain-id");
    let conflict = append_record_locked(root, &host_sk, &altered, vec![], vec![], false, false);
    assert!(
        matches!(conflict, Err(DdpError::IdempotencyConflict(_))),
        "expected IdempotencyConflict, got: {conflict:?}"
    );
}

#[test]
fn b1_3_blob_dir_materializes_exact_raw_body_bytes() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    // Create a checker that reads <blob_dir>/<record.body> and verifies SHA-256 equals record.body
    let chk_dir = root.join(".ddp").join("rules").join("rawchk");
    fs::create_dir_all(&chk_dir).unwrap();
    fs::set_permissions(&chk_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let chk_path = chk_dir.join("checker");
    let script = r#"#!/usr/bin/env python3
import hashlib, json, os, sys
payload = json.load(sys.stdin)
body_hex = payload["record"]["body"]
blob_path = os.path.join(payload["blob_dir"], body_hex)
with open(blob_path, "rb") as f:
    raw = f.read()
actual = hashlib.sha256(raw).hexdigest()
if actual != body_hex:
    print(json.dumps({"ok": False, "code": "body_sha_mismatch", "hint": f"{actual} != {body_hex}"}))
    sys.exit(0)
# Also verify non-canonical whitespace survived verbatim
if b"  \n" not in raw and b"\"z_first\"" not in raw:
    print(json.dumps({"ok": False, "code": "body_reserialized", "hint": "raw whitespace/order lost"}))
    sys.exit(0)
print(json.dumps({"ok": True}))
"#;
    fs::write(&chk_path, script).unwrap();
    fs::set_permissions(&chk_path, fs::Permissions::from_mode(0o755)).unwrap();
    let chk_pin = hex_encode(&sha256(script.as_bytes()));

    let reg = RuleRegistry::new(vec![root.join(".ddp").join("rules")]);
    let conn = open_runtime_rw(root).unwrap();

    let host_sk = generate_keypair();
    let human_sk = generate_keypair();
    let agent_sk = generate_keypair();
    let host_pk = hex_encode(host_sk.verifying_key().as_bytes());
    let human_pk = hex_encode(human_sk.verifying_key().as_bytes());
    let agent_pk = hex_encode(agent_sk.verifying_key().as_bytes());

    let b1 = serde_json::to_vec(&json!({
        "op": "submit",
        "to": human_pk,
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": {
            "chain_id": "raw-body-chain",
            "bootstrap": { "human": human_pk, "host": host_pk, "environments": [] },
            "rule_pins": {
                "rawchk": chk_pin,
                "execution": reg.builtin_pin("execution").unwrap()
            }
        }
    }))
    .unwrap();
    let r1 = sign_new_record(1, [0u8; 32], &host_sk, sha256(&b1), vec![]).unwrap();
    insert_record_in_tx(&conn, &r1, &b1, Some("raw-body-chain")).unwrap();

    let b2 = serde_json::to_vec(&json!({
        "op": "submit",
        "to": agent_pk,
        "rule": ["execution", "rawchk"],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": { "to_role": "agent" }
    }))
    .unwrap();
    let r2 = sign_new_record(2, r1.record_hash, &human_sk, sha256(&b2), vec![]).unwrap();
    insert_record_in_tx(&conn, &r2, &b2, None).unwrap();

    let item_bytes = b"hello raw";
    let item_h = sha256(item_bytes);
    upsert_blob_inline(&conn, &item_h, item_bytes).unwrap();

    // Deliberately non-canonical key order and whitespace!
    let b3 = format!(
        "{{\n  \"z_first\": 1,\n  \"op\": \"register\",\n  \"scope\": \"{}\",\n  \"kind\": \"file\",\n  \"item\": {{ \"name\": \"out/a.txt\", \"hash\": \"{}\", \"size\": {}, \"mime\": \"text/plain\", \"external\": null }},\n  \"meta\": {{}}\n}}\n",
        hex_encode(&r2.record_hash),
        hex_encode(&item_h),
        item_bytes.len()
    )
    .into_bytes();
    let r3 = sign_new_record(3, r2.record_hash, &agent_sk, sha256(&b3), vec![]).unwrap();
    insert_record_in_tx(&conn, &r3, &b3, None).unwrap();

    let all = load_all_records(&conn).unwrap();
    replay_and_verify_l2_l3(&all, &conn, None, &reg, Some("raw-body-chain"))
        .expect("checker must see exact raw body_bytes matching rec.body SHA-256");
}

#[test]
fn b1_4_external_checker_fd_exec_and_sandbox_probe() {
    let level = probe_checker_sandbox_level();
    #[cfg(target_os = "linux")]
    assert!(
        level == "linux-landlock-no-new-privs-killpg"
            || level == "linux-no-new-privs-rlimit-killpg",
        "unexpected Linux sandbox level: {level}"
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(level, "unsandboxed-clean-env-killpg");

    let dir = tempdir().unwrap();
    let root = dir.path();

    // Checker asserts argv[0] uses /proc/self/fd/ on Linux
    let chk_dir = root.join(".ddp").join("rules").join("fdchk");
    fs::create_dir_all(&chk_dir).unwrap();
    fs::set_permissions(&chk_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let chk_path = chk_dir.join("checker");
    let script = r#"#!/usr/bin/env python3
import json, sys
argv0 = sys.argv[0]
if sys.platform.startswith("linux") and not argv0.startswith("/proc/self/fd/"):
    print(json.dumps({"ok": False, "code": "not_fd_exec", "hint": f"expected /proc/self/fd/..., got {argv0}"}))
    sys.exit(0)
print(json.dumps({"ok": True}))
"#;
    fs::write(&chk_path, script).unwrap();
    fs::set_permissions(&chk_path, fs::Permissions::from_mode(0o755)).unwrap();

    let summary = start_project(
        root,
        &[],
        &["fdchk".to_string()],
        "default",
        Some("fd exec test"),
        None,
    )
    .unwrap();
    let agent_sk = load_role_key(root, "agent", None).unwrap();

    // Trigger checker via submit (register/deliver both work; deliver with empty refs triggers it too)
    let deliver_body = json!({
        "op": "deliver",
        "scope": summary.task_scope_hash,
        "meta": {}
    });
    append_record_locked(root, &agent_sk, &deliver_body, vec![], vec![], false, false)
        .expect("shebang checker must execute via /proc/self/fd/<fd> on Linux");

    // Also verify insecure plugin dir permissions (group/world-writable) are rejected on Unix
    fs::set_permissions(&chk_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let verify_res = ddp::ops::load_verified_runtime_state(root);
    assert!(
        verify_res.is_err(),
        "group/world-writable plugin dir must be rejected"
    );
    let err_msg = verify_res.unwrap_err().to_string();
    assert!(
        err_msg.contains("checker_dir_insecure"),
        "expected checker_dir_insecure, got: {err_msg}"
    );
}

#[test]
fn b1_5_gc_orphan_blobs_preserves_reachable_and_removes_orphans() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    fs::write(root.join("input.txt"), b"reachable input data").unwrap();
    let _summary = start_project(
        root,
        &["input.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("gc test"),
        None,
    )
    .unwrap();

    let blobs_dir = blobs_dir_path(root);
    let conn = open_runtime_rw(root).unwrap();

    // Create a local CAS blob that IS referenced by a chain record
    let ref_bytes = b"local referenced blob payload";
    let ref_hash = sha256(ref_bytes);
    let ref_hex = hex_encode(&ref_hash);
    let ref_shard = blobs_dir.join(&ref_hex[0..2]);
    fs::create_dir_all(&ref_shard).unwrap();
    let ref_path = ref_shard.join(&ref_hex);
    fs::write(&ref_path, ref_bytes).unwrap();
    upsert_blob_local(&conn, &ref_hash, ref_bytes.len() as u64).unwrap();
    drop(conn);

    // Register that local blob into the chain so it is reachable
    let human_sk = load_role_key(root, "human", None).unwrap();
    let (state, _) = ddp::ops::load_verified_runtime_state(root).unwrap();
    let gen_hex = hex_encode(&state.genesis_hash.unwrap());
    let reg_body = json!({
        "op": "register",
        "scope": gen_hex,
        "kind": "input",
        "item": {
            "name": "local.bin",
            "hash": ref_hex,
            "size": ref_bytes.len(),
            "mime": "application/octet-stream",
            "external": null
        },
        "meta": {}
    });
    append_record_locked(root, &human_sk, &reg_body, vec![], vec![], false, false).unwrap();

    // Plant an unreferenced orphan blob file directly in .ddp/blobs/
    let orphan_bytes = b"orphan garbage blob bytes to clean up";
    let orphan_hash = sha256(orphan_bytes);
    let orphan_hex = hex_encode(&orphan_hash);
    let orphan_shard = blobs_dir.join(&orphan_hex[0..2]);
    fs::create_dir_all(&orphan_shard).unwrap();
    let orphan_path = orphan_shard.join(&orphan_hex);
    fs::write(&orphan_path, orphan_bytes).unwrap();

    // Dry run: detects orphan but does NOT delete it
    let dry = gc_orphan_blobs(root, true).unwrap();
    assert!(dry.dry_run);
    assert!(dry.scanned >= 2);
    assert_eq!(dry.orphans, 1);
    assert_eq!(dry.removed, 0);
    assert_eq!(dry.freed_bytes, 0);
    assert!(
        ref_path.exists(),
        "referenced blob must exist after dry run"
    );
    assert!(
        orphan_path.exists(),
        "orphan blob must still exist after dry run"
    );

    // Real GC run: deletes ONLY the orphan blob
    let real = gc_orphan_blobs(root, false).unwrap();
    assert!(!real.dry_run);
    assert_eq!(real.orphans, 1);
    assert_eq!(real.removed, 1);
    assert_eq!(real.freed_bytes, orphan_bytes.len() as u64);
    assert!(ref_path.exists(), "referenced blob must be preserved");
    assert!(!orphan_path.exists(), "orphan blob must be deleted");

    // Chain still verifies cleanly after GC
    ddp::ops::load_verified_runtime_state(root).expect("chain must remain valid after GC");
}
