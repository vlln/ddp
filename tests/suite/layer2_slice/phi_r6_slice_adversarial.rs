use std::fs;
use std::path::PathBuf;
use std::process::Command;

use rusqlite::Connection;
use serde_json::{json, Value};

use ddp::crypto::{decode_hex32, hex_encode, sha256};
use ddp::mcp::dispatch_tool;
use ddp::ops::{start_project, verify_target_path, verify_target_path_with_rules};
use ddp::slice::export_causal_slice;
use ddp::unpack::{unpack_bundle, UnpackScope};

fn call_tool(root: &std::path::Path, name: &str, args: Value) -> Value {
    let blocks = dispatch_tool(root, name, &args).expect("mcp tool should succeed");
    serde_json::from_str(blocks[0]["text"].as_str().unwrap()).unwrap()
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ddp"))
}

/// A1.1 + A1.2 (Guardrail):
/// When hash H is referenced ONLY by an `external != null` record in C(T) while a stripped
/// non-closure record registered the same hash H as a controlled blob (`external == null`),
/// the sliced bundle MUST NOT leak the blob bytes into `blobs`.
/// Conversely, when C(T) includes both an external and a controlled reference to H, H MUST
/// be materialized as `storage = 'inline'` with verified bytes.
#[test]
fn phi_r6_slice_external_only_hash_does_not_leak_stripped_local_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("seed.txt"), b"seed\n").unwrap();

    let payload = b"shared-payload-bytes-for-external-downgrade-test\n";
    let payload_hash = hex_encode(&sha256(payload));
    let ext_file = root.join("external_raw.bin");
    fs::write(&ext_file, payload).unwrap();

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("external downgrade slice test"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let seed_ref = format!("#{}", start.registered_inputs[0].0);

    // Branch 1 (target): orient -> decision -> register external pointer for payload_hash
    let o1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [seed_ref],
            "item": { "name": "notes/o1.md", "content_utf8": "orient 1" }
        }),
    );
    let d1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "decision",
            "predecessors": [o1["seq"]],
            "item": { "name": "notes/d1.md", "content_utf8": "decision 1" }
        }),
    );
    let ext_reg = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [d1["seq"]],
            "item": {
                "name": "data/ext_ptr.bin",
                "external": {
                    "source": ext_file.to_string_lossy(),
                    "hash": payload_hash,
                    "size": payload.len(),
                    "note": "external pointer only"
                }
            }
        }),
    );

    // Branch 2 (stripped later register in same scope): Rule 6 only pulls *prior* registers,
    // so a later register is stripped from C(ext_reg).
    let ctrl_reg = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [d1["seq"]],
            "item": {
                "name": "data/controlled_copy.bin",
                "source_path": "external_raw.bin"
            }
        }),
    );

    // Export slice targeting ONLY ext_reg (ctrl_reg is strictly later, thus in spine)
    let slice_ext_only = tmp.path().join("slice_ext_only.ddp");
    let rep1 = export_causal_slice(
        root,
        &[ext_reg["seq"].as_str().unwrap().to_string()],
        &slice_ext_only,
    )
    .unwrap();
    assert!(
        rep1.spine >= 1,
        "later controlled register should be in spine"
    );

    // Verify offline
    verify_target_path(&slice_ext_only, None, None)
        .expect("external-only slice must verify cleanly");

    // Assert payload_hash is NOT leaked into `blobs` table
    let conn = Connection::open(&slice_ext_only).unwrap();
    let hash_bytes = decode_hex32(&payload_hash).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM blobs WHERE hash = ?1",
            [hash_bytes.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 0,
        "external-only hash in C(T) MUST NOT leak controlled blob bytes from stripped record"
    );

    // A1.2: Export slice targeting ctrl_reg (closure contains BOTH ext_reg and ctrl_reg)
    let slice_dual = tmp.path().join("slice_dual.ddp");
    export_causal_slice(
        root,
        &[ctrl_reg["seq"].as_str().unwrap().to_string()],
        &slice_dual,
    )
    .unwrap();
    verify_target_path(&slice_dual, None, None).expect("dual-referenced slice must verify");
    let conn2 = Connection::open(&slice_dual).unwrap();
    let (storage, data): (String, Option<Vec<u8>>) = conn2
        .query_row(
            "SELECT storage, data FROM blobs WHERE hash = ?1",
            [hash_bytes.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(storage, "inline");
    assert_eq!(data.as_deref(), Some(payload.as_slice()));
}

/// A3.2 + A3.3 + A3.5 + A3.6 (Guardrail):
/// Verify `--expect-head` when head resides in `spine`, `--expect-target` for kept vs `spine`
/// hashes, `ddp unpack --target` on a `spine` record (fail-closed), and `ddp unpack` on an
/// `external != null` target in a sliced bundle.
#[test]
fn phi_r6_slice_expect_head_and_target_in_spine_and_unpack() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("seed.txt"), b"seed-data\n").unwrap();
    let ext_path = root.join("big_ext.dat");
    let ext_bytes = b"external-dataset-content\n";
    fs::write(&ext_path, ext_bytes).unwrap();
    let ext_hash = hex_encode(&sha256(ext_bytes));

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("spine expect-head/target & unpack test"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let seed_ref = format!("#{}", start.registered_inputs[0].0);

    let o1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [seed_ref],
            "item": { "name": "o1.md", "content_utf8": "orient" }
        }),
    );
    let d1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "decision",
            "predecessors": [o1["seq"]],
            "item": { "name": "d1.md", "content_utf8": "decision" }
        }),
    );
    let ext_reg = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [d1["seq"]],
            "item": {
                "name": "ext/raw.dat",
                "external": {
                    "source": ext_path.to_string_lossy(),
                    "hash": ext_hash,
                    "size": ext_bytes.len()
                }
            }
        }),
    );
    // Tail record that will live in `spine`
    let tail_reg = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "file",
            "predecessors": [d1["seq"]],
            "item": { "name": "tail.txt", "content_utf8": "tail in spine" }
        }),
    );
    let kept_hash = decode_hex32(ext_reg["coord"].as_str().unwrap()).unwrap();
    let spine_hash = decode_hex32(tail_reg["coord"].as_str().unwrap()).unwrap();
    let spine_seq_ref = tail_reg["seq"].as_str().unwrap().to_string();

    let slice_path = tmp.path().join("slice.ddp");
    export_causal_slice(
        root,
        &[ext_reg["seq"].as_str().unwrap().to_string()],
        &slice_path,
    )
    .unwrap();

    // A3.3: --expect-head pointing to tail record in spine MUST PASS; wrong head MUST FAIL
    verify_target_path_with_rules(&slice_path, Some(&spine_hash), None, None)
        .expect("--expect-head in spine must verify");
    let wrong_head = [0u8; 32];
    assert!(
        verify_target_path_with_rules(&slice_path, Some(&wrong_head), None, None).is_err(),
        "wrong --expect-head must fail"
    );

    // A3.2: --expect-target kept_hash PASSES; --expect-target spine_hash FAILS
    verify_target_path_with_rules(&slice_path, None, Some(&kept_hash), None)
        .expect("--expect-target kept record must verify");
    assert!(
        verify_target_path_with_rules(&slice_path, None, Some(&spine_hash), None).is_err(),
        "--expect-target pointing to spine record must fail"
    );

    // A3.5: ddp unpack --target pointing to spine record MUST fail closed without writing files
    let out_spine = tmp.path().join("unpack_spine");
    let err = unpack_bundle(
        &slice_path,
        &out_spine,
        UnpackScope::Target(spine_seq_ref),
        false,
    );
    assert!(err.is_err(), "unpack on spine target must fail");
    assert!(
        !out_spine.exists() || fs::read_dir(&out_spine).unwrap().next().is_none(),
        "failed unpack must not leave output files"
    );

    // A3.6: ddp unpack on external != null target succeeds with 0 files written + skipped_external
    let out_ext = tmp.path().join("unpack_ext");
    let urep = unpack_bundle(
        &slice_path,
        &out_ext,
        UnpackScope::Target(ext_reg["seq"].as_str().unwrap().to_string()),
        false,
    )
    .expect("unpack on external target should succeed with skipped_external");
    assert_eq!(urep.files_written, 0);
    assert_eq!(urep.skipped_external.len(), 1);
    assert_eq!(urep.skipped_external[0].1, "ext/raw.dat");
}

/// A3.1 (Defect Probe):
/// Spec 01 §3 specifies `meta.targets` as the JSON array of 64-hex target record hashes for
/// sliced bundles. `ddp verify` MUST reject a sliced bundle whose `meta.targets` has been
/// tampered to (a) invalid JSON, (b) missing key, or (c) a hash that resides in `spine` rather
/// than `records`.
#[test]
fn phi_r6_slice_meta_targets_integrity_tamper() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("seed.txt"), b"seed\n").unwrap();

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("meta.targets tamper test"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let seed_ref = format!("#{}", start.registered_inputs[0].0);

    let o1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [seed_ref],
            "item": { "name": "o1.md", "content_utf8": "orient 1" }
        }),
    );
    let tail = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [seed_ref],
            "item": { "name": "o2.md", "content_utf8": "orient 2 in spine" }
        }),
    );
    let spine_hash = tail["coord"].as_str().unwrap().to_string();

    let base_slice = tmp.path().join("base.ddp");
    export_causal_slice(
        root,
        &[o1["seq"].as_str().unwrap().to_string()],
        &base_slice,
    )
    .unwrap();
    verify_target_path(&base_slice, None, None).expect("untampered slice verifies");

    // Case 1: tamper meta.targets to point to a hash in spine
    let tamper_spine = tmp.path().join("tamper_spine_target.ddp");
    fs::copy(&base_slice, &tamper_spine).unwrap();
    {
        let conn = Connection::open(&tamper_spine).unwrap();
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'targets'",
            [json!([spine_hash]).to_string()],
        )
        .unwrap();
    }
    assert!(
        verify_target_path(&tamper_spine, None, None).is_err(),
        "verify MUST reject sliced bundle whose meta.targets points to a spine hash"
    );

    // Case 2: tamper meta.targets to invalid JSON
    let tamper_json = tmp.path().join("tamper_bad_json.ddp");
    fs::copy(&base_slice, &tamper_json).unwrap();
    {
        let conn = Connection::open(&tamper_json).unwrap();
        conn.execute(
            "UPDATE meta SET value = 'not-valid-json' WHERE key = 'targets'",
            [],
        )
        .unwrap();
    }
    assert!(
        verify_target_path(&tamper_json, None, None).is_err(),
        "verify MUST reject sliced bundle with malformed meta.targets JSON"
    );

    // Case 3: delete meta.targets key completely
    let tamper_missing = tmp.path().join("tamper_missing_targets.ddp");
    fs::copy(&base_slice, &tamper_missing).unwrap();
    {
        let conn = Connection::open(&tamper_missing).unwrap();
        conn.execute("DELETE FROM meta WHERE key = 'targets'", [])
            .unwrap();
    }
    assert!(
        verify_target_path(&tamper_missing, None, None).is_err(),
        "verify MUST reject sliced bundle missing meta.targets"
    );
}

/// A4.1 + A4.2 + A4.3 (Defect Probe + Guardrail):
/// Empty and nonexistent target args fail cleanly without creating output files;
/// duplicate target coordinates (same `#seq` twice, or `#seq` + its hex hash) MUST be
/// deduplicated in both `SliceExportReport.targets` and SQLite `meta.targets`.
#[test]
fn phi_r6_slice_duplicate_empty_and_nonexistent_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("seed.txt"), b"seed\n").unwrap();

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("duplicate targets test"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let seed_ref = format!("#{}", start.registered_inputs[0].0);

    let o1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [seed_ref],
            "item": { "name": "o1.md", "content_utf8": "orient" }
        }),
    );
    let seq_ref = o1["seq"].as_str().unwrap().to_string();
    let hash_ref = o1["coord"].as_str().unwrap().to_string();

    // A4.2: empty target_coords
    let out_empty = tmp.path().join("empty.ddp");
    assert!(export_causal_slice(root, &[], &out_empty).is_err());
    assert!(!out_empty.exists());

    // A4.3: nonexistent target_coord
    let out_missing = tmp.path().join("missing.ddp");
    assert!(export_causal_slice(root, &["#999".to_string()], &out_missing).is_err());
    assert!(!out_missing.exists());

    // A4.1: duplicate targets (#seq and its 64-hex record_hash)
    let out_dup = tmp.path().join("dup.ddp");
    let rep = export_causal_slice(root, &[seq_ref, hash_ref.clone()], &out_dup).unwrap();
    assert_eq!(
        rep.targets.len(),
        1,
        "SliceExportReport.targets must deduplicate identical target hashes, got: {:?}",
        rep.targets
    );
    let conn = Connection::open(&out_dup).unwrap();
    let meta_targets: String = conn
        .query_row("SELECT value FROM meta WHERE key = 'targets'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let parsed: Vec<String> = serde_json::from_str(&meta_targets).unwrap();
    assert_eq!(
        parsed,
        vec![hash_ref],
        "meta.targets in SQLite must be deduplicated"
    );
}

/// A3.4 (Guardrail):
/// Verify Layer 1 rejects sliced bundles with (a) overlapping `seq` in both `records` and `spine`,
/// and (b) broken `spine.prev`, and that `ddp verify` CLI exits non-zero.
#[test]
fn phi_r6_slice_spine_tamper_invariants() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("seed.txt"), b"seed\n").unwrap();

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("spine invariants tamper test"),
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let seed_ref = format!("#{}", start.registered_inputs[0].0);

    let o1 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [seed_ref],
            "item": { "name": "o1.md", "content_utf8": "orient 1" }
        }),
    );
    let _o2 = call_tool(
        root,
        "ddp_register",
        json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [seed_ref],
            "item": { "name": "o2.md", "content_utf8": "orient 2" }
        }),
    );

    let base_slice = tmp.path().join("base_spine.ddp");
    export_causal_slice(
        root,
        &[o1["seq"].as_str().unwrap().to_string()],
        &base_slice,
    )
    .unwrap();

    // (a) overlap: duplicate a record seq into spine
    let overlap = tmp.path().join("overlap.ddp");
    fs::copy(&base_slice, &overlap).unwrap();
    {
        let conn = Connection::open(&overlap).unwrap();
        let (rh, prev): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT record_hash, prev FROM records WHERE seq = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO spine (seq, record_hash, prev) VALUES (1, ?1, ?2)",
            rusqlite::params![rh, prev],
        )
        .unwrap();
    }
    assert!(
        verify_target_path(&overlap, None, None).is_err(),
        "overlapping seq in records and spine must be rejected"
    );

    // (b) broken spine.prev
    let bad_prev = tmp.path().join("bad_prev.ddp");
    fs::copy(&base_slice, &bad_prev).unwrap();
    {
        let conn = Connection::open(&bad_prev).unwrap();
        let flipped = vec![0xAAu8; 32];
        conn.execute("UPDATE spine SET prev = ?1", [flipped.as_slice()])
            .unwrap();
    }
    assert!(
        verify_target_path(&bad_prev, None, None).is_err(),
        "broken spine.prev must be rejected"
    );

    // (c) verify CLI also fails non-zero on tampered bundle
    let out = Command::new(bin())
        .args(["verify", bad_prev.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success(), "ddp verify CLI must exit non-zero");
}
