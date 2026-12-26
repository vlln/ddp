use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

use ddp::crypto::{hex_encode, sha256};
use ddp::layer1::{blobs_dir_path, chain_db_path, export_delivery_bundle};
use ddp::mcp::dispatch_tool;
use ddp::ops::{start_project, verify_target_path};
use ddp::unpack::{unpack_bundle, UnpackScope};
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ddp")
}

fn read_mcp_json(content: &[Value]) -> Value {
    let txt = content[0]["text"].as_str().expect("mcp text payload");
    serde_json::from_str(txt).expect("valid json in mcp text")
}

fn local_blob_path(root: &Path, hash: &[u8; 32]) -> std::path::PathBuf {
    let h = hex_encode(hash);
    blobs_dir_path(root).join(&h[0..2]).join(&h)
}

#[test]
fn obs_r4_1_local_cas_export_materialization_and_ondisk_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 320 KiB payload > 256 KiB INLINE_BLOB_THRESHOLD -> must land in storage='local'
    let big_bytes: Vec<u8> = (0..(320 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
    let big_hash = sha256(&big_bytes);
    fs::write(root.join("large_artifact.bin"), &big_bytes).unwrap();

    let _start = start_project(
        root,
        &["large_artifact.bin".to_string()],
        &["ooda".to_string()],
        "default",
        Some("Local CAS >256KiB observer"),
        None,
    )
    .unwrap();

    // 1. Runtime DB must store it as storage='local' with NULL data, and file in .ddp/blobs/<h[0:2]>/<h>
    let blob_path = local_blob_path(root, &big_hash);
    assert!(
        blob_path.is_file(),
        "expected local CAS blob at {}",
        blob_path.display()
    );
    {
        let c = Connection::open_with_flags(chain_db_path(root), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
        let (storage, data_opt): (String, Option<Vec<u8>>) = c
            .query_row(
                "SELECT storage, data FROM blobs WHERE hash = ?1",
                params![big_hash.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(storage, "local");
        assert!(data_opt.is_none(), "local blob row must have data = NULL");
    }

    // 2. Export delivery bundle: must materialize to storage='inline' with zero storage='local' rows
    let bundle = root.join("delivery.ddp");
    export_delivery_bundle(root, &bundle).unwrap();
    {
        let bc = Connection::open_with_flags(&bundle, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let local_count: i64 = bc
            .query_row(
                "SELECT COUNT(*) FROM blobs WHERE storage = 'local'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            local_count, 0,
            "exported bundle must have zero storage='local' rows"
        );

        let (storage, data_opt, size): (String, Option<Vec<u8>>, i64) = bc
            .query_row(
                "SELECT storage, data, size FROM blobs WHERE hash = ?1",
                params![big_hash.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(storage, "inline");
        assert_eq!(size as usize, big_bytes.len());
        let data = data_opt.expect("materialized inline blob must have non-null data");
        assert_eq!(sha256(&data), big_hash);
    }

    // 3. Baseline runtime verify succeeds before corruption
    verify_target_path(root, None, None).expect("healthy runtime dir must verify");

    // 4a. Single-byte flip (same length, bad SHA-256) in .ddp/blobs/... must FAIL ddp verify
    // CAS blobs are stored read-only (0444/0400); make writable as owner to simulate disk corruption.
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&blob_path).unwrap().permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&blob_path, perms).unwrap();
    }
    let mut flipped = big_bytes.clone();
    flipped[1024] ^= 0x01;
    fs::write(&blob_path, &flipped).unwrap();
    assert!(
        verify_target_path(root, None, None).is_err(),
        "bit-flipped local CAS blob must fail verify_target_path"
    );
    let out_flip = Command::new(bin())
        .args(["verify"])
        .arg(root)
        .output()
        .unwrap();
    assert!(
        !out_flip.status.success(),
        "CLI ddp verify must fail on bit-flipped local CAS blob"
    );

    // 4b. Truncated local CAS blob must FAIL ddp verify
    fs::write(&blob_path, &big_bytes[..big_bytes.len() - 17]).unwrap();
    assert!(
        verify_target_path(root, None, None).is_err(),
        "truncated local CAS blob must fail verify_target_path"
    );
    let out_trunc = Command::new(bin())
        .args(["verify"])
        .arg(root)
        .output()
        .unwrap();
    assert!(
        !out_trunc.status.success(),
        "CLI ddp verify must fail on truncated local CAS blob"
    );

    // 4c. Deleted local CAS blob must FAIL ddp verify
    fs::remove_file(&blob_path).unwrap();
    assert!(
        verify_target_path(root, None, None).is_err(),
        "missing local CAS blob must fail verify_target_path"
    );

    // 4d. Offline bundle remains independently valid even after runtime CAS blob deletion
    let out_bundle = Command::new(bin())
        .args(["verify"])
        .arg(&bundle)
        .output()
        .unwrap();
    assert!(
        out_bundle.status.success(),
        "offline bundle must still verify independently after runtime CAS deletion: {}",
        String::from_utf8_lossy(&out_bundle.stderr)
    );
}

#[test]
fn obs_r4_2_external_pointers_ddp_boundary_and_bundle_unpack_skip() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let ext_dir = tempfile::tempdir().unwrap();
    let valid_ext = ext_dir.path().join("external_dataset.csv");
    let valid_ext_bytes = b"col1,col2\n1,2\n";
    fs::write(&valid_ext, valid_ext_bytes).unwrap();
    let valid_ext_hash = sha256(valid_ext_bytes);

    fs::create_dir_all(root.join("subdir")).unwrap();
    fs::write(root.join("seed.txt"), b"seed").unwrap();

    let start = start_project(
        root,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("External pointer boundary observer"),
        None,
    )
    .unwrap();
    let scope_str = format!("#{}", start.task_scope_seq);
    let seed_seq = format!("#{}", start.registered_inputs[0].0);

    // 1. Direct relative path into .ddp/keys/ must be hard-rejected
    let r_direct = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "orient",
            "predecessors": [seed_seq],
            "item": {
                "name": "bad/key_direct.txt",
                "external": { "source": ".ddp/keys/human.key", "note": "direct" }
            }
        }),
    );
    assert!(
        r_direct.is_err(),
        "external.source pointing directly into .ddp/keys/ must fail"
    );

    // 2. Traversal via ../ into .ddp/ must be hard-rejected
    let r_trav = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "orient",
            "predecessors": [seed_seq],
            "item": {
                "name": "bad/chain_trav.txt",
                "external": { "source": "subdir/../.ddp/chain.ddp", "note": "traversal" }
            }
        }),
    );
    assert!(
        r_trav.is_err(),
        "external.source traversing via ../ into .ddp/ must fail"
    );

    // 3. Symlink outside .ddp/ targeting .ddp/keys/human.key must be hard-rejected
    let sneak_link = ext_dir.path().join("innocent_link.key");
    symlink(root.join(".ddp/keys/human.key"), &sneak_link).unwrap();
    let r_sym = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "orient",
            "predecessors": [seed_seq],
            "item": {
                "name": "bad/key_symlink.txt",
                "external": { "source": sneak_link.to_str().unwrap(), "note": "symlink" }
            }
        }),
    );
    assert!(
        r_sym.is_err(),
        "external.source symlink resolving into .ddp/keys/ must fail"
    );

    // 4. Valid external pointer outside .ddp/ succeeds
    let reg_out = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "orient",
            "predecessors": [seed_seq],
            "item": {
                "name": "refs/external_dataset.csv",
                "external": { "source": valid_ext.to_str().unwrap(), "note": "valid raw data" }
            }
        }),
    )
    .unwrap();
    let ext_seq = read_mcp_json(&reg_out)["seq"].as_str().unwrap().to_string();

    // 5. Export bundle: external item payload must NOT be copied into blobs table
    let bundle = root.join("delivery.ddp");
    export_delivery_bundle(root, &bundle).unwrap();
    {
        let bc = Connection::open_with_flags(&bundle, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let cnt: i64 = bc
            .query_row(
                "SELECT COUNT(*) FROM blobs WHERE hash = ?1",
                params![valid_ext_hash.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            cnt, 0,
            "external pointer payload must not be inlined in bundle blobs table"
        );
    }

    // 6. CLI ddp unpack --target <ext_seq> skips cleanly and populates skipped_external
    let out_ext = root.join("out_ext");
    let cli_ext = Command::new(bin())
        .args(["unpack"])
        .arg(&bundle)
        .args(["-o"])
        .arg(&out_ext)
        .args(["--target", &ext_seq])
        .output()
        .unwrap();
    assert!(
        cli_ext.status.success(),
        "unpack --target <external> must succeed cleanly: {}",
        String::from_utf8_lossy(&cli_ext.stderr)
    );
    let summary: Value = serde_json::from_slice(&cli_ext.stdout).unwrap();
    assert_eq!(summary["files_written"].as_u64().unwrap(), 0);
    let skipped = summary["skipped_external"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0][1].as_str().unwrap(), "refs/external_dataset.csv");
    assert_eq!(skipped[0][2].as_str().unwrap(), valid_ext.to_str().unwrap());
    assert!(
        !out_ext.join("refs/external_dataset.csv").exists(),
        "external file must not be written to unpack output dir"
    );

    // 7. CLI ddp unpack --all-records writes seed.txt and skips external
    let out_all = root.join("out_all");
    let cli_all = Command::new(bin())
        .args(["unpack"])
        .arg(&bundle)
        .args(["-o"])
        .arg(&out_all)
        .args(["--all-records"])
        .output()
        .unwrap();
    assert!(cli_all.status.success());
    let summary_all: Value = serde_json::from_slice(&cli_all.stdout).unwrap();
    assert_eq!(summary_all["files_written"].as_u64().unwrap(), 1);
    assert_eq!(summary_all["skipped_external"].as_array().unwrap().len(), 1);
}

#[test]
fn obs_r4_3_meta_chain_id_mutation_and_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("doc.md"), b"hello chain").unwrap();

    let _start = start_project(
        root,
        &["doc.md".to_string()],
        &["ooda".to_string()],
        "default",
        Some("chain_id integrity observer"),
        None,
    )
    .unwrap();

    let bundle = root.join("delivery.ddp");
    export_delivery_bundle(root, &bundle).unwrap();

    // Baseline healthy bundle verifies
    verify_target_path(&bundle, None, None).expect("baseline bundle must verify");

    // 1. Mutate meta.chain_id to a different value (keeping #1 untouched) -> MUST FAIL
    let mutated = root.join("delivery_mutated_cid.ddp");
    fs::copy(&bundle, &mutated).unwrap();
    {
        let c = Connection::open(&mutated).unwrap();
        c.execute(
            "UPDATE meta SET value = 'ddp-forged-chain-id-0000' WHERE key = 'chain_id'",
            [],
        )
        .unwrap();
    }
    assert!(
        verify_target_path(&mutated, None, None).is_err(),
        "mutated meta.chain_id must fail verify_target_path"
    );
    let cli_mut = Command::new(bin())
        .args(["verify"])
        .arg(&mutated)
        .output()
        .unwrap();
    assert!(
        !cli_mut.status.success(),
        "CLI ddp verify must reject mutated meta.chain_id"
    );
    let out_mut = root.join("out_mut");
    assert!(
        unpack_bundle(&mutated, &out_mut, UnpackScope::AllRecords, false).is_err(),
        "unpack_bundle must reject mutated meta.chain_id"
    );
    assert!(!out_mut.exists());

    // 2. Delete meta.chain_id row entirely (Spec 01 §3.2 #3: chain_id is a mandatory meta key
    //    and meta.chain_id == #1.meta.chain_id) -> MUST FAIL
    let deleted = root.join("delivery_deleted_cid.ddp");
    fs::copy(&bundle, &deleted).unwrap();
    {
        let c = Connection::open(&deleted).unwrap();
        c.execute("DELETE FROM meta WHERE key = 'chain_id'", [])
            .unwrap();
    }
    let del_res = verify_target_path(&deleted, None, None);
    assert!(
        del_res.is_err(),
        "Spec 01 §3.2: bundle with deleted/missing meta.chain_id must be rejected by verify_target_path (got Ok)"
    );
}

#[test]
fn obs_r4_4_unpack_cli_open_submit_and_flag_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"input").unwrap();

    let start = start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("unpack CLI edge cases"),
        None,
    )
    .unwrap();
    let open_scope = format!("#{}", start.task_scope_seq);
    let in_seq = format!("#{}", start.registered_inputs[0].0);

    let bundle = root.join("delivery.ddp");
    export_delivery_bundle(root, &bundle).unwrap();

    // 1. CLI ddp unpack targeting an open submit scope must exit non-zero & create nothing
    let out_open = root.join("out_open");
    let res_open = Command::new(bin())
        .args(["unpack"])
        .arg(&bundle)
        .args(["-o"])
        .arg(&out_open)
        .args(["--target", &open_scope])
        .output()
        .unwrap();
    assert!(
        !res_open.status.success(),
        "CLI unpack must reject open submit scope"
    );
    assert!(
        !out_open.exists(),
        "failed unpack must not create output directory"
    );

    // 2. CLI ddp unpack with conflicting flags (--target AND --all-records) must exit non-zero
    let out_conflict = root.join("out_conflict");
    let res_conflict = Command::new(bin())
        .args(["unpack"])
        .arg(&bundle)
        .args(["-o"])
        .arg(&out_conflict)
        .args(["--target", &in_seq, "--all-records"])
        .output()
        .unwrap();
    assert!(
        !res_conflict.status.success(),
        "CLI unpack must reject --target + --all-records"
    );
    assert!(!out_conflict.exists());

    // 3. CLI ddp unpack with neither --target nor --all-records must exit non-zero
    let out_neither = root.join("out_neither");
    let res_neither = Command::new(bin())
        .args(["unpack"])
        .arg(&bundle)
        .args(["-o"])
        .arg(&out_neither)
        .output()
        .unwrap();
    assert!(
        !res_neither.status.success(),
        "CLI unpack must require exactly one scope flag"
    );
    assert!(!out_neither.exists());

    // 4. Confirm CLI rejects conflicting `--full` + `--targets` together
    let res_conflict = Command::new(bin())
        .args(["export"])
        .arg(root)
        .args(["-o"])
        .arg(root.join("conflict.ddp"))
        .args(["--full", "--targets", &in_seq])
        .output()
        .unwrap();
    assert!(
        !res_conflict.status.success(),
        "expected CLI to reject mutually exclusive --full and --targets flags"
    );
}

#[test]
fn obs_pareto_r3_streaming_large_blob_and_parallel_verify_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. Large (> 4 MiB INLINE_BLOB_THRESHOLD) local CAS blob roundtrip via streaming paths
    let payload: Vec<u8> = (0..(5 * 1024 * 1024 + 137))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let expected_hash = ddp::crypto::sha256(&payload);
    fs::write(root.join("big.bin"), &payload).unwrap();

    let start = start_project(
        root,
        &["big.bin".to_string()],
        &["ooda".to_string()],
        "default",
        Some("Verify streaming large blob + parallel L1 Ed25519 verification"),
        None,
    )
    .unwrap();

    // Append 35 orient records so N = 38 >= 32 (triggers std::thread::scope parallel verify)
    let list_out = dispatch_tool(root, "ddp_list", &json!({})).unwrap();
    let seed_seq = read_mcp_json(&list_out)["items"][0]["seq"]
        .as_str()
        .unwrap()
        .to_string();
    for i in 0..35 {
        dispatch_tool(
            root,
            "ddp_register",
            &json!({
                "scope": start.task_scope_hash,
                "kind": "orient",
                "predecessors": [seed_seq],
                "item": { "name": format!("ori-{i}.txt"), "content_utf8": format!("note {i}") }
            }),
        )
        .unwrap();
    }

    // Cold runtime verify (exercises parallel Ed25519 + streaming local CAS hash check)
    let (_st, recs, _) = verify_target_path(root, None, None).unwrap();
    assert_eq!(recs.len(), 38);

    // Export bundle (exercises streaming local CAS -> SQLite ZEROBLOB incremental I/O)
    let bundle = root.join("large_38.ddp");
    export_delivery_bundle(root, &bundle).unwrap();

    // Cold offline bundle verify (exercises parallel Ed25519 + streaming >64 KiB inline blob_open)
    let (_st2, recs2, _) = verify_target_path(&bundle, None, None).unwrap();
    assert_eq!(recs2.len(), 38);

    // Unpack bundle (exercises streaming SQLite blob_open -> file with exact hash check)
    let out_dir = root.join("unpacked");
    let cli = Command::new(bin())
        .args(["unpack"])
        .arg(&bundle)
        .args(["--all-records", "-o"])
        .arg(&out_dir)
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "unpack failed: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let unpacked_bytes = fs::read(out_dir.join("seq-2/big.bin")).unwrap();
    assert_eq!(unpacked_bytes.len(), payload.len());
    assert_eq!(ddp::crypto::sha256(&unpacked_bytes), expected_hash);

    // 2. Adversarial tamper on record #35 in the parallel (>32) bundle MUST fail closed
    {
        let conn = Connection::open(&bundle).unwrap();
        let mut sig: Vec<u8> = conn
            .query_row("SELECT sig FROM records WHERE seq = 35", [], |r| r.get(0))
            .unwrap();
        sig[0] ^= 0x01;
        conn.execute("UPDATE records SET sig = ?1 WHERE seq = 35", params![sig])
            .unwrap();
    }
    let err = verify_target_path(&bundle, None, None).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("signature") || msg.contains("Layer1") || msg.contains("sig"),
        "expected signature tamper failure in parallel verify, got: {msg}"
    );
}
