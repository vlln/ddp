use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use ddp::crypto::{hex_encode, load_key_file, sha256};
use ddp::error::DdpError;
use ddp::layer1::{
    blobs_dir_path, chain_db_path, open_runtime_rw, sign_new_record, upsert_blob_local, RecordRow,
};
use ddp::layer2::parse_body_op;
use ddp::layer3::{run_layer3_stack_with_bytes, RuleRegistry};
use ddp::ops::{
    append_record_locked, gc_orphan_blobs, load_role_key, load_verified_runtime_state,
    start_project,
};
use ddp::path_safety::{open_key_file_nofollow, verify_ddp_dir_no_symlinks};

fn ddp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ddp"))
}

fn init_started_project(passphrase: Option<&str>) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("paper.txt"), b"hello world input").unwrap();
    let summary = start_project(
        dir.path(),
        &["paper.txt".to_string()],
        &[],
        "default",
        Some("round5 gc/keys/fd-exec audit"),
        passphrase,
    )
    .unwrap();
    (dir, summary.task_scope_hash)
}

fn write_blob_file(root: &Path, content: &[u8]) -> (String, PathBuf) {
    let h = hex_encode(&sha256(content));
    let shard = blobs_dir_path(root).join(&h[0..2]);
    fs::create_dir_all(&shard).unwrap();
    let p = shard.join(&h);
    fs::write(&p, content).unwrap();
    (h, p)
}

// =========================================================================
// 1. gc_orphan_blobs & ddp gc Safety Invariants (Spec 04 §5 #6)
// =========================================================================

#[test]
fn gc_01_active_fence_guard_and_schema_check() {
    let (dir, _) = init_started_project(None);
    let (_orphan_hex, orphan_path) = write_blob_file(dir.path(), b"in-flight-orphan-blob");
    assert!(orphan_path.exists());

    // First verify schema drift: Spec 04 §5 #6 mentions state = 'started',
    // whereas src/layer1.rs:40 uses CHECK (state IN ('uncertain', 'committed', 'resolved')).
    let conn = open_runtime_rw(dir.path()).unwrap();
    let started_res = conn.execute(
        "INSERT INTO fence (intent_id, state, updated_at) VALUES ('i-started', 'started', 100)",
        [],
    );
    eprintln!("[PROBE gc_01] INSERT fence state='started' result: {started_res:?}");

    // Insert the schema-valid active fence row: state = 'uncertain'.
    conn.execute(
        "INSERT INTO fence (intent_id, state, updated_at) VALUES ('i-active-1', 'uncertain', 101)",
        [],
    )
    .unwrap();
    drop(conn);

    // Spec 04 §5 #6 invariant: gc_orphan_blobs MUST refuse to delete blobs while active fence exists.
    let gc_res = gc_orphan_blobs(dir.path(), false);
    eprintln!(
        "[PROBE gc_01] gc_orphan_blobs with active fence='uncertain' => {gc_res:?}, orphan_still_exists={}",
        orphan_path.exists()
    );
    assert!(
        gc_res.is_err(),
        "DEFECT: gc_orphan_blobs did NOT refuse to run when an active fence row exists (returned {gc_res:?})"
    );
    assert!(
        orphan_path.exists(),
        "DEFECT: gc_orphan_blobs deleted orphan blob while an active fence row existed!"
    );
}

#[test]
fn gc_02_symlink_inside_blobs_and_blobs_dir_symlink() {
    let (dir, _) = init_started_project(None);
    let outside_dir = tempfile::tempdir().unwrap();
    let outside_target = outside_dir.path().join("do-not-delete.txt");
    fs::write(&outside_target, b"precious-external-data").unwrap();

    // Case A: symlink inside .ddp/blobs/aa/<64hex> pointing to outside file
    let fake_hash = "aa".to_string() + &"1".repeat(62);
    let shard = blobs_dir_path(dir.path()).join("aa");
    fs::create_dir_all(&shard).unwrap();
    let sym_blob = shard.join(&fake_hash);
    symlink(&outside_target, &sym_blob).unwrap();

    let report = gc_orphan_blobs(dir.path(), false).unwrap();
    eprintln!(
        "[PROBE gc_02a] symlink blob gc report={report:?}, outside_exists={}, symlink_exists={}",
        outside_target.exists(),
        fs::symlink_metadata(&sym_blob).is_ok()
    );
    assert!(
        outside_target.exists(),
        "outside symlink target was deleted!"
    );
    assert_eq!(
        fs::read(&outside_target).unwrap(),
        b"precious-external-data"
    );

    // Case B: .ddp/blobs itself replaced with a symlink to outside directory
    let _ = fs::remove_dir_all(blobs_dir_path(dir.path()));
    let ext_blobs = outside_dir.path().join("ext_blobs");
    let ext_shard = ext_blobs.join("bb");
    fs::create_dir_all(&ext_shard).unwrap();
    let ext_orphan = ext_shard.join(format!("bb{}", "2".repeat(62)));
    fs::write(&ext_orphan, b"external-dir-blob").unwrap();
    symlink(&ext_blobs, blobs_dir_path(dir.path())).unwrap();

    let verify_sym = verify_ddp_dir_no_symlinks(dir.path());
    let gc_sym_res = gc_orphan_blobs(dir.path(), false);
    eprintln!(
        "[PROBE gc_02b] .ddp/blobs symlink: verify_ddp_dir_no_symlinks={verify_sym:?}, gc={gc_sym_res:?}, ext_orphan_exists={}",
        ext_orphan.exists()
    );
    assert!(
        gc_sym_res.is_err(),
        "DEFECT: gc_orphan_blobs followed .ddp/blobs symlink instead of rejecting it (returned {gc_sym_res:?})"
    );
}

#[test]
fn gc_03_reachability_and_cli_roundtrip() {
    let (dir, _) = init_started_project(None);

    // 1. Add a >256 KiB input file registered on-chain (stored in .ddp/blobs/ and referenced by item.hash)
    let large_data = vec![b'L'; 300 * 1024];
    fs::write(dir.path().join("big.bin"), &large_data).unwrap();
    let large_hash = sha256(&large_data);
    let large_hex = hex_encode(&large_hash);
    let large_blob_path = blobs_dir_path(dir.path())
        .join(&large_hex[0..2])
        .join(&large_hex);
    {
        let human_sk = load_role_key(dir.path(), "human", None).unwrap();
        let (state, _) = load_verified_runtime_state(dir.path()).unwrap();
        let gen_hex = hex_encode(&state.genesis_hash.unwrap());
        let mut f = fs::File::open(dir.path().join("big.bin")).unwrap();
        let ingested =
            ddp::path_safety::ingest_open_file_to_cas(&blobs_dir_path(dir.path()), &mut f).unwrap();
        let body = json!({
            "op": "register",
            "scope": gen_hex,
            "kind": "input",
            "item": {
                "name": "big.bin",
                "hash": hex_encode(&ingested.hash),
                "size": ingested.size,
                "mime": "application/octet-stream",
                "external": null
            },
            "meta": {}
        });
        append_record_locked(
            dir.path(),
            &human_sk,
            &body,
            vec![],
            vec![ddp::ops::ExtraBlob::Local(ingested.hash, ingested.size)],
            false,
            false,
        )
        .unwrap();
    }
    assert!(large_blob_path.exists());

    // 2. Add a local blob referenced ONLY in the `blobs` table (storage = 'local')
    let table_only_data = b"referenced-only-in-blobs-table";
    let table_only_hash = sha256(table_only_data);
    let (_, table_only_path) = write_blob_file(dir.path(), table_only_data);
    {
        let conn = open_runtime_rw(dir.path()).unwrap();
        upsert_blob_local(&conn, &table_only_hash, table_only_data.len() as u64).unwrap();
    }

    // 3. Add a genuine orphan blob (not in blobs table, not in any record body)
    let (_orphan_hex, orphan_path) = write_blob_file(dir.path(), b"truly-unreferenced-orphan");

    // 4. CLI `ddp gc --dry-run`
    let dry_out = Command::new(ddp_bin())
        .args(["gc", dir.path().to_str().unwrap(), "--dry-run"])
        .output()
        .unwrap();
    assert!(dry_out.status.success(), "gc --dry-run failed: {dry_out:?}");
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert!(orphan_path.exists(), "dry-run must NOT delete orphan");

    // 5. CLI `ddp gc`
    let gc_out = Command::new(ddp_bin())
        .args(["gc", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(gc_out.status.success(), "gc failed: {gc_out:?}");
    let gc_json: Value = serde_json::from_slice(&gc_out.stdout).unwrap();
    eprintln!("[PROBE gc_03] gc report: {gc_json}");

    assert!(
        large_blob_path.exists(),
        "referenced large item.hash blob MUST survive gc"
    );
    assert!(
        !orphan_path.exists(),
        "truly orphaned blob SHOULD be removed by gc"
    );

    // 6. Verify `ddp verify` still passes
    let verify_out = Command::new(ddp_bin())
        .args(["verify", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "ddp verify failed after gc: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // 7. Check whether blobs-table-only entry survived (Spec 04 §5 #6: 未被 blobs 表引用的孤儿 Blob 文件)
    assert!(
        table_only_path.exists(),
        "DEFECT: gc_orphan_blobs deleted a blob that is present in the `blobs` table (storage='local')!"
    );
}

// =========================================================================
// 2. Key Hygiene (open_key_file_nofollow) & ddp doctor Probes
// =========================================================================

#[test]
fn keys_01_intermediate_symlink_keys_dir_rejected() {
    let (dir, _) = init_started_project(None);
    let real_keys = tempfile::tempdir().unwrap();
    fs::set_permissions(real_keys.path(), Permissions::from_mode(0o700)).unwrap();

    let orig_keys = dir.path().join(".ddp").join("keys");
    for entry in fs::read_dir(&orig_keys).unwrap() {
        let e = entry.unwrap();
        let dst = real_keys.path().join(e.file_name());
        fs::copy(e.path(), &dst).unwrap();
        fs::set_permissions(&dst, Permissions::from_mode(0o600)).unwrap();
    }
    fs::remove_dir_all(&orig_keys).unwrap();
    symlink(real_keys.path(), &orig_keys).unwrap();

    let load_res = load_key_file(&orig_keys.join("agent.key"), None);
    eprintln!("[PROBE keys_01] load_key_file via symlinked .ddp/keys => {load_res:?}");
    assert!(
        load_res.is_err(),
        "load_key_file MUST reject symlinked .ddp/keys"
    );

    let doc_out = Command::new(ddp_bin())
        .args(["doctor", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    eprintln!("[PROBE keys_01] ddp doctor => {doc_json}");
    assert_eq!(doc_json["ddp_dir_safe"], false);
    assert_eq!(doc_json["keys_ok"], false);
    assert_eq!(doc_json["ok"], false);
}

#[test]
fn keys_02_fifo_key_file_must_not_hang() {
    let (dir, _) = init_started_project(None);
    let fifo_path = dir.path().join(".ddp").join("keys").join("agent.key");
    fs::remove_file(&fifo_path).unwrap();

    let c_path = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
    fs::set_permissions(&fifo_path, Permissions::from_mode(0o600)).unwrap();

    let (tx, rx) = mpsc::channel();
    let p_clone = fifo_path.clone();
    thread::spawn(move || {
        let res = open_key_file_nofollow(&p_clone).map(|_| ());
        let _ = tx.send(res);
    });

    match rx.recv_timeout(Duration::from_millis(800)) {
        Ok(res) => {
            eprintln!("[PROBE keys_02] FIFO rejected promptly: {res:?}");
            assert!(res.is_err(), "FIFO must be rejected as non-regular file");
        }
        Err(_) => {
            // Unblock the hung reader thread so the test process exits cleanly
            let _ = fs::OpenOptions::new().write(true).open(&fifo_path);
            panic!(
                "DEFECT (DoS): open_key_file_nofollow HUNG waiting on a 0600 FIFO because O_NONBLOCK is missing in src/path_safety.rs:595!"
            );
        }
    }
}

#[test]
fn keys_03_rejects_0640_and_0604_permissions() {
    let (dir, _) = init_started_project(None);
    let key_path = dir.path().join(".ddp").join("keys").join("agent.key");

    for bad_mode in [0o640u32, 0o604u32] {
        fs::set_permissions(&key_path, Permissions::from_mode(bad_mode)).unwrap();
        let r1 = open_key_file_nofollow(&key_path);
        let r2 = load_key_file(&key_path, None);
        eprintln!("[PROBE keys_03] mode={bad_mode:04o}: open={r1:?}, load={r2:?}");
        assert!(
            r1.is_err(),
            "mode {bad_mode:04o} MUST be rejected by open_key_file_nofollow"
        );
        assert!(
            r2.is_err(),
            "mode {bad_mode:04o} MUST be rejected by load_key_file"
        );
    }
}

#[test]
fn keys_04_doctor_manifest_drift_behavior() {
    let (dir, _) = init_started_project(None);

    let init_out = Command::new(ddp_bin())
        .current_dir(dir.path())
        .args(["init", "--agent", "claude-code", "--project"])
        .output()
        .unwrap();
    assert!(init_out.status.success(), "ddp init failed: {init_out:?}");

    // Tamper with managed block in CLAUDE.md
    let md_path = dir.path().join("CLAUDE.md");
    let orig = fs::read_to_string(&md_path).unwrap();
    let tampered = orig.replace("Active checkers:", "Tampered checkers:");
    fs::write(&md_path, tampered).unwrap();

    let doc_out = Command::new(ddp_bin())
        .args(["doctor", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    eprintln!("[PROBE keys_04] ddp doctor after drift => {doc_json}");
    assert_eq!(doc_json["manifest_status"], "drifted");
    assert!(doc_json["drifted_paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("CLAUDE.md")));
    // Record exact behavior of `ok` when drifted
    assert_eq!(
        doc_json["ok"], false,
        "OBSERVATION/DEFECT: ddp doctor reports manifest_status='drifted' yet ok=true (src/cli.rs:666 ignores manifest_status)"
    );
}

// =========================================================================
// 3. External Checker FD-Exec & blob_dir Hygiene (src/layer3.rs)
// =========================================================================

fn setup_external_checker_project(
    script_body: &str,
    dir_mode: u32,
) -> (tempfile::TempDir, [u8; 32], String) {
    let dir = tempfile::tempdir().unwrap();
    let rule_dir = dir.path().join(".ddp").join("rules").join("testchk");
    fs::create_dir_all(&rule_dir).unwrap();
    let exe = rule_dir.join("checker");
    fs::write(&exe, script_body).unwrap();
    fs::set_permissions(&exe, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&rule_dir, Permissions::from_mode(dir_mode)).unwrap();

    fs::write(dir.path().join("paper.txt"), b"input").unwrap();
    let summary = start_project(
        dir.path(),
        &["paper.txt".to_string()],
        &["testchk".to_string()],
        "default",
        Some("external checker test"),
        None,
    )
    .unwrap();
    let scope_bytes: [u8; 32] = hex::decode(&summary.task_scope_hash)
        .unwrap()
        .try_into()
        .unwrap();
    (dir, scope_bytes, summary.task_scope_hash)
}

fn make_candidate_register(
    root: &Path,
    scope_hex: &str,
) -> (ddp::layer2::StateView, RecordRow, Value, Vec<u8>) {
    let (state, records) = load_verified_runtime_state(root).unwrap();
    let head = records.last().unwrap();
    let agent_sk = load_role_key(root, "agent", None).unwrap();
    let data = b"candidate artifact";
    let dh = sha256(data);
    let body_val = json!({
        "op": "register",
        "scope": scope_hex,
        "kind": "note",
        "item": {
            "name": "note.txt",
            "hash": hex_encode(&dh),
            "size": data.len(),
            "mime": "text/plain",
            "external": null
        },
        "meta": {}
    });
    let body_bytes = serde_json::to_vec(&body_val).unwrap();
    let rec = sign_new_record(
        head.seq + 1,
        head.record_hash,
        &agent_sk,
        sha256(&body_bytes),
        vec![],
    )
    .unwrap();
    (state, rec, body_val, body_bytes)
}

#[test]
fn layer3_01_group_writable_plugin_dir_rejected() {
    let script = "#!/bin/sh\necho '{\"ok\":true}'\n";
    let (dir, _, scope_hex) = setup_external_checker_project(script, 0o775);
    let (state, rec, body_val, body_bytes) = make_candidate_register(dir.path(), &scope_hex);
    let (_, op) = parse_body_op(&body_bytes).unwrap();
    let conn = open_runtime_rw(dir.path()).unwrap();
    let reg = RuleRegistry::new(vec![dir.path().join(".ddp").join("rules")]);
    let res = run_layer3_stack_with_bytes(
        &state,
        &rec,
        &body_val,
        Some(&body_bytes),
        &op,
        &reg,
        &conn,
        Some(&blobs_dir_path(dir.path())),
    );
    eprintln!("[PROBE layer3_01] group-writable 0775 plugin dir => {res:?}");
    match res {
        Err(DdpError::Layer3 { code, .. }) => assert_eq!(code, "checker_dir_insecure"),
        other => panic!("expected checker_dir_insecure, got {other:?}"),
    }
}

#[test]
fn layer3_02_blob_dir_cleaned_on_nonzero_exit_and_timeout() {
    // Non-zero exit: record the exact blob_dir created for this invocation to avoid
    // a global /tmp snapshot race with parallel tests.
    let nz_marker_file = tempfile::NamedTempFile::new().unwrap();
    let nz_marker_path = nz_marker_file.path().to_path_buf();
    let nz_script = format!(
        "#!/bin/sh\npython3 -c 'import json,sys; d=json.load(sys.stdin); open({:?}, \"w\").write(d[\"blob_dir\"])'\nexit 1\n",
        nz_marker_path.to_str().unwrap()
    );
    let (dir_nz, _, scope_nz) = setup_external_checker_project(&nz_script, 0o755);
    let (state, rec, body_val, body_bytes) = make_candidate_register(dir_nz.path(), &scope_nz);
    let (_, op) = parse_body_op(&body_bytes).unwrap();
    let conn = open_runtime_rw(dir_nz.path()).unwrap();
    ddp::layer1::upsert_blob_inline(&conn, &sha256(b"candidate artifact"), b"candidate artifact")
        .unwrap();
    let reg = RuleRegistry::new(vec![dir_nz.path().join(".ddp").join("rules")]);
    let res_nz = run_layer3_stack_with_bytes(
        &state,
        &rec,
        &body_val,
        Some(&body_bytes),
        &op,
        &reg,
        &conn,
        Some(&blobs_dir_path(dir_nz.path())),
    );
    eprintln!("[PROBE layer3_02a] nonzero exit => {res_nz:?}");
    match res_nz {
        Err(DdpError::Layer3 { code, .. }) => assert_eq!(code, "checker_nonzero_exit"),
        other => panic!("expected checker_nonzero_exit, got {other:?}"),
    }
    let recorded_nz_blob_dir = std::fs::read_to_string(&nz_marker_path).unwrap_or_default();
    assert!(
        !recorded_nz_blob_dir.trim().is_empty(),
        "checker should have recorded its blob_dir before nonzero exit"
    );
    assert!(
        !std::path::Path::new(recorded_nz_blob_dir.trim()).exists(),
        "blob_dir '{}' leaked after checker nonzero exit",
        recorded_nz_blob_dir.trim()
    );

    // Timeout (> 5s): record exact blob_dir created for this invocation to avoid /tmp race with parallel tests
    let marker_file = tempfile::NamedTempFile::new().unwrap();
    let marker_path = marker_file.path().to_path_buf();
    let timeout_script = format!(
        "#!/bin/sh\npython3 -c 'import json,sys; d=json.load(sys.stdin); open({:?}, \"w\").write(d[\"blob_dir\"])'\nsleep 15\n",
        marker_path.to_str().unwrap()
    );
    let (dir_to, _, scope_to) = setup_external_checker_project(&timeout_script, 0o755);
    let (state_to, rec_to, bv_to, bb_to) = make_candidate_register(dir_to.path(), &scope_to);
    let (_, op_to) = parse_body_op(&bb_to).unwrap();
    let conn_to = open_runtime_rw(dir_to.path()).unwrap();
    ddp::layer1::upsert_blob_inline(
        &conn_to,
        &sha256(b"candidate artifact"),
        b"candidate artifact",
    )
    .unwrap();
    let reg_to = RuleRegistry::new(vec![dir_to.path().join(".ddp").join("rules")]);
    let res_to = run_layer3_stack_with_bytes(
        &state_to,
        &rec_to,
        &bv_to,
        Some(&bb_to),
        &op_to,
        &reg_to,
        &conn_to,
        Some(&blobs_dir_path(dir_to.path())),
    );
    eprintln!("[PROBE layer3_02b] timeout => {res_to:?}");
    match res_to {
        Err(DdpError::Layer3 { code, .. }) => assert_eq!(code, "checker_timeout"),
        other => panic!("expected checker_timeout, got {other:?}"),
    }
    let recorded_blob_dir = std::fs::read_to_string(&marker_path).unwrap_or_default();
    assert!(
        !recorded_blob_dir.trim().is_empty(),
        "checker should have recorded its blob_dir before timing out"
    );
    assert!(
        !std::path::Path::new(recorded_blob_dir.trim()).exists(),
        "blob_dir '{}' leaked after checker timeout",
        recorded_blob_dir.trim()
    );
}

#[test]
fn approve_01_passphrase_stdin_wrong_empty_crlf() {
    let (dir, task_scope_hex) = init_started_project(Some("secret-pw"));

    // Submit a human gate
    let agent_sk = load_role_key(dir.path(), "agent", None).unwrap();
    let human_pk_hex = hex_encode(&ddp::ops::load_role_pubkey(dir.path(), "human").unwrap());
    let gate_body = json!({
        "op": "submit",
        "parent_scope": task_scope_hex,
        "to": human_pk_hex,
        "rule": [],
        "contract": { "outputs": ["**"], "required": [], "allow_passthrough": false },
        "meta": { "instructions": "please approve" }
    });
    let (_, gate_hash, _) = append_record_locked(
        dir.path(),
        &agent_sk,
        &gate_body,
        vec![],
        vec![],
        false,
        false,
    )
    .unwrap();
    let gate_hex = hex_encode(&gate_hash);

    // a. wrong passphrase
    let mut child = Command::new(ddp_bin())
        .args([
            "approve",
            dir.path().to_str().unwrap(),
            "--scope",
            &gate_hex,
            "--decision",
            "approved",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"wrong-pw\n")
        .unwrap();
    let out_wrong = child.wait_with_output().unwrap();
    assert!(!out_wrong.status.success(), "wrong passphrase must fail");

    // b. empty passphrase
    let mut child = Command::new(ddp_bin())
        .args([
            "approve",
            dir.path().to_str().unwrap(),
            "--scope",
            &gate_hex,
            "--decision",
            "approved",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    let out_empty = child.wait_with_output().unwrap();
    assert!(!out_empty.status.success(), "empty passphrase must fail");

    // c. correct passphrase with trailing \r\n
    let mut child = Command::new(ddp_bin())
        .args([
            "approve",
            dir.path().to_str().unwrap(),
            "--scope",
            &gate_hex,
            "--decision",
            "approved",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"secret-pw\r\n")
        .unwrap();
    let out_ok = child.wait_with_output().unwrap();
    assert!(
        out_ok.status.success(),
        "correct passphrase with CRLF should succeed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let _ = chain_db_path(dir.path());
}
