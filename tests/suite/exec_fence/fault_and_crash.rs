//! phi-metrology Observer B:
//! 5D Coordinate: Dynamic · External · Temporal · Physical · Adversarial
//! Targets: Spec 01 (tamper/sidecar verify), Spec 04 (executor timeout/killpg, pre-spawn resolve,
//!          post-spawn uncertain, symlink output, concurrent FENCE_IN_PROGRESS), Spec 05 (unpack safety)

use std::fs;

use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};

use ddp::executor::{execute_controlled, list_fences, ExecRequest, OutputPolicy};
use ddp::layer1::export_delivery_bundle;
use ddp::mcp::dispatch_tool;
use ddp::ops::{load_verified_runtime_state, start_project, verify_target_path};
use ddp::unpack::{unpack_bundle, UnpackScope};

#[test]
fn obs_b1_bundle_tamper_and_sidecar_fault_injection() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"hello").unwrap();

    start_project(
        root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();

    let bundle = root.join("delivery.ddp");
    export_delivery_bundle(root, &bundle).unwrap();
    assert!(verify_target_path(&bundle, None, None).is_ok());

    // 1. Sidecar -wal file next to offline bundle MUST be rejected by both verify and unpack
    let wal_sidecar = root.join("delivery.ddp-wal");
    fs::write(&wal_sidecar, b"fake wal").unwrap();
    let err = verify_target_path(&bundle, None, None).unwrap_err();
    assert!(
        err.to_string().contains("-wal"),
        "expected explicit -wal sidecar refusal, got: {err}"
    );
    assert!(unpack_bundle(
        &bundle,
        &root.join("out_wal"),
        UnpackScope::AllRecords,
        false
    )
    .is_err());
    fs::remove_file(&wal_sidecar).unwrap();

    // 2. Injecting a `fence` table into offline bundle MUST be rejected
    let bundle_fence = root.join("delivery_fence.ddp");
    fs::copy(&bundle, &bundle_fence).unwrap();
    {
        let c =
            Connection::open_with_flags(&bundle_fence, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        c.execute("CREATE TABLE fence (intent_id TEXT PRIMARY KEY)", [])
            .unwrap();
    }
    assert!(verify_target_path(&bundle_fence, None, None).is_err());

    // 3. 1-bit flip in records.sig MUST be rejected
    let bundle_sig = root.join("delivery_sig.ddp");
    fs::copy(&bundle, &bundle_sig).unwrap();
    {
        let c =
            Connection::open_with_flags(&bundle_sig, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        let mut sig: Vec<u8> = c
            .query_row("SELECT sig FROM records WHERE seq = 2", [], |r| r.get(0))
            .unwrap();
        sig[0] ^= 0x01;
        c.execute("UPDATE records SET sig = ?1 WHERE seq = 2", params![sig])
            .unwrap();
    }
    assert!(verify_target_path(&bundle_sig, None, None).is_err());

    // 4. Tampering meta.chain_id MUST be rejected
    let bundle_cid = root.join("delivery_cid.ddp");
    fs::copy(&bundle, &bundle_cid).unwrap();
    {
        let c =
            Connection::open_with_flags(&bundle_cid, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        c.execute(
            "UPDATE meta SET value = 'tampered-chain-id' WHERE key = 'chain_id'",
            [],
        )
        .unwrap();
    }
    assert!(verify_target_path(&bundle_cid, None, None).is_err());
}

#[test]
fn obs_b2_executor_timeout_killpg_pre_spawn_resolve_and_post_spawn_uncertain() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"data").unwrap();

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
    let scope_str = format!("#{}", start.task_scope_seq);

    // Orient -> Decision
    let o = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "orient",
            "predecessors": [in_seq],
            "item": { "name": "o.md", "content_utf8": "o" }
        }),
    )
    .unwrap();
    let o_seq = serde_json::from_str::<Value>(o[0]["text"].as_str().unwrap()).unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();
    let d = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "decision",
            "predecessors": [o_seq],
            "item": { "name": "d.md", "content_utf8": "d" }
        }),
    )
    .unwrap();
    let d_seq = serde_json::from_str::<Value>(d[0]["text"].as_str().unwrap()).unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Pre-spawn failure (non-existent command) MUST transition fence to 'resolved' (Spec 04 §5 #2)
    let bad_cmd = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": scope_str,
            "predecessors": [in_seq, d_seq],
            "argv": ["/nonexistent-ddp-binary-xyz"],
            "inputs": { (&in_seq): "in.txt" },
            "idempotency_key": "pre-spawn-fail-1"
        }),
    );
    assert!(bad_cmd.is_err());
    let fences = list_fences(root).unwrap();
    assert!(
        fences.iter().any(|f| f.state == "resolved"),
        "pre-spawn failure must resolve fence cleanly, got: {:?}",
        fences
    );

    // 2. Timeout (1s) kills process group AND still commits ExecWitness (timed_out=true) + logs
    let timed = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": scope_str,
            "predecessors": [in_seq, d_seq],
            "argv": ["sh", "-c", "echo started; sleep 10"],
            "inputs": { (&in_seq): "in.txt" },
            "outputs": ["expected_never_created.txt"],
            "timeout": 1,
            "idempotency_key": "timeout-1"
        }),
    )
    .unwrap();
    let tv: Value = serde_json::from_str(timed[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(tv["witness"]["timed_out"], true);
    assert_eq!(tv["witness"]["exit_code"], -9);

    // 3. Command creating a symlink output MUST fail AND leave fence in 'uncertain' state
    let sym_out = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": scope_str,
            "predecessors": [in_seq, d_seq],
            "argv": ["sh", "-c", "ln -s /etc/passwd evil_out.txt"],
            "inputs": { (&in_seq): "in.txt" },
            "idempotency_key": "symlink-out-1"
        }),
    );
    assert!(sym_out.is_err(), "symlink command output must be rejected");
    let fences2 = list_fences(root).unwrap();
    assert!(
        fences2.iter().any(|f| f.state == "uncertain"),
        "post-spawn output failure must leave fence in 'uncertain'"
    );

    // 4. Concurrent flock contention with identical idempotency_key -> FENCE_IN_PROGRESS
    let (state, _) = load_verified_runtime_state(root).unwrap();
    let scope_h = state.resolve_coord(&scope_str).unwrap();
    let in_h = state.resolve_coord(&in_seq).unwrap();
    let d_h = state.resolve_coord(&d_seq).unwrap();

    let root_bg = root.to_path_buf();
    let handle = std::thread::spawn(move || {
        execute_controlled(
            &root_bg,
            ExecRequest {
                scope: scope_h,
                predecessors: vec![in_h, d_h],
                argv: vec![
                    "sh".into(),
                    "-c".into(),
                    "sleep 1; echo ok > done.txt".into(),
                ],
                inputs: vec![(in_h, "in.txt".into())],
                outputs: OutputPolicy::ObservedDiff,
                env_profile: None,
                env_vars: Default::default(),
                timeout_sec: 10,
                net_isolated: false,
                idempotency_key: Some("concurrent-same-key".into()),
            },
        )
    });

    // Wait briefly so background thread holds flock, then attempt concurrent exec with same key
    std::thread::sleep(std::time::Duration::from_millis(150));
    let racing = execute_controlled(
        root,
        ExecRequest {
            scope: scope_h,
            predecessors: vec![in_h, d_h],
            argv: vec![
                "sh".into(),
                "-c".into(),
                "sleep 1; echo ok > done.txt".into(),
            ],
            inputs: vec![(in_h, "in.txt".into())],
            outputs: OutputPolicy::ObservedDiff,
            env_profile: None,
            env_vars: Default::default(),
            timeout_sec: 10,
            net_isolated: false,
            idempotency_key: Some("concurrent-same-key".into()),
        },
    );
    assert!(racing.is_err(), "concurrent same idempotency_key must fail");
    assert_eq!(racing.unwrap_err().code(), "FENCE_IN_PROGRESS");

    assert!(handle.join().unwrap().is_ok());
}

#[test]
fn obs_b3_unpack_rejects_open_submit_overwrite_and_dir_collision() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("in.txt"), b"payload").unwrap();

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
    let open_scope = format!("#{}", start.task_scope_seq);

    let bundle = root.join("delivery.ddp");
    export_delivery_bundle(root, &bundle).unwrap();

    // 1. Unpacking an OPEN submit delegation MUST fail and create nothing
    let out_open = root.join("out_open");
    let res = unpack_bundle(&bundle, &out_open, UnpackScope::Target(open_scope), false);
    assert!(res.is_err(), "unpacking open submit must be rejected");
    assert!(
        !out_open.exists(),
        "failed unpack must not create output directory"
    );

    // 2. Unpack registered item once -> OK; second time without --force -> MUST fail; with --force -> OK
    let out_item = root.join("out_item");
    unpack_bundle(
        &bundle,
        &out_item,
        UnpackScope::Target(in_seq.clone()),
        false,
    )
    .unwrap();
    assert!(unpack_bundle(
        &bundle,
        &out_item,
        UnpackScope::Target(in_seq.clone()),
        false
    )
    .is_err());
    unpack_bundle(
        &bundle,
        &out_item,
        UnpackScope::Target(in_seq.clone()),
        true,
    )
    .unwrap();

    // 3. Refusing to overwrite an existing directory even with --force
    let out_dir_collision = root.join("out_dir_col");
    fs::create_dir_all(out_dir_collision.join("in.txt")).unwrap();
    assert!(
        unpack_bundle(
            &bundle,
            &out_dir_collision,
            UnpackScope::Target(in_seq),
            true
        )
        .is_err(),
        "unpack --force must refuse to overwrite an existing directory"
    );
}

#[test]
fn obs_b4_local_cas_blob_materialization_and_external_tamper_prespawn() {
    use ddp::crypto::{hex_encode, sha256};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. Create a 300 KiB file (> 256 KiB inline threshold -> forces storage='local' in .ddp/blobs/)
    let big_bytes: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
    let big_hash = hex_encode(&sha256(&big_bytes));
    fs::write(root.join("big.bin"), &big_bytes).unwrap();

    // External dataset outside project root
    let ext_dir = tempfile::tempdir().unwrap();
    let ext_file = ext_dir.path().join("dataset.dat");
    fs::write(&ext_file, b"original-external-dataset").unwrap();

    let start = start_project(
        root,
        &["big.bin".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    let big_seq = format!("#{}", start.registered_inputs[0].0);
    let scope_str = format!("#{}", start.task_scope_seq);

    // Confirm SQLite stored big.bin as storage='local'
    {
        let c = Connection::open_with_flags(
            root.join(".ddp/chain.ddp"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let storage: String = c
            .query_row(
                "SELECT storage FROM blobs WHERE hash = ?1",
                params![sha256(&big_bytes).as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            storage, "local",
            "300 KiB file must be stored as local CAS blob"
        );
    }

    // 2. Register external pointer via MCP ddp_register
    let o = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "orient",
            "predecessors": [big_seq],
            "item": {
                "name": "refs/ext.dat",
                "external": { "source": ext_file.to_str().unwrap(), "note": "raw dataset" }
            }
        }),
    )
    .unwrap();
    let ext_seq = serde_json::from_str::<Value>(o[0]["text"].as_str().unwrap()).unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // Verify validate_only=true does NOT append any record
    let before_count = load_verified_runtime_state(root).unwrap().1.len();
    let vo = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "decision",
            "predecessors": [ext_seq],
            "item": { "name": "decisions/dry.md", "content_utf8": "dry run" },
            "validate_only": true
        }),
    )
    .unwrap();
    let vo_v: Value = serde_json::from_str(vo[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(vo_v["validate_only"], true);
    assert_eq!(
        load_verified_runtime_state(root).unwrap().1.len(),
        before_count
    );

    // Register real decision
    let dec = dispatch_tool(
        root,
        "ddp_register",
        &json!({
            "scope": scope_str,
            "kind": "decision",
            "predecessors": [ext_seq],
            "item": { "name": "decisions/real.md", "content_utf8": "run on external" }
        }),
    )
    .unwrap();
    let dec_seq = serde_json::from_str::<Value>(dec[0]["text"].as_str().unwrap()).unwrap()["seq"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Mutate external file on disk BEFORE ddp_exec -> MUST fail pre-spawn and resolve fence!
    fs::write(&ext_file, b"TAMPERED-external-dataset").unwrap();
    let tampered_exec = dispatch_tool(
        root,
        "ddp_exec",
        &json!({
            "scope": scope_str,
            "predecessors": [ext_seq, dec_seq],
            "argv": ["sh", "-c", "cat ext.dat > out.txt"],
            "inputs": { (&ext_seq): "ext.dat" },
            "idempotency_key": "ext-tamper-1"
        }),
    );
    let err_t = tampered_exec.expect_err("tampered external input must be rejected pre-spawn");
    assert!(
        err_t.to_string().to_ascii_lowercase().contains("hash")
            || err_t.to_string().to_ascii_lowercase().contains("mismatch")
            || err_t.to_string().to_ascii_lowercase().contains("tamper"),
        "expected hash mismatch error on tampered external input, got: {err_t}"
    );
    let conn = ddp::layer1::open_readonly(&ddp::layer1::chain_db_path(root)).unwrap();
    let resolved_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fence WHERE state = 'resolved'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        resolved_cnt, 1,
        "pre-spawn external hash mismatch must resolve fence cleanly"
    );

    // 4. Export offline bundle: local 300 KiB blob MUST be materialized to inline, verify & unpack exact bytes
    let bundle = root.join("delivery_big.ddp");
    export_delivery_bundle(root, &bundle).unwrap();
    verify_target_path(&bundle, None, None).unwrap();

    let out_dir = root.join("unpack_big");
    let summary = unpack_bundle(&bundle, &out_dir, UnpackScope::AllRecords, false).unwrap();
    assert_eq!(summary.skipped_external.len(), 1);
    let unpacked_big = fs::read(out_dir.join("seq-2/big.bin")).unwrap();
    assert_eq!(hex_encode(&sha256(&unpacked_big)), big_hash);
}

#[cfg(target_os = "linux")]
#[test]
fn obs_linux_netns_isolation_blocks_host_loopback_and_records_witness() {
    if !ddp::executor::probe_linux_netns_isolation() {
        eprintln!("SKIP: host kernel disallows unprivileged CLONE_NEWUSER|CLONE_NEWNET");
        return;
    }

    // Bind a real TCP listener on host loopback (127.0.0.1:ephemeral)
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host_port = listener.local_addr().unwrap().port();
    let accept_handle = std::thread::spawn(move || {
        // Accept at most one connection from the non-isolated control run
        let _ = listener.accept();
    });

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let summary = start_project(root, &[], &[], "default", Some("netns test"), None).unwrap();
    let scope = ddp::crypto::decode_hex32(&summary.task_scope_hash).unwrap();

    let py_probe = format!(
        "import socket, sys; s = socket.create_connection(('127.0.0.1', {host_port}), timeout=1.0); s.close(); print('CONNECTED')"
    );

    // 1. With net_isolated = true: child runs in an empty network namespace and MUST NOT reach host loopback
    let isolated_res = match execute_controlled(
        root,
        ExecRequest {
            scope,
            predecessors: vec![],
            argv: vec!["python3".into(), "-c".into(), py_probe.clone()],
            inputs: vec![],
            outputs: OutputPolicy::ObservedDiff,
            env_profile: None,
            env_vars: std::collections::BTreeMap::new(),
            timeout_sec: 10,
            idempotency_key: Some("netns-isolated-1".into()),
            net_isolated: true,
        },
    ) {
        Ok(res) => res,
        Err(e) => {
            // Host kernel/LSM policy denied namespace mapping at spawn time despite probe passing
            // (e.g. hardened CI runners). Skip honestly; never treat a completed network run as skipped.
            let msg = format!("{e}").to_lowercase();
            if msg.contains("operation not permitted") || msg.contains("os error 1") {
                eprintln!("SKIP: host denied namespace setup at spawn: {e}");
                return;
            }
            panic!("isolated execution should record witness cleanly: {e}");
        }
    };
    assert_ne!(
        isolated_res.witness.exit_code, 0,
        "net_isolated child MUST fail to reach host loopback port {host_port}; stdout={}",
        isolated_res.stdout_preview
    );
    assert!(
        isolated_res.witness.net_isolated,
        "witness must record net_isolated=true"
    );
    assert_eq!(isolated_res.witness.tcb_claim, "dev-same-uid");

    // 2. Control run with net_isolated = false: reaches host loopback cleanly (proves test is non-vacuous!)
    let unisolated_res = execute_controlled(
        root,
        ExecRequest {
            scope,
            predecessors: vec![],
            argv: vec!["python3".into(), "-c".into(), py_probe],
            inputs: vec![],
            outputs: OutputPolicy::ObservedDiff,
            env_profile: None,
            env_vars: std::collections::BTreeMap::new(),
            timeout_sec: 10,
            idempotency_key: Some("netns-control-2".into()),
            net_isolated: false,
        },
    )
    .expect("control execution should succeed");
    assert_eq!(
        unisolated_res.witness.exit_code, 0,
        "unisolated control run must reach host loopback; stderr={}",
        unisolated_res.stderr_preview
    );
    assert!(!unisolated_res.witness.net_isolated);
    let _ = accept_handle.join();

    // 3. Full offline chain verification still passes
    verify_target_path(root, None, None).expect("chain with net_isolated witness must verify");
}

#[test]
fn obs_exec_explicit_output_rejects_intermediate_dir_symlink_and_fifo() {
    use std::collections::BTreeMap;

    let outside_dir = tempfile::tempdir().unwrap();
    let host_secret = outside_dir.path().join("host_secret.txt");
    std::fs::write(&host_secret, b"SUPER_SECRET_OUTSIDE_SANDBOX\n").unwrap();

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let summary = start_project(
        root,
        &[],
        &[],
        "default",
        Some("audit explicit symlink"),
        None,
    )
    .unwrap();
    let scope = ddp::crypto::decode_hex32(&summary.task_scope_hash).unwrap();

    // 1. Intermediate directory symlink pointing outside the sandbox MUST fail closed
    let symlink_cmd = format!("ln -s '{}' escape", outside_dir.path().display());
    let err = execute_controlled(
        root,
        ExecRequest {
            scope,
            predecessors: vec![],
            argv: vec!["sh".into(), "-c".into(), symlink_cmd],
            inputs: vec![],
            outputs: OutputPolicy::Explicit(vec!["escape/host_secret.txt".into()]),
            env_profile: None,
            env_vars: BTreeMap::new(),
            timeout_sec: 10,
            idempotency_key: Some("audit-explicit-symlink-1".into()),
            net_isolated: false,
        },
    )
    .expect_err("intermediate directory symlink escape in OutputPolicy::Explicit must fail closed");
    let msg = err.to_string();
    assert!(
        msg.contains("forbidden") || msg.contains("symlink"),
        "unexpected error for intermediate symlink: {msg}"
    );

    // 2. FIFO output MUST NOT hang and MUST fail closed.
    // With Landlock active on Linux, MAKE_FIFO is denied to the sandboxed child, so mkfifo
    // itself fails before ddp observes the FIFO; without Landlock (macOS), ddp's own output
    // validation (open_sandbox_output_nofollow) rejects the FIFO. Both are fail-closed.
    let res_fifo = execute_controlled(
        root,
        ExecRequest {
            scope,
            predecessors: vec![],
            argv: vec!["sh".into(), "-c".into(), "mkfifo out.fifo".into()],
            inputs: vec![],
            outputs: OutputPolicy::Explicit(vec!["out.fifo".into()]),
            env_profile: None,
            env_vars: BTreeMap::new(),
            timeout_sec: 5,
            idempotency_key: Some("audit-explicit-fifo-2".into()),
            net_isolated: false,
        },
    );
    match res_fifo {
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("regular file") || msg.contains("fifo"),
                "unexpected error for FIFO output: {msg}"
            );
        }
        Ok(res) => {
            assert_eq!(
                res.witness.exit_code, 1,
                "FIFO output must fail closed: {res:?}"
            );
            assert!(
                res.stderr_preview.contains("mkfifo")
                    && (res.stderr_preview.contains("Permission denied")
                        || res.stderr_preview.contains("Operation not permitted")),
                "FIFO output must fail closed without hanging: {res:?}"
            );
        }
    }

    // 3. Legitimate explicit output + missing optional explicit output still succeed cleanly
    let ok = execute_controlled(
        root,
        ExecRequest {
            scope,
            predecessors: vec![],
            argv: vec![
                "sh".into(),
                "-c".into(),
                "mkdir -p sub && echo safe > sub/ok.txt".into(),
            ],
            inputs: vec![],
            outputs: OutputPolicy::Explicit(vec![
                "sub/ok.txt".into(),
                "sub/optional_missing.txt".into(),
            ]),
            env_profile: None,
            env_vars: BTreeMap::new(),
            timeout_sec: 10,
            idempotency_key: Some("audit-explicit-ok-3".into()),
            net_isolated: false,
        },
    )
    .expect("legitimate explicit output should succeed");
    assert!(ok.registered_seqs.iter().any(|(_, n)| n == "sub/ok.txt"));
    assert!(!ok
        .registered_seqs
        .iter()
        .any(|(_, n)| n == "sub/optional_missing.txt"));
}
