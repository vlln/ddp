//! phi-metrology Observer C:
//! 5D Coordinate: Dynamic · Internal/External · Temporal · Physical/Logical · Adversarial
//! Targets: Spec 01 (.ddp/commit.lock multi-writer concurrency), Spec 02 (strict JSON & Bidi fuzzing)

use std::fs;
use std::sync::Arc;

use serde_json::json;

use ddp::layer1::VerifyMode;
use ddp::mcp::dispatch_tool;
use ddp::ops::{start_project, verify_target_path};
use ddp::path_safety::{validate_bounded_string, validate_safe_relpath};
use ddp::strict_json::parse_strict_json_object;

#[test]
fn obs_c1_concurrent_multi_writer_commit_lock_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let root = Arc::new(dir.path().to_path_buf());
    fs::write(root.join("in.txt"), b"shared").unwrap();

    let start = start_project(
        &root,
        &["in.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();
    let in_seq = format!("#{}", start.registered_inputs[0].0);
    let scope = format!("#{}", start.task_scope_seq);

    // Spawn 6 concurrent writers all appending orient records simultaneously under .ddp/commit.lock
    let mut handles = Vec::new();
    for i in 0..6 {
        let r = Arc::clone(&root);
        let sc = scope.clone();
        let pred = in_seq.clone();
        handles.push(std::thread::spawn(move || {
            dispatch_tool(
                &r,
                "ddp_register",
                &json!({
                    "scope": sc,
                    "kind": "orient",
                    "predecessors": [pred],
                    "item": {
                        "name": format!("notes/concurrent_{i}.md"),
                        "content_utf8": format!("concurrent payload {i}")
                    },
                    "idempotency_key": format!("conc-{i}")
                }),
            )
        }));
    }

    for h in handles {
        let res = h.join().unwrap();
        assert!(
            res.is_ok(),
            "concurrent writer failed under commit.lock: {:?}",
            res
        );
    }

    // Verify full chain continuity, zero seq gaps, and all 6 records present
    let (_, recs, mode) = verify_target_path(&root, None, None).unwrap();
    assert_eq!(mode, VerifyMode::RuntimeDir);
    // #1 genesis + #2 input + #3 task submit + 6 concurrent orient registers = 9
    assert_eq!(recs.len(), 9);
}

#[test]
fn obs_c2_strict_json_and_bidi_control_fuzzing() {
    // 1. All Unicode Bidi override & isolate codepoints MUST be rejected in relpaths and identifiers
    let bidis = [
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}',
    ];
    for ch in bidis {
        let bad_name = format!("dir/file{ch}.txt");
        assert!(
            validate_safe_relpath(&bad_name).is_err(),
            "bidi {ch:?} leaked in relpath"
        );
        assert!(
            validate_bounded_string(&format!("id{ch}"), 256, "id").is_err(),
            "bidi {ch:?} leaked in identifier"
        );
    }

    // 2. Oversized > 256 B relpath & > 1 MiB JSON rejected
    let long_name = "a".repeat(257);
    assert!(validate_safe_relpath(&long_name).is_err());
    let huge_json = format!(r#"{{"a":"{}"}}"#, "x".repeat(1024 * 1024));
    assert!(parse_strict_json_object(huge_json.as_bytes()).is_err());

    // 3. Duplicate keys inside nested array-of-objects rejected
    let dup_in_arr = br#"{"arr":[{"k":1,"k":2}]}"#;
    assert!(parse_strict_json_object(dup_in_arr).is_err());

    // 4. Non-finite JSON tokens rejected
    assert!(parse_strict_json_object(br#"{"v":NaN}"#).is_err());
    assert!(parse_strict_json_object(br#"{"v":Infinity}"#).is_err());
}
