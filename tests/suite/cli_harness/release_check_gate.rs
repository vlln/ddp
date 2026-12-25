use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn release_check_gate_enforces_positive_invariants() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("scripts/release-check.py");

    // 1. Real repository must pass release-check at its current Cargo.toml version
    let ok_res = Command::new("python3")
        .arg(&script)
        .args(["--root", manifest_dir.to_str().unwrap(), "--release"])
        .output()
        .expect("run release-check.py");
    assert!(
        ok_res.status.success(),
        "current repo failed release-check:\nSTDOUT: {}\nSTDERR: {}",
        String::from_utf8_lossy(&ok_res.stdout),
        String::from_utf8_lossy(&ok_res.stderr)
    );

    // 2. Simulating target-version 0.3.0 must fail on the 0.3.0 .ddp/chain.db compat shim
    let v030_res = Command::new("python3")
        .arg(&script)
        .args([
            "--root",
            manifest_dir.to_str().unwrap(),
            "--target-version",
            "0.3.0",
        ])
        .output()
        .unwrap();
    assert!(!v030_res.status.success());
    let stderr_030 = String::from_utf8_lossy(&v030_res.stderr);
    assert!(
        stderr_030.contains("[EXPIRED]") && stderr_030.contains("src/harness.rs"),
        "expected expired src/harness.rs shim at 0.3.0, got:\n{stderr_030}"
    );

    // 3. Simulating target-version 0.4.0 must fail on both 0.3.0 and 0.4.0 shims
    let v040_res = Command::new("python3")
        .arg(&script)
        .args([
            "--root",
            manifest_dir.to_str().unwrap(),
            "--target-version",
            "0.4.0",
        ])
        .output()
        .unwrap();
    assert!(!v040_res.status.success());
    let stderr_040 = String::from_utf8_lossy(&v040_res.stderr);
    assert!(
        stderr_040.contains("src/harness.rs") && stderr_040.contains("src/mcp.rs"),
        "expected expired shims in harness.rs and mcp.rs at 0.4.0, got:\n{stderr_040}"
    );

    // 4. Temp fixture exercising all 4 failure modes:
    //    - Cargo.lock version mismatch
    //    - malformed DDP-COMPAT marker
    //    - Layer 1 dependency outside whitelist + serde_json
    //    - plugin missing summary & non-executable checker
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("plugins/bad-plugin")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"ddp\"\nversion = \"0.2.1\"\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.lock"),
        "[[package]]\nname = \"ddp\"\nversion = \"0.2.0\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/layer1.rs"),
        "// DDP-COMPAT: missing version\nuse crate::layer2::StateView;\nuse serde_json::Value;\n",
    )
    .unwrap();
    fs::write(
        root.join("plugins/bad-plugin/manifest.json"),
        r#"{"name":"bad-plugin","version":"1"}"#,
    )
    .unwrap();
    fs::write(root.join("plugins/bad-plugin/checker"), "#!/bin/sh\n").unwrap();

    let bad_res = Command::new("python3")
        .arg(&script)
        .args(["--root", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_res.status.success());
    let bad_err = String::from_utf8_lossy(&bad_res.stderr);
    assert!(
        bad_err.contains("[VERSION]")
            && bad_err.contains("[MALFORMED]")
            && bad_err.contains("[LAYER1]")
            && bad_err.contains("crate::layer2")
            && bad_err.contains("[PLUGIN]"),
        "expected VERSION, MALFORMED, LAYER1 (whitelist), and PLUGIN failures, got:\n{bad_err}"
    );
}
