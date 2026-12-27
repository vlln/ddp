//! macOS OS Keychain custody integration tests.
//!
//! Prompt-safety contract: macOS legacy keychain items carry a creator-binary-only ACL,
//! and ad-hoc builds change cdhash on recompilation. Reading secret material (or deleting)
//! from a *different* binary triggers a GUI password dialog that `kSecUseAuthenticationUIFail`
//! does NOT suppress. Therefore:
//! - Every Keychain item is created, read, and deleted exclusively by ONE binary — either
//!   the `ddp` CLI subprocess (`CliGuard`) or this test process via library calls (`LibGuard`),
//!   never mixed on the same project/item.
//! - `KC_LOCK` serializes tests so Keychain operations never overlap.

#![cfg(target_os = "macos")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use ddp::crypto::hex_encode;
use ddp::ops::{detect_human_key_mode, load_role_key, start_project_with_custody, HumanKeyCustody};

fn ddp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ddp")
}

static KC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Cleans up Keychain items created by the `ddp` CLI binary using that same binary.
struct CliGuard(PathBuf);

impl Drop for CliGuard {
    fn drop(&mut self) {
        let _ = Command::new(ddp_bin())
            .args(["keychain", "delete", "--project"])
            .arg(&self.0)
            .output();
    }
}

/// Cleans up Keychain items created by this test binary's library calls in-process.
struct LibGuard(PathBuf);

impl Drop for LibGuard {
    fn drop(&mut self) {
        let _ = ddp::keychain::delete_human_key(&self.0);
    }
}

fn run_ddp(root: &Path, args: &[&str]) -> Value {
    let out = Command::new(ddp_bin())
        .current_dir(root)
        .args(args)
        .output()
        .expect("ddp command");
    assert!(
        out.status.success(),
        "ddp {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("ddp json")
}

#[test]
fn keychain_cli_start_doctor_status_delete_single_binary() {
    let _g = KC_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let _clean = CliGuard(root.to_path_buf());

    // Everything touching Keychain runs inside target/debug/ddp (`ddp` binary).
    let start = run_ddp(root, &["start", "--keychain", "--instructions", "kc-cli"]);
    assert_eq!(start["ok"], true);
    assert_eq!(start["human_key_mode"], "keychain");
    assert!(!root.join(".ddp/keys/human.key").exists());
    assert!(root.join(".ddp/keys/human.pub").is_file());
    assert!(ddp::keychain::marker_path(root).is_file());

    let doctor = run_ddp(root, &["doctor"]);
    assert_eq!(doctor["human_key_mode"], "keychain");
    assert_eq!(doctor["keychain_available"], true);
    assert_eq!(doctor["keychain_human_present"], true);
    assert_eq!(doctor["keys_ok"], true);
    // Keychain custody never upgrades tcb_claim (Spec 04 §2).
    assert_eq!(doctor["tcb_claim"], "dev-same-uid");

    // Metadata-only status checks presence without reading the private key.
    let status = run_ddp(root, &["keychain", "status"]);
    assert_eq!(status["keychain_human_present"], true);
    assert_eq!(status["human_pub_matches"], serde_json::Value::Null);
    // --verify-key explicitly opts into reading the key to compare with human.pub.
    let verified = run_ddp(root, &["keychain", "status", "--verify-key"]);
    assert_eq!(verified["keychain_human_present"], true);
    assert_eq!(verified["human_pub_matches"], true);

    // Pure local-file mode query works in-process without touching Keychain IPC.
    assert_eq!(detect_human_key_mode(root), "keychain");

    let deleted = run_ddp(root, &["keychain", "delete"]);
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["human_key_mode"], "offline-external");
    assert!(!ddp::keychain::marker_path(root).exists());
}

#[test]
fn keychain_import_migrates_file_key_and_preserves_pubkey() {
    let _g = KC_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let _clean = CliGuard(root.to_path_buf());

    // Created, imported, read (via status), and deleted all by the `ddp` binary.
    let start = run_ddp(root, &["start", "--instructions", "import-probe"]);
    assert_eq!(start["human_key_mode"], "local-plaintext");
    let pub_before = std::fs::read_to_string(root.join(".ddp/keys/human.pub")).unwrap();

    let imported = run_ddp(root, &["keychain", "import"]);
    assert_eq!(imported["human_key_mode"], "keychain");
    assert_eq!(imported["file_removed"], true);
    assert!(!root.join(".ddp/keys/human.key").exists());
    assert_eq!(
        std::fs::read_to_string(root.join(".ddp/keys/human.pub")).unwrap(),
        pub_before
    );

    // `ddp keychain status --verify-key` loads the private key in-process and verifies human.pub.
    let status = run_ddp(root, &["keychain", "status", "--verify-key"]);
    assert_eq!(status["keychain_human_present"], true);
    assert_eq!(status["human_pub_matches"], true);
    assert_eq!(detect_human_key_mode(root), "keychain");

    let deleted = run_ddp(root, &["keychain", "delete"]);
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["human_key_mode"], "offline-external");
}

#[test]
fn keychain_library_roundtrip_single_process() {
    let _g = KC_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Created, loaded, and deleted exclusively in-process by this test binary.
    let _clean = LibGuard(root.to_path_buf());

    let summary = start_project_with_custody(
        root,
        &[],
        &[],
        "default",
        Some("keychain-lib"),
        HumanKeyCustody::Keychain,
    )
    .expect("start_project_with_custody");
    assert_eq!(summary.human_key_mode, "keychain");
    assert!(ddp::keychain::marker_path(root).is_file());

    let sk = load_role_key(root, "human", None).expect("load human key from Keychain");
    let pub_hex = hex_encode(sk.verifying_key().as_bytes());
    assert_eq!(
        std::fs::read_to_string(root.join(".ddp/keys/human.pub"))
            .unwrap()
            .trim(),
        pub_hex
    );
    assert_eq!(detect_human_key_mode(root), "keychain");

    // Same-binary delete also cleans the custody marker so state stays consistent.
    assert!(ddp::keychain::delete_human_key(root).unwrap());
    ddp::keychain::remove_marker(root).unwrap();
    assert_eq!(detect_human_key_mode(root), "offline-external");
}

#[test]
fn offline_external_project_never_probes_keychain() {
    let _g = KC_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Normal file-key start, then user moves human.key offline: no Keychain marker exists.
    run_ddp(root, &["start", "--instructions", "offline-key"]);
    std::fs::remove_file(root.join(".ddp/keys/human.key")).unwrap();

    assert_eq!(detect_human_key_mode(root), "offline-external");
    let doc = run_ddp(root, &["doctor"]);
    assert_eq!(doc["human_key_mode"], "offline-external");
    assert_eq!(doc["keychain_human_present"], false);

    // load_role_key must not silently read some unrelated Keychain entry; it reports KeyMissing.
    match load_role_key(root, "human", None) {
        Err(ddp::error::DdpError::KeyMissing(_)) => {}
        other => panic!("expected KeyMissing for offline-external project, got {other:?}"),
    }
}
