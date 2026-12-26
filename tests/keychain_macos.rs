//! macOS OS Keychain custody integration tests.
//! Each test uses a unique temporary project root and deletes its namespaced Keychain item
//! on drop so the user's login keychain stays clean.

#![cfg(target_os = "macos")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use ddp::crypto::hex_encode;
use ddp::ops::{detect_human_key_mode, load_role_key, start_project_with_keychain};

fn ddp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ddp")
}

/// Security.framework serializes access to the login keychain; avoid parallel contention
/// between the two tests in this binary.
static KC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct KcCleanup(PathBuf);

impl Drop for KcCleanup {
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
fn keychain_start_doctor_and_approval_key_roundtrip() {
    let _g = KC_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let _clean = KcCleanup(root.to_path_buf());

    let summary = start_project_with_keychain(
        root,
        &[],
        &[],
        "default",
        Some("keychain-roundtrip"),
        None,
        true,
    )
    .expect("start --keychain");
    assert_eq!(summary.human_key_mode, "keychain");
    assert!(!root.join(".ddp/keys/human.key").exists());
    assert!(root.join(".ddp/keys/human.pub").is_file());

    let sk = load_role_key(root, "human", None).expect("load human key from Keychain");
    let pub_hex = hex_encode(sk.verifying_key().as_bytes());
    assert_eq!(
        std::fs::read_to_string(root.join(".ddp/keys/human.pub"))
            .unwrap()
            .trim(),
        pub_hex
    );

    let doctor = run_ddp(root, &["doctor"]);
    assert_eq!(doctor["human_key_mode"], "keychain");
    assert_eq!(doctor["keychain_available"], true);
    assert_eq!(doctor["keychain_human_present"], true);
    assert_eq!(doctor["keys_ok"], true);
    // Keychain custody never upgrades tcb_claim (Spec 04 §2).
    assert_eq!(doctor["tcb_claim"], "dev-same-uid");

    let status = run_ddp(root, &["keychain", "status"]);
    assert_eq!(status["keychain_human_present"], true);
    assert_eq!(status["human_pub_matches"], true);
    assert_eq!(detect_human_key_mode(root), "keychain");
}

#[test]
fn keychain_import_migrates_file_key_and_preserves_pubkey() {
    let _g = KC_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let _clean = KcCleanup(root.to_path_buf());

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

    let sk = load_role_key(root, "human", None).expect("load migrated key");
    assert_eq!(hex_encode(sk.verifying_key().as_bytes()), pub_before.trim());

    let deleted = run_ddp(root, &["keychain", "delete"]);
    assert_eq!(deleted["deleted"], true);
    assert_eq!(detect_human_key_mode(root), "offline-external");
}
