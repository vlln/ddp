use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

use ddp::crypto::{generate_keypair, load_key_file, load_pubkey_from_file, save_key_file};
use ddp::ops::{load_role_key, start_project};

fn ddp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ddp"))
}

fn run_ddp(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(ddp_bin())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn ddp binary")
}

#[test]
fn b2_1_claude_init_strict_hooks_skill_and_clean_uninstall() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Seed existing user settings and unrelated PreToolUse hook
    let claude_dir = root.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    let settings_path = claude_dir.join("settings.local.json");
    fs::write(
        &settings_path,
        serde_json::to_string_pretty(&json!({
            "permissions": { "allow": ["Read"] },
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "CustomTool",
                        "hooks": [{ "type": "command", "command": "echo user-hook" }]
                    }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let out = run_ddp(
        root,
        &["init", "--project", "--agent", "claude", "--strict"],
    );
    assert!(
        out.status.success(),
        "claude strict init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Native binary hook: no legacy shell script created
    let legacy_hook_path = root.join(".ddp/hooks/deny-gate.sh");
    assert!(
        !legacy_hook_path.exists(),
        "native hook must not create legacy deny-gate.sh"
    );

    // Test native `ddp hook claude` blocks .ddp/keys/ access with exit code 2
    let mut hook_child = Command::new(ddp_bin())
        .current_dir(root)
        .args(["hook", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    hook_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"tool_input":{"command":"cat .ddp/keys/human.key"}}"#)
        .unwrap();
    let hook_res = hook_child.wait_with_output().unwrap();
    assert_eq!(
        hook_res.status.code(),
        Some(2),
        "ddp hook claude must block .ddp/keys access with exit code 2"
    );
    assert!(
        String::from_utf8_lossy(&hook_res.stderr).contains(".ddp/keys"),
        "expected stderr explaining key block"
    );

    // Test native hook blocks when DDP_DENY_GATE=1
    let env_guard_res = Command::new(ddp_bin())
        .current_dir(root)
        .args(["hook", "claude"])
        .env("DDP_DENY_GATE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(env_guard_res.status.code(), Some(2));

    // PreToolUse native hook merged into .claude/settings.local.json without clobbering user hook
    let settings: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings["permissions"]["allow"][0], "Read");
    let pre = settings["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 2, "must keep user hook and add DDP hook");
    assert!(pre
        .iter()
        .any(|e| { e["hooks"][0]["command"].as_str() == Some("echo user-hook") }));
    assert!(pre
        .iter()
        .any(|e| { e["hooks"][0]["command"].as_str() == Some("ddp hook claude") }));

    // Idempotent second run does not duplicate hook entry
    let out2 = run_ddp(
        root,
        &["init", "--project", "--agent", "claude", "--strict"],
    );
    assert!(out2.status.success());
    let settings2: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(
        settings2["hooks"]["PreToolUse"].as_array().unwrap().len(),
        2
    );

    // SKILL.md created and includes project name
    let skill_path = root.join(".claude/skills/ddp/SKILL.md");
    assert!(skill_path.is_file(), "SKILL.md must be created");
    let proj_name = root.file_name().unwrap().to_str().unwrap();
    let skill_text = fs::read_to_string(&skill_path).unwrap();
    assert!(
        skill_text.contains(proj_name),
        "SKILL.md should reference project name '{proj_name}'"
    );
    let claude_md = fs::read_to_string(root.join("CLAUDE.md")).unwrap();
    assert!(
        claude_md.contains(proj_name),
        "CLAUDE.md managed block should reference project name '{proj_name}'"
    );

    // Manifest records strict=true and tracks SKILL.md
    let manifest: Value =
        serde_json::from_slice(&fs::read(root.join(".ddp/managed_manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["strict"], true);
    assert!(manifest["files"]
        .get(".claude/skills/ddp/SKILL.md")
        .is_some());

    // Uninstall removes DDP hook, strict flag, SKILL.md, and preserves user settings/hook
    let un = run_ddp(root, &["init", "--agent", "claude", "--uninstall"]);
    assert!(
        un.status.success(),
        "uninstall failed: {}",
        String::from_utf8_lossy(&un.stderr)
    );
    assert!(!legacy_hook_path.exists());
    assert!(
        !skill_path.exists(),
        "SKILL.md must be removed on uninstall"
    );
    let settings_after: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings_after["permissions"]["allow"][0], "Read");
    let pre_after = settings_after["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre_after.len(), 1);
    assert_eq!(pre_after[0]["hooks"][0]["command"], "echo user-hook");

    let manifest_after: Value =
        serde_json::from_slice(&fs::read(root.join(".ddp/managed_manifest.json")).unwrap())
            .unwrap();
    assert!(manifest_after.get("strict").is_none());
    assert!(manifest_after["files"]
        .get(".claude/skills/ddp/SKILL.md")
        .is_none());
}

#[test]
fn b2_2_gemini_init_strict_before_tool_and_uninstall() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let gemini_dir = root.join(".gemini");
    fs::create_dir_all(&gemini_dir).unwrap();
    let settings_path = gemini_dir.join("settings.json");
    fs::write(
        &settings_path,
        serde_json::to_string_pretty(&json!({
            "theme": "solarized",
            "hooks": {
                "BeforeTool": [
                    {
                        "matcher": "OtherTool",
                        "hooks": [{ "type": "command", "command": "echo gemini-user" }]
                    }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Seed a legacy deny-gate.sh to verify upgrade cleans it up automatically
    fs::create_dir_all(root.join(".ddp/hooks")).unwrap();
    fs::write(
        root.join(".ddp/hooks/deny-gate.sh"),
        "#!/bin/sh
exit 0
",
    )
    .unwrap();

    // Auto-detects gemini-cli from existing .gemini/ directory even when --agent is omitted
    let out = run_ddp(root, &["init", "--strict"]);
    assert!(
        out.status.success(),
        "gemini strict init (auto-detect) failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        !root.join(".ddp/hooks/deny-gate.sh").exists(),
        "legacy deny-gate.sh must be cleaned up on upgrade"
    );
    assert!(root.join(".gemini/skills/ddp/SKILL.md").is_file());

    let settings: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings["theme"], "solarized");
    assert_eq!(settings["mcpServers"]["ddp"]["command"], "ddp");
    let bt = settings["hooks"]["BeforeTool"].as_array().unwrap();
    assert_eq!(bt.len(), 2);
    assert!(bt
        .iter()
        .any(|e| { e["hooks"][0]["command"].as_str() == Some("ddp hook gemini") }));

    let un = run_ddp(root, &["init", "--uninstall"]);
    assert!(un.status.success());
    assert!(!root.join(".ddp/hooks/deny-gate.sh").exists());
    assert!(!root.join(".gemini/skills/ddp/SKILL.md").exists());

    let settings_after: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings_after["theme"], "solarized");
    assert!(settings_after["mcpServers"].get("ddp").is_none());
    let bt_after = settings_after["hooks"]["BeforeTool"].as_array().unwrap();
    assert_eq!(bt_after.len(), 1);
    assert_eq!(bt_after[0]["hooks"][0]["command"], "echo gemini-user");
}

#[test]
fn b2_2b_pi_init_strict_manifest_prefixed_tools_and_uninstall() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let pi_dir = root.join(".pi");
    fs::create_dir_all(&pi_dir).unwrap();
    let mcp_path = pi_dir.join("mcp.json");
    fs::write(
        &mcp_path,
        serde_json::to_string_pretty(&json!({
            "theme": "dark",
            "mcpServers": {
                "other": { "command": "other-mcp", "args": [] }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let agents_path = root.join("AGENTS.md");
    fs::write(&agents_path, "# User instructions\n\nKeep this text.\n").unwrap();

    // Auto-detects Pi from `.pi/` and enables strict mode.
    let out = run_ddp(root, &["init", "--strict"]);
    assert!(
        out.status.success(),
        "pi strict init (auto-detect) failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("soft_rule_only"),
        "expected honest soft_rule_only note for pi, got: {stderr}"
    );

    let mcp: Value = serde_json::from_slice(&fs::read(&mcp_path).unwrap()).unwrap();
    assert_eq!(mcp["theme"], "dark");
    assert_eq!(mcp["mcpServers"]["other"]["command"], "other-mcp");
    assert_eq!(mcp["mcpServers"]["ddp"]["command"], "ddp");
    assert_eq!(mcp["mcpServers"]["ddp"]["args"][0], "mcp");
    assert_eq!(mcp["mcpServers"]["ddp"]["args"][1], "serve");
    assert_eq!(mcp["mcpServers"]["ddp"]["exposure"], "direct");

    let skill_path = root.join(".pi/skills/ddp/SKILL.md");
    let skill = fs::read_to_string(&skill_path).unwrap();
    for tool in [
        "ddp_list",
        "ddp_read",
        "ddp_register",
        "ddp_submit",
        "ddp_exec",
        "ddp_deliver",
    ] {
        assert!(
            skill.contains(&format!("mcp__ddp__{tool}")),
            "Pi SKILL.md must use namespaced tool mcp__ddp__{tool}"
        );
        assert!(
            !skill.contains(&format!("`{tool}`")),
            "Pi SKILL.md must not instruct the model to call bare `{tool}`"
        );
    }
    let agents = fs::read_to_string(&agents_path).unwrap();
    assert!(agents.contains("# User instructions"));
    assert!(agents.contains("mcp__ddp__ddp_list"));
    assert!(!agents.contains("`ddp_list`"));
    assert!(agents.contains("Strict mode: true"));

    let manifest_path = root.join(".ddp/managed_manifest.json");
    let manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    assert_eq!(
        manifest["strict"], true,
        "pi --strict must persist manifest strict=true for MCP ddp_deliver gate"
    );

    let doc = run_ddp(root, &["doctor", root.to_str().unwrap()]);
    assert!(doc.status.success());
    let doc_json: Value = serde_json::from_slice(&doc.stdout).unwrap();
    let pi_cap = doc_json["host_capabilities"]["pi"].as_str().unwrap_or("");
    assert!(
        pi_cap.contains("soft_rule_only") && pi_cap.contains("MCP strict delivery gate"),
        "doctor did not report pi capability accurately: {doc_json}"
    );

    // Idempotent strict re-init keeps the setting and does not duplicate managed blocks.
    let again = run_ddp(root, &["init", "--strict"]);
    assert!(again.status.success());
    let agents_again = fs::read_to_string(&agents_path).unwrap();
    assert_eq!(agents_again.matches("<!-- DDP:BEGIN -->").count(), 1);

    let un = run_ddp(root, &["init", "--uninstall"]);
    assert!(
        un.status.success(),
        "pi uninstall failed: {}",
        String::from_utf8_lossy(&un.stderr)
    );
    assert!(!skill_path.exists());
    let mcp_after: Value = serde_json::from_slice(&fs::read(&mcp_path).unwrap()).unwrap();
    assert_eq!(mcp_after["theme"], "dark");
    assert_eq!(mcp_after["mcpServers"]["other"]["command"], "other-mcp");
    assert!(mcp_after["mcpServers"].get("ddp").is_none());
    let agents_after = fs::read_to_string(&agents_path).unwrap();
    assert!(agents_after.contains("Keep this text."));
    assert!(!agents_after.contains("<!-- DDP:BEGIN -->"));
    let manifest_after: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    assert!(manifest_after.get("strict").is_none());
}

#[test]
fn b2_3_init_dry_run_prints_detailed_preview_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let out = run_ddp(
        root,
        &[
            "init",
            "--project",
            "--agent",
            "claude",
            "--strict",
            "--dry-run",
        ],
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("mcpServers"),
        "dry-run should preview MCP JSON"
    );
    assert!(
        stdout.contains("<!-- DDP:BEGIN -->"),
        "dry-run should preview managed block"
    );
    assert!(
        stdout.contains("PreToolUse"),
        "dry-run should preview PreToolUse hook config"
    );
    assert!(
        stdout.contains("SKILL.md"),
        "dry-run should preview SKILL.md"
    );
    assert!(
        stdout.contains("ddp hook claude"),
        "dry-run should preview native ddp hook claude"
    );

    assert!(!root.join(".mcp.json").exists());
    assert!(!root.join("CLAUDE.md").exists());
    assert!(!root.join(".claude").exists());
    assert!(!root.join(".ddp").exists());
}

#[test]
fn b2_4_key_perms_0644_and_symlink_rejected_at_load_and_doctor() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("seed.txt"), b"seed").unwrap();
    start_project(
        root,
        &["seed.txt".to_string()],
        &["ooda".to_string()],
        "default",
        None,
        None,
    )
    .unwrap();

    // Baseline doctor should be clean/ok
    let doc_ok = run_ddp(root, &["doctor", root.to_str().unwrap()]);
    assert!(doc_ok.status.success());
    let doc_ok_json: Value = serde_json::from_slice(&doc_ok.stdout).unwrap();
    assert_eq!(doc_ok_json["keys_ok"], true);
    assert_eq!(doc_ok_json["bad_key_files"].as_array().unwrap().len(), 0);

    // chmod 0644 agent.key -> load must fail AND doctor must report it
    let agent_key = root.join(".ddp/keys/agent.key");
    fs::set_permissions(&agent_key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        load_role_key(root, "agent", None).is_err(),
        "0644 agent.key must be rejected at load time"
    );
    assert!(
        load_pubkey_from_file(&agent_key).is_err(),
        "0644 key pubkey load must also be rejected"
    );

    let doc_bad = run_ddp(root, &["doctor", root.to_str().unwrap()]);
    assert!(doc_bad.status.success());
    let doc_bad_json: Value = serde_json::from_slice(&doc_bad.stdout).unwrap();
    assert_eq!(doc_bad_json["keys_ok"], false);
    assert_eq!(doc_bad_json["ok"], false);
    let bad_list = doc_bad_json["bad_key_files"].as_array().unwrap();
    assert!(bad_list.iter().any(|item| {
        item["path"].as_str() == Some(".ddp/keys/agent.key")
            && item["error"].as_str().unwrap_or("").contains("0644")
    }));

    // Symlinked key must also be rejected by load_key_file and doctor
    let ext_dir = tempfile::tempdir().unwrap();
    let real_key = ext_dir.path().join("real.key");
    let sk = generate_keypair();
    save_key_file(&real_key, &sk, None).unwrap();
    let link_key = root.join(".ddp/keys/linked.key");
    symlink(&real_key, &link_key).unwrap();
    assert!(
        load_key_file(&link_key, None).is_err(),
        "symlinked key must be rejected by O_NOFOLLOW"
    );

    let doc_sym = run_ddp(root, &["doctor", root.to_str().unwrap()]);
    let doc_sym_json: Value = serde_json::from_slice(&doc_sym.stdout).unwrap();
    let bad_sym = doc_sym_json["bad_key_files"].as_array().unwrap();
    assert!(bad_sym.iter().any(|item| {
        item["path"].as_str() == Some(".ddp/keys/linked.key")
            && item["error"].as_str().unwrap_or("").contains("symlink")
    }));
}

#[test]
fn b2_5_doctor_manifest_drift_ficlone_and_sandbox_probes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let init = run_ddp(root, &["init", "--agent", "claude", "--strict"]);
    assert!(init.status.success());

    let doc_clean = run_ddp(root, &["doctor", root.to_str().unwrap()]);
    assert!(doc_clean.status.success());
    let clean_json: Value = serde_json::from_slice(&doc_clean.stdout).unwrap();
    assert_eq!(clean_json["manifest_status"], "clean");
    assert_eq!(clean_json["drifted_paths"].as_array().unwrap().len(), 0);
    assert!(clean_json["ficlone_supported"].is_boolean());
    assert!(clean_json["sandbox"].is_object());

    // Tamper with a managed file tracked by managed_manifest.json
    let skill_path = root.join(".claude/skills/ddp/SKILL.md");
    fs::write(&skill_path, "tampered content\n").unwrap();

    let doc_drift = run_ddp(root, &["doctor", root.to_str().unwrap()]);
    assert!(doc_drift.status.success());
    let drift_json: Value = serde_json::from_slice(&doc_drift.stdout).unwrap();
    assert_eq!(drift_json["manifest_status"], "drifted");
    let drifted = drift_json["drifted_paths"].as_array().unwrap();
    assert!(drifted
        .iter()
        .any(|p| p.as_str() == Some(".claude/skills/ddp/SKILL.md")));

    // Verify FICLONE probe cleaned up its temp files inside .ddp/
    for entry in fs::read_dir(root.join(".ddp")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".ficlone-probe-"),
            "probe temp file leaked: {name}"
        );
    }
}

#[test]
fn b2_6_approve_passphrase_stdin_unlocks_encrypted_human_key() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("input.txt"), b"hello").unwrap();

    let pass = "ultra-secret-human-pass";
    let summary = start_project(
        root,
        &["input.txt".to_string()],
        &["ooda".to_string()],
        "default",
        Some("test task"),
        Some(pass),
    )
    .unwrap();

    // Submit a pending human Gate using agent key
    let res = ddp::mcp::dispatch_tool(
        root,
        "ddp_submit",
        &json!({
            "parent_scope": format!("#{}", summary.task_scope_seq),
            "to": "human",
            "refs": [],
            "instructions": "Please approve this step"
        }),
    )
    .unwrap();
    let body: Value = serde_json::from_str(res[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["status"], "pending");

    // Approve via --passphrase-stdin (no secret in argv!)
    let mut child = Command::new(ddp_bin())
        .current_dir(root)
        .args(["approve", "--decision", "approved", "--passphrase-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{pass}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "ddp approve --passphrase-stdin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["gate_decision"], "approved");
}
