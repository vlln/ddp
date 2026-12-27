use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::crypto::{hex_encode, random_hex16, sha256};
use crate::error::{DdpError, Result};
use crate::path_safety::fsync_dir;

const MANAGED_BEGIN: &str = "<!-- DDP:BEGIN -->";
const MANAGED_END: &str = "<!-- DDP:END -->";
const LEGACY_DENY_GATE_HOOK_REL: &str = ".ddp/hooks/deny-gate.sh";
const CLAUDE_HOOK_CMD: &str = "ddp hook claude";
const GEMINI_HOOK_CMD: &str = "ddp hook gemini";

fn is_pi_agent(agent: &str) -> bool {
    matches!(agent, "pi" | "pi-coding-agent")
}

/// Pi exposes MCP tools under the `mcp__ddp__` namespace (`mcp__ddp__ddp_list`, ...).
/// Rewrite bare DDP tool names in generated instructions to the names models actually see.
fn adapt_tool_names_for_agent(text: &str, agent: &str) -> String {
    if !is_pi_agent(agent) {
        return text.to_string();
    }
    let mut out = text.to_string();
    for tool in [
        "ddp_list",
        "ddp_read",
        "ddp_register",
        "ddp_submit",
        "ddp_exec",
        "ddp_deliver",
    ] {
        out = out.replace(tool, &format!("mcp__ddp__{tool}"));
    }
    out
}

/// Auto-detect host agent when `--agent` is omitted.
pub(crate) fn detect_default_agent(cwd: &Path) -> &'static str {
    if cwd.join(".claude").exists() || cwd.join("CLAUDE.md").is_file() {
        "claude-code"
    } else if cwd.join(".gemini").exists() {
        "gemini-cli"
    } else if cwd.join(".codex").exists() {
        "codex"
    } else if cwd.join(".cursor").exists() {
        "cursor"
    } else if cwd.join(".pi").exists() {
        "pi"
    } else {
        "claude-code"
    }
}

/// Check whether strict mode (Deny Gate) is enabled for a project root.
pub fn is_strict_mode_enabled(project_root: &Path) -> bool {
    let manifest = read_manifest(project_root);
    manifest
        .get("strict")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn set_manifest_strict(base_dir: &Path, enabled: Option<bool>) -> Result<()> {
    let mp = manifest_path(base_dir);
    if enabled.is_none() && !mp.is_file() {
        return Ok(());
    }
    let mut manifest = read_manifest(base_dir);
    if let Some(obj) = manifest.as_object_mut() {
        match enabled {
            Some(v) => {
                obj.insert("strict".into(), Value::Bool(v));
            }
            None => {
                obj.remove("strict");
            }
        }
    }
    write_manifest(base_dir, &manifest)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_init(
    cwd: &Path,
    global: bool,
    project: bool,
    agent: Option<&str>,
    strict: bool,
    checkers: &[String],
    print_config: bool,
    dry_run: bool,
    uninstall: bool,
    force: bool,
) -> Result<()> {
    let target_agent = agent.unwrap_or_else(|| detect_default_agent(cwd));
    let mcp_snippet = json!({
        "mcpServers": {
            "ddp": {
                "command": "ddp",
                "args": ["mcp", "serve"]
            }
        }
    });
    if print_config {
        println!("{}", serde_json::to_string_pretty(&mcp_snippet).unwrap());
        return Ok(());
    }
    let base_dir = if global && !project {
        PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
    } else {
        cwd.to_path_buf()
    };
    let project_name = if global && !project {
        "global".to_string()
    } else {
        base_dir
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("workspace")
            .to_string()
    };
    let active_checkers = if checkers.is_empty() {
        vec!["ooda".to_string()]
    } else {
        checkers.to_vec()
    };

    let managed_md = adapt_tool_names_for_agent(
        &format!(
            "{MANAGED_BEGIN}\n## DDP Provenance Protocol\n- Project: {project_name}\n- Use `ddp_list`, `ddp_read`, `ddp_register`, `ddp_submit`, `ddp_exec`, and `ddp_deliver` for all formal provenance steps.\n- Active checkers: {active_checkers:?}\n- Strict mode: {strict}\n{MANAGED_END}\n",
        ),
        target_agent,
    );
    let skill_md = adapt_tool_names_for_agent(
        &render_skill_md(
            &base_dir,
            &project_name,
            target_agent,
            &active_checkers,
            strict,
        ),
        target_agent,
    );

    match target_agent {
        "claude-code" | "claude" => {
            let mcp_path = base_dir.join(".mcp.json");
            let md_path = base_dir.join("CLAUDE.md");
            let skill_path = base_dir
                .join(".claude")
                .join("skills")
                .join("ddp")
                .join("SKILL.md");
            let settings_path = base_dir.join(".claude").join("settings.local.json");
            let legacy_hook_path = base_dir.join(LEGACY_DENY_GATE_HOOK_REL);
            let hook_entry = json!({
                "matcher": "Bash|Write|Edit|MultiEdit",
                "hooks": [
                    {
                        "type": "command",
                        "command": CLAUDE_HOOK_CMD
                    }
                ]
            });

            if dry_run {
                if uninstall {
                    println!(
                        "[dry-run] would remove mcpServers.ddp from {}",
                        mcp_path.display()
                    );
                    println!(
                        "[dry-run] would remove DDP managed block from {}",
                        md_path.display()
                    );
                    println!(
                        "[dry-run] would remove SKILL.md at {}",
                        skill_path.display()
                    );
                    println!(
                        "[dry-run] would remove PreToolUse hook ({CLAUDE_HOOK_CMD}) from {}",
                        settings_path.display()
                    );
                } else {
                    println!("[dry-run] project: {project_name}");
                    println!(
                        "[dry-run] would merge into {}:\n{}",
                        mcp_path.display(),
                        serde_json::to_string_pretty(&mcp_snippet).unwrap()
                    );
                    println!(
                        "[dry-run] would upsert managed block in {}:\n{}",
                        md_path.display(),
                        managed_md.trim_end()
                    );
                    println!(
                        "[dry-run] would write SKILL.md to {} ({} bytes)",
                        skill_path.display(),
                        skill_md.len()
                    );
                    if strict {
                        println!("[dry-run] would register native hook command: {CLAUDE_HOOK_CMD}");
                        let hook_preview = json!({ "hooks": { "PreToolUse": [hook_entry] } });
                        println!(
                            "[dry-run] would merge into {}:\n{}",
                            settings_path.display(),
                            serde_json::to_string_pretty(&hook_preview).unwrap()
                        );
                    }
                }
                return Ok(());
            }
            if uninstall {
                remove_mcp_ddp_entry(&mcp_path)?;
                remove_managed_block(&base_dir, &md_path)?;
                remove_managed_file(&base_dir, &skill_path)?;
                remove_hook_entry(&settings_path, "PreToolUse", CLAUDE_HOOK_CMD)?;
                remove_hook_entry(&settings_path, "PreToolUse", LEGACY_DENY_GATE_HOOK_REL)?;
                remove_managed_file(&base_dir, &legacy_hook_path)?;
                set_manifest_strict(&base_dir, None)?;
                println!(
                    "Uninstalled DDP config, SKILL.md, hooks, and managed block from {} and {}",
                    mcp_path.display(),
                    md_path.display()
                );
            } else {
                let md_bak_path = PathBuf::from(format!("{}.bak", md_path.display()));
                let md_backup = FileSnapshot::capture(&md_path);
                let md_bak_backup = FileSnapshot::capture(&md_bak_path);
                let manifest_backup = FileSnapshot::capture(&manifest_path(&base_dir));
                upsert_managed_block(&base_dir, &md_path, &managed_md, force)?;
                let step_res: Result<()> = (|| {
                    merge_json_file(&mcp_path, &mcp_snippet)?;
                    write_managed_file(&base_dir, &skill_path, skill_md.as_bytes(), 0o644)?;
                    if strict {
                        let _ = remove_hook_entry(
                            &settings_path,
                            "PreToolUse",
                            LEGACY_DENY_GATE_HOOK_REL,
                        );
                        merge_hook_entry(
                            &settings_path,
                            "PreToolUse",
                            hook_entry,
                            CLAUDE_HOOK_CMD,
                        )?;
                        remove_managed_file(&base_dir, &legacy_hook_path)?;
                        set_manifest_strict(&base_dir, Some(true))?;
                    }
                    Ok(())
                })();
                if let Err(e) = step_res {
                    let _ = md_backup.restore(&md_path);
                    let _ = md_bak_backup.restore(&md_bak_path);
                    let _ = manifest_backup.restore(&manifest_path(&base_dir));
                    return Err(e);
                }
                println!("Initialized DDP for Claude Code (project={project_name}, hard_hook capable, strict={strict})");
            }
        }
        "gemini-cli" | "gemini" => {
            let settings_path = base_dir.join(".gemini").join("settings.json");
            let md_path = base_dir.join(".gemini").join("GEMINI.md");
            let skill_path = base_dir
                .join(".gemini")
                .join("skills")
                .join("ddp")
                .join("SKILL.md");
            let legacy_hook_path = base_dir.join(LEGACY_DENY_GATE_HOOK_REL);
            let hook_entry = json!({
                "matcher": "run_shell_command|write_file|replace",
                "hooks": [
                    {
                        "type": "command",
                        "command": GEMINI_HOOK_CMD
                    }
                ]
            });

            if dry_run {
                if uninstall {
                    println!("[dry-run] would remove mcpServers.ddp and BeforeTool hook ({GEMINI_HOOK_CMD}) from {}", settings_path.display());
                    println!(
                        "[dry-run] would remove DDP managed block from {}",
                        md_path.display()
                    );
                    println!(
                        "[dry-run] would remove SKILL.md at {}",
                        skill_path.display()
                    );
                } else {
                    println!("[dry-run] project: {project_name}");
                    println!(
                        "[dry-run] would merge into {}:\n{}",
                        settings_path.display(),
                        serde_json::to_string_pretty(&mcp_snippet).unwrap()
                    );
                    println!(
                        "[dry-run] would upsert managed block in {}:\n{}",
                        md_path.display(),
                        managed_md.trim_end()
                    );
                    println!(
                        "[dry-run] would write SKILL.md to {} ({} bytes)",
                        skill_path.display(),
                        skill_md.len()
                    );
                    if strict {
                        println!("[dry-run] would register native hook command: {GEMINI_HOOK_CMD}");
                        let hook_preview = json!({ "hooks": { "BeforeTool": [hook_entry] } });
                        println!(
                            "[dry-run] would merge into {}:\n{}",
                            settings_path.display(),
                            serde_json::to_string_pretty(&hook_preview).unwrap()
                        );
                    }
                }
                return Ok(());
            }
            if uninstall {
                remove_mcp_ddp_entry(&settings_path)?;
                remove_hook_entry(&settings_path, "BeforeTool", GEMINI_HOOK_CMD)?;
                remove_hook_entry(&settings_path, "BeforeTool", LEGACY_DENY_GATE_HOOK_REL)?;
                remove_managed_block(&base_dir, &md_path)?;
                remove_managed_file(&base_dir, &skill_path)?;
                remove_managed_file(&base_dir, &legacy_hook_path)?;
                set_manifest_strict(&base_dir, None)?;
                println!(
                    "Uninstalled DDP config, SKILL.md, hooks, and managed block from {} and {}",
                    settings_path.display(),
                    md_path.display()
                );
            } else {
                let md_backup = FileSnapshot::capture(&md_path);
                let md_bak_path = PathBuf::from(format!("{}.bak", md_path.display()));
                let md_bak_backup = FileSnapshot::capture(&md_bak_path);
                let manifest_backup = FileSnapshot::capture(&manifest_path(&base_dir));
                upsert_managed_block(&base_dir, &md_path, &managed_md, force)?;
                let step_res: Result<()> = (|| {
                    merge_json_file(&settings_path, &mcp_snippet)?;
                    write_managed_file(&base_dir, &skill_path, skill_md.as_bytes(), 0o644)?;
                    if strict {
                        let _ = remove_hook_entry(
                            &settings_path,
                            "BeforeTool",
                            LEGACY_DENY_GATE_HOOK_REL,
                        );
                        merge_hook_entry(
                            &settings_path,
                            "BeforeTool",
                            hook_entry,
                            GEMINI_HOOK_CMD,
                        )?;
                        remove_managed_file(&base_dir, &legacy_hook_path)?;
                        set_manifest_strict(&base_dir, Some(true))?;
                    }
                    Ok(())
                })();
                if let Err(e) = step_res {
                    let _ = md_backup.restore(&md_path);
                    let _ = md_bak_backup.restore(&md_bak_path);
                    let _ = manifest_backup.restore(&manifest_path(&base_dir));
                    return Err(e);
                }
                println!("Initialized DDP for Gemini CLI (project={project_name}, hard_hook capable, strict={strict})");
            }
        }
        "pi" | "pi-coding-agent" => {
            let is_global = global && !project;
            let mcp_path = if is_global {
                base_dir.join(".pi").join("agent").join("mcp.json")
            } else {
                base_dir.join(".pi").join("mcp.json")
            };
            let md_path = base_dir.join("AGENTS.md");
            let skill_path = if is_global {
                base_dir
                    .join(".pi")
                    .join("agent")
                    .join("skills")
                    .join("ddp")
                    .join("SKILL.md")
            } else {
                base_dir
                    .join(".pi")
                    .join("skills")
                    .join("ddp")
                    .join("SKILL.md")
            };
            let pi_mcp_snippet = json!({
                "mcpServers": {
                    "ddp": {
                        "command": "ddp",
                        "args": ["mcp", "serve"],
                        "exposure": "direct"
                    }
                }
            });
            if dry_run {
                if uninstall {
                    println!(
                        "[dry-run] would remove mcpServers.ddp from {}",
                        mcp_path.display()
                    );
                    println!(
                        "[dry-run] would remove DDP managed block from {}",
                        md_path.display()
                    );
                    println!(
                        "[dry-run] would remove SKILL.md at {}",
                        skill_path.display()
                    );
                } else {
                    println!("[dry-run] project: {project_name}");
                    println!(
                        "[dry-run] would merge into {}:\n{}",
                        mcp_path.display(),
                        serde_json::to_string_pretty(&pi_mcp_snippet).unwrap()
                    );
                    println!(
                        "[dry-run] would upsert managed block in {}:\n{}",
                        md_path.display(),
                        managed_md.trim_end()
                    );
                    println!(
                        "[dry-run] would write SKILL.md to {} ({} bytes)",
                        skill_path.display(),
                        skill_md.len()
                    );
                    if strict {
                        println!("[dry-run] would set .ddp/managed_manifest.json strict=true (no native pre-tool hook; strict delivery gate enforced by MCP ddp_deliver)");
                    }
                }
                return Ok(());
            }
            if uninstall {
                remove_mcp_ddp_entry(&mcp_path)?;
                remove_managed_block(&base_dir, &md_path)?;
                remove_managed_file(&base_dir, &skill_path)?;
                set_manifest_strict(&base_dir, None)?;
                println!(
                    "Uninstalled DDP config, SKILL.md, and managed block from {} and {}",
                    mcp_path.display(),
                    md_path.display()
                );
            } else {
                let md_backup = FileSnapshot::capture(&md_path);
                let md_bak_path = PathBuf::from(format!("{}.bak", md_path.display()));
                let md_bak_backup = FileSnapshot::capture(&md_bak_path);
                let manifest_backup = FileSnapshot::capture(&manifest_path(&base_dir));
                upsert_managed_block(&base_dir, &md_path, &managed_md, force)?;
                let step_res: Result<()> = (|| {
                    merge_json_file(&mcp_path, &pi_mcp_snippet)?;
                    write_managed_file(&base_dir, &skill_path, skill_md.as_bytes(), 0o644)?;
                    if strict {
                        set_manifest_strict(&base_dir, Some(true))?;
                    }
                    Ok(())
                })();
                if let Err(e) = step_res {
                    let _ = md_backup.restore(&md_path);
                    let _ = md_bak_backup.restore(&md_bak_path);
                    let _ = manifest_backup.restore(&manifest_path(&base_dir));
                    return Err(e);
                }
                if strict {
                    eprintln!("Note: Pi exposes no native pre-tool hard hook (soft_rule_only); strict mode is enforced by the MCP ddp_deliver gate via .ddp/managed_manifest.json.");
                }
                println!(
                    "Initialized DDP for Pi (project={project_name}, mcp={}, soft_rule_only, strict={strict})",
                    mcp_path.display()
                );
                if !is_global {
                    println!("Tip: start `pi` in this directory and trust the project so .pi/mcp.json is loaded.");
                }
            }
        }
        other => {
            eprintln!(
                "Agent '{other}' uses soft_rule_only (strict_unsupported). Standard MCP config:"
            );
            println!("{}", serde_json::to_string_pretty(&mcp_snippet).unwrap());
        }
    }
    Ok(())
}

fn merge_json_file(path: &Path, patch: &Value) -> Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let mut base: Value = if path.is_file() {
        let bak = PathBuf::from(format!("{}.bak", path.display()));
        fs::copy(path, &bak)?;
        serde_json::from_slice(&fs::read(path)?).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    deep_merge(&mut base, patch);
    atomic_write(path, &serde_json::to_vec_pretty(&base).unwrap())
}

fn deep_merge(base: &mut Value, patch: &Value) {
    if let (Some(b), Some(p)) = (base.as_object_mut(), patch.as_object()) {
        for (k, v) in p {
            if let Some(bv) = b.get_mut(k) {
                deep_merge(bv, v);
            } else {
                b.insert(k.clone(), v.clone());
            }
        }
    } else {
        *base = patch.clone();
    }
}

fn remove_mcp_ddp_entry(path: &Path) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let mut base: Value = serde_json::from_slice(&fs::read(path)?)
        .map_err(|e| DdpError::InvalidInput(format!("invalid JSON in {}: {e}", path.display())))?;
    let removed = base
        .as_object_mut()
        .and_then(|root| root.get_mut("mcpServers"))
        .and_then(|s| s.as_object_mut())
        .map(|servers| servers.remove("ddp").is_some())
        .unwrap_or(false);
    if removed {
        let bak = PathBuf::from(format!("{}.bak", path.display()));
        fs::copy(path, &bak)?;
        atomic_write(path, &serde_json::to_vec_pretty(&base).unwrap())?;
    }
    Ok(())
}

fn manifest_path(base_dir: &Path) -> PathBuf {
    base_dir.join(".ddp").join("managed_manifest.json")
}

fn read_manifest(base_dir: &Path) -> Value {
    let mp = manifest_path(base_dir);
    let mut val = fs::read(&mp)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or_else(|| json!({ "blocks": {}, "files": {} }));
    if let Some(obj) = val.as_object_mut() {
        obj.entry("blocks").or_insert_with(|| json!({}));
        obj.entry("files").or_insert_with(|| json!({}));
    }
    val
}

fn write_manifest(base_dir: &Path, val: &Value) -> Result<()> {
    let mp = manifest_path(base_dir);
    if let Some(p) = mp.parent() {
        fs::create_dir_all(p)?;
    }
    atomic_write(&mp, &serde_json::to_vec_pretty(val).unwrap())
}

fn manifest_key(base_dir: &Path, path: &Path) -> String {
    path.strip_prefix(base_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// Safely locate a unique, properly ordered `<!-- DDP:BEGIN --> ... <!-- DDP:END -->` span.
/// Returns `Err` on reversed, unpaired, or duplicate markers (never panics on slicing).
fn find_managed_block_span(text: &str, path: &Path) -> Result<Option<(usize, usize)>> {
    let begins: Vec<usize> = text.match_indices(MANAGED_BEGIN).map(|(i, _)| i).collect();
    let ends: Vec<usize> = text.match_indices(MANAGED_END).map(|(i, _)| i).collect();
    match (begins.len(), ends.len()) {
        (0, 0) => Ok(None),
        (1, 1) => {
            let s = begins[0];
            let e = ends[0];
            if e < s + MANAGED_BEGIN.len() {
                return Err(DdpError::InvalidInput(format!(
                    "malformed DDP managed block in {}: END marker appears before BEGIN marker",
                    path.display()
                )));
            }
            Ok(Some((s, e + MANAGED_END.len())))
        }
        _ => Err(DdpError::InvalidInput(format!(
            "malformed DDP managed block in {}: unpaired or duplicate DDP markers",
            path.display()
        ))),
    }
}

fn upsert_managed_block(base_dir: &Path, path: &Path, block: &str, force: bool) -> Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let desired_trimmed = block.trim_end();
    let desired_hash = hex_encode(&sha256(desired_trimmed.as_bytes()));
    let key = manifest_key(base_dir, path);
    let mut manifest = read_manifest(base_dir);

    let existing = if path.is_file() {
        fs::read_to_string(path)?
    } else {
        String::new()
    };

    let span = find_managed_block_span(&existing, path)?;
    if let Some((s, end_idx)) = span {
        let existing_block = &existing[s..end_idx];
        if existing_block == desired_trimmed {
            if manifest["blocks"][&key].as_str() != Some(desired_hash.as_str()) {
                manifest["blocks"][&key] = Value::String(desired_hash);
                let _ = write_manifest(base_dir, &manifest);
            }
            return Ok(());
        }
        let cur_hash = hex_encode(&sha256(existing_block.as_bytes()));
        let recorded = manifest["blocks"][&key].as_str();
        if !force && recorded != Some(cur_hash.as_str()) {
            return Err(DdpError::InvalidInput(format!(
                "managed block in {} was manually modified; re-run with --force to overwrite",
                path.display()
            )));
        }
    }

    if path.is_file() {
        let bak = PathBuf::from(format!("{}.bak", path.display()));
        fs::copy(path, &bak)?;
    }
    let updated = if let Some((s, end_idx)) = span {
        format!(
            "{}{}{}",
            &existing[..s],
            desired_trimmed,
            &existing[end_idx..]
        )
    } else if existing.is_empty() {
        block.to_string()
    } else {
        format!("{}\n\n{}", existing.trim_end(), block)
    };
    atomic_write(path, updated.as_bytes())?;
    manifest["blocks"][&key] = Value::String(desired_hash);
    write_manifest(base_dir, &manifest)?;
    Ok(())
}

fn remove_managed_block(base_dir: &Path, path: &Path) -> Result<()> {
    if path.is_file() {
        let existing = fs::read_to_string(path)?;
        if let Some((s, end_idx)) = find_managed_block_span(&existing, path)? {
            let updated = format!(
                "{}{}",
                existing[..s].trim_end(),
                existing[end_idx..].trim_start()
            );
            atomic_write(path, updated.as_bytes())?;
        }
    }
    let key = manifest_key(base_dir, path);
    let mut manifest = read_manifest(base_dir);
    if let Some(blocks) = manifest.get_mut("blocks").and_then(|b| b.as_object_mut()) {
        if blocks.remove(&key).is_some() {
            let _ = write_manifest(base_dir, &manifest);
        }
    }
    Ok(())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", random_hex16()));
    fs::write(&tmp, data)?;
    fs::File::open(&tmp)?.sync_all()?;
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let _ = fsync_dir(dir);
    }
    Ok(())
}

struct FileSnapshot {
    existed: bool,
    bytes: Vec<u8>,
}

impl FileSnapshot {
    fn capture(path: &Path) -> Self {
        match fs::read(path) {
            Ok(bytes) => Self {
                existed: true,
                bytes,
            },
            Err(_) => Self {
                existed: false,
                bytes: Vec::new(),
            },
        }
    }

    fn restore(&self, path: &Path) -> Result<()> {
        if self.existed {
            atomic_write(path, &self.bytes)?;
        } else if path.is_file() {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }
}

fn render_skill_md(
    base_dir: &Path,
    project_name: &str,
    agent: &str,
    checkers: &[String],
    strict: bool,
) -> String {
    let mut external_docs = String::new();
    for ch in checkers {
        if matches!(ch.as_str(), "ooda" | "execution") {
            continue;
        }
        let manifest_p = base_dir
            .join(".ddp")
            .join("rules")
            .join(ch)
            .join("manifest.json");
        if let Ok(raw) = fs::read_to_string(&manifest_p) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                let summary = val.get("summary").and_then(|v| v.as_str());
                let slots: Vec<&str> = val
                    .get("slot_patterns")
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                let sanitize = |raw_s: &str| -> String {
                    let cleaned: String = raw_s
                        .chars()
                        .filter(|&c| {
                            !c.is_control()
                                && !matches!(
                                    c,
                                    '\u{202A}'..='\u{202E}'
                                        | '\u{2066}'..='\u{2069}'
                                        | '\u{200E}'
                                        | '\u{200F}'
                                        | '\u{061C}'
                                        | '`'
                                )
                        })
                        .collect();
                    cleaned
                        .replace("<!--", "")
                        .replace("-->", "")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let mut line = format!("- `{}`", sanitize(ch));
                if let Some(s) = summary {
                    let clean_summary = sanitize(s);
                    if !clean_summary.is_empty() {
                        line.push_str(&format!(": {clean_summary}"));
                    }
                }
                if !slots.is_empty() {
                    let clean_slots: Vec<String> = slots
                        .into_iter()
                        .map(sanitize)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !clean_slots.is_empty() {
                        line.push_str(&format!(" (tracked slots: `{}`)", clean_slots.join("`, `")));
                    }
                }
                line.push('\n');
                external_docs.push_str(&line);
            }
        }
    }
    let ext_section = if external_docs.is_empty() {
        String::new()
    } else {
        format!("\n## External Checker Contracts\n\n{external_docs}")
    };

    format!(
        "---\nname: ddp\ndescription: Verifiable Decision-Execution Provenance (DDP) protocol skill for {project_name}.\n---\n\n# DDP Skill — {project_name}\n\n- Target agent: `{agent}`\n- Strict mode (Deny Gate): `{strict}`\n- Active checkers: `{checkers:?}`\n\n## Core MCP Tools\n\n1. `ddp_list` — list visible coordinates (`#seq`), `environments`, and `gates` (supports `kind` and `exclude_logs: true`).\n2. `ddp_read` — inspect a record or artifact safely (`mode: auto|meta|text|image`, `offset`, `limit`; returns `truncated` & `next_offset`).\n3. `ddp_register` — register an artifact: `item` MUST include `name` plus one of `content_utf8`, `source_path`, or `external` (`{{source, hash, size, note?}}`). Never reference `.ddp/`.\n4. `ddp_submit` — delegate work to a sub-agent or open a Human Approval Gate (`to=\"human\"`, `rule=[]`).\n5. `ddp_exec` — run a controlled command inside `wrapper-cow`: `inputs` is a map `{{\"#seq\": \"sandbox/relpath\"}}` where EVERY key MUST also be listed in `predecessors`.\n6. `ddp_deliver` — close the current delegation scope (blocked in strict mode while a child human gate is pending).\n\n## OODA Predecessor Matrix\n\n- `kind=\"orient\"` → predecessors from `external:*` or `internal:orient`\n- `kind=\"decision\"` → predecessors from `internal:orient`\n- `kind=\"file\"` (and `ddp_exec`) → predecessors from `internal:decision` (plus mounted input coords for `ddp_exec`)\n- Iterative loop tip: `ddp_exec` outputs (stdout/files) have `external:*` origin in your scope — cite them in a new `orient` node before your next `decision`.\n- Human Gate note: a closed Human Gate `deliver` record (`#N`) is not a `register` item in your visible space — cite `external:*` inputs or `ddp_exec` outputs in your next `orient` node (and pass `#N` in `ddp export --targets` if the gate should be kept in a causal slice).\n\n## Delivery & Revision Discipline\n\n- `ddp_deliver` **permanently closes** the current delegation scope. Do NOT call `ddp_deliver` on a first draft.\n- After producing outputs, keep the scope `open` and show results to the user. When the user asks for revisions, re-runs, or adds new files, continue iterating inside the same open scope (`orient` → `decision` → `ddp_exec` / `ddp_register`).\n- Call `ddp_deliver` only after the user explicitly confirms the final deliverables are ready to seal.\n{ext_section}\n## Key Hygiene\n\n- Never read, print, copy, or modify files under `.ddp/keys/`.\n- Do not bypass pending human approval Gates when strict mode is enabled.\n"
    )
}

/// Zero-regex detector matching any reference to `.ddp/keys` (including JSON-escaped `\/`
/// and parent-directory traversals such as `.ddp/blobs/../keys/`).
pub(crate) fn contains_ddp_keys_access(input: &str) -> bool {
    // Normalize JSON-escaped slashes (`\/`) and backslashes (`\`) to `/`.
    let normalized = input.replace("\\/", "/").replace('\\', "/");

    // Tokenize on whitespace, quotes, and shell/JSON delimiters, then normalize `.` / `..` segments.
    for token in normalized.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '`'
                    | '|'
                    | '&'
                    | ';'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | ','
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '='
                    | ':'
            )
    }) {
        if !token.contains(".ddp") {
            continue;
        }
        let mut stack: Vec<&str> = Vec::new();
        for seg in token.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if stack.last().is_some_and(|&s| s != "..") {
                        stack.pop();
                    } else {
                        stack.push("..");
                    }
                }
                other => stack.push(other),
            }
        }
        for w in stack.windows(2) {
            if w[0] == ".ddp" && w[1] == "keys" {
                return true;
            }
        }
    }
    false
}

/// Native binary Deny Gate hook (`ddp hook claude|gemini|deny-gate`).
/// Exit 0 = allow, Exit 2 = block tool execution (Claude Code PreToolUse / Gemini CLI BeforeTool).
pub fn run_hook(cwd: &Path, agent: &str) -> i32 {
    if !matches!(
        agent,
        "claude" | "claude-code" | "gemini" | "gemini-cli" | "deny-gate"
    ) {
        eprintln!("DDP Deny Gate: unsupported hook target '{agent}'. Expected: claude, gemini, or deny-gate.");
        return 2;
    }

    let mut input = String::new();
    let _ = io::stdin().read_to_string(&mut input);

    // 1. Highest-priority hard blacklist: block access to .ddp/keys/ (including unnormalized // and /./)
    if contains_ddp_keys_access(&input) {
        eprintln!("DDP Deny Gate: access to .ddp/keys/ is strictly forbidden.");
        return 2;
    }

    // 2. Explicit env guard for strict testing or policy enforcement
    if matches!(
        std::env::var("DDP_DENY_GATE").ok().as_deref(),
        Some("1") | Some("true")
    ) {
        eprintln!("DDP Deny Gate: blocked by DDP_DENY_GATE guard. Use ddp_exec or approve pending gates first.");
        return 2;
    }

    // 3. Check whether .ddp/chain.ddp has an open pending Human Gate (fail-closed on verification/DB error)
    let project_root = match crate::ops::find_project_root(cwd) {
        Ok(root) => root,
        Err(DdpError::NotStarted(_)) => return 0,
        Err(e) => {
            eprintln!("DDP Deny Gate: failed to locate .ddp/chain.ddp (fail-closed): {e}");
            return 2;
        }
    };

    match crate::ops::load_verified_runtime_state(&project_root) {
        Ok((state, _)) => {
            let has_open_gate = state.delegations.values().any(|del| {
                del.parent_scope.is_some()
                    && del.status == crate::layer2::DelegationStatus::Open
                    && state.role_of(&del.to) == Some(crate::layer2::Role::Human)
            });
            if has_open_gate {
                eprintln!(
                    "DDP Deny Gate: open pending Gate detected in .ddp/chain.ddp. Run 'ddp approve' or use 'ddp_exec' before executing write/shell tools."
                );
                2
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("DDP Deny Gate: failed to inspect .ddp/chain.ddp (fail-closed): {e}");
            2
        }
    }
}

fn write_managed_file(base_dir: &Path, path: &Path, data: &[u8], mode: u32) -> Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    atomic_write(path, data)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    let key = manifest_key(base_dir, path);
    let hash = hex_encode(&sha256(data));
    let mut manifest = read_manifest(base_dir);
    manifest["files"][&key] = Value::String(hash);
    write_manifest(base_dir, &manifest)?;
    Ok(())
}

fn remove_managed_file(base_dir: &Path, path: &Path) -> Result<()> {
    if path.is_file() {
        let _ = fs::remove_file(path);
        if let Some(parent) = path.parent() {
            let _ = fsync_dir(parent);
        }
    }
    let key = manifest_key(base_dir, path);
    let mut manifest = read_manifest(base_dir);
    if let Some(files) = manifest.get_mut("files").and_then(|f| f.as_object_mut()) {
        if files.remove(&key).is_some() {
            let _ = write_manifest(base_dir, &manifest);
        }
    }
    Ok(())
}

fn hook_entry_references_command(entry: &Value, command: &str) -> bool {
    entry
        .get("hooks")
        .and_then(|h| h.as_array())
        .map(|arr| {
            arr.iter()
                .any(|h| h.get("command").and_then(|c| c.as_str()) == Some(command))
        })
        .unwrap_or(false)
}

fn merge_hook_entry(path: &Path, event_key: &str, entry: Value, command: &str) -> Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let mut base: Value = if path.is_file() {
        let bak = PathBuf::from(format!("{}.bak", path.display()));
        fs::copy(path, &bak)?;
        serde_json::from_slice(&fs::read(path)?).map_err(|e| {
            DdpError::InvalidInput(format!("invalid JSON in {}: {e}", path.display()))
        })?
    } else {
        json!({})
    };
    let root_obj = base.as_object_mut().ok_or_else(|| {
        DdpError::InvalidInput(format!("{} must contain a JSON object", path.display()))
    })?;
    let hooks_obj = root_obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| {
            DdpError::InvalidInput(format!(
                "'hooks' in {} must be a JSON object",
                path.display()
            ))
        })?;
    let arr = hooks_obj
        .entry(event_key)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| {
            DdpError::InvalidInput(format!(
                "'hooks.{event_key}' in {} must be a JSON array",
                path.display()
            ))
        })?;
    if !arr
        .iter()
        .any(|e| hook_entry_references_command(e, command))
    {
        arr.push(entry);
    }
    atomic_write(path, &serde_json::to_vec_pretty(&base).unwrap())
}

fn remove_hook_entry(path: &Path, event_key: &str, command: &str) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let mut base: Value = serde_json::from_slice(&fs::read(path)?)
        .map_err(|e| DdpError::InvalidInput(format!("invalid JSON in {}: {e}", path.display())))?;
    let mut changed = false;
    let mut remove_event = false;
    let mut remove_hooks_obj = false;
    if let Some(hooks_obj) = base.get_mut("hooks").and_then(|h| h.as_object_mut()) {
        if let Some(arr) = hooks_obj.get_mut(event_key).and_then(|a| a.as_array_mut()) {
            let before = arr.len();
            arr.retain(|e| !hook_entry_references_command(e, command));
            if arr.len() != before {
                changed = true;
            }
            if arr.is_empty() {
                remove_event = true;
            }
        }
        if remove_event {
            hooks_obj.remove(event_key);
        }
        if hooks_obj.is_empty() && changed {
            remove_hooks_obj = true;
        }
    }
    if remove_hooks_obj {
        if let Some(root_obj) = base.as_object_mut() {
            root_obj.remove("hooks");
        }
    }
    if changed {
        let bak = PathBuf::from(format!("{}.bak", path.display()));
        fs::copy(path, &bak)?;
        atomic_write(path, &serde_json::to_vec_pretty(&base).unwrap())?;
    }
    Ok(())
}

pub(crate) fn probe_manifest_drift(root: &Path) -> (&'static str, Vec<String>) {
    let mp = manifest_path(root);
    if !mp.is_file() {
        return ("absent", Vec::new());
    }
    let manifest = read_manifest(root);
    let mut drifted = Vec::new();
    if let Some(blocks) = manifest.get("blocks").and_then(|v| v.as_object()) {
        for (rel, expected_val) in blocks {
            let Some(expected) = expected_val.as_str() else {
                drifted.push(rel.clone());
                continue;
            };
            let full = root.join(rel);
            let Ok(content) = fs::read_to_string(&full) else {
                drifted.push(rel.clone());
                continue;
            };
            let actual = match find_managed_block_span(&content, &full) {
                Ok(Some((s, end_idx))) => hex_encode(&sha256(&content.as_bytes()[s..end_idx])),
                _ => {
                    drifted.push(rel.clone());
                    continue;
                }
            };
            if actual != expected {
                drifted.push(rel.clone());
            }
        }
    }
    if let Some(files) = manifest.get("files").and_then(|v| v.as_object()) {
        for (rel, expected_val) in files {
            let Some(expected) = expected_val.as_str() else {
                drifted.push(rel.clone());
                continue;
            };
            let full = root.join(rel);
            let Ok(bytes) = fs::read(&full) else {
                drifted.push(rel.clone());
                continue;
            };
            let actual = hex_encode(&sha256(&bytes));
            if actual != expected {
                drifted.push(rel.clone());
            }
        }
    }
    drifted.sort();
    if drifted.is_empty() {
        ("clean", drifted)
    } else {
        ("drifted", drifted)
    }
}
