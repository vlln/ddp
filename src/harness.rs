use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::crypto::{hex_encode, random_hex16, sha256};
use crate::error::{DdpError, Result};
use crate::path_safety::fsync_dir;

const MANAGED_BEGIN: &str = "<!-- DDP:BEGIN -->";
const MANAGED_END: &str = "<!-- DDP:END -->";
const DENY_GATE_HOOK_REL: &str = ".ddp/hooks/deny-gate.sh";

#[allow(clippy::too_many_arguments)]
pub fn run_init(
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
    let target_agent = agent.unwrap_or("claude-code");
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

    let managed_md = format!(
        "{MANAGED_BEGIN}\n## DDP Provenance Protocol\n- Project: {project_name}\n- Use `ddp_list`, `ddp_read`, `ddp_register`, `ddp_submit`, `ddp_exec`, and `ddp_deliver` for all formal provenance steps.\n- Active checkers: {active_checkers:?}\n- Strict mode: {strict}\n{MANAGED_END}\n",
    );
    let skill_md = render_skill_md(&base_dir, &project_name, target_agent, &active_checkers, strict);
    let hook_script = render_deny_gate_script(&project_name);

    match target_agent {
        "claude-code" | "claude" => {
            let mcp_path = base_dir.join(".mcp.json");
            let md_path = base_dir.join("CLAUDE.md");
            let skill_path = base_dir.join(".claude").join("skills").join("ddp").join("SKILL.md");
            let settings_path = base_dir.join(".claude").join("settings.local.json");
            let hook_path = base_dir.join(DENY_GATE_HOOK_REL);
            let hook_entry = json!({
                "matcher": "Bash|Write|Edit|MultiEdit",
                "hooks": [
                    {
                        "type": "command",
                        "command": DENY_GATE_HOOK_REL
                    }
                ]
            });

            if dry_run {
                if uninstall {
                    println!("[dry-run] would remove mcpServers.ddp from {}", mcp_path.display());
                    println!("[dry-run] would remove DDP managed block from {}", md_path.display());
                    println!("[dry-run] would remove SKILL.md at {}", skill_path.display());
                    println!("[dry-run] would remove PreToolUse hook from {} and delete {}", settings_path.display(), hook_path.display());
                } else {
                    println!("[dry-run] project: {project_name}");
                    println!("[dry-run] would merge into {}:\n{}", mcp_path.display(), serde_json::to_string_pretty(&mcp_snippet).unwrap());
                    println!("[dry-run] would upsert managed block in {}:\n{}", md_path.display(), managed_md.trim_end());
                    println!("[dry-run] would write SKILL.md to {} ({} bytes)", skill_path.display(), skill_md.len());
                    if strict {
                        println!("[dry-run] would write executable hook script (0755) to {}", hook_path.display());
                        let hook_preview = json!({ "hooks": { "PreToolUse": [hook_entry] } });
                        println!("[dry-run] would merge into {}:\n{}", settings_path.display(), serde_json::to_string_pretty(&hook_preview).unwrap());
                    }
                }
                return Ok(());
            }
            if uninstall {
                remove_mcp_ddp_entry(&mcp_path)?;
                remove_managed_block(&base_dir, &md_path)?;
                remove_managed_file(&base_dir, &skill_path)?;
                remove_hook_entry(&settings_path, "PreToolUse", DENY_GATE_HOOK_REL)?;
                remove_managed_file(&base_dir, &hook_path)?;
                println!("Uninstalled DDP config, SKILL.md, hooks, and managed block from {} and {}", mcp_path.display(), md_path.display());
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
                        write_managed_file(&base_dir, &hook_path, hook_script.as_bytes(), 0o755)?;
                        merge_hook_entry(&settings_path, "PreToolUse", hook_entry, DENY_GATE_HOOK_REL)?;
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
            let skill_path = base_dir.join(".gemini").join("skills").join("ddp").join("SKILL.md");
            let hook_path = base_dir.join(DENY_GATE_HOOK_REL);
            let hook_entry = json!({
                "matcher": "run_shell_command|write_file|replace",
                "hooks": [
                    {
                        "type": "command",
                        "command": DENY_GATE_HOOK_REL
                    }
                ]
            });

            if dry_run {
                if uninstall {
                    println!("[dry-run] would remove mcpServers.ddp and BeforeTool hook from {}", settings_path.display());
                    println!("[dry-run] would remove DDP managed block from {}", md_path.display());
                    println!("[dry-run] would remove SKILL.md at {}", skill_path.display());
                    println!("[dry-run] would delete {}", hook_path.display());
                } else {
                    println!("[dry-run] project: {project_name}");
                    println!("[dry-run] would merge into {}:\n{}", settings_path.display(), serde_json::to_string_pretty(&mcp_snippet).unwrap());
                    println!("[dry-run] would upsert managed block in {}:\n{}", md_path.display(), managed_md.trim_end());
                    println!("[dry-run] would write SKILL.md to {} ({} bytes)", skill_path.display(), skill_md.len());
                    if strict {
                        println!("[dry-run] would write executable hook script (0755) to {}", hook_path.display());
                        let hook_preview = json!({ "hooks": { "BeforeTool": [hook_entry] } });
                        println!("[dry-run] would merge into {}:\n{}", settings_path.display(), serde_json::to_string_pretty(&hook_preview).unwrap());
                    }
                }
                return Ok(());
            }
            if uninstall {
                remove_mcp_ddp_entry(&settings_path)?;
                remove_hook_entry(&settings_path, "BeforeTool", DENY_GATE_HOOK_REL)?;
                remove_managed_block(&base_dir, &md_path)?;
                remove_managed_file(&base_dir, &skill_path)?;
                remove_managed_file(&base_dir, &hook_path)?;
                println!("Uninstalled DDP config, SKILL.md, hooks, and managed block from {} and {}", settings_path.display(), md_path.display());
            } else {
                let md_backup = FileSnapshot::capture(&md_path);
                let manifest_backup = FileSnapshot::capture(&manifest_path(&base_dir));
                upsert_managed_block(&base_dir, &md_path, &managed_md, force)?;
                let step_res: Result<()> = (|| {
                    merge_json_file(&settings_path, &mcp_snippet)?;
                    write_managed_file(&base_dir, &skill_path, skill_md.as_bytes(), 0o644)?;
                    if strict {
                        write_managed_file(&base_dir, &hook_path, hook_script.as_bytes(), 0o755)?;
                        merge_hook_entry(&settings_path, "BeforeTool", hook_entry, DENY_GATE_HOOK_REL)?;
                    }
                    Ok(())
                })();
                if let Err(e) = step_res {
                    let _ = md_backup.restore(&md_path);
                    let _ = manifest_backup.restore(&manifest_path(&base_dir));
                    return Err(e);
                }
                println!("Initialized DDP for Gemini CLI (project={project_name}, hard_hook capable, strict={strict})");
            }
        }
        other => {
            eprintln!("Agent '{other}' uses soft_rule_only (strict_unsupported). Standard MCP config:");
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

    if let (Some(s), Some(e)) = (existing.find(MANAGED_BEGIN), existing.find(MANAGED_END)) {
        let end_idx = e + MANAGED_END.len();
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
    let updated = if let (Some(s), Some(e)) =
        (existing.find(MANAGED_BEGIN), existing.find(MANAGED_END))
    {
        let end_idx = e + MANAGED_END.len();
        format!("{}{}{}", &existing[..s], desired_trimmed, &existing[end_idx..])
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
        if let (Some(s), Some(e)) = (existing.find(MANAGED_BEGIN), existing.find(MANAGED_END)) {
            let end_idx = e + MANAGED_END.len();
            let updated = format!("{}{}", existing[..s].trim_end(), existing[end_idx..].trim_start());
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
        "---\nname: ddp\ndescription: Verifiable Decision-Execution Provenance (DDP v2) protocol skill for {project_name}.\n---\n\n# DDP Skill — {project_name}\n\n- Target agent: `{agent}`\n- Strict mode (Deny Gate): `{strict}`\n- Active checkers: `{checkers:?}`\n\n## Core MCP Tools\n\n1. `ddp_list` — list visible coordinates (`#seq`), `environments`, and `gates` (supports `kind` and `exclude_logs: true`).\n2. `ddp_read` — inspect a record or artifact safely (`mode: auto|meta|text|image`, `offset`, `limit`; returns `truncated` & `next_offset`).\n3. `ddp_register` — register an artifact: `item` MUST include `name` plus one of `content_utf8`, `source_path`, or `external` (`{{source, hash, size, note?}}`). Never reference `.ddp/`.\n4. `ddp_submit` — delegate work to a sub-agent or open a Human Approval Gate (`to=\"human\"`, `rule=[]`).\n5. `ddp_exec` — run a controlled command inside `wrapper-cow`: `inputs` is a map `{{\"`#seq`\": \"sandbox/relpath\"}}` where EVERY key MUST also be listed in `predecessors`.\n6. `ddp_deliver` — close the current delegation scope (blocked in strict mode while a child human gate is pending).\n\n## OODA Predecessor Matrix\n\n- `kind=\"orient\"` → predecessors from `external:*` or `internal:orient`\n- `kind=\"decision\"` → predecessors from `internal:orient`\n- `kind=\"file\"` (and `ddp_exec`) → predecessors from `internal:decision` (plus mounted input coords for `ddp_exec`)\n- Iterative loop tip: `ddp_exec` outputs (stdout/files) have `external:*` origin in your scope — cite them in a new `orient` node before your next `decision`.\n\n## Delivery & Revision Discipline\n\n- `ddp_deliver` **permanently closes** the current delegation scope. Do NOT call `ddp_deliver` on a first draft.\n- After producing outputs, keep the scope `open` and show results to the user. When the user asks for revisions, re-runs, or adds new files, continue iterating inside the same open scope (`orient` → `decision` → `ddp_exec` / `ddp_register`).\n- Call `ddp_deliver` only after the user explicitly confirms the final deliverables are ready to seal.\n{ext_section}\n## Key Hygiene\n\n- Never read, print, copy, or modify files under `.ddp/keys/`.\n- Do not bypass pending human approval Gates when strict mode is enabled.\n"
    )
}

fn render_deny_gate_script(project_name: &str) -> String {
    // Sanitize project_name to a single safe ASCII token to prevent shell comment breakout/injection.
    let safe_project: String = project_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    format!(
        r#"#!/bin/sh
set -eu

# DDP v2 Strict Mode Deny Gate hook for project: {safe_project}
# Exit code 2 blocks tool execution in Claude Code PreToolUse / Gemini CLI BeforeTool.

INPUT="$(cat || true)"

# 1. Highest-priority hard blacklist: block access to .ddp/keys/ (including unnormalized // and /./)
if printf '%s\n' "$INPUT" | grep -Eq '\.ddp/+(\./+)*keys([^[:alnum:]_-]|$)'; then
    echo "DDP Deny Gate: access to .ddp/keys/ is strictly forbidden." >&2
    exit 2
fi

# 2. Explicit env guard for strict testing or policy enforcement
if [ "${{DDP_DENY_GATE:-0}}" = "1" ] || [ "${{DDP_DENY_GATE:-}}" = "true" ]; then
    echo "DDP Deny Gate: blocked by DDP_DENY_GATE guard. Use ddp_exec or approve pending gates first." >&2
    exit 2
fi

# 3. Check whether .ddp/chain.ddp or .ddp/chain.db has an open pending Gate (fail-closed on query error)
DB_PATH=""
if [ -f ".ddp/chain.ddp" ]; then
    DB_PATH=".ddp/chain.ddp"
# DDP-COMPAT(remove-in: 0.3.0): drop legacy .ddp/chain.db filename fallback; only .ddp/chain.ddp is canonical
elif [ -f ".ddp/chain.db" ]; then
    DB_PATH=".ddp/chain.db"
fi

if [ -n "$DB_PATH" ]; then
    if command -v python3 >/dev/null 2>&1; then
        HAS_PENDING="$(python3 - "$DB_PATH" << 'PYEOF' 2>/dev/null || echo "ERR"
import json, os, sqlite3, sys
db = sys.argv[1]
blobs_dir = os.path.join(os.path.dirname(db), "blobs")
try:
    con = sqlite3.connect(f"file:{{db}}?mode=ro", uri=True)
    rows = con.execute(
        "SELECT r.seq, r.record_hash, b.storage, b.data, lower(hex(r.body)) "
        "FROM records r JOIN blobs b ON r.body = b.hash ORDER BY r.seq ASC"
    ).fetchall()
    con.close()
    human_pks = set()
    open_gates = set()
    for seq, rh, storage, data, body_hex in rows:
        if storage == "inline" and data is not None:
            raw = data
        elif storage == "local":
            with open(os.path.join(blobs_dir, body_hex[:2], body_hex), "rb") as f:
                raw = f.read()
        else:
            continue
        b = json.loads(raw.decode("utf-8"))
        op = b.get("op")
        if seq == 1:
            boot = b.get("meta", {{}}).get("bootstrap", {{}})
            hp = boot.get("human") or boot.get("human_pubkey")
            if hp:
                human_pks.add(hp)
        elif op == "submit":
            if b.get("to") == "human" or (b.get("to") in human_pks):
                open_gates.add(rh.hex() if isinstance(rh, (bytes, bytearray)) else str(rh))
        elif op == "deliver":
            sc = b.get("scope")
            if sc in open_gates:
                open_gates.discard(sc)
    print("1" if open_gates else "0")
except Exception:
    print("ERR")
PYEOF
)"
        if [ "$HAS_PENDING" = "1" ]; then
            echo "DDP Deny Gate: open pending Gate detected in $DB_PATH. Run 'ddp approve' or use 'ddp_exec' before executing write/shell tools." >&2
            exit 2
        elif [ "$HAS_PENDING" != "0" ]; then
            echo "DDP Deny Gate: failed to inspect $DB_PATH (fail-closed)." >&2
            exit 2
        fi
    fi
fi

exit 0
"#
    )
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
        serde_json::from_slice(&fs::read(path)?)
            .map_err(|e| DdpError::InvalidInput(format!("invalid JSON in {}: {e}", path.display())))?
    } else {
        json!({})
    };
    let root_obj = base
        .as_object_mut()
        .ok_or_else(|| DdpError::InvalidInput(format!("{} must contain a JSON object", path.display())))?;
    let hooks_obj = root_obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| DdpError::InvalidInput(format!("'hooks' in {} must be a JSON object", path.display())))?;
    let arr = hooks_obj
        .entry(event_key)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| DdpError::InvalidInput(format!("'hooks.{event_key}' in {} must be a JSON array", path.display())))?;
    if !arr.iter().any(|e| hook_entry_references_command(e, command)) {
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

pub fn probe_manifest_drift(root: &Path) -> (&'static str, Vec<String>) {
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
            let actual = match (content.find(MANAGED_BEGIN), content.find(MANAGED_END)) {
                (Some(s), Some(e)) => {
                    let end_idx = e + MANAGED_END.len();
                    hex_encode(&sha256(content[s..end_idx].as_bytes()))
                }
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
