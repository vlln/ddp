use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::crypto::{decode_hex32, hex_encode, random_hex16, sha256};
use crate::error::{DdpError, Result};
use crate::executor::{
    execute_controlled, list_fences, resolve_fence, ExecRequest, OutputPolicy,
    DEFAULT_EXEC_TIMEOUT_SEC,
};
use crate::layer1::{chain_db_path, export_delivery_bundle, VerifyMode};
use crate::ops::{
    append_record_locked, export_causal_slice, find_project_root, load_role_key, load_verified_runtime_state,
    start_project, verify_target_path_with_rules,
};
use crate::path_safety::{fsync_dir, try_ficlone, verify_ddp_dir_no_symlinks};
use crate::unpack::{unpack_bundle_with_rules, UnpackScope};

const MANAGED_BEGIN: &str = "<!-- DDP:BEGIN -->";
const MANAGED_END: &str = "<!-- DDP:END -->";
const DENY_GATE_HOOK_REL: &str = ".ddp/hooks/deny-gate.sh";

#[derive(Parser)]
#[command(name = "ddp", version, about = "Verifiable Decision-Execution Provenance (DDP v2)")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Inject MCP config & managed SKILL/Hook blocks for Claude Code / Gemini CLI, or print standard config.
    Init {
        #[arg(short = 'g', long = "global")]
        global: bool,
        #[arg(long = "project")]
        project: bool,
        #[arg(long = "agent")]
        agent: Option<String>,
        #[arg(long = "strict")]
        strict: bool,
        #[arg(long = "checker")]
        checkers: Vec<String>,
        #[arg(long = "print-config")]
        print_config: bool,
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "uninstall")]
        uninstall: bool,
        #[arg(long = "force")]
        force: bool,
    },
    /// Initialize .ddp/chain.ddp, register initial inputs as human, and submit root task to agent.
    Start {
        #[arg(long = "input")]
        inputs: Vec<String>,
        #[arg(long = "checker")]
        checkers: Vec<String>,
        #[arg(long = "env", default_value = "default")]
        env: String,
        #[arg(long = "instructions")]
        instructions: Option<String>,
        #[arg(long = "passphrase")]
        passphrase: Option<String>,
    },
    /// MCP stdio server (agent lane only).
    Mcp {
        #[command(subcommand)]
        action: McpCmd,
    },
    /// Controlled execution in wrapper-cow sandbox (1:1 aligned with MCP ddp_exec).
    Exec {
        #[arg(long = "scope")]
        scope: Option<String>,
        #[arg(long = "predecessors")]
        predecessors: Vec<String>,
        #[arg(long = "decision")]
        decision: Vec<String>,
        #[arg(long = "env-profile")]
        env_profile: Option<String>,
        /// Format: <coord>:<mount_relpath>
        #[arg(long = "inputs")]
        inputs: Vec<String>,
        #[arg(long = "outputs")]
        outputs: Vec<String>,
        /// Format: K=V
        #[arg(long = "env-var")]
        env_vars: Vec<String>,
        #[arg(long = "timeout", default_value_t = DEFAULT_EXEC_TIMEOUT_SEC)]
        timeout: u32,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Human approval of pending Gates (human lane only).
    Approve {
        #[arg(default_value = ".")]
        root: PathBuf,
        #[arg(long = "scope")]
        scope: Option<String>,
        #[arg(long = "decision")]
        decision: Option<String>,
        #[arg(long = "passphrase")]
        passphrase: Option<String>,
        /// Read human.key passphrase from stdin (avoids exposing secret in argv).
        #[arg(long = "passphrase-stdin")]
        passphrase_stdin: bool,
        /// Optional human approval/rejection note stored in deliver.meta.note.
        #[arg(long = "note")]
        note: Option<String>,
    },
    /// Inspect or resolve uncertain execution fence entries.
    Fence {
        #[command(subcommand)]
        action: FenceCmd,
    },
    /// Start localhost live decision graph UI + SSE.
    Ui {
        #[arg(default_value = ".")]
        target: PathBuf,
        #[arg(long = "port", default_value_t = 4321)]
        port: u16,
        #[arg(long = "read-only")]
        read_only: bool,
    },
    /// Verify full chain (Layer 1 -> Layer 2 -> Layer 3) on an offline bundle or runtime directory.
    Verify {
        target: PathBuf,
        #[arg(long = "expect-head")]
        expect_head: Option<String>,
        #[arg(long = "expect-target")]
        expect_target: Option<String>,
        /// Optional trusted local rules/checkers directory for offline bundle verification.
        #[arg(long = "rules-dir")]
        rules_dir: Option<PathBuf>,
    },
    /// Export a self-contained static offline delivery bundle (--full or causal slice --targets).
    Export {
        root: PathBuf,
        /// Export full chain (default when --targets is omitted).
        #[arg(long = "full")]
        full: bool,
        /// Export causal slice closure C(T) for one or more target coordinates (#seq or 64-hex).
        #[arg(long = "targets", num_args = 1..)]
        targets: Vec<String>,
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },
    /// Verify and safely unpack files from an offline delivery bundle.
    Unpack {
        bundle: PathBuf,
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        #[arg(long = "target")]
        target: Option<String>,
        #[arg(long = "all-records")]
        all_records: bool,
        #[arg(long = "force")]
        force: bool,
        /// Optional trusted local rules/checkers directory for offline bundle verification.
        #[arg(long = "rules-dir")]
        rules_dir: Option<PathBuf>,
    },
    /// Diagnose key permissions, TCB backend availability, host hook capabilities, and checker sandbox.
    Doctor {
        #[arg(default_value = ".")]
        root: PathBuf,
    },
    /// Offline garbage-collect orphan CAS blobs unreferenced by the chain.
    Gc {
        #[arg(default_value = ".")]
        root: PathBuf,
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum McpCmd {
    Serve {
        #[arg(long = "project-root")]
        project_root: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum FenceCmd {
    List {
        #[arg(default_value = ".")]
        root: PathBuf,
    },
    Resolve {
        intent_id: String,
        #[arg(long = "root", default_value = ".")]
        root: PathBuf,
    },
}

pub fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    let cwd = std::env::current_dir()?;

    match cli.command {
        Commands::Init {
            global,
            project,
            agent,
            strict,
            checkers,
            print_config,
            dry_run,
            uninstall,
            force,
        } => {
            let target_agent = agent.as_deref().unwrap_or("claude-code");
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
                cwd.clone()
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
                checkers.clone()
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

        Commands::Start {
            inputs,
            checkers,
            env,
            instructions,
            passphrase,
        } => {
            let summary = start_project(
                &cwd,
                &inputs,
                &checkers,
                &env,
                instructions.as_deref(),
                passphrase.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "chain_id": summary.chain_id,
                    "genesis_seq": format!("#{}", summary.genesis_seq),
                    "task_scope_seq": format!("#{}", summary.task_scope_seq),
                    "task_scope_hash": summary.task_scope_hash,
                    "registered_inputs": summary.registered_inputs
                }))
                .unwrap()
            );
            Ok(())
        }

        Commands::Mcp { action } => match action {
            McpCmd::Serve { project_root } => crate::mcp::serve_stdio(project_root),
        },

        Commands::Exec {
            scope,
            predecessors,
            decision,
            env_profile,
            inputs,
            outputs,
            env_vars,
            timeout,
            idempotency_key,
            cmd,
        } => {
            let root = find_project_root(&cwd)?;
            let (state, _) = load_verified_runtime_state(&root)?;
            let agent_pk = crate::ops::load_role_pubkey(&root, "agent")?;
            let resolved_scope = match scope {
                Some(s) => state.resolve_coord(&s)?,
                None => {
                    // Pick the single open delegation assigned to agent if unambiguous
                    let opens: Vec<_> = state
                        .delegations
                        .values()
                        .filter(|d| {
                            d.to == agent_pk
                                && d.status == crate::layer2::DelegationStatus::Open
                        })
                        .collect();
                    if opens.len() == 1 {
                        opens[0].scope
                    } else {
                        return Err(DdpError::InvalidInput(
                            "specify --scope explicitly (0 or multiple open agent delegations)"
                                .into(),
                        ));
                    }
                }
            };

            let mut all_preds = Vec::new();
            for p in predecessors.into_iter().chain(decision.into_iter()) {
                all_preds.push(state.resolve_coord(&p)?);
            }

            let mut parsed_inputs = Vec::new();
            for spec in inputs {
                let (c_str, rel) = spec.split_once(':').ok_or_else(|| {
                    DdpError::InvalidInput(format!("--inputs must be <coord>:<relpath>, got '{spec}'"))
                })?;
                parsed_inputs.push((state.resolve_coord(c_str)?, rel.to_string()));
            }

            let out_policy = if outputs.is_empty() {
                OutputPolicy::ObservedDiff
            } else {
                OutputPolicy::Explicit(outputs)
            };

            let mut ev_map = BTreeMap::new();
            for kv in env_vars {
                let (k, v) = kv.split_once('=').ok_or_else(|| {
                    DdpError::InvalidInput(format!("--env-var must be K=V, got '{kv}'"))
                })?;
                ev_map.insert(k.to_string(), v.to_string());
            }

            let res = execute_controlled(
                &root,
                ExecRequest {
                    scope: resolved_scope,
                    predecessors: all_preds,
                    argv: cmd,
                    inputs: parsed_inputs,
                    outputs: out_policy,
                    env_profile,
                    env_vars: ev_map,
                    timeout_sec: timeout,
                    idempotency_key,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
            Ok(())
        }

        Commands::Approve {
            root,
            scope,
            decision,
            passphrase,
            passphrase_stdin,
            note,
        } => {
            let proj = find_project_root(&root)?;
            let (state, _) = load_verified_runtime_state(&proj)?;
            let pending: Vec<_> = state
                .gates()
                .into_iter()
                .filter(|g| g.status == "pending")
                .collect();
            if pending.is_empty() {
                println!("No pending human approval gates.");
                return Ok(());
            }
            let target_scope = match scope {
                Some(s) => hex_encode(&state.resolve_coord(&s)?),
                None => {
                    if pending.len() == 1 {
                        pending[0].scope.clone()
                    } else {
                        println!("Pending gates:");
                        for g in &pending {
                            println!("  #{} ({}): {:?}", g.seq, g.scope, g.instructions);
                        }
                        return Err(DdpError::InvalidInput(
                            "multiple pending gates; specify --scope and --decision approved|rejected"
                                .into(),
                        ));
                    }
                }
            };
            let dec = decision.ok_or_else(|| {
                DdpError::InvalidInput("specify --decision approved|rejected".into())
            })?;
            let resolved_pass = resolve_approve_passphrase(&proj, passphrase, passphrase_stdin)?;
            let human_sk = load_role_key(&proj, "human", resolved_pass.as_deref())?;
            let mut meta = serde_json::Map::new();
            meta.insert("gate_decision".into(), json!(dec));
            if let Some(n) = note {
                meta.insert("note".into(), json!(n));
            }
            let body = json!({
                "op": "deliver",
                "scope": target_scope,
                "meta": meta
            });
            let (seq, rh, _) =
                append_record_locked(&proj, &human_sk, &body, vec![], vec![], false, false)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "seq": format!("#{seq}"),
                    "coord": hex_encode(&rh),
                    "gate_decision": dec
                }))
                .unwrap()
            );
            Ok(())
        }

        Commands::Fence { action } => match action {
            FenceCmd::List { root } => {
                let proj = find_project_root(&root)?;
                let list = list_fences(&proj)?;
                println!("{}", serde_json::to_string_pretty(&list).unwrap());
                Ok(())
            }
            FenceCmd::Resolve { intent_id, root } => {
                let proj = find_project_root(&root)?;
                resolve_fence(&proj, &intent_id)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "intent_id": intent_id,
                        "state": "resolved"
                    }))
                    .unwrap()
                );
                Ok(())
            }
        },

        Commands::Ui {
            target,
            port,
            read_only,
        } => crate::ui::serve_ui(&target, port, read_only),

        Commands::Verify {
            target,
            expect_head,
            expect_target,
            rules_dir,
        } => {
            let eh = match expect_head {
                Some(h) => Some(decode_hex32(&h)?),
                None => None,
            };
            let et = match expect_target {
                Some(h) => Some(decode_hex32(&h)?),
                None => None,
            };
            let (state, records, mode) = verify_target_path_with_rules(
                &target,
                eh.as_ref(),
                et.as_ref(),
                rules_dir.as_deref(),
            )?;
            let db_path = if target.is_dir() {
                chain_db_path(&target)
            } else {
                target.clone()
            };
            let vconn = crate::layer1::open_readonly(&db_path)?;
            let head_seq: i64 = crate::layer1::get_meta(&vconn, "head_seq")?
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| records.last().map(|r| r.seq).unwrap_or(0));
            let head_hash = crate::layer1::get_meta(&vconn, "head_hash")?
                .unwrap_or_else(|| records.last().map(|r| hex_encode(&r.record_hash)).unwrap_or_default());
            let export_mode = crate::layer1::get_meta(&vconn, "export_mode")?.unwrap_or_else(|| "runtime".into());
            let spine_count = crate::layer1::load_all_spine(&vconn)?.len();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "mode": match mode {
                        VerifyMode::OfflineBundle => "offline_bundle",
                        VerifyMode::RuntimeDir => "runtime_dir",
                    },
                    "export_mode": export_mode,
                    "chain_id": state.bootstrap.as_ref().map(|b| b.chain_id.clone()),
                    "records": records.len(),
                    "spine": spine_count,
                    "head_seq": head_seq,
                    "head_hash": head_hash,
                    "delegations": state.delegations.len(),
                    "gates": state.gates().len()
                }))
                .unwrap()
            );
            Ok(())
        }

        Commands::Export {
            root,
            full,
            targets,
            output,
        } => {
            if full && !targets.is_empty() {
                return Err(DdpError::InvalidInput(
                    "cannot specify both --full and --targets".into(),
                ));
            }
            if targets.is_empty() {
                export_delivery_bundle(&root, &output)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "output": output.display().to_string(),
                        "export_mode": "full"
                    }))
                    .unwrap()
                );
            } else {
                let report = export_causal_slice(&root, &targets, &output)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "output": report.output,
                        "export_mode": report.export_mode,
                        "targets": report.targets,
                        "records": report.records,
                        "spine": report.spine,
                        "blobs": report.blobs
                    }))
                    .unwrap()
                );
            }
            Ok(())
        }

        Commands::Unpack {
            bundle,
            output,
            target,
            all_records,
            force,
            rules_dir,
        } => {
            let scope = match (target, all_records) {
                (Some(t), false) => UnpackScope::Target(t),
                (None, true) => UnpackScope::AllRecords,
                _ => {
                    return Err(DdpError::InvalidInput(
                        "must specify exactly one of --target or --all-records".into(),
                    ));
                }
            };
            let summary = unpack_bundle_with_rules(
                &bundle,
                &output,
                scope,
                force,
                rules_dir.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            Ok(())
        }

        Commands::Doctor { root } => {
            let ddp_ok = verify_ddp_dir_no_symlinks(&root).is_ok();
            let chain_present = chain_db_path(&root).is_file();
            let (keys_ok, bad_key_files) = probe_keys_dir(&root);
            let ficlone_supported = probe_ficlone(&root);
            let (manifest_status, drifted_paths) = probe_manifest_drift(&root);
            let (sandbox_info, _legacy_sandbox) = probe_linux_sandbox();
            let checker_sandbox = crate::layer3::probe_checker_sandbox_level();
            let report = json!({
                "ok": ddp_ok && keys_ok && manifest_status != "drifted",
                "ddp_dir_safe": ddp_ok,
                "keys_ok": keys_ok,
                "bad_key_files": bad_key_files,
                "chain_started": chain_present,
                "ficlone_supported": ficlone_supported,
                "manifest_status": manifest_status,
                "drifted_paths": drifted_paths,
                "tcb_backend": "wrapper-cow",
                "tcb_claim": "dev-same-uid",
                "sandbox": sandbox_info,
                "checker_sandbox": checker_sandbox,
                "host_capabilities": {
                    "claude-code": "hard_hook",
                    "gemini-cli": "hard_hook",
                    "codex_cursor_generic": "soft_rule_only (strict_unsupported)"
                }
            });
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
        Commands::Gc { root, dry_run } => {
            let report = crate::ops::gc_orphan_blobs(&root, dry_run)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
    }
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
                let mut line = format!("- `{ch}`");
                if let Some(s) = summary {
                    line.push_str(&format!(": {s}"));
                }
                if !slots.is_empty() {
                    line.push_str(&format!(" (tracked slots: `{}`)", slots.join("`, `")));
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
        "---\nname: ddp\ndescription: Verifiable Decision-Execution Provenance (DDP v2) protocol skill for {project_name}.\n---\n\n# DDP Skill — {project_name}\n\n- Target agent: `{agent}`\n- Strict mode (Deny Gate): `{strict}`\n- Active checkers: `{checkers:?}`\n\n## Core MCP Tools\n\n1. `ddp_list` — list visible coordinates (`#seq`), `environments`, and `gates` (supports `kind` and `exclude_logs: true`).\n2. `ddp_read` — inspect a record or artifact safely (`mode: auto|meta|text|image`, `offset`, `limit`; returns `truncated` & `next_offset`).\n3. `ddp_register` — register an artifact: `item` MUST include `name` plus one of `content_utf8`, `source_path`, or `external` (`{{source, hash, size, note?}}`). Never reference `.ddp/`.\n4. `ddp_submit` — delegate work to a sub-agent or open a Human Approval Gate (`to=\"human\"`, `rule=[]`).\n5. `ddp_exec` — run a controlled command inside `wrapper-cow`: `inputs` is a map `{{\"`#seq`\": \"sandbox/relpath\"}}` where EVERY key MUST also be listed in `predecessors`.\n6. `ddp_deliver` — close the current delegation scope (blocked in strict mode while a child human gate is pending).\n\n## OODA Predecessor Matrix\n\n- `kind=\"orient\"` → predecessors from `external:*` or `internal:orient`\n- `kind=\"decision\"` → predecessors from `internal:orient`\n- `kind=\"file\"` (and `ddp_exec`) → predecessors from `internal:decision` (plus mounted input coords for `ddp_exec`)\n- Iterative loop tip: `ddp_exec` outputs (stdout/files) have `external:*` origin in your scope — cite them in a new `orient` node before your next `decision`.\n{ext_section}\n## Key Hygiene\n\n- Never read, print, copy, or modify files under `.ddp/keys/`.\n- Do not bypass pending human approval Gates when strict mode is enabled.\n"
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

fn resolve_approve_passphrase(
    proj: &Path,
    passphrase: Option<String>,
    passphrase_stdin: bool,
) -> Result<Option<String>> {
    if let Some(p) = passphrase {
        return Ok(Some(p));
    }
    if passphrase_stdin {
        let stdin = io::stdin();
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        return Ok(Some(line));
    }
    if let Ok(env_pw) = std::env::var("DDP_PASSPHRASE") {
        return Ok(Some(env_pw));
    }
    let key_path = proj.join(".ddp").join("keys").join("human.key");
    if is_key_file_encrypted(&key_path) && unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } {
        let pw = prompt_passphrase_noecho("Passphrase for human.key: ")?;
        return Ok(Some(pw));
    }
    Ok(None)
}

fn is_key_file_encrypted(path: &Path) -> bool {
    let Ok(mut f) = crate::path_safety::open_key_file_nofollow(path) else {
        return false;
    };
    let mut data = Vec::new();
    if std::io::Read::read_to_end(&mut f, &mut data).is_err() {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<Value>(&data) else {
        return false;
    };
    val.get("format").and_then(|v| v.as_str()) == Some("ed25519-argon2id-chacha20poly1305")
}

fn prompt_passphrase_noecho(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();

    let fd = libc::STDIN_FILENO;
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err(DdpError::Io(io::Error::last_os_error()));
    }
    struct TermiosGuard {
        fd: libc::c_int,
        orig: libc::termios,
    }
    impl Drop for TermiosGuard {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }
    let _guard = TermiosGuard { fd, orig };

    let mut noecho = orig;
    noecho.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) } != 0 {
        return Err(DdpError::Io(io::Error::last_os_error()));
    }

    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    eprintln!();
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn probe_keys_dir(root: &Path) -> (bool, Vec<Value>) {
    let keys_dir = root.join(".ddp").join("keys");
    if fs::symlink_metadata(&keys_dir).is_err() {
        return (true, Vec::new());
    }
    let mut bad = Vec::new();
    let Ok(kmeta) = fs::symlink_metadata(&keys_dir) else {
        bad.push(json!({ "path": ".ddp/keys", "error": "cannot stat" }));
        return (false, bad);
    };
    if kmeta.file_type().is_symlink() || !kmeta.file_type().is_dir() {
        bad.push(json!({ "path": ".ddp/keys", "error": "not a real directory (symlink?)" }));
        return (false, bad);
    }
    let dir_mode = kmeta.mode() & 0o777;
    if dir_mode & 0o077 != 0 {
        bad.push(json!({
            "path": ".ddp/keys",
            "error": format!("permissions {:04o} too open (must be 0700)", dir_mode)
        }));
    }
    if let Ok(entries) = fs::read_dir(&keys_dir) {
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        paths.sort();
        for p in paths {
            let is_key = p.extension().and_then(|e| e.to_str()) == Some("key");
            if !is_key {
                continue;
            }
            let rel = format!(
                ".ddp/keys/{}",
                p.file_name().and_then(|n| n.to_str()).unwrap_or("?")
            );
            match fs::symlink_metadata(&p) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        bad.push(json!({ "path": rel, "error": "symlink rejected" }));
                    } else if !m.file_type().is_file() {
                        bad.push(json!({ "path": rel, "error": "not a regular file" }));
                    } else {
                        let mode = m.mode() & 0o777;
                        if mode & 0o077 != 0 {
                            bad.push(json!({
                                "path": rel,
                                "error": format!("permissions {:04o} too open (must be 0600)", mode)
                            }));
                        }
                    }
                }
                Err(e) => {
                    bad.push(json!({ "path": rel, "error": format!("stat failed: {e}") }));
                }
            }
        }
    }
    (bad.is_empty(), bad)
}

fn probe_ficlone(root: &Path) -> bool {
    let ddp_dir = root.join(".ddp");
    let probe_dir = if ddp_dir.is_dir() {
        ddp_dir
    } else {
        return false;
    };
    let nonce = random_hex16();
    let src_path = probe_dir.join(format!(".ficlone-probe-src-{nonce}"));
    let dst_path = probe_dir.join(format!(".ficlone-probe-dst-{nonce}"));
    let ok = (|| -> Option<bool> {
        let mut src = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&src_path)
            .ok()?;
        src.write_all(b"ddp-ficlone-probe").ok()?;
        src.flush().ok()?;
        let dst = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&dst_path)
            .ok()?;
        Some(try_ficlone(&src, &dst))
    })()
    .unwrap_or(false);
    let _ = fs::remove_file(&src_path);
    let _ = fs::remove_file(&dst_path);
    ok
}

fn probe_manifest_drift(root: &Path) -> (&'static str, Vec<String>) {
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

#[cfg(target_os = "linux")]
fn probe_linux_sandbox() -> (Value, String) {
    // PR_GET_NO_NEW_PRIVS = 39
    let nnp_rc = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    let no_new_privs_supported = nnp_rc >= 0;

    // LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_ulong = 1;
    let landlock_abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    let landlock_val = if landlock_abi >= 0 {
        json!(landlock_abi)
    } else {
        Value::Null
    };
    let desc = if landlock_abi > 0 {
        format!("landlock-abi-{landlock_abi}+no-new-privs={no_new_privs_supported}")
    } else {
        format!("no-landlock+no-new-privs={no_new_privs_supported}")
    };
    (
        json!({
            "platform": "linux",
            "landlock_abi": landlock_val,
            "no_new_privs_supported": no_new_privs_supported,
        }),
        desc,
    )
}

#[cfg(not(target_os = "linux"))]
fn probe_linux_sandbox() -> (Value, String) {
    (
        json!({
            "platform": std::env::consts::OS,
            "landlock_abi": Value::Null,
            "no_new_privs_supported": false,
        }),
        "unsandboxed-clean-env-killpg".to_string(),
    )
}

