use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::crypto::{decode_hex32, hex_encode, random_hex16};
use crate::error::{DdpError, Result};
use crate::executor::{
    execute_controlled, list_fences, resolve_fence, ExecRequest, OutputPolicy,
    DEFAULT_EXEC_TIMEOUT_SEC,
};
use crate::layer1::{chain_db_path, export_delivery_bundle, VerifyMode};
use crate::ops::{
    append_record_locked, detect_human_key_mode, export_causal_slice, find_project_root,
    load_role_key, load_verified_runtime_state, start_project_with_custody,
    verify_target_path_with_rules, HumanKeyCustody,
};
use crate::path_safety::{try_ficlone, try_macos_fclonefileat, verify_ddp_dir_no_symlinks};
use crate::unpack::{unpack_bundle_with_rules, UnpackScope};

#[derive(Parser)]
#[command(
    name = "ddp",
    version,
    about = "Verifiable Decision-Execution Provenance (DDP)"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Inject MCP config, managed SKILL.md, and native Deny Gate hook for your AI agent.
    Init {
        /// Install into user home directory instead of the current project.
        #[arg(short = 'g', long = "global", conflicts_with = "project")]
        global: bool,
        /// Install into the current project directory (default).
        #[arg(long = "project", conflicts_with = "global")]
        project: bool,
        /// Target agent (claude, gemini, codex, cursor, pi). Auto-detected when omitted.
        #[arg(long = "agent")]
        agent: Option<String>,
        /// Enable strict Deny Gate hook (`ddp hook <agent>`) and strict delivery guard.
        #[arg(long = "strict")]
        strict: bool,
        /// Active Layer 3 checker IDs to document in managed SKILL.md (defaults to ooda).
        #[arg(long = "checker")]
        checkers: Vec<String>,
        /// Print standard MCP server JSON snippet to stdout without modifying files.
        #[arg(long = "print-config")]
        print_config: bool,
        /// Preview planned file changes without writing to disk.
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Remove DDP managed blocks, SKILL.md, MCP entry, and hooks.
        #[arg(long = "uninstall")]
        uninstall: bool,
        /// Overwrite drifted managed blocks inside CLAUDE.md / GEMINI.md.
        #[arg(long = "force")]
        force: bool,
    },
    /// Initialize .ddp/chain.ddp, register initial inputs as human, and submit root task to agent.
    Start {
        /// Initial input file(s) to register under the genesis human scope (repeatable).
        #[arg(long = "input")]
        inputs: Vec<String>,
        /// Layer 3 checker IDs to enforce on the root agent delegation (defaults to ooda; omit `execution`, which `ddp_exec` pins automatically).
        #[arg(long = "checker")]
        checkers: Vec<String>,
        /// Environment profile name recorded in genesis bootstrap metadata.
        #[arg(long = "env", default_value = "default")]
        env: String,
        /// Optional root task instructions recorded in the initial submit record.
        #[arg(long = "instructions")]
        instructions: Option<String>,
        /// Optional passphrase to encrypt human.key with Argon2id + ChaCha20-Poly1305.
        #[arg(long = "passphrase")]
        passphrase: Option<String>,
        /// [macOS] Custody the human signing key in OS Keychain instead of a .ddp/keys file.
        #[arg(long = "keychain", conflicts_with = "passphrase")]
        keychain: bool,
    },
    /// Native pre-tool Deny Gate hook invoked by host agents (Claude Code / Gemini CLI).
    #[command(hide = true)]
    Hook {
        /// Host agent target: claude, gemini, or deny-gate.
        #[arg(default_value = "claude")]
        agent: String,
    },
    /// [agent] Start the stdio MCP server (6 atomic tools, agent lane only).
    Mcp {
        #[command(subcommand)]
        action: McpCmd,
    },
    /// Run a controlled command in the wrapper-cow sandbox (1:1 aligned with MCP ddp_exec).
    Exec {
        /// Active delegation scope coordinate (#seq or 64-hex); defaults to sole open agent scope.
        #[arg(long = "scope")]
        scope: Option<String>,
        /// Causal predecessor coordinate(s) (#seq or 64-hex, repeatable).
        #[arg(long = "predecessors")]
        predecessors: Vec<String>,
        /// Shorthand alias for --predecessors (repeatable).
        #[arg(long = "decision")]
        decision: Vec<String>,
        /// Registered environment profile name to execute under.
        #[arg(long = "env-profile")]
        env_profile: Option<String>,
        /// Input mount mapping in `<coord>:<sandbox_relpath>` format (repeatable).
        #[arg(long = "inputs")]
        inputs: Vec<String>,
        /// Declared output path(s) inside the sandbox (defaults to ObservedDiff when omitted).
        #[arg(long = "outputs")]
        outputs: Vec<String>,
        /// Explicitly allowed environment variable in `KEY=VALUE` format (repeatable).
        #[arg(long = "env-var")]
        env_vars: Vec<String>,
        /// Execution timeout in seconds before process-group termination.
        #[arg(long = "timeout", default_value_t = DEFAULT_EXEC_TIMEOUT_SEC)]
        timeout: u32,
        /// Isolate child process inside an empty Linux network namespace (CLONE_NEWUSER|CLONE_NEWNET, fail-closed).
        #[arg(long = "net-isolated")]
        net_isolated: bool,
        /// Optional idempotency key for safe crash/retry deduplication.
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
        /// Command and arguments to execute after `--`.
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Approve or reject pending Human Approval Gates (local or off-host signing).
    Approve {
        /// Project root directory containing .ddp/chain.ddp.
        #[arg(default_value = ".")]
        root: PathBuf,
        /// Pending Gate coordinate (#seq or 64-hex); defaults to sole pending gate.
        #[arg(long = "scope")]
        scope: Option<String>,
        /// Gate decision: `approved` or `rejected`.
        #[arg(long = "decision")]
        decision: Option<String>,
        /// Passphrase for encrypted human.key (prefer --passphrase-stdin or DDP_PASSPHRASE).
        #[arg(long = "passphrase")]
        passphrase: Option<String>,
        /// Read human.key passphrase from stdin (avoids exposing secret in argv).
        #[arg(long = "passphrase-stdin")]
        passphrase_stdin: bool,
        /// Optional human approval/rejection note stored in deliver.meta.note.
        #[arg(long = "note")]
        note: Option<String>,
        /// Export an unsigned approval request JSON for off-host signing (no human.key needed).
        #[arg(long = "prepare", conflicts_with_all = ["sign", "apply_sig"])]
        prepare: bool,
        /// Sign a prepared approval request JSON file (or `-` for stdin) offline using --key.
        #[arg(long = "sign", conflicts_with_all = ["prepare", "apply_sig"])]
        sign: Option<PathBuf>,
        /// Path to offline human.key file (required with --sign).
        #[arg(long = "key")]
        key: Option<PathBuf>,
        /// Verify and commit a signed approval JSON file (or `-` for stdin) without local human.key.
        #[arg(long = "apply-sig", conflicts_with_all = ["prepare", "sign"])]
        apply_sig: Option<PathBuf>,
    },
    /// [ops] Inspect or resolve uncertain execution crash-fence entries.
    Fence {
        #[command(subcommand)]
        action: FenceCmd,
    },
    /// Start localhost live decision-graph UI + SSE (127.0.0.1 only).
    Ui {
        /// Project root directory or offline .ddp bundle file to inspect.
        #[arg(default_value = ".")]
        target: PathBuf,
        /// Localhost TCP port to bind on 127.0.0.1.
        #[arg(long = "port", default_value_t = 4321)]
        port: u16,
        /// Disable human approval endpoints even when opening a live project.
        #[arg(long = "read-only")]
        read_only: bool,
        /// External Layer 3b checker rules directory for offline bundle verification (or DDP_RULES_DIR).
        #[arg(long = "rules-dir")]
        rules_dir: Option<PathBuf>,
    },
    /// Verify full chain (Layer 1 -> Layer 2 -> Layer 3) on an offline bundle or runtime directory.
    Verify {
        /// Offline .ddp bundle file or live project root directory.
        target: PathBuf,
        /// Assert that the verified chain head matches this 64-hex record hash.
        #[arg(long = "expect-head")]
        expect_head: Option<String>,
        /// Assert that this 64-hex target record hash is present in the verified chain.
        #[arg(long = "expect-target")]
        expect_target: Option<String>,
        /// Optional trusted local rules/checkers directory for offline bundle verification.
        #[arg(long = "rules-dir")]
        rules_dir: Option<PathBuf>,
    },
    /// Export a self-contained static offline delivery bundle (--full or causal slice --targets).
    Export {
        /// Project root directory containing .ddp/chain.ddp (defaults to current directory).
        #[arg(default_value = ".")]
        root: PathBuf,
        /// Export full chain (default when --targets is omitted).
        #[arg(long = "full")]
        full: bool,
        /// Export causal slice closure C(T) for one or more target coordinates (#seq or 64-hex).
        #[arg(long = "targets", num_args = 1..)]
        targets: Vec<String>,
        /// Output path for the exported .ddp bundle file.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },
    /// Verify and safely unpack delivered files from an offline delivery bundle.
    Unpack {
        /// Offline .ddp delivery or slice bundle file.
        bundle: PathBuf,
        /// Destination directory for verified extracted files.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        /// Specific record coordinate (#seq or 64-hex) to unpack; defaults to slice targets or latest deliver.
        #[arg(long = "target", conflicts_with = "all_records")]
        target: Option<String>,
        /// Unpack all registered records into per-#seq subdirectories.
        #[arg(long = "all-records", conflicts_with = "target")]
        all_records: bool,
        /// Atomically overwrite existing files in the output directory.
        #[arg(long = "force")]
        force: bool,
        /// Optional trusted local rules/checkers directory for offline bundle verification.
        #[arg(long = "rules-dir")]
        rules_dir: Option<PathBuf>,
    },
    /// Diagnose key permissions, TCB backend availability, managed drift, and checker sandbox.
    Doctor {
        /// Project root directory to diagnose.
        #[arg(default_value = ".")]
        root: PathBuf,
    },
    /// [ops] Offline garbage-collect orphan CAS blobs unreferenced by the chain.
    Gc {
        /// Project root directory containing .ddp/blobs/.
        #[arg(default_value = ".")]
        root: PathBuf,
        /// Report orphan blobs without deleting them.
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
    /// [ops] Run separate-UID Unix-domain-socket TCB signer and executor daemon (SO_PEERCRED auth).
    Daemon {
        /// Project root directory containing .ddp/chain.ddp and .ddp/keys/env_*.key.
        #[arg(long = "project", default_value = ".")]
        project: PathBuf,
        /// Unix domain socket path to bind (clients connect via DDP_DAEMON_SOCK).
        #[arg(long = "socket")]
        socket: PathBuf,
        /// Authorized peer OS UID(s) permitted via SO_PEERCRED (repeatable; defaults to current UID).
        #[arg(long = "allow-uid")]
        allow_uid: Vec<u32>,
        /// Optional non-TCB OS UID to drop privileges to when spawning sandboxed commands.
        #[arg(long = "exec-uid")]
        exec_uid: Option<u32>,
        /// Optional OS GID paired with --exec-uid (defaults to --exec-uid).
        #[arg(long = "exec-gid")]
        exec_gid: Option<u32>,
    },
    /// [macOS] Inspect or migrate the human signing key to/from OS Keychain.
    Keychain {
        #[command(subcommand)]
        action: KeychainCmd,
    },
    /// Launch a command wrapped behind an embedded TCB daemon with zero-privilege Landlock isolation (Linux 5.13+)
    Wrap {
        /// Project root directory (defaults to current directory)
        #[arg(long = "project", default_value = ".")]
        project: PathBuf,
        /// Fail closed if Linux Landlock LSM is unavailable on this kernel
        #[arg(long = "require-landlock", conflicts_with_all = ["require_seatbelt", "require_sandbox"])]
        require_landlock: bool,
        /// Fail closed if macOS Seatbelt (sandbox-exec) is unavailable
        #[arg(long = "require-seatbelt", conflicts_with_all = ["require_landlock", "require_sandbox"])]
        require_seatbelt: bool,
        /// Fail closed if no zero-privilege OS sandbox backend is available
        #[arg(long = "require-sandbox", conflicts_with_all = ["require_landlock", "require_seatbelt"])]
        require_sandbox: bool,
        /// Command and arguments to run under the wrapped TCB boundary
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum KeychainCmd {
    /// Report Keychain availability and metadata (checks human.pub consistency only with --verify-key).
    Status {
        #[arg(long = "project", default_value = ".")]
        project: PathBuf,
        /// Read private key material from Keychain to verify it matches human.pub (may trigger OS prompt).
        #[arg(long = "verify-key")]
        verify_key: bool,
    },
    /// Move an existing file-backed human key into OS Keychain (removes human.key by default).
    Import {
        #[arg(long = "project", default_value = ".")]
        project: PathBuf,
        /// Passphrase for an Argon2id-encrypted human.key.
        #[arg(long = "passphrase")]
        passphrase: Option<String>,
        /// Read the passphrase from stdin.
        #[arg(long = "passphrase-stdin")]
        passphrase_stdin: bool,
        /// Keep .ddp/keys/human.key (file custody still takes precedence on load).
        #[arg(long = "keep-file")]
        keep_file: bool,
    },
    /// Delete this project's human key entry from OS Keychain.
    Delete {
        #[arg(long = "project", default_value = ".")]
        project: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum McpCmd {
    Serve {
        #[arg(long = "project-root")]
        project_root: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum FenceCmd {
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
        } => crate::harness::run_init(
            &cwd,
            global,
            project,
            agent.as_deref(),
            strict,
            &checkers,
            print_config,
            dry_run,
            uninstall,
            force,
        ),

        Commands::Start {
            inputs,
            checkers,
            env,
            instructions,
            passphrase,
            keychain,
        } => {
            let custody = if keychain {
                HumanKeyCustody::Keychain
            } else {
                HumanKeyCustody::File {
                    passphrase: passphrase.as_deref(),
                }
            };
            let summary = start_project_with_custody(
                &cwd,
                &inputs,
                &checkers,
                &env,
                instructions.as_deref(),
                custody,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "chain_id": summary.chain_id,
                    "genesis_seq": format!("#{}", summary.genesis_seq),
                    "task_scope_seq": format!("#{}", summary.task_scope_seq),
                    "task_scope_hash": summary.task_scope_hash,
                    "registered_inputs": summary.registered_inputs,
                    "human_key_mode": summary.human_key_mode
                }))
                .unwrap()
            );
            Ok(())
        }

        Commands::Hook { agent } => {
            let code = crate::harness::run_hook(&cwd, &agent);
            if code != 0 {
                std::process::exit(code);
            }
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
            net_isolated,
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
                            d.to == agent_pk && d.status == crate::layer2::DelegationStatus::Open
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
            for p in predecessors.into_iter().chain(decision) {
                all_preds.push(state.resolve_coord(&p)?);
            }

            let mut parsed_inputs = Vec::new();
            for spec in inputs {
                let (c_str, rel) = spec.split_once(':').ok_or_else(|| {
                    DdpError::InvalidInput(format!(
                        "--inputs must be <coord>:<relpath>, got '{spec}'"
                    ))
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
                    net_isolated,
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
            prepare,
            sign,
            key,
            apply_sig,
        } => {
            if let Some(req_path) = sign {
                let key_path = key.ok_or_else(|| {
                    DdpError::InvalidInput("--sign requires --key <path/to/human.key>".into())
                })?;
                let reading_stdin = req_path.as_os_str() == "-";
                if reading_stdin && passphrase_stdin {
                    return Err(DdpError::InvalidInput(
                        "cannot read both --sign - and --passphrase-stdin from stdin; pass a file path to --sign or use DDP_PASSPHRASE".into(),
                    ));
                }
                let raw = read_file_or_stdin(&req_path)?;
                let req: crate::ops::PreparedApproval =
                    serde_json::from_slice(&raw).map_err(|e| {
                        DdpError::InvalidInput(format!("invalid prepared approval JSON: {e}"))
                    })?;
                let resolved_pass =
                    resolve_key_passphrase(&key_path, passphrase, passphrase_stdin)?;
                let signed =
                    crate::ops::sign_prepared_approval(&req, &key_path, resolved_pass.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&signed).unwrap());
                return Ok(());
            }

            let proj = find_project_root(&root)?;
            if prepare {
                let dec = decision.ok_or_else(|| {
                    DdpError::InvalidInput("--prepare requires --decision approved|rejected".into())
                })?;
                let req = crate::ops::prepare_gate_approval(
                    &proj,
                    scope.as_deref(),
                    &dec,
                    note.as_deref(),
                )?;
                println!("{}", serde_json::to_string_pretty(&req).unwrap());
                return Ok(());
            }
            if let Some(sig_path) = apply_sig {
                let raw = read_file_or_stdin(&sig_path)?;
                let signed: crate::ops::SignedApproval =
                    serde_json::from_slice(&raw).map_err(|e| {
                        DdpError::InvalidInput(format!("invalid signed approval JSON: {e}"))
                    })?;
                let (seq, rh) = crate::ops::apply_signed_approval(&proj, &signed)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "seq": format!("#{seq}"),
                        "coord": hex_encode(&rh),
                        "gate_decision": signed.request.decision,
                        "mode": "offline-external"
                    }))
                    .unwrap()
                );
                return Ok(());
            }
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
            rules_dir,
        } => crate::ui::serve_ui_with_rules(&target, port, read_only, rules_dir.as_deref()),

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
            let head_hash = crate::layer1::get_meta(&vconn, "head_hash")?.unwrap_or_else(|| {
                records
                    .last()
                    .map(|r| hex_encode(&r.record_hash))
                    .unwrap_or_default()
            });
            let export_mode =
                crate::layer1::get_meta(&vconn, "export_mode")?.unwrap_or_else(|| "runtime".into());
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
                (None, false) => UnpackScope::Default,
                (Some(_), true) => {
                    return Err(DdpError::InvalidInput(
                        "cannot specify both --target and --all-records".into(),
                    ));
                }
            };
            let summary =
                unpack_bundle_with_rules(&bundle, &output, scope, force, rules_dir.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            Ok(())
        }

        Commands::Doctor { root } => {
            let ddp_ok = verify_ddp_dir_no_symlinks(&root).is_ok();
            let chain_present = chain_db_path(&root).is_file();
            let (keys_ok, bad_key_files) = probe_keys_dir(&root);
            let ficlone_supported = probe_ficlone(&root);
            let cow_clone_supported = ficlone_supported || probe_macos_clonefile(&root);
            let (manifest_status, drifted_paths) = crate::harness::probe_manifest_drift(&root);
            let (sandbox_info, _legacy_sandbox) = probe_platform_sandbox();
            let checker_sandbox = crate::layer3::probe_checker_sandbox_level();
            let human_key_mode = detect_human_key_mode(&root);
            let userns_netns_supported = crate::executor::probe_linux_netns_isolation();
            let (daemon_info, effective_tcb_claim) = match crate::daemon::daemon_socket_from_env() {
                Some(sock) => match crate::daemon::client_ping(&sock) {
                    Ok(p) => (
                        json!({
                            "configured": true,
                            "socket": sock.display().to_string(),
                            "connected": true,
                            "daemon_uid": p.daemon_uid,
                            "peer_uid": p.peer_uid,
                            "isolated_uid_ready": p.isolated_uid_ready,
                            "tcb_claim": p.tcb_claim,
                        }),
                        p.tcb_claim,
                    ),
                    Err(e) => (
                        json!({
                            "configured": true,
                            "socket": sock.display().to_string(),
                            "connected": false,
                            "error": e.to_string(),
                        }),
                        "dev-same-uid".to_string(),
                    ),
                },
                None => (
                    json!({
                        "configured": false,
                        "connected": false,
                    }),
                    "dev-same-uid".to_string(),
                ),
            };
            let report = json!({
                "ok": ddp_ok && keys_ok && manifest_status != "drifted",
                "ddp_dir_safe": ddp_ok,
                "keys_ok": keys_ok,
                "bad_key_files": bad_key_files,
                "human_key_mode": human_key_mode,
                "keychain_available": crate::keychain::available(),
                "keychain_human_present": crate::keychain::marker_service(&root).is_some()
                    && crate::keychain::contains_human_key(&root),
                "chain_started": chain_present,
                "ficlone_supported": ficlone_supported,
                "cow_clone_supported": cow_clone_supported,
                "landlock_wrapped_ready": crate::layer3::probe_landlock_abi().is_some(),
                "seatbelt_wrapped_ready": crate::layer3::probe_macos_seatbelt(),
                "userns_netns_supported": userns_netns_supported,
                "daemon": daemon_info,
                "manifest_status": manifest_status,
                "drifted_paths": drifted_paths,
                "tcb_backend": "wrapper-cow",
                "tcb_claim": effective_tcb_claim,
                "sandbox": sandbox_info,
                "checker_sandbox": checker_sandbox,
                "host_capabilities": {
                    "claude-code": "hard_hook",
                    "gemini-cli": "hard_hook",
                    "pi": "soft_rule_only (no pre-tool hard hook; MCP strict delivery gate when --strict)",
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
        Commands::Daemon {
            project,
            socket,
            allow_uid,
            exec_uid,
            exec_gid,
        } => {
            let allow_uids = if allow_uid.is_empty() {
                vec![crate::daemon::current_uid()]
            } else {
                allow_uid
            };
            crate::daemon::serve_daemon(crate::daemon::DaemonConfig {
                project_root: project,
                socket_path: socket,
                allow_uids,
                exec_uid,
                exec_gid,
                wrapped_backend: None,
            })
        }
        Commands::Keychain { action } => match action {
            KeychainCmd::Status {
                project,
                verify_key,
            } => {
                let proj = fs::canonicalize(&project).unwrap_or(project);
                let present = crate::keychain::contains_human_key(&proj);
                let (pub_matches, load_error) = if present && verify_key {
                    match crate::keychain::load_human_key(&proj) {
                        Ok(Some(sk)) => {
                            let expected = hex_encode(sk.verifying_key().as_bytes());
                            let ok = fs::read_to_string(proj.join(".ddp/keys/human.pub"))
                                .map(|s| s.trim() == expected)
                                .unwrap_or(false);
                            (Some(ok), None)
                        }
                        Ok(None) => (None, None),
                        Err(e) => (None, Some(e.to_string())),
                    }
                } else {
                    (None, None)
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "available": crate::keychain::available(),
                        "service": crate::keychain::service_for_project(&proj),
                        "keychain_human_present": present,
                        "human_pub_matches": pub_matches,
                        "keychain_load_error": load_error,
                        "human_key_mode": detect_human_key_mode(&proj),
                    }))
                    .unwrap()
                );
                Ok(())
            }
            KeychainCmd::Import {
                project,
                passphrase,
                passphrase_stdin,
                keep_file,
            } => {
                let proj = fs::canonicalize(&project).unwrap_or(project);
                if !crate::keychain::available() {
                    return Err(DdpError::InvalidInput(
                        "OS Keychain is only available on macOS".into(),
                    ));
                }
                let key_path = proj.join(".ddp/keys/human.key");
                let resolved = resolve_key_passphrase(&key_path, passphrase, passphrase_stdin)?;
                let sk = load_role_key(&proj, "human", resolved.as_deref())?;
                let pub_hex = hex_encode(sk.verifying_key().as_bytes());
                let pub_path = proj.join(".ddp/keys/human.pub");
                if let Ok(expected) = fs::read_to_string(&pub_path) {
                    if expected.trim() != pub_hex {
                        return Err(DdpError::InvalidInput(
                            "human.key does not match .ddp/keys/human.pub; refusing migration"
                                .into(),
                        ));
                    }
                }
                let existed_before = crate::keychain::contains_human_key(&proj);
                crate::keychain::save_human_key(&proj, &sk)?;
                if let Err(e) = crate::keychain::write_marker(&proj) {
                    if !existed_before {
                        let _ = crate::keychain::delete_human_key(&proj);
                    }
                    return Err(e);
                }
                let mut file_removed = false;
                if !keep_file && key_path.is_file() {
                    fs::remove_file(&key_path)?;
                    file_removed = true;
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "service": crate::keychain::service_for_project(&proj),
                        "human_key_mode": detect_human_key_mode(&proj),
                        "file_removed": file_removed
                    }))
                    .unwrap()
                );
                Ok(())
            }
            KeychainCmd::Delete { project } => {
                let proj = fs::canonicalize(&project).unwrap_or(project);
                let deleted = crate::keychain::delete_human_key(&proj)?;
                crate::keychain::remove_marker(&proj)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({ "ok": true, "deleted": deleted, "human_key_mode": detect_human_key_mode(&proj) })
                    )
                    .unwrap()
                );
                Ok(())
            }
        },
        Commands::Wrap {
            project,
            require_landlock,
            require_seatbelt,
            require_sandbox,
            cmd,
        } => {
            use crate::daemon::WrapSandboxMode;
            let mode = if require_landlock {
                WrapSandboxMode::RequireLandlock
            } else if require_seatbelt {
                WrapSandboxMode::RequireSeatbelt
            } else if require_sandbox {
                WrapSandboxMode::RequireSandbox
            } else {
                WrapSandboxMode::Auto
            };
            let code = crate::daemon::run_wrap_with_mode(&project, mode, &cmd)?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
    }
}

fn read_file_or_stdin(path: &Path) -> Result<Vec<u8>> {
    if path.as_os_str() == "-" {
        let mut buf = Vec::new();
        io::Read::read_to_end(&mut io::stdin(), &mut buf)?;
        Ok(buf)
    } else {
        Ok(fs::read(path)?)
    }
}

fn resolve_approve_passphrase(
    proj: &Path,
    passphrase: Option<String>,
    passphrase_stdin: bool,
) -> Result<Option<String>> {
    let key_path = proj.join(".ddp").join("keys").join("human.key");
    resolve_key_passphrase(&key_path, passphrase, passphrase_stdin)
}

fn resolve_key_passphrase(
    key_path: &Path,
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
    if is_key_file_encrypted(key_path) && unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } {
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

fn probe_macos_clonefile(root: &Path) -> bool {
    let ddp_dir = root.join(".ddp");
    if !ddp_dir.is_dir() {
        return false;
    }
    let nonce = random_hex16();
    let src_path = ddp_dir.join(format!(".clonefile-probe-src-{nonce}"));
    let dst_path = ddp_dir.join(format!(".clonefile-probe-dst-{nonce}"));
    let ok = (|| -> Option<bool> {
        let mut src = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&src_path)
            .ok()?;
        src.write_all(b"ddp-clonefile-probe").ok()?;
        src.flush().ok()?;
        Some(try_macos_fclonefileat(&src, &dst_path))
    })()
    .unwrap_or(false);
    let _ = fs::remove_file(&src_path);
    let _ = fs::remove_file(&dst_path);
    ok
}

#[cfg(target_os = "linux")]
fn probe_platform_sandbox() -> (Value, String) {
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
fn probe_platform_sandbox() -> (Value, String) {
    (
        json!({
            "platform": std::env::consts::OS,
            "landlock_abi": Value::Null,
            "no_new_privs_supported": false,
        }),
        if crate::layer3::probe_macos_seatbelt() {
            "seatbelt-wrapped".to_string()
        } else {
            "unsandboxed-clean-env-killpg".to_string()
        },
    )
}
