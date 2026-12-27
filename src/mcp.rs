use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::crypto::{decode_hex32, hex_encode, sha256, Hash32};
use crate::error::{DdpError, Result};
use crate::executor::{execute_controlled, ExecRequest, OutputPolicy, DEFAULT_EXEC_TIMEOUT_SEC};
use crate::layer1::{blobs_dir_path, chain_db_path, open_readonly, read_blob_verified};
use crate::layer2::{DelegationStatus, StateView};
use crate::ops::{
    append_record_locked, find_project_root, guess_mime, load_role_key, with_cached_runtime_state,
    ExtraBlob,
};
use crate::path_safety::{
    hash_open_file, ingest_open_file_to_cas, open_external_file_nofollow,
    open_workspace_file_nofollow, reject_ddp_external_source,
};

/// Run zero-dependency JSON-RPC 2.0 MCP server over stdio (`agent` lane only).
pub(crate) fn serve_stdio(explicit_root: Option<PathBuf>) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(out, "{}", serde_json::to_string(&err_resp).unwrap())?;
                out.flush()?;
                continue;
            }
        };

        if !req.is_object() {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": "Invalid Request: expected JSON object" }
            });
            writeln!(out, "{}", serde_json::to_string(&err_resp).unwrap())?;
            out.flush()?;
            continue;
        }

        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // Notifications have no id
        if req.get("id").is_none() {
            continue;
        }

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "ddp", "version": env!("CARGO_PKG_VERSION") }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let root_res = match &explicit_root {
                    Some(p) => {
                        if chain_db_path(p).is_file() {
                            Ok(p.clone())
                        } else {
                            Err(DdpError::NotStarted(
                                "explicit --project-root has no .ddp/chain.ddp; run `ddp start`"
                                    .into(),
                            ))
                        }
                    }
                    None => {
                        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                        find_project_root(&cwd)
                    }
                };
                let call_res = root_res.and_then(|root| dispatch_tool(&root, name, &args));
                match call_res {
                    Ok(content_blocks) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "content": content_blocks, "isError": false }
                    }),
                    Err(e) => {
                        let err_payload = match &e {
                            DdpError::Layer3 { code, hint } => json!({
                                "error_code": "LAYER3_REFUSAL",
                                "code": code,
                                "hint": hint
                            }),
                            other => json!({
                                "error_code": other.code(),
                                "message": other.to_string()
                            }),
                        };
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&err_payload).unwrap() }],
                                "isError": true
                            }
                        })
                    }
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        writeln!(out, "{}", serde_json::to_string(&resp).unwrap())?;
        out.flush()?;
    }
    Ok(())
}

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "ddp_list",
            "description": "List visible coordinates in agent space, or special views scope='environments' | 'gates'.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string" },
                    "status": { "type": "string" },
                    "kind": { "type": "string", "description": "Optional exact kind filter (e.g. orient, decision, file)." },
                    "exclude_logs": { "type": "boolean", "description": "When true, hides .ddp_logs/stdout.log and .ddp_logs/stderr.log entries." },
                    "limit": { "type": "integer" },
                    "cursor": { "type": "integer" }
                }
            }
        },
        {
            "name": "ddp_read",
            "description": "Read metadata, paginated text, or image content of a visible coordinate (#seq or 64-hex).",
            "inputSchema": {
                "type": "object",
                "required": ["ref"],
                "properties": {
                    "ref": { "type": "string" },
                    "mode": { "type": "string", "enum": ["auto", "meta", "text", "image"] },
                    "offset": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "ddp_register",
            "description": "Register a single content item in an open delegation scope. Under `ooda`, allowed kinds are: `orient` (predecessors: external:* or internal:orient), `decision` (internal:orient), and `file` (internal:decision).",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "kind", "predecessors", "item"],
                "properties": {
                    "scope": { "type": "string", "description": "Open delegation coordinate (#seq or 64-hex)." },
                    "kind": { "type": "string", "description": "Item kind (e.g. 'orient', 'decision', 'file' under ooda)." },
                    "predecessors": { "type": "array", "items": { "type": "string" }, "description": "Causal predecessor coordinates (#seq or 64-hex)." },
                    "item": {
                        "type": "object",
                        "required": ["name"],
                        "description": "Item payload: MUST specify `name` plus exactly one of `content_utf8`, `source_path` (workspace file), or `external` ({source, hash, size, note?}).",
                        "properties": {
                            "name": { "type": "string", "description": "Safe relative path (e.g. 'targets.json', 'decisions/01.md')." },
                            "content_utf8": { "type": "string", "description": "Inline UTF-8 content." },
                            "source_path": { "type": "string", "description": "Workspace relative path to ingest into CAS." },
                            "external": { "type": "object", "description": "External file pointer: {source, hash, size, note?}." },
                            "mime": { "type": "string", "description": "Optional MIME type." }
                        }
                    },
                    "idempotency_key": { "type": "string" },
                    "validate_only": { "type": "boolean" }
                }
            }
        },
        {
            "name": "ddp_submit",
            "description": "Open a new delegation: a Human Approval Gate (`to='human'`, recommended `rule=[]`) or a sub-agent task.",
            "inputSchema": {
                "type": "object",
                "required": ["to", "refs"],
                "properties": {
                    "parent_scope": { "type": "string", "description": "Parent delegation coordinate (#seq or 64-hex)." },
                    "to": { "type": "string", "description": "Recipient pubkey (64-hex) or 'human' for a Human Approval Gate." },
                    "to_role": { "type": "string", "enum": ["agent", "human"] },
                    "to_label": { "type": "string", "description": "Optional human-readable label when introducing a new identity." },
                    "refs": { "type": "array", "items": { "type": "string" }, "description": "Input coordinates handed off to recipient." },
                    "rule": { "type": "array", "items": { "type": "string" }, "description": "Rules for child scope (use [] for human approval gates)." },
                    "rule_pins": { "type": "object" },
                    "contract": { "type": "object" },
                    "instructions": { "type": "string" },
                    "idempotency_key": { "type": "string" }
                }
            }
        },
        {
            "name": "ddp_exec",
            "description": "Run a command in the controlled wrapper-cow sandbox and atomically record submit+register+deliver.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "predecessors", "argv", "inputs"],
                "properties": {
                    "scope": { "type": "string", "description": "Open delegation coordinate (#seq or 64-hex)." },
                    "predecessors": { "type": "array", "items": { "type": "string" }, "description": "Causal predecessors (MUST include all keys referenced in `inputs`, plus an internal decision under ooda)." },
                    "argv": { "type": "array", "items": { "type": "string" }, "description": "Non-empty command argv (e.g. ['python3', '-c', '...'])." },
                    "inputs": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Map of `{<coord '#seq' or 64-hex>: <sandbox_relpath>}` mounting read-only inputs into the sandbox. Every key MUST appear in `predecessors`."
                    },
                    "outputs": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit relative output paths to collect; omit for ObservedDiff." },
                    "env_profile": { "type": "string" },
                    "env_vars": { "type": "object" },
                    "timeout": { "type": "integer" },
                    "idempotency_key": { "type": "string" },
                    "net_isolated": { "type": "boolean", "description": "Optional Linux user+net namespace isolation for sandboxed execution." }
                }
            }
        },
        {
            "name": "ddp_deliver",
            "description": "Deliver outputs and permanently close an open delegation scope.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "refs"],
                "properties": {
                    "scope": { "type": "string" },
                    "refs": { "type": "array", "items": { "type": "string" } },
                    "idempotency_key": { "type": "string" }
                }
            }
        }
    ])
}

pub fn dispatch_tool(project_root: &Path, name: &str, args: &Value) -> Result<Vec<Value>> {
    match name {
        "ddp_list" => handle_list(project_root, args),
        "ddp_read" => handle_read(project_root, args),
        "ddp_register" => handle_register(project_root, args),
        "ddp_submit" => handle_submit(project_root, args),
        "ddp_exec" => handle_exec(project_root, args),
        "ddp_deliver" => handle_deliver(project_root, args),
        other => Err(DdpError::InvalidInput(format!(
            "unknown MCP tool '{other}'"
        ))),
    }
}

fn parse_opt_usize(args: &Value, key: &str, default: usize, min_val: usize) -> Result<usize> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                DdpError::InvalidInput(format!("'{key}' must be a non-negative integer"))
            })?;
            let u = usize::try_from(n)
                .map_err(|_| DdpError::InvalidInput(format!("'{key}' exceeds platform range")))?;
            if u < min_val {
                return Err(DdpError::InvalidInput(format!(
                    "'{key}' must be >= {min_val}"
                )));
            }
            Ok(u)
        }
    }
}

fn parse_opt_u32(args: &Value, key: &str, default: u32) -> Result<u32> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                DdpError::InvalidInput(format!("'{key}' must be a non-negative integer"))
            })?;
            u32::try_from(n)
                .map_err(|_| DdpError::InvalidInput(format!("'{key}' exceeds u32::MAX")))
        }
    }
}

fn handle_list(project_root: &Path, args: &Value) -> Result<Vec<Value>> {
    with_cached_runtime_state(project_root, |state| {
        let agent_sk = load_role_key(project_root, "agent", None)?;
        let agent_pk = agent_sk.verifying_key().to_bytes();

        let scope_arg = args.get("scope").and_then(|v| v.as_str());
        let limit = parse_opt_usize(args, "limit", 50, 1)?;
        let cursor = parse_opt_usize(args, "cursor", 0, 0)?;

        if scope_arg == Some("environments") {
            let envs: Vec<Value> = state
                .environments()
                .map(|e| {
                    json!({
                        "profile": e.profile,
                        "pk": hex_encode(&e.pk),
                        "tcb_claim": e.tcb_claim
                    })
                })
                .collect();
            return Ok(vec![
                json!({ "type": "text", "text": serde_json::to_string_pretty(&envs).unwrap() }),
            ]);
        }
        if scope_arg == Some("gates") {
            let status_filter = args.get("status").and_then(|v| v.as_str());
            let gates: Vec<Value> = state
                .gates()
                .into_iter()
                .filter(|g| status_filter.map(|sf| g.status == sf).unwrap_or(true))
                .map(|g| {
                    let mut v = serde_json::to_value(&g).unwrap();
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("seq".into(), json!(format!("#{}", g.seq)));
                    }
                    v
                })
                .collect();
            return Ok(vec![
                json!({ "type": "text", "text": serde_json::to_string_pretty(&gates).unwrap() }),
            ]);
        }

        let filter_scope: Option<Hash32> = match scope_arg {
            Some(s) => Some(state.resolve_coord(s)?),
            None => None,
        };

        let kind_filter = args.get("kind").and_then(|v| v.as_str());
        let exclude_logs = args
            .get("exclude_logs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut items: Vec<Value> = Vec::new();
        if let Some(sp) = state.spaces.get(&agent_pk) {
            let mut entries: Vec<_> = sp
                .iter()
                .filter_map(|c| state.entries_by_coord.get(c))
                .collect();
            entries.sort_by_key(|e| e.seq);
            for e in entries {
                if let Some(kf) = kind_filter {
                    if e.kind != kf {
                        continue;
                    }
                }
                if exclude_logs && e.item.name.starts_with(".ddp_logs/") {
                    continue;
                }
                let origin = filter_scope
                    .map(|fs| StateView::origin_in_scope(e, &fs, &agent_pk).as_str())
                    .unwrap_or("visible");
                items.push(json!({
                    "seq": format!("#{}", e.seq),
                    "coord": hex_encode(&e.coord),
                    "name": e.item.name,
                    "kind": e.kind,
                    "author": hex_encode(&e.author),
                    "origin_in_scope": origin,
                    "size": e.item.size,
                    "mime": e.item.mime,
                    "external": e.item.external.is_some()
                }));
            }
        }

        let total = items.len();
        let page: Vec<Value> = items.into_iter().skip(cursor).take(limit).collect();
        let next_cursor = if cursor + page.len() < total {
            Some(cursor + page.len())
        } else {
            None
        };

        // Also include open delegations assigned to agent for convenience
        let mut open_dels: Vec<_> = state
            .delegations
            .values()
            .filter(|d| d.to == agent_pk && d.status == DelegationStatus::Open)
            .collect();
        open_dels.sort_by_key(|d| d.seq);
        let open_scopes: Vec<Value> = open_dels
            .into_iter()
            .map(|d| {
                json!({
                    "seq": format!("#{}", d.seq),
                    "scope": hex_encode(&d.scope),
                    "rule": d.rule,
                    "instructions": d.instructions
                })
            })
            .collect();

        let out = json!({
            "open_scopes": open_scopes,
            "items": page,
            "total": total,
            "next_cursor": next_cursor
        });
        Ok(vec![
            json!({ "type": "text", "text": serde_json::to_string_pretty(&out).unwrap() }),
        ])
    })
}

fn handle_read(project_root: &Path, args: &Value) -> Result<Vec<Value>> {
    let ref_str = args
        .get("ref")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("ddp_read missing 'ref'".into()))?;
    let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("auto");
    let offset = parse_opt_usize(args, "offset", 0, 0)?;
    let limit = parse_opt_usize(args, "limit", 16384, 1)?;

    let agent_pk = crate::ops::load_role_pubkey(project_root, "agent")?;
    with_cached_runtime_state(project_root, |state| {
        let coord = state.resolve_coord(ref_str)?;
        let entry = if state
            .spaces
            .get(&agent_pk)
            .is_some_and(|sp| sp.contains(&coord))
        {
            state.entries_by_coord.get(&coord)
        } else {
            None
        }
        .ok_or_else(|| {
            if state.entries_by_coord.contains_key(&coord) {
                DdpError::Layer2(format!("coord {ref_str} is not visible in agent space"))
            } else {
                DdpError::InvalidInput(format!("coord {ref_str} is not a registered item"))
            }
        })?;

        if mode == "meta" || entry.item.external.is_some() {
            let meta = json!({
                "seq": format!("#{}", entry.seq),
                "coord": hex_encode(&entry.coord),
                "kind": entry.kind,
                "author": hex_encode(&entry.author),
                "item": entry.item
            });
            return Ok(vec![
                json!({ "type": "text", "text": serde_json::to_string_pretty(&meta).unwrap() }),
            ]);
        }

        let conn = open_readonly(&chain_db_path(project_root))?;
        let blobs_dir = blobs_dir_path(project_root);
        let ih = decode_hex32(&entry.item.hash)?;
        let bytes = read_blob_verified(&conn, Some(&blobs_dir), &ih)?;

        let is_image = matches!(
            entry.item.mime.as_str(),
            "image/png" | "image/jpeg" | "image/webp" | "image/gif"
        );
        if mode == "image" && !is_image {
            return Err(DdpError::InvalidInput(format!(
                "cannot read non-image MIME '{}' in image mode",
                entry.item.mime
            )));
        }
        if mode == "image" || (mode == "auto" && is_image) {
            let b64 = base64_encode(&bytes);
            return Ok(vec![json!({
                "type": "image",
                "data": b64,
                "mimeType": entry.item.mime
            })]);
        }

        let text = String::from_utf8_lossy(&bytes);
        let total_chars = text.chars().count();
        let slice: String = text.chars().skip(offset).take(limit).collect();
        let returned_chars = slice.chars().count();
        let truncated = offset.saturating_add(returned_chars) < total_chars;
        let next_offset = if truncated {
            Some(offset.saturating_add(returned_chars))
        } else {
            None
        };
        let out = json!({
            "seq": format!("#{}", entry.seq),
            "name": entry.item.name,
            "mime": entry.item.mime,
            "size": entry.item.size,
            "offset": offset,
            "total_chars": total_chars,
            "returned_chars": returned_chars,
            "truncated": truncated,
            "next_offset": next_offset,
            "content": slice
        });
        Ok(vec![
            json!({ "type": "text", "text": serde_json::to_string_pretty(&out).unwrap() }),
        ])
    })
}

fn handle_register(project_root: &Path, args: &Value) -> Result<Vec<Value>> {
    let agent_sk = load_role_key(project_root, "agent", None)?;

    let scope_str = args
        .get("scope")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("ddp_register missing 'scope'".into()))?;
    let kind = args
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("ddp_register missing 'kind'".into()))?;
    let preds_arr = args
        .get("predecessors")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            DdpError::InvalidInput("ddp_register missing array 'predecessors'".into())
        })?;
    let (scope, refs) = with_cached_runtime_state(project_root, |state| {
        let scope = state.resolve_coord(scope_str)?;
        let mut refs = Vec::with_capacity(preds_arr.len());
        for p in preds_arr {
            let ps = p
                .as_str()
                .ok_or_else(|| DdpError::InvalidInput("predecessor must be string".into()))?;
            refs.push(state.resolve_coord(ps)?);
        }
        Ok((scope, refs))
    })?;

    let item_obj = args
        .get("item")
        .and_then(|v| v.as_object())
        .ok_or_else(|| DdpError::InvalidInput("ddp_register missing object 'item'".into()))?;
    let name = item_obj
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("item missing 'name'".into()))?;
    let mime = item_obj
        .get("mime")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| guess_mime(name));

    let has_utf8 = item_obj.get("content_utf8").is_some_and(|v| !v.is_null());
    let has_src = item_obj.get("source_path").is_some_and(|v| !v.is_null());
    let has_ext = item_obj.get("external").is_some_and(|v| !v.is_null());
    let payload_kinds = usize::from(has_utf8) + usize::from(has_src) + usize::from(has_ext);
    if payload_kinds != 1 {
        return Err(DdpError::InvalidInput(
            "item must specify exactly one of 'content_utf8', 'source_path', or 'external'".into(),
        ));
    }

    let blobs_dir = blobs_dir_path(project_root);
    let mut extra_blobs = Vec::new();
    let (item_hash_hex, item_size, external_val) =
        if let Some(utf8) = item_obj.get("content_utf8").and_then(|v| v.as_str()) {
            let bytes = utf8.as_bytes().to_vec();
            let h = sha256(&bytes);
            let sz = bytes.len() as u64;
            extra_blobs.push(ExtraBlob::Inline(h, bytes));
            (hex_encode(&h), sz, Value::Null)
        } else if let Some(src_rel) = item_obj.get("source_path").and_then(|v| v.as_str()) {
            let mut f = open_workspace_file_nofollow(project_root, src_rel)?;
            let ing = ingest_open_file_to_cas(&blobs_dir, &mut f)?;
            match ing.inline_data {
                Some(b) => extra_blobs.push(ExtraBlob::Inline(ing.hash, b)),
                None => extra_blobs.push(ExtraBlob::Local(ing.hash, ing.size)),
            }
            (hex_encode(&ing.hash), ing.size, Value::Null)
        } else if let Some(ext_obj) = item_obj.get("external").and_then(|v| v.as_object()) {
            let source = ext_obj
                .get("source")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::InvalidInput("external missing 'source'".into()))?;
            reject_ddp_external_source(project_root, source)?;
            let mut f = open_external_file_nofollow(project_root, source)?;
            let (h, sz) = hash_open_file(&mut f)?;
            let mut ext_json = serde_json::Map::new();
            ext_json.insert("source".into(), json!(source));
            if let Some(note) = ext_obj.get("note").and_then(|v| v.as_str()) {
                ext_json.insert("note".into(), json!(note));
            }
            (hex_encode(&h), sz, Value::Object(ext_json))
        } else {
            return Err(DdpError::InvalidInput(
                "item must specify one of 'content_utf8', 'source_path', or 'external'".into(),
            ));
        };

    let mut meta = serde_json::Map::new();
    if let Some(k) = args.get("idempotency_key").and_then(|v| v.as_str()) {
        meta.insert("idempotency_key".into(), json!(k));
    }
    let validate_only = args
        .get("validate_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let body = json!({
        "op": "register",
        "scope": hex_encode(&scope),
        "kind": kind,
        "item": {
            "name": name,
            "hash": item_hash_hex,
            "size": item_size,
            "mime": mime,
            "external": external_val
        },
        "meta": meta
    });

    let (seq, rh, idemp_hit) = append_record_locked(
        project_root,
        &agent_sk,
        &body,
        refs,
        extra_blobs,
        validate_only,
        false,
    )?;

    let out = json!({
        "ok": true,
        "validate_only": validate_only,
        "idempotent_hit": idemp_hit,
        "seq": format!("#{seq}"),
        "coord": hex_encode(&rh)
    });
    Ok(vec![
        json!({ "type": "text", "text": serde_json::to_string_pretty(&out).unwrap() }),
    ])
}

fn handle_submit(project_root: &Path, args: &Value) -> Result<Vec<Value>> {
    let agent_sk = load_role_key(project_root, "agent", None)?;

    let to_str = args
        .get("to")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("ddp_submit missing 'to'".into()))?;
    let refs_arr = args
        .get("refs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DdpError::InvalidInput("ddp_submit missing array 'refs'".into()))?;

    let (parent_scope, to_pk, refs, to_is_unknown, is_human) =
        with_cached_runtime_state(project_root, |state| {
            let parent_scope = match args.get("parent_scope").and_then(|v| v.as_str()) {
                Some(ps) => Some(hex_encode(&state.resolve_coord(ps)?)),
                None => None,
            };
            let to_pk = if to_str == "human" {
                state
                    .bootstrap
                    .as_ref()
                    .ok_or_else(|| DdpError::NotStarted("missing bootstrap".into()))?
                    .human
            } else {
                decode_hex32(to_str)?
            };
            let mut refs = Vec::with_capacity(refs_arr.len());
            for r in refs_arr {
                let rs = r
                    .as_str()
                    .ok_or_else(|| DdpError::InvalidInput("ref must be string".into()))?;
                refs.push(state.resolve_coord(rs)?);
            }
            let to_is_unknown = state.role_of(&to_pk).is_none();
            let is_human = state
                .bootstrap
                .as_ref()
                .map(|b| b.human == to_pk)
                .unwrap_or(false);
            Ok((parent_scope, to_pk, refs, to_is_unknown, is_human))
        })?;

    let rule = args.get("rule").cloned().unwrap_or_else(|| json!([]));
    let contract = args.get("contract").cloned().unwrap_or_else(|| {
        json!({
            "outputs": ["**"],
            "required": [],
            "allow_passthrough": false
        })
    });

    let mut meta = serde_json::Map::new();
    // Spec 05 §3.1 #4: default to_role="agent" ONLY when to ∉ I_{k-1} and to_role omitted
    if let Some(tr) = args.get("to_role").and_then(|v| v.as_str()) {
        meta.insert("to_role".into(), json!(tr));
    } else if to_is_unknown {
        meta.insert("to_role".into(), json!("agent"));
    }
    if let Some(tl_val) = args.get("to_label") {
        if !tl_val.is_null() {
            let tl = tl_val
                .as_str()
                .ok_or_else(|| DdpError::InvalidInput("to_label must be a string".into()))?;
            meta.insert("to_label".into(), json!(tl));
        }
    }
    if let Some(instr) = args.get("instructions").and_then(|v| v.as_str()) {
        meta.insert("instructions".into(), json!(instr));
    }
    if let Some(pins) = args.get("rule_pins") {
        if !pins.is_null() {
            meta.insert("rule_pins".into(), pins.clone());
        }
    }
    if let Some(k) = args.get("idempotency_key").and_then(|v| v.as_str()) {
        meta.insert("idempotency_key".into(), json!(k));
    }

    let mut body = serde_json::Map::new();
    body.insert("op".into(), json!("submit"));
    if let Some(ps) = parent_scope {
        body.insert("parent_scope".into(), json!(ps));
    }
    body.insert("to".into(), json!(hex_encode(&to_pk)));
    body.insert("rule".into(), rule);
    body.insert("contract".into(), contract);
    body.insert("meta".into(), Value::Object(meta));

    let (seq, rh, idemp_hit) = append_record_locked(
        project_root,
        &agent_sk,
        &Value::Object(body),
        refs,
        vec![],
        false,
        false,
    )?;

    let out = json!({
        "ok": true,
        "idempotent_hit": idemp_hit,
        "seq": format!("#{seq}"),
        "scope": hex_encode(&rh),
        "status": if is_human { "pending" } else { "open" }
    });
    Ok(vec![
        json!({ "type": "text", "text": serde_json::to_string_pretty(&out).unwrap() }),
    ])
}

fn handle_exec(project_root: &Path, args: &Value) -> Result<Vec<Value>> {
    let scope_str = args
        .get("scope")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("ddp_exec missing 'scope'".into()))?;
    let preds_arr = args
        .get("predecessors")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DdpError::InvalidInput("ddp_exec missing array 'predecessors'".into()))?;
    let argv: Vec<String> = args
        .get("argv")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DdpError::InvalidInput("ddp_exec missing array 'argv'".into()))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| DdpError::InvalidInput("argv elements must be strings".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    let inputs_obj = args
        .get("inputs")
        .and_then(|v| v.as_object())
        .ok_or_else(|| DdpError::InvalidInput("ddp_exec missing object 'inputs'".into()))?;

    let (scope, predecessors, inputs) = with_cached_runtime_state(project_root, |state| {
        let scope = state.resolve_coord(scope_str)?;
        let mut predecessors = Vec::with_capacity(preds_arr.len());
        for p in preds_arr {
            let ps = p
                .as_str()
                .ok_or_else(|| DdpError::InvalidInput("predecessor must be string".into()))?;
            predecessors.push(state.resolve_coord(ps)?);
        }
        let mut inputs = Vec::with_capacity(inputs_obj.len());
        for (coord_k, path_v) in inputs_obj {
            let c = state.resolve_coord(coord_k)?;
            let p = path_v.as_str().ok_or_else(|| {
                DdpError::InvalidInput("inputs values must be relpath strings".into())
            })?;
            inputs.push((c, p.to_string()));
        }
        Ok((scope, predecessors, inputs))
    })?;

    let outputs = match args.get("outputs") {
        None | Some(Value::Null) => OutputPolicy::ObservedDiff,
        Some(Value::Array(arr)) => {
            let list = arr
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(|s| s.to_string())
                        .ok_or_else(|| DdpError::InvalidInput("outputs must be strings".into()))
                })
                .collect::<Result<Vec<_>>>()?;
            OutputPolicy::Explicit(list)
        }
        _ => {
            return Err(DdpError::InvalidInput(
                "outputs must be array of strings".into(),
            ))
        }
    };

    let mut env_vars = BTreeMap::new();
    if let Some(ev_val) = args.get("env_vars") {
        if !ev_val.is_null() {
            let ev_obj = ev_val
                .as_object()
                .ok_or_else(|| DdpError::InvalidInput("env_vars must be an object".into()))?;
            for (k, v) in ev_obj {
                let vs = v.as_str().ok_or_else(|| {
                    DdpError::InvalidInput(format!("env_vars['{k}'] must be a string"))
                })?;
                env_vars.insert(k.clone(), vs.to_string());
            }
        }
    }

    let timeout_sec = parse_opt_u32(args, "timeout", DEFAULT_EXEC_TIMEOUT_SEC)?;
    let env_profile = args
        .get("env_profile")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let idempotency_key = args
        .get("idempotency_key")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let net_isolated = args
        .get("net_isolated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let res = execute_controlled(
        project_root,
        ExecRequest {
            scope,
            predecessors,
            argv,
            inputs,
            outputs,
            env_profile,
            env_vars,
            timeout_sec,
            idempotency_key,
            net_isolated,
        },
    )?;

    let mut val = serde_json::to_value(&res).unwrap();
    if let Some(obj) = val.as_object_mut() {
        obj.insert("submit_seq".into(), json!(format!("#{}", res.submit_seq)));
        obj.insert("deliver_seq".into(), json!(format!("#{}", res.deliver_seq)));
        let reg_refs: Vec<Value> = res
            .registered_seqs
            .iter()
            .map(|(s, n)| json!([format!("#{s}"), n]))
            .collect();
        obj.insert("registered_seqs".into(), Value::Array(reg_refs));
    }
    Ok(vec![
        json!({ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap() }),
    ])
}

fn handle_deliver(project_root: &Path, args: &Value) -> Result<Vec<Value>> {
    let agent_sk = load_role_key(project_root, "agent", None)?;

    let scope_str = args
        .get("scope")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::InvalidInput("ddp_deliver missing 'scope'".into()))?;
    let refs_arr = args
        .get("refs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DdpError::InvalidInput("ddp_deliver missing array 'refs'".into()))?;

    let (scope, refs) = with_cached_runtime_state(project_root, |state| {
        let scope = state.resolve_coord(scope_str)?;
        // In strict mode (deny-gate hook installed), refuse closing a scope while a direct child human gate is pending.
        if crate::harness::is_strict_mode_enabled(project_root) {
            for del in state.delegations.values() {
                if del.parent_scope == Some(scope)
                    && del.status == crate::layer2::DelegationStatus::Open
                    && state.role_of(&del.to) == Some(crate::layer2::Role::Human)
                {
                    return Err(DdpError::Layer2(format!(
                        "strict mode: cannot close scope while child human approval gate #{} is still pending; run `ddp approve` first",
                        del.seq
                    )));
                }
            }
        }
        let mut refs = Vec::with_capacity(refs_arr.len());
        for r in refs_arr {
            let rs = r
                .as_str()
                .ok_or_else(|| DdpError::InvalidInput("ref must be string".into()))?;
            refs.push(state.resolve_coord(rs)?);
        }
        Ok((scope, refs))
    })?;

    let mut meta = serde_json::Map::new();
    if let Some(k) = args.get("idempotency_key").and_then(|v| v.as_str()) {
        meta.insert("idempotency_key".into(), json!(k));
    }

    let body = json!({
        "op": "deliver",
        "scope": hex_encode(&scope),
        "meta": meta
    });
    let (seq, rh, idemp_hit) =
        append_record_locked(project_root, &agent_sk, &body, refs, vec![], false, false)?;

    let out = json!({
        "ok": true,
        "idempotent_hit": idemp_hit,
        "seq": format!("#{seq}"),
        "coord": hex_encode(&rh),
        "status": "closed"
    });
    Ok(vec![
        json!({ "type": "text", "text": serde_json::to_string_pretty(&out).unwrap() }),
    ])
}

/// Minimal zero-dependency RFC 4648 base64 encoder for MCP image blocks.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
