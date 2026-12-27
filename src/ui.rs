use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::crypto::{decode_hex32, hex_encode, random_hex16, StoredKey};
use crate::error::{DdpError, Result};
use crate::layer1::{
    blobs_dir_path, chain_db_path, get_blob_meta, get_head, get_meta, load_records_after,
    open_readonly, read_blob_verified, verify_delta_records_l1,
};
use crate::layer2::parse_body_op;
use crate::ops::{append_record_locked, keys_dir, load_role_key, verify_target_path_with_rules};

struct CachedGraphState {
    chain_id: Option<String>,
    head_seq: i64,
    head_hash: crate::crypto::Hash32,
    human_key_mode: &'static str,
    human_key_encrypted: bool,
    state: crate::layer2::StateView,
    nodes: Vec<Value>,
    json_bytes: Vec<u8>,
}

struct UiConfig {
    target_path: PathBuf,
    is_runtime: bool,
    read_only: bool,
    port: u16,
    csrf_token: String,
    rules_dir: Option<PathBuf>,
    graph_cache: Mutex<Option<CachedGraphState>>,
}

/// Start localhost-only live decision graph HTTP + SSE server with optional external rules directory.
pub(crate) fn serve_ui_with_rules(
    target: &Path,
    port: u16,
    force_read_only: bool,
    rules_dir: Option<&Path>,
) -> Result<()> {
    let is_runtime_dir = target.is_dir() && chain_db_path(target).is_file();
    let db_path = if is_runtime_dir {
        chain_db_path(target)
    } else {
        target.to_path_buf()
    };
    if !db_path.is_file() {
        return Err(DdpError::InvalidInput(format!(
            "database not found at {}",
            db_path.display()
        )));
    }
    // Check if offline bundle (export_mode IN ('full', 'slice')) -> strictly force read_only
    let conn = open_readonly(&db_path)?;
    let is_bundle = matches!(
        get_meta(&conn, "export_mode")?.as_deref(),
        Some("full") | Some("slice")
    );
    drop(conn);

    let effective_is_runtime = is_runtime_dir && !is_bundle;
    let effective_target = if is_bundle {
        db_path.clone()
    } else {
        target.to_path_buf()
    };
    let read_only = force_read_only || !effective_is_runtime || is_bundle;
    let csrf_token = random_hex16();

    let bind_addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&bind_addr)?;
    let actual_port = listener.local_addr()?.port();

    let cfg = Arc::new(UiConfig {
        target_path: effective_target,
        is_runtime: effective_is_runtime,
        read_only,
        port: actual_port,
        csrf_token,
        rules_dir: rules_dir.map(|p| p.to_path_buf()),
        graph_cache: Mutex::new(None),
    });

    eprintln!(
        "ddp ui listening on http://127.0.0.1:{actual_port} (mode: {})",
        if read_only { "read-only" } else { "runtime" }
    );

    const MAX_UI_CONCURRENT_CONNS: usize = 64;
    let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    struct ConnSlot(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for ConnSlot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
    for stream_res in listener.incoming() {
        let Ok(mut stream) = stream_res else { continue };
        if active_conns.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= MAX_UI_CONCURRENT_CONNS
        {
            active_conns.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            let _ = write_response(
                &mut stream,
                "503 Service Unavailable",
                "application/json",
                br#"{"error":"Too many concurrent connections"}"#,
            );
            continue;
        }
        let slot = ConnSlot(Arc::clone(&active_conns));
        let cfg_clone = Arc::clone(&cfg);
        std::thread::spawn(move || {
            let _slot = slot;
            let _ = handle_connection(stream, &cfg_clone);
        });
    }
    Ok(())
}

const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_COUNT: usize = 64;
const MAX_TOTAL_HEADER_BYTES: usize = 32 * 1024;

enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
    TimedOut,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(BoundedLine::TimedOut);
            }
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(
                String::from_utf8_lossy(&buf).into_owned(),
            ));
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                reader.consume(take);
                return Ok(BoundedLine::TooLong);
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            return Ok(BoundedLine::Line(
                String::from_utf8_lossy(&buf).into_owned(),
            ));
        }
        if buf.len() + chunk.len() > max_bytes {
            let len = chunk.len();
            reader.consume(len);
            return Ok(BoundedLine::TooLong);
        }
        buf.extend_from_slice(chunk);
        let len = chunk.len();
        reader.consume(len);
    }
}

fn handle_connection(mut stream: TcpStream, cfg: &UiConfig) -> Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let req_line = match read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? {
        BoundedLine::Eof => return Ok(()),
        BoundedLine::TooLong => {
            let _ = write_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"Request line too large",
            );
            return Ok(());
        }
        BoundedLine::TimedOut => {
            let _ = write_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain",
                b"Request timed out",
            );
            return Ok(());
        }
        BoundedLine::Line(l) => l,
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let path = parts[1];

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_count: usize = 0;
    let mut total_header_bytes: usize = req_line.len();
    loop {
        let line = match read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? {
            BoundedLine::Eof => {
                let _ = write_response(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain",
                    b"Incomplete HTTP headers",
                );
                return Ok(());
            }
            BoundedLine::TooLong => {
                let _ = write_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "text/plain",
                    b"Header line too large",
                );
                return Ok(());
            }
            BoundedLine::TimedOut => {
                let _ = write_response(
                    &mut stream,
                    "408 Request Timeout",
                    "text/plain",
                    b"Header read timed out",
                );
                return Ok(());
            }
            BoundedLine::Line(l) => l,
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        total_header_bytes += line.len();
        if header_count > MAX_HEADER_COUNT || total_header_bytes > MAX_TOTAL_HEADER_BYTES {
            let _ = write_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"Too many or oversized HTTP headers",
            );
            return Ok(());
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    // Mandatory Host whitelist check (Spec 05 §4)
    let host = headers.get("host").map(|s| s.as_str()).unwrap_or("");
    let allowed_hosts = [
        format!("127.0.0.1:{}", cfg.port),
        format!("localhost:{}", cfg.port),
        format!("[::1]:{}", cfg.port),
    ];
    if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
        write_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"Forbidden Host header",
        )?;
        return Ok(());
    }
    // Spec 05 §4: GET/SSE enforce same-origin whenever an Origin header is present
    if let Some(origin) = headers.get("origin") {
        let allowed_origins = [
            format!("http://127.0.0.1:{}", cfg.port),
            format!("http://localhost:{}", cfg.port),
            format!("http://[::1]:{}", cfg.port),
        ];
        if !allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin))
        {
            write_response_with_headers(
                &mut stream,
                "403 Forbidden",
                "text/plain",
                BLOB_SECURITY_HEADERS,
                b"Forbidden Origin header",
            )?;
            return Ok(());
        }
    }

    match (method, path) {
        ("GET", "/") => {
            let html = render_index_html(cfg);
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            )?;
        }
        ("GET", "/api/graph") => match build_graph_bytes_cached(cfg) {
            Ok(body) => {
                write_response(&mut stream, "200 OK", "application/json", &body)?;
            }
            Err(e) => {
                let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap();
                write_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "application/json",
                    &body,
                )?;
            }
        },
        ("GET", p) if p.starts_with("/api/blob/") => {
            let raw_hex = &p["/api/blob/".len()..];
            handle_blob_request(&mut stream, cfg, raw_hex)?;
        }
        ("GET", "/events") => {
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n",
            )?;
            stream.flush()?;
            let db_path = if cfg.is_runtime {
                chain_db_path(&cfg.target_path)
            } else {
                cfg.target_path.clone()
            };
            let mut last_seq: i64 = -1;
            let mut idle_ticks: u32 = 0;
            loop {
                let mut sent = false;
                if let Ok(conn) = open_readonly(&db_path) {
                    let head_seq_opt = get_meta(&conn, "head_seq")
                        .ok()
                        .flatten()
                        .and_then(|s| s.parse::<i64>().ok())
                        .or_else(|| get_head(&conn).ok().flatten().map(|(seq, _)| seq));
                    if let Some(seq) = head_seq_opt {
                        if seq != last_seq {
                            last_seq = seq;
                            if stream
                                .write_all(format!("data: {{\"head_seq\":{seq}}}\n\n").as_bytes())
                                .is_err()
                            {
                                break;
                            }
                            let _ = stream.flush();
                            sent = true;
                            idle_ticks = 0;
                        }
                    }
                }
                if !sent {
                    idle_ticks += 1;
                    if idle_ticks >= 10 {
                        idle_ticks = 0;
                        if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err()
                        {
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        ("POST", "/api/approve")
        | ("POST", "/api/approve/prepare")
        | ("POST", "/api/approve/apply-sig") => {
            let Some(req_json) =
                verify_mutation_csrf_and_read_json(&mut stream, &mut reader, &headers, cfg)?
            else {
                return Ok(());
            };
            if path == "/api/approve/prepare" {
                let scope = req_json.get("scope").and_then(|v| v.as_str());
                let decision = req_json
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let note = req_json
                    .get("note")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                match crate::ops::prepare_gate_approval(&cfg.target_path, scope, decision, note) {
                    Ok(prep) => write_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &serde_json::to_vec(&prep).unwrap(),
                    )?,
                    Err(e) => write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap(),
                    )?,
                }
            } else if path == "/api/approve/apply-sig" {
                let signed_res: std::result::Result<crate::ops::SignedApproval, _> =
                    serde_json::from_value(req_json);
                match signed_res {
                    Err(e) => write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &serde_json::to_vec(
                            &json!({ "error": format!("invalid signed approval JSON: {e}") }),
                        )
                        .unwrap(),
                    )?,
                    Ok(signed) => {
                        match crate::ops::apply_signed_approval(&cfg.target_path, &signed) {
                            Ok((seq, rh)) => write_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                &serde_json::to_vec(
                                    &json!({ "ok": true, "seq": seq, "coord": hex_encode(&rh) }),
                                )
                                .unwrap(),
                            )?,
                            Err(e) => write_response(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                &serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap(),
                            )?,
                        }
                    }
                }
            } else {
                let scope = req_json.get("scope").and_then(|v| v.as_str()).unwrap_or("");
                let decision = req_json
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let note = req_json
                    .get("note")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                let passphrase = req_json
                    .get("passphrase")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());

                let res = (|| -> Result<Value> {
                    if decision != "approved" && decision != "rejected" {
                        return Err(DdpError::InvalidInput(
                            "decision must be 'approved' or 'rejected'".into(),
                        ));
                    }
                    let mut meta = serde_json::Map::new();
                    meta.insert("gate_decision".into(), json!(decision));
                    if let Some(n) = note {
                        crate::path_safety::validate_bounded_string(n, 2000, "note")?;
                        meta.insert("note".into(), json!(n));
                    }
                    let human_sk = load_role_key(&cfg.target_path, "human", passphrase)?;
                    let body = json!({
                        "op": "deliver",
                        "scope": scope,
                        "meta": meta
                    });
                    let (seq, rh, _) = append_record_locked(
                        &cfg.target_path,
                        &human_sk,
                        &body,
                        vec![],
                        vec![],
                        false,
                        false,
                    )?;
                    Ok(json!({ "ok": true, "seq": seq, "coord": hex_encode(&rh) }))
                })();
                match res {
                    Ok(v) => write_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &serde_json::to_vec(&v).unwrap(),
                    )?,
                    Err(e) => {
                        let msg = e.to_string();
                        let lower = msg.to_ascii_lowercase();
                        let passphrase_required = lower.contains("passphrase required");
                        let wrong_passphrase = lower.contains("wrong passphrase");
                        let mut payload = json!({ "error": msg });
                        if passphrase_required {
                            payload["passphrase_required"] = Value::Bool(true);
                        }
                        if wrong_passphrase {
                            payload["wrong_passphrase"] = Value::Bool(true);
                        }
                        write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            &serde_json::to_vec(&payload).unwrap(),
                        )?;
                    }
                }
            }
        }
        _ => {
            write_response(&mut stream, "404 Not Found", "text/plain", b"Not Found")?;
        }
    }
    Ok(())
}

fn verify_mutation_csrf_and_read_json<R: BufRead>(
    stream: &mut TcpStream,
    reader: &mut R,
    headers: &HashMap<String, String>,
    cfg: &UiConfig,
) -> Result<Option<Value>> {
    if cfg.read_only || !cfg.is_runtime {
        write_response(
            stream,
            "403 Forbidden",
            "application/json",
            br#"{"error":"approvals disabled in read-only or offline bundle mode"}"#,
        )?;
        return Ok(None);
    }
    let origin = headers.get("origin").map(|s| s.as_str()).unwrap_or("");
    let allowed_origins = [
        format!("http://127.0.0.1:{}", cfg.port),
        format!("http://localhost:{}", cfg.port),
        format!("http://[::1]:{}", cfg.port),
    ];
    let sec_fetch = headers
        .get("sec-fetch-site")
        .map(|s| s.as_str())
        .unwrap_or("");
    let ctype = headers
        .get("content-type")
        .map(|s| s.as_str())
        .unwrap_or("");
    let token = headers.get("x-ddp-token").map(|s| s.as_str()).unwrap_or("");

    if !allowed_origins
        .iter()
        .any(|o| o.eq_ignore_ascii_case(origin))
        || sec_fetch != "same-origin"
        || !ctype.starts_with("application/json")
        || token != cfg.csrf_token
    {
        write_response(
            stream,
            "403 Forbidden",
            "application/json",
            br#"{"error":"CSRF policy check failed"}"#,
        )?;
        return Ok(None);
    }

    let content_len: usize = match headers.get("content-length") {
        None => 0,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if n <= 64 * 1024 => n,
            Ok(_) => {
                write_response(
                    stream,
                    "413 Payload Too Large",
                    "application/json",
                    br#"{"error":"Payload too large"}"#,
                )?;
                return Ok(None);
            }
            Err(_) => {
                write_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"Invalid Content-Length"}"#,
                )?;
                return Ok(None);
            }
        },
    };
    let mut body_buf = vec![0u8; content_len];
    reader.read_exact(&mut body_buf)?;
    match serde_json::from_slice(&body_buf) {
        Ok(val) => Ok(Some(val)),
        Err(_) => {
            write_response(
                stream,
                "400 Bad Request",
                "application/json",
                br#"{"error":"Invalid JSON body"}"#,
            )?;
            Ok(None)
        }
    }
}

const MAX_BLOB_TEXT_PREVIEW_BYTES: usize = 2 * 1024 * 1024;
const MAX_BLOB_IMAGE_PREVIEW_BYTES: usize = 5 * 1024 * 1024;
const BLOB_SECURITY_HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("Content-Security-Policy", "default-src 'none'; sandbox"),
];

fn is_human_key_encrypted(target: &Path, is_runtime: bool, read_only: bool) -> bool {
    if read_only || !is_runtime {
        return false;
    }
    let path = keys_dir(target).join("human.key");
    let Ok(data) = std::fs::read(&path) else {
        return false;
    };
    let Ok(stored) = serde_json::from_slice::<StoredKey>(&data) else {
        return false;
    };
    matches!(stored, StoredKey::Encrypted { .. })
}

fn sniff_raster_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xFF\xD8\xFF") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn looks_like_markup_or_script(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let lower_prefix: String = trimmed
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    lower_prefix.starts_with("<!doctype html")
        || lower_prefix.starts_with("<html")
        || lower_prefix.starts_with("<svg")
        || lower_prefix.starts_with("<?xml")
        || lower_prefix.starts_with("<script")
}

fn sniff_safe_content_type(bytes: &[u8]) -> (&'static str, bool) {
    if let Some(img_mime) = sniff_raster_image_mime(bytes) {
        return (img_mime, true);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if !looks_like_markup_or_script(text) && serde_json::from_str::<Value>(text).is_ok() {
            return ("application/json", false);
        }
        return ("text/plain; charset=utf-8", false);
    }
    ("application/octet-stream", false)
}

fn truncate_utf8_bytes(bytes: &[u8], max_bytes: usize) -> &[u8] {
    if bytes.len() <= max_bytes {
        return bytes;
    }
    let mut end = max_bytes;
    while end > 0 && std::str::from_utf8(&bytes[..end]).is_err() {
        end -= 1;
    }
    &bytes[..end]
}

fn handle_blob_request(stream: &mut TcpStream, cfg: &UiConfig, raw_hex: &str) -> Result<()> {
    // Strictly require exactly 64 lowercase ASCII hex characters (no traversal, slashes, uppercase, or query params)
    let hash = match decode_hex32(raw_hex) {
        Ok(h) => h,
        Err(_) => {
            write_response_with_headers(
                stream,
                "400 Bad Request",
                "application/json",
                BLOB_SECURITY_HEADERS,
                br#"{"error":"invalid sha256 blob hash: expected 64 lowercase hex characters"}"#,
            )?;
            return Ok(());
        }
    };

    let db_path = if cfg.is_runtime {
        chain_db_path(&cfg.target_path)
    } else {
        cfg.target_path.clone()
    };
    let blobs_dir = if cfg.is_runtime {
        Some(blobs_dir_path(&cfg.target_path))
    } else {
        None
    };

    let conn = match open_readonly(&db_path) {
        Ok(c) => c,
        Err(e) => {
            let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap();
            write_response_with_headers(
                stream,
                "500 Internal Server Error",
                "application/json",
                BLOB_SECURITY_HEADERS,
                &body,
            )?;
            return Ok(());
        }
    };

    let meta = match get_blob_meta(&conn, &hash) {
        Ok(Some(m)) => m,
        Ok(None) => {
            write_response_with_headers(
                stream,
                "404 Not Found",
                "application/json",
                BLOB_SECURITY_HEADERS,
                br#"{"error":"blob not found"}"#,
            )?;
            return Ok(());
        }
        Err(e) => {
            let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap();
            write_response_with_headers(
                stream,
                "500 Internal Server Error",
                "application/json",
                BLOB_SECURITY_HEADERS,
                &body,
            )?;
            return Ok(());
        }
    };

    if meta.size as usize > MAX_BLOB_IMAGE_PREVIEW_BYTES {
        let body = serde_json::to_vec(&json!({
            "error": "blob exceeds maximum preview size",
            "size": meta.size,
            "max_image_bytes": MAX_BLOB_IMAGE_PREVIEW_BYTES,
            "max_text_bytes": MAX_BLOB_TEXT_PREVIEW_BYTES,
        }))
        .unwrap();
        write_response_with_headers(
            stream,
            "413 Payload Too Large",
            "application/json",
            BLOB_SECURITY_HEADERS,
            &body,
        )?;
        return Ok(());
    }

    let bytes = match read_blob_verified(&conn, blobs_dir.as_deref(), &hash) {
        Ok(b) => b,
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.contains("No such file")
                || msg.contains("not found")
                || msg.contains("missing blob")
                || msg.contains("forbidden in offline bundle mode")
                || msg.contains("external")
            {
                "404 Not Found"
            } else {
                "500 Internal Server Error"
            };
            let body = serde_json::to_vec(&json!({ "error": msg })).unwrap();
            write_response_with_headers(
                stream,
                status,
                "application/json",
                BLOB_SECURITY_HEADERS,
                &body,
            )?;
            return Ok(());
        }
    };

    let (ctype, is_image) = sniff_safe_content_type(&bytes);
    if is_image {
        if bytes.len() > MAX_BLOB_IMAGE_PREVIEW_BYTES {
            let body = serde_json::to_vec(&json!({
                "error": "image exceeds maximum preview size",
                "size": bytes.len(),
                "max_bytes": MAX_BLOB_IMAGE_PREVIEW_BYTES,
            }))
            .unwrap();
            write_response_with_headers(
                stream,
                "413 Payload Too Large",
                "application/json",
                BLOB_SECURITY_HEADERS,
                &body,
            )?;
            return Ok(());
        }
        write_response_with_headers(stream, "200 OK", ctype, BLOB_SECURITY_HEADERS, &bytes)?;
        return Ok(());
    }

    // Non-image binary blobs over 2 MiB return 413
    if ctype == "application/octet-stream" && bytes.len() > MAX_BLOB_TEXT_PREVIEW_BYTES {
        let body = serde_json::to_vec(&json!({
            "error": "binary blob exceeds maximum preview size",
            "size": bytes.len(),
            "max_bytes": MAX_BLOB_TEXT_PREVIEW_BYTES,
        }))
        .unwrap();
        write_response_with_headers(
            stream,
            "413 Payload Too Large",
            "application/json",
            BLOB_SECURITY_HEADERS,
            &body,
        )?;
        return Ok(());
    }

    // Text / JSON blobs over 2 MiB are safely truncated on a UTF-8 boundary with metadata headers
    if bytes.len() > MAX_BLOB_TEXT_PREVIEW_BYTES {
        let orig_len = bytes.len().to_string();
        let sliced = truncate_utf8_bytes(&bytes, MAX_BLOB_TEXT_PREVIEW_BYTES);
        let extra = [
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", "default-src 'none'; sandbox"),
            ("X-DDP-Truncated", "true"),
            ("X-DDP-Original-Size", orig_len.as_str()),
        ];
        write_response_with_headers(
            stream,
            "200 OK",
            "text/plain; charset=utf-8",
            &extra,
            sliced,
        )?;
        return Ok(());
    }

    write_response_with_headers(stream, "200 OK", ctype, BLOB_SECURITY_HEADERS, &bytes)?;
    Ok(())
}

fn build_graph_node(
    rec: &crate::layer1::RecordRow,
    state: &crate::layer2::StateView,
    conn: &rusqlite::Connection,
    blobs_dir: Option<&Path>,
) -> Result<Value> {
    let body_bytes = read_blob_verified(conn, blobs_dir, &rec.body)?;
    let (body_val, _) = parse_body_op(&body_bytes)?;
    let op = body_val.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let scope = body_val.get("scope").and_then(|v| v.as_str());
    let item_hash = body_val
        .get("item")
        .and_then(|i| i.get("hash"))
        .and_then(|v| v.as_str());
    let role = state
        .role_of(&rec.writer)
        .map(|r| r.as_str())
        .unwrap_or("unknown");
    let writer_label = state.label_of(&rec.writer);
    let env_profile = state.env_of(&rec.writer).map(|e| e.profile.as_str());
    Ok(json!({
        "seq": rec.seq,
        "hash": hex_encode(&rec.record_hash),
        "body_hash": hex_encode(&rec.body),
        "item_hash": item_hash,
        "scope": scope,
        "op": op,
        "writer": hex_encode(&rec.writer),
        "writer_role": role,
        "writer_label": writer_label,
        "env_profile": env_profile,
        "refs": rec.refs.iter().map(|h| state.hash_to_seq.get(h).copied().unwrap_or(0)).collect::<Vec<_>>(),
        "body": body_val
    }))
}

fn build_graph_bytes_cached(cfg: &UiConfig) -> Result<Vec<u8>> {
    let db_path = if cfg.is_runtime {
        chain_db_path(&cfg.target_path)
    } else {
        cfg.target_path.clone()
    };
    let blobs_dir = if cfg.is_runtime {
        Some(blobs_dir_path(&cfg.target_path))
    } else {
        None
    };
    let conn = open_readonly(&db_path)?;
    let head_opt = get_head(&conn)?;
    let chain_id = get_meta(&conn, "chain_id")?;
    let human_key_mode = if cfg.read_only || !cfg.is_runtime {
        "read-only"
    } else {
        crate::ops::detect_human_key_mode(&cfg.target_path)
    };
    let human_key_encrypted =
        is_human_key_encrypted(&cfg.target_path, cfg.is_runtime, cfg.read_only);

    // Fast path: exact hit or runtime monotonic forward delta
    if let Some((db_seq, db_hash)) = head_opt {
        if let Ok(mut guard) = cfg.graph_cache.lock() {
            if let Some(cached) = guard.as_mut() {
                if cached.chain_id == chain_id
                    && cached.head_seq == db_seq
                    && cached.head_hash == db_hash
                    && cached.human_key_mode == human_key_mode
                    && cached.human_key_encrypted == human_key_encrypted
                {
                    return Ok(cached.json_bytes.clone());
                }
                if cfg.is_runtime && cached.chain_id == chain_id && db_seq > cached.head_seq {
                    let delta = load_records_after(&conn, cached.head_seq)?;
                    let reg = crate::ops::project_registry_with_extra(
                        Some(&cfg.target_path),
                        cfg.rules_dir.as_deref(),
                    );
                    if !delta.is_empty()
                        && verify_delta_records_l1(cached.head_seq + 1, cached.head_hash, &delta)
                            .is_ok()
                        && delta.last().map(|r| (r.seq, r.record_hash)) == Some((db_seq, db_hash))
                        && crate::layer3::replay_records_into_state(
                            &mut cached.state,
                            &delta,
                            &conn,
                            blobs_dir.as_deref(),
                            &reg,
                            chain_id.as_deref(),
                        )
                        .is_ok()
                    {
                        let mut ok_nodes = true;
                        let mut new_nodes = Vec::with_capacity(delta.len());
                        for rec in &delta {
                            match build_graph_node(rec, &cached.state, &conn, blobs_dir.as_deref())
                            {
                                Ok(n) => new_nodes.push(n),
                                Err(_) => {
                                    ok_nodes = false;
                                    break;
                                }
                            }
                        }
                        if ok_nodes {
                            cached.nodes.extend(new_nodes);
                            cached.head_seq = db_seq;
                            cached.head_hash = db_hash;
                            cached.human_key_mode = human_key_mode;
                            cached.human_key_encrypted = human_key_encrypted;
                            let payload = json!({
                                "verified": true,
                                "read_only": cfg.read_only,
                                "export_mode": "runtime",
                                "head_seq": db_seq,
                                "slice_targets": Vec::<String>::new(),
                                "human_key_mode": human_key_mode,
                                "human_key_encrypted": human_key_encrypted,
                                "chain_id": cached.state.bootstrap.as_ref().map(|b| b.chain_id.clone()),
                                "nodes": cached.nodes,
                                "spine": Vec::<Value>::new(),
                                "gates": cached.state.gates()
                            });
                            cached.json_bytes = serde_json::to_vec(&payload).unwrap();
                            return Ok(cached.json_bytes.clone());
                        }
                    }
                    // Delta failed: drop cache and fall through to full verified rebuild
                    *guard = None;
                }
            }
        }
    }

    // Cold path: full L1 + L2 + L3 verification
    let (state, records, _) =
        verify_target_path_with_rules(&cfg.target_path, None, None, cfg.rules_dir.as_deref())?;
    let mut nodes = Vec::with_capacity(records.len());
    for rec in &records {
        nodes.push(build_graph_node(rec, &state, &conn, blobs_dir.as_deref())?);
    }
    let export_mode = get_meta(&conn, "export_mode")?.unwrap_or_else(|| "runtime".into());
    let head_seq = get_meta(&conn, "head_seq")?
        .and_then(|s| s.parse::<i64>().ok())
        .or_else(|| records.last().map(|r| r.seq))
        .unwrap_or(0);
    let spine_rows = crate::layer1::load_all_spine(&conn)?;
    let spine_json: Vec<Value> = spine_rows
        .iter()
        .map(|s| {
            json!({
                "seq": s.seq,
                "hash": hex_encode(&s.record_hash),
                "prev": hex_encode(&s.prev)
            })
        })
        .collect();
    let slice_targets: Vec<String> = get_meta(&conn, "targets")?
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default();

    let payload = json!({
        "verified": true,
        "read_only": cfg.read_only,
        "export_mode": export_mode,
        "head_seq": head_seq,
        "slice_targets": slice_targets,
        "human_key_mode": human_key_mode,
        "human_key_encrypted": human_key_encrypted,
        "chain_id": state.bootstrap.as_ref().map(|b| b.chain_id.clone()),
        "nodes": nodes,
        "spine": spine_json,
        "gates": state.gates()
    });
    let json_bytes = serde_json::to_vec(&payload).unwrap();
    if let Some((db_seq, db_hash)) = head_opt {
        if let Ok(mut guard) = cfg.graph_cache.lock() {
            *guard = Some(CachedGraphState {
                chain_id,
                head_seq: db_seq,
                head_hash: db_hash,
                human_key_mode,
                human_key_encrypted,
                state,
                nodes,
                json_bytes: json_bytes.clone(),
            });
        }
    }
    Ok(json_bytes)
}

fn write_response(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) -> Result<()> {
    write_response_with_headers(stream, status, ctype, &[], body)
}

fn write_response_with_headers(
    stream: &mut TcpStream,
    status: &str,
    ctype: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<()> {
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str("Connection: close\r\n\r\n");
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn render_index_html(cfg: &UiConfig) -> String {
    let token_js = if cfg.read_only {
        String::new()
    } else {
        cfg.csrf_token.clone()
    };
    include_str!("../assets/ui.html").replace("__DDP_CSRF_TOKEN__", &token_js)
}
