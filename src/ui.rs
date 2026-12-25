use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::crypto::{decode_hex32, hex_encode, random_hex16, StoredKey};
use crate::error::{DdpError, Result};
use crate::layer1::{
    blobs_dir_path, chain_db_path, get_blob_meta, get_head, get_meta, open_readonly,
    read_blob_verified,
};
use crate::layer2::parse_body_op;
use crate::ops::{append_record_locked, keys_dir, load_role_key, verify_target_path};

struct UiConfig {
    target_path: PathBuf,
    is_runtime: bool,
    read_only: bool,
    port: u16,
    csrf_token: String,
}

/// Start localhost-only live decision graph HTTP + SSE server per Spec 05 §4.
pub fn serve_ui(target: &Path, port: u16, force_read_only: bool) -> Result<()> {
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
    // Check if offline bundle (export_mode == 'full') -> strictly force read_only
    let conn = open_readonly(&db_path)?;
    let is_bundle = get_meta(&conn, "export_mode")?.as_deref() == Some("full");
    drop(conn);

    let read_only = force_read_only || !is_runtime_dir || is_bundle;
    let csrf_token = random_hex16();

    let cfg = Arc::new(UiConfig {
        target_path: target.to_path_buf(),
        is_runtime: is_runtime_dir,
        read_only,
        port,
        csrf_token,
    });

    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr)?;
    eprintln!(
        "ddp ui listening on http://{addr} (mode: {})",
        if read_only { "read-only" } else { "runtime" }
    );

    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else { continue };
        let cfg_clone = Arc::clone(&cfg);
        std::thread::spawn(move || {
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
            return Ok(BoundedLine::Line(String::from_utf8_lossy(&buf).into_owned()));
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                reader.consume(take);
                return Ok(BoundedLine::TooLong);
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            return Ok(BoundedLine::Line(String::from_utf8_lossy(&buf).into_owned()));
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
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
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
        if !allowed_origins.iter().any(|o| o.eq_ignore_ascii_case(origin)) {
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
            write_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes())?;
        }
        ("GET", "/api/graph") => {
            match build_graph_json(&cfg.target_path, cfg.is_runtime, cfg.read_only) {
                Ok(v) => {
                    let body = serde_json::to_vec(&v).unwrap();
                    write_response(&mut stream, "200 OK", "application/json", &body)?;
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "error": e.to_string() })).unwrap();
                    write_response(&mut stream, "500 Internal Server Error", "application/json", &body)?;
                }
            }
        }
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
                    if let Ok(Some((seq, _))) = get_head(&conn) {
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
                        if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        ("POST", "/api/approve") => {
            if cfg.read_only || !cfg.is_runtime {
                write_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json",
                    br#"{"error":"approvals disabled in read-only or offline bundle mode"}"#,
                )?;
                return Ok(());
            }
            // Enforce Origin, Sec-Fetch-Site, Content-Type, and in-memory CSRF token (Spec 05 §4)
            let origin = headers.get("origin").map(|s| s.as_str()).unwrap_or("");
            let allowed_origins = [
                format!("http://127.0.0.1:{}", cfg.port),
                format!("http://localhost:{}", cfg.port),
                format!("http://[::1]:{}", cfg.port),
            ];
            let sec_fetch = headers.get("sec-fetch-site").map(|s| s.as_str()).unwrap_or("");
            let ctype = headers.get("content-type").map(|s| s.as_str()).unwrap_or("");
            let token = headers.get("x-ddp-token").map(|s| s.as_str()).unwrap_or("");

            if !allowed_origins.iter().any(|o| o.eq_ignore_ascii_case(origin))
                || sec_fetch != "same-origin"
                || !ctype.starts_with("application/json")
                || token != cfg.csrf_token
            {
                write_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json",
                    br#"{"error":"CSRF policy check failed"}"#,
                )?;
                return Ok(());
            }

            let content_len: usize = match headers.get("content-length") {
                None => 0,
                Some(s) => match s.parse::<usize>() {
                    Ok(n) if n <= 64 * 1024 => n,
                    Ok(_) => {
                        write_response(
                            &mut stream,
                            "413 Payload Too Large",
                            "application/json",
                            br#"{"error":"Payload too large"}"#,
                        )?;
                        return Ok(());
                    }
                    Err(_) => {
                        write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            br#"{"error":"Invalid Content-Length"}"#,
                        )?;
                        return Ok(());
                    }
                },
            };
            let mut body_buf = vec![0u8; content_len];
            reader.read_exact(&mut body_buf)?;
            let req_json: Value = serde_json::from_slice(&body_buf).unwrap_or(Value::Null);
            let scope = req_json.get("scope").and_then(|v| v.as_str()).unwrap_or("");
            let decision = req_json.get("decision").and_then(|v| v.as_str()).unwrap_or("");
            let passphrase = req_json
                .get("passphrase")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());

            let res = (|| -> Result<Value> {
                let human_sk = load_role_key(&cfg.target_path, "human", passphrase)?;
                let body = json!({
                    "op": "deliver",
                    "scope": scope,
                    "meta": { "gate_decision": decision }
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
                    let status = "400 Bad Request";
                    let mut payload = json!({ "error": msg });
                    if passphrase_required {
                        payload["passphrase_required"] = Value::Bool(true);
                    }
                    if wrong_passphrase {
                        payload["wrong_passphrase"] = Value::Bool(true);
                    }
                    write_response(
                        &mut stream,
                        status,
                        "application/json",
                        &serde_json::to_vec(&payload).unwrap(),
                    )?;
                }
            }
        }
        _ => {
            write_response(&mut stream, "404 Not Found", "text/plain", b"Not Found")?;
        }
    }
    Ok(())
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
    let lower_prefix: String = trimmed.chars().take(64).collect::<String>().to_ascii_lowercase();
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
        if !looks_like_markup_or_script(text)
            && serde_json::from_str::<Value>(text).is_ok()
        {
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

fn build_graph_json(target: &Path, is_runtime: bool, read_only: bool) -> Result<Value> {
    let (state, records, _) = verify_target_path(target, None, None)?;
    let db_path = if target.is_dir() {
        chain_db_path(target)
    } else {
        target.to_path_buf()
    };
    let blobs_dir = if target.is_dir() {
        Some(blobs_dir_path(target))
    } else {
        None
    };
    let conn = open_readonly(&db_path)?;

    let mut nodes = Vec::with_capacity(records.len());
    for rec in &records {
        let body_bytes = read_blob_verified(&conn, blobs_dir.as_deref(), &rec.body)?;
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
        nodes.push(json!({
            "seq": rec.seq,
            "hash": hex_encode(&rec.record_hash),
            "body_hash": hex_encode(&rec.body),
            "item_hash": item_hash,
            "scope": scope,
            "op": op,
            "writer_role": role,
            "refs": rec.refs.iter().map(|h| state.hash_to_seq.get(h).copied().unwrap_or(0)).collect::<Vec<_>>(),
            "body": body_val
        }));
    }

    Ok(json!({
        "read_only": read_only,
        "human_key_encrypted": is_human_key_encrypted(target, is_runtime, read_only),
        "chain_id": state.bootstrap.as_ref().map(|b| b.chain_id.clone()),
        "nodes": nodes,
        "gates": state.gates()
    }))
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
    format!(
        r##"<!doctype html>
<html><head><meta charset="utf-8"><title>DDP v2 Live Decision Graph</title>
<style>
*{{box-sizing:border-box}}
body{{font-family:system-ui,-apple-system,sans-serif;margin:0;background:#0f172a;color:#e2e8f0;display:flex;flex-direction:column;height:100vh}}
header{{display:flex;align-items:center;justify-content:space-between;padding:10px 16px;background:#0b1120;border-bottom:1px solid #334155;gap:12px}}
header h2{{margin:0;font-size:16px;font-weight:600}}
.hdr-meta{{display:flex;align-items:center;gap:8px;font-size:12px;color:#94a3b8}}
.pill{{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;background:#1e293b;color:#cbd5e1;border:1px solid #334155}}
.pill.ro{{background:#3f1d1d;color:#fca5a5;border-color:#7f1d1d}}
.pill.rw{{background:#052e16;color:#86efac;border-color:#166534}}
.pill.enc{{background:#451a03;color:#fcd34d;border-color:#92400e}}
#main{{display:flex;flex:1;min-height:0}}
#left{{width:54%;display:flex;flex-direction:column;border-right:1px solid #334155;min-height:0}}
#right{{width:46%;overflow:auto;padding:14px 16px;min-height:0}}
#gates{{padding:8px 12px 0 12px}}
#dagWrap{{flex:0 0 46%;overflow:auto;margin:8px 12px;background:#020617;border:1px solid #334155;border-radius:8px;position:relative}}
#dagSvg{{display:block;min-width:100%;min-height:100%}}
.dag-edge{{fill:none;stroke:#475569;stroke-width:1.6;opacity:0.75;transition:opacity 0.15s,stroke 0.15s,stroke-width 0.15s}}
.dag-edge.in{{stroke:#38bdf8;stroke-width:2.6;opacity:1}}
.dag-edge.out{{stroke:#f59e0b;stroke-width:2.6;opacity:1}}
.dag-edge.dim{{opacity:0.15}}
.dag-node{{cursor:pointer}}
.dag-node rect{{stroke-width:1.6;transition:stroke 0.15s,opacity 0.15s}}
.dag-node.sel rect{{stroke:#f8fafc;stroke-width:2.6}}
.dag-node.hl-in rect{{stroke:#38bdf8;stroke-width:2.2}}
.dag-node.hl-out rect{{stroke:#f59e0b;stroke-width:2.2}}
.dag-node.dim{{opacity:0.25}}
.dag-node text{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;fill:#f8fafc;pointer-events:none}}
.dag-node .sub{{font-size:10px;fill:#cbd5e1}}
.legend{{display:flex;flex-wrap:wrap;gap:8px;padding:0 12px 6px 12px;font-size:11px;color:#94a3b8}}
.legend span{{display:inline-flex;align-items:center;gap:4px}}
.dot{{width:9px;height:9px;border-radius:2px;display:inline-block}}
#nodes{{flex:1;overflow:auto;padding:4px 12px 12px 12px}}
.node{{padding:8px 10px;margin:6px 0;border-radius:8px;background:#1e293b;cursor:pointer;border:1px solid #334155;font-size:13px}}
.node.hl{{border-color:#38bdf8;background:#0c4a6e}}
.node.hl-out{{border-color:#f59e0b;background:#451a03}}
.node.sel{{border-color:#f8fafc;background:#1e3a5f}}
.node-row{{display:flex;align-items:center;justify-content:space-between;gap:8px}}
.node-actions{{display:flex;gap:4px;flex-shrink:0}}
.badge{{display:inline-block;padding:2px 6px;border-radius:4px;font-size:11px;margin-right:6px;background:#334155;color:#e2e8f0}}
.badge.gate-pending{{background:#b45309;color:#fef3c7}}
.badge.gate-approved{{background:#15803d;color:#dcfce7}}
.badge.gate-rejected{{background:#b91c1c;color:#fee2e2}}
.tabs{{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;border-bottom:1px solid #334155;padding-bottom:8px}}
.tab-group{{display:flex;gap:6px}}
button{{padding:5px 10px;border-radius:6px;border:1px solid #334155;background:#1e293b;color:#e2e8f0;cursor:pointer;font-size:12px}}
button:hover{{background:#334155}}
button.active{{background:#0284c7;border-color:#38bdf8;color:#fff}}
button.approve{{background:#16a34a;border-color:#22c55e;color:#fff}}
button.reject{{background:#dc2626;border-color:#ef4444;color:#fff}}
button.mini{{padding:2px 6px;font-size:11px}}
.ab-chips{{display:flex;align-items:center;gap:6px;font-size:11px;color:#cbd5e1}}
pre{{background:#020617;padding:10px;border-radius:8px;overflow:auto;font-size:12px;border:1px solid #1e293b;white-space:pre-wrap;word-break:break-word}}
.preview-box{{margin-top:10px;padding:10px;background:#020617;border:1px solid #334155;border-radius:8px}}
.preview-box img{{max-width:100%;max-height:360px;border-radius:4px;display:block;margin-top:6px;background:#0f172a}}
.trunc-warn{{color:#fcd34d;background:#451a03;border:1px solid #92400e;padding:4px 8px;border-radius:4px;font-size:11px;margin-bottom:6px}}
table.diff{{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}}
table.diff th,table.diff td{{border:1px solid #334155;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}
table.diff th{{background:#1e293b;color:#f8fafc;position:sticky;top:0}}
tr.diff-added td{{background:#052e16;color:#bbf7d0}}
tr.diff-removed td{{background:#450a0a;color:#fecaca}}
tr.diff-changed td{{background:#422006;color:#fef08a}}
tr.diff-same td{{color:#94a3b8}}
.hidden{{display:none !important}}
.modal-backdrop{{position:fixed;inset:0;background:rgba(2,6,23,0.75);display:flex;align-items:center;justify-content:center;z-index:1000}}
.modal-card{{background:#1e293b;border:1px solid #475569;border-radius:10px;padding:18px;width:360px;max-width:92vw;box-shadow:0 20px 50px rgba(0,0,0,0.5)}}
.modal-card h3{{margin:0 0 8px 0;font-size:15px}}
.modal-card p{{margin:0 0 10px 0;font-size:12px;color:#cbd5e1}}
.modal-card input[type=password]{{width:100%;padding:8px 10px;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#f8fafc;font-size:13px;margin-bottom:10px}}
.modal-err{{color:#fca5a5;font-size:12px;margin-bottom:8px;min-height:16px}}
.modal-actions{{display:flex;justify-content:flex-end;gap:8px}}
</style></head>
<body>
<header>
  <h2>DDP v2 Decision DAG</h2>
  <div class="hdr-meta">
    <span id="chainIdBadge" class="pill">chain: ...</span>
    <span id="modeBadge" class="pill">mode: ...</span>
    <span id="encBadge" class="pill enc hidden">Encrypted human.key</span>
  </div>
</header>
<div id="main">
  <div id="left">
    <div id="gates"></div>
    <div id="dagWrap">
      <svg id="dagSvg" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Causal Decision DAG"></svg>
    </div>
    <div class="legend">
      <span><i class="dot" style="background:#d97706"></i>Open Gate</span>
      <span><i class="dot" style="background:#16a34a"></i>Approved</span>
      <span><i class="dot" style="background:#dc2626"></i>Rejected</span>
      <span><i class="dot" style="background:#2563eb"></i>submit</span>
      <span><i class="dot" style="background:#7c3aed"></i>register</span>
      <span><i class="dot" style="background:#0d9488"></i>deliver</span>
      <span>| Edge click highlight: <b style="color:#38bdf8">incoming</b> / <b style="color:#f59e0b">outgoing</b></span>
    </div>
    <div id="nodes"></div>
  </div>
  <div id="right">
    <div class="tabs">
      <div class="tab-group">
        <button id="tabInspector" class="active">Inspector</button>
        <button id="tabDiff">Compare A/B</button>
      </div>
      <div class="ab-chips">
        <span id="chipA" class="pill">A: -</span>
        <span id="chipB" class="pill">B: -</span>
        <button id="btnClearAB" class="mini">Clear</button>
      </div>
    </div>
    <div id="inspectorPane">
      <div id="inspectorActions" style="margin-bottom:8px"></div>
      <pre id="detail">Select a node in the SVG DAG or list to inspect, preview blobs, and highlight causal edges.</pre>
      <div id="blobPreview"></div>
    </div>
    <div id="diffPane" class="hidden">
      <div id="diffSummary" style="font-size:12px;color:#cbd5e1;margin-bottom:6px">Select Node A and Node B using the "A" / "B" buttons on cards or inside the Inspector.</div>
      <div id="diffContent"></div>
    </div>
  </div>
</div>

<div id="passModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="passModalTitle">
  <div class="modal-card">
    <h3 id="passModalTitle">Unlock human.key</h3>
    <p id="passModalDesc">Enter the passphrase to sign this gate decision. It is never stored in browser storage.</p>
    <div id="passError" class="modal-err"></div>
    <input id="passInput" type="password" autocomplete="off" placeholder="Passphrase for human.key">
    <div class="modal-actions">
      <button id="passCancel">Cancel</button>
      <button id="passConfirm" class="approve">Sign &amp; Submit</button>
    </div>
  </div>
</div>

<script>
const TOKEN = "{token_js}";
const SVG_NS = 'http://www.w3.org/2000/svg';
let DATA = null;
let SELECTED_SEQ = null;
let DIFF_A = null;
let DIFF_B = null;
let PENDING_DECISION = null;
let ACTIVE_TAB = 'inspector';

async function load() {{
  const r = await fetch('/api/graph');
  DATA = await r.json();
  updateHeaderBadges();
  render();
  if (SELECTED_SEQ !== null) {{
    const n = (DATA.nodes || []).find(x => x.seq === SELECTED_SEQ);
    if (n) showInspector(n);
  }}
  if (ACTIVE_TAB === 'diff') renderDiff();
}}

function updateHeaderBadges() {{
  if (!DATA) return;
  document.getElementById('chainIdBadge').textContent = `chain: ${{DATA.chain_id || 'unknown'}}`;
  const mb = document.getElementById('modeBadge');
  mb.textContent = DATA.read_only ? 'mode: read-only' : 'mode: runtime';
  mb.className = 'pill ' + (DATA.read_only ? 'ro' : 'rw');
  const eb = document.getElementById('encBadge');
  eb.classList.toggle('hidden', !DATA.human_key_encrypted);
}}

function makeBadge(text, extraClass) {{
  const s = document.createElement('span');
  s.className = 'badge' + (extraClass ? ' ' + extraClass : '');
  s.textContent = text;
  return s;
}}

function svgEl(tag, attrs = {{}}) {{
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {{
    el.setAttribute(k, String(v));
  }}
  return el;
}}

function gateStatusMap() {{
  const m = new Map();
  for (const g of (DATA && DATA.gates) || []) {{
    m.set(g.seq, g.status);
  }}
  return m;
}}

function nodeColors(n, gMap) {{
  const gs = gMap.get(n.seq);
  if (gs === 'pending') return {{ fill: '#78350f', stroke: '#f59e0b' }};
  if (gs === 'approved') return {{ fill: '#14532d', stroke: '#22c55e' }};
  if (gs === 'rejected') return {{ fill: '#7f1d1d', stroke: '#ef4444' }};
  if (n.body && n.body.meta && n.body.meta.gate_decision === 'approved') {{
    return {{ fill: '#14532d', stroke: '#22c55e' }};
  }}
  if (n.body && n.body.meta && n.body.meta.gate_decision === 'rejected') {{
    return {{ fill: '#7f1d1d', stroke: '#ef4444' }};
  }}
  if (n.op === 'submit') return {{ fill: '#1e3a8a', stroke: '#3b82f6' }};
  if (n.op === 'register') return {{ fill: '#4c1d95', stroke: '#8b5cf6' }};
  if (n.op === 'deliver') return {{ fill: '#134e4a', stroke: '#14b8a6' }};
  return {{ fill: '#1e293b', stroke: '#64748b' }};
}}

function nodeLabel(n) {{
  if (n.body && n.body.item && n.body.item.name) return String(n.body.item.name);
  if (n.body && n.body.meta && n.body.meta.instructions) return String(n.body.meta.instructions);
  if (n.body && n.body.meta && n.body.meta.gate_decision) return `gate: ${{n.body.meta.gate_decision}}`;
  return String(n.op || '');
}}

function computeAncestorsAndDescendants(seq) {{
  const incoming = new Set();
  const outgoing = new Set();
  if (seq === null || !DATA) return {{ incoming, outgoing }};
  const nodes = DATA.nodes || [];
  const bySeq = new Map(nodes.map(x => [x.seq, x]));
  const children = new Map();
  for (const x of nodes) children.set(x.seq, []);
  for (const x of nodes) {{
    for (const r of x.refs || []) {{
      if (children.has(r)) children.get(r).push(x.seq);
    }}
  }}
  const stackIn = [seq];
  while (stackIn.length) {{
    const cur = bySeq.get(stackIn.pop());
    if (!cur) continue;
    for (const r of cur.refs || []) {{
      if (!incoming.has(r)) {{ incoming.add(r); stackIn.push(r); }}
    }}
  }}
  const stackOut = [seq];
  while (stackOut.length) {{
    const curSeq = stackOut.pop();
    for (const c of children.get(curSeq) || []) {{
      if (!outgoing.has(c)) {{ outgoing.add(c); stackOut.push(c); }}
    }}
  }}
  return {{ incoming, outgoing }};
}}

function renderDagSvg(hlInfo) {{
  const svg = document.getElementById('dagSvg');
  svg.replaceChildren();
  const nodes = (DATA && DATA.nodes) || [];
  if (!nodes.length) return;

  const bySeq = new Map(nodes.map(n => [n.seq, n]));
  const depth = new Map();
  const sorted = [...nodes].sort((a, b) => a.seq - b.seq);
  for (const n of sorted) {{
    let d = 0;
    for (const r of n.refs || []) {{
      if (depth.has(r)) d = Math.max(d, depth.get(r) + 1);
    }}
    depth.set(n.seq, d);
  }}
  const cols = new Map();
  for (const n of sorted) {{
    const d = depth.get(n.seq) || 0;
    if (!cols.has(d)) cols.set(d, []);
    cols.get(d).push(n);
  }}

  const nodeW = 148;
  const nodeH = 44;
  const colGap = 54;
  const rowGap = 20;
  const padX = 24;
  const padY = 24;

  const maxDepth = Math.max(0, ...cols.keys());
  let maxRows = 1;
  for (const list of cols.values()) maxRows = Math.max(maxRows, list.length);

  const width = Math.max(480, padX * 2 + (maxDepth + 1) * nodeW + maxDepth * colGap);
  const height = Math.max(200, padY * 2 + maxRows * nodeH + (maxRows - 1) * rowGap);
  svg.setAttribute('viewBox', `0 0 ${{width}} ${{height}}`);
  svg.setAttribute('width', String(width));
  svg.setAttribute('height', String(height));

  const defs = svgEl('defs');
  for (const [id, color] of [['arrow-def', '#475569'], ['arrow-in', '#38bdf8'], ['arrow-out', '#f59e0b']]) {{
    const mk = svgEl('marker', {{
      id, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse'
    }});
    mk.appendChild(svgEl('path', {{ d: 'M 0 0 L 10 5 L 0 10 z', fill: color }}));
    defs.appendChild(mk);
  }}
  svg.appendChild(defs);

  const pos = new Map();
  for (const [d, list] of cols.entries()) {{
    const totalH = list.length * nodeH + (list.length - 1) * rowGap;
    const startY = Math.max(padY, (height - totalH) / 2);
    list.forEach((n, idx) => {{
      pos.set(n.seq, {{
        x: padX + d * (nodeW + colGap),
        y: startY + idx * (nodeH + rowGap)
      }});
    }});
  }}

  const edgesLayer = svgEl('g', {{ id: 'dagEdges' }});
  for (const n of sorted) {{
    const target = pos.get(n.seq);
    if (!target) continue;
    for (const r of n.refs || []) {{
      const src = pos.get(r);
      if (!src) continue;
      const x1 = src.x + nodeW;
      const y1 = src.y + nodeH / 2;
      const x2 = target.x;
      const y2 = target.y + nodeH / 2;
      const dx = Math.max(28, (x2 - x1) * 0.5);
      const dStr = `M ${{x1}} ${{y1}} C ${{x1 + dx}} ${{y1}}, ${{x2 - dx}} ${{y2}}, ${{x2}} ${{y2}}`;
      let cls = 'dag-edge';
      let marker = 'url(#arrow-def)';
      if (SELECTED_SEQ !== null) {{
        const isIn = (n.seq === SELECTED_SEQ) || (hlInfo.incoming.has(n.seq) && hlInfo.incoming.has(r));
        const isOut = (r === SELECTED_SEQ) || (hlInfo.outgoing.has(r) && hlInfo.outgoing.has(n.seq));
        if (isIn) {{ cls += ' in'; marker = 'url(#arrow-in)'; }}
        else if (isOut) {{ cls += ' out'; marker = 'url(#arrow-out)'; }}
        else {{ cls += ' dim'; }}
      }}
      edgesLayer.appendChild(svgEl('path', {{ d: dStr, class: cls, 'marker-end': marker, 'data-from': r, 'data-to': n.seq }}));
    }}
  }}
  svg.appendChild(edgesLayer);

  const gMap = gateStatusMap();
  const nodesLayer = svgEl('g', {{ id: 'dagNodes' }});
  for (const n of sorted) {{
    const p = pos.get(n.seq);
    if (!p) continue;
    const c = nodeColors(n, gMap);
    let cls = 'dag-node';
    if (SELECTED_SEQ !== null) {{
      if (n.seq === SELECTED_SEQ) cls += ' sel';
      else if (hlInfo.incoming.has(n.seq)) cls += ' hl-in';
      else if (hlInfo.outgoing.has(n.seq)) cls += ' hl-out';
      else cls += ' dim';
    }}
    const g = svgEl('g', {{ class: cls, transform: `translate(${{p.x}}, ${{p.y}})`, 'data-seq': n.seq }});
    g.appendChild(svgEl('rect', {{
      width: nodeW, height: nodeH, rx: 8, ry: 8, fill: c.fill, stroke: c.stroke
    }}));
    const t1 = svgEl('text', {{ x: 10, y: 17 }});
    const gs = gMap.get(n.seq);
    t1.textContent = `#${{n.seq}} ${{n.op}}${{gs ? ' [' + gs + ']' : ''}}`;
    const t2 = svgEl('text', {{ x: 10, y: 34, class: 'sub' }});
    const rawLbl = nodeLabel(n);
    t2.textContent = rawLbl.length > 18 ? rawLbl.slice(0, 17) + '…' : rawLbl;
    g.appendChild(t1);
    g.appendChild(t2);
    g.addEventListener('click', () => selectNode(n.seq));
    nodesLayer.appendChild(g);
  }}
  svg.appendChild(nodesLayer);
  void bySeq;
}}

function selectNode(seq) {{
  SELECTED_SEQ = seq;
  const n = (DATA.nodes || []).find(x => x.seq === seq);
  if (!n) return;
  render();
  setTab('inspector');
  showInspector(n);
}}

function setTab(tab) {{
  ACTIVE_TAB = tab;
  document.getElementById('tabInspector').classList.toggle('active', tab === 'inspector');
  document.getElementById('tabDiff').classList.toggle('active', tab === 'diff');
  document.getElementById('inspectorPane').classList.toggle('hidden', tab !== 'inspector');
  document.getElementById('diffPane').classList.toggle('hidden', tab !== 'diff');
  if (tab === 'diff') renderDiff();
}}

function updateABChips() {{
  document.getElementById('chipA').textContent = `A: ${{DIFF_A !== null ? '#' + DIFF_A : '-'}}`;
  document.getElementById('chipB').textContent = `B: ${{DIFF_B !== null ? '#' + DIFF_B : '-'}}`;
}}

function setDiffSlot(slot, seq) {{
  if (slot === 'A') DIFF_A = seq;
  else DIFF_B = seq;
  updateABChips();
  if (DIFF_A !== null && DIFF_B !== null) {{
    setTab('diff');
  }} else if (ACTIVE_TAB === 'diff') {{
    renderDiff();
  }}
}}

function showInspector(n) {{
  const act = document.getElementById('inspectorActions');
  act.replaceChildren();
  const btnA = document.createElement('button');
  btnA.className = 'mini';
  btnA.textContent = 'Set as A';
  btnA.addEventListener('click', () => setDiffSlot('A', n.seq));
  const btnB = document.createElement('button');
  btnB.className = 'mini';
  btnB.textContent = 'Set as B';
  btnB.addEventListener('click', () => setDiffSlot('B', n.seq));
  act.appendChild(btnA);
  act.appendChild(document.createTextNode(' '));
  act.appendChild(btnB);

  document.getElementById('detail').textContent = JSON.stringify(n, null, 2);

  const pv = document.getElementById('blobPreview');
  pv.replaceChildren();
  const hashes = [];
  const item = n.body && n.body.item;
  if (item && item.hash && !item.external) {{
    hashes.push({{ label: `Preview item blob (${{item.name || item.hash.slice(0, 12)}})`, hash: item.hash }});
  }}
  if (n.body_hash) {{
    hashes.push({{ label: `Preview record body blob (${{n.body_hash.slice(0, 12)}}…)`, hash: n.body_hash }});
  }}
  if (hashes.length) {{
    const hdr = document.createElement('div');
    hdr.style.marginTop = '8px';
    for (const h of hashes) {{
      const b = document.createElement('button');
      b.className = 'mini';
      b.style.marginRight = '6px';
      b.textContent = h.label;
      b.addEventListener('click', () => loadBlobPreview(h.hash));
      hdr.appendChild(b);
    }}
    pv.appendChild(hdr);
    const box = document.createElement('div');
    box.id = 'blobPreviewBox';
    pv.appendChild(box);
  }}
}}

async function loadBlobPreview(hash) {{
  const box = document.getElementById('blobPreviewBox');
  if (!box) return;
  box.replaceChildren();
  const wrap = document.createElement('div');
  wrap.className = 'preview-box';
  const title = document.createElement('div');
  title.style.fontSize = '11px';
  title.style.color = '#94a3b8';
  title.textContent = `Blob ${{hash}}`;
  wrap.appendChild(title);
  box.appendChild(wrap);

  const r = await fetch(`/api/blob/${{encodeURIComponent(hash)}}`);
  const ctype = (r.headers.get('content-type') || '').toLowerCase();
  const truncated = r.headers.get('x-ddp-truncated') === 'true';
  const origSize = r.headers.get('x-ddp-original-size');

  if (!r.ok) {{
    const err = document.createElement('pre');
    err.textContent = await r.text();
    wrap.appendChild(err);
    return;
  }}

  if (truncated) {{
    const warn = document.createElement('div');
    warn.className = 'trunc-warn';
    warn.textContent = `Preview truncated at 2 MiB (original size: ${{origSize || 'unknown'}} bytes).`;
    wrap.appendChild(warn);
  }}

  if (ctype.startsWith('image/')) {{
    const img = document.createElement('img');
    img.src = `/api/blob/${{encodeURIComponent(hash)}}`;
    img.alt = `Blob preview ${{hash.slice(0, 12)}}`;
    wrap.appendChild(img);
  }} else if (ctype.startsWith('application/json') || ctype.startsWith('text/plain')) {{
    const txt = await r.text();
    const pre = document.createElement('pre');
    pre.textContent = txt;
    wrap.appendChild(pre);
  }} else {{
    const buf = await r.arrayBuffer();
    const pre = document.createElement('pre');
    pre.textContent = `Binary blob (${{ctype || 'application/octet-stream'}}, ${{buf.byteLength}} bytes) — preview disabled.`;
    wrap.appendChild(pre);
  }}
}}

function formatVal(v) {{
  if (v === undefined) return '(absent)';
  if (typeof v === 'string') return v;
  return JSON.stringify(v, null, 2);
}}

function renderDiff() {{
  const sum = document.getElementById('diffSummary');
  const content = document.getElementById('diffContent');
  content.replaceChildren();
  if (!DATA || DIFF_A === null || DIFF_B === null) {{
    sum.textContent = 'Select both Node A and Node B to view a side-by-side diff.';
    return;
  }}
  const a = (DATA.nodes || []).find(x => x.seq === DIFF_A);
  const b = (DATA.nodes || []).find(x => x.seq === DIFF_B);
  if (!a || !b) {{
    sum.textContent = 'One of the selected nodes is no longer present.';
    return;
  }}
  sum.textContent = `Comparing #${{a.seq}} (${{a.op}}) vs #${{b.seq}} (${{b.op}})`;

  const tbl = document.createElement('table');
  tbl.className = 'diff';
  const thead = document.createElement('thead');
  const hrow = document.createElement('tr');
  for (const h of ['Field', `Node A (#${{a.seq}})`, `Node B (#${{b.seq}})`, 'Status']) {{
    const th = document.createElement('th');
    th.textContent = h;
    hrow.appendChild(th);
  }}
  thead.appendChild(hrow);
  tbl.appendChild(thead);

  const tbody = document.createElement('tbody');
  const addRow = (field, va, vb) => {{
    const sa = formatVal(va);
    const sb = formatVal(vb);
    let st = 'same';
    let cls = 'diff-same';
    if (va === undefined && vb !== undefined) {{ st = 'added'; cls = 'diff-added'; }}
    else if (va !== undefined && vb === undefined) {{ st = 'removed'; cls = 'diff-removed'; }}
    else if (JSON.stringify(va) !== JSON.stringify(vb)) {{ st = 'changed'; cls = 'diff-changed'; }}
    const tr = document.createElement('tr');
    tr.className = cls;
    for (const txt of [field, sa, sb, st]) {{
      const td = document.createElement('td');
      td.textContent = txt;
      tr.appendChild(td);
    }}
    tbody.appendChild(tr);
  }};

  addRow('seq', a.seq, b.seq);
  addRow('kind (op)', a.op, b.op);
  addRow('writer_role', a.writer_role, b.writer_role);
  addRow('scope', a.scope ?? (a.body && a.body.scope), b.scope ?? (b.body && b.body.scope));
  addRow('refs', a.refs, b.refs);
  addRow('outputs / body_hash', a.body_hash, b.body_hash);
  addRow('outputs / item_hash', a.item_hash ?? undefined, b.item_hash ?? undefined);

  const keys = new Set([
    ...Object.keys(a.body || {{}}),
    ...Object.keys(b.body || {{}}),
  ]);
  for (const k of [...keys].sort()) {{
    addRow(`body.${{k}}`, a.body ? a.body[k] : undefined, b.body ? b.body[k] : undefined);
  }}

  tbl.appendChild(tbody);
  content.appendChild(tbl);
}}

function render() {{
  const hlInfo = computeAncestorsAndDescendants(SELECTED_SEQ);
  renderDagSvg(hlInfo);

  const gEl = document.getElementById('gates');
  gEl.replaceChildren();
  for (const g of DATA.gates || []) {{
    if (g.status === 'pending') {{
      const d = document.createElement('div');
      d.className = 'node';
      d.style.borderColor = '#d97706';
      const b = document.createElement('b');
      b.textContent = `Gate #${{g.seq}}`;
      d.appendChild(b);
      d.appendChild(makeBadge(g.status, 'gate-pending'));
      d.appendChild(document.createTextNode(` ${{g.instructions || ''}} `));
      if (!DATA.read_only) {{
        const appBtn = document.createElement('button');
        appBtn.className = 'approve';
        appBtn.textContent = 'Approve';
        appBtn.addEventListener('click', () => decide(g.scope, 'approved'));
        const rejBtn = document.createElement('button');
        rejBtn.className = 'reject';
        rejBtn.textContent = 'Reject';
        rejBtn.addEventListener('click', () => decide(g.scope, 'rejected'));
        d.appendChild(appBtn);
        d.appendChild(rejBtn);
      }}
      gEl.appendChild(d);
    }}
  }}

  const gMap = gateStatusMap();
  const nEl = document.getElementById('nodes');
  nEl.replaceChildren();
  for (const n of DATA.nodes || []) {{
    const d = document.createElement('div');
    let cls = 'node';
    if (SELECTED_SEQ === n.seq) cls += ' sel';
    else if (hlInfo.incoming.has(n.seq)) cls += ' hl';
    else if (hlInfo.outgoing.has(n.seq)) cls += ' hl-out';
    d.className = cls;

    const row = document.createElement('div');
    row.className = 'node-row';

    const left = document.createElement('div');
    left.appendChild(makeBadge(`#${{n.seq}}`));
    left.appendChild(makeBadge(String(n.op)));
    left.appendChild(makeBadge(String(n.writer_role)));
    const gs = gMap.get(n.seq);
    if (gs) left.appendChild(makeBadge(gs, `gate-${{gs}}`));
    left.appendChild(document.createTextNode(` ${{nodeLabel(n)}} `));
    const sm = document.createElement('small');
    sm.style.color = '#94a3b8';
    sm.textContent = `refs: ${{JSON.stringify(n.refs)}}`;
    left.appendChild(sm);
    left.style.flex = '1';
    left.addEventListener('click', () => selectNode(n.seq));

    const actions = document.createElement('div');
    actions.className = 'node-actions';
    const bA = document.createElement('button');
    bA.className = 'mini' + (DIFF_A === n.seq ? ' active' : '');
    bA.textContent = 'A';
    bA.addEventListener('click', (e) => {{ e.stopPropagation(); setDiffSlot('A', n.seq); }});
    const bB = document.createElement('button');
    bB.className = 'mini' + (DIFF_B === n.seq ? ' active' : '');
    bB.textContent = 'B';
    bB.addEventListener('click', (e) => {{ e.stopPropagation(); setDiffSlot('B', n.seq); }});
    actions.appendChild(bA);
    actions.appendChild(bB);

    row.appendChild(left);
    row.appendChild(actions);
    d.appendChild(row);
    nEl.appendChild(d);
  }}
  updateABChips();
}}

function openPassModal(scope, decision, errMsg) {{
  PENDING_DECISION = {{ scope, decision }};
  document.getElementById('passModalDesc').textContent =
    `Enter passphrase for human.key to mark gate as "${{decision}}". Never persisted in localStorage/sessionStorage.`;
  document.getElementById('passError').textContent = errMsg || '';
  const inp = document.getElementById('passInput');
  inp.value = '';
  document.getElementById('passModal').classList.remove('hidden');
  inp.focus();
}}

function closePassModal() {{
  PENDING_DECISION = null;
  document.getElementById('passInput').value = '';
  document.getElementById('passError').textContent = '';
  document.getElementById('passModal').classList.add('hidden');
}}

async function decide(scope, decision, passphrase) {{
  if (DATA && DATA.human_key_encrypted && passphrase === undefined) {{
    openPassModal(scope, decision, '');
    return;
  }}
  const bodyObj = {{ scope, decision }};
  if (passphrase !== undefined) bodyObj.passphrase = passphrase;
  const r = await fetch('/api/approve', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'X-DDP-Token': TOKEN }},
    body: JSON.stringify(bodyObj)
  }});
  const j = await r.json();
  if (!r.ok) {{
    if (j.passphrase_required || j.wrong_passphrase) {{
      openPassModal(scope, decision, j.error || 'Passphrase required');
      return;
    }}
    alert(j.error || 'failed');
    return;
  }}
  closePassModal();
  load();
}}

document.getElementById('tabInspector').addEventListener('click', () => setTab('inspector'));
document.getElementById('tabDiff').addEventListener('click', () => setTab('diff'));
document.getElementById('btnClearAB').addEventListener('click', () => {{
  DIFF_A = null;
  DIFF_B = null;
  updateABChips();
  render();
  if (ACTIVE_TAB === 'diff') renderDiff();
}});
document.getElementById('passCancel').addEventListener('click', closePassModal);
document.getElementById('passConfirm').addEventListener('click', () => {{
  if (!PENDING_DECISION) return;
  const inp = document.getElementById('passInput');
  const pass = inp.value;
  inp.value = '';
  decide(PENDING_DECISION.scope, PENDING_DECISION.decision, pass);
}});
document.getElementById('passInput').addEventListener('keydown', (e) => {{
  if (e.key === 'Enter' && PENDING_DECISION) {{
    const inp = document.getElementById('passInput');
    const pass = inp.value;
    inp.value = '';
    decide(PENDING_DECISION.scope, PENDING_DECISION.decision, pass);
  }} else if (e.key === 'Escape') {{
    closePassModal();
  }}
}});

load();
const es = new EventSource('/events');
es.onmessage = () => load();
</script></body></html>"##
    )
}
