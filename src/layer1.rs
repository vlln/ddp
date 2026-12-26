use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection, DatabaseName, OpenFlags, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::crypto::{
    build_sign_frame, compute_record_hash, decode_hex32, hex_encode, random_hex16, sha256,
    sign_frame, verify_sig_strict, Hash32, PubKey32, Sig64, MAX_REFS,
};
use crate::error::{DdpError, Result};

pub(crate) const SCHEMA_VERSION: &str = "2";

pub(crate) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS records (
    seq         INTEGER PRIMARY KEY CHECK (seq >= 1),
    record_hash BLOB    NOT NULL UNIQUE CHECK (length(record_hash) = 32),
    prev        BLOB    NOT NULL CHECK (length(prev) = 32),
    writer      BLOB    NOT NULL CHECK (length(writer) = 32),
    body        BLOB    NOT NULL CHECK (length(body) = 32) REFERENCES blobs(hash),
    refs        BLOB    NOT NULL CHECK (length(refs) % 32 = 0 AND length(refs) <= 4096 * 32),
    sig         BLOB    NOT NULL CHECK (length(sig) = 64)
) STRICT;

CREATE TABLE IF NOT EXISTS blobs (
    hash        BLOB    PRIMARY KEY CHECK (length(hash) = 32),
    size        INTEGER NOT NULL CHECK (size >= 0),
    storage     TEXT    NOT NULL CHECK (storage IN ('inline', 'local')),
    data        BLOB,
    CHECK ((storage = 'inline') = (data IS NOT NULL)),
    CHECK (data IS NULL OR length(data) = size)
) STRICT;

CREATE TABLE IF NOT EXISTS fence (
    intent_id    TEXT    PRIMARY KEY,
    state        TEXT    NOT NULL CHECK (state IN ('uncertain', 'committed', 'resolved')),
    request_hash BLOB    CHECK (request_hash IS NULL OR length(request_hash) = 32),
    record_hash  BLOB    CHECK (record_hash IS NULL OR length(record_hash) = 32),
    updated_at   INTEGER NOT NULL,
    CHECK ((state = 'committed') = (record_hash IS NOT NULL))
) STRICT;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
"#;

pub(crate) const BUNDLE_SCHEMA_SQL: &str = r#"
CREATE TABLE records (
    seq         INTEGER PRIMARY KEY CHECK (seq >= 1),
    record_hash BLOB    NOT NULL UNIQUE CHECK (length(record_hash) = 32),
    prev        BLOB    NOT NULL CHECK (length(prev) = 32),
    writer      BLOB    NOT NULL CHECK (length(writer) = 32),
    body        BLOB    NOT NULL CHECK (length(body) = 32) REFERENCES blobs(hash),
    refs        BLOB    NOT NULL CHECK (length(refs) % 32 = 0 AND length(refs) <= 4096 * 32),
    sig         BLOB    NOT NULL CHECK (length(sig) = 64)
) STRICT;

CREATE TABLE blobs (
    hash        BLOB    PRIMARY KEY CHECK (length(hash) = 32),
    size        INTEGER NOT NULL CHECK (size >= 0),
    storage     TEXT    NOT NULL CHECK (storage IN ('inline', 'local')),
    data        BLOB,
    CHECK ((storage = 'inline') = (data IS NOT NULL)),
    CHECK (data IS NULL OR length(data) = size)
) STRICT;

CREATE TABLE spine (
    seq         INTEGER PRIMARY KEY CHECK (seq >= 1),
    record_hash BLOB    NOT NULL UNIQUE CHECK (length(record_hash) = 32),
    prev        BLOB    NOT NULL CHECK (length(prev) = 32)
) STRICT;

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
"#;

#[derive(Debug, Clone)]
pub struct RecordRow {
    pub seq: i64,
    pub record_hash: Hash32,
    pub prev: Hash32,
    pub writer: PubKey32,
    pub body: Hash32,
    pub refs: Vec<Hash32>,
    pub sig: Sig64,
}

#[derive(Debug, Clone)]
pub struct SpineRow {
    pub seq: i64,
    pub record_hash: Hash32,
    pub prev: Hash32,
}

#[derive(Debug, Clone)]
pub struct BlobMeta {
    pub hash: Hash32,
    pub size: u64,
    pub storage: String,
}

/// Exclusive project-level commit lock (`.ddp/commit.lock`) via POSIX flock.
pub struct CommitLock {
    _file: File,
}

impl CommitLock {
    pub fn acquire(project_root: &Path) -> Result<Self> {
        let ddp_dir = project_root.join(".ddp");
        fs::create_dir_all(&ddp_dir)?;
        let lock_path = ddp_dir.join("commit.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(&lock_path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(DdpError::DbBusy(format!(
                "failed to acquire commit.lock: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { _file: file })
    }
}

pub fn chain_db_path(project_root: &Path) -> PathBuf {
    project_root.join(".ddp").join("chain.ddp")
}

pub fn blobs_dir_path(project_root: &Path) -> PathBuf {
    project_root.join(".ddp").join("blobs")
}

/// Open runtime `.ddp/chain.ddp` for read-write with mandatory pragmas (Spec 01 §3.1).
pub fn open_runtime_rw(project_root: &Path) -> Result<Connection> {
    let ddp_dir = project_root.join(".ddp");
    fs::create_dir_all(&ddp_dir)?;
    let db_path = chain_db_path(project_root);
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;
         PRAGMA wal_autocheckpoint = 1000;",
    )?;
    conn.execute_batch(SCHEMA_SQL)?;
    Ok(conn)
}

/// Open an existing SQLite `.ddp` file strictly read-only (`SQLITE_OPEN_READ_ONLY` + `query_only=ON`).
pub fn open_readonly(db_path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA query_only = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(conn)
}

/// Read raw bytes of a blob (either inline in DB or local in `.ddp/blobs/<hex[0:2]>/<hex>`),
/// verifying SHA-256 and exact byte length per Spec 01 §1.2 #4.
pub fn read_blob_verified(
    conn: &Connection,
    blobs_dir: Option<&Path>,
    hash: &Hash32,
) -> Result<Vec<u8>> {
    let row: Option<(i64, String, Option<Vec<u8>>)> = conn
        .query_row(
            "SELECT size, storage, data FROM blobs WHERE hash = ?1",
            params![hash.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (size, storage, data_opt) = row.ok_or_else(|| {
        DdpError::Layer1(format!("missing blob row for {}", hex_encode(hash)))
    })?;
    let bytes = match storage.as_str() {
        "inline" => data_opt.ok_or_else(|| {
            DdpError::Layer1(format!("inline blob has NULL data: {}", hex_encode(hash)))
        })?,
        "local" => {
            let dir = blobs_dir.ok_or_else(|| {
                DdpError::Layer1(format!(
                    "local blob {} forbidden in offline bundle mode",
                    hex_encode(hash)
                ))
            })?;
            let hex = hex_encode(hash);
            let path = dir.join(&hex[0..2]).join(&hex);
            fs::read(&path).map_err(|e| {
                DdpError::Layer1(format!("failed to read local CAS blob {hex}: {e}"))
            })?
        }
        other => {
            return Err(DdpError::Layer1(format!(
                "invalid blob storage mode: {other}"
            )));
        }
    };
    if bytes.len() as i64 != size {
        return Err(DdpError::Layer1(format!(
            "blob size mismatch for {}: expected {size}, got {}",
            hex_encode(hash),
            bytes.len()
        )));
    }
    if sha256(&bytes) != *hash {
        return Err(DdpError::Layer1(format!(
            "blob SHA-256 mismatch for {}",
            hex_encode(hash)
        )));
    }
    Ok(bytes)
}

const SMALL_INLINE_FASTPATH: i64 = 64 * 1024;
const STREAM_BUF_BYTES: usize = 128 * 1024;

fn stream_reader_verify(
    mut reader: impl Read,
    expected_size: i64,
    expected_hash: &Hash32,
    mut sink: Option<&mut dyn Write>,
) -> Result<u64> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total as i64 > expected_size {
            return Err(DdpError::Layer1(format!(
                "blob size mismatch for {}: expected {expected_size}, got > {expected_size}",
                hex_encode(expected_hash)
            )));
        }
        hasher.update(&buf[..n]);
        if let Some(ref mut w) = sink {
            w.write_all(&buf[..n])?;
        }
    }
    if total as i64 != expected_size {
        return Err(DdpError::Layer1(format!(
            "blob size mismatch for {}: expected {expected_size}, got {total}",
            hex_encode(expected_hash)
        )));
    }
    let digest: Hash32 = hasher.finalize().into();
    if digest != *expected_hash {
        return Err(DdpError::Layer1(format!(
            "blob SHA-256 mismatch for {}",
            hex_encode(expected_hash)
        )));
    }
    Ok(total)
}

/// Verify blob existence, exact byte length, and SHA-256 without loading large inline or local
/// CAS blobs into memory (constant 128 KiB streaming buffer for blobs > 64 KiB).
pub(crate) fn verify_blob_exists_and_hash(
    conn: &Connection,
    blobs_dir: Option<&Path>,
    hash: &Hash32,
) -> Result<u64> {
    materialize_blob_impl(conn, blobs_dir, hash, None)
}

/// Stream a verified blob (inline or local CAS) directly into `dst` with constant memory for
/// blobs > 64 KiB, verifying exact byte length and SHA-256 before returning.
pub(crate) fn materialize_blob_to_file_verified(
    conn: &Connection,
    blobs_dir: Option<&Path>,
    hash: &Hash32,
    dst: &mut File,
) -> Result<u64> {
    materialize_blob_impl(conn, blobs_dir, hash, Some(dst))
}

fn materialize_blob_impl(
    conn: &Connection,
    blobs_dir: Option<&Path>,
    hash: &Hash32,
    mut sink: Option<&mut dyn Write>,
) -> Result<u64> {
    let row: Option<(i64, i64, String, Option<Vec<u8>>)> = conn
        .query_row(
            "SELECT rowid, size, storage, CASE WHEN storage = 'inline' AND size <= ?2 THEN data ELSE NULL END              FROM blobs WHERE hash = ?1",
            params![hash.as_slice(), SMALL_INLINE_FASTPATH],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let (rowid, size, storage, data_opt) = row.ok_or_else(|| {
        DdpError::Layer1(format!("missing blob row for {}", hex_encode(hash)))
    })?;
    match storage.as_str() {
        "inline" => {
            if size <= SMALL_INLINE_FASTPATH {
                let bytes = data_opt.ok_or_else(|| {
                    DdpError::Layer1(format!("inline blob has NULL data: {}", hex_encode(hash)))
                })?;
                if bytes.len() as i64 != size {
                    return Err(DdpError::Layer1(format!(
                        "blob size mismatch for {}: expected {size}, got {}",
                        hex_encode(hash),
                        bytes.len()
                    )));
                }
                if sha256(&bytes) != *hash {
                    return Err(DdpError::Layer1(format!(
                        "blob SHA-256 mismatch for {}",
                        hex_encode(hash)
                    )));
                }
                if let Some(ref mut w) = sink {
                    w.write_all(&bytes)?;
                }
                Ok(bytes.len() as u64)
            } else {
                let blob = conn
                    .blob_open(DatabaseName::Main, "blobs", "data", rowid, true)
                    .map_err(|e| {
                        DdpError::Layer1(format!(
                            "failed to open inline blob {}: {e}",
                            hex_encode(hash)
                        ))
                    })?;
                if blob.len() as i64 != size {
                    return Err(DdpError::Layer1(format!(
                        "blob size mismatch for {}: expected {size}, got {}",
                        hex_encode(hash),
                        blob.len()
                    )));
                }
                stream_reader_verify(blob, size, hash, sink)
            }
        }
        "local" => {
            let dir = blobs_dir.ok_or_else(|| {
                DdpError::Layer1(format!(
                    "local blob {} forbidden in offline bundle mode",
                    hex_encode(hash)
                ))
            })?;
            let hex = hex_encode(hash);
            let path = dir.join(&hex[0..2]).join(&hex);
            let f = File::open(&path).map_err(|e| {
                DdpError::Layer1(format!("failed to read local CAS blob {hex}: {e}"))
            })?;
            stream_reader_verify(f, size, hash, sink)
        }
        other => Err(DdpError::Layer1(format!(
            "invalid blob storage mode: {other}"
        ))),
    }
}

pub(crate) fn get_blob_meta(conn: &Connection, hash: &Hash32) -> Result<Option<BlobMeta>> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT size, storage FROM blobs WHERE hash = ?1",
            params![hash.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.map(|(size, storage)| BlobMeta {
        hash: *hash,
        size: size as u64,
        storage,
    }))
}

pub fn upsert_blob_inline(conn: &Connection, hash: &Hash32, data: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO blobs (hash, size, storage, data) VALUES (?1, ?2, 'inline', ?3)",
        params![hash.as_slice(), data.len() as i64, data],
    )?;
    Ok(())
}

pub fn upsert_blob_local(conn: &Connection, hash: &Hash32, size: u64) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO blobs (hash, size, storage, data) VALUES (?1, ?2, 'local', NULL)",
        params![hash.as_slice(), size as i64],
    )?;
    Ok(())
}

/// Normalize refs: sort lexicographically by 32-byte unsigned order and deduplicate.
pub(crate) fn normalize_refs(mut refs: Vec<Hash32>) -> Result<Vec<Hash32>> {
    refs.sort_unstable();
    refs.dedup();
    if refs.len() > MAX_REFS {
        return Err(DdpError::Layer1(format!(
            "refs count {} exceeds limit {MAX_REFS}",
            refs.len()
        )));
    }
    Ok(refs)
}

pub(crate) fn encode_refs_blob(refs: &[Hash32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(refs.len() * 32);
    for r in refs {
        out.extend_from_slice(r);
    }
    out
}


/// Verify strictly ascending 32-byte unsigned lex order (guarantees uniqueness + canonical order).
pub fn verify_refs_strictly_ascending(refs: &[Hash32]) -> Result<()> {
    if refs.len() > MAX_REFS {
        return Err(DdpError::Layer1(format!(
            "refs length {} exceeds MAX_REFS {MAX_REFS}",
            refs.len()
        )));
    }
    for w in refs.windows(2) {
        if w[0] >= w[1] {
            return Err(DdpError::Layer1(
                "refs are not strictly ascending (duplicate or unsorted)".into(),
            ));
        }
    }
    Ok(())
}

pub fn load_all_records(conn: &Connection) -> Result<Vec<RecordRow>> {
    load_records_after(conn, 0)
}

pub(crate) fn load_records_after(conn: &Connection, after_seq: i64) -> Result<Vec<RecordRow>> {
    let mut stmt = conn.prepare(
        "SELECT seq, record_hash, prev, writer, body, refs, sig FROM records WHERE seq > ?1 ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map(params![after_seq], |r| {
        let seq: i64 = r.get(0)?;
        let blob_at = |idx: usize| -> rusqlite::Result<&[u8]> {
            r.get_ref(idx)?.as_blob().map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Blob, Box::new(e))
            })
        };
        let rh = <[u8; 32]>::try_from(blob_at(1)?).map_err(|_| {
            rusqlite::Error::InvalidColumnType(1, "record_hash".into(), rusqlite::types::Type::Blob)
        })?;
        let prev = <[u8; 32]>::try_from(blob_at(2)?).map_err(|_| {
            rusqlite::Error::InvalidColumnType(2, "prev".into(), rusqlite::types::Type::Blob)
        })?;
        let writer = <[u8; 32]>::try_from(blob_at(3)?).map_err(|_| {
            rusqlite::Error::InvalidColumnType(3, "writer".into(), rusqlite::types::Type::Blob)
        })?;
        let body = <[u8; 32]>::try_from(blob_at(4)?).map_err(|_| {
            rusqlite::Error::InvalidColumnType(4, "body".into(), rusqlite::types::Type::Blob)
        })?;
        let refs_slice = blob_at(5)?;
        let sig = <[u8; 64]>::try_from(blob_at(6)?).map_err(|_| {
            rusqlite::Error::InvalidColumnType(6, "sig".into(), rusqlite::types::Type::Blob)
        })?;
        let refs = if refs_slice.len() % 32 == 0 && refs_slice.len() / 32 <= MAX_REFS {
            let mut v = Vec::with_capacity(refs_slice.len() / 32);
            for chunk in refs_slice.chunks_exact(32) {
                let mut h = [0u8; 32];
                h.copy_from_slice(chunk);
                v.push(h);
            }
            v
        } else {
            return Err(rusqlite::Error::InvalidColumnType(
                5,
                "refs".into(),
                rusqlite::types::Type::Blob,
            ));
        };
        Ok(RecordRow {
            seq,
            record_hash: rh,
            prev,
            writer,
            body,
            refs,
            sig,
        })
    })?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item?);
    }
    Ok(out)
}


/// Verify Layer 1 continuity, canonical refs order, record_hash, and RFC 8032 Ed25519 signatures
/// for a contiguous forward delta starting at `expected_start_seq` with predecessor `expected_prev`.
pub(crate) fn verify_delta_records_l1(
    expected_start_seq: i64,
    expected_prev: Hash32,
    delta: &[RecordRow],
) -> Result<()> {
    let mut exp_seq = expected_start_seq;
    let mut exp_prev = expected_prev;
    for rec in delta {
        if rec.seq != exp_seq {
            return Err(DdpError::Layer1(format!(
                "delta sequence discontinuity: expected #{exp_seq}, got #{}",
                rec.seq
            )));
        }
        if rec.prev != exp_prev {
            return Err(DdpError::Layer1(format!(
                "delta prev hash mismatch at #{}",
                rec.seq
            )));
        }
        verify_refs_strictly_ascending(&rec.refs)?;
        let frame = build_sign_frame(&rec.prev, &rec.writer, &rec.body, &rec.refs)?;
        verify_sig_strict(&rec.writer, &frame, &rec.sig)?;
        let computed = compute_record_hash(&frame, &rec.sig);
        if computed != rec.record_hash {
            return Err(DdpError::Layer1(format!(
                "delta record_hash mismatch at #{}",
                rec.seq
            )));
        }
        exp_seq += 1;
        exp_prev = rec.record_hash;
    }
    Ok(())
}

pub fn get_head(conn: &Connection) -> Result<Option<(i64, Hash32)>> {
    let row: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT seq, record_hash FROM records ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((seq, rh)) => Ok(Some((seq, slice_to_32(&rh, "record_hash")?))),
    }
}

pub fn get_meta(conn: &Connection, key: &str) -> Result<Option<String>> {
    let val: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(val)
}

pub fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

/// Sign and construct a new RecordRow ready for insertion at `seq`.
pub fn sign_new_record(
    seq: i64,
    prev: Hash32,
    sk: &SigningKey,
    body_hash: Hash32,
    refs: Vec<Hash32>,
) -> Result<RecordRow> {
    verify_refs_strictly_ascending(&refs)?;
    let writer = sk.verifying_key().to_bytes();
    let frame = build_sign_frame(&prev, &writer, &body_hash, &refs)?;
    let sig = sign_frame(sk, &frame);
    let record_hash = compute_record_hash(&frame, &sig);
    Ok(RecordRow {
        seq,
        record_hash,
        prev,
        writer,
        body: body_hash,
        refs,
        sig,
    })
}

/// Insert a signed record row and update `meta.head_seq` / `meta.head_hash` inside an active transaction.
pub fn insert_record_in_tx(
    conn: &Connection,
    rec: &RecordRow,
    body_bytes: &[u8],
    chain_id_if_genesis: Option<&str>,
) -> Result<()> {
    upsert_blob_inline(conn, &rec.body, body_bytes)?;
    let refs_blob = encode_refs_blob(&rec.refs);
    conn.execute(
        "INSERT INTO records (seq, record_hash, prev, writer, body, refs, sig)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            rec.seq,
            rec.record_hash.as_slice(),
            rec.prev.as_slice(),
            rec.writer.as_slice(),
            rec.body.as_slice(),
            refs_blob.as_slice(),
            rec.sig.as_slice(),
        ],
    )?;
    set_meta(conn, "schema_version", SCHEMA_VERSION)?;
    if let Some(cid) = chain_id_if_genesis {
        set_meta(conn, "chain_id", cid)?;
    }
    set_meta(conn, "head_seq", &rec.seq.to_string())?;
    set_meta(conn, "head_hash", &hex_encode(&rec.record_hash))?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    OfflineBundle,
    RuntimeDir,
}

/// Verify all Layer 1 invariants per Spec 01 §1.2 and §3.2.
/// Returns all verified records in `seq = 1..=head_seq` order.
pub fn verify_layer1(
    conn: &Connection,
    db_path: &Path,
    blobs_dir: Option<&Path>,
    mode: VerifyMode,
    expect_head: Option<&Hash32>,
) -> Result<Vec<RecordRow>> {
    if mode == VerifyMode::OfflineBundle {
        // Check no -wal or -shm sidecar files exist next to bundle
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
        if wal_path.exists() || shm_path.exists() {
            return Err(DdpError::Layer1(
                "offline bundle must not have -wal or -shm sidecar files".into(),
            ));
        }
        let jmode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        if !jmode.eq_ignore_ascii_case("delete") {
            return Err(DdpError::Layer1(format!(
                "offline bundle journal_mode must be 'delete', got '{jmode}'"
            )));
        }
        let export_mode = get_meta(conn, "export_mode")?;
        if !matches!(export_mode.as_deref(), Some("full") | Some("slice")) {
            return Err(DdpError::Layer1(format!(
                "offline bundle meta.export_mode must be 'full' or 'slice', got {:?}",
                export_mode
            )));
        }
        let fence_exists: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='fence'",
            [],
            |r| r.get(0),
        )?;
        if fence_exists != 0 {
            return Err(DdpError::Layer1(
                "offline bundle must not contain runtime 'fence' table".into(),
            ));
        }
        let local_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM blobs WHERE storage = 'local'",
            [],
            |r| r.get(0),
        )?;
        if local_count != 0 {
            return Err(DdpError::Layer1(format!(
                "offline bundle contains {local_count} unmaterialized 'local' blobs"
            )));
        }
    }

    let records = load_all_records(conn)?;
    let spine = load_all_spine(conn)?;
    if records.is_empty() {
        return Err(DdpError::Layer1("chain has no records (head_seq < 1)".into()));
    }

    let export_mode = get_meta(conn, "export_mode")?;
    if mode == VerifyMode::RuntimeDir || export_mode.as_deref() != Some("slice") {
        if !spine.is_empty() {
            return Err(DdpError::Layer1(format!(
                "non-slice chain/bundle must have empty spine table, found {} rows",
                spine.len()
            )));
        }
    }

    let schema_ver = get_meta(conn, "schema_version")?;
    if schema_ver.as_deref() != Some(SCHEMA_VERSION) {
        return Err(DdpError::Layer1(format!(
            "invalid or missing meta.schema_version: expected '{SCHEMA_VERSION}', got {schema_ver:?}"
        )));
    }
    let meta_head_seq: i64 = get_meta(conn, "head_seq")?
        .ok_or_else(|| DdpError::Layer1("missing meta.head_seq".into()))?
        .parse()
        .map_err(|_| DdpError::Layer1("invalid meta.head_seq".into()))?;
    let meta_head_hash_str = get_meta(conn, "head_hash")?
        .ok_or_else(|| DdpError::Layer1("missing meta.head_hash".into()))?;
    let meta_head_hash = decode_hex32(&meta_head_hash_str)?;

    if meta_head_seq < 1 {
        return Err(DdpError::Layer1("meta.head_seq must be >= 1".into()));
    }

    // O(N) two-pointer merge over ascending `records` and `spine` (Spec 01 §3.2 #3-#4)
    // Verify strictly ascending seq in both inputs (loaded via ORDER BY seq ASC)
    for w in records.windows(2) {
        if w[1].seq <= w[0].seq {
            return Err(DdpError::Layer1(format!(
                "duplicate or unsorted seq #{} in records",
                w[1].seq
            )));
        }
    }
    for w in spine.windows(2) {
        if w[1].seq <= w[0].seq {
            return Err(DdpError::Layer1(format!(
                "duplicate or unsorted seq #{} in spine",
                w[1].seq
            )));
        }
    }
    if records.first().map(|r| r.seq) != Some(1) {
        return Err(DdpError::Layer1(
            "genesis record #1 must reside in records table (never in spine)".into(),
        ));
    }

    let total_rows = (records.len() + spine.len()) as i64;
    if total_rows != meta_head_seq {
        return Err(DdpError::Layer1(format!(
            "head_seq mismatch or seq gap: meta={meta_head_seq}, records={}, spine={}",
            records.len(),
            spine.len()
        )));
    }

    let mut seen_hashes: HashSet<Hash32> = HashSet::with_capacity(records.len());
    let mut ordered_indices: Vec<usize> = Vec::with_capacity(records.len());
    let mut expected_prev = [0u8; 32];
    let (mut ri, mut si) = (0usize, 0usize);

    // Pass 1: O(N) two-pointer sequential structural checks (disjointness, prev continuity, ascending refs, spine linkage)
    for seq in 1..=meta_head_seq {
        let rec_match = records.get(ri).is_some_and(|r| r.seq == seq);
        let spine_match = spine.get(si).is_some_and(|s| s.seq == seq);
        if rec_match && spine_match {
            return Err(DdpError::Layer1(format!(
                "seq #{seq} appears in both records and spine (overlap forbidden)"
            )));
        }
        if rec_match {
            let rec = &records[ri];
            if rec.prev != expected_prev {
                return Err(DdpError::Layer1(format!(
                    "prev hash discontinuity at seq #{}",
                    rec.seq
                )));
            }
            verify_refs_strictly_ascending(&rec.refs)?;
            for r in &rec.refs {
                if !seen_hashes.contains(r) {
                    return Err(DdpError::Layer1(format!(
                        "seq #{} references unknown, non-earlier, or stripped spine hash {}",
                        rec.seq,
                        hex_encode(r)
                    )));
                }
            }
            seen_hashes.insert(rec.record_hash);
            expected_prev = rec.record_hash;
            ordered_indices.push(ri);
            ri += 1;
        } else if spine_match {
            let sp = &spine[si];
            if sp.prev != expected_prev {
                return Err(DdpError::Layer1(format!(
                    "spine prev hash discontinuity at seq #{}",
                    sp.seq
                )));
            }
            expected_prev = sp.record_hash;
            si += 1;
        } else {
            return Err(DdpError::Layer1(format!(
                "missing seq #{seq} in records ∪ spine"
            )));
        }
    }

    if meta_head_hash != expected_prev {
        return Err(DdpError::Layer1(
            "meta.head_hash does not match record_hash(head_seq)".into(),
        ));
    }

    // Pass 2: stateless Ed25519 strict signature + record_hash verification (parallelized via std::thread::scope for N >= 32)
    let verify_crypto = |rec: &RecordRow| -> Result<()> {
        let frame = build_sign_frame(&rec.prev, &rec.writer, &rec.body, &rec.refs)?;
        verify_sig_strict(&rec.writer, &frame, &rec.sig)?;
        let computed = compute_record_hash(&frame, &rec.sig);
        if computed != rec.record_hash {
            return Err(DdpError::Layer1(format!(
                "record_hash mismatch at seq #{}",
                rec.seq
            )));
        }
        Ok(())
    };
    let parallel_threads = if ordered_indices.len() >= 32 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(ordered_indices.len() / 16)
    } else {
        1
    };
    if parallel_threads > 1 {
        let chunk_size = ordered_indices.len().div_ceil(parallel_threads);
        let first_err: Option<(i64, DdpError)> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(parallel_threads);
            for chunk in ordered_indices.chunks(chunk_size) {
                let records_ref = &records;
                handles.push(scope.spawn(move || -> Option<(i64, DdpError)> {
                    for &idx in chunk {
                        let rec = &records_ref[idx];
                        if let Err(e) = verify_crypto(rec) {
                            return Some((rec.seq, e));
                        }
                    }
                    None
                }));
            }
            let mut earliest: Option<(i64, DdpError)> = None;
            for h in handles {
                if let Some((seq, err)) = h.join().unwrap() {
                    if earliest.as_ref().map_or(true, |(s, _)| seq < *s) {
                        earliest = Some((seq, err));
                    }
                }
            }
            earliest
        });
        if let Some((_, err)) = first_err {
            return Err(err);
        }
    } else {
        for &idx in &ordered_indices {
            verify_crypto(&records[idx])?;
        }
    }

    // Pass 3: streaming body blob existence & SHA-256 verification (deduplicated)
    let body_blobs_dir = if mode == VerifyMode::RuntimeDir {
        blobs_dir
    } else {
        None
    };
    let mut verified_bodies: HashSet<Hash32> = HashSet::with_capacity(ordered_indices.len());
    for &idx in &ordered_indices {
        let body_hash = records[idx].body;
        if verified_bodies.insert(body_hash) {
            verify_blob_exists_and_hash(conn, body_blobs_dir, &body_hash)?;
        }
    }
    if export_mode.as_deref() == Some("slice") {
        let targets_raw = get_meta(conn, "targets")?
            .ok_or_else(|| DdpError::Layer1("sliced bundle missing meta.targets".into()))?;
        let trimmed = targets_raw.trim();
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| DdpError::Layer1("sliced bundle meta.targets is not an array".into()))?
            .trim();
        if inner.is_empty() {
            return Err(DdpError::Layer1(
                "sliced bundle meta.targets must not be empty".into(),
            ));
        }
        for elem in inner.split(',') {
            let elem = elem.trim();
            let ts = elem
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .ok_or_else(|| {
                    DdpError::Layer1(format!(
                        "sliced bundle meta.targets contains non-string element '{elem}'"
                    ))
                })?;
            let th = decode_hex32(ts).map_err(|_| {
                DdpError::Layer1(format!(
                    "sliced bundle meta.targets contains invalid hash '{ts}'"
                ))
            })?;
            if !seen_hashes.contains(&th) {
                return Err(DdpError::Layer1(format!(
                    "sliced bundle meta.targets hash {ts} is not present in verified records"
                )));
            }
        }
    }
    if let Some(expected) = expect_head {
        if expected_prev != *expected {
            return Err(DdpError::Layer1(format!(
                "head hash mismatch: expected {}, got {}",
                hex_encode(expected),
                hex_encode(&expected_prev)
            )));
        }
    }

    Ok(records)
}

pub fn load_all_spine(conn: &Connection) -> Result<Vec<SpineRow>> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='spine'",
        [],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok(Vec::new());
    }
    let mut stmt =
        conn.prepare("SELECT seq, record_hash, prev FROM spine ORDER BY seq ASC")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let seq: i64 = r.get(0)?;
        let rh: Vec<u8> = r.get(1)?;
        let prev: Vec<u8> = r.get(2)?;
        out.push(SpineRow {
            seq,
            record_hash: slice_to_32(&rh, "spine.record_hash")?,
            prev: slice_to_32(&prev, "spine.prev")?,
        });
    }
    Ok(out)
}

/// Export a self-contained static offline delivery bundle per Spec 01 §3.2:
/// - Reads source in a consistent read-only snapshot transaction
/// - Drops `fence` table
/// - Materializes all `local` blobs into `inline` (verifying SHA-256 & size)
/// - Writes `meta.export_mode = 'full'`
/// - Switches to `journal_mode = DELETE`, `VACUUM`, `PRAGMA integrity_check`
fn copy_blob_row_to_bundle(
    src_conn: &Connection,
    blobs_dir: &Path,
    dst_tx: &rusqlite::Transaction<'_>,
    src_rowid: i64,
    hash: &Hash32,
    size: i64,
    storage: &str,
    data_opt: Option<Vec<u8>>,
    ctx_label: &str,
) -> Result<()> {
    match storage {
        "inline" => {
            if size <= SMALL_INLINE_FASTPATH {
                let bytes = data_opt.ok_or_else(|| DdpError::Layer1("inline blob NULL data".into()))?;
                if bytes.len() as i64 != size || sha256(&bytes) != *hash {
                    return Err(DdpError::Layer1(format!(
                        "corrupt blob {} during {ctx_label}",
                        hex_encode(hash)
                    )));
                }
                dst_tx.execute(
                    "INSERT INTO blobs (hash, size, storage, data) VALUES (?1, ?2, 'inline', ?3)",
                    params![hash.as_slice(), size, bytes.as_slice()],
                )?;
            } else {
                let src_blob = src_conn
                    .blob_open(DatabaseName::Main, "blobs", "data", src_rowid, true)
                    .map_err(|e| {
                        DdpError::Layer1(format!(
                            "failed to open inline blob {} during {ctx_label}: {e}",
                            hex_encode(hash)
                        ))
                    })?;
                if src_blob.len() as i64 != size {
                    return Err(DdpError::Layer1(format!(
                        "corrupt blob {} during {ctx_label}",
                        hex_encode(hash)
                    )));
                }
                dst_tx.execute(
                    "INSERT INTO blobs (hash, size, storage, data) VALUES (?1, ?2, 'inline', ZEROBLOB(?2))",
                    params![hash.as_slice(), size],
                )?;
                let dst_rowid = dst_tx.last_insert_rowid();
                let mut dst_blob = dst_tx.blob_open(DatabaseName::Main, "blobs", "data", dst_rowid, false)?;
                stream_reader_verify(src_blob, size, hash, Some(&mut dst_blob))?;
            }
        }
        "local" => {
            let hex = hex_encode(hash);
            let p = blobs_dir.join(&hex[0..2]).join(&hex);
            let f = File::open(&p).map_err(|e| {
                DdpError::Layer1(format!("failed to materialize local blob {hex}: {e}"))
            })?;
            if size == 0 {
                stream_reader_verify(f, 0, hash, None)?;
                dst_tx.execute(
                    "INSERT INTO blobs (hash, size, storage, data) VALUES (?1, 0, 'inline', ?2)",
                    params![hash.as_slice(), &[][..]],
                )?;
            } else {
                dst_tx.execute(
                    "INSERT INTO blobs (hash, size, storage, data) VALUES (?1, ?2, 'inline', ZEROBLOB(?2))",
                    params![hash.as_slice(), size],
                )?;
                let dst_rowid = dst_tx.last_insert_rowid();
                let mut dst_blob = dst_tx.blob_open(DatabaseName::Main, "blobs", "data", dst_rowid, false)?;
                stream_reader_verify(f, size, hash, Some(&mut dst_blob))?;
            }
        }
        other => {
            return Err(DdpError::Layer1(format!("unknown storage {other}")));
        }
    }
    Ok(())
}

pub fn export_delivery_bundle(project_root: &Path, output_path: &Path) -> Result<()> {
    let src_db = chain_db_path(project_root);
    if !src_db.exists() {
        return Err(DdpError::NotStarted("no .ddp/chain.ddp found".into()));
    }
    let src = open_readonly(&src_db)?;
    let blobs_dir = blobs_dir_path(project_root);

    let out_parent = output_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_parent)?;
    let tmp_path = out_parent.join(format!(".ddp-export-{}.tmp", random_hex16()));
    if tmp_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    }

    let result = (|| -> Result<()> {
        let mut dst = Connection::open_with_flags(
            &tmp_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        dst.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = DELETE;
             PRAGMA synchronous = FULL;",
        )?;
        dst.execute_batch(BUNDLE_SCHEMA_SQL)?;

        // Consistent read-only snapshot on source
        src.execute_batch("BEGIN DEFERRED")?;
        let copy_res = (|| -> Result<()> {
            let tx = dst.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // 1. Stream-copy & materialize all blobs (constant memory for >64 KiB blobs)
            {
                let mut stmt = src.prepare(
                    "SELECT rowid, hash, size, storage, CASE WHEN storage = 'inline' AND size <= ?1 THEN data ELSE NULL END FROM blobs",
                )?;
                let mut rows = stmt.query(params![SMALL_INLINE_FASTPATH])?;
                while let Some(r) = rows.next()? {
                    let src_rowid: i64 = r.get(0)?;
                    let hash_vec: Vec<u8> = r.get(1)?;
                    let size: i64 = r.get(2)?;
                    let storage: String = r.get(3)?;
                    let data_opt: Option<Vec<u8>> = r.get(4)?;
                    let hash = slice_to_32(&hash_vec, "blob hash")?;
                    copy_blob_row_to_bundle(
                        &src,
                        &blobs_dir,
                        &tx,
                        src_rowid,
                        &hash,
                        size,
                        &storage,
                        data_opt,
                        "export",
                    )?;
                }
            }
            // 2. Copy all records
            {
                let mut stmt = src.prepare(
                    "SELECT seq, record_hash, prev, writer, body, refs, sig FROM records ORDER BY seq ASC",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let seq: i64 = r.get(0)?;
                    let rh: Vec<u8> = r.get(1)?;
                    let prev: Vec<u8> = r.get(2)?;
                    let writer: Vec<u8> = r.get(3)?;
                    let body: Vec<u8> = r.get(4)?;
                    let refs: Vec<u8> = r.get(5)?;
                    let sig: Vec<u8> = r.get(6)?;
                    tx.execute(
                        "INSERT INTO records (seq, record_hash, prev, writer, body, refs, sig)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![seq, rh, prev, writer, body, refs, sig],
                    )?;
                }
            }
            // 3. Copy meta + set export_mode='full'
            {
                let mut stmt = src.prepare("SELECT key, value FROM meta")?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let k: String = r.get(0)?;
                    let v: String = r.get(1)?;
                    tx.execute(
                        "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                        params![k, v],
                    )?;
                }
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('export_mode', 'full')
                     ON CONFLICT(key) DO UPDATE SET value = 'full'",
                    [],
                )?;
            }
            tx.commit()?;
            Ok(())
        })();
        let _ = src.execute_batch("ROLLBACK");
        copy_res?;

        dst.execute_batch("DROP TABLE IF EXISTS fence; PRAGMA journal_mode = DELETE; VACUUM;")?;
        let check: String = dst.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(DdpError::Layer1(format!(
                "exported bundle failed integrity_check: {check}"
            )));
        }
        drop(dst);
        fs::rename(&tmp_path, output_path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}


/// Export a causal-slice static offline delivery bundle (Spec 01 §3.2):
/// Layer 1 stays domain-agnostic: caller provides precomputed `keep_seqs` (must include 1),
/// `keep_blob_hashes`, and `target_hashes`.
pub fn export_sliced_bundle(
    project_root: &Path,
    output_path: &Path,
    keep_seqs: &HashSet<i64>,
    keep_blob_hashes: &HashSet<Hash32>,
    target_hashes: &[Hash32],
) -> Result<(usize, usize)> {
    if !keep_seqs.contains(&1) {
        return Err(DdpError::Layer1(
            "causal slice must include genesis record #1".into(),
        ));
    }
    let src_db = chain_db_path(project_root);
    if !src_db.exists() {
        return Err(DdpError::NotStarted("no .ddp/chain.ddp found".into()));
    }
    let src = open_readonly(&src_db)?;
    let blobs_dir = blobs_dir_path(project_root);

    let out_parent = output_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_parent)?;
    let tmp_path = out_parent.join(format!(".ddp-export-{}.tmp", random_hex16()));
    if tmp_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    }

    let mut kept_records = 0usize;
    let mut spine_records = 0usize;

    let result = (|| -> Result<()> {
        let mut dst = Connection::open_with_flags(
            &tmp_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        dst.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = DELETE;
             PRAGMA synchronous = FULL;",
        )?;
        dst.execute_batch(BUNDLE_SCHEMA_SQL)?;

        src.execute_batch("BEGIN DEFERRED")?;
        let copy_res = (|| -> Result<()> {
            let tx = dst.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // 1. Stream-copy & materialize ONLY blobs referenced by kept records
            {
                let mut stmt = src.prepare(
                    "SELECT rowid, hash, size, storage, CASE WHEN storage = 'inline' AND size <= ?1 THEN data ELSE NULL END FROM blobs",
                )?;
                let mut rows = stmt.query(params![SMALL_INLINE_FASTPATH])?;
                while let Some(r) = rows.next()? {
                    let src_rowid: i64 = r.get(0)?;
                    let hash_vec: Vec<u8> = r.get(1)?;
                    let hash = slice_to_32(&hash_vec, "blob hash")?;
                    if !keep_blob_hashes.contains(&hash) {
                        continue;
                    }
                    let size: i64 = r.get(2)?;
                    let storage: String = r.get(3)?;
                    let data_opt: Option<Vec<u8>> = r.get(4)?;
                    copy_blob_row_to_bundle(
                        &src,
                        &blobs_dir,
                        &tx,
                        src_rowid,
                        &hash,
                        size,
                        &storage,
                        data_opt,
                        "slice export",
                    )?;
                }
            }
            // 2. Partition records into `records` (in C(T)) and `spine` (stripped)
            {
                let mut stmt = src.prepare(
                    "SELECT seq, record_hash, prev, writer, body, refs, sig FROM records ORDER BY seq ASC",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let seq: i64 = r.get(0)?;
                    let rh: Vec<u8> = r.get(1)?;
                    let prev: Vec<u8> = r.get(2)?;
                    if keep_seqs.contains(&seq) {
                        let writer: Vec<u8> = r.get(3)?;
                        let body: Vec<u8> = r.get(4)?;
                        let refs: Vec<u8> = r.get(5)?;
                        let sig: Vec<u8> = r.get(6)?;
                        tx.execute(
                            "INSERT INTO records (seq, record_hash, prev, writer, body, refs, sig)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![seq, rh, prev, writer, body, refs, sig],
                        )?;
                        kept_records += 1;
                    } else {
                        tx.execute(
                            "INSERT INTO spine (seq, record_hash, prev) VALUES (?1, ?2, ?3)",
                            params![seq, rh, prev],
                        )?;
                        spine_records += 1;
                    }
                }
            }
            // 3. Copy meta + set export_mode='slice' and targets JSON array
            {
                let mut stmt = src.prepare("SELECT key, value FROM meta")?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let k: String = r.get(0)?;
                    let v: String = r.get(1)?;
                    tx.execute(
                        "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                        params![k, v],
                    )?;
                }
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('export_mode', 'slice')
                     ON CONFLICT(key) DO UPDATE SET value = 'slice'",
                    [],
                )?;
                let targets_json = format!(
                    "[{}]",
                    target_hashes
                        .iter()
                        .map(|h| format!("\"{}\"", hex_encode(h)))
                        .collect::<Vec<_>>()
                        .join(",")
                );
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('targets', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = ?1",
                    params![targets_json],
                )?;
            }
            tx.commit()?;
            Ok(())
        })();
        let _ = src.execute_batch("ROLLBACK");
        copy_res?;

        dst.execute_batch("DROP TABLE IF EXISTS fence; PRAGMA journal_mode = DELETE; VACUUM;")?;
        let check: String = dst.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(DdpError::Layer1(format!(
                "exported slice bundle failed integrity_check: {check}"
            )));
        }
        drop(dst);
        fs::rename(&tmp_path, output_path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result?;
    Ok((kept_records, spine_records))
}

fn slice_to_32(s: &[u8], name: &str) -> Result<[u8; 32]> {
    s.try_into()
        .map_err(|_| DdpError::Layer1(format!("{name} must be 32 bytes, got {}", s.len())))
}


