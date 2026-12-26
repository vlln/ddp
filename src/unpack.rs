use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::crypto::{decode_hex32, random_hex16};
use crate::error::{DdpError, Result};
use crate::layer1::{
    get_meta, materialize_blob_to_file_verified, open_readonly, read_blob_verified, verify_layer1,
    VerifyMode,
};
use crate::layer2::{DelegationStatus, SpaceEntry};
use crate::layer3::replay_and_verify_l2_l3;
use crate::ops::project_registry_with_extra;
use crate::path_safety::{validate_safe_relpath, MAX_LOCAL_BLOB_BYTES};

pub(crate) const MAX_UNPACK_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub(crate) const MAX_UNPACK_FILE_COUNT: usize = 10_000;

#[derive(Debug, Clone)]
pub enum UnpackScope {
    /// Default scope: unpack `meta.targets` for sliced bundles, or the latest `deliver` record for full bundles.
    Default,
    Target(String),
    AllRecords,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnpackSummary {
    pub files_written: usize,
    pub total_bytes: u64,
    pub skipped_external: Vec<(i64, String, String)>, // (seq, name, source)
}

/// Safe unpack per Spec 05 §5:
/// 1. Check no -wal/-shm next to input bundle, stream-copy to private 0600 temp file
/// 2. Verify Layer 1 (OfflineBundle) + Layer 2 + Layer 3 on private copy
/// 3. Pre-check all target paths for duplicates, case conflicts, file/dir prefix conflicts, and quotas
/// 4. Write safely via component-wise mkdirat + openat(O_DIRECTORY|O_NOFOLLOW) + O_CREAT|O_EXCL (or temp+renameat on --force)
pub fn unpack_bundle(
    bundle_path: &Path,
    out_dir: &Path,
    scope: UnpackScope,
    force: bool,
) -> Result<UnpackSummary> {
    unpack_bundle_with_rules(bundle_path, out_dir, scope, force, None)
}

pub fn unpack_bundle_with_rules(
    bundle_path: &Path,
    out_dir: &Path,
    scope: UnpackScope,
    force: bool,
    extra_rules_dir: Option<&Path>,
) -> Result<UnpackSummary> {
    if !bundle_path.is_file() {
        return Err(DdpError::UnpackError(format!(
            "bundle file not found: {}",
            bundle_path.display()
        )));
    }
    let wal = PathBuf::from(format!("{}-wal", bundle_path.display()));
    let shm = PathBuf::from(format!("{}-shm", bundle_path.display()));
    if wal.exists() || shm.exists() {
        return Err(DdpError::UnpackError(
            "refusing to unpack bundle with -wal or -shm sidecar files".into(),
        ));
    }

    // 1. Stream-copy to private 0600 temp file (eliminates TOCTOU & concurrent same-UID mutation)
    let tmp_copy_path = std::env::temp_dir().join(format!("ddp-unpack-{}.ddp", random_hex16()));
    let copy_res = (|| -> Result<()> {
        let mut src = File::open(bundle_path)?;
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_copy_path)?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp_copy_path);
        return Err(e);
    }

    let res = (|| -> Result<UnpackSummary> {
        // 2. Full offline verification on private copy
        let conn = open_readonly(&tmp_copy_path)?;
        let records = verify_layer1(&conn, &tmp_copy_path, None, VerifyMode::OfflineBundle, None)?;
        let chain_id = get_meta(&conn, "chain_id")?;
        let reg = project_registry_with_extra(None, extra_rules_dir);
        let state = replay_and_verify_l2_l3(&records, &conn, None, &reg, chain_id.as_deref())?;

        // 3. Resolve extraction list
        let mut plan: Vec<(String, SpaceEntry)> = Vec::new();
        let mut skipped_external: Vec<(i64, String, String)> = Vec::new();

        let collect_target = |target_hash: [u8; 32],
                              plan: &mut Vec<(String, SpaceEntry)>,
                              skipped_external: &mut Vec<(i64, String, String)>|
         -> Result<()> {
            if let Some(entry) = state.entries_by_coord.get(&target_hash) {
                if let Some(ext) = &entry.item.external {
                    skipped_external.push((entry.seq, entry.item.name.clone(), ext.source.clone()));
                } else {
                    plan.push((entry.item.name.clone(), entry.clone()));
                }
            } else if let Some(del) = state.delegations.get(&target_hash) {
                if del.status == DelegationStatus::Open {
                    return Err(DdpError::UnpackError(format!(
                        "cannot unpack open submit delegation #{}",
                        del.seq
                    )));
                }
                for r in &del.delivered_refs {
                    let e = state.entries_by_coord.get(r).ok_or_else(|| {
                        DdpError::UnpackError("delivered ref entry missing".into())
                    })?;
                    if let Some(ext) = &e.item.external {
                        skipped_external.push((e.seq, e.item.name.clone(), ext.source.clone()));
                    } else {
                        plan.push((e.item.name.clone(), e.clone()));
                    }
                }
            } else {
                let rec = records
                    .iter()
                    .find(|r| r.record_hash == target_hash)
                    .ok_or_else(|| DdpError::UnpackError("target record not found".into()))?;
                let body_bytes = read_blob_verified(&conn, None, &rec.body)?;
                let (_, op) = crate::layer2::parse_body_op(&body_bytes)?;
                if let crate::layer2::ParsedOp::Deliver {
                    scope: del_scope, ..
                } = op
                {
                    let del = state
                        .delegations
                        .get(&del_scope)
                        .ok_or_else(|| DdpError::UnpackError("deliver scope not found".into()))?;
                    for r in &del.delivered_refs {
                        let e = state.entries_by_coord.get(r).ok_or_else(|| {
                            DdpError::UnpackError("delivered ref entry missing".into())
                        })?;
                        if let Some(ext) = &e.item.external {
                            skipped_external.push((e.seq, e.item.name.clone(), ext.source.clone()));
                        } else {
                            plan.push((e.item.name.clone(), e.clone()));
                        }
                    }
                } else {
                    return Err(DdpError::UnpackError(
                        "unsupported target record type".into(),
                    ));
                }
            }
            Ok(())
        };

        match scope {
            UnpackScope::Default => {
                let export_mode = get_meta(&conn, "export_mode")?;
                if export_mode.as_deref() == Some("slice") {
                    let targets_raw = get_meta(&conn, "targets")?.ok_or_else(|| {
                        DdpError::UnpackError("sliced bundle missing meta.targets".into())
                    })?;
                    let target_strs: Vec<String> = serde_json::from_str(&targets_raw)
                        .map_err(|e| DdpError::UnpackError(format!("invalid meta.targets: {e}")))?;
                    for ts in &target_strs {
                        let th = decode_hex32(ts)?;
                        collect_target(th, &mut plan, &mut skipped_external)?;
                    }
                } else {
                    let mut latest_deliver: Option<[u8; 32]> = None;
                    for rec in records.iter().rev() {
                        let body_bytes = read_blob_verified(&conn, None, &rec.body)?;
                        if let Ok((_, crate::layer2::ParsedOp::Deliver { .. })) =
                            crate::layer2::parse_body_op(&body_bytes)
                        {
                            latest_deliver = Some(rec.record_hash);
                            break;
                        }
                    }
                    let dh = latest_deliver.ok_or_else(|| {
                        DdpError::UnpackError(
                            "no delivered target found in bundle; specify --target <#seq> or --all-records".into(),
                        )
                    })?;
                    collect_target(dh, &mut plan, &mut skipped_external)?;
                }
            }
            UnpackScope::Target(target_str) => {
                let target_hash = state.resolve_coord(&target_str)?;
                collect_target(target_hash, &mut plan, &mut skipped_external)?;
            }
            UnpackScope::AllRecords => {
                let mut entries: Vec<&SpaceEntry> = state.entries_by_coord.values().collect();
                entries.sort_by_key(|e| e.seq);
                for e in entries {
                    if let Some(ext) = &e.item.external {
                        skipped_external.push((e.seq, e.item.name.clone(), ext.source.clone()));
                    } else {
                        let rel = format!("seq-{}/{}", e.seq, e.item.name);
                        plan.push((rel, e.clone()));
                    }
                }
            }
        }

        // Pre-check count, quotas, safe paths, duplicate/case/prefix conflicts BEFORE creating any file
        if plan.len() > MAX_UNPACK_FILE_COUNT {
            return Err(DdpError::UnpackError(format!(
                "unpack file count {} exceeds limit {MAX_UNPACK_FILE_COUNT}",
                plan.len()
            )));
        }
        let mut total_bytes = 0u64;
        for (rel, e) in &plan {
            validate_safe_relpath(rel)?;
            if e.item.size > MAX_LOCAL_BLOB_BYTES {
                return Err(DdpError::UnpackError(format!(
                    "file '{}' size {} exceeds 512 MiB limit",
                    rel, e.item.size
                )));
            }
            total_bytes = total_bytes.saturating_add(e.item.size);
            if total_bytes > MAX_UNPACK_TOTAL_BYTES {
                return Err(DdpError::UnpackError(
                    "total unpack size exceeds 2 GiB quota".into(),
                ));
            }
        }
        // O(M * D) single-pass case-insensitive file/directory prefix conflict check
        let mut seen_files: HashMap<String, &str> = HashMap::with_capacity(plan.len());
        let mut seen_dirs: HashMap<String, &str> = HashMap::with_capacity(plan.len());
        for (rel, _) in &plan {
            let lower = rel.to_ascii_lowercase();
            if let Some(&prev) = seen_files.get(&lower).or_else(|| seen_dirs.get(&lower)) {
                return Err(DdpError::UnpackError(format!(
                    "path conflict between '{}' and '{}'; use --all-records for isolated #seq directories",
                    prev, rel
                )));
            }
            // Check every ancestor directory prefix against existing files and record it in seen_dirs
            let mut slash_idx = 0usize;
            while let Some(pos) = lower[slash_idx..].find('/') {
                let dir_end = slash_idx + pos;
                let dir_prefix = &lower[..dir_end];
                if let Some(&prev) = seen_files.get(dir_prefix) {
                    return Err(DdpError::UnpackError(format!(
                        "path conflict between '{}' and '{}'; use --all-records for isolated #seq directories",
                        prev, rel
                    )));
                }
                seen_dirs
                    .entry(dir_prefix.to_string())
                    .or_insert(rel.as_str());
                slash_idx = dir_end + 1;
            }
            seen_files.insert(lower, rel.as_str());
        }

        // 4. Safe materialization using mkdirat + openat(O_DIRECTORY | O_NOFOLLOW)
        fs::create_dir_all(out_dir)?;
        let canon_out = fs::canonicalize(out_dir)?;
        let out_c = CString::new(canon_out.as_os_str().as_bytes())
            .map_err(|_| DdpError::UnpackError("invalid output directory".into()))?;
        let root_fd = unsafe {
            libc::open(
                out_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_fd < 0 {
            return Err(DdpError::Io(std::io::Error::last_os_error()));
        }
        let root_owned = unsafe { OwnedFd::from_raw_fd(root_fd) };

        let mut files_written = 0usize;
        let mut bytes_written = 0u64;

        for (rel, entry) in &plan {
            let ih = decode_hex32(&entry.item.hash)?;
            let written = write_file_safely_at(root_owned.as_raw_fd(), rel, force, |f| {
                materialize_blob_to_file_verified(&conn, None, &ih, f)
            })?;
            files_written += 1;
            bytes_written += written;
        }

        Ok(UnpackSummary {
            files_written,
            total_bytes: bytes_written,
            skipped_external,
        })
    })();

    let _ = fs::remove_file(&tmp_copy_path);
    res
}

fn write_file_safely_at(
    root_fd: i32,
    rel: &str,
    force: bool,
    write_fn: impl FnOnce(&mut File) -> Result<u64>,
) -> Result<u64> {
    let segs: Vec<&str> = rel.split('/').collect();
    let mut cur_fd = root_fd;
    let mut owned_fds: Vec<OwnedFd> = Vec::new();

    for &dir_seg in &segs[..segs.len() - 1] {
        let seg_c = CString::new(dir_seg.as_bytes())
            .map_err(|_| DdpError::UnpackError("invalid dir segment".into()))?;
        let mk = unsafe { libc::mkdirat(cur_fd, seg_c.as_ptr(), 0o755) };
        if mk < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(DdpError::Io(err));
            }
        }
        let next_fd = unsafe {
            libc::openat(
                cur_fd,
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(DdpError::UnpackError(format!(
                "refusing to traverse non-directory or symlink segment '{dir_seg}': {}",
                std::io::Error::last_os_error()
            )));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(next_fd) };
        cur_fd = owned.as_raw_fd();
        owned_fds.push(owned);
    }

    let leaf = segs[segs.len() - 1];
    let leaf_c = CString::new(leaf.as_bytes())
        .map_err(|_| DdpError::UnpackError("invalid leaf name".into()))?;

    if !force {
        let fd = unsafe {
            libc::openat(
                cur_fd,
                leaf_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd < 0 {
            return Err(DdpError::UnpackError(format!(
                "failed to create '{rel}' (exists or symlink; pass --force to overwrite): {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut f = unsafe { File::from_raw_fd(fd) };
        let written = match write_fn(&mut f) {
            Ok(n) => n,
            Err(e) => {
                drop(f);
                unsafe {
                    libc::unlinkat(cur_fd, leaf_c.as_ptr(), 0);
                }
                return Err(e);
            }
        };
        f.sync_all()?;
        Ok(written)
    } else {
        // Check leaf is not an existing directory
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc =
            unsafe { libc::fstatat(cur_fd, leaf_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            return Err(DdpError::UnpackError(format!(
                "refusing to overwrite existing directory '{rel}' with --force"
            )));
        }
        let tmp_name = format!(".ddp-tmp-{}", random_hex16());
        let tmp_c = CString::new(tmp_name.as_bytes()).unwrap();
        let fd = unsafe {
            libc::openat(
                cur_fd,
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd < 0 {
            return Err(DdpError::Io(std::io::Error::last_os_error()));
        }
        let mut f = unsafe { File::from_raw_fd(fd) };
        let written = match write_fn(&mut f).and_then(|n| {
            f.sync_all()?;
            Ok(n)
        }) {
            Ok(n) => n,
            Err(e) => {
                drop(f);
                unsafe {
                    libc::unlinkat(cur_fd, tmp_c.as_ptr(), 0);
                }
                return Err(e);
            }
        };
        drop(f);
        let rrc = unsafe { libc::renameat(cur_fd, tmp_c.as_ptr(), cur_fd, leaf_c.as_ptr()) };
        if rrc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::unlinkat(cur_fd, tmp_c.as_ptr(), 0);
            }
            return Err(DdpError::Io(err));
        }
        Ok(written)
    }
}
