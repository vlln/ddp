use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::crypto::{hex_encode, random_hex16, Hash32};
use crate::error::{DdpError, Result};

pub(crate) const MAX_LOCAL_BLOB_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const INLINE_BLOB_THRESHOLD: u64 = 256 * 1024; // 256 KiB
pub(crate) const MAX_HINT_BYTES: usize = 2000;

/// Returns true if `c` is an ASCII control char or Unicode Bidi override/isolate char.
pub(crate) fn is_forbidden_char(c: char) -> bool {
    if c.is_ascii_control() {
        return true;
    }
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

pub(crate) fn contains_forbidden_chars(s: &str) -> bool {
    s.chars().any(is_forbidden_char)
}

/// Validate identifier / pattern fields per Spec 02 §2.
pub fn validate_bounded_string(s: &str, max_bytes: usize, field: &str) -> Result<()> {
    if s.is_empty() {
        return Err(DdpError::Layer2(format!("{field} must be non-empty")));
    }
    if s.len() > max_bytes {
        return Err(DdpError::Layer2(format!(
            "{field} exceeds {max_bytes} bytes (got {})",
            s.len()
        )));
    }
    if contains_forbidden_chars(s) {
        return Err(DdpError::Layer2(format!(
            "{field} contains forbidden ASCII control or Unicode Bidi characters"
        )));
    }
    Ok(())
}

/// Validate Item.name safe relative path per Spec 02 §1.
pub fn validate_safe_relpath(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 256 {
        return Err(DdpError::Layer2(format!(
            "invalid relative path length: {} bytes",
            name.len()
        )));
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err(DdpError::Layer2(format!(
            "relative path must not start or end with '/': {name}"
        )));
    }
    if name.contains('\\') || contains_forbidden_chars(name) {
        return Err(DdpError::Layer2(format!(
            "relative path contains forbidden characters: {name}"
        )));
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(DdpError::Layer2(format!(
                "relative path contains invalid segment '{seg}': {name}"
            )));
        }
    }
    Ok(())
}

/// Sanitize Checker hint per Spec 03 §1:
/// strip ASCII control and Unicode Bidi chars, truncate to <= 2000 bytes on UTF-8 char boundary.
pub(crate) fn sanitize_hint(hint: &str) -> String {
    let cleaned: String = hint
        .chars()
        .map(|c| {
            if c == '\n' || c == '\t' {
                ' '
            } else if is_forbidden_char(c) {
                '\0'
            } else {
                c
            }
        })
        .filter(|&c| c != '\0')
        .collect();
    if cleaned.len() <= MAX_HINT_BYTES {
        return cleaned;
    }
    let mut end = MAX_HINT_BYTES;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_string()
}

/// Case-sensitive POSIX `/` glob matcher per Spec 02 §2.3 #2:
/// - `*` matches any sequence of chars within a single segment (does not cross `/`)
/// - `**` matches across multiple segments; `**/` matches ZERO or more directory levels
pub(crate) fn glob_match(pattern: &str, path: &str) -> bool {
    // Fast paths: zero heap allocations for the vast majority of patterns
    if pattern == "**" {
        return true;
    }
    if pattern == "*" {
        return !path.contains('/');
    }
    if !pattern.contains('*') {
        return pattern == path;
    }
    if !pattern.contains("**") {
        let mut pi = pattern.split('/');
        let mut si = path.split('/');
        loop {
            match (pi.next(), si.next()) {
                (Some(p), Some(s)) => {
                    if !segment_match(p, s) {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    }
    // General case with `**`: 1D rolling DP over path segments (O(S) space)
    let path_segs: Vec<&str> = path.split('/').collect();
    let n = path_segs.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    let mut next = vec![false; n + 1];
    for pseg in pattern.split('/') {
        if pseg == "**" {
            // `**` matches zero segments (keep dp[j]) OR >=1 segments (propagate left-to-right)
            for j in 1..=n {
                dp[j] = dp[j] || dp[j - 1];
            }
        } else {
            next[0] = false;
            for j in 1..=n {
                next[j] = dp[j - 1] && segment_match(pseg, path_segs[j - 1]);
            }
            std::mem::swap(&mut dp, &mut next);
        }
    }
    dp[n]
}

fn segment_match(pat: &str, seg: &str) -> bool {
    let p = pat.as_bytes();
    let s = seg.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_s = si;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Open a regular file strictly inside `project_root` using component-wise `openat(..., O_NOFOLLOW)`.
/// Hard-rejects `.ddp` directory and any symlink/non-regular file.
pub(crate) fn open_workspace_file_nofollow(project_root: &Path, relpath: &str) -> Result<File> {
    validate_safe_relpath(relpath)?;
    let segs: Vec<&str> = relpath.split('/').collect();
    if segs.first() == Some(&".ddp") {
        return Err(DdpError::InvalidInput(
            "access to .ddp/ internal directory is strictly forbidden".into(),
        ));
    }

    let root_cstr = CString::new(project_root.as_os_str().as_bytes())
        .map_err(|_| DdpError::InvalidInput("invalid project root path".into()))?;
    let root_fd = unsafe {
        libc::open(
            root_cstr.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(DdpError::Io(std::io::Error::last_os_error()));
    }
    let mut cur_dir = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for &dir_seg in &segs[..segs.len() - 1] {
        let seg_c = CString::new(dir_seg.as_bytes())
            .map_err(|_| DdpError::InvalidInput("invalid path segment".into()))?;
        let next_fd = unsafe {
            libc::openat(
                cur_dir.as_raw_fd(),
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(DdpError::InvalidInput(format!(
                "failed to traverse directory component '{dir_seg}' (symlink or missing): {}",
                std::io::Error::last_os_error()
            )));
        }
        cur_dir = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    let leaf = segs[segs.len() - 1];
    let leaf_c = CString::new(leaf.as_bytes())
        .map_err(|_| DdpError::InvalidInput("invalid leaf filename".into()))?;
    let leaf_fd = unsafe {
        libc::openat(
            cur_dir.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if leaf_fd < 0 {
        return Err(DdpError::InvalidInput(format!(
            "failed to open file '{relpath}' with O_NOFOLLOW: {}",
            std::io::Error::last_os_error()
        )));
    }
    let file = unsafe { File::from_raw_fd(leaf_fd) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(DdpError::InvalidInput(format!(
            "path '{relpath}' is not a regular file"
        )));
    }
    Ok(file)
}


/// Open a regular, non-hardlinked output file strictly inside `sandbox_dir` using component-wise
/// `openat(..., O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`.
/// - Returns `Ok(None)` ONLY when the path genuinely does not exist (`ENOENT`) and no intermediate
///   component is a symlink.
/// - Hard-fails with `DdpError::ExecError` on any intermediate or leaf symlink (`ELOOP`),
///   non-directory intermediate (`ENOTDIR`), non-regular file (FIFO/socket/device/dir), or hardlink (`nlink > 1`).
pub(crate) fn open_sandbox_output_nofollow(sandbox_dir: &Path, relpath: &str) -> Result<Option<File>> {
    validate_safe_relpath(relpath)?;
    let segs: Vec<&str> = relpath.split('/').collect();

    let root_cstr = CString::new(sandbox_dir.as_os_str().as_bytes())
        .map_err(|_| DdpError::ExecError("invalid sandbox root path".into()))?;
    let root_fd = unsafe {
        libc::open(
            root_cstr.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(DdpError::Io(std::io::Error::last_os_error()));
    }
    let mut cur_dir = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for &dir_seg in &segs[..segs.len() - 1] {
        let seg_c = CString::new(dir_seg.as_bytes())
            .map_err(|_| DdpError::ExecError("invalid output directory segment".into()))?;
        let next_fd = unsafe {
            libc::openat(
                cur_dir.as_raw_fd(),
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(DdpError::ExecError(format!(
                "command output '{relpath}' traversed forbidden directory component '{dir_seg}' (symlink or non-directory): {err}"
            )));
        }
        cur_dir = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    let leaf = segs[segs.len() - 1];
    let leaf_c = CString::new(leaf.as_bytes())
        .map_err(|_| DdpError::ExecError("invalid output leaf filename".into()))?;
    let leaf_fd = unsafe {
        libc::openat(
            cur_dir.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if leaf_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(DdpError::ExecError(format!(
            "command output '{relpath}' cannot be safely opened with O_NOFOLLOW (symlink/forbidden): {err}"
        )));
    }
    let file = unsafe { File::from_raw_fd(leaf_fd) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(DdpError::ExecError(format!(
            "command output '{relpath}' is not a regular file (symlink/fifo/socket/device forbidden)"
        )));
    }
    if meta.nlink() > 1 {
        return Err(DdpError::ExecError(format!(
            "command output '{relpath}' is a hardlink (nlink > 1 forbidden)"
        )));
    }
    Ok(Some(file))
}

/// Validate and open an external file per Spec 04 §3.4:
/// resolves controlled OS ancestor symlinks on parent dir, opens target with `O_NOFOLLOW`,
/// and hard-rejects any path resolving inside `<project_root>/.ddp`.
pub(crate) fn open_external_file_nofollow(project_root: &Path, source: &str) -> Result<File> {
    if source.is_empty() || source.len() > 1024 || contains_forbidden_chars(source) {
        return Err(DdpError::InvalidInput("invalid external source path".into()));
    }
    let raw_path = PathBuf::from(source);
    let abs_path = if raw_path.is_absolute() {
        raw_path
    } else {
        project_root.join(raw_path)
    };
    let parent = abs_path
        .parent()
        .ok_or_else(|| DdpError::InvalidInput("external source has no parent directory".into()))?;
    let file_name = abs_path
        .file_name()
        .ok_or_else(|| DdpError::InvalidInput("external source has no file name".into()))?;

    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        DdpError::InvalidInput(format!("cannot resolve external parent directory: {e}"))
    })?;
    let canon_root = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let ddp_dir = canon_root.join(".ddp");

    let candidate = canon_parent.join(file_name);
    if candidate == ddp_dir || candidate.starts_with(&ddp_dir) {
        return Err(DdpError::InvalidInput(
            "external source resolving inside .ddp/ is strictly forbidden".into(),
        ));
    }

    let parent_c = CString::new(canon_parent.as_os_str().as_bytes())
        .map_err(|_| DdpError::InvalidInput("invalid parent path".into()))?;
    let parent_fd = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if parent_fd < 0 {
        return Err(DdpError::Io(std::io::Error::last_os_error()));
    }
    let parent_owned = unsafe { OwnedFd::from_raw_fd(parent_fd) };

    let leaf_c = CString::new(file_name.as_bytes())
        .map_err(|_| DdpError::InvalidInput("invalid external filename".into()))?;
    let fd = unsafe {
        libc::openat(
            parent_owned.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(DdpError::InvalidInput(format!(
            "cannot open external source with O_NOFOLLOW: {}",
            std::io::Error::last_os_error()
        )));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(DdpError::InvalidInput(
            "external source must be a regular file".into(),
        ));
    }
    Ok(file)
}

/// Check that a lexical/canonical external source string does not point inside `.ddp/`.
pub(crate) fn reject_ddp_external_source(project_root: &Path, source: &str) -> Result<()> {
    let raw_path = PathBuf::from(source);
    let abs_path = if raw_path.is_absolute() {
        raw_path
    } else {
        project_root.join(raw_path)
    };
    let canon_root = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let ddp_dir = canon_root.join(".ddp");

    // Check normalized lexical components as well as canonicalized parent if it exists
    let mut normalized = PathBuf::new();
    for comp in abs_path.components() {
        match comp {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    if normalized == ddp_dir || normalized.starts_with(&ddp_dir) {
        return Err(DdpError::InvalidInput(
            "external.source inside .ddp/ is strictly forbidden".into(),
        ));
    }
    if let Some(parent) = abs_path.parent() {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            if let Some(fname) = abs_path.file_name() {
                let candidate = canon_parent.join(fname);
                if candidate == ddp_dir || candidate.starts_with(&ddp_dir) {
                    return Err(DdpError::InvalidInput(
                        "external.source resolving inside .ddp/ is strictly forbidden".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Stream-hash an already-opened file from offset 0.
pub(crate) fn hash_open_file(file: &mut File) -> Result<(Hash32, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().into(), total))
}

/// Result of ingesting a controlled file into CAS (never uses hardlinks).
pub struct IngestedBlob {
    pub hash: Hash32,
    pub size: u64,
    pub inline_data: Option<Vec<u8>>,
}

/// Ingest an open regular file into CAS without hardlinks per Spec 04 §3.2:
/// - Rejects files > 512 MiB
/// - Small files (<= 256 KiB) returned inline
/// - Larger files copied via Linux FICLONE CoW (when supported) or streaming copy into a fresh
///   private inode, hashed, fsynced, atomically renamed to `.ddp/blobs/<hex[0:2]>/<hex>`,
///   and parent dir fsynced.
pub fn ingest_open_file_to_cas(blobs_dir: &Path, src: &mut File) -> Result<IngestedBlob> {
    let meta = src.metadata()?;
    if !meta.file_type().is_file() {
        return Err(DdpError::InvalidInput(
            "cannot ingest non-regular file into CAS".into(),
        ));
    }
    if meta.file_type().is_symlink() {
        return Err(DdpError::InvalidInput(
            "cannot ingest symlink into CAS".into(),
        ));
    }
    let reported_size = meta.len();
    if reported_size > MAX_LOCAL_BLOB_BYTES {
        return Err(DdpError::InvalidInput(format!(
            "file size {reported_size} exceeds 512 MiB local CAS limit; use external pointer"
        )));
    }

    src.seek(SeekFrom::Start(0))?;
    if reported_size <= INLINE_BLOB_THRESHOLD {
        let mut data = Vec::with_capacity(reported_size as usize);
        src.read_to_end(&mut data)?;
        if data.len() as u64 > MAX_LOCAL_BLOB_BYTES {
            return Err(DdpError::InvalidInput(
                "file grew beyond 512 MiB limit during read".into(),
            ));
        }
        let hash = crate::crypto::sha256(&data);
        let size = data.len() as u64;
        return Ok(IngestedBlob {
            hash,
            size,
            inline_data: Some(data),
        });
    }

    // Large controlled file -> private temp inode -> FICLONE or stream copy -> hash -> fsync -> atomic rename
    let tmp_dir = blobs_dir.join(".tmp");
    fs::create_dir_all(&tmp_dir)?;
    let tmp_path = tmp_dir.join(format!("ingest-{}", random_hex16()));
    let macos_cloned = try_macos_fclonefileat(src, &tmp_path);
    let mut dst = if macos_cloned {
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        OpenOptions::new().read(true).write(true).open(&tmp_path)?
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?
    };

    let cloned = macos_cloned || try_ficlone(src, &dst);
    let (hash, size) = if cloned {
        hash_open_file(&mut dst)?
    } else {
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 128 * 1024];
        let mut total = 0u64;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_LOCAL_BLOB_BYTES {
                drop(dst);
                let _ = fs::remove_file(&tmp_path);
                return Err(DdpError::InvalidInput(
                    "file exceeds 512 MiB local CAS limit".into(),
                ));
            }
            dst.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
        }
        (hasher.finalize().into(), total)
    };

    if size > MAX_LOCAL_BLOB_BYTES {
        drop(dst);
        let _ = fs::remove_file(&tmp_path);
        return Err(DdpError::InvalidInput(
            "file exceeds 512 MiB local CAS limit".into(),
        ));
    }

    dst.sync_all()?;
    drop(dst);
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444))?;

    let hex = hex_encode(&hash);
    let shard_dir = blobs_dir.join(&hex[0..2]);
    fs::create_dir_all(&shard_dir)?;
    let final_path = shard_dir.join(&hex);
    if final_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    } else {
        fs::rename(&tmp_path, &final_path)?;
        fsync_dir(&shard_dir)?;
    }

    Ok(IngestedBlob {
        hash,
        size,
        inline_data: None,
    })
}

/// Try Linux FICLONE (CoW reflink) ioctl; returns true if supported and succeeded.
#[cfg(target_os = "linux")]
pub(crate) fn try_ficlone(src: &File, dst: &File) -> bool {
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE, src.as_raw_fd()) };
    rc == 0
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn try_ficlone(_src: &File, _dst: &File) -> bool {
    false
}

/// Try macOS APFS `fclonefileat(2)` (O(1) CoW clone with independent inode from an open FD, zero TOCTOU).
/// `dst_path` must not exist yet. Returns `false` on non-macOS or unsupported filesystems.
#[cfg(target_os = "macos")]
pub(crate) fn try_macos_fclonefileat(src: &File, dst_path: &Path) -> bool {
    use std::ffi::CString;
    extern "C" {
        fn fclonefileat(
            srcfd: libc::c_int,
            dst_dirfd: libc::c_int,
            dst: *const libc::c_char,
            flags: u32,
        ) -> libc::c_int;
    }
    const CLONE_NOFOLLOW: u32 = 0x0001;
    let Ok(c_dst) = CString::new(dst_path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let rc = unsafe { fclonefileat(src.as_raw_fd(), libc::AT_FDCWD, c_dst.as_ptr(), CLONE_NOFOLLOW) };
    rc == 0
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn try_macos_fclonefileat(_src: &File, _dst_path: &Path) -> bool {
    false
}

pub fn fsync_dir(dir: &Path) -> Result<()> {
    let f = File::open(dir)?;
    f.sync_all()?;
    Ok(())
}

/// Verify no symlink exists along `.ddp` and its subpaths under `project_root` (Spec 05 §2 #3).
pub fn verify_ddp_dir_no_symlinks(project_root: &Path) -> Result<()> {
    let ddp = project_root.join(".ddp");
    if !ddp.exists() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(&ddp)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(DdpError::InvalidInput(
            ".ddp must be a real directory, not a symlink".into(),
        ));
    }
    let keys = ddp.join("keys");
    if keys.exists() {
        let km = fs::symlink_metadata(&keys)?;
        if km.file_type().is_symlink() || !km.file_type().is_dir() {
            return Err(DdpError::InvalidInput(
                ".ddp/keys must be a real directory, not a symlink".into(),
            ));
        }
        let mode = km.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(DdpError::InvalidInput(format!(
                ".ddp/keys permissions {:o} are too open (must be 0700)",
                mode
            )));
        }
    }
    for sub in ["blobs", "hooks"] {
        let sub_path = ddp.join(sub);
        if let Ok(sm) = fs::symlink_metadata(&sub_path) {
            if sm.file_type().is_symlink() || !sm.file_type().is_dir() {
                return Err(DdpError::InvalidInput(format!(
                    ".ddp/{sub} must be a real directory, not a symlink"
                )));
            }
        }
    }
    let chain = ddp.join("chain.ddp");
    if let Ok(cm) = fs::symlink_metadata(&chain) {
        if cm.file_type().is_symlink() {
            return Err(DdpError::InvalidInput(
                ".ddp/chain.ddp must be a regular file, not a symlink".into(),
            ));
        }
    }
    Ok(())
}

/// Open a signing key file with `O_NOFOLLOW` and verify via `fstat` that:
/// - its parent directory (e.g. `.ddp/keys`) is a real directory (not a symlink) with mode `0700` (no group/other bits),
/// - the target is a regular file (not a symlink, FIFO, dir, or device), and
/// - on Unix, its mode has no group/other permission bits (`mode & 0o077 == 0`, i.e., `0600` or stricter).
pub fn open_key_file_nofollow(path: &Path) -> Result<File> {
    let parent = path
        .parent()
        .ok_or_else(|| DdpError::KeyMissing("key file path has no parent directory".into()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| DdpError::KeyMissing("key file path has no file name".into()))?;

    let parent_c = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| DdpError::KeyMissing("invalid key directory path".into()))?;
    let parent_fd = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if parent_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(DdpError::KeyMissing(format!(
            "cannot open key directory '{}' with O_NOFOLLOW (symlink or missing): {err}",
            parent.display()
        )));
    }
    let parent_owned = unsafe { OwnedFd::from_raw_fd(parent_fd) };
    let parent_file = unsafe { File::from_raw_fd(parent_owned.as_raw_fd()) };
    let parent_meta = parent_file.metadata();
    // Prevent double-close: forget parent_file since parent_owned owns the fd
    let parent_meta = match parent_meta {
        Ok(m) => {
            std::mem::forget(parent_file);
            m
        }
        Err(e) => {
            std::mem::forget(parent_file);
            return Err(DdpError::Io(e));
        }
    };
    if !parent_meta.file_type().is_dir() {
        return Err(DdpError::KeyMissing(format!(
            "key directory '{}' is not a directory",
            parent.display()
        )));
    }
    let parent_mode = parent_meta.mode() & 0o777;
    if parent_mode & 0o077 != 0 {
        return Err(DdpError::KeyMissing(format!(
            "key directory '{}' permissions {:04o} are too open (must be 0700 or stricter)",
            parent.display(),
            parent_mode
        )));
    }

    let leaf_c = CString::new(file_name.as_bytes())
        .map_err(|_| DdpError::KeyMissing("invalid key file name".into()))?;
    let leaf_fd = unsafe {
        libc::openat(
            parent_owned.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if leaf_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(DdpError::KeyMissing(format!(
            "cannot open key file '{}' with O_NOFOLLOW (symlink or missing): {err}",
            file_name.to_string_lossy()
        )));
    }
    let file = unsafe { File::from_raw_fd(leaf_fd) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(DdpError::KeyMissing(format!(
            "key file '{}' is not a regular file",
            file_name.to_string_lossy()
        )));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(DdpError::KeyMissing(format!(
            "key file '{}' permissions {:04o} are too open (must be 0600 or stricter)",
            file_name.to_string_lossy(),
            mode
        )));
    }
    Ok(file)
}

/// Check if two relative paths have a file/directory prefix conflict (Spec 05 §5 #2).
pub fn has_prefix_conflict(a: &str, b: &str) -> bool {
    let a_low = a.to_ascii_lowercase();
    let b_low = b.to_ascii_lowercase();
    if a_low == b_low {
        return true;
    }
    (b_low.starts_with(&a_low) && b_low.as_bytes().get(a_low.len()) == Some(&b'/'))
        || (a_low.starts_with(&b_low) && a_low.as_bytes().get(b_low.len()) == Some(&b'/'))
}

