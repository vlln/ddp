//! OS Keychain custody for the human signing key on macOS.
//!
//! Uses Security.framework directly (no `/usr/bin/security` invocation) so the private key
//! never traverses process argv or stdout. Items are scoped by a hash of the canonical project
//! root and use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (no interactive user-presence
//! prompt, so headless/CI flows do not hang). Keychain custody improves key storage but does
//! NOT upgrade `tcb_claim`: per Spec 04 §2, `isolated-uid` still requires four separate-UID
//! runtime proofs with `env_<profile>.key` held by the daemon UID.
//!
//! Prompt-safety invariants:
//! - Keychain items use the default creator-only ACL and carry a human-readable `kSecAttrLabel`
//!   (`ddp human key (<dir>)`) so any OS confirmation dialog clearly identifies the project.
//! - Ad-hoc / unsigned builds change their code hash on recompilation, so macOS will prompt
//!   for the login keychain password if a *different* binary touches an existing item's key
//!   material (`kSecUseAuthenticationUIFail` does not suppress legacy ACL prompts). Tests and
//!   callers must keep each item's lifecycle within a single binary.
//! - Custody is recorded explicitly in `.ddp/keys/human.keychain` (non-secret service name).
//!   `detect_human_key_mode` and `load_role_key` never probe the Keychain for projects without
//!   that marker, so `offline-external` projects never trigger Keychain access.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

use crate::crypto::hex_encode;
use crate::error::{DdpError, Result};

/// Stable, path-non-leaking Keychain service identifier for a project root.
pub fn service_for_project(project_root: &Path) -> String {
    let canonical = project_root
        .canonicalize()
        .unwrap_or_else(|_| project_root.to_path_buf());
    let digest = Sha256::digest(canonical.to_string_lossy().as_bytes());
    format!("ddp-v2:{}", &hex_encode(digest.as_slice())[..16])
}

#[cfg(not(target_os = "macos"))]
pub fn available() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn load_human_key(_project_root: &Path) -> Result<Option<SigningKey>> {
    Ok(None)
}

#[cfg(not(target_os = "macos"))]
pub fn save_human_key(_project_root: &Path, _sk: &SigningKey) -> Result<()> {
    Err(DdpError::InvalidInput(
        "OS Keychain is only available on macOS".into(),
    ))
}

#[cfg(not(target_os = "macos"))]
pub fn delete_human_key(_project_root: &Path) -> Result<bool> {
    Err(DdpError::InvalidInput(
        "OS Keychain is only available on macOS".into(),
    ))
}

#[cfg(not(target_os = "macos"))]
pub fn contains_human_key(_project_root: &Path) -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn load_human_key_for_service(_service: &str) -> Result<Option<SigningKey>> {
    Ok(None)
}

/// Non-secret custody marker recording that this project's `human` key lives in OS Keychain.
pub fn marker_path(project_root: &Path) -> PathBuf {
    project_root.join(".ddp/keys/human.keychain")
}

fn valid_service(service: &str) -> bool {
    service.len() == "ddp-v2:".len() + 16
        && service.starts_with("ddp-v2:")
        && service["ddp-v2:".len()..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
}

/// Service name recorded in the custody marker, or `None` when this project is not
/// Keychain-managed (e.g. `offline-external` or local file key).
pub fn marker_service(project_root: &Path) -> Option<String> {
    let p = marker_path(project_root);
    let meta = std::fs::symlink_metadata(&p).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let text = std::fs::read_to_string(&p).ok()?;
    let svc = text.trim();
    if valid_service(svc) {
        Some(svc.to_string())
    } else {
        None
    }
}

pub fn write_marker(project_root: &Path) -> Result<()> {
    let p = marker_path(project_root);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(p, format!("{}\n", service_for_project(project_root)))?;
    Ok(())
}

pub fn remove_marker(project_root: &Path) -> Result<()> {
    match std::fs::remove_file(marker_path(project_root)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::ffi::{c_char, c_void, CString};
    use std::ptr::{addr_of, null, null_mut};

    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFBooleanTrue: *const c_void;
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;

        static kSecClass: *const c_void;
        static kSecClassGenericPassword: *const c_void;
        static kSecAttrService: *const c_void;
        static kSecAttrAccount: *const c_void;
        static kSecAttrLabel: *const c_void;
        static kSecValueData: *const c_void;
        static kSecReturnData: *const c_void;
        static kSecMatchLimit: *const c_void;
        static kSecMatchLimitOne: *const c_void;
        static kSecAttrAccessible: *const c_void;
        static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: *const c_void;

        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFDictionaryCreateMutable(
            alloc: *const c_void,
            capacity: isize,
            key_call_backs: *const c_void,
            value_call_backs: *const c_void,
        ) -> *mut c_void;
        fn CFDictionarySetValue(dict: *mut c_void, key: *const c_void, value: *const c_void);
        fn CFDataCreate(alloc: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
        fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
        fn CFDataGetLength(data: *const c_void) -> isize;
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecItemAdd(query: *const c_void, result: *mut *const c_void) -> i32;
        fn SecItemCopyMatching(query: *const c_void, result: *mut *const c_void) -> i32;
        fn SecItemUpdate(query: *const c_void, attributes: *const c_void) -> i32;
        fn SecItemDelete(query: *const c_void) -> i32;
    }

    /// RAII release for CoreFoundation / Security objects.
    struct CfPtr(*const c_void);

    impl Drop for CfPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_string(s: &str) -> Result<CfPtr> {
        let c =
            CString::new(s).map_err(|_| DdpError::InvalidInput("NUL in keychain string".into()))?;
        let ptr =
            unsafe { CFStringCreateWithCString(null(), c.as_ptr(), K_CF_STRING_ENCODING_UTF8) };
        if ptr.is_null() {
            return Err(DdpError::InvalidInput(
                "CFStringCreateWithCString failed".into(),
            ));
        }
        Ok(CfPtr(ptr))
    }

    fn new_dict() -> CfPtr {
        let key_cbs = addr_of!(kCFTypeDictionaryKeyCallBacks).cast();
        let val_cbs = addr_of!(kCFTypeDictionaryValueCallBacks).cast();
        let p = unsafe { CFDictionaryCreateMutable(null(), 0, key_cbs, val_cbs) };
        assert!(!p.is_null(), "CFDictionaryCreateMutable failed");
        CfPtr(p)
    }

    fn set(dict: &CfPtr, key: *const c_void, value: *const c_void) {
        unsafe { CFDictionarySetValue(dict.0.cast_mut(), key, value) };
    }

    fn base_query(service: &str) -> Result<CfPtr> {
        let svc = cf_string(service)?;
        let acct = cf_string("human")?;
        let q = new_dict();
        unsafe {
            set(&q, kSecClass, kSecClassGenericPassword);
            set(&q, kSecAttrService, svc.0);
            set(&q, kSecAttrAccount, acct.0);
        }
        Ok(q)
    }

    fn osstatus_err(status: i32, op: &str) -> DdpError {
        DdpError::InvalidInput(format!("macOS Keychain {op} failed (OSStatus {status})"))
    }

    pub fn available() -> bool {
        true
    }

    fn item_label(service: &str) -> String {
        // Human-readable dialog label. Include the short service suffix (never the private key)
        // so even moved directories or multiple services are distinguishable in Keychain Access.
        let short = service.strip_prefix("ddp-v2:").unwrap_or(service);
        let short8: String = short.chars().take(8).collect();
        format!("ddp human key (ddp-v2:{short8})")
    }

    pub fn load_human_key(project_root: &Path) -> Result<Option<SigningKey>> {
        load_human_key_for_service(&service_for_project(project_root))
    }

    pub fn load_human_key_for_service(service: &str) -> Result<Option<SigningKey>> {
        if !valid_service(service) {
            return Err(DdpError::InvalidInput("invalid keychain service".into()));
        }
        let q = base_query(service)?;
        let cf_true = unsafe { kCFBooleanTrue };
        unsafe {
            set(&q, kSecReturnData, cf_true);
            set(&q, kSecMatchLimit, kSecMatchLimitOne);
        }
        let mut found: *const c_void = null();
        let status = unsafe { SecItemCopyMatching(q.0, &mut found) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(osstatus_err(status, "lookup"));
        }
        let data = CfPtr(found);
        let bytes = unsafe { CFDataGetBytePtr(data.0) };
        let len = unsafe { CFDataGetLength(data.0) };
        if bytes.is_null() || len != 32 {
            return Err(DdpError::KeyMissing(format!(
                "macOS Keychain human key is not 32 bytes (len={len}, null={})",
                bytes.is_null()
            )));
        }
        let mut raw = [0u8; 32];
        unsafe { std::ptr::copy_nonoverlapping(bytes, raw.as_mut_ptr(), 32) };
        let sk = SigningKey::from_bytes(&raw);
        raw.fill(0);
        Ok(Some(sk))
    }

    pub fn save_human_key(project_root: &Path, sk: &SigningKey) -> Result<()> {
        let service = service_for_project(project_root);
        let q = base_query(&service)?;
        let mut raw = sk.to_bytes();
        let data = unsafe { CFDataCreate(null(), raw.as_ptr(), 32) };
        raw.fill(0);
        if data.is_null() {
            return Err(DdpError::InvalidInput("CFDataCreate failed".into()));
        }
        let data = CfPtr(data);
        // SecItemAdd needs class + service + account + kSecValueData in the same dictionary.
        let label = cf_string(&item_label(&service))?;
        unsafe {
            set(&q, kSecValueData, data.0);
            set(&q, kSecAttrLabel, label.0);
            set(
                &q,
                kSecAttrAccessible,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            );
        }
        let status = unsafe { SecItemAdd(q.0, null_mut()) };
        if status == 0 {
            return Ok(());
        }
        if status == ERR_SEC_DUPLICATE_ITEM {
            let query = base_query(&service)?;
            let attrs = new_dict();
            unsafe {
                set(&attrs, kSecValueData, data.0);
                set(&attrs, kSecAttrLabel, label.0);
                set(
                    &attrs,
                    kSecAttrAccessible,
                    kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                );
            }
            let upd = unsafe { SecItemUpdate(query.0, attrs.0) };
            if upd == 0 {
                return Ok(());
            }
            return Err(osstatus_err(upd, "update"));
        }
        Err(osstatus_err(status, "add"))
    }

    pub fn delete_human_key(project_root: &Path) -> Result<bool> {
        let q = base_query(&service_for_project(project_root))?;
        let status = unsafe { SecItemDelete(q.0) };
        if status == 0 {
            Ok(true)
        } else if status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(false)
        } else {
            Err(osstatus_err(status, "delete"))
        }
    }

    /// Check item presence without reading key material into memory.
    pub fn contains_human_key(project_root: &Path) -> bool {
        match base_query(&service_for_project(project_root)) {
            Ok(q) => {
                let mut found: *const c_void = null();
                unsafe { SecItemCopyMatching(q.0, &mut found) == 0 }
            }
            Err(_) => false,
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::{
    available, contains_human_key, delete_human_key, load_human_key, load_human_key_for_service,
    save_human_key,
};
