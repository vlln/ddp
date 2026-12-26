use std::fs::{self, OpenOptions};
use std::io::Write;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{compiler_fence, Ordering};

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{DdpError, Result};

pub(crate) const SIGN_MAGIC: &[u8; 4] = b"DDP2";
pub const MAX_REFS: usize = 4096;

pub type Hash32 = [u8; 32];
pub type PubKey32 = [u8; 32];
pub type Sig64 = [u8; 64];

pub fn sha256(data: &[u8]) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn decode_hex32(s: &str) -> Result<Hash32> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(DdpError::InvalidInput(format!(
            "expected 64-char lowercase hex, got length {}",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out)
        .map_err(|e| DdpError::InvalidInput(format!("invalid hex: {e}")))?;
    Ok(out)
}

/// Build deterministic SignFrame per Spec 01 §1.1:
/// "DDP2" || prev(32) || writer(32) || body(32) || u16_be(len(refs)) || refs[0..n]
pub fn build_sign_frame(
    prev: &Hash32,
    writer: &PubKey32,
    body: &Hash32,
    refs: &[Hash32],
) -> Result<Vec<u8>> {
    if refs.len() > MAX_REFS {
        return Err(DdpError::Layer1(format!(
            "refs length {} exceeds MAX_REFS {}",
            refs.len(),
            MAX_REFS
        )));
    }
    let mut frame = Vec::with_capacity(4 + 32 + 32 + 32 + 2 + refs.len() * 32);
    frame.extend_from_slice(SIGN_MAGIC);
    frame.extend_from_slice(prev);
    frame.extend_from_slice(writer);
    frame.extend_from_slice(body);
    frame.extend_from_slice(&(refs.len() as u16).to_be_bytes());
    for r in refs {
        frame.extend_from_slice(r);
    }
    Ok(frame)
}

pub fn compute_record_hash(sign_frame: &[u8], sig: &Sig64) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(sign_frame);
    hasher.update(sig);
    hasher.finalize().into()
}

/// Strict RFC 8032 public key validation:
/// rejects non-canonical encodings and weak/small-order (torsion) points.
pub fn validate_pubkey_strict(pk: &PubKey32) -> Result<VerifyingKey> {
    let vk = VerifyingKey::from_bytes(pk)
        .map_err(|e| DdpError::Layer1(format!("invalid Ed25519 public key: {e}")))?;
    // Ensure canonical round-trip encoding
    if vk.to_bytes() != *pk {
        return Err(DdpError::Layer1(
            "non-canonical Ed25519 public key encoding".into(),
        ));
    }
    // Reject small-order / torsion points
    if vk.is_weak() {
        return Err(DdpError::Layer1(
            "weak/small-order Ed25519 public key rejected".into(),
        ));
    }
    Ok(vk)
}

/// Strict RFC 8032 signature verification:
/// rejects non-canonical R/A, small-order points, and S >= L malleable signatures.
pub fn verify_sig_strict(pk: &PubKey32, sign_frame: &[u8], sig: &Sig64) -> Result<()> {
    let vk = validate_pubkey_strict(pk)?;
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(sign_frame, &signature)
        .map_err(|e| DdpError::Layer1(format!("strict Ed25519 verification failed: {e}")))
}

pub fn sign_frame(sk: &SigningKey, sign_frame: &[u8]) -> Sig64 {
    sk.sign(sign_frame).to_bytes()
}

pub fn generate_keypair() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

/// On-disk key format supporting plaintext (dev-same-uid) or Argon2id + ChaCha20-Poly1305 encrypted keys.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "format")]
pub enum StoredKey {
    #[serde(rename = "ed25519-raw-hex")]
    Plaintext {
        public_key: String,
        secret_key: String,
    },
    #[serde(rename = "ed25519-argon2id-chacha20poly1305")]
    Encrypted {
        public_key: String,
        salt_hex: String,
        nonce_hex: String,
        ciphertext_hex: String,
    },
}

/// Volatile byte-slice zeroization with compiler fence (prevents dead-store elimination).
#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// RAII guard that volatile-zeroizes sensitive byte buffers on drop (including early `?` exits).
struct ZeroizeGuard<T: AsMut<[u8]>>(T);

impl<T: AsMut<[u8]>> Deref for ZeroizeGuard<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: AsMut<[u8]>> DerefMut for ZeroizeGuard<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: AsMut<[u8]>> Drop for ZeroizeGuard<T> {
    fn drop(&mut self) {
        zeroize_bytes(self.0.as_mut());
    }
}

fn read_stored_key(path: &Path) -> Result<StoredKey> {
    if fs::symlink_metadata(path).is_err() {
        return Err(DdpError::KeyMissing(format!(
            "key file not found: {}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("key")
        )));
    }
    let mut file = crate::path_safety::open_key_file_nofollow(path)?;
    let mut data = ZeroizeGuard(Vec::new());
    std::io::Read::read_to_end(&mut file, &mut data)?;
    serde_json::from_slice(&data)
        .map_err(|e| DdpError::KeyMissing(format!("corrupt key file: {e}")))
}

pub fn save_key_file(path: &Path, sk: &SigningKey, passphrase: Option<&str>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    let pk_hex = hex_encode(sk.verifying_key().as_bytes());
    let sk_raw = ZeroizeGuard(sk.to_bytes());
    let stored = match passphrase {
        None => StoredKey::Plaintext {
            public_key: pk_hex,
            secret_key: hex_encode(sk_raw.as_slice()),
        },
        Some(pass) => {
            let mut salt = [0u8; 16];
            let mut nonce_bytes = [0u8; 12];
            OsRng.fill_bytes(&mut salt);
            OsRng.fill_bytes(&mut nonce_bytes);
            let mut derived = ZeroizeGuard([0u8; 32]);
            Argon2::default()
                .hash_password_into(pass.as_bytes(), &salt, &mut *derived)
                .map_err(|e| DdpError::InvalidInput(format!("argon2id KDF failed: {e}")))?;
            let cipher = ChaCha20Poly1305::new_from_slice(&*derived)
                .map_err(|e| DdpError::InvalidInput(format!("cipher init failed: {e}")))?;
            let ciphertext = cipher
                .encrypt(Nonce::from_slice(&nonce_bytes), sk_raw.as_slice())
                .map_err(|e| DdpError::InvalidInput(format!("key encryption failed: {e}")))?;
            StoredKey::Encrypted {
                public_key: pk_hex,
                salt_hex: hex_encode(&salt),
                nonce_hex: hex_encode(&nonce_bytes),
                ciphertext_hex: hex_encode(&ciphertext),
            }
        }
    };
    let json = ZeroizeGuard(
        serde_json::to_vec_pretty(&stored)
            .map_err(|e| DdpError::InvalidInput(format!("serialize key failed: {e}")))?,
    );
    if let StoredKey::Plaintext { secret_key, .. } = stored {
        let _guard = ZeroizeGuard(secret_key.into_bytes());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&json)?;
    file.sync_all()?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn load_key_file(path: &Path, passphrase: Option<&str>) -> Result<SigningKey> {
    match read_stored_key(path)? {
        StoredKey::Plaintext {
            public_key,
            secret_key,
        } => {
            let secret_guard = ZeroizeGuard(secret_key.into_bytes());
            let secret_str = std::str::from_utf8(&secret_guard)
                .map_err(|e| DdpError::KeyMissing(format!("invalid utf8 secret key: {e}")))?;
            let sk_bytes = ZeroizeGuard(decode_hex32(secret_str)?);
            let sk = SigningKey::from_bytes(&sk_bytes);
            if hex_encode(sk.verifying_key().as_bytes()) != public_key {
                return Err(DdpError::KeyMissing(
                    "keypair public/secret mismatch".into(),
                ));
            }
            Ok(sk)
        }
        StoredKey::Encrypted {
            public_key,
            salt_hex,
            nonce_hex,
            ciphertext_hex,
        } => {
            let pass = passphrase.ok_or_else(|| {
                DdpError::KeyMissing("key is encrypted; passphrase required".into())
            })?;
            let salt = hex::decode(&salt_hex)
                .map_err(|e| DdpError::KeyMissing(format!("bad salt hex: {e}")))?;
            let nonce_bytes = hex::decode(&nonce_hex)
                .map_err(|e| DdpError::KeyMissing(format!("bad nonce hex: {e}")))?;
            let ciphertext = hex::decode(&ciphertext_hex)
                .map_err(|e| DdpError::KeyMissing(format!("bad ciphertext hex: {e}")))?;
            if nonce_bytes.len() != 12 {
                return Err(DdpError::KeyMissing("invalid nonce length".into()));
            }
            let mut derived = ZeroizeGuard([0u8; 32]);
            Argon2::default()
                .hash_password_into(pass.as_bytes(), &salt, &mut *derived)
                .map_err(|e| DdpError::KeyMissing(format!("argon2id KDF failed: {e}")))?;
            let cipher = ChaCha20Poly1305::new_from_slice(&*derived)
                .map_err(|e| DdpError::KeyMissing(format!("cipher init failed: {e}")))?;
            let plain = ZeroizeGuard(
                cipher
                    .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
                    .map_err(|_| DdpError::KeyMissing("wrong passphrase or corrupt key".into()))?,
            );
            if plain.len() != 32 {
                return Err(DdpError::KeyMissing("invalid decrypted key length".into()));
            }
            let mut sk_bytes = ZeroizeGuard([0u8; 32]);
            sk_bytes.copy_from_slice(&plain);
            let sk = SigningKey::from_bytes(&sk_bytes);
            if hex_encode(sk.verifying_key().as_bytes()) != public_key {
                return Err(DdpError::KeyMissing(
                    "keypair public/secret mismatch".into(),
                ));
            }
            Ok(sk)
        }
    }
}

pub fn load_pubkey_from_file(path: &Path) -> Result<PubKey32> {
    let pk_hex = match read_stored_key(path)? {
        StoredKey::Plaintext {
            public_key,
            secret_key,
        } => {
            let _guard = ZeroizeGuard(secret_key.into_bytes());
            public_key
        }
        StoredKey::Encrypted { public_key, .. } => public_key,
    };
    let pk = decode_hex32(&pk_hex)?;
    validate_pubkey_strict(&pk)?;
    Ok(pk)
}

pub(crate) fn random_hex16() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    hex_encode(&buf)
}
