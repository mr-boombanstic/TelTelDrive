//! Audited authenticated encryption primitives for TelTelDrive.
//!
//! Format design (`TTDV1`):
//! - **Master Key**: 256-bit random key generated via OS CSPRNG (`getrandom`).
//! - **Key Wrapping**: `Argon2id` (default 64 MiB, t=3, p=1) derives a 256-bit KEK,
//!   which wraps the master key with `XChaCha20-Poly1305` and AAD binding the vault
//!   version, vault ID, salt, and KDF parameters (preventing parameter tampering).
//! - **Per-File Key**: `HKDF-SHA256(ikm=master_key, salt=file_salt, info="telteldrive:file-key-v1" || file_id)`.
//! - **Chunked AEAD**: Every 256 KiB chunk is encrypted independently with
//!   `XChaCha20-Poly1305` using a **fresh random 24-byte nonce** stored with the chunk:
//!   `[24-byte nonce][ciphertext][16-byte Poly1305 tag]`.
//!   AAD binds `b"TTDV1" || file_id (32B) || chunk_index (u64 LE) || is_last (u8) || plain_len (u32 LE)`.
//!
//! This provides:
//! 1. **O(1) seekable random access** (video playback & byte-range reads).
//! 2. **Zero nonce-reuse risk** even if chunks are rewritten or uploads retried.
//! 3. **Full integrity & authenticity** (tampering, bit-flips, chunk swapping,
//!    cross-file splicing, and truncation are all cryptographically rejected).

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{
    CHUNK_PLAIN_SIZE, CHUNK_WIRE_SIZE, NONCE_SIZE, TAG_SIZE, check_password_policy,
};

const MAGIC_CHUNK_V1: &[u8; 5] = b"TTDV1";
const VAULT_AAD_DOMAIN: &[u8] = b"telteldrive:vault-v1";
const FILE_KEY_DOMAIN: &[u8] = b"telteldrive:file-key-v1";
const KEY_ID_DOMAIN: &[u8] = b"telteldrive:key-id-v1";
const RECOVERY_PREFIX: &str = "TTD1";

pub const MASTER_KEY_SIZE: usize = 32;
pub const FILE_ID_SIZE: usize = 32;
pub const SALT_SIZE: usize = 16;

// Bounded Argon2id parameter ranges to prevent memory/CPU DoS via tampered vault files.
const MIN_ARGON_MEM_KIB: u32 = 8 * 1024; // 8 MiB (allows fast unit tests)
const MAX_ARGON_MEM_KIB: u32 = 512 * 1024; // 512 MiB ceiling
const MIN_ARGON_ITER: u32 = 1;
const MAX_ARGON_ITER: u32 = 20;
const MIN_ARGON_PAR: u32 = 1;
const MAX_ARGON_PAR: u32 = 16;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("CSPRNG failure: {0}")]
    Rng(String),
    #[error("Password rejected: {0}")]
    WeakPassword(String),
    #[error("Invalid KDF parameters: {0}")]
    InvalidKdfParams(String),
    #[error("Key derivation failed: {0}")]
    Kdf(String),
    #[error("Authentication failed (wrong password or corrupted/tampered data)")]
    AuthenticationFailed,
    #[error("Invalid ciphertext format: {0}")]
    InvalidFormat(String),
    #[error("Invalid file identifier (expected 64 hex chars / 32 bytes)")]
    InvalidFileId,
    #[error("Invalid recovery kit: {0}")]
    InvalidRecoveryKit(String),
    #[error("Arithmetic overflow computing chunk offset")]
    OffsetOverflow,
}

/// Fill a byte slice from the OS cryptographic random number generator.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|e| CryptoError::Rng(e.to_string()))
}

/// Generates a random 32-byte identifier encoded as lowercase hex (64 chars).
pub fn random_id_hex() -> Result<String, CryptoError> {
    let mut bytes = [0u8; FILE_ID_SIZE];
    fill_random(&mut bytes)?;
    Ok(hex::encode(bytes))
}

/// Generates an opaque filename safe for Telegram documents (leaks zero file metadata).
pub fn random_opaque_filename() -> Result<String, CryptoError> {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes)?;
    Ok(format!("{}.ttd", hex::encode(bytes)))
}

/// Zeroizing 256-bit vault master key with redacted `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_SIZE]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    /// Generates a new random 256-bit master key.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; MASTER_KEY_SIZE];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Reconstructs a `MasterKey` from raw bytes (zeroing the caller's slice is the caller's job).
    pub fn from_bytes(bytes: [u8; MASTER_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Exposes the raw key bytes strictly within cryptographic primitives.
    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_SIZE] {
        &self.0
    }

    /// Returns a short non-secret fingerprint (16 hex chars) for sanity checking key matches.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(KEY_ID_DOMAIN);
        hasher.update(self.0);
        let digest = hasher.finalize();
        hex::encode(&digest[..8])
    }

    /// Derives a deterministic, non-secret `vault_id` from the master key.
    /// Because SHA-256 is one-way, this reveals zero bits of `MasterKey` while
    /// allowing a `TTD1-...` Recovery Kit alone to locate and decrypt the
    /// pinned Telegram index snapshot on a brand-new device.
    pub fn derived_vault_id(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"telteldrive:vault-id-v1");
        hasher.update(self.0);
        hex::encode(hasher.finalize())
    }
}

/// Zeroizing 256-bit per-file key derived via HKDF-SHA256.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FileKey([u8; 32]);

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKey([REDACTED])")
    }
}

/// Argon2id parameters stored in the vault header.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultKdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for VaultKdfParams {
    fn default() -> Self {
        // OWASP-recommended Argon2id baseline: 64 MiB RAM, 3 iterations, 1 lane.
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl VaultKdfParams {
    /// Lower-memory parameters ONLY for unit tests (never used as default in production).
    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    pub fn validate(&self) -> Result<Params, CryptoError> {
        if !(MIN_ARGON_MEM_KIB..=MAX_ARGON_MEM_KIB).contains(&self.memory_kib) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "memory_kib {} out of safe range [{MIN_ARGON_MEM_KIB}, {MAX_ARGON_MEM_KIB}]",
                self.memory_kib
            )));
        }
        if !(MIN_ARGON_ITER..=MAX_ARGON_ITER).contains(&self.iterations) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "iterations {} out of safe range [{MIN_ARGON_ITER}, {MAX_ARGON_ITER}]",
                self.iterations
            )));
        }
        if !(MIN_ARGON_PAR..=MAX_ARGON_PAR).contains(&self.parallelism) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "parallelism {} out of safe range [{MIN_ARGON_PAR}, {MAX_ARGON_PAR}]",
                self.parallelism
            )));
        }
        Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))
    }
}

/// Public header describing a password-wrapped master key.
/// Safe to store in `vault.json` and mirrored alongside the encrypted Telegram index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u32,
    pub vault_id: String,
    pub key_fingerprint: String,
    pub kdf: VaultKdfParams,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
    pub created_at: i64,
}

fn vault_header_aad(version: u32, vault_id: &str, salt: &[u8], kdf: &VaultKdfParams) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + vault_id.len() + salt.len());
    aad.extend_from_slice(VAULT_AAD_DOMAIN);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(&(vault_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&kdf.memory_kib.to_le_bytes());
    aad.extend_from_slice(&kdf.iterations.to_le_bytes());
    aad.extend_from_slice(&kdf.parallelism.to_le_bytes());
    aad
}

fn derive_kek(
    password: &str,
    salt: &[u8],
    kdf: &VaultKdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = kdf.validate()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

impl VaultHeader {
    /// Creates a brand-new vault master key and wraps it with `password` via Argon2id + XChaCha20-Poly1305.
    pub fn create(password: &str, kdf: VaultKdfParams) -> Result<(MasterKey, Self), CryptoError> {
        let master = MasterKey::generate()?;
        let vault_id = master.derived_vault_id();
        let header = Self::wrap_existing(&master, &vault_id, password, kdf)?;
        Ok((master, header))
    }

    /// Wraps an existing `MasterKey` under a new password (used for password rotation or recovery).
    pub fn wrap_existing(
        master: &MasterKey,
        vault_id: &str,
        password: &str,
        kdf: VaultKdfParams,
    ) -> Result<Self, CryptoError> {
        check_password_policy(password).map_err(CryptoError::WeakPassword)?;
        kdf.validate()?;

        let mut salt = [0u8; SALT_SIZE];
        let mut nonce_bytes = [0u8; NONCE_SIZE];
        fill_random(&mut salt)?;
        fill_random(&mut nonce_bytes)?;

        let kek = derive_kek(password, &salt, &kdf)?;
        let version = 1u32;
        let aad = vault_header_aad(version, vault_id, &salt, &kdf);

        let key = Key::from(*kek);
        let cipher = XChaCha20Poly1305::new(&key);
        let nonce = XNonce::from(nonce_bytes);
        let wrapped = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: master.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;

        Ok(Self {
            version,
            vault_id: vault_id.to_string(),
            key_fingerprint: master.fingerprint(),
            kdf,
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            wrapped_key_b64: B64.encode(wrapped),
            created_at: chrono::Utc::now().timestamp(),
        })
    }

    /// Unwraps the vault `MasterKey` using `password`. Returns `AuthenticationFailed` if wrong or tampered.
    pub fn unlock(&self, password: &str) -> Result<MasterKey, CryptoError> {
        if self.version != 1 {
            return Err(CryptoError::InvalidFormat(format!(
                "unsupported vault header version {}",
                self.version
            )));
        }
        let salt = B64
            .decode(&self.salt_b64)
            .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;
        let nonce_vec = B64
            .decode(&self.nonce_b64)
            .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;
        let wrapped = B64
            .decode(&self.wrapped_key_b64)
            .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;

        if salt.len() != SALT_SIZE {
            return Err(CryptoError::InvalidFormat("salt length mismatch".into()));
        }
        let nonce_bytes: [u8; NONCE_SIZE] = nonce_vec
            .try_into()
            .map_err(|_| CryptoError::InvalidFormat("nonce length mismatch".into()))?;

        let kek = derive_kek(password, &salt, &self.kdf)?;
        let aad = vault_header_aad(self.version, &self.vault_id, &salt, &self.kdf);
        let key = Key::from(*kek);
        let cipher = XChaCha20Poly1305::new(&key);
        let nonce = XNonce::from(nonce_bytes);
        let plain_vec = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &wrapped,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?,
        );
        let raw: [u8; MASTER_KEY_SIZE] = plain_vec
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidFormat("unwrapped key length mismatch".into()))?;
        let master = MasterKey::from_bytes(raw);
        if master.fingerprint() != self.key_fingerprint {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(master)
    }
}

/// Derives a domain-separated per-file 256-bit key using HKDF-SHA256.
pub fn derive_file_key(
    master: &MasterKey,
    file_id_hex: &str,
    file_salt_hex: &str,
) -> Result<FileKey, CryptoError> {
    let file_id = decode_32_hex(file_id_hex)?;
    let salt = decode_32_hex(file_salt_hex)?;
    let hk = Hkdf::<Sha256>::new(Some(&salt), master.as_bytes());
    let mut info = Vec::with_capacity(FILE_KEY_DOMAIN.len() + FILE_ID_SIZE);
    info.extend_from_slice(FILE_KEY_DOMAIN);
    info.extend_from_slice(&file_id);
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| CryptoError::Kdf("HKDF expand failed".into()))?;
    Ok(FileKey(okm))
}

fn decode_32_hex(s: &str) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| CryptoError::InvalidFileId)?;
    Ok(out)
}

fn chunk_aad(file_id: &[u8; 32], chunk_index: u64, is_last: bool, plain_len: u32) -> [u8; 50] {
    let mut aad = [0u8; 50];
    aad[0..5].copy_from_slice(MAGIC_CHUNK_V1);
    aad[5..37].copy_from_slice(file_id);
    aad[37..45].copy_from_slice(&chunk_index.to_le_bytes());
    aad[45] = u8::from(is_last);
    aad[46..50].copy_from_slice(&plain_len.to_le_bytes());
    aad
}

/// Encrypts a single plaintext chunk (`len <= CHUNK_PLAIN_SIZE`) with a fresh random 24-byte nonce.
/// Wire output format: `[24B nonce][ciphertext][16B Poly1305 tag]`.
pub fn encrypt_chunk(
    file_key: &FileKey,
    file_id_hex: &str,
    chunk_index: u64,
    is_last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.len() > CHUNK_PLAIN_SIZE {
        return Err(CryptoError::InvalidFormat(format!(
            "chunk plaintext {} exceeds CHUNK_PLAIN_SIZE {CHUNK_PLAIN_SIZE}",
            plaintext.len()
        )));
    }
    let file_id = decode_32_hex(file_id_hex)?;
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    fill_random(&mut nonce_bytes)?;

    let aad = chunk_aad(&file_id, chunk_index, is_last, plaintext.len() as u32);
    let key = Key::from(file_key.0);
    let cipher = XChaCha20Poly1305::new(&key);
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts and authenticates a single encrypted chunk.
/// Rejects bit-flips, truncation, reordering, cross-file chunk splicing, and extra trailing bytes.
pub fn decrypt_chunk(
    file_key: &FileKey,
    file_id_hex: &str,
    chunk_index: u64,
    is_last: bool,
    wire: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if wire.len() < NONCE_SIZE + TAG_SIZE || wire.len() > CHUNK_WIRE_SIZE {
        return Err(CryptoError::InvalidFormat(format!(
            "chunk wire size {} out of valid range",
            wire.len()
        )));
    }
    let file_id = decode_32_hex(file_id_hex)?;
    let nonce_bytes: [u8; NONCE_SIZE] = wire[..NONCE_SIZE]
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat("bad nonce".into()))?;
    let ct = &wire[NONCE_SIZE..];
    let plain_len = (ct.len() - TAG_SIZE) as u32;
    let aad = chunk_aad(&file_id, chunk_index, is_last, plain_len);

    let key = Key::from(file_key.0);
    let cipher = XChaCha20Poly1305::new(&key);
    let nonce = XNonce::from(nonce_bytes);
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad: &aad })
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Encrypts an arbitrary blob (e.g. index JSON or vault secrets) under `MasterKey`
/// with explicit domain-separation AAD. Output: `[24B nonce][ciphertext][16B tag]`.
pub fn encrypt_blob(
    master: &MasterKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    fill_random(&mut nonce_bytes)?;
    let key = Key::from(master.0);
    let cipher = XChaCha20Poly1305::new(&key);
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts an authenticated blob encrypted with [`encrypt_blob`].
pub fn decrypt_blob(
    master: &MasterKey,
    aad: &[u8],
    wire: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if wire.len() < NONCE_SIZE + TAG_SIZE {
        return Err(CryptoError::InvalidFormat(
            "blob shorter than nonce + tag".into(),
        ));
    }
    let nonce_bytes: [u8; NONCE_SIZE] = wire[..NONCE_SIZE]
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat("bad blob nonce".into()))?;
    let key = Key::from(master.0);
    let cipher = XChaCha20Poly1305::new(&key);
    let nonce = XNonce::from(nonce_bytes);
    let plain = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &wire[NONCE_SIZE..],
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plain))
}

/// Computes the byte offset within the encrypted wire stream for `chunk_index`.
pub fn wire_offset_for_chunk(chunk_index: u64) -> Result<u64, CryptoError> {
    chunk_index
        .checked_mul(CHUNK_WIRE_SIZE as u64)
        .ok_or(CryptoError::OffsetOverflow)
}

/// Computes the encrypted wire byte size corresponding to a plaintext size.
pub fn total_wire_size(logical_size: u64) -> Result<u64, CryptoError> {
    if logical_size == 0 {
        return Ok(0);
    }
    let full_chunks = logical_size / (CHUNK_PLAIN_SIZE as u64);
    let rem = logical_size % (CHUNK_PLAIN_SIZE as u64);
    let base = full_chunks
        .checked_mul(CHUNK_WIRE_SIZE as u64)
        .ok_or(CryptoError::OffsetOverflow)?;
    if rem == 0 {
        Ok(base)
    } else {
        base.checked_add((NONCE_SIZE + TAG_SIZE) as u64 + rem)
            .ok_or(CryptoError::OffsetOverflow)
    }
}

/// Returns `(first_chunk, last_chunk_inclusive)` covering logical byte range `[offset, offset + len)`.
/// Returns `None` if `offset >= logical_size` or `len == 0`.
pub fn chunk_range_for_read(offset: u64, len: usize, logical_size: u64) -> Option<(u64, u64)> {
    if len == 0 || offset >= logical_size {
        return None;
    }
    let end_exclusive = offset.saturating_add(len as u64).min(logical_size);
    if end_exclusive <= offset {
        return None;
    }
    let cs = CHUNK_PLAIN_SIZE as u64;
    let first = offset / cs;
    let last = (end_exclusive - 1) / cs;
    Some((first, last))
}

/// Computes the SHA-256 hex digest of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

// ---- Human-readable Base32 Recovery Kit with 32-bit SHA-256 checksum ----

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode_no_pad(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(B32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(B32_ALPHABET[idx] as char);
    }
    out
}

fn base32_decode_no_pad(s: &str) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in s.chars() {
        let val: u32 = match ch {
            'A'..='Z' => (ch as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => {
                return Err(CryptoError::InvalidRecoveryKit(format!(
                    "unexpected character '{ch}'"
                )));
            }
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (bits > 0 && (buffer & ((1 << bits) - 1)) != 0) {
        return Err(CryptoError::InvalidRecoveryKit(
            "invalid trailing padding bits".into(),
        ));
    }
    Ok(out)
}

/// Generates a printable Recovery Kit string (`TTD1-XXXX-XXXX-...`) encoding the
/// 32-byte master key plus a 4-byte SHA-256 checksum to catch transcription typos.
pub fn generate_recovery_kit(master: &MasterKey) -> String {
    let mut payload = Zeroizing::new([0u8; 36]);
    payload[..32].copy_from_slice(master.as_bytes());
    let mut h = Sha256::new();
    h.update(b"telteldrive:recovery-v1");
    h.update(master.as_bytes());
    let digest = h.finalize();
    payload[32..36].copy_from_slice(&digest[..4]);

    let encoded = base32_encode_no_pad(payload.as_ref());
    let mut grouped = String::with_capacity(encoded.len() + encoded.len() / 4 + 5);
    grouped.push_str(RECOVERY_PREFIX);
    for (i, ch) in encoded.chars().enumerate() {
        if i % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(ch);
    }
    grouped
}

/// Parses and checksum-verifies a Recovery Kit string back into a [`MasterKey`].
pub fn parse_recovery_kit(kit: &str) -> Result<MasterKey, CryptoError> {
    let cleaned: String = kit
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let body = cleaned
        .strip_prefix(RECOVERY_PREFIX)
        .ok_or_else(|| CryptoError::InvalidRecoveryKit("missing TTD1 prefix".into()))?;
    let raw = Zeroizing::new(base32_decode_no_pad(body)?);
    if raw.len() != 36 {
        return Err(CryptoError::InvalidRecoveryKit(format!(
            "expected 36 decoded bytes, got {}",
            raw.len()
        )));
    }
    let mut h = Sha256::new();
    h.update(b"telteldrive:recovery-v1");
    h.update(&raw[..32]);
    let digest = h.finalize();
    if !constant_time_eq(&digest[..4], &raw[32..36]) {
        return Err(CryptoError::InvalidRecoveryKit(
            "checksum mismatch — verify every character was copied accurately".into(),
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw[..32]);
    Ok(MasterKey::from_bytes(key))
}

/// Constant-time byte slice equality check (avoids timing side-channels on tags/tokens).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_create_unlock_and_wrong_password() {
        let kdf = VaultKdfParams::for_tests();
        let (master, header) = VaultHeader::create("StrongPass#2026!", kdf).unwrap();
        let unlocked = header.unlock("StrongPass#2026!").unwrap();
        assert_eq!(master.fingerprint(), unlocked.fingerprint());
        assert!(matches!(
            header.unlock("WrongPass#2026!"),
            Err(CryptoError::AuthenticationFailed)
        ));
        // Tamper with kdf params -> AAD rejects!
        let mut bad = header.clone();
        bad.kdf.iterations += 1;
        assert!(bad.unlock("StrongPass#2026!").is_err());
    }

    #[test]
    fn vault_rejects_dos_kdf_params() {
        let bad = VaultKdfParams {
            memory_kib: u32::MAX,
            iterations: 1,
            parallelism: 1,
        };
        assert!(matches!(
            bad.validate(),
            Err(CryptoError::InvalidKdfParams(_))
        ));
    }

    #[test]
    fn chunk_encrypt_decrypt_and_tamper_checks() {
        let master = MasterKey::generate().unwrap();
        let file_id = random_id_hex().unwrap();
        let other_id = random_id_hex().unwrap();
        let salt = random_id_hex().unwrap();
        let fk = derive_file_key(&master, &file_id, &salt).unwrap();
        let data = b"hello encrypted telegram world";

        let ct1 = encrypt_chunk(&fk, &file_id, 0, true, data).unwrap();
        let ct2 = encrypt_chunk(&fk, &file_id, 0, true, data).unwrap();
        // Random 24-byte nonces ensure identical plaintext never produces identical ciphertext.
        assert_ne!(ct1, ct2);

        let pt = decrypt_chunk(&fk, &file_id, 0, true, &ct1).unwrap();
        assert_eq!(pt, data);

        // Bit-flip fails authentication.
        let mut flipped = ct1.clone();
        flipped[NONCE_SIZE + 2] ^= 0x01;
        assert!(decrypt_chunk(&fk, &file_id, 0, true, &flipped).is_err());

        // Reordering (wrong chunk_index) fails AAD check.
        assert!(decrypt_chunk(&fk, &file_id, 1, true, &ct1).is_err());

        // Truncation flag mismatch fails AAD check.
        assert!(decrypt_chunk(&fk, &file_id, 0, false, &ct1).is_err());

        // Cross-file splicing fails AAD check.
        assert!(decrypt_chunk(&fk, &other_id, 0, true, &ct1).is_err());
    }

    #[test]
    fn recovery_kit_roundtrip_and_typo_detection() {
        let master = MasterKey::generate().unwrap();
        let kit = generate_recovery_kit(&master);
        assert!(kit.starts_with("TTD1-"));
        let restored = parse_recovery_kit(&kit.to_lowercase()).unwrap();
        assert_eq!(master.fingerprint(), restored.fingerprint());

        // Flip one character -> checksum rejects.
        let mut chars: Vec<char> = kit.chars().collect();
        let last_idx = chars.len() - 1;
        chars[last_idx] = if chars[last_idx] == 'A' { 'B' } else { 'A' };
        let bad: String = chars.into_iter().collect();
        assert!(matches!(
            parse_recovery_kit(&bad),
            Err(CryptoError::InvalidRecoveryKit(_))
        ));
    }

    #[test]
    fn chunk_range_calculations() {
        assert_eq!(chunk_range_for_read(0, 10, 0), None);
        assert_eq!(chunk_range_for_read(100, 10, 100), None);
        assert_eq!(chunk_range_for_read(0, 10, 100), Some((0, 0)));
        assert_eq!(
            chunk_range_for_read(CHUNK_PLAIN_SIZE as u64 - 1, 2, CHUNK_PLAIN_SIZE as u64 * 2),
            Some((0, 1))
        );
        assert_eq!(total_wire_size(0).unwrap(), 0);
        assert_eq!(
            total_wire_size(CHUNK_PLAIN_SIZE as u64).unwrap(),
            CHUNK_WIRE_SIZE as u64
        );
    }

    #[test]
    fn debug_redacts_master_key() {
        let master = MasterKey::generate().unwrap();
        assert_eq!(format!("{master:?}"), "MasterKey([REDACTED])");
    }
}
