//! Core library for **TelTelDrive** — an encrypted, privacy-first virtual drive
//! backed by a private Telegram channel.
//!
//! Security guarantees built into `telteldrive-core`:
//! - Mandatory client-side authenticated encryption (`XChaCha20-Poly1305` per 256 KiB chunk
//!   with fresh random 192-bit nonces and strict structural AAD binding).
//! - Memory-hard key derivation (`Argon2id`) with validated anti-DoS parameter bounds.
//! - Domain-separated per-file keys via `HKDF-SHA256`.
//! - Automatic zeroization of secret key material on drop via `zeroize`.
//! - Strict virtual path sanitization preventing traversal and reserved-name attacks.
//! - Soft-delete trash bin and conflict-preserving 3-way index merge (no silent overwrites).
//! - Conservative rate-limiting & `FLOOD_WAIT` gate to reduce Telegram account-ban risk.
//! - Redacted secret helpers and log sanitization.

pub mod config;
pub mod crypto;
pub mod index;
pub mod logging;
pub mod path_guard;
pub mod ratelimit;
pub mod vault;

pub use config::{
    APP_NAME, CHUNK_PLAIN_SIZE, CHUNK_WIRE_SIZE, CURRENT_RISKS_VERSION, MAX_PART_CHUNKS,
    MAX_PART_PLAIN_BYTES, MAX_PART_WIRE_BYTES, MIN_PASSWORD_LEN, default_data_dir,
};
pub use crypto::{
    CryptoError, MasterKey, VaultHeader, VaultKdfParams, chunk_range_for_read, decrypt_blob,
    decrypt_chunk, derive_file_key, encrypt_blob, encrypt_chunk, generate_recovery_kit,
    parse_recovery_kit, wire_offset_for_chunk,
};
pub use index::{
    DirEntry, FileEntry, FilePart, IndexEntry, IndexError, TrashItem, VirtualIndex, merge_indexes,
    write_atomic_secure,
};
pub use logging::{Redacted, sanitize_log_line};
pub use path_guard::{PathError, base_name, parent_path, sanitize_virtual_path};
pub use ratelimit::{RateLimitError, RateLimiter, SafetyProfile, TransferStats};
pub use vault::{TelegramSecrets, VaultConfig, VaultError, VaultStore, validate_api_credentials};
