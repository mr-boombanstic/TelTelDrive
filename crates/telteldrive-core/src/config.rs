//! Global constants and safe defaults for TelTelDrive.

use std::path::PathBuf;

/// Application display name.
pub const APP_NAME: &str = "TelTelDrive";

/// Current version of the mandatory risk-acknowledgment disclaimer.
/// Bump this whenever significant new risk guidance is added.
pub const CURRENT_RISKS_VERSION: u32 = 1;

/// Minimum enforced vault password length (characters).
pub const MIN_PASSWORD_LEN: usize = 10;

/// Plaintext bytes per encrypted chunk (256 KiB).
/// Chosen for fast random-access seeking (video/documents) with very low wire overhead (0.015%).
pub const CHUNK_PLAIN_SIZE: usize = 256 * 1024;

/// XChaCha20-Poly1305 extended nonce length (192 bits).
pub const NONCE_SIZE: usize = 24;

/// Poly1305 authentication tag length (128 bits).
pub const TAG_SIZE: usize = 16;

/// Fixed wire size of a full encrypted chunk: `[24B nonce][256 KiB ciphertext][16B tag]`.
pub const CHUNK_WIRE_SIZE: usize = NONCE_SIZE + CHUNK_PLAIN_SIZE + TAG_SIZE;

/// Maximum number of chunks stored in a single Telegram document part.
/// `7200 * 262_144 = 1_887_436_800` bytes (~1.76 GiB plaintext, ~1.76 GiB wire),
/// staying safely below Telegram's 2 GiB non-Premium upload limit.
pub const MAX_PART_CHUNKS: usize = 7200;

/// Maximum plaintext bytes in one Telegram document part (exact multiple of `CHUNK_PLAIN_SIZE`).
pub const MAX_PART_PLAIN_BYTES: u64 = (MAX_PART_CHUNKS as u64) * (CHUNK_PLAIN_SIZE as u64);

/// Maximum encrypted wire bytes in one Telegram document part.
pub const MAX_PART_WIRE_BYTES: u64 = (MAX_PART_CHUNKS as u64) * (CHUNK_WIRE_SIZE as u64);

/// Default number of days soft-deleted items stay in the Trash bin before becoming eligible
/// for explicit manual purge. (TelTelDrive never permanently deletes files silently.)
pub const DEFAULT_TRASH_RETENTION_DAYS: u32 = 30;

/// Default maximum local encrypted read-cache size (512 MiB).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Default soft daily upload warning threshold (5 GiB) to reduce automated-abuse risk.
pub const DEFAULT_DAILY_UPLOAD_WARN_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Default soft daily download warning threshold (10 GiB).
pub const DEFAULT_DAILY_DOWNLOAD_WARN_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Returns the platform-appropriate application data directory.
pub fn default_data_dir() -> PathBuf {
    if let Some(custom) = std::env::var_os("TELTELDRIVE_DATA_DIR")
        && !custom.is_empty()
    {
        return PathBuf::from(custom);
    }
    dirs::data_local_dir()
        .or_else(dirs::config_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("telteldrive")
}

/// Validates a human-friendly password strength score (0..=4) and returns guidance.
/// Note: Length and entropy are checked strictly; passwords under `MIN_PASSWORD_LEN` fail.
pub fn check_password_policy(password: &str) -> Result<u8, String> {
    let char_count = password.chars().count();
    if char_count < MIN_PASSWORD_LEN {
        return Err(format!(
            "Vault password must be at least {MIN_PASSWORD_LEN} characters long (got {char_count})."
        ));
    }
    if password.chars().all(|c| c.is_whitespace()) {
        return Err("Vault password cannot consist solely of whitespace.".to_string());
    }
    let lower = password.to_lowercase();
    const COMMON_WEAK: &[&str] = &[
        "1234567890",
        "password123",
        "qwerty12345",
        "telteldrive",
        "telegram123",
        "letmein1234",
        "admin123456",
    ];
    if COMMON_WEAK.iter().any(|w| lower == *w) {
        return Err(
            "This password is too common and easy to guess. Use a unique passphrase.".to_string(),
        );
    }

    let mut score: u8 = 0;
    if char_count >= 12 {
        score += 1;
    }
    if char_count >= 16 {
        score += 1;
    }
    let classes = [
        password.chars().any(|c| c.is_ascii_lowercase()),
        password.chars().any(|c| c.is_ascii_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_alphanumeric()),
    ]
    .into_iter()
    .filter(|b| *b)
    .count();
    if classes >= 3 {
        score += 1;
    }
    if classes == 4 || char_count >= 22 {
        score += 1;
    }
    Ok(score.min(4))
}
