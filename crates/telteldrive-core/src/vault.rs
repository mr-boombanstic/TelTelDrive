//! Encrypted vault configuration and secret storage.
//!
//! Security improvement over Tele2Drive:
//! - **NO co-located plaintext key file** (`chave-local.bin` is gone!).
//! - Telegram `api_id`, `api_hash`, and serialized MTProto `session` are ALL encrypted
//!   at rest inside `vault.json` using the Vault Master Key (`XChaCha20-Poly1305`).
//! - Even if an attacker copies the entire data folder, **nothing** can be read without
//!   the user's Argon2id-protected vault password or Recovery Kit.
//! - **NO embedded/shared `api_id`/`api_hash` anywhere in the codebase or binaries.**

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::{CURRENT_RISKS_VERSION, DEFAULT_CACHE_MAX_BYTES, DEFAULT_TRASH_RETENTION_DAYS};
use crate::crypto::{
    CryptoError, MasterKey, VaultHeader, VaultKdfParams, decrypt_blob, encrypt_blob,
};
use crate::index::write_atomic_secure;
use crate::ratelimit::SafetyProfile;

const SECRETS_AAD_DOMAIN: &[u8] = b"telteldrive:secrets-v1";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Vault not initialized at {0}")]
    NotInitialized(String),
    #[error("Vault already exists at {0}")]
    AlreadyExists(String),
    #[error("Invalid Telegram API credentials: {0}")]
    InvalidApiCredentials(String),
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("User has not acknowledged the Telegram account & data-loss risks")]
    RisksNotAcknowledged,
}

/// Sensitive Telegram credentials stored ONLY encrypted inside `secrets_blob_b64`.
#[derive(Clone, Serialize, Deserialize, Default, Zeroize, ZeroizeOnDrop)]
pub struct TelegramSecrets {
    pub api_id: Option<i32>,
    pub api_hash: Option<String>,
    /// Serialized `grammers-session` data (JSON). Never stored in an unencrypted SQLite file!
    pub session_json: Option<String>,
    /// Cached Telegram account ID (numeric string) for sanity checks on reconnect.
    pub account_user_id: Option<String>,
}

impl std::fmt::Debug for TelegramSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramSecrets")
            .field("api_id", &self.api_id.map(|_| "[SET]"))
            .field("api_hash", &self.api_hash.as_ref().map(|_| "[REDACTED]"))
            .field(
                "session_json",
                &self.session_json.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "account_user_id",
                &self.account_user_id.as_ref().map(|_| "[SET]"),
            )
            .finish()
    }
}

/// Validates user-supplied `api_id` and `api_hash` strictly before accepting them.
pub fn validate_api_credentials(
    api_id_raw: &str,
    api_hash_raw: &str,
) -> Result<(i32, String), VaultError> {
    let id_str = api_id_raw.trim();
    let api_id: i32 = id_str.parse().map_err(|_| {
        VaultError::InvalidApiCredentials("api_id must be a positive integer".into())
    })?;
    if api_id <= 0 {
        return Err(VaultError::InvalidApiCredentials(
            "api_id must be greater than 0".into(),
        ));
    }
    let hash = api_hash_raw.trim().to_ascii_lowercase();
    if hash.len() != 32 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(VaultError::InvalidApiCredentials(
            "api_hash must be a 32-character hexadecimal string from my.telegram.org".into(),
        ));
    }
    Ok((api_id, hash))
}

/// Persisted `vault.json` containing public header, non-sensitive preferences,
/// and the AEAD-encrypted secrets blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub header: VaultHeader,
    pub device_id: String,
    pub storage_channel_id: Option<i64>,
    pub storage_channel_access_hash: Option<i64>,
    pub index_pinned_msg_id: Option<i32>,
    pub safety_profile: SafetyProfile,
    /// Safe read-only mount toggle (prevents accidental writes/ransomware damage).
    pub read_only: bool,
    pub trash_retention_days: u32,
    pub cache_max_bytes: u64,
    /// Tracks explicit acknowledgment of Telegram ToS, session exposure, and backup warnings.
    pub acknowledged_risks_version: u32,
    /// Opt-in flag to allow caching unlock key in desktop OS Keychain (OFF by default).
    pub remember_in_os_keyring: bool,
    /// Encrypted JSON payload of [`TelegramSecrets`] bound to `vault_id`.
    pub secrets_blob_b64: Option<String>,
}

fn secrets_aad(vault_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SECRETS_AAD_DOMAIN.len() + 4 + vault_id.len());
    aad.extend_from_slice(SECRETS_AAD_DOMAIN);
    aad.extend_from_slice(&(vault_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(vault_id.as_bytes());
    aad
}

/// Disk-backed manager for a single TelTelDrive vault directory.
pub struct VaultStore {
    data_dir: PathBuf,
}

impl VaultStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn config_path(&self) -> PathBuf {
        self.data_dir.join("vault.json")
    }

    pub fn index_path(&self) -> PathBuf {
        self.data_dir.join("index.ttd")
    }

    pub fn exists(&self) -> bool {
        self.config_path().exists()
    }

    /// Initializes a brand-new encrypted vault with default OWASP Argon2id parameters.
    pub fn create(
        &self,
        password: &str,
        acknowledged_risks: bool,
    ) -> Result<(MasterKey, VaultConfig), VaultError> {
        self.create_with_kdf(password, acknowledged_risks, VaultKdfParams::default())
    }

    pub fn create_with_kdf(
        &self,
        password: &str,
        acknowledged_risks: bool,
        kdf: VaultKdfParams,
    ) -> Result<(MasterKey, VaultConfig), VaultError> {
        if !acknowledged_risks {
            return Err(VaultError::RisksNotAcknowledged);
        }
        if self.exists() {
            return Err(VaultError::AlreadyExists(
                self.config_path().display().to_string(),
            ));
        }
        let (master, header) = VaultHeader::create(password, kdf)?;
        let cfg = VaultConfig {
            header,
            device_id: Uuid::new_v4().to_string(),
            storage_channel_id: None,
            storage_channel_access_hash: None,
            index_pinned_msg_id: None,
            safety_profile: SafetyProfile::Safe,
            read_only: false,
            trash_retention_days: DEFAULT_TRASH_RETENTION_DAYS,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            acknowledged_risks_version: CURRENT_RISKS_VERSION,
            remember_in_os_keyring: false,
            secrets_blob_b64: None,
        };
        self.save_config(&cfg)?;
        Ok((master, cfg))
    }

    /// Loads `vault.json` (with fallback to `vault.json.bak` if primary is corrupted).
    pub fn load_config(&self) -> Result<VaultConfig, VaultError> {
        let p = self.config_path();
        if !p.exists() {
            let bak = p.with_extension("json.bak");
            if bak.exists() {
                let txt = fs::read_to_string(&bak)?;
                return Ok(serde_json::from_str(&txt)?);
            }
            return Err(VaultError::NotInitialized(p.display().to_string()));
        }
        let txt = fs::read_to_string(&p)?;
        match serde_json::from_str::<VaultConfig>(&txt) {
            Ok(cfg) => Ok(cfg),
            Err(primary_err) => {
                let bak = p.with_extension("json.bak");
                if let Ok(bak_txt) = fs::read_to_string(&bak)
                    && let Ok(cfg) = serde_json::from_str::<VaultConfig>(&bak_txt)
                {
                    return Ok(cfg);
                }
                Err(VaultError::Serde(primary_err))
            }
        }
    }

    pub fn save_config(&self, cfg: &VaultConfig) -> Result<(), VaultError> {
        let json = serde_json::to_vec_pretty(cfg)?;
        write_atomic_secure(&self.config_path(), &json)?;
        Ok(())
    }

    /// Unlocks the vault using `password` and decrypts `TelegramSecrets`.
    pub fn unlock(
        &self,
        password: &str,
    ) -> Result<(MasterKey, VaultConfig, TelegramSecrets), VaultError> {
        let cfg = self.load_config()?;
        let master = cfg.header.unlock(password)?;
        let secrets = self.decrypt_secrets(&cfg, &master)?;
        Ok((master, cfg, secrets))
    }

    /// Encrypts `secrets` under `master` and writes them back to `vault.json`.
    pub fn save_secrets(
        &self,
        cfg: &mut VaultConfig,
        master: &MasterKey,
        secrets: &TelegramSecrets,
    ) -> Result<(), VaultError> {
        let json = zeroize::Zeroizing::new(serde_json::to_vec(secrets)?);
        let aad = secrets_aad(&cfg.header.vault_id);
        let blob = encrypt_blob(master, &aad, &json)?;
        cfg.secrets_blob_b64 = Some(B64.encode(blob));
        self.save_config(cfg)
    }

    /// Decrypts the secrets payload using an unlocked `MasterKey`.
    pub fn decrypt_secrets(
        &self,
        cfg: &VaultConfig,
        master: &MasterKey,
    ) -> Result<TelegramSecrets, VaultError> {
        let Some(ref blob_b64) = cfg.secrets_blob_b64 else {
            return Ok(TelegramSecrets::default());
        };
        let wire = B64
            .decode(blob_b64)
            .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;
        let aad = secrets_aad(&cfg.header.vault_id);
        let plain = decrypt_blob(master, &aad, &wire)?;
        Ok(serde_json::from_slice(&plain)?)
    }

    /// Rotates the vault password by re-wrapping the existing `MasterKey` (no file re-upload!).
    pub fn change_password(
        &self,
        cfg: &mut VaultConfig,
        master: &MasterKey,
        new_password: &str,
        kdf: VaultKdfParams,
    ) -> Result<(), VaultError> {
        cfg.header = VaultHeader::wrap_existing(master, &cfg.header.vault_id, new_password, kdf)?;
        self.save_config(cfg)
    }

    /// Initializes a local vault on a new device directly from an existing `MasterKey`
    /// (parsed from a `TTD1-...` Recovery Kit) and a new local vault password.
    pub fn restore_with_master(
        &self,
        master: &MasterKey,
        password: &str,
        acknowledged_risks: bool,
        kdf: VaultKdfParams,
    ) -> Result<VaultConfig, VaultError> {
        if !acknowledged_risks {
            return Err(VaultError::RisksNotAcknowledged);
        }
        if self.exists() {
            return Err(VaultError::AlreadyExists(
                self.config_path().display().to_string(),
            ));
        }
        let vault_id = master.derived_vault_id();
        let header = VaultHeader::wrap_existing(master, &vault_id, password, kdf)?;
        let cfg = VaultConfig {
            header,
            device_id: Uuid::new_v4().to_string(),
            storage_channel_id: None,
            storage_channel_access_hash: None,
            index_pinned_msg_id: None,
            safety_profile: SafetyProfile::Safe,
            read_only: false,
            trash_retention_days: DEFAULT_TRASH_RETENTION_DAYS,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            acknowledged_risks_version: CURRENT_RISKS_VERSION,
            remember_in_os_keyring: false,
            secrets_blob_b64: None,
        };
        self.save_config(&cfg)?;
        Ok(cfg)
    }

    /// Exports an encrypted backup bundle (`.ttdbak`) containing the encrypted `vault.json`
    /// and encrypted `index.ttd`. Safe to store on USB or cloud drives — zero plaintext secrets.
    pub fn export_backup(&self) -> Result<Vec<u8>, VaultError> {
        let cfg = self.load_config()?;
        let index_wire = match fs::read(self.index_path()) {
            Ok(b) => Some(B64.encode(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(VaultError::Io(e)),
        };
        let bundle = VaultBackup {
            version: 1,
            created_at: chrono::Utc::now().timestamp(),
            config: cfg,
            encrypted_index_b64: index_wire,
        };
        Ok(serde_json::to_vec_pretty(&bundle)?)
    }

    /// Imports an encrypted `.ttdbak` backup bundle into a fresh (or empty) vault directory.
    pub fn import_backup(&self, bytes: &[u8]) -> Result<VaultConfig, VaultError> {
        if self.exists() {
            return Err(VaultError::AlreadyExists(
                self.config_path().display().to_string(),
            ));
        }
        let bundle: VaultBackup = serde_json::from_slice(bytes)?;
        if bundle.version != 1 {
            return Err(VaultError::Crypto(CryptoError::InvalidFormat(format!(
                "unsupported backup version {}",
                bundle.version
            ))));
        }
        bundle.config.header.kdf.validate()?;
        self.save_config(&bundle.config)?;
        if let Some(ref idx_b64) = bundle.encrypted_index_b64 {
            let idx_wire = B64
                .decode(idx_b64)
                .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;
            write_atomic_secure(&self.index_path(), &idx_wire)?;
        }
        Ok(bundle.config)
    }
}

/// Portable encrypted backup bundle (`.ttdbak`): zero plaintext secrets or filenames.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultBackup {
    pub version: u32,
    pub created_at: i64,
    pub config: VaultConfig,
    pub encrypted_index_b64: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypts_secrets_without_plaintext_key_file() {
        let dir = std::env::temp_dir().join(format!("telteldrive-test-{}", Uuid::new_v4()));
        let store = VaultStore::new(&dir);

        // Must refuse creation without risk acknowledgment.
        assert!(matches!(
            store.create_with_kdf("MyStrongPass#99", false, VaultKdfParams::for_tests()),
            Err(VaultError::RisksNotAcknowledged)
        ));

        let (master, mut cfg) = store
            .create_with_kdf("MyStrongPass#99", true, VaultKdfParams::for_tests())
            .unwrap();
        let secrets = TelegramSecrets {
            api_id: Some(123456),
            api_hash: Some("0123456789abcdef0123456789abcdef".into()),
            session_json: Some("{\"secret\":\"super-secret-session\"}".into()),
            account_user_id: Some("99999".into()),
        };
        store.save_secrets(&mut cfg, &master, &secrets).unwrap();

        let disk_raw = fs::read_to_string(store.config_path()).unwrap();
        assert!(!disk_raw.contains("0123456789abcdef0123456789abcdef"));
        assert!(!disk_raw.contains("super-secret-session"));
        assert!(!dir.join("chave-local.bin").exists());

        let (_, _, loaded) = store.unlock("MyStrongPass#99").unwrap();
        assert_eq!(loaded.api_id, Some(123456));
        assert_eq!(
            loaded.api_hash.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_telegram_api_credentials() {
        assert!(validate_api_credentials("12345", "0123456789abcdef0123456789ABCDEF").is_ok());
        assert!(validate_api_credentials("0", "0123456789abcdef0123456789abcdef").is_err());
        assert!(validate_api_credentials("123", "too-short").is_err());
    }

    #[test]
    fn restore_with_master_and_backup_roundtrip() {
        let dir1 = std::env::temp_dir().join(format!("telteldrive-bak1-{}", Uuid::new_v4()));
        let dir2 = std::env::temp_dir().join(format!("telteldrive-bak2-{}", Uuid::new_v4()));
        let dir3 = std::env::temp_dir().join(format!("telteldrive-bak3-{}", Uuid::new_v4()));

        let s1 = VaultStore::new(&dir1);
        let (master, cfg1) = s1
            .create_with_kdf("MyStrongPass#99", true, VaultKdfParams::for_tests())
            .unwrap();
        let mut idx =
            crate::index::VirtualIndex::new(cfg1.header.vault_id.clone(), cfg1.device_id.clone());
        idx.mkdir("/photos", true).unwrap();
        idx.save_encrypted_local(&s1.index_path(), &master).unwrap();

        // 1. Export & import encrypted backup into fresh directory.
        let bundle = s1.export_backup().unwrap();
        let s2 = VaultStore::new(&dir2);
        let cfg2 = s2.import_backup(&bundle).unwrap();
        assert_eq!(cfg2.header.vault_id, cfg1.header.vault_id);
        let (_, _, _) = s2.unlock("MyStrongPass#99").unwrap();
        let idx2 = crate::index::VirtualIndex::load_encrypted_local(
            &s2.index_path(),
            &master,
            &cfg2.header.vault_id,
        )
        .unwrap();
        assert!(idx2.get("/photos").unwrap().is_some());

        // 2. Restore with MasterKey alone derives identical deterministic vault_id.
        let s3 = VaultStore::new(&dir3);
        let cfg3 = s3
            .restore_with_master(
                &master,
                "BrandNewPass#2026",
                true,
                VaultKdfParams::for_tests(),
            )
            .unwrap();
        assert_eq!(cfg3.header.vault_id, cfg1.header.vault_id);
        assert_eq!(cfg3.header.key_fingerprint, cfg1.header.key_fingerprint);

        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
        let _ = fs::remove_dir_all(&dir3);
    }
}
