//! TelTelDrive Tauri v2 application backend (Desktop + Android).
//!
//! Security highlights:
//! - Frontend WebView has `connect-src 'none'` and zero filesystem/shell plugins.
//! - Passwords, `api_hash`, and MTProto sessions never cross back from Rust to WebView.
//! - First-run vault creation strictly requires `acknowledged_risks == true`.
//! - Deleting a file moves it to Trash; permanent Telegram deletion requires explicit
//!   `confirmed == true` in `purge_trash`.
//! - Works seamlessly on Android (using app-private data dir & direct encrypted access)
//!   and Desktop (adding direct kernel FUSE / WinFsp virtual drive mounting).

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use qrcode::QrCode;
use qrcode::render::svg;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use telteldrive_core::crypto::{
    MasterKey, VaultKdfParams, generate_recovery_kit, parse_recovery_kit,
};
use telteldrive_core::index::{IndexEntry, VirtualIndex};
use telteldrive_core::{
    CURRENT_RISKS_VERSION, SafetyProfile, VaultConfig, VaultStore, validate_api_credentials,
};
use telteldrive_fs::{MountConfig, MountHandle, mount_drive, platform_supports_mount};
use telteldrive_tg::{DriveEngine, FsckReport, SyncReport, TelegramBackend, TelegramChannel};

struct UnlockedState {
    master: MasterKey,
    config: VaultConfig,
    tg: Option<Arc<TelegramBackend>>,
    engine: Option<Arc<DriveEngine<TelegramBackend>>>,
    mount: Option<MountHandle>,
    local_index: VirtualIndex,
}

struct AppState {
    data_dir: Mutex<Option<PathBuf>>,
    unlocked: Mutex<Option<UnlockedState>>,
    pending_tg: Mutex<Option<Arc<TelegramBackend>>>,
}

impl AppState {
    fn new() -> Self {
        Self {
            data_dir: Mutex::new(None),
            unlocked: Mutex::new(None),
            pending_tg: Mutex::new(None),
        }
    }

    async fn resolve_store(&self, app: &AppHandle) -> Result<VaultStore, String> {
        let mut guard = self.data_dir.lock().await;
        if let Some(ref p) = *guard {
            return Ok(VaultStore::new(p));
        }
        let dir = app
            .path()
            .app_data_dir()
            .map_err(|e| format!("Failed to resolve app data dir: {e}"))?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create data dir: {e}"))?;
        *guard = Some(dir.clone());
        Ok(VaultStore::new(dir))
    }
}

#[derive(Debug, Serialize)]
pub struct AppStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub has_api_credentials: bool,
    pub telegram_connected: bool,
    pub account_display: Option<String>,
    pub channel_linked: bool,
    pub safety_profile: String,
    pub read_only: bool,
    pub platform: String,
    pub mount_supported: bool,
    pub mounted_at: Option<String>,
    pub live_files: usize,
    pub trash_files: usize,
    pub total_bytes: u64,
    pub uploaded_session_bytes: u64,
    pub downloaded_session_bytes: u64,
    pub flood_waits_hit: u64,
    pub key_fingerprint: Option<String>,
    pub risks_version: u32,
}

#[derive(Debug, Serialize)]
pub struct InitVaultResult {
    pub recovery_kit: String,
    pub key_fingerprint: String,
}

#[derive(Debug, Serialize)]
pub struct DirEntryDto {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub parts: usize,
    pub mtime: i64,
}

#[derive(Debug, Serialize)]
pub struct TrashItemDto {
    pub trash_id: String,
    pub original_path: String,
    pub deleted_at: i64,
    pub size: u64,
    pub parts: usize,
}

#[derive(Debug, Serialize)]
pub struct QrStepDto {
    pub status: String, // "pending" | "authorized" | "needs_2fa"
    pub svg: Option<String>,
    pub expires_at: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct DownloadedFileDto {
    pub filename: String,
    pub content_base64: String,
    pub size: usize,
    pub sha256_verified: bool,
}

#[derive(Debug, Deserialize)]
pub struct SettingsUpdate {
    pub safety_profile: String,
    pub read_only: bool,
}

fn profile_name(p: SafetyProfile) -> &'static str {
    match p {
        SafetyProfile::Safe => "safe",
        SafetyProfile::Balanced => "balanced",
        SafetyProfile::Fast => "fast",
    }
}

fn parse_profile(s: &str) -> Result<SafetyProfile, String> {
    match s {
        "safe" => Ok(SafetyProfile::Safe),
        "balanced" => Ok(SafetyProfile::Balanced),
        "fast" => Ok(SafetyProfile::Fast),
        other => Err(format!("Unknown safety profile '{other}'")),
    }
}

async fn ensure_engine_if_ready(
    store: &VaultStore,
    st: &mut UnlockedState,
) -> Result<bool, String> {
    let secrets = store
        .decrypt_secrets(&st.config, &st.master)
        .map_err(|e| e.to_string())?;
    let (Some(api_id), Some(api_hash), Some(session_json)) = (
        secrets.api_id,
        secrets.api_hash.clone(),
        secrets.session_json.clone(),
    ) else {
        return Ok(false);
    };

    if st.engine.is_some() {
        return Ok(true);
    }

    let backend = Arc::new(
        TelegramBackend::connect(
            api_id,
            api_hash,
            Some(&session_json),
            st.config.safety_profile,
        )
        .map_err(|e| e.to_string())?,
    );
    let auth = backend.auth_state().await.map_err(|e| e.to_string())?;
    if !auth.authorized {
        backend.disconnect().await;
        return Ok(false);
    }

    let saved_ch = match (
        st.config.storage_channel_id,
        st.config.storage_channel_access_hash,
    ) {
        (Some(id), Some(hash)) => Some(TelegramChannel {
            id,
            access_hash: hash,
            title: "TelTelDrive Vault".to_string(),
        }),
        _ => None,
    };
    let ch = backend
        .ensure_storage_channel(&st.config.header.vault_id, saved_ch)
        .await
        .map_err(|e| e.to_string())?;
    if st.config.storage_channel_id != Some(ch.id)
        || st.config.storage_channel_access_hash != Some(ch.access_hash)
    {
        st.config.storage_channel_id = Some(ch.id);
        st.config.storage_channel_access_hash = Some(ch.access_hash);
        store.save_config(&st.config).map_err(|e| e.to_string())?;
    }

    let engine = Arc::new(DriveEngine::new(
        Arc::clone(&backend),
        st.master.clone(),
        st.local_index.clone(),
        st.config.read_only,
    ));
    if st.local_index.generation == 0
        && st.local_index.entries.len() <= 1
        && st.local_index.trash.is_empty()
        && let Ok(true) = engine.pull_remote_index().await
    {
        let _ = engine.save_local_index(&store.index_path()).await;
        st.local_index = engine.index_snapshot().await;
    }
    st.tg = Some(backend);
    st.engine = Some(engine);
    Ok(true)
}

#[tauri::command]
async fn get_app_status(app: AppHandle, state: State<'_, AppState>) -> Result<AppStatus, String> {
    let store = state.resolve_store(&app).await?;
    let initialized = store.exists();
    let unlocked_guard = state.unlocked.lock().await;

    if let Some(ref u) = *unlocked_guard {
        let secrets = store.decrypt_secrets(&u.config, &u.master).ok();
        let has_api = secrets
            .as_ref()
            .is_some_and(|s| s.api_id.is_some() && s.api_hash.is_some());
        let (uploaded, downloaded, floods) = if let Some(ref tg) = u.tg {
            let stats = tg.limiter().stats().await;
            (
                stats.uploaded_bytes_session,
                stats.downloaded_bytes_session,
                stats.flood_waits_hit,
            )
        } else {
            (0, 0, 0)
        };
        let idx = if let Some(ref eng) = u.engine {
            eng.index_snapshot().await
        } else {
            u.local_index.clone()
        };
        let live_files = idx.entries.values().filter(|e| e.is_file()).count();
        let trash_files = idx.trash.len();
        let total_bytes = idx.total_live_bytes();

        return Ok(AppStatus {
            initialized,
            unlocked: true,
            has_api_credentials: has_api,
            telegram_connected: u.engine.is_some(),
            account_display: secrets.and_then(|s| s.account_user_id.clone()),
            channel_linked: u.config.storage_channel_id.is_some(),
            safety_profile: profile_name(u.config.safety_profile).to_string(),
            read_only: u.config.read_only,
            platform: std::env::consts::OS.to_string(),
            mount_supported: platform_supports_mount(),
            mounted_at: u
                .mount
                .as_ref()
                .map(|m| m.mountpoint().display().to_string()),
            live_files,
            trash_files,
            total_bytes,
            uploaded_session_bytes: uploaded,
            downloaded_session_bytes: downloaded,
            flood_waits_hit: floods,
            key_fingerprint: Some(u.config.header.key_fingerprint.clone()),
            risks_version: CURRENT_RISKS_VERSION,
        });
    }

    let (profile, ro, fp, ch_linked) = match store.load_config() {
        Ok(cfg) => (
            profile_name(cfg.safety_profile).to_string(),
            cfg.read_only,
            Some(cfg.header.key_fingerprint),
            cfg.storage_channel_id.is_some(),
        ),
        Err(_) => ("safe".to_string(), false, None, false),
    };

    Ok(AppStatus {
        initialized,
        unlocked: false,
        has_api_credentials: false,
        telegram_connected: false,
        account_display: None,
        channel_linked: ch_linked,
        safety_profile: profile,
        read_only: ro,
        platform: std::env::consts::OS.to_string(),
        mount_supported: platform_supports_mount(),
        mounted_at: None,
        live_files: 0,
        trash_files: 0,
        total_bytes: 0,
        uploaded_session_bytes: 0,
        downloaded_session_bytes: 0,
        flood_waits_hit: 0,
        key_fingerprint: fp,
        risks_version: CURRENT_RISKS_VERSION,
    })
}

#[tauri::command]
async fn init_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
    acknowledged_risks: bool,
) -> Result<InitVaultResult, String> {
    let pw = Zeroizing::new(password);
    let store = state.resolve_store(&app).await?;
    let (master, cfg) = store
        .create(&pw, acknowledged_risks)
        .map_err(|e| e.to_string())?;
    let idx = VirtualIndex::new(cfg.header.vault_id.clone(), cfg.device_id.clone());
    idx.save_encrypted_local(&store.index_path(), &master)
        .map_err(|e| e.to_string())?;
    let recovery_kit = generate_recovery_kit(&master);
    let fp = cfg.header.key_fingerprint.clone();

    *state.unlocked.lock().await = Some(UnlockedState {
        master,
        config: cfg,
        tg: None,
        engine: None,
        mount: None,
        local_index: idx,
    });

    Ok(InitVaultResult {
        recovery_kit,
        key_fingerprint: fp,
    })
}

#[tauri::command]
async fn unlock_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<bool, String> {
    let pw = Zeroizing::new(password);
    let store = state.resolve_store(&app).await?;
    let (master, cfg, _) = store.unlock(&pw).map_err(|e| e.to_string())?;
    let idx = if store.index_path().exists() {
        VirtualIndex::load_encrypted_local(&store.index_path(), &master, &cfg.header.vault_id)
            .map_err(|e| e.to_string())?
    } else {
        VirtualIndex::new(cfg.header.vault_id.clone(), cfg.device_id.clone())
    };
    let mut unlocked = UnlockedState {
        master,
        config: cfg,
        tg: None,
        engine: None,
        mount: None,
        local_index: idx,
    };
    let _ = ensure_engine_if_ready(&store, &mut unlocked).await;
    *state.unlocked.lock().await = Some(unlocked);
    Ok(true)
}

#[tauri::command]
async fn lock_vault(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let store = state.resolve_store(&app).await?;
    if let Some(mut u) = state.unlocked.lock().await.take() {
        if let Some(mount) = u.mount.take() {
            mount.unmount();
        }
        if let Some(ref eng) = u.engine {
            let _ = eng.save_local_index(&store.index_path()).await;
        }
        if let Some(ref tg) = u.tg {
            tg.disconnect().await;
        }
    }
    if let Some(tg) = state.pending_tg.lock().await.take() {
        tg.disconnect().await;
    }
    Ok(())
}

#[tauri::command]
async fn recover_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    recovery_kit: String,
    new_password: String,
) -> Result<(), String> {
    let kit = Zeroizing::new(recovery_kit);
    let pw = Zeroizing::new(new_password);
    let store = state.resolve_store(&app).await?;
    let mut cfg = store.load_config().map_err(|e| e.to_string())?;
    let master = parse_recovery_kit(&kit).map_err(|e| e.to_string())?;
    if master.fingerprint() != cfg.header.key_fingerprint {
        return Err("Recovery Kit does not match this vault.".to_string());
    }
    store
        .change_password(&mut cfg, &master, &pw, VaultKdfParams::default())
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn configure_api(
    app: AppHandle,
    state: State<'_, AppState>,
    api_id: String,
    api_hash: String,
) -> Result<(), String> {
    let hash_z = Zeroizing::new(api_hash);
    let (id, hash) = validate_api_credentials(&api_id, &hash_z).map_err(|e| e.to_string())?;
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    let mut secrets = store
        .decrypt_secrets(&u.config, &u.master)
        .map_err(|e| e.to_string())?;
    if secrets.api_id != Some(id) || secrets.api_hash.as_deref() != Some(&hash) {
        secrets.session_json = None;
        secrets.account_user_id = None;
        if let Some(tg) = u.tg.take() {
            tg.disconnect().await;
        }
        u.engine = None;
    }
    secrets.api_id = Some(id);
    secrets.api_hash = Some(hash);
    store
        .save_secrets(&mut u.config, &u.master, &secrets)
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn get_or_spawn_pending_tg(
    store: &VaultStore,
    state: &State<'_, AppState>,
) -> Result<Arc<TelegramBackend>, String> {
    if let Some(ref existing) = *state.pending_tg.lock().await {
        return Ok(Arc::clone(existing));
    }
    let guard = state.unlocked.lock().await;
    let u = guard.as_ref().ok_or("Vault is locked")?;
    let secrets = store
        .decrypt_secrets(&u.config, &u.master)
        .map_err(|e| e.to_string())?;
    let api_id = secrets
        .api_id
        .ok_or("Configure your Telegram API credentials first")?;
    let api_hash = secrets
        .api_hash
        .clone()
        .ok_or("Configure your Telegram API credentials first")?;
    let tg = Arc::new(
        TelegramBackend::connect(api_id, api_hash, None, u.config.safety_profile)
            .map_err(|e| e.to_string())?,
    );
    *state.pending_tg.lock().await = Some(Arc::clone(&tg));
    Ok(tg)
}

async fn finalize_login(
    store: &VaultStore,
    state: &State<'_, AppState>,
    tg: Arc<TelegramBackend>,
) -> Result<(), String> {
    let auth = tg.auth_state().await.map_err(|e| e.to_string())?;
    let exported = tg.export_session_json().map_err(|e| e.to_string())?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    let mut secrets = store
        .decrypt_secrets(&u.config, &u.master)
        .map_err(|e| e.to_string())?;
    secrets.session_json = Some(exported.to_string());
    secrets.account_user_id = auth.user_id;
    store
        .save_secrets(&mut u.config, &u.master, &secrets)
        .map_err(|e| e.to_string())?;
    let _ = state.pending_tg.lock().await.take();
    u.tg = None;
    u.engine = None;
    tg.disconnect().await;
    let _ = ensure_engine_if_ready(store, u).await?;
    Ok(())
}

#[tauri::command]
async fn tg_start_qr(app: AppHandle, state: State<'_, AppState>) -> Result<QrStepDto, String> {
    let store = state.resolve_store(&app).await?;
    let tg = get_or_spawn_pending_tg(&store, &state).await?;
    match tg.export_qr_login_token().await {
        Ok(None) => {
            finalize_login(&store, &state, tg).await?;
            Ok(QrStepDto {
                status: "authorized".to_string(),
                svg: None,
                expires_at: None,
            })
        }
        Ok(Some(upd)) => {
            let code = QrCode::new(upd.login_url.as_bytes()).map_err(|e| e.to_string())?;
            let svg_str = code
                .render::<svg::Color>()
                .min_dimensions(220, 220)
                .dark_color(svg::Color("#0b1220"))
                .light_color(svg::Color("#ffffff"))
                .build();
            Ok(QrStepDto {
                status: "pending".to_string(),
                svg: Some(format!(
                    "data:image/svg+xml;base64,{}",
                    B64.encode(svg_str.as_bytes())
                )),
                expires_at: Some(upd.expires_at),
            })
        }
        Err(e) if e.to_string().contains("SESSION_PASSWORD_NEEDED") => Ok(QrStepDto {
            status: "needs_2fa".to_string(),
            svg: None,
            expires_at: None,
        }),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn tg_request_code(
    app: AppHandle,
    state: State<'_, AppState>,
    phone: String,
) -> Result<(), String> {
    let store = state.resolve_store(&app).await?;
    let tg = get_or_spawn_pending_tg(&store, &state).await?;
    tg.request_login_code(&phone)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn tg_submit_code(
    app: AppHandle,
    state: State<'_, AppState>,
    code: String,
) -> Result<String, String> {
    let store = state.resolve_store(&app).await?;
    let tg = state
        .pending_tg
        .lock()
        .await
        .clone()
        .ok_or("Request a login code first")?;
    let done = tg
        .submit_login_code(&code)
        .await
        .map_err(|e| e.to_string())?;
    if done {
        finalize_login(&store, &state, tg).await?;
        Ok("authorized".to_string())
    } else {
        Ok("needs_2fa".to_string())
    }
}

#[tauri::command]
async fn tg_submit_2fa(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<(), String> {
    let pw = Zeroizing::new(password);
    let store = state.resolve_store(&app).await?;
    let tg = state
        .pending_tg
        .lock()
        .await
        .clone()
        .ok_or("No 2FA challenge pending")?;
    tg.submit_2fa_password(&pw)
        .await
        .map_err(|e| e.to_string())?;
    finalize_login(&store, &state, tg).await
}

#[tauri::command]
async fn tg_sign_out(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    if let Some(m) = u.mount.take() {
        m.unmount();
    }
    if let Some(tg) = u.tg.take() {
        let _ = tg.sign_out().await;
        tg.disconnect().await;
    }
    u.engine = None;
    let mut secrets = store
        .decrypt_secrets(&u.config, &u.master)
        .map_err(|e| e.to_string())?;
    secrets.session_json = None;
    secrets.account_user_id = None;
    store
        .save_secrets(&mut u.config, &u.master, &secrets)
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn list_dir(state: State<'_, AppState>, path: String) -> Result<Vec<DirEntryDto>, String> {
    let guard = state.unlocked.lock().await;
    let u = guard.as_ref().ok_or("Vault is locked")?;
    let idx = if let Some(ref eng) = u.engine {
        eng.index_snapshot().await
    } else {
        u.local_index.clone()
    };
    let children = idx.list_dir(&path).map_err(|e| e.to_string())?;
    let norm = telteldrive_core::sanitize_virtual_path(&path).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(children.len());
    for (name, entry) in children {
        let full = if norm == "/" {
            format!("/{name}")
        } else {
            format!("{norm}/{name}")
        };
        match entry {
            IndexEntry::Dir(d) => out.push(DirEntryDto {
                name,
                path: full,
                kind: "dir".to_string(),
                size: 0,
                parts: 0,
                mtime: d.mtime,
            }),
            IndexEntry::File(f) => out.push(DirEntryDto {
                name,
                path: full,
                kind: "file".to_string(),
                size: f.size,
                parts: f.parts.len(),
                mtime: f.mtime,
            }),
        }
    }
    out.sort_by(|a, b| match (a.kind.as_str(), b.kind.as_str()) {
        ("dir", "file") => std::cmp::Ordering::Less,
        ("file", "dir") => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });
    Ok(out)
}

#[tauri::command]
async fn mkdir(app: AppHandle, state: State<'_, AppState>, path: String) -> Result<(), String> {
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    if u.config.read_only {
        return Err("Read-only safe mode is enabled.".to_string());
    }
    if let Some(ref eng) = u.engine {
        eng.mkdir(&path, true).await.map_err(|e| e.to_string())?;
        let _ = eng.sync_index().await;
        eng.save_local_index(&store.index_path())
            .await
            .map_err(|e| e.to_string())?;
        u.local_index = eng.index_snapshot().await;
    } else {
        u.local_index
            .mkdir(&path, true)
            .map_err(|e| e.to_string())?;
        u.local_index
            .save_encrypted_local(&store.index_path(), &u.master)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn rename_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    src: String,
    dst: String,
) -> Result<(), String> {
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    if u.config.read_only {
        return Err("Read-only safe mode is enabled.".to_string());
    }
    if let Some(ref eng) = u.engine {
        eng.rename(&src, &dst, false)
            .await
            .map_err(|e| e.to_string())?;
        let _ = eng.sync_index().await;
        eng.save_local_index(&store.index_path())
            .await
            .map_err(|e| e.to_string())?;
        u.local_index = eng.index_snapshot().await;
    } else {
        u.local_index
            .rename(&src, &dst, false)
            .map_err(|e| e.to_string())?;
        u.local_index
            .save_encrypted_local(&store.index_path(), &u.master)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn soft_delete(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<String, String> {
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    if u.config.read_only {
        return Err("Read-only safe mode is enabled.".to_string());
    }
    let trash_id = if let Some(ref eng) = u.engine {
        let item = eng.soft_delete(&path).await.map_err(|e| e.to_string())?;
        let _ = eng.sync_index().await;
        eng.save_local_index(&store.index_path())
            .await
            .map_err(|e| e.to_string())?;
        u.local_index = eng.index_snapshot().await;
        item.trash_id
    } else {
        let item = u
            .local_index
            .soft_delete_file(&path)
            .map_err(|e| e.to_string())?;
        u.local_index
            .save_encrypted_local(&store.index_path(), &u.master)
            .map_err(|e| e.to_string())?;
        item.trash_id
    };
    Ok(trash_id)
}

const MAX_WEBVIEW_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

#[tauri::command]
async fn upload_file_base64(
    app: AppHandle,
    state: State<'_, AppState>,
    virtual_path: String,
    content_base64: String,
) -> Result<u64, String> {
    // Reject oversized IPC payloads before decoding to protect mobile/WebView RAM.
    let max_b64_len = (MAX_WEBVIEW_UPLOAD_BYTES / 3 + 1) * 4 + 16;
    if content_base64.len() > max_b64_len {
        return Err(
            "File exceeds the 64 MiB in-app WebView transfer limit. Use the desktop CLI/FUSE mount for larger files."
                .to_string(),
        );
    }
    let bytes = B64
        .decode(content_base64)
        .map_err(|e| format!("Invalid upload payload: {e}"))?;
    if bytes.len() > MAX_WEBVIEW_UPLOAD_BYTES {
        return Err(
            "File exceeds the 64 MiB in-app WebView transfer limit. Use the desktop CLI/FUSE mount for larger files."
                .to_string(),
        );
    }
    let store = state.resolve_store(&app).await?;
    let eng = {
        let guard = state.unlocked.lock().await;
        let u = guard.as_ref().ok_or("Vault is locked")?;
        u.engine
            .as_ref()
            .cloned()
            .ok_or("Connect to Telegram before uploading files")?
    };
    let entry = eng
        .upload_bytes(&virtual_path, &bytes)
        .await
        .map_err(|e| e.to_string())?;
    let _ = eng.sync_index().await;
    eng.save_local_index(&store.index_path())
        .await
        .map_err(|e| e.to_string())?;
    let snap = eng.index_snapshot().await;
    if let Some(ref mut u) = *state.unlocked.lock().await {
        u.local_index = snap;
    }
    Ok(entry.size)
}

#[tauri::command]
async fn download_file_base64(
    state: State<'_, AppState>,
    virtual_path: String,
) -> Result<DownloadedFileDto, String> {
    let guard = state.unlocked.lock().await;
    let u = guard.as_ref().ok_or("Vault is locked")?;
    let eng = u
        .engine
        .as_ref()
        .cloned()
        .ok_or("Connect to Telegram before downloading files")?;
    drop(guard);
    let data = eng
        .download_file_verified(&virtual_path)
        .await
        .map_err(|e| e.to_string())?;
    let filename = telteldrive_core::base_name(&virtual_path).to_string();
    Ok(DownloadedFileDto {
        filename: if filename.is_empty() {
            "download.bin".to_string()
        } else {
            filename
        },
        size: data.len(),
        content_base64: B64.encode(&data),
        sha256_verified: true,
    })
}

#[tauri::command]
async fn list_trash(state: State<'_, AppState>) -> Result<Vec<TrashItemDto>, String> {
    let guard = state.unlocked.lock().await;
    let u = guard.as_ref().ok_or("Vault is locked")?;
    let idx = if let Some(ref eng) = u.engine {
        eng.index_snapshot().await
    } else {
        u.local_index.clone()
    };
    let mut list: Vec<TrashItemDto> = idx
        .trash
        .values()
        .map(|t| TrashItemDto {
            trash_id: t.trash_id.clone(),
            original_path: t.original_path.clone(),
            deleted_at: t.deleted_at,
            size: t.entry.size,
            parts: t.entry.parts.len(),
        })
        .collect();
    list.sort_by_key(|a| std::cmp::Reverse(a.deleted_at));
    Ok(list)
}

#[tauri::command]
async fn restore_trash(
    app: AppHandle,
    state: State<'_, AppState>,
    trash_id: String,
) -> Result<String, String> {
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    let restored = if let Some(ref eng) = u.engine {
        let p = eng
            .restore_from_trash(&trash_id)
            .await
            .map_err(|e| e.to_string())?;
        let _ = eng.sync_index().await;
        eng.save_local_index(&store.index_path())
            .await
            .map_err(|e| e.to_string())?;
        u.local_index = eng.index_snapshot().await;
        p
    } else {
        let p = u
            .local_index
            .restore_from_trash(&trash_id)
            .map_err(|e| e.to_string())?;
        u.local_index
            .save_encrypted_local(&store.index_path(), &u.master)
            .map_err(|e| e.to_string())?;
        p
    };
    Ok(restored)
}

#[tauri::command]
async fn purge_trash(
    app: AppHandle,
    state: State<'_, AppState>,
    trash_id: String,
    confirmed: bool,
) -> Result<usize, String> {
    if !confirmed {
        return Err("Permanent deletion requires explicit confirmation.".to_string());
    }
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    let eng = u
        .engine
        .as_ref()
        .cloned()
        .ok_or("Connect to Telegram before permanently purging items")?;
    let count = eng
        .purge_trash_item(&trash_id)
        .await
        .map_err(|e| e.to_string())?;
    let _ = eng.sync_index().await;
    eng.save_local_index(&store.index_path())
        .await
        .map_err(|e| e.to_string())?;
    u.local_index = eng.index_snapshot().await;
    Ok(count)
}

#[tauri::command]
async fn sync_now(app: AppHandle, state: State<'_, AppState>) -> Result<SyncReport, String> {
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    let eng = u
        .engine
        .as_ref()
        .cloned()
        .ok_or("Connect to Telegram first")?;
    let report = eng.sync_index().await.map_err(|e| e.to_string())?;
    eng.save_local_index(&store.index_path())
        .await
        .map_err(|e| e.to_string())?;
    u.local_index = eng.index_snapshot().await;
    Ok(report)
}

#[tauri::command]
async fn run_fsck(state: State<'_, AppState>) -> Result<FsckReport, String> {
    let guard = state.unlocked.lock().await;
    let u = guard.as_ref().ok_or("Vault is locked")?;
    let eng = u
        .engine
        .as_ref()
        .cloned()
        .ok_or("Connect to Telegram first")?;
    drop(guard);
    eng.fsck().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: SettingsUpdate,
) -> Result<(), String> {
    let profile = parse_profile(&settings.safety_profile)?;
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    u.config.safety_profile = profile;
    u.config.read_only = settings.read_only;
    store.save_config(&u.config).map_err(|e| e.to_string())?;
    if let Some(ref eng) = u.engine {
        eng.set_read_only(settings.read_only).await;
    }
    Ok(())
}

#[tauri::command]
async fn mount_virtual_drive(
    state: State<'_, AppState>,
    mountpoint: String,
) -> Result<String, String> {
    if !platform_supports_mount() {
        return Err(
            "Virtual drive mounting is not supported by Android/iOS without root. Use the built-in encrypted file manager in this app."
                .to_string(),
        );
    }
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    if u.mount.is_some() {
        return Err("Drive is already mounted.".to_string());
    }
    let eng = u
        .engine
        .as_ref()
        .cloned()
        .ok_or("Connect to Telegram before mounting")?;
    let mut cfg = MountConfig::new(mountpoint.trim());
    cfg.read_only = u.config.read_only;
    let handle =
        mount_drive(eng, tokio::runtime::Handle::current(), cfg).map_err(|e| e.to_string())?;
    let out = handle.mountpoint().display().to_string();
    u.mount = Some(handle);
    Ok(out)
}

#[tauri::command]
async fn unmount_virtual_drive(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let store = state.resolve_store(&app).await?;
    let mut guard = state.unlocked.lock().await;
    let u = guard.as_mut().ok_or("Vault is locked")?;
    if let Some(handle) = u.mount.take() {
        handle.unmount();
    }
    if let Some(ref eng) = u.engine {
        let _ = eng.save_local_index(&store.index_path()).await;
    }
    Ok(())
}

#[tauri::command]
async fn restore_vault_from_kit(
    app: AppHandle,
    state: State<'_, AppState>,
    recovery_kit: String,
    new_password: String,
    acknowledged_risks: bool,
) -> Result<String, String> {
    let kit = Zeroizing::new(recovery_kit);
    let pw = Zeroizing::new(new_password);
    let master = parse_recovery_kit(&kit).map_err(|e| e.to_string())?;
    let store = state.resolve_store(&app).await?;
    let cfg = store
        .restore_with_master(&master, &pw, acknowledged_risks, VaultKdfParams::default())
        .map_err(|e| e.to_string())?;
    let idx = VirtualIndex::new(cfg.header.vault_id.clone(), cfg.device_id.clone());
    idx.save_encrypted_local(&store.index_path(), &master)
        .map_err(|e| e.to_string())?;
    let fp = cfg.header.key_fingerprint.clone();

    *state.unlocked.lock().await = Some(UnlockedState {
        master,
        config: cfg,
        tg: None,
        engine: None,
        mount: None,
        local_index: idx,
    });
    Ok(fp)
}

#[derive(Debug, Serialize)]
pub struct ExportBackupDto {
    pub filename: String,
    pub content_base64: String,
}

#[tauri::command]
async fn export_vault_backup(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ExportBackupDto, String> {
    let store = state.resolve_store(&app).await?;
    let guard = state.unlocked.lock().await;
    let u = guard.as_ref().ok_or("Vault is locked")?;
    if let Some(ref eng) = u.engine {
        let _ = eng.save_local_index(&store.index_path()).await;
    } else {
        let _ = u
            .local_index
            .save_encrypted_local(&store.index_path(), &u.master);
    }
    let fp = u.config.header.key_fingerprint.clone();
    drop(guard);

    let bytes = store.export_backup().map_err(|e| e.to_string())?;
    Ok(ExportBackupDto {
        filename: format!("telteldrive-backup-{fp}.ttdbak"),
        content_base64: B64.encode(&bytes),
    })
}

#[tauri::command]
async fn import_vault_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    content_base64: String,
) -> Result<String, String> {
    let bytes = B64
        .decode(content_base64)
        .map_err(|e| format!("Invalid backup file: {e}"))?;
    let store = state.resolve_store(&app).await?;
    let cfg = store.import_backup(&bytes).map_err(|e| e.to_string())?;
    Ok(cfg.header.key_fingerprint)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            get_app_status,
            init_vault,
            unlock_vault,
            lock_vault,
            recover_vault,
            restore_vault_from_kit,
            export_vault_backup,
            import_vault_backup,
            configure_api,
            tg_start_qr,
            tg_request_code,
            tg_submit_code,
            tg_submit_2fa,
            tg_sign_out,
            list_dir,
            mkdir,
            rename_entry,
            soft_delete,
            upload_file_base64,
            download_file_base64,
            list_trash,
            restore_trash,
            purge_trash,
            sync_now,
            run_fsck,
            update_settings,
            mount_virtual_drive,
            unmount_virtual_drive,
        ])
        .run(tauri::generate_context!())
        .expect("error while running TelTelDrive");
}
