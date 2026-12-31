//! TelTelDrive hardened command-line interface.
//!
//! Security practices:
//! - Passwords and `api_hash` are always read without terminal echo (`rpassword`) and zeroized.
//! - Destructive operations (`trash purge`) are **dry-run by default** unless `--apply` is passed.
//! - First-time vault creation displays explicit Telegram ToS / ban / data-loss warnings.
//! - Zero secrets, API hashes, or recovery kits are logged.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use telteldrive_core::crypto::{VaultKdfParams, generate_recovery_kit, parse_recovery_kit};
use telteldrive_core::index::{IndexEntry, VirtualIndex};
use telteldrive_core::{SafetyProfile, VaultStore, default_data_dir, validate_api_credentials};
use telteldrive_fs::{MountConfig, mount_drive, platform_supports_mount};
use telteldrive_tg::{DriveEngine, TelegramBackend, TelegramChannel};

#[derive(Parser)]
#[command(
    name = "telteldrive",
    version,
    about = "Encrypted, privacy-first virtual drive backed by Telegram MTProto (Rust)"
)]
struct Cli {
    /// Custom vault data directory (overrides TELTELDRIVE_DATA_DIR / default OS dir).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a new encrypted vault (generates Master Key + printable Recovery Kit).
    Init,
    /// Reset vault password using your offline Recovery Kit.
    Recover,
    /// Restore a vault on a fresh device/reinstall using your offline Recovery Kit.
    RestoreFromKit,
    /// Export or import a portable encrypted .ttdbak vault backup bundle.
    Backup {
        #[command(subcommand)]
        action: BackupCmd,
    },
    /// Store your own Telegram api_id and api_hash from my.telegram.org (encrypted in vault.json).
    ConfigureApi,
    /// Sign in to Telegram using your phone number + SMS/app code (+ 2FA if enabled).
    LoginPhone,
    /// Sign in to Telegram by scanning a QR code in the terminal.
    LoginQr,
    /// Show vault & storage status (never prints secrets).
    Status,
    /// Set safety rate-limit profile (safe, balanced, fast).
    SetProfile {
        #[arg(value_parser = ["safe", "balanced", "fast"])]
        profile: String,
    },
    /// Enable or disable read-only safe mode.
    SetReadOnly { enabled: bool },
    /// List files and folders in a virtual path.
    Ls {
        #[arg(default_value = "/")]
        path: String,
    },
    /// Create a virtual directory.
    Mkdir { path: String },
    /// Encrypt and upload a local file to Telegram.
    Put { local: PathBuf, remote: String },
    /// Download and SHA-256 verify a file from Telegram.
    Get { remote: String, local: PathBuf },
    /// Move or rename a file/directory (zero re-upload).
    Mv { src: String, dst: String },
    /// Soft-delete a file to Trash (never permanently deletes from Telegram).
    Rm { remote: String },
    /// Manage soft-deleted Trash items.
    Trash {
        #[command(subcommand)]
        action: TrashCmd,
    },
    /// Merge local index with pinned Telegram snapshot (conflict-preserving).
    Sync,
    /// Audit storage channel against index (read-only dry-run).
    Fsck,
    /// Mount the encrypted virtual drive (Linux/macOS FUSE or Windows WinFsp).
    Mount {
        mountpoint: PathBuf,
        #[arg(long)]
        read_only: bool,
    },
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Export an encrypted .ttdbak bundle (vault.json + encrypted index.ttd).
    Export { output: PathBuf },
    /// Import an encrypted .ttdbak bundle onto this device.
    Import { input: PathBuf },
}

#[derive(Subcommand)]
enum TrashCmd {
    /// List soft-deleted items currently recoverable in Trash.
    List,
    /// Restore a Trash item by its trash_id.
    Restore { trash_id: String },
    /// Permanently delete a Trash item from index AND Telegram (dry-run unless --apply).
    Purge {
        trash_id: String,
        #[arg(long)]
        apply: bool,
    },
}

fn prompt_line(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn prompt_secret(label: &str) -> Result<Zeroizing<String>> {
    let s = rpassword::prompt_password(label)?;
    Ok(Zeroizing::new(s))
}

fn print_risk_banner() {
    println!();
    println!("╔══════════════════════════════════════════════════════════════════════╗");
    println!("║                IMPORTANT SAFETY & ACCOUNT-RISK NOTICE                ║");
    println!("╠══════════════════════════════════════════════════════════════════════╣");
    println!("║ 1. Telegram is NOT a cloud backup service. Automated/heavy uploads   ║");
    println!("║    can trigger FLOOD_WAIT or permanent account suspension.           ║");
    println!("║ 2. USE A DEDICATED SECONDARY TELEGRAM ACCOUNT, never your main one.  ║");
    println!("║ 3. Logging in grants a FULL account MTProto session, not drive-only. ║");
    println!("║ 4. All data is encrypted with your vault password. If you lose BOTH  ║");
    println!("║    your password AND your Recovery Kit, NO ONE can recover your data.║");
    println!("║ 5. Always keep another backup (3-2-1 rule) of irreplaceable files.   ║");
    println!("╚══════════════════════════════════════════════════════════════════════╝");
    println!();
}

async fn open_live_engine(
    store: &VaultStore,
    password: &str,
) -> Result<(
    Arc<TelegramBackend>,
    Arc<DriveEngine<TelegramBackend>>,
    telteldrive_core::VaultConfig,
    telteldrive_core::TelegramSecrets,
    telteldrive_core::MasterKey,
)> {
    let (master, mut cfg, secrets) = store.unlock(password)?;
    let api_id = secrets
        .api_id
        .context("Telegram api_id not configured. Run `telteldrive configure-api` first.")?;
    let api_hash = secrets
        .api_hash
        .clone()
        .context("Telegram api_hash not configured. Run `telteldrive configure-api` first.")?;

    let backend = Arc::new(TelegramBackend::connect(
        api_id,
        api_hash,
        secrets.session_json.as_deref(),
        cfg.safety_profile,
    )?);
    let auth = backend.auth_state().await?;
    if !auth.authorized {
        backend.disconnect().await;
        bail!(
            "Not logged in to Telegram yet. Run `telteldrive login-qr` or `telteldrive login-phone`."
        );
    }

    let saved_ch = match (cfg.storage_channel_id, cfg.storage_channel_access_hash) {
        (Some(id), Some(hash)) => Some(TelegramChannel {
            id,
            access_hash: hash,
            title: "TelTelDrive Vault".to_string(),
        }),
        _ => None,
    };
    let ch = backend
        .ensure_storage_channel(&cfg.header.vault_id, saved_ch)
        .await?;
    if cfg.storage_channel_id != Some(ch.id)
        || cfg.storage_channel_access_hash != Some(ch.access_hash)
    {
        cfg.storage_channel_id = Some(ch.id);
        cfg.storage_channel_access_hash = Some(ch.access_hash);
        store.save_config(&cfg)?;
    }

    let had_local = store.index_path().exists();
    let index = if had_local {
        VirtualIndex::load_encrypted_local(&store.index_path(), &master, &cfg.header.vault_id)?
    } else {
        VirtualIndex::new(cfg.header.vault_id.clone(), cfg.device_id.clone())
    };
    let is_empty =
        !had_local || (index.generation == 0 && index.entries.len() <= 1 && index.trash.is_empty());
    let engine = Arc::new(DriveEngine::new(
        Arc::clone(&backend),
        master.clone(),
        index,
        cfg.read_only,
    ));
    if is_empty && matches!(engine.pull_remote_index().await, Ok(true)) {
        let _ = engine.save_local_index(&store.index_path()).await;
    }
    Ok((backend, engine, cfg, secrets, master))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let store = VaultStore::new(&data_dir);

    match cli.cmd {
        Command::Init => {
            print_risk_banner();
            let ack = prompt_line("Type exactly 'I UNDERSTAND' to continue: ")?;
            if ack != "I UNDERSTAND" {
                bail!("Aborted: risk notice was not acknowledged.");
            }
            let pw1 = prompt_secret("Create vault password (min 10 chars): ")?;
            let pw2 = prompt_secret("Confirm vault password: ")?;
            if pw1.as_str() != pw2.as_str() {
                bail!("Passwords do not match.");
            }
            let (master, cfg) = store.create(&pw1, true)?;
            let idx = VirtualIndex::new(cfg.header.vault_id.clone(), cfg.device_id.clone());
            idx.save_encrypted_local(&store.index_path(), &master)?;
            let kit = generate_recovery_kit(&master);
            println!("\nVault created at {}", store.data_dir().display());
            println!("Vault fingerprint: {}", cfg.header.key_fingerprint);
            println!("\nSAVE THIS RECOVERY KIT OFFLINE (PRINT OR WRITE IT DOWN):");
            println!("------------------------------------------------------------");
            println!("  {kit}");
            println!("------------------------------------------------------------");
            println!("Anyone with this Recovery Kit can decrypt your files. Store it safely.");
        }
        Command::Recover => {
            let mut cfg = store.load_config()?;
            let kit_raw = prompt_secret("Enter your TTD1-... Recovery Kit: ")?;
            let master = parse_recovery_kit(&kit_raw)?;
            if master.fingerprint() != cfg.header.key_fingerprint {
                bail!("Recovery Kit does not match this vault's fingerprint.");
            }
            let pw1 = prompt_secret("New vault password (min 10 chars): ")?;
            let pw2 = prompt_secret("Confirm new vault password: ")?;
            if pw1.as_str() != pw2.as_str() {
                bail!("Passwords do not match.");
            }
            store.change_password(&mut cfg, &master, &pw1, VaultKdfParams::default())?;
            println!("Vault password rotated cleanly. All existing Telegram data remains intact.");
        }
        Command::RestoreFromKit => {
            print_risk_banner();
            let ack = prompt_line("Type exactly 'I UNDERSTAND' to continue: ")?;
            if ack != "I UNDERSTAND" {
                bail!("Aborted: risk notice was not acknowledged.");
            }
            let kit_raw = prompt_secret("Enter your TTD1-... Recovery Kit: ")?;
            let master = parse_recovery_kit(&kit_raw)?;
            let pw1 = prompt_secret("Create new vault password (min 10 chars): ")?;
            let pw2 = prompt_secret("Confirm new vault password: ")?;
            if pw1.as_str() != pw2.as_str() {
                bail!("Passwords do not match.");
            }
            let cfg = store.restore_with_master(&master, &pw1, true, VaultKdfParams::default())?;
            let idx = VirtualIndex::new(cfg.header.vault_id.clone(), cfg.device_id.clone());
            idx.save_encrypted_local(&store.index_path(), &master)?;
            println!("\nVault restored at {}", store.data_dir().display());
            println!("Vault ID: {}", cfg.header.vault_id);
            println!("Fingerprint: {}", cfg.header.key_fingerprint);
            println!(
                "Next: run `telteldrive configure-api`, `login-qr` (or `login-phone`), and `sync` to pull your encrypted file index from Telegram."
            );
        }
        Command::Backup { action } => match action {
            BackupCmd::Export { output } => {
                let pw = prompt_secret("Vault password: ")?;
                let _ = store.unlock(&pw)?;
                let bundle = store.export_backup()?;
                std::fs::write(&output, &bundle)?;
                println!(
                    "Encrypted backup exported to {} ({} bytes). Keep it safe alongside your Recovery Kit.",
                    output.display(),
                    bundle.len()
                );
            }
            BackupCmd::Import { input } => {
                let bundle = std::fs::read(&input)?;
                let cfg = store.import_backup(&bundle)?;
                println!(
                    "Encrypted backup imported into {} (vault_id={}). Unlock with your original vault password.",
                    store.data_dir().display(),
                    cfg.header.vault_id
                );
            }
        },
        Command::ConfigureApi => {
            let pw = prompt_secret("Vault password: ")?;
            let (master, mut cfg, mut secrets) = store.unlock(&pw)?;
            println!(
                "Obtain your own api_id & api_hash at https://my.telegram.org (API development tools)."
            );
            println!("NEVER reuse official Telegram client keys or share your api_hash.");
            let api_id_raw = prompt_line("api_id: ")?;
            let api_hash_raw = prompt_secret("api_hash (hidden): ")?;
            let (api_id, api_hash) = validate_api_credentials(&api_id_raw, &api_hash_raw)?;
            if secrets.api_id != Some(api_id) || secrets.api_hash.as_deref() != Some(&api_hash) {
                // Sessions are bound to api_id; reset session when changing API credentials.
                secrets.session_json = None;
                secrets.account_user_id = None;
            }
            secrets.api_id = Some(api_id);
            secrets.api_hash = Some(api_hash);
            store.save_secrets(&mut cfg, &master, &secrets)?;
            println!("API credentials encrypted and saved inside vault.json.");
        }
        Command::LoginPhone => {
            let pw = prompt_secret("Vault password: ")?;
            let (master, mut cfg, mut secrets) = store.unlock(&pw)?;
            let api_id = secrets
                .api_id
                .context("Run `telteldrive configure-api` first.")?;
            let api_hash = secrets
                .api_hash
                .clone()
                .context("Run `telteldrive configure-api` first.")?;
            let backend = TelegramBackend::connect(
                api_id,
                api_hash,
                secrets.session_json.as_deref(),
                cfg.safety_profile,
            )?;
            let phone = prompt_secret("Phone number (+countrycode..., hidden): ")?;
            backend.request_login_code(&phone).await?;
            let code = prompt_secret("Verification code (hidden): ")?;
            let done = backend.submit_login_code(&code).await?;
            if !done {
                let tfa = prompt_secret("Telegram 2FA cloud password (hidden): ")?;
                backend.submit_2fa_password(&tfa).await?;
            }
            let auth = backend.auth_state().await?;
            let exported = backend.export_session_json()?;
            secrets.session_json = Some(exported.to_string());
            secrets.account_user_id = auth.user_id.clone();
            store.save_secrets(&mut cfg, &master, &secrets)?;
            backend.disconnect().await;
            println!("Signed in successfully. Session encrypted inside vault.json.");
        }
        Command::LoginQr => {
            let pw = prompt_secret("Vault password: ")?;
            let (master, mut cfg, mut secrets) = store.unlock(&pw)?;
            let api_id = secrets
                .api_id
                .context("Run `telteldrive configure-api` first.")?;
            let api_hash = secrets
                .api_hash
                .clone()
                .context("Run `telteldrive configure-api` first.")?;
            let backend = TelegramBackend::connect(
                api_id,
                api_hash,
                secrets.session_json.as_deref(),
                cfg.safety_profile,
            )?;
            loop {
                match backend.export_qr_login_token().await {
                    Ok(None) => break,
                    Ok(Some(qr)) => {
                        let code = qrcode::QrCode::new(qr.login_url.as_bytes())
                            .map_err(|e| anyhow::anyhow!("QR generation failed: {e:?}"))?;
                        let img = code
                            .render::<qrcode::render::unicode::Dense1x2>()
                            .quiet_zone(true)
                            .build();
                        println!(
                            "\nScan with Telegram -> Settings -> Devices -> Link Desktop Device:\n{img}"
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                    Err(e) if e.to_string().contains("SESSION_PASSWORD_NEEDED") => {
                        let tfa = prompt_secret("Telegram 2FA cloud password (hidden): ")?;
                        backend.submit_2fa_password(&tfa).await?;
                        break;
                    }
                    Err(e) => {
                        backend.disconnect().await;
                        return Err(e.into());
                    }
                }
            }
            let auth = backend.auth_state().await?;
            let exported = backend.export_session_json()?;
            secrets.session_json = Some(exported.to_string());
            secrets.account_user_id = auth.user_id;
            store.save_secrets(&mut cfg, &master, &secrets)?;
            backend.disconnect().await;
            println!("QR login succeeded! Session encrypted inside vault.json.");
        }
        Command::Status => {
            let cfg = store.load_config()?;
            println!("Data dir        : {}", store.data_dir().display());
            println!("Vault ID        : {}", cfg.header.vault_id);
            println!("Key fingerprint : {}", cfg.header.key_fingerprint);
            println!("Safety profile  : {:?}", cfg.safety_profile);
            println!("Read-only mode  : {}", cfg.read_only);
            println!("Trash retention : {} days", cfg.trash_retention_days);
            println!("Channel linked  : {}", cfg.storage_channel_id.is_some());
            println!("Mount supported : {}", platform_supports_mount());
        }
        Command::SetProfile { profile } => {
            let mut cfg = store.load_config()?;
            cfg.safety_profile = match profile.as_str() {
                "safe" => SafetyProfile::Safe,
                "balanced" => SafetyProfile::Balanced,
                "fast" => {
                    println!("WARNING: 'fast' profile increases Telegram FLOOD_WAIT and ban risk.");
                    SafetyProfile::Fast
                }
                _ => bail!("Unknown profile"),
            };
            store.save_config(&cfg)?;
            println!("Updated safety profile to {:?}.", cfg.safety_profile);
        }
        Command::SetReadOnly { enabled } => {
            let mut cfg = store.load_config()?;
            cfg.read_only = enabled;
            store.save_config(&cfg)?;
            println!("Read-only safe mode set to {enabled}.");
        }
        Command::Ls { path } => {
            let pw = prompt_secret("Vault password: ")?;
            let (master, cfg, _) = store.unlock(&pw)?;
            let idx = VirtualIndex::load_encrypted_local(
                &store.index_path(),
                &master,
                &cfg.header.vault_id,
            )?;
            for (name, entry) in idx.list_dir(&path)? {
                match entry {
                    IndexEntry::Dir(_) => println!("d  {name}/"),
                    IndexEntry::File(f) => {
                        println!("f  {name}  ({} bytes, {} part(s))", f.size, f.parts.len())
                    }
                }
            }
        }
        Command::Mkdir { path } => {
            let pw = prompt_secret("Vault password: ")?;
            let (master, cfg, _) = store.unlock(&pw)?;
            if cfg.read_only {
                bail!("Read-only safe mode is enabled.");
            }
            let mut idx = VirtualIndex::load_encrypted_local(
                &store.index_path(),
                &master,
                &cfg.header.vault_id,
            )?;
            let created = idx.mkdir(&path, true)?;
            idx.save_encrypted_local(&store.index_path(), &master)?;
            println!("Created {created}");
        }
        Command::Put { local, remote } => {
            let pw = prompt_secret("Vault password: ")?;
            let (backend, engine, _, _, _) = open_live_engine(&store, &pw).await?;
            let data = tokio::fs::read(&local).await?;
            let entry = engine.upload_bytes(&remote, &data).await?;
            engine.save_local_index(&store.index_path()).await?;
            let report = engine.sync_index().await?;
            backend.disconnect().await;
            println!(
                "Uploaded encrypted '{}' ({} bytes, {} chunk(s), {} part(s), sha256={}) | sync gen {}",
                remote,
                entry.size,
                entry.chunk_count,
                entry.parts.len(),
                &entry.sha256[..16],
                report.generation
            );
        }
        Command::Get { remote, local } => {
            let pw = prompt_secret("Vault password: ")?;
            let (backend, engine, _, _, _) = open_live_engine(&store, &pw).await?;
            let data = engine.download_file_verified(&remote).await?;
            if let Some(parent) = local.parent()
                && !parent.as_os_str().is_empty()
            {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(&local, &data).await?;
            backend.disconnect().await;
            println!(
                "Downloaded and SHA-256 verified '{}' -> {}",
                remote,
                local.display()
            );
        }
        Command::Mv { src, dst } => {
            let pw = prompt_secret("Vault password: ")?;
            let (master, cfg, _) = store.unlock(&pw)?;
            if cfg.read_only {
                bail!("Read-only safe mode is enabled.");
            }
            let mut idx = VirtualIndex::load_encrypted_local(
                &store.index_path(),
                &master,
                &cfg.header.vault_id,
            )?;
            idx.rename(&src, &dst, false)?;
            idx.save_encrypted_local(&store.index_path(), &master)?;
            println!("Moved '{src}' -> '{dst}' (run `telteldrive sync` to push index update).");
        }
        Command::Rm { remote } => {
            let pw = prompt_secret("Vault password: ")?;
            let (master, cfg, _) = store.unlock(&pw)?;
            if cfg.read_only {
                bail!("Read-only safe mode is enabled.");
            }
            let mut idx = VirtualIndex::load_encrypted_local(
                &store.index_path(),
                &master,
                &cfg.header.vault_id,
            )?;
            let item = idx.soft_delete_file(&remote)?;
            idx.save_encrypted_local(&store.index_path(), &master)?;
            println!(
                "Moved '{}' to Trash (trash_id={}). Telegram data preserved until explicit purge.",
                item.original_path, item.trash_id
            );
        }
        Command::Trash { action } => match action {
            TrashCmd::List => {
                let pw = prompt_secret("Vault password: ")?;
                let (master, cfg, _) = store.unlock(&pw)?;
                let idx = VirtualIndex::load_encrypted_local(
                    &store.index_path(),
                    &master,
                    &cfg.header.vault_id,
                )?;
                if idx.trash.is_empty() {
                    println!("Trash is empty.");
                } else {
                    for item in idx.trash.values() {
                        println!(
                            "{}  {}  ({} bytes)",
                            item.trash_id, item.original_path, item.entry.size
                        );
                    }
                }
            }
            TrashCmd::Restore { trash_id } => {
                let pw = prompt_secret("Vault password: ")?;
                let (master, cfg, _) = store.unlock(&pw)?;
                let mut idx = VirtualIndex::load_encrypted_local(
                    &store.index_path(),
                    &master,
                    &cfg.header.vault_id,
                )?;
                let path = idx.restore_from_trash(&trash_id)?;
                idx.save_encrypted_local(&store.index_path(), &master)?;
                println!("Restored to '{path}'.");
            }
            TrashCmd::Purge { trash_id, apply } => {
                let pw = prompt_secret("Vault password: ")?;
                if !apply {
                    let (master, cfg, _) = store.unlock(&pw)?;
                    let idx = VirtualIndex::load_encrypted_local(
                        &store.index_path(),
                        &master,
                        &cfg.header.vault_id,
                    )?;
                    let item = idx.trash.get(&trash_id).context("Trash item not found")?;
                    println!(
                        "DRY-RUN: Would PERMANENTLY delete '{}' ({} Telegram part(s)). Re-run with --apply to confirm.",
                        item.original_path,
                        item.entry.parts.len()
                    );
                    return Ok(());
                }
                let (backend, engine, _, _, _) = open_live_engine(&store, &pw).await?;
                let deleted = engine.purge_trash_item(&trash_id).await?;
                engine.save_local_index(&store.index_path()).await?;
                let _ = engine.sync_index().await?;
                backend.disconnect().await;
                println!(
                    "Permanently purged trash item {trash_id} ({deleted} Telegram object(s) deleted)."
                );
            }
        },
        Command::Sync => {
            let pw = prompt_secret("Vault password: ")?;
            let (backend, engine, _, _, _) = open_live_engine(&store, &pw).await?;
            let report = engine.sync_index().await?;
            engine.save_local_index(&store.index_path()).await?;
            backend.disconnect().await;
            println!(
                "Synced! generation={} remote_found={} conflicts={}",
                report.generation,
                report.remote_found,
                report.conflicts.len()
            );
            for c in report.conflicts {
                println!("  CONFLICT PRESERVED: {c}");
            }
        }
        Command::Fsck => {
            let pw = prompt_secret("Vault password: ")?;
            let (backend, engine, _, _, _) = open_live_engine(&store, &pw).await?;
            let rep = engine.fsck().await?;
            backend.disconnect().await;
            println!(
                "FSCK (read-only): live_files={} trash_files={} missing={} orphans={}",
                rep.live_files,
                rep.trash_files,
                rep.missing_msg_ids.len(),
                rep.orphan_msg_ids.len()
            );
            if !rep.missing_msg_ids.is_empty() {
                println!(
                    "WARNING — Missing Telegram message IDs: {:?}",
                    rep.missing_msg_ids
                );
            }
            if !rep.orphan_msg_ids.is_empty() {
                println!(
                    "Orphan Telegram message IDs (not deleted): {:?}",
                    rep.orphan_msg_ids
                );
            }
        }
        Command::Mount {
            mountpoint,
            read_only,
        } => {
            let pw = prompt_secret("Vault password: ")?;
            let (backend, engine, cfg, _, _) = open_live_engine(&store, &pw).await?;
            let eff_ro = read_only || cfg.read_only;
            let mut mcfg = MountConfig::new(&mountpoint);
            mcfg.read_only = eff_ro;
            let handle = mount_drive(Arc::clone(&engine), tokio::runtime::Handle::current(), mcfg)?;
            println!(
                "Mounted encrypted TelTelDrive at {} (read_only={}). Press Ctrl+C to unmount safely.",
                handle.mountpoint().display(),
                eff_ro
            );
            tokio::signal::ctrl_c().await?;
            println!("\nUnmounting and saving encrypted index...");
            handle.unmount();
            engine.save_local_index(&store.index_path()).await?;
            let _ = engine.sync_index().await;
            backend.disconnect().await;
            println!("Unmounted cleanly.");
        }
    }

    Ok(())
}
