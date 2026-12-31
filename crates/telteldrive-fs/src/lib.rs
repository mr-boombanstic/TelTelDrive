//! Cross-platform virtual drive mounting layer for TelTelDrive.
//!
//! - **Linux & macOS:** Direct kernel FUSE via [`fuser`] (`fuse_fs.rs`) — no `rclone`, no WebDAV!
//! - **Windows:** WinFsp userspace filesystem (`winfsp_fs.rs`) — requires WinFsp 2.x installed.
//! - **Android / iOS:** OS forbids unrooted FUSE/WinFsp mounting; the Tauri mobile app
//!   uses direct encrypted storage access via `telteldrive_tg::DriveEngine`.

pub mod inode;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod fuse_fs;

#[cfg(windows)]
pub mod winfsp_fs;

use std::path::PathBuf;
use std::sync::Arc;

use thiserror::Error;

use telteldrive_tg::{DriveEngine, StorageBackend};

#[derive(Debug, Error)]
pub enum MountError {
    #[error(
        "Virtual drive mounting is not supported on this platform ({0}). Use the built-in file manager or CLI."
    )]
    UnsupportedPlatform(&'static str),
    #[error("Invalid mountpoint path: {0}")]
    InvalidMountpoint(String),
    #[error("Mount failed: {0}")]
    MountFailed(String),
}

/// Configuration for mounting a TelTelDrive virtual drive.
#[derive(Debug, Clone)]
pub struct MountConfig {
    /// Directory path on Linux/macOS (e.g. `~/TelTelDrive`), or drive letter on Windows (e.g. `T:`).
    pub mountpoint: PathBuf,
    /// When true, all writes, creates, renames, and deletes fail with `EROFS` / read-only.
    pub read_only: bool,
    /// Filesystem label shown by OS file managers.
    pub volume_label: String,
    /// Allow mounting onto a non-empty directory? Always false by default for safety.
    pub allow_non_empty: bool,
}

impl MountConfig {
    pub fn new(mountpoint: impl Into<PathBuf>) -> Self {
        Self {
            mountpoint: mountpoint.into(),
            read_only: false,
            volume_label: "TelTelDrive".to_string(),
            allow_non_empty: false,
        }
    }
}

/// Returns `true` when the current OS supports kernel virtual drive mounting.
pub fn platform_supports_mount() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos", windows))
}

/// RAII handle that keeps the virtual drive mounted until dropped or [`MountHandle::unmount`] is called.
pub struct MountHandle {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    session: Option<fuser::BackgroundSession>,
    #[cfg(windows)]
    _win_handle: winfsp_fs::WinFspMountHandle,
    mountpoint: PathBuf,
}

impl MountHandle {
    pub fn mountpoint(&self) -> &std::path::Path {
        &self.mountpoint
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(unused_mut))]
    pub fn unmount(mut self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(s) = self.session.take() {
            drop(s);
        }
    }
}

/// Mounts the encrypted [`DriveEngine`] directly at `cfg.mountpoint` with zero WebDAV or `rclone` hops.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn mount_drive<B: StorageBackend>(
    engine: Arc<DriveEngine<B>>,
    runtime: tokio::runtime::Handle,
    cfg: MountConfig,
) -> Result<MountHandle, MountError> {
    let mp = cfg.mountpoint.clone();
    std::fs::create_dir_all(&mp)
        .map_err(|e| MountError::InvalidMountpoint(format!("{}: {e}", mp.display())))?;
    let fs = fuse_fs::TelTelFuseFs::new(engine, runtime, cfg.read_only);
    let mut fcfg = fuser::Config::default();
    // Owner-only ACL (`SessionACL::Owner`): other OS users CANNOT read decrypted files!
    fcfg.acl = fuser::SessionACL::Owner;
    fcfg.mount_options
        .push(fuser::MountOption::FSName("telteldrive".into()));
    fcfg.mount_options
        .push(fuser::MountOption::Subtype(cfg.volume_label));
    fcfg.mount_options.push(fuser::MountOption::NoDev);
    fcfg.mount_options.push(fuser::MountOption::NoSuid);
    fcfg.mount_options.push(fuser::MountOption::NoExec);
    if cfg.read_only {
        fcfg.mount_options.push(fuser::MountOption::RO);
    }
    let session =
        fuser::spawn_mount(fs, &mp, &fcfg).map_err(|e| MountError::MountFailed(e.to_string()))?;
    Ok(MountHandle {
        session: Some(session),
        mountpoint: mp,
    })
}

#[cfg(windows)]
pub fn mount_drive<B: StorageBackend>(
    engine: Arc<DriveEngine<B>>,
    runtime: tokio::runtime::Handle,
    cfg: MountConfig,
) -> Result<MountHandle, MountError> {
    let mp = cfg.mountpoint.clone();
    let handle = winfsp_fs::mount_winfsp(engine, runtime, &cfg)?;
    Ok(MountHandle {
        _win_handle: handle,
        mountpoint: mp,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn mount_drive<B: StorageBackend>(
    _engine: Arc<DriveEngine<B>>,
    _runtime: tokio::runtime::Handle,
    _cfg: MountConfig,
) -> Result<MountHandle, MountError> {
    Err(MountError::UnsupportedPlatform(std::env::consts::OS))
}
