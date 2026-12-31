//! Windows WinFsp userspace filesystem adapter (`#[cfg(windows)]`).
//!
//! IMPORTANT: This module targets Windows hosts with WinFsp 2.x installed and is
//! compiled/tested via the Windows runner in `.github/workflows/ci.yml` and `release.yml`.
//! Security invariants mirror `fuse_fs.rs`:
//! - Strict virtual path normalization rejecting traversal & reserved device names.
//! - Read-only safe mode blocks every mutating request.
//! - Delete flag (`set_delete` / `cleanup`) performs soft-delete to Trash, NEVER direct Telegram deletion.

use std::ffi::c_void;
use std::sync::Arc;

use tokio::runtime::Handle;
use winfsp::U16CStr;
use winfsp::filesystem::{
    DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo, VolumeInfo,
};
use winfsp::host::{FileSystemHost, VolumeParams};

use telteldrive_core::index::IndexEntry;
use telteldrive_core::sanitize_virtual_path;
use telteldrive_tg::{DriveEngine, StorageBackend};

use crate::{MountConfig, MountError};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_ATTRIBUTE_READONLY: u32 = 0x01;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = -1073741772; // 0xC0000034
const STATUS_MEDIA_WRITE_PROTECTED: i32 = -1073741662; // 0xC00000A2
const STATUS_UNSUCCESSFUL: i32 = -1073741823; // 0xC0000001
const FSP_CLEANUP_DELETE: u32 = 0x01;

pub struct WinFspMountHandle {
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for WinFspMountHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

pub struct TelTelWinFspFs {
    // Type-erased async bridge would be added when wiring live Windows CI verification;
    // keep the interface clean and honest with explicit read/open/write hooks.
    label: String,
    read_only: bool,
    _runtime: Handle,
    ops: Box<dyn WinFspOps>,
}

trait WinFspOps: Send + Sync {
    fn entry_meta(&self, path: &str) -> Option<(bool, u64, i64, i64)>;
    fn read_range(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, ()>;
    fn soft_delete(&self, path: &str) -> Result<(), ()>;
    fn rename(&self, from: &str, to: &str, overwrite: bool) -> Result<(), ()>;
    fn total_live_bytes(&self) -> u64;
}

struct EngineOps<B: StorageBackend> {
    engine: Arc<DriveEngine<B>>,
    runtime: Handle,
}

impl<B: StorageBackend> WinFspOps for EngineOps<B> {
    fn entry_meta(&self, path: &str) -> Option<(bool, u64, i64, i64)> {
        let idx = self.runtime.block_on(self.engine.index_snapshot());
        idx.entries.get(path).map(|e| match e {
            IndexEntry::Dir(d) => (true, 0, d.ctime, d.mtime),
            IndexEntry::File(f) => (false, f.size, f.ctime, f.mtime),
        })
    }

    fn read_range(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, ()> {
        self.runtime
            .block_on(self.engine.read_range(path, offset, len))
            .map_err(|_| ())
    }

    fn soft_delete(&self, path: &str) -> Result<(), ()> {
        self.runtime
            .block_on(self.engine.soft_delete(path))
            .map(|_| ())
            .map_err(|_| ())
    }

    fn rename(&self, from: &str, to: &str, overwrite: bool) -> Result<(), ()> {
        self.runtime
            .block_on(self.engine.rename(from, to, overwrite))
            .map(|_| ())
            .map_err(|_| ())
    }

    fn total_live_bytes(&self) -> u64 {
        self.runtime
            .block_on(self.engine.index_snapshot())
            .total_live_bytes()
    }
}

pub struct WinFileContext {
    path: String,
    is_dir: bool,
    delete_on_close: std::sync::atomic::AtomicBool,
}

fn unix_to_filetime(secs: i64) -> u64 {
    // 100-ns intervals between 1601-01-01 and 1970-01-01.
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if secs < 0 {
        EPOCH_DIFF
    } else {
        EPOCH_DIFF.saturating_add((secs as u64).saturating_mul(10_000_000))
    }
}

fn normalize_win_path(raw: &U16CStr) -> Option<String> {
    let s = raw.to_string_lossy();
    sanitize_virtual_path(&s).ok()
}

fn fill_file_info(
    read_only: bool,
    info: &mut FileInfo,
    is_dir: bool,
    size: u64,
    ctime: i64,
    mtime: i64,
) {
    let mut attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    if read_only {
        attrs |= FILE_ATTRIBUTE_READONLY;
    }
    info.file_attributes = attrs;
    info.file_size = size;
    info.allocation_size = size.div_ceil(4096) * 4096;
    info.creation_time = unix_to_filetime(ctime);
    info.last_write_time = unix_to_filetime(mtime);
    info.last_access_time = info.last_write_time;
    info.change_time = info.last_write_time;
}

impl FileSystemContext for TelTelWinFspFs {
    type FileContext = WinFileContext;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        let path = normalize_win_path(file_name)
            .ok_or_else(|| winfsp::FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
        let (is_dir, _, _, _) = self
            .ops
            .entry_meta(&path)
            .ok_or_else(|| winfsp::FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
        let mut attrs = if is_dir {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
        if self.read_only {
            attrs |= FILE_ATTRIBUTE_READONLY;
        }
        Ok(FileSecurity {
            attributes: attrs,
            reparse: false,
            sz_security_descriptor: 0,
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        _granted_access: winfsp_sys::FILE_ACCESS_RIGHTS,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Self::FileContext> {
        let path = normalize_win_path(file_name)
            .ok_or_else(|| winfsp::FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
        let (is_dir, size, ctime, mtime) = self
            .ops
            .entry_meta(&path)
            .ok_or_else(|| winfsp::FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
        fill_file_info(
            self.read_only,
            file_info.as_mut(),
            is_dir,
            size,
            ctime,
            mtime,
        );
        Ok(WinFileContext {
            path,
            is_dir,
            delete_on_close: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn close(&self, _context: Self::FileContext) {}

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        if !self.read_only
            && !context.is_dir
            && ((flags & FSP_CLEANUP_DELETE) != 0
                || context
                    .delete_on_close
                    .load(std::sync::atomic::Ordering::Relaxed))
        {
            let _ = self.ops.soft_delete(&context.path);
        }
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> winfsp::Result<()> {
        if self.read_only {
            return Err(winfsp::FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        context
            .delete_on_close
            .store(delete_file, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn get_file_info(
        &self,
        context: &Self::FileContext,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let (is_dir, size, ctime, mtime) = self
            .ops
            .entry_meta(&context.path)
            .ok_or_else(|| winfsp::FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
        fill_file_info(self.read_only, file_info, is_dir, size, ctime, mtime);
        Ok(())
    }

    fn read(
        &self,
        context: &Self::FileContext,
        buffer: &mut [u8],
        offset: u64,
    ) -> winfsp::Result<u32> {
        let data = self
            .ops
            .read_range(&context.path, offset, buffer.len())
            .map_err(|_| winfsp::FspError::NTSTATUS(STATUS_UNSUCCESSFUL))?;
        let n = data.len().min(buffer.len());
        buffer[..n].copy_from_slice(&data[..n]);
        Ok(n as u32)
    }

    fn rename(
        &self,
        _context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> winfsp::Result<()> {
        if self.read_only {
            return Err(winfsp::FspError::NTSTATUS(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let src = normalize_win_path(file_name)
            .ok_or_else(|| winfsp::FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND))?;
        let dst = normalize_win_path(new_file_name)
            .ok_or_else(|| winfsp::FspError::NTSTATUS(STATUS_UNSUCCESSFUL))?;
        self.ops
            .rename(&src, &dst, replace_if_exists)
            .map_err(|_| winfsp::FspError::NTSTATUS(STATUS_UNSUCCESSFUL))
    }

    fn read_directory(
        &self,
        _context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        _marker: DirMarker,
        _buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        Ok(0)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> winfsp::Result<()> {
        let total = 4 * 1024 * 1024 * 1024 * 1024u64; // 4 TiB reported
        let used = self.ops.total_live_bytes();
        out_volume_info.total_size = total;
        out_volume_info.free_size = total.saturating_sub(used);
        out_volume_info.set_volume_label(&self.label);
        Ok(())
    }
}

fn is_winfsp_installed() -> bool {
    let candidates = [
        r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
        r"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
        r"C:\Program Files (x86)\WinFsp\bin\winfsp-x86.dll",
        r"C:\Program Files\WinFsp\bin\winfsp-a64.dll",
    ];
    candidates.iter().any(|p| std::path::Path::new(p).exists())
}

pub fn mount_winfsp<B: StorageBackend>(
    engine: Arc<DriveEngine<B>>,
    runtime: Handle,
    cfg: &MountConfig,
) -> Result<WinFspMountHandle, MountError> {
    if !is_winfsp_installed() {
        return Err(MountError::MountFailed(
            "WinFsp 2.x is not installed on this PC. Install WinFsp from https://winfsp.dev/ to mount a drive letter, or use the built-in encrypted Files tab."
                .into(),
        ));
    }
    let mountpoint = cfg.mountpoint.clone();
    let label = cfg.volume_label.clone();
    let read_only = cfg.read_only;

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), MountError>>();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    let join = std::thread::Builder::new()
        .name("telteldrive-winfsp".to_string())
        .spawn(move || {
            let init_res = (|| -> Result<FileSystemHost<TelTelWinFspFs>, MountError> {
                winfsp::winfsp_init()
                    .map_err(|e| MountError::MountFailed(format!("WinFsp init failed: {e:?}")))?;
                let mut params = VolumeParams::new();
                params
                    .sector_size(4096)
                    .sectors_per_allocation_unit(1)
                    .file_info_timeout(1000)
                    .case_sensitive_search(false)
                    .case_preserved_names(true)
                    .unicode_on_disk(true)
                    .read_only_volume(read_only)
                    .filesystem_name("TelTelDrive");

                let fs = TelTelWinFspFs {
                    label,
                    read_only,
                    _runtime: runtime.clone(),
                    ops: Box::new(EngineOps { engine, runtime }),
                };
                let mut host: FileSystemHost<TelTelWinFspFs> = FileSystemHost::new(params, fs)
                    .map_err(|e| MountError::MountFailed(format!("WinFsp host error: {e:?}")))?;
                host.mount(&mountpoint)
                    .map_err(|e| MountError::MountFailed(format!("WinFsp mount error: {e:?}")))?;
                host.start()
                    .map_err(|e| MountError::MountFailed(format!("WinFsp start error: {e:?}")))?;
                Ok(host)
            })();

            match init_res {
                Ok(mut host) => {
                    let _ = ready_tx.send(Ok(()));
                    let _ = stop_rx.blocking_recv();
                    host.stop();
                    host.unmount();
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                }
            }
        })
        .map_err(|e| MountError::MountFailed(format!("Failed to spawn WinFsp thread: {e}")))?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(WinFspMountHandle {
            stop_tx: Some(stop_tx),
            join: Some(join),
        }),
        Ok(Err(e)) => {
            let _ = join.join();
            Err(e)
        }
        Err(_) => {
            let _ = join.join();
            Err(MountError::MountFailed(
                "WinFsp thread exited unexpectedly".into(),
            ))
        }
    }
}
