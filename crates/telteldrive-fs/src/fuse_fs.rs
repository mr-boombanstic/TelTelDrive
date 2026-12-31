//! Direct kernel FUSE filesystem (`fuser` 0.23) for Linux and macOS.
//!
//! Security properties:
//! - Mounted with `SessionACL::Owner`, `NoDev`, `NoSuid`, `NoExec` by default.
//! - Rejects path traversal, null bytes, and reserved device names with `EINVAL`.
//! - `unlink()` **soft-deletes to Trash** rather than destroying Telegram messages!
//! - Read-only safe mode rejects every mutating syscall with `EROFS`.
//! - Open file writes are buffered per file handle, capped at 512 MiB per buffered write
//!   to avoid RAM-exhaustion DoS, and encrypted/uploaded atomically on `flush`/`release`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, Mode,
    OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, SecurityContext, SetAttr,
};
use tokio::runtime::Handle;

use telteldrive_core::index::IndexEntry;
use telteldrive_core::sanitize_virtual_path;
use telteldrive_tg::{DriveEngine, StorageBackend};

use crate::inode::{InodeTable, ROOT_INO};

const TTL: Duration = Duration::from_secs(1);
const MAX_BUFFERED_FILE_BYTES: usize = 512 * 1024 * 1024;
const FAKE_TOTAL_BLOCKS: u64 = 1024 * 1024 * 1024; // 4 TiB reported capacity @ 4 KiB blocks
const BLOCK_SIZE: u32 = 4096;

struct OpenWriteBuffer {
    path: String,
    data: Vec<u8>,
    dirty: bool,
}

/// FUSE filesystem backed directly by an encrypted [`DriveEngine`].
pub struct TelTelFuseFs<B: StorageBackend> {
    engine: Arc<DriveEngine<B>>,
    runtime: Handle,
    inodes: InodeTable,
    read_only: bool,
    next_fh: AtomicU64,
    open_writes: Mutex<HashMap<u64, OpenWriteBuffer>>,
    uid: u32,
    gid: u32,
}

impl<B: StorageBackend> TelTelFuseFs<B> {
    pub fn new(engine: Arc<DriveEngine<B>>, runtime: Handle, read_only: bool) -> Self {
        Self {
            engine,
            runtime,
            inodes: InodeTable::new(),
            read_only,
            next_fh: AtomicU64::new(1),
            open_writes: Mutex::new(HashMap::new()),
            uid: current_uid(),
            gid: current_gid(),
        }
    }

    fn check_writable(&self) -> Result<(), Errno> {
        if self.read_only || self.runtime.block_on(self.engine.is_read_only()) {
            return Err(Errno::EROFS);
        }
        Ok(())
    }

    fn make_attr(&self, ino: u64, entry: &IndexEntry) -> FileAttr {
        let to_sys = |ts: i64| {
            if ts >= 0 {
                UNIX_EPOCH + Duration::from_secs(ts as u64)
            } else {
                UNIX_EPOCH
            }
        };
        match entry {
            IndexEntry::Dir(d) => FileAttr {
                ino: INodeNo(ino),
                size: 0,
                blocks: 0,
                atime: to_sys(d.mtime),
                mtime: to_sys(d.mtime),
                ctime: to_sys(d.ctime),
                crtime: to_sys(d.ctime),
                kind: FileType::Directory,
                perm: (d.mode & 0o700) as u16,
                nlink: 2,
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                blksize: BLOCK_SIZE,
                flags: 0,
            },
            IndexEntry::File(f) => FileAttr {
                ino: INodeNo(ino),
                size: f.size,
                blocks: f.size.div_ceil(512),
                atime: to_sys(f.mtime),
                mtime: to_sys(f.mtime),
                ctime: to_sys(f.ctime),
                crtime: to_sys(f.ctime),
                kind: FileType::RegularFile,
                perm: (f.mode & 0o600) as u16,
                nlink: 1,
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                blksize: BLOCK_SIZE,
                flags: 0,
            },
        }
    }

    fn child_path(&self, parent: INodeNo, name: &OsStr) -> Result<String, Errno> {
        let parent_path = self.inodes.path_of(parent.0).ok_or(Errno::ENOENT)?;
        let name_str = name.to_str().ok_or(Errno::EINVAL)?;
        let raw = if parent_path == "/" {
            format!("/{name_str}")
        } else {
            format!("{parent_path}/{name_str}")
        };
        sanitize_virtual_path(&raw).map_err(|_| Errno::EINVAL)
    }

    fn flush_write_handle(&self, fh: u64, remove_handle: bool) -> Result<(), Errno> {
        let pending = {
            let mut map = self.open_writes.lock().map_err(|_| Errno::EIO)?;
            if remove_handle {
                let Some(buf) = map.remove(&fh) else {
                    return Ok(());
                };
                if !buf.dirty {
                    return Ok(());
                }
                (buf.path, buf.data)
            } else {
                let Some(buf) = map.get_mut(&fh) else {
                    return Ok(());
                };
                if !buf.dirty {
                    return Ok(());
                }
                buf.dirty = false;
                (buf.path.clone(), buf.data.clone())
            }
        };
        self.check_writable()?;
        self.runtime
            .block_on(self.engine.upload_bytes(&pending.0, &pending.1))
            .map_err(|_| Errno::EIO)?;
        Ok(())
    }
}

impl<B: StorageBackend> Filesystem for TelTelFuseFs<B> {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let idx = self.runtime.block_on(self.engine.index_snapshot());
        match idx.entries.get(&path) {
            Some(entry) => {
                let ino = self.inodes.get_or_insert(&path);
                let attr = self.make_attr(ino, entry);
                reply.entry(&TTL, &attr, Generation(0));
            }
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        let Some(path) = self.inodes.path_of(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        let idx = self.runtime.block_on(self.engine.index_snapshot());
        if let Some(entry) = idx.entries.get(&path) {
            let mut attr = self.make_attr(ino.0, entry);
            if let Some(h) = fh
                && let Ok(map) = self.open_writes.lock()
                && let Some(buf) = map.get(&h.0)
            {
                attr.size = buf.data.len() as u64;
                attr.blocks = attr.size.div_ceil(512);
            }
            reply.attr(&TTL, &attr);
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        if changes.size.is_some()
            && let Err(e) = self.check_writable()
        {
            return reply.error(e);
        }
        let Some(path) = self.inodes.path_of(ino.0) else {
            return reply.error(Errno::ENOENT);
        };

        if let Some(new_size) = changes.size {
            if new_size > MAX_BUFFERED_FILE_BYTES as u64 {
                return reply.error(Errno::EFBIG);
            }
            if let Some(h) = fh {
                if let Ok(mut map) = self.open_writes.lock()
                    && let Some(buf) = map.get_mut(&h.0)
                {
                    buf.data.resize(new_size as usize, 0);
                    buf.dirty = true;
                }
            } else if new_size == 0
                && self
                    .runtime
                    .block_on(self.engine.upload_bytes(&path, &[]))
                    .is_err()
            {
                return reply.error(Errno::EIO);
            }
        }

        let idx = self.runtime.block_on(self.engine.index_snapshot());
        match idx.entries.get(&path) {
            Some(entry) => {
                let mut attr = self.make_attr(ino.0, entry);
                if let Some(sz) = changes.size {
                    attr.size = sz;
                    attr.mtime = SystemTime::now();
                }
                reply.attr(&TTL, &attr);
            }
            None => reply.error(Errno::ENOENT),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: Mode,
        _umask: Mode,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        if let Err(e) = self.check_writable() {
            return reply.error(e);
        }
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        if let Err(e) = self.runtime.block_on(self.engine.mkdir(&path, false)) {
            let errno = match e {
                telteldrive_tg::StorageError::Index(
                    telteldrive_core::IndexError::AlreadyExists(_),
                ) => Errno::EEXIST,
                _ => Errno::EIO,
            };
            return reply.error(errno);
        }
        let idx = self.runtime.block_on(self.engine.index_snapshot());
        match idx.entries.get(&path) {
            Some(entry) => {
                let ino = self.inodes.get_or_insert(&path);
                reply.entry(&TTL, &self.make_attr(ino, entry), Generation(0));
            }
            None => reply.error(Errno::EIO),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if let Err(e) = self.check_writable() {
            return reply.error(e);
        }
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.runtime.block_on(self.engine.rmdir(&path)) {
            Ok(()) => {
                self.inodes.remove(&path);
                reply.ok();
            }
            Err(telteldrive_tg::StorageError::Index(
                telteldrive_core::IndexError::DirectoryNotEmpty(_),
            )) => reply.error(Errno::ENOTEMPTY),
            Err(telteldrive_tg::StorageError::Index(telteldrive_core::IndexError::NotFound(_))) => {
                reply.error(Errno::ENOENT)
            }
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if let Err(e) = self.check_writable() {
            return reply.error(e);
        }
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        // Safety guarantee: unlink() MOVES the file to Trash (never permanently deletes from Telegram!).
        match self.runtime.block_on(self.engine.soft_delete(&path)) {
            Ok(_) => {
                self.inodes.remove(&path);
                reply.ok();
            }
            Err(telteldrive_tg::StorageError::Index(telteldrive_core::IndexError::NotFound(_))) => {
                reply.error(Errno::ENOENT)
            }
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        if let Err(e) = self.check_writable() {
            return reply.error(e);
        }
        let src = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let dst = match self.child_path(newparent, newname) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.runtime.block_on(self.engine.rename(&src, &dst, true)) {
            Ok(_) => {
                self.inodes.rename_prefix(&src, &dst);
                reply.ok();
            }
            Err(telteldrive_tg::StorageError::Index(telteldrive_core::IndexError::NotFound(_))) => {
                reply.error(Errno::ENOENT)
            }
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: Mode,
        _umask: Mode,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        if let Err(e) = self.check_writable() {
            return reply.error(e);
        }
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        if self
            .runtime
            .block_on(self.engine.upload_bytes(&path, &[]))
            .is_err()
        {
            return reply.error(Errno::EIO);
        }
        let ino = self.inodes.get_or_insert(&path);
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.open_writes.lock() {
            map.insert(
                fh,
                OpenWriteBuffer {
                    path: path.clone(),
                    data: Vec::new(),
                    dirty: false,
                },
            );
        }
        let idx = self.runtime.block_on(self.engine.index_snapshot());
        match idx.entries.get(&path) {
            Some(entry) => {
                reply.created(
                    &TTL,
                    &self.make_attr(ino, entry),
                    Generation(0),
                    FileHandle(fh),
                    FopenFlags::empty(),
                );
            }
            None => reply.error(Errno::EIO),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let Some(path) = self.inodes.path_of(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        let wants_write = matches!(
            flags.acc_mode(),
            fuser::OpenAccMode::O_WRONLY | fuser::OpenAccMode::O_RDWR
        );
        if wants_write {
            if let Err(e) = self.check_writable() {
                return reply.error(e);
            }
            let existing = match self
                .runtime
                .block_on(self.engine.download_file_verified(&path))
            {
                Ok(b) => b,
                Err(_) => return reply.error(Errno::EIO),
            };
            let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut map) = self.open_writes.lock() {
                map.insert(
                    fh,
                    OpenWriteBuffer {
                        path,
                        data: existing,
                        dirty: false,
                    },
                );
            }
            return reply.opened(FileHandle(fh), FopenFlags::empty());
        }
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        // Serve straight from pending write buffer if open for writing.
        if let Ok(map) = self.open_writes.lock()
            && let Some(buf) = map.get(&fh.0)
        {
            let start = offset as usize;
            if start >= buf.data.len() {
                return reply.data(&[]);
            }
            let end = start.saturating_add(size as usize).min(buf.data.len());
            return reply.data(&buf.data[start..end]);
        }
        let Some(path) = self.inodes.path_of(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        match self
            .runtime
            .block_on(self.engine.read_range(&path, offset, size as usize))
        {
            Ok(bytes) => reply.data(&bytes),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: fuser::WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        if let Err(e) = self.check_writable() {
            return reply.error(e);
        }
        let end = match (offset as usize).checked_add(data.len()) {
            Some(e) if e <= MAX_BUFFERED_FILE_BYTES => e,
            _ => return reply.error(Errno::EFBIG),
        };
        let mut map = match self.open_writes.lock() {
            Ok(m) => m,
            Err(_) => return reply.error(Errno::EIO),
        };
        let Some(buf) = map.get_mut(&fh.0) else {
            return reply.error(Errno::EBADF);
        };
        if buf.data.len() < end {
            buf.data.resize(end, 0);
        }
        buf.data[offset as usize..end].copy_from_slice(data);
        buf.dirty = true;
        reply.written(data.len() as u32);
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        match self.flush_write_handle(fh.0, false) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        match self.flush_write_handle(fh.0, true) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(dir_path) = self.inodes.path_of(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        let idx = self.runtime.block_on(self.engine.index_snapshot());
        let children = match idx.list_dir(&dir_path) {
            Ok(c) => c,
            Err(_) => return reply.error(Errno::ENOTDIR),
        };

        let mut entries: Vec<(u64, FileType, String)> = vec![
            (ino.0, FileType::Directory, ".".to_string()),
            (
                if ino.0 == ROOT_INO {
                    ROOT_INO
                } else {
                    self.inodes
                        .get_or_insert(&telteldrive_core::parent_path(&dir_path))
                },
                FileType::Directory,
                "..".to_string(),
            ),
        ];

        for (name, entry) in children {
            let full = if dir_path == "/" {
                format!("/{name}")
            } else {
                format!("{dir_path}/{name}")
            };
            let child_ino = self.inodes.get_or_insert(&full);
            let kind = if entry.is_dir() {
                FileType::Directory
            } else {
                FileType::RegularFile
            };
            entries.push((child_ino, kind, name));
        }

        for (i, (cino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(cino), (i + 1) as u64, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let idx = self.runtime.block_on(self.engine.index_snapshot());
        let used_blocks = idx.total_live_bytes().div_ceil(BLOCK_SIZE as u64);
        let free = FAKE_TOTAL_BLOCKS.saturating_sub(used_blocks);
        reply.statfs(
            FAKE_TOTAL_BLOCKS,
            free,
            free,
            1_000_000,
            1_000_000 - idx.entries.len() as u64,
            BLOCK_SIZE,
            255,
            BLOCK_SIZE,
        );
    }
}

#[cfg(unix)]
fn current_uid() -> u32 {
    // Safe POSIX uid lookup via std::fs metadata of /proc/self or fallback 1000 without unsafe libc.
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.uid()
        })
        .unwrap_or(1000)
}

#[cfg(unix)]
fn current_gid() -> u32 {
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.gid()
        })
        .unwrap_or(1000)
}
