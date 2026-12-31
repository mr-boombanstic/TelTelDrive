//! High-level encrypted `DriveEngine` coordinating `telteldrive-core` and any [`StorageBackend`].
//!
//! Shared identically across CLI, Linux/macOS FUSE, Windows WinFsp, and Tauri v2 (Desktop + Android).

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use telteldrive_core::crypto::{
    MasterKey, chunk_range_for_read, decrypt_chunk, derive_file_key, encrypt_chunk, random_id_hex,
    random_opaque_filename,
};
use telteldrive_core::index::{
    FileEntry, FilePart, IndexEntry, TrashItem, VirtualIndex, merge_indexes,
};
use telteldrive_core::{CHUNK_PLAIN_SIZE, CHUNK_WIRE_SIZE, MAX_PART_CHUNKS, sanitize_virtual_path};

use crate::{StorageBackend, StorageError};

/// Simple bounded FIFO chunk cache (plaintext kept strictly in RAM, never written to disk unencrypted).
struct ChunkCache {
    max_entries: usize,
    order: VecDeque<(String, u64)>,
    map: std::collections::HashMap<(String, u64), Vec<u8>>,
}

impl ChunkCache {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(4),
            order: VecDeque::new(),
            map: std::collections::HashMap::new(),
        }
    }

    fn get(&self, file_id: &str, chunk_idx: u64) -> Option<Vec<u8>> {
        self.map.get(&(file_id.to_string(), chunk_idx)).cloned()
    }

    fn insert(&mut self, file_id: &str, chunk_idx: u64, data: Vec<u8>) {
        let key = (file_id.to_string(), chunk_idx);
        if self.map.contains_key(&key) {
            return;
        }
        while self.order.len() >= self.max_entries {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, data);
    }

    fn evict_file(&mut self, file_id: &str) {
        self.order.retain(|(fid, _)| fid != file_id);
        self.map.retain(|(fid, _), _| fid != file_id);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncReport {
    pub remote_found: bool,
    pub uploaded_snapshot_msg_id: i32,
    pub conflicts: Vec<String>,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsckReport {
    pub live_files: usize,
    pub trash_files: usize,
    pub missing_msg_ids: Vec<i32>,
    pub orphan_msg_ids: Vec<i32>,
}

/// Core encrypted drive engine used by every TelTelDrive frontend.
pub struct DriveEngine<B: StorageBackend> {
    backend: Arc<B>,
    master: MasterKey,
    index: RwLock<VirtualIndex>,
    last_base_index: RwLock<Option<VirtualIndex>>,
    read_only: RwLock<bool>,
    chunk_cache: Mutex<ChunkCache>,
    last_synced_snapshot_id: RwLock<Option<i32>>,
}

impl<B: StorageBackend> DriveEngine<B> {
    pub fn new(backend: Arc<B>, master: MasterKey, index: VirtualIndex, read_only: bool) -> Self {
        Self {
            backend,
            master,
            index: RwLock::new(index),
            last_base_index: RwLock::new(None),
            read_only: RwLock::new(read_only),
            // 128 * 256 KiB = 32 MiB bounded in-memory chunk cache (never leaves RAM).
            chunk_cache: Mutex::new(ChunkCache::new(128)),
            last_synced_snapshot_id: RwLock::new(None),
        }
    }

    pub fn backend(&self) -> &Arc<B> {
        &self.backend
    }

    pub async fn is_read_only(&self) -> bool {
        *self.read_only.read().await
    }

    pub async fn set_read_only(&self, ro: bool) {
        *self.read_only.write().await = ro;
    }

    pub async fn index_snapshot(&self) -> VirtualIndex {
        self.index.read().await.clone()
    }

    pub async fn save_local_index(&self, index_path: &Path) -> Result<(), StorageError> {
        let idx = self.index.read().await;
        idx.save_encrypted_local(index_path, &self.master)?;
        Ok(())
    }

    async fn check_writable(&self) -> Result<(), StorageError> {
        if *self.read_only.read().await {
            return Err(StorageError::ReadOnly);
        }
        Ok(())
    }

    /// Encrypts `plaintext` into chunked AEAD documents split at `MAX_PART_CHUNKS`,
    /// uploads them under opaque names, verifies every part succeeded, and ONLY THEN
    /// commits the entry into the index (moving any replaced version safely to Trash).
    pub async fn upload_bytes(
        &self,
        virtual_path: &str,
        plaintext: &[u8],
    ) -> Result<FileEntry, StorageError> {
        self.check_writable().await?;
        let norm_path =
            sanitize_virtual_path(virtual_path).map_err(telteldrive_core::IndexError::from)?;
        let file_id = random_id_hex()?;
        let file_salt = random_id_hex()?;
        let file_key = derive_file_key(&self.master, &file_id, &file_salt)?;

        let mut hasher = Sha256::new();
        hasher.update(plaintext);
        let sha256 = hex::encode(hasher.finalize());

        let total_chunks = if plaintext.is_empty() {
            0usize
        } else {
            plaintext.len().div_ceil(CHUNK_PLAIN_SIZE)
        };

        let mut parts: Vec<FilePart> = Vec::new();
        let mut uploaded_ids: Vec<i32> = Vec::new();

        let mut chunk_idx = 0usize;
        while chunk_idx < total_chunks {
            let part_end_chunk = (chunk_idx + MAX_PART_CHUNKS).min(total_chunks);
            let mut part_wire = Vec::new();
            let first_chunk = chunk_idx as u64;

            for c in chunk_idx..part_end_chunk {
                let start = c * CHUNK_PLAIN_SIZE;
                let end = (start + CHUNK_PLAIN_SIZE).min(plaintext.len());
                let is_last = c + 1 == total_chunks;
                let enc = encrypt_chunk(
                    &file_key,
                    &file_id,
                    c as u64,
                    is_last,
                    &plaintext[start..end],
                )?;
                part_wire.extend_from_slice(&enc);
            }

            let opaque = random_opaque_filename()?;
            match self.backend.upload_blob(&opaque, part_wire).await {
                Ok(obj) => {
                    uploaded_ids.push(obj.msg_id);
                    parts.push(FilePart {
                        msg_id: obj.msg_id,
                        opaque_name: opaque,
                        first_chunk,
                        chunk_count: (part_end_chunk - chunk_idx) as u64,
                        wire_size: obj.wire_size,
                    });
                }
                Err(e) => {
                    // Best-effort cleanup of partial unreferenced uploads so orphans don't pile up.
                    if !uploaded_ids.is_empty() {
                        let _ = self.backend.delete_objects(&uploaded_ids).await;
                    }
                    return Err(e);
                }
            }
            chunk_idx = part_end_chunk;
        }

        let now = Utc::now().timestamp();
        let entry = FileEntry {
            id: file_id,
            salt: file_salt,
            size: plaintext.len() as u64,
            chunk_size: CHUNK_PLAIN_SIZE as u32,
            chunk_count: total_chunks as u64,
            parts,
            sha256,
            ctime: now,
            mtime: now,
            mode: 0o600,
        };

        let mut idx = self.index.write().await;
        idx.put_file(&norm_path, entry.clone())?;
        Ok(entry)
    }

    /// O(1) seekable authenticated byte-range read. Fetches & decrypts ONLY the needed 256 KiB chunks.
    pub async fn read_range(
        &self,
        virtual_path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let entry = {
            let idx = self.index.read().await;
            match idx.get(virtual_path)? {
                Some(IndexEntry::File(f)) => f.clone(),
                Some(IndexEntry::Dir(_)) => {
                    return Err(StorageError::Index(
                        telteldrive_core::IndexError::IsDirectory(virtual_path.to_string()),
                    ));
                }
                None => {
                    return Err(StorageError::Index(telteldrive_core::IndexError::NotFound(
                        virtual_path.to_string(),
                    )));
                }
            }
        };
        self.read_entry_range(&entry, offset, len).await
    }

    pub async fn read_entry_range(
        &self,
        entry: &FileEntry,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let Some((first_chunk, last_chunk)) = chunk_range_for_read(offset, len, entry.size) else {
            return Ok(Vec::new());
        };
        let file_key = derive_file_key(&self.master, &entry.id, &entry.salt)?;
        let cs = CHUNK_PLAIN_SIZE as u64;
        let end_exclusive = offset.saturating_add(len as u64).min(entry.size);
        let mut out = Vec::with_capacity((end_exclusive - offset) as usize);

        for chunk_idx in first_chunk..=last_chunk {
            let plain_chunk = if let Some(cached) =
                self.chunk_cache.lock().await.get(&entry.id, chunk_idx)
            {
                cached
            } else {
                let part = entry
                    .parts
                    .iter()
                    .find(|p| {
                        chunk_idx >= p.first_chunk && chunk_idx < p.first_chunk + p.chunk_count
                    })
                    .ok_or_else(|| {
                        StorageError::Integrity(format!(
                            "missing part mapping for chunk {chunk_idx}"
                        ))
                    })?;

                let rel_chunk = chunk_idx - part.first_chunk;
                let wire_off = rel_chunk
                    .checked_mul(CHUNK_WIRE_SIZE as u64)
                    .ok_or_else(|| StorageError::Integrity("wire offset overflow".into()))?;
                let is_last = chunk_idx + 1 == entry.chunk_count;
                let expected_plain_len = if is_last {
                    let rem = entry.size % cs;
                    if rem == 0 {
                        CHUNK_PLAIN_SIZE
                    } else {
                        rem as usize
                    }
                } else {
                    CHUNK_PLAIN_SIZE
                };
                let expected_wire_len = expected_plain_len + (CHUNK_WIRE_SIZE - CHUNK_PLAIN_SIZE);

                let wire = self
                    .backend
                    .download_range(part.msg_id, wire_off, expected_wire_len)
                    .await?;
                if wire.len() != expected_wire_len {
                    return Err(StorageError::Integrity(format!(
                        "truncated chunk {chunk_idx}: expected {expected_wire_len} wire bytes, got {}",
                        wire.len()
                    )));
                }
                let pt = decrypt_chunk(&file_key, &entry.id, chunk_idx, is_last, &wire)?;
                self.chunk_cache
                    .lock()
                    .await
                    .insert(&entry.id, chunk_idx, pt.clone());
                pt
            };

            let chunk_start_logical = chunk_idx * cs;
            let slice_start = offset.saturating_sub(chunk_start_logical) as usize;
            let slice_end =
                (end_exclusive - chunk_start_logical).min(plain_chunk.len() as u64) as usize;
            out.extend_from_slice(&plain_chunk[slice_start..slice_end]);
        }

        Ok(out)
    }

    /// Downloads an entire file by streaming each `FilePart` once, decrypting every chunk
    /// with AEAD authentication, and verifying its full plaintext SHA-256 hash against the index.
    pub async fn download_file_verified(
        &self,
        virtual_path: &str,
    ) -> Result<Vec<u8>, StorageError> {
        let entry = {
            let idx = self.index.read().await;
            match idx.get(virtual_path)? {
                Some(IndexEntry::File(f)) => f.clone(),
                Some(IndexEntry::Dir(_)) => {
                    return Err(StorageError::Index(
                        telteldrive_core::IndexError::IsDirectory(virtual_path.to_string()),
                    ));
                }
                None => {
                    return Err(StorageError::Index(telteldrive_core::IndexError::NotFound(
                        virtual_path.to_string(),
                    )));
                }
            }
        };

        let expected_size = usize::try_from(entry.size)
            .map_err(|_| StorageError::Integrity("file exceeds memory size".into()))?;
        let file_key = derive_file_key(&self.master, &entry.id, &entry.salt)?;
        let cs = CHUNK_PLAIN_SIZE as u64;
        let overhead = CHUNK_WIRE_SIZE - CHUNK_PLAIN_SIZE;

        let mut bytes = Vec::with_capacity(expected_size);
        for part in &entry.parts {
            let wire = self.backend.download_all(part.msg_id).await?;
            let mut pos = 0usize;
            for rel in 0..part.chunk_count {
                let chunk_idx = part.first_chunk + rel;
                let is_last = chunk_idx + 1 == entry.chunk_count;
                let expected_plain_len = if is_last {
                    let rem = entry.size % cs;
                    if rem == 0 {
                        CHUNK_PLAIN_SIZE
                    } else {
                        rem as usize
                    }
                } else {
                    CHUNK_PLAIN_SIZE
                };
                let expected_wire_len = expected_plain_len + overhead;
                let end = pos
                    .checked_add(expected_wire_len)
                    .ok_or_else(|| StorageError::Integrity("chunk wire length overflow".into()))?;
                if end > wire.len() {
                    return Err(StorageError::Integrity(format!(
                        "truncated part {} at chunk {chunk_idx}: expected {end} bytes, got {}",
                        part.msg_id,
                        wire.len()
                    )));
                }
                let pt = decrypt_chunk(&file_key, &entry.id, chunk_idx, is_last, &wire[pos..end])?;
                bytes.extend_from_slice(&pt);
                pos = end;
            }
            if pos != wire.len() {
                return Err(StorageError::Integrity(format!(
                    "unexpected trailing bytes in part {} (parsed {pos}, total {})",
                    part.msg_id,
                    wire.len()
                )));
            }
        }

        if bytes.len() != expected_size {
            return Err(StorageError::Integrity(format!(
                "size mismatch for '{virtual_path}' (expected {expected_size}, got {})",
                bytes.len()
            )));
        }

        let mut h = Sha256::new();
        h.update(&bytes);
        let actual_sha = hex::encode(h.finalize());
        if actual_sha != entry.sha256 {
            return Err(StorageError::Integrity(format!(
                "SHA-256 mismatch for '{virtual_path}' (expected {}, got {actual_sha})",
                entry.sha256
            )));
        }
        Ok(bytes)
    }

    pub async fn mkdir(&self, path: &str, create_parents: bool) -> Result<String, StorageError> {
        self.check_writable().await?;
        let mut idx = self.index.write().await;
        Ok(idx.mkdir(path, create_parents)?)
    }

    pub async fn rmdir(&self, path: &str) -> Result<(), StorageError> {
        self.check_writable().await?;
        let mut idx = self.index.write().await;
        Ok(idx.rmdir(path)?)
    }

    pub async fn rename(
        &self,
        from: &str,
        to: &str,
        overwrite: bool,
    ) -> Result<Option<TrashItem>, StorageError> {
        self.check_writable().await?;
        let mut idx = self.index.write().await;
        Ok(idx.rename(from, to, overwrite)?)
    }

    /// Safe soft-delete: moves the file into Trash. Never invokes Telegram deletion!
    pub async fn soft_delete(&self, path: &str) -> Result<TrashItem, StorageError> {
        self.check_writable().await?;
        let mut idx = self.index.write().await;
        let item = idx.soft_delete_file(path)?;
        drop(idx);
        self.chunk_cache.lock().await.evict_file(&item.entry.id);
        Ok(item)
    }

    pub async fn restore_from_trash(&self, trash_id: &str) -> Result<String, StorageError> {
        self.check_writable().await?;
        let mut idx = self.index.write().await;
        Ok(idx.restore_from_trash(trash_id)?)
    }

    /// Permanently deletes a Trash item (both from index AND Telegram).
    /// Call ONLY after explicit user confirmation!
    pub async fn purge_trash_item(&self, trash_id: &str) -> Result<usize, StorageError> {
        self.check_writable().await?;
        let item = {
            let mut idx = self.index.write().await;
            idx.purge_trash_item(trash_id)?
        };
        let msg_ids: Vec<i32> = item.entry.parts.iter().map(|p| p.msg_id).collect();
        if msg_ids.is_empty() {
            return Ok(0);
        }
        self.backend.delete_objects(&msg_ids).await
    }

    /// Pulls and decrypts the pinned encrypted index from Telegram (without uploading a new snapshot).
    /// Returns `Ok(true)` if a remote snapshot was found and merged/restored.
    pub async fn pull_remote_index(&self) -> Result<bool, StorageError> {
        let local = self.index.read().await.clone();
        let base = self.last_base_index.read().await.clone();
        let Some((msg_id, wire)) = self.backend.load_index_snapshot().await? else {
            return Ok(false);
        };
        let remote = VirtualIndex::decrypt(&self.master, &local.vault_id, &wire)?;
        let (merged, _conflicts) =
            if local.generation == 0 && local.entries.len() <= 1 && local.trash.is_empty() {
                (remote.clone(), Vec::new())
            } else {
                merge_indexes(base.as_ref(), &local, &remote)
            };
        *self.index.write().await = merged;
        *self.last_base_index.write().await = Some(remote);
        *self.last_synced_snapshot_id.write().await = Some(msg_id);
        Ok(true)
    }

    /// Performs a conflict-preserving 3-way merge with the pinned encrypted index in Telegram,
    /// then uploads and pins the merged encrypted snapshot.
    pub async fn sync_index(&self) -> Result<SyncReport, StorageError> {
        let local = self.index.read().await.clone();
        let base = self.last_base_index.read().await.clone();
        let remote_opt = self.backend.load_index_snapshot().await?;
        let (merged, conflicts, remote_found) = match remote_opt {
            Some((_msg_id, wire)) => {
                let remote = VirtualIndex::decrypt(&self.master, &local.vault_id, &wire)?;
                let (m, c) = merge_indexes(base.as_ref(), &local, &remote);
                (m, c, true)
            }
            None => (local, Vec::new(), false),
        };

        let wire = merged.encrypt(&self.master)?;
        let snapshot_id = self.backend.store_index_snapshot(wire).await?;
        let generation = merged.generation;
        *self.index.write().await = merged.clone();
        *self.last_base_index.write().await = Some(merged);
        *self.last_synced_snapshot_id.write().await = Some(snapshot_id);

        Ok(SyncReport {
            remote_found,
            uploaded_snapshot_msg_id: snapshot_id,
            conflicts,
            generation,
        })
    }

    /// Audits the storage channel against the encrypted index (dry-run, NEVER deletes anything!).
    pub async fn fsck(&self) -> Result<FsckReport, StorageError> {
        let remote_ids: BTreeSet<i32> = self.backend.list_object_ids().await?.into_iter().collect();
        let idx = self.index.read().await;
        let mut referenced = idx.referenced_msg_ids();
        if let Some(snap_id) = *self.last_synced_snapshot_id.read().await {
            referenced.insert(snap_id);
        }
        let missing_msg_ids: Vec<i32> = referenced.difference(&remote_ids).copied().collect();
        let orphan_msg_ids: Vec<i32> = remote_ids.difference(&referenced).copied().collect();
        let live_files = idx.entries.values().filter(|e| e.is_file()).count();
        let trash_files = idx.trash.len();

        Ok(FsckReport {
            live_files,
            trash_files,
            missing_msg_ids,
            orphan_msg_ids,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MockStorage;

    #[tokio::test]
    async fn upload_range_read_tamper_detection_and_trash() {
        let backend = Arc::new(MockStorage::new());
        let master = MasterKey::generate().unwrap();
        let idx = VirtualIndex::new("vault-test".into(), "dev1".into());
        let engine = DriveEngine::new(Arc::clone(&backend), master, idx, false);

        // Multi-chunk file (> 2 * 256 KiB).
        let mut payload = vec![0u8; 600_000];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let entry = engine
            .upload_bytes("/videos/clip.bin", &payload)
            .await
            .unwrap();
        assert_eq!(entry.chunk_count, 3);
        assert_eq!(entry.parts.len(), 1);

        // Zero plaintext leakage check inside raw stored bytes.
        let raw = backend.raw_bytes(entry.parts[0].msg_id).await.unwrap();
        assert!(!raw.windows(16).any(|w| w == &payload[..16]));

        // Cross-chunk range read works cleanly.
        let slice = engine
            .read_range("/videos/clip.bin", 262_100, 100)
            .await
            .unwrap();
        assert_eq!(slice, payload[262_100..262_200]);

        // Full verified download matches SHA-256.
        let full = engine
            .download_file_verified("/videos/clip.bin")
            .await
            .unwrap();
        assert_eq!(full, payload);

        // Soft delete does NOT erase Telegram object until explicitly purged.
        let trash_item = engine.soft_delete("/videos/clip.bin").await.unwrap();
        assert!(backend.raw_bytes(entry.parts[0].msg_id).await.is_some());
        let restored = engine
            .restore_from_trash(&trash_item.trash_id)
            .await
            .unwrap();
        assert_eq!(restored, "/videos/clip.bin");

        // Tamper 1 byte in stored ciphertext -> read_range MUST fail authentication!
        backend.tamper_byte(entry.parts[0].msg_id, 100).await;
        let fresh_engine = DriveEngine::new(
            Arc::clone(&backend),
            engine.master.clone(),
            engine.index_snapshot().await,
            false,
        );
        assert!(
            fresh_engine
                .read_range("/videos/clip.bin", 0, 100)
                .await
                .is_err()
        );

        // Read-only safe mode blocks writes and deletes.
        engine.set_read_only(true).await;
        assert!(matches!(
            engine.upload_bytes("/blocked.txt", b"x").await,
            Err(StorageError::ReadOnly)
        ));
    }

    #[tokio::test]
    async fn sync_preserves_conflicts_across_devices() {
        let backend = Arc::new(MockStorage::new());
        let master = MasterKey::generate().unwrap();

        let eng_a = DriveEngine::new(
            Arc::clone(&backend),
            master.clone(),
            VirtualIndex::new("v-sync".into(), "deviceA".into()),
            false,
        );
        let eng_b = DriveEngine::new(
            Arc::clone(&backend),
            master,
            VirtualIndex::new("v-sync".into(), "deviceB".into()),
            false,
        );

        eng_a.upload_bytes("/shared.txt", b"from A").await.unwrap();
        let rep_a = eng_a.sync_index().await.unwrap();
        assert!(!rep_a.remote_found);

        eng_b.upload_bytes("/shared.txt", b"from B").await.unwrap();
        let rep_b = eng_b.sync_index().await.unwrap();
        assert!(rep_b.remote_found);
        assert_eq!(rep_b.conflicts.len(), 1);
    }

    #[tokio::test]
    async fn fresh_device_recovers_all_files_from_remote_snapshot() {
        let backend = Arc::new(MockStorage::new());
        let master = MasterKey::generate().unwrap();
        let vault_id = master.derived_vault_id();

        let eng_old = DriveEngine::new(
            Arc::clone(&backend),
            master.clone(),
            VirtualIndex::new(vault_id.clone(), "old-phone".into()),
            false,
        );
        eng_old
            .upload_bytes("/docs/hello.txt", b"top secret")
            .await
            .unwrap();
        eng_old.sync_index().await.unwrap();

        // Simulate complete uninstall / new phone with ONLY MasterKey (derived vault_id) + backend.
        let eng_new = DriveEngine::new(
            Arc::clone(&backend),
            master,
            VirtualIndex::new(vault_id, "new-phone".into()),
            false,
        );
        let found = eng_new.pull_remote_index().await.unwrap();
        assert!(found);
        let restored = eng_new
            .download_file_verified("/docs/hello.txt")
            .await
            .unwrap();
        assert_eq!(restored, b"top secret");
    }
}
