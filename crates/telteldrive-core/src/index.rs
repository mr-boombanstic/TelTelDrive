//! Encrypted virtual filesystem index with soft-delete Trash bin,
//! atomic `0600` local persistence, and conflict-preserving 3-way merge.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::CHUNK_PLAIN_SIZE;
use crate::crypto::{CryptoError, MasterKey, decrypt_blob, encrypt_blob, random_id_hex};
use crate::path_guard::{PathError, base_name, parent_path, sanitize_virtual_path};

const INDEX_VERSION: u32 = 1;
const INDEX_AAD_DOMAIN: &[u8] = b"telteldrive:index-v1";

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("Invalid path: {0}")]
    Path(#[from] PathError),
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Entry not found: {0}")]
    NotFound(String),
    #[error("Entry already exists: {0}")]
    AlreadyExists(String),
    #[error("Path is a directory: {0}")]
    IsDirectory(String),
    #[error("Path is not a directory: {0}")]
    NotADirectory(String),
    #[error("Directory is not empty: {0}")]
    DirectoryNotEmpty(String),
    #[error("Vault ID mismatch between index ({found}) and local vault ({expected})")]
    VaultMismatch { expected: String, found: String },
    #[error("Trash item not found: {0}")]
    TrashNotFound(String),
}

/// One Telegram document holding a contiguous range of encrypted chunks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FilePart {
    /// Telegram message ID inside the private storage channel.
    pub msg_id: i32,
    /// Opaque randomized document name uploaded to Telegram (`<hex>.ttd`).
    pub opaque_name: String,
    /// Index of the first logical chunk stored in this part.
    pub first_chunk: u64,
    /// Number of encrypted chunks stored in this part.
    pub chunk_count: u64,
    /// Exact encrypted byte length of the Telegram document.
    pub wire_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    /// Random 32-byte hex file identifier bound into chunk AAD.
    pub id: String,
    /// Random 32-byte hex HKDF salt for deriving this file's key.
    pub salt: String,
    /// Exact plaintext logical size in bytes.
    pub size: u64,
    /// Plaintext chunk size used when encrypting this file (usually `CHUNK_PLAIN_SIZE`).
    pub chunk_size: u32,
    /// Total number of encrypted chunks across all parts.
    pub chunk_count: u64,
    /// Ordered Telegram document parts holding the encrypted chunks.
    pub parts: Vec<FilePart>,
    /// SHA-256 hex digest of the full plaintext file for end-to-end integrity checks.
    pub sha256: String,
    /// Unix timestamp (seconds) of creation.
    pub ctime: i64,
    /// Unix timestamp (seconds) of last modification.
    pub mtime: i64,
    /// POSIX permission bits (default `0o600`).
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirEntry {
    pub ctime: i64,
    pub mtime: i64,
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum IndexEntry {
    File(FileEntry),
    Dir(DirEntry),
}

impl IndexEntry {
    pub fn is_dir(&self) -> bool {
        matches!(self, IndexEntry::Dir(_))
    }

    pub fn is_file(&self) -> bool {
        matches!(self, IndexEntry::File(_))
    }

    pub fn mtime(&self) -> i64 {
        match self {
            IndexEntry::File(f) => f.mtime,
            IndexEntry::Dir(d) => d.mtime,
        }
    }
}

/// Soft-deleted item retained safely in Trash until explicitly purged.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrashItem {
    pub trash_id: String,
    pub original_path: String,
    pub deleted_at: i64,
    pub entry: FileEntry,
}

/// Complete virtual filesystem index (stored ONLY encrypted locally and on Telegram).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirtualIndex {
    pub version: u32,
    pub vault_id: String,
    pub generation: u64,
    pub device_id: String,
    pub updated_at: i64,
    /// Normalized virtual paths (`"/"`, `"/docs"`, `"/docs/file.pdf"`) -> entry.
    pub entries: BTreeMap<String, IndexEntry>,
    /// Soft-deleted files keyed by `trash_id`.
    pub trash: BTreeMap<String, TrashItem>,
}

impl VirtualIndex {
    pub fn new(vault_id: String, device_id: String) -> Self {
        let now = Utc::now().timestamp();
        let mut entries = BTreeMap::new();
        entries.insert(
            "/".to_string(),
            IndexEntry::Dir(DirEntry {
                ctime: now,
                mtime: now,
                mode: 0o700,
            }),
        );
        Self {
            version: INDEX_VERSION,
            vault_id,
            generation: 0,
            device_id,
            updated_at: now,
            entries,
            trash: BTreeMap::new(),
        }
    }

    fn touch(&mut self) {
        self.generation = self.generation.saturating_add(1);
        self.updated_at = Utc::now().timestamp();
    }

    pub fn get(&self, path: &str) -> Result<Option<&IndexEntry>, IndexError> {
        let p = sanitize_virtual_path(path)?;
        Ok(self.entries.get(&p))
    }

    /// Creates a directory (and missing parents when `create_parents` is true).
    pub fn mkdir(&mut self, path: &str, create_parents: bool) -> Result<String, IndexError> {
        let p = sanitize_virtual_path(path)?;
        if p == "/" {
            return Ok(p);
        }
        if let Some(existing) = self.entries.get(&p) {
            return if existing.is_dir() {
                Err(IndexError::AlreadyExists(p))
            } else {
                Err(IndexError::NotADirectory(p))
            };
        }
        let parent = parent_path(&p);
        if !self.entries.contains_key(&parent) {
            if create_parents {
                self.mkdir(&parent, true)?;
            } else {
                return Err(IndexError::NotFound(parent));
            }
        } else if !self.entries[&parent].is_dir() {
            return Err(IndexError::NotADirectory(parent));
        }

        let now = Utc::now().timestamp();
        self.entries.insert(
            p.clone(),
            IndexEntry::Dir(DirEntry {
                ctime: now,
                mtime: now,
                mode: 0o700,
            }),
        );
        self.touch();
        Ok(p)
    }

    /// Lists direct children `(name, entry)` of `dir_path` in sorted order.
    pub fn list_dir(&self, dir_path: &str) -> Result<Vec<(String, &IndexEntry)>, IndexError> {
        let dir = sanitize_virtual_path(dir_path)?;
        match self.entries.get(&dir) {
            Some(IndexEntry::Dir(_)) => {}
            Some(IndexEntry::File(_)) => return Err(IndexError::NotADirectory(dir)),
            None => return Err(IndexError::NotFound(dir)),
        }
        let prefix = if dir == "/" {
            "/".to_string()
        } else {
            format!("{dir}/")
        };
        let mut children = Vec::new();
        for (path, entry) in &self.entries {
            if path == "/" || path == &dir {
                continue;
            }
            if let Some(rest) = path.strip_prefix(&prefix)
                && !rest.contains('/')
            {
                children.push((rest.to_string(), entry));
            }
        }
        Ok(children)
    }

    /// Inserts or replaces a file entry, ensuring its parent directory exists.
    /// If replacing an existing file, the old version is moved to Trash (zero accidental loss!).
    pub fn put_file(
        &mut self,
        path: &str,
        entry: FileEntry,
    ) -> Result<Option<TrashItem>, IndexError> {
        let p = sanitize_virtual_path(path)?;
        if p == "/" {
            return Err(IndexError::IsDirectory(p));
        }
        let parent = parent_path(&p);
        if !self.entries.contains_key(&parent) {
            self.mkdir(&parent, true)?;
        } else if !self.entries[&parent].is_dir() {
            return Err(IndexError::NotADirectory(parent));
        }

        let moved_to_trash = match self.entries.get(&p).cloned() {
            Some(IndexEntry::Dir(_)) => return Err(IndexError::IsDirectory(p)),
            Some(IndexEntry::File(old)) => Some(self.push_trash(&p, old)?),
            None => None,
        };
        self.entries.insert(p, IndexEntry::File(entry));
        self.touch();
        Ok(moved_to_trash)
    }

    /// Soft-deletes a file by moving it into the Trash bin. Never deletes Telegram messages directly!
    pub fn soft_delete_file(&mut self, path: &str) -> Result<TrashItem, IndexError> {
        let p = sanitize_virtual_path(path)?;
        let old = match self.entries.get(&p) {
            Some(IndexEntry::File(f)) => f.clone(),
            Some(IndexEntry::Dir(_)) => return Err(IndexError::IsDirectory(p)),
            None => return Err(IndexError::NotFound(p)),
        };
        self.entries.remove(&p);
        let item = self.push_trash(&p, old)?;
        self.touch();
        Ok(item)
    }

    fn push_trash(
        &mut self,
        original_path: &str,
        entry: FileEntry,
    ) -> Result<TrashItem, IndexError> {
        let trash_id = random_id_hex()?;
        let item = TrashItem {
            trash_id: trash_id.clone(),
            original_path: original_path.to_string(),
            deleted_at: Utc::now().timestamp(),
            entry,
        };
        self.trash.insert(trash_id, item.clone());
        Ok(item)
    }

    /// Restores a soft-deleted file from Trash back to its original path (or a non-colliding name).
    pub fn restore_from_trash(&mut self, trash_id: &str) -> Result<String, IndexError> {
        let item = self
            .trash
            .remove(trash_id)
            .ok_or_else(|| IndexError::TrashNotFound(trash_id.to_string()))?;
        let mut target = sanitize_virtual_path(&item.original_path)?;
        if self.entries.contains_key(&target) {
            target = unique_conflict_path(&self.entries, &target, "restored", item.deleted_at);
        }
        let parent = parent_path(&target);
        if !self.entries.contains_key(&parent) {
            self.mkdir(&parent, true)?;
        }
        self.entries
            .insert(target.clone(), IndexEntry::File(item.entry));
        self.touch();
        Ok(target)
    }

    /// Permanently removes an item from Trash and returns its Telegram parts so the caller
    /// can explicitly invoke Telegram `delete_messages` after user confirmation.
    pub fn purge_trash_item(&mut self, trash_id: &str) -> Result<TrashItem, IndexError> {
        let item = self
            .trash
            .remove(trash_id)
            .ok_or_else(|| IndexError::TrashNotFound(trash_id.to_string()))?;
        self.touch();
        Ok(item)
    }

    /// Removes an empty directory.
    pub fn rmdir(&mut self, path: &str) -> Result<(), IndexError> {
        let p = sanitize_virtual_path(path)?;
        if p == "/" {
            return Err(IndexError::IsDirectory(p));
        }
        match self.entries.get(&p) {
            Some(IndexEntry::Dir(_)) => {}
            Some(IndexEntry::File(_)) => return Err(IndexError::NotADirectory(p)),
            None => return Err(IndexError::NotFound(p)),
        }
        let prefix = format!("{p}/");
        if self.entries.keys().any(|k| k.starts_with(&prefix)) {
            return Err(IndexError::DirectoryNotEmpty(p));
        }
        self.entries.remove(&p);
        self.touch();
        Ok(())
    }

    /// Moves/renames a file or directory (updating descendant paths for directories).
    /// Zero re-upload needed! If destination file exists, it is safely moved to Trash first.
    pub fn rename(
        &mut self,
        from: &str,
        to: &str,
        overwrite: bool,
    ) -> Result<Option<TrashItem>, IndexError> {
        let src = sanitize_virtual_path(from)?;
        let dst = sanitize_virtual_path(to)?;
        if src == "/" || dst == "/" {
            return Err(IndexError::IsDirectory("/".into()));
        }
        if src == dst {
            return Ok(None);
        }
        if !self.entries.contains_key(&src) {
            return Err(IndexError::NotFound(src));
        }
        // Prevent moving a directory inside itself.
        let src_prefix = format!("{src}/");
        if dst.starts_with(&src_prefix) {
            return Err(IndexError::AlreadyExists(dst));
        }
        let dst_parent = parent_path(&dst);
        if !self.entries.contains_key(&dst_parent) {
            self.mkdir(&dst_parent, true)?;
        } else if !self.entries[&dst_parent].is_dir() {
            return Err(IndexError::NotADirectory(dst_parent));
        }

        let mut trashed = None;
        if let Some(existing) = self.entries.get(&dst).cloned() {
            if !overwrite {
                return Err(IndexError::AlreadyExists(dst));
            }
            match existing {
                IndexEntry::Dir(_) => return Err(IndexError::IsDirectory(dst)),
                IndexEntry::File(old_file) => {
                    trashed = Some(self.push_trash(&dst, old_file)?);
                    self.entries.remove(&dst);
                }
            }
        }

        let is_dir = self.entries[&src].is_dir();
        if is_dir {
            let mut moved = Vec::new();
            for key in self.entries.keys().cloned().collect::<Vec<_>>() {
                if key == src {
                    moved.push((key, dst.clone()));
                } else if let Some(rest) = key.strip_prefix(&src_prefix) {
                    let new_k = format!("{dst}/{rest}");
                    moved.push((key, new_k));
                }
            }
            for (old_k, new_k) in moved {
                if let Some(val) = self.entries.remove(&old_k) {
                    self.entries.insert(new_k, val);
                }
            }
        } else if let Some(val) = self.entries.remove(&src) {
            self.entries.insert(dst, val);
        }
        self.touch();
        Ok(trashed)
    }

    /// Returns all Telegram message IDs currently referenced by live files OR Trash items.
    /// Used by `fsck` so live or recoverable files are NEVER flagged as orphans!
    pub fn referenced_msg_ids(&self) -> BTreeSet<i32> {
        let mut set = BTreeSet::new();
        for entry in self.entries.values() {
            if let IndexEntry::File(f) = entry {
                for p in &f.parts {
                    set.insert(p.msg_id);
                }
            }
        }
        for item in self.trash.values() {
            for p in &item.entry.parts {
                set.insert(p.msg_id);
            }
        }
        set
    }

    /// Encrypts the entire index into an authenticated `XChaCha20-Poly1305` wire blob.
    pub fn encrypt(&self, master: &MasterKey) -> Result<Vec<u8>, IndexError> {
        let json = serde_json::to_vec(self)?;
        let aad = index_aad(&self.vault_id);
        Ok(encrypt_blob(master, &aad, &json)?)
    }

    /// Decrypts and verifies an encrypted index blob, ensuring `vault_id` matches.
    pub fn decrypt(
        master: &MasterKey,
        expected_vault_id: &str,
        wire: &[u8],
    ) -> Result<Self, IndexError> {
        let aad = index_aad(expected_vault_id);
        let plain = decrypt_blob(master, &aad, wire)?;
        let idx: VirtualIndex = serde_json::from_slice(&plain)?;
        if idx.vault_id != expected_vault_id {
            return Err(IndexError::VaultMismatch {
                expected: expected_vault_id.to_string(),
                found: idx.vault_id,
            });
        }
        // Re-validate every path in the decrypted index to defend against crafted remote indexes.
        for path in idx.entries.keys() {
            sanitize_virtual_path(path)?;
        }
        Ok(idx)
    }

    /// Saves the encrypted index atomically with `0o600` permissions (Unix) and a `.bak` copy.
    pub fn save_encrypted_local(&self, path: &Path, master: &MasterKey) -> Result<(), IndexError> {
        let wire = self.encrypt(master)?;
        write_atomic_secure(path, &wire)?;
        Ok(())
    }

    /// Loads and decrypts the local index (falling back to `.bak` if primary is corrupt).
    pub fn load_encrypted_local(
        path: &Path,
        master: &MasterKey,
        expected_vault_id: &str,
    ) -> Result<Self, IndexError> {
        match fs::read(path) {
            Ok(bytes) => match Self::decrypt(master, expected_vault_id, &bytes) {
                Ok(idx) => Ok(idx),
                Err(primary_err) => {
                    let bak = path.with_extension("ttd.bak");
                    if let Ok(bak_bytes) = fs::read(&bak)
                        && let Ok(idx) = Self::decrypt(master, expected_vault_id, &bak_bytes)
                    {
                        return Ok(idx);
                    }
                    Err(primary_err)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let bak = path.with_extension("ttd.bak");
                let bak_bytes = fs::read(&bak).map_err(|_| IndexError::Io(e))?;
                Self::decrypt(master, expected_vault_id, &bak_bytes)
            }
            Err(e) => Err(IndexError::Io(e)),
        }
    }

    /// Total plaintext bytes stored across live files.
    pub fn total_live_bytes(&self) -> u64 {
        self.entries
            .values()
            .filter_map(|e| match e {
                IndexEntry::File(f) => Some(f.size),
                IndexEntry::Dir(_) => None,
            })
            .sum()
    }

    /// Helper to construct an empty file entry with fresh random ID & salt.
    pub fn new_empty_file_entry() -> Result<FileEntry, CryptoError> {
        let now = Utc::now().timestamp();
        Ok(FileEntry {
            id: random_id_hex()?,
            salt: random_id_hex()?,
            size: 0,
            chunk_size: CHUNK_PLAIN_SIZE as u32,
            chunk_count: 0,
            parts: Vec::new(),
            sha256: crate::crypto::sha256_hex(b""),
            ctime: now,
            mtime: now,
            mode: 0o600,
        })
    }
}

fn index_aad(vault_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(INDEX_AAD_DOMAIN.len() + 4 + vault_id.len());
    aad.extend_from_slice(INDEX_AAD_DOMAIN);
    aad.extend_from_slice(&(vault_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(vault_id.as_bytes());
    aad
}

fn unique_conflict_path(
    entries: &BTreeMap<String, IndexEntry>,
    original: &str,
    tag: &str,
    ts: i64,
) -> String {
    let parent = parent_path(original);
    let name = base_name(original);
    let (stem, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 => (&name[..dot], &name[dot..]),
        _ => (name, ""),
    };
    let mut counter = 0u32;
    loop {
        let suffix = if counter == 0 {
            format!(".{tag}-{ts}")
        } else {
            format!(".{tag}-{ts}-{counter}")
        };
        let candidate_name = format!("{stem}{suffix}{ext}");
        let candidate = if parent == "/" {
            format!("/{candidate_name}")
        } else {
            format!("{parent}/{candidate_name}")
        };
        if !entries.contains_key(&candidate) {
            return candidate;
        }
        counter += 1;
    }
}

/// Conflict-preserving 3-way merge of two device indexes against their common ancestor.
///
/// Safety invariant: **concurrently edited files are NEVER silently discarded.**
/// If both `local` and `remote` changed the same path differently since `base`,
/// `local` keeps the original path and `remote` is preserved beside it with a
/// `.conflict-<device>-<ts>` suffix.
pub fn merge_indexes(
    base: Option<&VirtualIndex>,
    local: &VirtualIndex,
    remote: &VirtualIndex,
) -> (VirtualIndex, Vec<String>) {
    let mut merged = local.clone();
    merged.generation = local.generation.max(remote.generation).saturating_add(1);
    merged.updated_at = Utc::now().timestamp();
    let mut conflicts = Vec::new();

    let remote_short: String = remote.device_id.chars().take(6).collect();
    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(local.entries.keys().cloned());
    all_paths.extend(remote.entries.keys().cloned());

    for path in all_paths {
        if path == "/" {
            continue;
        }
        let b = base.and_then(|x| x.entries.get(&path));
        let l = local.entries.get(&path);
        let r = remote.entries.get(&path);

        match (b, l, r) {
            (_, Some(le), Some(re)) if le == re => {}
            (Some(be), Some(le), Some(re)) if le == be && re != be => {
                // Only remote modified -> accept remote.
                merged.entries.insert(path, re.clone());
            }
            (Some(be), Some(le), Some(re)) if re == be && le != be => {
                // Only local modified -> keep local.
            }
            (_, Some(_le), Some(IndexEntry::File(rf))) => {
                // Concurrent modification / both created differently -> preserve BOTH!
                let conflict_path = unique_conflict_path(
                    &merged.entries,
                    &path,
                    &format!("conflict-{remote_short}"),
                    remote.updated_at,
                );
                merged
                    .entries
                    .insert(conflict_path.clone(), IndexEntry::File(rf.clone()));
                conflicts.push(conflict_path);
            }
            (None, None, Some(re)) => {
                // Added on remote.
                merged.entries.insert(path, re.clone());
            }
            (Some(be), None, Some(re)) if re != be => {
                // Deleted locally, modified remotely -> keep remote update (never lose data!).
                merged.entries.insert(path.clone(), re.clone());
                conflicts.push(path);
            }
            (Some(be), Some(le), None) if le != be => {
                // Modified locally, deleted remotely -> keep local update.
            }
            (Some(_), Some(_), None) => {
                // Deleted cleanly on remote while unchanged locally -> move to trash (if file) or remove dir.
                if let Some(IndexEntry::File(f)) = merged.entries.remove(&path) {
                    let _ = merged.push_trash(&path, f);
                }
            }
            _ => {}
        }
    }

    // Union Trash bins so recoverable items are never lost across devices.
    for (tid, item) in &remote.trash {
        merged
            .trash
            .entry(tid.clone())
            .or_insert_with(|| item.clone());
    }

    (merged, conflicts)
}

/// Writes `data` atomically to `path` with owner-only permissions (`0o600` on Unix)
/// and keeps the previous version at `<filename>.bak`.
pub fn write_atomic_secure(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let tmp_path = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("dat")
    ));
    {
        let mut f = File::create(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(data)?;
        f.sync_all()?;
    }

    // Backup previous file if it exists (non-fatal if backup fails).
    if path.exists() {
        let bak_path = path.with_extension(format!(
            "{}.bak",
            path.extension().and_then(|e| e.to_str()).unwrap_or("dat")
        ));
        let _ = fs::copy(path, &bak_path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&bak_path, fs::Permissions::from_mode(0o600));
        }
    }

    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_file(sha: &str, size: u64, msg_id: i32) -> FileEntry {
        FileEntry {
            id: random_id_hex().unwrap(),
            salt: random_id_hex().unwrap(),
            size,
            chunk_size: CHUNK_PLAIN_SIZE as u32,
            chunk_count: if size == 0 { 0 } else { 1 },
            parts: if size == 0 {
                vec![]
            } else {
                vec![FilePart {
                    msg_id,
                    opaque_name: "abc.ttd".into(),
                    first_chunk: 0,
                    chunk_count: 1,
                    wire_size: size + 40,
                }]
            },
            sha256: sha.into(),
            ctime: 1,
            mtime: 1,
            mode: 0o600,
        }
    }

    #[test]
    fn soft_delete_and_restore_preserves_files() {
        let mut idx = VirtualIndex::new("v1".into(), "devA".into());
        idx.put_file("/docs/report.pdf", sample_file("aa", 100, 10))
            .unwrap();
        let trashed = idx.soft_delete_file("/docs/report.pdf").unwrap();
        assert!(idx.get("/docs/report.pdf").unwrap().is_none());
        assert!(idx.referenced_msg_ids().contains(&10));

        let restored_path = idx.restore_from_trash(&trashed.trash_id).unwrap();
        assert_eq!(restored_path, "/docs/report.pdf");
        assert!(idx.get("/docs/report.pdf").unwrap().is_some());
    }

    #[test]
    fn three_way_merge_preserves_conflicts() {
        let base = VirtualIndex::new("v1".into(), "devA".into());
        let mut local = base.clone();
        local.device_id = "devA".into();
        local
            .put_file("/notes.txt", sample_file("local_sha", 50, 1))
            .unwrap();

        let mut remote = base.clone();
        remote.device_id = "devB".into();
        remote
            .put_file("/notes.txt", sample_file("remote_sha", 60, 2))
            .unwrap();

        let (merged, conflicts) = merge_indexes(Some(&base), &local, &remote);
        assert_eq!(conflicts.len(), 1);
        assert!(conflicts[0].contains(".conflict-devB-"));
        assert!(merged.get("/notes.txt").unwrap().is_some());
        assert!(merged.get(&conflicts[0]).unwrap().is_some());
    }

    #[test]
    fn encrypted_index_roundtrip_and_vault_binding() {
        let master = MasterKey::generate().unwrap();
        let mut idx = VirtualIndex::new("vault-abc".into(), "dev1".into());
        idx.put_file("/secret/a.txt", sample_file("1234", 42, 7))
            .unwrap();
        let wire = idx.encrypt(&master).unwrap();

        // Plaintext filename must NOT appear inside encrypted wire bytes.
        assert!(!String::from_utf8_lossy(&wire).contains("secret"));
        assert!(!String::from_utf8_lossy(&wire).contains("a.txt"));

        let dec = VirtualIndex::decrypt(&master, "vault-abc", &wire).unwrap();
        assert_eq!(dec.entries.len(), idx.entries.len());

        // Wrong vault_id fails AAD verification.
        assert!(VirtualIndex::decrypt(&master, "vault-other", &wire).is_err());
    }
}
