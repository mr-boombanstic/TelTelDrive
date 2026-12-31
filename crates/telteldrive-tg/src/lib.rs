//! Storage backend abstraction, mock storage for deterministic end-to-end tests,
//! encrypted in-memory grammers session, real Telegram MTProto client, and
//! high-level [`DriveEngine`].

pub mod engine;
pub mod session;
pub mod telegram;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use thiserror::Error;
use tokio::sync::Mutex;

pub use engine::{DriveEngine, FsckReport, SyncReport};
pub use session::EncryptedSession;
pub use telegram::{AuthState, QrLoginUpdate, TelegramBackend, TelegramChannel};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Not authenticated with Telegram")]
    NotAuthenticated,
    #[error("Storage channel not configured")]
    NoChannel,
    #[error("Object/message {0} not found")]
    NotFound(i32),
    #[error("Rate limited: {0}")]
    RateLimit(#[from] telteldrive_core::RateLimitError),
    #[error("Core crypto error: {0}")]
    Crypto(#[from] telteldrive_core::CryptoError),
    #[error("Index error: {0}")]
    Index(#[from] telteldrive_core::IndexError),
    #[error("Vault error: {0}")]
    Vault(#[from] telteldrive_core::VaultError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Telegram RPC error: {0}")]
    Rpc(String),
    #[error("Data integrity check failed: {0}")]
    Integrity(String),
    #[error("Read-only safe mode is enabled — write blocked to protect your data")]
    ReadOnly,
}

/// Metadata for an uploaded encrypted document part in Telegram.
#[derive(Debug, Clone)]
pub struct UploadedObject {
    pub msg_id: i32,
    pub wire_size: u64,
}

pub type IndexSnapshot = Option<(i32, Vec<u8>)>;

/// Abstract encrypted blob storage backend (implemented by [`TelegramBackend`] and [`MockStorage`]).
pub trait StorageBackend: Send + Sync + 'static {
    /// Uploads an opaque encrypted blob with `opaque_name` (never a plaintext filename!).
    fn upload_blob<'a>(
        &'a self,
        opaque_name: &'a str,
        wire_bytes: Vec<u8>,
    ) -> BoxFut<'a, Result<UploadedObject, StorageError>>;

    /// Reads an exact byte slice `[offset, offset + len)` from message `msg_id`.
    fn download_range<'a>(
        &'a self,
        msg_id: i32,
        offset: u64,
        len: usize,
    ) -> BoxFut<'a, Result<Vec<u8>, StorageError>>;

    /// Downloads the entire encrypted blob stored in `msg_id`.
    fn download_all<'a>(&'a self, msg_id: i32) -> BoxFut<'a, Result<Vec<u8>, StorageError>>;

    /// Permanently deletes Telegram messages (ONLY called after explicit Trash purge confirmation!).
    fn delete_objects<'a>(&'a self, msg_ids: &'a [i32]) -> BoxFut<'a, Result<usize, StorageError>>;

    /// Lists all message IDs currently present in the storage channel (for `fsck`).
    fn list_object_ids<'a>(&'a self) -> BoxFut<'a, Result<Vec<i32>, StorageError>>;

    /// Uploads and pins the latest encrypted index snapshot, returning its `msg_id`.
    fn store_index_snapshot<'a>(
        &'a self,
        encrypted_index: Vec<u8>,
    ) -> BoxFut<'a, Result<i32, StorageError>>;

    /// Fetches the pinned encrypted index snapshot (returns `Ok(None)` if none exists yet).
    fn load_index_snapshot<'a>(&'a self) -> BoxFut<'a, Result<IndexSnapshot, StorageError>>;
}

#[derive(Default)]
struct MockState {
    next_id: i32,
    objects: BTreeMap<i32, Vec<u8>>,
    pinned_index_id: Option<i32>,
}

/// Deterministic in-memory storage backend for unit/integration testing the entire
/// encrypted chunking, splitting, seeking, sync, Trash, and FUSE pipeline without Telegram.
#[derive(Clone, Default)]
pub struct MockStorage {
    state: Arc<Mutex<MockState>>,
}

impl MockStorage {
    pub fn new() -> Self {
        Self::default()
    }

    /// Corrupts a single byte inside a stored ciphertext blob (to test AEAD tamper detection!).
    pub async fn tamper_byte(&self, msg_id: i32, offset: usize) {
        let mut st = self.state.lock().await;
        if let Some(buf) = st.objects.get_mut(&msg_id)
            && let Some(b) = buf.get_mut(offset)
        {
            *b ^= 0x55;
        }
    }

    /// Inspects raw stored bytes (to prove zero plaintext filenames/contents leak).
    pub async fn raw_bytes(&self, msg_id: i32) -> Option<Vec<u8>> {
        self.state.lock().await.objects.get(&msg_id).cloned()
    }
}

impl StorageBackend for MockStorage {
    fn upload_blob<'a>(
        &'a self,
        _opaque_name: &'a str,
        wire_bytes: Vec<u8>,
    ) -> BoxFut<'a, Result<UploadedObject, StorageError>> {
        Box::pin(async move {
            let mut st = self.state.lock().await;
            st.next_id += 1;
            let id = st.next_id;
            let size = wire_bytes.len() as u64;
            st.objects.insert(id, wire_bytes);
            Ok(UploadedObject {
                msg_id: id,
                wire_size: size,
            })
        })
    }

    fn download_range<'a>(
        &'a self,
        msg_id: i32,
        offset: u64,
        len: usize,
    ) -> BoxFut<'a, Result<Vec<u8>, StorageError>> {
        Box::pin(async move {
            let st = self.state.lock().await;
            let data = st
                .objects
                .get(&msg_id)
                .ok_or(StorageError::NotFound(msg_id))?;
            let start = usize::try_from(offset)
                .map_err(|_| StorageError::Integrity("offset overflow".into()))?;
            if start >= data.len() {
                return Ok(Vec::new());
            }
            let end = start.saturating_add(len).min(data.len());
            Ok(data[start..end].to_vec())
        })
    }

    fn download_all<'a>(&'a self, msg_id: i32) -> BoxFut<'a, Result<Vec<u8>, StorageError>> {
        Box::pin(async move {
            let st = self.state.lock().await;
            st.objects
                .get(&msg_id)
                .cloned()
                .ok_or(StorageError::NotFound(msg_id))
        })
    }

    fn delete_objects<'a>(&'a self, msg_ids: &'a [i32]) -> BoxFut<'a, Result<usize, StorageError>> {
        Box::pin(async move {
            let mut st = self.state.lock().await;
            let mut count = 0;
            for id in msg_ids {
                if st.objects.remove(id).is_some() {
                    count += 1;
                }
            }
            Ok(count)
        })
    }

    fn list_object_ids<'a>(&'a self) -> BoxFut<'a, Result<Vec<i32>, StorageError>> {
        Box::pin(async move {
            let st = self.state.lock().await;
            Ok(st.objects.keys().copied().collect())
        })
    }

    fn store_index_snapshot<'a>(
        &'a self,
        encrypted_index: Vec<u8>,
    ) -> BoxFut<'a, Result<i32, StorageError>> {
        Box::pin(async move {
            let mut st = self.state.lock().await;
            st.next_id += 1;
            let id = st.next_id;
            st.objects.insert(id, encrypted_index);
            st.pinned_index_id = Some(id);
            Ok(id)
        })
    }

    fn load_index_snapshot<'a>(
        &'a self,
    ) -> BoxFut<'a, Result<Option<(i32, Vec<u8>)>, StorageError>> {
        Box::pin(async move {
            let st = self.state.lock().await;
            match st.pinned_index_id {
                Some(id) => Ok(st.objects.get(&id).cloned().map(|b| (id, b))),
                None => Ok(None),
            }
        })
    }
}
