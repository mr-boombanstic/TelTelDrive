//! Real Telegram MTProto backend powered by `grammers-client`.
//!
//! Security & anti-ban design:
//! - Uses **one single private broadcast channel** (never spams `CreateChannel` per folder).
//! - Uploads **only opaque randomized `.ttd` filenames** with empty captions and zero MIME leaks.
//! - Routes every RPC operation through [`RateLimiter`] and honors `FLOOD_WAIT` accurately.
//! - Never writes unencrypted SQLite session files to disk.
//! - Never embeds or hardcodes any `api_id`/`api_hash`.

use std::io::Cursor;
use std::sync::Arc;

use grammers_client::client::{LoginToken, PasswordToken};
use grammers_client::media::Downloadable;
use grammers_client::message::InputMessage;
use grammers_client::{Client, SignInError};
use grammers_mtsender::{ConnectionParams, SenderPool};
use grammers_session::Session as _;
use grammers_session::types::{PeerAuth, PeerId, PeerRef};
use grammers_tl_types as tl;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use telteldrive_core::ratelimit::parse_flood_wait_seconds;
use telteldrive_core::{RateLimiter, SafetyProfile};

use crate::session::EncryptedSession;
use crate::{BoxFut, StorageBackend, StorageError, UploadedObject};

const MAX_RPC_RETRIES: usize = 3;
const INDEX_OPAQUE_NAME: &str = "vault-state.ttd";
const DOWNLOAD_ALIGN: u64 = 4096;
const DOWNLOAD_STEP: i32 = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramChannel {
    pub id: i64,
    pub access_hash: i64,
    pub title: String,
}

impl TelegramChannel {
    pub fn to_peer_ref(&self) -> PeerRef {
        PeerRef {
            id: PeerId::channel_unchecked(self.id),
            auth: PeerAuth::from_hash(self.access_hash),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthState {
    pub authorized: bool,
    pub user_id: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QrLoginUpdate {
    pub login_url: String,
    pub expires_at: i32,
}

/// Real Telegram MTProto client wrapping `grammers-client`.
pub struct TelegramBackend {
    api_id: i32,
    api_hash: Zeroizing<String>,
    session: Arc<EncryptedSession>,
    client: Client,
    runner_task: Mutex<Option<JoinHandle<()>>>,
    channel: RwLock<Option<TelegramChannel>>,
    limiter: RateLimiter,
    pending_login: Mutex<Option<LoginToken>>,
    pending_password: Mutex<Option<PasswordToken>>,
}

impl TelegramBackend {
    /// Connects to Telegram MTProto using an encrypted in-memory session and user-supplied API keys.
    pub fn connect(
        api_id: i32,
        api_hash: String,
        session_json: Option<&str>,
        profile: SafetyProfile,
    ) -> Result<Self, StorageError> {
        let session = match session_json {
            Some(j) if !j.trim().is_empty() => Arc::new(
                EncryptedSession::from_json(j)
                    .map_err(|e| StorageError::Rpc(format!("corrupt session data: {e}")))?,
            ),
            _ => Arc::new(EncryptedSession::new()),
        };

        let params = ConnectionParams {
            device_model: "TelTelDrive".to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            system_version: std::env::consts::OS.to_string(),
            ..Default::default()
        };

        let SenderPool { runner, handle, .. } =
            SenderPool::with_configuration(Arc::clone(&session), api_id, params);
        let client = Client::new(handle);
        let runner_task = tokio::spawn(async move {
            runner.run().await;
        });

        Ok(Self {
            api_id,
            api_hash: Zeroizing::new(api_hash),
            session,
            client,
            runner_task: Mutex::new(Some(runner_task)),
            channel: RwLock::new(None),
            limiter: RateLimiter::new(profile),
            pending_login: Mutex::new(None),
            pending_password: Mutex::new(None),
        })
    }

    /// Exports the current MTProto session JSON inside a `Zeroizing<String>`.
    /// Caller MUST persist this encrypted inside `vault.json`.
    pub fn export_session_json(&self) -> Result<Zeroizing<String>, StorageError> {
        self.session
            .export_json()
            .map_err(|e| StorageError::Rpc(format!("session export failed: {e}")))
    }

    pub fn limiter(&self) -> &RateLimiter {
        &self.limiter
    }

    pub async fn set_channel(&self, ch: Option<TelegramChannel>) {
        *self.channel.write().await = ch;
    }

    pub async fn channel(&self) -> Option<TelegramChannel> {
        self.channel.read().await.clone()
    }

    async fn require_channel(&self) -> Result<TelegramChannel, StorageError> {
        self.channel
            .read()
            .await
            .clone()
            .ok_or(StorageError::NoChannel)
    }

    pub async fn auth_state(&self) -> Result<AuthState, StorageError> {
        let authorized = self
            .client
            .is_authorized()
            .await
            .map_err(|e| StorageError::Rpc(e.to_string()))?;
        if !authorized {
            return Ok(AuthState {
                authorized: false,
                user_id: None,
                display_name: None,
            });
        }
        let me = self
            .client
            .get_me()
            .await
            .map_err(|e| StorageError::Rpc(e.to_string()))?;
        let display = [me.first_name().unwrap_or(""), me.last_name().unwrap_or("")]
            .iter()
            .filter(|s| !s.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        Ok(AuthState {
            authorized: true,
            user_id: Some(me.id().bot_api_dialog_id_unchecked().to_string()),
            display_name: if display.is_empty() {
                None
            } else {
                Some(display)
            },
        })
    }

    /// Step 1 of phone login: requests a verification code from Telegram.
    pub async fn request_login_code(&self, phone: &str) -> Result<(), StorageError> {
        let _permit = self.limiter.acquire().await?;
        let token = self
            .client
            .request_login_code(phone.trim(), self.api_hash.as_str())
            .await
            .map_err(|e| StorageError::Rpc(e.to_string()))?;
        *self.pending_login.lock().await = Some(token);
        Ok(())
    }

    /// Step 2 of phone login: returns `Ok(true)` if signed in, `Ok(false)` if 2FA password required.
    pub async fn submit_login_code(&self, code: &str) -> Result<bool, StorageError> {
        let _permit = self.limiter.acquire().await?;
        let token = self
            .pending_login
            .lock()
            .await
            .take()
            .ok_or_else(|| StorageError::Rpc("Request login code first".into()))?;
        match self.client.sign_in(&token, code.trim()).await {
            Ok(_) => Ok(true),
            Err(SignInError::PasswordRequired(pw_tok)) => {
                *self.pending_password.lock().await = Some(pw_tok);
                Ok(false)
            }
            Err(e) => Err(StorageError::Rpc(e.to_string())),
        }
    }

    /// Step 3 of login: submits the Telegram 2FA cloud password via SRP.
    pub async fn submit_2fa_password(&self, password: &str) -> Result<(), StorageError> {
        let _permit = self.limiter.acquire().await?;
        let pw_tok = self
            .pending_password
            .lock()
            .await
            .take()
            .ok_or_else(|| StorageError::Rpc("No 2FA password challenge pending".into()))?;
        self.client
            .check_password(pw_tok, password)
            .await
            .map_err(|e| StorageError::Rpc(e.to_string()))?;
        Ok(())
    }

    /// Initiates or polls a single QR login token step via `auth.exportLoginToken`.
    /// Returns `Ok(None)` when authorized, `Ok(Some(QrLoginUpdate))` to display QR,
    /// or `Err(StorageError::Rpc("SESSION_PASSWORD_NEEDED"))` if 2FA password is required.
    pub async fn export_qr_login_token(&self) -> Result<Option<QrLoginUpdate>, StorageError> {
        let _permit = self.limiter.acquire().await?;
        let req = tl::functions::auth::ExportLoginToken {
            api_id: self.api_id,
            api_hash: self.api_hash.to_string(),
            except_ids: Vec::new(),
        };
        let res = match self.client.invoke(&req).await {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("SESSION_PASSWORD_NEEDED") {
                    let pwd = self
                        .client
                        .invoke(&tl::functions::account::GetPassword {})
                        .await
                        .map_err(|pe| StorageError::Rpc(pe.to_string()))?;
                    let tl::enums::account::Password::Password(p) = pwd;
                    *self.pending_password.lock().await = Some(PasswordToken::new(p));
                    return Err(StorageError::Rpc("SESSION_PASSWORD_NEEDED".into()));
                }
                return Err(StorageError::Rpc(msg));
            }
        };

        match res {
            tl::enums::auth::LoginToken::Token(t) => {
                use base64::Engine as _;
                let url = format!(
                    "tg://login?token={}",
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&t.token)
                );
                Ok(Some(QrLoginUpdate {
                    login_url: url,
                    expires_at: t.expires,
                }))
            }
            tl::enums::auth::LoginToken::MigrateTo(m) => {
                // Persist the migrated home DC so subsequent RPCs (get_me, storage channel)
                // hit the DC holding the newly authorized session instead of getting AUTH_KEY_UNREGISTERED.
                let _ = self.session.set_home_dc_id(m.dc_id).await;
                let imported = self
                    .client
                    .invoke_in_dc(
                        m.dc_id,
                        &tl::functions::auth::ImportLoginToken { token: m.token },
                    )
                    .await
                    .map_err(|e| StorageError::Rpc(e.to_string()))?;
                match imported {
                    tl::enums::auth::LoginToken::Success(_) => Ok(None),
                    tl::enums::auth::LoginToken::Token(t) => {
                        use base64::Engine as _;
                        let url = format!(
                            "tg://login?token={}",
                            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&t.token)
                        );
                        Ok(Some(QrLoginUpdate {
                            login_url: url,
                            expires_at: t.expires,
                        }))
                    }
                    _ => Err(StorageError::Rpc("Unexpected QR migration response".into())),
                }
            }
            tl::enums::auth::LoginToken::Success(_) => Ok(None),
        }
    }

    /// Computes an opaque non-identifying channel marker derived from `vault_id`.
    fn vault_channel_tag(vault_id: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"telteldrive:chan-tag-v1:");
        h.update(vault_id.as_bytes());
        let d = h.finalize();
        format!("#ttd-{}", hex::encode(&d[..6]))
    }

    /// Ensures the single private storage channel exists (verifies saved channel, searches
    /// existing vault-tagged private channel, or creates one ONLY if none exists).
    pub async fn ensure_storage_channel(
        &self,
        vault_id: &str,
        saved: Option<TelegramChannel>,
    ) -> Result<TelegramChannel, StorageError> {
        if let Some(ch) = saved {
            let _permit = self.limiter.acquire().await?;
            let check = self
                .client
                .invoke(&tl::functions::channels::GetChannels {
                    id: vec![tl::enums::InputChannel::Channel(tl::types::InputChannel {
                        channel_id: ch.id,
                        access_hash: ch.access_hash,
                    })],
                })
                .await;
            if check.is_ok() {
                self.set_channel(Some(ch.clone())).await;
                return Ok(ch);
            }
        }

        let tag = Self::vault_channel_tag(vault_id);
        let mut dialogs = self.client.iter_dialogs();
        let mut inspected = 0usize;
        while let Some(d) = dialogs
            .next()
            .await
            .map_err(|e| StorageError::Rpc(e.to_string()))?
        {
            inspected += 1;
            if inspected > 250 {
                break;
            }
            if let grammers_client::peer::Peer::Channel(c) = d.peer() {
                if !c.raw.creator {
                    continue;
                }
                let _permit = self.limiter.acquire().await?;
                if let Some(access_hash) = c.raw.access_hash
                    && let Ok(full) = self
                        .client
                        .invoke(&tl::functions::channels::GetFullChannel {
                            channel: tl::enums::InputChannel::Channel(tl::types::InputChannel {
                                channel_id: c.raw.id,
                                access_hash,
                            }),
                        })
                        .await
                {
                    let tl::enums::messages::ChatFull::Full(cf) = full;
                    if let tl::enums::ChatFull::ChannelFull(ch_full) = cf.full_chat
                        && ch_full.about.contains(&tag)
                    {
                        let found = TelegramChannel {
                            id: c.raw.id,
                            access_hash,
                            title: c.raw.title.clone(),
                        };
                        self.set_channel(Some(found.clone())).await;
                        return Ok(found);
                    }
                }
            }
        }

        // Create a single private broadcast channel with no public username.
        let _permit = self.limiter.acquire().await?;
        let created = self
            .client
            .invoke(&tl::functions::channels::CreateChannel {
                broadcast: true,
                megagroup: false,
                for_import: false,
                forum: false,
                title: "TelTelDrive Vault".to_string(),
                about: format!(
                    "Encrypted TelTelDrive storage. Do not delete messages manually. {tag}"
                ),
                geo_point: None,
                address: None,
                ttl_period: None,
            })
            .await
            .map_err(|e| StorageError::Rpc(e.to_string()))?;

        let ch_info = extract_created_channel(created)
            .ok_or_else(|| StorageError::Rpc("Telegram did not return created channel".into()))?;
        self.set_channel(Some(ch_info.clone())).await;
        Ok(ch_info)
    }

    pub async fn sign_out(&self) -> Result<(), StorageError> {
        let _ = self.client.sign_out().await;
        Ok(())
    }

    pub async fn disconnect(&self) {
        self.client.disconnect();
        if let Some(handle) = self.runner_task.lock().await.take() {
            handle.abort();
        }
    }

    async fn with_flood_retry<T, F, Fut>(&self, mut op: F) -> Result<T, StorageError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, StorageError>>,
    {
        for attempt in 0..=MAX_RPC_RETRIES {
            let _permit = self.limiter.acquire().await?;
            match op().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    if let Some(secs) = parse_flood_wait_seconds(&e.to_string()) {
                        self.limiter.record_flood_wait(secs).await?;
                        if attempt < MAX_RPC_RETRIES {
                            continue;
                        }
                    }
                    return Err(e);
                }
            }
        }
        Err(StorageError::Rpc("Retry budget exhausted".into()))
    }
}

fn extract_created_channel(updates: tl::enums::Updates) -> Option<TelegramChannel> {
    let chats = match updates {
        tl::enums::Updates::Updates(u) => u.chats,
        tl::enums::Updates::Combined(u) => u.chats,
        _ => return None,
    };
    for chat in chats {
        if let tl::enums::Chat::Channel(c) = chat
            && let Some(access_hash) = c.access_hash
        {
            return Some(TelegramChannel {
                id: c.id,
                access_hash,
                title: c.title,
            });
        }
    }
    None
}

fn parse_file_migrate_dc(msg: &str) -> Option<i32> {
    let upper = msg.to_ascii_uppercase();
    let pos = upper.find("FILE_MIGRATE_")?;
    let digits: String = upper[pos + "FILE_MIGRATE_".len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<i32>().ok().filter(|&id| id > 0)
}

/// Computes a valid `upload.getFile` `limit` for `cur_offset` (which must be a multiple of 4096).
/// Telegram rejects `upload.getFile` with `LIMIT_INVALID` if:
/// - `limit` does not divide `1 MiB` (`1_048_576`), OR
/// - `cur_offset` + `limit` crosses a `1 MiB` boundary.
fn compute_get_file_limit(cur_offset: i64) -> i32 {
    const ONE_MIB: i64 = 1024 * 1024;
    let rem_in_mib = ONE_MIB - (cur_offset.rem_euclid(ONE_MIB));
    let mut limit = DOWNLOAD_STEP;
    while limit > DOWNLOAD_ALIGN as i32 && (limit as i64) > rem_in_mib {
        limit /= 2;
    }
    limit.max(DOWNLOAD_ALIGN as i32)
}

impl StorageBackend for TelegramBackend {
    fn upload_blob<'a>(
        &'a self,
        opaque_name: &'a str,
        wire_bytes: Vec<u8>,
    ) -> BoxFut<'a, Result<UploadedObject, StorageError>> {
        Box::pin(async move {
            let ch = self.require_channel().await?;
            let peer = ch.to_peer_ref();
            let wire_len = wire_bytes.len();
            let name = opaque_name.to_string();

            let msg_id = self
                .with_flood_retry(|| {
                    let bytes = &wire_bytes;
                    let n = name.clone();
                    async move {
                        let mut cursor = Cursor::new(bytes.as_slice());
                        let uploaded = self
                            .client
                            .upload_stream(&mut cursor, bytes.len(), n)
                            .await
                            .map_err(|e| StorageError::Rpc(e.to_string()))?;
                        // Opaque document, NO caption, generic binary mime type.
                        let input_msg = InputMessage::new()
                            .document(uploaded)
                            .mime_type("application/octet-stream");
                        let msg = self
                            .client
                            .send_message(peer, input_msg)
                            .await
                            .map_err(|e| StorageError::Rpc(e.to_string()))?;
                        Ok(msg.id())
                    }
                })
                .await?;

            let _ = self.limiter.record_upload(wire_len as u64).await;
            Ok(UploadedObject {
                msg_id,
                wire_size: wire_len as u64,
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
            if len == 0 {
                return Ok(Vec::new());
            }
            let ch = self.require_channel().await?;
            let peer = ch.to_peer_ref();

            let data = self
                .with_flood_retry(|| async move {
                    let msgs = self
                        .client
                        .get_messages_by_id(peer, &[msg_id])
                        .await
                        .map_err(|e| StorageError::Rpc(e.to_string()))?;
                    let msg = msgs
                        .into_iter()
                        .next()
                        .flatten()
                        .ok_or(StorageError::NotFound(msg_id))?;
                    let media = msg.media().ok_or_else(|| {
                        StorageError::Integrity(format!("msg {msg_id} has no media"))
                    })?;
                    let location = media.to_raw_input_location().ok_or_else(|| {
                        StorageError::Integrity(format!(
                            "msg {msg_id} media has no downloadable location"
                        ))
                    })?;
                    let mut dc_id = media
                        .dc_id()
                        .unwrap_or_else(|| self.session.home_dc_id().unwrap_or(2));

                    let aligned_start = (offset / DOWNLOAD_ALIGN) * DOWNLOAD_ALIGN;
                    let lead_trim = (offset - aligned_start) as usize;
                    let need_total = lead_trim.saturating_add(len);

                    let mut buf = Vec::with_capacity(need_total);
                    let mut cur_offset = aligned_start as i64;
                    while buf.len() < need_total {
                        let step_limit = compute_get_file_limit(cur_offset);
                        let req = tl::functions::upload::GetFile {
                            precise: true,
                            cdn_supported: false,
                            location: location.clone(),
                            offset: cur_offset,
                            limit: step_limit,
                        };
                        let res = match self.client.invoke_in_dc(dc_id, &req).await {
                            Ok(r) => r,
                            Err(e) => {
                                let msg_txt = e.to_string();
                                if let Some(new_dc) = parse_file_migrate_dc(&msg_txt) {
                                    dc_id = new_dc;
                                    self.client
                                        .invoke_in_dc(dc_id, &req)
                                        .await
                                        .map_err(|e2| StorageError::Rpc(e2.to_string()))?
                                } else {
                                    return Err(StorageError::Rpc(msg_txt));
                                }
                            }
                        };
                        let bytes = match res {
                            tl::enums::upload::File::File(f) => f.bytes,
                            tl::enums::upload::File::CdnRedirect(_) => {
                                return Err(StorageError::Rpc(
                                    "Unexpected CDN redirect for private channel document".into(),
                                ));
                            }
                        };
                        if bytes.is_empty() {
                            break;
                        }
                        cur_offset = cur_offset.saturating_add(bytes.len() as i64);
                        let chunk_len = bytes.len();
                        buf.extend_from_slice(&bytes);
                        if chunk_len < step_limit as usize {
                            break;
                        }
                    }

                    if lead_trim >= buf.len() {
                        return Ok(Vec::new());
                    }
                    let end = lead_trim.saturating_add(len).min(buf.len());
                    Ok(buf[lead_trim..end].to_vec())
                })
                .await?;

            let _ = self.limiter.record_download(data.len() as u64).await;
            Ok(data)
        })
    }

    fn download_all<'a>(&'a self, msg_id: i32) -> BoxFut<'a, Result<Vec<u8>, StorageError>> {
        Box::pin(async move {
            let ch = self.require_channel().await?;
            let peer = ch.to_peer_ref();

            let data = self
                .with_flood_retry(|| async move {
                    let msgs = self
                        .client
                        .get_messages_by_id(peer, &[msg_id])
                        .await
                        .map_err(|e| StorageError::Rpc(e.to_string()))?;
                    let msg = msgs
                        .into_iter()
                        .next()
                        .flatten()
                        .ok_or(StorageError::NotFound(msg_id))?;
                    let media = msg.media().ok_or_else(|| {
                        StorageError::Integrity(format!("msg {msg_id} has no media"))
                    })?;
                    let mut iter = self.client.iter_download(&media).chunk_size(DOWNLOAD_STEP);
                    let mut out = Vec::new();
                    while let Some(chunk) = iter
                        .next()
                        .await
                        .map_err(|e| StorageError::Rpc(e.to_string()))?
                    {
                        out.extend_from_slice(&chunk);
                    }
                    Ok(out)
                })
                .await?;

            let _ = self.limiter.record_download(data.len() as u64).await;
            Ok(data)
        })
    }

    fn delete_objects<'a>(&'a self, msg_ids: &'a [i32]) -> BoxFut<'a, Result<usize, StorageError>> {
        Box::pin(async move {
            if msg_ids.is_empty() {
                return Ok(0);
            }
            let ch = self.require_channel().await?;
            let peer = ch.to_peer_ref();
            self.with_flood_retry(|| async move {
                self.client
                    .delete_messages(peer, msg_ids)
                    .await
                    .map_err(|e| StorageError::Rpc(e.to_string()))
            })
            .await
        })
    }

    fn list_object_ids<'a>(&'a self) -> BoxFut<'a, Result<Vec<i32>, StorageError>> {
        Box::pin(async move {
            let ch = self.require_channel().await?;
            let peer = ch.to_peer_ref();
            let _permit = self.limiter.acquire().await?;
            let mut iter = self.client.iter_messages(peer);
            let mut ids = Vec::new();
            while let Some(msg) = iter
                .next()
                .await
                .map_err(|e| StorageError::Rpc(e.to_string()))?
            {
                if msg.media().is_some() {
                    ids.push(msg.id());
                }
            }
            Ok(ids)
        })
    }

    fn store_index_snapshot<'a>(
        &'a self,
        encrypted_index: Vec<u8>,
    ) -> BoxFut<'a, Result<i32, StorageError>> {
        Box::pin(async move {
            let ch = self.require_channel().await?;
            let peer = ch.to_peer_ref();
            let uploaded = self.upload_blob(INDEX_OPAQUE_NAME, encrypted_index).await?;
            let _permit = self.limiter.acquire().await?;
            self.client
                .pin_message(peer, uploaded.msg_id)
                .await
                .map_err(|e| StorageError::Rpc(e.to_string()))?;
            Ok(uploaded.msg_id)
        })
    }

    fn load_index_snapshot<'a>(
        &'a self,
    ) -> BoxFut<'a, Result<Option<(i32, Vec<u8>)>, StorageError>> {
        Box::pin(async move {
            let ch = self.require_channel().await?;
            let peer = ch.to_peer_ref();
            let _permit = self.limiter.acquire().await?;
            let pinned = self
                .client
                .get_pinned_message(peer)
                .await
                .map_err(|e| StorageError::Rpc(e.to_string()))?;
            let Some(msg) = pinned else {
                return Ok(None);
            };
            let id = msg.id();
            let bytes = self.download_all(id).await?;
            Ok(Some((id, bytes)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{compute_get_file_limit, parse_file_migrate_dc};

    #[test]
    fn parses_file_migrate_dc_id() {
        assert_eq!(
            parse_file_migrate_dc("RPC error 303: FILE_MIGRATE_5"),
            Some(5)
        );
        assert_eq!(parse_file_migrate_dc("file_migrate_2 (retry)"), Some(2));
        assert_eq!(parse_file_migrate_dc("FLOOD_WAIT_10"), None);
    }

    #[test]
    fn get_file_limit_never_crosses_one_mib_boundary() {
        const ONE_MIB: i64 = 1024 * 1024;
        for off in [
            0_i64, 4096, 262_144, 524_288, 786_432, 1_044_480, 1_048_576, 1_835_008,
        ] {
            let lim = compute_get_file_limit(off) as i64;
            assert!((4096..=524_288).contains(&lim));
            assert_eq!(ONE_MIB % lim, 0);
            assert_eq!(off / ONE_MIB, (off + lim - 1) / ONE_MIB);
        }
    }
}
