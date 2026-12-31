//! In-memory `grammers_session::Session` that serializes cleanly to JSON
//! so TelTelDrive can encrypt the ENTIRE MTProto session inside `vault.json`
//! (zero unencrypted SQLite `.session` files ever touch disk!).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use grammers_session::types::{
    ChannelState, DcOption, PeerId, PeerInfo, UpdateState, UpdatesState,
};
use grammers_session::{BoxFuture, Session, SessionData};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug)]
pub enum EncryptedSessionError {
    Poisoned,
}

impl std::error::Error for EncryptedSessionError {}

impl fmt::Display for EncryptedSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("encrypted session mutex poisoned")
    }
}

#[derive(Serialize, Deserialize)]
struct SerializableSession {
    home_dc: i32,
    dc_options: Vec<DcOption>,
    peer_infos: Vec<PeerInfo>,
    updates_state: UpdatesState,
}

/// Thread-safe in-memory session storage supporting encrypted JSON snapshots.
pub struct EncryptedSession(Mutex<SessionData>);

impl Default for EncryptedSession {
    fn default() -> Self {
        Self(Mutex::new(SessionData::default()))
    }
}

impl EncryptedSession {
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores a session from a previously decrypted JSON string.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        let ser: SerializableSession = serde_json::from_str(json)?;
        let mut dc_options = HashMap::new();
        for dc in ser.dc_options {
            dc_options.insert(dc.id, dc);
        }
        let mut peer_infos = HashMap::new();
        for p in ser.peer_infos {
            peer_infos.insert(p.id(), p);
        }
        let data = SessionData {
            home_dc: ser.home_dc,
            dc_options,
            peer_infos,
            updates_state: ser.updates_state,
        };
        Ok(Self(Mutex::new(data)))
    }

    /// Exports the current session state as JSON inside a `Zeroizing<String>`.
    /// Caller MUST encrypt this immediately before storing on disk.
    pub fn export_json(&self) -> Result<Zeroizing<String>, String> {
        let guard = self.data().map_err(|e| e.to_string())?;
        let ser = SerializableSession {
            home_dc: guard.home_dc,
            dc_options: guard.dc_options.values().cloned().collect(),
            peer_infos: guard.peer_infos.values().cloned().collect(),
            updates_state: guard.updates_state.clone(),
        };
        let json = serde_json::to_string(&ser).map_err(|e| e.to_string())?;
        Ok(Zeroizing::new(json))
    }

    fn data(&self) -> Result<MutexGuard<'_, SessionData>, EncryptedSessionError> {
        self.0.lock().map_err(|_| EncryptedSessionError::Poisoned)
    }
}

impl Session for EncryptedSession {
    type Error = EncryptedSessionError;

    fn home_dc_id(&self) -> Result<i32, Self::Error> {
        Ok(self.data()?.home_dc)
    }

    fn set_home_dc_id(&self, dc_id: i32) -> BoxFuture<'_, Result<(), Self::Error>> {
        Box::pin(async move {
            self.data()?.home_dc = dc_id;
            Ok(())
        })
    }

    fn dc_option(&self, dc_id: i32) -> Result<Option<DcOption>, Self::Error> {
        Ok(self.data()?.dc_options.get(&dc_id).cloned())
    }

    fn set_dc_option(&self, dc_option: &DcOption) -> BoxFuture<'_, Result<(), Self::Error>> {
        let dc_option = dc_option.clone();
        Box::pin(async move {
            self.data()?.dc_options.insert(dc_option.id, dc_option);
            Ok(())
        })
    }

    fn peer(&self, peer: PeerId) -> BoxFuture<'_, Result<Option<PeerInfo>, Self::Error>> {
        Box::pin(async move { Ok(self.data()?.peer_infos.get(&peer).cloned()) })
    }

    fn cache_peer(&self, peer: PeerInfo) -> BoxFuture<'_, Result<(), Self::Error>> {
        Box::pin(async move {
            self.data()?
                .peer_infos
                .entry(peer.id())
                .or_insert_with(|| peer.clone())
                .extend_info(&peer);
            Ok(())
        })
    }

    fn updates_state(&self) -> BoxFuture<'_, Result<UpdatesState, Self::Error>> {
        Box::pin(async move { Ok(self.data()?.updates_state.clone()) })
    }

    fn set_update_state(&self, update: UpdateState) -> BoxFuture<'_, Result<(), Self::Error>> {
        Box::pin(async move {
            let mut data = self.data()?;
            match update {
                UpdateState::All(s) => data.updates_state = s,
                UpdateState::Primary { pts, date, seq } => {
                    data.updates_state.pts = pts;
                    data.updates_state.date = date;
                    data.updates_state.seq = seq;
                }
                UpdateState::Secondary { qts } => data.updates_state.qts = qts,
                UpdateState::Channel { id, pts } => {
                    data.updates_state.channels.retain(|c| c.id != id);
                    data.updates_state.channels.push(ChannelState { id, pts });
                }
            }
            Ok(())
        })
    }
}
