use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{Error, Result};

use super::{AppSettings, ServerProfile, ServerStore};

pub const MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Deserialize, Serialize)]
pub struct BackupDocument {
    pub format: String,
    pub version: u32,
    pub store: ServerStore,
    pub settings: AppSettings,
}

pub fn validate_server(server: &ServerProfile) -> Result<()> {
    if server.id.is_empty() || server.name.trim().is_empty() {
        return Err(Error::InvalidData);
    }
    if let Some(composition) = &server.composition {
        if composition.server_ids.is_empty()
            || !(10..=86400).contains(&composition.interval_seconds)
        {
            return Err(Error::InvalidData);
        }
    } else if server.custom_raw_yaml.is_none() && (server.address.is_empty() || server.port == 0) {
        return Err(Error::InvalidData);
    }
    Ok(())
}

pub fn validate_settings(settings: &AppSettings) -> Result<()> {
    if !(1280..=1500).contains(&settings.tun_mtu)
        || settings.socks_port < 1024
        || settings.http_port < 1024
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}

pub fn validate_store(store: &ServerStore, allow_http: bool) -> Result<()> {
    let mut ids = HashSet::new();
    for profile in &store.servers {
        validate_server(profile)?;
        if !ids.insert(profile.id.as_str()) {
            return Err(Error::InvalidData);
        }
    }
    if store
        .selected_id
        .as_deref()
        .is_some_and(|id| !ids.contains(id))
    {
        return Err(Error::InvalidData);
    }
    let mut groups = HashSet::new();
    for subscription in &store.subscriptions {
        let url = Url::parse(&subscription.url).map_err(|_| Error::InvalidData)?;
        if url.host().is_none()
            || !(url.scheme() == "https" || allow_http && url.scheme() == "http")
            || subscription.update_interval_hours > 720
            || subscription.id.is_empty()
            || subscription.name.trim().is_empty()
            || !groups.insert(subscription.id.as_str())
        {
            return Err(Error::InvalidData);
        }
    }
    for group in &store.local_groups {
        if group.id.is_empty() || group.name.trim().is_empty() || !groups.insert(group.id.as_str())
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

impl BackupDocument {
    pub fn new(store: ServerStore, settings: AppSettings) -> Self {
        Self {
            format: "IceFlow".into(),
            version: 1,
            store,
            settings,
        }
    }

    fn validate(&self, allow_http: bool) -> Result<()> {
        if self.format != "IceFlow" || self.version != 1 {
            return Err(Error::InvalidData);
        }
        validate_settings(&self.settings)?;
        validate_store(&self.store, allow_http)
    }

    pub fn encode(&self, allow_http: bool) -> Result<Vec<u8>> {
        self.validate(allow_http)?;
        let mut compatible = self.clone();
        for node in &mut compatible.store.servers {
            node.today_upload_bytes = None;
            node.today_download_bytes = None;
        }
        let bytes = serde_json::to_vec_pretty(&compatible)?;
        if bytes.len() > MAX_BACKUP_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], allow_http: bool) -> Result<Self> {
        if bytes.len() > MAX_BACKUP_BYTES {
            return Err(Error::TooLarge);
        }
        let raw: serde_json::Value = serde_json::from_slice(bytes)?;
        if !raw["settings"].is_object() || !raw["store"].is_object() {
            return Err(Error::InvalidData);
        }
        for key in ["servers", "subscriptions", "localGroups"] {
            if let Some(entries) = raw["store"][key].as_array() {
                for entry in entries {
                    if entry["id"].as_str().is_none_or(str::is_empty) {
                        return Err(Error::InvalidData);
                    }
                }
            }
        }
        let document: Self = serde_json::from_value(raw)?;
        document.validate(allow_http)?;
        Ok(document)
    }
}
