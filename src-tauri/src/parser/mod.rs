pub mod clash_yaml;
pub mod deep_link;
pub mod formats;
mod mieru;
pub mod qrcode;
pub mod routing;
pub mod share_links;
pub mod v2rayn;

use std::collections::{BTreeMap, HashSet};

use serde::Serialize;
use serde_json::Value;

use crate::{
    error::{Error, Result},
    models::{Protocol, ServerProfile},
};

pub const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;

pub struct ParsedNodes {
    pub nodes: Vec<ServerProfile>,
    pub invalid: usize,
    pub custom_yaml: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub token: String,
    pub source: String,
    pub valid: usize,
    pub duplicates: usize,
    pub invalid: usize,
    pub protocols: BTreeMap<String, usize>,
    pub can_import_raw: bool,
    pub subscription_name: Option<String>,
}

fn hash_str(h: &mut sha2::Sha256, s: &str) {
    use sha2::Digest;
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn hash_json_value(h: &mut sha2::Sha256, value: &serde_json::Value) {
    use sha2::Digest;
    match value {
        serde_json::Value::Null => h.update([0u8]),
        serde_json::Value::Bool(b) => h.update([1u8, u8::from(*b)]),
        serde_json::Value::Number(n) => {
            h.update([2u8]);
            hash_str(h, &n.to_string());
        }
        serde_json::Value::String(s) => {
            h.update([3u8]);
            hash_str(h, s);
        }
        serde_json::Value::Array(items) => {
            h.update([4u8]);
            h.update((items.len() as u64).to_le_bytes());
            for item in items {
                hash_json_value(h, item);
            }
        }
        serde_json::Value::Object(map) => {
            h.update([5u8]);
            h.update((map.len() as u64).to_le_bytes());
            for (k, v) in map {
                hash_str(h, k);
                hash_json_value(h, v);
            }
        }
    }
}

pub fn identity(node: &ServerProfile) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    if let Ok(proto) = serde_json::to_string(&node.protocol) {
        hash_str(&mut h, &proto);
    }
    hash_str(&mut h, &node.address.to_ascii_lowercase());
    h.update(node.port.to_le_bytes());
    hash_str(&mut h, &node.uuid);
    hash_str(&mut h, &node.password);
    hash_str(&mut h, &node.security);
    hash_str(&mut h, &node.username);
    h.update((node.protocol_options.len() as u64).to_le_bytes());
    for (k, v) in &node.protocol_options {
        hash_str(&mut h, k);
        hash_str(&mut h, v);
    }
    if let Some(map) = &node.clash_config {
        h.update([1u8]);
        let count = map.keys().filter(|k| k.as_str() != "name").count();
        h.update((count as u64).to_le_bytes());
        for (k, v) in map {
            if k != "name" {
                hash_str(&mut h, k);
                hash_json_value(&mut h, v);
            }
        }
    } else {
        h.update([0u8]);
    }
    if let Some(comp) = &node.composition {
        h.update([1u8]);
        if let Ok(json) = serde_json::to_string(comp) {
            hash_str(&mut h, &json);
        }
    } else {
        h.update([0u8]);
    }
    if let Some(raw) = &node.custom_raw_yaml {
        h.update([1u8]);
        hash_str(&mut h, raw);
    } else {
        h.update([0u8]);
    }
    format!("{:x}", h.finalize())
}

pub fn parse_text(input: &str) -> Result<ParsedNodes> {
    if input.len() > MAX_IMPORT_BYTES {
        return Err(Error::TooLarge);
    }
    let text = input.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err(Error::NoNodes);
    }
    let import = if text.contains("://")
        && text.lines().any(|line| {
            line.trim_start()
                .split_once("://")
                .is_some_and(|(scheme, _)| share_links::protocol(scheme).is_some())
        }) {
        link_list(text)
    } else if let Ok(decoded) = share_links::decode_base64(text) {
        if decoded.contains("://") {
            link_list(&decoded)
        } else {
            parse_document(text)?
        }
    } else {
        parse_document(text)?
    };
    if import.nodes.is_empty() && import.custom_yaml.is_none() {
        return Err(Error::NoNodes);
    }
    Ok(import)
}

fn link_list(text: &str) -> ParsedNodes {
    let mut nodes = Vec::new();
    let mut invalid = 0;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        match share_links::parse_many(line) {
            Ok(profiles) => nodes.extend(profiles),
            Err(_) => invalid += 1,
        }
    }
    ParsedNodes {
        nodes,
        invalid,
        custom_yaml: None,
    }
}

fn parse_document(text: &str) -> Result<ParsedNodes> {
    if text.starts_with('{') {
        let object: Value = serde_json::from_str(text)?;
        if let Some(parsed) = formats::parse_json_outbounds(&object) {
            return Ok(parsed);
        }
        if let Some(servers) = object.get("servers").and_then(Value::as_array) {
            let mut nodes = Vec::new();
            let mut invalid = 0;
            for server in servers {
                let address = server["server"].as_str().unwrap_or_default();
                let port = server["server_port"]
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .unwrap_or(0);
                let password = server["password"].as_str().unwrap_or_default();
                let method = server["method"].as_str().unwrap_or_default();
                if address.is_empty() || port == 0 || password.is_empty() || method.is_empty() {
                    invalid += 1;
                    continue;
                }
                let mut profile = ServerProfile {
                    address: address.trim_matches(['[', ']']).into(),
                    port,
                    password: password.into(),
                    security: method.into(),
                    name: server["remarks"]
                        .as_str()
                        .filter(|name| !name.is_empty())
                        .unwrap_or(address)
                        .into(),
                    protocol: Protocol::Shadowsocks,
                    ..ServerProfile::default()
                };
                if let Some(plugin) = server["plugin"].as_str().filter(|value| !value.is_empty()) {
                    let options = server["plugin_opts"].as_str().unwrap_or_default();
                    profile
                        .protocol_options
                        .insert("plugin".into(), format!("{plugin};{options}"));
                }
                nodes.push(profile);
            }
            return Ok(ParsedNodes {
                nodes,
                invalid,
                custom_yaml: None,
            });
        }
    }
    if let Some(parsed) = formats::parse_wireguard_conf(text) {
        return Ok(parsed);
    }
    if let Some(parsed) = formats::parse_surge_or_qx(text)? {
        return Ok(parsed);
    }
    let (nodes, invalid, custom) = clash_yaml::parse(text)?;
    Ok(ParsedNodes {
        nodes,
        invalid,
        custom_yaml: custom.then(|| text.to_owned()),
    })
}

impl ParsedNodes {
    pub fn preview(
        &self,
        token: String,
        source: String,
        existing: &[ServerProfile],
    ) -> ImportPreview {
        let mut identities: HashSet<_> = existing.iter().map(identity).collect();
        let mut protocols = BTreeMap::new();
        let mut duplicates = 0;
        for node in &self.nodes {
            if !identities.insert(identity(node)) {
                duplicates += 1;
            }
            let protocol = share_links::scheme(node.protocol).to_uppercase();
            *protocols.entry(protocol).or_insert(0) += 1;
        }
        ImportPreview {
            token,
            source,
            valid: self.nodes.len(),
            duplicates,
            invalid: self.invalid,
            protocols,
            can_import_raw: self.custom_yaml.is_some(),
            subscription_name: None,
        }
    }
}

#[cfg(test)]
mod tests;
