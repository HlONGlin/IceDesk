use std::collections::HashMap;

use serde_json::{Map, Value};
use yaml_rust2::parser::{Event, Parser};

use crate::{
    error::{Error, Result},
    models::{Protocol, ServerProfile},
};

use super::{share_links, MAX_IMPORT_BYTES};

const MAX_EXPANDED_BYTES: usize = MAX_IMPORT_BYTES * 2;

#[derive(Default, Clone, Copy)]
struct Extent {
    size: usize,
    depth: usize,
}

pub fn checked_value(text: &str) -> Result<serde_yaml_ng::Value> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(Error::TooLarge);
    }
    let mut parser = Parser::new_from_str(text);
    let mut stack = Vec::<(usize, Extent)>::new();
    let mut anchors = HashMap::<usize, Extent>::new();
    let mut aliases = 0;
    let mut total = 0usize;
    let mut documents = 0;
    loop {
        let (event, _) = parser.next_token().map_err(|_| Error::InvalidYaml)?;
        let (id, extent) = match event {
            Event::StreamEnd => break,
            Event::DocumentStart => {
                documents += 1;
                if documents > 1 {
                    return Err(Error::InvalidYaml);
                }
                continue;
            }
            Event::MappingStart(id, tag) | Event::SequenceStart(id, tag) => {
                if stack.len() >= 20 || tag.is_some() {
                    return Err(Error::InvalidYaml);
                }
                stack.push((id, Extent { size: 16, depth: 1 }));
                continue;
            }
            Event::MappingEnd | Event::SequenceEnd => stack.pop().ok_or(Error::InvalidYaml)?,
            Event::Scalar(text, _, id, tag) => {
                if tag.is_some() {
                    return Err(Error::InvalidYaml);
                }
                (
                    id,
                    Extent {
                        size: text.len() + 8,
                        depth: 0,
                    },
                )
            }
            Event::Alias(id) => {
                aliases += 1;
                if aliases > 128 {
                    return Err(Error::InvalidYaml);
                }
                (0, *anchors.get(&id).ok_or(Error::InvalidYaml)?)
            }
            _ => continue,
        };
        if stack.len() + extent.depth > 20 || extent.size > MAX_EXPANDED_BYTES {
            return Err(Error::InvalidYaml);
        }
        if id != 0 {
            anchors.insert(id, extent);
        }
        if let Some((_, parent)) = stack.last_mut() {
            parent.size = parent.size.saturating_add(extent.size);
            parent.depth = parent.depth.max(extent.depth + 1);
            if parent.size > MAX_EXPANDED_BYTES {
                return Err(Error::InvalidYaml);
            }
        } else {
            total = total.saturating_add(extent.size);
        }
    }
    if total > MAX_EXPANDED_BYTES {
        return Err(Error::InvalidYaml);
    }
    let mut value: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|_| Error::InvalidYaml)?;
    value.apply_merge().map_err(|_| Error::InvalidYaml)?;
    Ok(value)
}

pub fn proxy_type(name: &str) -> Option<Protocol> {
    match name {
        "shadowsocks" => Some(Protocol::Shadowsocks),
        "shadowsocksr" => Some(Protocol::Shadowsocksr),
        _ => share_links::protocol(name),
    }
}

pub fn profile_from_proxy(raw: Map<String, Value>) -> Result<ServerProfile> {
    let string = |key: &str| {
        raw.get(key)
            .and_then(|value| match value {
                Value::String(text) => Some(text.clone()),
                Value::Number(number) => Some(number.to_string()),
                _ => None,
            })
            .unwrap_or_default()
    };
    let address = string("server").trim_matches(['[', ']']).to_owned();
    let port = string("port")
        .parse::<u16>()
        .map_err(|_| Error::InvalidYaml)?;
    let protocol = proxy_type(&string("type")).ok_or(Error::InvalidYaml)?;
    if address.is_empty() || port == 0 {
        return Err(Error::InvalidYaml);
    }
    let name = string("name");
    let tls = if raw.contains_key("reality-opts") {
        "reality"
    } else if raw.get("tls").and_then(Value::as_bool) == Some(true)
        || matches!(
            protocol,
            Protocol::Anytls
                | Protocol::Trojan
                | Protocol::Hysteria
                | Protocol::Hysteria2
                | Protocol::Tuic
                | Protocol::Masque
        )
    {
        "tls"
    } else {
        "none"
    };
    let network = string("network");
    let mut profile = ServerProfile {
        name: if name.is_empty() {
            address.clone()
        } else {
            name
        },
        protocol,
        address,
        port,
        uuid: string("uuid"),
        password: match protocol {
            Protocol::Wireguard => string("private-key"),
            Protocol::Hysteria => string("auth-str"),
            Protocol::Snell => {
                let psk = string("psk");
                if psk.is_empty() {
                    string("password")
                } else {
                    psk
                }
            }
            Protocol::Tuic if string("uuid").is_empty() => string("token"),
            _ => string("password"),
        },
        username: if raw.contains_key("user") && !raw.contains_key("username") {
            string("user")
        } else {
            string("username")
        },
        network: if network.is_empty() {
            "tcp".into()
        } else {
            network
        },
        tls: tls.into(),
        alter_id: string("alterId").parse().unwrap_or(0),
        flow: string("flow"),
        sni: if raw.contains_key("servername") {
            string("servername")
        } else {
            string("sni")
        },
        fingerprint: string("client-fingerprint"),
        allow_insecure: raw
            .get("skip-cert-verify")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        ..ServerProfile::default()
    };
    let cipher = string("cipher");
    if !cipher.is_empty() {
        profile.security = cipher;
    }
    if let Some(encryption) = raw.get("encryption").and_then(Value::as_str) {
        profile.encryption = encryption.into();
    }
    if let Some(alpn) = raw.get("alpn").and_then(Value::as_array) {
        profile.alpn = alpn
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",");
    }
    if protocol == Protocol::Wireguard {
        profile.public_key = string("public-key");
    }
    if let Some(options) = raw.get("ws-opts") {
        profile.path = options["path"].as_str().unwrap_or_default().into();
        profile.host = options["headers"]["Host"]
            .as_str()
            .unwrap_or_default()
            .into();
    }
    if let Some(options) = raw.get("grpc-opts") {
        profile.service_name = options["grpc-service-name"]
            .as_str()
            .unwrap_or_default()
            .into();
    }
    if let Some(options) = raw.get("xhttp-opts") {
        profile.path = options["path"].as_str().unwrap_or_default().into();
        profile.host = options["host"].as_str().unwrap_or_default().into();
        if let Some(mode) = options["mode"].as_str() {
            profile.protocol_options.insert("mode".into(), mode.into());
        }
    }
    if let Some(options) = raw.get("h2-opts") {
        profile.path = options["path"].as_str().unwrap_or_default().into();
        if let Some(first) = options["host"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
        {
            profile.host = first.into();
        }
    }
    if let Some(options) = raw.get("http-opts") {
        if let Some(first) = options["path"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .or_else(|| options["path"].as_str())
        {
            profile.path = first.into();
        }
        if let Some(first) = options["headers"]["Host"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .or_else(|| options["headers"]["Host"].as_str())
        {
            profile.host = first.into();
        }
    }
    if let Some(options) = raw.get("reality-opts") {
        profile.public_key = options["public-key"].as_str().unwrap_or_default().into();
        profile.short_id = options["short-id"].as_str().unwrap_or_default().into();
        profile.spider_x = options["spiderX"].as_str().unwrap_or_default().into();
        profile.support_x25519_mlkem768 =
            options["support-x25519mlkem768"].as_bool().unwrap_or(false);
    }
    profile.clash_config = Some(raw);
    Ok(profile)
}

pub fn parse(text: &str) -> Result<(Vec<ServerProfile>, usize, bool)> {
    let value = checked_value(text)?;
    let mut profiles = Vec::new();
    let mut invalid = 0;
    let custom = value.get("proxy-groups").is_some()
        || value.get("rules").is_some()
        || value.get("proxy-providers").is_some();
    let entries = value
        .get("proxies")
        .and_then(serde_yaml_ng::Value::as_sequence)
        .or_else(|| value.as_sequence());
    if let Some(entries) = entries {
        for proxy in entries {
            let parsed = serde_json::to_value(proxy)
                .ok()
                .and_then(|proxy| proxy.as_object().cloned())
                .and_then(|proxy| profile_from_proxy(proxy).ok());
            match parsed {
                Some(profile) => profiles.push(profile),
                None => invalid += 1,
            }
        }
    } else if value.get("type").is_some() && value.get("server").is_some() {
        let raw = serde_json::to_value(&value)?
            .as_object()
            .cloned()
            .ok_or(Error::InvalidYaml)?;
        profiles.push(profile_from_proxy(raw)?);
    } else if !custom {
        return Err(Error::NoNodes);
    }
    Ok((profiles, invalid, custom))
}
