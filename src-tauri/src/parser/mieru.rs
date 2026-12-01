use prost::Message;
use url::Url;

use super::share_links::{address, decode, decode_base64_bytes};
use crate::{
    error::{Error, Result},
    models::{Protocol, ServerProfile},
};

// Wire fields from mieru.appctl ClientConfig. A configuration can contain
// multiple endpoints and each endpoint can contain multiple port bindings.
#[derive(Message)]
struct Config {
    #[prost(message, repeated, tag = "1")]
    profiles: Vec<Profile>,
}

#[derive(Message)]
struct Profile {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, optional, tag = "2")]
    user: Option<User>,
    #[prost(message, repeated, tag = "3")]
    endpoints: Vec<Endpoint>,
    #[prost(int32, tag = "4")]
    mtu: i32,
    #[prost(message, optional, tag = "5")]
    multiplexing: Option<Multiplexing>,
    #[prost(int32, tag = "6")]
    handshake: i32,
    #[prost(bytes, tag = "7")]
    traffic_pattern: Vec<u8>,
    #[prost(bytes, tag = "8")]
    dialer: Vec<u8>,
}

#[derive(Message)]
struct User {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    secret: String,
}

#[derive(Message)]
struct Endpoint {
    #[prost(string, tag = "1")]
    ip: String,
    #[prost(string, tag = "2")]
    domain: String,
    #[prost(message, repeated, tag = "3")]
    bindings: Vec<Binding>,
}

#[derive(Message)]
struct Binding {
    #[prost(int32, tag = "1")]
    port: i32,
    #[prost(int32, tag = "2")]
    transport: i32,
    #[prost(string, tag = "3")]
    range: String,
}

#[derive(Message)]
struct Multiplexing {
    #[prost(int32, tag = "1")]
    level: i32,
}

pub fn parse(input: &str, body: &str) -> Result<Vec<ServerProfile>> {
    if !body
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .contains('@')
    {
        let bytes = decode_base64_bytes(body)?;
        let config = Config::decode(bytes.as_slice()).map_err(|_| Error::InvalidLink)?;
        let mut output = Vec::new();
        for profile in config.profiles {
            let user = profile.user.ok_or(Error::InvalidLink)?;
            if user.name.is_empty()
                || user.secret.is_empty()
                || profile.name.is_empty()
                || !profile.traffic_pattern.is_empty()
                || !profile.dialer.is_empty()
            {
                return Err(Error::InvalidLink);
            }
            for endpoint in profile.endpoints {
                let host = if endpoint.domain.is_empty() {
                    endpoint.ip
                } else {
                    endpoint.domain
                };
                for binding in endpoint.bindings {
                    if output.len() >= 1024 {
                        return Err(Error::TooLarge);
                    }
                    let range = if binding.range.is_empty() {
                        binding.port.to_string()
                    } else {
                        binding.range
                    };
                    let transport = match binding.transport {
                        1 => "UDP",
                        2 => "TCP",
                        _ => return Err(Error::InvalidLink),
                    };
                    let mut node = ServerProfile {
                        protocol: Protocol::Mieru,
                        name: profile.name.clone(),
                        address: host.clone(),
                        username: user.name.clone(),
                        password: user.secret.clone(),
                        ..ServerProfile::default()
                    };
                    if let Some(mux) = &profile.multiplexing {
                        let level = match mux.level {
                            0 => None,
                            1 => Some("MULTIPLEXING_OFF"),
                            2 => Some("MULTIPLEXING_LOW"),
                            3 => Some("MULTIPLEXING_MIDDLE"),
                            4 => Some("MULTIPLEXING_HIGH"),
                            _ => return Err(Error::InvalidLink),
                        };
                        if let Some(level) = level {
                            node.protocol_options
                                .insert("multiplexing".into(), level.into());
                        }
                    }
                    if profile.mtu != 0 {
                        node.protocol_options
                            .insert("mtu".into(), profile.mtu.to_string());
                    }
                    if profile.handshake != 0 {
                        node.protocol_options
                            .insert("handshake-mode".into(), profile.handshake.to_string());
                    }
                    output.push(bind(node, &range, transport)?);
                }
            }
        }
        if output.is_empty() {
            return Err(Error::InvalidLink);
        }
        return Ok(output);
    }
    let url = Url::parse(input).map_err(|_| Error::InvalidLink)?;
    let username = decode(url.username())?;
    let password = decode(url.password().ok_or(Error::InvalidLink)?)?;
    if username.is_empty() || password.is_empty() {
        return Err(Error::InvalidLink);
    }
    let mut node = ServerProfile {
        protocol: Protocol::Mieru,
        address: address(&url)?,
        username,
        password,
        ..ServerProfile::default()
    };
    let mut ports = Vec::new();
    let mut transports = Vec::new();
    for (key, value) in url.query_pairs().into_owned() {
        match key.as_str() {
            "port" => ports.push(value),
            "protocol" => transports.push(value),
            "profile" => {
                node.name = value;
            }
            _ => {
                node.protocol_options.insert(key, value);
            }
        }
    }
    if let Some(name) = url.fragment().filter(|name| !name.is_empty()) {
        node.name = decode(name)?;
    }
    if node.name.is_empty() {
        node.name.clone_from(&node.address);
    }
    if ports.is_empty() {
        ports.push(url.port().ok_or(Error::InvalidLink)?.to_string());
    }
    if transports.is_empty() && ports.len() == 1 {
        transports.push("TCP".into());
    }
    if ports.len() != transports.len() || ports.len() > 1024 {
        return Err(Error::InvalidLink);
    }
    let multiple = ports.len() > 1;
    ports
        .into_iter()
        .zip(transports)
        .map(|(port, transport)| {
            let mut node = ServerProfile {
                id: crate::models::new_id(),
                ..node.clone()
            };
            if multiple {
                node.name = format!("{} · {transport} {port}", node.name);
            }
            bind(node, &port, &transport)
        })
        .collect()
}

fn bind(mut node: ServerProfile, range: &str, transport: &str) -> Result<ServerProfile> {
    let transport = transport.to_ascii_uppercase();
    if !matches!(transport.as_str(), "TCP" | "UDP") || node.address.is_empty() {
        return Err(Error::InvalidLink);
    }
    let (first, last) = range.split_once('-').unwrap_or((range, range));
    let first: u16 = first.parse().map_err(|_| Error::InvalidLink)?;
    let last: u16 = last.parse().map_err(|_| Error::InvalidLink)?;
    if first == 0 || last < first {
        return Err(Error::InvalidLink);
    }
    node.port = first;
    node.protocol_options.insert("transport".into(), transport);
    if last != first {
        node.protocol_options
            .insert("port-range".into(), range.into());
    }
    Ok(node)
}

pub fn export(node: &ServerProfile) -> Result<String> {
    let address = if node.address.contains(':') {
        format!("[{}]", node.address)
    } else {
        node.address.clone()
    };
    let mut url = Url::parse(&format!("mierus://{address}")).map_err(|_| Error::InvalidLink)?;
    url.set_username(&node.username)
        .map_err(|_| Error::InvalidLink)?;
    url.set_password(Some(&node.password))
        .map_err(|_| Error::InvalidLink)?;
    url.set_fragment(Some(&node.name));
    let mut query = url.query_pairs_mut();
    query.append_pair("profile", &node.name);
    query.append_pair(
        "port",
        &node
            .protocol_options
            .get("port-range")
            .cloned()
            .unwrap_or_else(|| node.port.to_string()),
    );
    query.append_pair(
        "protocol",
        node.protocol_options
            .get("transport")
            .map_or("TCP", String::as_str),
    );
    for (key, value) in &node.protocol_options {
        if !matches!(
            key.as_str(),
            "profile" | "port-range" | "port" | "transport" | "protocol"
        ) {
            query.append_pair(key, value);
        }
    }
    drop(query);
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine};

    use super::*;

    #[test]
    fn expands_protobuf_endpoints_and_ranges() {
        let config = Config {
            profiles: vec![Profile {
                name: "Mieru".into(),
                user: Some(User {
                    name: "alice".into(),
                    secret: "test".into(),
                }),
                endpoints: vec![Endpoint {
                    ip: "2001:db8::1".into(),
                    bindings: vec![
                        Binding {
                            port: 443,
                            transport: 2,
                            ..Binding::default()
                        },
                        Binding {
                            range: "8200-8205".into(),
                            transport: 1,
                            ..Binding::default()
                        },
                    ],
                    ..Endpoint::default()
                }],
                ..Profile::default()
            }],
        };
        let body = STANDARD.encode(config.encode_to_vec());
        let nodes = parse(&format!("mieru://{body}"), &body).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].address, "2001:db8::1");
        assert_eq!(nodes[1].protocol_options["port-range"], "8200-8205");
    }

    #[test]
    fn pairs_simple_uri_bindings_in_order() {
        let link = "mierus://alice:test@example.test?profile=Mieru&port=443&protocol=TCP&port=8200-8205&protocol=UDP";
        let nodes = parse(link, &link[9..]).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].port, 443);
        assert_eq!(nodes[1].protocol_options["transport"], "UDP");
    }
}
