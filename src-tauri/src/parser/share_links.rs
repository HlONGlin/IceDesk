use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use url::{Host, Url};

use crate::{
    error::{Error, Result},
    models::{Protocol, ServerProfile},
};

pub fn protocol(scheme: &str) -> Option<Protocol> {
    Some(match scheme {
        "vmess" => Protocol::Vmess,
        "vless" => Protocol::Vless,
        "trojan" => Protocol::Trojan,
        "ss" => Protocol::Shadowsocks,
        "ssr" => Protocol::Shadowsocksr,
        "hysteria" | "hy" => Protocol::Hysteria,
        "hysteria2" | "hy2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "wireguard" | "wg" => Protocol::Wireguard,
        "socks" | "socks5" | "socks5h" => Protocol::Socks,
        "http" | "https" => Protocol::Http,
        "mieru" | "mierus" => Protocol::Mieru,
        "anytls" => Protocol::Anytls,
        "sudoku" => Protocol::Sudoku,
        "shadowtls" | "shadow-tls" => Protocol::Shadowtls,
        "snell" => Protocol::Snell,
        "ssh" => Protocol::Ssh,
        "masque" => Protocol::Masque,
        _ => return None,
    })
}

pub fn scheme(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Vmess => "vmess",
        Protocol::Vless => "vless",
        Protocol::Trojan => "trojan",
        Protocol::Shadowsocks => "ss",
        Protocol::Shadowsocksr => "ssr",
        Protocol::Hysteria => "hysteria",
        Protocol::Hysteria2 => "hysteria2",
        Protocol::Tuic => "tuic",
        Protocol::Wireguard => "wireguard",
        Protocol::Socks => "socks5",
        Protocol::Http => "http",
        Protocol::Mieru => "mieru",
        Protocol::Anytls => "anytls",
        Protocol::Sudoku => "sudoku",
        Protocol::Shadowtls => "shadowtls",
        Protocol::Snell => "snell",
        Protocol::Ssh => "ssh",
        Protocol::Masque => "masque",
    }
}

pub fn decode_base64_bytes(input: &str) -> Result<Vec<u8>> {
    let compact: String = input
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(&compact).ok())
        .ok_or(Error::InvalidLink)
}

pub fn decode_base64(input: &str) -> Result<String> {
    String::from_utf8(decode_base64_bytes(input)?).map_err(|_| Error::InvalidLink)
}

pub(super) fn decode(value: &str) -> Result<String> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|decoded| decoded.into_owned())
        .map_err(|_| Error::InvalidLink)
}

pub(super) fn address(url: &Url) -> Result<String> {
    Ok(match url.host().ok_or(Error::InvalidLink)? {
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
        Host::Domain(address) => address.into(),
    })
}

fn value(object: &Value, key: &str) -> String {
    match &object[key] {
        Value::String(string) => string.clone(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

fn vmess_json(body: &str) -> Result<ServerProfile> {
    let object: Value =
        serde_json::from_str(&decode_base64(body)?).map_err(|_| Error::InvalidLink)?;
    let address = value(&object, "add").trim_matches(['[', ']']).to_owned();
    let mut name = value(&object, "ps");
    if name.is_empty() {
        name = address.clone();
    }
    let network = value(&object, "net");
    let security = value(&object, "scy");
    Ok(ServerProfile {
        address,
        name,
        port: value(&object, "port")
            .parse()
            .map_err(|_| Error::InvalidLink)?,
        uuid: value(&object, "id"),
        alter_id: value(&object, "aid").parse().unwrap_or(0),
        security: if security.is_empty() {
            "auto".into()
        } else {
            security
        },
        network: if network.is_empty() {
            "tcp".into()
        } else {
            network
        },
        header_type: value(&object, "type"),
        host: value(&object, "host"),
        path: value(&object, "path"),
        tls: if value(&object, "tls") == "tls" {
            "tls"
        } else {
            "none"
        }
        .into(),
        sni: value(&object, "sni"),
        fingerprint: value(&object, "fp"),
        alpn: value(&object, "alpn"),
        ..ServerProfile::default()
    })
}

fn parse_ss(input: &str) -> Result<ServerProfile> {
    let (body, fragment) = input.split_once('#').unwrap_or((input, ""));
    let (body, query) = body.split_once('?').unwrap_or((body, ""));
    let expanded;
    let body = if body.contains('@') {
        body
    } else {
        expanded = decode_base64(body)?;
        &expanded
    };
    let (credentials, endpoint) = body.rsplit_once('@').ok_or(Error::InvalidLink)?;
    let credentials = decode(credentials)?;
    let credentials = if credentials.contains(':') {
        credentials
    } else {
        decode_base64(&credentials)?
    };
    let (cipher, password) = credentials.split_once(':').ok_or(Error::InvalidLink)?;
    let url = Url::parse(&format!("ss://{endpoint}")).map_err(|_| Error::InvalidLink)?;
    let address = address(&url)?;
    let mut node = ServerProfile {
        name: if fragment.is_empty() {
            address.clone()
        } else {
            decode(fragment)?
        },
        address,
        port: url.port().ok_or(Error::InvalidLink)?,
        protocol: Protocol::Shadowsocks,
        password: password.into(),
        security: cipher.into(),
        ..ServerProfile::default()
    };
    node.protocol_options
        .extend(url::form_urlencoded::parse(query.as_bytes()).into_owned());
    Ok(node)
}

fn parse_ssr(body: &str) -> Result<ServerProfile> {
    let decoded = decode_base64(body)?;
    let (authority, query) = decoded.split_once("/?").unwrap_or((&decoded, ""));
    let fields: Vec<_> = authority.rsplitn(6, ':').collect();
    if fields.len() != 6 {
        return Err(Error::InvalidLink);
    }
    let address = fields[5].trim_matches(['[', ']']).to_owned();
    let mut node = ServerProfile {
        name: address.clone(),
        address,
        port: fields[4].parse().map_err(|_| Error::InvalidLink)?,
        protocol: Protocol::Shadowsocksr,
        security: fields[2].into(),
        password: decode_base64(fields[0])?,
        ..ServerProfile::default()
    };
    node.protocol_options
        .insert("protocol".into(), fields[3].into());
    node.protocol_options
        .insert("obfs".into(), fields[1].into());
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let value = decode_base64(&value)?;
        if key == "remarks" {
            if !value.is_empty() {
                node.name = value;
            }
        } else {
            let key = match key.as_ref() {
                "protoparam" => "protocol-param".into(),
                "obfsparam" => "obfs-param".into(),
                _ => key.into_owned(),
            };
            node.protocol_options.insert(key, value);
        }
    }
    Ok(node)
}

pub(super) fn default_reality_mlkem768(node: &ServerProfile) -> bool {
    // Match the imported Chrome/Vision profile. Older Reality servers can need ML-KEM disabled.
    node.protocol == Protocol::Vless
        && node.tls == "reality"
        && node.flow == "xtls-rprx-vision"
        && matches!(node.network.as_str(), "" | "tcp" | "raw")
        && matches!(node.header_type.as_str(), "" | "none")
        && node.fingerprint == "chrome"
        && !node.public_key.is_empty()
        && !node.short_id.is_empty()
}

fn normalize_list_option(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('[') {
        if let Ok(items) = serde_json::from_str::<Vec<String>>(trimmed) {
            let cleaned: Vec<String> = items
                .into_iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            return if cleaned.is_empty() {
                String::new()
            } else {
                json!(cleaned).to_string()
            };
        }
    }
    let items: Vec<&str> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() {
        String::new()
    } else {
        json!(items).to_string()
    }
}

fn sanitize_authority_userinfo(input: &str) -> std::borrow::Cow<'_, str> {
    let Some((scheme, rest)) = input.split_once("://") else {
        return std::borrow::Cow::Borrowed(input);
    };
    let authority_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return std::borrow::Cow::Borrowed(input);
    };
    let userinfo = &authority[..at_pos];
    if !userinfo.contains('/') {
        return std::borrow::Cow::Borrowed(input);
    }
    let encoded_userinfo = userinfo.replace('/', "%2F");
    std::borrow::Cow::Owned(format!(
        "{scheme}://{encoded_userinfo}{}",
        &rest[at_pos..]
    ))
}

fn parse_authority(input: &str, protocol: Protocol) -> Result<ServerProfile> {
    let normalized = sanitize_authority_userinfo(input);
    let url = Url::parse(&normalized).map_err(|_| Error::InvalidLink)?;
    let address = address(&url)?;
    let user = decode(url.username())?;
    let password = url.password().map(decode).transpose()?;
    let authenticated_http = url.scheme() == "https";
    let mut node = ServerProfile {
        name: url
            .fragment()
            .filter(|name| !name.is_empty())
            .map(decode)
            .transpose()?
            .unwrap_or_else(|| address.clone()),
        protocol,
        address,
        port: url
            .port_or_known_default()
            .or(match protocol {
                Protocol::Socks => Some(1080),
                Protocol::Wireguard => Some(51820),
                Protocol::Hysteria | Protocol::Hysteria2 | Protocol::Trojan | Protocol::Anytls => {
                    Some(443)
                }
                _ => None,
            })
            .ok_or(Error::InvalidLink)?,
        ..ServerProfile::default()
    };
    match protocol {
        Protocol::Vmess | Protocol::Vless => node.uuid = user,
        Protocol::Tuic if password.is_some() => {
            node.uuid = user;
            node.password = password.unwrap_or_default();
        }
        Protocol::Wireguard => {
            if !user.is_empty() {
                node.protocol_options.insert("private-key".into(), user);
            }
        }
        Protocol::Socks | Protocol::Http => {
            if let Some((name, secret)) = password
                .is_none()
                .then(|| decode_base64(&user).ok())
                .flatten()
                .as_deref()
                .and_then(|entry| entry.split_once(':'))
            {
                node.username = name.into();
                node.password = secret.into();
            } else {
                node.username = user;
                node.password = password.unwrap_or_default();
            }
        }
        _ => node.password = password.map_or(user.clone(), |secret| format!("{user}:{secret}")),
    }
    if authenticated_http
        || matches!(
            protocol,
            Protocol::Trojan
                | Protocol::Hysteria
                | Protocol::Hysteria2
                | Protocol::Tuic
                | Protocol::Anytls
        )
    {
        node.tls = "tls".into();
    }
    let mut mlkem768 = None;
    for (key, value) in url.query_pairs().into_owned() {
        if protocol == Protocol::Wireguard {
            match key.to_ascii_lowercase().as_str() {
                "publickey" | "public-key" | "pbk" => {
                    node.public_key = value.replace(' ', "+");
                    continue;
                }
                "private-key" | "privatekey" => {
                    let decoded = value.replace(' ', "+");
                    if !decoded.is_empty() {
                        node.protocol_options.insert("private-key".into(), decoded);
                    }
                    continue;
                }
                "pre-shared-key" | "preshared-key" | "presharedkey" | "psk" => {
                    node.protocol_options
                        .insert("pre-shared-key".into(), value.replace(' ', "+"));
                    continue;
                }
                "address" => {
                    for entry in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let target = if entry.contains(':') { "ipv6" } else { "ip" };
                        node.protocol_options
                            .entry(target.into())
                            .or_insert_with(|| entry.into());
                    }
                    continue;
                }
                "allowedips" | "allowed-ips" => {
                    let normalized = normalize_list_option(&value);
                    if !normalized.is_empty() {
                        node.protocol_options
                            .insert("allowed-ips".into(), normalized);
                    }
                    continue;
                }
                "dns" => {
                    let normalized = normalize_list_option(&value);
                    if !normalized.is_empty() {
                        node.protocol_options.insert("dns".into(), normalized);
                    }
                    continue;
                }
                "keepalive" | "persistent-keepalive" | "persistentkeepalive" => {
                    if !value.trim().is_empty() {
                        node.protocol_options
                            .insert("keepalive".into(), value.trim().into());
                    }
                    continue;
                }
                "mtu" | "reserved" | "ip" | "ipv6" => {
                    if !value.trim().is_empty() {
                        node.protocol_options
                            .insert(key.to_ascii_lowercase(), value.trim().into());
                    }
                    continue;
                }
                _ => {}
            }
        }
        match key.as_str() {
            "type" | "network" if protocol == Protocol::Vless && value == "raw" => {
                node.network = "tcp".into()
            }
            "type" | "network" => node.network = value,
            "security" if protocol == Protocol::Vless || protocol == Protocol::Vmess => {
                node.tls = value
            }
            "security" | "scy" => node.security = value,
            "aid" | "alterId" => node.alter_id = value.parse().map_err(|_| Error::InvalidLink)?,
            "tls" => {
                node.tls = if matches!(value.as_str(), "true" | "1" | "tls") {
                    "tls"
                } else {
                    "none"
                }
                .into()
            }
            "headerType" => node.header_type = value,
            "host" => node.host = value,
            "path" => node.path = value,
            "serviceName" => node.service_name = value,
            "sni" | "peer" | "servername" => node.sni = value,
            "alpn" => node.alpn = value,
            "fp" | "client-fingerprint" | "clientFingerprint" => node.fingerprint = value,
            "pbk" | "publicKey" | "public-key" | "publickey" => {
                node.public_key = value.replace(' ', "+");
            }
            "sid" => node.short_id = value,
            "spx" | "spiderX" => node.spider_x = value,
            "supportX25519Mlkem768" | "support-x25519mlkem768" => {
                mlkem768 = Some(value == "1" || value.eq_ignore_ascii_case("true"));
            }
            "allowInsecure" | "insecure" | "skip-cert-verify" => {
                node.allow_insecure = matches!(value.as_str(), "true" | "1")
            }
            "flow" => node.flow = value,
            "encryption" => node.encryption = value,
            "auth" | "password" if node.password.is_empty() => node.password = value,
            _ => {
                node.protocol_options.insert(key, value);
            }
        }
    }
    node.support_x25519_mlkem768 = mlkem768.unwrap_or_else(|| default_reality_mlkem768(&node));
    Ok(node)
}

pub fn parse(input: &str) -> Result<ServerProfile> {
    let mut nodes = parse_many(input)?;
    if nodes.len() != 1 {
        return Err(Error::InvalidLink);
    }
    nodes.pop().ok_or(Error::InvalidLink)
}

pub fn parse_many(input: &str) -> Result<Vec<ServerProfile>> {
    let input = input.trim();
    let (kind, body) = input.split_once("://").ok_or(Error::InvalidLink)?;
    let protocol = protocol(&kind.to_ascii_lowercase()).ok_or(Error::InvalidLink)?;
    if protocol == Protocol::Mieru {
        return super::mieru::parse(input, body);
    }
    let node = match protocol {
        Protocol::Vmess if !body.contains('@') => vmess_json(body)?,
        Protocol::Shadowsocks => parse_ss(body)?,
        Protocol::Shadowsocksr => parse_ssr(body)?,
        _ => parse_authority(input, protocol)?,
    };
    let has_required_auth = match node.protocol {
        Protocol::Vmess | Protocol::Vless => !node.uuid.is_empty(),
        Protocol::Tuic => !node.password.is_empty(),
        Protocol::Shadowsocks | Protocol::Shadowsocksr => {
            !node.password.is_empty() && !node.security.is_empty()
        }
        Protocol::Trojan | Protocol::Anytls | Protocol::Sudoku | Protocol::Shadowtls | Protocol::Snell => !node.password.is_empty(),
        _ => true,
    };
    if node.address.is_empty() || node.port == 0 || !has_required_auth {
        return Err(Error::InvalidLink);
    }
    Ok(vec![node])
}

fn endpoint(node: &ServerProfile) -> String {
    let host = node.address.trim_matches(['[', ']']);
    if host.contains(':') {
        format!("[{host}]:{}", node.port)
    } else {
        format!("{host}:{}", node.port)
    }
}

pub fn export(node: &ServerProfile) -> Result<String> {
    if node.composition.is_some() || node.custom_raw_yaml.is_some() {
        return Err(Error::InvalidLink);
    }
    if node.protocol == Protocol::Mieru {
        return super::mieru::export(node);
    }
    if node.protocol == Protocol::Vmess {
        let object = json!({"v":"2", "ps":node.name, "add":node.address, "port":node.port.to_string(),
            "id":node.uuid, "aid":node.alter_id.to_string(), "scy":node.security, "net":node.network,
            "type":node.header_type, "host":node.host, "path":node.path, "tls":if node.tls == "tls" { "tls" } else { "" },
            "sni":node.sni, "fp":node.fingerprint, "alpn":node.alpn});
        return Ok(format!(
            "vmess://{}",
            STANDARD.encode(serde_json::to_vec(&object)?)
        ));
    }
    if node.protocol == Protocol::Shadowsocksr {
        let protocol = node
            .protocol_options
            .get("protocol")
            .map(String::as_str)
            .unwrap_or("origin");
        let obfs = node
            .protocol_options
            .get("obfs")
            .map(String::as_str)
            .unwrap_or("plain");
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("remarks", &URL_SAFE_NO_PAD.encode(&node.name));
        for (key, value) in &node.protocol_options {
            let key = match key.as_str() {
                "protocol" | "obfs" => continue,
                "protocol-param" => "protoparam",
                "obfs-param" => "obfsparam",
                key => key,
            };
            query.append_pair(key, &URL_SAFE_NO_PAD.encode(value));
        }
        let payload = format!(
            "{}:{protocol}:{}:{obfs}:{}/?{}",
            endpoint(node),
            node.security,
            URL_SAFE_NO_PAD.encode(&node.password),
            query.finish()
        );
        return Ok(format!("ssr://{}", URL_SAFE_NO_PAD.encode(payload)));
    }
    let scheme = if node.protocol == Protocol::Http && node.tls == "tls" {
        "https"
    } else {
        scheme(node.protocol)
    };
    let mut url =
        Url::parse(&format!("{scheme}://{}", endpoint(node))).map_err(|_| Error::InvalidLink)?;
    let (username, password) = match node.protocol {
        Protocol::Shadowsocks => (
            URL_SAFE_NO_PAD.encode(format!("{}:{}", node.security, node.password)),
            None,
        ),
        Protocol::Vless => (node.uuid.clone(), None),
        Protocol::Wireguard => (
            node.protocol_options
                .get("private-key")
                .cloned()
                .unwrap_or_default(),
            None,
        ),
        Protocol::Tuic if !node.uuid.is_empty() => {
            (node.uuid.clone(), Some(node.password.as_str()))
        }
        Protocol::Http | Protocol::Socks | Protocol::Mieru => (
            node.username.clone(),
            (!node.password.is_empty()).then_some(node.password.as_str()),
        ),
        _ => (node.password.clone(), None),
    };
    url.set_username(&username)
        .map_err(|_| Error::InvalidLink)?;
    url.set_password(password).map_err(|_| Error::InvalidLink)?;
    url.set_fragment(Some(&node.name));
    let mut query = url.query_pairs_mut();
    for (key, value) in &node.protocol_options {
        if node.protocol != Protocol::Wireguard || key != "private-key" {
            query.append_pair(key, value);
        }
    }
    for (key, value, default) in [
        ("type", node.network.as_str(), "tcp"),
        ("headerType", &node.header_type, "none"),
        ("host", &node.host, ""),
        ("path", &node.path, ""),
        ("serviceName", &node.service_name, ""),
        ("sni", &node.sni, ""),
        ("alpn", &node.alpn, ""),
        ("fp", &node.fingerprint, ""),
        ("pbk", &node.public_key, ""),
        ("sid", &node.short_id, ""),
        ("spx", &node.spider_x, ""),
        ("flow", &node.flow, ""),
        ("encryption", &node.encryption, "none"),
    ] {
        if !value.is_empty() && value != default {
            query.append_pair(key, value);
        }
    }
    if node.protocol == Protocol::Vless {
        query.append_pair("security", &node.tls);
    }
    if node.protocol == Protocol::Socks && node.tls == "tls" {
        query.append_pair("tls", "1");
    }
    if node.allow_insecure {
        query.append_pair("insecure", "1");
    }
    if node.support_x25519_mlkem768 {
        query.append_pair("supportX25519Mlkem768", "1");
    } else if default_reality_mlkem768(node) {
        query.append_pair("supportX25519Mlkem768", "0");
    }
    drop(query);
    if url.query() == Some("") {
        url.set_query(None);
    }
    Ok(url.into())
}
