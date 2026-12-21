use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use serde::Serialize;
use url::{Origin, Url};

use crate::{
    error::{Error, Result},
    models::{ServerProfile, Subscription},
    parser::{self, MAX_IMPORT_BYTES},
    storage::db::Snapshot,
};

#[derive(Default, Debug, Eq, PartialEq)]
struct UserInfo {
    upload: u64,
    download: u64,
    total: Option<u64>,
    expire: Option<u64>,
}

fn user_info(header: &str) -> UserInfo {
    let mut info = UserInfo::default();
    for (key, value) in header
        .split(';')
        .filter_map(|entry| entry.trim().split_once('='))
    {
        let Ok(value) = value.trim().parse::<u64>() else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => info.upload = value,
            "download" => info.download = value,
            "total" => info.total = Some(value),
            "expire" if value > 0 => info.expire = Some(value),
            _ => {}
        }
    }
    info
}

#[derive(Clone)]
pub struct Channel {
    pub endpoint: String,
    pub credentials: Option<(String, String)>,
}

pub fn http_port(snapshot: &Snapshot) -> Option<u16> {
    let app = &snapshot.app_settings;
    if snapshot.desktop_settings.mixed_port_enabled && (app.socks_enabled || app.http_enabled) {
        Some(app.socks_port)
    } else if app.http_enabled {
        Some(app.http_port)
    } else {
        None
    }
}

pub fn channel(snapshot: &Snapshot) -> Result<Channel> {
    let app = &snapshot.app_settings;
    let endpoint = if let Some(port) = http_port(snapshot) {
        format!("http://127.0.0.1:{port}")
    } else if app.socks_enabled {
        format!("socks5h://127.0.0.1:{}", app.socks_port)
    } else {
        return Err(Error::CoreUnavailable);
    };
    let credentials = if app.socks_username.is_empty() || app.socks_password.is_empty() {
        None
    } else {
        Some((app.socks_username.clone(), app.socks_password.clone()))
    };
    Ok(Channel {
        endpoint,
        credentials,
    })
}

pub fn client(
    proxy: Option<&Channel>,
    allow_http: bool,
    timeout: Duration,
) -> Result<reqwest::Client> {
    client_for_origin(proxy, allow_http, timeout, None)
}

fn client_for_origin(
    proxy: Option<&Channel>,
    allow_http: bool,
    timeout: Duration,
    origin: Option<Origin>,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .referer(false)
        .connect_timeout(timeout)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if origin
                .as_ref()
                .is_some_and(|origin| *origin != attempt.url().origin())
            {
                attempt.error("Cross-origin subscription redirect with custom headers")
            } else if attempt.previous().len() >= 5
                || (attempt.url().scheme() != "https"
                    && !(allow_http && attempt.url().scheme() == "http"))
            {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }));
    if let Some(channel) = proxy {
        let mut proxy = reqwest::Proxy::all(&channel.endpoint).map_err(|_| Error::Network)?;
        if let Some((username, password)) = &channel.credentials {
            proxy = proxy.basic_auth(username, password);
        }
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(|_| Error::Network)
}

pub fn validated_url(input: &str, allow_http: bool) -> Result<Url> {
    let url = Url::parse(input).map_err(|_| Error::InvalidData)?;
    if url.host().is_none() || !(url.scheme() == "https" || allow_http && url.scheme() == "http") {
        return Err(Error::InvalidData);
    }
    Ok(url)
}

pub fn validate(sub: &Subscription, allow_http: bool) -> Result<()> {
    validated_url(&sub.url, allow_http)?;
    filters(sub)?;
    request_headers(sub)?;
    if sub.update_interval_hours > 720 {
        return Err(Error::InvalidData);
    }
    Ok(())
}

fn request_headers(sub: &Subscription) -> Result<HeaderMap> {
    const INVALID: Error = Error::Mapping("Invalid custom subscription headers");
    let text = sub.request_headers.as_deref().unwrap_or_default();
    if text.len() > 8192 {
        return Err(Error::TooLarge);
    }
    let mut headers = HeaderMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (name, value) = line.split_once(':').ok_or(INVALID)?;
        let name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| INVALID)?;
        if headers.contains_key(&name)
            || matches!(
                name.as_str(),
                "user-agent"
                    | "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "upgrade"
                    | "te"
                    | "trailer"
                    | "keep-alive"
            )
        {
            return Err(INVALID);
        }
        let mut value =
            HeaderValue::from_str(value.trim_matches([' ', '\t'])).map_err(|_| INVALID)?;
        value.set_sensitive(true);
        headers.insert(name, value);
    }
    Ok(headers)
}

fn filters(sub: &Subscription) -> Result<(Option<Regex>, Option<Regex>)> {
    let pattern = |text: Option<&str>| -> Result<Option<Regex>> {
        text.map(str::trim)
            .filter(|text| !text.is_empty())
            .map(|text| {
                Regex::new(text).map_err(|_| {
                    Error::Mapping("The subscription filter is not a valid regular expression")
                })
            })
            .transpose()
    };
    Ok((
        pattern(sub.include_filter.as_deref())?,
        pattern(sub.exclude_filter.as_deref())?,
    ))
}

pub async fn bounded_response(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(Error::TooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Network)? {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(Error::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub async fn fetch(
    mut subscription: Subscription,
    channel: Option<&Channel>,
    allow_http: bool,
) -> Result<(Subscription, Vec<ServerProfile>)> {
    let (include, exclude) = filters(&subscription)?;
    let url = validated_url(&subscription.url, allow_http)?;
    let headers = request_headers(&subscription)?;
    let origin = (!headers.is_empty()).then(|| url.origin());
    let client = client_for_origin(channel, allow_http, Duration::from_secs(30), origin)?;
    let response = client
        .get(url)
        .headers(headers)
        .header(
            USER_AGENT,
            subscription
                .user_agent
                .as_deref()
                .filter(|agent| !agent.trim().is_empty())
                .unwrap_or("clash.meta/1.19 IceDesk/0.1"),
        )
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| Error::Network)?;
    let info = user_info(
        response
            .headers()
            .get("subscription-userinfo")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default(),
    );
    let data = bounded_response(response, MAX_IMPORT_BYTES).await?;
    let text = String::from_utf8(data).map_err(|_| Error::InvalidData)?;
    let mut nodes = parser::parse_text(&text)?.nodes;
    if nodes.is_empty() {
        return Err(Error::NoNodes);
    }
    nodes.retain(|node| {
        include
            .as_ref()
            .is_none_or(|pattern| pattern.is_match(&node.name))
            && exclude
                .as_ref()
                .is_none_or(|pattern| !pattern.is_match(&node.name))
    });
    subscription.downloaded_config_bytes = text.len() as u64;
    subscription.updated_at = chrono::Utc::now().timestamp_millis().max(0) as u64;
    subscription.upload_bytes = info.upload;
    subscription.download_bytes = info.download;
    subscription.total_bytes = info.total;
    subscription.expire_at = info.expire;
    Ok((subscription, nodes))
}

pub fn replace(
    snapshot: &mut Snapshot,
    previous: &Subscription,
    updated: Subscription,
    nodes: Vec<ServerProfile>,
) -> Result<()> {
    let Some(target) = snapshot
        .store
        .subscriptions
        .iter_mut()
        .find(|sub| sub.id == previous.id)
    else {
        return Err(Error::NotFound);
    };
    if target != previous {
        return Err(Error::Busy);
    }
    let mut known = HashMap::new();
    let mut seen = HashSet::new();
    let mut active_removed = None;
    snapshot.store.servers.retain(|node| {
        if node.subscription_id.as_deref() != Some(&previous.id) {
            return true;
        }
        if node.manually_added {
            seen.insert(parser::identity(node));
            return true;
        }
        if snapshot.store.selected_id.as_ref() == Some(&node.id) {
            active_removed = Some(node.clone());
        }
        known.insert(parser::identity(node), node.clone());
        false
    });
    for mut node in nodes {
        let identity = parser::identity(&node);
        if !seen.insert(identity.clone()) {
            continue;
        }
        if let Some(old) = known.remove(&identity) {
            node.id = old.id;
            node.latency_ms = old.latency_ms;
            node.udp_latency_ms = old.udp_latency_ms;
            node.last_latency_kind = old.last_latency_kind;
            node.speed_mbps = old.speed_mbps;
            node.exit_ip_info = old.exit_ip_info;
            node.upload_bytes = old.upload_bytes;
            node.download_bytes = old.download_bytes;
        }
        node.subscription_id = Some(previous.id.clone());
        snapshot.store.servers.push(node);
    }
    if let Some(active) = active_removed {
        if !snapshot
            .store
            .servers
            .iter()
            .any(|node| node.id == active.id)
        {
            snapshot.store.servers.push(ServerProfile {
                manually_added: true,
                ..active
            });
        }
    }
    *target = updated;
    crate::commands::app_lock::sanitize_app_lock_outbound_targets(snapshot);
    Ok(())
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub completed: usize,
    pub total: usize,
    pub failed: usize,
    pub done: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[test]
    fn custom_headers_reject_invalid_names_values_and_duplicates() {
        for headers in [
            "Bad Name: hidden",
            "X-Test: x\ry",
            "X-Test: a\nx-test: b",
            "User-Agent: custom",
            "Host: other.test",
        ] {
            let sub = Subscription {
                request_headers: Some(headers.into()),
                ..Subscription::default()
            };
            assert!(request_headers(&sub).is_err());
        }
    }

    #[tokio::test]
    async fn custom_headers_reach_the_subscription_but_block_cross_origin_redirects() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let other_address = other.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            for path in ["/sub", "/redirect"] {
                let (socket, _) = origin.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut lines = String::new();
                while socket.read_line(&mut lines).await.unwrap() > 2 {}
                let request = lines.to_ascii_lowercase();
                assert!(request.starts_with(&format!("get {path} http/1.1\r\n")));
                assert!(request.contains("\r\nx-subscription-token: test-token\r\n"));
                assert!(request.contains("\r\nuser-agent: test-agent\r\n"));
                let reply = if path == "/sub" {
                    let body = "socks5://example.test:1080";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    format!("HTTP/1.1 302 Found\r\nLocation: http://{other_address}/sub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                };
                socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let mut sub = Subscription {
            url: format!("http://{address}/sub"),
            request_headers: Some("X-Subscription-Token: test-token".into()),
            user_agent: Some("Test-Agent".into()),
            ..Subscription::default()
        };
        assert_eq!(fetch(sub.clone(), None, true).await.unwrap().1.len(), 1);
        sub.url = format!("http://{address}/redirect");
        assert!(matches!(fetch(sub, None, true).await, Err(Error::Network)));
        fixture.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), other.accept())
                .await
                .is_err()
        );
    }

    #[test]
    fn parses_quota_fields_without_using_unknown_values() {
        assert_eq!(
            user_info("upload=10; download=20; total=999; expire=100; unused=5"),
            UserInfo {
                upload: 10,
                download: 20,
                total: Some(999),
                expire: Some(100)
            }
        );
    }

    #[test]
    fn replaces_remote_nodes_and_keeps_manual_and_active_nodes() {
        let mut snapshot = Snapshot::default();
        let sub = Subscription {
            name: "Subscription".into(),
            url: "https://example.test/sub".into(),
            ..Subscription::default()
        };
        snapshot.store.subscriptions.push(sub.clone());
        let mut remote = parser::share_links::parse("socks://old.example.test:1080").unwrap();
        remote.subscription_id = Some(sub.id.clone());
        let mut manual = parser::share_links::parse("socks://manual.example.test:1080").unwrap();
        manual.subscription_id = Some(sub.id.clone());
        manual.manually_added = true;
        let new = parser::share_links::parse("socks://new.example.test:1080").unwrap();
        snapshot.store.selected_id = Some(remote.id.clone());
        snapshot.store.servers.extend([remote.clone(), manual]);
        replace(&mut snapshot, &sub, sub.clone(), vec![new]).unwrap();
        assert_eq!(snapshot.store.servers.len(), 3);
        assert!(snapshot
            .store
            .servers
            .iter()
            .any(|node| node.id == remote.id && node.manually_added));
    }
}
