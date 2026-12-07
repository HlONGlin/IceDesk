use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, StreamExt};
use reqwest::{Client, Method};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue},
    MaybeTlsStream, WebSocketStream,
};
use url::Url;

use crate::error::{Error, Result};

// Wintun alone can wait 15 seconds for the Windows interface to appear.
pub(super) const TUN_APPLY_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Clone)]
pub struct Controller {
    client: Client,
    port: u16,
    secret: Arc<str>,
}

impl Controller {
    pub fn new(port: u16, secret: Arc<str>) -> Result<Self> {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| Error::CoreUnavailable)?;
        Ok(Self {
            client,
            port,
            secret,
        })
    }

    fn url(&self, scheme: &str, segments: &[&str]) -> Result<Url> {
        let mut url = Url::parse(&format!("{scheme}://127.0.0.1:{}/", self.port))
            .map_err(|_| Error::CoreUnavailable)?;
        url.path_segments_mut()
            .map_err(|_| Error::CoreUnavailable)?
            .pop_if_empty()
            .extend(segments);
        Ok(url)
    }

    pub async fn json<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T> {
        self.client
            .get(self.url("http", segments)?)
            .bearer_auth(&self.secret)
            .query(query)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| Error::CoreUnavailable)?
            .json()
            .await
            .map_err(|_| Error::CoreUnavailable)
    }

    pub async fn change(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        payload: Option<&Value>,
    ) -> Result<()> {
        let mut request = self
            .client
            .request(method, self.url("http", segments)?)
            .bearer_auth(&self.secret)
            .query(query);
        if let Some(payload) = payload {
            request = request.json(payload);
        }
        request
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| Error::CoreUnavailable)?;
        Ok(())
    }

    pub async fn version(&self) -> Result<String> {
        let data: Value = self.json(&["version"], &[]).await?;
        data["version"]
            .as_str()
            .map(str::to_owned)
            .ok_or(Error::CoreUnavailable)
    }

    pub async fn select_proxy(&self, group: &str, name: &str) -> Result<()> {
        self.client
            .put(self.url("http", &["proxies", group])?)
            .bearer_auth(&self.secret)
            .timeout(Duration::from_secs(5))
            .json(&json!({"name": name}))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| Error::CoreUnavailable)?;
        Ok(())
    }

    pub async fn close_all_connections(&self) -> Result<()> {
        self.client
            .delete(self.url("http", &["connections"])?)
            .bearer_auth(&self.secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| Error::CoreUnavailable)?;
        Ok(())
    }

    pub async fn close_proxy_connections(&self, group_filter: Option<&str>) -> Result<()> {
        let groups: Vec<&str> = group_filter.into_iter().collect();
        self.close_matching_connections(&groups).await
    }

    pub async fn close_matching_connections(&self, groups: &[&str]) -> Result<()> {
        let snapshot: Value = self
            .client
            .get(self.url("http", &["connections"])?)
            .bearer_auth(&self.secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| Error::CoreUnavailable)?
            .json()
            .await
            .map_err(|_| Error::CoreUnavailable)?;
        let ids: Vec<String> = snapshot["connections"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|conn| connection_uses_proxy(conn, groups))
            .filter_map(|conn| conn["id"].as_str().map(str::to_owned))
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        stream::iter(ids.into_iter().map(|id| async move {
            if let Ok(url) = self.url("http", &["connections", &id]) {
                let _ = self
                    .client
                    .delete(url)
                    .bearer_auth(&self.secret)
                    .timeout(Duration::from_millis(1500))
                    .send()
                    .await;
            }
        }))
        .buffer_unordered(16)
        .collect::<Vec<()>>()
        .await;
        Ok(())
    }

    pub async fn reload(&self, path: &std::path::Path, switching_tun: bool) -> Result<()> {
        let mut request = self
            .client
            .put(self.url("http", &["configs"])?)
            .bearer_auth(&self.secret)
            .query(&[("force", "true")])
            .json(&json!({"path": path}));
        if switching_tun {
            request = request.timeout(TUN_APPLY_TIMEOUT);
        }
        request
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| Error::CoreUnavailable)?;
        Ok(())
    }

    pub async fn verify_tun(&self, enabled: bool) -> Result<()> {
        let config: Value = self.json(&["configs"], &[]).await?;
        if config["tun"]["enable"].as_bool() == Some(enabled) {
            Ok(())
        } else {
            Err(Error::TunApplyFailed)
        }
    }

    pub(super) async fn patch_tun(&self, enabled: bool) -> Result<bool> {
        let response = self
            .client
            .patch(self.url("http", &["configs"])?)
            .bearer_auth(&self.secret)
            .timeout(TUN_APPLY_TIMEOUT)
            .json(&json!({"tun": {"enable": enabled}}))
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    Error::TunStartupTimeout
                } else {
                    Error::CoreUnavailable
                }
            })?;
        match response.status() {
            reqwest::StatusCode::NOT_FOUND
            | reqwest::StatusCode::METHOD_NOT_ALLOWED
            | reqwest::StatusCode::NOT_IMPLEMENTED => Ok(false),
            status if status.is_success() => Ok(true),
            _ => Err(Error::CoreUnavailable),
        }
    }

    pub async fn refresh_geo(&self) -> Result<()> {
        self.client
            .post(self.url("http", &["configs", "geo"])?)
            .bearer_auth(&self.secret)
            .timeout(Duration::from_secs(120))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| Error::Network)?;
        Ok(())
    }

    pub async fn websocket(
        &self,
        segment: &str,
        query: &[(&str, &str)],
    ) -> Result<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>> {
        let mut url = self.url("ws", &[segment])?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|_| Error::CoreUnavailable)?;
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", self.secret))
                .map_err(|_| Error::CoreUnavailable)?,
        );
        connect_async(request)
            .await
            .map(|(stream, _)| stream)
            .map_err(|_| Error::CoreUnavailable)
    }
}

fn connection_uses_proxy(connection: &Value, groups: &[&str]) -> bool {
    let Some(chains) = connection["chains"].as_array() else {
        return false;
    };
    if !groups.is_empty() {
        return chains
            .iter()
            .any(|entry| entry.as_str().is_some_and(|name| groups.contains(&name)));
    }
    chains.iter().any(|entry| {
        entry.as_str().is_some_and(|name| {
            !matches!(
                name,
                "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::connection_uses_proxy;
    use serde_json::json;

    #[test]
    fn connection_filter_targets_proxy_chains_and_preserves_direct() {
        let direct = json!({ "id": "1", "chains": ["DIRECT"] });
        let proxy = json!({ "id": "2", "chains": ["Node 1", "PROXY"] });
        let global = json!({ "id": "3", "chains": ["Node 2", "PROXY", "GLOBAL"] });
        let rule_node = json!({ "id": "4", "chains": ["Node 1"] });

        assert!(!connection_uses_proxy(&direct, &[]));
        assert!(connection_uses_proxy(&proxy, &[]));
        assert!(connection_uses_proxy(&global, &[]));
        assert!(connection_uses_proxy(&rule_node, &[]));

        assert!(!connection_uses_proxy(&direct, &["PROXY"]));
        assert!(connection_uses_proxy(&proxy, &["PROXY"]));
        assert!(connection_uses_proxy(&global, &["GLOBAL"]));
        assert!(!connection_uses_proxy(&proxy, &["GLOBAL"]));

        assert!(connection_uses_proxy(&proxy, &["PROXY", "GLOBAL"]));
        assert!(connection_uses_proxy(&global, &["PROXY", "GLOBAL"]));
        assert!(!connection_uses_proxy(&rule_node, &["PROXY", "GLOBAL"]));
        assert!(!connection_uses_proxy(&direct, &["PROXY", "GLOBAL"]));
    }
}
