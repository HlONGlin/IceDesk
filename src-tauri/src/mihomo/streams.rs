use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};

use futures_util::StreamExt;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{broadcast, RwLock};
use tokio_util::sync::CancellationToken;

use super::api::Controller;

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub source: &'static str,
    pub message: String,
}

#[derive(Clone, Debug)]
pub enum StreamEvent {
    Traffic(Value),
    Log(Vec<LogEntry>),
    Connections {
        port: u16,
        payload: Value,
        visible: bool,
    },
}

pub fn log_entry(level: &str, source: &'static str, message: String) -> LogEntry {
    LogEntry {
        timestamp: chrono::Local::now().to_rfc3339(),
        level: level.into(),
        source,
        message,
    }
}

#[derive(Default)]
pub struct Redactor(Vec<String>);

impl Redactor {
    pub fn from_config(config: &Value) -> Self {
        fn collect(value: &Value, sensitive: bool, out: &mut HashSet<String>) {
            match value {
                Value::String(value) if sensitive && !value.is_empty() => {
                    out.insert(value.clone());
                }
                Value::Object(keys) => {
                    for (key, value) in keys {
                        let lower = key.to_ascii_lowercase();
                        collect(
                            value,
                            sensitive
                                || lower.contains("password")
                                || lower.contains("token")
                                || lower.ends_with("secret")
                                || lower == "uuid"
                                || lower == "private-key"
                                || lower == "authentication"
                                || lower.starts_with("auth")
                                || lower == "psk",
                            out,
                        );
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        collect(item, sensitive, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = HashSet::new();
        collect(config, false, &mut out);
        let mut values: Vec<_> = out.into_iter().collect();
        values.sort_by_key(|value| std::cmp::Reverse(value.len()));
        Self(values)
    }

    pub fn redact(&self, message: &str) -> String {
        static URI: OnceLock<Regex> = OnceLock::new();
        static UUID: OnceLock<Regex> = OnceLock::new();
        static LABEL: OnceLock<Regex> = OnceLock::new();
        let mut original = message.chars().take(2048).collect::<String>();
        // Replace in one scan so an unusually short credential cannot mutate replacement markers.
        if !self.0.is_empty() {
            let mut safe = String::new();
            let mut rest = original.as_str();
            while !rest.is_empty() {
                if let Some(value) = self.0.iter().find(|value| rest.starts_with(value.as_str())) {
                    safe.push_str("[redacted]");
                    rest = &rest[value.len()..];
                } else if let Some(first) = rest.chars().next() {
                    safe.push(first);
                    rest = &rest[first.len_utf8()..];
                }
            }
            original = safe;
        }
        let urls = URI.get_or_init(|| {
            Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s<>'"\x60]+"#).expect("URI regex")
        });
        let uuids = UUID.get_or_init(|| {
            Regex::new(r"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b").expect("UUID regex")
        });
        let labels = LABEL.get_or_init(|| Regex::new(r#"(?i)(?:password|uuid|private[_-]?key|secret|token|authorization)\s*[=:]\s*[^\s,}]+"#).expect("Credential regex"));
        let cleaned = urls.replace_all(&original, "[url]");
        let cleaned = uuids.replace_all(&cleaned, "[redacted]");
        labels.replace_all(&cleaned, "[redacted]").into_owned()
    }
}

pub fn start(
    controller: Controller,
    port: u16,
    cancel: CancellationToken,
    events: broadcast::Sender<StreamEvent>,
    redact: Arc<RwLock<Redactor>>,
    show_connections: Arc<AtomicBool>,
) {
    for endpoint in ["traffic", "logs", "connections"] {
        let controller = controller.clone();
        let cancel = cancel.clone();
        let events = events.clone();
        let redact = redact.clone();
        let show_connections = show_connections.clone();
        tokio::spawn(async move {
            loop {
                let query = match endpoint {
                    "logs" => vec![("level", "debug")],
                    "connections" => vec![("interval", "1000")],
                    _ => vec![],
                };
                let connected = tokio::select! {
                    _ = cancel.cancelled() => return,
                    connected = controller.websocket(endpoint, &query) => connected,
                };
                if let Ok(mut socket) = connected {
                    let mut logs = Vec::new();
                    let mut log_tick = tokio::time::interval(Duration::from_millis(100));
                    // 流量数据和连接数据的节流 - 使用时间戳而不是 Interval
                    let mut last_traffic_emit = std::time::Instant::now();
                    let mut last_connections_emit = std::time::Instant::now();

                    log_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            // 日志刷新 - 100ms 批处理
                            _ = log_tick.tick(), if endpoint == "logs" => {
                                if !logs.is_empty() { let _ = events.send(StreamEvent::Log(std::mem::take(&mut logs))); }
                            }
                            event = socket.next() => {
                                let Some(Ok(message)) = event else { break };
                                if message.is_close() { break; }
                                let Ok(text) = message.to_text() else { continue; };
                                let Ok(payload) = serde_json::from_str::<Value>(text) else { continue; };
                                match endpoint {
                                    "logs" => {
                                        if logs.len() == 200 { continue; }
                                        let level = payload["type"].as_str().filter(|level| matches!(*level, "info" | "debug" | "warning" | "error")).unwrap_or("info");
                                        let message = redact.read().await.redact(payload["payload"].as_str().unwrap_or_default());
                                        logs.push(log_entry(level, "mihomo", message));
                                    }
                                    // 流量数据 - 节流到 10 FPS (100ms)
                                    "traffic" => {
                                        let now = std::time::Instant::now();
                                        if now.duration_since(last_traffic_emit) >= Duration::from_millis(100) {
                                            let _ = events.send(StreamEvent::Traffic(payload));
                                            last_traffic_emit = now;
                                        }
                                    }
                                    // 连接数据 - 副面板可见时 2 FPS (500ms)，隐藏时 1 FPS 仅供后端流量累计
                                    _ => {
                                        let visible = show_connections.load(Ordering::Relaxed);
                                        let min_interval = if visible {
                                            Duration::from_millis(500)
                                        } else {
                                            Duration::from_millis(1000)
                                        };
                                        let now = std::time::Instant::now();
                                        if now.duration_since(last_connections_emit) >= min_interval {
                                            let _ = events.send(StreamEvent::Connections { port, payload, visible });
                                            last_connections_emit = now;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_and_query_parameters_are_removed() {
        let config = serde_json::json!({"proxies":[{"password":"my-password", "private-key":"my-private-key"}],"secret":"my-controller-secret"});
        let log = "my-password my-private-key my-controller-secret 00000000-0000-4000-8000-000000000001 https://example.test/sub?auth=value token=value";
        let safe = Redactor::from_config(&config).redact(log);
        for secret in [
            "my-password",
            "my-private-key",
            "my-controller-secret",
            "00000000",
            "auth=value",
            "token=value",
        ] {
            assert!(!safe.contains(secret));
        }
    }
}
