use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, OnceLock},
    time::Duration,
};

use futures_util::StreamExt;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{broadcast, watch, RwLock};
use tokio_util::sync::CancellationToken;

use crate::models::LogLevel;

use super::api::Controller;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamMode {
    pub ui_visible: bool,
    pub floating_ball_visible: bool,
    pub tray_popup_visible: bool,
    pub show_connections: bool,
    pub track_traffic: bool,
    pub log_level: LogLevel,
}

impl Default for StreamMode {
    fn default() -> Self {
        Self {
            ui_visible: true,
            floating_ball_visible: false,
            tray_popup_visible: false,
            show_connections: false,
            track_traffic: true,
            log_level: LogLevel::Info,
        }
    }
}

impl StreamMode {
    /// Returns `true` when any surface that visualizes live transfer rates
    /// (the main window, floating ball, or tray popup) is currently visible.
    pub fn traffic_visible(self) -> bool {
        self.ui_visible || self.floating_ball_visible || self.tray_popup_visible
    }

    fn log_query(self) -> Option<&'static str> {
        match self.log_level {
            LogLevel::Debug => Some("debug"),
            LogLevel::Info => Some("info"),
            LogLevel::Warning => Some("warning"),
            LogLevel::Error => Some("error"),
            LogLevel::Silent => None,
        }
    }

    fn connections_interval_ms(self) -> Option<&'static str> {
        if self.ui_visible && self.show_connections {
            Some("1000")
        } else if self.track_traffic {
            Some(if self.ui_visible { "2000" } else { "5000" })
        } else {
            None
        }
    }
}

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
pub struct Redactor {
    by_first_byte: HashMap<u8, Vec<String>>,
}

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
        let mut by_first_byte = HashMap::<u8, Vec<String>>::new();
        for value in out {
            if let Some(&first) = value.as_bytes().first() {
                by_first_byte.entry(first).or_default().push(value);
            }
        }
        for bucket in by_first_byte.values_mut() {
            bucket.sort_by_key(|value| std::cmp::Reverse(value.len()));
        }
        Self { by_first_byte }
    }

    pub fn redact(&self, message: &str) -> String {
        static URI: OnceLock<Regex> = OnceLock::new();
        static UUID: OnceLock<Regex> = OnceLock::new();
        static LABEL: OnceLock<Regex> = OnceLock::new();
        let mut original = message.chars().take(2048).collect::<String>();
        // Replace in one scan so an unusually short credential cannot mutate replacement markers.
        if !self.by_first_byte.is_empty() {
            let mut safe = String::with_capacity(original.len());
            let mut rest = original.as_str();
            while !rest.is_empty() {
                let first_byte = rest.as_bytes()[0];
                if let Some(value) = self
                    .by_first_byte
                    .get(&first_byte)
                    .and_then(|bucket| bucket.iter().find(|value| rest.starts_with(value.as_str())))
                {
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
    mode: watch::Receiver<StreamMode>,
) {
    spawn_traffic(controller.clone(), cancel.clone(), events.clone(), mode.clone());
    spawn_logs(controller.clone(), cancel.clone(), events.clone(), redact, mode.clone());
    spawn_connections(controller, port, cancel, events, mode);
}

fn spawn_traffic(
    controller: Controller,
    cancel: CancellationToken,
    events: broadcast::Sender<StreamEvent>,
    mut mode: watch::Receiver<StreamMode>,
) {
    tokio::spawn(async move {
        loop {
            if !mode.borrow_and_update().traffic_visible() {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    changed = mode.changed() => {
                        if changed.is_err() { return; }
                        continue;
                    }
                }
            }
            let connected = tokio::select! {
                _ = cancel.cancelled() => return,
                changed = mode.changed() => {
                    if changed.is_err() { return; }
                    continue;
                }
                connected = controller.websocket("traffic", &[]) => connected,
            };
            if let Ok(mut socket) = connected {
                let mut last_emit = std::time::Instant::now() - Duration::from_secs(1);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        changed = mode.changed() => {
                            if changed.is_err() { return; }
                            if !mode.borrow().traffic_visible() {
                                break;
                            }
                        }
                        event = socket.next() => {
                            let Some(Ok(message)) = event else { break };
                            if message.is_close() { break; }
                            let Ok(text) = message.to_text() else { continue; };
                            let Ok(payload) = serde_json::from_str::<Value>(text) else { continue; };
                            let now = std::time::Instant::now();
                            if now.duration_since(last_emit) >= Duration::from_millis(200) {
                                let _ = events.send(StreamEvent::Traffic(payload));
                                last_emit = now;
                            }
                        }
                    }
                }
            }
            if !mode.borrow().traffic_visible() {
                continue;
            }
            tokio::select! {
                _ = cancel.cancelled() => return,
                changed = mode.changed() => { if changed.is_err() { return; } }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    });
}

fn spawn_logs(
    controller: Controller,
    cancel: CancellationToken,
    events: broadcast::Sender<StreamEvent>,
    redact: Arc<RwLock<Redactor>>,
    mut mode: watch::Receiver<StreamMode>,
) {
    tokio::spawn(async move {
        loop {
            let Some(level_param) = mode.borrow_and_update().log_query() else {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    changed = mode.changed() => {
                        if changed.is_err() { return; }
                        continue;
                    }
                }
            };
            let query = [("level", level_param)];
            let connected = tokio::select! {
                _ = cancel.cancelled() => return,
                changed = mode.changed() => {
                    if changed.is_err() { return; }
                    continue;
                }
                connected = controller.websocket("logs", &query) => connected,
            };
            if let Ok(mut socket) = connected {
                let mut logs = Vec::new();
                let mut flush_deadline: Option<tokio::time::Instant> = None;
                loop {
                    let flush_future = async {
                        match flush_deadline {
                            Some(deadline) => tokio::time::sleep_until(deadline).await,
                            None => std::future::pending().await,
                        }
                    };
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            if !logs.is_empty() {
                                let _ = events.send(StreamEvent::Log(std::mem::take(&mut logs)));
                            }
                            return;
                        }
                        changed = mode.changed() => {
                            if changed.is_err() { return; }
                            if mode.borrow().log_query() != Some(level_param) {
                                if !logs.is_empty() {
                                    let _ = events.send(StreamEvent::Log(std::mem::take(&mut logs)));
                                }
                                break;
                            }
                        }
                        _ = flush_future => {
                            flush_deadline = None;
                            if !logs.is_empty() {
                                let _ = events.send(StreamEvent::Log(std::mem::take(&mut logs)));
                            }
                        }
                        event = socket.next() => {
                            let Some(Ok(message)) = event else { break };
                            if message.is_close() { break; }
                            let Ok(text) = message.to_text() else { continue; };
                            let Ok(payload) = serde_json::from_str::<Value>(text) else { continue; };
                            if logs.len() >= 200 { continue; }
                            let level = payload["type"]
                                .as_str()
                                .filter(|level| matches!(*level, "info" | "debug" | "warning" | "error"))
                                .unwrap_or("info");
                            let message = redact.read().await.redact(payload["payload"].as_str().unwrap_or_default());
                            logs.push(log_entry(level, "mihomo", message));
                            if logs.len() >= 64 {
                                flush_deadline = None;
                                let _ = events.send(StreamEvent::Log(std::mem::take(&mut logs)));
                            } else if flush_deadline.is_none() {
                                flush_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(250));
                            }
                        }
                    }
                }
            }
            if mode.borrow().log_query() != Some(level_param) {
                continue;
            }
            tokio::select! {
                _ = cancel.cancelled() => return,
                changed = mode.changed() => { if changed.is_err() { return; } }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    });
}

fn spawn_connections(
    controller: Controller,
    port: u16,
    cancel: CancellationToken,
    events: broadcast::Sender<StreamEvent>,
    mut mode: watch::Receiver<StreamMode>,
) {
    tokio::spawn(async move {
        loop {
            let Some(interval_param) = mode.borrow_and_update().connections_interval_ms() else {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    changed = mode.changed() => {
                        if changed.is_err() { return; }
                        continue;
                    }
                }
            };
            let query = [("interval", interval_param)];
            let connected = tokio::select! {
                _ = cancel.cancelled() => return,
                changed = mode.changed() => {
                    if changed.is_err() { return; }
                    continue;
                }
                connected = controller.websocket("connections", &query) => connected,
            };
            if let Ok(mut socket) = connected {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        changed = mode.changed() => {
                            if changed.is_err() { return; }
                            if mode.borrow().connections_interval_ms() != Some(interval_param) {
                                break;
                            }
                        }
                        event = socket.next() => {
                            let Some(Ok(message)) = event else { break };
                            if message.is_close() { break; }
                            let Ok(text) = message.to_text() else { continue; };
                            let Ok(payload) = serde_json::from_str::<Value>(text) else { continue; };
                            let current = *mode.borrow();
                            let visible = current.ui_visible && current.show_connections;
                            let _ = events.send(StreamEvent::Connections { port, payload, visible });
                        }
                    }
                }
            }
            if mode.borrow().connections_interval_ms() != Some(interval_param) {
                continue;
            }
            tokio::select! {
                _ = cancel.cancelled() => return,
                changed = mode.changed() => { if changed.is_err() { return; } }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    });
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

    #[test]
    fn stream_mode_scales_intervals_with_visibility() {
        let mut mode = StreamMode::default();
        assert_eq!(mode.connections_interval_ms(), Some("2000"));
        mode.show_connections = true;
        assert_eq!(mode.connections_interval_ms(), Some("1000"));
        mode.ui_visible = false;
        assert_eq!(mode.connections_interval_ms(), Some("5000"));
        mode.track_traffic = false;
        assert_eq!(mode.connections_interval_ms(), None);
        mode.log_level = LogLevel::Silent;
        assert_eq!(mode.log_query(), None);
    }
}
