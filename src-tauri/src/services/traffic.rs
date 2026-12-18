use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use chrono::NaiveDate;
use serde_json::{json, Value};

use crate::{
    state::AppState,
    storage::db::{Database, NodeTraffic},
};

const DB_FLUSH_INTERVAL: Duration = Duration::from_secs(30);
const DB_FLUSH_ENTRIES: usize = 64;

pub type TrafficDayEntry = (String, u64, u64);
pub type TrafficDayBatch = (NaiveDate, Vec<TrafficDayEntry>);

pub struct PendingTraffic {
    entries: HashMap<(NaiveDate, String), (u64, u64)>,
    last_flush: Instant,
}

impl Default for PendingTraffic {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            last_flush: Instant::now(),
        }
    }
}

impl PendingTraffic {
    pub fn add(&mut self, day: NaiveDate, deltas: HashMap<String, (u64, u64)>) {
        for (id, (up, down)) in deltas {
            if up == 0 && down == 0 {
                continue;
            }
            let total = self.entries.entry((day, id)).or_default();
            total.0 = total.0.saturating_add(up);
            total.1 = total.1.saturating_add(down);
        }
    }

    pub fn should_flush(&self) -> bool {
        !self.entries.is_empty()
            && (self.entries.len() >= DB_FLUSH_ENTRIES
                || self.last_flush.elapsed() >= DB_FLUSH_INTERVAL)
    }

    pub fn take_flush_batch(&mut self) -> HashMap<NaiveDate, Vec<TrafficDayEntry>> {
        let mut grouped = HashMap::<NaiveDate, Vec<TrafficDayEntry>>::new();
        for ((day, id), (up, down)) in self.entries.drain() {
            grouped.entry(day).or_default().push((id, up, down));
        }
        self.last_flush = Instant::now();
        grouped
    }

    pub fn restore_failed(&mut self, failed: Vec<TrafficDayBatch>) {
        for (day, batch) in failed {
            for (id, up, down) in batch {
                let total = self.entries.entry((day, id)).or_default();
                total.0 = total.0.saturating_add(up);
                total.1 = total.1.saturating_add(down);
            }
        }
    }

    pub fn flush(&mut self, database: &Database) {
        if self.entries.is_empty() {
            return;
        }
        let by_day = self.take_flush_batch();
        let failed = flush_batches_to_db(database, by_day);
        self.restore_failed(failed);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.last_flush = Instant::now();
    }

    pub fn merge_into(&self, today: NaiveDate, totals: &mut HashMap<String, NodeTraffic>) {
        for ((day, id), &(up, down)) in &self.entries {
            let item = totals.entry(id.clone()).or_default();
            item.upload_bytes = item.upload_bytes.saturating_add(up);
            item.download_bytes = item.download_bytes.saturating_add(down);
            if *day == today {
                item.today_upload_bytes = item.today_upload_bytes.saturating_add(up);
                item.today_download_bytes = item.today_download_bytes.saturating_add(down);
            }
        }
    }
}

#[derive(Default)]
pub struct Tracker {
    previous: HashMap<String, Connection>,
    core_port: Option<u16>,
    direct: (u64, u64),
    proxy: (u64, u64),
    session: (u64, u64),
}

struct Connection {
    up: u64,
    down: u64,
    owner: Option<String>,
}

impl Tracker {
    pub fn record(&mut self, state: &AppState, port: u16, payload: &Value) -> bool {
        let Some(context) = state.core.traffic_context(port) else {
            return false;
        };
        if self.core_port != Some(port) {
            self.previous.clear();
            self.core_port = Some(port);
        }
        let mut active = HashMap::new();
        let mut direct = (0u64, 0u64);
        let mut proxy = (0u64, 0u64);
        let mut node_totals = HashMap::<String, (u64, u64)>::new();
        for connection in payload["connections"].as_array().into_iter().flatten() {
            let Some(id) = connection["id"].as_str() else {
                continue;
            };
            let up = connection["upload"].as_u64().unwrap_or_default();
            let down = connection["download"].as_u64().unwrap_or_default();
            let previous = self.previous.get(id);
            let delta_up = up.saturating_sub(previous.map_or(0, |value| value.up));
            let delta_down = down.saturating_sub(previous.map_or(0, |value| value.down));
            let chain = connection["chains"].as_array();
            let direct_connection =
                chain.is_some_and(|chain| chain.first().is_some_and(|exit| exit == "DIRECT"));
            let owner = if direct_connection {
                None
            } else {
                previous
                    .and_then(|value| value.owner.clone())
                    .or_else(|| {
                        chain
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .find_map(|name| context.owners.get(name).cloned())
                    })
                    .or_else(|| context.active_id.clone())
            };
            let target = if direct_connection {
                &mut direct
            } else {
                &mut proxy
            };
            target.0 = target.0.saturating_add(delta_up);
            target.1 = target.1.saturating_add(delta_down);
            if let Some(owner) = owner.as_ref().filter(|_| delta_up > 0 || delta_down > 0) {
                let total = node_totals.entry(owner.clone()).or_default();
                total.0 = total.0.saturating_add(delta_up);
                total.1 = total.1.saturating_add(delta_down);
            }
            active.insert(id.to_owned(), Connection { up, down, owner });
        }
        self.previous = active;
        self.direct = direct;
        self.proxy = proxy;
        self.session = (
            payload["uploadTotal"].as_u64().unwrap_or_default(),
            payload["downloadTotal"].as_u64().unwrap_or_default(),
        );
        if node_totals.is_empty() || !state.database.show_traffic_stats() {
            return false;
        }
        let flush_batch = if let Ok(mut pending) = state.pending_traffic.lock() {
            pending.add(chrono::Local::now().date_naive(), node_totals);
            if pending.should_flush() {
                Some(pending.take_flush_batch())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(by_day) = flush_batch {
            let database = state.database.clone();
            let pending = state.pending_traffic.clone();
            tokio::task::spawn_blocking(move || {
                let failed = flush_batches_to_db(&database, by_day);
                if !failed.is_empty() {
                    if let Ok(mut pending) = pending.lock() {
                        pending.restore_failed(failed);
                    }
                }
            });
        }
        true
    }

    pub fn rates(&self, payload: &Value) -> Value {
        let up = payload["up"].as_u64().unwrap_or_default();
        let down = payload["down"].as_u64().unwrap_or_default();
        json!({ "proxyUp":up.saturating_sub(self.direct.0.min(up)), "proxyDown":down.saturating_sub(self.direct.1.min(down)),
            "directUp":self.direct.0.min(up),"directDown":self.direct.1.min(down),"sessionUp":self.session.0,"sessionDown":self.session.1 })
    }
}

pub fn flush_batches_to_db(
    database: &Database,
    by_day: HashMap<NaiveDate, Vec<TrafficDayEntry>>,
) -> Vec<TrafficDayBatch> {
    let mut failed = Vec::new();
    for (day, batch) in by_day {
        if database
            .record_traffic(
                day,
                batch.iter().map(|(id, up, down)| (id.as_str(), *up, *down)),
            )
            .is_err()
        {
            failed.push((day, batch));
        }
    }
    failed
}
