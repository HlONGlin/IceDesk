use std::collections::HashMap;

use serde_json::{json, Value};

use crate::state::AppState;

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
    pub async fn record(&mut self, state: &AppState, payload: &Value) -> bool {
        let Ok(status) = state.runtime().await else {
            return false;
        };
        if self.core_port != status.controller_port {
            self.previous.clear();
            self.core_port = status.controller_port;
        }
        let mut active = HashMap::new();
        let mut direct = (0u64, 0u64);
        let mut proxy = (0u64, 0u64);
        let owners = state.core.proxy_owners().await;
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
                            .find_map(|name| owners.get(name).cloned())
                    })
                    .or_else(|| status.active_server_id.clone())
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
        let mut changed = false;
        if !node_totals.is_empty()
            && state
                .database
                .app_settings()
                .is_ok_and(|settings| settings.show_traffic_stats)
        {
            let date = chrono::Local::now().date_naive();
            for (id, (up, down)) in node_totals {
                changed |= state.database.record_traffic(&id, date, up, down).is_ok();
            }
        }
        changed
    }

    pub fn rates(&self, payload: &Value) -> Value {
        let up = payload["up"].as_u64().unwrap_or_default();
        let down = payload["down"].as_u64().unwrap_or_default();
        json!({ "proxyUp":up.saturating_sub(self.direct.0.min(up)), "proxyDown":down.saturating_sub(self.direct.1.min(down)),
            "directUp":self.direct.0.min(up),"directDown":self.direct.1.min(down),"sessionUp":self.session.0,"sessionDown":self.session.1 })
    }
}
