use serde_json::{Map, Value};
use std::collections::HashSet;
use tauri::{AppHandle, State};

use crate::{
    error::{Error, Result},
    models::{new_id, ServerProfile, ServerStore},
    parser,
    state::AppState,
    storage::db::Snapshot,
};

pub(crate) fn assign_group(
    store: &ServerStore,
    node: &mut ServerProfile,
    group_id: Option<&str>,
) -> Result<()> {
    node.subscription_id = None;
    node.group_id = None;
    if let Some(id) = group_id.filter(|id| !id.is_empty()) {
        if store.subscriptions.iter().any(|sub| sub.id == id) {
            node.subscription_id = Some(id.into());
            node.manually_added = true;
        } else if store.local_groups.iter().any(|group| group.id == id) {
            node.group_id = Some(id.into());
        } else {
            return Err(Error::NotFound);
        }
    }
    Ok(())
}

pub(crate) fn remove_matching(
    store: &mut ServerStore,
    mut remove: impl FnMut(&ServerProfile) -> bool,
) {
    store.servers.retain(|node| !remove(node));
    if store
        .selected_id
        .as_ref()
        .is_some_and(|id| !store.servers.iter().any(|node| &node.id == id))
    {
        store.selected_id = None;
    }
}

#[tauri::command]
pub async fn save_server(
    app: AppHandle,
    state: State<'_, AppState>,
    mut server: ServerProfile,
    base: Option<ServerProfile>,
) -> Result<ServerStore> {
    if server.id.is_empty() {
        server.id = new_id();
    }
    server.name = server.name.trim().into();
    server.address = server.address.trim().trim_matches(['[', ']']).into();
    apply_structured_edits(&mut server, base)?;
    if let Some(raw) = &server.custom_raw_yaml {
        if !parser::clash_yaml::checked_value(raw)?.is_mapping() {
            return Err(Error::InvalidYaml);
        }
    } else if server.composition.is_none() {
        crate::mihomo::config_builder::build_proxy(&server, &server.name)?;
    }
    crate::models::backup::validate_server(&server)?;
    let saved = state
        .save_ui(&app, true, |snapshot| {
            if server.subscription_id.is_some()
                || snapshot.store.local_groups.iter().any(|group| {
                    Some(&group.id) == server.group_id.as_ref()
                        && group.paused_subscription.is_some()
                })
            {
                server.manually_added = true;
            }
            if let Some(existing) = snapshot
                .store
                .servers
                .iter_mut()
                .find(|node| node.id == server.id)
            {
                // Editing a node does not replace counters or concurrent test results.
                server.upload_bytes = existing.upload_bytes;
                server.download_bytes = existing.download_bytes;
                server.latency_ms = existing.latency_ms;
                server.udp_latency_ms = existing.udp_latency_ms;
                server.last_latency_kind = existing.last_latency_kind;
                server.speed_mbps = existing.speed_mbps;
                server.exit_ip_info.clone_from(&existing.exit_ip_info);
                *existing = server;
            } else {
                snapshot.store.servers.push(server);
            }
            Ok(())
        })
        .await?;
    Ok(saved.store)
}

#[tauri::command]
pub async fn delete_servers(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<ServerStore> {
    let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    Ok(state
        .save_ui(&app, true, |snapshot| {
            remove_matching(&mut snapshot.store, |node| id_set.contains(node.id.as_str()));
            super::app_lock::sanitize_app_lock_outbound_targets(snapshot);
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub async fn clone_servers(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<ServerStore> {
    let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    Ok(state
        .save_ui(&app, false, |snapshot| {
            let copies: Vec<_> = snapshot
                .store
                .servers
                .iter()
                .filter(|node| id_set.contains(node.id.as_str()))
                .cloned()
                .map(|mut node| {
                    node.id = new_id();
                    node.name.push_str(" (copy)");
                    node.upload_bytes = 0;
                    node.download_bytes = 0;
                    node.manually_added = node.subscription_id.is_some();
                    node
                })
                .collect();
            snapshot.store.servers.extend(copies);
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub async fn move_servers_to_group(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
    target_group_id: Option<String>,
) -> Result<ServerStore> {
    let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    Ok(state
        .save_ui(&app, true, |snapshot| {
            let mut template = ServerProfile::default();
            assign_group(&snapshot.store, &mut template, target_group_id.as_deref())?;
            for node in snapshot
                .store
                .servers
                .iter_mut()
                .filter(|node| id_set.contains(node.id.as_str()))
            {
                node.group_id.clone_from(&template.group_id);
                node.subscription_id.clone_from(&template.subscription_id);
                node.manually_added = template.manually_added;
            }
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub async fn reorder_servers(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<ServerStore> {
    let order: std::collections::HashMap<_, _> = ids
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect();
    Ok(state
        .save_ui(&app, false, |snapshot| {
            let mut ordered: Vec<_> = snapshot
                .store
                .servers
                .iter()
                .filter(|node| order.contains_key(node.id.as_str()))
                .cloned()
                .collect();
            ordered.sort_by_key(|node| order[node.id.as_str()]);
            let mut ordered = ordered.into_iter();
            for node in &mut snapshot.store.servers {
                if order.contains_key(node.id.as_str()) {
                    if let Some(next) = ordered.next() {
                        *node = next;
                    }
                }
            }
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub async fn deduplicate_servers(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<ServerStore> {
    let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    Ok(state
        .save_ui(&app, true, |snapshot| {
            let active = snapshot.store.selected_id.clone();
            let mut seen = HashSet::new();
            if let Some(node) = snapshot
                .store
                .servers
                .iter()
                .find(|node| Some(&node.id) == active.as_ref())
            {
                seen.insert(parser::identity(node));
            }
            remove_matching(&mut snapshot.store, |node| {
                (id_set.is_empty() || id_set.contains(node.id.as_str()))
                    && Some(&node.id) != active.as_ref()
                    && !seen.insert(parser::identity(node))
            });
            super::app_lock::sanitize_app_lock_outbound_targets(snapshot);
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub async fn remove_invalid_servers(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<ServerStore> {
    let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    Ok(state
        .save_ui(&app, true, |snapshot| {
            remove_matching(&mut snapshot.store, |node| {
                (id_set.is_empty() || id_set.contains(node.id.as_str()))
                    && node.latency_ms.is_some_and(|latency| latency < 0)
            });
            super::app_lock::sanitize_app_lock_outbound_targets(snapshot);
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub fn node_from_yaml(yaml: String) -> Result<ServerProfile> {
    let mut collection = parser::parse_text(&yaml)?;
    if collection.nodes.len() != 1 || collection.invalid > 0 {
        return Err(Error::InvalidYaml);
    }
    let profile = collection.nodes.pop().ok_or(Error::NoNodes)?;
    crate::mihomo::config_builder::build_proxy(&profile, &profile.name)?;
    Ok(profile)
}

#[tauri::command]
pub fn node_to_yaml(mut server: ServerProfile, base: Option<ServerProfile>) -> Result<String> {
    apply_structured_edits(&mut server, base)?;
    serde_yaml_ng::to_string(&crate::mihomo::config_builder::build_proxy(
        &server,
        &server.name,
    )?)
    .map_err(|_| Error::InvalidYaml)
}

fn apply_structured_edits(server: &mut ServerProfile, base: Option<ServerProfile>) -> Result<()> {
    let Some(mut base) = base else {
        return Ok(());
    };
    let Some(mut raw) = server.clash_config.take() else {
        return Ok(());
    };
    base.clash_config = None;
    let before = crate::mihomo::config_builder::build_proxy(&base, &base.name)?;
    let after = crate::mihomo::config_builder::build_proxy(server, &server.name)?;
    apply_changes(&mut raw, &before, &after);
    server.clash_config = Some(raw);
    Ok(())
}

fn apply_changes(
    raw: &mut Map<String, Value>,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
) {
    for key in before
        .keys()
        .chain(after.keys().filter(|key| !before.contains_key(*key)))
    {
        let old = before.get(key);
        let new = after.get(key);
        if old == new {
            continue;
        }
        match (raw.get_mut(key), old, new) {
            (Some(Value::Object(current)), Some(Value::Object(old)), Some(Value::Object(new))) => {
                apply_changes(current, old, new);
            }
            (_, _, Some(value)) => {
                raw.insert(key.clone(), value.clone());
            }
            (_, _, None) => {
                raw.remove(key);
            }
        }
    }
}

pub(crate) fn drop_group(snapshot: &mut Snapshot, id: &str, remove_nodes: bool) {
    snapshot.store.group_order.retain(|group_id| group_id != id);
    if snapshot.store.selected_group_id.as_deref() == Some(id) {
        snapshot.store.selected_group_id = None;
    }
    if remove_nodes {
        remove_matching(&mut snapshot.store, |node| {
            node.group_id.as_deref() == Some(id) || node.subscription_id.as_deref() == Some(id)
        });
    } else {
        for node in &mut snapshot.store.servers {
            if node.group_id.as_deref() == Some(id) {
                node.group_id = None;
            }
            if node.subscription_id.as_deref() == Some(id) {
                node.subscription_id = None;
            }
        }
    }
    super::app_lock::sanitize_app_lock_outbound_targets(snapshot);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_structured_fields_without_erasing_native_extensions() {
        let original = node_from_yaml(
            r#"
name: Edge
type: vless
server: example.test
port: 443
uuid: 4cb9b9d7-361a-4ccd-9540-1d7eed20d15e
network: ws
ws-opts:
  path: /before
  headers:
    Host: example.test
    X-Custom: retain
"#
            .into(),
        )
        .unwrap();
        let updated = ServerProfile {
            path: "/after".into(),
            port: 8443,
            ..original.clone()
        };
        let yaml = node_to_yaml(updated, Some(original)).unwrap();
        let parsed = node_from_yaml(yaml).unwrap();
        assert_eq!(parsed.path, "/after");
        assert_eq!(parsed.port, 8443);
        assert_eq!(
            parsed.clash_config.unwrap()["ws-opts"]["headers"]["X-Custom"],
            "retain"
        );
    }
}
