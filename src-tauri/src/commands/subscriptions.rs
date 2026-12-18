use std::{collections::HashSet, time::Duration};

use futures_util::StreamExt;
use tauri::{AppHandle, Emitter, Manager, State};

use super::servers::drop_group;
use crate::{
    error::{Error, Result},
    models::{new_id, LocalGroup, PausedSubscription, ServerStore, Subscription},
    services::subscription::{self, Progress},
    state::AppState,
};

#[tauri::command]
pub async fn select_group(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: Option<String>,
) -> Result<()> {
    state.select_group(&app, group_id.as_deref()).await
}

#[tauri::command]
pub async fn save_local_group(
    app: AppHandle,
    state: State<'_, AppState>,
    mut group: LocalGroup,
) -> Result<ServerStore> {
    if group.id.is_empty() {
        group.id = new_id();
    }
    let saved = state
        .save_ui(&app, true, |snapshot| {
            if let Some(existing) = snapshot
                .store
                .local_groups
                .iter_mut()
                .find(|item| item.id == group.id)
            {
                group.paused_subscription = existing.paused_subscription.take();
                *existing = group;
            } else {
                snapshot.store.group_order.push(group.id.clone());
                snapshot.store.local_groups.push(group);
            }
            Ok(())
        })
        .await?;
    Ok(saved.store)
}

#[tauri::command]
pub async fn delete_local_group(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<ServerStore> {
    Ok(state
        .save_ui(&app, true, |snapshot| {
            let groups = &mut snapshot.store.local_groups;
            let position = groups
                .iter()
                .position(|group| group.id == id)
                .ok_or(Error::NotFound)?;
            groups.remove(position);
            drop_group(snapshot, &id, false);
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub async fn save_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    mut subscription: Subscription,
) -> Result<ServerStore> {
    if subscription.id.is_empty() {
        subscription.id = new_id();
    }
    let saved = state
        .save_ui(&app, true, |snapshot| {
            subscription::validate(
                &subscription,
                snapshot.desktop_settings.allow_insecure_subscriptions,
            )?;
            if let Some(existing) = snapshot
                .store
                .subscriptions
                .iter_mut()
                .find(|item| item.id == subscription.id)
            {
                keep_subscription_stats(&mut subscription, Some(existing));
                *existing = subscription;
            } else {
                snapshot.store.group_order.push(subscription.id.clone());
                snapshot.store.subscriptions.push(subscription);
            }
            Ok(())
        })
        .await?;
    Ok(saved.store)
}

#[derive(serde::Deserialize)]
#[serde(tag = "kind", content = "group", rename_all = "camelCase")]
pub enum GroupConversion {
    Local(LocalGroup),
    Subscription(Subscription),
}

#[tauri::command]
pub async fn convert_group(
    app: AppHandle,
    state: State<'_, AppState>,
    conversion: GroupConversion,
) -> Result<ServerStore> {
    Ok(state
        .save_ui(&app, true, |snapshot| {
            apply_conversion(
                &mut snapshot.store,
                conversion,
                snapshot.desktop_settings.allow_insecure_subscriptions,
            )
        })
        .await?
        .store)
}

fn keep_subscription_stats(target: &mut Subscription, source: Option<&Subscription>) {
    target.updated_at = source.map_or(0, |subscription| subscription.updated_at);
    target.downloaded_config_bytes =
        source.map_or(0, |subscription| subscription.downloaded_config_bytes);
    target.upload_bytes = source.map_or(0, |subscription| subscription.upload_bytes);
    target.download_bytes = source.map_or(0, |subscription| subscription.download_bytes);
    target.total_bytes = source.and_then(|subscription| subscription.total_bytes);
    target.expire_at = source.and_then(|subscription| subscription.expire_at);
}

fn apply_conversion(
    store: &mut ServerStore,
    conversion: GroupConversion,
    allow_http: bool,
) -> Result<()> {
    match conversion {
        GroupConversion::Local(mut group) => {
            let id = group.id.as_str();
            let position = store
                .subscriptions
                .iter()
                .position(|sub| sub.id == id)
                .ok_or(Error::NotFound)?;
            let subscription = store.subscriptions.remove(position);
            let mut managed_node_ids = Vec::new();
            for node in &mut store.servers {
                if node.subscription_id.as_deref() == Some(id) {
                    if !node.manually_added {
                        managed_node_ids.push(node.id.clone());
                    }
                    node.subscription_id = None;
                    node.group_id = Some(group.id.clone());
                }
            }
            group.paused_subscription = Some(PausedSubscription {
                subscription,
                managed_node_ids,
            });
            store.local_groups.push(group);
        }
        GroupConversion::Subscription(mut subscription) => {
            subscription::validate(&subscription, allow_http)?;
            let id = subscription.id.as_str();
            let position = store
                .local_groups
                .iter()
                .position(|group| group.id == id)
                .ok_or(Error::NotFound)?;
            let group = store.local_groups.remove(position);
            let previous = group
                .paused_subscription
                .filter(|saved| saved.subscription.url == subscription.url);
            keep_subscription_stats(
                &mut subscription,
                previous.as_ref().map(|saved| &saved.subscription),
            );
            let managed: HashSet<String> = previous
                .into_iter()
                .flat_map(|saved| saved.managed_node_ids)
                .collect();
            for node in &mut store.servers {
                if node.subscription_id.is_none()
                    && node.group_id.as_deref() == Some(subscription.id.as_str())
                {
                    node.manually_added = node.manually_added || !managed.contains(&node.id);
                    node.group_id = None;
                    node.subscription_id = Some(subscription.id.clone());
                }
            }
            store.subscriptions.push(subscription);
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn delete_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<ServerStore> {
    Ok(state
        .save_ui(&app, true, |snapshot| {
            let groups = &mut snapshot.store.subscriptions;
            let position = groups
                .iter()
                .position(|group| group.id == id)
                .ok_or(Error::NotFound)?;
            groups.remove(position);
            drop_group(snapshot, &id, true);
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub async fn reorder_groups(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<ServerStore> {
    Ok(state
        .save_ui(&app, false, |snapshot| {
            snapshot.store.group_order = ids;
            Ok(())
        })
        .await?
        .store)
}

#[tauri::command]
pub async fn update_subscriptions(
    app: AppHandle,
    state: State<'_, AppState>,
    scope: Option<String>,
    via_proxy: bool,
) -> Result<ServerStore> {
    let snapshot = state.database.base_snapshot()?;
    let subscriptions = snapshot
        .store
        .subscriptions
        .iter()
        .filter(|item| match scope.as_deref() {
            Some(id) if id != "all" => item.id == id,
            _ => item.enabled.unwrap_or(true),
        })
        .cloned()
        .collect();
    update(&app, &state, subscriptions, via_proxy).await
}

#[tauri::command]
pub fn cancel_subscriptions(state: State<'_, AppState>) {
    state.subscriptions.cancel();
}

async fn update(
    app: &AppHandle,
    state: &AppState,
    subscriptions: Vec<Subscription>,
    via_proxy: bool,
) -> Result<ServerStore> {
    let task = state.subscriptions.start()?;
    let snapshot = state.database.base_snapshot()?;
    let channel = if via_proxy {
        if !state.runtime().await?.running {
            return Err(Error::CoreUnavailable);
        }
        Some(subscription::channel(&snapshot)?)
    } else {
        None
    };
    let allow_http = snapshot.desktop_settings.allow_insecure_subscriptions;
    let total = subscriptions.len();
    let mut failed = 0;
    let mut completed = 0;
    let _ = app.emit_to(
        "main",
        "subscription://progress",
        Progress {
            completed,
            total,
            failed,
            done: false,
        },
    );
    let mut fetched = Vec::with_capacity(total);
    let cancel = task.1.clone();
    let mut stream = futures_util::stream::iter(subscriptions.into_iter().map(|previous| {
        let channel = channel.clone();
        let cancel = cancel.clone();
        async move {
            let result = tokio::select! {
                _ = cancel.cancelled() => None,
                result = subscription::fetch(previous.clone(), channel.as_ref(), allow_http) => Some(result),
            };
            (previous, result)
        }
    }))
    .buffer_unordered(4);
    while let Some((previous, outcome)) = futures_util::StreamExt::next(&mut stream).await {
        let Some(result) = outcome else {
            break;
        };
        match result {
            Ok((updated, nodes)) => fetched.push((previous, updated, nodes)),
            Err(error) => {
                failed += 1;
                state
                    .core
                    .log("warning", format!("Subscription refresh failed: {error}"));
            }
        }
        completed += 1;
        let _ = app.emit_to(
            "main",
            "subscription://progress",
            Progress {
                completed,
                total,
                failed,
                done: false,
            },
        );
    }
    if !fetched.is_empty() {
        let batch_errors = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let errors_out = batch_errors.clone();
        let save_result = state
            .save(app, true, move |snapshot| {
                for (previous, updated, nodes) in fetched {
                    if let Err(error) = subscription::replace(snapshot, &previous, updated, nodes) {
                        if let Ok(mut list) = errors_out.lock() {
                            list.push(error.to_string());
                        }
                    }
                }
                Ok(())
            })
            .await;
        if let Err(error) = save_result {
            failed = completed;
            state
                .core
                .log("warning", format!("Subscription refresh failed: {error}"));
        } else if let Ok(list) = batch_errors.lock() {
            for error in list.iter() {
                failed += 1;
                state
                    .core
                    .log("warning", format!("Subscription refresh failed: {error}"));
            }
        }
    }
    let _ = app.emit_to(
        "main",
        "subscription://progress",
        Progress {
            completed,
            total,
            failed,
            done: true,
        },
    );
    if completed > 0 {
        state.core.log(
            "info",
            format!(
                "Subscription refresh complete: {}/{} succeeded",
                completed - failed,
                completed
            ),
        );
    }
    Ok(state.database.snapshot()?.store)
}

pub fn schedule(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let notify = state.schedule_notify.clone();
        let mut attempts = std::collections::HashMap::<String, u64>::new();
        // Let startup settle before checking whether any subscription is overdue.
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = notify.notified() => {}
        }
        loop {
            let Ok(subscriptions) = state.database.subscription_schedule_items() else {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(300)) => {}
                    _ = notify.notified() => {}
                }
                continue;
            };
            let now = chrono::Utc::now().timestamp_millis().max(0) as u64;
            let mut due = Vec::new();
            let mut next_wait_ms: Option<u64> = None;
            for item in subscriptions {
                if !item.enabled.unwrap_or(true) || item.update_interval_hours == 0 {
                    continue;
                }
                let interval_ms = item.update_interval_hours.saturating_mul(3_600_000);
                let due_at = item.updated_at.saturating_add(interval_ms);
                let retry_at = attempts
                    .get(&item.id)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(300_000);
                let ready_at = due_at.max(retry_at);
                if now >= ready_at {
                    due.push(item);
                } else {
                    let wait = ready_at.saturating_sub(now);
                    next_wait_ms = Some(next_wait_ms.map_or(wait, |cur| cur.min(wait)));
                }
            }
            if !due.is_empty() {
                for sub in &due {
                    attempts.insert(sub.id.clone(), now);
                }
                let _ = update(&app, &state, due, false).await;
                continue;
            }
            match next_wait_ms {
                Some(wait_ms) => {
                    let wait = Duration::from_millis(wait_ms.max(1_000));
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = notify.notified() => {}
                    }
                }
                None => {
                    notify.notified().await;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        mihomo::config_builder,
        models::{GroupSort, LoadBalanceStrategy, RoutingRule},
        parser::share_links,
        storage::db::Snapshot,
    };

    #[test]
    fn local_group_conversion_keeps_routing_and_protects_existing_nodes_on_refresh() {
        let mut snapshot = Snapshot::default();
        let mut node = share_links::parse("socks://local.example.test:1080").unwrap();
        let external = share_links::parse("socks://external.example.test:1080").unwrap();
        let group = LocalGroup {
            name: "Converted Group".into(),
            sort: GroupSort::Name,
            front_node_id: Some(external.id.clone()),
            balance_strategy: Some(LoadBalanceStrategy::RoundRobin),
            balance_node_ids: vec![external.id.clone(), node.id.clone()],
            ..Default::default()
        };
        node.group_id = Some(group.id.clone());
        let node_id = node.id.clone();
        snapshot.store.selected_id = Some(node_id.clone());
        snapshot.store.selected_group_id = Some(group.id.clone());
        snapshot.store.group_order = vec![group.id.clone()];
        snapshot.store.local_groups.push(group.clone());
        snapshot.store.servers = vec![node, external];
        snapshot.desktop_settings.routing_profiles[0]
            .rules
            .push(RoutingRule {
                outbound_target_id: Some(format!("group:{}", group.id)),
                domains: vec!["full:example.test".into()],
                ..Default::default()
            });
        let before = config_builder::build(&snapshot, 22022, "").unwrap();
        let sub = Subscription {
            id: group.id.clone(),
            name: group.name,
            sort: group.sort,
            url: "https://example.test/sub".into(),
            front_node_id: group.front_node_id,
            balance_strategy: group.balance_strategy,
            balance_node_ids: group.balance_node_ids,
            balance_test_url: Some(group.balance_test_url),
            balance_interval_seconds: Some(group.balance_interval_seconds),
            ..Default::default()
        };
        let mut invalid = sub.clone();
        invalid.url = "http://example.test/sub".into();
        assert!(apply_conversion(
            &mut snapshot.store,
            GroupConversion::Subscription(invalid),
            false
        )
        .is_err());
        assert_eq!(snapshot.store.local_groups.len(), 1);
        apply_conversion(
            &mut snapshot.store,
            GroupConversion::Subscription(sub.clone()),
            false,
        )
        .unwrap();
        assert_eq!(config_builder::build(&snapshot, 22022, "").unwrap(), before);
        assert_eq!(snapshot.store.group_order, std::slice::from_ref(&sub.id));
        assert_eq!(snapshot.store.selected_group_id.as_ref(), Some(&sub.id));
        assert_eq!(snapshot.store.selected_id.as_ref(), Some(&node_id));
        assert!(snapshot.store.servers[0].manually_added);

        let remote = share_links::parse("socks://remote.example.test:1080").unwrap();
        subscription::replace(&mut snapshot, &sub, sub.clone(), vec![remote]).unwrap();
        assert_eq!(snapshot.store.servers[0].id, node_id);
        assert_eq!(snapshot.store.servers.len(), 3);
    }

    #[test]
    fn resuming_original_subscription_preserves_its_refresh_ownership() {
        let mut snapshot = Snapshot::default();
        let sub = Subscription {
            id: "group".into(),
            name: "Subscription group".into(),
            url: "https://example.test/sub".into(),
            updated_at: 45,
            downloaded_config_bytes: 100,
            total_bytes: Some(500),
            user_agent: Some("Test Agent".into()),
            ..Default::default()
        };
        let mut remote = share_links::parse("socks://old.example.test:1080").unwrap();
        remote.subscription_id = Some(sub.id.clone());
        let remote_id = remote.id.clone();
        snapshot.store.subscriptions.push(sub.clone());
        snapshot.store.servers.push(remote);
        apply_conversion(
            &mut snapshot.store,
            GroupConversion::Local(LocalGroup {
                id: sub.id.clone(),
                name: sub.name.clone(),
                ..Default::default()
            }),
            false,
        )
        .unwrap();
        assert!(snapshot.store.subscriptions.is_empty());
        assert_eq!(snapshot.store.servers[0].group_id.as_ref(), Some(&sub.id));
        assert_eq!(
            snapshot.store.local_groups[0]
                .paused_subscription
                .as_ref()
                .unwrap()
                .subscription,
            sub
        );
        let mut local = share_links::parse("socks://local.example.test:1080").unwrap();
        local.group_id = Some(sub.id.clone());
        let local_id = local.id.clone();
        snapshot.store.servers.push(local);

        let mut resumed = sub.clone();
        resumed.updated_at = 0;
        apply_conversion(
            &mut snapshot.store,
            GroupConversion::Subscription(resumed),
            false,
        )
        .unwrap();
        assert_eq!(snapshot.store.subscriptions, std::slice::from_ref(&sub));
        assert!(!snapshot.store.servers[0].manually_added);
        assert!(snapshot.store.servers[1].manually_added);
        let remote = share_links::parse("socks://new.example.test:1080").unwrap();
        subscription::replace(&mut snapshot, &sub, sub.clone(), vec![remote]).unwrap();
        assert!(snapshot
            .store
            .servers
            .iter()
            .all(|node| node.id != remote_id));
        assert_eq!(snapshot.store.servers[0].id, local_id);
    }
}
