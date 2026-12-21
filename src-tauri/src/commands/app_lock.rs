use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};

use serde::Serialize;
use tauri::{AppHandle, State};

use crate::{
    error::{Error, Result},
    mihomo::config_builder,
    models::{AppLockAction, AppLockMatchKind, AppLockRule, SystemProxyMode},
    platform::{self, LocalApp},
    state::{publish, AppState},
    storage::db::Snapshot,
};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveAppLocksResult {
    pub snapshot: Snapshot,
    pub hot_updated: bool,
    pub policy_generation: Option<u64>,
    pub closed_connections: usize,
    pub remaining_connections: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLockStatus {
    pub running: bool,
    pub engine: String,
    pub tun_enabled: bool,
    pub system_proxy_mode: SystemProxyMode,
    pub coverage: String,
    pub supports_strict_unknown: bool,
    pub supports_child_process: bool,
    pub supports_targeted_close: bool,
    pub diagnostics: Option<icecore::AppLockDiagnostics>,
}

#[tauri::command]
pub async fn list_local_apps() -> Result<Vec<LocalApp>> {
    tauri::async_runtime::spawn_blocking(platform::list_local_apps)
        .await
        .map_err(|_| Error::Platform)?
}

#[tauri::command]
pub async fn inspect_local_app(path: String) -> Result<LocalApp> {
    let path = PathBuf::from(path.trim());
    tauri::async_runtime::spawn_blocking(move || platform::inspect_local_app(&path))
        .await
        .map_err(|_| Error::Platform)?
}

#[tauri::command]
pub async fn get_app_icons(paths: Vec<String>) -> Result<HashMap<String, String>> {
    let limited: Vec<String> = paths.into_iter().take(200).collect();
    tauri::async_runtime::spawn_blocking(move || {
        let mut map = HashMap::new();
        for path in limited {
            let trimmed = path.trim();
            if trimmed.is_empty() || map.contains_key(trimmed) {
                continue;
            }
            if let Some(icon) = platform::app_icon_data_url(trimmed) {
                map.insert(trimmed.to_owned(), icon);
            }
        }
        map
    })
    .await
    .map_err(|_| Error::Platform)
}

#[tauri::command]
pub async fn get_app_lock_status(state: State<'_, AppState>) -> Result<AppLockStatus> {
    let desktop = state.database.desktop_settings()?;
    let runtime = state.core.status(desktop.core_path.as_deref()).await;
    let is_native = state.core.is_native_active();
    let diagnostics = if is_native {
        state.core.native_app_lock_diagnostics().await
    } else {
        None
    };
    let tun_live = diagnostics
        .as_ref()
        .map(|d| d.tun_running)
        .unwrap_or(runtime.running && runtime.tun_enabled);
    let coverage = if !runtime.running {
        "stopped"
    } else if tun_live {
        "full_tun"
    } else if matches!(
        runtime.system_proxy_mode,
        SystemProxyMode::Auto | SystemProxyMode::Pac
    ) {
        "system_proxy_only"
    } else {
        "manual_proxy_only"
    };
    let engine = if !runtime.running {
        match desktop.core_engine_mode {
            crate::models::CoreEngineMode::Mihomo => "Mihomo",
            _ => "IceCore",
        }
    } else if is_native {
        "IceCore"
    } else {
        "Mihomo"
    };
    let supports_native_features = engine == "IceCore";
    Ok(AppLockStatus {
        running: runtime.running,
        engine: engine.into(),
        tun_enabled: tun_live,
        system_proxy_mode: runtime.system_proxy_mode,
        coverage: coverage.into(),
        supports_strict_unknown: supports_native_features,
        supports_child_process: supports_native_features,
        supports_targeted_close: supports_native_features,
        diagnostics,
    })
}

fn normalize_app_lock_rule(mut rule: AppLockRule) -> Result<AppLockRule> {
    if rule.id.trim().is_empty() {
        return Err(Error::InvalidData);
    }
    let mut target = rule.target.trim().trim_matches('"').to_owned();
    if cfg!(windows) {
        target = target
            .strip_prefix(r"\\?\UNC\")
            .map(|rest| format!(r"\\{rest}"))
            .or_else(|| target.strip_prefix(r"\\?\").map(str::to_owned))
            .unwrap_or(target)
            .replace('/', "\\");
    }
    if rule.match_kind == AppLockMatchKind::ProcessDir {
        while target.ends_with('\\') && target.len() > 3 {
            target.pop();
        }
    }
    if target.is_empty() || target.contains(['\r', '\n', ',']) {
        return Err(Error::InvalidData);
    }
    if matches!(
        rule.match_kind,
        AppLockMatchKind::ProcessPath | AppLockMatchKind::ProcessDir
    ) {
        let path = std::path::Path::new(&target);
        let is_abs = path.is_absolute() || target.starts_with(r"\\");
        if !is_abs {
            return Err(Error::Mapping(
                "Process path or folder lock requires an absolute path",
            ));
        }
        if rule.match_kind == AppLockMatchKind::ProcessPath
            && !target.to_ascii_lowercase().ends_with(".exe")
        {
            return Err(Error::Mapping(
                "Exact process path lock must point to an .exe file",
            ));
        }
    }
    if rule.match_kind == AppLockMatchKind::ProcessName {
        if target.contains(['\\', '/']) {
            return Err(Error::InvalidData);
        }
        rule.process_name = target.clone();
    } else if rule.process_name.trim().is_empty() && rule.match_kind == AppLockMatchKind::ProcessPath
    {
        rule.process_name = std::path::Path::new(&target)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    if rule.name.trim().is_empty() {
        rule.name = std::path::Path::new(&target)
            .file_stem()
            .or_else(|| std::path::Path::new(&target).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| target.clone());
    } else {
        rule.name = rule.name.trim().to_owned();
    }
    if rule.action == AppLockAction::Direct {
        rule.outbound_target_id = None;
    } else {
        rule.outbound_target_id = rule
            .outbound_target_id
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
    }
    rule.target = target;
    Ok(rule)
}

pub(crate) fn validate_and_normalize_app_locks(rules: Vec<AppLockRule>) -> Result<Vec<AppLockRule>> {
    if rules.len() > 500 {
        return Err(Error::TooLarge);
    }
    let mut ids = HashSet::new();
    let mut normalized = Vec::with_capacity(rules.len());
    let mut seen_targets: HashMap<(AppLockMatchKind, String), (AppLockAction, Option<String>, bool)> =
        HashMap::new();
    for rule in rules {
        let rule = normalize_app_lock_rule(rule)?;
        if !ids.insert(rule.id.clone()) {
            return Err(Error::InvalidData);
        }
        if rule.enabled {
            let key = (rule.match_kind, rule.target.to_lowercase());
            let sig = (
                rule.action,
                rule.outbound_target_id.clone(),
                rule.include_children,
            );
            if let Some(existing_sig) = seen_targets.get(&key) {
                if *existing_sig != sig {
                    return Err(Error::Mapping(
                        "Conflicting app lock rules target the same application",
                    ));
                }
            } else {
                seen_targets.insert(key, sig);
            }
        }
        normalized.push(rule);
    }
    Ok(normalized)
}

/// Clears dangling `node:<id>` / `group:<id>` custom outbound references on App Lock rules so
/// deleting a server, deleting a group/subscription, refreshing a subscription, or importing a
/// backup never breaks core compilation — Proxy-Only rules safely fall back to the active `PROXY`.
pub(crate) fn sanitize_app_lock_outbound_targets(snapshot: &mut Snapshot) {
    for rule in &mut snapshot.desktop_settings.app_locks {
        if rule.action == AppLockAction::Direct {
            rule.outbound_target_id = None;
            continue;
        }
        let Some(target) = rule.outbound_target_id.as_deref() else {
            continue;
        };
        let valid = match target.split_once(':') {
            Some(("node", id)) => snapshot.store.servers.iter().any(|node| node.id == id),
            Some(("group", id)) => {
                snapshot.store.local_groups.iter().any(|g| g.id == id)
                    || snapshot.store.subscriptions.iter().any(|s| s.id == id)
            }
            _ => false,
        };
        if !valid {
            rule.outbound_target_id = None;
        }
    }
}

#[tauri::command]
pub async fn save_app_locks(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
    close_connections: bool,
    strict_unknown: bool,
    rules: Vec<AppLockRule>,
) -> Result<SaveAppLocksResult> {
    let normalized = validate_and_normalize_app_locks(rules)?;

    let _guard = state.changes.lock().await;
    let before = state.database.base_snapshot()?;
    let mut proposal = before.clone();
    proposal.desktop_settings.app_locks_enabled = enabled;
    proposal.desktop_settings.app_lock_close_connections = close_connections;
    proposal.desktop_settings.app_lock_strict_unknown = strict_unknown;
    proposal.desktop_settings.app_locks = normalized;

    // Validate compiled settings / outbound references before touching live core or DB.
    config_builder::check_settings(&proposal.app_settings, &proposal.desktop_settings)?;
    if proposal.store.selected_id.is_some() {
        let _ = config_builder::build(&proposal, 0, "")?;
    }

    let before_status = state
        .core
        .status(before.desktop_settings.core_path.as_deref())
        .await;

    let mut hot_updated = false;
    let mut policy_generation = None;
    let mut closed_connections = 0usize;
    let mut remaining_connections = 0usize;
    let mut runtime_reloaded = false;

    if before_status.running && proposal.store.selected_id.is_some() {
        // Fast path: hot-update IceCore policy in-place without restarting Wintun.
        if let Some(update) = state.core.apply_native_app_locks(&proposal).await? {
            hot_updated = true;
            policy_generation = Some(update.policy_generation);
            closed_connections = update.closed.cancelled;
            remaining_connections = update.closed.remaining;
        } else {
            state.reload_for_app_locks(&proposal).await?;
            runtime_reloaded = true;
        }
    }

    let saved = match state
        .database
        .commit_snapshot(proposal, runtime_reloaded.then_some(true), false)
    {
        Ok(snapshot) => snapshot,
        Err(error) => {
            if before_status.running {
                let rollback_ok = if hot_updated {
                    match state.core.apply_native_app_locks(&before).await {
                        Ok(Some(_)) => true,
                        Ok(None) | Err(_) => state.reload_for_app_locks(&before).await.is_ok(),
                    }
                } else if runtime_reloaded {
                    state.reload_for_app_locks(&before).await.is_ok()
                } else {
                    true
                };
                if !rollback_ok {
                    state
                        .core
                        .log("error", "Failed to restore previous app lock state after DB error".into());
                    let _ = state.stop_inner().await;
                }
            }
            return Err(error);
        }
    };

    let status = state
        .core
        .status(saved.desktop_settings.core_path.as_deref())
        .await;
    publish(&app, &saved, &status);

    Ok(SaveAppLocksResult {
        snapshot: saved,
        hot_updated,
        policy_generation,
        closed_connections,
        remaining_connections,
    })
}
