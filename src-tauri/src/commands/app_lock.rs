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
    platform::{self, LocalApp, RelatedProcess},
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
    pub engine_mode: crate::models::CoreEngineMode,
    pub bridge_active: bool,
    pub bridge_role: Option<String>,
    pub bridge_reason: Option<String>,
    pub running: bool,
    pub proxy_running: bool,
    pub engine: String,
    pub tun_enabled: bool,
    pub app_lock_active: bool,
    pub app_lock_intercept_active: bool,
    pub app_lock_standalone: bool,
    pub is_admin: bool,
    pub wintun_ready: bool,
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

fn validate_related_process_match_kind(match_kind: &str) -> Result<&str> {
    let match_kind = match_kind.trim();
    matches!(match_kind, "PROCESS_PATH" | "PROCESS_DIR" | "PROCESS_NAME")
        .then_some(match_kind)
        .ok_or(Error::InvalidData)
}

#[tauri::command]
pub async fn list_related_processes(
    target: String,
    match_kind: String,
) -> Result<Vec<RelatedProcess>> {
    let match_kind = validate_related_process_match_kind(&match_kind)?.to_owned();
    let target = target.trim().to_owned();
    tauri::async_runtime::spawn_blocking(move || {
        platform::list_related_processes(&target, &match_kind)
    })
    .await
    .map_err(|_| Error::Platform)?
}

#[test]
fn related_process_match_kind_is_strictly_validated() {
    assert_eq!(
        validate_related_process_match_kind(" PROCESS_NAME ").unwrap(),
        "PROCESS_NAME"
    );
    assert!(matches!(
        validate_related_process_match_kind("PROCESS_PATHS"),
        Err(Error::InvalidData)
    ));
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

fn lock_coverage(
    runtime: &crate::mihomo::process::RuntimeStatus,
    desktop: &crate::models::DesktopSettings,
    has_locks: bool,
    is_admin: bool,
) -> (bool, &'static str) {
    let intercept_live = runtime.app_lock_intercept_active && desktop.tun_auto_route;
    let coverage = if !has_locks {
        "stopped"
    } else if runtime.app_lock_standalone && intercept_live {
        "standalone_transparent"
    } else if runtime.running && runtime.tun_enabled && intercept_live {
        "full_tun"
    } else if runtime.running && intercept_live {
        "transparent_bypass"
    } else if runtime.running
        && matches!(
            runtime.system_proxy_mode,
            SystemProxyMode::Auto | SystemProxyMode::Pac
        )
    {
        "system_proxy_only"
    } else if runtime.running {
        "manual_proxy_only"
    } else if !is_admin {
        "needs_elevation"
    } else {
        "stopped"
    };
    (intercept_live, coverage)
}

#[test]
fn manual_routes_do_not_claim_transparent_coverage() {
    let mut desktop = crate::models::DesktopSettings::default();
    let mut runtime = crate::mihomo::process::RuntimeStatus {
        running: true,
        tun_enabled: true,
        app_lock_intercept_active: true,
        ..Default::default()
    };
    assert_eq!(
        lock_coverage(&runtime, &desktop, true, true),
        (true, "full_tun")
    );
    desktop.tun_auto_route = false;
    assert_eq!(
        lock_coverage(&runtime, &desktop, true, true),
        (false, "manual_proxy_only")
    );
    runtime.running = false;
    runtime.app_lock_standalone = true;
    assert_eq!(
        lock_coverage(&runtime, &desktop, true, true),
        (false, "stopped")
    );
}

// A stopped engine can be configured before elevation. Live interception is
// reported separately by lock_coverage, even when these options are available.
fn guard_features_available(runtime: &crate::mihomo::process::RuntimeStatus) -> bool {
    !(runtime.running || runtime.app_lock_standalone)
        || runtime.bridge_active
        || runtime.engine_mode != crate::models::CoreEngineMode::Mihomo
}

#[test]
fn guard_options_follow_mode_and_live_companion() {
    use crate::models::CoreEngineMode;
    let mut runtime = crate::mihomo::process::RuntimeStatus {
        engine_mode: CoreEngineMode::Mihomo,
        ..Default::default()
    };
    assert!(guard_features_available(&runtime));
    runtime.running = true;
    assert!(!guard_features_available(&runtime));
    runtime.bridge_active = true;
    assert!(guard_features_available(&runtime));
    runtime.bridge_active = false;
    for mode in [CoreEngineMode::Rust, CoreEngineMode::Hybrid] {
        runtime.engine_mode = mode;
        assert!(guard_features_available(&runtime));
    }
}

#[test]
fn stopped_mihomo_guard_needs_elevation() {
    let desktop = crate::models::DesktopSettings {
        core_engine_mode: crate::models::CoreEngineMode::Mihomo,
        tun_auto_route: true,
        ..Default::default()
    };
    let runtime = crate::mihomo::process::RuntimeStatus::default();
    assert_eq!(
        lock_coverage(&runtime, &desktop, true, false),
        (false, "needs_elevation")
    );
}

#[tauri::command]
pub async fn get_app_lock_status(state: State<'_, AppState>) -> Result<AppLockStatus> {
    let desktop = state.database.desktop_settings()?;
    let runtime = state.core.status(desktop.core_path.as_deref()).await;
    let is_admin = state.platform.is_elevated();
    let wintun_ready = state.wintun_ready();
    let diagnostics = state.core.native_app_lock_diagnostics().await.or_else(|| {
        runtime.running.then(|| icecore::AppLockDiagnostics {
            enabled: desktop.app_locks_enabled,
            active_rule_count: desktop
                .app_locks
                .iter()
                .filter(|r| desktop.app_locks_enabled && r.enabled)
                .count(),
            tun_running: runtime.tun_enabled,
            ..Default::default()
        })
    });
    let has_locks = config_builder::has_active_app_locks(&desktop);
    let (intercept_live, coverage) = lock_coverage(&runtime, &desktop, has_locks, is_admin);
    let engine_running = runtime.running || runtime.app_lock_standalone;
    let supports_native_features = guard_features_available(&runtime);
    Ok(AppLockStatus {
        engine_mode: runtime.engine_mode,
        bridge_active: runtime.bridge_active,
        bridge_role: runtime.bridge_role,
        bridge_reason: runtime.bridge_reason,
        running: engine_running,
        proxy_running: runtime.running,
        engine: runtime.active_engine,
        tun_enabled: runtime.running && runtime.tun_enabled,
        app_lock_active: runtime.app_lock_active,
        app_lock_intercept_active: intercept_live,
        app_lock_standalone: runtime.app_lock_standalone,
        is_admin,
        wintun_ready,
        system_proxy_mode: runtime.system_proxy_mode,
        coverage: coverage.into(),
        supports_strict_unknown: supports_native_features,
        supports_child_process: supports_native_features,
        supports_targeted_close: true,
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
    } else if rule.process_name.trim().is_empty()
        && rule.match_kind == AppLockMatchKind::ProcessPath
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
    if matches!(rule.action, AppLockAction::Direct | AppLockAction::Block) {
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

pub(crate) fn validate_and_normalize_app_locks(
    rules: Vec<AppLockRule>,
) -> Result<Vec<AppLockRule>> {
    if rules.len() > 500 {
        return Err(Error::TooLarge);
    }
    let mut ids = HashSet::new();
    let mut normalized = Vec::with_capacity(rules.len());
    let mut seen_targets: HashMap<
        (AppLockMatchKind, String),
        (AppLockAction, Option<String>, bool),
    > = HashMap::new();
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
        if matches!(rule.action, AppLockAction::Direct | AppLockAction::Block) {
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

fn normalized_path(path: &str) -> String {
    path.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}
fn matches_process(rule: &AppLockRule, path: &str, name: &str) -> bool {
    let target = normalized_path(&rule.target);
    if target.is_empty() {
        return false;
    }
    match rule.match_kind {
        AppLockMatchKind::ProcessPath => path == target,
        AppLockMatchKind::ProcessDir => path
            .strip_prefix(&target)
            .is_some_and(|rest| rest.starts_with('\\')),
        AppLockMatchKind::ProcessName => {
            name == target || path.rsplit('\\').next() == Some(target.as_str())
        }
    }
}

async fn connection_owner(
    meta: &serde_json::Value,
    children: bool,
) -> Option<(u32, String, Vec<String>)> {
    let ip = meta["sourceIP"].as_str()?.parse().ok()?;
    let port = meta["sourcePort"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| u16::try_from(meta["sourcePort"].as_u64()?).ok())?;
    let network = match meta["network"].as_str()? {
        "tcp" => icecore::Network::Tcp,
        "udp" => icecore::Network::Udp,
        _ => return None,
    };
    icecore::process::connection_owner(network, std::net::SocketAddr::new(ip, port), children).await
}

async fn close_affected(
    controller: &crate::mihomo::api::Controller,
    rules: &[AppLockRule],
) -> Result<(usize, usize)> {
    use serde_json::Value;
    let check_children = rules.iter().any(|r| r.include_children);
    let snapshot: Value = controller.json(&["connections"], &[]).await?;
    let mut ids = HashSet::new();
    for conn in snapshot["connections"].as_array().into_iter().flatten() {
        let meta = &conn["metadata"];
        let mut path = normalized_path(meta["processPath"].as_str().unwrap_or_default());
        let name = normalized_path(meta["process"].as_str().unwrap_or_default());
        let mut child = false;
        if check_children || path.is_empty() {
            if let Some((pid, exe, parents)) = connection_owner(meta, check_children).await {
                let exe = normalized_path(&exe);
                if (path.is_empty() || path == exe)
                    && meta["pid"].as_u64().is_none_or(|v| v == pid as u64)
                    && (name.is_empty() || exe.rsplit('\\').next() == Some(name.as_str()))
                {
                    path = exe;
                    child = parents.iter().any(|parent| {
                        let parent = normalized_path(parent);
                        rules
                            .iter()
                            .any(|r| r.include_children && matches_process(r, &parent, ""))
                    });
                }
            }
        }
        if child || rules.iter().any(|r| matches_process(r, &path, &name)) {
            if let Some(id) = conn["id"].as_str().filter(|v| {
                !v.is_empty() && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }) {
                ids.insert(id);
            }
        }
    }
    let mut closed = 0;
    for id in &ids {
        if controller
            .change(reqwest::Method::DELETE, &["connections", id], &[], None)
            .await
            .is_ok()
        {
            closed += 1;
        }
    }
    Ok((closed, ids.len() - closed))
}

#[test]
fn process_directory_is_component_bounded() {
    let rule = AppLockRule {
        target: r"C:\Apps".into(),
        match_kind: AppLockMatchKind::ProcessDir,
        ..Default::default()
    };
    assert!(matches_process(&rule, r"c:\apps\foo.exe", ""));
    assert!(!matches_process(&rule, r"c:\apps2\foo.exe", ""));
}

#[tauri::command]
pub async fn save_app_locks(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
    close_connections: bool,
    strict_unknown: bool,
    bypass_lan: Option<bool>,
    rules: Vec<AppLockRule>,
) -> Result<SaveAppLocksResult> {
    let normalized = validate_and_normalize_app_locks(rules)?;

    let _guard = state.changes.lock().await;
    let before = state.database.base_snapshot()?;
    let mut proposal = before.clone();
    proposal.desktop_settings.app_locks_enabled = enabled;
    proposal.desktop_settings.app_lock_close_connections = close_connections;
    proposal.desktop_settings.app_lock_strict_unknown = strict_unknown;
    if let Some(bypass) = bypass_lan {
        proposal.desktop_settings.app_lock_bypass_lan = bypass;
    }
    proposal.desktop_settings.app_locks = normalized;

    // Validate compiled settings / outbound references before touching live core or DB.
    config_builder::check_settings(&proposal.app_settings, &proposal.desktop_settings)?;
    if proposal.store.selected_id.is_some() {
        let _ = config_builder::build(&proposal, 0, "")?;
    } else if proposal.desktop_settings.app_locks_enabled {
        // Standalone mode without a global active server: verify every enabled Proxy-Only rule
        // specifies a valid explicit node/group target (never dangling `PROXY`).
        for rule in &proposal.desktop_settings.app_locks {
            if !rule.enabled || rule.action != AppLockAction::Proxy {
                continue;
            }
            let Some(target) = rule.outbound_target_id.as_deref() else {
                return Err(Error::Mapping(
                    "Select a global active node or assign an explicit outbound target for Proxy-Only app lock rules",
                ));
            };
            let valid = match target.split_once(':') {
                Some(("node", id)) => proposal.store.servers.iter().any(|n| n.id == id),
                Some(("group", id)) => {
                    proposal.store.local_groups.iter().any(|g| g.id == id)
                        || proposal.store.subscriptions.iter().any(|s| s.id == id)
                }
                _ => false,
            };
            if !valid {
                return Err(Error::NotFound);
            }
        }
    }

    let before_status = state
        .core
        .status(before.desktop_settings.core_path.as_deref())
        .await;
    let can_transparent = state.can_transparent_app_lock();
    let want_standalone = state.wants_standalone_app_lock(&proposal.desktop_settings);

    let mut hot_updated = false;
    let mut policy_generation = None;
    let mut closed_connections = 0usize;
    let mut remaining_connections = 0usize;
    let mut runtime_reloaded = false;
    let mut standalone_changed = false;

    if before_status.running && proposal.store.selected_id.is_some() {
        // Fast path: hot-update IceCore policy in-place when transparent Wintun state and
        // outbounds don't need to change.
        if let Some(update) = state
            .core
            .apply_native_app_locks(&proposal, can_transparent)
            .await?
        {
            hot_updated = true;
            policy_generation = Some(update.policy_generation);
            closed_connections = update.closed.cancelled;
            remaining_connections = update.closed.remaining;
        } else {
            state.reload_for_app_locks(&proposal).await?;
            runtime_reloaded = true;
        }
    } else if !before_status.running {
        // Global proxy is OFF: operate in decoupled Proxifier standalone mode whenever active
        // rules exist and transparent Wintun interception (with auto-route) is available.
        if want_standalone {
            if before_status.app_lock_standalone {
                if let Some(update) = state.core.apply_native_app_locks(&proposal, true).await? {
                    hot_updated = true;
                    policy_generation = Some(update.policy_generation);
                    closed_connections = update.closed.cancelled;
                    remaining_connections = update.closed.remaining;
                } else {
                    state
                        .core
                        .start_app_lock_standalone(
                            &proposal,
                            &tokio_util::sync::CancellationToken::new(),
                        )
                        .await?;
                    standalone_changed = true;
                }
            } else {
                state
                    .core
                    .start_app_lock_standalone(
                        &proposal,
                        &tokio_util::sync::CancellationToken::new(),
                    )
                    .await?;
                standalone_changed = true;
            }
        } else if before_status.app_lock_standalone {
            state.stop_inner().await?;
            standalone_changed = true;
        }
    }

    let saved =
        match state
            .database
            .commit_snapshot(proposal, runtime_reloaded.then_some(true), false)
        {
            Ok(snapshot) => snapshot,
            Err(error) => {
                if before_status.running {
                    let rollback_ok = if hot_updated {
                        match state
                            .core
                            .apply_native_app_locks(&before, can_transparent)
                            .await
                        {
                            Ok(Some(_)) => true,
                            Ok(None) | Err(_) => state.reload_for_app_locks(&before).await.is_ok(),
                        }
                    } else if runtime_reloaded {
                        state.reload_for_app_locks(&before).await.is_ok()
                    } else {
                        true
                    };
                    if !rollback_ok {
                        state.core.log(
                            "error",
                            "Failed to restore previous app lock state after DB error".into(),
                        );
                        let _ = state.stop_inner().await;
                    }
                } else if standalone_changed || hot_updated {
                    if before_status.app_lock_standalone {
                        let _ = state
                            .core
                            .start_app_lock_standalone(
                                &before,
                                &tokio_util::sync::CancellationToken::new(),
                            )
                            .await;
                    } else {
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
    if close_connections && status.running && status.active_engine == "Mihomo" {
        let old = &before.desktop_settings;
        let new = &saved.desktop_settings;
        // Compare enabled policies by ID so inserting a rule does not disconnect every
        // later, unchanged application. Reordering shared rules can change precedence.
        let enabled_rules = |desk: &crate::models::DesktopSettings| {
            desk.app_locks
                .iter()
                .filter(|rule| desk.app_locks_enabled && rule.enabled)
                .cloned()
                .collect::<Vec<_>>()
        };
        let previous = enabled_rules(old);
        let current = enabled_rules(new);
        let mut affected = Vec::new();
        for (lhs, rhs) in [(&previous, &current), (&current, &previous)] {
            let shared: Vec<_> = lhs
                .iter()
                .filter(|rule| rhs.iter().any(|other| other.id == rule.id))
                .collect();
            let reordered: Vec<_> = rhs
                .iter()
                .filter(|rule| lhs.iter().any(|other| other.id == rule.id))
                .collect();
            for rule in lhs {
                if (!rhs.contains(rule)
                    || shared.iter().position(|r| r.id == rule.id)
                        != reordered.iter().position(|r| r.id == rule.id)
                    || old.app_lock_strict_unknown != new.app_lock_strict_unknown
                    || old.app_lock_bypass_lan != new.app_lock_bypass_lan)
                    && !affected.contains(rule)
                {
                    affected.push(rule.clone());
                }
            }
        }
        if !affected.is_empty() {
            if let Ok(controller) = state.core.controller().await {
                if let Ok((closed, left)) = close_affected(&controller, &affected).await {
                    closed_connections += closed;
                    remaining_connections += left;
                }
            }
        }
    }
    publish(&app, &saved, &status);

    Ok(SaveAppLocksResult {
        snapshot: saved,
        hot_updated,
        policy_generation,
        closed_connections,
        remaining_connections,
    })
}

#[tokio::test]
async fn targeted_close_ignores_unrelated_connections() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api =
        crate::mihomo::api::Controller::new(listener.local_addr().unwrap().port(), "test".into())
            .unwrap();
    let server = tokio::spawn(async move {
        for (method, body) in [
            (
                "GET /connections ",
                r#"{"connections":[{"id":"one","metadata":{"process":"Target.EXE"}},{"id":"two","metadata":{"process":"other.exe"}}]}"#,
            ),
            ("DELETE /connections/one ", ""),
        ] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with(method), "{line}");
            while line != "\r\n" {
                line.clear();
                assert!(reader.read_line(&mut line).await.unwrap() > 0);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });
    let rule = AppLockRule {
        match_kind: AppLockMatchKind::ProcessName,
        target: "target.exe".into(),
        ..Default::default()
    };
    let result = close_affected(&api, &[rule]).await.unwrap();
    assert_eq!(result, (1, 0));
    server.await.unwrap();
}
