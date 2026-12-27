use std::{
    collections::HashSet,
    io::{Cursor, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;

use crate::{
    error::{Error, Result},
    mihomo::config_builder,
    models::{
        backup::{BackupDocument, MAX_BACKUP_BYTES},
        new_id, RoutingMode, ServerProfile, ServerStore, Subscription,
    },
    parser::{self, deep_link, v2rayn, ImportPreview, MAX_IMPORT_BYTES},
    state::{AppState, ImportData},
    storage::{db::Snapshot, paths::read_limited},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportKind {
    Clipboard,
    File,
    Image,
    Screen,
    DeepLink,
    Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitRequest {
    token: String,
    #[serde(default)]
    import_raw: bool,
}

fn preview(state: &AppState, text: &str, source: &str, deep: bool) -> Result<ImportPreview> {
    let token = new_id();
    let decoded = if deep || (!text.contains('\n') && text.contains("://")) {
        deep_link::parse(text.trim()).ok()
    } else {
        None
    };
    let decoded = if decoded.is_none() && !deep {
        deep_link::plain_subscription(text.trim(), || {
            state
                .database
                .desktop_settings()
                .map(|settings| settings.allow_insecure_subscriptions)
        })?
    } else {
        decoded
    };
    let (view, data) = match decoded {
        Some(deep_link::DeepLink::Subscription { url, name }) => {
            let stored = state.database.base_snapshot()?;
            let duplicate = stored.store.subscriptions.iter().any(|sub| sub.url == url);
            let sub = Subscription {
                name: name.clone(),
                url,
                ..Subscription::default()
            };
            (
                ImportPreview {
                    token: token.clone(),
                    source: source.into(),
                    valid: 0,
                    duplicates: usize::from(duplicate),
                    invalid: 0,
                    protocols: Default::default(),
                    can_import_raw: false,
                    subscription_name: Some(name),
                },
                ImportData::Subscription(Box::new(sub)),
            )
        }
        decoded => {
            if deep && decoded.is_none() {
                return Err(Error::InvalidLink);
            }
            let nodes = parser::parse_text(text)?;
            let existing = state.database.base_snapshot()?;
            (
                nodes.preview(token.clone(), source.into(), &existing.store.servers),
                ImportData::Nodes(nodes),
            )
        }
    };
    stage_import(state, token, data)?;
    Ok(view)
}

fn stage_import(state: &AppState, token: String, data: ImportData) -> Result<()> {
    let mut imports = state.imports.lock().map_err(|_| Error::Busy)?;
    let now = Instant::now();
    imports.retain(|_, (time, _)| now.duration_since(*time) < Duration::from_secs(900));
    if imports.len() >= 16 {
        if let Some(key) = imports
            .iter()
            .min_by_key(|(_, (time, _))| *time)
            .map(|(key, _)| key.clone())
        {
            imports.remove(&key);
        }
    }
    imports.insert(token, (now, data));
    Ok(())
}

#[derive(Serialize)]
pub struct V2raynPreview {
    token: String,
    #[serde(flatten)]
    summary: v2rayn::Summary,
}

#[tauri::command]
pub async fn preview_v2rayn_backup(
    state: State<'_, AppState>,
    path: String,
) -> Result<V2raynPreview> {
    let mut snapshot = state.database.base_snapshot()?;
    let allow_http = snapshot.desktop_settings.allow_insecure_subscriptions;
    let (backup, summary) = tauri::async_runtime::spawn_blocking(move || {
        let backup = v2rayn::read(Path::new(&path), allow_http)?;
        let summary = backup.merge(&mut snapshot.store, allow_http);
        Ok::<_, Error>((backup, summary))
    })
    .await
    .map_err(|_| Error::InvalidData)??;
    let token = new_id();
    stage_import(&state, token.clone(), ImportData::V2rayn(backup))?;
    Ok(V2raynPreview { token, summary })
}

#[tauri::command]
pub async fn parse_import_preview(
    state: State<'_, AppState>,
    kind: ImportKind,
    payload: String,
) -> Result<ImportPreview> {
    let source = match kind {
        ImportKind::Clipboard => "clipboard",
        ImportKind::File => "file",
        ImportKind::Image => "image",
        ImportKind::Screen => "screen",
        ImportKind::DeepLink => "deepLink",
        ImportKind::Text => "text",
    };
    let text = match kind {
        ImportKind::File => {
            let path = Path::new(&payload);
            if !path
                .extension()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|ext| {
                    matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "yaml" | "yml" | "json" | "txt"
                    )
                })
            {
                return Err(Error::InvalidData);
            }
            String::from_utf8(read_limited(path, MAX_IMPORT_BYTES)?)
                .map_err(|_| Error::InvalidData)?
        }
        ImportKind::Image => tauri::async_runtime::spawn_blocking(move || {
            parser::qrcode::image_file(Path::new(&payload))
        })
        .await
        .map_err(|_| Error::Platform)??,
        ImportKind::Screen => tauri::async_runtime::spawn_blocking(parser::qrcode::screen)
            .await
            .map_err(|_| Error::Platform)??,
        _ => payload,
    };
    preview(&state, &text, source, matches!(kind, ImportKind::DeepLink))
}

#[tauri::command]
pub fn drain_deep_links(state: State<'_, AppState>) -> Result<Vec<ImportPreview>> {
    Ok(std::mem::take(
        &mut *state.deep_links.lock().map_err(|_| Error::Busy)?,
    ))
}

pub fn receive_arguments(app: &AppHandle, args: impl Iterator<Item = String>) {
    for link in args.skip(1).filter(|arg| arg.contains("://")) {
        receive_deep_link(app, &link);
    }
}

pub fn receive_deep_link(app: &AppHandle, link: &str) {
    let state = app.state::<AppState>();
    if let Ok(view) = preview(&state, link, "deepLink", true) {
        let _ = queue_import(app, &state, view);
    }
}

fn queue_import(app: &AppHandle, state: &AppState, view: ImportPreview) -> Result<()> {
    {
        let mut pending = state.deep_links.lock().map_err(|_| Error::Busy)?;
        if pending.len() == 16 {
            pending.remove(0);
        }
        pending.push(view);
    }
    crate::services::tray::show_window(app);
    let _ = app.emit_to("main", "import://deeplink", ());
    Ok(())
}

pub async fn import_from_tray(app: &AppHandle, kind: ImportKind) -> Result<()> {
    let state = app.state::<AppState>();
    let view = match kind {
        ImportKind::Clipboard => {
            let text = app.clipboard().read_text().map_err(|_| Error::NoNodes)?;
            parse_import_preview(state, ImportKind::Clipboard, text).await?
        }
        ImportKind::Screen => scan_screen_qr(app.clone(), state).await?,
        _ => return Err(Error::InvalidData),
    };
    queue_import(app, &app.state::<AppState>(), view)
}

#[tauri::command]
pub async fn commit_import(
    app: AppHandle,
    state: State<'_, AppState>,
    request: CommitRequest,
    target_group_id: Option<String>,
) -> Result<ServerStore> {
    let (created, data) = state
        .imports
        .lock()
        .map_err(|_| Error::Busy)?
        .remove(&request.token)
        .ok_or(Error::NotFound)?;
    if created.elapsed() > Duration::from_secs(900) {
        return Err(Error::NotFound);
    }
    let result = state
        .save_ui(&app, false, |snapshot| {
            match &data {
                ImportData::Nodes(parsed) => {
                    let nodes = if request.import_raw {
                        vec![ServerProfile {
                            name: "Mihomo configuration".into(),
                            custom_raw_yaml: Some(
                                parsed.custom_yaml.clone().ok_or(Error::InvalidYaml)?,
                            ),
                            ..ServerProfile::default()
                        }]
                    } else {
                        parsed.nodes.clone()
                    };
                    if nodes.is_empty() {
                        return Err(Error::NoNodes);
                    }
                    let mut seen: HashSet<_> = snapshot
                        .store
                        .servers
                        .iter()
                        .filter(|node| {
                            node.group_id.as_deref().or(node.subscription_id.as_deref())
                                == target_group_id.as_deref()
                        })
                        .map(parser::identity)
                        .collect();
                    for mut node in nodes {
                        if !seen.insert(parser::identity(&node)) {
                            continue;
                        }
                        super::servers::assign_group(
                            &snapshot.store,
                            &mut node,
                            target_group_id.as_deref(),
                        )?;
                        snapshot.store.servers.push(node);
                    }
                }
                ImportData::Subscription(subscription) => {
                    if snapshot
                        .store
                        .subscriptions
                        .iter()
                        .any(|sub| sub.url == subscription.url)
                    {
                        return Err(Error::Mapping("This subscription already exists"));
                    }
                    snapshot.store.group_order.push(subscription.id.clone());
                    snapshot
                        .store
                        .subscriptions
                        .push(subscription.as_ref().clone());
                }
                ImportData::V2rayn(backup) => {
                    backup.merge(
                        &mut snapshot.store,
                        snapshot.desktop_settings.allow_insecure_subscriptions,
                    );
                }
            }
            Ok(())
        })
        .await;
    if result.is_err() {
        if let Ok(mut imports) = state.imports.lock() {
            imports.insert(request.token, (created, data));
        }
    }
    Ok(result?.store)
}

#[tauri::command]
pub async fn scan_screen_qr(app: AppHandle, state: State<'_, AppState>) -> Result<ImportPreview> {
    let window = app.get_webview_window("main");
    let restore = window.as_ref().is_some_and(|window| {
        window.is_visible().unwrap_or(false)
            && !window.is_minimized().unwrap_or(false)
            && window.hide().is_ok()
    });
    if restore {
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    let result = parse_import_preview(state, ImportKind::Screen, String::new()).await;
    if restore {
        crate::services::tray::show_window(&app);
    }
    result
}

#[tauri::command]
pub async fn scan_image_qr(state: State<'_, AppState>, path: String) -> Result<ImportPreview> {
    parse_import_preview(state, ImportKind::Image, path).await
}

#[tauri::command]
pub fn export_share_urls(state: State<'_, AppState>, ids: Vec<String>) -> Result<Vec<String>> {
    let snapshot = state.database.base_snapshot()?;
    let urls = snapshot
        .store
        .servers
        .iter()
        .filter(|node| ids.contains(&node.id))
        .map(parser::share_links::export)
        .collect::<Result<Vec<_>>>()?;
    if urls.is_empty() {
        return Err(Error::NoNodes);
    }
    Ok(urls)
}

#[tauri::command]
pub fn export_mihomo_yaml(state: State<'_, AppState>, server_id: String) -> Result<String> {
    let mut snapshot = state.database.base_snapshot()?;
    snapshot.store.selected_id = Some(server_id);
    let mut config = config_builder::build(&snapshot, 9090, "")?;
    let config = config.as_object_mut().ok_or(Error::InvalidYaml)?;
    config.remove("secret");
    config.remove("external-controller");
    serde_yaml_ng::to_string(config).map_err(|_| Error::InvalidYaml)
}

#[tauri::command]
pub fn export_iceflow_backup(state: State<'_, AppState>, path: String) -> Result<()> {
    let snapshot = state.database.snapshot()?;
    let mut settings = snapshot.app_settings;
    if let Some(route) = snapshot
        .desktop_settings
        .routing_profiles
        .iter()
        .find(|route| route.id == snapshot.desktop_settings.active_routing_profile_id)
    {
        settings.routing_rules.clone_from(&route.rules);
        settings.routing_mode = route.mode;
    }
    let bytes = BackupDocument::new(snapshot.store, settings)
        .encode(snapshot.desktop_settings.allow_insecure_subscriptions)?;
    write_export(Path::new(&path), &bytes)
}

#[tauri::command]
pub async fn import_iceflow_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<Snapshot> {
    let bytes = read_limited(Path::new(&path), MAX_BACKUP_BYTES)?;
    let allow_http = state
        .database
        .desktop_settings()?
        .allow_insecure_subscriptions;
    let document = BackupDocument::decode(&bytes, allow_http)?;
    state.stop_all(&app).await?;
    let snapshot = state
        .save_ui(&app, false, |snapshot| {
            snapshot.store = document.store;
            snapshot.app_settings = document.settings;
            if let Some(route) = snapshot
                .desktop_settings
                .routing_profiles
                .iter_mut()
                .find(|route| route.id == "default")
            {
                route.rules.clone_from(&snapshot.app_settings.routing_rules);
                route.mode = snapshot.app_settings.routing_mode;
            }
            snapshot.desktop_settings.active_routing_profile_id = "default".into();
            super::app_lock::sanitize_app_lock_outbound_targets(snapshot);
            Ok(())
        })
        .await?;
    Ok(snapshot)
}

#[tauri::command]
pub fn export_desktop_snapshot(state: State<'_, AppState>, path: String) -> Result<()> {
    let snapshot = state.database.snapshot()?;
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file(
        "icedesk-v1.json",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .map_err(|_| Error::InvalidData)?;
    let payload = serde_json::to_vec(&snapshot)?;
    if payload.len() > MAX_BACKUP_BYTES {
        return Err(Error::TooLarge);
    }
    zip.write_all(&payload)?;
    let archive = zip.finish().map_err(|_| Error::InvalidData)?.into_inner();
    write_export(Path::new(&path), &archive)
}

#[tauri::command]
pub async fn import_desktop_snapshot(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<Snapshot> {
    let archive = read_limited(Path::new(&path), MAX_BACKUP_BYTES)?;
    let mut zip = zip::ZipArchive::new(Cursor::new(archive)).map_err(|_| Error::InvalidData)?;
    let entry = zip
        .by_name("icedesk-v1.json")
        .map_err(|_| Error::InvalidData)?;
    let mut contents = Vec::new();
    entry
        .take(MAX_BACKUP_BYTES as u64 + 1)
        .read_to_end(&mut contents)?;
    if contents.len() > MAX_BACKUP_BYTES {
        return Err(Error::TooLarge);
    }
    let mut snapshot: Snapshot = serde_json::from_slice(&contents)?;
    snapshot.desktop_settings.system_proxy_mode = crate::models::SystemProxyMode::Unchanged;
    snapshot.desktop_settings.tun_enabled = false;
    snapshot.desktop_settings.core_path = None;
    snapshot.desktop_settings.split_ratio = snapshot.desktop_settings.split_ratio.clamp(0.15, 0.85);
    snapshot.desktop_settings.vertical_split_ratio = snapshot
        .desktop_settings
        .vertical_split_ratio
        .clamp(0.15, 0.85);
    if !snapshot.desktop_settings.split_ratio.is_finite() {
        snapshot.desktop_settings.split_ratio = 0.5;
    }
    if !snapshot.desktop_settings.vertical_split_ratio.is_finite() {
        snapshot.desktop_settings.vertical_split_ratio = 0.5;
    }
    if snapshot.desktop_settings.pac_port < 1024 {
        snapshot.desktop_settings.pac_port = 10810;
    }
    snapshot.desktop_settings.speed_test_concurrency = snapshot
        .desktop_settings
        .speed_test_concurrency
        .clamp(1, 32);
    snapshot.desktop_settings.speed_test_timeout_ms = snapshot
        .desktop_settings
        .speed_test_timeout_ms
        .clamp(200, 30_000);
    snapshot.desktop_settings.geo_update_interval_hours = snapshot
        .desktop_settings
        .geo_update_interval_hours
        .min(720);
    snapshot.desktop_settings.floating_ball_opacity =
        crate::services::floating_ball::clamp_opacity(
            snapshot.desktop_settings.floating_ball_opacity,
        );
    snapshot.desktop_settings.nav_shortcuts = crate::models::sanitize_nav_shortcuts(std::mem::take(
        &mut snapshot.desktop_settings.nav_shortcuts,
    ));
    if snapshot.desktop_settings.routing_profiles.is_empty() {
        snapshot.desktop_settings.routing_profiles = crate::models::builtin_profiles();
    }
    if !snapshot
        .desktop_settings
        .routing_profiles
        .iter()
        .any(|profile| profile.id == snapshot.desktop_settings.active_routing_profile_id)
    {
        snapshot.desktop_settings.active_routing_profile_id = String::from("default");
        snapshot.app_settings.routing_mode = RoutingMode::Rule;
    }
    snapshot.desktop_settings.app_locks =
        super::app_lock::validate_and_normalize_app_locks(snapshot.desktop_settings.app_locks)?;
    super::app_lock::sanitize_app_lock_outbound_targets(&mut snapshot);
    state.stop_all(&app).await?;
    let saved = state
        .save_ui(&app, false, |current| {
            snapshot.desktop_settings.start_on_boot = current.desktop_settings.start_on_boot;
            snapshot.desktop_settings.start_on_boot_as_admin =
                current.desktop_settings.start_on_boot_as_admin;
            *current = snapshot;
            Ok(())
        })
        .await?;
    crate::services::floating_ball::sync_from_settings(
        &app,
        saved.desktop_settings.floating_ball_enabled,
    );
    Ok(saved)
}

pub fn write_export(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(Error::InvalidData)?;
    let stage = parent.join(format!(".icedesk-{}.tmp", new_id()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options
        .open(&stage)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&stage, path));
    if result.is_err() {
        let _ = std::fs::remove_file(stage);
    }
    Ok(result?)
}

#[tauri::command]
pub fn save_export_file(path: String, data: String, base64: bool) -> Result<()> {
    if data.len() > MAX_BACKUP_BYTES {
        return Err(Error::TooLarge);
    }
    let bytes = if base64 {
        parser::share_links::decode_base64_bytes(&data)?
    } else {
        data.into_bytes()
    };
    write_export(Path::new(&path), &bytes)
}
