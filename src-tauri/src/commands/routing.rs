use std::collections::HashSet;

use reqwest::Method;
use serde_json::Value;
use tauri::{AppHandle, State};

use crate::{
    error::{Error, Result},
    models::{AppSettings, DesktopSettings, RouteAction, RoutingMode, RoutingProfile, RoutingRule},
    state::AppState,
    storage::db::Snapshot,
};

#[tauri::command]
pub async fn save_routing_profiles(
    app: AppHandle,
    state: State<'_, AppState>,
    profiles: Vec<RoutingProfile>,
) -> Result<Snapshot> {
    let mut ids = HashSet::new();
    if profiles.is_empty()
        || profiles.iter().any(|profile| {
            profile.name.trim().is_empty()
                || profile.id.is_empty()
                || !ids.insert(profile.id.as_str())
        })
    {
        return Err(Error::InvalidData);
    }
    state
        .save_ui(&app, true, |snapshot| {
            snapshot.desktop_settings.routing_profiles = profiles;
            if !snapshot
                .desktop_settings
                .routing_profiles
                .iter()
                .any(|profile| profile.id == snapshot.desktop_settings.active_routing_profile_id)
            {
                snapshot
                    .desktop_settings
                    .active_routing_profile_id
                    .clone_from(&snapshot.desktop_settings.routing_profiles[0].id);
            }
            Ok(())
        })
        .await
}

#[tauri::command]
pub async fn set_active_routing_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Snapshot> {
    set_route_inner(&app, &state, &id, false).await
}

pub async fn set_route(app: &AppHandle, state: &AppState, id: &str) -> Result<Snapshot> {
    set_route_inner(app, state, id, true).await
}

async fn set_route_inner(
    app: &AppHandle,
    state: &AppState,
    id: &str,
    notify_ui: bool,
) -> Result<Snapshot> {
    let apply = |snapshot: &mut Snapshot| {
        if !snapshot
            .desktop_settings
            .routing_profiles
            .iter()
            .any(|profile| profile.id == id)
        {
            return Err(Error::NotFound);
        }
        snapshot.desktop_settings.active_routing_profile_id = id.into();
        Ok(())
    };
    if notify_ui {
        state.save(app, true, apply).await
    } else {
        state.save_ui(app, true, apply).await
    }
}

#[tauri::command]
pub async fn apply_regional_preset(
    app: AppHandle,
    state: State<'_, AppState>,
    preset: String,
) -> Result<Snapshot> {
    if preset == "cn" {
        return set_route_inner(&app, &state, "default", false).await;
    }
    let region = match preset.as_str() {
        "ru" => "Россия",
        "ir" => "ایران",
        _ => return Err(Error::InvalidData),
    };
    state
        .save_ui(&app, true, |snapshot| {
            let id = format!("preset-{preset}");
            if !snapshot
                .desktop_settings
                .routing_profiles
                .iter()
                .any(|profile| profile.id == id)
            {
                snapshot
                    .desktop_settings
                    .routing_profiles
                    .push(RoutingProfile {
                        id: id.clone(),
                        name: region.into(),
                        mode: RoutingMode::Rule,
                        rules: vec![RoutingRule {
                            name: region.into(),
                            action: RouteAction::Direct,
                            ips: vec![format!("geoip:{preset}")],
                            ..RoutingRule::default()
                        }],
                        ..RoutingProfile::default()
                    });
            }
            snapshot.desktop_settings.active_routing_profile_id = id;
            Ok(())
        })
        .await
}

#[tauri::command]
pub async fn refresh_remote_rule_sets(state: State<'_, AppState>) -> Result<()> {
    let controller = state.core.controller().await?;
    let response: Value = controller.json(&["providers", "rules"], &[]).await?;
    if let Some(providers) = response["providers"].as_object() {
        for (name, data) in providers {
            if data["vehicleType"] == "HTTP" {
                controller
                    .change(Method::PUT, &["providers", "rules", name], &[], None)
                    .await?;
            }
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn save_dns_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: AppSettings,
    desktop: DesktopSettings,
) -> Result<Snapshot> {
    state
        .save_ui(&app, true, |snapshot| {
            let app = &mut snapshot.app_settings;
            app.domestic_dns = settings.domestic_dns;
            app.remote_dns = settings.remote_dns;
            app.dns_servers = settings.dns_servers;
            app.dns_proxy_enabled = settings.dns_proxy_enabled;
            app.fake_dns = settings.fake_dns;
            app.ipv6_enabled = settings.ipv6_enabled;
            let current = &mut snapshot.desktop_settings;
            current.fake_ip_range = desktop.fake_ip_range;
            current.fake_ip_range6 = desktop.fake_ip_range6;
            current.fake_ip_filter = desktop.fake_ip_filter;
            current.dns_hosts = desktop.dns_hosts;
            current.proxy_server_dns = desktop.proxy_server_dns;
            current.use_system_hosts = desktop.use_system_hosts;
            current.custom_dns_yaml_enabled = desktop.custom_dns_yaml_enabled;
            current.custom_dns_yaml = desktop.custom_dns_yaml;
            Ok(())
        })
        .await
}

#[tauri::command]
pub async fn save_remote_rule_sets(
    app: AppHandle,
    state: State<'_, AppState>,
    rules: Vec<crate::models::RemoteRoutingRuleSet>,
) -> Result<Snapshot> {
    if rules.len() > 100 {
        return Err(Error::TooLarge);
    }
    for rule in &rules {
        crate::services::subscription::validated_url(&rule.url, false)?;
    }
    state
        .save_ui(&app, true, |snapshot| {
            snapshot.app_settings.remote_rule_sets = rules;
            Ok(())
        })
        .await
}

#[tauri::command]
pub fn export_routing_rules(state: State<'_, AppState>, rules: Vec<RoutingRule>) -> Result<String> {
    let snapshot = state.database.base_snapshot()?;
    crate::mihomo::config_builder::export_rules(&snapshot.store, &rules)
}

#[tauri::command]
pub fn parse_routing_rules(text: String) -> Result<Vec<RoutingRule>> {
    crate::parser::routing::parse_rules(&text)
}
