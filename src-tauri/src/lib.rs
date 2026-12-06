use tauri::{Emitter, Manager, RunEvent, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_deep_link::DeepLinkExt;

pub mod commands;

pub mod error;
pub mod mihomo;
pub mod models;
pub mod parser;
pub mod platform;
pub mod services;
pub mod state;
pub mod storage;

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            services::tray::show_window(app);
            if app.try_state::<state::AppState>().is_some() {
                commands::import_export::receive_arguments(app, args.into_iter());
            }
        }))
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_denylist(&["tray-menu"])
                .with_state_flags(
                    tauri_plugin_window_state::StateFlags::all()
                        .difference(tauri_plugin_window_state::StateFlags::DECORATIONS),
                )
                .build(),
        )
        .invoke_handler(tauri::generate_handler![
            #[cfg(windows)]
            services::tray::popup::tray_menu_state,
            #[cfg(windows)]
            services::tray::popup::tray_menu_action,
            commands::system::bootstrap_state,
            commands::system::get_node_traffic_totals,
            commands::system::open_config_dir,
            commands::system::open_log_dir,
            commands::system::restart_as_admin,
            commands::system::list_uwp_apps,
            commands::system::apply_uwp_exemptions,
            commands::system::check_updates,
            commands::system::copy_terminal_proxy,
            commands::system::geo_status,
            commands::system::update_app,
            commands::system::update_mihomo_core,
            commands::system::update_geo_assets,
            commands::system::set_core_path,
            commands::system::export_diagnostics,
            commands::system::exit_app,
            commands::servers::save_server,
            commands::servers::delete_servers,
            commands::servers::clone_servers,
            commands::servers::move_servers_to_group,
            commands::servers::reorder_servers,
            commands::servers::deduplicate_servers,
            commands::servers::remove_invalid_servers,
            commands::servers::node_from_yaml,
            commands::servers::node_to_yaml,
            commands::subscriptions::save_local_group,
            commands::subscriptions::delete_local_group,
            commands::subscriptions::save_subscription,
            commands::subscriptions::convert_group,
            commands::subscriptions::delete_subscription,
            commands::subscriptions::reorder_groups,
            commands::subscriptions::update_subscriptions,
            commands::subscriptions::cancel_subscriptions,
            commands::core::set_active_server,
            commands::core::reload_core,
            commands::core::cancel_core_change,
            commands::core::stop_core,
            commands::core::set_system_proxy_mode,
            commands::core::set_tun_enabled,
            commands::core::set_clash_mode,
            commands::import_export::parse_import_preview,
            commands::import_export::drain_deep_links,
            commands::import_export::commit_import,
            commands::import_export::scan_screen_qr,
            commands::import_export::scan_image_qr,
            commands::import_export::export_share_urls,
            commands::import_export::export_mihomo_yaml,
            commands::import_export::export_iceflow_backup,
            commands::import_export::import_iceflow_backup,
            commands::import_export::export_desktop_snapshot,
            commands::import_export::import_desktop_snapshot,
            commands::import_export::preview_v2rayn_backup,
            commands::import_export::save_export_file,
            commands::routing::save_routing_profiles,
            commands::routing::set_active_routing_profile,
            commands::routing::apply_regional_preset,
            commands::routing::refresh_remote_rule_sets,
            commands::routing::save_dns_settings,
            commands::routing::save_remote_rule_sets,
            commands::routing::parse_routing_rules,
            commands::routing::export_routing_rules,
            commands::speedtest::run_tcping,
            commands::speedtest::run_real_delay_test,
            commands::speedtest::run_speed_test,
            commands::speedtest::run_udp_test,
            commands::speedtest::run_combined_test,
            commands::speedtest::lookup_exit_ip,
            commands::speedtest::cancel_tests,
            commands::monitor::get_clash_proxies,
            commands::monitor::get_clash_mode,
            commands::monitor::select_clash_proxy,
            commands::monitor::test_clash_group_delay,
            commands::monitor::test_clash_proxy_delay,
            commands::monitor::close_clash_connection,
            commands::monitor::close_all_clash_connections,
            commands::monitor::flush_fakeip_cache,
            commands::monitor::set_connections_visible,
            commands::settings::save_app_settings,
            commands::settings::save_desktop_settings,
            commands::settings::save_workspace,
            commands::subscriptions::select_group,
            commands::settings::clear_traffic_stats,
        ])
        .setup(|app| {
            let state = state::AppState::open(app.handle())?;
            let snapshot = state.database.startup_snapshot()?;
            let events = state.core.subscribe();
            app.manage(state);

            // The page can invoke bootstrap_state as soon as its webview is created.
            let main_window = app
                .config()
                .app
                .windows
                .iter()
                .find(|window| window.label == "main")
                .ok_or("Missing main window configuration")?;
            // Windows draws its own title bar inside the web UI.
            let builder = WebviewWindowBuilder::from_config(app.handle(), main_window)?
                .decorations(!cfg!(windows))
                .shadow(true);
            #[cfg(windows)]
            let builder = builder.additional_browser_args(platform::WEBVIEW_BROWSER_ARGS);
            let main_webview = builder.build()?;
            platform::apply_webview_memory_target(&main_webview);
            services::tray::sync_window(app.handle(), snapshot.desktop_settings.always_on_top);
            services::tray::install(app.handle(), &snapshot)?;
            let _ = commands::settings::register_hotkeys(
                app.handle(),
                &snapshot.desktop_settings.hotkeys,
            );
            platform::hook_shutdown(app.handle());
            if cfg!(target_os = "macos") {
                if let Ok(Some(links)) = app.deep_link().get_current() {
                    for link in links {
                        commands::import_export::receive_deep_link(app.handle(), link.as_str());
                    }
                }
            } else {
                commands::import_export::receive_arguments(app.handle(), std::env::args());
            }
            let handle = app.handle().clone();
            app.deep_link().on_open_url(move |event| {
                for link in event.urls() {
                    commands::import_export::receive_deep_link(&handle, link.as_str());
                }
            });
            if snapshot.desktop_settings.auto_hide_on_start
                && app
                    .state::<state::AppState>()
                    .deep_links
                    .lock()
                    .is_ok_and(|links| links.is_empty())
            {
                services::tray::hide_window(app.handle());
            }
            forward_core_events(app.handle().clone(), events);
            watch_core(app.handle().clone());
            let enable_tun = std::env::args().any(|arg| arg == "--enable-tun");
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                app_handle
                    .state::<state::AppState>()
                    .restore_at_startup(&app_handle, enable_tun)
                    .await;
            });
            commands::subscriptions::schedule(app.handle().clone());
            commands::system::start_update_check(app.handle().clone());
            commands::system::schedule_geo_updates(app.handle().clone());
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    app_handle.exit(0);
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            #[cfg(windows)]
            if window.label() == services::tray::popup::LABEL {
                match event {
                    WindowEvent::Focused(false) => {
                        services::tray::popup::dismiss(window.app_handle());
                    }
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        services::tray::popup::dismiss(window.app_handle());
                    }
                    _ => {}
                }
                return;
            }
            if window.label() == "main" {
                match event {
                    WindowEvent::Resized(_) => {
                        if let Some(webview) = window.app_handle().get_webview_window("main") {
                            if webview.is_minimized().unwrap_or(false) {
                                platform::set_webview_background(&webview, true);
                            }
                        }
                    }
                    WindowEvent::Focused(true) => {
                        if let Some(webview) = window.app_handle().get_webview_window("main") {
                            if !webview.is_minimized().unwrap_or(false) {
                                platform::set_webview_background(&webview, false);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                if let Ok(settings) = window
                    .state::<state::AppState>()
                    .database
                    .desktop_settings()
                {
                    if settings.close_to_tray {
                        api.prevent_close();
                        services::tray::hide_window(window.app_handle());
                    } else if settings.minimize_on_close && window.minimize().is_ok() {
                        api.prevent_close();
                    } else if cfg!(windows) {
                        api.prevent_close();
                        window.app_handle().exit(0);
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("IceDesk desktop host failed to start");
    app.run(|app, event| {
        if let RunEvent::Exit = event {
            let state = app.state::<state::AppState>();
            tauri::async_runtime::block_on(state.shutdown());
        }
    });
}

fn main_window_visible(app: &tauri::AppHandle) -> bool {
    app.get_webview_window("main").is_some_and(|window| {
        window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(false)
    })
}

fn forward_core_events(
    app: tauri::AppHandle,
    mut events: tokio::sync::broadcast::Receiver<mihomo::streams::StreamEvent>,
) {
    use mihomo::streams::StreamEvent;
    tauri::async_runtime::spawn(async move {
        let state = app.state::<state::AppState>();
        let mut traffic = services::traffic::Tracker::default();
        let mut logs = services::logs::LogWriter::default();
        let mut refresh = std::time::Instant::now();
        let mut changed = false;
        loop {
            let event = match events.recv().await {
                Ok(event) => event,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            match event {
                StreamEvent::Traffic(payload) => {
                    if main_window_visible(&app) {
                        let _ = app.emit_to("main", "runtime://traffic", traffic.rates(&payload));
                    }
                }
                StreamEvent::Log(entries) => {
                    let _ = app.emit_to("main", "monitor://log", &entries);
                    logs.persist(&state, &entries);
                }
                StreamEvent::Connections {
                    port,
                    payload,
                    visible,
                } => {
                    changed |= traffic.record(&state, port, &payload);
                    if changed && refresh.elapsed().as_secs() >= 3 {
                        if main_window_visible(&app) {
                            let _ = app.emit_to("main", "traffic://totals-changed", ());
                        }
                        refresh = std::time::Instant::now();
                        changed = false;
                    }
                    if visible && main_window_visible(&app) {
                        let _ = app.emit_to("main", "monitor://connections", payload);
                    }
                }
            }
        }
    });
}

fn watch_core(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<state::AppState>();
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            interval.tick().await;
            let _ = state.poll_runtime(&app).await;
        }
    });
}
