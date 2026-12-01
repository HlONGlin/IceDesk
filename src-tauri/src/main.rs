#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    if icedesk_lib::platform::watch_proxy_host() {
        return;
    }
    icedesk_lib::platform::wait_for_previous_instance();
    icedesk_lib::run();
}
