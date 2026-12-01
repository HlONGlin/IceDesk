use tauri::AppHandle;
use tauri_plugin_clipboard_manager::ClipboardExt;

use crate::{
    error::{Error, Result},
    storage::db::Snapshot,
};

use super::subscription::http_port;

pub fn available(snapshot: &Snapshot) -> bool {
    snapshot.app_settings.socks_enabled || http_port(snapshot).is_some()
}

pub fn copy(app: &AppHandle, snapshot: &Snapshot, shell: &str) -> Result<()> {
    app.clipboard()
        .write_text(command(snapshot, shell)?)
        .map_err(|_| Error::Platform)
}

fn command(snapshot: &Snapshot, shell: &str) -> Result<String> {
    let mut values = Vec::new();
    if let Some(port) = http_port(snapshot) {
        let endpoint = format!("http://127.0.0.1:{port}");
        values.extend([("HTTP_PROXY", endpoint.clone()), ("HTTPS_PROXY", endpoint)]);
    }
    if snapshot.app_settings.socks_enabled {
        values.push((
            "ALL_PROXY",
            format!("socks5h://127.0.0.1:{}", snapshot.app_settings.socks_port),
        ));
    }
    if values.is_empty() {
        return Err(Error::CoreUnavailable);
    }
    // Lowercase variables are required by curl for HTTP in Unix shells.
    match shell {
        "powershell" => Ok(values
            .iter()
            .map(|(key, value)| format!("$env:{key} = '{value}'"))
            .collect::<Vec<_>>()
            .join("; ")),
        "cmd" => Ok(values
            .iter()
            .map(|(key, value)| format!(r#"set "{key}={value}""#))
            .collect::<Vec<_>>()
            .join(" && ")),
        "bash" => Ok(format!(
            "export {}",
            values
                .iter()
                .map(|(key, value)| format!("{}='{value}'", key.to_ascii_lowercase()))
                .collect::<Vec<_>>()
                .join(" ")
        )),
        _ => Err(Error::InvalidData),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_split_and_disabled_ports_generate_the_correct_commands() {
        let mut snapshot = Snapshot::default();
        snapshot.app_settings.socks_enabled = true;
        snapshot.app_settings.http_enabled = true;
        snapshot.app_settings.socks_port = 18080;
        snapshot.app_settings.http_port = 18081;
        assert_eq!(command(&snapshot, "bash").unwrap(), "export http_proxy='http://127.0.0.1:18080' https_proxy='http://127.0.0.1:18080' all_proxy='socks5h://127.0.0.1:18080'");
        snapshot.desktop_settings.mixed_port_enabled = false;
        assert!(command(&snapshot, "cmd")
            .unwrap()
            .contains("http://127.0.0.1:18081"));
        snapshot.app_settings.http_enabled = false;
        assert_eq!(
            command(&snapshot, "powershell").unwrap(),
            "$env:ALL_PROXY = 'socks5h://127.0.0.1:18080'"
        );
        snapshot.app_settings.socks_enabled = false;
        assert!(!available(&snapshot));
        assert!(command(&snapshot, "bash").is_err());
    }
}
