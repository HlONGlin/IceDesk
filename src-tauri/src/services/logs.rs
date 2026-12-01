use std::{fs, io::Write};

use crate::{mihomo::streams::LogEntry, state::AppState};

pub fn persist(state: &AppState, entries: &[LogEntry]) {
    let Ok(settings) = state.database.app_settings() else {
        return;
    };
    let now = chrono::Local::now().date_naive();
    let dir = state.directory.join("logs");
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let retention = chrono::Days::new(settings.log_retention_days.min(365));
    let oldest = now.checked_sub_days(retention).unwrap_or(now);
    if let Ok(files) = fs::read_dir(&dir) {
        for file in files.flatten() {
            let name = file.file_name();
            let name = name.to_string_lossy();
            if let Some(date) = name
                .strip_suffix(".log")
                .and_then(|date| chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").ok())
            {
                if date < oldest || settings.log_retention_days == 0 {
                    let _ = fs::remove_file(file.path());
                }
            }
        }
    }
    if settings.log_retention_days == 0 {
        return;
    }
    if let Ok(mut log) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(format!("{now}.log")))
    {
        for entry in entries {
            let _ = writeln!(
                log,
                "{} {} {} {}",
                entry.timestamp,
                entry.level,
                entry.source,
                entry.message.replace(['\r', '\n'], " ")
            );
        }
    }
}
