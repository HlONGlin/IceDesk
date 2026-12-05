use std::{
    borrow::Cow,
    fmt::Write as _,
    fs,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use chrono::NaiveDate;

use crate::{mihomo::streams::LogEntry, state::AppState};

#[derive(Default)]
pub struct LogWriter {
    last_cleanup: Option<(NaiveDate, u64)>,
    open_file: Option<(PathBuf, NaiveDate, BufWriter<fs::File>)>,
    buffer: String,
}

impl LogWriter {
    pub fn persist(&mut self, state: &AppState, entries: &[LogEntry]) {
        let Ok(settings) = state.database.app_settings() else {
            return;
        };
        self.write_batch(
            &state.directory.join("logs"),
            chrono::Local::now().date_naive(),
            settings.log_retention_days,
            entries,
        );
    }

    fn write_batch(&mut self, dir: &Path, today: NaiveDate, days: u64, entries: &[LogEntry]) {
        let days = days.min(365);
        if self.last_cleanup != Some((today, days)) {
            if days == 0 {
                self.open_file = None;
            }
            if fs::create_dir_all(dir).is_err() {
                return;
            }
            if prune(dir, today, days).is_ok() {
                self.last_cleanup = Some((today, days));
            }
        }
        if days == 0 || entries.is_empty() {
            return;
        }

        self.buffer.clear();
        for entry in entries {
            let message = if entry.message.contains(['\r', '\n']) {
                Cow::Owned(entry.message.replace(['\r', '\n'], " "))
            } else {
                Cow::Borrowed(entry.message.as_str())
            };
            let _ = writeln!(
                self.buffer,
                "{} {} {} {}",
                entry.timestamp, entry.level, entry.source, message
            );
        }

        let needs_reopen = self
            .open_file
            .as_ref()
            .is_none_or(|(open_dir, open_day, _)| open_dir != dir || *open_day != today);
        if needs_reopen {
            self.open_file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(format!("{today}.log")))
                .ok()
                .map(|file| (dir.to_path_buf(), today, BufWriter::new(file)));
        }

        let ok = self.open_file.as_mut().is_some_and(|(_, _, writer)| {
            writer.write_all(self.buffer.as_bytes()).is_ok() && writer.flush().is_ok()
        });
        if !ok {
            self.open_file = None;
            self.last_cleanup = None;
        }
    }
}

fn prune(dir: &Path, today: NaiveDate, days: u64) -> std::io::Result<()> {
    let oldest = today
        .checked_sub_days(chrono::Days::new(days))
        .unwrap_or(today);
    for file in fs::read_dir(dir)?.flatten() {
        let name = file.file_name();
        let date = name
            .to_str()
            .and_then(|name| name.strip_suffix(".log"))
            .and_then(|date| NaiveDate::parse_from_str(date, "%Y-%m-%d").ok());
        if date.is_some_and(|date| days == 0 || date < oldest) {
            let _ = fs::remove_file(file.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mihomo::streams::log_entry;

    #[test]
    fn appends_batches_and_refreshes_retention_after_settings_change() {
        let dir = tempfile::tempdir().unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 12, 2).unwrap();
        let expired = dir.path().join("2026-11-27.log");
        let keep = dir.path().join("2026-12-01.log");
        let current = dir.path().join("2026-12-02.log");
        fs::write(&expired, "old").unwrap();
        fs::write(&keep, "recent").unwrap();
        let logs = [
            log_entry("info", "app", "first\nline".into()),
            log_entry("info", "app", "second line".into()),
        ];
        let mut writer = LogWriter::default();
        writer.write_batch(dir.path(), today, 3, &logs);
        writer.write_batch(dir.path(), today, 3, &logs);
        assert!(!expired.exists());
        assert!(keep.exists());
        let text = fs::read_to_string(&current).unwrap();
        assert_eq!(text.lines().count(), 4);
        assert_eq!(text.matches("first line").count(), 2);
        writer.write_batch(dir.path(), today, 0, &logs);
        assert!(!keep.exists());
        assert!(!current.exists());
    }
}
