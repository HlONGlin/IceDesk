use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::Mutex,
};

use chrono::{Local, NaiveDate};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{
    error::{Error, Result},
    models::{
        backup::{validate_settings, validate_store},
        builtin_profiles, AppSettings, DesktopSettings, ServerProfile, ServerStore,
    },
};

pub struct Database(Mutex<Connection>);

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub store: ServerStore,
    pub app_settings: AppSettings,
    pub desktop_settings: DesktopSettings,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        let connection = Connection::open(path)?;
        Self::initialize(connection)
    }

    fn initialize(mut connection: Connection) -> Result<Self> {
        connection.busy_timeout(std::time::Duration::from_secs(3))?;
        connection.execute_batch("
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS nodes (id TEXT PRIMARY KEY, position INTEGER NOT NULL, document TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS subscriptions (id TEXT PRIMARY KEY, position INTEGER NOT NULL, document TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS local_groups (id TEXT PRIMARY KEY, position INTEGER NOT NULL, document TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, document TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS traffic (
                node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                day TEXT NOT NULL, upload INTEGER NOT NULL, download INTEGER NOT NULL,
                PRIMARY KEY(node_id, day)
            );
        ")?;
        if connection.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))? == 0 {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            migrate_bypass_rule_order(&transaction)?;
            transaction.pragma_update(None, "user_version", 1)?;
            transaction.commit()?;
        }
        Ok(Self(Mutex::new(connection)))
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        load(&connection, Local::now().date_naive())
    }

    pub fn base_snapshot(&self) -> Result<Snapshot> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        load_base(&connection)
    }

    pub fn desktop_settings(&self) -> Result<DesktopSettings> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        get_setting(&connection, "desktop")
    }

    pub fn app_settings(&self) -> Result<AppSettings> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        get_setting(&connection, "app")
    }

    pub fn select_group(&self, group: Option<&str>) -> Result<bool> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        if let Some(id) = group {
            let exists: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM local_groups WHERE id=?1 UNION ALL SELECT 1 FROM subscriptions WHERE id=?1)",
                [id],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(Error::NotFound);
            }
        }
        let mut store: ServerStore = get_setting(&connection, "store")?;
        if store.selected_group_id.as_deref() == group {
            return Ok(false);
        }
        store.selected_group_id = group.map(str::to_owned);
        set_setting(&connection, "store", &store)?;
        Ok(true)
    }

    pub fn resume_core(&self) -> Result<bool> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        get_setting(&connection, "resume_core")
    }

    pub fn set_resume_core(&self, enabled: bool) -> Result<()> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        set_setting(&connection, "resume_core", &enabled)
    }

    pub fn mutate(&self, apply: impl FnOnce(&mut Snapshot) -> Result<()>) -> Result<Snapshot> {
        self.mutate_with_resume_core(None, apply)
    }

    pub fn mutate_with_resume_core(
        &self,
        resume_core: Option<bool>,
        apply: impl FnOnce(&mut Snapshot) -> Result<()>,
    ) -> Result<Snapshot> {
        let mut connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let today = Local::now().date_naive();
        let mut after = load_base(&transaction)?;
        apply(&mut after)?;
        validate_store(
            &after.store,
            after.desktop_settings.allow_insecure_subscriptions,
        )?;
        validate_settings(&after.app_settings)?;
        for node in &mut after.store.servers {
            node.today_upload_bytes = None;
            node.today_download_bytes = None;
        }
        save_rows(&transaction, "nodes", &after.store.servers, |node| &node.id)?;
        save_rows(
            &transaction,
            "subscriptions",
            &after.store.subscriptions,
            |sub| &sub.id,
        )?;
        save_rows(
            &transaction,
            "local_groups",
            &after.store.local_groups,
            |group| &group.id,
        )?;
        let metadata = ServerStore {
            servers: vec![],
            subscriptions: vec![],
            local_groups: vec![],
            ..after.store
        };
        set_setting(&transaction, "store", &metadata)?;
        set_setting(&transaction, "app", &after.app_settings)?;
        set_setting(&transaction, "desktop", &after.desktop_settings)?;
        if metadata.selected_id.is_none() {
            set_setting(&transaction, "resume_core", &false)?;
        } else if let Some(enabled) = resume_core {
            set_setting(&transaction, "resume_core", &enabled)?;
        }
        let committed = load(&transaction, today)?;
        transaction.commit()?;
        Ok(committed)
    }

    pub fn record_traffic(
        &self,
        node_id: &str,
        day: NaiveDate,
        upload: u64,
        download: u64,
    ) -> Result<()> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        connection.execute("INSERT INTO traffic(node_id, day, upload, download) VALUES (?1,?2,?3,?4)
            ON CONFLICT(node_id,day) DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download",
            params![node_id, day.to_string(), upload, download])?;
        Ok(())
    }

    pub fn clear_traffic(&self) -> Result<()> {
        let mut connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM traffic", [])?;
        let mut nodes: Vec<ServerProfile> = load_rows(&transaction, "nodes")?;
        for node in &mut nodes {
            node.upload_bytes = 0;
            node.download_bytes = 0;
        }
        save_rows(&transaction, "nodes", &nodes, |node| &node.id)?;
        transaction.commit()?;
        Ok(())
    }
}

fn set_setting(db: &Connection, key: &str, value: &impl Serialize) -> Result<()> {
    db.execute("INSERT INTO settings(key, document) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET document=excluded.document WHERE document<>excluded.document", params![key, serde_json::to_string(value)?])?;
    Ok(())
}

fn get_setting<T: DeserializeOwned + Default>(db: &Connection, key: &str) -> Result<T> {
    let value: Option<String> = db
        .query_row("SELECT document FROM settings WHERE key=?1", [key], |row| {
            row.get(0)
        })
        .optional()?;
    Ok(value
        .map(|json| serde_json::from_str(&json))
        .transpose()?
        .unwrap_or_default())
}

fn load_rows<T: DeserializeOwned>(db: &Connection, table: &str) -> Result<Vec<T>> {
    let mut statement = db.prepare(&format!("SELECT document FROM {table} ORDER BY position"))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
    rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
}

fn save_rows<T: Serialize>(
    db: &Connection,
    table: &str,
    rows: &[T],
    id: impl Fn(&T) -> &str,
) -> Result<()> {
    let ids: HashSet<&str> = rows.iter().map(&id).collect();
    let mut select = db.prepare(&format!("SELECT id FROM {table}"))?;
    let mut delete = db.prepare(&format!("DELETE FROM {table} WHERE id=?1"))?;
    for key in select
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?
    {
        if !ids.contains(key.as_str()) {
            delete.execute([key])?;
        }
    }
    let mut upsert = db.prepare(&format!(
        "INSERT INTO {table} (id,position,document) VALUES (?1,?2,?3)
        ON CONFLICT(id) DO UPDATE SET position=excluded.position, document=excluded.document
        WHERE position<>excluded.position OR document<>excluded.document"
    ))?;
    for (position, row) in rows.iter().enumerate() {
        upsert.execute(params![id(row), position, serde_json::to_string(row)?])?;
    }
    Ok(())
}

fn migrate_bypass_rule_order(db: &Connection) -> Result<()> {
    let mut settings: DesktopSettings = get_setting(db, "desktop")?;
    let bypass = builtin_profiles().remove(0);
    let Some(saved) = settings.routing_profiles.iter_mut().find(|profile| {
        profile.id == bypass.id && profile.is_builtin == Some(true) && profile.mode == bypass.mode
    }) else {
        return Ok(());
    };
    // Upgrade the old stock ordering once, preserving edited rule lists and scheme placement.
    let mut previous = bypass.rules.clone();
    previous.swap(0, 1);
    if saved.rules == previous {
        saved.rules = bypass.rules;
        set_setting(db, "desktop", &settings)?;
    }
    Ok(())
}

fn load_base(db: &Connection) -> Result<Snapshot> {
    let mut store: ServerStore = get_setting(db, "store")?;
    store.servers = load_rows(db, "nodes")?;
    store.local_groups = load_rows(db, "local_groups")?;
    store.subscriptions = load_rows(db, "subscriptions")?;
    Ok(Snapshot {
        store,
        app_settings: get_setting(db, "app")?,
        desktop_settings: get_setting(db, "desktop")?,
    })
}

fn load(db: &Connection, day: NaiveDate) -> Result<Snapshot> {
    let mut snapshot = load_base(db)?;
    let mut query = db.prepare("SELECT node_id, SUM(upload), SUM(download), SUM(CASE WHEN day=?1 THEN upload ELSE 0 END), SUM(CASE WHEN day=?1 THEN download ELSE 0 END) FROM traffic GROUP BY node_id")?;
    let traffic = query
        .query_map([day.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                (
                    row.get::<_, u64>(1)?,
                    row.get::<_, u64>(2)?,
                    row.get::<_, u64>(3)?,
                    row.get::<_, u64>(4)?,
                ),
            ))
        })?
        .collect::<rusqlite::Result<HashMap<_, _>>>()?;
    for node in &mut snapshot.store.servers {
        let &(upload, download, today_up, today_down) =
            traffic.get(&node.id).unwrap_or(&(0, 0, 0, 0));
        node.upload_bytes = node.upload_bytes.saturating_add(upload);
        node.download_bytes = node.download_bytes.saturating_add(download);
        node.today_upload_bytes = Some(today_up);
        node.today_download_bytes = Some(today_down);
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_whether_to_resume_the_core_across_database_reopens() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("icedesk.sqlite3");
        let db = Database::open(&path).unwrap();
        let node = crate::parser::share_links::parse("socks5://example.test:1080").unwrap();
        let id = node.id.clone();
        db.mutate(|snapshot| {
            snapshot.store.servers.push(node);
            snapshot.store.selected_id = Some(id.clone());
            Ok(())
        })
        .unwrap();
        assert!(!db.resume_core().unwrap());

        db.mutate_with_resume_core(Some(true), |_| Ok(())).unwrap();
        drop(db);
        let db = Database::open(&path).unwrap();
        assert!(db.resume_core().unwrap());
        assert_eq!(db.base_snapshot().unwrap().store.selected_id.as_deref(), Some(id.as_str()));

        db.set_resume_core(false).unwrap();
        drop(db);
        let db = Database::open(&path).unwrap();
        assert!(!db.resume_core().unwrap());
        assert_eq!(db.base_snapshot().unwrap().store.selected_id.as_deref(), Some(id.as_str()));

        db.set_resume_core(true).unwrap();
        db.mutate(|snapshot| {
            snapshot.store.selected_id = None;
            snapshot.store.servers.clear();
            Ok(())
        })
        .unwrap();
        assert!(!db.resume_core().unwrap());
    }

    #[test]
    fn persists_group_selection_as_store_metadata() {
        let db = Database::initialize(Connection::open_in_memory().unwrap()).unwrap();
        db.mutate(|snapshot| {
            snapshot.store.local_groups.push(crate::models::LocalGroup {
                id: "local".into(),
                name: "Local".into(),
                ..Default::default()
            });
            snapshot
                .store
                .subscriptions
                .push(crate::models::Subscription {
                    id: "subscription".into(),
                    name: "Subscription".into(),
                    url: "https://example.test/sub".into(),
                    ..Default::default()
                });
            Ok(())
        })
        .unwrap();

        assert!(db.select_group(Some("local")).unwrap());
        assert!(!db.select_group(Some("local")).unwrap());
        assert!(db.select_group(Some("subscription")).unwrap());
        assert!(matches!(
            db.select_group(Some("missing")),
            Err(Error::NotFound)
        ));
        let store = db.base_snapshot().unwrap().store;
        assert_eq!(store.selected_group_id.as_deref(), Some("subscription"));
        assert_eq!(
            (store.local_groups.len(), store.subscriptions.len()),
            (1, 1)
        );
        assert!(db.select_group(None).unwrap());
        assert!(db
            .base_snapshot()
            .unwrap()
            .store
            .selected_group_id
            .is_none());
    }

    #[test]
    fn upgrades_stock_bypass_order_once_and_preserves_custom_rules() {
        for customized in [false, true] {
            let db = Database::initialize(Connection::open_in_memory().unwrap()).unwrap();
            let mut settings = DesktopSettings::default();
            let stock = settings.routing_profiles[0].rules.clone();
            settings.routing_profiles[0].rules.swap(0, 1);
            if customized {
                settings.routing_profiles[0].rules[0].enabled = false;
            }
            let mut connection = db.0.into_inner().unwrap();
            set_setting(&connection, "desktop", &settings).unwrap();
            connection.pragma_update(None, "user_version", 0).unwrap();
            let db = Database::initialize(connection).unwrap();
            let updated = db.desktop_settings().unwrap();
            let expected = if customized {
                &settings.routing_profiles[0].rules
            } else {
                &stock
            };
            assert_eq!(&updated.routing_profiles[0].rules, expected);

            connection = db.0.into_inner().unwrap();
            set_setting(&connection, "desktop", &settings).unwrap();
            let reopened = Database::initialize(connection).unwrap();
            assert_eq!(
                reopened.desktop_settings().unwrap().routing_profiles,
                settings.routing_profiles
            );
        }
    }
}
