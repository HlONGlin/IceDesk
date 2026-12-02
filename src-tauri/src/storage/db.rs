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

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeTraffic {
    upload_bytes: u64,
    download_bytes: u64,
    today_upload_bytes: u64,
    today_download_bytes: u64,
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

    pub fn startup_snapshot(&self) -> Result<Snapshot> {
        let mut snapshot = self.base_snapshot()?;
        let store = &mut snapshot.store;
        if let Some(current_group) = store.selected_group_id.as_deref() {
            if let Some(node) = store
                .servers
                .iter()
                .find(|node| Some(&node.id) == store.selected_id.as_ref())
            {
                let node_group = node.subscription_id.as_deref().or(node.group_id.as_deref());
                if node_group != Some(current_group) {
                    let node_group = node_group.filter(|id| {
                        store.local_groups.iter().any(|group| group.id == *id)
                            || store.subscriptions.iter().any(|group| group.id == *id)
                    });
                    self.select_group(node_group)?;
                    store.selected_group_id = node_group.map(str::to_owned);
                }
            }
        }
        Ok(snapshot)
    }

    pub fn desktop_settings(&self) -> Result<DesktopSettings> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        get_setting(&connection, "desktop")
    }

    pub fn app_settings(&self) -> Result<AppSettings> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        get_setting(&connection, "app")
    }

    pub fn update_desktop(
        &self,
        edit: impl FnOnce(&mut DesktopSettings),
    ) -> Result<DesktopSettings> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        let mut desktop = get_setting(&connection, "desktop")?;
        edit(&mut desktop);
        set_setting(&connection, "desktop", &desktop)?;
        Ok(desktop)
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

    pub fn save_active_node(&self, id: &str) -> Result<()> {
        let mut connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=?1)",
            [id],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(Error::NotFound);
        }
        let mut store: ServerStore = get_setting(&transaction, "store")?;
        store.selected_id = Some(id.into());
        set_setting(&transaction, "store", &store)?;
        set_setting(&transaction, "resume_core", &true)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn set_tun_enabled(&self, enabled: bool, resume_core: Option<bool>) -> Result<()> {
        let mut connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut desktop: DesktopSettings = get_setting(&transaction, "desktop")?;
        desktop.tun_enabled = enabled;
        set_setting(&transaction, "desktop", &desktop)?;
        if let Some(resume_core) = resume_core {
            set_setting(&transaction, "resume_core", &resume_core)?;
        }
        transaction.commit()?;
        Ok(())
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

    pub fn record_traffic<'a>(
        &self,
        day: NaiveDate,
        entries: impl IntoIterator<Item = (&'a str, u64, u64)>,
    ) -> Result<()> {
        let mut connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let day = day.to_string();
            let mut insert = transaction.prepare_cached("INSERT INTO traffic(node_id, day, upload, download)
                SELECT ?1, ?2, ?3, ?4 WHERE EXISTS(SELECT 1 FROM nodes WHERE id=?1)
                ON CONFLICT(node_id,day) DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download")?;
            for (node_id, upload, download) in entries {
                insert.execute(params![node_id, day, upload, download])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn traffic_totals(&self) -> Result<HashMap<String, NodeTraffic>> {
        let connection = self.0.lock().map_err(|_| Error::InvalidData)?;
        let mut totals = load_traffic(&connection, Local::now().date_naive())?;
        let mut baseline = connection.prepare_cached(
            "SELECT COALESCE(document -> '$.uploadBytes', '0'),
                    COALESCE(document -> '$.downloadBytes', '0') FROM nodes WHERE id=?1",
        )?;
        for (id, traffic) in &mut totals {
            let (upload, download): (String, String) =
                baseline.query_row([id], |row| Ok((row.get(0)?, row.get(1)?)))?;
            traffic.upload_bytes = traffic
                .upload_bytes
                .saturating_add(serde_json::from_str(&upload)?);
            traffic.download_bytes = traffic
                .download_bytes
                .saturating_add(serde_json::from_str(&download)?);
        }
        Ok(totals)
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
    let mut traffic = load_traffic(db, day)?;
    for node in &mut snapshot.store.servers {
        let totals = traffic.remove(&node.id).unwrap_or_default();
        node.upload_bytes = node.upload_bytes.saturating_add(totals.upload_bytes);
        node.download_bytes = node.download_bytes.saturating_add(totals.download_bytes);
        node.today_upload_bytes = Some(totals.today_upload_bytes);
        node.today_download_bytes = Some(totals.today_download_bytes);
    }
    Ok(snapshot)
}

fn load_traffic(db: &Connection, day: NaiveDate) -> Result<HashMap<String, NodeTraffic>> {
    let mut query = db.prepare_cached("SELECT node_id, SUM(upload), SUM(download), SUM(CASE WHEN day=?1 THEN upload ELSE 0 END), SUM(CASE WHEN day=?1 THEN download ELSE 0 END) FROM traffic GROUP BY node_id")?;
    let rows = query
        .query_map([day.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                NodeTraffic {
                    upload_bytes: row.get(1)?,
                    download_bytes: row.get(2)?,
                    today_upload_bytes: row.get(3)?,
                    today_download_bytes: row.get(4)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<HashMap<_, _>>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_whether_to_resume_the_core_across_database_reopens() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("icedesk.sqlite3");
        let db = Database::open(&path).unwrap();
        let mut node = crate::parser::share_links::parse("socks5://example.test:1080").unwrap();
        node.group_id = Some("used".into());
        let id = node.id.clone();
        db.mutate(|snapshot| {
            snapshot.store.local_groups = ["used", "browsed"]
                .map(|group| crate::models::LocalGroup {
                    id: group.into(),
                    name: group.into(),
                    ..Default::default()
                })
                .into();
            snapshot.store.servers.push(node);
            snapshot.store.selected_id = Some(id.clone());
            Ok(())
        })
        .unwrap();
        db.select_group(Some("browsed")).unwrap();
        assert!(!db.resume_core().unwrap());

        assert!(matches!(
            db.save_active_node("missing"),
            Err(Error::NotFound)
        ));
        assert!(!db.resume_core().unwrap());
        db.save_active_node(&id).unwrap();
        drop(db);
        let db = Database::open(&path).unwrap();
        assert!(db.resume_core().unwrap());
        let startup = db.startup_snapshot().unwrap();
        assert_eq!(startup.store.selected_id.as_deref(), Some(id.as_str()));
        assert_eq!(startup.store.selected_group_id.as_deref(), Some("used"));
        assert_eq!(
            db.base_snapshot()
                .unwrap()
                .store
                .selected_group_id
                .as_deref(),
            Some("used")
        );

        db.set_resume_core(false).unwrap();
        db.select_group(None).unwrap();
        drop(db);
        let db = Database::open(&path).unwrap();
        assert!(!db.resume_core().unwrap());
        let startup = db.startup_snapshot().unwrap();
        assert_eq!(startup.store.selected_id.as_deref(), Some(id.as_str()));
        assert_eq!(startup.store.selected_group_id, None);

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
    fn traffic_totals_keep_legacy_bytes_and_batch_only_existing_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("icedesk.sqlite3")).unwrap();
        let mut node = crate::parser::share_links::parse("socks5://example.test:1080").unwrap();
        node.upload_bytes = 100;
        node.download_bytes = u64::MAX;
        let id = node.id.clone();
        db.mutate(|snapshot| {
            snapshot.store.servers.push(node);
            Ok(())
        })
        .unwrap();
        let today = Local::now().date_naive();
        db.record_traffic(today, [(id.as_str(), 10, 5), ("deleted", 1000, 1000)])
            .unwrap();
        db.record_traffic(today.pred_opt().unwrap(), [(id.as_str(), 20, 5)])
            .unwrap();
        let totals = db.traffic_totals().unwrap();
        assert_eq!(totals.len(), 1);
        let totals = &totals[&id];
        assert_eq!(totals.upload_bytes, 130);
        assert_eq!(totals.download_bytes, u64::MAX);
        assert_eq!(totals.today_upload_bytes, 10);
        assert_eq!(totals.today_download_bytes, 5);
        db.clear_traffic().unwrap();
        assert!(db.traffic_totals().unwrap().is_empty());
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
