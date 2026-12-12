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
        builtin_profiles, AppSettings, DesktopSettings, ServerStore,
    },
};

struct DbInner {
    connection: Connection,
    base: Snapshot,
    resume_core: bool,
}

pub struct Database(Mutex<DbInner>);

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
    pub(crate) upload_bytes: u64,
    pub(crate) download_bytes: u64,
    pub(crate) today_upload_bytes: u64,
    pub(crate) today_download_bytes: u64,
}

fn store_metadata(store: &ServerStore) -> ServerStore {
    ServerStore {
        servers: Vec::new(),
        subscriptions: Vec::new(),
        local_groups: Vec::new(),
        selected_id: store.selected_id.clone(),
        selected_group_id: store.selected_group_id.clone(),
        group_order: store.group_order.clone(),
        local_sort: store.local_sort,
    }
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
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -1024;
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
        let schema_version = if cfg!(windows) { 2 } else { 1 };
        let read_version = |db: &Connection| {
            db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
        };
        if read_version(&connection)? < schema_version {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let version = read_version(&transaction)?;
            if version == 0 {
                migrate_bypass_rule_order(&transaction)?;
            }
            #[cfg(windows)]
            if version < 2 {
                migrate_windows_tun_stack(&transaction)?;
            }
            if version < schema_version {
                transaction.pragma_update(None, "user_version", schema_version)?;
            }
            transaction.commit()?;
        }
        let base = load_base(&connection)?;
        let resume_core: bool = get_setting(&connection, "resume_core")?;
        Ok(Self(Mutex::new(DbInner {
            connection,
            base,
            resume_core,
        })))
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        let inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        let mut snapshot = inner.base.clone();
        merge_traffic(&inner.connection, &mut snapshot, Local::now().date_naive())?;
        Ok(snapshot)
    }

    pub fn base_snapshot(&self) -> Result<Snapshot> {
        let inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        Ok(inner.base.clone())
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
        let inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        Ok(inner.base.desktop_settings.clone())
    }

    pub fn app_settings(&self) -> Result<AppSettings> {
        let inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        Ok(inner.base.app_settings.clone())
    }

    pub fn update_desktop(
        &self,
        edit: impl FnOnce(&mut DesktopSettings),
    ) -> Result<DesktopSettings> {
        let mut inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        let mut desktop = inner.base.desktop_settings.clone();
        edit(&mut desktop);
        if desktop != inner.base.desktop_settings {
            set_setting(&inner.connection, "desktop", &desktop)?;
            inner.base.desktop_settings = desktop.clone();
        }
        Ok(desktop)
    }

    pub fn select_group(&self, group: Option<&str>) -> Result<bool> {
        let mut inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        if let Some(id) = group {
            let exists = inner.base.store.local_groups.iter().any(|g| g.id == id)
                || inner.base.store.subscriptions.iter().any(|s| s.id == id);
            if !exists {
                return Err(Error::NotFound);
            }
        }
        if inner.base.store.selected_group_id.as_deref() == group {
            return Ok(false);
        }
        let mut meta = store_metadata(&inner.base.store);
        meta.selected_group_id = group.map(str::to_owned);
        set_setting(&inner.connection, "store", &meta)?;
        inner.base.store.selected_group_id = meta.selected_group_id;
        Ok(true)
    }

    pub fn resume_core(&self) -> Result<bool> {
        let inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        Ok(inner.resume_core)
    }

    pub fn set_resume_core(&self, enabled: bool) -> Result<()> {
        let mut inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        if inner.resume_core != enabled {
            set_setting(&inner.connection, "resume_core", &enabled)?;
            inner.resume_core = enabled;
        }
        Ok(())
    }

    pub fn save_active_node(&self, id: &str) -> Result<()> {
        let mut inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        if !inner.base.store.servers.iter().any(|node| node.id == id) {
            return Err(Error::NotFound);
        }
        let mut meta = store_metadata(&inner.base.store);
        meta.selected_id = Some(id.into());
        let transaction = inner
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_setting(&transaction, "store", &meta)?;
        set_setting(&transaction, "resume_core", &true)?;
        transaction.commit()?;
        inner.base.store.selected_id = meta.selected_id;
        inner.resume_core = true;
        Ok(())
    }

    pub fn set_tun_enabled(&self, enabled: bool, resume_core: Option<bool>) -> Result<()> {
        let mut inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        let mut desktop = inner.base.desktop_settings.clone();
        desktop.tun_enabled = enabled;
        let transaction = inner
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_setting(&transaction, "desktop", &desktop)?;
        if let Some(resume_core) = resume_core {
            set_setting(&transaction, "resume_core", &resume_core)?;
        }
        transaction.commit()?;
        inner.base.desktop_settings = desktop;
        if let Some(resume_core) = resume_core {
            inner.resume_core = resume_core;
        }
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
        let mut inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        let today = Local::now().date_naive();
        let mut after = inner.base.clone();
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
        let next_resume = if after.store.selected_id.is_none() {
            Some(false)
        } else {
            resume_core
        };
        let mut committed = after.clone();
        {
            let DbInner {
                connection,
                base,
                resume_core: current_resume,
            } = &mut *inner;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            save_rows_diff(
                &transaction,
                "nodes",
                &base.store.servers,
                &after.store.servers,
                |node| &node.id,
            )?;
            save_rows_diff(
                &transaction,
                "subscriptions",
                &base.store.subscriptions,
                &after.store.subscriptions,
                |sub| &sub.id,
            )?;
            save_rows_diff(
                &transaction,
                "local_groups",
                &base.store.local_groups,
                &after.store.local_groups,
                |group| &group.id,
            )?;
            let prev_meta = store_metadata(&base.store);
            let next_meta = store_metadata(&after.store);
            if prev_meta != next_meta {
                set_setting(&transaction, "store", &next_meta)?;
            }
            if base.app_settings != after.app_settings {
                set_setting(&transaction, "app", &after.app_settings)?;
            }
            if base.desktop_settings != after.desktop_settings {
                set_setting(&transaction, "desktop", &after.desktop_settings)?;
            }
            if let Some(enabled) = next_resume {
                if *current_resume != enabled {
                    set_setting(&transaction, "resume_core", &enabled)?;
                }
            }
            merge_traffic(&transaction, &mut committed, today)?;
            transaction.commit()?;
            let _ = connection.execute_batch("PRAGMA shrink_memory;");
            *base = after;
            if let Some(enabled) = next_resume {
                *current_resume = enabled;
            }
        }
        Ok(committed)
    }

    pub fn record_traffic<'a>(
        &self,
        day: NaiveDate,
        entries: impl IntoIterator<Item = (&'a str, u64, u64)>,
    ) -> Result<()> {
        let mut inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        let transaction = inner
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let _ = inner.connection.execute_batch("PRAGMA shrink_memory;");
        Ok(())
    }

    pub fn subscription_schedule_items(&self) -> Result<Vec<crate::models::Subscription>> {
        let inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        Ok(inner.base.store.subscriptions.clone())
    }

    pub fn traffic_totals(&self) -> Result<HashMap<String, NodeTraffic>> {
        let inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        let mut totals = load_traffic(&inner.connection, Local::now().date_naive())?;
        if !totals.is_empty() {
            for node in &inner.base.store.servers {
                if let Some(traffic) = totals.get_mut(&node.id) {
                    traffic.upload_bytes = traffic.upload_bytes.saturating_add(node.upload_bytes);
                    traffic.download_bytes =
                        traffic.download_bytes.saturating_add(node.download_bytes);
                }
            }
        }
        Ok(totals)
    }

    pub fn clear_traffic(&self) -> Result<()> {
        let mut inner = self.0.lock().map_err(|_| Error::InvalidData)?;
        let mut cleared_nodes = inner.base.store.servers.clone();
        for node in &mut cleared_nodes {
            node.upload_bytes = 0;
            node.download_bytes = 0;
        }
        {
            let DbInner {
                connection, base, ..
            } = &mut *inner;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            transaction.execute("DELETE FROM traffic", [])?;
            save_rows_diff(
                &transaction,
                "nodes",
                &base.store.servers,
                &cleared_nodes,
                |node| &node.id,
            )?;
            transaction.commit()?;
            let _ = connection.execute_batch("PRAGMA shrink_memory;");
            base.store.servers = cleared_nodes;
        }
        Ok(())
    }
}

fn set_setting(db: &Connection, key: &str, value: &impl Serialize) -> Result<()> {
    let mut stmt = db.prepare_cached("INSERT INTO settings(key, document) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET document=excluded.document WHERE document<>excluded.document")?;
    stmt.execute(params![key, serde_json::to_string(value)?])?;
    Ok(())
}

fn get_setting<T: DeserializeOwned + Default>(db: &Connection, key: &str) -> Result<T> {
    let mut stmt = db.prepare_cached("SELECT document FROM settings WHERE key=?1")?;
    let value: Option<String> = stmt.query_row([key], |row| row.get(0)).optional()?;
    Ok(value
        .map(|json| serde_json::from_str(&json))
        .transpose()?
        .unwrap_or_default())
}

fn load_rows<T: DeserializeOwned>(db: &Connection, table: &str) -> Result<Vec<T>> {
    let mut statement =
        db.prepare_cached(&format!("SELECT document FROM {table} ORDER BY position"))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
    rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
}

fn save_rows_diff<T: Serialize + PartialEq>(
    db: &Connection,
    table: &str,
    before: &[T],
    after: &[T],
    id: impl Fn(&T) -> &str,
) -> Result<()> {
    if before == after {
        return Ok(());
    }
    let after_ids: HashSet<&str> = after.iter().map(&id).collect();
    let mut before_map = HashMap::with_capacity(before.len());
    {
        let mut delete = db.prepare_cached(&format!("DELETE FROM {table} WHERE id=?1"))?;
        for (old_pos, item) in before.iter().enumerate() {
            let key = id(item);
            if !after_ids.contains(key) {
                delete.execute([key])?;
            } else {
                before_map.insert(key, (old_pos, item));
            }
        }
    }
    let mut move_pos =
        db.prepare_cached(&format!("UPDATE {table} SET position=?2 WHERE id=?1"))?;
    let mut upsert = db.prepare_cached(&format!(
        "INSERT INTO {table} (id,position,document) VALUES (?1,?2,?3)
        ON CONFLICT(id) DO UPDATE SET position=excluded.position, document=excluded.document
        WHERE position<>excluded.position OR document<>excluded.document"
    ))?;
    for (position, row) in after.iter().enumerate() {
        let key = id(row);
        match before_map.get(key) {
            Some(&(old_pos, old_row)) if old_row == row => {
                if old_pos != position {
                    move_pos.execute(params![key, position])?;
                }
            }
            _ => {
                upsert.execute(params![key, position, serde_json::to_string(row)?])?;
            }
        }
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

#[cfg(windows)]
fn migrate_windows_tun_stack(db: &Connection) -> Result<()> {
    use crate::models::TunStack;

    let mut settings: DesktopSettings = get_setting(db, "desktop")?;
    // Mixed uses the Windows TCP stack, where the firewall can block TUN traffic.
    if settings.tun_stack == TunStack::Mixed {
        settings.tun_stack = TunStack::Gvisor;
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

fn merge_traffic(db: &Connection, snapshot: &mut Snapshot, day: NaiveDate) -> Result<()> {
    let mut traffic = load_traffic(db, day)?;
    for node in &mut snapshot.store.servers {
        let totals = traffic.remove(&node.id).unwrap_or_default();
        node.upload_bytes = node.upload_bytes.saturating_add(totals.upload_bytes);
        node.download_bytes = node.download_bytes.saturating_add(totals.download_bytes);
        node.today_upload_bytes = Some(totals.today_upload_bytes);
        node.today_download_bytes = Some(totals.today_download_bytes);
    }
    Ok(())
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
            let mut connection = db.0.into_inner().unwrap().connection;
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

            connection = db.0.into_inner().unwrap().connection;
            set_setting(&connection, "desktop", &settings).unwrap();
            let reopened = Database::initialize(connection).unwrap();
            assert_eq!(
                reopened.desktop_settings().unwrap().routing_profiles,
                settings.routing_profiles
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn migrates_legacy_mixed_tun_stack_once() {
        use crate::models::TunStack;

        assert_eq!(DesktopSettings::default().tun_stack, TunStack::Gvisor);
        for (legacy, expected) in [
            (TunStack::Mixed, TunStack::Gvisor),
            (TunStack::System, TunStack::System),
            (TunStack::Gvisor, TunStack::Gvisor),
        ] {
            let db = Database::initialize(Connection::open_in_memory().unwrap()).unwrap();
            let mut settings = db.desktop_settings().unwrap();
            settings.tun_stack = legacy;
            settings.tun_enabled = true;
            let connection = db.0.into_inner().unwrap().connection;
            set_setting(&connection, "desktop", &settings).unwrap();
            connection.pragma_update(None, "user_version", 1).unwrap();

            let db = Database::initialize(connection).unwrap();
            settings.tun_stack = expected;
            assert_eq!(db.desktop_settings().unwrap(), settings);

            db.update_desktop(|desk| desk.tun_stack = TunStack::Mixed)
                .unwrap();
            let db = Database::initialize(db.0.into_inner().unwrap().connection).unwrap();
            assert_eq!(db.desktop_settings().unwrap().tun_stack, TunStack::Mixed);
        }
    }

    #[test]
    fn differential_row_updates_preserve_reordered_and_edited_nodes_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("icedesk.sqlite3");
        let db = Database::open(&path).unwrap();
        let a = crate::parser::share_links::parse("socks5://127.0.0.1:1080#A").unwrap();
        let b = crate::parser::share_links::parse("socks5://127.0.0.1:1081#B").unwrap();
        let c = crate::parser::share_links::parse("socks5://127.0.0.1:1082#C").unwrap();
        let ids = [a.id.clone(), b.id.clone(), c.id.clone()];
        db.mutate(|snapshot| {
            snapshot.store.servers = vec![a, b, c];
            Ok(())
        })
        .unwrap();

        // Position-only reorder (zero document rewrites needed)
        db.mutate(|snapshot| {
            snapshot.store.servers.swap(0, 2);
            Ok(())
        })
        .unwrap();

        // Single-row edit + single-row delete
        db.mutate(|snapshot| {
            snapshot.store.servers[0].latency_ms = Some(18);
            snapshot.store.servers.remove(1);
            Ok(())
        })
        .unwrap();

        drop(db);
        let reopened = Database::open(&path).unwrap();
        let servers = reopened.base_snapshot().unwrap().store.servers;
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].id, ids[2]);
        assert_eq!(servers[0].latency_ms, Some(18));
        assert_eq!(servers[1].id, ids[0]);
    }
}
