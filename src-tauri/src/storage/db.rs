use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex, RwLock},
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

struct DbCache {
    base: Arc<Snapshot>,
    resume_core: bool,
    traffic: Option<(NaiveDate, HashMap<String, NodeTraffic>)>,
}

pub struct Database {
    connection: Mutex<Connection>,
    cache: RwLock<DbCache>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub store: ServerStore,
    pub app_settings: AppSettings,
    pub desktop_settings: DesktopSettings,
}

#[derive(Clone, Default, Serialize)]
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
            PRAGMA cache_size = -4096;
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
        let base = Arc::new(load_base(&connection)?);
        let resume_core: bool = get_setting(&connection, "resume_core")?;
        Ok(Self {
            connection: Mutex::new(connection),
            cache: RwLock::new(DbCache {
                base,
                resume_core,
                traffic: None,
            }),
        })
    }

    fn cached_traffic(&self, today: NaiveDate) -> Result<HashMap<String, NodeTraffic>> {
        {
            let cache = self.cache.read().map_err(|_| Error::InvalidData)?;
            if let Some((day, totals)) = &cache.traffic {
                if *day == today {
                    return Ok(totals.clone());
                }
            }
        }
        let connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let totals = load_traffic(&connection, today)?;
        if let Ok(mut cache) = self.cache.write() {
            cache.traffic = Some((today, totals.clone()));
        }
        Ok(totals)
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        let today = Local::now().date_naive();
        let traffic = self.cached_traffic(today)?;
        let base = self.base_snapshot_arc()?;
        let mut snapshot = (*base).clone();
        apply_traffic_map(&mut snapshot, &traffic);
        Ok(snapshot)
    }

    pub fn base_snapshot_arc(&self) -> Result<Arc<Snapshot>> {
        let cache = self.cache.read().map_err(|_| Error::InvalidData)?;
        Ok(cache.base.clone())
    }

    pub fn base_snapshot(&self) -> Result<Snapshot> {
        let cache = self.cache.read().map_err(|_| Error::InvalidData)?;
        Ok((*cache.base).clone())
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
        let cache = self.cache.read().map_err(|_| Error::InvalidData)?;
        Ok(cache.base.desktop_settings.clone())
    }

    pub fn app_settings(&self) -> Result<AppSettings> {
        let cache = self.cache.read().map_err(|_| Error::InvalidData)?;
        Ok(cache.base.app_settings.clone())
    }

    pub fn show_traffic_stats(&self) -> bool {
        self.cache
            .read()
            .is_ok_and(|cache| cache.base.app_settings.show_traffic_stats)
    }

    pub fn log_retention_days(&self) -> Option<u64> {
        self.cache
            .read()
            .ok()
            .map(|cache| cache.base.app_settings.log_retention_days)
    }

    pub fn update_desktop(
        &self,
        edit: impl FnOnce(&mut DesktopSettings),
    ) -> Result<DesktopSettings> {
        let connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let mut cache = self.cache.write().map_err(|_| Error::InvalidData)?;
        let mut desktop = cache.base.desktop_settings.clone();
        edit(&mut desktop);
        if desktop != cache.base.desktop_settings {
            set_setting(&connection, "desktop", &desktop)?;
            let mut next = (*cache.base).clone();
            next.desktop_settings = desktop.clone();
            cache.base = Arc::new(next);
        }
        Ok(desktop)
    }

    pub fn select_group(&self, group: Option<&str>) -> Result<bool> {
        let connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let mut cache = self.cache.write().map_err(|_| Error::InvalidData)?;
        if let Some(id) = group {
            let exists = cache.base.store.local_groups.iter().any(|g| g.id == id)
                || cache.base.store.subscriptions.iter().any(|s| s.id == id);
            if !exists {
                return Err(Error::NotFound);
            }
        }
        if cache.base.store.selected_group_id.as_deref() == group {
            return Ok(false);
        }
        let mut meta = store_metadata(&cache.base.store);
        meta.selected_group_id = group.map(str::to_owned);
        set_setting(&connection, "store", &meta)?;
        let mut next = (*cache.base).clone();
        next.store.selected_group_id = meta.selected_group_id;
        cache.base = Arc::new(next);
        Ok(true)
    }

    pub fn resume_core(&self) -> Result<bool> {
        let cache = self.cache.read().map_err(|_| Error::InvalidData)?;
        Ok(cache.resume_core)
    }

    pub fn set_resume_core(&self, enabled: bool) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let mut cache = self.cache.write().map_err(|_| Error::InvalidData)?;
        if cache.resume_core != enabled {
            set_setting(&connection, "resume_core", &enabled)?;
            cache.resume_core = enabled;
        }
        Ok(())
    }

    pub fn save_active_node(&self, id: &str) -> Result<()> {
        let mut connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let mut cache = self.cache.write().map_err(|_| Error::InvalidData)?;
        if !cache.base.store.servers.iter().any(|node| node.id == id) {
            return Err(Error::NotFound);
        }
        let mut meta = store_metadata(&cache.base.store);
        meta.selected_id = Some(id.into());
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_setting(&transaction, "store", &meta)?;
        set_setting(&transaction, "resume_core", &true)?;
        transaction.commit()?;
        let mut next = (*cache.base).clone();
        next.store.selected_id = meta.selected_id;
        cache.base = Arc::new(next);
        cache.resume_core = true;
        Ok(())
    }

    pub fn set_tun_enabled(&self, enabled: bool, resume_core: Option<bool>) -> Result<()> {
        let mut connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let mut cache = self.cache.write().map_err(|_| Error::InvalidData)?;
        let mut desktop = cache.base.desktop_settings.clone();
        desktop.tun_enabled = enabled;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_setting(&transaction, "desktop", &desktop)?;
        if let Some(resume_core) = resume_core {
            set_setting(&transaction, "resume_core", &resume_core)?;
        }
        transaction.commit()?;
        let mut next = (*cache.base).clone();
        next.desktop_settings = desktop;
        cache.base = Arc::new(next);
        if let Some(resume_core) = resume_core {
            cache.resume_core = resume_core;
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
        let mut after = self.base_snapshot()?;
        apply(&mut after)?;
        self.commit_snapshot(after, resume_core, true)
    }

    pub fn commit_snapshot(
        &self,
        mut after: Snapshot,
        resume_core: Option<bool>,
        validate: bool,
    ) -> Result<Snapshot> {
        if validate {
            validate_store(
                &after.store,
                after.desktop_settings.allow_insecure_subscriptions,
            )?;
            validate_settings(&after.app_settings)?;
        }
        for node in &mut after.store.servers {
            node.today_upload_bytes = None;
            node.today_download_bytes = None;
        }
        let next_resume = if after.store.selected_id.is_none() {
            Some(false)
        } else {
            resume_core
        };
        let today = Local::now().date_naive();
        let mut connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let mut cache = self.cache.write().map_err(|_| Error::InvalidData)?;
        let base = &cache.base;
        let nodes_removed = {
            let after_ids: HashSet<&str> = after
                .store
                .servers
                .iter()
                .map(|node| node.id.as_str())
                .collect();
            base.store
                .servers
                .iter()
                .any(|node| !after_ids.contains(node.id.as_str()))
        };
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
            if cache.resume_core != enabled {
                set_setting(&transaction, "resume_core", &enabled)?;
            }
        }
        let traffic = match &cache.traffic {
            Some((day, cached)) if *day == today && !nodes_removed => cached.clone(),
            _ => {
                let fresh = load_traffic(&transaction, today)?;
                cache.traffic = Some((today, fresh.clone()));
                fresh
            }
        };
        transaction.commit()?;
        let mut committed = after.clone();
        apply_traffic_map(&mut committed, &traffic);
        cache.base = Arc::new(after);
        if let Some(enabled) = next_resume {
            cache.resume_core = enabled;
        }
        Ok(committed)
    }

    pub fn record_traffic<'a>(
        &self,
        day: NaiveDate,
        entries: impl IntoIterator<Item = (&'a str, u64, u64)>,
    ) -> Result<()> {
        let mut connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let collected: Vec<(&'a str, u64, u64)> = entries.into_iter().collect();
        if collected.is_empty() {
            return Ok(());
        }
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let day_str = day.to_string();
            let mut insert = transaction.prepare_cached("INSERT INTO traffic(node_id, day, upload, download)
                SELECT ?1, ?2, ?3, ?4 WHERE EXISTS(SELECT 1 FROM nodes WHERE id=?1)
                ON CONFLICT(node_id,day) DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download")?;
            for &(node_id, upload, download) in &collected {
                insert.execute(params![node_id, day_str, upload, download])?;
            }
        }
        transaction.commit()?;
        if let Ok(mut cache) = self.cache.write() {
            let existing_ids: HashSet<String> = cache
                .base
                .store
                .servers
                .iter()
                .map(|node| node.id.clone())
                .collect();
            if let Some((cached_day, totals)) = &mut cache.traffic {
                let is_today = *cached_day == day;
                for (node_id, upload, download) in collected {
                    if !existing_ids.contains(node_id) {
                        continue;
                    }
                    let entry = totals.entry(node_id.to_owned()).or_default();
                    entry.upload_bytes = entry.upload_bytes.saturating_add(upload);
                    entry.download_bytes = entry.download_bytes.saturating_add(download);
                    if is_today {
                        entry.today_upload_bytes = entry.today_upload_bytes.saturating_add(upload);
                        entry.today_download_bytes =
                            entry.today_download_bytes.saturating_add(download);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn subscription_schedule_items(&self) -> Result<Vec<crate::models::Subscription>> {
        let cache = self.cache.read().map_err(|_| Error::InvalidData)?;
        Ok(cache.base.store.subscriptions.clone())
    }

    pub fn traffic_totals(&self) -> Result<HashMap<String, NodeTraffic>> {
        let today = Local::now().date_naive();
        let mut totals = self.cached_traffic(today)?;
        if !totals.is_empty() {
            let base = self.base_snapshot_arc()?;
            for node in &base.store.servers {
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
        let mut connection = self.connection.lock().map_err(|_| Error::InvalidData)?;
        let mut cache = self.cache.write().map_err(|_| Error::InvalidData)?;
        let mut cleared_nodes = cache.base.store.servers.clone();
        for node in &mut cleared_nodes {
            node.upload_bytes = 0;
            node.download_bytes = 0;
        }
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM traffic", [])?;
        save_rows_diff(
            &transaction,
            "nodes",
            &cache.base.store.servers,
            &cleared_nodes,
            |node| &node.id,
        )?;
        transaction.commit()?;
        let mut next = (*cache.base).clone();
        next.store.servers = cleared_nodes;
        cache.base = Arc::new(next);
        cache.traffic = Some((Local::now().date_naive(), HashMap::new()));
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

fn apply_traffic_map(snapshot: &mut Snapshot, traffic: &HashMap<String, NodeTraffic>) {
    for node in &mut snapshot.store.servers {
        let totals = traffic.get(&node.id);
        let upload = totals.map_or(0, |t| t.upload_bytes);
        let download = totals.map_or(0, |t| t.download_bytes);
        let today_upload = totals.map_or(0, |t| t.today_upload_bytes);
        let today_download = totals.map_or(0, |t| t.today_download_bytes);
        node.upload_bytes = node.upload_bytes.saturating_add(upload);
        node.download_bytes = node.download_bytes.saturating_add(download);
        node.today_upload_bytes = Some(today_upload);
        node.today_download_bytes = Some(today_download);
    }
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
            let mut connection = db.connection.into_inner().unwrap();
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

            connection = db.connection.into_inner().unwrap();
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
            let connection = db.connection.into_inner().unwrap();
            set_setting(&connection, "desktop", &settings).unwrap();
            connection.pragma_update(None, "user_version", 1).unwrap();

            let db = Database::initialize(connection).unwrap();
            settings.tun_stack = expected;
            assert_eq!(db.desktop_settings().unwrap(), settings);

            db.update_desktop(|desk| desk.tun_stack = TunStack::Mixed)
                .unwrap();
            let db = Database::initialize(db.connection.into_inner().unwrap()).unwrap();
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
