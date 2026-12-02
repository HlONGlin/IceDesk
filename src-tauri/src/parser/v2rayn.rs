use std::{
    collections::{HashMap, HashSet},
    io::{Cursor, Read},
    net::IpAddr,
    path::Path,
};

use rusqlite::{types::ValueRef, Connection, PrepFlags};
use serde::Serialize;
use serde_json::{json, Map, Value};

use super::share_links::default_reality_mlkem768;
use crate::{
    error::{Error, Result},
    mihomo::config_builder::build_proxy,
    models::{
        backup::MAX_BACKUP_BYTES, LocalGroup, Protocol, ServerProfile, ServerStore, Subscription,
    },
    services::subscription,
    storage::paths::read_limited,
};

type Fields = Map<String, Value>;
const DATABASE: &str = "guiNDB.db";
const CONFIG: &str = "guiNConfig.json";
const INVALID: Error = Error::Mapping("No v2rayN node database or legacy configuration was found");

pub struct Backup {
    store: ServerStore,
    skipped: usize,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub nodes: usize,
    pub subscriptions: usize,
    pub local_groups: usize,
    pub duplicates: usize,
    pub skipped: usize,
}

pub fn read(path: &Path, allow_http: bool) -> Result<Backup> {
    let bytes = read_limited(path, 4 * MAX_BACKUP_BYTES)?;
    if bytes.starts_with(b"SQLite format 3\0") {
        return database(&bytes, allow_http);
    }
    if !bytes.starts_with(b"PK") {
        return legacy(&bytes, allow_http);
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| INVALID)?;
    for name in [DATABASE, CONFIG] {
        let mut entries = archive.file_names().filter(|entry| {
            entry
                .rsplit(['/', '\\'])
                .next()
                .is_some_and(|base| base.eq_ignore_ascii_case(name))
        });
        let Some(entry) = entries.next().map(str::to_owned) else {
            continue;
        };
        if entries.next().is_some() {
            return Err(Error::InvalidData);
        }
        drop(entries);
        let mut contents = Vec::new();
        archive
            .by_name(&entry)
            .map_err(|_| Error::InvalidData)?
            .take(MAX_BACKUP_BYTES as u64 + 1)
            .read_to_end(&mut contents)?;
        if contents.len() > MAX_BACKUP_BYTES {
            return Err(Error::TooLarge);
        }
        return if name == DATABASE {
            database(&contents, allow_http)
        } else {
            legacy(&contents, allow_http)
        };
    }
    Err(INVALID)
}

fn normalized(entries: &Value) -> Vec<Fields> {
    entries
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .map(|fields| {
            fields
                .iter()
                .map(|(key, value)| (key.to_ascii_lowercase(), value.clone()))
                .collect()
        })
        .collect()
}

fn legacy(bytes: &[u8], allow_http: bool) -> Result<Backup> {
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err(Error::TooLarge);
    }
    let config: Value =
        serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))?;
    if !config["vmess"].is_array()
        && !config["subItem"].is_array()
        && !config["groupItem"].is_array()
    {
        return Err(INVALID);
    }
    Ok(convert(
        normalized(&config["vmess"]),
        normalized(&config["subItem"]),
        normalized(&config["groupItem"]),
        allow_http,
    ))
}

fn database(bytes: &[u8], allow_http: bool) -> Result<Backup> {
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err(Error::TooLarge);
    }
    if !bytes.starts_with(b"SQLite format 3\0") {
        return Err(Error::InvalidData);
    }
    let mut db = Connection::open_in_memory()?;
    db.deserialize_read_exact("main", bytes, bytes.len(), true)?;
    db.pragma_update(None, "trusted_schema", false)?;
    let mut profiles = rows(&db, "ProfileItem", "SELECT * FROM ProfileItem")?.ok_or(INVALID)?;
    let extra = rows(&db, "ProfileExItem", "SELECT * FROM ProfileExItem")?.unwrap_or_default();
    let sort_order: HashMap<_, _> = extra
        .iter()
        .map(|row| (text(row, "indexid"), integer(row, "sort")))
        .collect();
    profiles.sort_by_key(|row| {
        sort_order
            .get(text(row, "indexid"))
            .copied()
            .flatten()
            .unwrap_or_default()
    });
    Ok(convert(
        profiles,
        rows(&db, "SubItem", "SELECT * FROM SubItem")?.unwrap_or_default(),
        Vec::new(),
        allow_http,
    ))
}

fn rows(db: &Connection, table: &str, query: &str) -> Result<Option<Vec<Fields>>> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1 COLLATE NOCASE)",
        [table],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    let mut statement = db.prepare_with_flags(query, PrepFlags::SQLITE_PREPARE_NO_VTAB)?;
    let columns: Vec<_> = statement
        .column_names()
        .into_iter()
        .map(str::to_ascii_lowercase)
        .collect();
    let mut result = Vec::new();
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if result.len() >= 50_000 {
            return Err(Error::TooLarge);
        }
        let mut fields = Fields::new();
        for (index, key) in columns.iter().enumerate() {
            let value = match row.get_ref(index)? {
                ValueRef::Integer(value) => json!(value),
                ValueRef::Text(value) => json!(std::str::from_utf8(value).unwrap_or_default()),
                _ => continue,
            };
            fields.insert(key.clone(), value);
        }
        result.push(fields);
    }
    Ok(Some(result))
}

fn text<'a>(fields: &'a Fields, key: &str) -> &'a str {
    fields.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn integer(fields: &Fields, key: &str) -> Option<i64> {
    let value = fields.get(key)?;
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}

fn has_value(fields: &Fields, key: &str) -> bool {
    !matches!(text(fields, key).trim(), "" | "none" | "{}" | "[]")
}

fn flag(fields: &Fields, key: &str) -> Option<bool> {
    fields
        .get(key)?
        .as_bool()
        .or_else(|| match text(fields, key).to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => integer(fields, key).map(|value| value != 0),
        })
}

fn nonempty(value: &str) -> Option<String> {
    (!value.trim().is_empty()).then(|| value.to_owned())
}

fn or<'a>(value: &'a str, fallback: &'a str) -> &'a str {
    if value.is_empty() {
        fallback
    } else {
        value
    }
}

fn extra(fields: &Fields, key: &str) -> Option<Fields> {
    let value = text(fields, key);
    if value.trim().is_empty() || value == "null" {
        return Some(Fields::new());
    }
    let fields: Fields = serde_json::from_str(value).ok()?;
    Some(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_ascii_lowercase(), value))
            .collect(),
    )
}

fn convert(
    mut profiles: Vec<Fields>,
    subscriptions: Vec<Fields>,
    mut locals: Vec<Fields>,
    allow_http: bool,
) -> Backup {
    let mut store = ServerStore::default();
    let mut skipped = 0;
    let mut groups = HashMap::new();
    let mut subscriptions = subscriptions;
    subscriptions.sort_by_key(|row| integer(row, "sort").unwrap_or_default());
    locals.sort_by_key(|row| integer(row, "sort").unwrap_or_default());
    if profiles.iter().any(|row| row.contains_key("sort")) {
        profiles.sort_by_key(|row| integer(row, "sort").unwrap_or_default());
    }
    for (row, is_subscription) in locals
        .iter()
        .map(|row| (row, false))
        .chain(subscriptions.iter().map(|row| (row, true)))
    {
        let source_id = text(row, "id");
        if source_id.is_empty() || groups.contains_key(source_id) {
            skipped += 1;
            continue;
        }
        let name = or(text(row, "remarks").trim(), "v2rayN").to_owned();
        let sub = Subscription {
            name: name.clone(),
            url: text(row, "url").trim().into(),
            enabled: flag(row, "enabled"),
            user_agent: nonempty(text(row, "useragent")),
            request_headers: nonempty(text(row, "requestheaders")),
            include_filter: nonempty(text(row, "filter")),
            updated_at: u64::try_from(integer(row, "updatetime").unwrap_or_default())
                .unwrap_or_default()
                .saturating_mul(1000),
            update_interval_hours: 0,
            ..Subscription::default()
        };
        let registered = is_subscription && subscription::validate(&sub, allow_http).is_ok();
        let id = if registered {
            let id = sub.id.clone();
            store.subscriptions.push(sub);
            id
        } else {
            skipped += usize::from(is_subscription && !sub.url.is_empty());
            let group = LocalGroup {
                name,
                ..Default::default()
            };
            let id = group.id.clone();
            store.local_groups.push(group);
            id
        };
        store.group_order.push(id.clone());
        groups.insert(source_id, (id, registered));
    }
    for row in &profiles {
        let Some(mut profile) = convert_profile(row) else {
            skipped += 1;
            continue;
        };
        if let Some((id, subscription)) = groups
            .get(text(row, "subid"))
            .or_else(|| groups.get(text(row, "groupid")))
        {
            if *subscription {
                profile.subscription_id = Some(id.clone());
                profile.manually_added = flag(row, "issub") == Some(false);
            } else {
                profile.group_id = Some(id.clone());
            }
        }
        store.servers.push(profile);
    }
    Backup { store, skipped }
}

fn convert_profile(row: &Fields) -> Option<ServerProfile> {
    let protocol = match integer(row, "configtype")? {
        1 => Protocol::Vmess,
        3 => Protocol::Shadowsocks,
        4 => Protocol::Socks,
        5 => Protocol::Vless,
        6 => Protocol::Trojan,
        7 => Protocol::Hysteria2,
        8 => Protocol::Tuic,
        9 => Protocol::Wireguard,
        10 => Protocol::Http,
        11 => Protocol::Anytls,
        _ => return None,
    };
    let proto = extra(row, "protoextra")?;
    let transport = extra(row, "transportextra")?;
    let version = integer(row, "configversion").unwrap_or_default();
    let old_secret = if protocol == Protocol::Tuic {
        text(row, "security")
    } else {
        text(row, "id")
    };
    let secret = if version >= 3 && row.contains_key("password") {
        text(row, "password")
    } else {
        or(text(row, "password"), old_secret)
    };
    let address = text(row, "address").trim();
    if address.is_empty()
        || [
            "finalmask",
            "echconfiglist",
            "mldsa65verify",
            "cert",
            "certsha",
            "verifypeercertbyname",
        ]
        .iter()
        .any(|key| has_value(row, key))
    {
        return None;
    }
    let network = match text(row, "network") {
        "" | "tcp" | "raw" => "tcp",
        network @ ("ws" | "httpupgrade" | "grpc" | "xhttp") => network,
        _ => return None,
    };
    if (network == "tcp"
        && !matches!(
            or(text(&transport, "rawheadertype"), text(row, "headertype")),
            "" | "none"
        )
        && matches!(
            protocol,
            Protocol::Vmess | Protocol::Vless | Protocol::Trojan
        ))
        || (network == "grpc"
            && (has_value(&transport, "grpcauthority") || text(&transport, "grpcmode") == "multi"))
        || (network == "xhttp" && (has_value(&transport, "xhttpextra") || has_value(row, "extra")))
    {
        return None;
    }
    let tls = match text(row, "streamsecurity") {
        "" | "none" => "none",
        security @ ("tls" | "reality") => security,
        _ => return None,
    };
    let alpn = row.get("alpn").and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",")
    });
    let mut node = ServerProfile {
        name: or(text(row, "remarks").trim(), address).into(),
        address: address.into(),
        port: u16::try_from(integer(row, "port")?)
            .ok()
            .filter(|&port| port > 0)?,
        protocol,
        network: network.into(),
        tls: tls.into(),
        sni: text(row, "sni").into(),
        alpn: alpn.unwrap_or_else(|| text(row, "alpn").to_owned()),
        fingerprint: text(row, "fingerprint").into(),
        public_key: text(row, "publickey").into(),
        short_id: text(row, "shortid").into(),
        spider_x: text(row, "spiderx").into(),
        allow_insecure: flag(row, "allowinsecure").unwrap_or_default(),
        ..Default::default()
    };
    if matches!(network, "ws" | "httpupgrade" | "xhttp") {
        node.host = or(text(&transport, "host"), text(row, "requesthost")).into();
        node.path = or(text(&transport, "path"), text(row, "path")).into();
    } else if network == "grpc" {
        node.service_name = or(text(&transport, "grpcservicename"), text(row, "path")).into();
    }
    let options = &mut node.protocol_options;
    let mut option = |key: &str, value: &str| {
        if let Some(value) = nonempty(value) {
            options.insert(key.into(), value);
        }
    };
    if network == "xhttp" {
        option("mode", text(&transport, "xhttpmode"));
    }
    match protocol {
        Protocol::Vmess => {
            node.uuid = uuid::Uuid::parse_str(secret).ok()?.to_string();
            node.security = or(
                text(&proto, "vmesssecurity"),
                or(text(row, "security"), "auto"),
            )
            .into();
            node.alter_id = u64::try_from(
                integer(&proto, "alterid")
                    .or_else(|| integer(row, "alterid"))
                    .unwrap_or_default(),
            )
            .ok()?;
        }
        Protocol::Vless => {
            // Xray also accepts labels in place of UUIDs. Mihomo requires a UUID.
            node.uuid = uuid::Uuid::parse_str(secret).ok()?.to_string();
            node.flow = or(text(&proto, "flow"), text(row, "flow")).into();
            node.encryption = or(
                text(&proto, "vlessencryption"),
                or(text(row, "security"), "none"),
            )
            .into();
            node.support_x25519_mlkem768 = flag(row, "supportx25519mlkem768")
                .unwrap_or_else(|| default_reality_mlkem768(&node));
        }
        Protocol::Shadowsocks => {
            node.security = or(text(&proto, "ssmethod"), text(row, "security")).into();
            node.password = secret.into();
            if flag(&proto, "uot") == Some(true) {
                option("udp-over-tcp", "true");
            }
        }
        Protocol::Socks | Protocol::Http => {
            node.username = or(
                text(row, "username"),
                if version < 3 {
                    text(row, "security")
                } else {
                    ""
                },
            )
            .into();
            node.password = secret.into();
            if protocol == Protocol::Http && has_value(&proto, "httpheaders") {
                return None;
            }
        }
        Protocol::Tuic => {
            node.uuid = uuid::Uuid::parse_str(or(text(row, "username"), text(row, "id")))
                .ok()?
                .to_string();
            node.password = secret.into();
            option(
                "congestion-controller",
                or(text(&proto, "congestioncontrol"), text(row, "headertype")),
            );
        }
        Protocol::Hysteria2 => {
            if ["hy2realmurl", "geckominpacketsize", "geckomaxpacketsize"]
                .iter()
                .any(|key| has_value(&proto, key))
            {
                return None;
            }
            node.password = secret.into();
            let salamander = or(
                text(&proto, "salamanderpass"),
                if version < 3 { text(row, "path") } else { "" },
            );
            if !salamander.is_empty() {
                option("obfs", "salamander");
                option("obfs-password", salamander);
            }
            option("ports", or(text(&proto, "ports"), text(row, "ports")));
            for (source, target) in [
                ("upmbps", "up"),
                ("downmbps", "down"),
                ("hopinterval", "hop-interval"),
            ] {
                if let Some(value) = integer(&proto, source).filter(|&value| value > 0) {
                    option(target, &value.to_string());
                }
            }
        }
        Protocol::Wireguard => {
            node.public_key = or(text(&proto, "wgpublickey"), text(row, "publickey")).into();
            if node.public_key.is_empty() {
                return None;
            }
            option("private-key", secret);
            option("pre-shared-key", text(&proto, "wgpresharedkey"));
            let addresses = or(
                text(&proto, "wginterfaceaddress"),
                or(text(row, "requesthost"), "172.16.0.2/32"),
            );
            for address in addresses.split(',').map(str::trim) {
                let ip: IpAddr = address.split('/').next()?.parse().ok()?;
                option(if ip.is_ipv4() { "ip" } else { "ipv6" }, address);
            }
            let reserved = or(
                text(&proto, "wgreserved"),
                if version < 3 { text(row, "path") } else { "" },
            );
            if !reserved.is_empty() {
                let parts = reserved
                    .split(',')
                    .map(|part| part.trim().parse::<u8>())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .ok()?;
                if parts.len() != 3 {
                    return None;
                }
                option("reserved", &json!(parts).to_string());
            }
            let mtu = integer(&proto, "wgmtu")
                .or_else(|| (version < 3).then(|| integer(row, "shortid")).flatten());
            if let Some(mtu) = mtu.filter(|&mtu| mtu > 0) {
                option("mtu", &mtu.to_string());
            }
        }
        _ => node.password = secret.into(),
    }
    if !matches!(protocol, Protocol::Socks | Protocol::Http) && secret.is_empty() {
        return None;
    }
    build_proxy(&node, "").ok()?;
    Some(node)
}

impl Backup {
    pub fn merge(&self, target: &mut ServerStore, allow_http: bool) -> Summary {
        let mut summary = Summary {
            skipped: self.skipped,
            ..Summary::default()
        };
        let mut groups = HashMap::new();
        for source_id in &self.store.group_order {
            let (name, source_sub) = if let Some(sub) = self
                .store
                .subscriptions
                .iter()
                .find(|sub| sub.id == *source_id)
            {
                (sub.name.as_str(), Some(sub))
            } else if let Some(group) = self
                .store
                .local_groups
                .iter()
                .find(|group| group.id == *source_id)
            {
                (group.name.as_str(), None)
            } else {
                continue;
            };
            let destination = if let Some(sub) =
                source_sub.filter(|sub| subscription::validate(sub, allow_http).is_ok())
            {
                let id = target
                    .subscriptions
                    .iter()
                    .find(|existing| existing.url == sub.url)
                    .map(|existing| existing.id.clone())
                    .unwrap_or_else(|| {
                        target.subscriptions.push(sub.clone());
                        target.group_order.push(sub.id.clone());
                        summary.subscriptions += 1;
                        sub.id.clone()
                    });
                (id, true)
            } else {
                let id = target
                    .local_groups
                    .iter()
                    .find(|existing| existing.name == name)
                    .map(|existing| existing.id.clone())
                    .unwrap_or_else(|| {
                        let group = LocalGroup {
                            id: source_id.clone(),
                            name: name.into(),
                            ..Default::default()
                        };
                        target.group_order.push(group.id.clone());
                        target.local_groups.push(group);
                        summary.local_groups += 1;
                        source_id.clone()
                    });
                (id, false)
            };
            groups.insert(source_id, destination);
        }
        let fingerprint = |node: &ServerProfile| {
            let group = node.subscription_id.as_ref().or(node.group_id.as_ref());
            build_proxy(node, "")
                .ok()
                .map(|proxy| (group.cloned(), Value::Object(proxy).to_string()))
        };
        let mut seen: HashSet<_> = target.servers.iter().filter_map(fingerprint).collect();
        for mut node in self.store.servers.iter().cloned() {
            let source_id = node.subscription_id.take().or(node.group_id.take());
            if let Some((id, is_subscription)) = source_id.as_ref().and_then(|id| groups.get(id)) {
                if *is_subscription {
                    node.subscription_id = Some(id.clone());
                } else {
                    node.group_id = Some(id.clone());
                }
            }
            if fingerprint(&node).is_some_and(|key| seen.insert(key)) {
                target.servers.push(node);
                summary.nodes += 1;
            } else {
                summary.duplicates += 1;
            }
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn imports_reality_vision_backup_with_mlkem768() {
        let mut data = json!({"vmess": [{
            "configType": 5,
            "configVersion": 4,
            "address": "node.example.invalid",
            "port": 443,
            "password": "00000000-0000-4000-8000-000000000001",
            "network": "raw",
            "streamSecurity": "reality",
            "fingerprint": "chrome",
            "publicKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "shortId": "1234",
            "protoExtra": "{\"Flow\":\"xtls-rprx-vision\"}"
        }]});
        let backup = legacy(data.to_string().as_bytes(), false).unwrap();
        assert!(backup.store.servers[0].support_x25519_mlkem768);

        data["vmess"][0]["supportX25519Mlkem768"] = json!(false);
        let backup = legacy(data.to_string().as_bytes(), false).unwrap();
        assert!(!backup.store.servers[0].support_x25519_mlkem768);
    }

    #[test]
    fn imports_v7_archive_and_deduplicates_inside_each_group() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DATABASE);
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE SubItem (Id TEXT PRIMARY KEY, Remarks TEXT, Url TEXT, Sort INTEGER, Enabled INTEGER);
             INSERT INTO SubItem VALUES ('sub', 'Feed', 'https://example.invalid/sub', 20, 0), ('local', 'Manual', '', 10, 1);
             CREATE TABLE ProfileItem (IndexId TEXT PRIMARY KEY, ConfigType INTEGER, ConfigVersion INTEGER,
                Remarks TEXT, Address TEXT, Port INTEGER, Password TEXT, Subid TEXT, Network TEXT,
                StreamSecurity TEXT, ProtoExtra TEXT, TransportExtra TEXT, IsSub INTEGER);
             CREATE TABLE ProfileExItem (IndexId TEXT PRIMARY KEY, Sort INTEGER);
             INSERT INTO ProfileExItem VALUES ('a', 20), ('b', 10);",
        ).unwrap();
        let uuid = "12345678-1234-4234-8234-123456789abc";
        for (id, sub, path) in [
            ("a", "sub", "/ws"),
            ("b", "sub", "/other"),
            ("c", "local", "/ws"),
        ] {
            db.execute(
                "INSERT INTO ProfileItem VALUES (?1, 5, 4, ?1, 'node.example.invalid', 443, ?2, ?3,
                'ws', 'tls', '{\"VlessEncryption\":\"none\"}', ?4, 0)",
                rusqlite::params![
                    id,
                    uuid,
                    sub,
                    json!({"Path": path, "Host": "cdn.example.invalid"}).to_string()
                ],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO ProfileItem (IndexId, ConfigType, Remarks) VALUES ('custom', 2, 'Custom')",
            [],
        )
        .unwrap();
        drop(db);
        let zip_path = dir.path().join("backup.zip");
        let mut archive = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
        archive
            .start_file(
                "v2rayN_date/guiConfigs/guiNDB.db",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        archive.write_all(&std::fs::read(&path).unwrap()).unwrap();
        archive.finish().unwrap();

        let backup = read(&zip_path, false).unwrap();
        let mut store = ServerStore {
            selected_id: Some("existing".into()),
            ..Default::default()
        };
        let summary = backup.merge(&mut store, false);
        assert_eq!(
            (
                summary.nodes,
                summary.subscriptions,
                summary.local_groups,
                summary.skipped
            ),
            (3, 1, 1, 1)
        );
        assert_eq!(store.selected_id.as_deref(), Some("existing"));
        assert_eq!(
            store.group_order,
            [
                store.local_groups[0].id.clone(),
                store.subscriptions[0].id.clone()
            ]
        );
        assert_eq!(store.subscriptions[0].enabled, Some(false));
        assert_eq!(store.subscriptions[0].update_interval_hours, 0);
        let feed_nodes = store
            .servers
            .iter()
            .filter(|node| node.subscription_id.is_some())
            .collect::<Vec<_>>();
        assert_eq!(
            feed_nodes
                .iter()
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(feed_nodes[0].path, "/other");
        assert_eq!(feed_nodes[0].host, "cdn.example.invalid");
        assert!(feed_nodes[0].manually_added);
        let second = read(&path, false).unwrap().merge(&mut store, false);
        assert_eq!(
            (
                second.nodes,
                second.subscriptions,
                second.local_groups,
                second.duplicates
            ),
            (0, 0, 0, 3)
        );
    }

    #[test]
    fn migrates_legacy_json_and_keeps_blocked_subscription_nodes_as_local() {
        let data = json!({
            "vmess": [
                {"configType": 3, "address": "ss.example.invalid", "port": 443, "id": "fixture", "security": "aes-128-gcm", "groupId": "group"},
                {"configType": 4, "address": "socks.example.invalid", "port": 1080, "subid": "http"}
            ],
            "groupItem": [{"id": "group", "remarks": "Local"}],
            "subItem": [{"id": "http", "remarks": "Cached feed", "url": "http://example.invalid/sub"}],
        });
        let backup = legacy(data.to_string().as_bytes(), false).unwrap();
        let mut store = ServerStore::default();
        let summary = backup.merge(&mut store, false);
        assert_eq!(
            (
                summary.nodes,
                summary.subscriptions,
                summary.local_groups,
                summary.skipped
            ),
            (2, 0, 2, 1)
        );
        assert_eq!(store.servers[0].password, "fixture");
        assert_eq!(
            store.servers[0].group_id.as_ref(),
            Some(&store.local_groups[0].id)
        );
        assert_eq!(
            store.servers[1].group_id.as_ref(),
            Some(&store.local_groups[1].id)
        );
        assert!(legacy(br#"{"inbound":[]}"#, false).is_err());
    }
}
