use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Local;

use super::{clash_yaml, deep_link, parse_text, share_links};
use crate::{
    models::{
        backup::BackupDocument, AppSettings, LocalGroup, Protocol, ServerStore, Subscription,
    },
    storage::db::Database,
};

macro_rules! uri_roundtrips {
    ($($name:ident: $value:literal,)*) => {$ (
        #[test]
        fn $name() {
            let actual = share_links::parse($value).expect("parse");
            let encoded = share_links::export(&actual).expect("export");
            let loaded = share_links::parse(&encoded).expect("reparse");
            assert_eq!(actual.protocol, loaded.protocol);
            assert_eq!(actual.name, loaded.name);
            assert_eq!(actual.address, loaded.address);
            assert_eq!(actual.port, loaded.port);
            assert_eq!(actual.username, loaded.username);
            assert_eq!(actual.password, loaded.password);
            assert_eq!(actual.uuid, loaded.uuid);
            assert_eq!(actual.tls, loaded.tls);
        }
    )*};
}

uri_roundtrips! {
    vmess_aead: "vmess://00000000-0000-4000-8000-000000000001@example.test:443?type=ws#VMess",
    vless: "vless://00000000-0000-4000-8000-000000000001@[2001:db8::1]:443?security=reality&pbk=abcd&sid=42&type=xhttp#VLESS",
    trojan: "trojan://secret@example.test:443#Trojan",
    shadowsocks_plain: "ss://aes-128-gcm:secret@example.test:1234#SS",
    shadowsocks_sip002: "ss://YWVzLTEyOC1nY206c2VjcmV0@example.test:1234#SS",
    hysteria: "hysteria://secret@example.test:443#Hy",
    hy: "hy://secret@example.test:443#Hy",
    hysteria2: "hysteria2://secret@example.test:443#Hy2",
    hy2: "hy2://secret@example.test:443#Hy2",
    tuic_v4: "tuic://secret@example.test:443#TUIC",
    tuic_v5: "tuic://00000000-0000-4000-8000-000000000001:secret@example.test:443#TUIC",
    wireguard: "wireguard://secret@example.test:51820?public-key=public#WG",
    wg: "wg://secret@example.test:51820#WG",
    socks: "socks://user:secret@example.test:1080#SOCKS",
    socks5: "socks5://user:secret@example.test:1080#SOCKS5",
    socks5h: "socks5h://user:secret@example.test:1080#SOCKS5h",
    http: "http://user:secret@example.test:10809#HTTP",
    https: "https://user:secret@example.test:10809#HTTPS",
    mieru: "mieru://user:secret@example.test:1234#Mieru",
    mierus: "mierus://user:secret@example.test:1234#Mieru",
    anytls: "anytls://secret@example.test:443#AnyTLS",
    sudoku: "sudoku://secret@example.test:443#Sudoku",
}

macro_rules! bad_links {
    ($($name:ident: $value:literal,)*) => {$ (
        #[test]
        fn $name() { assert!(share_links::parse($value).is_err()); }
    )*};
}

bad_links! {
    invalid_0: "bad",
    invalid_1: "fake://u@example.test:443",
    invalid_2: "vless://example.test:443",
    invalid_3: "ss://not_base64",
    invalid_4: "ssr://not_base64",
    invalid_5: "anytls://example.test:443",
    invalid_6: "socks://",
    invalid_7: "http://example.test:0",
    invalid_8: "hy2://example.test:65536",
}

#[test]
fn vmess_base64_json() {
    let data = URL_SAFE_NO_PAD.encode(r#"{"ps":"Ice","add":"example.test","port":"443","id":"00000000-0000-4000-8000-000000000001","net":"ws","tls":"tls"}"#);
    let node = share_links::parse(&format!("vmess://{data}")).unwrap();
    assert_eq!(node.name, "Ice");
    assert_eq!(node.network, "ws");
    assert_eq!(node.tls, "tls");
}

#[test]
fn shadowsocks_legacy() {
    let content = URL_SAFE_NO_PAD.encode("aes-128-gcm:secret@[2001:db8::1]:8388");
    let node = share_links::parse(&format!("ss://{content}#Ice")).unwrap();
    assert_eq!(node.address, "2001:db8::1");
    assert_eq!(node.password, "secret");
}

#[test]
fn shadowsocksr_roundtrip() {
    let auth = URL_SAFE_NO_PAD.encode("secret");
    let name = URL_SAFE_NO_PAD.encode("冰蓝");
    let payload = URL_SAFE_NO_PAD.encode(format!(
        "example.test:8388:origin:aes-256-cfb:plain:{auth}/?remarks={name}"
    ));
    let original = share_links::parse(&format!("ssr://{payload}")).unwrap();
    let read = share_links::parse(&share_links::export(&original).unwrap()).unwrap();
    assert_eq!(read.name, "冰蓝");
    assert_eq!(read.protocol, Protocol::Shadowsocksr);
    assert_eq!(read.password, "secret");
}

#[test]
fn base64_mixed_subscription() {
    let links =
        URL_SAFE_NO_PAD.encode("trojan://x@example.test:443\ninvalid\nsocks5://example.test:1080");
    let result = parse_text(&links).unwrap();
    assert_eq!(result.nodes.len(), 2);
    assert_eq!(result.invalid, 1);
}

#[test]
fn sip008_keeps_plugin() {
    let result = parse_text(r#"{"version":1,"servers":[{"server":"example.test","server_port":443,"method":"aes-128-gcm","password":"s","plugin":"v2ray-plugin","plugin_opts":"tls;host=front.test"}]}"#).unwrap();
    assert_eq!(
        result.nodes[0].protocol_options["plugin"],
        "v2ray-plugin;tls;host=front.test"
    );
}

#[test]
fn yaml_preserves_nested_fields() {
    let text = "proxies:\n  - {name: A, type: vless, server: example.test, port: 443, xhttp-opts: {mode: packet-up}, ech-opts: {enable: true}}\nproxy-groups: []\nrules: [MATCH,DIRECT]";
    let result = parse_text(text).unwrap();
    let raw = result.nodes[0].clash_config.as_ref().unwrap();
    assert_eq!(raw["xhttp-opts"]["mode"], "packet-up");
    assert_eq!(raw["ech-opts"]["enable"], true);
    assert_eq!(result.custom_yaml.as_deref(), Some(text));
}

#[test]
fn yaml_supports_safe_merge() {
    let doc =
        "common: &c {type: http, server: example.test, port: 80}\nproxies: [{name: A, <<: *c}]";
    assert_eq!(parse_text(doc).unwrap().nodes[0].name, "A");
}

#[test]
fn yaml_rejects_recursive_alias() {
    assert!(clash_yaml::checked_value("root: &root [*root]").is_err());
}

#[test]
fn yaml_rejects_deep_input() {
    assert!(clash_yaml::checked_value(&format!("{}0{}", "[".repeat(21), "]".repeat(21))).is_err());
}

#[test]
fn yaml_rejects_multiple_docs() {
    assert!(clash_yaml::checked_value("a: 1\n---\nb: 2").is_err());
}

#[test]
fn yaml_rejects_large_input() {
    assert!(clash_yaml::checked_value(&" ".repeat(super::MAX_IMPORT_BYTES + 1)).is_err());
}

#[test]
fn deep_link_five_actions() {
    for prefix in [
        "icedesk://install-config",
        "iceflow://import-config",
        "clash://install-config",
        "v2rayn://install-sub",
        "sing-box://import-remote-profile",
    ] {
        let link = format!("{prefix}?url=https%3A%2F%2Fexample.test%2Fsub%3Ftoken%3Ddemo&name=Ice");
        assert!(
            matches!(deep_link::parse(&link).unwrap(), deep_link::DeepLink::Subscription { name, .. } if name == "Ice")
        );
    }
}

#[test]
fn deep_link_nodes_and_invalid_target() {
    assert!(matches!(
        deep_link::parse("trojan://x@example.test:443").unwrap(),
        deep_link::DeepLink::Node { .. }
    ));
    assert!(deep_link::parse("icedesk://install-config?url=file%3A%2F%2Fetc%2Fhosts").is_err());
    assert!(deep_link::parse("clash://bad?url=https%3A%2F%2Fexample.test").is_err());
}

#[test]
fn backup_v1_roundtrip() {
    let node = share_links::parse("socks5://example.test:1080").unwrap();
    let store = ServerStore {
        selected_id: Some(node.id.clone()),
        servers: vec![node],
        ..ServerStore::default()
    };
    let doc = BackupDocument::new(store.clone(), AppSettings::default());
    let encoded = doc.encode().unwrap();
    let decoded = BackupDocument::decode(&encoded).unwrap();
    assert_eq!(decoded.store, store);
    assert_eq!(decoded.settings, doc.settings);
}

#[test]
fn backup_rejects_invalid_version() {
    assert!(BackupDocument::decode(
        br#"{"format":"IceFlow","version":2,"store":{},"settings":{}}"#
    )
    .is_err());
}

#[test]
fn backup_rejects_duplicate_nodes() {
    let node = share_links::parse("socks5://example.test:1080").unwrap();
    let store = ServerStore {
        servers: vec![node.clone(), node],
        ..ServerStore::default()
    };
    assert!(BackupDocument::new(store, AppSettings::default())
        .encode()
        .is_err());
}

#[test]
fn backup_rejects_insecure_subscription() {
    let sub = Subscription {
        name: "Example".into(),
        url: "http://example.test/sub".into(),
        ..Subscription::default()
    };
    let store = ServerStore {
        subscriptions: vec![sub],
        ..ServerStore::default()
    };
    assert!(BackupDocument::new(store, AppSettings::default())
        .encode()
        .is_err());
}

#[test]
fn db_crud_rollback_and_cross_day_traffic() {
    let db = Database::open(std::path::Path::new(":memory:")).unwrap();
    let node = share_links::parse("socks5://example.test:1080").unwrap();
    let id = node.id.clone();
    db.mutate(|snapshot| {
        let group = LocalGroup {
            name: "Local".into(),
            ..LocalGroup::default()
        };
        snapshot.store.local_groups.push(group);
        snapshot.store.servers.push(node.clone());
        snapshot.store.selected_id = Some(id.clone());
        Ok(())
    })
    .unwrap();
    assert!(db
        .mutate(|snapshot| {
            snapshot.store.servers.push(node);
            Ok(())
        })
        .is_err());
    let today = Local::now().date_naive();
    db.record_traffic(&id, today, 30, 20).unwrap();
    db.record_traffic(&id, today.pred_opt().unwrap(), 8, 40)
        .unwrap();
    let snapshot = db
        .mutate(|snapshot| {
            snapshot.store.servers[0].name = "Updated".into();
            Ok(())
        })
        .unwrap();
    let saved = &snapshot.store.servers[0];
    assert_eq!(
        (
            saved.today_upload_bytes,
            saved.upload_bytes,
            saved.download_bytes
        ),
        (Some(30), 38, 60)
    );
    assert_eq!(saved.name, "Updated");
    db.clear_traffic().unwrap();
    assert_eq!(db.snapshot().unwrap().store.servers[0].upload_bytes, 0);
    db.mutate(|snapshot| {
        snapshot.store.selected_id = None;
        snapshot.store.servers.clear();
        Ok(())
    })
    .unwrap();
    assert!(db.snapshot().unwrap().store.servers.is_empty());
}
