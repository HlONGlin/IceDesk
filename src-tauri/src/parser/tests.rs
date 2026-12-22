use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Local;

use super::{clash_yaml, deep_link, parse_text, share_links};
use crate::{
    mihomo::config_builder::build_proxy,
    models::{
        backup::BackupDocument, AppSettings, LocalGroup, Protocol, ServerStore, Subscription,
    },
    storage::db::Database,
};

const VLESS_REALITY: &str = concat!(
    "vless://00000000-0000-4000-8000-000000000001@example.test:443?",
    "encryption=none&flow=xtls-rprx-vision&security=reality&sni=front.test&fp=chrome&",
    "pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=1234&type=tcp&headerType=none"
);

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
fn reality_vision_link_and_subscription_enable_mlkem768() {
    for link in [
        VLESS_REALITY.to_owned(),
        VLESS_REALITY.replace("type=tcp", "type=raw"),
    ] {
        let subscription = URL_SAFE_NO_PAD.encode(&link);
        for input in [&link, &subscription] {
            let result = parse_text(input).unwrap();
            let node = &result.nodes[0];
            assert_eq!(node.network, "tcp");
            assert!(node.support_x25519_mlkem768);
            let proxy = build_proxy(node, "Reality").unwrap();
            assert_eq!(
                proxy["reality-opts"]["support-x25519mlkem768"].as_bool(),
                Some(true)
            );
        }
    }
}

#[test]
fn reality_mlkem768_explicit_value_overrides_import_default() {
    for parameter in ["supportX25519Mlkem768=0", "support-x25519mlkem768=false"] {
        let link = VLESS_REALITY.replacen('?', &format!("?{parameter}&"), 1);
        let mut node = share_links::parse(&link).unwrap();
        assert!(!node.support_x25519_mlkem768);
        let proxy = build_proxy(&node, "Reality").unwrap();
        assert!(proxy["reality-opts"]
            .get("support-x25519mlkem768")
            .is_none());
        for network in ["tcp", "raw"] {
            node.network = network.into();
            let shared = share_links::export(&node).unwrap();
            assert!(!share_links::parse(&shared).unwrap().support_x25519_mlkem768);
        }
    }

    let other = VLESS_REALITY.replace("fp=chrome", "fp=firefox");
    assert!(!share_links::parse(&other).unwrap().support_x25519_mlkem768);
    let enabled = format!("{other}&supportX25519Mlkem768=1");
    assert!(
        share_links::parse(&enabled)
            .unwrap()
            .support_x25519_mlkem768
    );
}

#[test]
fn reality_mlkem768_is_not_inferred_for_other_link_profiles() {
    for (old, new) in [
        ("flow=xtls-rprx-vision", "flow="),
        ("type=tcp", "type=xhttp"),
        ("headerType=none", "headerType=http"),
        ("security=reality", "security=tls"),
        ("sid=1234", "sid="),
    ] {
        let link = VLESS_REALITY.replace(old, new);
        assert!(!share_links::parse(&link).unwrap().support_x25519_mlkem768);
    }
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
        subscriptions: vec![Subscription {
            name: "Example".into(),
            url: "https://example.test/sub".into(),
            ..Subscription::default()
        }],
        ..ServerStore::default()
    };
    let doc = BackupDocument::new(store.clone(), AppSettings::default());
    let encoded = doc.encode(false).unwrap();
    let decoded = BackupDocument::decode(&encoded, false).unwrap();
    assert_eq!(decoded.store, store);
    assert_eq!(decoded.settings, doc.settings);
}

#[test]
fn backup_rejects_invalid_version() {
    assert!(BackupDocument::decode(
        br#"{"format":"IceFlow","version":2,"store":{},"settings":{}}"#,
        false,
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
        .encode(false)
        .is_err());
}

#[test]
fn backup_http_subscription_requires_opt_in() {
    let sub = Subscription {
        name: "Example".into(),
        url: "http://example.test/sub".into(),
        ..Subscription::default()
    };
    let store = ServerStore {
        subscriptions: vec![sub],
        ..ServerStore::default()
    };
    let doc = BackupDocument::new(store.clone(), AppSettings::default());
    assert!(doc.encode(false).is_err());
    let encoded = doc.encode(true).unwrap();
    assert!(BackupDocument::decode(&encoded, false).is_err());
    assert_eq!(BackupDocument::decode(&encoded, true).unwrap().store, store);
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
    db.record_traffic(today, [(id.as_str(), 30, 20)]).unwrap();
    db.record_traffic(today.pred_opt().unwrap(), [(id.as_str(), 8, 40)])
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

#[test]
fn wireguard_uri_maps_address_allowed_ips_dns_and_roundtrips() {
    let uri = concat!(
        "wireguard://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D@example.test:13606?",
        "publickey=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHx8%3D&",
        "address=10.66.0.2%2F32%2C+fd00%3A%3A2%2F128&",
        "dns=1.1.1.1%2C+8.8.8.8&mtu=1420&keepalive=25&allowedips=0.0.0.0%2F0%2C%3A%3A%2F0#",
        "%E6%97%A5%E6%9C%AC1(wg)"
    );
    let node = share_links::parse(uri).expect("parse wireguard uri");
    assert_eq!(node.protocol, Protocol::Wireguard);
    assert_eq!(node.name, "日本1(wg)");
    assert_eq!(node.address, "example.test");
    assert_eq!(node.port, 13606);
    assert_eq!(
        node.public_key,
        "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHx8="
    );
    assert_eq!(
        node.protocol_options.get("private-key").map(String::as_str),
        Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
    );
    assert_eq!(
        node.protocol_options.get("ip").map(String::as_str),
        Some("10.66.0.2/32")
    );
    assert_eq!(
        node.protocol_options.get("ipv6").map(String::as_str),
        Some("fd00::2/128")
    );
    assert_eq!(
        node.protocol_options.get("mtu").map(String::as_str),
        Some("1420")
    );
    assert_eq!(
        node.protocol_options.get("keepalive").map(String::as_str),
        Some("25")
    );
    assert_eq!(
        node.protocol_options.get("allowed-ips").map(String::as_str),
        Some(r#"["0.0.0.0/0","::/0"]"#)
    );
    assert_eq!(
        node.protocol_options.get("dns").map(String::as_str),
        Some(r#"["1.1.1.1","8.8.8.8"]"#)
    );
    assert!(!node.protocol_options.contains_key("address"));
    assert!(!node.protocol_options.contains_key("allowedips"));

    let built = build_proxy(&node, &node.name).expect("build wireguard proxy");
    assert_eq!(built["ip"], "10.66.0.2/32");
    assert_eq!(built["ipv6"], "fd00::2/128");
    assert_eq!(built["mtu"], 1420);
    assert_eq!(built["keepalive"], 25);
    assert_eq!(built["dns"], serde_json::json!(["1.1.1.1", "8.8.8.8"]));
    assert_eq!(
        built["peers"][0]["allowed-ips"],
        serde_json::json!(["0.0.0.0/0", "::/0"])
    );
    assert_eq!(
        built["peers"][0]["public-key"],
        "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHx8="
    );

    let exported = share_links::export(&node).expect("export wireguard uri");
    let reparsed = share_links::parse(&exported).expect("reparse wireguard uri");
    assert_eq!(reparsed.protocol_options.get("ip"), node.protocol_options.get("ip"));
    assert_eq!(reparsed.protocol_options.get("ipv6"), node.protocol_options.get("ipv6"));
    assert_eq!(
        reparsed.protocol_options.get("allowed-ips"),
        node.protocol_options.get("allowed-ips")
    );
    assert_eq!(reparsed.protocol_options.get("dns"), node.protocol_options.get("dns"));
    assert_eq!(reparsed.public_key, node.public_key);
}
