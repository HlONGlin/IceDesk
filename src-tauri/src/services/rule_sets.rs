use super::subscription::{bounded_response, client, validated_url, Channel};
use crate::models::{RemoteRoutingRuleSet, RemoteRuleSetFormat::*};
use icecore::{RuleConfig, RuleKind as K};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::Duration,
};
const LIMIT: usize = 8 * 1024 * 1024;

fn cache(dir: &Path, set: &RemoteRoutingRuleSet) -> PathBuf {
    dir.join(format!(
        "{:x}.rules",
        Sha256::digest(format!("{}\0{}\0{:?}", set.id, set.url, set.format))
    ))
}

fn parse(set: &RemoteRoutingRuleSet, raw: &str) -> Option<Vec<RuleConfig>> {
    #[derive(serde::Deserialize)]
    struct List {
        payload: Vec<String>,
    }
    let raw = raw.trim_start_matches('\u{feff}');
    let yaml = raw.lines().any(|s| s.trim_start().starts_with("payload:"));
    let list = if yaml {
        Some(serde_yaml_ng::from_str::<List>(raw).ok()?)
    } else {
        None
    };
    let mut rules = Vec::new();
    let mut add = |line: &str| -> Option<()> {
        let line = line.split('#').next()?.trim();
        if line.is_empty() || line.starts_with("//") {
            return Some(());
        }
        if rules.len() >= 100_000 || line.len() > 2048 || line.contains(['\r', '\n']) {
            return None;
        }
        let (kind, value) = match set.format {
            DomainList | ClashDomain => {
                if let Some(v) = line
                    .strip_prefix("+.")
                    .or_else(|| line.strip_prefix("*."))
                    .or_else(|| line.strip_prefix('.'))
                {
                    (K::DomainSuffix, v)
                } else if matches!(set.format, DomainList) {
                    (K::DomainSuffix, line)
                } else {
                    (K::Domain, line)
                }
            }
            IpList | ClashIpcidr => (K::IpCidr, line),
            ClashClassical => {
                let mut parts = line.split(',').map(str::trim);
                let k = match parts.next()?.to_ascii_uppercase().as_str() {
                    "DOMAIN" => K::Domain,
                    "DOMAIN-SUFFIX" => K::DomainSuffix,
                    "DOMAIN-KEYWORD" => K::DomainKeyword,
                    "IP-CIDR" | "IP-CIDR6" => K::IpCidr,
                    "SRC-IP-CIDR" => K::SrcIpCidr,
                    "DST-PORT" => K::DstPort,
                    "SRC-PORT" => K::SrcPort,
                    "NETWORK" => K::Network,
                    "PROTOCOL" => K::Protocol,
                    "PROCESS-NAME" => K::ProcessName,
                    "PROCESS-PATH" => K::ProcessPath,
                    "GEOIP" => K::GeoIp,
                    "GEOSITE" => K::GeoSite,
                    _ => return Some(()),
                };
                (k, parts.next()?)
            }
        };
        if matches!(kind, K::Domain | K::DomainSuffix)
            && value.contains(|c: char| c.is_whitespace() || "<>/,:".contains(c))
        {
            return None;
        }
        if value.is_empty() {
            return None;
        }
        let value = if matches!(kind, K::IpCidr | K::SrcIpCidr) && !value.contains('/') {
            let ip = value.parse::<std::net::IpAddr>().ok()?;
            format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })
        } else {
            value.to_owned()
        };
        rules.push(RuleConfig {
            kind,
            value,
            target: "DIRECT".into(),
        });
        Some(())
    };
    if let Some(list) = list {
        for item in list.payload {
            add(&item)?
        }
    } else {
        for line in raw.lines() {
            add(line)?
        }
    }
    if rules.is_empty() {
        return None;
    }
    let outer = RuleConfig {
        kind: K::RuleSet,
        value: "test".into(),
        target: "DIRECT".into(),
    };
    let mut sets = [("test".into(), rules)].into();
    icecore::Router::with_rule_sets(icecore::RoutingMode::Rule, "PROXY".into(), &[outer], &sets)
        .ok()?;
    sets.remove("test")
}

pub fn load_cached_rule_sets(
    dir: &Path,
    sets: &[RemoteRoutingRuleSet],
) -> HashMap<String, Vec<RuleConfig>> {
    use std::io::Read;
    sets.iter()
        .filter(|s| s.enabled)
        .filter_map(|s| {
            let mut raw = String::new();
            std::fs::File::open(cache(dir, s))
                .ok()?
                .take(LIMIT as u64 + 1)
                .read_to_string(&mut raw)
                .ok()?;
            if raw.len() > LIMIT {
                return None;
            }
            Some((s.id.clone(), parse(s, &raw)?))
        })
        .collect()
}

pub async fn sync_rule_sets(
    dir: &Path,
    sets: &[RemoteRoutingRuleSet],
    proxy_port: Option<u16>,
) -> HashMap<String, Vec<RuleConfig>> {
    let mut result = load_cached_rule_sets(dir, sets);
    let channel = proxy_port.map(|port| Channel {
        endpoint: format!("http://127.0.0.1:{port}"),
        credentials: None,
    });
    let Ok(http) = client(channel.as_ref(), false, Duration::from_secs(15)) else {
        return result;
    };
    if tokio::fs::create_dir_all(dir).await.is_err() {
        return result;
    }
    for set in sets.iter().filter(|s| s.enabled) {
        let path = cache(dir, set);
        if result.contains_key(&set.id)
            && path
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age.as_secs() < set.update_interval_hours.saturating_mul(3600))
        {
            continue;
        }
        let Ok(url) = validated_url(&set.url, false) else {
            continue;
        };
        if !url.username().is_empty() || url.password().is_some() {
            continue;
        }
        let Ok(response) = http
            .get(url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
        else {
            continue;
        };
        if !response.status().is_success() {
            continue;
        }
        let Ok(bytes) = bounded_response(response, LIMIT).await else {
            continue;
        };
        let Some(rules) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|raw| parse(set, raw))
        else {
            continue;
        };
        let tmp = path.with_extension(crate::models::new_id());
        if tokio::fs::write(&tmp, &bytes).await.is_ok()
            && tokio::fs::rename(&tmp, &path).await.is_ok()
        {
            result.insert(set.id.clone(), rules);
        } else {
            let _ = tokio::fs::remove_file(tmp).await;
        }
    }
    result
}

#[test]
fn parses_providers() {
    for (format, raw) in [
        (ClashDomain, "payload:\n  - '+.example.org'"),
        (ClashClassical, "# note\nDOMAIN,example.org"),
        (ClashIpcidr, "192.0.2.0/24"),
    ] {
        let set = RemoteRoutingRuleSet {
            format,
            ..Default::default()
        };
        assert_eq!(parse(&set, raw).unwrap().len(), 1);
    }
}

#[test]
fn cache_key_is_bound_to_provider_and_format() {
    let dir = std::env::temp_dir().join(crate::models::new_id());
    std::fs::create_dir(&dir).unwrap();
    let mut set = RemoteRoutingRuleSet {
        enabled: true,
        id: "../untrusted".into(),
        url: "https://example.org/list".into(),
        format: ClashDomain,
        ..Default::default()
    };
    let file = cache(&dir, &set);
    assert_eq!(file.parent(), Some(dir.as_path()));
    std::fs::write(&file, "+.example.org").unwrap();
    assert_eq!(
        load_cached_rule_sets(&dir, std::slice::from_ref(&set)).len(),
        1
    );
    set.format = ClashIpcidr;
    assert!(load_cached_rule_sets(&dir, &[set]).is_empty());
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn classical_skips_unknown_types_but_requires_a_supported_rule() {
    let set = RemoteRoutingRuleSet {
        format: ClashClassical,
        ..Default::default()
    };
    let raw = "IP-ASN,123\nDOMAIN,example.org\nURL-REGEX,^https\nDOMAIN-REGEX,example\nIP-CIDR,192.0.2.0/24";
    let rules = parse(&set, raw).unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].kind, K::Domain);
    assert_eq!(rules[1].kind, K::IpCidr);
    assert!(parse(&set, "IP-ASN,123").is_none());
}

#[test]
fn single_dot_is_a_domain_suffix() {
    for format in [DomainList, ClashDomain] {
        let set = RemoteRoutingRuleSet {
            format,
            ..Default::default()
        };
        let rules = parse(&set, ".example.org").unwrap();
        assert_eq!(rules[0].kind, K::DomainSuffix);
        assert_eq!(rules[0].value, "example.org");
    }
}
