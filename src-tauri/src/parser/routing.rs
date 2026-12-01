use std::collections::HashSet;

use serde_json::Value;

use crate::{
    error::{Error, Result},
    models::{RouteAction, RouteNetwork, RoutingRule},
};

const UNSUPPORTED_RULE: Error = Error::Mapping(
    "This Clash rule cannot be represented in the editor. Use a full Mihomo YAML configuration to retain it",
);

pub fn parse_rules(text: &str) -> Result<Vec<RoutingRule>> {
    let document = serde_json::to_value(super::clash_yaml::checked_value(text)?)?;
    let rules = document
        .get("rules")
        .unwrap_or(&document)
        .as_array()
        .ok_or(Error::InvalidData)?;
    if rules.iter().all(Value::is_object) {
        return Ok(serde_json::from_value(Value::Array(rules.clone()))?);
    }
    let targets = &document["x-icedesk-outbounds"];
    rules
        .iter()
        .map(|value| {
            let line = value.as_str().ok_or(Error::InvalidData)?;
            parse_rule(line, targets.get(line).and_then(Value::as_str))
        })
        .collect()
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Condition {
    Domain,
    DestinationIp,
    SourceIp,
    Process,
    DestinationPort,
    SourcePort,
    Network,
}

fn parse_rule(line: &str, outbound_id: Option<&str>) -> Result<RoutingRule> {
    let (condition, target) = line.rsplit_once(',').ok_or(UNSUPPORTED_RULE)?;
    let mut rule = RoutingRule {
        name: condition.trim().into(),
        action: match target.trim() {
            "DIRECT" => RouteAction::Direct,
            "PROXY" => RouteAction::Proxy,
            "REJECT" | "REJECT-DROP" => RouteAction::Block,
            _ => RouteAction::Proxy,
        },
        ..RoutingRule::default()
    };
    if !matches!(target.trim(), "DIRECT" | "PROXY" | "REJECT" | "REJECT-DROP") {
        let id = outbound_id.ok_or(Error::Mapping(
            "The Clash rule references an outbound that cannot be matched to an IceDesk node or group",
        ))?;
        rule.outbound_target_id = match id.split_once(':') {
            Some(("node" | "group", value)) if !value.is_empty() => Some(id.into()),
            _ => return Err(Error::InvalidData),
        };
    }
    if let Some(group) = logical_payload(condition, "AND") {
        let mut fields = HashSet::new();
        for clause in logical_clauses(group)? {
            if !fields.insert(add_alternatives(&mut rule, clause)?) {
                return Err(UNSUPPORTED_RULE);
            }
        }
    } else {
        add_alternatives(&mut rule, condition)?;
    }
    Ok(rule)
}

fn logical_payload<'a>(condition: &'a str, operator: &str) -> Option<&'a str> {
    let (name, payload) = condition.split_once(',')?;
    (name.trim() == operator).then_some(payload.trim())
}

fn logical_clauses(payload: &str) -> Result<Vec<&str>> {
    let payload = without_parentheses(payload)?;
    let mut fields = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut escaped = false;
    let mut character_class = false;
    for (offset, character) in payload.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '[' => character_class = true,
            ']' => character_class = false,
            '(' if !character_class => depth += 1,
            ')' if !character_class => depth = depth.checked_sub(1).ok_or(UNSUPPORTED_RULE)?,
            ',' if depth == 0 => {
                fields.push(without_parentheses(&payload[start..offset])?);
                start = offset + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(UNSUPPORTED_RULE);
    }
    fields.push(without_parentheses(&payload[start..])?);
    Ok(fields)
}

fn without_parentheses(value: &str) -> Result<&str> {
    value
        .trim()
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .ok_or(UNSUPPORTED_RULE)
}

fn add_alternatives(rule: &mut RoutingRule, condition: &str) -> Result<Condition> {
    let Some(group) = logical_payload(condition, "OR") else {
        return add_condition(rule, condition);
    };
    let clauses = logical_clauses(group)?;
    let mut clauses = clauses.into_iter();
    let first = add_condition(rule, clauses.next().ok_or(UNSUPPORTED_RULE)?)?;
    for clause in clauses {
        if add_condition(rule, clause)? != first {
            return Err(UNSUPPORTED_RULE);
        }
    }
    Ok(first)
}

fn add_condition(rule: &mut RoutingRule, condition: &str) -> Result<Condition> {
    let (kind, value) = condition.split_once(',').ok_or(UNSUPPORTED_RULE)?;
    let value = value.trim();
    if value.is_empty() || value.contains([',', '\r', '\n']) {
        return Err(UNSUPPORTED_RULE);
    }
    let family = match kind.trim() {
        kind @ ("DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-REGEX" | "GEOSITE") => {
            let prefix = match kind {
                "DOMAIN" => "full",
                "DOMAIN-SUFFIX" => "domain",
                "DOMAIN-KEYWORD" => "keyword",
                "DOMAIN-REGEX" => "regexp",
                _ => "geosite",
            };
            rule.domains.push(format!("{prefix}:{value}"));
            Condition::Domain
        }
        "IP-CIDR" | "IP-CIDR6" => {
            rule.ips.push(value.into());
            Condition::DestinationIp
        }
        "GEOIP" => {
            rule.ips.push(format!("geoip:{value}"));
            Condition::DestinationIp
        }
        "SRC-IP-CIDR" => {
            rule.source.push(value.into());
            Condition::SourceIp
        }
        "SRC-GEOIP" => {
            rule.source.push(format!("geoip:{value}"));
            Condition::SourceIp
        }
        kind @ ("PROCESS-NAME" | "PROCESS-PATH") => {
            if value.contains(['/', '\\']) != (kind == "PROCESS-PATH") {
                return Err(UNSUPPORTED_RULE);
            }
            rule.process_names
                .get_or_insert_default()
                .push(value.into());
            Condition::Process
        }
        "DST-PORT" | "SRC-PORT" => {
            let (ports, field) = if kind.trim() == "DST-PORT" {
                (&mut rule.port, Condition::DestinationPort)
            } else {
                (&mut rule.source_port, Condition::SourcePort)
            };
            if !ports.is_empty() {
                ports.push(',');
            }
            ports.push_str(&value.replace('/', ","));
            field
        }
        "NETWORK" => {
            rule.network = match (rule.network, value) {
                (RouteNetwork::Any | RouteNetwork::Tcp, "tcp") => RouteNetwork::Tcp,
                (RouteNetwork::Any | RouteNetwork::Udp, "udp") => RouteNetwork::Udp,
                (RouteNetwork::Tcp, "udp") | (RouteNetwork::Udp, "tcp") => RouteNetwork::TcpUdp,
                (RouteNetwork::TcpUdp, "tcp" | "udp") => RouteNetwork::TcpUdp,
                _ => return Err(UNSUPPORTED_RULE),
            };
            Condition::Network
        }
        _ => return Err(UNSUPPORTED_RULE),
    };
    Ok(family)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        mihomo::config_builder::export_rules,
        models::{ServerProfile, ServerStore},
    };

    #[test]
    fn editable_clash_rules_round_trip() {
        let node = ServerProfile {
            name: "Local proxy".into(),
            protocol: crate::models::Protocol::Socks,
            address: "127.0.0.1".into(),
            port: 1080,
            ..ServerProfile::default()
        };
        let outbound = format!("node:{}", node.id);
        let store = ServerStore {
            servers: vec![node],
            ..ServerStore::default()
        };
        let mut rule = parse_rule(
            r"AND,((OR,((DOMAIN,example.test),(DOMAIN-REGEX,^sub\(address\)$))),(OR,((NETWORK,tcp),(NETWORK,udp))),(IP-CIDR6,2001:db8::1/128),(DST-PORT,80/443)),DIRECT",
            None,
        ).unwrap();
        assert_eq!(
            rule.domains,
            ["full:example.test", r"regexp:^sub\(address\)$"]
        );
        assert_eq!(rule.network, RouteNetwork::TcpUdp);
        assert_eq!(rule.port, "80,443");
        rule.action = RouteAction::Proxy;
        rule.outbound_target_id = Some(outbound);
        let yaml = export_rules(&store, std::slice::from_ref(&rule)).unwrap();
        let mut imported = parse_rules(&yaml).unwrap().remove(0);
        imported.id = rule.id.clone();
        imported.name = rule.name.clone();
        assert_eq!(imported, rule);
    }

    #[test]
    fn refuses_conditions_that_would_change_matches() {
        for condition in [
            "OR,((DOMAIN,a),(IP-CIDR,192.0.2.0/24)),PROXY",
            "AND,((DOMAIN,a),(DOMAIN,b)),DIRECT",
            "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
        ] {
            assert!(parse_rule(condition, None).is_err());
        }
    }
}
