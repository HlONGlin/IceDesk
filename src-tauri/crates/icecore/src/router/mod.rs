use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::Arc,
};

use regex_lite::{Regex, RegexBuilder};
use serde::de::{value::StrDeserializer, Deserialize};

use crate::{
    config::{RoutingMode, RuleConfig, RuleKind},
    error::{CoreError, Result},
    geo::GeoMatcher,
    types::{Network, SessionMeta},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteDecision {
    pub target: String,
    pub rule: String,
    pub payload: String,
}

pub(crate) enum RouteLookup {
    Matched(RouteDecision),
    NeedIp,
}

pub struct Router {
    mode: RoutingMode,
    default_proxy: String,
    decisions: Vec<RouteDecision>,
    domains: HashMap<String, usize>,
    suffixes: SuffixIndex,
    ipv4: IpIndex,
    ipv6: IpIndex,
    predicates: Vec<(usize, Predicate)>,
    geo: Option<Arc<GeoMatcher>>,
    has_process_rules: bool,
    pub(crate) has_protocol_rules: bool,
    has_domain_rules: bool,
    first_ip_rule: Option<usize>,
    first_ip_can_match_on_missing: bool,
}

enum Predicate {
    Domain(String),
    Suffix(String),
    Subdomain(String),
    Keyword(String),
    Regex(Regex),
    Destination(Cidr),
    Source(Cidr),
    Port(u16, u16),
    SourcePort(u16, u16),
    GeoSite(String),
    GeoIp(String),
    ProcessName(String),
    ProcessPath(String),
    ProcessDir(String),
    Protocol(String),
    Network(Network),
    And(Vec<Predicate>),
    Or(Vec<Predicate>),
    Not(Box<Predicate>),
    RuleSet(Arc<CompiledRuleSet>),
    Match,
}

struct MatchContext<'a> {
    meta: &'a SessionMeta,
    domain: Option<&'a str>,
    geo: Option<&'a GeoMatcher>,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
    cached_ips: &'a [IpAddr],
    set_matches: [Option<(usize, bool)>; 32],
}

impl MatchContext<'_> {
    fn destination_ips(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let original = self.meta.target.ip();
        original.into_iter().chain(
            self.cached_ips
                .iter()
                .copied()
                .filter(move |_| original.is_none()),
        )
    }
}

fn geo_tag(value: &str, prefix: &str) -> String {
    let value = value.to_ascii_lowercase();
    value.strip_prefix(prefix).unwrap_or(&value).to_owned()
}

fn has_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

impl Predicate {
    fn compile(
        kind: RuleKind,
        value: &str,
        sets: &mut RuleSets<'_>,
        depth: usize,
    ) -> std::result::Result<(&'static str, Self), String> {
        if depth >= 64 {
            return Err("rule nesting exceeds 64 levels".into());
        }
        use RuleKind::*;
        let value = value.trim();
        let bad_value = || format!("invalid {kind:?} value {value:?}");
        let compiled = match kind {
            Domain | DomainSuffix => {
                let (name, value) = if kind == Domain {
                    ("DOMAIN", value)
                } else {
                    ("DOMAIN-SUFFIX", value.trim_start_matches('.'))
                };
                let value = value.trim_end_matches('.').to_ascii_lowercase();
                let (pattern, predicate): (&str, fn(String) -> Self) =
                    if let Some(pattern) = value.strip_prefix("*.") {
                        (pattern, Self::Subdomain)
                    } else if let Some(pattern) = value.strip_prefix("+.") {
                        (pattern, Self::Suffix)
                    } else if kind == Domain {
                        (&value, Self::Domain)
                    } else {
                        (&value, Self::Suffix)
                    };
                if pattern.is_empty() {
                    return Err(bad_value());
                }
                return Ok((name, predicate(pattern.to_owned())));
            }
            DomainKeyword if !value.is_empty() => {
                ("DOMAIN-KEYWORD", Self::Keyword(value.to_ascii_lowercase()))
            }
            DomainRegex => {
                let pattern = value.strip_prefix("regexp:").unwrap_or(value);
                if pattern.is_empty() {
                    return Err(bad_value());
                }
                let regex = RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .build()
                    .map_err(|error| format!("invalid DOMAIN-REGEX: {error}"))?;
                ("DOMAIN-REGEX", Self::Regex(regex))
            }
            IpCidr => (
                "IP-CIDR",
                Self::Destination(Cidr::parse(value).ok_or_else(bad_value)?),
            ),
            SrcIpCidr => (
                "SRC-IP-CIDR",
                Self::Source(Cidr::parse(value).ok_or_else(bad_value)?),
            ),
            DstPort | SrcPort => {
                let (first, last) = value.split_once('-').unwrap_or((value, value));
                let first = first.trim().parse().map_err(|_| bad_value())?;
                let last = last.trim().parse().map_err(|_| bad_value())?;
                if first > last {
                    return Err(bad_value());
                }
                if kind == SrcPort {
                    ("SRC-PORT", Self::SourcePort(first, last))
                } else {
                    ("DST-PORT", Self::Port(first, last))
                }
            }
            Match => ("MATCH", Self::Match),
            Protocol => ("PROTOCOL", Self::Protocol(value.to_ascii_lowercase())),
            Network => {
                let network = if value.eq_ignore_ascii_case("tcp") {
                    crate::types::Network::Tcp
                } else if value.eq_ignore_ascii_case("udp") {
                    crate::types::Network::Udp
                } else {
                    return Err(bad_value());
                };
                ("NETWORK", Self::Network(network))
            }
            GeoSite if !value.is_empty() => ("GEOSITE", Self::GeoSite(geo_tag(value, "geosite:"))),
            GeoIp if !value.is_empty() => ("GEOIP", Self::GeoIp(geo_tag(value, "geoip:"))),
            ProcessName if !value.is_empty() => {
                ("PROCESS-NAME", Self::ProcessName(value.to_lowercase()))
            }
            ProcessDir if !value.is_empty() => {
                ("PROCESS-DIR", Self::ProcessDir(normalize_path(value)))
            }
            ProcessPath if !value.is_empty() => {
                ("PROCESS-PATH", Self::ProcessPath(normalize_path(value)))
            }
            RuleSet => ("RULE-SET", Self::RuleSet(sets.get(value, depth + 1)?)),
            And | Or | Not if !value.is_empty() => {
                if kind == Not && value.lines().count() != 1 {
                    return Err("NOT requires exactly one condition".into());
                }
                let mut predicates = Vec::new();
                for (index, line) in value.lines().enumerate() {
                    let invalid = || format!("{kind:?} condition {} must be KIND=VALUE", index + 1);
                    let (kind, value) = line.split_once('=').ok_or_else(invalid)?;
                    let kind = RuleKind::deserialize(
                        StrDeserializer::<serde::de::value::Error>::new(kind.trim()),
                    )
                    .map_err(|_| format!("unknown condition kind {:?}", kind.trim()))?;
                    predicates.push(Self::compile(kind, value, sets, depth + 1)?.1);
                }
                predicates.shrink_to_fit();
                match kind {
                    And => ("AND", Self::And(predicates)),
                    Or => ("OR", Self::Or(predicates)),
                    Not => (
                        "NOT",
                        Self::Not(Box::new(predicates.pop().expect("one condition"))),
                    ),
                    _ => unreachable!(),
                }
            }
            _ => return Err(bad_value()),
        };
        Ok(compiled)
    }

    fn height(&self) -> usize {
        match self {
            Self::And(children) | Self::Or(children) => {
                1 + children.iter().map(Self::height).max().unwrap_or(0)
            }
            Self::Not(child) => 1 + child.height(),
            Self::RuleSet(set) => 1 + set.height,
            _ => 1,
        }
    }

    fn uses_protocol(&self) -> bool {
        match self {
            Self::Protocol(_) => true,
            Self::And(items) | Self::Or(items) => items.iter().any(Self::uses_protocol),
            Self::Not(item) => item.uses_protocol(),
            Self::RuleSet(set) => set.uses_protocol,
            _ => false,
        }
    }
    fn uses_domain(&self) -> bool {
        match self {
            Self::Domain(_)
            | Self::Suffix(_)
            | Self::Subdomain(_)
            | Self::Keyword(_)
            | Self::Regex(_)
            | Self::GeoSite(_) => true,
            Self::And(predicates) | Self::Or(predicates) => {
                predicates.iter().any(Self::uses_domain)
            }
            Self::RuleSet(set) => set.uses_domain,
            Self::Not(predicate) => predicate.uses_domain(),
            _ => false,
        }
    }

    fn uses_process(&self) -> bool {
        match self {
            Self::ProcessName(_) | Self::ProcessPath(_) | Self::ProcessDir(_) => true,
            Self::And(predicates) | Self::Or(predicates) => {
                predicates.iter().any(Self::uses_process)
            }
            Self::RuleSet(set) => set.uses_process,
            Self::Not(predicate) => predicate.uses_process(),
            _ => false,
        }
    }

    fn negates_destination_ip(&self) -> bool {
        match self {
            Self::Not(child) => child.uses_destination_ip(),
            Self::And(children) | Self::Or(children) => {
                children.iter().any(Self::negates_destination_ip)
            }
            Self::RuleSet(set) => set.negates_destination_ip,
            _ => false,
        }
    }

    fn uses_destination_ip(&self) -> bool {
        match self {
            Self::Destination(_) | Self::GeoIp(_) => true,
            Self::And(predicates) | Self::Or(predicates) => {
                predicates.iter().any(Self::uses_destination_ip)
            }
            Self::RuleSet(set) => set.uses_destination_ip,
            Self::Not(predicate) => predicate.uses_destination_ip(),
            _ => false,
        }
    }

    fn matches(&self, ctx: &mut MatchContext<'_>) -> bool {
        match self {
            Self::Domain(domain) => ctx.domain == Some(domain),
            Self::Suffix(suffix) => ctx.domain.is_some_and(|host| has_suffix(host, suffix)),
            Self::Subdomain(suffix) => ctx
                .domain
                .and_then(|host| host.split_once('.'))
                .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
            Self::Keyword(keyword) => ctx.domain.is_some_and(|host| host.contains(keyword)),
            Self::Regex(regex) => ctx.domain.is_some_and(|host| regex.is_match(host)),
            Self::Destination(cidr) => ctx.destination_ips().any(|ip| cidr.contains(ip)),
            Self::Source(cidr) => cidr.contains(ctx.meta.source.ip()),
            Self::Port(first, last) => (*first..=*last).contains(&ctx.meta.target.port()),
            Self::SourcePort(first, last) => (*first..=*last).contains(&ctx.meta.source.port()),
            Self::GeoSite(tag) => ctx
                .geo
                .zip(ctx.domain)
                .is_some_and(|(geo, host)| geo.match_geosite(tag, host)),
            Self::GeoIp(tag) => ctx
                .geo
                .is_some_and(|geo| ctx.destination_ips().any(|ip| geo.match_geoip(tag, ip))),
            Self::ProcessName(name) => ctx.process_name.is_some_and(|process| {
                process.eq_ignore_ascii_case(name)
                    || (!process.is_ascii() && process.to_lowercase() == *name)
            }),
            Self::ProcessDir(dir) => ctx
                .process_path
                .is_some_and(|path| crate::process::in_dir(path, dir)),
            Self::ProcessPath(path) => ctx
                .process_path
                .is_some_and(|process| normalize_path(process) == *path),
            Self::Match => true,
            Self::Protocol(p) => ctx
                .meta
                .protocol
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case(p)),
            Self::Network(network) => ctx.meta.network == *network,
            Self::And(predicates) => predicates.iter().all(|predicate| predicate.matches(ctx)),
            Self::Or(predicates) => predicates.iter().any(|predicate| predicate.matches(ctx)),
            Self::RuleSet(set) => {
                let slot = set.id % ctx.set_matches.len();
                if let Some((id, matches)) = ctx.set_matches[slot] {
                    if id == set.id {
                        return matches;
                    }
                }
                let matches = set
                    .predicates
                    .iter()
                    .any(|predicate| predicate.matches(ctx));
                ctx.set_matches[slot] = Some((set.id, matches));
                matches
            }
            Self::Not(predicate) => !predicate.matches(ctx),
        }
    }
}

use crate::process::normalize_path;

struct CompiledRuleSet {
    id: usize,
    predicates: Vec<Predicate>,
    height: usize,
    uses_protocol: bool,
    uses_domain: bool,
    uses_process: bool,
    uses_destination_ip: bool,
    negates_destination_ip: bool,
}

struct RuleSets<'a> {
    configs: &'a BTreeMap<String, Vec<RuleConfig>>,
    active: Vec<String>,
    compiled: HashMap<String, Arc<CompiledRuleSet>>,
}

impl RuleSets<'_> {
    fn get(
        &mut self,
        name: &str,
        depth: usize,
    ) -> std::result::Result<Arc<CompiledRuleSet>, String> {
        if let Some(set) = self.compiled.get(name) {
            if depth + set.height > 64 {
                return Err("rule nesting exceeds 64 levels".into());
            }
            return Ok(set.clone());
        }
        if self.active.iter().any(|seen| seen == name) {
            return Err(format!("cyclic RULE-SET reference {name:?}"));
        }
        let rules = self
            .configs
            .get(name)
            .ok_or_else(|| format!("unknown RULE-SET {name:?}"))?;
        self.active.push(name.to_owned());
        let mut predicates = rules
            .iter()
            .map(|rule| {
                Predicate::compile(rule.kind, &rule.value, self, depth)
                    .map(|(_, predicate)| predicate)
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        predicates.shrink_to_fit();
        self.active.pop();
        let set = Arc::new(CompiledRuleSet {
            id: self.compiled.len(),
            height: predicates.iter().map(Predicate::height).max().unwrap_or(0),
            uses_protocol: predicates.iter().any(Predicate::uses_protocol),
            uses_domain: predicates.iter().any(Predicate::uses_domain),
            uses_process: predicates.iter().any(Predicate::uses_process),
            uses_destination_ip: predicates.iter().any(Predicate::uses_destination_ip),
            negates_destination_ip: predicates.iter().any(Predicate::negates_destination_ip),
            predicates,
        });
        self.compiled.insert(name.to_owned(), set.clone());
        Ok(set)
    }
}

enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    fn parse(value: &str) -> Option<Self> {
        let (ip, bits) = value.split_once('/')?;
        let bits: u32 = bits.parse().ok()?;
        match ip.parse().ok()? {
            IpAddr::V4(ip) if bits <= 32 => {
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                Some(Self::V4 {
                    network: u32::from(ip) & mask,
                    mask,
                })
            }
            IpAddr::V6(ip) if bits <= 128 => {
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                Some(Self::V6 {
                    network: u128::from(ip) & mask,
                    mask,
                })
            }
            _ => None,
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(ip)) => u32::from(ip) & mask == *network,
            (Self::V6 { network, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == *network,
            _ => false,
        }
    }
}

#[derive(Default)]
struct SuffixIndex(Vec<SuffixNode>);

#[derive(Default)]
struct SuffixNode {
    children: HashMap<String, usize>,
    first: Option<usize>,
}

impl SuffixIndex {
    fn insert(&mut self, suffix: &str, index: usize) {
        if self.0.is_empty() {
            self.0.push(SuffixNode::default());
        }
        let mut node = 0;
        for label in suffix.rsplit('.') {
            node = if let Some(&child) = self.0[node].children.get(label) {
                child
            } else {
                let child = self.0.len();
                self.0[node].children.insert(label.to_owned(), child);
                self.0.push(SuffixNode::default());
                child
            };
        }
        self.0[node].first.get_or_insert(index);
    }

    fn shrink(&mut self) {
        self.0.shrink_to_fit();
        for node in &mut self.0 {
            node.children.shrink_to_fit();
        }
    }

    fn find(&self, domain: &str) -> usize {
        let mut first = usize::MAX;
        let Some(mut node) = self.0.first() else {
            return first;
        };
        for label in domain.rsplit('.') {
            let Some(&child) = node.children.get(label) else {
                break;
            };
            node = &self.0[child];
            first = first.min(node.first.unwrap_or(usize::MAX));
        }
        first
    }
}

#[derive(Default)]
struct IpIndex(Vec<(u128, usize)>);

impl IpIndex {
    fn compile(mut events: Vec<(u128, usize, bool)>) -> Self {
        // Precompute the winning rule for each disjoint address interval.
        events.sort_unstable();
        let mut active = std::collections::BTreeSet::new();
        let mut intervals = Vec::new();
        for group in events.chunk_by(|a, b| a.0 == b.0) {
            for &(_, index, start) in group {
                if start {
                    active.insert(index);
                } else {
                    active.remove(&index);
                }
            }
            let first = active.first().copied().unwrap_or(usize::MAX);
            if intervals.last().map_or(usize::MAX, |&(_, index)| index) != first {
                intervals.push((group[0].0, first));
            }
        }
        intervals.shrink_to_fit();
        Self(intervals)
    }

    fn find(&self, ip: u128) -> usize {
        let end = self.0.partition_point(|&(start, _)| start <= ip);
        self.0[..end].last().map_or(usize::MAX, |&(_, index)| index)
    }
}

impl Router {
    pub fn new(mode: RoutingMode, default_proxy: String, rules: &[RuleConfig]) -> Result<Self> {
        Self::compile(mode, default_proxy, rules, None, &BTreeMap::new())
    }

    pub fn with_geo(
        mode: RoutingMode,
        default_proxy: String,
        rules: &[RuleConfig],
        geo: Arc<GeoMatcher>,
    ) -> Result<Self> {
        Self::compile(mode, default_proxy, rules, Some(geo), &BTreeMap::new())
    }

    pub fn with_rule_sets(
        mode: RoutingMode,
        default_proxy: String,
        rules: &[RuleConfig],
        sets: &BTreeMap<String, Vec<RuleConfig>>,
    ) -> Result<Self> {
        Self::compile(mode, default_proxy, rules, None, sets)
    }

    fn compile(
        mode: RoutingMode,
        default_proxy: String,
        rules: &[RuleConfig],
        geo: Option<Arc<GeoMatcher>>,
        configs: &BTreeMap<String, Vec<RuleConfig>>,
    ) -> Result<Self> {
        let mut router = Self {
            mode,
            default_proxy,
            decisions: Vec::with_capacity(rules.len()),
            domains: HashMap::new(),
            suffixes: SuffixIndex::default(),
            ipv4: IpIndex::default(),
            ipv6: IpIndex::default(),
            predicates: Vec::new(),
            geo,
            has_process_rules: false,
            has_protocol_rules: false,
            has_domain_rules: false,
            first_ip_rule: None,
            first_ip_can_match_on_missing: false,
        };

        let mut sets = RuleSets {
            configs,
            active: Vec::new(),
            compiled: HashMap::new(),
        };
        for name in configs.keys() {
            sets.get(name, 0).map_err(CoreError::InvalidConfig)?;
        }
        // Both domain and IP indexes retain original rule indices, so adjacent
        // runs can be combined without changing priority or decision metadata.
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for (index, rule) in rules.iter().enumerate() {
            let (name, predicate) = Predicate::compile(rule.kind, &rule.value, &mut sets, 0)
                .map_err(|error| {
                    CoreError::InvalidConfig(format!("rule {}: {error}", index + 1))
                })?;
            router.has_process_rules |= predicate.uses_process();
            router.has_protocol_rules |= predicate.uses_protocol();
            router.has_domain_rules |= predicate.uses_domain();
            if router.first_ip_rule.is_none() && predicate.uses_destination_ip() {
                router.first_ip_rule = Some(index);
                router.first_ip_can_match_on_missing = predicate.negates_destination_ip();
            }
            router.decisions.push(RouteDecision {
                target: rule.target.clone(),
                rule: name.into(),
                payload: rule.value.clone(),
            });
            match predicate {
                Predicate::Domain(domain) => {
                    router.domains.entry(domain).or_insert(index);
                }
                Predicate::Suffix(suffix) => {
                    router.suffixes.insert(&suffix, index);
                }
                Predicate::Destination(Cidr::V4 { network, mask }) => {
                    ipv4.push((u128::from(network), index, true));
                    ipv4.push((u128::from(network | !mask) + 1, index, false));
                }
                Predicate::Destination(Cidr::V6 { network, mask }) => {
                    ipv6.push((network, index, true));
                    if let Some(end) = (network | !mask).checked_add(1) {
                        ipv6.push((end, index, false));
                    }
                }
                predicate => router.predicates.push((index, predicate)),
            }
        }

        router.decisions.shrink_to_fit();
        router.domains.shrink_to_fit();
        router.suffixes.shrink();
        router.ipv4 = IpIndex::compile(ipv4);
        router.ipv6 = IpIndex::compile(ipv6);
        router.predicates.shrink_to_fit();
        Ok(router)
    }

    pub(crate) fn has_process_rules(&self) -> bool {
        self.has_process_rules
    }

    pub(crate) fn has_domain_rules(&self) -> bool {
        self.has_domain_rules
    }

    pub fn mode(&self) -> RoutingMode {
        self.mode
    }

    pub fn route(&self, meta: &SessionMeta) -> RouteDecision {
        self.route_with_process(meta, None)
    }

    /// Supplies a process name when the caller has obtained one from the OS.
    pub fn route_with_process(
        &self,
        meta: &SessionMeta,
        process_name: Option<&str>,
    ) -> RouteDecision {
        self.route_with_context(
            self.mode,
            meta,
            (process_name, None),
            self.geo.as_deref(),
            None,
            &[],
        )
    }

    pub(crate) fn route_or_need_ip(
        &self,
        mode: RoutingMode,
        meta: &SessionMeta,
        process: (Option<&str>, Option<&str>),
        geo: Option<&GeoMatcher>,
        sniffed_domain: Option<&str>,
        cached_ips: &[IpAddr],
    ) -> RouteLookup {
        if mode != RoutingMode::Rule {
            return RouteLookup::Matched(self.route_with_context(
                mode,
                meta,
                process,
                geo,
                sniffed_domain,
                cached_ips,
            ));
        }
        let matched = self.match_rule(meta, process, geo, sniffed_domain, cached_ips);
        if meta.target.ip().is_none()
            && cached_ips.is_empty()
            && meta.target.domain().or(sniffed_domain).is_some()
            // A negated IP test can provisionally match its own index on an
            // empty address list. Confirm it before accepting that decision.
            && self.first_ip_rule.is_some_and(|first_ip| {
                matched.is_none_or(|index| {
                    index > first_ip || (index == first_ip && self.first_ip_can_match_on_missing)
                })
            })
        {
            return RouteLookup::NeedIp;
        }
        let decision = match matched {
            Some(index) => self.decisions[index].clone(),
            None => RouteDecision {
                target: self.default_proxy.clone(),
                rule: "MATCH".into(),
                payload: String::new(),
            },
        };
        RouteLookup::Matched(decision)
    }

    pub(crate) fn route_with_context(
        &self,
        mode: RoutingMode,
        meta: &SessionMeta,
        process: (Option<&str>, Option<&str>),
        geo: Option<&GeoMatcher>,
        sniffed_domain: Option<&str>,
        cached_ips: &[IpAddr],
    ) -> RouteDecision {
        let (target, rule) = match mode {
            RoutingMode::Direct => ("DIRECT", "DIRECT"),
            RoutingMode::Global => (self.default_proxy.as_str(), "GLOBAL"),
            RoutingMode::Rule => {
                if let Some(index) = self.match_rule(meta, process, geo, sniffed_domain, cached_ips)
                {
                    return self.decisions[index].clone();
                }
                (self.default_proxy.as_str(), "MATCH")
            }
        };
        RouteDecision {
            target: target.into(),
            rule: rule.into(),
            payload: String::new(),
        }
    }

    fn match_rule(
        &self,
        meta: &SessionMeta,
        process: (Option<&str>, Option<&str>),
        geo: Option<&GeoMatcher>,
        sniffed_domain: Option<&str>,
        cached_ips: &[IpAddr],
    ) -> Option<usize> {
        let mut normalized = [0; 255];
        let domain = meta.target.domain().or(sniffed_domain).map(|host| {
            let host = host.trim_end_matches('.');
            if !host.bytes().any(|byte| byte.is_ascii_uppercase()) {
                Cow::Borrowed(host)
            } else if let Some(buffer) = normalized.get_mut(..host.len()) {
                buffer.copy_from_slice(host.as_bytes());
                buffer.make_ascii_lowercase();
                Cow::Borrowed(std::str::from_utf8(buffer).expect("ASCII lowercase preserves UTF-8"))
            } else {
                Cow::Owned(host.to_ascii_lowercase())
            }
        });
        let mut first = usize::MAX;
        if let Some(domain) = domain.as_deref() {
            first = self.domains.get(domain).copied().unwrap_or(usize::MAX);
            first = first.min(self.suffixes.find(domain));
        }

        let mut context = MatchContext {
            meta,
            domain: domain.as_deref(),
            geo,
            process_name: process.0,
            process_path: process.1,
            cached_ips,
            set_matches: [None; 32],
        };
        if !self.ipv4.0.is_empty() || !self.ipv6.0.is_empty() {
            for ip in context.destination_ips() {
                first = first.min(match ip {
                    IpAddr::V4(ip) => self.ipv4.find(u32::from(ip).into()),
                    IpAddr::V6(ip) => self.ipv6.find(ip.into()),
                });
            }
        }
        for (index, predicate) in &self.predicates {
            if *index >= first {
                break;
            }
            if predicate.matches(&mut context) {
                return Some(*index);
            }
        }

        (first != usize::MAX).then_some(first)
    }
}

#[cfg(test)]
mod tests;
