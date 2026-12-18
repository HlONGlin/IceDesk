use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use crate::error::{CoreError, Result};

const DEFAULT_FILTER: &[&str] = &[
    "localhost",
    "+.lan",
    "+.local",
    "localhost.ptlogin2.qq.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "time.*.com",
    "time.*.gov",
    "time.*.edu.cn",
    "time.*.apple.com",
    "ntp.*.com",
    "stun.*",
    "stun.*.*",
    "+.stun.*.*.*",
    "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com",
];

#[derive(Default)]
pub(super) struct FakeIpFilter(Vec<FilterPattern>);

#[derive(Clone, PartialEq, Eq)]
pub(super) enum FilterPattern {
    Exact(String),
    Suffix(String),
    Labels { labels: Vec<String>, suffix: bool },
    Keyword(String),
}

impl FakeIpFilter {
    pub(super) fn new(configured: &[String]) -> Self {
        let patterns = DEFAULT_FILTER
            .iter()
            .copied()
            .chain(configured.iter().map(String::as_str));
        Self(patterns.filter_map(FilterPattern::parse).collect())
    }

    pub(super) fn matches(&self, domain: &str) -> bool {
        self.0.iter().any(|pattern| pattern.matches(domain))
    }
}

impl FilterPattern {
    pub(super) fn parse(pattern: &str) -> Option<Self> {
        let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(keyword) = pattern.strip_prefix("keyword:") {
            let keyword = keyword.trim();
            return (!keyword.is_empty()).then(|| Self::Keyword(keyword.to_owned()));
        }
        let (name, suffix) = pattern
            .strip_prefix("+.")
            .map_or((pattern.as_str(), false), |name| (name, true));
        if name.is_empty() {
            return None;
        }
        if name.split('.').any(|label| label == "*") {
            Some(Self::Labels {
                labels: name.rsplit('.').map(str::to_owned).collect(),
                suffix,
            })
        } else if suffix {
            Some(Self::Suffix(name.to_owned()))
        } else {
            Some(Self::Exact(pattern))
        }
    }

    pub(super) fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Exact(expected) => domain == expected,
            Self::Suffix(suffix) => {
                domain == suffix
                    || domain
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Self::Labels {
                labels: pattern,
                suffix,
            } => {
                let mut labels = domain.rsplit('.');
                pattern.iter().all(|part| {
                    labels
                        .next()
                        .is_some_and(|label| part == "*" || part == label)
                }) && (*suffix || labels.next().is_none())
            }
            Self::Keyword(keyword) => domain.contains(keyword),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Ipv4Range {
    first: u32,
    last: u32,
}

impl Ipv4Range {
    pub(super) fn parse(cidr: &str) -> Result<Self> {
        let invalid = || CoreError::InvalidConfig(format!("invalid FakeIP IPv4 CIDR {cidr:?}"));
        let (ip, prefix) = cidr.trim().split_once('/').ok_or_else(invalid)?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| invalid())?;
        let prefix: u32 = prefix
            .parse()
            .ok()
            .filter(|&bits| bits <= 32)
            .ok_or_else(invalid)?;
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        let network = u32::from(ip) & mask;
        let broadcast = network | !mask;
        let (first, last) = if prefix < 31 {
            (network + 1, broadcast - 1)
        } else {
            (network, broadcast)
        };
        Ok(Self { first, last })
    }

    pub(super) fn contains(self, ip: Ipv4Addr) -> bool {
        (self.first..=self.last).contains(&u32::from(ip))
    }

    pub(super) fn pool(self) -> FakeIpPool {
        FakeIpPool::new(self.first.into(), self.last.into())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Ipv6Range {
    first: u128,
    last: u128,
}

impl Ipv6Range {
    pub(super) fn parse(cidr: &str) -> Result<Self> {
        const MAX_ADDRESSES: u128 = 131_072;
        let invalid = || CoreError::InvalidConfig(format!("invalid FakeIP IPv6 CIDR {cidr:?}"));
        let (ip, prefix) = cidr.trim().split_once('/').ok_or_else(invalid)?;
        let ip: Ipv6Addr = ip.parse().map_err(|_| invalid())?;
        let prefix: u32 = prefix
            .parse()
            .ok()
            .filter(|&bits| bits <= 128)
            .ok_or_else(invalid)?;
        let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
        let first = u128::from(ip) & mask;
        let last = first | (!mask).min(MAX_ADDRESSES - 1);
        Ok(Self { first, last })
    }

    pub(super) fn contains(self, ip: Ipv6Addr) -> bool {
        (self.first..=self.last).contains(&u128::from(ip))
    }

    pub(super) fn pool(self) -> FakeIpPool {
        FakeIpPool::new(self.first, self.last)
    }
}

pub(super) struct FakeIpPool {
    first: u128,
    last: u128,
    next: u128,
    by_domain: HashMap<Arc<str>, u128>,
    by_ip: HashMap<u128, Arc<str>>,
}

impl FakeIpPool {
    fn new(first: u128, last: u128) -> Self {
        Self {
            first,
            last,
            next: first,
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
        }
    }

    pub(super) fn allocate(&mut self, domain: String) -> u128 {
        if let Some(&ip) = self.by_domain.get(domain.as_str()) {
            return ip;
        }
        let ip = self.next;
        self.next = if self.next == self.last {
            self.first
        } else {
            self.next + 1
        };
        let domain: Arc<str> = domain.into();
        if let Some(evicted) = self.by_ip.insert(ip, domain.clone()) {
            self.by_domain.remove(&evicted);
        }
        self.by_domain.insert(domain, ip);
        ip
    }

    pub(super) fn lookup(&self, ip: u128) -> Option<String> {
        self.by_ip.get(&ip).map(|domain| domain.to_string())
    }
}
