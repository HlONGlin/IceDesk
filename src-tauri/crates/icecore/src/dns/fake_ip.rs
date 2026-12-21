use std::{
    collections::{BTreeSet, HashMap},
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::error::{CoreError, Result};
use tokio::time::Instant;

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

// Keep a mapping well beyond the one-second wire TTL. Only idle addresses
// participate in recycling, so exhaustion never scans the entire pool.
const RESERVATION: Duration = Duration::from_secs(60);
const COOLDOWN: Duration = Duration::from_secs(30);

struct Mapping {
    domain: Arc<str>,
    reusable: Instant,
    active: usize,
}

pub(super) struct FakeIpPool {
    next: Option<u128>,
    last: u128,
    by_domain: HashMap<Arc<str>, u128>,
    by_ip: HashMap<u128, Mapping>,
    idle: BTreeSet<(Instant, u128)>,
    flushed: Vec<u128>,
}

struct Lease {
    pool: Arc<Mutex<FakeIpPool>>,
    ip: u128,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = pool.by_ip.get_mut(&self.ip) {
            entry.active -= 1;
            if entry.active == 0 {
                entry.reusable = entry.reusable.max(Instant::now() + COOLDOWN);
                let deadline = entry.reusable;
                pool.idle.insert((deadline, self.ip));
            }
        }
    }
}

impl FakeIpPool {
    fn new(first: u128, last: u128) -> Self {
        Self {
            next: Some(first),
            last: last.min(first.saturating_add(131_071)),
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
            idle: BTreeSet::new(),
            flushed: Vec::new(),
        }
    }

    pub(super) fn allocate(&mut self, domain: String) -> Option<u128> {
        self.allocate_at(domain, Instant::now())
    }

    fn allocate_at(&mut self, domain: String, now: Instant) -> Option<u128> {
        let reusable = now + RESERVATION + COOLDOWN;
        if let Some(&ip) = self.by_domain.get(domain.as_str()) {
            let entry = self.by_ip.get_mut(&ip)?;
            if entry.active == 0 {
                self.idle.remove(&(entry.reusable, ip));
                self.idle.insert((reusable, ip));
            }
            entry.reusable = reusable;
            return Some(ip);
        }
        let ip = if let Some(ip) = self.next {
            self.next = (ip < self.last).then(|| ip + 1);
            ip
        } else if let Some(ip) = self.flushed.pop() {
            ip
        } else {
            let &(deadline, ip) = self.idle.first()?;
            if now < deadline {
                return None;
            }
            self.idle.pop_first();
            let old = self.by_ip.remove(&ip)?;
            self.by_domain.remove(&old.domain);
            ip
        };
        let domain: Arc<str> = domain.into();
        self.by_ip.insert(
            ip,
            Mapping {
                domain: domain.clone(),
                reusable,
                active: 0,
            },
        );
        self.idle.insert((reusable, ip));
        self.by_domain.insert(domain, ip);
        Some(ip)
    }

    /// The idle index excludes all leased addresses. Return counts of mappings,
    /// not lease guards (several connections may use the same address).
    pub(super) fn flush_idle(&mut self) -> (usize, usize) {
        let removed = self.idle.len();
        for (_, ip) in std::mem::take(&mut self.idle) {
            if let Some(mapping) = self.by_ip.remove(&ip) {
                debug_assert_eq!(mapping.active, 0);
                self.by_domain.remove(&mapping.domain);
                self.flushed.push(ip);
            }
        }
        (removed, self.by_ip.len())
    }

    pub(super) fn lookup(&self, ip: u128) -> Option<String> {
        self.by_ip.get(&ip).map(|entry| entry.domain.to_string())
    }

    pub(super) fn lease(
        pool: &Arc<Mutex<Self>>,
        ip: u128,
    ) -> Option<(String, Arc<dyn Send + Sync>)> {
        let mut state = pool.lock().ok()?;
        let entry = state.by_ip.get_mut(&ip)?;
        let domain = entry.domain.to_string();
        let deadline = entry.reusable;
        entry.active += 1;
        state.idle.remove(&(deadline, ip));
        Some((
            domain,
            Arc::new(Lease {
                pool: pool.clone(),
                ip,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leased_address_survives_wrap_and_cools_after_last_release() {
        let pool = Arc::new(Mutex::new(FakeIpPool::new(1, 2)));
        let past = Instant::now() - Duration::from_secs(300);
        let alloc = |name: &str, now| pool.lock().unwrap().allocate_at(name.into(), now);
        assert_eq!(alloc("one", past), Some(1));
        assert_eq!(alloc("two", past), Some(2));
        let (_, a) = FakeIpPool::lease(&pool, 1).unwrap();
        let (_, b) = FakeIpPool::lease(&pool, 1).unwrap();
        drop(a);
        assert_eq!(alloc("three", Instant::now()), Some(2));
        assert_eq!(alloc("four", Instant::now()), None);
        drop(b);
        assert_eq!(alloc("four", Instant::now()), None);
        assert_eq!(alloc("four", Instant::now() + COOLDOWN), Some(1));
        let state = pool.lock().unwrap();
        assert!(!state.by_domain.contains_key("one"));
        assert_eq!(state.lookup(1).as_deref(), Some("four"));
    }
}
