//! Asynchronous DNS resolver with a TTL cache and reversible FakeIP pools.

use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock, Weak,
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::{
    sync::watch,
    time::{timeout, Instant},
};

use crate::{
    config::DnsConfig,
    error::{CoreError, Result},
    geo::GeoMatcher,
    telemetry::{emit_log, error_kind, CoreLog},
    traits::OutboundResolver,
};

mod fake_ip;
mod upstream;
pub(crate) mod wire;

use fake_ip::{FakeIpFilter, FakeIpPool, FilterPattern, Ipv4Range, Ipv6Range};
use upstream::Upstream;
use wire::{Answer, RecordType};

const QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const STALE_GRACE: Duration = Duration::from_secs(30);
const REFRESH_RETRY: Duration = Duration::from_secs(1);
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_IN_FLIGHT_FLIGHTS: usize = 256;
const DEFAULT_NAMESERVERS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];

#[derive(Default)]
struct Cache {
    expiry: BTreeSet<(Instant, bool, String)>,
    a: HashMap<String, CacheEntry>,
    aaaa: HashMap<String, CacheEntry>,
}

struct CacheEntry {
    addresses: Vec<IpAddr>,
    expires: Instant,
    refresh_after: Instant,
}

impl Cache {
    fn get(&self, domain: &str, kind: RecordType) -> Option<&CacheEntry> {
        match kind {
            RecordType::A => self.a.get(domain),
            RecordType::Aaaa => self.aaaa.get(domain),
        }
    }

    fn remove(&mut self, domain: &str, kind: RecordType) {
        let removed = match kind {
            RecordType::A => self.a.remove(domain),
            RecordType::Aaaa => self.aaaa.remove(domain),
        };
        if let Some(old) = removed {
            self.expiry
                .remove(&(old.expires, kind == RecordType::Aaaa, domain.to_owned()));
        }
    }

    fn insert(&mut self, domain: &str, kind: RecordType, entry: CacheEntry, _now: Instant) {
        self.remove(domain, kind);
        if self.expiry.len() >= MAX_CACHE_ENTRIES {
            if let Some((_, v6, key)) = self.expiry.pop_first() {
                let entries = if v6 { &mut self.aaaa } else { &mut self.a };
                entries.remove(&key);
            }
        }
        self.expiry
            .insert((entry.expires, kind == RecordType::Aaaa, domain.to_owned()));
        match kind {
            RecordType::A => &mut self.a,
            RecordType::Aaaa => &mut self.aaaa,
        }
        .insert(domain.to_owned(), entry);
    }
}

struct Resolved {
    addresses: Vec<IpAddr>,
    ttl: u32,
}

#[derive(PartialEq, Eq)]
enum DomainPattern {
    Name(FilterPattern),
    GeoSite(String),
}

impl DomainPattern {
    fn parse(value: &str) -> Result<Self> {
        let value = value.trim().to_ascii_lowercase();
        let pattern = match value.strip_prefix("geosite:") {
            Some(tag) if !tag.is_empty() => Some(Self::GeoSite(tag.to_owned())),
            Some(_) => None,
            None => FilterPattern::parse(&value).map(Self::Name),
        };
        pattern
            .ok_or_else(|| CoreError::InvalidConfig(format!("invalid DNS domain policy {value:?}")))
    }

    fn matches(&self, domain: &str, geo: &GeoMatcher) -> bool {
        match self {
            Self::Name(pattern) => pattern.matches(domain),
            Self::GeoSite(tag) => geo.match_geosite(tag, domain),
        }
    }
}

#[derive(Default)]
struct LookupState {
    cache: RwLock<Cache>,
    geo: Arc<GeoMatcher>,
    flights: Mutex<HashMap<(String, RecordType), Flight>>,
    flight_rejections: AtomicU64,
}

type FlightResult = Option<Arc<Result<Vec<IpAddr>>>>;
type Flight = watch::Receiver<FlightResult>;

fn clone_query_error(error: &CoreError) -> CoreError {
    match error {
        CoreError::Io(error) => CoreError::Io(error.raw_os_error().map_or_else(
            || io::Error::new(error.kind(), error.to_string()),
            io::Error::from_raw_os_error,
        )),
        CoreError::InvalidAddress(value) => CoreError::InvalidAddress(value.clone()),
        CoreError::InvalidConfig(value) => CoreError::InvalidConfig(value.clone()),
        CoreError::Unsupported(value) => CoreError::Unsupported(value.clone()),
        CoreError::Protocol(value) => CoreError::Protocol(value.clone()),
        CoreError::AuthFailed => CoreError::AuthFailed,
        CoreError::Tls(value) => CoreError::Tls(value.clone()),
        CoreError::Tun(value) => CoreError::Tun(value.clone()),
        CoreError::OutboundNotFound(value) => CoreError::OutboundNotFound(value.clone()),
        CoreError::Rejected => CoreError::Rejected,
        CoreError::Closed => CoreError::Closed,
    }
}

#[derive(Default, PartialEq, Eq)]
struct Policy {
    nameservers: Vec<(DomainPattern, Vec<Upstream>)>,
    fallback: Vec<Upstream>,
    fallback_geoip: Option<String>,
    fallback_domains: Vec<DomainPattern>,
}

impl Policy {
    fn from_config(config: &DnsConfig) -> Result<Self> {
        let mut entries: Vec<_> = config.nameserver_policy.iter().collect();
        // Exact names outrank wildcard and suffix patterns, then longer patterns
        // take precedence. GeoSite policies are considered after explicit names.
        entries.sort_by_key(|(pattern, _)| {
            let rank = if pattern.to_ascii_lowercase().starts_with("geosite:") {
                2
            } else if pattern.starts_with("+.")
                || pattern.contains('*')
                || pattern.starts_with("keyword:")
            {
                1
            } else {
                0
            };
            (rank, std::cmp::Reverse(pattern.len()))
        });
        let nameservers = entries
            .into_iter()
            .map(|(pattern, servers)| {
                let servers = parse_upstreams(servers)?;
                if servers.is_empty() {
                    return Err(CoreError::InvalidConfig(format!(
                        "DNS policy {pattern:?} has no nameservers"
                    )));
                }
                Ok((DomainPattern::parse(pattern)?, servers))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            nameservers,
            fallback: parse_upstreams(&config.fallback)?,
            fallback_geoip: config
                .fallback_filter_geoip
                .as_deref()
                .map(str::trim)
                .map(str::to_ascii_lowercase)
                .map(|tag| tag.strip_prefix("geoip:").unwrap_or(&tag).to_owned())
                .filter(|tag| !tag.is_empty()),
            fallback_domains: config
                .fallback_filter_domains
                .iter()
                .map(|value| DomainPattern::parse(value))
                .collect::<Result<_>>()?,
        })
    }
}

pub struct DnsResolver {
    upstream: Arc<QueryContext>,
    lookup: ArcSwap<LookupState>,
    fake_ip: Option<(Ipv4Range, Arc<Mutex<FakeIpPool>>)>,
    fake_ipv6: Option<(Ipv6Range, Arc<Mutex<FakeIpPool>>)>,
    fake_ip_filter: FakeIpFilter,
    hosts: HashMap<String, IpAddr>,
}

struct QueryContext {
    nameservers: Vec<Upstream>,
    interface: Option<NonZeroU32>,
    bootstrap: Option<Box<DnsResolver>>,
    tls: Option<tokio_rustls::TlsConnector>,
    policy: Policy,
    logs: Option<tokio::sync::broadcast::Sender<CoreLog>>,
    outbounds: RwLock<Option<Weak<dyn OutboundResolver>>>,
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self::from_config(None).expect("default DNS configuration is valid")
    }
}

impl DnsResolver {
    pub fn from_config(config: Option<&DnsConfig>) -> Result<Self> {
        Self::from_config_with_interface(config, None)
    }

    pub fn from_config_with_interface(
        config: Option<&DnsConfig>,
        outbound_interface_index: Option<u32>,
    ) -> Result<Self> {
        let interface = outbound_interface_index
            .map(|index| {
                NonZeroU32::new(index).ok_or_else(|| {
                    CoreError::InvalidConfig("DNS outbound interface index must be nonzero".into())
                })
            })
            .transpose()?;
        let mut nameservers = config
            .map(|config| parse_upstreams(&config.nameservers))
            .transpose()?
            .unwrap_or_default();
        if nameservers.is_empty() {
            nameservers = default_nameservers();
        }
        let policy = config
            .map(Policy::from_config)
            .transpose()?
            .unwrap_or_default();
        let fake_ip = if let Some(config) = config {
            let cidr = config.fake_ip_cidr.as_deref().unwrap_or("198.18.0.0/15");
            let range = Ipv4Range::parse(cidr)?;
            config
                .fake_ip
                .then(|| (range, Arc::new(Mutex::new(range.pool()))))
        } else {
            None
        };
        let mut resolver = Self::new(nameservers, interface, policy);
        resolver.fake_ip = fake_ip;
        if let Some(config) = config {
            if let Some(cidr) = &config.fake_ip_v6_cidr {
                let range = Ipv6Range::parse(cidr)?;
                if config.fake_ip {
                    resolver.fake_ipv6 = Some((range, Arc::new(Mutex::new(range.pool()))));
                }
            }
            if config.fake_ip {
                resolver.fake_ip_filter = FakeIpFilter::new(&config.fake_ip_filter);
            }
            for (host, &ip) in &config.hosts {
                resolver.hosts.insert(wire::normalize_domain(host)?, ip);
            }
        }
        Ok(resolver)
    }

    fn new(nameservers: Vec<Upstream>, interface: Option<NonZeroU32>, policy: Policy) -> Self {
        let servers = || {
            nameservers
                .iter()
                .chain(policy.nameservers.iter().flat_map(|(_, servers)| servers))
                .chain(&policy.fallback)
        };
        // System hostname lookups could reenter the TUN DNS handler. Bootstrap
        // upstream names using only resolvers reachable by literal address.
        let bootstrap = if (interface.is_some() || cfg!(target_os = "android"))
            && servers().any(|server| server.outbound().is_none() && !server.is_literal())
        {
            let mut servers: Vec<_> = servers()
                .filter(|server| server.outbound().is_none() && server.is_literal())
                .cloned()
                .collect();
            if servers.is_empty() {
                servers = default_nameservers();
            }
            Some(Box::new(Self::new(servers, interface, Policy::default())))
        } else {
            None
        };
        let tls = servers()
            .any(Upstream::encrypted)
            .then(upstream::tls_connector);
        Self {
            upstream: Arc::new(QueryContext {
                nameservers,
                interface,
                bootstrap,
                tls,
                policy,
                logs: None,
                outbounds: RwLock::new(None),
            }),
            lookup: ArcSwap::from_pointee(LookupState::default()),
            fake_ip: None,
            fake_ipv6: None,
            fake_ip_filter: FakeIpFilter::default(),
            hosts: HashMap::new(),
        }
    }

    /// Queries both address families. Literal IP addresses bypass DNS.
    pub async fn resolve_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let domain = wire::normalize_domain(domain)?;
        if let Some(&ip) = self.hosts.get(&domain) {
            return Ok(vec![ip]);
        }
        let (v4, v6) = tokio::join!(
            self.resolve_type(&domain, RecordType::A),
            self.resolve_type(&domain, RecordType::Aaaa),
        );
        match (v4, v6) {
            (Ok(mut v4), Ok(v6)) => {
                v4.extend(v6);
                Ok(v4)
            }
            (Ok(addresses), Err(_)) | (Err(_), Ok(addresses)) if !addresses.is_empty() => {
                Ok(addresses)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    /// Returns unexpired real addresses from hosts or cache without network I/O.
    pub fn cached_ips(&self, domain: &str) -> Vec<IpAddr> {
        let Ok(domain) = wire::normalize_domain(domain) else {
            return Vec::new();
        };
        if let Some(&ip) = self.hosts.get(&domain) {
            return (!self.is_fake_ip(ip)).then_some(ip).into_iter().collect();
        }
        let lookup = self.lookup.load();
        let Ok(cache) = lookup.cache.try_read() else {
            return Vec::new();
        };
        let now = Instant::now();
        [RecordType::A, RecordType::Aaaa]
            .into_iter()
            .filter_map(|kind| cache.get(&domain, kind).filter(|entry| entry.expires > now))
            .flat_map(|entry| entry.addresses.iter().copied())
            .filter(|ip| !self.is_fake_ip(*ip))
            .collect()
    }

    /// Resolves real IP addresses on demand for GEOIP/IP-CIDR rules when cache misses.
    pub(crate) async fn resolve_for_routing(&self, domain: &str) -> Vec<IpAddr> {
        let cached = self.cached_ips(domain);
        if !cached.is_empty() {
            return cached;
        }
        let Ok(domain) = wire::normalize_domain(domain) else {
            return Vec::new();
        };
        const ROUTING_DNS_TIMEOUT: Duration = Duration::from_millis(600);
        let lookup = async {
            if let Ok(ips) = self.resolve_type(&domain, RecordType::A).await {
                let real: Vec<IpAddr> =
                    ips.into_iter().filter(|ip| !self.is_fake_ip(*ip)).collect();
                if !real.is_empty() {
                    return real;
                }
            }
            if let Ok(ips) = self.resolve_type(&domain, RecordType::Aaaa).await {
                return ips.into_iter().filter(|ip| !self.is_fake_ip(*ip)).collect();
            }
            Vec::new()
        };
        tokio::time::timeout(ROUTING_DNS_TIMEOUT, lookup)
            .await
            .unwrap_or_default()
    }

    #[cfg(feature = "tun")]
    pub(crate) async fn resolve_for_tun(
        &self,
        domain: &str,
        ipv6: bool,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let domain = wire::normalize_domain(domain)?;
        if let Some(&ip) = self.hosts.get(&domain) {
            return Ok((vec![ip], 1));
        }
        let kind = if ipv6 {
            RecordType::Aaaa
        } else {
            RecordType::A
        };
        let addresses = self.resolve_type(&domain, kind).await?;
        let lookup = self.lookup.load();
        let cache = lookup.cache.read().unwrap_or_else(|e| e.into_inner());
        let ttl = cache.get(&domain, kind).map_or(1, |entry| {
            entry
                .expires
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1) as u32
        });
        Ok((addresses, ttl))
    }

    pub(crate) fn default_fake_ip(ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => matches!(ip.octets(), [198, 18 | 19, ..]),
            IpAddr::V6(ip) => ip.segments()[0] == 0xfc00 && (ip.segments()[1] & 0xc000) == 0,
        }
    }

    pub(crate) fn is_fake_ip(&self, ip: IpAddr) -> bool {
        Self::default_fake_ip(ip)
            || match ip.to_canonical() {
                IpAddr::V4(ip) => self
                    .fake_ip
                    .as_ref()
                    .is_some_and(|(range, _)| range.contains(ip)),
                IpAddr::V6(ip) => self
                    .fake_ipv6
                    .as_ref()
                    .is_some_and(|(range, _)| range.contains(ip)),
            }
    }

    pub(crate) fn flush_fake_ip(&self) -> crate::FakeIpFlushResult {
        let flush = |pool: &Arc<Mutex<FakeIpPool>>| {
            pool.lock().unwrap_or_else(|e| e.into_inner()).flush_idle()
        };
        let (removed_v4, active_v4) = self
            .fake_ip
            .as_ref()
            .map(|(_, pool)| flush(pool))
            .unwrap_or_default();
        let (removed_v6, active_v6) = self
            .fake_ipv6
            .as_ref()
            .map(|(_, pool)| flush(pool))
            .unwrap_or_default();
        crate::FakeIpFlushResult {
            removed_v4,
            removed_v6,
            retained_active: active_v4 + active_v6,
        }
    }

    /// Atomically resolve and pin a mapping until the last guard clone drops.
    pub fn lease_fake_ip(&self, ip: IpAddr) -> Option<(String, Arc<dyn Send + Sync>)> {
        match ip.to_canonical() {
            IpAddr::V4(ip) => FakeIpPool::lease(&self.fake_ip.as_ref()?.1, u32::from(ip).into()),
            IpAddr::V6(ip) => FakeIpPool::lease(&self.fake_ipv6.as_ref()?.1, ip.into()),
        }
    }

    #[cfg(feature = "tun")]
    pub(crate) fn requires_fake_ip(&self, domain: &str, ipv6: bool) -> bool {
        (if ipv6 {
            self.fake_ipv6.is_some()
        } else {
            self.fake_ip.is_some()
        }) && self.fake_domain(domain).is_some()
    }

    pub fn allocate_fake_ip(&self, domain: &str) -> Option<Ipv4Addr> {
        let (_, pool) = self.fake_ip.as_ref()?;
        let domain = self.fake_domain(domain)?;
        Some(Ipv4Addr::from(pool.lock().ok()?.allocate(domain)? as u32))
    }

    pub fn allocate_fake_ipv6(&self, domain: &str) -> Option<Ipv6Addr> {
        let (_, pool) = self.fake_ipv6.as_ref()?;
        let domain = self.fake_domain(domain)?;
        Some(Ipv6Addr::from(pool.lock().ok()?.allocate(domain)?))
    }

    fn fake_domain(&self, domain: &str) -> Option<String> {
        let domain = wire::normalize_domain(domain).ok()?;
        if domain.parse::<IpAddr>().is_ok()
            || self.hosts.contains_key(&domain)
            || self.fake_ip_filter.matches(&domain)
        {
            return None;
        }
        Some(domain)
    }

    pub fn lookup_fake_ip(&self, ip: Ipv4Addr) -> Option<String> {
        let (_, pool) = self.fake_ip.as_ref()?;
        pool.lock().ok()?.lookup(u32::from(ip).into())
    }

    pub fn lookup_fake_ip_addr(&self, ip: IpAddr) -> Option<String> {
        match ip.to_canonical() {
            IpAddr::V4(ip) => self.lookup_fake_ip(ip),
            IpAddr::V6(ip) => {
                let (_, pool) = self.fake_ipv6.as_ref()?;
                pool.lock().ok()?.lookup(ip.into())
            }
        }
    }

    pub(crate) fn preserve_state(&mut self, previous: &Self) {
        if self.upstream.nameservers == previous.upstream.nameservers
            && self.upstream.interface == previous.upstream.interface
            && self.upstream.policy == previous.upstream.policy
        {
            self.lookup.store(previous.lookup.load_full());
        }
        if let (Some(bootstrap), Some(previous_bootstrap)) = (
            &mut self.upstream_mut().bootstrap,
            &previous.upstream.bootstrap,
        ) {
            bootstrap.preserve_state(previous_bootstrap);
        }
        self.preserve_fake_ips(previous);
    }

    pub(crate) fn preserve_fake_ips(&mut self, previous: &Self) {
        if let (Some((range, pool)), Some((previous_range, previous_pool))) =
            (&mut self.fake_ipv6, &previous.fake_ipv6)
        {
            if range == previous_range {
                *pool = previous_pool.clone();
            }
        }
        if let (Some((range, pool)), Some((previous_range, previous_pool))) =
            (&mut self.fake_ip, &previous.fake_ip)
        {
            if range == previous_range {
                *pool = previous_pool.clone();
            }
        }
    }

    fn upstream_mut(&mut self) -> &mut QueryContext {
        Arc::get_mut(&mut self.upstream).expect("DNS configuration is still being initialized")
    }

    pub(crate) fn set_logs(&mut self, logs: &tokio::sync::broadcast::Sender<CoreLog>) {
        let upstream = self.upstream_mut();
        upstream.logs = Some(logs.clone());
        if let Some(bootstrap) = &mut upstream.bootstrap {
            bootstrap.set_logs(logs);
        }
    }

    pub(crate) fn attach_outbounds(&self, resolver: &Arc<dyn OutboundResolver>) {
        if let Ok(mut guard) = self.upstream.outbounds.write() {
            *guard = Some(Arc::downgrade(resolver));
        }
    }

    pub fn set_geo(&self, geo: Arc<GeoMatcher>) {
        self.lookup.rcu(|current| {
            if Arc::ptr_eq(&current.geo, &geo) {
                current.clone()
            } else {
                Arc::new(LookupState {
                    geo: geo.clone(),
                    ..LookupState::default()
                })
            }
        });
    }

    pub fn active_flights(&self) -> usize {
        self.lookup
            .load()
            .flights
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn flight_rejections(&self) -> u64 {
        self.lookup.load().flight_rejections.load(Ordering::Relaxed)
    }

    fn resolve_type<'a>(
        &'a self,
        domain: &'a str,
        kind: RecordType,
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let mut flight = {
                let lookup = self.lookup.load_full();
                let read_cache = |allow_refresh: bool| {
                    let cache = lookup.cache.read().unwrap_or_else(|e| e.into_inner());
                    let entry = cache.get(domain, kind)?;
                    let now = Instant::now();
                    let refresh_due = now >= entry.refresh_after;
                    (now <= entry.expires + STALE_GRACE && (allow_refresh || !refresh_due))
                        .then(|| (entry.addresses.clone(), refresh_due))
                };
                if let Some((addresses, _)) = read_cache(false) {
                    return Ok(addresses);
                }
                // Recheck once serialized with completed queries and new flights.
                let mut flights = lookup.flights.lock().unwrap_or_else(|e| e.into_inner());
                let cached = read_cache(true);
                if let Some((addresses, false)) = cached {
                    return Ok(addresses);
                }
                let key = (domain.to_owned(), kind);
                let flight = if let Some(flight) = flights
                    .get(&key)
                    .filter(|receiver| receiver.has_changed().is_ok())
                {
                    flight.clone()
                } else {
                    if flights.len() >= MAX_IN_FLIGHT_FLIGHTS {
                        flights.retain(|_, receiver| receiver.has_changed().is_ok());
                    }
                    if flights.len() >= MAX_IN_FLIGHT_FLIGHTS {
                        if let Some((addresses, _)) = cached {
                            return Ok(addresses);
                        }
                        let total = lookup.flight_rejections.fetch_add(1, Ordering::Relaxed) + 1;
                        if total == 1 || total.is_power_of_two() {
                            if let Some(logs) = &self.upstream.logs {
                                emit_log(
                                    logs,
                                    "warning",
                                    format_args!(
                                        "[DNS] in-flight lookup limit ({MAX_IN_FLIGHT_FLIGHTS}) reached ({total} rejected total)"
                                    ),
                                );
                            }
                        }
                        return Err(CoreError::Io(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "DNS in-flight query limit reached",
                        )));
                    }
                    let (sender, receiver) = watch::channel(None);
                    flights.insert(key.clone(), receiver.clone());
                    // The first caller may time out or be cancelled independently.
                    let lookup = lookup.clone();
                    let upstream = self.upstream.clone();
                    tokio::spawn(async move {
                        upstream.refresh(&lookup, key, sender).await;
                    });
                    receiver
                };
                if let Some((addresses, _)) = cached {
                    return Ok(addresses);
                }
                flight
            };
            let result = flight
                .wait_for(Option::is_some)
                .await
                .map_err(|_| CoreError::Closed)?;
            result
                .as_ref()
                .ok_or(CoreError::Closed)?
                .as_ref()
                .as_ref()
                .cloned()
                .map_err(clone_query_error)
        })
    }
}

impl QueryContext {
    async fn refresh(
        &self,
        lookup: &LookupState,
        key: (String, RecordType),
        sender: watch::Sender<FlightResult>,
    ) {
        let (domain, kind) = (&key.0, key.1);
        let answer = self.resolve_uncached(domain, kind, &lookup.geo).await;
        let mut flights = lookup.flights.lock().unwrap_or_else(|e| e.into_inner());
        let mut cache = lookup.cache.write().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let result = match answer {
            Ok(Some(Resolved { addresses, ttl })) if ttl != 0 => {
                let ttl = Duration::from_secs(ttl.into());
                cache.insert(
                    domain,
                    kind,
                    CacheEntry {
                        addresses: addresses.clone(),
                        expires: now + ttl,
                        refresh_after: now + ttl - ttl / 10,
                    },
                    now,
                );
                Ok(addresses)
            }
            Ok(answer) => {
                cache.remove(domain, kind);
                Ok(answer.map_or_else(Vec::new, |answer| answer.addresses))
            }
            Err(error) => {
                let entries = match kind {
                    RecordType::A => &mut cache.a,
                    RecordType::Aaaa => &mut cache.aaaa,
                };
                if let Some(entry) = entries.get_mut(domain) {
                    entry.refresh_after = now + REFRESH_RETRY;
                }
                Err(error)
            }
        };
        sender.send_replace(Some(Arc::new(result)));
        flights.remove(&key);
    }

    async fn resolve_uncached(
        &self,
        domain: &str,
        kind: RecordType,
        geo: &GeoMatcher,
    ) -> Result<Option<Resolved>> {
        let primary = self
            .policy
            .nameservers
            .iter()
            .find(|(pattern, _)| pattern.matches(domain, geo))
            .map_or(self.nameservers.as_slice(), |(_, servers)| {
                servers.as_slice()
            });
        let fallback = &self.policy.fallback;
        if fallback.is_empty() {
            self.query_servers(primary, domain, kind).await
        } else if self
            .policy
            .fallback_domains
            .iter()
            .any(|pattern| pattern.matches(domain, geo))
        {
            self.query_servers(fallback, domain, kind).await
        } else {
            match self.query_servers(primary, domain, kind).await {
                Ok(Some(answer))
                    if self.policy.fallback_geoip.as_ref().is_some_and(|tag| {
                        answer.addresses.iter().any(|&ip| !geo.match_geoip(tag, ip))
                    }) =>
                {
                    self.query_servers(fallback, domain, kind).await
                }
                Ok(answer) => Ok(answer),
                Err(_) => self.query_servers(fallback, domain, kind).await,
            }
        }
    }

    async fn query_servers(
        &self,
        servers: &[Upstream],
        domain: &str,
        kind: RecordType,
    ) -> Result<Option<Resolved>> {
        let mut queries: FuturesUnordered<_> = servers
            .iter()
            .map(|upstream| async move { (upstream, query(self, upstream, domain, kind).await) })
            .collect();
        let mut empty = false;
        let mut error = None;
        while let Some((upstream, result)) = queries.next().await {
            match result {
                Ok(Some(answer)) => {
                    if upstream != &servers[0] {
                        if let Some(logs) = &self.logs {
                            emit_log(
                                logs,
                                "debug",
                                format_args!(
                                    "[DNS] {domain} {kind:?} answered by alternate upstream {}",
                                    upstream.authority(),
                                ),
                            );
                        }
                    }
                    return Ok(Some(answer));
                }
                Ok(None) => empty = true,
                Err(err) => {
                    if let Some(logs) = &self.logs {
                        emit_log(
                            logs,
                            "warning",
                            format_args!(
                                "[DNS] upstream {} failed for {domain} {kind:?}: {}",
                                upstream.authority(),
                                error_kind(&err),
                            ),
                        );
                    }
                    error = Some(err);
                }
            }
        }
        if empty {
            Ok(None)
        } else {
            Err(error.unwrap_or(CoreError::Closed))
        }
    }
}

fn parse_upstreams(values: &[String]) -> Result<Vec<Upstream>> {
    let mut servers = Vec::new();
    for value in values {
        let server = Upstream::parse(value.trim())?;
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    Ok(servers)
}

fn default_nameservers() -> Vec<Upstream> {
    DEFAULT_NAMESERVERS
        .iter()
        .map(|address| Upstream::parse(address).expect("valid default DNS nameserver"))
        .collect()
}

async fn query(
    resolver: &QueryContext,
    upstream: &Upstream,
    domain: &str,
    kind: RecordType,
) -> Result<Option<Resolved>> {
    timeout(QUERY_TIMEOUT, async {
        let proxy = resolver
            .outbounds
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().and_then(Weak::upgrade));
        let addresses = if upstream.outbound().is_some() {
            Vec::new()
        } else {
            let bootstrapped_ips = match &resolver.bootstrap {
                Some(bootstrap) if !upstream.is_literal() => {
                    Some(bootstrap.resolve_ip(upstream.host()).await?)
                }
                _ => None,
            };
            upstream.addresses(bootstrapped_ips).await?
        };
        let mut current = domain.to_owned();
        let mut seen = Vec::new();
        let mut ttl = u32::MAX;
        loop {
            if seen.len() == 16 || seen.contains(&current) {
                return Err(CoreError::Protocol(
                    "DNS CNAME loop or excessive chain".into(),
                ));
            }
            let answer = upstream
                .query(
                    &addresses,
                    resolver.interface,
                    resolver.tls.as_ref(),
                    proxy.as_ref(),
                    &current,
                    kind,
                )
                .await?;
            match answer {
                Answer::Addresses {
                    addresses,
                    ttl: answer_ttl,
                } => {
                    return Ok(Some(Resolved {
                        addresses,
                        ttl: ttl.min(answer_ttl),
                    }));
                }
                Answer::Empty => return Ok(None),
                Answer::Alias {
                    domain,
                    ttl: alias_ttl,
                } => {
                    ttl = ttl.min(alias_ttl);
                    seen.push(current);
                    current = domain;
                }
            }
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("DNS query to {} timed out", upstream.authority()),
        )
    })?
}

#[cfg(test)]
mod tests;
