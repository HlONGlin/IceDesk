use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
    sync::Arc,
};

use crate::{
    config::OutboundConfig,
    dns::DnsResolver,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, Outbound, OutboundResolver},
    types::TargetAddr,
};

#[cfg(feature = "proto-anytls")]
use super::anytls;
#[cfg(feature = "proto-http")]
use super::http;
#[cfg(feature = "proto-hysteria")]
use super::hysteria;
#[cfg(feature = "proto-hysteria2")]
use super::hysteria2;
#[cfg(feature = "proto-masque")]
use super::masque;
#[cfg(feature = "proto-mieru")]
use super::mieru;
#[cfg(feature = "proto-shadowsocks")]
use super::shadowsocks;
#[cfg(feature = "proto-shadowtls")]
use super::shadowtls;
#[cfg(feature = "proto-snell")]
use super::snell;
#[cfg(feature = "proto-socks")]
use super::socks5;
#[cfg(feature = "proto-ssh")]
use super::ssh;
#[cfg(feature = "proto-ssr")]
use super::ssr;
#[cfg(feature = "proto-sudoku")]
use super::sudoku;
#[cfg(feature = "proto-trojan")]
use super::trojan;
#[cfg(feature = "proto-tuic")]
use super::tuic;
#[cfg(feature = "proto-vless")]
use super::vless;
#[cfg(feature = "proto-vmess")]
use super::vmess;
#[cfg(feature = "proto-wireguard")]
use super::wireguard;
#[cfg(any(
    feature = "proto-socks",
    feature = "proto-http",
    feature = "proto-shadowsocks",
    feature = "proto-shadowtls",
    feature = "proto-snell",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-anytls",
    feature = "proto-wireguard",
    feature = "proto-ssr",
    feature = "proto-hysteria",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssh",
    feature = "proto-masque"
))]
use super::Endpoint;
use super::{direct, group};

/// Snapshot of a Selector or LoadBalance outbound group for UI presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupState {
    pub name: String,
    pub kind: &'static str,
    pub now: Option<String>,
    pub all: Vec<String>,
}

/// Registry of compiled outbounds supporting named lookup and `dialer-proxy` chains.
#[derive(Default)]
pub struct OutboundRegistry {
    // Only compiled proxy leaves and groups whose entire selection graph is proxy-only.
    proxy_only: HashSet<String>,
    // Computed in dependency order, including all group members and dialer hops.
    fingerprints: HashMap<String, blake3::Hash>,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
    groups: HashMap<String, Arc<group::Group>>,
}

impl OutboundRegistry {
    pub(crate) fn proxy_only(&self, name: &str) -> bool {
        self.proxy_only.contains(name)
    }

    pub(crate) fn fingerprint(&self, name: &str) -> Option<blake3::Hash> {
        self.fingerprints.get(name).copied()
    }

    pub(crate) fn stop_health_checks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        self.groups
            .values()
            .filter_map(|group| group.stop_health())
            .collect()
    }

    pub fn from_configs(configs: &[OutboundConfig]) -> Result<Arc<Self>> {
        Self::from_configs_with_context(configs, None, None)
    }

    pub fn from_configs_with_context(
        configs: &[OutboundConfig],
        outbound_interface_index: Option<u32>,
        dns: Option<Arc<DnsResolver>>,
    ) -> Result<Arc<Self>> {
        let interface = outbound_interface_index
            .map(|index| {
                NonZeroU32::new(index).ok_or_else(|| {
                    CoreError::InvalidConfig("outbound interface index must be nonzero".into())
                })
            })
            .transpose()?;
        let mut by_name = HashMap::with_capacity(configs.len());
        for config in configs {
            validate_feature(config)?;
            if by_name.insert(config.name(), config).is_some() {
                return Err(CoreError::InvalidConfig(format!(
                    "duplicate outbound name {:?}",
                    config.name()
                )));
            }
        }

        let mut registry = Self::default();
        for config in configs {
            let mut path = vec![(config, false)];
            let mut visiting = HashSet::new();
            let mut ancestors = Vec::new();
            while let Some((current, expanded)) = path.pop() {
                let name = current.name();
                if registry.outbounds.contains_key(name) {
                    continue;
                }
                if expanded {
                    visiting.remove(name);
                    ancestors.pop();
                    if let Some(members) = group::members(current) {
                        let safe =
                            !members.is_empty() && members.iter().all(|m| registry.proxy_only(m));
                        let members = members
                            .iter()
                            .map(|member| registry.lookup(member))
                            .collect::<Result<_>>()?;
                        let group = Arc::new(group::Group::new(current, members)?);
                        registry.insert(group.clone());
                        registry.groups.insert(name.to_owned(), group);
                        if safe {
                            registry.proxy_only.insert(name.to_owned());
                        }
                    } else {
                        let dialer = dialer_name(current)
                            .map(|name| registry.lookup(name))
                            .transpose()?;
                        let outbound: Arc<dyn Outbound> = Arc::new(ConfiguredOutbound::new(
                            current,
                            dialer,
                            interface,
                            dns.as_ref(),
                        )?);
                        registry.insert(multiplex(current, outbound)?);
                        if !matches!(
                            current,
                            OutboundConfig::Direct { .. } | OutboundConfig::Reject { .. }
                        ) {
                            registry.proxy_only.insert(name.to_owned());
                        }
                    }
                    // Stream the definition into the digest so credentials are never
                    // copied to a separate serialized buffer or logged.
                    let mut hash = blake3::Hasher::new();
                    serde_json::to_writer(&mut hash, current)
                        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
                    for dependency in dependencies(current) {
                        hash.update(registry.fingerprints[dependency].as_bytes());
                    }
                    registry
                        .fingerprints
                        .insert(name.to_owned(), hash.finalize());
                    continue;
                }
                if !visiting.insert(name) {
                    let cycle = ancestors
                        .iter()
                        .copied()
                        .skip_while(|candidate| *candidate != name)
                        .chain([name])
                        .collect::<Vec<_>>();
                    return Err(CoreError::InvalidConfig(format!(
                        "outbound dependency cycle: {}",
                        cycle.join(" -> ")
                    )));
                }
                ancestors.push(name);
                path.push((current, true));
                for dependency in dependencies(current) {
                    let child = by_name
                        .get(dependency)
                        .copied()
                        .ok_or_else(|| CoreError::OutboundNotFound(dependency.to_owned()))?;
                    path.push((child, false));
                }
            }
        }
        Ok(Arc::new(registry))
    }

    pub fn insert(&mut self, outbound: Arc<dyn Outbound>) {
        self.proxy_only.remove(outbound.name());
        self.fingerprints.remove(outbound.name());
        self.groups.remove(outbound.name());
        self.outbounds.insert(outbound.name().to_owned(), outbound);
    }

    fn lookup(&self, name: &str) -> Result<Arc<dyn Outbound>> {
        self.resolve(name)
            .ok_or_else(|| CoreError::OutboundNotFound(name.to_owned()))
    }

    /// Switch the selector used by subsequent TCP and UDP dials.
    pub fn select(&self, group: &str, target: &str) -> Result<()> {
        if !self.outbounds.contains_key(group) {
            return Err(CoreError::OutboundNotFound(group.to_owned()));
        }
        self.groups
            .get(group)
            .ok_or_else(|| CoreError::InvalidConfig(format!("{group:?} is not a selector")))?
            .select(target)
    }

    pub fn group_states(&self) -> Vec<GroupState> {
        let mut groups: Vec<_> = self.groups.values().map(|group| group.state()).collect();
        groups.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        groups
    }

    pub fn names(&self) -> Vec<String> {
        self.outbounds.keys().cloned().collect()
    }
}

impl OutboundResolver for OutboundRegistry {
    fn resolve(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(name).cloned()
    }
}

fn dependencies(config: &OutboundConfig) -> impl Iterator<Item = &str> {
    group::members(config)
        .into_iter()
        .flatten()
        .map(String::as_str)
        .chain(dialer_name(config))
}

fn dialer_name(config: &OutboundConfig) -> Option<&str> {
    match config {
        OutboundConfig::Socks5 { dialer_proxy, .. }
        | OutboundConfig::Http { dialer_proxy, .. }
        | OutboundConfig::Shadowsocks { dialer_proxy, .. }
        | OutboundConfig::ShadowTls { dialer_proxy, .. }
        | OutboundConfig::Snell { dialer_proxy, .. }
        | OutboundConfig::Trojan { dialer_proxy, .. }
        | OutboundConfig::Vless { dialer_proxy, .. }
        | OutboundConfig::Vmess { dialer_proxy, .. }
        | OutboundConfig::Hysteria2 { dialer_proxy, .. }
        | OutboundConfig::Tuic { dialer_proxy, .. }
        | OutboundConfig::AnyTls { dialer_proxy, .. }
        | OutboundConfig::WireGuard { dialer_proxy, .. }
        | OutboundConfig::ShadowsocksR { dialer_proxy, .. }
        | OutboundConfig::Hysteria { dialer_proxy, .. }
        | OutboundConfig::Mieru { dialer_proxy, .. }
        | OutboundConfig::Sudoku { dialer_proxy, .. }
        | OutboundConfig::Ssh { dialer_proxy, .. }
        | OutboundConfig::Masque { dialer_proxy, .. } => dialer_proxy.as_deref(),
        OutboundConfig::Direct { .. }
        | OutboundConfig::Reject { .. }
        | OutboundConfig::LoadBalance { .. }
        | OutboundConfig::Selector { .. }
        | OutboundConfig::UrlTest { .. }
        | OutboundConfig::Fallback { .. } => None,
    }
}

struct ConfiguredOutbound {
    name: String,
    protocol: Protocol,
}

enum Protocol {
    Direct(Option<NonZeroU32>, Option<Arc<DnsResolver>>),
    Reject,
    #[cfg(feature = "proto-ssh")]
    Ssh(Box<ssh::Ssh>),
    #[cfg(feature = "proto-masque")]
    Masque(Box<masque::Masque>),
    #[cfg(feature = "proto-socks")]
    Socks5(Endpoint, Box<socks5::Socks5>),
    #[cfg(feature = "proto-http")]
    Http(Endpoint, Box<http::Http>),
    #[cfg(feature = "proto-shadowsocks")]
    Shadowsocks(Endpoint, Arc<shadowsocks::Client>),
    #[cfg(feature = "proto-shadowtls")]
    ShadowTls(Endpoint, Box<shadowtls::ShadowTls>),
    #[cfg(feature = "proto-snell")]
    Snell(Box<snell::Snell>),
    #[cfg(feature = "proto-trojan")]
    Trojan(Endpoint, Box<trojan::Trojan>),
    #[cfg(feature = "proto-vless")]
    Vless(Endpoint, Box<vless::Vless>),
    #[cfg(feature = "proto-vmess")]
    Vmess(Endpoint, Box<vmess::Vmess>),
    #[cfg(feature = "proto-hysteria2")]
    Hysteria2(Box<hysteria2::Hysteria2>),
    #[cfg(feature = "proto-tuic")]
    Tuic(Box<tuic::Tuic>),
    #[cfg(feature = "proto-anytls")]
    AnyTls(Arc<anytls::AnyTls>),
    #[cfg(feature = "proto-wireguard")]
    WireGuard(Box<wireguard::WireGuard>),
    #[cfg(feature = "proto-ssr")]
    ShadowsocksR(Box<ssr::ShadowsocksR>),
    #[cfg(feature = "proto-hysteria")]
    Hysteria(Box<hysteria::Hysteria>),
    #[cfg(feature = "proto-mieru")]
    Mieru(Box<mieru::Mieru>),
    #[cfg(feature = "proto-sudoku")]
    Sudoku(Box<sudoku::Sudoku>),
}

impl ConfiguredOutbound {
    fn new(
        config: &OutboundConfig,
        _dialer: Option<Arc<dyn Outbound>>,
        interface: Option<NonZeroU32>,
        dns: Option<&Arc<DnsResolver>>,
    ) -> Result<Self> {
        #[cfg(any(
            feature = "proto-socks",
            feature = "proto-http",
            feature = "proto-shadowsocks",
            feature = "proto-shadowtls",
            feature = "proto-snell",
            feature = "proto-trojan",
            feature = "proto-vless",
            feature = "proto-vmess",
            feature = "proto-hysteria2",
            feature = "proto-tuic",
            feature = "proto-anytls",
            feature = "proto-wireguard",
            feature = "proto-ssr",
            feature = "proto-hysteria",
            feature = "proto-mieru",
            feature = "proto-sudoku",
            feature = "proto-ssh",
            feature = "proto-masque"
        ))]
        let endpoint = |server, port| {
            let mut endpoint = Endpoint::new(server, port, _dialer, interface)?;
            endpoint.dns = dns.cloned();
            Ok::<_, CoreError>(endpoint)
        };
        let protocol = match config {
            #[cfg(feature = "proto-ssh")]
            OutboundConfig::Ssh { server, port, .. } => {
                Protocol::Ssh(Box::new(ssh::Ssh::new(endpoint(server, *port)?, config)?))
            }
            #[cfg(feature = "proto-masque")]
            OutboundConfig::Masque { server, port, .. } => Protocol::Masque(Box::new(
                masque::Masque::new(endpoint(server, *port)?, config)?,
            )),
            OutboundConfig::Direct { .. } => Protocol::Direct(interface, dns.cloned()),
            OutboundConfig::Reject { .. } => Protocol::Reject,
            #[cfg(feature = "proto-socks")]
            OutboundConfig::Socks5 {
                server,
                port,
                username,
                password,
                version,
                tls,
                ..
            } => Protocol::Socks5(
                endpoint(server, *port)?,
                Box::new(socks5::Socks5::new(
                    server,
                    *version,
                    username.as_deref(),
                    password.as_deref(),
                    tls.as_ref(),
                )?),
            ),
            #[cfg(feature = "proto-http")]
            OutboundConfig::Http {
                server,
                port,
                username,
                password,
                tls,
                headers,
                ..
            } => Protocol::Http(
                endpoint(server, *port)?,
                Box::new(http::Http::new(
                    server,
                    username.as_deref(),
                    password.as_deref(),
                    tls.as_ref(),
                    headers,
                )?),
            ),
            #[cfg(feature = "proto-shadowsocks")]
            OutboundConfig::Shadowsocks { server, port, .. } => {
                let endpoint = endpoint(server, *port)?;
                let proxy = Arc::new(shadowsocks::Client::new(&endpoint, config)?);
                #[cfg(feature = "proto-shadowsocks")]
                Protocol::Shadowsocks(endpoint, proxy)
            }
            #[cfg(feature = "proto-shadowtls")]
            OutboundConfig::ShadowTls {
                server,
                port,
                password,
                version,
                tls,
                ..
            } => Protocol::ShadowTls(
                endpoint(server, *port)?,
                Box::new(shadowtls::ShadowTls::new(server, password, *version, tls)?),
            ),
            #[cfg(feature = "proto-snell")]
            OutboundConfig::Snell { server, port, .. } =>
            {
                #[cfg(feature = "proto-snell")]
                Protocol::Snell(Box::new(snell::Snell::new(
                    endpoint(server, *port)?,
                    config,
                )?))
            }
            #[cfg(feature = "proto-trojan")]
            OutboundConfig::Trojan {
                server,
                port,
                password,
                tls,
                transport,
                ss_cipher,
                ss_password,
                ..
            } => Protocol::Trojan(
                endpoint(server, *port)?,
                Box::new(
                    trojan::Trojan::new(server, password, tls, transport.as_ref())?
                        .with_shadowsocks(ss_cipher.as_deref(), ss_password.as_deref())?,
                ),
            ),
            #[cfg(feature = "proto-vless")]
            OutboundConfig::Vless {
                server,
                port,
                uuid,
                flow,
                packet_encoding,
                encryption,
                tls,
                transport,
                ..
            } => Protocol::Vless(
                endpoint(server, *port)?,
                Box::new(
                    vless::Vless::new(
                        server,
                        uuid,
                        flow.as_deref(),
                        tls.as_ref(),
                        transport.as_ref(),
                    )?
                    .configure_udp(packet_encoding.as_deref(), encryption.as_deref())?,
                ),
            ),
            #[cfg(feature = "proto-vmess")]
            OutboundConfig::Vmess {
                server,
                port,
                uuid,
                alter_id,
                security,
                packet_encoding,
                global_padding,
                authenticated_length,
                tls,
                transport,
                ..
            } => Protocol::Vmess(
                endpoint(server, *port)?,
                Box::new(
                    vmess::Vmess::new(server, uuid, security, tls.as_ref(), transport.as_ref())?
                        .with_alter_id(uuid, *alter_id)
                        .with_packet_encoding(packet_encoding.as_deref())?
                        .with_chunk_options(*global_padding, *authenticated_length)?,
                ),
            ),
            #[cfg(feature = "proto-hysteria2")]
            OutboundConfig::Hysteria2 { server, port, .. } =>
            {
                #[cfg(feature = "proto-hysteria2")]
                Protocol::Hysteria2(Box::new(hysteria2::Hysteria2::new(
                    endpoint(server, *port)?,
                    config,
                )?))
            }
            #[cfg(feature = "proto-tuic")]
            OutboundConfig::Tuic { server, port, .. } =>
            {
                #[cfg(feature = "proto-tuic")]
                Protocol::Tuic(Box::new(tuic::Tuic::new(endpoint(server, *port)?, config)?))
            }
            #[cfg(feature = "proto-anytls")]
            OutboundConfig::AnyTls { server, port, .. } => Protocol::AnyTls(Arc::new(
                anytls::AnyTls::new(endpoint(server, *port)?, config)?,
            )),
            OutboundConfig::LoadBalance { .. }
            | OutboundConfig::Selector { .. }
            | OutboundConfig::UrlTest { .. }
            | OutboundConfig::Fallback { .. } => {
                unreachable!("group resolved separately")
            }
            #[cfg(feature = "proto-wireguard")]
            OutboundConfig::WireGuard { server, port, .. } => Protocol::WireGuard(Box::new(
                wireguard::WireGuard::new(endpoint(server, *port)?, config, dns.cloned())?,
            )),
            #[cfg(feature = "proto-ssr")]
            OutboundConfig::ShadowsocksR { server, port, .. } =>
            {
                #[cfg(feature = "proto-ssr")]
                Protocol::ShadowsocksR(Box::new(ssr::ShadowsocksR::new(
                    endpoint(server, *port)?,
                    config,
                )?))
            }
            #[cfg(feature = "proto-hysteria")]
            OutboundConfig::Hysteria { server, port, .. } =>
            {
                #[cfg(feature = "proto-hysteria")]
                Protocol::Hysteria(Box::new(hysteria::Hysteria::new(
                    endpoint(server, *port)?,
                    config,
                )?))
            }
            #[cfg(feature = "proto-mieru")]
            OutboundConfig::Mieru { server, port, .. } =>
            {
                #[cfg(feature = "proto-mieru")]
                Protocol::Mieru(Box::new(mieru::Mieru::new(
                    endpoint(server, *port)?,
                    config,
                )?))
            }
            #[cfg(feature = "proto-sudoku")]
            OutboundConfig::Sudoku { server, port, .. } =>
            {
                #[cfg(feature = "proto-sudoku")]
                Protocol::Sudoku(Box::new(sudoku::Sudoku::new(
                    endpoint(server, *port)?,
                    config,
                )?))
            }
            #[allow(unreachable_patterns)]
            _ => unreachable!("disabled protocol was rejected by validate_feature"),
        };
        Ok(Self {
            name: config.name().to_owned(),
            protocol,
        })
    }
}

impl Outbound for ConfiguredOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        match self.protocol {
            Protocol::Direct(..) => "DIRECT",
            Protocol::Reject => "REJECT",
            #[cfg(feature = "proto-ssh")]
            Protocol::Ssh(..) => "SSH",
            #[cfg(feature = "proto-masque")]
            Protocol::Masque(..) => "MASQUE",
            #[cfg(feature = "proto-socks")]
            Protocol::Socks5(_, ref proxy) => proxy.kind(),
            #[cfg(feature = "proto-http")]
            Protocol::Http(..) => "HTTP",
            #[cfg(feature = "proto-shadowsocks")]
            Protocol::Shadowsocks(..) => "SS",
            #[cfg(feature = "proto-shadowtls")]
            Protocol::ShadowTls(..) => "SHADOWTLS",
            #[cfg(feature = "proto-snell")]
            Protocol::Snell(..) => "SNELL",
            #[cfg(feature = "proto-trojan")]
            Protocol::Trojan(..) => "TROJAN",
            #[cfg(feature = "proto-vless")]
            Protocol::Vless(..) => "VLESS",
            #[cfg(feature = "proto-vmess")]
            Protocol::Vmess(..) => "VMESS",
            #[cfg(feature = "proto-hysteria2")]
            Protocol::Hysteria2(..) => "HYSTERIA2",
            #[cfg(feature = "proto-tuic")]
            Protocol::Tuic(..) => "TUIC",
            #[cfg(feature = "proto-anytls")]
            Protocol::AnyTls(..) => "ANYTLS",
            #[cfg(feature = "proto-wireguard")]
            Protocol::WireGuard(..) => "WIREGUARD",
            #[cfg(feature = "proto-ssr")]
            Protocol::ShadowsocksR(..) => "SSR",
            #[cfg(feature = "proto-hysteria")]
            Protocol::Hysteria(..) => "HYSTERIA",
            #[cfg(feature = "proto-mieru")]
            Protocol::Mieru(..) => "MIERU",
            #[cfg(feature = "proto-sudoku")]
            Protocol::Sudoku(..) => "SUDOKU",
        }
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            match &self.protocol {
                Protocol::Direct(interface, dns) => {
                    direct::connect(target, *interface, dns.as_deref()).await
                }
                Protocol::Reject => Err(CoreError::Rejected),
                #[cfg(feature = "proto-ssh")]
                Protocol::Ssh(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-masque")]
                Protocol::Masque(proxy) => proxy.tcp(target).await,
                #[cfg(feature = "proto-socks")]
                Protocol::Socks5(endpoint, proxy) => proxy.connect(endpoint, target).await,
                #[cfg(feature = "proto-http")]
                Protocol::Http(endpoint, proxy) => proxy.connect(endpoint, target).await,
                #[cfg(feature = "proto-shadowsocks")]
                Protocol::Shadowsocks(endpoint, proxy) => proxy.connect(endpoint, target).await,
                #[cfg(feature = "proto-shadowtls")]
                Protocol::ShadowTls(endpoint, proxy) => proxy.connect(endpoint).await,
                #[cfg(feature = "proto-snell")]
                Protocol::Snell(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-trojan")]
                Protocol::Trojan(endpoint, proxy) => proxy.connect(endpoint, target).await,
                #[cfg(feature = "proto-vless")]
                Protocol::Vless(endpoint, proxy) => proxy.connect(endpoint, target).await,
                #[cfg(feature = "proto-vmess")]
                Protocol::Vmess(endpoint, proxy) => proxy.connect(endpoint, target).await,
                #[cfg(feature = "proto-hysteria2")]
                Protocol::Hysteria2(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-tuic")]
                Protocol::Tuic(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-anytls")]
                Protocol::AnyTls(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-wireguard")]
                Protocol::WireGuard(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-ssr")]
                Protocol::ShadowsocksR(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-hysteria")]
                Protocol::Hysteria(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-mieru")]
                Protocol::Mieru(proxy) => proxy.connect(target).await,
                #[cfg(feature = "proto-sudoku")]
                Protocol::Sudoku(proxy) => proxy.connect(target).await,
            }
        })
    }

    fn dial_udp(&self) -> BoxFuture<'_, Result<BoxedUdpSocket>> {
        Box::pin(async move {
            match &self.protocol {
                Protocol::Direct(interface, dns) => direct::udp(*interface, dns.clone()),
                Protocol::Reject => Err(CoreError::Rejected),
                #[cfg(feature = "proto-masque")]
                Protocol::Masque(proxy) => proxy.udp().await,
                #[cfg(feature = "proto-socks")]
                Protocol::Socks5(endpoint, proxy) => proxy.udp(endpoint).await,
                #[cfg(feature = "proto-shadowsocks")]
                Protocol::Shadowsocks(endpoint, proxy) => proxy.udp(endpoint).await,
                #[cfg(feature = "proto-snell")]
                Protocol::Snell(proxy) => proxy.udp().await,
                #[cfg(feature = "proto-trojan")]
                Protocol::Trojan(endpoint, proxy) => proxy.udp(endpoint).await,
                #[cfg(feature = "proto-vless")]
                Protocol::Vless(endpoint, proxy) => Ok(proxy.udp(endpoint)),
                #[cfg(feature = "proto-vmess")]
                Protocol::Vmess(endpoint, proxy) => Ok(proxy.udp(endpoint)),
                #[cfg(feature = "proto-hysteria2")]
                Protocol::Hysteria2(proxy) => proxy.udp().await,
                #[cfg(feature = "proto-tuic")]
                Protocol::Tuic(proxy) => proxy.udp().await,
                #[cfg(feature = "proto-wireguard")]
                Protocol::WireGuard(proxy) => proxy.udp().await,
                #[cfg(feature = "proto-hysteria")]
                Protocol::Hysteria(proxy) => proxy.udp().await,
                #[cfg(feature = "proto-mieru")]
                Protocol::Mieru(proxy) => proxy.udp().await,
                #[cfg(feature = "proto-anytls")]
                Protocol::AnyTls(proxy) => Ok(proxy.udp()),
                #[cfg(feature = "proto-sudoku")]
                Protocol::Sudoku(proxy) => proxy.udp().await,
                #[cfg(feature = "proto-ssr")]
                Protocol::ShadowsocksR(proxy) => proxy.udp().await,
                #[allow(unreachable_patterns)]
                _ => Err(CoreError::Unsupported(format!(
                    "UDP relay not supported by outbound '{}'",
                    self.kind()
                ))),
            }
        })
    }
}

fn validate_feature(config: &OutboundConfig) -> Result<()> {
    let (protocol, enabled) = match config {
        OutboundConfig::Socks5 { .. } => ("socks", cfg!(feature = "proto-socks")),
        OutboundConfig::Http { .. } => ("http", cfg!(feature = "proto-http")),
        OutboundConfig::Shadowsocks { .. } => ("shadowsocks", cfg!(feature = "proto-shadowsocks")),
        OutboundConfig::ShadowTls { .. } => ("shadowtls", cfg!(feature = "proto-shadowtls")),
        OutboundConfig::Snell { .. } => ("snell", cfg!(feature = "proto-snell")),
        OutboundConfig::Trojan { .. } => ("trojan", cfg!(feature = "proto-trojan")),
        OutboundConfig::Vless { .. } => ("vless", cfg!(feature = "proto-vless")),
        OutboundConfig::Vmess { .. } => ("vmess", cfg!(feature = "proto-vmess")),
        OutboundConfig::Hysteria2 { .. } => ("hysteria2", cfg!(feature = "proto-hysteria2")),
        OutboundConfig::Tuic { .. } => ("tuic", cfg!(feature = "proto-tuic")),
        OutboundConfig::AnyTls { .. } => ("anytls", cfg!(feature = "proto-anytls")),
        OutboundConfig::WireGuard { .. } => ("wireguard", cfg!(feature = "proto-wireguard")),
        OutboundConfig::ShadowsocksR { .. } => ("ssr", cfg!(feature = "proto-ssr")),
        OutboundConfig::Hysteria { .. } => ("hysteria", cfg!(feature = "proto-hysteria")),
        OutboundConfig::Mieru { .. } => ("mieru", cfg!(feature = "proto-mieru")),
        OutboundConfig::Sudoku { .. } => ("sudoku", cfg!(feature = "proto-sudoku")),
        OutboundConfig::Ssh { .. } => ("ssh", cfg!(feature = "proto-ssh")),
        OutboundConfig::Masque { .. } => ("masque", cfg!(feature = "proto-masque")),
        _ => return Ok(()),
    };
    if !enabled {
        return Err(CoreError::Unsupported(format!(
            "protocol {protocol} is not enabled in this build"
        )));
    }
    Ok(())
}

fn multiplex(config: &OutboundConfig, proxy: Arc<dyn Outbound>) -> Result<Arc<dyn Outbound>> {
    let settings = match config {
        OutboundConfig::Shadowsocks { smux, .. }
        | OutboundConfig::Trojan { smux, .. }
        | OutboundConfig::Vless { smux, .. }
        | OutboundConfig::Vmess { smux, .. } => smux.as_ref(),
        _ => None,
    };
    let Some(_settings) = settings.filter(|settings| settings.enabled) else {
        return Ok(proxy);
    };
    #[cfg(all(
        feature = "mux-smux",
        any(
            feature = "proto-shadowsocks",
            feature = "proto-trojan",
            feature = "proto-vless",
            feature = "proto-vmess"
        )
    ))]
    {
        let client = super::smux::Client::new(proxy, _settings)?;
        Ok(Arc::new(super::smux::SharedClient(Arc::new(client))))
    }
    #[cfg(not(all(
        feature = "mux-smux",
        any(
            feature = "proto-shadowsocks",
            feature = "proto-trojan",
            feature = "proto-vless",
            feature = "proto-vmess"
        )
    )))]
    Err(CoreError::Unsupported(
        "multiplexing is not enabled in this build".into(),
    ))
}

#[cfg(all(test, not(feature = "proto-socks")))]
mod tests {
    use super::*;

    #[test]
    fn disabled_socks_feature_rejects_registration() {
        let config = OutboundConfig::Socks5 {
            name: "socks".into(),
            server: "localhost".into(),
            port: 1080,
            username: None,
            password: None,
            version: 5,
            tls: None,
            dialer_proxy: None,
        };
        assert!(matches!(
            OutboundRegistry::from_configs(&[config]),
            Err(CoreError::Unsupported(message))
                if message == "protocol socks is not enabled in this build"
        ));
    }
}
