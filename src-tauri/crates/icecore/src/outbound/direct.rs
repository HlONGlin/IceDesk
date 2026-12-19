use std::{
    collections::HashSet, future::Future, io, net::SocketAddr, num::NonZeroU32, sync::Arc,
    time::Duration,
};

use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::Mutex,
    time::{sleep, timeout},
};

use crate::{
    dns::DnsResolver,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    socket,
    udp::{bind_addr, copy_packet, resolve_with_dns},
};

pub(super) async fn connect(
    target: &TargetAddr,
    interface: Option<NonZeroU32>,
    dns: Option<&DnsResolver>,
) -> Result<BoxedStream> {
    Ok(Box::new(tcp(target, interface, dns).await?))
}

pub(super) async fn tcp(
    target: &TargetAddr,
    interface: Option<NonZeroU32>,
    dns: Option<&DnsResolver>,
) -> Result<TcpStream> {
    if let TargetAddr::Ip(address) = target {
        check_literal(*address, dns)?;
        return Ok(socket::connect_tcp(*address, interface).await?);
    }
    let addresses = resolve_with_dns(target, dns).await?;
    if addresses.is_empty() {
        return Err(CoreError::InvalidAddress(target.to_string()));
    }
    Ok(timeout(
        socket::CONNECT_TIMEOUT,
        race(addresses, |address| socket::connect_tcp(address, interface)),
    )
    .await
    .map_err(io::Error::from)??)
}

pub(super) fn check_literal(addr: SocketAddr, dns: Option<&DnsResolver>) -> Result<()> {
    if dns.map_or_else(
        || DnsResolver::default_fake_ip(addr.ip()),
        |dns| dns.is_fake_ip(addr.ip()),
    ) {
        return Err(CoreError::InvalidAddress(addr.to_string()));
    }
    Ok(())
}

pub(super) fn real_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
    dns: Option<&DnsResolver>,
) -> Vec<SocketAddr> {
    interleave(
        addresses
            .into_iter()
            .filter(|addr| !dns.is_some_and(|d| d.is_fake_ip(addr.ip()))),
    )
}

pub(super) fn interleave(addresses: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut addresses = addresses
        .into_iter()
        .map(socket::canonical_addr)
        .filter(|address| !DnsResolver::default_fake_ip(address.ip()))
        .filter(|address| seen.insert(*address));
    let Some(first) = addresses.next() else {
        return Vec::new();
    };
    let (first_family, second_family): (Vec<_>, Vec<_>) =
        addresses.partition(|address| address.is_ipv4() == first.is_ipv4());
    let mut ordered = vec![first];
    let mut first_family = first_family.into_iter();
    let mut second_family = second_family.into_iter();
    loop {
        let pair = [second_family.next(), first_family.next()];
        if pair == [None, None] {
            return ordered;
        }
        ordered.extend(pair.into_iter().flatten());
    }
}

async fn race<T, F: Future<Output = io::Result<T>>>(
    addresses: Vec<SocketAddr>,
    dial: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    const DELAY: Duration = Duration::from_millis(250);
    let mut addresses = addresses.into_iter();
    let mut pending = FuturesUnordered::new();
    pending.push(dial(addresses.next().expect("nonempty address list")));
    let mut last_error = None;
    loop {
        tokio::select! {
            biased;
            result = pending.next(), if !pending.is_empty() => {
                match result.expect("pending dial") {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = Some(error),
                }
            }
            _ = sleep(DELAY), if addresses.len() > 0 => {}
        }
        if let Some(address) = addresses.next() {
            pending.push(dial(address));
        } else if pending.is_empty() {
            return Err(last_error.expect("at least one failed dial"));
        }
    }
}

pub(super) fn udp(
    interface: Option<NonZeroU32>,
    dns: Option<Arc<DnsResolver>>,
) -> Result<BoxedUdpSocket> {
    let bind = |ipv6| UdpSocket::from_std(socket::bind_udp(bind_addr(ipv6), interface)?);
    let ipv4 = bind(false);
    let ipv6 = bind(true);
    let (ipv4, ipv6) = match (ipv4, ipv6) {
        (Err(error), Err(_)) => return Err(error.into()),
        (ipv4, ipv6) => (ipv4.ok(), ipv6.ok()),
    };
    Ok(Box::new(DirectUdp {
        ipv4,
        ipv6,
        dns,
        input: Mutex::new(vec![0; usize::from(u16::MAX)]),
    }))
}

struct DirectUdp {
    ipv4: Option<UdpSocket>,
    ipv6: Option<UdpSocket>,
    dns: Option<Arc<DnsResolver>>,
    input: Mutex<Vec<u8>>,
}

impl UdpPacketSocket for DirectUdp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut last_error = None;
            let resolved;
            let addresses = if let TargetAddr::Ip(addr) = target {
                check_literal(*addr, self.dns.as_deref())?;
                std::slice::from_ref(addr)
            } else {
                resolved = resolve_with_dns(target, self.dns.as_deref()).await?;
                &resolved
            };
            for &addr in addresses {
                let addr = socket::canonical_addr(addr);
                let socket = if addr.is_ipv6() {
                    &self.ipv6
                } else {
                    &self.ipv4
                };
                if let Some(socket) = socket {
                    match socket.send_to(payload, addr).await {
                        Ok(len) => return Ok(len),
                        Err(error) => last_error = Some(error),
                    }
                }
            }
            Err(last_error.map_or_else(
                || CoreError::InvalidAddress(target.to_string()),
                CoreError::Io,
            ))
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut input = self.input.lock().await;
            let (len, source) = match (&self.ipv4, &self.ipv6) {
                (Some(ipv4), Some(ipv6)) => loop {
                    let ready = tokio::select! {
                        ready = ipv4.readable() => { ready?; ipv4 },
                        ready = ipv6.readable() => { ready?; ipv6 },
                    };
                    match ready.try_recv_from(&mut input) {
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                        result => break result?,
                    }
                },
                (Some(socket), None) | (None, Some(socket)) => socket.recv_from(&mut input).await?,
                (None, None) => unreachable!("Direct UDP has at least one socket"),
            };
            Ok((copy_packet(&input[..len], buf)?, TargetAddr::Ip(source)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        net::{TcpListener, TcpSocket},
        time::Instant,
    };

    #[test]
    fn system_and_injected_results_exclude_custom_and_mapped_fake_ips() {
        let resolver = DnsResolver::from_config(Some(&crate::config::DnsConfig {
            fake_ip: true,
            fake_ip_cidr: Some("192.0.2.7/32".into()),
            fake_ip_v6_cidr: Some("fd12::7/128".into()),
            ..Default::default()
        }))
        .unwrap();
        let fake = [
            "192.0.2.7:53",
            "[::ffff:192.0.2.7]:53",
            "[fd12::7]:53",
            "[fc00::1]:53",
        ]
        .map(|s| s.parse::<SocketAddr>().unwrap());
        assert!(fake
            .iter()
            .all(|&addr| check_literal(addr, Some(&resolver)).is_err()));
        assert!(real_addresses(fake, Some(&resolver)).is_empty());
    }

    #[tokio::test]
    async fn tcp_prefers_injected_dns_and_falls_back_when_it_returns_fake_ip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let resolver = DnsResolver::from_config(Some(&crate::config::DnsConfig {
            hosts: [
                ("resolver-only.test".into(), local.ip()),
                ("localhost".into(), "198.18.0.1".parse().unwrap()),
            ]
            .into(),
            ..Default::default()
        }))
        .unwrap();
        for host in ["resolver-only.test", "localhost"] {
            let target = TargetAddr::Domain(host.into(), local.port());
            let stream = tcp(&target, None, Some(&resolver)).await.unwrap();
            assert_eq!(stream.peer_addr().unwrap(), local);
        }
    }

    #[tokio::test]
    async fn happy_eyeballs_starts_another_family_while_first_dial_is_pending() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let blackhole = "[::1]:10".parse().unwrap();
        let started = Instant::now();
        let stream = timeout(
            Duration::from_secs(3),
            race(vec![blackhole, live], |address| async move {
                if address == blackhole {
                    std::future::pending().await
                } else {
                    socket::connect_tcp(address, None).await
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(250));
        assert_eq!(stream.peer_addr().unwrap(), live);
    }

    #[tokio::test]
    async fn happy_eyeballs_retries_after_a_refused_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let refused = TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let stream = race(vec![refused.local_addr().unwrap(), live], |address| {
            socket::connect_tcp(address, None)
        })
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live);
    }

    #[test]
    fn interleave_filters_fake_ips_and_preserves_relative_family_order() {
        let input = [
            "198.18.1.1:80",
            "192.0.2.1:80",
            "192.0.2.2:80",
            "[2001:db8::1]:80",
            "[::ffff:198.19.0.1]:80",
            "[2001:db8::2]:80",
        ];
        let addresses = input.map(|address| address.parse::<SocketAddr>().unwrap());
        assert_eq!(
            interleave(addresses),
            [addresses[1], addresses[3], addresses[2], addresses[5]]
        );
    }
}
