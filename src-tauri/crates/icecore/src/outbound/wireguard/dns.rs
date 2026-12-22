use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use futures_util::{stream::FuturesUnordered, StreamExt};

use crate::{
    dns::wire,
    error::{CoreError, Result},
    traits::UdpPacketSocket,
    types::TargetAddr,
};

use super::Session;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const IPV4_RESOLVERS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
];
const IPV6_RESOLVERS: [IpAddr; 2] = [
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
];

pub(in crate::outbound) async fn resolve(
    session: &Arc<Session>,
    host: &str,
    v4: bool,
    v6: bool,
    configured: &[IpAddr],
) -> Result<Vec<IpAddr>> {
    use wire::RecordType::{Aaaa, A};

    let name = wire::normalize_domain(host)?;
    let custom_v4: Vec<IpAddr> = configured
        .iter()
        .copied()
        .filter(IpAddr::is_ipv4)
        .collect();
    let custom_v6: Vec<IpAddr> = configured
        .iter()
        .copied()
        .filter(IpAddr::is_ipv6)
        .collect();
    let v4_resolvers: &[IpAddr] = if custom_v4.is_empty() {
        &IPV4_RESOLVERS
    } else {
        &custom_v4
    };
    let v6_resolvers: &[IpAddr] = if custom_v6.is_empty() {
        &IPV6_RESOLVERS
    } else {
        &custom_v6
    };
    let mut queries = FuturesUnordered::new();
    for (resolvers, kind, enabled) in [(v4_resolvers, A, v4), (v6_resolvers, Aaaa, v6)] {
        if enabled {
            for &ip in resolvers {
                let socket = session.stack.udp(session.clone())?;
                queries.push(query(socket, ip, name.clone(), kind));
            }
        }
    }
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let mut last_error = None;
        while let Some(reply) = queries.next().await {
            match reply {
                Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
                Ok(_) => {}
                Err(error) => last_error = Some(error),
            }
        }
        last_error.map_or_else(|| Ok(Vec::new()), Err)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WireGuard tunnel DNS timed out"))?
}

async fn query(
    socket: impl UdpPacketSocket,
    resolver: IpAddr,
    mut name: String,
    kind: wire::RecordType,
) -> Result<Vec<IpAddr>> {
    let target = TargetAddr::Ip((resolver, 53).into());
    let mut response = [0; 512];
    for _ in 0..8 {
        let id = rand::random();
        let packet = wire::encode_query(id, &name, kind);
        socket.send_to(&packet, &target).await?;
        let answer = loop {
            let (len, source) = socket.recv_from(&mut response).await?;
            if source == target {
                if let Some(answer) = wire::decode_response(&response[..len], id, &name, kind)? {
                    break answer;
                }
            }
        };
        match answer {
            wire::Answer::Empty => return Ok(Vec::new()),
            wire::Answer::Addresses { addresses, .. } => return Ok(addresses),
            wire::Answer::Alias { domain, .. } => name = domain,
        }
    }
    Err(CoreError::Protocol(
        "WireGuard DNS CNAME chain is too long".into(),
    ))
}
