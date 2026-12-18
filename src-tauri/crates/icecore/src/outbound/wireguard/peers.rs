use std::{collections::HashSet, net::IpAddr, sync::Arc};

use smoltcp::wire::{IpAddress, IpCidr};
use tokio::sync::mpsc;

use crate::config::WireGuardPeer;

use super::{
    decode_key, stack::PacketPool, CoreError, Endpoint, PublicKey, Result, Stack, StaticSecret,
};

pub(super) struct Peer {
    pub(super) endpoint: Endpoint,
    pub(super) key: PublicKey,
    pub(super) psk: Option<[u8; 32]>,
    pub(super) reserved: [u8; 3],
}

pub(in crate::outbound) struct Routes(Vec<(IpCidr, usize)>);

impl Routes {
    pub(in crate::outbound) fn peer(&self, address: IpAddr) -> Option<usize> {
        let address = IpAddress::from(address);
        self.0
            .iter()
            .find_map(|(cidr, peer)| cidr.contains_addr(&address).then_some(*peer))
    }
}

impl Peer {
    pub(super) fn configure(
        primary: Endpoint,
        private: &StaticSecret,
        public_key: &str,
        psk: Option<&str>,
        reserved: Option<[u8; 3]>,
        configured: &[WireGuardPeer],
    ) -> Result<(Vec<Self>, Routes)> {
        if private.to_bytes() == [0; 32] {
            return Err(CoreError::InvalidConfig(
                "invalid WireGuard private key".into(),
            ));
        }
        let mut peers = Vec::new();
        let mut public_keys = HashSet::new();
        let mut routes = Vec::new();
        let mut add = |endpoint,
                       public_key: &str,
                       psk: Option<&str>,
                       reserved,
                       cidrs: &[String]|
         -> Result<()> {
            let key = decode_key("peer_public_key", public_key)?;
            let public = PublicKey::from(key);
            if !public_keys.insert(key) || private.diffie_hellman(&public).as_bytes() == &[0; 32] {
                return Err(CoreError::InvalidConfig(
                    "invalid or duplicate WireGuard peer key".into(),
                ));
            }
            let allowed: Vec<IpCidr> = if cidrs.is_empty() {
                vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]
            } else {
                cidrs
                    .iter()
                    .map(|cidr| {
                        cidr.trim().parse().map_err(|_| {
                            CoreError::InvalidConfig(format!(
                                "invalid WireGuard AllowedIPs CIDR {cidr:?}"
                            ))
                        })
                    })
                    .collect::<Result<_>>()?
            };
            routes.extend(allowed.into_iter().map(|cidr| (cidr, peers.len())));
            let psk = psk
                .map(|key| decode_key("preshared_key", key))
                .transpose()?;
            peers.push(Self {
                endpoint,
                key: public,
                psk,
                reserved,
            });
            Ok(())
        };

        if configured.is_empty() {
            add(primary, public_key, psk, reserved.unwrap_or_default(), &[])?;
        } else {
            for peer in configured {
                let mut endpoint = Endpoint::new(
                    &peer.server,
                    peer.port,
                    primary.dialer.clone(),
                    primary.interface,
                )?;
                endpoint.dns = primary.dns.clone();
                add(
                    endpoint,
                    &peer.public_key,
                    peer.preshared_key.as_deref(),
                    peer.reserved.or(reserved).unwrap_or_default(),
                    &peer.allowed_ips,
                )?;
            }
        }
        routes.sort_by_key(|(cidr, _)| std::cmp::Reverse(cidr.prefix_len()));
        Ok((peers, Routes(routes)))
    }
}

pub(super) struct PeerIo {
    pub(super) outgoing: mpsc::Receiver<Vec<u8>>,
    pub(super) incoming: mpsc::Sender<Vec<u8>>,
    pub(super) routes: Arc<Routes>,
    pub(super) id: usize,
    pub(super) pool: Arc<PacketPool>,
}

impl PeerIo {
    pub(super) fn receive(&self, packet: &[u8], source: IpAddr) {
        if self.routes.peer(source) == Some(self.id) {
            if let Ok(slot) = self.incoming.try_reserve() {
                slot.send(self.pool.copy(packet));
            }
        }
    }
}

pub(super) async fn drive_stack(
    stack: &Stack,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    peers: &[mpsc::Sender<Vec<u8>>],
) {
    use super::stack::MAX_TX_PACKETS;

    let mut batch = Vec::new();
    let pool = stack.packet_pool();
    loop {
        let (delay, packets) = stack.poll();
        let had_packets = !packets.is_empty();
        for packet in packets {
            let destination = match packet.first().map(|byte| byte >> 4) {
                Some(4) => packet
                    .get(16..20)
                    .map(|octets| IpAddr::from(<[u8; 4]>::try_from(octets).unwrap())),
                Some(6) => packet
                    .get(24..40)
                    .map(|octets| IpAddr::from(<[u8; 16]>::try_from(octets).unwrap())),
                _ => None,
            };
            if let Some(peer) = destination.and_then(|address| stack.route_peer(address)) {
                if let Err(error) = peers[peer].try_send(packet) {
                    pool.recycle(error.into_inner());
                }
            } else {
                pool.recycle(packet);
            }
        }
        tokio::select! {
            count = incoming.recv_many(&mut batch, MAX_TX_PACKETS) => {
                if count == 0 {
                    return;
                }
                stack.receive_batch(batch.drain(..));
            }
            _ = stack.changed.notified() => {},
            _ = super::stack::wait_poll(delay, had_packets) => {},
        }
    }
}
