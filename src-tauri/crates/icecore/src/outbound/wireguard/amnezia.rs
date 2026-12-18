use std::{
    io,
    time::{Duration, Instant},
};

use blake2::{
    digest::{consts::U16, KeyInit, Mac},
    Blake2s256, Blake2sMac, Digest,
};
use chacha20poly1305::{aead::AeadInPlace, XChaCha20Poly1305};
use rand::{rngs::OsRng, TryRngCore};

use crate::{
    config::AmneziaWgConfig,
    error::{CoreError, Result},
};

use super::Relay;

const INIT: usize = 148;
const RESPONSE: usize = 92;
const COOKIE: usize = 64;
const COOKIE_TTL: Duration = Duration::from_secs(115);

#[derive(Clone)]
pub(super) struct Config {
    magic: [u32; 4],
    padding: [usize; 2],
    junk_count: u16,
    junk_min: u16,
    junk_max: u16,
}

impl Config {
    pub(super) fn new(config: &AmneziaWgConfig) -> Result<Self> {
        let mut magic = [config.h1, config.h2, config.h3, config.h4];
        for i in 0..magic.len() {
            if magic[i] == 0 {
                magic[i] = i as u32 + 1;
            }
            if magic[..i].contains(&magic[i]) {
                return Err(CoreError::InvalidConfig(
                    "AmneziaWG message headers must be distinct".into(),
                ));
            }
        }
        if (config.jc != 0 && (config.jmin == 0 || config.jmin > config.jmax))
            || config.jmax > 65_507
            || config.jc > 128
            || usize::from(config.s1) + INIT > 65_507
            || usize::from(config.s2) + RESPONSE > 65_507
        {
            return Err(CoreError::InvalidConfig(
                "invalid AmneziaWG padding or junk packet range".into(),
            ));
        }
        Ok(Self {
            magic,
            padding: [usize::from(config.s1), usize::from(config.s2)],
            junk_count: config.jc,
            junk_min: config.jmin,
            junk_max: config.jmax,
        })
    }
}

pub(super) struct Codec {
    config: Config,
    local_mac_key: [u8; 32],
    peer_mac_key: [u8; 32],
    cookie_key: XChaCha20Poly1305,
    last_handshake: Option<([u8; 4], [u8; 16])>,
    cookie: Option<(Instant, [u8; 16])>,
    output: Vec<u8>,
}

impl Codec {
    pub(super) fn new(config: Config, local: &[u8; 32], peer: &[u8; 32]) -> Self {
        Self {
            config,
            local_mac_key: key(b"mac1----", local),
            peer_mac_key: key(b"mac1----", peer),
            cookie_key: XChaCha20Poly1305::new(&key(b"cookie--", peer).into()),
            last_handshake: None,
            cookie: None,
            output: Vec::new(),
        }
    }

    pub(super) async fn send(&mut self, relay: &Relay, message: &[u8]) -> Result<()> {
        if message[0] == 1 {
            for _ in 0..self.config.junk_count {
                let size = rand::random_range(self.config.junk_min..=self.config.junk_max);
                self.output.resize(usize::from(size), 0);
                random(&mut self.output)?;
                relay.send(&self.output).await?;
            }
        }
        self.encode(message)?;
        relay.send(&self.output).await
    }

    pub(super) fn encode(&mut self, message: &[u8]) -> io::Result<()> {
        let index = usize::from(message[0] - 1);
        let padding = self.config.padding.get(index).copied().unwrap_or(0);
        self.output.clear();
        self.output.resize(padding, 0);
        random(&mut self.output)?;
        self.output.extend_from_slice(message);
        let wire = &mut self.output[padding..];
        wire[..4].copy_from_slice(&self.config.magic[index].to_le_bytes());
        if index < 2 {
            let (body, macs) = wire.split_at_mut(message.len() - 32);
            let first = mac(&self.peer_mac_key, body);
            macs[..16].copy_from_slice(&first);
            self.last_handshake = Some((body[4..8].try_into().unwrap(), first));
            macs[16..].fill(0);
            if let Some((_, cookie)) = self
                .cookie
                .filter(|(since, _)| since.elapsed() < COOKIE_TTL)
            {
                let end = wire.len() - 16;
                let second = mac(&cookie, &wire[..end]);
                wire[end..].copy_from_slice(&second);
            }
        }
        Ok(())
    }

    #[cfg(all(test, feature = "full"))]
    pub(super) fn encoded(&self) -> &[u8] {
        &self.output
    }

    pub(super) fn decode<'a>(&mut self, datagram: &'a mut [u8]) -> Option<&'a [u8]> {
        for (index, size) in [INIT, RESPONSE, COOKIE, 32].into_iter().enumerate() {
            let padding = self.config.padding.get(index).copied().unwrap_or(0);
            if (index < 3 && datagram.len() != padding + size)
                || datagram.len() < padding + size
                || datagram[padding..padding + 4] != self.config.magic[index].to_le_bytes()
            {
                continue;
            }
            let wire = &mut datagram[padding..];
            if index == 2 {
                self.accept_cookie(wire);
                return None;
            }
            if index < 2 {
                let end = wire.len() - 32;
                let tag = <Blake2sMac<U16> as KeyInit>::new_from_slice(&self.local_mac_key)
                    .expect("32-byte key")
                    .chain_update(&wire[..end]);
                if tag.verify_slice(&wire[end..end + 16]).is_err() {
                    return None;
                }
                wire[..4].copy_from_slice(&(index as u32 + 1).to_le_bytes());
                let canonical = mac(&self.local_mac_key, &wire[..end]);
                wire[end..end + 16].copy_from_slice(&canonical);
            } else {
                wire[..4].copy_from_slice(&4u32.to_le_bytes());
            }
            return Some(wire);
        }
        None
    }

    fn accept_cookie(&mut self, wire: &[u8]) {
        let Some((index, first)) = self.last_handshake else {
            return;
        };
        if wire[4..8] != index {
            return;
        }
        let mut cookie: [u8; 16] = wire[32..48].try_into().expect("16-byte cookie");
        if self
            .cookie_key
            .decrypt_in_place_detached(wire[8..32].into(), &first, &mut cookie, wire[48..64].into())
            .is_ok()
        {
            self.cookie = Some((Instant::now(), cookie));
        }
    }
}

fn key(label: &[u8], public: &[u8; 32]) -> [u8; 32] {
    Blake2s256::new()
        .chain_update(label)
        .chain_update(public)
        .finalize()
        .into()
}

fn mac(key: &[u8], message: &[u8]) -> [u8; 16] {
    <Blake2sMac<U16> as KeyInit>::new_from_slice(key)
        .expect("valid BLAKE2s key length")
        .chain_update(message)
        .finalize()
        .into_bytes()
        .into()
}

fn random(bytes: &mut [u8]) -> io::Result<()> {
    OsRng.try_fill_bytes(bytes).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_messages_validate_magic_and_mac_before_normalizing() {
        let config = Config::new(&AmneziaWgConfig {
            s1: 9,
            s2: 12,
            h1: 1200,
            h2: 1201,
            h3: 1202,
            h4: 1203,
            ..AmneziaWgConfig::default()
        })
        .unwrap();
        let mut sender = Codec::new(config.clone(), &[1; 32], &[2; 32]);
        let mut receiver = Codec::new(config, &[2; 32], &[1; 32]);
        for (kind, size, pad) in [(1u8, INIT, 9), (2, RESPONSE, 12), (4, 80, 0)] {
            let mut original = vec![0; size];
            original[0] = kind;
            sender.encode(&original).unwrap();
            assert_eq!(sender.output.len(), pad + size);
            let mut wire = sender.output.clone();
            assert_eq!(&wire[pad..pad + 4], &(1199 + u32::from(kind)).to_le_bytes());
            if kind < 3 {
                let mut corrupted = wire.clone();
                corrupted[pad + 8] ^= 1;
                assert!(receiver.decode(&mut corrupted).is_none());
                let tag = mac(&receiver.local_mac_key, &original[..size - 32]);
                original[size - 32..size - 16].copy_from_slice(&tag);
            }
            assert_eq!(receiver.decode(&mut wire).unwrap(), original);
        }
    }
}
