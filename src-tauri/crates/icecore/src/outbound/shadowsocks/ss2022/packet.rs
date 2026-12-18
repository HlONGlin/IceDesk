use std::{
    io,
    time::{Duration, Instant},
};

use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305};
use rand::{rngs::OsRng, TryRngCore};
use ring::aead::{Aad, LessSafeKey, Nonce};
use tokio::sync::Mutex;

use super::{aes_block, now, validate_header, Method, Result, Shadowsocks, TargetAddr};
use crate::{
    outbound::{
        append_socks_target,
        udp::{copy_packet, parse_socks_target, Relay, MAX_DATAGRAM},
    },
    traits::{BoxFuture, BoxedUdpSocket, UdpPacketSocket},
    CoreError,
};

const PREFIX: usize = 16;
const XNONCE: usize = 24;
const TAG: usize = 16;
const RESPONSE_HEADER: usize = 19;
const REPLAY_WINDOW: u64 = 1024;

pub(in crate::outbound::shadowsocks) fn udp(
    key: Shadowsocks,
    relay: Relay,
) -> Result<BoxedUdpSocket> {
    let mut session = [0; 8];
    random(&mut session)?;
    let cipher = match key.method {
        Method::ChaCha20Poly1305 => {
            Cipher::ChaCha(XChaCha20Poly1305::new((&key.master_key).into()))
        }
        _ => Cipher::Aes(key.session(&session).into_ring()),
    };
    Ok(Box::new(Socket {
        key,
        relay,
        session,
        cipher,
        send: Mutex::new(Send {
            packet: 0,
            wire: Vec::new(),
        }),
        recv: Mutex::new(Receive {
            wire: vec![0; MAX_DATAGRAM],
            sessions: Sessions::default(),
        }),
    }))
}

enum Cipher {
    Aes(Box<LessSafeKey>),
    ChaCha(XChaCha20Poly1305),
}

struct Socket {
    key: Shadowsocks,
    relay: Relay,
    session: [u8; 8],
    cipher: Cipher,
    send: Mutex<Send>,
    recv: Mutex<Receive>,
}

struct Send {
    packet: u64,
    wire: Vec<u8>,
}

struct Receive {
    wire: Vec<u8>,
    sessions: Sessions,
}

fn random(bytes: &mut [u8]) -> io::Result<()> {
    OsRng.try_fill_bytes(bytes).map_err(io::Error::other)
}

fn crypto_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Shadowsocks 2022 UDP authentication failed",
    )
}

fn nonce(header: &[u8; PREFIX]) -> Nonce {
    Nonce::assume_unique_for_key(header[4..].try_into().unwrap())
}

impl Socket {
    fn encode(&self, send: &mut Send, target: &TargetAddr, payload: &[u8]) -> Result<()> {
        let mut header = [0; PREFIX];
        header[..8].copy_from_slice(&self.session);
        header[8..].copy_from_slice(&send.packet.to_be_bytes());
        send.packet = send
            .packet
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Shadowsocks 2022 UDP packet counter exhausted"))?;
        let wire = &mut send.wire;
        wire.clear();
        let start = match &self.cipher {
            Cipher::ChaCha(_) => {
                wire.resize(XNONCE, 0);
                random(wire)?;
                wire.extend_from_slice(&header);
                XNONCE
            }
            Cipher::Aes(_) => {
                let identities = &self.key.modern.as_ref().unwrap().0;
                let psk = identities
                    .first()
                    .map_or(&self.key.master_key, |item| &item.psk);
                let mut encrypted = header;
                aes_block(self.key.method, psk, &mut encrypted, true);
                wire.extend_from_slice(&encrypted);
                for identity in identities {
                    let mut value = identity.next_hash;
                    for (byte, mask) in value.iter_mut().zip(header) {
                        *byte ^= mask;
                    }
                    aes_block(self.key.method, &identity.psk, &mut value, true);
                    wire.extend_from_slice(&value);
                }
                wire.len()
            }
        };

        wire.push(0);
        wire.extend_from_slice(&now()?.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        append_socks_target(wire, target)?;
        if payload.len() > MAX_DATAGRAM.saturating_sub(wire.len() + TAG) {
            return Err(CoreError::Protocol(
                "Shadowsocks 2022 UDP payload is too large".into(),
            ));
        }
        wire.extend_from_slice(payload);
        match &self.cipher {
            Cipher::Aes(cipher) => {
                let tag = cipher
                    .seal_in_place_separate_tag(nonce(&header), Aad::empty(), &mut wire[start..])
                    .map_err(|_| crypto_error())?;
                wire.extend_from_slice(tag.as_ref());
            }
            Cipher::ChaCha(cipher) => {
                let (nonce, body) = wire.split_at_mut(start);
                let tag = cipher
                    .encrypt_in_place_detached((&*nonce).into(), b"", body)
                    .map_err(|_| crypto_error())?;
                wire.extend_from_slice(&tag);
            }
        }
        Ok(())
    }

    fn decode<'a>(&self, wire: &'a mut [u8]) -> Result<([u8; 8], u64, TargetAddr, &'a [u8])> {
        let (header, plain) = match &self.cipher {
            Cipher::Aes(_) => {
                let (header, body) = wire.split_at_mut_checked(PREFIX).ok_or_else(crypto_error)?;
                let mut header: [u8; PREFIX] = (&*header).try_into().unwrap();
                aes_block(self.key.method, &self.key.master_key, &mut header, false);
                let cipher = self.key.session(&header[..8]).into_ring();
                let plain = cipher
                    .open_in_place(nonce(&header), Aad::empty(), body)
                    .map_err(|_| crypto_error())?;
                (header, plain)
            }
            Cipher::ChaCha(cipher) => {
                let (nonce, body) = wire.split_at_mut_checked(XNONCE).ok_or_else(crypto_error)?;
                let len = body.len().checked_sub(TAG).ok_or_else(crypto_error)?;
                let (body, tag) = body.split_at_mut(len);
                cipher
                    .decrypt_in_place_detached((&*nonce).into(), b"", body, Tag::from_slice(tag))
                    .map_err(|_| crypto_error())?;
                let (header, plain) = body.split_at_mut_checked(PREFIX).ok_or_else(crypto_error)?;
                ((&*header).try_into().unwrap(), plain)
            }
        };
        validate_header(plain, 1)?;
        let (fields, rest) = plain
            .split_at_checked(RESPONSE_HEADER)
            .ok_or_else(crypto_error)?;
        if fields[9..17] != self.session {
            return Err(crypto_error().into());
        }
        let padding = usize::from(u16::from_be_bytes(fields[17..19].try_into().unwrap()));
        let body = rest.get(padding..).ok_or_else(crypto_error)?;
        let (target, used) = parse_socks_target(body)?.ok_or_else(crypto_error)?;
        Ok((
            header[..8].try_into().unwrap(),
            u64::from_be_bytes(header[8..].try_into().unwrap()),
            target,
            &body[used..],
        ))
    }
}

#[derive(Default)]
struct Sessions {
    current: Option<Window>,
    previous: Option<(Window, Instant)>,
}

impl Sessions {
    fn insert(&mut self, id: [u8; 8], packet: u64) -> bool {
        if let Some(current) = self.current.as_mut().filter(|window| window.id == id) {
            return current.insert(packet);
        }
        if let Some((previous, since)) = &mut self.previous {
            if previous.id == id {
                *since = Instant::now();
                return previous.insert(packet);
            }
            if since.elapsed() < Duration::from_secs(60) {
                return false;
            }
        }
        let mut window = Window {
            id,
            newest: packet,
            bits: [0; 16],
        };
        window.insert(packet);
        self.previous = self
            .current
            .replace(window)
            .map(|window| (window, Instant::now()));
        true
    }
}

struct Window {
    id: [u8; 8],
    newest: u64,
    bits: [u64; 16],
}

impl Window {
    fn insert(&mut self, packet: u64) -> bool {
        if packet > self.newest {
            let start = self.newest / 64 + 1;
            let end = packet / 64 + 1;
            if end - start >= 16 {
                self.bits.fill(0);
            } else {
                for block in start..end {
                    self.bits[(block % 16) as usize] = 0;
                }
            }
            self.newest = packet;
        }
        // Round to full words so a recently reused slot never admits an older packet.
        if self.newest / 64 - (packet / 64) >= REPLAY_WINDOW / 64 {
            return false;
        }
        let word = &mut self.bits[((packet / 64) % 16) as usize];
        let mask = 1u64 << (packet % 64);
        let fresh = *word & mask == 0;
        *word |= mask;
        fresh
    }
}

impl UdpPacketSocket for Socket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut send = self.send.lock().await;
            self.encode(&mut send, target, payload)?;
            self.relay.send(&send.wire).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut receive = self.recv.lock().await;
            let Receive { wire, sessions } = &mut *receive;
            loop {
                let len = self.relay.recv(wire).await?;
                if let Ok((id, packet, source, payload)) = self.decode(&mut wire[..len]) {
                    if sessions.insert(id, packet) {
                        return Ok((copy_packet(payload, buf)?, source));
                    }
                }
            }
        })
    }
}
