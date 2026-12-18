use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, atomic::{AtomicU32, Ordering}},
    task::{ready, Context, Poll},
};

#[cfg(feature = "proto-hysteria2")]
use blake2::{digest::consts::U32, Blake2b};
use sha2::Digest;
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};
use rand::{rngs::OsRng, TryRngCore};
#[cfg(feature = "proto-hysteria")]
use sha2::Sha256;

#[cfg(feature = "proto-hysteria2")]
use crate::error::{CoreError, Result};

const MAX_WIRE: usize = super::udp::MAX_DATAGRAM;

#[derive(Clone)]
pub(in crate::outbound) enum Obfuscation {
    #[cfg(feature = "proto-hysteria2")]
    Salamander(Box<Blake2b<U32>>),
    #[cfg(feature = "proto-hysteria")]
    Xplus(Sha256),
    #[cfg(feature = "proto-hysteria")]
    Wechat(Option<Sha256>),
}

impl Obfuscation {
    #[cfg(feature = "proto-hysteria")]
    pub(in crate::outbound) fn xplus(password: &str) -> Self {
        Self::Xplus(Sha256::new().chain_update(password.as_bytes()))
    }

    #[cfg(feature = "proto-hysteria")]
    pub(in crate::outbound) fn wechat(password: Option<&str>) -> Self {
        Self::Wechat(password.map(|password| Sha256::new().chain_update(password.as_bytes())))
    }

    fn header_len(&self) -> usize {
        match self {
            #[cfg(feature = "proto-hysteria")]
            Self::Wechat(_) => 13,
            _ => 0,
        }
    }

    fn salt_len(&self) -> usize {
        match self {
            #[cfg(feature = "proto-hysteria2")]
            Self::Salamander(_) => 8,
            #[cfg(feature = "proto-hysteria")]
            Self::Xplus(_) | Self::Wechat(Some(_)) => 16,
            #[cfg(feature = "proto-hysteria")]
            Self::Wechat(None) => 0,
        }
    }

    #[cfg(feature = "proto-hysteria2")]
    pub(in crate::outbound) fn salamander(password: &str) -> Result<Self> {
        if password.len() < 4 {
            return Err(CoreError::InvalidConfig(
                "Hysteria2 Salamander needs at least four password bytes".into(),
            ));
        }
        let mut hash = Blake2b::<U32>::new();
        hash.update(password.as_bytes());
        Ok(Self::Salamander(Box::new(hash)))
    }

    pub(in crate::outbound) fn wrap(
        &self,
        inner: Arc<dyn AsyncUdpSocket>,
    ) -> Arc<dyn AsyncUdpSocket> {
        Arc::new(Socket {
            codec: self.clone(),
            sequence: AtomicU32::new(u32::from(rand::random::<u16>())),
            inner,
            transmit: Mutex::new(Vec::new()),
            receive: Mutex::new(Receive {
                wire: vec![0; MAX_WIRE],
                meta: RecvMeta::default(),
                offset: 0,
            }),
        })
    }

    fn mask(&self, salt: &[u8], input: &[u8], output: &mut [u8]) {
        let key: [u8; 32] = match self {
            #[cfg(feature = "proto-hysteria2")]
            Self::Salamander(seed) => seed.as_ref().clone().chain_update(salt).finalize().into(),
            #[cfg(feature = "proto-hysteria")]
            Self::Xplus(seed) | Self::Wechat(Some(seed)) => seed.clone().chain_update(salt).finalize().into(),
            #[cfg(feature = "proto-hysteria")]
            Self::Wechat(None) => { output.copy_from_slice(input); return; }
        };

        for ((out, byte), key) in output.iter_mut().zip(input).zip(key.iter().cycle()) {
            *out = byte ^ key;
        }
    }
}

struct Receive {
    wire: Vec<u8>,
    meta: RecvMeta,
    offset: usize,
}

impl Receive {
    fn decode(
        &mut self,
        codec: &Obfuscation,
        bufs: &mut [IoSliceMut<'_>],
        output: &mut [RecvMeta],
    ) -> usize {
        let salt = codec.salt_len();
        let mut count = 0;
        for (buf, meta) in bufs.iter_mut().zip(output) {
            while self.offset < self.meta.len {
                let start = self.offset;
                self.offset += self.meta.stride.min(self.meta.len - self.offset);
                let wire = &self.wire[start..self.offset];
                let header = codec.header_len();
                if header != 0 && (wire.len() < header || wire[..2] != [0xa1, 8] || wire[6..13] != [0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]) {
                    continue;
                }
                let wire = &wire[header..];
                if wire.len() <= salt || wire.len() - salt > buf.len() {
                    continue;
                }
                let len = wire.len() - salt;
                codec.mask(&wire[..salt], &wire[salt..], &mut buf[..len]);
                *meta = RecvMeta {
                    len,
                    stride: len,
                    ..self.meta
                };
                count += 1;
                break;
            }
        }
        count
    }
}

struct Socket {
    codec: Obfuscation,
    sequence: AtomicU32,
    inner: Arc<dyn AsyncUdpSocket>,
    transmit: Mutex<Vec<u8>>,
    receive: Mutex<Receive>,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObfuscatedSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let salt_len = self.codec.salt_len();
        let len = transmit.contents.len();
        let header = self.codec.header_len();
        if len + salt_len + header > MAX_WIRE || transmit.segment_size.is_some_and(|size| size < len) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut wire = self.transmit.lock().unwrap();
        wire.resize(len + salt_len + header, 0);
        if header != 0 {
            let seq = self.sequence.fetch_add(1, Ordering::Relaxed);
            wire[..2].copy_from_slice(&[0xa1, 8]);
            wire[2..6].copy_from_slice(&seq.to_be_bytes());
            wire[6..13].copy_from_slice(&[0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
        }
        let (salt, payload) = wire[header..].split_at_mut(salt_len);
        OsRng.try_fill_bytes(salt).map_err(io::Error::other)?;
        self.codec.mask(salt, transmit.contents, payload);
        self.inner.try_send(&Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &wire,
            segment_size: None,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut receive = self.receive.lock().unwrap();
        // Bound work if the underlying socket is full of malformed datagrams.
        for _ in 0..32 {
            let count = receive.decode(&self.codec, bufs, meta);
            if count != 0 {
                return Poll::Ready(Ok(count));
            }
            let mut header = [RecvMeta::default()];
            let buffers = &mut [IoSliceMut::new(&mut receive.wire)];
            let count = ready!(self.inner.poll_recv(cx, buffers, &mut header))?;
            if count == 0 {
                break;
            }
            receive.meta = header[0];
            receive.meta.len = receive.meta.len.min(receive.wire.len());
            if receive.meta.stride == 0 {
                receive.meta.len = 0;
            }
            receive.offset = 0;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::outbound::tests::bytes_from_hex;

    #[test]
    fn xplus_uses_sha256_with_upstream_sixteen_byte_salt() {
        let codec = Obfuscation::xplus("xplus-password");
        let salt: Vec<u8> = (0..16).collect();
        let mut wire = [0; 32];
        assert_eq!(codec.salt_len(), salt.len());
        codec.mask(&salt, &[0; 32], &mut wire);
        assert_eq!(
            wire.as_slice(),
            bytes_from_hex("7f66936d3cfd1b9085c04732b76d042d83fd56fdf15de5c59ec5ffcb5bae60a3")
        );
    }

    #[test]
    fn blake2b_256_wire_vector_and_repeating_mask() {
        let codec = Obfuscation::salamander("salamander-secret").unwrap();
        let salt = [0, 1, 2, 3, 4, 5, 6, 7];
        let mut wire = [0; 64];
        codec.mask(&salt, &[0; 64], &mut wire);
        let expected =
            bytes_from_hex("e62a3fe27ab3159d6a7d1042325c93e0014a51bce52fc54bbbbbd2d1b65e989c");
        assert_eq!(wire[..32], expected);
        assert_eq!(wire[32..], expected);
    }
}
