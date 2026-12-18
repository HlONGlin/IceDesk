use std::io;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use blake3::{hazmat::HasherExt, platform::Platform, Hasher};
use bytes::{Bytes, BytesMut};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use rustls::crypto::aws_lc_rs::kx_group::{MLKEM768, X25519, X25519MLKEM768};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    error::{CoreError, Result},
    outbound::{
        crypto_stream::{Aes, Cipher, Mode as CipherMode},
        frame::{Codec, Stream},
    },
    traits::BoxedStream,
};

#[cfg(test)]
mod tests;

const TAG: usize = 16;
const CLIENT_SHARE: usize = 1184 + 32;
const SERVER_SHARE: usize = 1088 + 32;
const RECORD_PREFIX: [u8; 3] = [23, 3, 3];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Native,
    XorPub,
    Random,
}

pub(super) struct Client {
    keys: Vec<Vec<u8>>,
    mode: Mode,
}

impl Client {
    pub(super) fn new(config: &str) -> Result<Self> {
        let mut parts = config.split('.');
        if parts.next() != Some("mlkem768x25519plus") {
            return Err(CoreError::Unsupported("VLESS encryption suite".into()));
        }
        let mode = match parts.next() {
            Some("native") => Mode::Native,
            Some("xorpub") => Mode::XorPub,
            Some("random") => Mode::Random,
            _ => return Err(CoreError::Unsupported("VLESS encryption mode".into())),
        };
        if parts.next() != Some("1rtt") {
            return Err(CoreError::Unsupported(
                "VLESS encryption handshake mode (expected 1rtt)".into(),
            ));
        }
        let keys: Vec<_> = parts
            .map(|part| {
                if part.len() < 20
                    && part.split('-').count() == 3
                    && part
                        .split('-')
                        .all(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
                {
                    return Err(CoreError::Unsupported(
                        "VLESS encryption custom padding".into(),
                    ));
                }
                URL_SAFE_NO_PAD
                    .decode(part)
                    .ok()
                    .filter(|key| matches!(key.len(), 32 | 1184))
                    .ok_or_else(|| CoreError::InvalidConfig("invalid VLESS encryption key".into()))
            })
            .collect::<Result<_>>()?;
        if keys.is_empty() {
            return Err(CoreError::InvalidConfig(
                "missing VLESS encryption key".into(),
            ));
        }
        Ok(Self { keys, mode })
    }

    pub(super) async fn connect(&self, mut stream: BoxedStream) -> Result<BoxedStream> {
        let iv = rand::random();
        let mut hello = Vec::from(iv);
        let mut secret = [0; 32];
        let mut previous_mask = None::<Mask>;
        for (index, key) in self.keys.iter().enumerate() {
            let group = if key.len() == 32 { X25519 } else { MLKEM768 };
            let exchange = group
                .start_and_complete(key)
                .map_err(|_| CoreError::AuthFailed)?;
            secret.copy_from_slice(exchange.secret.secret_bytes());
            let mut share = exchange.pub_key;
            if self.mode != Mode::Native {
                Mask::new(key, iv).apply(&mut share);
            }
            if let Some(mask) = &mut previous_mask {
                mask.apply(&mut share[..32]);
            }
            hello.extend_from_slice(&share);
            if let Some(next_key) = self.keys.get(index + 1) {
                let mut key_hash = *blake3::hash(next_key).as_bytes();
                let mut mask = Mask::new(&secret, iv);
                mask.apply(&mut key_hash);
                hello.extend_from_slice(&key_hash);
                previous_mask = Some(mask);
            }
        }

        let mut handshake = Aead::new(&iv, &secret);
        let ephemeral = X25519MLKEM768
            .start()
            .map_err(|_| CoreError::Protocol("VLESS hybrid key generation failed".into()))?;
        let client_share = ephemeral.pub_key().to_vec();
        handshake.append(&((CLIENT_SHARE + TAG) as u16).to_be_bytes(), &mut hello)?;
        handshake.append(&client_share, &mut hello)?;

        let first = rand::random_range(111..=1111);
        let second = if rand::random_bool(0.5) {
            rand::random_range(0..=3333)
        } else {
            0
        };
        let boundary = hello.len() + first;
        let padding = first + second - 18;
        handshake.append(&(padding as u16).to_be_bytes(), &mut hello)?;
        handshake.append(&vec![0; padding - TAG], &mut hello)?;
        stream.write_all(&hello[..boundary]).await?;
        stream.flush().await?;
        if second > 0 {
            if rand::random_bool(0.75) {
                tokio::time::sleep(std::time::Duration::from_millis(rand::random_range(
                    0..=111,
                )))
                .await;
            }
            stream.write_all(&hello[boundary..]).await?;
            stream.flush().await?;
        }

        let mut response = [0; SERVER_SHARE + TAG];
        stream.read_exact(&mut response).await?;
        let server_share = handshake.open_with(&mut response, [255; 12], &[])?;
        let shared = ephemeral
            .complete(server_share)
            .map_err(|_| CoreError::AuthFailed)?;
        let mut united = [0; 96];
        united[..64].copy_from_slice(shared.secret_bytes());
        united[64..].copy_from_slice(&secret);
        let mut inbound = Aead::new(server_share, &united);
        let outbound = Aead::new(&client_share, &united);

        let mut ticket = [0; 16 + TAG];
        stream.read_exact(&mut ticket).await?;
        let ticket = inbound
            .open(&mut ticket, &[])?
            .try_into()
            .expect("ticket length");
        let mut length = [0; 2 + TAG];
        stream.read_exact(&mut length).await?;
        let pad_len = parse_len(inbound.open(&mut length, &[])?);
        if pad_len < TAG {
            return Err(invalid("invalid VLESS encryption padding length").into());
        }
        let mask = (self.mode == Mode::Random)
            .then(|| (Mask::new(&united, iv), Mask::new(&united, ticket)));
        Ok(Box::new(Stream::new(
            stream,
            Records {
                outbound,
                inbound,
                mask,
                padding: pad_len,
                header: None,
                united,
            },
        )))
    }
}

struct Mask {
    aes: Aes,
    cipher: Cipher,
}

impl Mask {
    fn new(secret: &[u8], iv: [u8; 16]) -> Self {
        Self {
            aes: Aes::new(&blake3::derive_key("VLESS", secret)),
            cipher: Cipher::new(iv),
        }
    }

    fn apply(&mut self, bytes: &mut [u8]) {
        self.cipher.apply(&self.aes, CipherMode::Ctr, bytes, true);
    }
}

struct Aead {
    key: LessSafeKey,
    nonce: u128,
}

impl Aead {
    fn new(context: &[u8], secret: &[u8]) -> Self {
        // Unlike Rust's string-based API, Xray passes arbitrary bytes as the context.
        let context_key = context_hash(context, 0, true);
        let key = Hasher::new_from_context_key(&context_key)
            .update(secret)
            .finalize();
        Self {
            key: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.as_bytes()).expect("AES key")),
            nonce: 0,
        }
    }

    fn next(&mut self) -> Nonce {
        self.nonce += 1;
        Nonce::try_assume_unique_for_key(&self.nonce.to_be_bytes()[4..]).expect("AEAD nonce")
    }

    fn append(&mut self, plaintext: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        let start = output.len();
        output.extend_from_slice(plaintext);
        self.seal(&mut output[start..], &[])
            .map(|tag| output.extend_from_slice(&tag))
    }

    fn seal(&mut self, payload: &mut [u8], aad: &[u8]) -> io::Result<[u8; TAG]> {
        let nonce = self.next();
        self.key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), payload)
            .map(|tag| tag.as_ref().try_into().expect("AEAD tag"))
            .map_err(|_| invalid("VLESS encryption could not seal record"))
    }

    fn open<'a>(&mut self, payload: &'a mut [u8], aad: &[u8]) -> io::Result<&'a mut [u8]> {
        let nonce = self.next();
        self.open_with(payload, *nonce.as_ref(), aad)
    }

    fn open_with<'a>(
        &self,
        payload: &'a mut [u8],
        nonce: [u8; 12],
        aad: &[u8],
    ) -> io::Result<&'a mut [u8]> {
        self.key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), payload)
            .map_err(|_| invalid("VLESS encryption authentication failed"))
    }

    fn at_nonce_limit(&self) -> bool {
        self.nonce == (1u128 << 96) - 1
    }
}

// BLAKE3 context mode with a byte slice. Compression is supplied by the existing crate.
fn context_hash(input: &[u8], chunk: u64, root: bool) -> [u8; 32] {
    const IV: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const START: u8 = 1;
    const END: u8 = 2;
    const PARENT: u8 = 4;
    const ROOT: u8 = 8;
    const CONTEXT: u8 = 32;
    let platform = Platform::Portable;
    let flags = CONTEXT | if root { ROOT } else { 0 };
    if input.len() > blake3::CHUNK_LEN {
        let split = blake3::hazmat::left_subtree_len(input.len() as u64) as usize;
        let mut block = [0; blake3::BLOCK_LEN];
        block[..32].copy_from_slice(&context_hash(&input[..split], chunk, false));
        block[32..].copy_from_slice(&context_hash(
            &input[split..],
            chunk + (split / blake3::CHUNK_LEN) as u64,
            false,
        ));
        let result = platform.compress_xof(&IV, &block, 64, 0, flags | PARENT);
        return result[..32].try_into().expect("BLAKE3 output");
    }
    let mut cv = IV;
    let mut remaining = input;
    let mut block_flags = START;
    while remaining.len() > blake3::BLOCK_LEN {
        let (block, tail) = remaining.split_at(blake3::BLOCK_LEN);
        platform.compress_in_place(
            &mut cv,
            block.try_into().expect("BLAKE3 block"),
            64,
            chunk,
            CONTEXT | block_flags,
        );
        block_flags = 0;
        remaining = tail;
    }
    let mut last = [0; blake3::BLOCK_LEN];
    last[..remaining.len()].copy_from_slice(remaining);
    let result = platform.compress_xof(
        &cv,
        &last,
        remaining.len() as u8,
        chunk,
        flags | block_flags | END,
    );
    result[..32].try_into().expect("BLAKE3 output")
}

struct Records {
    outbound: Aead,
    inbound: Aead,
    mask: Option<(Mask, Mask)>,
    padding: usize,
    header: Option<[u8; 5]>,
    united: [u8; 96],
}

impl Codec for Records {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if self.padding > 0 {
            if input.len() < self.padding {
                return Ok(None);
            }
            self.inbound.open(&mut input.split_to(self.padding), &[])?;
            self.padding = 0;
        }
        let header = match self.header {
            Some(header) => header,
            None if input.len() < 5 => return Ok(None),
            None => {
                let mut header: [u8; 5] = input.split_to(5)[..].try_into().expect("record header");
                if let Some((_, mask)) = &mut self.mask {
                    mask.apply(&mut header);
                }
                let length = parse_len(&header[3..]);
                if header[..3] != RECORD_PREFIX || !(17..=16640).contains(&length) {
                    return Err(invalid("invalid VLESS encryption record"));
                }
                self.header = Some(header);
                header
            }
        };
        let length = parse_len(&header[3..]);
        if input.len() < length {
            return Ok(None);
        }
        self.header = None;
        let mut payload = input.split_to(length);
        let next = self
            .inbound
            .at_nonce_limit()
            .then(|| Aead::new(&[header.as_slice(), &payload].concat(), &self.united));
        let length = self.inbound.open(&mut payload, &header)?.len();
        if let Some(next) = next {
            self.inbound = next;
        }
        payload.truncate(length);
        Ok(Some(payload.freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let len = input.len().min(8192);
        let mut header = [23, 3, 3, 0, 0];
        header[3..].copy_from_slice(&((len + TAG) as u16).to_be_bytes());
        let start = output.len();
        output.extend_from_slice(&header);
        output.extend_from_slice(&input[..len]);
        let renew = self.outbound.at_nonce_limit();
        let tag = self.outbound.seal(&mut output[start + 5..], &header)?;
        output.extend_from_slice(&tag);
        if renew {
            self.outbound = Aead::new(&output[start..], &self.united);
        }
        if let Some((mask, _)) = &mut self.mask {
            mask.apply(&mut output[start..start + 5]);
        }
        Ok(len)
    }

    fn at_boundary(&self) -> bool {
        self.padding == 0 && self.header.is_none()
    }
}

fn parse_len(input: &[u8]) -> usize {
    u16::from_be_bytes([input[0], input[1]]).into()
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
