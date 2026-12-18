use std::{
    io,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::{Buf, Bytes, BytesMut};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::{rngs::OsRng, TryRngCore};
use sha1::Sha1;

use crate::outbound::frame::Codec;

use super::{evp_bytes_to_key, Aes, CoreError, Result};

#[derive(Clone, Copy)]
enum Hash {
    Md5,
    Sha1,
}

impl Hash {
    fn sign(self, key: &[u8], data: &[u8]) -> [u8; 20] {
        match self {
            Self::Md5 => {
                let mut mac = Hmac::<Md5>::new_from_slice(key).unwrap();
                mac.update(data);
                let mut output = [0; 20];
                output[..16].copy_from_slice(&mac.finalize().into_bytes());
                output
            }
            Self::Sha1 => {
                let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
                mac.update(data);
                mac.finalize().into_bytes().into()
            }
        }
    }

    fn verify(self, key: &[u8], data: &[u8], tag: &[u8]) -> bool {
        match self {
            Self::Md5 => {
                let mut mac = Hmac::<Md5>::new_from_slice(key).unwrap();
                mac.update(data);
                mac.verify_truncated_left(tag).is_ok()
            }
            Self::Sha1 => verify_sha1(key, data, tag),
        }
    }
}

pub(super) fn verify_sha1(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.verify_truncated_left(tag).is_ok()
}

pub(super) fn sha1_tag(key: &[u8], data: &[u8]) -> [u8; 20] {
    Hash::Sha1.sign(key, data)
}

pub(super) struct Auth {
    hash: Hash,
    user_key: Vec<u8>,
    key: Vec<u8>,
    uid: u32,
    header_key: Aes,
    client: Mutex<(u32, u32)>,
}

impl Auth {
    pub(super) fn new(name: &str, key: &[u8], param: Option<&str>) -> Result<Option<Arc<Self>>> {
        let hash = match name {
            "" | "origin" => return Ok(None),
            "auth_aes128_md5" => Hash::Md5,
            "auth_aes128_sha1" => Hash::Sha1,
            _ => {
                return Err(CoreError::Unsupported(format!(
                    "ShadowsocksR protocol {name:?}"
                )))
            }
        };
        let (uid, user_key) = match param.filter(|value| !value.is_empty()) {
            None => (rand::random(), key.to_vec()),
            Some(param) => {
                let (uid, password) = param.split_once(':').ok_or_else(invalid_param)?;
                let uid = uid.parse().map_err(|_| invalid_param())?;
                let key = match hash {
                    Hash::Md5 => Md5::digest(password.as_bytes()).to_vec(),
                    Hash::Sha1 => Sha1::digest(password.as_bytes()).to_vec(),
                };
                (uid, key)
            }
        };
        let header_key = evp_bytes_to_key(&(STANDARD.encode(&user_key) + name), 16);
        Ok(Some(Arc::new(Self {
            hash,
            user_key,
            key: key.into(),
            uid,
            header_key: Aes::new(&header_key[..16]),
            client: Mutex::new((rand::random(), rand::random::<u32>() & 0x00ff_ffff)),
        })))
    }

    pub(super) fn request(&self, iv: &[u8], data: &[u8]) -> io::Result<Vec<u8>> {
        let mut mac_key = iv.to_vec();
        mac_key.extend_from_slice(&self.key);
        let mut result = vec![rand::random()];
        result.extend_from_slice(&self.hash.sign(&mac_key, &result)[..6]);
        result.extend_from_slice(&self.uid.to_le_bytes());
        let (client_id, connection_id) = {
            let mut client = self.client.lock().unwrap();
            if client.1 >= 0xff00_0000 {
                *client = (rand::random(), rand::random::<u32>() & 0x00ff_ffff);
            }
            client.1 += 1;
            *client
        };
        let padding = rand::random_range(0..=127);
        let length = 35 + padding + data.len();
        let mut metadata = [0; 16];
        metadata[..4].copy_from_slice(&timestamp()?.to_le_bytes());
        metadata[4..8].copy_from_slice(&client_id.to_le_bytes());
        metadata[8..12].copy_from_slice(&connection_id.to_le_bytes());
        metadata[12..14].copy_from_slice(&(length as u16).to_le_bytes());
        metadata[14..].copy_from_slice(&(padding as u16).to_le_bytes());
        self.header_key.encrypt(&mut metadata);
        result.extend_from_slice(&metadata);
        result.extend_from_slice(&self.hash.sign(&mac_key, &result[7..])[..4]);
        append_random(&mut result, padding)?;
        result.extend_from_slice(data);
        result.extend_from_slice(&self.hash.sign(&self.user_key, &result)[..4]);
        Ok(result)
    }

    pub(super) fn frame(self: &Arc<Self>) -> Frames {
        Frames {
            auth: self.clone(),
            send: 1,
            recv: 1,
        }
    }

    pub(super) fn encode_udp(&self, packet: &mut Vec<u8>, start: usize) {
        packet.extend_from_slice(&self.uid.to_le_bytes());
        packet.extend_from_slice(&self.hash.sign(&self.user_key, &packet[start..])[..4]);
    }

    pub(super) fn decode_udp<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let (data, tag) = packet.split_at_checked(packet.len().checked_sub(4)?)?;
        self.hash.verify(&self.key, data, tag).then_some(data)
    }
}

pub(super) fn timestamp() -> io::Result<u32> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs() as u32)
}

pub(super) fn append_random(wire: &mut Vec<u8>, count: usize) -> io::Result<()> {
    let start = wire.len();
    wire.resize(start + count, 0);
    OsRng
        .try_fill_bytes(&mut wire[start..])
        .map_err(io::Error::other)
}

fn invalid_param() -> CoreError {
    CoreError::InvalidConfig("ShadowsocksR protocol-param requires uid:password".into())
}

pub(super) struct Frames {
    auth: Arc<Auth>,
    send: u32,
    recv: u32,
}

impl Frames {
    fn key(&self, sequence: u32) -> ([u8; 36], usize) {
        let mut key = [0; 36];
        let end = self.auth.user_key.len();
        key[..end].copy_from_slice(&self.auth.user_key);
        key[end..end + 4].copy_from_slice(&sequence.to_le_bytes());
        (key, end + 4)
    }
}

impl Codec for Frames {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let Some(header) = input.get(..4) else {
            return Ok(None);
        };
        let size = usize::from(u16::from_le_bytes([header[0], header[1]]));
        let (key, key_len) = self.key(self.recv);
        let key = &key[..key_len];
        if !(9..8192).contains(&size) || !self.auth.hash.verify(key, &header[..2], &header[2..]) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if input.len() < size {
            return Ok(None);
        }
        let mut frame = input.split_to(size);
        if !self
            .auth
            .hash
            .verify(key, &frame[..size - 4], &frame[size - 4..])
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let padding = if frame[4] == 255 {
            usize::from(u16::from_le_bytes([frame[5], frame[6]]))
        } else {
            usize::from(frame[4])
        };
        if padding == 0 || 4 + padding > size - 4 || (frame[4] == 255 && padding < 3) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.recv = self.recv.wrapping_add(1);
        frame.truncate(size - 4);
        frame.advance(4 + padding);
        Ok(Some(frame.freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let count = input.len().min(8100);
        let padding = rand::random_range(0..=64);
        let size = 9 + padding + count;
        let (key, key_len) = self.key(self.send);
        let key = &key[..key_len];
        output.extend_from_slice(&(size as u16).to_le_bytes());
        output.extend_from_slice(&self.auth.hash.sign(key, output)[..2]);
        output.push((padding + 1) as u8);
        append_random(output, padding)?;
        output.extend_from_slice(&input[..count]);
        output.extend_from_slice(&self.auth.hash.sign(key, output)[..4]);
        self.send = self.send.wrapping_add(1);
        Ok(count)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use aes_gcm::aes::{
        cipher::{BlockDecrypt, KeyInit},
        Aes128,
    };

    #[test]
    fn auth_aes128_modes_validate_request_metadata_frames_and_reply_datagrams() {
        for name in ["auth_aes128_md5", "auth_aes128_sha1"] {
            let key = [0x71; 16];
            let iv = [0x45; 16];
            let auth = Auth::new(name, &key, Some("42:user password"))
                .unwrap()
                .unwrap();
            let mut first = BytesMut::from(auth.request(&iv, b"target").unwrap().as_slice());
            let mac_key = [iv, key].concat();
            assert!(auth.hash.verify(&mac_key, &first[..1], &first[1..7]));
            assert_eq!(&first[7..11], &42u32.to_le_bytes());
            assert!(auth.hash.verify(&mac_key, &first[7..27], &first[27..31]));
            assert!(auth.hash.verify(
                &auth.user_key,
                &first[..first.len() - 4],
                &first[first.len() - 4..]
            ));
            let header_key = evp_bytes_to_key(&(STANDARD.encode(&auth.user_key) + name), 16);
            Aes128::new((&header_key[..16]).into()).decrypt_block((&mut first[11..27]).into());
            let size = usize::from(u16::from_le_bytes(first[23..25].try_into().unwrap()));
            let padding = usize::from(u16::from_le_bytes(first[25..27].try_into().unwrap()));
            assert_eq!(size, first.len());
            assert_eq!(&first[31 + padding..size - 4], b"target");

            let mut send = auth.frame();
            let mut receive = auth.frame();
            for data in [b"ping", b"pong"] {
                let mut frame = Vec::new();
                send.encode(data, &mut frame).unwrap();
                let mut partial = BytesMut::from(&frame[..5]);
                assert!(receive.decode(&mut partial).unwrap().is_none());
                partial.extend_from_slice(&frame[5..]);
                assert_eq!(
                    receive.decode(&mut partial).unwrap().unwrap(),
                    data.as_slice()
                );
            }
            let mut request = b"datagram".to_vec();
            auth.encode_udp(&mut request, 0);
            assert_eq!(&request[8..12], &42u32.to_le_bytes());
            assert!(auth
                .hash
                .verify(&auth.user_key, &request[..12], &request[12..]));
            let mut reply = b"reply".to_vec();
            reply.extend_from_slice(&auth.hash.sign(&key, &reply)[..4]);
            assert_eq!(auth.decode_udp(&reply), Some(b"reply".as_slice()));
            reply[0] ^= 1;
            assert!(auth.decode_udp(&reply).is_none());
        }
    }
}
