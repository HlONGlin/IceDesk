use std::{
    io,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::{Bytes, BytesMut};
use hmac::{Hmac, Mac};
use md5::Md5;

use super::{
    auth::{append_random, timestamp},
    evp_bytes_to_key, Aes, CoreError, Rc4, Result,
};
use crate::outbound::frame::Codec;

type Md5Mac = Hmac<Md5>;
type Hash = [u8; 16];

pub(super) struct Auth {
    key: Vec<u8>,
    user_key: Arc<[u8]>,
    uid: u32,
    header_key: Aes,
    client: Mutex<(u32, u32)>,
}

impl Auth {
    pub(super) fn new(key: &[u8], param: Option<&str>) -> Result<Self> {
        let (uid, user_key) = match param.filter(|param| !param.is_empty()) {
            Some(param) => {
                let (uid, key) = param
                    .split_once(':')
                    .and_then(|(id, key)| id.parse::<u32>().ok().map(|id| (id, key)))
                    .filter(|(_, key)| !key.is_empty())
                    .ok_or_else(|| {
                        CoreError::InvalidConfig("auth_chain_a requires uid:password".into())
                    })?;
                (uid, Arc::from(key.as_bytes()))
            }
            None => (rand::random(), Arc::from(key)),
        };
        let header_key = evp_bytes_to_key(&(STANDARD.encode(&user_key) + "auth_chain_a"), 16);
        Ok(Self {
            key: key.into(),
            user_key,
            uid,
            header_key: Aes::new(&header_key[..16]),
            client: Mutex::new((rand::random(), rand::random::<u32>() & 0x00ff_ffff)),
        })
    }

    pub(super) fn request(
        &self,
        iv: &[u8],
        data: &[u8],
        overhead: u16,
        output: &mut Vec<u8>,
    ) -> io::Result<Frames> {
        let (client_id, connection_id) = {
            let mut client = self.client.lock().unwrap();
            if client.1 >= 0xff00_0000 {
                *client = (rand::random(), rand::random::<u32>() & 0x00ff_ffff);
            }
            client.1 += 1;
            *client
        };
        let mut check_key = iv.to_vec();
        check_key.extend_from_slice(&self.key);
        let start = output.len();
        append_random(output, 4)?;
        let client_hash = mac(&check_key, &output[start..]);
        output.extend_from_slice(&client_hash[..8]);
        output.extend_from_slice(
            &(self.uid ^ u32::from_le_bytes(client_hash[8..12].try_into().unwrap())).to_le_bytes(),
        );
        let mut header = [0; 16];
        header[..4].copy_from_slice(&timestamp()?.to_le_bytes());
        header[4..8].copy_from_slice(&client_id.to_le_bytes());
        header[8..12].copy_from_slice(&connection_id.to_le_bytes());
        header[12..14].copy_from_slice(&overhead.to_le_bytes());
        self.header_key.encrypt(&mut header);
        output.extend_from_slice(&header);
        let server_hash = mac(&self.user_key, &output[start + 12..]);
        output.extend_from_slice(&server_hash[..4]);
        let key = rc4_key(&self.user_key, &client_hash);
        let mut frames = Frames {
            user_key: self.user_key.clone(),
            send: Direction::new(client_hash, &key),
            recv: Direction::new(server_hash, &key),
        };
        frames.encode(data, output)?;
        Ok(frames)
    }

    pub(super) fn encode_udp(&self, wire: &mut Vec<u8>, start: usize) -> io::Result<()> {
        let token: [u8; 3] = rand::random();
        let hash = mac(&self.key, &token);
        Rc4::new(&rc4_key(&self.user_key, &hash)).apply(&mut wire[start..]);
        append_random(wire, udp_padding(hash))?;
        wire.extend_from_slice(&token);
        wire.extend_from_slice(
            &(self.uid ^ u32::from_le_bytes(hash[..4].try_into().unwrap())).to_le_bytes(),
        );
        wire.push(mac(&self.user_key, &wire[start..])[0]);
        Ok(())
    }

    pub(super) fn decode_udp<'a>(&self, wire: &'a mut [u8]) -> Option<&'a [u8]> {
        let (tag, body) = wire.split_last_mut()?;
        if !verify(&self.user_key, body, &[*tag]) {
            return None;
        }
        let token_start = body.len().checked_sub(7)?;
        let hash = mac(&self.key, &body[token_start..]);
        let data = &mut body[..token_start.checked_sub(udp_padding(hash))?];
        Rc4::new(&rc4_key(&self.user_key, &hash)).apply(data);
        Some(data)
    }
}

fn mac(key: &[u8], data: &[u8]) -> Hash {
    let mut auth = Md5Mac::new_from_slice(key).unwrap();
    auth.update(data);
    auth.finalize().into_bytes().into()
}

fn verify(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let mut auth = Md5Mac::new_from_slice(key).unwrap();
    auth.update(data);
    auth.verify_truncated_left(tag).is_ok()
}

fn rc4_key(user: &[u8], hash: &Hash) -> [u8; 16] {
    evp_bytes_to_key(&(STANDARD.encode(user) + &STANDARD.encode(hash)), 16)[..16]
        .try_into()
        .unwrap()
}

struct Direction {
    hash: Hash,
    cipher: Rc4,
    sequence: u32,
}

impl Direction {
    fn new(hash: Hash, key: &[u8]) -> Self {
        Self {
            hash,
            cipher: Rc4::new(key),
            sequence: 1,
        }
    }

    fn mask(&self) -> u16 {
        u16::from_le_bytes(self.hash[14..].try_into().unwrap())
    }

    fn signing_key(&self, user: &[u8]) -> Vec<u8> {
        let mut key = Vec::with_capacity(user.len() + 4);
        key.extend_from_slice(user);
        key.extend_from_slice(&self.sequence.to_le_bytes());
        key
    }
}

pub(super) struct Frames {
    user_key: Arc<[u8]>,
    send: Direction,
    recv: Direction,
}

impl Codec for Frames {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let Some(prefix) = input.get(..2) else {
            return Ok(None);
        };
        let count = usize::from(u16::from_le_bytes(prefix.try_into().unwrap()) ^ self.recv.mask());
        let (padding, offset) = padding(self.recv.hash, count);
        if count + padding >= 4096 || (self.recv.sequence == 1 && count < 2) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let end = 2 + count + padding;
        let Some(wire) = input.get(..end + 2) else {
            return Ok(None);
        };
        let key = self.recv.signing_key(&self.user_key);
        if !verify(&key, &wire[..end], &wire[end..]) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.recv.hash = mac(&key, &wire[..end]);
        let mut frame = input.split_to(end + 2);
        let mut data = frame.split_off(2 + offset);
        data.truncate(count);
        self.recv.cipher.apply(&mut data);
        if self.recv.sequence == 1 {
            let _ = data.split_to(2); // First response carries the server MSS.
        }
        self.recv.sequence = self.recv.sequence.wrapping_add(1);
        Ok(Some(data.freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let count = input.len().min(2800);
        let (padding, offset) = padding(self.send.hash, count);
        let start = output.len();
        output.extend_from_slice(&((count as u16) ^ self.send.mask()).to_le_bytes());
        append_random(output, offset)?;
        let data = output.len();
        output.extend_from_slice(&input[..count]);
        self.send.cipher.apply(&mut output[data..]);
        append_random(output, padding - offset)?;
        self.send.hash = mac(&self.send.signing_key(&self.user_key), &output[start..]);
        output.extend_from_slice(&self.send.hash[..2]);
        self.send.sequence = self.send.sequence.wrapping_add(1);
        Ok(count)
    }
}

struct Random(u64, u64);

impl Random {
    fn new(hash: Hash) -> Self {
        Self(
            u64::from_le_bytes(hash[..8].try_into().unwrap()),
            u64::from_le_bytes(hash[8..].try_into().unwrap()),
        )
    }

    fn next(&mut self) -> u64 {
        let x = self.0 ^ (self.0 << 23);
        self.0 = self.1;
        self.1 ^= x ^ (x >> 17) ^ (self.1 >> 26);
        self.0.wrapping_add(self.1)
    }
}

fn padding(mut hash: Hash, count: usize) -> (usize, usize) {
    let limit = match count {
        0..=400 => 1021,
        401..=900 => 521,
        901..=1300 => 127,
        1301..=1440 => 31,
        _ => return (0, 0),
    };
    hash[..2].copy_from_slice(&(count as u16).to_le_bytes());
    let mut random = Random::new(hash);
    for _ in 0..4 {
        random.next();
    }
    let length = (random.next() % limit) as usize;
    let offset = if length > 0 && count > 0 {
        (random.next() % 8_589_934_609 % length as u64) as usize
    } else {
        0
    };
    (length, offset)
}

fn udp_padding(hash: Hash) -> usize {
    (Random::new(hash).next() % 127) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_encrypted_frames_and_rejects_modified_tcp_and_udp() {
        let auth = Auth::new(&[7; 16], Some("42:example")).unwrap();
        let mut request = Vec::new();
        let mut client = auth.request(&[8; 16], b"address", 4, &mut request).unwrap();
        let client_hash = mac(&[[8; 16], [7; 16]].concat(), &request[..4]);
        let server_hash = mac(b"example", &request[12..32]);
        assert_eq!(&request[4..12], &client_hash[..8]);
        assert_eq!(&request[32..36], &server_hash[..4]);
        let key = rc4_key(b"example", &client_hash);
        let mut server = Frames {
            user_key: Arc::from(b"example".as_slice()),
            send: Direction::new(server_hash, &key),
            recv: Direction::new(client_hash, &key),
        };
        // Only the server's first frame carries an MSS.
        let length = usize::from(
            u16::from_le_bytes(request[36..38].try_into().unwrap()) ^ server.recv.mask(),
        );
        let (_, offset) = padding(client_hash, length);
        let mut destination = request[38 + offset..38 + offset + length].to_vec();
        server.recv.cipher.apply(&mut destination);
        assert_eq!(destination, b"address");

        let mut reply = Vec::new();
        server.encode(b"\x05\xb4hello", &mut reply).unwrap();
        server.encode(b" again", &mut reply).unwrap();
        let mut partial = BytesMut::from(&reply[..2]);
        assert!(client.decode(&mut partial).unwrap().is_none());
        partial.extend_from_slice(&reply[2..]);
        assert_eq!(client.decode(&mut partial).unwrap().unwrap(), b"hello"[..]);
        let last = partial.len() - 1;
        partial[last] ^= 1;
        assert!(client.decode(&mut partial).is_err());

        let token = [0x11; 7];
        let hash = mac(&auth.key, &token);
        let mut packet = b"response".to_vec();
        Rc4::new(&rc4_key(&auth.user_key, &hash)).apply(&mut packet);
        append_random(&mut packet, udp_padding(hash)).unwrap();
        packet.extend_from_slice(&token);
        packet.push(mac(&auth.user_key, &packet)[0]);
        let mut corrupted = packet.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(auth.decode_udp(&mut corrupted).is_none());
        assert_eq!(auth.decode_udp(&mut packet).unwrap(), b"response");
    }
}
