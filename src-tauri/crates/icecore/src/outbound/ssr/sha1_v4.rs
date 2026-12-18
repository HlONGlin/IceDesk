use std::{io, sync::Mutex};

use bytes::{Buf, Bytes, BytesMut};

use super::auth::{append_random, sha1_tag, timestamp};
use crate::outbound::frame::Codec;

const SALT: &[u8] = b"auth_sha1_v4";
const PREFIX: usize = 4;
const CHECKSUM: usize = 4;
const TAG: usize = 10;

pub(super) struct Auth {
    key: Vec<u8>,
    client: Mutex<(u32, u32)>,
}

impl Auth {
    pub(super) fn new(key: &[u8]) -> Self {
        Self {
            key: key.to_vec(),
            client: Mutex::new((rand::random(), rand::random::<u32>() & 0x00ff_ffff)),
        }
    }

    pub(super) fn request(&self, iv: &[u8], data: &[u8]) -> io::Result<Vec<u8>> {
        let (client_id, connection_id) = {
            let mut client = self.client.lock().unwrap();
            if client.1 >= 0xff00_0000 {
                *client = (rand::random(), rand::random::<u32>() & 0x00ff_ffff);
            }
            client.1 += 1;
            *client
        };
        let padding = rand::random_range(0..128);
        let size = (6 + 1 + padding + 12 + data.len() + TAG) as u16;
        let size = size.to_be_bytes();
        let mut crc_input = size.to_vec();
        crc_input.extend_from_slice(SALT);
        crc_input.extend_from_slice(&self.key);
        let mut wire = size.to_vec();
        wire.extend_from_slice(&crc32(&crc_input).to_le_bytes());
        wire.push((padding + 1) as u8);
        append_random(&mut wire, padding)?;
        wire.extend_from_slice(&timestamp()?.to_le_bytes());
        wire.extend_from_slice(&client_id.to_le_bytes());
        wire.extend_from_slice(&connection_id.to_le_bytes());
        wire.extend_from_slice(data);
        let mut signing_key = iv.to_vec();
        signing_key.extend_from_slice(&self.key);
        wire.extend_from_slice(&sha1_tag(&signing_key, &wire)[..TAG]);
        Ok(wire)
    }
}

pub(super) struct Frames;

impl Codec for Frames {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let Some(header) = input.get(..PREFIX) else {
            return Ok(None);
        };
        let size = usize::from(u16::from_be_bytes([header[0], header[1]]));
        let expected_crc = u16::from_le_bytes([header[2], header[3]]);
        if !(PREFIX + 1 + CHECKSUM..8192).contains(&size)
            || crc32(&header[..2]) as u16 != expected_crc
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let Some(frame) = input.get(..size) else {
            return Ok(None);
        };
        let end = size - CHECKSUM;
        let expected_adler = u32::from_le_bytes(frame[end..].try_into().unwrap());
        let padding = match frame[PREFIX] {
            255 if end >= PREFIX + 3 => usize::from(u16::from_be_bytes([frame[5], frame[6]])),
            255 | 0 => return Err(io::ErrorKind::InvalidData.into()),
            padding => usize::from(padding),
        };
        let start = PREFIX + padding;
        if start > end
            || (frame[PREFIX] == 255 && padding < 3)
            || adler32(&frame[..end]) != expected_adler
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut frame = input.split_to(size);
        frame.truncate(end);
        frame.advance(start);
        Ok(Some(frame.freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let count = input.len().min(8100);
        let padding = if count > 1200 {
            0
        } else {
            rand::random_range(0..128)
        };
        let size = (PREFIX + 1 + padding + count + CHECKSUM) as u16;
        let size = size.to_be_bytes();
        let start = output.len();
        output.extend_from_slice(&size);
        output.extend_from_slice(&(crc32(&size) as u16).to_le_bytes());
        output.push((padding + 1) as u8);
        append_random(output, padding)?;
        output.extend_from_slice(&input[..count]);
        output.extend_from_slice(&adler32(&output[start..]).to_le_bytes());
        Ok(count)
    }
}

fn crc32(input: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in input {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn adler32(input: &[u8]) -> u32 {
    let (mut low, mut high) = (1, 0);
    for byte in input {
        low = (low + u32::from(*byte)) % 65_521;
        high = (high + low) % 65_521;
    }
    (high << 16) | low
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_checks_both_checksums_and_handles_partial_data() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        let mut wire = Vec::new();
        Frames.encode(b"hello", &mut wire).unwrap();
        let mut input = BytesMut::from(&wire[..5]);
        assert!(Frames.decode(&mut input).unwrap().is_none());
        input.extend_from_slice(&wire[5..]);
        assert_eq!(Frames.decode(&mut input).unwrap().unwrap(), b"hello"[..]);
        *wire.last_mut().unwrap() ^= 1;
        assert!(Frames.decode(&mut BytesMut::from(wire.as_slice())).is_err());
    }
}
