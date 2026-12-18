use std::io;

use bytes::{Buf, Bytes, BytesMut};
use rand::Rng;
use ring::{aead, hmac};

use crate::outbound::frame::Codec;

const HEADER: usize = 12;
const TAG: usize = 16;
const UPDATE_AFTER: usize = 32 << 20;

#[derive(Clone, Copy)]
pub(super) enum Method {
    Aes,
    ChaCha,
}

impl Method {
    fn key(self, base: &[u8; 32], epoch: u32) -> aead::LessSafeKey {
        let (name, algorithm) = match self {
            Self::Aes => (b"aes-128-gcm".as_slice(), &aead::AES_128_GCM),
            Self::ChaCha => (b"chacha20-poly1305".as_slice(), &aead::CHACHA20_POLY1305),
        };
        let key = hmac::Key::new(hmac::HMAC_SHA256, base);
        let mut mac = hmac::Context::with_key(&key);
        mac.update(b"sudoku-record:");
        mac.update(name);
        mac.update(&epoch.to_be_bytes());
        let secret = mac.sign();
        aead::LessSafeKey::new(
            aead::UnboundKey::new(algorithm, &secret.as_ref()[..algorithm.key_len()]).unwrap(),
        )
    }
}

pub(super) struct Record {
    method: Method,
    sender: [u8; 32],
    receiver: [u8; 32],
    send_key: aead::LessSafeKey,
    recv_key: Option<aead::LessSafeKey>,
    send_epoch: u32,
    send_seq: u64,
    sent: usize,
    recv_position: Option<(u32, u64)>,
}

impl Record {
    pub(super) fn new(method: Method, sender: [u8; 32], receiver: [u8; 32]) -> Self {
        let mut rng = rand::rng();
        let send_epoch = rng.random_range(1..=u32::MAX / 2);
        let send_seq = rng.random_range(1..=u64::MAX / 2);
        Self {
            method,
            sender,
            receiver,
            send_key: method.key(&sender, send_epoch),
            recv_key: None,
            send_epoch,
            send_seq,
            sent: 0,
            recv_position: None,
        }
    }
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

impl Codec for Record {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if input.len() < 2 {
            return Ok(None);
        }
        let len = usize::from(u16::from_be_bytes(input[..2].try_into().unwrap()));
        if len <= HEADER + TAG {
            return Err(invalid("invalid Sudoku record length"));
        }
        if input.len() < 2 + len {
            return Ok(None);
        }
        input.advance(2);
        let mut frame = input.split_to(len);
        let header: [u8; HEADER] = frame[..HEADER].try_into().unwrap();
        let epoch = u32::from_be_bytes(header[..4].try_into().unwrap());
        let seq = u64::from_be_bytes(header[4..].try_into().unwrap());
        if let Some((previous_epoch, next_seq)) = self.recv_position {
            if epoch < previous_epoch
                || epoch - previous_epoch > 8
                || (epoch == previous_epoch && seq != next_seq)
            {
                return Err(invalid("invalid Sudoku record sequence"));
            }
        }
        if self
            .recv_position
            .is_none_or(|(previous, _)| previous != epoch)
        {
            self.recv_key = Some(self.method.key(&self.receiver, epoch));
        }
        frame.advance(HEADER);
        self.recv_key
            .as_ref()
            .unwrap()
            .open_in_place(
                aead::Nonce::assume_unique_for_key(header),
                aead::Aad::from(header),
                &mut frame,
            )
            .map_err(|_| invalid("Sudoku record authentication failed"))?;
        self.recv_position = Some((
            epoch,
            seq.checked_add(1)
                .ok_or_else(|| invalid("Sudoku record counter exhausted"))?,
        ));
        frame.truncate(len - HEADER - TAG);
        Ok(Some(frame.freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let plain = input.len().min(usize::from(u16::MAX) - HEADER - TAG);
        let len = (plain + HEADER + TAG) as u16;
        let mut header = [0; HEADER];
        header[..4].copy_from_slice(&self.send_epoch.to_be_bytes());
        header[4..].copy_from_slice(&self.send_seq.to_be_bytes());
        self.send_seq += 1;
        output.extend_from_slice(&len.to_be_bytes());
        output.extend_from_slice(&header);
        let start = output.len();
        output.extend_from_slice(&input[..plain]);
        let tag = self
            .send_key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(header),
                aead::Aad::from(header),
                &mut output[start..],
            )
            .map_err(|_| invalid("Sudoku record encryption failed"))?;
        output.extend_from_slice(tag.as_ref());
        self.sent += plain;
        if self.sent >= UPDATE_AFTER {
            self.sent -= UPDATE_AFTER;
            self.send_epoch = self
                .send_epoch
                .checked_add(1)
                .ok_or_else(|| invalid("Sudoku epoch exhausted"))?;
            self.send_seq = rand::rng().random_range(1..=u64::MAX / 2);
            self.send_key = self.method.key(&self.sender, self.send_epoch);
        }
        Ok(plain)
    }
}
