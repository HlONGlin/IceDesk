use std::io;

use aes_gcm::aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes128,
};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use sha2::Sha256;

use super::Direction;

const AUTH_ID: &[u8] = b"AES Auth ID Encryption";

// Each path component wraps the previous HMAC as its hash function. Every
// level has SHA-256's block and digest sizes, including binary path components.
pub(super) fn kdf(message: &[u8], path: &[&[u8]]) -> [u8; 32] {
    if let Some((key, parent)) = path.split_last() {
        let mut ipad = [0x36; 64];
        let mut opad = [0x5c; 64];
        let hashed;
        let key = if key.len() > 64 {
            hashed = kdf(key, parent);
            hashed.as_slice()
        } else {
            key
        };
        for (index, &byte) in key.iter().enumerate() {
            ipad[index] ^= byte;
            opad[index] ^= byte;
        }
        let inner = kdf(&[ipad.as_slice(), message].concat(), parent);
        kdf(&[opad.as_slice(), &inner].concat(), parent)
    } else {
        use hmac::{Hmac, Mac};
        let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(b"VMess AEAD KDF")
            .expect("HMAC accepts keys of any size");
        hmac.update(message);
        hmac.finalize().into_bytes().into()
    }
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    kdf(key, path)[..16]
        .try_into()
        .expect("16-byte digest prefix")
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn auth_id(key: &[u8; 16], timestamp: u64, random: &[u8]) -> [u8; 16] {
    let mut block = [0; 16];
    block[..8].copy_from_slice(&timestamp.to_be_bytes());
    block[8..12].copy_from_slice(random);
    let crc = crc32(&block[..12]);
    block[12..].copy_from_slice(&crc.to_be_bytes());
    Aes128::new((&kdf16(key, &[AUTH_ID])).into()).encrypt_block((&mut block).into());
    block
}

pub(super) fn seal_request(
    key: &[u8; 16],
    timestamp: u64,
    random: &[u8],
    connection_nonce: &[u8],
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let auth = auth_id(key, timestamp, random);
    let length_key = kdf16(
        key,
        &[b"VMess Header AEAD Key_Length", &auth, connection_nonce],
    );
    let length_iv = kdf(
        key,
        &[b"VMess Header AEAD Nonce_Length", &auth, connection_nonce],
    );
    let payload_key = kdf16(key, &[b"VMess Header AEAD Key", &auth, connection_nonce]);
    let payload_iv = kdf(key, &[b"VMess Header AEAD Nonce", &auth, connection_nonce]);
    let size = (plaintext.len() as u16).to_be_bytes();
    let mut wire =
        Vec::with_capacity(16 + 2 + 2 * super::TAG + connection_nonce.len() + plaintext.len());
    wire.extend_from_slice(&auth);
    seal(&length_key, &length_iv, &auth, &size, &mut wire)?;
    wire.extend_from_slice(connection_nonce);
    seal(&payload_key, &payload_iv, &auth, plaintext, &mut wire)?;
    Ok(wire)
}

fn header_key(key: &[u8; 16]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).expect("16-byte AES-128 key"))
}

fn header_nonce(iv: &[u8; 32]) -> Nonce {
    Nonce::assume_unique_for_key(iv[..12].try_into().expect("12-byte nonce"))
}

fn seal(
    key: &[u8; 16],
    iv: &[u8; 32],
    aad: &[u8],
    msg: &[u8],
    wire: &mut Vec<u8>,
) -> io::Result<()> {
    let start = wire.len();
    wire.extend_from_slice(msg);
    let tag = header_key(key)
        .seal_in_place_separate_tag(header_nonce(iv), Aad::from(aad), &mut wire[start..])
        .map_err(|_| io::Error::other("VMess header encryption failed"))?;
    wire.extend_from_slice(tag.as_ref());
    Ok(())
}

pub(super) enum ResponseField {
    Length,
    Payload,
}

pub(super) fn open_response(
    direction: Direction,
    field: ResponseField,
    encrypted: &mut [u8],
) -> io::Result<&mut [u8]> {
    let (key_label, iv_label): (&[u8], &[u8]) = match field {
        ResponseField::Length => (b"AEAD Resp Header Len Key", b"AEAD Resp Header Len IV"),
        ResponseField::Payload => (b"AEAD Resp Header Key", b"AEAD Resp Header IV"),
    };
    let key = kdf16(&direction.key, &[key_label]);
    let iv = kdf(&direction.iv, &[iv_label]);
    header_key(&key)
        .open_in_place(header_nonce(&iv), Aad::empty(), encrypted)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess response header authentication failed",
            )
        })
}
