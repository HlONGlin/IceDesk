#[cfg(feature = "proto-shadowsocks")]
mod packet;
#[cfg(all(test, feature = "full"))]
mod tests;

use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use aes_gcm::aes::{
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
    Aes128, Aes256,
};
#[cfg(feature = "proto-shadowsocks")]
use std::sync::Arc;
#[cfg(feature = "proto-shadowsocks")]
use base64::{engine::general_purpose::STANDARD, Engine as _};

use super::{Method, SessionCipher, Shadowsocks};
#[cfg(feature = "proto-shadowsocks")]
use super::{CoreError, Result, TargetAddr};

#[cfg(feature = "proto-shadowsocks")]
pub(super) use packet::udp;

pub(super) const SESSION_CONTEXT: &str = "shadowsocks 2022 session subkey";
const IDENTITY_CONTEXT: &str = "shadowsocks 2022 identity subkey";
const MAX_PADDING: usize = 900;

pub(super) struct Identity(Vec<IdentityHeader>);

struct IdentityHeader {
    psk: [u8; 32],
    next_hash: [u8; 16],
}

#[cfg(feature = "proto-shadowsocks")]
pub(super) fn new(cipher: &str, password: &str) -> Result<Shadowsocks> {
    let method = match cipher {
        "aes-128-gcm" => Method::Aes128Gcm,
        "aes-256-gcm" => Method::Aes256Gcm,
        "chacha20-poly1305" => Method::ChaCha20Poly1305,
        _ => {
            return Err(CoreError::Unsupported(format!(
                "Shadowsocks 2022 cipher {cipher:?}"
            )))
        }
    };
    let key_len = method.key_len();
    let mut keys = password.split(':').map(|key| {
        let mut psk = [0; 32];
        if STANDARD.decode_slice(key, &mut psk).ok() != Some(key_len) {
            return Err(CoreError::InvalidConfig(format!(
                "Shadowsocks 2022 PSK must be {key_len} base64-encoded bytes"
            )));
        }
        Ok(psk)
    });
    let mut master_key = keys.next().expect("split yields at least one field")?;
    let mut identities = Vec::new();
    for next in keys {
        if matches!(method, Method::ChaCha20Poly1305) {
            return Err(CoreError::Unsupported(
                "Shadowsocks 2022 EIH requires an AES suite".into(),
            ));
        }
        let next = next?;
        let next_hash = blake3::hash(&next[..key_len]).as_bytes()[..16]
            .try_into()
            .unwrap();
        identities.push(IdentityHeader {
            psk: master_key,
            next_hash,
        });
        master_key = next;
    }
    Ok(Shadowsocks {
        method,
        master_key,
        modern: Some(Arc::new(Identity(identities))),
    })
}

pub(super) fn derive(context: &str, key: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut derivation = blake3::Hasher::new_derive_key(context);
    derivation.update(key).update(salt).finalize().into()
}

fn aes_block(method: Method, key: &[u8], block: &mut [u8; 16], encrypt: bool) {
    let block = block.into();
    match method {
        Method::Aes128Gcm => {
            let aes = Aes128::new_from_slice(&key[..16]).expect("validated AES key size");
            if encrypt {
                aes.encrypt_block(block);
            } else {
                aes.decrypt_block(block);
            }
        }
        Method::Aes256Gcm => {
            let aes = Aes256::new_from_slice(&key[..32]).expect("validated AES key size");
            if encrypt {
                aes.encrypt_block(block);
            } else {
                aes.decrypt_block(block);
            }
        }
        _ => unreachable!("SIP023 separates headers only for its AES suites"),
    }
}

fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn validate_header(wire: &[u8], kind: u8) -> io::Result<()> {
    let [actual, timestamp @ ..] = wire
        .get(..9)
        .ok_or_else(|| invalid("truncated Shadowsocks 2022 header"))?
    else {
        unreachable!("checked header length")
    };
    if *actual != kind {
        return Err(invalid("invalid Shadowsocks 2022 header type"));
    }
    if now()?.abs_diff(u64::from_be_bytes(timestamp.try_into().unwrap())) > 30 {
        return Err(invalid("stale Shadowsocks 2022 timestamp"));
    }
    Ok(())
}

pub(super) fn response_length(wire: &[u8], salt: &[u8]) -> io::Result<usize> {
    validate_header(wire, 1)?;
    if &wire[9..9 + salt.len()] != salt {
        return Err(invalid("mismatched Shadowsocks 2022 request salt"));
    }
    Ok(usize::from(u16::from_be_bytes(
        wire[9 + salt.len()..].try_into().unwrap(),
    )))
}

pub(super) fn request(
    key: &Shadowsocks,
    salt: &[u8],
    mut variable: Vec<u8>,
    payload: &[u8],
) -> io::Result<(Vec<u8>, SessionCipher, usize)> {
    let key_len = key.method.key_len();
    let salt = &salt[..key_len];
    let mut cipher = key.session(salt);
    let mut wire = salt.to_vec();
    for identity in &key.modern.as_ref().expect("SS2022 identity").0 {
        let psk = derive(IDENTITY_CONTEXT, &identity.psk[..key_len], salt);
        let mut hash = identity.next_hash;
        aes_block(key.method, &psk, &mut hash, true);
        wire.extend_from_slice(&hash);
    }

    // SIP022 requires payload or nonempty padding in the initial request.
    let padding = if payload.len() < MAX_PADDING {
        rand::random_range(1..=MAX_PADDING)
    } else {
        0
    };
    variable.extend_from_slice(&(padding as u16).to_be_bytes());
    let padding_start = variable.len();
    variable.resize(padding_start + padding, 0);
    ring::rand::SecureRandom::fill(
        &ring::rand::SystemRandom::new(),
        &mut variable[padding_start..],
    )
    .map_err(|_| io::Error::other("Shadowsocks 2022 padding randomness unavailable"))?;
    let consumed = payload.len().min(usize::from(u16::MAX) - variable.len());
    variable.extend_from_slice(&payload[..consumed]);

    let start = wire.len();
    wire.push(0);
    wire.extend_from_slice(&now()?.to_be_bytes());
    wire.extend_from_slice(&(variable.len() as u16).to_be_bytes());
    cipher.encrypt(&mut wire, start)?;
    let start = wire.len();
    wire.extend_from_slice(&variable);
    cipher.encrypt(&mut wire, start)?;
    Ok((wire, cipher, consumed))
}
