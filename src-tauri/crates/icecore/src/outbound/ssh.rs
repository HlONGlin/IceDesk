use std::{io, sync::Arc, time::Duration};

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use ring::aead::{self, chacha20_poly1305_openssh as openssh};
use ring::{
    agreement, digest, hmac,
    rand::{SecureRandom as _, SystemRandom},
    signature,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::BoxedStream,
    types::TargetAddr,
};

use super::{
    crypto_stream::{Aes, Cipher, Mode},
    Endpoint,
};

mod session;

const LIMIT: usize = 256 * 1024;
const CHANNEL_WINDOW: u32 = 2 * 1024 * 1024;
const PACKET_LIMIT: u32 = 32 * 1024;
const KEX: &str = "curve25519-sha256";
const ENCRYPTION: &str = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr";
const MAC: &str = "hmac-sha2-256";

pub(super) struct Ssh {
    endpoint: Endpoint,
    user: String,
    identity: Identity,
    pins: Vec<[u8; 32]>,
    algorithms: Vec<String>,
    version: String,
    session: tokio::sync::Mutex<Option<Arc<session::Session>>>,
}

enum Identity {
    Password(String),
    Ed25519(signature::Ed25519KeyPair, Vec<u8>),
}

impl Ssh {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::Ssh {
            user,
            password,
            private_key,
            private_key_passphrase,
            host_key,
            host_key_algorithms,
            client_version,
            ..
        } = config
        else {
            unreachable!("SSH config")
        };
        if user.is_empty() || user.len() > 255 {
            return Err(CoreError::InvalidConfig("invalid SSH username".into()));
        }
        let version = client_version.as_deref().unwrap_or("SSH-2.0-IceCore");
        if !version.starts_with("SSH-2.0-")
            || version.len() > 253
            || !version.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        {
            return Err(CoreError::InvalidConfig(
                "invalid SSH client version".into(),
            ));
        }
        let mut pins = Vec::new();
        for key in host_key {
            let key = key.trim();
            let pin = if let Some(hash) = key.strip_prefix("SHA256:") {
                decode_base64(hash)
                    .and_then(|hash| hash.try_into().ok())
                    .ok_or_else(|| {
                        CoreError::InvalidConfig("invalid SSH SHA256 host key fingerprint".into())
                    })?
            } else {
                let encoded = key.split_ascii_whitespace().nth(1).unwrap_or(key);
                let blob = decode_base64(encoded)
                    .ok_or_else(|| CoreError::InvalidConfig("invalid SSH host key".into()))?;
                fingerprint(&blob)
            };
            pins.push(pin);
        }
        if pins.is_empty() {
            return Err(CoreError::InvalidConfig(
                "SSH requires a trusted host key or SHA256 fingerprint".into(),
            ));
        }
        let algorithms = if host_key_algorithms.is_empty() {
            vec!["ssh-ed25519".into(), "rsa-sha2-256".into()]
        } else {
            let algorithms: Vec<_> = host_key_algorithms
                .iter()
                .filter(|a| matches!(a.as_str(), "ssh-ed25519" | "rsa-sha2-256"))
                .cloned()
                .collect();
            if algorithms.is_empty() {
                return Err(CoreError::Unsupported("SSH host key algorithm".into()));
            }
            algorithms
        };
        let identity = match (private_key, password) {
            (Some(key), _)
                if private_key_passphrase
                    .as_deref()
                    .unwrap_or_default()
                    .is_empty() =>
            {
                read_identity(key)?
            }
            (Some(_), _) => {
                return Err(CoreError::Unsupported(
                    "encrypted OpenSSH private key".into(),
                ))
            }
            (None, Some(password)) if !password.is_empty() && password.len() < LIMIT / 2 => {
                Identity::Password(password.clone())
            }
            _ => {
                return Err(CoreError::InvalidConfig(
                    "SSH requires a password or Ed25519 private key".into(),
                ))
            }
        };
        Ok(Self {
            endpoint,
            user: user.clone(),
            identity,
            pins,
            algorithms,
            version: version.into(),
            session: tokio::sync::Mutex::new(None),
        })
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        tokio::time::timeout(Duration::from_secs(15), self.connect_session(target))
            .await
            .map_err(io::Error::from)?
    }

    async fn connect_session(&self, target: &TargetAddr) -> Result<BoxedStream> {
        for attempt in 0..2 {
            let session = {
                let mut current = self.session.lock().await;
                if current.as_ref().is_none_or(|session| session.is_closed()) {
                    *current = Some(self.establish().await?);
                }
                current.as_ref().unwrap().clone()
            };
            match session.open(target).await {
                Err(CoreError::Closed) if attempt == 0 => {
                    let mut current = self.session.lock().await;
                    if current
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &session))
                    {
                        *current = None;
                    }
                }
                result => return result,
            }
        }
        unreachable!("two SSH attempts");
    }

    async fn establish(&self) -> Result<Arc<session::Session>> {
        let mut stream = BufReader::with_capacity(64 * 1024, self.endpoint.connect().await?);
        stream.write_all(self.version.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
        stream.flush().await?;
        let server = identification(&mut stream).await?;
        let (read, write) = tokio::io::split(stream);
        let (mut read, mut write) = (Reader::new(read), Writer::new(write));
        let client_init = kex_init(&self.algorithms)?;
        write.send(&client_init).await?;
        let server_init = read.expect(20).await?;
        let (host_algorithm, outbound, inbound) = negotiate(&server_init, &self.algorithms)?;
        let secret =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .map_err(|_| invalid("SSH key generation failed"))?;
        let share = secret
            .compute_public_key()
            .map_err(|_| invalid("SSH public share failed"))?;
        let mut request = vec![30];
        field(&mut request, share.as_ref());
        write.send(&request).await?;
        let reply = read.expect(31).await?;
        let mut fields = &reply[1..];
        let host = take(&mut fields)?;
        let server_share = take(&mut fields)?;
        let signed = take(&mut fields)?;
        if !fields.is_empty() || server_share.len() != 32 {
            return Err(invalid("malformed SSH key exchange reply"));
        }
        let shared = agreement::agree_ephemeral(
            secret,
            &agreement::UnparsedPublicKey::new(&agreement::X25519, server_share),
            <[u8]>::to_vec,
        )
        .map_err(|_| invalid("invalid SSH key exchange share"))?;
        let mut shared_wire = Vec::new();
        mpint(&mut shared_wire, &shared);
        let mut transcript = Vec::new();
        for part in [
            self.version.as_bytes(),
            server.as_slice(),
            &client_init,
            &server_init,
            host,
            share.as_ref(),
            server_share,
        ] {
            field(&mut transcript, part);
        }
        transcript.extend_from_slice(&shared_wire);
        let hash = digest::digest(&digest::SHA256, &transcript);
        verify_host(host_algorithm, host, signed, hash.as_ref(), &self.pins)?;
        write.send(&[21]).await?;
        write.keys = outbound.writer(&shared_wire, hash.as_ref(), true);
        read.expect(21).await?;
        read.keys = inbound.reader(&shared_wire, hash.as_ref(), false);
        self.authenticate(&mut read, &mut write, hash.as_ref())
            .await?;

        Ok(session::Session::new(read, write))
    }

    async fn authenticate(
        &self,
        read: &mut Reader<impl AsyncRead + Unpin>,
        write: &mut Writer<impl AsyncWrite + Unpin>,
        session: &[u8],
    ) -> Result<()> {
        let mut request = vec![5];
        field(&mut request, b"ssh-userauth");
        write.send(&request).await?;
        let response = read.expect(6).await?;
        if take(&mut &response[1..])? != b"ssh-userauth" {
            return Err(invalid("unexpected SSH service"));
        }
        let mut request = vec![50];
        field(&mut request, self.user.as_bytes());
        field(&mut request, b"ssh-connection");
        match &self.identity {
            Identity::Password(password) => {
                field(&mut request, b"password");
                request.push(0);
                field(&mut request, password.as_bytes());
            }
            Identity::Ed25519(key, public) => {
                field(&mut request, b"publickey");
                request.push(1);
                field(&mut request, b"ssh-ed25519");
                field(&mut request, public);
                let mut signed = Vec::new();
                field(&mut signed, session);
                signed.extend_from_slice(&request);
                let mut signature = Vec::new();
                field(&mut signature, b"ssh-ed25519");
                field(&mut signature, key.sign(&signed).as_ref());
                field(&mut request, &signature);
            }
        }
        write.send(&request).await?;
        for _ in 0..32 {
            match read.recv().await?[0] {
                52 => return Ok(()),
                2 | 4 | 53 => continue,
                _ => return Err(CoreError::AuthFailed),
            }
        }
        Err(CoreError::AuthFailed)
    }
}

fn channel_message(kind: u8, remote: u32) -> Vec<u8> {
    let mut wire = vec![kind];
    wire.extend_from_slice(&remote.to_be_bytes());
    wire
}

async fn identification(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    for _ in 0..32 {
        let mut line = Vec::with_capacity(128);
        loop {
            let byte = stream.read_u8().await?;
            if byte == b'\n' {
                break;
            }
            if line.len() == 254 {
                return Err(invalid("SSH identification line too long"));
            }
            line.push(byte);
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.starts_with(b"SSH-2.0-")
            && line
                .iter()
                .all(|&byte| byte == b' ' || byte.is_ascii_graphic())
        {
            return Ok(line);
        }
    }
    Err(invalid("missing SSH v2 identification"))
}

fn kex_init(hosts: &[String]) -> Result<Vec<u8>> {
    let mut wire = vec![20; 17];
    random(&mut wire[1..])?;
    for list in [
        KEX,
        &hosts.join(","),
        ENCRYPTION,
        ENCRYPTION,
        MAC,
        MAC,
        "none",
        "none",
        "",
        "",
    ] {
        field(&mut wire, list.as_bytes());
    }
    wire.extend_from_slice(&[0; 5]);
    Ok(wire)
}

fn negotiate<'a>(wire: &[u8], hosts: &'a [String]) -> Result<(&'a str, Encryption, Encryption)> {
    let mut wire = wire
        .get(17..)
        .ok_or_else(|| invalid("truncated SSH KEXINIT"))?;
    let mut fields = [""; 10];
    for name in &mut fields {
        *name = std::str::from_utf8(take(&mut wire)?)
            .map_err(|_| invalid("invalid SSH algorithm list"))?;
    }
    if wire != [0; 5] {
        return Err(CoreError::Unsupported(
            "SSH guessed key exchange packets".into(),
        ));
    }
    for (list, selected) in fields.iter().zip([KEX, "", "", "", "", "", "none", "none"]) {
        if !selected.is_empty() && !list.split(',').any(|a| a == selected) {
            return Err(CoreError::Unsupported(format!(
                "SSH server lacks {selected}"
            )));
        }
    }
    let host = hosts
        .iter()
        .find(|host| fields[1].split(',').any(|a| a == host.as_str()))
        .map(String::as_str)
        .ok_or_else(|| {
            CoreError::Unsupported("SSH server lacks a configured host key algorithm".into())
        })?;
    Ok((
        host,
        Encryption::select(fields[2], fields[4])?,
        Encryption::select(fields[3], fields[5])?,
    ))
}

fn verify_host(
    algorithm: &str,
    blob: &[u8],
    mut signed: &[u8],
    hash: &[u8],
    pins: &[[u8; 32]],
) -> Result<()> {
    if !pins.contains(&fingerprint(blob)) {
        return Err(CoreError::Tls("SSH host key fingerprint mismatch".into()));
    }
    let mut parts = blob;
    let format = take(&mut parts)?;
    if take(&mut signed)? != algorithm.as_bytes() {
        return Err(invalid("unexpected SSH signature algorithm"));
    }
    let sig = take(&mut signed)?;
    let result = match (algorithm, format) {
        ("ssh-ed25519", b"ssh-ed25519") => {
            signature::UnparsedPublicKey::new(&signature::ED25519, take(&mut parts)?)
                .verify(hash, sig)
        }
        ("rsa-sha2-256", b"ssh-rsa") => {
            let e = unsigned(take(&mut parts)?);
            let n = unsigned(take(&mut parts)?);
            signature::RsaPublicKeyComponents { n, e }.verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                hash,
                sig,
            )
        }
        _ => return Err(invalid("unsupported SSH host key format")),
    };
    if !parts.is_empty() || !signed.is_empty() || result.is_err() {
        return Err(CoreError::Tls("invalid SSH host key signature".into()));
    }
    Ok(())
}

fn read_identity(pem: &str) -> Result<Identity> {
    let encoded: String = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let bytes =
        decode_base64(&encoded).ok_or_else(|| invalid("invalid OpenSSH private key PEM"))?;
    let mut outer = bytes
        .strip_prefix(b"openssh-key-v1\0")
        .ok_or_else(|| invalid("invalid OpenSSH private key format"))?;
    if take(&mut outer)? != b"none" || take(&mut outer)? != b"none" || !take(&mut outer)?.is_empty()
    {
        return Err(CoreError::Unsupported(
            "encrypted OpenSSH private key".into(),
        ));
    }
    if take_u32(&mut outer)? != 1 {
        return Err(invalid("OpenSSH key file must contain one key"));
    }
    let public = take(&mut outer)?.to_vec();
    let mut private = take(&mut outer)?;
    if !outer.is_empty()
        || take_u32(&mut private)? != take_u32(&mut private)?
        || take(&mut private)? != b"ssh-ed25519"
    {
        return Err(invalid("invalid OpenSSH Ed25519 key"));
    }
    let pk = take(&mut private)?;
    let pair = take(&mut private)?;
    let mut check = public.as_slice();
    if take(&mut check)? != b"ssh-ed25519"
        || take(&mut check)? != pk
        || !check.is_empty()
        || pair.len() != 64
        || &pair[32..] != pk
    {
        return Err(invalid("inconsistent OpenSSH Ed25519 key"));
    }
    let key = signature::Ed25519KeyPair::from_seed_and_public_key(&pair[..32], pk)
        .map_err(|_| invalid("invalid OpenSSH Ed25519 key pair"))?;
    Ok(Identity::Ed25519(key, public))
}

fn decode_base64(value: &str) -> Option<Vec<u8>> {
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .ok()
}

fn fingerprint(blob: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, blob)
        .as_ref()
        .try_into()
        .unwrap()
}

fn field(wire: &mut Vec<u8>, value: &[u8]) {
    wire.extend_from_slice(&(value.len() as u32).to_be_bytes());
    wire.extend_from_slice(value);
}

fn unsigned(data: &[u8]) -> &[u8] {
    data.iter()
        .position(|&b| b != 0)
        .map_or(&[], |index| &data[index..])
}

fn mpint(wire: &mut Vec<u8>, value: &[u8]) {
    let value = unsigned(value);
    if value.first().is_some_and(|byte| byte & 0x80 != 0) {
        wire.extend_from_slice(&((value.len() + 1) as u32).to_be_bytes());
        wire.push(0);
        wire.extend_from_slice(value);
    } else {
        field(wire, value);
    }
}

fn take<'a>(wire: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = take_u32(wire)? as usize;
    let (value, rest) = wire
        .split_at_checked(len)
        .ok_or_else(|| invalid("truncated SSH string"))?;
    *wire = rest;
    Ok(value)
}

fn take_u32(wire: &mut &[u8]) -> Result<u32> {
    let (value, rest) = wire
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid("truncated SSH integer"))?;
    *wire = rest;
    Ok(u32::from_be_bytes(*value))
}

fn invalid(reason: &'static str) -> CoreError {
    CoreError::Protocol(reason.into())
}
fn random(bytes: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| io::Error::other("SSH entropy unavailable"))
}

#[derive(Clone, Copy)]
enum Encryption {
    ChaCha,
    Gcm,
    Ctr,
}

impl Encryption {
    fn select(ciphers: &str, macs: &str) -> Result<Self> {
        for (name, algorithm) in ENCRYPTION
            .split(',')
            .zip([Self::ChaCha, Self::Gcm, Self::Ctr])
        {
            if ciphers.split(',').any(|offer| offer == name)
                && (!matches!(algorithm, Self::Ctr) || macs.split(',').any(|offer| offer == MAC))
            {
                return Ok(algorithm);
            }
        }
        Err(CoreError::Unsupported(
            "SSH server lacks a compatible cipher and MAC".into(),
        ))
    }

    fn reader(self, shared: &[u8], hash: &[u8], client_to_server: bool) -> ReadKeys {
        match self {
            Self::ChaCha => ReadKeys::ChaCha(openssh::OpeningKey::new(&derive(
                shared,
                hash,
                b'C',
                client_to_server,
            ))),
            Self::Gcm => ReadKeys::Gcm(Box::new(Gcm::new(shared, hash, client_to_server))),
            Self::Ctr => ReadKeys::Ctr(Ctr::new(shared, hash, client_to_server)),
        }
    }

    fn writer(self, shared: &[u8], hash: &[u8], client_to_server: bool) -> WriteKeys {
        match self {
            Self::ChaCha => WriteKeys::ChaCha(openssh::SealingKey::new(&derive(
                shared,
                hash,
                b'C',
                client_to_server,
            ))),
            Self::Gcm => WriteKeys::Gcm(Box::new(Gcm::new(shared, hash, client_to_server))),
            Self::Ctr => WriteKeys::Ctr(Ctr::new(shared, hash, client_to_server)),
        }
    }
}

fn derive<const N: usize>(
    shared: &[u8],
    hash: &[u8],
    label: u8,
    client_to_server: bool,
) -> [u8; N] {
    let mut output = [0; N];
    let mut filled = 0;
    while filled < N {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(shared);
        ctx.update(hash);
        if filled == 0 {
            ctx.update(&[label + u8::from(!client_to_server)]);
            ctx.update(hash);
        } else {
            ctx.update(&output[..filled]);
        }
        let digest = ctx.finish();
        let count = digest.as_ref().len().min(N - filled);
        output[filled..filled + count].copy_from_slice(&digest.as_ref()[..count]);
        filled += count;
    }
    output
}

struct Gcm {
    key: aead::LessSafeKey,
    nonce: [u8; 12],
}

impl Gcm {
    fn new(shared: &[u8], hash: &[u8], client_to_server: bool) -> Self {
        let key: [u8; 32] = derive(shared, hash, b'C', client_to_server);
        Self {
            key: aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap()),
            nonce: derive(shared, hash, b'A', client_to_server),
        }
    }

    fn next_nonce(&mut self) -> Result<aead::Nonce> {
        let current = self.nonce;
        let next = u64::from_be_bytes(current[4..].try_into().unwrap())
            .checked_add(1)
            .ok_or(CoreError::Closed)?;
        self.nonce[4..].copy_from_slice(&next.to_be_bytes());
        Ok(aead::Nonce::assume_unique_for_key(current))
    }
}

enum ReadKeys {
    Plain,
    Ctr(Ctr),
    ChaCha(openssh::OpeningKey),
    Gcm(Box<Gcm>),
}

enum WriteKeys {
    Plain,
    Ctr(Ctr),
    ChaCha(openssh::SealingKey),
    Gcm(Box<Gcm>),
}

struct Ctr {
    cipher: Cipher,
    aes: Aes,
    mac: hmac::Key,
}

impl Ctr {
    fn new(shared: &[u8], hash: &[u8], client_to_server: bool) -> Self {
        let key: [u8; 16] = derive(shared, hash, b'C', client_to_server);
        let mac: [u8; 32] = derive(shared, hash, b'E', client_to_server);
        Self {
            cipher: Cipher::new(derive(shared, hash, b'A', client_to_server)),
            aes: Aes::new(&key),
            mac: hmac::Key::new(hmac::HMAC_SHA256, &mac),
        }
    }

    fn crypt(&mut self, bytes: &mut [u8]) {
        self.cipher.apply(&self.aes, Mode::Ctr, bytes, true);
    }

    fn tag(&self, seq: u32, packet: &[u8]) -> hmac::Tag {
        let mut mac = hmac::Context::with_key(&self.mac);
        mac.update(&seq.to_be_bytes());
        mac.update(packet);
        mac.sign()
    }
}

struct Reader<R> {
    io: R,
    keys: ReadKeys,
    seq: u32,
}
struct Writer<W> {
    io: W,
    keys: WriteKeys,
    seq: u32,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    fn new(io: R) -> Self {
        Self {
            io,
            keys: ReadKeys::Plain,
            seq: 0,
        }
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let (prefix_len, alignment, length_offset) = match self.keys {
            ReadKeys::Plain => (8, 8, 0),
            ReadKeys::Ctr(_) => (16, 16, 0),
            ReadKeys::ChaCha(_) => (4, 8, 4),
            ReadKeys::Gcm(_) => (4, 16, 4),
        };
        let mut wire = vec![0; prefix_len];
        self.io.read_exact(&mut wire).await?;
        if let ReadKeys::Ctr(keys) = &mut self.keys {
            keys.crypt(&mut wire);
        }
        let mut length_bytes: [u8; 4] = wire[..4].try_into().unwrap();
        if let ReadKeys::ChaCha(key) = &self.keys {
            length_bytes = key.decrypt_packet_length(self.seq, length_bytes);
        }
        let length = u32::from_be_bytes(length_bytes) as usize;
        let full = length + 4;
        if length < 6
            || full < prefix_len
            || full > LIMIT
            || !(full - length_offset).is_multiple_of(alignment)
        {
            return Err(invalid("invalid SSH packet length"));
        }
        wire.resize(full, 0);
        self.io.read_exact(&mut wire[prefix_len..]).await?;
        match &mut self.keys {
            ReadKeys::Plain => {}
            ReadKeys::Ctr(keys) => {
                keys.crypt(&mut wire[prefix_len..]);
                let mut tag = [0; 32];
                self.io.read_exact(&mut tag).await?;
                let mut signed = Vec::with_capacity(full + 4);
                signed.extend_from_slice(&self.seq.to_be_bytes());
                signed.extend_from_slice(&wire);
                hmac::verify(&keys.mac, &signed, &tag)
                    .map_err(|_| invalid("invalid SSH packet MAC"))?;
            }
            ReadKeys::ChaCha(key) => {
                let mut tag = [0; openssh::TAG_LEN];
                self.io.read_exact(&mut tag).await?;
                key.open_in_place(self.seq, &mut wire, &tag)
                    .map_err(|_| invalid("invalid SSH ChaCha20-Poly1305 tag"))?;
            }
            ReadKeys::Gcm(gcm) => {
                wire.resize(full + aead::AES_256_GCM.tag_len(), 0);
                self.io.read_exact(&mut wire[full..]).await?;
                let nonce = gcm.next_nonce()?;
                let (header, body) = wire.split_at_mut(4);
                gcm.key
                    .open_in_place(nonce, aead::Aad::from(header), body)
                    .map_err(|_| invalid("invalid SSH AES-GCM tag"))?;
            }
        }
        self.seq = self.seq.checked_add(1).ok_or(CoreError::Closed)?;
        let padding = usize::from(wire[4]);
        if padding < 4 || padding + 1 >= length {
            return Err(invalid("invalid SSH packet padding"));
        }
        wire.truncate(full - padding);
        Ok(wire.split_off(5))
    }

    async fn expect(&mut self, kind: u8) -> Result<Vec<u8>> {
        for _ in 0..32 {
            let data = self.recv().await?;
            if data[0] == kind {
                return Ok(data);
            }
            if !matches!(data[0], 2 | 4) {
                return Err(invalid("unexpected SSH packet"));
            }
        }
        Err(invalid("missing SSH packet"))
    }
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    fn new(io: W) -> Self {
        Self {
            io,
            keys: WriteKeys::Plain,
            seq: 0,
        }
    }

    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        let mut wire = Vec::new();
        self.encode(payload, &mut wire)?;
        self.io.write_all(&wire).await?;
        self.io.flush().await?;
        Ok(())
    }

    fn encode(&mut self, payload: &[u8], wire: &mut Vec<u8>) -> Result<()> {
        let (block, length_offset) = match self.keys {
            WriteKeys::Plain => (8, 0),
            WriteKeys::Ctr(_) => (16, 0),
            WriteKeys::ChaCha(_) => (8, 4),
            WriteKeys::Gcm(_) => (16, 4),
        };
        let mut padding = block - ((payload.len() + 5 - length_offset) % block);
        if padding < 4 {
            padding += block;
        }
        let length = payload.len() + 1 + padding;
        let start = wire.len();
        wire.reserve(4 + length + 32);
        wire.extend_from_slice(&(length as u32).to_be_bytes());
        wire.push(padding as u8);
        wire.extend_from_slice(payload);
        wire.resize(start + length + 4, 0);
        let packet = &mut wire[start..];
        random(&mut packet[payload.len() + 5..])?;
        match &mut self.keys {
            WriteKeys::Plain => {}
            WriteKeys::Ctr(keys) => {
                let tag = keys.tag(self.seq, packet);
                keys.crypt(packet);
                wire.extend_from_slice(tag.as_ref());
            }
            WriteKeys::ChaCha(key) => {
                let mut tag = [0; openssh::TAG_LEN];
                key.seal_in_place(self.seq, packet, &mut tag);
                wire.extend_from_slice(&tag);
            }
            WriteKeys::Gcm(gcm) => {
                let nonce = gcm.next_nonce()?;
                let (header, body) = packet.split_at_mut(4);
                let tag = gcm
                    .key
                    .seal_in_place_separate_tag(nonce, aead::Aad::from(header), body)
                    .map_err(|_| invalid("cannot seal SSH AES-GCM packet"))?;
                wire.extend_from_slice(tag.as_ref());
            }
        }
        self.seq = self.seq.checked_add(1).ok_or(CoreError::Closed)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{outbound::OutboundRegistry, traits::OutboundResolver};
    use ring::signature::KeyPair;

    #[tokio::test]
    async fn encrypted_ssh_packet_round_trip() {
        for encryption in [Encryption::ChaCha, Encryption::Gcm, Encryption::Ctr] {
            let (read, write) = tokio::io::duplex(128);
            let (mut read, mut write) = (Reader::new(read), Writer::new(write));
            read.keys = encryption.reader(b"shared", &[44; 32], true);
            write.keys = encryption.writer(b"shared", &[44; 32], true);
            for message in [b"\x5edata".as_slice(), b"\x60close", b"\x15"] {
                write.send(message).await.unwrap();
                assert_eq!(read.recv().await.unwrap(), message);
            }
        }
    }

    #[tokio::test]
    async fn authenticated_direct_tcpip_round_trip_and_half_close() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_key = signature::Ed25519KeyPair::from_seed_unchecked(&[12; 32]).unwrap();
        let mut host_blob = Vec::new();
        field(&mut host_blob, b"ssh-ed25519");
        field(&mut host_blob, host_key.public_key().as_ref());
        let pin = format!("SHA256:{}", STANDARD_NO_PAD.encode(fingerprint(&host_blob)));
        let registry = OutboundRegistry::from_configs(&[OutboundConfig::Ssh {
            name: "ssh".into(),
            server: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            user: "alice".into(),
            password: Some("test-password".into()),
            private_key: None,
            private_key_passphrase: None,
            host_key: vec![pin],
            host_key_algorithms: Vec::new(),
            client_version: None,
            dialer_proxy: None,
        }])
        .unwrap();
        let proxy = registry.resolve("ssh").unwrap();
        let client = async {
            let target = TargetAddr::Domain("example.test".into(), 80);
            let mut stream = proxy.dial_tcp(&target).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut out = Vec::new();
            stream.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"pong");
        };
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let client_version = identification(&mut socket).await.unwrap();
            let version = b"SSH-2.0-TestPeer";
            socket.write_all(version).await.unwrap();
            socket.write_all(b"\r\n").await.unwrap();
            let (read, write) = tokio::io::split(socket);
            let (mut read, mut write) = (Reader::new(read), Writer::new(write));
            let client_init = read.expect(20).await.unwrap();
            let server_init = kex_init(&["ssh-ed25519".into()]).unwrap();
            write.send(&server_init).await.unwrap();
            let init = read.expect(30).await.unwrap();
            let client_share = take(&mut &init[1..]).unwrap();
            let secret =
                agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                    .unwrap();
            let public = secret.compute_public_key().unwrap();
            let shared = agreement::agree_ephemeral(
                secret,
                &agreement::UnparsedPublicKey::new(&agreement::X25519, client_share),
                <[u8]>::to_vec,
            )
            .unwrap();
            let mut shared_wire = Vec::new();
            mpint(&mut shared_wire, &shared);
            let mut transcript = Vec::new();
            for part in [
                &client_version[..],
                &version[..],
                &client_init,
                &server_init,
                &host_blob,
                client_share,
                public.as_ref(),
            ] {
                field(&mut transcript, part);
            }
            transcript.extend_from_slice(&shared_wire);
            let hash = digest::digest(&digest::SHA256, &transcript);
            let mut signed = Vec::new();
            field(&mut signed, b"ssh-ed25519");
            field(&mut signed, host_key.sign(hash.as_ref()).as_ref());
            let mut reply = vec![31];
            for part in [&host_blob, public.as_ref(), &signed] {
                field(&mut reply, part);
            }
            write.send(&reply).await.unwrap();
            read.expect(21).await.unwrap();
            write.send(&[21]).await.unwrap();
            read.keys = Encryption::ChaCha.reader(&shared_wire, hash.as_ref(), true);
            write.keys = Encryption::ChaCha.writer(&shared_wire, hash.as_ref(), false);
            let service = read.expect(5).await.unwrap();
            let mut response = vec![6];
            response.extend_from_slice(&service[1..]);
            write.send(&response).await.unwrap();
            let auth = read.expect(50).await.unwrap();
            let mut wire = &auth[1..];
            for expected in [b"alice".as_slice(), b"ssh-connection", b"password"] {
                assert_eq!(take(&mut wire).unwrap(), expected);
            }
            assert_eq!(wire[0], 0);
            assert_eq!(take(&mut &wire[1..]).unwrap(), b"test-password");
            write.send(&[52]).await.unwrap();
            let request = read.expect(90).await.unwrap();
            let mut wire = &request[1..];
            assert_eq!(take(&mut wire).unwrap(), b"direct-tcpip");
            assert_eq!(take_u32(&mut wire).unwrap(), 0);
            let mut response = vec![91];
            for value in [0, 3, 4096, PACKET_LIMIT] {
                response.extend_from_slice(&value.to_be_bytes());
            }
            write.send(&response).await.unwrap();
            let data = read.expect(94).await.unwrap();
            assert_eq!(data, b"\x5e\0\0\0\x03\0\0\0\x04ping");
            assert_eq!(read.expect(96).await.unwrap(), channel_message(96, 3));
            let mut reply = channel_message(94, 0);
            field(&mut reply, b"pong");
            write.send(&reply).await.unwrap();
            write.send(&channel_message(96, 0)).await.unwrap();
            loop {
                let packet = read.recv().await.unwrap();
                if packet[0] == 97 {
                    assert_eq!(packet, channel_message(97, 3));
                    break;
                }
                assert_eq!(packet[0], 93);
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}
