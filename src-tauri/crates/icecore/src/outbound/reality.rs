use std::{
    cell::RefCell,
    io,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    agreement, hmac,
    rand::{SecureRandom as _, SystemRandom},
};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        Resumption,
    },
    crypto::{
        aws_lc_rs::kx_group::{MLKEM768, X25519},
        verify_tls13_signature, ActiveKeyExchange, GetRandomFailed, SecureRandom, SharedSecret,
        SupportedKxGroup, WebPkiSupportedAlgorithms,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, NamedGroup, SignatureScheme,
};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

use crate::{
    config::RealityConfig,
    error::{CoreError, Result},
};

use super::tls::{ClientStream, Fingerprint, TlsIo};
mod proof;

const SID: std::ops::Range<usize> = 39..71;
const RANDOM: std::ops::Range<usize> = 6..38;
const MLKEM_CIPHERTEXT_LEN: usize = 1088;
const ED25519_ALGORITHM: &[u8] = b"\x06\x03\x2b\x65\x70";
const ED25519_SPKI_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

pub(super) struct Reality {
    peer: [u8; 32],
    short_id: [u8; 8],
    support_x25519_mlkem768: bool,
    alpn: Vec<Vec<u8>>,
    fingerprint: Fingerprint,
    mldsa65_verify: Option<Arc<[u8]>>,
}

impl Reality {
    pub(super) fn new(
        config: &RealityConfig,
        alpn: Vec<Vec<u8>>,
        fingerprint: Fingerprint,
    ) -> Result<Self> {
        let public_key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&config.public_key)
            .ok()
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| {
                CoreError::InvalidConfig(
                    "REALITY public_key must be a 32-byte unpadded base64url key".into(),
                )
            })?;
        let peer = public_key;
        if agreement::agree_ephemeral(
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .map_err(|_| tls_error("X25519 key generation failed"))?,
            &agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
            |_| (),
        )
        .is_err()
        {
            return Err(CoreError::InvalidConfig(
                "REALITY public_key has low order".into(),
            ));
        }
        let id = config.short_id.as_bytes();
        let (pairs, remainder) = id.as_chunks::<2>();
        if !remainder.is_empty() || pairs.len() > 8 || !id.iter().all(u8::is_ascii_hexdigit) {
            return Err(CoreError::InvalidConfig(
                "REALITY short_id must contain 0 to 16 hexadecimal digits in pairs".into(),
            ));
        }
        let mut short_id = [0; 8];
        for (out, pair) in short_id.iter_mut().zip(pairs) {
            *out = u8::from_str_radix(std::str::from_utf8(pair).expect("hex ASCII"), 16)
                .expect("validated hex");
        }
        let mldsa65_verify = config
            .mldsa65_verify
            .as_deref()
            .filter(|key| !key.is_empty())
            .map(|key| {
                URL_SAFE_NO_PAD
                    .decode(key)
                    .ok()
                    .filter(|bytes| bytes.len() == proof::PUBLIC_KEY_LENGTH)
                    .map(Arc::from)
                    .ok_or_else(|| {
                        CoreError::InvalidConfig(
                            "REALITY mldsa65_verify must be a 1952-byte unpadded base64url key"
                                .into(),
                        )
                    })
            })
            .transpose()?;
        if let Some(path) = config.spider_x.as_deref().filter(|path| !path.is_empty()) {
            if !path.starts_with('/')
                || !path
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'#')
            {
                return Err(CoreError::InvalidConfig(
                    "invalid REALITY spider_x path".into(),
                ));
            }
        }
        Ok(Self {
            peer,
            short_id,
            support_x25519_mlkem768: config.support_x25519_mlkem768,
            alpn,
            fingerprint,
            mldsa65_verify,
        })
    }

    pub(super) async fn connect(
        &self,
        name: ServerName<'static>,
        mut io: TlsIo,
    ) -> Result<ClientStream> {
        let mut entropy = [0; 66];
        SystemRandom::new()
            .fill(&mut entropy)
            .map_err(|_| tls_error("random generation failed"))?;
        let secret = X25519Secret::new(entropy[..32].try_into().unwrap())?;
        let random: [u8; 32] = entropy[32..64].try_into().unwrap();
        let (kem, kem_public): (Option<Box<dyn ActiveKeyExchange>>, Arc<[u8]>) =
            if self.support_x25519_mlkem768 {
                let kem = MLKEM768.start().map_err(tls_error)?;
                let pub_key: Arc<[u8]> = kem.pub_key().into();
                (Some(kem), pub_key)
            } else {
                (None, Arc::from([]))
            };
        let mut hello = HelloInputs {
            secret,
            kem_public,
            kem: None,
            random,
            order: entropy[64..].try_into().unwrap(),
            sid: [0; 32],
            step: 0,
        };
        let preference = match self.fingerprint {
            Fingerprint::Default => Fingerprint::Chrome,
            preference => preference,
        };
        let mut provider = (*preference.provider()).clone();
        provider.kx_groups = if self.support_x25519_mlkem768 {
            vec![&HelloProvider, X25519]
        } else {
            vec![&PlainX25519Provider]
        };
        provider.secure_random = &HelloProvider;
        let auth_key = auth_key(&hello.secret, &self.peer, &random)?;
        let transcript = self.mldsa65_verify.as_ref().map(|key| proof::Verification {
            key: key.clone(),
            transcript: Arc::new(Mutex::new(proof::Transcript::default())),
        });
        let verify = Verifier {
            mac: hmac::Key::new(hmac::HMAC_SHA512, &auth_key),
            algorithms: provider.signature_verification_algorithms,
            proof: transcript.clone(),
        };
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_error)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verify))
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config.alpn_protocols = self.alpn.clone();
        let config = Arc::new(config);

        // Serialize the exact rustls ClientHello twice with the same per-connection inputs.
        // REALITY authenticates its handshake bytes with the SessionID field cleared.
        let mut template = Vec::new();
        scoped(&mut hello, || -> Result<()> {
            let mut probe =
                ClientConnection::new(config.clone(), name.clone()).map_err(tls_error)?;
            drain_hello(&mut probe, &mut template)?;
            Ok(())
        })?;
        let message = hello_message(&template)?;
        if message.get(RANDOM) != Some(random.as_slice()) || message.get(SID) != Some(&[0; 32]) {
            return Err(tls_error("unexpected ClientHello random fields"));
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(tls_error)?
            .as_secs();
        let timestamp = u32::try_from(timestamp).map_err(tls_error)?;
        hello.sid = seal_sid(&auth_key, &random, timestamp, self.short_id, message)?;
        let start = 5 + SID.start;
        template[start..start + 32].copy_from_slice(&hello.sid);

        if let Some(proof) = transcript {
            proof.transcript.lock().unwrap().client = hello_message(&template)?.to_vec();
            io.stream = Box::new(proof::Capture {
                stream: io.stream,
                transcript: proof.transcript,
                done: false,
            });
        }
        let connector = TlsConnector::from(config);
        let mut written = Vec::new();
        let mut drained = Ok(());
        hello.kem = kem;
        let mut connection = scoped(&mut hello, || {
            connector.connect_with(name, io, |client| {
                drained = drain_hello(client, &mut written);
            })
        });
        drained?;
        if template != written {
            return Err(tls_error(
                "ClientHello changed between serialization and handshake",
            ));
        }
        // rustls already committed the authenticated ClientHello to its transcript.
        let io = connection
            .get_mut()
            .ok_or_else(|| tls_error("ClientHello setup failed"))?;
        io.write_all(&written).await.map_err(handshake_error)?;
        io.flush().await.map_err(handshake_error)?;
        connection
            .await
            .map(ClientStream::rustls)
            .map_err(handshake_error)
    }
}

fn handshake_error(error: io::Error) -> CoreError {
    if matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    ) {
        CoreError::Io(io::Error::new(error.kind(), tls_error(error)))
    } else {
        tls_error(error)
    }
}

fn tls_error(error: impl std::fmt::Display) -> CoreError {
    CoreError::Tls(format!("REALITY: {error}"))
}

pub(super) fn drain_hello(client: &mut ClientConnection, wire: &mut Vec<u8>) -> io::Result<()> {
    while client.wants_write() {
        client.write_tls(wire)?;
    }
    Ok(())
}

pub(super) fn hello_message(wire: &[u8]) -> Result<&[u8]> {
    let message = wire
        .get(5..)
        .filter(|message| message.len() >= SID.end)
        .ok_or_else(|| tls_error("truncated ClientHello"))?;
    let record_len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
    let body_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if wire[0] != 0x16
        || record_len != message.len()
        || message[0] != 1
        || body_len != message.len() - 4
        || message[38] != 32
    {
        return Err(tls_error("unexpected ClientHello layout"));
    }
    Ok(message)
}

fn auth_key(secret: &X25519Secret, peer: &[u8; 32], random: &[u8; 32]) -> Result<[u8; 32]> {
    let shared = secret.agree(peer).map_err(tls_error)?;
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(&random[..20]), shared.secret_bytes())
        .expand(b"REALITY", &mut key)
        .map_err(tls_error)?;
    Ok(key)
}

fn sid_cipher(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("AES-256 key"))
}

fn sid_nonce(random: &[u8; 32]) -> Nonce {
    Nonce::assume_unique_for_key(random[20..].try_into().expect("12-byte nonce"))
}

fn seal_sid(
    key: &[u8; 32],
    random: &[u8; 32],
    timestamp: u32,
    short_id: [u8; 8],
    message: &[u8],
) -> Result<[u8; 32]> {
    let mut sid = [0; 32];
    sid[..3].copy_from_slice(&[1, 8, 24]);
    sid[4..8].copy_from_slice(&timestamp.to_be_bytes());
    sid[8..16].copy_from_slice(&short_id);
    let tag = sid_cipher(key)
        .seal_in_place_separate_tag(sid_nonce(random), Aad::from(message), &mut sid[..16])
        .map_err(|_| tls_error("SessionID encryption failed"))?;
    sid[16..].copy_from_slice(tag.as_ref());
    Ok(sid)
}

// REALITY must use the same ephemeral client key for its authentication and
// its TLS key exchange. ring's public agreement interface consumes each key.
// Recreate its key from per-connection OS entropy for those two operations.
#[derive(Clone)]
struct X25519Secret {
    seed: [u8; 32],
    public: [u8; 32],
}

impl X25519Secret {
    fn new(seed: [u8; 32]) -> Result<Self> {
        let public = Self::key(&seed)
            .map_err(tls_error)?
            .compute_public_key()
            .map_err(|_| tls_error("X25519 public key generation failed"))?;
        Ok(Self {
            seed,
            public: public.as_ref().try_into().expect("X25519 share size"),
        })
    }

    #[allow(deprecated)]
    fn key(seed: &[u8; 32]) -> std::result::Result<agreement::EphemeralPrivateKey, Error> {
        let entropy = ring::test::rand::FixedSliceRandom { bytes: seed };
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &entropy)
            .map_err(|_| Error::FailedToGetRandomBytes)
    }

    fn agree(&self, peer: &[u8]) -> std::result::Result<SharedSecret, Error> {
        agreement::agree_ephemeral(
            Self::key(&self.seed)?,
            &agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
            |secret| SharedSecret::from(secret),
        )
        .map_err(|_| Error::General("invalid REALITY X25519 peer key".into()))
    }
}

pub(super) struct HelloInputs {
    secret: X25519Secret,
    kem_public: Arc<[u8]>,
    kem: Option<Box<dyn ActiveKeyExchange>>,
    random: [u8; 32],
    pub(super) sid: [u8; 32],
    order: [u8; 2],
    step: usize,
}

impl HelloInputs {
    #[cfg(feature = "proto-shadowtls")]
    pub(super) fn plain(provider: &mut rustls::crypto::CryptoProvider) -> Result<Self> {
        let mut entropy = [0; 66];
        SystemRandom::new()
            .fill(&mut entropy)
            .map_err(|_| io::Error::other("TLS entropy unavailable"))?;
        provider.kx_groups = vec![&PlainX25519Provider];
        provider.secure_random = &HelloProvider;
        Ok(Self {
            secret: X25519Secret::new(entropy[..32].try_into().unwrap())?,
            kem_public: Arc::from([]),
            kem: None,
            random: entropy[32..64].try_into().unwrap(),
            sid: [0; 32],
            order: entropy[64..].try_into().unwrap(),
            step: 0,
        })
    }
}

thread_local! {
    static INPUTS: RefCell<Option<HelloInputs>> = const { RefCell::new(None) };
}

pub(super) fn scoped<T>(inputs: &mut HelloInputs, run: impl FnOnce() -> T) -> T {
    struct Reset(Option<HelloInputs>);
    impl Drop for Reset {
        fn drop(&mut self) {
            INPUTS.with(|slot| slot.replace(self.0.take()));
        }
    }
    // Both rustls constructors are synchronous. The inputs never cross an await.
    let local = HelloInputs {
        secret: inputs.secret.clone(),
        kem_public: inputs.kem_public.clone(),
        kem: inputs.kem.take(),
        ..*inputs
    };
    let _reset = Reset(INPUTS.with(|slot| slot.replace(Some(local))));
    run()
}

#[derive(Debug)]
struct PlainX25519Provider;

impl SupportedKxGroup for PlainX25519Provider {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, Error> {
        INPUTS.with(|slot| {
            let mut slot = slot.borrow_mut();
            let hello = slot
                .as_mut()
                .filter(|input| input.step == 3)
                .ok_or(Error::FailedToGetRandomBytes)?;
            let public = hello.secret.public;
            Ok(Box::new(PlainExchange {
                secret: hello.secret.clone(),
                public,
            }) as Box<dyn ActiveKeyExchange>)
        })
    }
}

struct PlainExchange {
    secret: X25519Secret,
    public: [u8; 32],
}

impl ActiveKeyExchange for PlainExchange {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> std::result::Result<SharedSecret, Error> {
        self.secret.agree(peer)
    }
}

#[derive(Debug)]
struct HelloProvider;

impl SecureRandom for HelloProvider {
    fn fill(&self, bytes: &mut [u8]) -> std::result::Result<(), GetRandomFailed> {
        INPUTS.with(|slot| {
            let mut slot = slot.borrow_mut();
            let inputs = slot.as_mut().ok_or(GetRandomFailed)?;
            let value: &[u8] = match (inputs.step, bytes.len()) {
                (0, 32) => &inputs.sid,
                (1, 2) => &inputs.order,
                (2, 32) => &inputs.random,
                _ => return Err(GetRandomFailed),
            };
            bytes.copy_from_slice(value);
            inputs.step += 1;
            Ok(())
        })
    }
}

impl SupportedKxGroup for HelloProvider {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, Error> {
        INPUTS.with(|slot| {
            let mut slot = slot.borrow_mut();
            let hello = slot
                .as_mut()
                .filter(|input| input.step == 3)
                .ok_or(Error::FailedToGetRandomBytes)?;
            // rustls emits the hybrid share first, followed by its X25519 component.
            let public = hello.secret.public;
            let mut hybrid_public = Vec::with_capacity(hello.kem_public.len() + 32);
            hybrid_public.extend_from_slice(&hello.kem_public);
            hybrid_public.extend_from_slice(&public);
            Ok(Box::new(Exchange {
                secret: hello.secret.clone(),
                public,
                hybrid_public,
                kem: hello.kem.take(),
            }) as Box<dyn ActiveKeyExchange>)
        })
    }
}

struct Exchange {
    secret: X25519Secret,
    public: [u8; 32],
    hybrid_public: Vec<u8>,
    kem: Option<Box<dyn ActiveKeyExchange>>,
}

impl ActiveKeyExchange for Exchange {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn pub_key(&self) -> &[u8] {
        &self.hybrid_public
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> std::result::Result<SharedSecret, Error> {
        let (ciphertext, peer) = peer
            .split_at_checked(MLKEM_CIPHERTEXT_LEN)
            .ok_or_else(|| Error::General("invalid REALITY hybrid peer share".into()))?;
        let classical = self.x25519(peer)?;
        let kem = self.kem.ok_or(Error::FailedToGetRandomBytes)?;
        let quantum = kem.complete(ciphertext)?;
        let mut combined = [0; 64];
        combined[..32].copy_from_slice(quantum.secret_bytes());
        combined[32..].copy_from_slice(classical.secret_bytes());
        Ok(SharedSecret::from(combined.as_slice()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.public))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer: &[u8],
    ) -> std::result::Result<SharedSecret, Error> {
        self.x25519(peer)
    }
}

impl Exchange {
    fn x25519(&self, peer: &[u8]) -> std::result::Result<SharedSecret, Error> {
        self.secret.agree(peer)
    }
}

struct Verifier {
    mac: hmac::Key,
    algorithms: WebPkiSupportedAlgorithms,
    proof: Option<proof::Verification>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        let cert_error = || Error::InvalidCertificate(rustls::CertificateError::BadSignature);
        let spki = ParsedCertificate::try_from(cert)?.subject_public_key_info();
        let public_key = spki
            .as_ref()
            .strip_prefix(ED25519_SPKI_PREFIX)
            .filter(|key| key.len() == 32)
            .ok_or_else(cert_error)?;
        let mut raw = cert.as_ref();
        let mut body = der_field(&mut raw, 0x30)
            .filter(|_| raw.is_empty())
            .ok_or_else(cert_error)?;
        let cert_body = der_field(&mut body, 0x30).ok_or_else(cert_error)?;
        if der_field(&mut body, 0x30) != Some(ED25519_ALGORITHM) {
            return Err(cert_error());
        }
        let signature = der_field(&mut body, 0x03)
            .and_then(|sig| sig.strip_prefix(&[0]))
            .filter(|_| body.is_empty())
            .ok_or_else(cert_error)?;
        hmac::verify(&self.mac, public_key, signature).map_err(|_| cert_error())?;
        if let Some(proof) = &self.proof {
            proof
                .transcript
                .lock()
                .unwrap()
                .verify(&proof.key, &self.mac, public_key, cert_body)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        Err(Error::General("REALITY requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn der_field<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let input_tag = *input.first()?;
    let first_len = *input.get(1)?;
    if input_tag != tag {
        return None;
    }
    let mut rest = input.get(2..)?;
    let len = if first_len < 128 {
        usize::from(first_len)
    } else {
        let count = usize::from(first_len & 0x7f);
        if !(1..=3).contains(&count) {
            return None;
        }
        let (bytes, tail) = rest.split_at_checked(count)?;
        rest = tail;
        let length = bytes
            .iter()
            .fold(0usize, |len, &byte| (len << 8) | usize::from(byte));
        if bytes[0] == 0 || length < 128 {
            return None;
        }
        length
    };
    let (value, tail) = rest.split_at_checked(len)?;
    *input = tail;
    Some(value)
}

#[cfg(all(test, feature = "full"))]
mod tests;
