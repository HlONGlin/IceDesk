use std::{
    io::{self, Read as _},
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};

use ring::{
    aead::{
        Aad, Algorithm as AeadAlgorithm, LessSafeKey, Nonce as AeadNonce, UnboundKey, AES_128_GCM,
        AES_256_GCM, CHACHA20_POLY1305,
    },
    digest,
    hkdf::{self, KeyType},
    hmac,
};
use rustls::{
    client::danger::ServerCertVerifier,
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{CertificateDer, ServerName, UnixTime},
    ProtocolVersion, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::{CoreError, Result};

use super::{Fingerprint, TlsIo};

pub(super) mod hello;

const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPLICATION_DATA: u8 = 23;

const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;
const HS_COMPRESSED_CERTIFICATE: u8 = 25;
const HS_MESSAGE_HASH: u8 = 254;

const MAX_TLS_PLAINTEXT: usize = 16_384;
const MAX_TLS_CIPHERTEXT: usize = 16_384 + 256;
const MAX_HANDSHAKE_SIZE: usize = 128 * 1024;
const AEAD_TAG_LEN: usize = 16;

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

const CHANGE_CIPHER_SPEC_RECORD: [u8; 6] = [RECORD_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];

#[derive(Clone, Copy)]
enum Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Suite {
    fn from_u16(id: u16) -> Result<Self> {
        match id {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(CoreError::Tls(format!(
                "unsupported TLS 1.3 cipher suite 0x{other:04x}"
            ))),
        }
    }

    fn aead(self) -> &'static AeadAlgorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => &digest::SHA256,
            Self::Aes256GcmSha384 => &digest::SHA384,
        }
    }

    fn hkdf_alg(self) -> hkdf::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hkdf::HKDF_SHA256,
            Self::Aes256GcmSha384 => hkdf::HKDF_SHA384,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
        }
    }

    fn hash_len(self) -> usize {
        self.digest_alg().output_len()
    }
}

struct ExactLen(usize);

impl KeyType for ExactLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(
    suite: Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let prk = hkdf::Prk::new_less_safe(suite.hkdf_alg(), secret);
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let mut out = vec![0u8; out_len];
    prk.expand(&[&info], ExactLen(out_len))
        .expect("valid HKDF-Expand-Label length")
        .fill(&mut out)
        .expect("HKDF fill");
    out
}

fn hkdf_extract(suite: Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(suite.hmac_alg(), salt);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

fn transcript_hash(suite: Suite, data: &[u8]) -> Vec<u8> {
    digest::digest(suite.digest_alg(), data).as_ref().to_vec()
}

fn derive_secret(suite: Suite, secret: &[u8], label: &[u8], transcript: &[u8]) -> Vec<u8> {
    let hash = transcript_hash(suite, transcript);
    hkdf_expand_label(suite, secret, label, &hash, suite.hash_len())
}

struct TrafficCipher {
    suite: Suite,
    secret: Vec<u8>,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn from_secret(suite: Suite, secret: Vec<u8>) -> Self {
        let key_bytes = hkdf_expand_label(suite, &secret, b"key", b"", suite.key_len());
        let iv_bytes = hkdf_expand_label(suite, &secret, b"iv", b"", 12);
        let key = LessSafeKey::new(
            UnboundKey::new(suite.aead(), &key_bytes).expect("valid TLS 1.3 AEAD key"),
        );
        let iv: [u8; 12] = iv_bytes.try_into().expect("12-byte TLS 1.3 IV");
        Self {
            suite,
            secret,
            key,
            iv,
            seq: 0,
        }
    }

    fn update_key(&mut self) {
        let next = hkdf_expand_label(
            self.suite,
            &self.secret,
            b"traffic upd",
            b"",
            self.suite.hash_len(),
        );
        *self = Self::from_secret(self.suite, next);
    }

    fn next_nonce(&mut self) -> io::Result<AeadNonce> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("TLS 1.3 sequence number exhausted"))?;
        let mut nonce = self.iv;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        Ok(AeadNonce::assume_unique_for_key(nonce))
    }

    fn seal_record(&mut self, content_type: u8, plaintext: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let ciphertext_len = plaintext.len() + 1 + AEAD_TAG_LEN;
        let header = [
            RECORD_APPLICATION_DATA,
            0x03,
            0x03,
            (ciphertext_len >> 8) as u8,
            ciphertext_len as u8,
        ];
        out.reserve(5 + ciphertext_len);
        out.extend_from_slice(&header);
        let body_start = out.len();
        out.extend_from_slice(plaintext);
        out.push(content_type);
        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(header), &mut out[body_start..])
            .map_err(|_| io::Error::other("TLS 1.3 record encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn open_record<'a>(&mut self, header: [u8; 5], body: &'a mut [u8]) -> io::Result<(u8, &'a [u8])> {
        if body.len() < AEAD_TAG_LEN + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 record too short",
            ));
        }
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(header), body)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 record decryption failed",
                )
            })?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 record missing inner content type",
            ));
        }
        let content_type = plain[end - 1];
        Ok((content_type, &plain[..end - 1]))
    }
}

pub(super) struct UtlsConnector {
    fingerprint: Fingerprint,
    alpn: Vec<Vec<u8>>,
    verifier: Arc<dyn ServerCertVerifier>,
    algorithms: WebPkiSupportedAlgorithms,
}

pub(super) enum HandshakeFailure {
    FallbackTls12,
    Error(CoreError),
}

impl From<CoreError> for HandshakeFailure {
    fn from(error: CoreError) -> Self {
        Self::Error(error)
    }
}

impl From<io::Error> for HandshakeFailure {
    fn from(error: io::Error) -> Self {
        Self::Error(CoreError::Tls(error.to_string()))
    }
}

impl UtlsConnector {
    pub(super) fn new(
        fingerprint: Fingerprint,
        alpn: Vec<Vec<u8>>,
        verifier: Arc<dyn ServerCertVerifier>,
        algorithms: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self {
            fingerprint,
            alpn,
            verifier,
            algorithms,
        }
    }

    pub(super) async fn connect(
        &self,
        server_name: ServerName<'static>,
        mut io: TlsIo,
    ) -> std::result::Result<UtlsStream<TlsIo>, HandshakeFailure> {
        let profile = hello::Profile::from_fingerprint(self.fingerprint);
        let mut ch = hello::build_client_hello(profile, &server_name, &self.alpn)?;
        write_plaintext_record(&mut io, RECORD_HANDSHAKE, 0x01, &ch.message).await?;
        io.flush().await?;

        let mut transcript = ch.message.clone();
        let mut sent_ccs = false;
        let mut hrr_seen = false;

        let (suite, server_group, server_pub_key) = loop {
            let (kind, body) = read_plaintext_handshake(&mut io).await?;
            if kind != HS_SERVER_HELLO {
                return Err(CoreError::Tls(format!(
                    "expected TLS ServerHello, got handshake message {kind}"
                ))
                .into());
            }
            let parsed = parse_server_hello(&body)?;
            if parsed.selected_version != Some(0x0304) {
                return Err(HandshakeFailure::FallbackTls12);
            }
            let suite = Suite::from_u16(parsed.cipher_suite)?;
            if parsed.random == HRR_RANDOM {
                if hrr_seen {
                    return Err(CoreError::Tls("received duplicate HelloRetryRequest".into()).into());
                }
                hrr_seen = true;
                let ch1_hash = transcript_hash(suite, &transcript);
                transcript.clear();
                transcript.push(HS_MESSAGE_HASH);
                transcript.extend_from_slice(&(ch1_hash.len() as u32).to_be_bytes()[1..]);
                transcript.extend_from_slice(&ch1_hash);
                transcript.extend_from_slice(&encode_hs_header(HS_SERVER_HELLO, &body));

                hello::rebuild_client_hello_for_hrr(
                    &mut ch,
                    &server_name,
                    &self.alpn,
                    parsed.hrr_group,
                    parsed.cookie.as_deref(),
                )?;
                io.write_all(&CHANGE_CIPHER_SPEC_RECORD).await?;
                sent_ccs = true;
                write_plaintext_record(&mut io, RECORD_HANDSHAKE, 0x03, &ch.message).await?;
                io.flush().await?;
                transcript.extend_from_slice(&ch.message);
                continue;
            }
            transcript.extend_from_slice(&encode_hs_header(HS_SERVER_HELLO, &body));
            let (group, pub_key) = parsed
                .key_share
                .ok_or_else(|| CoreError::Tls("TLS 1.3 ServerHello missing key_share".into()))?;
            break (suite, group, pub_key);
        };

        let kex = ch
            .key_exchanges
            .into_iter()
            .find(|(group, _)| *group == server_group)
            .map(|(_, kex)| kex)
            .ok_or_else(|| {
                CoreError::Tls(format!(
                    "server selected unoffered TLS 1.3 group 0x{server_group:04x}"
                ))
            })?;
        let shared = kex
            .complete(&server_pub_key)
            .map_err(|err| CoreError::Tls(err.to_string()))?;

        // TLS 1.3 Key Schedule (RFC 8446 §7.1)
        let zeros = vec![0u8; suite.hash_len()];
        let early_secret = hkdf_extract(suite, &zeros, &zeros);
        let derived_hs = derive_secret(suite, &early_secret, b"derived", b"");
        let handshake_secret = hkdf_extract(suite, &derived_hs, shared.secret_bytes());
        let client_hs_secret = derive_secret(suite, &handshake_secret, b"c hs traffic", &transcript);
        let server_hs_secret = derive_secret(suite, &handshake_secret, b"s hs traffic", &transcript);
        let mut client_hs = TrafficCipher::from_secret(suite, client_hs_secret.clone());
        let mut server_hs = TrafficCipher::from_secret(suite, server_hs_secret.clone());

        let derived_master = derive_secret(suite, &handshake_secret, b"derived", b"");
        let master_secret = hkdf_extract(suite, &derived_master, &zeros);

        // Read encrypted server handshake flight: EncryptedExtensions, Certificate / CompressedCertificate,
        // CertificateVerify, Finished.
        let mut hs_reader = EncryptedHandshakeReader::new();
        let (ee_kind, ee_body) = hs_reader.next_message(&mut io, &mut server_hs).await?;
        if ee_kind != HS_ENCRYPTED_EXTENSIONS {
            return Err(CoreError::Tls(format!(
                "expected EncryptedExtensions, got handshake message {ee_kind}"
            ))
            .into());
        }
        let alpn = parse_encrypted_extensions(&ee_body)?;
        transcript.extend_from_slice(&encode_hs_header(ee_kind, &ee_body));

        let (mut next_kind, mut next_body) = hs_reader.next_message(&mut io, &mut server_hs).await?;
        // Skip optional CertificateRequest (13) only if server sent one — wait: mTLS falls back to rustls,
        // so if a server unexpectedly requests a client cert we fail clearly.
        let (certs, ocsp) = match next_kind {
            HS_CERTIFICATE => {
                transcript.extend_from_slice(&encode_hs_header(next_kind, &next_body));
                parse_certificate_message(&next_body)?
            }
            HS_COMPRESSED_CERTIFICATE => {
                transcript.extend_from_slice(&encode_hs_header(next_kind, &next_body));
                let decompressed = decompress_certificate(&next_body)?;
                parse_certificate_message(&decompressed)?
            }
            other => {
                return Err(CoreError::Tls(format!(
                    "expected Certificate, got handshake message {other}"
                ))
                .into());
            }
        };
        if certs.is_empty() {
            return Err(CoreError::Tls("server sent empty certificate chain".into()).into());
        }
        let now = UnixTime::since_unix_epoch(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        );
        self.verifier
            .verify_server_cert(&certs[0], &certs[1..], &server_name, &ocsp, now)
            .map_err(|err| CoreError::Tls(err.to_string()))?;

        (next_kind, next_body) = hs_reader.next_message(&mut io, &mut server_hs).await?;
        if next_kind != HS_CERTIFICATE_VERIFY {
            return Err(CoreError::Tls(format!(
                "expected CertificateVerify, got handshake message {next_kind}"
            ))
            .into());
        }
        let (scheme, sig) = parse_certificate_verify(&next_body)?;
        let cert_transcript_hash = transcript_hash(suite, &transcript);
        let mut verify_content = Vec::with_capacity(64 + 34 + cert_transcript_hash.len());
        verify_content.extend_from_slice(&[0x20; 64]);
        verify_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        verify_content.extend_from_slice(&cert_transcript_hash);
        verify_tls13_cert_signature(&self.algorithms, &certs[0], scheme, &verify_content, &sig)?;
        transcript.extend_from_slice(&encode_hs_header(next_kind, &next_body));

        (next_kind, next_body) = hs_reader.next_message(&mut io, &mut server_hs).await?;
        if next_kind != HS_FINISHED {
            return Err(CoreError::Tls(format!(
                "expected server Finished, got handshake message {next_kind}"
            ))
            .into());
        }
        let server_fin_key = hkdf_expand_label(
            suite,
            &server_hs_secret,
            b"finished",
            b"",
            suite.hash_len(),
        );
        let server_expected_hash = transcript_hash(suite, &transcript);
        hmac::verify(
            &hmac::Key::new(suite.hmac_alg(), &server_fin_key),
            &server_expected_hash,
            &next_body,
        )
        .map_err(|_| CoreError::Tls("server Finished verify_data mismatch".into()))?;
        transcript.extend_from_slice(&encode_hs_header(next_kind, &next_body));

        // Derive Application Traffic Secrets from transcript through Server Finished.
        let client_app_secret = derive_secret(suite, &master_secret, b"c ap traffic", &transcript);
        let server_app_secret = derive_secret(suite, &master_secret, b"s ap traffic", &transcript);
        let client_app = TrafficCipher::from_secret(suite, client_app_secret);
        let server_app = TrafficCipher::from_secret(suite, server_app_secret);

        // Send middlebox ChangeCipherSpec (if not already sent during HRR) + Client Finished.
        let client_fin_key = hkdf_expand_label(
            suite,
            &client_hs_secret,
            b"finished",
            b"",
            suite.hash_len(),
        );
        let client_fin_hash = transcript_hash(suite, &transcript);
        let client_verify_data = hmac::sign(
            &hmac::Key::new(suite.hmac_alg(), &client_fin_key),
            &client_fin_hash,
        );
        let client_finished_msg = encode_hs_header(HS_FINISHED, client_verify_data.as_ref());

        let mut flight = Vec::with_capacity(6 + 5 + client_finished_msg.len() + 1 + AEAD_TAG_LEN);
        if !sent_ccs {
            flight.extend_from_slice(&CHANGE_CIPHER_SPEC_RECORD);
        }
        client_hs.seal_record(RECORD_HANDSHAKE, &client_finished_msg, &mut flight)?;
        io.write_all(&flight).await?;
        io.flush().await?;

        Ok(UtlsStream {
            io,
            alpn,
            read_cipher: server_app,
            write_cipher: client_app,
            wire_header: [0u8; 5],
            wire_header_pos: 0,
            wire_body: Vec::with_capacity(MAX_TLS_CIPHERTEXT),
            wire_body_len: 0,
            wire_body_pos: 0,
            plaintext: Vec::new(),
            plaintext_pos: 0,
            post_hs_buf: Vec::new(),
            write_buf: Vec::new(),
            write_pos: 0,
            eof: false,
            close_notify_queued: false,
        })
    }
}

pub(in crate::outbound) struct UtlsStream<IO> {
    io: IO,
    #[allow(dead_code)]
    alpn: Option<Vec<u8>>,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    wire_header: [u8; 5],
    wire_header_pos: usize,
    wire_body: Vec<u8>,
    wire_body_len: usize,
    wire_body_pos: usize,
    plaintext: Vec<u8>,
    plaintext_pos: usize,
    post_hs_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    eof: bool,
    close_notify_queued: bool,
}

impl<IO> UtlsStream<IO> {
    #[allow(dead_code)]
    pub(super) fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    #[allow(dead_code)]
    pub(super) fn protocol_version(&self) -> Option<ProtocolVersion> {
        Some(ProtocolVersion::TLSv1_3)
    }

    #[allow(dead_code)]
    pub(super) fn io_mut(&mut self) -> &mut IO {
        &mut self.io
    }

    #[allow(dead_code)]
    pub(super) fn has_buffered_read_data(&self) -> bool {
        self.plaintext_pos < self.plaintext.len()
            || self.wire_header_pos != 0
            || self.wire_body_pos != 0
    }

    fn flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            let written = ready!(Pin::new(&mut self.io)
                .poll_write(cx, &self.write_buf[self.write_pos..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += written;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn handle_post_handshake(&mut self, data: &[u8]) -> io::Result<()> {
        self.post_hs_buf.extend_from_slice(data);
        loop {
            if self.post_hs_buf.len() < 4 {
                return Ok(());
            }
            let kind = self.post_hs_buf[0];
            let len = u32::from_be_bytes([
                0,
                self.post_hs_buf[1],
                self.post_hs_buf[2],
                self.post_hs_buf[3],
            ]) as usize;
            if len > MAX_HANDSHAKE_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "post-handshake TLS message too large",
                ));
            }
            if self.post_hs_buf.len() < 4 + len {
                return Ok(());
            }
            let body: Vec<u8> = self.post_hs_buf.drain(..4 + len).skip(4).collect();
            match kind {
                HS_NEW_SESSION_TICKET => {}
                HS_KEY_UPDATE => {
                    if body.len() != 1 || body[0] > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid TLS 1.3 KeyUpdate",
                        ));
                    }
                    self.read_cipher.update_key();
                    if body[0] == 1 {
                        let reply = encode_hs_header(HS_KEY_UPDATE, &[0]);
                        self.write_cipher
                            .seal_record(RECORD_HANDSHAKE, &reply, &mut self.write_buf)?;
                        self.write_cipher.update_key();
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected post-handshake TLS message {kind}"),
                    ));
                }
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for UtlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.plaintext_pos < this.plaintext.len() {
                let avail = &this.plaintext[this.plaintext_pos..];
                let n = avail.len().min(output.remaining());
                output.put_slice(&avail[..n]);
                this.plaintext_pos += n;
                if this.plaintext_pos == this.plaintext.len() {
                    this.plaintext.clear();
                    this.plaintext_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // Flush any queued KeyUpdate response before blocking on read.
            if this.write_pos < this.write_buf.len() {
                let _ = this.flush_write_buf(cx)?;
            }

            while this.wire_header_pos < 5 {
                let mut part = ReadBuf::new(&mut this.wire_header[this.wire_header_pos..]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut part))?;
                let read = part.filled().len();
                if read == 0 {
                    if this.wire_header_pos == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.wire_header_pos += read;
            }

            let rec_type = this.wire_header[0];
            let rec_len = u16::from_be_bytes([this.wire_header[3], this.wire_header[4]]) as usize;
            if rec_len > MAX_TLS_CIPHERTEXT {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 record exceeds maximum ciphertext size",
                )));
            }
            if this.wire_body_len != rec_len || this.wire_body.len() < rec_len {
                this.wire_body.resize(rec_len, 0);
                this.wire_body_len = rec_len;
            }
            while this.wire_body_pos < rec_len {
                let mut part = ReadBuf::new(&mut this.wire_body[this.wire_body_pos..rec_len]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut part))?;
                let read = part.filled().len();
                if read == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.wire_body_pos += read;
            }

            let header = this.wire_header;
            this.wire_header_pos = 0;
            this.wire_body_pos = 0;

            match rec_type {
                RECORD_CHANGE_CIPHER_SPEC => continue,
                RECORD_ALERT => {
                    if rec_len >= 2 && this.wire_body[1] == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let desc = if rec_len >= 2 { this.wire_body[1] } else { 0 };
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("TLS plaintext alert {desc}"),
                    )));
                }
                RECORD_APPLICATION_DATA => {
                    let (inner_type, plain) = this
                        .read_cipher
                        .open_record(header, &mut this.wire_body[..rec_len])?;
                    match inner_type {
                        RECORD_APPLICATION_DATA => {
                            if !plain.is_empty() {
                                let n = plain.len().min(output.remaining());
                                output.put_slice(&plain[..n]);
                                if n < plain.len() {
                                    this.plaintext.clear();
                                    this.plaintext.extend_from_slice(&plain[n..]);
                                    this.plaintext_pos = 0;
                                }
                                return Poll::Ready(Ok(()));
                            }
                        }
                        RECORD_HANDSHAKE => {
                            let msg = plain.to_vec();
                            this.handle_post_handshake(&msg)?;
                        }
                        RECORD_ALERT => {
                            if plain.len() >= 2 && plain[1] == 0 {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            let desc = if plain.len() >= 2 { plain[1] } else { 0 };
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                format!("TLS alert {desc}"),
                            )));
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected TLS 1.3 inner content type {other}"),
                            )));
                        }
                    }
                }
                other => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS record type {other}"),
                    )));
                }
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for UtlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.flush_write_buf(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = input.len().min(MAX_TLS_PLAINTEXT);
        this.write_cipher
            .seal_record(RECORD_APPLICATION_DATA, &input[..chunk], &mut this.write_buf)?;
        match this.flush_write_buf(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(chunk)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.flush_write_buf(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_notify_queued {
            ready!(this.flush_write_buf(cx))?;
            this.close_notify_queued = true;
            this.write_cipher
                .seal_record(RECORD_ALERT, &[0x01, 0x00], &mut this.write_buf)?;
        }
        match ready!(this.flush_write_buf(cx)) {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::NotConnected
                ) =>
            {
                this.write_buf.clear();
                this.write_pos = 0;
            }
            Err(err) => return Poll::Ready(Err(err)),
        }
        let _ = ready!(Pin::new(&mut this.io).poll_flush(cx));
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

fn encode_hs_header(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

async fn write_plaintext_record(
    io: &mut (impl AsyncWrite + Unpin),
    rec_type: u8,
    minor_version: u8,
    payload: &[u8],
) -> io::Result<()> {
    for chunk in payload.chunks(MAX_TLS_PLAINTEXT) {
        let header = [
            rec_type,
            0x03,
            minor_version,
            (chunk.len() >> 8) as u8,
            chunk.len() as u8,
        ];
        io.write_all(&header).await?;
        io.write_all(chunk).await?;
    }
    Ok(())
}

async fn read_raw_record(io: &mut (impl AsyncRead + Unpin)) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    io.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_TLS_CIPHERTEXT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS handshake record too large",
        ));
    }
    let mut body = vec![0u8; len];
    io.read_exact(&mut body).await?;
    Ok((header, body))
}

async fn read_plaintext_handshake(io: &mut (impl AsyncRead + Unpin)) -> Result<(u8, Vec<u8>)> {
    let mut buf = Vec::new();
    loop {
        if buf.len() >= 4 {
            let kind = buf[0];
            let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
            if len > MAX_HANDSHAKE_SIZE {
                return Err(CoreError::Tls("TLS ServerHello too large".into()));
            }
            if buf.len() >= 4 + len {
                return Ok((kind, buf[4..4 + len].to_vec()));
            }
        }
        let (header, body) = read_raw_record(io)
            .await
            .map_err(|err| CoreError::Tls(err.to_string()))?;
        match header[0] {
            RECORD_CHANGE_CIPHER_SPEC => continue,
            RECORD_HANDSHAKE => buf.extend_from_slice(&body),
            RECORD_ALERT => {
                let desc = body.get(1).copied().unwrap_or(0);
                return Err(CoreError::Tls(format!(
                    "TLS alert {desc} during ServerHello"
                )));
            }
            other => {
                return Err(CoreError::Tls(format!(
                    "unexpected TLS record type {other} during ServerHello"
                )));
            }
        }
    }
}

struct EncryptedHandshakeReader {
    buf: Vec<u8>,
}

impl EncryptedHandshakeReader {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    async fn next_message(
        &mut self,
        io: &mut (impl AsyncRead + Unpin),
        cipher: &mut TrafficCipher,
    ) -> Result<(u8, Vec<u8>)> {
        loop {
            if self.buf.len() >= 4 {
                let kind = self.buf[0];
                let len = u32::from_be_bytes([0, self.buf[1], self.buf[2], self.buf[3]]) as usize;
                if len > MAX_HANDSHAKE_SIZE {
                    return Err(CoreError::Tls("TLS encrypted handshake message too large".into()));
                }
                if self.buf.len() >= 4 + len {
                    let body: Vec<u8> = self.buf.drain(..4 + len).skip(4).collect();
                    return Ok((kind, body));
                }
            }
            let (header, mut body) = read_raw_record(io)
                .await
                .map_err(|err| CoreError::Tls(err.to_string()))?;
            match header[0] {
                RECORD_CHANGE_CIPHER_SPEC => continue,
                RECORD_ALERT => {
                    let desc = body.get(1).copied().unwrap_or(0);
                    return Err(CoreError::Tls(format!(
                        "TLS plaintext alert {desc} during handshake"
                    )));
                }
                RECORD_APPLICATION_DATA => {
                    let (inner_type, plain) = cipher
                        .open_record(header, &mut body)
                        .map_err(|err| CoreError::Tls(err.to_string()))?;
                    match inner_type {
                        RECORD_HANDSHAKE => self.buf.extend_from_slice(plain),
                        RECORD_ALERT => {
                            let desc = plain.get(1).copied().unwrap_or(0);
                            return Err(CoreError::Tls(format!(
                                "TLS encrypted alert {desc} during handshake"
                            )));
                        }
                        other => {
                            return Err(CoreError::Tls(format!(
                                "unexpected inner record type {other} during handshake"
                            )));
                        }
                    }
                }
                other => {
                    return Err(CoreError::Tls(format!(
                        "unexpected record type {other} during encrypted handshake"
                    )));
                }
            }
        }
    }
}

struct ParsedServerHello {
    random: [u8; 32],
    cipher_suite: u16,
    selected_version: Option<u16>,
    key_share: Option<(u16, Vec<u8>)>,
    hrr_group: Option<u16>,
    cookie: Option<Vec<u8>>,
}

fn parse_server_hello(body: &[u8]) -> Result<ParsedServerHello> {
    if body.len() < 38 {
        return Err(CoreError::Tls("truncated TLS ServerHello".into()));
    }
    let random: [u8; 32] = body[2..34].try_into().unwrap();
    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if body.len() < pos + 3 {
        return Err(CoreError::Tls("truncated TLS ServerHello cipher".into()));
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3; // skip cipher_suite + compression_method
    let mut selected_version = None;
    let mut key_share = None;
    let mut hrr_group = None;
    let mut cookie = None;
    if pos + 2 <= body.len() {
        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if body.len() < pos + ext_len {
            return Err(CoreError::Tls("truncated ServerHello extensions".into()));
        }
        let mut cur = &body[pos..pos + ext_len];
        while cur.len() >= 4 {
            let kind = u16::from_be_bytes([cur[0], cur[1]]);
            let elen = u16::from_be_bytes([cur[2], cur[3]]) as usize;
            if cur.len() < 4 + elen {
                return Err(CoreError::Tls("truncated ServerHello extension body".into()));
            }
            let data = &cur[4..4 + elen];
            cur = &cur[4 + elen..];
            match kind {
                0x002b if data.len() == 2 => {
                    selected_version = Some(u16::from_be_bytes([data[0], data[1]]));
                }
                0x0033 => {
                    if data.len() == 2 {
                        hrr_group = Some(u16::from_be_bytes([data[0], data[1]]));
                    } else if data.len() >= 4 {
                        let group = u16::from_be_bytes([data[0], data[1]]);
                        let klen = u16::from_be_bytes([data[2], data[3]]) as usize;
                        if data.len() == 4 + klen {
                            key_share = Some((group, data[4..].to_vec()));
                        }
                    }
                }
                0x002c if data.len() >= 2 => {
                    let clen = u16::from_be_bytes([data[0], data[1]]) as usize;
                    if data.len() == 2 + clen {
                        cookie = Some(data[2..].to_vec());
                    }
                }
                _ => {}
            }
        }
    }
    Ok(ParsedServerHello {
        random,
        cipher_suite,
        selected_version,
        key_share,
        hrr_group,
        cookie,
    })
}

fn parse_encrypted_extensions(body: &[u8]) -> Result<Option<Vec<u8>>> {
    if body.len() < 2 {
        return Err(CoreError::Tls("truncated EncryptedExtensions".into()));
    }
    let ext_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if body.len() < 2 + ext_len {
        return Err(CoreError::Tls("truncated EncryptedExtensions list".into()));
    }
    let mut cur = &body[2..2 + ext_len];
    let mut alpn = None;
    while cur.len() >= 4 {
        let kind = u16::from_be_bytes([cur[0], cur[1]]);
        let elen = u16::from_be_bytes([cur[2], cur[3]]) as usize;
        if cur.len() < 4 + elen {
            return Err(CoreError::Tls("truncated EncryptedExtensions entry".into()));
        }
        let data = &cur[4..4 + elen];
        cur = &cur[4 + elen..];
        if kind == 0x0010 && data.len() >= 3 {
            let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            let proto_len = data[2] as usize;
            if list_len == 1 + proto_len && data.len() >= 3 + proto_len {
                alpn = Some(data[3..3 + proto_len].to_vec());
            }
        }
    }
    Ok(alpn)
}

fn decompress_certificate(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() < 8 {
        return Err(CoreError::Tls("truncated CompressedCertificate".into()));
    }
    let alg = u16::from_be_bytes([body[0], body[1]]);
    let expected_len = u32::from_be_bytes([0, body[2], body[3], body[4]]) as usize;
    let compressed_len = u32::from_be_bytes([0, body[5], body[6], body[7]]) as usize;
    if expected_len > MAX_HANDSHAKE_SIZE || body.len() < 8 + compressed_len {
        return Err(CoreError::Tls("invalid CompressedCertificate length".into()));
    }
    let compressed = &body[8..8 + compressed_len];
    let mut out = Vec::with_capacity(expected_len);
    match alg {
        1 => {
            // zlib (RFC 8879)
            let mut decoder = flate2::read::ZlibDecoder::new(compressed).take((expected_len + 1) as u64);
            decoder
                .read_to_end(&mut out)
                .map_err(|err| CoreError::Tls(format!("zlib certificate decompression failed: {err}")))?;
        }
        2 => {
            // brotli (RFC 8879) with hard output cap against decompression bombs.
            struct BoundedWriter<'a> {
                out: &'a mut Vec<u8>,
                limit: usize,
            }
            impl io::Write for BoundedWriter<'_> {
                fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                    if self.out.len().saturating_add(buf.len()) > self.limit {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "compressed certificate exceeded declared length",
                        ));
                    }
                    self.out.extend_from_slice(buf);
                    Ok(buf.len())
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
            let mut cursor = io::Cursor::new(compressed);
            let mut writer = BoundedWriter {
                out: &mut out,
                limit: expected_len,
            };
            brotli_decompressor::BrotliDecompress(&mut cursor, &mut writer).map_err(|err| {
                CoreError::Tls(format!("brotli certificate decompression failed: {err}"))
            })?;
        }
        other => {
            return Err(CoreError::Tls(format!(
                "unsupported certificate compression algorithm {other}"
            )));
        }
    }
    if out.len() != expected_len {
        return Err(CoreError::Tls(
            "decompressed certificate length mismatch".into(),
        ));
    }
    Ok(out)
}

fn parse_certificate_message(body: &[u8]) -> Result<(Vec<CertificateDer<'static>>, Vec<u8>)> {
    if body.len() < 4 {
        return Err(CoreError::Tls("truncated Certificate message".into()));
    }
    let ctx_len = body[0] as usize;
    let mut pos = 1 + ctx_len;
    if body.len() < pos + 3 {
        return Err(CoreError::Tls("truncated Certificate list length".into()));
    }
    let list_len = u32::from_be_bytes([0, body[pos], body[pos + 1], body[pos + 2]]) as usize;
    pos += 3;
    if body.len() < pos + list_len {
        return Err(CoreError::Tls("truncated Certificate list".into()));
    }
    let mut cur = &body[pos..pos + list_len];
    let mut certs = Vec::new();
    let mut ocsp = Vec::new();
    while !cur.is_empty() {
        if cur.len() < 3 {
            return Err(CoreError::Tls("truncated certificate entry".into()));
        }
        let cert_len = u32::from_be_bytes([0, cur[0], cur[1], cur[2]]) as usize;
        cur = &cur[3..];
        if cur.len() < cert_len + 2 {
            return Err(CoreError::Tls("truncated certificate DER".into()));
        }
        let cert = CertificateDer::from(cur[..cert_len].to_vec());
        cur = &cur[cert_len..];
        let ext_len = u16::from_be_bytes([cur[0], cur[1]]) as usize;
        cur = &cur[2..];
        if cur.len() < ext_len {
            return Err(CoreError::Tls("truncated certificate extensions".into()));
        }
        let mut ext_cur = &cur[..ext_len];
        cur = &cur[ext_len..];
        if certs.is_empty() {
            while ext_cur.len() >= 4 {
                let kind = u16::from_be_bytes([ext_cur[0], ext_cur[1]]);
                let elen = u16::from_be_bytes([ext_cur[2], ext_cur[3]]) as usize;
                if ext_cur.len() < 4 + elen {
                    break;
                }
                let data = &ext_cur[4..4 + elen];
                ext_cur = &ext_cur[4 + elen..];
                if kind == 0x0005 && data.len() >= 4 && data[0] == 1 {
                    let olen = u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize;
                    if data.len() >= 4 + olen {
                        ocsp = data[4..4 + olen].to_vec();
                    }
                }
            }
        }
        certs.push(cert);
    }
    Ok((certs, ocsp))
}

fn parse_certificate_verify(body: &[u8]) -> Result<(SignatureScheme, Vec<u8>)> {
    if body.len() < 4 {
        return Err(CoreError::Tls("truncated CertificateVerify".into()));
    }
    let scheme = SignatureScheme::from(u16::from_be_bytes([body[0], body[1]]));
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if body.len() < 4 + sig_len {
        return Err(CoreError::Tls("truncated CertificateVerify signature".into()));
    }
    Ok((scheme, body[4..4 + sig_len].to_vec()))
}

fn verify_tls13_cert_signature(
    algorithms: &WebPkiSupportedAlgorithms,
    cert: &CertificateDer<'_>,
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    // RFC 8446 Section 4.4.3 forbids RSA PKCS#1 v1.5 in TLS 1.3 CertificateVerify.
    if matches!(
        scheme,
        SignatureScheme::RSA_PKCS1_SHA256
            | SignatureScheme::RSA_PKCS1_SHA384
            | SignatureScheme::RSA_PKCS1_SHA512
    ) {
        return Err(CoreError::Tls(format!(
            "forbidden TLS 1.3 CertificateVerify signature scheme {scheme:?}"
        )));
    }
    let end_entity = webpki::EndEntityCert::try_from(cert)
        .map_err(|err| CoreError::Tls(format!("invalid leaf certificate: {err:?}")))?;
    let algs = algorithms
        .mapping
        .iter()
        .find(|(candidate, _)| *candidate == scheme)
        .map(|(_, algs)| *algs)
        .ok_or_else(|| {
            CoreError::Tls(format!(
                "unsupported TLS 1.3 CertificateVerify signature scheme {scheme:?}"
            ))
        })?;
    let mut last_err = None;
    for alg in algs {
        match end_entity.verify_signature(*alg, message, signature) {
            Ok(()) => return Ok(()),
            Err(err) => last_err = Some(err),
        }
    }
    Err(CoreError::Tls(format!(
        "TLS 1.3 CertificateVerify signature mismatch: {last_err:?}"
    )))
}
