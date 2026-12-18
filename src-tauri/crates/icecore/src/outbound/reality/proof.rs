use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
};

use ring::hmac;
use rustls::{CertificateError, Error, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::traits::BoxedStream;

use super::der_field;

pub(super) const PUBLIC_KEY_LENGTH: usize = 1952;
const MAX_HELLO: usize = 16 * 1024;

#[derive(Clone)]
pub(super) struct Verification {
    pub(super) key: Arc<[u8]>,
    pub(super) transcript: Arc<Mutex<Transcript>>,
}

#[derive(Default)]
pub(super) struct Transcript {
    pub(super) client: Vec<u8>,
    server: Vec<u8>,
    header: Vec<u8>,
    record_left: usize,
    complete: bool,
    failed: bool,
}

impl Transcript {
    fn receive(&mut self, mut bytes: &[u8]) {
        while !self.complete && !self.failed && !bytes.is_empty() {
            if self.record_left == 0 {
                let count = (5 - self.header.len()).min(bytes.len());
                self.header.extend_from_slice(&bytes[..count]);
                bytes = &bytes[count..];
                if self.header.len() < 5 {
                    return;
                }
                self.record_left =
                    usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                self.failed = self.header[0] != 22 || self.record_left == 0;
                self.header.clear();
                continue;
            }
            let count = self.record_left.min(bytes.len());
            self.server.extend_from_slice(&bytes[..count]);
            self.record_left -= count;
            bytes = &bytes[count..];
            if let Some(&[kind, a, b, c]) = self.server.first_chunk::<4>() {
                let size = u32::from_be_bytes([0, a, b, c]) as usize + 4;
                self.failed = kind != 2 || size > MAX_HELLO;
                if self.server.len() >= size {
                    self.server.truncate(size);
                    self.complete = true;
                }
            }
        }
    }

    pub(super) fn verify(
        &self,
        key: &[u8],
        mac: &hmac::Key,
        public: &[u8],
        cert_body: &[u8],
    ) -> Result<(), Error> {
        let invalid = || Error::InvalidCertificate(CertificateError::BadSignature);
        if !self.complete || self.failed || self.client.is_empty() {
            return Err(invalid());
        }
        let signature = first_extension(cert_body).ok_or_else(invalid)?;
        let mut message = hmac::Context::with_key(mac);
        message.update(public);
        message.update(&self.client);
        message.update(&self.server);
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let algorithm = provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
            .and_then(|(_, algorithms)| algorithms.first())
            .ok_or_else(|| Error::General("REALITY ML-DSA-65 verifier is unavailable".into()))?;
        algorithm
            .verify_signature(key, message.sign().as_ref(), signature)
            .map_err(|_| invalid())
    }
}

fn first_extension(mut body: &[u8]) -> Option<&[u8]> {
    if body.first() == Some(&0xa0) {
        der_field(&mut body, 0xa0)?;
    }
    for tag in [0x02, 0x30, 0x30, 0x30, 0x30, 0x30] {
        der_field(&mut body, tag)?;
    }
    for tag in [0x81, 0x82] {
        if body.first() == Some(&tag) {
            der_field(&mut body, tag)?;
        }
    }
    let mut extensions = der_field(&mut body, 0xa3)?;
    let mut sequence = der_field(&mut extensions, 0x30)?;
    let mut extension = der_field(&mut sequence, 0x30)?;
    der_field(&mut extension, 0x06)?;
    if extension.first() == Some(&0x01) {
        der_field(&mut extension, 0x01)?;
    }
    der_field(&mut extension, 0x04).filter(|_| extension.is_empty())
}

pub(super) struct Capture {
    pub(super) stream: BoxedStream,
    pub(super) transcript: Arc<Mutex<Transcript>>,
    pub(super) done: bool,
}

impl AsyncRead for Capture {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.done {
            return Pin::new(&mut self.stream).poll_read(cx, output);
        }
        let offset = output.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, output))?;
        if output.filled().len() != offset {
            let done = {
                let mut transcript = self.transcript.lock().unwrap();
                transcript.receive(&output.filled()[offset..]);
                transcript.complete || transcript.failed
            };
            self.done = done;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Capture {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    #[test]
    fn validates_mldsa65_signature_with_a_fragmented_server_hello() {
        let mut transcript = Transcript {
            client: vec![1, 0, 0, 3, 0x54, 0x4c, 0x53],
            ..Transcript::default()
        };
        let server = [2, 0, 0, 2, 0x13, 3];
        let wire = [22, 3, 3, 0, 3, 2, 0, 0, 22, 3, 3, 0, 3, 2, 0x13, 3];
        for byte in wire {
            transcript.receive(&[byte]);
        }
        assert_eq!(transcript.server, server);
        let public = [42; 32];
        let mac = hmac::Key::new(hmac::HMAC_SHA512, &[59; 32]);
        let message = hmac::sign(
            &mac,
            &[public.as_slice(), &transcript.client, &server].concat(),
        );
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let mut pkcs8 = vec![
            0x30, 52, 0x02, 1, 0, 0x30, 11, 0x06, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 18, 0x04,
            34, 0x80, 32,
        ];
        pkcs8.extend_from_slice(&[7; 32]);
        let key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
            .unwrap();
        let spki = key.public_key().unwrap();
        let public_key = &spki.as_ref()[spki.as_ref().len() - PUBLIC_KEY_LENGTH..];
        let signature = key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .unwrap()
            .sign(message.as_ref())
            .unwrap();
        let mut body = vec![2, 1, 0];
        body.extend_from_slice(&[0x30, 0].repeat(5));
        let mut extension = vec![0x06, 0x01, 0x2a];
        extension.extend_from_slice(&der(4, &signature));
        body.extend_from_slice(&der(0xa3, &der(0x30, &der(0x30, &extension))));
        transcript.verify(public_key, &mac, &public, &body).unwrap();
        transcript.server[5] ^= 1;
        assert!(transcript.verify(public_key, &mac, &public, &body).is_err());
    }

    fn der(tag: u8, bytes: &[u8]) -> Vec<u8> {
        let mut wire = vec![tag];
        if bytes.len() < 128 {
            wire.push(bytes.len() as u8);
        } else {
            wire.push(0x82);
            wire.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        }
        wire.extend_from_slice(bytes);
        wire
    }
}
