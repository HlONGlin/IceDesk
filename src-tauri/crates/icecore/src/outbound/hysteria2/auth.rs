use std::io;
use quinn::{Connection, SendStream};
use tokio::io::AsyncReadExt;

use crate::error::{CoreError, Result};

use super::{
    quic::{push_varint, read_varint, qpack::{encode_field, encode_string, decode_response}},
};

const MAX_FIELD_SECTION: usize = 16 * 1024;

pub(super) async fn authenticate(conn: &Connection, password: &[u8], down_bps: u64) -> Result<bool> {
    let mut control = conn.open_uni().await.map_err(io::Error::other)?;
    // Control stream, SETTINGS, and SETTINGS_H3_DATAGRAM = 1. QPACK capacity and
    // blocked streams default to zero, allowing static and literal fields only.
    control
        .write_all(&[0, 4, 2, 0x33, 1])
        .await
        .map_err(io::Error::other)?;
    let mut encoder = conn.open_uni().await.map_err(io::Error::other)?;
    let mut decoder = conn.open_uni().await.map_err(io::Error::other)?;
    encoder.write_all(&[2]).await.map_err(io::Error::other)?;
    decoder.write_all(&[3]).await.map_err(io::Error::other)?;

    let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
    let mut fields = vec![0, 0, 0xd4, 0xd7]; // Prefix, :method POST, :scheme https.
    fields.push(0x50); // Static :authority name.
    encode_string(&mut fields, 0, 7, b"hysteria");
    fields.push(0x51); // Static :path name.
    encode_string(&mut fields, 0, 7, b"/auth");
    encode_field(&mut fields, b"hysteria-auth", password);
    encode_field(&mut fields, b"hysteria-cc-rx", down_bps.to_string().as_bytes());
    encode_field(&mut fields, b"hysteria-padding", &super::padding(256..2048));
    let mut frame = vec![1]; // HEADERS
    push_varint(&mut frame, fields.len());
    frame.extend_from_slice(&fields);
    send.write_all(&frame).await.map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)?;

    for _ in 0..16 {
        let kind = read_varint(&mut recv).await?;
        let size = read_varint(&mut recv).await?;
        if size > MAX_FIELD_SECTION || matches!(kind, 0 | 4 | 5 | 7 | 0xd) {
            return Err(CoreError::Protocol(
                "invalid Hysteria2 HTTP/3 auth frame".into(),
            ));
        }
        let mut fields = vec![0; size];
        AsyncReadExt::read_exact(&mut recv, &mut fields).await?;
        if kind != 1 {
            continue;
        }
        let (status, udp) = decode_response(&fields)
            .ok_or_else(|| CoreError::Protocol("invalid Hysteria2 QPACK auth response".into()))?;
        match status {
            100..=199 => continue,
            233 => {
                drive_control(conn.clone(), [control, encoder, decoder]);
                return Ok(udp);
            }
            _ => return Err(CoreError::AuthFailed),
        }
    }
    Err(CoreError::Protocol(
        "missing Hysteria2 HTTP/3 auth response".into(),
    ))
}

fn drive_control(conn: Connection, send_streams: [SendStream; 3]) {
    tokio::spawn(async move {
        let mut streams = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                incoming = conn.accept_uni() => {
                    let Ok(mut recv) = incoming else { break };
                    if streams.len() >= 8 {
                        continue;
                    }
                    streams.spawn(async move { tokio::io::copy(&mut recv, &mut tokio::io::sink()).await });
                }
                _ = streams.join_next(), if !streams.is_empty() => {}
            }
        }
        drop(send_streams);
    });
}

