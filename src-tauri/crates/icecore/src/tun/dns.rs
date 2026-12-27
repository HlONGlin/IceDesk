use std::net::IpAddr;

use crate::dns::DnsResolver;

const HEADER_LEN: usize = 12;
const LEGACY_UDP_LIMIT: usize = 512;
const A: u16 = 1;
const AAAA: u16 = 28;
const IN: u16 = 1;
const RESPONSE: u16 = 0x8000;
const TRUNCATED: u16 = 0x0200;
const RECURSION_DESIRED: u16 = 0x0100;
const RECURSION_AVAILABLE: u16 = 0x0080;
const SERVER_FAILURE: u16 = 2;
const NOT_IMPLEMENTED: u16 = 4;

pub(super) async fn respond(resolver: &DnsResolver, query: &[u8], ipv6: bool) -> Option<Vec<u8>> {
    answer(resolver, query, ipv6, LEGACY_UDP_LIMIT).await
}

// A TCP segment can contain partial frames or several DNS messages. Keep at most
// one unfinished frame between reads and use the current resolver for each query.
pub(super) async fn serve_tcp(
    resolver: std::sync::Arc<dyn Fn() -> std::sync::Arc<DnsResolver> + Send + Sync>,
    ipv6: bool,
    mut upload: tokio::sync::mpsc::Receiver<Vec<u8>>,
    download: tokio::sync::mpsc::Sender<Vec<u8>>,
    wake: &tokio::sync::Notify,
) {
    let mut pending = Vec::new();
    while let Ok(Some(bytes)) =
        tokio::time::timeout(std::time::Duration::from_secs(15), upload.recv()).await
    {
        wake.notify_one();
        pending.extend_from_slice(&bytes);
        let mut offset = 0;
        while let Some(len) = read_u16(&pending, offset) {
            let end = offset + 2 + usize::from(len);
            if end > pending.len() {
                break;
            }
            let Some(reply) = answer(
                &resolver(),
                &pending[offset + 2..end],
                ipv6,
                u16::MAX as usize,
            )
            .await
            else {
                return;
            };
            let mut frame = Vec::with_capacity(reply.len() + 2);
            frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            frame.extend_from_slice(&reply);
            if download.send(frame).await.is_err() {
                return;
            }
            wake.notify_one();
            offset = end;
        }
        pending.drain(..offset);
    }
}

async fn answer(resolver: &DnsResolver, query: &[u8], ipv6: bool, limit: usize) -> Option<Vec<u8>> {
    let id = read_u16(query, 0)?;
    let flags = read_u16(query, 2)?;
    if flags & 0xf800 != 0 || read_u16(query, 4)? != 1 {
        return None;
    }
    let (name, question_end) = decode_name(query, HEADER_LEN)?;
    let kind = read_u16(query, question_end)?;
    let class = read_u16(query, question_end + 2)?;

    let mut reply = vec![0; HEADER_LEN];
    reply[..2].copy_from_slice(&id.to_be_bytes());
    reply[5] = 1;
    // Emit the question afresh so pointers in the query need not exist in the reply.
    for label in name.split('.').filter(|label| !label.is_empty()) {
        reply.push(label.len() as u8);
        reply.extend_from_slice(label.as_bytes());
    }
    reply.push(0);
    reply.extend_from_slice(&query[question_end..question_end + 4]);
    let mut response_flags = RESPONSE | RECURSION_AVAILABLE | (flags & RECURSION_DESIRED);
    let mut answers = 0u16;
    if class != IN {
        response_flags |= NOT_IMPLEMENTED;
    } else if kind == AAAA && !ipv6 {
        // NOERROR/NODATA, including hosts entries and fake IPs.
    } else if let Some(fake) = match kind {
        A => resolver.allocate_fake_ip(&name).map(IpAddr::V4),
        AAAA => resolver.allocate_fake_ipv6(&name).map(IpAddr::V6),
        _ => None,
    } {
        match fake {
            IpAddr::V4(ip) => append_answer(&mut reply, A, 1, &ip.octets()),
            IpAddr::V6(ip) => append_answer(&mut reply, AAAA, 1, &ip.octets()),
        }
        answers = 1;
    } else if matches!(kind, A | AAAA) && resolver.requires_fake_ip(&name, kind == AAAA) {
        // Exhaustion must not silently switch to upstream DNS.
        response_flags |= SERVER_FAILURE;
    } else if matches!(kind, A | AAAA) && !name.is_empty() {
        match resolver.resolve_for_tun(&name, kind == AAAA).await {
            Ok((addresses, ttl)) => {
                for address in addresses.into_iter().filter(|ip| !resolver.is_fake_ip(*ip)) {
                    let mut bytes = [0; 16];
                    let data = match (kind, address) {
                        (A, IpAddr::V4(ip)) => {
                            bytes[..4].copy_from_slice(&ip.octets());
                            &bytes[..4]
                        }
                        (AAAA, IpAddr::V6(ip)) => {
                            bytes.copy_from_slice(&ip.octets());
                            &bytes[..]
                        }
                        _ => continue,
                    };
                    if reply.len() + 12 + data.len() > limit {
                        response_flags |= TRUNCATED;
                        break;
                    }
                    append_answer(&mut reply, kind, ttl, data);
                    answers += 1;
                }
            }
            Err(_) => response_flags |= SERVER_FAILURE,
        }
    }
    reply[2..4].copy_from_slice(&response_flags.to_be_bytes());
    reply[6..8].copy_from_slice(&answers.to_be_bytes());
    Some(reply)
}

fn append_answer(reply: &mut Vec<u8>, kind: u16, ttl: u32, data: &[u8]) {
    reply.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
    reply.extend_from_slice(&kind.to_be_bytes());
    reply.extend_from_slice(&IN.to_be_bytes());
    reply.extend_from_slice(&ttl.to_be_bytes());
    reply.extend_from_slice(&(data.len() as u16).to_be_bytes());
    reply.extend_from_slice(data);
}

fn read_u16(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        packet.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn decode_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut end = None;
    let mut name = String::new();
    let mut jumps = 0;
    loop {
        let size = *packet.get(offset)?;
        if size == 0 {
            return Some((name, end.unwrap_or(offset + 1)));
        }
        if size & 0xc0 == 0xc0 {
            let pointer = usize::from(read_u16(packet, offset)? & 0x3fff);
            jumps += 1;
            if pointer < HEADER_LEN || jumps > 16 {
                return None;
            }
            end.get_or_insert(offset + 2);
            offset = pointer;
            continue;
        }
        if size > 63 {
            return None;
        }
        let next = offset + 1 + usize::from(size);
        let label = packet.get(offset + 1..next)?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        if name.len() > 253 {
            return None;
        }
        offset = next;
    }
}

#[tokio::test]
async fn truncated_udp_answer_retries_over_fragmented_tcp_without_truncation() {
    use crate::dns::wire::{encode_query, RecordType};
    use std::sync::Arc;
    use tokio::sync::{mpsc, Notify};
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Arc::new(
        DnsResolver::from_config(Some(&crate::DnsConfig {
            nameservers: vec![server.local_addr().unwrap().to_string()],
            ..Default::default()
        }))
        .unwrap(),
    );
    let upstream = tokio::spawn(async move {
        let mut buf = [0; 512];
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        let mut reply = buf[..n].to_vec();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[7] = 40;
        for i in 1..=40 {
            append_answer(&mut reply, A, 60, &[192, 0, 2, i]);
        }
        server.send_to(&reply, peer).await.unwrap();
    });
    let query = encode_query(42, "long.example", RecordType::A);
    let udp = respond(&resolver, &query, false).await.unwrap();
    upstream.await.unwrap();
    assert_ne!(read_u16(&udp, 2).unwrap() & TRUNCATED, 0);
    assert!(udp.len() <= LEGACY_UDP_LIMIT);
    let (tx, rx) = mpsc::channel(3);
    let (out, mut answers) = mpsc::channel(1);
    tx.send(vec![0]).await.unwrap();
    tx.send(vec![query.len() as u8, query[0]]).await.unwrap();
    tx.send(query[1..].to_vec()).await.unwrap();
    drop(tx);
    serve_tcp(
        Arc::new(move || resolver.clone()),
        false,
        rx,
        out,
        &Notify::new(),
    )
    .await;
    let frame = answers.recv().await.unwrap();
    assert_eq!(usize::from(read_u16(&frame, 0).unwrap()), frame.len() - 2);
    assert!(frame.len() > LEGACY_UDP_LIMIT + 2);
    assert_eq!(read_u16(&frame, 4).unwrap() & TRUNCATED, 0);
    assert_eq!(read_u16(&frame, 8), Some(40));
}

#[tokio::test]
async fn disabled_ipv6_returns_nodata_even_for_hosts() {
    use crate::dns::wire::{encode_query, RecordType};
    let resolver = DnsResolver::from_config(Some(&crate::DnsConfig {
        hosts: [("v6.example".into(), "2001:db8::1".parse().unwrap())].into(),
        ..Default::default()
    }))
    .unwrap();
    let query = encode_query(8, "v6.example", RecordType::Aaaa);
    for (ipv6, count) in [(false, 0), (true, 1)] {
        let reply = respond(&resolver, &query, ipv6).await.unwrap();
        assert_eq!(read_u16(&reply, 2).unwrap() & 15, 0);
        assert_eq!(read_u16(&reply, 6), Some(count));
    }
}

#[tokio::test]
async fn exhausted_pool_replies_servfail_without_reassigning() {
    use crate::dns::wire::{encode_query, RecordType};
    let resolver = DnsResolver::from_config(Some(&crate::config::DnsConfig {
        fake_ip: true,
        fake_ip_cidr: Some("198.18.0.8/32".into()),
        ..Default::default()
    }))
    .unwrap();
    let ip = resolver.allocate_fake_ip("first.test").unwrap();
    let query = encode_query(27, "second.test", RecordType::A);
    let reply = respond(&resolver, &query, true).await.unwrap();
    assert_eq!(read_u16(&reply, 2).unwrap() & 15, SERVER_FAILURE);
    assert_eq!(read_u16(&reply, 6), Some(0));
    assert_eq!(resolver.lookup_fake_ip(ip).as_deref(), Some("first.test"));
}
