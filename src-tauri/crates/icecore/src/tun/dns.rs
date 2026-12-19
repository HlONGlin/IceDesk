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

pub(super) async fn respond(resolver: &DnsResolver, query: &[u8]) -> Option<Vec<u8>> {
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
                    if reply.len() + 12 + data.len() > LEGACY_UDP_LIMIT {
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
    let reply = respond(&resolver, &query).await.unwrap();
    assert_eq!(read_u16(&reply, 2).unwrap() & 15, SERVER_FAILURE);
    assert_eq!(read_u16(&reply, 6), Some(0));
    assert_eq!(resolver.lookup_fake_ip(ip).as_deref(), Some("first.test"));
}
