use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::error::{CoreError, Result};

const HEADER_LEN: usize = 12;
const CLASS_IN: u16 = 1;
const CNAME: u16 = 5;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u16)]
pub(crate) enum RecordType {
    A = 1,
    Aaaa = 28,
}

pub(crate) enum Answer {
    Empty,
    Addresses { addresses: Vec<IpAddr>, ttl: u32 },
    Alias { domain: String, ttl: u32 },
}

pub(crate) fn normalize_domain(domain: &str) -> Result<String> {
    let name = domain.strip_suffix('.').unwrap_or(domain);
    if name.len() > 253
        || !name.split('.').all(|label| {
            !label.is_empty() && label.len() <= 63 && label.bytes().all(valid_label_byte)
        })
    {
        return Err(CoreError::InvalidAddress(domain.into()));
    }
    Ok(name.to_ascii_lowercase())
}

fn valid_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

pub(crate) fn encode_query(id: u16, domain: &str, kind: RecordType) -> Vec<u8> {
    let mut packet = Vec::with_capacity(HEADER_LEN + domain.len() + 6);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in domain.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&(kind as u16).to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    packet
}

pub(crate) fn decode_response(
    packet: &[u8],
    id: u16,
    domain: &str,
    kind: RecordType,
) -> Result<Option<Answer>> {
    if packet.get(..2) != Some(id.to_be_bytes().as_slice()) {
        return Ok(None);
    }
    let mut cursor = 2;
    let flags = read_u16(packet, &mut cursor)?;
    let questions = read_u16(packet, &mut cursor)?;
    let answers = read_u16(packet, &mut cursor)?;
    let authority = read_u16(packet, &mut cursor)?;
    let additional = read_u16(packet, &mut cursor)?;
    if flags & 0xf800 != 0x8000 || questions != 1 {
        return Ok(None);
    }
    let name = read_name(packet, &mut cursor)?;
    let question_type = read_u16(packet, &mut cursor)?;
    let class = read_u16(packet, &mut cursor)?;
    if name != domain || question_type != kind as u16 || class != CLASS_IN {
        return Ok(None);
    }
    if flags & 0x0200 != 0 {
        return Err(protocol("truncated DNS response"));
    }
    let rcode = flags & 0x000f;
    if !matches!(rcode, 0 | 3) {
        return Err(CoreError::Protocol(format!(
            "DNS upstream returned RCODE {rcode}"
        )));
    }

    let mut aliases = HashMap::new();
    let mut records: HashMap<String, (Vec<IpAddr>, u32)> = HashMap::new();
    for index in 0..u32::from(answers) + u32::from(authority) + u32::from(additional) {
        let owner = read_name(packet, &mut cursor)?;
        let record_type = read_u16(packet, &mut cursor)?;
        let class = read_u16(packet, &mut cursor)?;
        let ttl = u32::from_be_bytes(read_bytes(packet, &mut cursor)?);
        let ttl = if ttl <= i32::MAX as u32 { ttl } else { 0 };
        let length = usize::from(read_u16(packet, &mut cursor)?);
        let end = cursor + length;
        let data = packet
            .get(cursor..end)
            .ok_or_else(|| protocol("truncated record data"))?;
        if index < u32::from(answers) && class == CLASS_IN && rcode == 0 {
            if record_type == CNAME {
                let mut alias_cursor = cursor;
                let alias = read_name(packet, &mut alias_cursor)?;
                if alias_cursor != end || alias.is_empty() {
                    return Err(protocol("invalid CNAME record"));
                }
                let previous = aliases.entry(owner).or_insert((alias.clone(), ttl));
                if previous.0 != alias {
                    return Err(protocol("conflicting CNAME records"));
                }
                previous.1 = previous.1.min(ttl);
            } else if record_type == kind as u16 {
                let address = match (kind, data) {
                    (RecordType::A, &[a, b, c, d]) => IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
                    (RecordType::Aaaa, data) => IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(data)
                            .map_err(|_| protocol("invalid AAAA record length"))?,
                    )),
                    _ => return Err(protocol("invalid A record length")),
                };
                let (addresses, min_ttl) =
                    records.entry(owner).or_insert_with(|| (Vec::new(), ttl));
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
                *min_ttl = (*min_ttl).min(ttl);
            }
        }
        cursor = end;
    }

    let mut target = domain;
    let mut ttl = u32::MAX;
    for _ in 0..=aliases.len() {
        if let Some((alias, alias_ttl)) = aliases.get(target) {
            ttl = ttl.min(*alias_ttl);
            target = alias;
        } else if let Some((addresses, address_ttl)) = records.remove(target) {
            return Ok(Some(Answer::Addresses {
                addresses,
                ttl: ttl.min(address_ttl),
            }));
        } else if target != domain {
            return Ok(Some(Answer::Alias {
                domain: target.to_owned(),
                ttl,
            }));
        } else {
            return Ok(Some(Answer::Empty));
        }
    }
    Err(protocol("CNAME loop"))
}

fn read_name(packet: &[u8], cursor: &mut usize) -> Result<String> {
    let mut offset = *cursor;
    let mut pointer_limit = offset;
    let mut resume = None;
    let mut name = String::new();
    loop {
        let [length] = read_bytes(packet, &mut offset)?;
        match length {
            0 => {
                *cursor = resume.unwrap_or(offset);
                return Ok(name);
            }
            1..=63 => {
                let end = offset + usize::from(length);
                let label = packet
                    .get(offset..end)
                    .ok_or_else(|| protocol("truncated label"))?;
                if !name.is_empty() {
                    name.push('.');
                }
                if name.len() + label.len() > 253 || !label.iter().copied().all(valid_label_byte) {
                    return Err(protocol("invalid DNS label"));
                }
                name.extend(
                    label
                        .iter()
                        .map(|byte| char::from(byte.to_ascii_lowercase())),
                );
                offset = end;
            }
            0xc0..=0xff => {
                let [low] = read_bytes(packet, &mut offset)?;
                let target = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                if !(HEADER_LEN..pointer_limit).contains(&target) {
                    return Err(protocol("invalid compression pointer"));
                }
                resume.get_or_insert(offset);
                pointer_limit = target;
                offset = target;
            }
            _ => return Err(protocol("unsupported label type")),
        }
    }
}

fn read_u16(packet: &[u8], cursor: &mut usize) -> Result<u16> {
    Ok(u16::from_be_bytes(read_bytes(packet, cursor)?))
}

fn read_bytes<const N: usize>(packet: &[u8], cursor: &mut usize) -> Result<[u8; N]> {
    let end = *cursor + N;
    let bytes = packet
        .get(*cursor..end)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| protocol("truncated message"))?;
    *cursor = end;
    Ok(bytes)
}

fn protocol(message: &str) -> CoreError {
    CoreError::Protocol(format!("DNS {message}"))
}
