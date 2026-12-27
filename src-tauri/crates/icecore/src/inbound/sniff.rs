use std::net::IpAddr;

pub(crate) const LIMIT: usize = 16 * 1024;
pub(crate) const TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

pub(crate) enum Sniff<'a> {
    More,
    Unknown,
    Domain(std::borrow::Cow<'a, str>),
}

pub(crate) fn inspect(bytes: &[u8]) -> Sniff<'_> {
    match bytes.first() {
        None => Sniff::More,
        Some(22) => tls_domain(bytes),
        Some(19) if b"\x13BitTorrent protocol".starts_with(bytes) && bytes.len() < 20 => {
            Sniff::More
        }
        Some(b'A'..=b'Z') => http_domain(bytes),
        _ => Sniff::Unknown,
    }
}

fn http_domain(bytes: &[u8]) -> Sniff<'_> {
    let Some((line, headers)) = split_at_byte(bytes, b'\n') else {
        let method_end = bytes
            .iter()
            .position(|&byte| byte == b' ')
            .unwrap_or(bytes.len());
        return if method_end <= 16 && bytes[..method_end].iter().all(u8::is_ascii_uppercase) {
            Sniff::More
        } else {
            Sniff::Unknown
        };
    };
    if !line.ends_with(b" HTTP/1.1\r") && !line.ends_with(b" HTTP/1.0\r") {
        return Sniff::Unknown;
    }
    let Some(end) = headers.windows(4).position(|window| window == b"\r\n\r\n") else {
        return if headers.starts_with(b"\r\n") {
            Sniff::Unknown
        } else {
            Sniff::More
        };
    };
    let mut hosts = headers[..end]
        .split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let (name, value) = split_at_byte(line, b':')?;
            name.eq_ignore_ascii_case(b"host")
                .then_some(value.trim_ascii())
        });
    let Some(authority) = hosts.next() else {
        return Sniff::Unknown;
    };
    let (host, port) =
        split_at_byte(authority, b':').map_or((authority, None), |(host, port)| (host, Some(port)));
    if hosts.next().is_some()
        || port.is_some_and(|port| {
            std::str::from_utf8(port)
                .ok()
                .and_then(|port| port.parse::<u16>().ok())
                .is_none_or(|port| port == 0)
        })
    {
        return Sniff::Unknown;
    }
    valid_domain(host).map_or(Sniff::Unknown, |domain| Sniff::Domain(domain.into()))
}

fn tls_domain(mut bytes: &[u8]) -> Sniff<'_> {
    let mut fragments = Vec::new();
    loop {
        let Some(header) = bytes.get(..5) else {
            return Sniff::More;
        };
        if header[0] != 22 || header[1] != 3 {
            return Sniff::Unknown;
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length == 0 || length > LIMIT - 5 {
            return Sniff::Unknown;
        }
        let Some((record, rest)) = bytes[5..].split_at_checked(length) else {
            return Sniff::More;
        };
        if fragments.is_empty() {
            match client_hello(record) {
                Sniff::More => fragments.extend_from_slice(record),
                result => return result,
            }
        } else {
            fragments.extend_from_slice(record);
            match client_hello(&fragments) {
                Sniff::More => {}
                Sniff::Unknown => return Sniff::Unknown,
                Sniff::Domain(host) => return Sniff::Domain(host.into_owned().into()),
            }
        }
        bytes = rest;
    }
}

fn client_hello(bytes: &[u8]) -> Sniff<'_> {
    if bytes.first() != Some(&1) {
        return Sniff::Unknown;
    }
    let Some(header) = bytes.get(..4) else {
        return Sniff::More;
    };
    let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
    if length > LIMIT - 4 {
        return Sniff::Unknown;
    }
    let Some(body) = bytes.get(4..4 + length) else {
        return Sniff::More;
    };
    sni(body).map_or(Sniff::Unknown, |domain| Sniff::Domain(domain.into()))
}

fn sni(body: &[u8]) -> Option<&str> {
    let mut fields = body.get(34..)?;
    let session_len = usize::from(*fields.first()?);
    fields = fields.get(1 + session_len..)?;
    take_u16_field(&mut fields)?;
    let compression_len = usize::from(*fields.first()?);
    fields = fields.get(1 + compression_len..)?;
    let mut extensions = take_u16_field(&mut fields)?;
    while !extensions.is_empty() {
        let (kind, rest) = extensions.split_at_checked(2)?;
        extensions = rest;
        let mut extension = take_u16_field(&mut extensions)?;
        if kind == [0, 0] {
            let mut names = take_u16_field(&mut extension)?;
            while let Some((&name_type, rest)) = names.split_first() {
                names = rest;
                let name = take_u16_field(&mut names)?;
                if name_type == 0 {
                    return valid_domain(name);
                }
            }
        }
    }
    None
}

fn take_u16_field<'a>(fields: &mut &'a [u8]) -> Option<&'a [u8]> {
    let ([high, low], rest) = fields.split_first_chunk::<2>()?;
    let (field, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes([*high, *low])))?;
    *fields = rest;
    Some(field)
}

fn valid_domain(bytes: &[u8]) -> Option<&str> {
    let domain = std::str::from_utf8(bytes).ok()?;
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    (!domain.is_empty()
        && domain.len() <= 253
        && domain.parse::<IpAddr>().is_err()
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        }))
    .then_some(domain)
}

fn split_at_byte(bytes: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let offset = bytes.iter().position(|&byte| byte == delimiter)?;
    Some((&bytes[..offset], &bytes[offset + 1..]))
}

#[cfg(test)]
pub(super) fn test_client_hello(host: &str) -> Vec<u8> {
    let len = host.len() as u8;
    let mut handshake = vec![1, 0, 0, 52 + len, 3, 3];
    handshake.extend_from_slice(&[0; 32]);
    handshake.extend_from_slice(&[
        0,
        0,
        2,
        0x13,
        0x01,
        1,
        0,
        0,
        9 + len,
        0,
        0,
        0,
        5 + len,
        0,
        3 + len,
        0,
        0,
        len,
    ]);
    handshake.extend_from_slice(host.as_bytes());
    let mut record = vec![22, 3, 1, 0, handshake.len() as u8];
    record.extend_from_slice(&handshake);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sni_across_tls_records_and_http_host_with_port() {
        let hello = test_client_hello("example.test");
        let payload = &hello[5..];
        let mut fragmented = vec![22, 3, 1, 0, 13];
        fragmented.extend_from_slice(&payload[..13]);
        assert!(matches!(inspect(&fragmented), Sniff::More));
        fragmented.extend_from_slice(&[22, 3, 1, 0, (payload.len() - 13) as u8]);
        fragmented.extend_from_slice(&payload[13..]);
        assert!(matches!(inspect(&fragmented), Sniff::Domain(host) if host == "example.test"));
        assert!(matches!(
            inspect(b"GET / HTTP/1.1\r\nHost: Example.test:8080\r\nConnection: close\r\n\r\n"),
            Sniff::Domain(host) if host == "Example.test"
        ));
        assert!(matches!(
            inspect(b"GET / HTTP/1.1\r\nHost: example.test\r\nHost: other.test\r\n\r\n"),
            Sniff::Unknown
        ));
    }
}

pub(crate) fn protocol(data: &[u8], udp: bool) -> Option<String> {
    let name = if udp {
        if data.len() >= 7
            && data[0] & 0xc0 == 0xc0
            && matches!(&data[1..5], [0, 0, 0, 1] | [0x6b, 0x33, 0x43, 0xcf])
            && data[5] <= 20
            && data.len() >= 7 + data[5] as usize
        {
            "quic"
        } else if data.starts_with(b"d1:") && data.ends_with(b"e") {
            "bittorrent"
        } else {
            return None;
        }
    } else if data.starts_with(b"\x13BitTorrent protocol") {
        "bittorrent"
    } else if data.starts_with(&[22, 3]) {
        "tls"
    } else if [
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT ", "TRACE ",
        "PRI ",
    ]
    .iter()
    .any(|m| data.starts_with(m.as_bytes()))
    {
        "http"
    } else {
        return None;
    };
    Some(name.into())
}

#[test]
fn recognizes_protocols_without_hostnames() {
    for (bytes, udp, expected) in [
        (&b"GET / HTTP/1.1\r\n"[..], false, "http"),
        (&[22, 3, 1], false, "tls"),
        (&[0xc0, 0, 0, 0, 1, 0, 0], true, "quic"),
        (b"\x13BitTorrent protocol", false, "bittorrent"),
    ] {
        assert_eq!(protocol(bytes, udp).as_deref(), Some(expected));
    }
    assert_eq!(protocol(b"arbitrary data", true), None);
}
