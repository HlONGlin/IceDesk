use std::borrow::Cow;
use bytes::Buf;
mod huffman;

pub(in crate::outbound) fn encode_field(wire: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    encode_string(wire, 0x30, 3, name); // Literal name, never indexed.
    encode_string(wire, 0, 7, value);
}

pub(in crate::outbound) fn encode_string(wire: &mut Vec<u8>, prefix: u8, bits: u8, text: &[u8]) {
    let max = (1 << bits) - 1;
    let len = text.len();
    wire.push(prefix | len.min(max) as u8);
    if len >= max {
        let mut rest = len - max;
        while rest >= 128 {
            wire.push((rest as u8) | 0x80);
            rest >>= 7;
        }
        wire.push(rest as u8);
    }
    wire.extend_from_slice(text);
}

fn integer(wire: &mut &[u8], bits: u8) -> Option<usize> {
    let max = u8::MAX >> (8 - bits);
    let mut n = usize::from(wire.try_get_u8().ok()? & max);
    if n < usize::from(max) {
        return Some(n);
    }
    // A field section is capped at 16 KiB. Allow three continuation bytes
    // and reject larger integers before using them as indexes or lengths.
    for shift in [0, 7, 14] {
        let byte = wire.try_get_u8().ok()?;
        n += usize::from(byte & 127) << shift;
        if byte < 128 {
            return Some(n);
        }
    }
    None
}

fn string<'a>(wire: &mut &'a [u8], bits: u8) -> Option<Cow<'a, [u8]>> {
    let huffman = wire.first()? & (1 << bits) != 0;
    let len = integer(wire, bits)?;
    let (value, rest) = wire.split_at_checked(len)?;
    *wire = rest;
    if huffman {
        Some(Cow::Owned(huffman::decode(value)?))
    } else {
        Some(Cow::Borrowed(value))
    }
}

fn static_status(index: usize) -> Option<u16> {
    const COMMON: [u16; 5] = [103, 200, 304, 404, 503];
    const OTHER: [u16; 9] = [100, 204, 206, 302, 400, 403, 421, 425, 500];
    match index {
        24..=28 => Some(COMMON[index - 24]),
        63..=71 => Some(OTHER[index - 63]),
        _ => None,
    }
}

pub(in crate::outbound) fn decode_response(mut wire: &[u8]) -> Option<(u16, bool)> {
    if wire.get(..2)? != [0, 0] {
        return None;
    }
    wire.advance(2);
    let mut status = None;
    let mut udp = None;
    while let Some(&first) = wire.first() {
        let found = match first {
            0xc0..=0xff => {
                let index = integer(&mut wire, 6)?;
                if index > 98 {
                    return None;
                }
                static_status(index)
            }
            0x50..=0x5f | 0x70..=0x7f => {
                let index = integer(&mut wire, 4)?;
                if index > 98 {
                    return None;
                }
                let value = string(&mut wire, 7)?;
                if static_status(index).is_some() {
                    Some(parse_status(&value)?)
                } else {
                    None
                }
            }
            0x20..=0x3f => {
                let name = string(&mut wire, 3)?;
                let value = string(&mut wire, 7)?;
                if name.as_ref() == b":status" {
                    Some(parse_status(&value)?)
                } else {
                    if name.as_ref() == b"hysteria-udp" {
                        if udp.is_some() {
                            return None;
                        }
                        udp = Some(value.as_ref() == b"true");
                    }
                    None
                }
            }
            _ => return None, // Dynamic table capacity is zero.
        };
        if let Some(found) = found {
            if status.replace(found).is_some() {
                return None;
            }
        }
    }
    Some((status?, udp.unwrap_or(false)))
}

fn parse_status(value: &[u8]) -> Option<u16> {
    if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}
