use std::sync::OnceLock;

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use rand::prelude::IndexedRandom;
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

#[derive(Clone, Default)]
pub(super) struct Pattern {
    nonce: Nonce,
    all_udp: bool,
    middle: Option<u8>,
    end: Option<u8>,
    pub(super) fragment_delay: Option<u8>,
    pub(super) low_entropy: Option<super::low_entropy::Config>,
}

#[derive(Clone, Default)]
enum Nonce {
    #[default]
    Default,
    Random,
    Printable {
        min: usize,
        max: usize,
        subset: bool,
    },
    Fixed(Vec<Vec<u8>>),
}

impl Pattern {
    pub(super) fn parse(encoded: Option<&str>) -> Result<Self> {
        let Some(encoded) = encoded.filter(|value| !value.is_empty()) else {
            return Ok(Self::default());
        };
        let bytes = STANDARD
            .decode(encoded)
            .or_else(|_| STANDARD_NO_PAD.decode(encoded))
            .map_err(|_| invalid())?;
        let mut fields = [None; 4];
        let (mut seed, mut unlock_all) = (None, false);
        let mut message = bytes.as_slice();
        while let Some((tag, value)) = field(&mut message)? {
            match tag {
                1 => seed = Some(value.number()? as i32),
                2 => unlock_all = value.number()? != 0,
                3..=6 => fields[(tag - 3) as usize] = Some(value.bytes()?),
                _ => {}
            }
        }
        static PROCESS_SEED: OnceLock<i32> = OnceLock::new();
        let seed = seed.or_else(|| unlock_all.then(|| *PROCESS_SEED.get_or_init(rand::random)));
        let generate = |hint: &str, range: u16| {
            seed.map(|seed| {
                let hash = Sha256::digest(format!("{seed}:{hint}"));
                let value = u32::from_be_bytes(hash[..4].try_into().unwrap()) & 0x7fff_ffff;
                (value % u32::from(range)) as u8
            })
        };

        let [fragment, nonce, padding, entropy] = fields;
        let mut pattern = Self::default();
        let mut message = fragment.unwrap_or_default();
        let (mut enabled, mut delay) = (None, None);
        while let Some((tag, value)) = field(&mut message)? {
            match tag {
                1 => enabled = Some(value.number()? != 0),
                2 => delay = Some(bound(value.number()?, 100)?),
                _ => {}
            }
        }
        if enabled.unwrap_or_else(|| unlock_all && generate("tcpFragment.enable", 2) == Some(1)) {
            pattern.fragment_delay = Some(delay.unwrap_or_else(|| {
                if unlock_all {
                    generate("tcpFragment.maxSleepMs", 100).unwrap_or(9) + 1
                } else {
                    10
                }
            }));
        }
        if nonce.is_some() || seed.is_some() {
            pattern.read_nonce(nonce.unwrap_or_default(), &generate, unlock_all)?;
        }
        let mut message = padding.unwrap_or_default();
        while let Some((tag, value)) = field(&mut message)? {
            match tag {
                1 => pattern.middle = Some(bound(value.number()?, 255)?),
                2 => pattern.end = Some(bound(value.number()?, 255)?),
                _ => {}
            }
        }
        pattern.middle = pattern.middle.or_else(|| {
            generate("padding.maxMiddlePaddingLen", 256).map(|value| value.saturating_sub(128))
        });
        pattern.end = pattern.end.or_else(|| {
            if unlock_all {
                generate("padding.maxEndPaddingLen", 256)
            } else {
                seed.map(|_| u8::MAX)
            }
        });
        let mut message = entropy.unwrap_or_default();
        let (mut mode, mut rotation) = (None, None);
        while let Some((tag, value)) = field(&mut message)? {
            match tag {
                1 => mode = Some(bound(value.number()?, 4)?),
                2 => rotation = Some(bound(value.number()?, 240)?),
                _ => {}
            }
        }
        let mode = mode.unwrap_or_else(|| {
            if unlock_all {
                generate("lowEntropy.mode", 5).unwrap_or(0)
            } else {
                0
            }
        });
        let rotation = rotation.unwrap_or_else(|| {
            let index = generate("lowEntropy.maskRotation", 31).unwrap_or(0);
            if index <= 15 {
                index
            } else {
                (index - 15) * 16
            }
        });
        if mode != 0 {
            pattern.low_entropy =
                Some(super::low_entropy::Config::new(mode, rotation).map_err(|_| invalid())?);
        }
        Ok(pattern)
    }

    fn read_nonce(
        &mut self,
        mut message: &[u8],
        generate: &impl Fn(&str, u16) -> Option<u8>,
        unlock_all: bool,
    ) -> Result<()> {
        let (mut kind, mut all_udp, mut min, mut max) = (None, None, None, None);
        let mut fixed = Vec::new();
        while let Some((tag, value)) = field(&mut message)? {
            match tag {
                1 => kind = Some(bound(value.number()?, 3)?),
                2 => all_udp = Some(value.number()? != 0),
                3 => min = Some(bound(value.number()?, 12)?),
                4 => max = Some(bound(value.number()?, 12)?),
                5 => {
                    let hex = value.bytes()?;
                    if hex.len() > 24
                        || hex.len() % 2 != 0
                        || !hex.iter().all(u8::is_ascii_hexdigit)
                    {
                        return Err(invalid());
                    }
                    fixed.push(
                        hex.as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| {
                                u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
                            })
                            .collect(),
                    );
                }
                _ => {}
            }
        }
        let min = min.unwrap_or_else(|| {
            let floor = if unlock_all { 0 } else { 6 };
            generate("nonce.minLen", u16::from(13 - floor))
                .map_or(8, |value| value + floor)
                .min(max.unwrap_or(12))
        });
        let max = max.unwrap_or_else(|| {
            generate("nonce.maxLen", u16::from(13 - min)).map_or(8.max(min), |value| value + min)
        });
        let kind = kind.unwrap_or_else(|| {
            let floor = u8::from(!unlock_all);
            generate("nonce.type", u16::from(3 - floor)).map_or(1, |value| value + floor)
        });
        self.all_udp =
            all_udp.unwrap_or_else(|| generate("nonce.applyToAllUDPPacket", 2) == Some(1));
        self.nonce = match kind {
            0 => Nonce::Random,
            1 | 2 if min <= max => Nonce::Printable {
                min: min.into(),
                max: max.into(),
                subset: kind == 2,
            },
            3 => Nonce::Fixed(fixed),
            _ => return Err(invalid()),
        };
        Ok(())
    }

    pub(super) fn rewrite_nonce(&self, nonce: &mut [u8], subsequent_udp: bool) {
        if subsequent_udp && !self.all_udp && !matches!(self.nonce, Nonce::Default) {
            return;
        }
        match &self.nonce {
            Nonce::Default => nonce[..8].fill_with(|| rand::random_range(0x21..=0x7e)),
            Nonce::Random => {}
            Nonce::Printable { min, max, subset } => {
                let len = rand::random_range(*min..=*max);
                let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
                nonce[..len].fill_with(|| {
                    if *subset {
                        *alphabet.choose(&mut rand::rng()).unwrap()
                    } else {
                        rand::random_range(0x20..=0x7e)
                    }
                });
            }
            Nonce::Fixed(prefixes) => {
                if let Some(prefix) = prefixes.choose(&mut rand::rng()) {
                    nonce[..prefix.len()].copy_from_slice(prefix);
                }
            }
        }
    }

    pub(super) fn padding(&self, payload: usize, control: bool, budget: usize) -> (usize, usize) {
        let middle = if control || payload == 0 {
            0
        } else {
            usize::from(self.middle.unwrap_or(0)).min(budget)
        };
        let middle = rand::random_range(0..=middle);
        let (min, max) = match self.end {
            Some(max) => (0, usize::from(max)),
            None if payload <= 128 => (16, 48),
            None => (0, 0),
        };
        let max = max.min(budget - middle);
        (middle, rand::random_range(min.min(max)..=max))
    }
}

enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    Other,
}

impl<'a> Value<'a> {
    fn number(self) -> Result<u64> {
        match self {
            Self::Number(number) => Ok(number),
            _ => Err(invalid()),
        }
    }

    fn bytes(self) -> Result<&'a [u8]> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            _ => Err(invalid()),
        }
    }
}

fn field<'a>(input: &mut &'a [u8]) -> Result<Option<(u64, Value<'a>)>> {
    if input.is_empty() {
        return Ok(None);
    }
    let key = varint(input)?;
    if key >> 3 == 0 || key >> 3 >= 1 << 29 {
        return Err(invalid());
    }
    let value = match key & 7 {
        0 => Value::Number(varint(input)?),
        2 => {
            let len = usize::try_from(varint(input)?).map_err(|_| invalid())?;
            Value::Bytes(take(input, len)?)
        }
        1 | 5 => {
            take(input, if key & 7 == 1 { 8 } else { 4 })?;
            Value::Other
        }
        _ => return Err(invalid()),
    };
    Ok(Some((key >> 3, value)))
}

fn varint(input: &mut &[u8]) -> Result<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let byte = take(input, 1)?[0];
        if shift == 63 && byte > 1 {
            return Err(invalid());
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(invalid())
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, rest) = input.split_at_checked(len).ok_or_else(invalid)?;
    *input = rest;
    Ok(head)
}

fn bound(value: u64, max: u8) -> Result<u8> {
    u8::try_from(value)
        .ok()
        .filter(|&value| value <= max)
        .ok_or_else(invalid)
}

fn invalid() -> CoreError {
    CoreError::InvalidConfig("invalid Mieru traffic pattern".into())
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[test]
    fn explicit_seed_generates_missing_traffic_options() {
        let encoded = STANDARD.encode([8, 42, 16, 1]);
        let pattern = Pattern::parse(Some(&encoded)).unwrap();
        assert_eq!(pattern.fragment_delay, Some(55));
        assert_eq!(pattern.middle, Some(82));
        assert_eq!(pattern.end, Some(115));
        assert!(!pattern.all_udp);
        assert!(matches!(
            pattern.nonce,
            Nonce::Printable {
                min: 9,
                subset: true,
                ..
            }
        ));
        let mut header = [0; super::super::HEADER];
        pattern.low_entropy.unwrap().layout(13).encode(&mut header);
        assert_eq!((header[1], header[31]), (3, 240));
    }
}
