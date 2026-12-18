use std::{io, sync::OnceLock};

use rand::seq::SliceRandom;

use super::{invalid, CHUNK, TAG};

#[derive(Clone, Copy)]
pub(super) struct Config {
    mode: u8,
    rotation: u8,
}

#[derive(Clone, Copy)]
pub(super) struct Layout {
    config: Config,
    half_mask: u32,
    plain_len: usize,
}

impl Config {
    pub(super) fn new(mode: u8, rotation: u8) -> io::Result<Self> {
        if !(1..=4).contains(&mode) || (rotation > 15 && !rotation.is_multiple_of(16)) {
            return Err(invalid("invalid Mieru low-entropy mode or rotation"));
        }
        Ok(Self { mode, rotation })
    }

    fn bytes_per_word(self) -> usize {
        usize::from(self.mode) + 3
    }

    pub(super) fn payload_budget(self, wire_budget: usize) -> usize {
        wire_budget / 8 * self.bytes_per_word()
    }

    pub(super) fn layout(self, plain_len: usize) -> Layout {
        let mut positions: [u32; 32] = std::array::from_fn(|index| index as u32);
        positions.shuffle(&mut rand::rng());
        let half_mask = positions[..4 * self.bytes_per_word()]
            .iter()
            .fold(0, |mask, bit| mask | (1 << bit));
        Layout {
            config: self,
            half_mask,
            plain_len,
        }
    }
}

impl Layout {
    pub(super) fn decode(header: &[u8], wire_len: usize) -> io::Result<Self> {
        let config = Config::new(header[1], header[31])?;
        let half_mask = u32::from_be_bytes(header[25..29].try_into().unwrap());
        let plain_len = usize::from(u16::from_be_bytes([header[29], header[30]]));
        let layout = Self {
            config,
            half_mask,
            plain_len,
        };
        if !(1..=CHUNK).contains(&plain_len)
            || layout.wire_len() != wire_len
            || half_mask.count_ones() as usize != 4 * config.bytes_per_word()
        {
            return Err(invalid("invalid Mieru low-entropy layout"));
        }
        Ok(layout)
    }

    pub(super) fn encode(self, header: &mut [u8]) {
        header[1] = self.config.mode;
        header[25..29].copy_from_slice(&self.half_mask.to_be_bytes());
        header[29..31].copy_from_slice(&(self.plain_len as u16).to_be_bytes());
        header[31] = self.config.rotation;
    }

    pub(super) fn wire_len(self) -> usize {
        self.plain_len.div_ceil(self.config.bytes_per_word()) * 8
    }

    fn positions(self, word: usize) -> u64 {
        let repeated = (u64::from(self.half_mask) << 32) | u64::from(self.half_mask);
        let step = (word % 64) as u32;
        let rotation = u32::from(self.config.rotation);
        if rotation <= 15 {
            repeated.rotate_right(step * rotation)
        } else {
            repeated.rotate_left(step * (rotation / 16))
        }
    }

    pub(super) fn expand(self, frame: &mut Vec<u8>, start: usize) {
        static PADDING_ONES: OnceLock<bool> = OnceLock::new();
        self.expand_with_padding(frame, start, *PADDING_ONES.get_or_init(rand::random));
    }

    fn expand_with_padding(self, frame: &mut Vec<u8>, start: usize, ones: bool) {
        let wire_len = self.wire_len();
        let padding = if ones { u64::MAX } else { 0 };
        let mut tag = [0; TAG];
        tag.copy_from_slice(&frame[start + self.plain_len..]);
        frame.resize(start + wire_len + TAG, 0);
        let stride = self.config.bytes_per_word();
        for word in (0..wire_len / 8).rev() {
            let take = stride.min(self.plain_len - word * stride);
            let index = start + word * stride;
            let mut data = [0; 8];
            data[8 - take..].copy_from_slice(&frame[index..index + take]);
            let mut data = u64::from_be_bytes(data);
            let mut positions = self.positions(word);
            let mut encoded = padding;
            for _ in 0..take * 8 {
                let bit = positions.isolate_lowest_one();
                encoded = (encoded & !bit) | if data & 1 != 0 { bit } else { 0 };
                positions ^= bit;
                data >>= 1;
            }
            let index = start + word * 8;
            frame[index..index + 8].copy_from_slice(&encoded.to_be_bytes());
        }
        frame[start + wire_len..].copy_from_slice(&tag);
    }

    pub(super) fn shrink(self, body: &mut [u8]) -> io::Result<usize> {
        let mut padding = None;
        let stride = self.config.bytes_per_word();
        let wire_len = self.wire_len();
        for word in 0..wire_len / 8 {
            let take = stride.min(self.plain_len - word * stride);
            let encoded = u64::from_be_bytes(body[word * 8..word * 8 + 8].try_into().unwrap());
            let mut positions = self.positions(word);
            let mut data = 0u64;
            let mut unused = u64::MAX;
            for shift in 0..take * 8 {
                let bit = positions.isolate_lowest_one();
                data |= u64::from(encoded & bit != 0) << shift;
                positions ^= bit;
                unused ^= bit;
            }
            let expected = *padding.get_or_insert(encoded & unused != 0);
            if encoded & unused != if expected { unused } else { 0 } {
                return Err(invalid("invalid Mieru low-entropy padding"));
            }
            let offset = word * stride;
            body[offset..offset + take].copy_from_slice(&data.to_be_bytes()[8 - take..]);
        }
        body.copy_within(wire_len..wire_len + TAG, self.plain_len);
        Ok(self.plain_len)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[test]
    fn sparse_ciphertext_vector_preserves_the_aead_tag() {
        let layout = Layout {
            config: Config::new(1, 0).unwrap(),
            half_mask: 0x0000_ffff,
            plain_len: 5,
        };
        let mut frame = vec![1, 2, 3, 4, 0xaa];
        frame.extend_from_slice(&[0x42; TAG]);
        let expected = frame.clone();
        layout.expand_with_padding(&mut frame, 0, false);
        assert_eq!(
            &frame[..16],
            &[0, 0, 1, 2, 0, 0, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0xaa]
        );
        assert_eq!(&frame[16..], &[0x42; TAG]);
        assert_eq!(layout.shrink(&mut frame).unwrap(), 5);
        assert_eq!(&frame[..expected.len()], expected);
    }

    #[test]
    fn rotations_and_partial_words_accept_uniform_padding_only() {
        for mode in 1..=4 {
            for rotation in [0, 7, 240] {
                let config = Config::new(mode, rotation).unwrap();
                let plain_len = 2 * config.bytes_per_word() + 1;
                let layout = config.layout(plain_len);
                let expected: Vec<_> = (0..plain_len as u8 + TAG as u8).collect();
                for ones in [false, true] {
                    let mut frame = expected.clone();
                    layout.expand_with_padding(&mut frame, 0, ones);
                    let mut damaged = frame.clone();
                    let padding_bit = (!layout.positions(0)).isolate_lowest_one();
                    for (byte, mask) in damaged.iter_mut().zip(padding_bit.to_be_bytes()) {
                        *byte ^= mask;
                    }
                    assert!(layout.shrink(&mut damaged).is_err());
                    assert_eq!(layout.shrink(&mut frame).unwrap(), plain_len);
                    assert_eq!(&frame[..expected.len()], expected);
                }
            }
        }
    }
}
