const BLOCK: usize = 64;

#[derive(Clone)]
pub(crate) struct ChaCha20 {
    state: [u32; 16],
    mask: [u8; BLOCK],
    offset: usize,
    #[cfg(feature = "proto-ssr")]
    original: bool,
}

impl ChaCha20 {
    pub(crate) fn new(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        let mut state = [0; 16];
        state[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
        for (word, bytes) in state[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        for (word, bytes) in state[13..].iter_mut().zip(nonce.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        Self {
            state,
            mask: [0; BLOCK],
            offset: BLOCK,
            #[cfg(feature = "proto-ssr")]
            original: false,
        }
    }

    #[cfg(feature = "proto-ssr")]
    pub(crate) fn original(key: &[u8; 32], nonce: &[u8; 8]) -> Self {
        let mut nonce12 = [0; 12];
        nonce12[4..].copy_from_slice(nonce);
        let mut cipher = Self::new(key, &nonce12);
        cipher.original = true;
        cipher
    }

    pub(crate) fn apply(&mut self, mut packet: &mut [u8]) -> std::io::Result<()> {
        while !packet.is_empty() {
            if self.offset == BLOCK {
                self.refill()?;
            }
            let count = packet.len().min(BLOCK - self.offset);
            let (part, rest) = packet.split_at_mut(count);
            for (byte, mask) in part
                .iter_mut()
                .zip(&self.mask[self.offset..self.offset + count])
            {
                *byte ^= mask;
            }
            self.offset += count;
            packet = rest;
        }
        Ok(())
    }

    fn refill(&mut self) -> std::io::Result<()> {
        let initial = self.state;
        let mut working = initial;
        let (next, carry) = self.state[12].overflowing_add(1);
        if carry {
            #[cfg(feature = "proto-ssr")]
            if self.original {
                self.state[13] = self.state[13]
                    .checked_add(1)
                    .ok_or_else(|| std::io::Error::other("ChaCha20 counter exhausted"))?;
            } else {
                return Err(std::io::Error::other("ChaCha20-IETF counter exhausted"));
            }
            #[cfg(not(feature = "proto-ssr"))]
            return Err(std::io::Error::other("ChaCha20-IETF counter exhausted"));
        }
        for _ in 0..10 {
            for indices in [
                [0, 4, 8, 12],
                [1, 5, 9, 13],
                [2, 6, 10, 14],
                [3, 7, 11, 15],
                [0, 5, 10, 15],
                [1, 6, 11, 12],
                [2, 7, 8, 13],
                [3, 4, 9, 14],
            ] {
                quarter(&mut working, indices);
            }
        }
        for ((word, initial), out) in working
            .into_iter()
            .zip(initial)
            .zip(self.mask.as_chunks_mut::<4>().0)
        {
            *out = word.wrapping_add(initial).to_le_bytes();
        }
        self.state[12] = next;
        self.offset = 0;
        Ok(())
    }
}

fn quarter(state: &mut [u32; 16], [ai, bi, ci, di]: [usize; 4]) {
    let (mut a, mut b, mut c, mut d) = (state[ai], state[bi], state[ci], state[di]);
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(16);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(12);
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(8);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(7);
    state[ai] = a;
    state[bi] = b;
    state[ci] = c;
    state[di] = d;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chacha20_ietf_matches_rfc8439_block_vector_across_write_boundaries() {
        let key = std::array::from_fn(|index| index as u8);
        let mut cipher = ChaCha20::new(&key, b"\0\0\0\x09\0\0\0\x4a\0\0\0\0");
        cipher.state[12] = 1;
        let mut block = [0; 64];
        let (first, second) = block.split_at_mut(3);
        cipher.apply(first).unwrap();
        cipher.apply(second).unwrap();
        assert_eq!(
            &block[..16],
            b"\x10\xf1\xe7\xe4\xd1\x3b\x59\x15\x50\x0f\xdd\x1f\xa3\x20\x71\xc4"
        );
        assert_eq!(
            &block[48..],
            b"\xb5\x12\x9c\xd1\xde\x16\x4e\xb9\xcb\xd0\x83\xe8\xa2\x50\x3c\x4e"
        );
    }
}
