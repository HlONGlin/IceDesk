/// SHAKE128 for a single 16-byte VMess IV, with a 168-byte rate (FIPS 202).
pub(super) struct Shake {
    lanes: [u64; 25],
    offset: usize,
}

impl Shake {
    pub(super) fn new(iv: [u8; 16]) -> Self {
        let mut lanes = [0; 25];
        lanes[0] = u64::from_le_bytes(iv[..8].try_into().unwrap());
        lanes[1] = u64::from_le_bytes(iv[8..].try_into().unwrap());
        lanes[2] = 0x1f;
        lanes[20] = 1 << 63;
        Self { lanes, offset: 168 }
    }

    pub(super) fn next_u16(&mut self) -> u16 {
        if self.offset == 168 {
            permute(&mut self.lanes);
            self.offset = 0;
        }
        let word = self.lanes[self.offset / 8];
        let value = (word >> (8 * (self.offset % 8))) as u16;
        self.offset += 2;
        value.swap_bytes()
    }
}

fn permute(state: &mut [u64; 25]) {
    const ROTATIONS: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    const ROUNDS: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    for constant in ROUNDS {
        let columns: [u64; 5] = std::array::from_fn(|x| {
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
        });
        let delta: [u64; 5] =
            std::array::from_fn(|x| columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1));
        let mut rotated = [0; 25];
        for (index, lane) in state.iter().enumerate() {
            let x = index % 5;
            let y = index / 5;
            rotated[y + 5 * ((2 * x + 3 * y) % 5)] =
                (lane ^ delta[x]).rotate_left(ROTATIONS[index]);
        }
        for (row, source) in state
            .as_chunks_mut::<5>()
            .0
            .iter_mut()
            .zip(rotated.as_chunks::<5>().0)
        {
            for (x, lane) in row.iter_mut().enumerate() {
                *lane = source[x] ^ (!source[(x + 1) % 5] & source[(x + 2) % 5]);
            }
        }
        state[0] ^= constant;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shake128_matches_reference_across_two_blocks() {
        let mut shake = Shake::new(std::array::from_fn(|index| index as u8));
        let result: Vec<_> = (0..86)
            .flat_map(|_| shake.next_u16().to_be_bytes())
            .collect();
        assert_eq!(
            &result[..16],
            b"\x98\x48\x19\x46\xde\x85\xc6\x70\xa7\xa8\x44\x32\xab\x40\x91\xa8"
        );
        assert_eq!(&result[164..], b"\x37\x0b\x43\xc9\xda\x5e\x2a\x19");
    }
}
