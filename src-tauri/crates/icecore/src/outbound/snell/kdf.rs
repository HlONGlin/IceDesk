use blake2::{digest::consts::U32, Blake2b, Blake2b512, Digest};

const BLOCKS: usize = 8;
const SEGMENT: usize = 2;
const PASSES: usize = 3;
type Block = [u64; 128];

// RFC 9106 Argon2id v1.3 with the fixed Snell parameters and one lane.
pub(super) fn derive(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut initial = Blake2b512::new();
    for field in [1u32, 32, BLOCKS as u32, PASSES as u32, 0x13, 2] {
        initial.update(field.to_le_bytes());
    }
    for field in [password, salt, &[], &[]] {
        initial.update((field.len() as u32).to_le_bytes());
        initial.update(field);
    }
    let initial = initial.finalize();
    let mut memory = [[0u64; 128]; BLOCKS];
    for (index, block) in memory[..2].iter_mut().enumerate() {
        let mut hash = Blake2b512::new();
        hash.update(1024u32.to_le_bytes());
        hash.update(initial);
        hash.update((index as u32).to_le_bytes());
        hash.update(0u32.to_le_bytes());
        let mut digest = hash.finalize();
        for chunk in block[..120].chunks_mut(4) {
            for (word, bytes) in chunk.iter_mut().zip(digest[..32].as_chunks::<8>().0) {
                *word = u64::from_le_bytes(*bytes);
            }
            digest = Blake2b512::digest(digest);
        }
        for (word, bytes) in block[120..]
            .iter_mut()
            .zip(digest.as_slice().as_chunks::<8>().0)
        {
            *word = u64::from_le_bytes(*bytes);
        }
    }

    for pass in 0..PASSES {
        for slice in 0..4 {
            if pass == 0 && slice == 0 {
                continue;
            }
            let addresses = (pass == 0 && slice == 1).then(|| {
                let zero = [0; 128];
                let mut input = [0; 128];
                input[..7].copy_from_slice(&[
                    0,
                    0,
                    slice as u64,
                    BLOCKS as u64,
                    PASSES as u64,
                    2,
                    1,
                ]);
                compress(&zero, &compress(&zero, &input))
            });
            for position in 0..SEGMENT {
                let current = slice * SEGMENT + position;
                let previous = (current + BLOCKS - 1) % BLOCKS;
                let random = addresses
                    .as_ref()
                    .map_or(memory[previous][0], |value| value[position]);
                let random = u64::from(random as u32);
                let area = if pass == 0 {
                    current - 1
                } else {
                    BLOCKS - SEGMENT + position - 1
                };
                let relative =
                    area - 1 - ((area as u64 * ((random * random) >> 32)) >> 32) as usize;
                let start = if pass == 0 { 0 } else { (slice + 1) * SEGMENT };
                let result = compress(&memory[previous], &memory[(start + relative) % BLOCKS]);
                if pass == 0 {
                    memory[current] = result;
                } else {
                    for (word, value) in memory[current].iter_mut().zip(result) {
                        *word ^= value;
                    }
                }
            }
        }
    }
    let mut key = Blake2b::<U32>::new();
    key.update(32u32.to_le_bytes());
    for word in memory[BLOCKS - 1] {
        key.update(word.to_le_bytes());
    }
    key.finalize().into()
}

fn compress(a: &Block, b: &Block) -> Block {
    let xor = std::array::from_fn(|index| a[index] ^ b[index]);
    let mut block: Block = xor;
    for row in block.as_chunks_mut::<16>().0 {
        permute(row);
    }
    for i in 0..8 {
        let indices = std::array::from_fn(|index| (index / 2) * 16 + i * 2 + index % 2);
        let mut column = indices.map(|index| block[index]);
        permute(&mut column);
        for (index, word) in indices.into_iter().zip(column) {
            block[index] = word;
        }
    }
    for (word, value) in block.iter_mut().zip(xor) {
        *word ^= value;
    }
    block
}

fn permute(words: &mut [u64; 16]) {
    for [a, b, c, d] in [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ] {
        for [first, second] in [[32, 24], [16, 63]] {
            words[a] = blamka(words[a], words[b]);
            words[d] = (words[d] ^ words[a]).rotate_right(first);
            words[c] = blamka(words[c], words[d]);
            words[b] = (words[b] ^ words[c]).rotate_right(second);
        }
    }
}

fn blamka(a: u64, b: u64) -> u64 {
    a.wrapping_add(b).wrapping_add(
        u64::from(a as u32)
            .wrapping_mul(u64::from(b as u32))
            .wrapping_mul(2),
    )
}
