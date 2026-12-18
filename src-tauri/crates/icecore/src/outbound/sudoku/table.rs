use std::{io, sync::Arc};

use bytes::{Buf, Bytes, BytesMut};
use rand::{
    seq::{IndexedRandom, SliceRandom},
    Rng,
};
use sha2::{Digest, Sha256};

use super::go_rng_seed::SEED;
use crate::{
    error::{CoreError, Result},
    outbound::frame::Codec,
};

type Grid = [u8; 16];

pub(super) struct Table {
    clues: [Vec<[u8; 4]>; 256],
    grids: [[u64; 5]; 64],
}

impl Table {
    pub(super) fn new(key: &str) -> Self {
        let mut grids = Vec::with_capacity(288);
        enumerate(&mut [4; 16], 0, &mut grids);
        let hash = Sha256::digest(key);
        let mut rng = GoRandom::new(i64::from_be_bytes(hash[..8].try_into().unwrap()));
        for index in (1..grids.len()).rev() {
            grids.swap(index, rng.below((index + 1) as u32));
        }
        let mut table = Self {
            clues: std::array::from_fn(|_| Vec::new()),
            grids: [[0; 5]; 64],
        };
        for (rank, grid) in grids.iter().enumerate() {
            for (position, &value) in grid.iter().enumerate() {
                table.grids[position * 4 + usize::from(value)][rank / 64] |= 1 << (rank % 64);
            }
        }
        for (rank, grid) in grids[..256].iter().enumerate() {
            for a in 0..13 {
                for b in a + 1..14 {
                    for c in b + 1..15 {
                        for d in c + 1..16 {
                            let clues = [a, b, c, d].map(|pos| pos * 4 + grid[usize::from(pos)]);
                            if table.solve(clues).is_some() {
                                table.clues[rank].push(clues);
                            }
                        }
                    }
                }
            }
        }
        table
    }

    fn solve(&self, clues: [u8; 4]) -> Option<u8> {
        let [a, b, c, d] = clues.map(|clue| &self.grids[usize::from(clue)]);
        let mut solution = None;
        for index in 0..5 {
            let shared = a[index] & b[index] & c[index] & d[index];
            if shared == 0 {
                continue;
            }
            if index == 4 || solution.is_some() || !shared.is_power_of_two() {
                return None;
            }
            solution = Some((index * 64 + shared.trailing_zeros() as usize) as u8);
        }
        solution
    }
}

fn enumerate(grid: &mut Grid, cell: usize, layouts: &mut Vec<Grid>) {
    if cell == grid.len() {
        layouts.push(*grid);
        return;
    }
    let row = cell / 4;
    let column = cell % 4;
    let block = row / 2 * 8 + column / 2 * 2;
    for value in 0..4 {
        if (0..4).any(|i| {
            grid[4 * row + i] == value
                || grid[4 * i + column] == value
                || grid[block + 4 * (i / 2) + i % 2] == value
        }) {
            continue;
        }
        grid[cell] = value;
        enumerate(grid, cell + 1, layouts);
        grid[cell] = 4;
    }
}

struct GoRandom {
    state: [i64; 607],
    tap: usize,
    feed: usize,
}

impl GoRandom {
    fn new(seed: i64) -> Self {
        const MODULUS: i64 = (1 << 31) - 1;
        let mut next = seed.rem_euclid(MODULUS);
        if next == 0 {
            next = 89_482_311;
        }
        let mut step = || {
            next = next * 48_271 % MODULUS;
            next
        };
        for _ in 0..20 {
            step();
        }
        let state = SEED.map(|cooked| (step() << 40) ^ (step() << 20) ^ step() ^ cooked);
        Self {
            state,
            tap: 0,
            feed: 607 - 273,
        }
    }

    fn below(&mut self, n: u32) -> usize {
        let threshold = n.wrapping_neg() % n;
        loop {
            self.tap = (self.tap + 606) % 607;
            self.feed = (self.feed + 606) % 607;
            let value = self.state[self.feed].wrapping_add(self.state[self.tap]);
            self.state[self.feed] = value;
            let random = ((value as u64) >> 31) as u32;
            let product = u64::from(random) * u64::from(n);
            if product as u32 >= threshold {
                return (product >> 32) as usize;
            }
        }
    }
}

#[derive(Clone)]
pub(super) enum Layout {
    Ascii,
    Entropy,
    Custom(Arc<Custom>),
}

pub(super) struct Custom {
    hints: [u8; 64],
    clues: [u8; 256],
    padding: Vec<u8>,
}

impl Layout {
    pub(super) fn with_pattern(&self, pattern: &str) -> Result<Self> {
        if matches!(self, Self::Ascii) || pattern.trim().is_empty() {
            return Ok(self.clone());
        }
        let invalid = || {
            CoreError::InvalidConfig("Sudoku custom table requires 2 x, 2 p and 4 v symbols".into())
        };
        let pattern: Vec<_> = pattern
            .trim()
            .bytes()
            .filter(|&byte| byte != b' ')
            .collect();
        if pattern.len() != 8 {
            return Err(invalid());
        }
        let mut fixed = 0_u8;
        let mut positions = Vec::with_capacity(4);
        let mut values = Vec::with_capacity(2);
        for (index, symbol) in pattern.into_iter().enumerate() {
            let bit = 1_u8 << (7 - index);
            match symbol.to_ascii_lowercase() {
                b'x' => fixed |= bit,
                b'v' => positions.push(bit),
                b'p' => values.push(bit),
                _ => return Err(invalid()),
            }
        }
        if fixed.count_ones() != 2 || positions.len() != 4 || values.len() != 2 {
            return Err(invalid());
        }
        let mut clues = [u8::MAX; 256];
        let hints = std::array::from_fn(|clue| {
            let bits = positions.iter().chain(&values).enumerate();
            let hint = bits.fold(fixed, |wire, (index, bit)| {
                if clue & (1 << (5 - index)) != 0 {
                    wire | bit
                } else {
                    wire
                }
            });
            clues[usize::from(hint)] = clue as u8;
            hint
        });
        let padding = (0_u8..=255)
            .filter(|byte| (byte & fixed).count_ones() == 1 && byte.count_ones() >= 5)
            .collect();
        Ok(Self::Custom(Arc::new(Custom {
            hints,
            clues,
            padding,
        })))
    }

    fn encode(&self, clue: u8) -> u8 {
        let pos = clue >> 2;
        let value = clue & 3;
        match self {
            Self::Ascii => {
                let wire = 0x40 | (value << 4) | pos;
                if wire == 0x7f {
                    b'\n'
                } else {
                    wire
                }
            }
            Self::Entropy => (value << 5) | pos,
            Self::Custom(layout) => layout.hints[usize::from(clue)],
        }
    }

    fn decode(&self, wire: u8) -> io::Result<Option<u8>> {
        let pos = (wire & 15) << 2;
        match self {
            Self::Ascii if wire == b'\n' => Ok(Some(63)),
            Self::Ascii if (0x40..0x7f).contains(&wire) => Ok(Some(pos | ((wire >> 4) & 3))),
            Self::Ascii if wire & 0x40 != 0 => Err(invalid_puzzle()),
            Self::Entropy if wire & 0x90 == 0 => Ok(Some(pos | ((wire >> 5) & 3))),
            Self::Custom(layout) => {
                let clue = layout.clues[usize::from(wire)];
                Ok((clue != u8::MAX).then_some(clue))
            }
            _ => Ok(None),
        }
    }

    fn padding(&self, rng: &mut impl Rng) -> u8 {
        match self {
            Self::Ascii => rng.random_range(0x20..0x40),
            Self::Entropy => {
                let marker = if rng.random() { 0x80 } else { 0x10 };
                marker | rng.random_range(0..8)
            }
            Self::Custom(layout) => *layout.padding.choose(rng).expect("validated padding pool"),
        }
    }
}

fn invalid_puzzle() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Sudoku clues")
}

pub(super) struct PuzzleCodec {
    table: Arc<Table>,
    read: Layout,
    write: Layout,
    padding: f64,
    clues: [u8; 4],
    count: usize,
}

impl PuzzleCodec {
    pub(super) fn new(table: Arc<Table>, read: Layout, write: Layout, padding: f64) -> Self {
        Self {
            table,
            read,
            write,
            padding,
            clues: [0; 4],
            count: 0,
        }
    }
}

impl Codec for PuzzleCodec {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if input.is_empty() {
            return Ok(None);
        }
        let mut plain = BytesMut::with_capacity((self.count + input.len()) / 4);
        while input.has_remaining() {
            let Some(clue) = self.read.decode(input.get_u8())? else {
                continue;
            };
            self.clues[self.count] = clue;
            self.count += 1;
            if self.count == 4 {
                let value = self.table.solve(self.clues).ok_or_else(invalid_puzzle)?;
                plain.extend_from_slice(&[value]);
                self.count = 0;
            }
        }
        Ok(Some(plain.freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let len = input.len().min(16384);
        let mut rng = rand::rng();
        output.reserve(len * if self.padding == 0.0 { 4 } else { 9 });
        for &value in &input[..len] {
            let mut clues = *self.table.clues[usize::from(value)]
                .choose(&mut rng)
                .ok_or_else(invalid_puzzle)?;
            clues.shuffle(&mut rng);
            if rng.random_bool(self.padding) {
                output.push(self.write.padding(&mut rng));
            }
            for clue in clues {
                if rng.random_bool(self.padding) {
                    output.push(self.write.padding(&mut rng));
                }
                output.push(self.write.encode(clue));
            }
        }
        Ok(len)
    }

    fn at_boundary(&self) -> bool {
        self.count == 0
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[test]
    fn custom_layout_round_trips_every_byte_with_padding() {
        let table = Arc::new(Table::new("custom fixture"));
        let layout = Layout::Entropy.with_pattern("xppxvvvv").unwrap();
        assert_eq!(layout.encode(0), 0x90);
        assert_eq!(layout.encode(63), 0xff);
        assert!(Layout::Entropy.with_pattern("xppxvvvx").is_err());
        let mut codec = PuzzleCodec::new(table, layout.clone(), layout, 0.67);
        let input: Vec<u8> = (0..=255).collect();
        let mut wire = Vec::new();
        assert_eq!(codec.encode(&input, &mut wire).unwrap(), input.len());
        assert_eq!(
            codec
                .decode(&mut BytesMut::from(wire.as_slice()))
                .unwrap()
                .unwrap(),
            input
        );
    }

    #[test]
    fn shuffled_grid_mapping_matches_go_reference() {
        let table = Table::new("local test key");
        let fixtures = [
            (0, [0x60, 0x52, 0x54, 0x4b]),
            (1, [0x50, 0x73, 0x49, 0x6a]),
            (42, [0x40, 0x52, 0x64, 0x7a]),
            (255, [0x70, 0x61, 0x48, 0x5a]),
        ];
        for (value, clues) in fixtures {
            assert_eq!(
                table.clues[value][0].map(|clue| Layout::Ascii.encode(clue)),
                clues
            );
            assert_eq!(
                table.solve(clues.map(|wire| Layout::Ascii.decode(wire).unwrap().unwrap())),
                Some(value as u8)
            );
        }
    }
}
