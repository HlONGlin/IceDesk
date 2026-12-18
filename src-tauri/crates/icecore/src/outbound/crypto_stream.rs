use std::sync::Arc;

use aes_gcm::aes::{
    cipher::{Block, BlockEncrypt, KeyInit},
    Aes128, Aes256,
};

pub(super) const BLOCK: usize = 16;

#[derive(Clone, Copy)]
pub(super) enum Mode {
    #[cfg(any(
        feature = "proto-shadowsocks",
        feature = "proto-ssr",
        feature = "proto-vmess"
    ))]
    Cfb,
    #[cfg(any(
        feature = "proto-shadowsocks",
        feature = "proto-ssr",
        feature = "proto-ssh",
        feature = "proto-vless"
    ))]
    Ctr,
}

#[derive(Clone)]
pub(super) enum Aes {
    Key128(Arc<Aes128>),
    Key256(Arc<Aes256>),
}

impl Aes {
    pub(super) fn new(key: &[u8]) -> Self {
        if key.len() == 16 {
            Self::Key128(Arc::new(Aes128::new_from_slice(key).expect("AES-128 key")))
        } else {
            Self::Key256(Arc::new(Aes256::new_from_slice(key).expect("AES-256 key")))
        }
    }

    pub(super) fn encrypt(&self, block: &mut [u8; BLOCK]) {
        let mut value = Block::<Aes128>::from(*block);
        match self {
            Self::Key128(key) => key.encrypt_block(&mut value),
            Self::Key256(key) => key.encrypt_block(&mut value),
        }
        block.copy_from_slice(&value);
    }
}

#[derive(Clone)]
pub(super) struct Cipher {
    register: [u8; BLOCK],
    mask: [u8; BLOCK],
    offset: usize,
}

impl Cipher {
    pub(super) fn new(iv: [u8; BLOCK]) -> Self {
        Self {
            register: iv,
            mask: [0; BLOCK],
            offset: BLOCK,
        }
    }

    #[cfg(feature = "proto-vmess")]
    pub(super) fn cfb(&mut self, aes: &Aes, bytes: &mut [u8], encrypt: bool) {
        self.apply(aes, Mode::Cfb, bytes, encrypt);
    }

    pub(super) fn apply(&mut self, aes: &Aes, mode: Mode, mut bytes: &mut [u8], encrypt: bool) {
        let cfb = match mode {
            #[cfg(any(
                feature = "proto-shadowsocks",
                feature = "proto-ssr",
                feature = "proto-vmess"
            ))]
            Mode::Cfb => true,
            #[cfg(any(
                feature = "proto-shadowsocks",
                feature = "proto-ssr",
                feature = "proto-ssh",
                feature = "proto-vless"
            ))]
            Mode::Ctr => false,
        };
        while !bytes.is_empty() {
            if self.offset == BLOCK {
                self.mask = self.register;
                aes.encrypt(&mut self.mask);
                if !cfb {
                    self.register = u128::from_be_bytes(self.register)
                        .wrapping_add(1)
                        .to_be_bytes();
                }
                self.offset = 0;
            }
            let end = (self.offset + bytes.len()).min(BLOCK);
            let (chunk, rest) = bytes.split_at_mut(end - self.offset);
            let feedback = &mut self.register[self.offset..end];
            if cfb && !encrypt {
                feedback.copy_from_slice(chunk);
            }
            for (byte, mask) in chunk.iter_mut().zip(&self.mask[self.offset..end]) {
                *byte ^= mask;
            }
            if cfb && encrypt {
                feedback.copy_from_slice(chunk);
            }
            self.offset = end;
            bytes = rest;
        }
    }
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-ssr"
))]
#[derive(Clone)]
pub(super) struct Rc4 {
    permutation: [u8; 256],
    i: u8,
    j: u8,
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-ssr"
))]
impl Rc4 {
    pub(super) fn new(key: &[u8]) -> Self {
        let mut permutation = std::array::from_fn(|i| i as u8);
        let mut j = 0u8;
        for i in 0..256 {
            j = j
                .wrapping_add(permutation[i])
                .wrapping_add(key[i % key.len()]);
            permutation.swap(i, usize::from(j));
        }
        Self {
            permutation,
            i: 0,
            j: 0,
        }
    }

    pub(super) fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            self.i = self.i.wrapping_add(1);
            let i = usize::from(self.i);
            self.j = self.j.wrapping_add(self.permutation[i]);
            let j = usize::from(self.j);
            self.permutation.swap(i, j);
            *byte ^= self.permutation
                [usize::from(self.permutation[i].wrapping_add(self.permutation[j]))];
        }
    }
}
