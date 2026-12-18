use md5::{Digest, Md5};

pub(super) fn evp_bytes_to_key(password: &str, key_len: usize) -> [u8; 32] {
    let mut key = [0; 32];
    let first = Md5::digest(password.as_bytes());
    key[..16].copy_from_slice(&first);
    if key_len == 32 {
        let mut md5 = Md5::new();
        md5.update(first);
        md5.update(password.as_bytes());
        key[16..].copy_from_slice(&md5.finalize());
    }
    key
}

