use crate::error::Result;
use std::{fs, io::Read, path::Path};

pub fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    fs::File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut output)?;
    if output.len() > limit {
        return Err(crate::error::Error::TooLarge);
    }
    Ok(output)
}
