use std::path::Path;

use image::{DynamicImage, ImageReader, Limits};

use crate::error::{Error, Result};

const MAX_IMAGE_BYTES: usize = 32 * 1024 * 1024;

fn decode(images: Vec<DynamicImage>) -> Result<String> {
    let mut values = Vec::new();
    for image in images {
        let grayscale = image.to_luma8();
        let mut prepared = rqrr::PreparedImage::prepare(grayscale);
        for grid in prepared.detect_grids() {
            if let Ok((_, text)) = grid.decode() {
                if !values.contains(&text) {
                    values.push(text);
                }
            }
        }
    }
    if values.is_empty() {
        return Err(Error::NoNodes);
    }
    Ok(values.join("\n"))
}

pub fn image_file(path: &Path) -> Result<String> {
    let bytes = crate::storage::paths::read_limited(path, MAX_IMAGE_BYTES)?;
    let mut reader = ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    decode(vec![reader.decode().map_err(|_| Error::InvalidData)?])
}

pub fn screen() -> Result<String> {
    let monitors = xcap::Monitor::all().map_err(|_| Error::Platform)?;
    let images = monitors
        .into_iter()
        .filter_map(|monitor| monitor.capture_image().ok())
        .map(DynamicImage::ImageRgba8)
        .collect();
    decode(images)
}
