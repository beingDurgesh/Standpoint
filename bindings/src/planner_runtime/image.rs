use super::attest::Bytes;
use standpoint_engine::{
    Fault, Result, frame,
    planner::{CappedBuffer, FrameIdentity},
    require,
};
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

const MAX_PNG: usize = 32 * 1024 * 1024;

fn png_fault(error: png::EncodingError, stage: &str) -> Fault {
    match error {
        png::EncodingError::IoError(e) if e.to_string() == "buffer_limit" => {
            Fault::refuse("png_limit")
        }
        _ => Fault::runtime(stage),
    }
}

pub(super) fn attach(path: &Path, rgb: &[u8], identity: &FrameIdentity) -> Result<Bytes> {
    let (width, height) = (identity.width, identity.height);
    require(
        rgb.len() == frame::extent(width, height)?,
        "unbound_rgb_extent",
    )?;
    let mut png = CappedBuffer::<MAX_PNG>::default();
    let mut encoder = png::Encoder::new(&mut png, width.into(), height.into());
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|e| png_fault(e, "png_header"))?;
    writer
        .write_image_data(rgb)
        .map_err(|e| png_fault(e, "png_encode"))?;
    writer.finish().map_err(|e| png_fault(e, "png_finish"))?;
    let bytes = Bytes::from(png.bytes());
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(png.bytes())?;
    Ok(bytes)
}
