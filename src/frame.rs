use crate::{Fault, Result, hex, require};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Instant;
use x11rb::protocol::xproto::{Format, ImageOrder, VisualClass, Visualtype};

pub const MAX_BODY: usize = 32 * 1024 * 1024;
pub fn digest(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}
pub fn extent(w: u16, h: u16) -> Result<usize> {
    let n = usize::from(w)
        .checked_mul(usize::from(h))
        .and_then(|pixels| pixels.checked_mul(3))
        .ok_or_else(|| Fault::refuse("invalid_extent"))?;
    require(n > 0 && n <= MAX_BODY, "invalid_extent")?;
    Ok(n)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub session: String,
    pub host: String,
    pub pid: u32,
    pub start_time: u64,
    pub frame_id: String,
    pub sequence: u64,
    pub geometry_epoch: u64,
    pub control_epoch: u64,
    pub xid: u32,
    pub width: u16,
    pub height: u16,
    pub stride: usize,
    pub depth: u8,
    pub bpp: u8,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<crate::vm::Viewport>,
    pub sha256: String,
    pub capture_ns: u64,
    pub normalize_ns: u64,
    pub hash_ns: u64,
    pub publish_ns: u64,
}
impl Frame {
    pub fn verify(&self, session: &str, size: usize) -> Result<()> {
        require(
            self.session == session
                && self.host.len() == 48
                && self.pid > 1
                && self.start_time > 0
                && self.geometry_epoch > 0
                && self.control_epoch > 0
                && self.xid != 0
                && self.sequence != 0
                && self.frame_id.len() == 48
                && matches!(self.bpp, 16 | 24 | 32)
                && self.depth > 0
                && self.depth <= self.bpp
                && match &self.guest {
                    None => self.source == "x11.GetImage",
                    Some(v) => {
                        self.source == "remote_viewer"
                            && v.valid(self.width, self.height)
                            && self.depth == 24
                            && self.bpp == 24
                    }
                }
                && self.stride == usize::from(self.width) * 3
                && extent(self.width, self.height)? == size
                && self.sha256.len() == 64
                && self.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid_frame",
        )
    }
}
pub fn ns(s: Instant) -> u64 {
    s.elapsed().as_nanos() as u64
}
pub fn normalize(
    w: u16,
    h: u16,
    fmt: Format,
    v: Visualtype,
    order: ImageOrder,
    raw: &[u8],
) -> Result<Vec<u8>> {
    let n = extent(w, h)?;
    require(
        v.class == VisualClass::TRUE_COLOR
            && matches!(fmt.bits_per_pixel, 16 | 24 | 32)
            && matches!(fmt.scanline_pad, 8 | 16 | 32),
        "unsupported_layout",
    )?;
    let masks = [v.red_mask, v.green_mask, v.blue_mask];
    for (i, &m) in masks.iter().enumerate() {
        require(
            m != 0
                && m.leading_zeros() >= 32 - u32::from(fmt.bits_per_pixel)
                && (m >> m.trailing_zeros())
                    .checked_add(1)
                    .is_some_and(|x| x.is_power_of_two())
                && masks[..i].iter().all(|other| m & other == 0),
            "unsupported_visual",
        )?;
    }
    let bpp = usize::from(fmt.bits_per_pixel / 8);
    let stride = (usize::from(w) * bpp).next_multiple_of(usize::from(fmt.scanline_pad / 8));
    let len = stride * usize::from(h);
    require(raw.len() == len.next_multiple_of(4), "invalid_stride")?;
    let mut rgb = Vec::with_capacity(n);
    for line in raw[..len].chunks_exact(stride) {
        for pixel in line[..usize::from(w) * bpp].chunks_exact(bpp) {
            if bpp == 4 && order == ImageOrder::LSB_FIRST && masks == [0xff0000, 0xff00, 0xff] {
                rgb.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
                continue;
            }
            let mut word = 0u32;
            for (i, b) in pixel.iter().enumerate() {
                let pos = if order == ImageOrder::LSB_FIRST {
                    i
                } else {
                    bpp - 1 - i
                };
                word |= u32::from(*b) << (8 * pos);
            }
            for mask in masks {
                let shift = mask.trailing_zeros();
                let max = u64::from(mask >> shift);
                rgb.push(((u64::from((word & mask) >> shift) * 255 + max / 2) / max) as u8);
            }
        }
    }
    if rgb.len() != n {
        return Err(Fault::refuse("invalid_extent"));
    }
    Ok(rgb)
}
