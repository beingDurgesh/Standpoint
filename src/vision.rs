//! Operations on the immutable packed RGB body authenticated by the HOST receiver.
use crate::{
    Fault, Result,
    environment::{Executable, FileIdentity, dependency_result},
    frame::Frame,
    require,
};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{MemfdFlags, OFlags, fcntl_setfl, memfd_create};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{ErrorKind, Read, Seek, Write},
    path::Path,
    process::{Child, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Top-left origin, width and height in pixels of the published drawable.
pub type BoxPx = (usize, usize, usize, usize);

const TESSDATA: &str = "/usr/share/tesseract-ocr/5/tessdata";
const OCR_DATA_UNAVAILABLE: &str = "ocr_data_unavailable";
const OCR_BINARY_UNAVAILABLE: &str = "ocr_binary_unavailable";

struct Ocr {
    binary: Executable,
    english: FileIdentity,
}

impl Ocr {
    fn english_data(directory: &Path) -> Result<FileIdentity> {
        let expected = directory.join("eng.traineddata");
        let (english, file) = FileIdentity::open(&expected, directory, OCR_DATA_UNAVAILABLE)?;
        require(
            english.path == expected && file.metadata()?.len() > 0,
            OCR_DATA_UNAVAILABLE,
        )?;
        Ok(english)
    }

    fn resolve() -> Result<Self> {
        let english = Self::english_data(Path::new(TESSDATA))?;
        let binary = Executable::system("tesseract", OCR_BINARY_UNAVAILABLE)?;
        Ok(Self { binary, english })
    }
}

pub(crate) fn ocr_dependency() -> Value {
    dependency_result(Ocr::resolve().map(
        |ocr| json!({"status":"resolved","image":ocr.binary.image,"english_data":ocr.english}),
    ))
}

#[derive(Debug, Serialize)]
pub struct Description<'a> {
    schema: &'static str,
    frame_sha256: &'a str,
    width: u16,
    height: u16,
    changed: Option<bool>,
    changed_regions: Vec<Region>,
    crops: &'static [BoxPx],
    timing_us: u64,
}

#[derive(Debug, Serialize)]
struct Region {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

pub struct Raster<'a> {
    frame: &'a Frame,
    rgb: &'a [u8],
}

impl<'a> Raster<'a> {
    pub fn new(frame: &'a Frame, rgb: &'a [u8]) -> Result<Self> {
        frame.verify(&frame.session, rgb.len())?;
        Ok(Self { frame, rgb })
    }

    pub fn describe(&self, previous: Option<Self>) -> Result<Description<'a>> {
        let start = Instant::now();
        let f = self.frame;
        let mut regions = Vec::new();
        if let Some(ref previous) = previous {
            let p = previous.frame;
            require(
                p.host == f.host
                    && p.session == f.session
                    && p.xid == f.xid
                    && p.pid == f.pid
                    && p.start_time == f.start_time
                    && p.geometry_epoch == f.geometry_epoch
                    && p.control_epoch == f.control_epoch
                    && p.width == f.width
                    && p.height == f.height
                    && p.depth == f.depth
                    && p.bpp == f.bpp
                    && p.sequence < f.sequence
                    && p.frame_id != f.frame_id,
                "incomparable_frames",
            )?;
            // One tight axis-aligned rectangle around all differing RGB pixels.
            let (mut left, mut top) = (usize::from(f.width), usize::from(f.height));
            let (mut right, mut bottom) = (0, 0);
            for (y, (a, b)) in self
                .rgb
                .chunks_exact(f.stride)
                .zip(previous.rgb.chunks_exact(f.stride))
                .enumerate()
            {
                if a == b {
                    continue;
                }
                top = top.min(y);
                bottom = y + 1;
                for (x, (cur, old)) in a
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .zip(b.as_chunks::<3>().0)
                    .enumerate()
                {
                    if cur != old {
                        left = left.min(x);
                        right = right.max(x + 1);
                    }
                }
            }
            if bottom > top {
                regions.push(Region {
                    x: left,
                    y: top,
                    w: right - left,
                    h: bottom - top,
                });
            }
        }
        Ok(Description {
            schema: "ve.cu_describe/v1",
            frame_sha256: &f.sha256,
            width: f.width,
            height: f.height,
            changed: previous.map(|_| !regions.is_empty()),
            changed_regions: regions,
            crops: &[],
            timing_us: start.elapsed().as_micros() as u64,
        })
    }

    pub fn crop(&self, area: Option<BoxPx>) -> Result<Crop<'a>> {
        let (width, height) = (
            usize::from(self.frame.width),
            usize::from(self.frame.height),
        );
        let (x, y, w, h) = area.unwrap_or((0, 0, width, height));
        require(
            w > 0
                && h > 0
                && x.checked_add(w).is_some_and(|end| end <= width)
                && y.checked_add(h).is_some_and(|end| end <= height),
            "invalid_crop",
        )?;
        // Width and height now fit u16; row and byte offsets fit the parent's verified extent.
        Ok(Crop {
            rows: &self.rgb[y * self.frame.stride..(y + h) * self.frame.stride],
            stride: self.frame.stride,
            offset: x * 3,
            width: w,
            height: h,
        })
    }
}

/// Borrowed parent rows. Horizontal crops keep the parent's stride and skip its margins.
pub struct Crop<'a> {
    rows: &'a [u8],
    stride: usize,
    offset: usize,
    width: usize,
    height: usize,
}
impl Crop<'_> {
    pub fn rows(&self) -> impl Iterator<Item = &[u8]> {
        self.rows
            .chunks_exact(self.stride)
            .map(|row| &row[self.offset..self.offset + self.width * 3])
    }

    fn encode(&self, out: impl Write) -> Result<()> {
        let mut encoder = png::Encoder::new(out, self.width as u32, self.height as u32);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder.write_header().map_err(Fault::runtime)?;
        let mut stream = writer.stream_writer().map_err(Fault::runtime)?;
        for row in self.rows() {
            stream.write_all(row)?;
        }
        stream.finish().map_err(Fault::runtime)?;
        writer.finish().map_err(Fault::runtime)
    }

    pub fn png(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }

    pub fn ocr(&self) -> Result<String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        // An anonymous seekable stdin avoids a blocked input writer if the child stalls.
        let mut input = File::from(
            memfd_create("standpoint-ocr", MemfdFlags::CLOEXEC).map_err(Fault::runtime)?,
        );
        let ocr = Ocr::resolve()?;
        self.encode(&mut input)?;
        input.rewind()?;
        remaining(deadline)?;
        ocr.english.unchanged(OCR_DATA_UNAVAILABLE)?;
        let child = ocr
            .binary
            .command()
            .env_clear()
            .env("OMP_THREAD_LIMIT", "1")
            .args(["stdin", "stdout", "--tessdata-dir"])
            .arg(Path::new(TESSDATA))
            .args([
                "-l",
                "eng",
                "--psm",
                "6",
                "-c",
                "preserve_interword_spaces=1",
            ])
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| match e.kind() {
                ErrorKind::NotFound | ErrorKind::PermissionDenied => {
                    Fault::refuse(OCR_BINARY_UNAVAILABLE)
                }
                _ => Fault::runtime(e),
            })?;
        let text = OcrChild(child).text(deadline);
        ocr.english.unchanged(OCR_DATA_UNAVAILABLE)?;
        text
    }
}
fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .ok_or_else(|| Fault::refuse("ocr_timeout"))
}
struct OcrChild(Child);
impl Drop for OcrChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl OcrChild {
    fn text(&mut self, deadline: Instant) -> Result<String> {
        let mut stdout = self
            .0
            .stdout
            .take()
            .ok_or_else(|| Fault::runtime("missing OCR stdout"))?;
        fcntl_setfl(&stdout, OFlags::NONBLOCK).map_err(Fault::runtime)?;
        let mut bytes = Vec::new();
        let mut buf = [0; 8192];
        loop {
            remaining(deadline)?;
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    require(bytes.len() + n <= 64 * 1024, "ocr_output_limit")?;
                    bytes.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let mut fds = [PollFd::new(&stdout, PollFlags::IN | PollFlags::HUP)];
                    let timeout = remaining(deadline)?.try_into().map_err(Fault::runtime)?;
                    match poll(&mut fds, Some(&timeout)) {
                        Ok(0) => return Err(Fault::refuse("ocr_timeout")),
                        Ok(_) | Err(rustix::io::Errno::INTR) => continue,
                        Err(err) => return Err(Fault::runtime(err)),
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        let mut delay = Duration::from_millis(1);
        loop {
            let time_left = remaining(deadline)?;
            if let Some(status) = self.0.try_wait()? {
                require(status.success(), "ocr_child_failed")?;
                break;
            }
            thread::sleep(delay.min(time_left));
            delay = (delay * 2).min(Duration::from_millis(32));
        }
        let mut text = String::from_utf8(bytes).map_err(|_| Fault::refuse("ocr_invalid_utf8"))?;
        text.truncate(text.trim_end_matches(['\n', '\x0c']).len());
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn missing_english_data_is_unavailable() {
        let absent = std::env::temp_dir().join(crate::token().unwrap());
        assert_eq!(
            Ocr::english_data(&absent).unwrap_err().code,
            OCR_DATA_UNAVAILABLE
        );
    }

    #[test]
    fn ocr_supervisor_limits_output_and_reaps_children() {
        let run = |program: &str, budget: Duration| {
            let child = Command::new("/bin/sh")
                .args(["-c", program])
                .env_clear()
                .env("PATH", "/usr/bin")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let pid = child.id();
            let result = OcrChild(child).text(Instant::now() + budget);
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
            result
        };
        let budget = Duration::from_secs(2);
        assert_eq!(
            run(r"printf 'left  right\n\f'", budget).unwrap(),
            "left  right"
        );
        for (program, reason) in [
            ("exec head -c 70000 /dev/zero", "ocr_output_limit"),
            (r"printf '\377'", "ocr_invalid_utf8"),
            ("exit 9", "ocr_child_failed"),
        ] {
            assert_eq!(run(program, budget).unwrap_err().code, reason);
        }
        for program in ["exec sleep 30", "exec sleep 30 >&-"] {
            assert_eq!(
                run(program, Duration::from_millis(50)).unwrap_err().code,
                "ocr_timeout"
            );
        }
    }
}
