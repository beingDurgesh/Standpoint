//! Operations on the immutable packed RGB body authenticated by the HOST receiver.
use crate::{
    Fault, Result,
    action::mono_ns,
    budget::Calibration,
    environment::{Executable, FileIdentity},
    frame::Frame,
    require,
};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{MemfdFlags, OFlags, fcntl_setfl, memfd_create};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

/// Top-left origin, width and height in pixels of the published drawable.
pub type BoxPx = (usize, usize, usize, usize);

const MARK_VERSION: u8 = 1;
const MARK_LIMIT: usize = 128;
const MARK_CANDIDATE_LIMIT: usize = 2 * MARK_LIMIT;
const MARK_SAMPLE_LIMIT: usize = 1 << 20;
const MARK_PROBE_LIMIT: usize = 1 << 20;
const LABEL_LIMIT: usize = 64;
const LABEL_CROP_LIMIT: usize = 1024;
const LABEL_PAGE_LIMIT: usize = 1024;
const LABEL_PIXEL_LIMIT: usize = 256 * 1024;
const LABEL_CHAR_LIMIT: usize = 128;

/// Bound local OCR work by the caller's monotonic expiry and a snapshot of LOAD.
#[derive(Clone, Copy)]
pub struct OcrBudget {
    expires: Option<Instant>,
    scale: f64,
    workers: usize,
}

impl OcrBudget {
    pub fn current(expires_ns: Option<u64>) -> Self {
        let expires = expires_ns.map(|end| {
            let now = Instant::now();
            now + Duration::from_nanos(end.saturating_sub(mono_ns()))
        });
        let calibration = Calibration::process();
        Self {
            expires,
            scale: calibration.scale(),
            workers: calibration
                .cpu
                .effective_cpus
                .map_or(1, |cpus| ((cpus / 2.0) as usize).clamp(1, 4)),
        }
    }

    fn deadline(self, seconds: f64) -> Instant {
        let limit = Instant::now() + Duration::from_secs_f64(seconds);
        self.expires.map_or(limit, |expires| limit.min(expires))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VisualMarks {
    frame_id: String,
    rgb_sha256: String,
    inventory_version: u8,
    source: &'static str,
    coordinate_space: &'static str,
    width: u16,
    height: u16,
    sample_step: usize,
    limit: usize,
    scan_complete: bool,
    truncated: bool,
    omitted: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    ocr: Option<Value>,
    marks: Vec<VisualMark>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VisualMark {
    pub id: String,
    #[serde(rename = "box")]
    pub area: BoxPx,
    pub label: Option<MarkLabel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MarkLabel {
    pub text: String,
    pub trusted: bool,
}

impl MarkLabel {
    fn from_ocr(text: &str) -> Option<Self> {
        let text: String = text
            .split_whitespace()
            .filter(|word| !word.chars().any(char::is_control))
            .take(LABEL_CHAR_LIMIT)
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(LABEL_CHAR_LIMIT)
            .collect();
        (!text.is_empty()).then_some(Self {
            text,
            trusted: false,
        })
    }
}

impl VisualMark {
    fn set_label(&mut self, result: Result<Option<MarkLabel>>) {
        match result {
            Ok(label) => {
                self.label_reason = label.is_none().then(|| "ocr_no_text".into());
                self.label = label;
            }
            Err(fault) => {
                self.label = None;
                self.label_reason = Some(if fault.code == OCR_UNAVAILABLE {
                    fault.detail
                } else {
                    fault.code
                });
            }
        }
    }
}

impl VisualMarks {
    pub fn entries(&self) -> &[VisualMark] {
        &self.marks
    }

    /// Resolve within this retained frame's inventory. Input authorization is checked at dispatch.
    pub fn resolve(&self, id: &str) -> Result<(usize, usize)> {
        let mut matches = self.marks.iter().filter(|mark| mark.id == id);
        let mark = matches
            .next()
            .ok_or_else(|| Fault::refuse("unknown_visual_mark"))?;
        require(matches.next().is_none(), "ambiguous_visual_mark")?;
        let (x, y, w, h) = mark.area;
        Ok((x + w / 2, y + h / 2))
    }
}

const LIGHTER: u8 = 1;
const DARKER: u8 = 2;
const EDGE_ABOVE: u8 = LIGHTER | DARKER;
const EDGE_LEFT: u8 = 4;
const LOW_CONTRAST: u8 = 8;

fn contrast(pixel: [u8; 3], neighbor: [u8; 3]) -> u8 {
    let channel = if pixel[0].abs_diff(neighbor[0]) >= 20 {
        0
    } else if pixel[1].abs_diff(neighbor[1]) >= 20 {
        1
    } else if pixel[2].abs_diff(neighbor[2]) >= 20 {
        2
    } else {
        return if pixel.iter().zip(neighbor).any(|(&a, b)| a.abs_diff(b) >= 8) {
            LOW_CONTRAST
        } else {
            0
        };
    };
    if pixel[channel] > neighbor[channel] {
        LIGHTER
    } else {
        DARKER
    }
}

struct Edges {
    pixels: Vec<u8>,
    width: usize,
    height: usize,
    step: usize,
}

impl Edges {
    fn sample(rgb: &[u8], width: usize, height: usize) -> Self {
        let step = (1..)
            .find(|&step| width.div_ceil(step) * height.div_ceil(step) <= MARK_SAMPLE_LIMIT)
            .unwrap();
        let rgb = rgb.as_chunks::<3>().0;
        let mut pixels = Vec::with_capacity(width.div_ceil(step) * height.div_ceil(step));
        for y in (0..height).step_by(step) {
            let row = y * width;
            for x in (0..width).step_by(step) {
                let i = row + x;
                let above = if y > 0 {
                    contrast(rgb[i], rgb[i - width * step])
                } else {
                    0
                };
                let left = if x > 0 {
                    contrast(rgb[i], rgb[i - step])
                } else {
                    0
                };
                pixels.push(
                    above | (left & LOW_CONTRAST) | (u8::from(left & EDGE_ABOVE != 0) * EDGE_LEFT),
                );
            }
        }
        Self {
            pixels,
            width: width.div_ceil(step),
            height: height.div_ceil(step),
            step,
        }
    }

    fn row(&self, y: usize) -> &[u8] {
        &self.pixels[y * self.width..(y + 1) * self.width]
    }

    // Rounded corners may shorten a top edge a few samples before the sides.
    fn side(&self, y: usize, x: usize, depth: usize, before: usize, after: usize) -> Option<usize> {
        (x.saturating_sub(before).max(1)..=x.saturating_add(after).min(self.width - 1))
            .map(|column| {
                let hits = (y + 1..=y + depth)
                    .filter(|&row| self.row(row)[column] & EDGE_LEFT != 0)
                    .count();
                (hits, std::cmp::Reverse(x.abs_diff(column)), column)
            })
            .max()
            .filter(|&(hits, _, _)| hits * 2 >= depth)
            .map(|(_, _, column)| column)
    }

    fn close_box(&self, top: usize, start: usize, end: usize, budget: &mut usize) -> Option<BoxPx> {
        let min_height = 12_usize.div_ceil(self.step).max(3);
        let depth = (160 / self.step).min(self.height - 1 - top);
        if depth < min_height {
            return None;
        }
        let radius = 10_usize.div_ceil(self.step);
        let corner_depth = 12_usize.div_ceil(self.step).clamp(3, depth);
        let probe_cost = 2 * (radius + 2) * corner_depth + depth;
        *budget = budget.checked_sub(probe_cost).unwrap_or_default();
        if *budget == 0 {
            return None;
        }
        let left = self.side(top, start, corner_depth, radius, 1)?;
        let right = self.side(top, end, corner_depth, 1, radius)?;
        let width = right.checked_sub(left)?;
        if width < 12_usize.div_ceil(self.step).max(3) {
            return None;
        }
        let closing = (self.row(top)[start] & EDGE_ABOVE) ^ EDGE_ABOVE;
        let (mut left_hits, mut right_hits) = (0, 0);
        for dy in 1..=depth {
            let row = self.row(top + dy);
            if dy >= min_height
                && left_hits * 2 >= dy - 1
                && right_hits * 2 >= dy - 1
                && row[left + width / 2] & EDGE_ABOVE == closing
            {
                *budget = budget.checked_sub(width).unwrap_or_default();
                if *budget == 0 {
                    return None;
                }
                let bottom_hits = row[left..right]
                    .iter()
                    .filter(|&&edge| edge & EDGE_ABOVE == closing)
                    .count();
                if bottom_hits * 5 >= width * 3 {
                    return Some((
                        left * self.step,
                        top * self.step,
                        width * self.step,
                        dy * self.step,
                    ));
                }
            }
            left_hits += usize::from(row[left] & EDGE_LEFT != 0);
            right_hits += usize::from(row[right] & EDGE_LEFT != 0);
        }
        None
    }

    fn boxes(&self) -> (Vec<BoxPx>, bool) {
        let mut boxes = Vec::new();
        let mut budget = MARK_PROBE_LIMIT;
        let min_width = 12_usize.div_ceil(self.step).max(3);
        for y in 1..self.height {
            let mut start = 0;
            for run in self
                .row(y)
                .chunk_by(|a, b| a & EDGE_ABOVE == b & EDGE_ABOVE)
            {
                let end = start + run.len();
                if (min_width..=480 / self.step).contains(&run.len())
                    && run[0] & EDGE_ABOVE != 0
                    && let Some(area) = self.close_box(y, start, end, &mut budget)
                    && !boxes.iter().any(|&old| same_box(old, area))
                {
                    boxes.push(area);
                    // Bound comparisons even on densely tiled screens.
                    if boxes.len() == MARK_CANDIDATE_LIMIT {
                        return (boxes, false);
                    }
                }
                if budget == 0 {
                    return (boxes, false);
                }
                start = end;
            }
        }
        (boxes, true)
    }

    fn regions(&self, boxes: &mut Vec<BoxPx>) -> bool {
        let mut remaining = self.pixels.clone();
        let (width, height, step) = (self.width, self.height, self.step);
        let mut component = Vec::new();
        for start in 0..remaining.len() {
            if remaining[start] == 0 {
                continue;
            }
            if boxes.len() == MARK_CANDIDATE_LIMIT {
                return false;
            }
            remaining[start] = 0;
            component.clear();
            component.push(start);
            let (mut left, mut top) = (start % width, start / width);
            let (mut right, mut bottom) = (left, top);
            let mut cursor = 0;
            // Each sampled edge enters one component and is visited once.
            while let Some(&index) = component.get(cursor) {
                cursor += 1;
                let (x, y) = (index % width, index / width);
                left = left.min(x);
                top = top.min(y);
                right = right.max(x);
                bottom = bottom.max(y);
                for row in y.saturating_sub(1)..=(y + 1).min(height - 1) {
                    for column in x.saturating_sub(1)..=(x + 1).min(width - 1) {
                        let neighbor = row * width + column;
                        if remaining[neighbor] != 0 {
                            remaining[neighbor] = 0;
                            component.push(neighbor);
                        }
                    }
                }
            }
            let (w, h) = (right - left, bottom - top);
            let (pixel_w, pixel_h) = (w * step, h * step);
            if !(12..=480).contains(&pixel_w)
                || !(11..=160).contains(&pixel_h)
                || pixel_w > 5 * pixel_h
                || pixel_h > 2 * pixel_w
                || component.len() < 12
            {
                continue;
            }
            let mut area = (left * step, top * step, pixel_w, pixel_h);
            let central_edges = component
                .iter()
                .filter(|&&index| {
                    let (x, y) = (index % width - left, index / width - top);
                    (w / 3..=2 * w / 3).contains(&x) && (h / 3..=2 * h / 3).contains(&y)
                })
                .count();
            let outline = pixel_w >= 16 && pixel_h >= 16 && central_edges * 8 <= component.len();
            if outline
                && let Some(old) = boxes
                    .iter_mut()
                    .find(|old| same_box(**old, area) && covers(area, **old))
            {
                if area.2 * area.3 > old.2 * old.3 {
                    *old = area;
                }
                continue;
            }
            if boxes.iter().any(|&old| covers(old, area)) {
                continue;
            }
            if !outline {
                if pixel_w > 40
                    || pixel_h > 40
                    || pixel_w * 2 > pixel_h * 3
                    || pixel_h * 2 > pixel_w * 3
                {
                    continue;
                }
                // Include a little of the hit area around the glyph itself.
                let padding = (pixel_w.max(pixel_h) / 4).clamp(6, 10);
                let (x, y) = (
                    area.0.saturating_sub(padding),
                    area.1.saturating_sub(padding),
                );
                area = (
                    x,
                    y,
                    ((right * step) + padding).min((width - 1) * step + 1) - x,
                    ((bottom * step) + padding).min((height - 1) * step + 1) - y,
                );
            }
            if !boxes.iter().any(|&old| same_box(old, area)) {
                boxes.push(area);
            }
        }
        true
    }
}

fn intersection((ax, ay, aw, ah): BoxPx, (bx, by, bw, bh): BoxPx) -> usize {
    let w = (ax + aw).min(bx + bw).saturating_sub(ax.max(bx));
    let h = (ay + ah).min(by + bh).saturating_sub(ay.max(by));
    w * h
}

fn same_box(a: BoxPx, b: BoxPx) -> bool {
    // Compare against the larger area so touching or nested controls survive.
    intersection(a, b) * 4 >= (a.2 * a.3).max(b.2 * b.3) * 3
}

fn covers(outer: BoxPx, inner: BoxPx) -> bool {
    intersection(outer, inner) * 4 >= inner.2 * inner.3 * 3
}

fn inside_compact_box((x, y, w, h): BoxPx, boxes: &[BoxPx]) -> bool {
    boxes.iter().any(|&(bx, by, bw, bh)| {
        bh <= 120
            && bw >= bh
            && w * 2 <= bw
            && h * 2 <= bh
            && x > bx
            && y > by
            && x + w < bx + bw
            && y + h < by + bh
    })
}

fn spans_adjacent_boxes((x, y, w, h): BoxPx, boxes: &[BoxPx]) -> bool {
    let aligned = |(_, by, bw, bh): BoxPx| {
        by.abs_diff(y) <= 3 && (by + bh).abs_diff(y + h) <= 3 && bw + 12 <= w
    };
    boxes.iter().copied().any(|left @ (lx, _, lw, _)| {
        aligned(left)
            && lx.abs_diff(x) <= 3
            && boxes.iter().copied().any(|right @ (rx, _, rw, _)| {
                aligned(right) && rx.abs_diff(lx + lw) <= 3 && (rx + rw).abs_diff(x + w) <= 3
            })
    })
}

const TESSDATA_DIRS: &[&str] = &[
    "/usr/share/tesseract-ocr/5/tessdata",
    "/usr/share/tesseract-ocr/4.00/tessdata",
    "/usr/share/tessdata",
];
const OCR_UNAVAILABLE: &str = "ocr_unavailable";
const OCR_DATA_UNAVAILABLE: &str = "ocr_data_unavailable";
const OCR_BINARY_UNAVAILABLE: &str = "ocr_binary_unavailable";
const OCR_INVALID_LANG: &str = "ocr_invalid_lang";
const OCR_LANG_LIMIT: usize = 4;

struct Ocr {
    binary: Executable,
    directory: PathBuf,
    languages: Vec<String>,
    traineddata: Vec<FileIdentity>,
}

enum OcrMode<'a> {
    Text,
    Blocks,
    Labels {
        segmentation: &'a str,
        whitelist: Option<&'a str>,
    },
}

fn ocr_unavailable(fault: Fault, reason: &str) -> Fault {
    if fault.code == reason {
        Fault {
            code: OCR_UNAVAILABLE.into(),
            ..fault
        }
    } else {
        fault
    }
}

fn invalid_ocr_languages() -> Fault {
    Fault {
        code: OCR_INVALID_LANG.into(),
        detail: format!("expected one to {OCR_LANG_LIMIT} distinct Tesseract language IDs"),
        rc: 2,
    }
}

fn valid_ocr_language(id: &str) -> bool {
    let mut parts = id.split('_');
    let lowercase = |part: &str| part.bytes().all(|byte| byte.is_ascii_lowercase());
    !matches!(id, "osd" | "equ")
        && parts
            .next()
            .is_some_and(|part| part.len() == 3 && lowercase(part))
        && parts
            .by_ref()
            .take(2)
            .all(|part| (2..=5).contains(&part.len()) && lowercase(part))
        && parts.next().is_none()
}

impl Ocr {
    fn open_traineddata(directory: &Path, language: &str) -> Result<FileIdentity> {
        let open = || {
            let expected = directory.join(format!("{language}.traineddata"));
            let (identity, file) = FileIdentity::open(&expected, directory, OCR_DATA_UNAVAILABLE)?;
            require(
                identity.path == expected && file.metadata()?.len() > 0,
                OCR_DATA_UNAVAILABLE,
            )?;
            Ok(identity)
        };
        open().map_err(|fault| ocr_unavailable(fault, OCR_DATA_UNAVAILABLE))
    }

    fn select<'a, T>(
        directories: impl IntoIterator<Item = &'a Path>,
        explicit: Option<&[&str]>,
        open_traineddata: impl Fn(&Path, &str) -> Result<T>,
    ) -> Result<(&'a Path, Vec<String>, Vec<T>)> {
        let mut english = None;
        for directory in directories {
            if let Some(languages) = explicit {
                let files = languages
                    .iter()
                    .map(|language| open_traineddata(directory, language));
                match files.collect::<Result<Vec<_>>>() {
                    Ok(files) => {
                        return Ok((
                            directory,
                            languages.iter().map(|id| (*id).into()).collect(),
                            files,
                        ));
                    }
                    Err(fault) if fault.code == OCR_UNAVAILABLE => continue,
                    Err(fault) => return Err(fault),
                }
            }
            let entries = match fs::read_dir(directory) {
                Ok(entries) => entries,
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::NotFound
                            | ErrorKind::NotADirectory
                            | ErrorKind::PermissionDenied
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let mut candidates = Vec::new();
            for entry in entries {
                let name = entry?.file_name();
                if let Some(id) = name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".traineddata"))
                    && valid_ocr_language(id)
                {
                    candidates.push(id.to_owned());
                }
            }
            // Pin English first to reserve its trailing slot in the selected list.
            candidates.sort_unstable_by(|a, b| (a != "eng", a).cmp(&(b != "eng", b)));
            let mut fallback = None;
            let mut languages = Vec::new();
            let mut traineddata = Vec::new();
            for id in candidates {
                let file = match open_traineddata(directory, &id) {
                    Ok(file) => file,
                    Err(fault) if fault.code == OCR_UNAVAILABLE => continue,
                    Err(fault) => return Err(fault),
                };
                if id == "eng" {
                    fallback = Some(file);
                    continue;
                }
                languages.push(id);
                traineddata.push(file);
                if languages.len() + usize::from(fallback.is_some()) == OCR_LANG_LIMIT {
                    break;
                }
            }
            if !languages.is_empty() {
                if let Some(file) = fallback {
                    languages.push("eng".into());
                    traineddata.push(file);
                }
                return Ok((directory, languages, traineddata));
            }
            if let Some(file) = fallback {
                english.get_or_insert((directory, vec!["eng".into()], vec![file]));
            }
        }
        english.ok_or_else(|| {
            ocr_unavailable(Fault::refuse(OCR_DATA_UNAVAILABLE), OCR_DATA_UNAVAILABLE)
        })
    }

    fn validate_languages(languages: &[&str]) -> Result<()> {
        if languages.is_empty()
            || languages.len() > OCR_LANG_LIMIT
            || languages
                .iter()
                .enumerate()
                .any(|(i, id)| !valid_ocr_language(id) || languages[..i].contains(id))
        {
            return Err(invalid_ocr_languages());
        }
        Ok(())
    }

    fn resolve(explicit: Option<&[&str]>) -> Result<Self> {
        Self::resolve_in(
            Executable::system("tesseract", OCR_BINARY_UNAVAILABLE),
            TESSDATA_DIRS.iter().map(Path::new),
            explicit,
        )
    }

    fn resolve_in<'a>(
        binary: Result<Executable>,
        directories: impl IntoIterator<Item = &'a Path>,
        explicit: Option<&[&str]>,
    ) -> Result<Self> {
        let binary = binary.map_err(|fault| ocr_unavailable(fault, OCR_BINARY_UNAVAILABLE))?;
        let (directory, languages, traineddata) =
            Self::select(directories, explicit, Self::open_traineddata)?;
        Ok(Self {
            binary,
            directory: directory.into(),
            languages,
            traineddata,
        })
    }

    fn status(ocr: std::result::Result<&Self, &Fault>) -> Value {
        match ocr {
            Ok(ocr) => {
                let mut row = json!({"status":"resolved","image":ocr.binary.image,
                    "languages":ocr.languages,"traineddata":ocr.traineddata});
                if let Some(index) = ocr.languages.iter().position(|id| id == "eng") {
                    row["english_data"] = json!(ocr.traineddata[index]);
                }
                row
            }
            Err(fault) => {
                let status = if fault.code == "ocr_timeout" {
                    "failed"
                } else {
                    "unavailable"
                };
                json!({"status":status,"code":fault.code,"reason":fault.detail})
            }
        }
    }
}

pub(crate) fn ocr_dependency() -> Value {
    Ocr::status(Ocr::resolve(None).as_ref())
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

    /// Find contrasting boxes and isolated outlines or glyphs in the immutable RGB snapshot.
    /// A fixed sample and probe budget keeps the geometric result independent of scheduling.
    pub fn marks(&self) -> VisualMarks {
        let f = self.frame;
        let edges = Edges::sample(self.rgb, usize::from(f.width), usize::from(f.height));
        let (mut candidates, box_scan_complete) = edges.boxes();
        let region_scan_complete = edges.regions(&mut candidates);
        let scan_complete = box_scan_complete && region_scan_complete;
        // A shared outline can span two controls with their own retained boxes.
        let boxes: Vec<_> = candidates
            .iter()
            .copied()
            .filter(|&area| {
                !inside_compact_box(area, &candidates) && !spans_adjacent_boxes(area, &candidates)
            })
            .collect();
        // When the scan stopped early, omitted counts only the boxes actually found.
        let omitted = boxes.len().saturating_sub(MARK_LIMIT);
        let scope = format!(
            "visual/{MARK_VERSION}/{}/{}/{}",
            f.host, f.frame_id, f.sha256
        );
        let marks = boxes
            .into_iter()
            .take(MARK_LIMIT)
            .map(|area| VisualMark {
                id: crate::frame::digest(format!("{scope}/{area:?}").as_bytes()),
                area,
                label: None,
                label_reason: None,
            })
            .collect();
        VisualMarks {
            frame_id: f.frame_id.clone(),
            rgb_sha256: f.sha256.clone(),
            inventory_version: MARK_VERSION,
            source: "visual",
            coordinate_space: "frame",
            width: f.width,
            height: f.height,
            sample_step: edges.step,
            limit: MARK_LIMIT,
            scan_complete,
            truncated: !scan_complete || omitted != 0,
            omitted,
            ocr: None,
            marks,
        }
    }

    /// Enrich an existing inventory with best-effort OCR. Labels cannot change a mark or its ID.
    pub fn label_marks(&self, marks: &VisualMarks) -> Result<VisualMarks> {
        self.label_marks_bounded(marks, None, OcrBudget::current(None))
    }

    /// Enrich an existing inventory using the caller's ordered language IDs.
    pub fn label_marks_with_languages(
        &self,
        marks: &VisualMarks,
        languages: &[&str],
    ) -> Result<VisualMarks> {
        self.label_marks_bounded(marks, Some(languages), OcrBudget::current(None))
    }

    pub fn label_marks_bounded(
        &self,
        marks: &VisualMarks,
        languages: Option<&[&str]>,
        budget: OcrBudget,
    ) -> Result<VisualMarks> {
        self.label_mark_indices_bounded(marks, None, languages, budget)
    }

    /// Label selected original indices, keeping geometry and inventory-wide OCR status.
    pub fn label_mark_indices_bounded(
        &self,
        marks: &VisualMarks,
        indices: Option<&[usize]>,
        languages: Option<&[&str]>,
        budget: OcrBudget,
    ) -> Result<VisualMarks> {
        require(
            marks.frame_id == self.frame.frame_id && marks.rgb_sha256 == self.frame.sha256,
            "foreign_visual_marks",
        )?;
        if let Some(indices) = indices {
            require(
                indices
                    .last()
                    .is_none_or(|&index| index < marks.marks.len())
                    && indices.windows(2).all(|pair| pair[0] < pair[1]),
                "invalid_visual_mark_indices",
            )?;
        }
        if let Some(languages) = languages {
            Ocr::validate_languages(languages)?;
        }
        if marks.marks.is_empty() || indices == Some(&[]) {
            let mut result = marks.clone();
            result.ocr = None;
            for mark in &mut result.marks {
                mark.label = None;
                mark.label_reason = None;
            }
            return Ok(result);
        }
        let deadline = budget.deadline(6.0 * budget.scale);
        let ocr = remaining(deadline).and_then(|_| Ocr::resolve(languages));
        Ok(self.label_marks_resolved(marks, indices, ocr, budget, deadline))
    }

    fn label_marks_resolved(
        &self,
        marks: &VisualMarks,
        indices: Option<&[usize]>,
        ocr: Result<Ocr>,
        budget: OcrBudget,
        deadline: Instant,
    ) -> VisualMarks {
        let mut result = marks.clone();
        result.ocr = Some(Ocr::status(ocr.as_ref()));
        let mut attempted = 0;
        let mut pages = Vec::new();
        let mut pending = Vec::new();
        for (index, mark) in result.marks.iter_mut().enumerate() {
            mark.label = None;
            mark.label_reason = None;
            if indices.is_some_and(|indices| indices.binary_search(&index).is_err()) {
                continue;
            }
            if attempted == LABEL_LIMIT {
                mark.label_reason = Some("ocr_label_limit".into());
                continue;
            }
            attempted += 1;
            let prepared = remaining(deadline)
                .and_then(|_| self.mark_label_page(mark.area))
                .and_then(|page| {
                    ocr.as_ref().map_err(Clone::clone)?;
                    remaining(deadline)?;
                    Ok(page)
                });
            match prepared {
                Ok(page) if page.glyph.is_some() => {
                    mark.set_label(Ok(page.glyph.and_then(MarkLabel::from_ocr)));
                }
                Ok(page) => {
                    pages.push(page);
                    pending.push(mark);
                }
                Err(fault) => mark.set_label(Err(fault)),
            }
        }
        if !pending.is_empty() {
            let labels = ocr
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|ocr| ocr.labels(deadline, budget.workers, &pages));
            match labels {
                Ok(labels) => {
                    for (mark, label) in pending.into_iter().zip(labels) {
                        mark.set_label(Ok(label));
                    }
                }
                Err(fault) => {
                    for mark in pending {
                        mark.set_label(Err(fault.clone()));
                    }
                }
            }
        }
        result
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

    fn mark_label_page(&self, (x, y, w, h): BoxPx) -> Result<LabelPage> {
        let dx = (h / 12).clamp(4, 8).min(w.saturating_sub(2) / 2);
        let dy = (h / 7).clamp(4, 10).min(h.saturating_sub(2) / 2);
        let area = (
            x.saturating_add(dx),
            y.saturating_add(dy),
            w - 2 * dx,
            h - 2 * dy,
        );
        self.crop(Some(area))?.label_page()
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

    fn encode(&self, out: impl Write, deadline: Option<Instant>) -> Result<()> {
        let mut encoder = png::Encoder::new(out, self.width as u32, self.height as u32);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder.write_header().map_err(Fault::runtime)?;
        let mut stream = writer.stream_writer().map_err(Fault::runtime)?;
        for row in self.rows() {
            if let Some(deadline) = deadline {
                remaining(deadline)?;
            }
            stream.write_all(row)?;
        }
        stream.finish().map_err(Fault::runtime)?;
        writer.finish().map_err(Fault::runtime)
    }

    pub fn png(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode(&mut out, None)?;
        Ok(out)
    }

    pub fn ocr(&self) -> Result<String> {
        self.ocr_bounded(None, OcrBudget::current(None))
    }

    /// Read the crop using the caller's ordered language IDs.
    pub fn ocr_with_languages(&self, languages: &[&str]) -> Result<String> {
        self.ocr_bounded(Some(languages), OcrBudget::current(None))
    }

    pub fn ocr_bounded(&self, languages: Option<&[&str]>, budget: OcrBudget) -> Result<String> {
        if let Some(languages) = languages {
            Ocr::validate_languages(languages)?;
        }
        let deadline = budget.deadline(5.0 * budget.scale);
        remaining(deadline)?;
        Ocr::resolve(languages)?.read(deadline, budget.workers, OcrMode::Text, |out| {
            self.encode(out, Some(deadline))
        })
    }

    /// Read sparse text and crop-local line boxes.
    pub fn ocr_blocks_bounded(
        &self,
        languages: Option<&[&str]>,
        budget: OcrBudget,
    ) -> Result<(String, Vec<(String, BoxPx)>)> {
        if let Some(languages) = languages {
            Ocr::validate_languages(languages)?;
        }
        let deadline = budget.deadline(5.0 * budget.scale);
        remaining(deadline)?;
        let tsv =
            Ocr::resolve(languages)?.read(deadline, budget.workers, OcrMode::Blocks, |out| {
                self.encode(out, Some(deadline))
            })?;
        let blocks = parse_ocr_blocks(&tsv, self.width, self.height)?;
        remaining(deadline)?;
        Ok(blocks)
    }

    fn label_page(&self) -> Result<LabelPage> {
        require(
            self.width.max(self.height) <= LABEL_CROP_LIMIT
                && self.width * self.height <= LABEL_PIXEL_LIMIT,
            "ocr_crop_limit",
        )?;
        let pixels: Vec<_> = self
            .rows()
            .flat_map(|row| {
                row.as_chunks::<3>().0.iter().map(|&[r, g, b]| {
                    ((u16::from(r) * 77 + u16::from(g) * 150 + u16::from(b) * 29) >> 8) as u8
                })
            })
            .collect();
        let mut histogram = [0; 256];
        for &value in &pixels {
            histogram[usize::from(value)] += 1;
        }
        let threshold = otsu(&histogram).ok_or_else(|| Fault::refuse("ocr_no_text"))?;
        let width = self.width;
        let height = self.height;
        let (mut dark, mut total) = (0, 0);
        for (i, &value) in pixels.iter().enumerate() {
            if i < width || i >= (height - 1) * width || i % width == 0 || i % width == width - 1 {
                dark += usize::from(value <= threshold);
                total += 1;
            }
        }
        let invert = dark * 2 > total;
        let mut ink: Vec<_> = pixels
            .iter()
            .map(|&value| (value <= threshold) != invert)
            .collect();
        let mut gray: Vec<_> = pixels
            .into_iter()
            .map(|value| if invert { 255 - value } else { value })
            .collect();
        let white = gray.iter().copied().max().unwrap_or(255);
        // Corners of a rounded control can show the surrounding window in the ink polarity.
        let mut edge = vec![0, width - 1, (height - 1) * width, height * width - 1];
        while let Some(i) = edge.pop() {
            if !std::mem::replace(&mut ink[i], false) {
                continue;
            }
            gray[i] = white;
            if i % width > 0 {
                edge.push(i - 1);
            }
            if i % width + 1 < width {
                edge.push(i + 1);
            }
            if i >= width {
                edge.push(i - width);
            }
            if i + width < ink.len() {
                edge.push(i + width);
            }
        }
        LabelPage::from_ink(width, height, &ink, &gray)
    }
}

fn otsu(histogram: &[usize; 256]) -> Option<u8> {
    let total: usize = histogram.iter().sum();
    let weighted: usize = histogram.iter().enumerate().map(|(i, n)| i * n).sum();
    let (mut count, mut sum) = (0, 0);
    let (mut best, mut threshold) = (0.0, None);
    for (i, &n) in histogram.iter().enumerate() {
        count += n;
        sum += i * n;
        if count == 0 || count == total {
            continue;
        }
        let other = total - count;
        let gap = sum as f64 / count as f64 - (weighted - sum) as f64 / other as f64;
        let score = count as f64 * other as f64 * gap * gap;
        if score > best {
            (best, threshold) = (score, Some(i as u8));
        }
    }
    threshold
}

#[derive(Debug, PartialEq, Eq)]
struct LabelPage {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
    segmentation: &'static str,
    glyph: Option<&'static str>,
    whitelist: Option<&'static str>,
    ink_height: usize,
    ink_bands: usize,
}

impl LabelPage {
    fn from_ink(width: usize, height: usize, ink: &[bool], gray: &[u8]) -> Result<Self> {
        let (mut left, mut top) = (width, height);
        let (mut right, mut bottom) = (0, 0);
        let occupied: Vec<_> = ink
            .chunks_exact(width)
            .enumerate()
            .map(|(y, row)| {
                let mut occupied = false;
                for (x, _) in row.iter().enumerate().filter(|(_, value)| **value) {
                    occupied = true;
                    left = left.min(x);
                    right = right.max(x + 1);
                    top = top.min(y);
                    bottom = bottom.max(y + 1);
                }
                occupied
            })
            .collect();
        require(right > left && bottom > top, "ocr_no_text")?;
        let h = bottom - top;
        if let Some(text_end) = strip_dropdown(width, ink, left, top, right, bottom) {
            right = text_end;
        }
        let w = right - left;
        let glyph = geometric_glyph(
            ink.chunks_exact(width)
                .skip(top)
                .take(h)
                .map(|row| &row[left..right]),
            w,
            h,
        );
        let whitelist = (h >= 7 && h >= 3 * w)
            .then(|| {
                parenthesis_ink(
                    ink.chunks_exact(width)
                        .skip(top)
                        .take(h)
                        .map(|row| &row[left..right]),
                    h,
                )
            })
            .filter(|&is_parenthesis| is_parenthesis)
            .map(|_| "()");
        let multiline = h >= 16
            && occupied[top + h / 4..bottom - h / 4]
                .windows(2)
                .any(|gap| gap == [false, false]);
        let segmentation = if multiline {
            "6"
        } else if w <= h {
            "10"
        } else {
            "7"
        };
        let line_bands = occupied[top..bottom]
            .split(|row| !*row)
            .filter(|band| !band.is_empty())
            .count();
        let darkest = gray.iter().copied().min().unwrap_or(0);
        let lightest = gray.iter().copied().max().unwrap_or(255);
        let range = u32::from(lightest.saturating_sub(darkest)).max(1);
        let normalize = |value: u8| (255 * u32::from(value - darkest) / range) as u8;

        const MARGIN: usize = 12;
        let mut scale = 32_usize
            .div_ceil(h.max(4))
            .min(8)
            .min((LABEL_PAGE_LIMIT - 2 * MARGIN) / w.max(h));
        while (w * scale + 2 * MARGIN) * (h * scale + 2 * MARGIN) > LABEL_PIXEL_LIMIT && scale > 0 {
            scale -= 1;
        }
        require(scale != 0, "ocr_crop_limit")?;
        let (out_w, out_h) = (w * scale + 2 * MARGIN, h * scale + 2 * MARGIN);
        let mut pixels = vec![255; out_w * out_h];
        let horizontal = cubic_samples(w, scale);
        let vertical = cubic_samples(h, scale);
        // Keep antialiased strokes through enlargement. Otsu only determines the ink bounds.
        let mut rows = vec![0.0; w * scale * h];
        for y in 0..h {
            let start = (top + y) * width + left;
            for (x, taps) in horizontal.iter().enumerate() {
                let value: f32 = taps
                    .iter()
                    .map(|&(i, a)| f32::from(normalize(gray[start + i])) * a)
                    .sum();
                rows[y * w * scale + x] = value.round().clamp(0.0, 255.0);
            }
        }
        for (y, taps) in vertical.iter().enumerate() {
            for x in 0..w * scale {
                let value: f32 = taps.iter().map(|&(i, a)| rows[i * w * scale + x] * a).sum();
                pixels[(y + MARGIN) * out_w + x + MARGIN] = value.round().clamp(0.0, 255.0) as u8;
            }
        }
        Ok(Self {
            width: out_w,
            height: out_h,
            pixels,
            segmentation,
            glyph,
            whitelist,
            ink_height: h,
            ink_bands: line_bands,
        })
    }
}

fn encode_label_pages(pages: &[LabelPage], mut out: impl Write, deadline: Instant) -> Result<()> {
    // Baseline little-endian TIFF, one uncompressed grayscale strip per page.
    // Separate page directories keep the recognizer from reading across crop edges.
    const TAGS: u16 = 10;
    const DIRECTORY_BYTES: u32 = 2 + 12 * TAGS as u32 + 4;
    out.write_all(b"II\x2a\0\x08\0\0\0")?;
    let mut offset = 8;
    for (index, page) in pages.iter().enumerate() {
        remaining(deadline)?;
        let strip = offset + DIRECTORY_BYTES;
        let length = page.pixels.len() as u32;
        let padding = length % 2;
        let next = strip + length + padding;
        out.write_all(&TAGS.to_le_bytes())?;
        for (tag, kind, value) in [
            (256_u16, 4_u16, page.width as u32), // ImageWidth
            (257, 4, page.height as u32),        // ImageLength
            (258, 3, 8),                         // BitsPerSample
            (259, 3, 1),                         // Compression (none)
            (262, 3, 1),                         // PhotometricInterpretation (black is zero)
            (273, 4, strip),                     // StripOffsets
            (277, 3, 1),                         // SamplesPerPixel
            (278, 4, page.height as u32),        // RowsPerStrip
            (279, 4, length),                    // StripByteCounts
            (284, 3, 1),                         // PlanarConfiguration (chunky)
        ] {
            out.write_all(&tag.to_le_bytes())?;
            out.write_all(&kind.to_le_bytes())?;
            out.write_all(&1_u32.to_le_bytes())?;
            out.write_all(&value.to_le_bytes())?;
        }
        let next_directory = if index + 1 == pages.len() { 0 } else { next };
        out.write_all(&next_directory.to_le_bytes())?;
        out.write_all(&page.pixels)?;
        out.write_all(&[0][..padding as usize])?;
        offset = next;
    }
    Ok(())
}

// A detached solid down-arrow is an affordance, not a trailing text glyph.
fn strip_dropdown(
    stride: usize,
    ink: &[bool],
    left: usize,
    top: usize,
    right: usize,
    bottom: usize,
) -> Option<usize> {
    let rows = &ink[top * stride..bottom * stride];
    let column_ink = |x| rows.chunks_exact(stride).any(|row| row[x]);
    let icon_left = (left..right).rev().find(|&x| !column_ink(x))? + 1;
    let text_right = (left..icon_left - 1).rev().find(|&x| column_ink(x))? + 1;
    let width = right - icon_left;
    if width < 5 || text_right - left < width || icon_left - text_right < 3 {
        return None;
    }
    let mut previous = (0, width);
    let mut height = 0;
    for row in rows.chunks_exact(stride).map(|row| &row[icon_left..right]) {
        let Some(lo) = row.iter().position(|&pixel| pixel) else {
            continue;
        };
        let hi = row.iter().rposition(|&pixel| pixel).unwrap() + 1;
        if lo < previous.0 || hi > previous.1 || row[lo..hi].contains(&false) {
            return None;
        }
        previous = (lo, hi);
        height += 1;
    }
    (height >= 3
        && height <= width
        && previous.0 > 0
        && previous.1 < width
        && previous.1 - previous.0 <= width / 2)
        .then_some(text_right)
}

fn geometric_glyph<'a>(
    rows: impl Iterator<Item = &'a [bool]>,
    width: usize,
    height: usize,
) -> Option<&'static str> {
    let spans: Vec<_> = rows
        .map(|row| {
            let Some(left) = row.iter().position(|&v| v) else {
                return Some(None);
            };
            let right = row.iter().rposition(|&v| v).unwrap() + 1;
            row[left..right]
                .iter()
                .all(|&v| v)
                .then_some(Some((left, right)))
        })
        .collect::<Option<_>>()?;
    if width <= 3 && height <= 3 && spans.iter().all(Option::is_some) {
        return Some(".");
    }
    if (4..=6).contains(&width) && height == 1 {
        return Some("-");
    }
    let bands: Vec<_> = spans
        .split(Option::is_none)
        .filter(|band| !band.is_empty())
        .collect();
    match bands.as_slice() {
        [top, bottom]
            if width >= 4
                && top.len().max(bottom.len()) <= 2
                && top
                    .iter()
                    .chain(*bottom)
                    .all(|span| *span == Some((0, width))) =>
        {
            Some("=")
        }
        [top, bar, bottom]
            if width >= 5
                && bar.len() <= 2
                && bar.iter().all(|span| *span == Some((0, width)))
                && top.len().max(bottom.len()) <= 3
                && top
                    .iter()
                    .chain(*bottom)
                    .flatten()
                    .all(|&(left, right)| left >= width / 4 && right <= width - width / 4) =>
        {
            Some("÷")
        }
        _ => None,
    }
}

fn parenthesis_ink<'a>(rows: impl Iterator<Item = &'a [bool]>, height: usize) -> bool {
    let centers: Vec<_> = rows
        .map(|row| {
            let left = row.iter().position(|&v| v)?;
            let right = row.iter().rposition(|&v| v)?;
            row[left..=right].iter().all(|&v| v).then_some(left + right)
        })
        .collect::<Option<_>>()
        .unwrap_or_default();
    let [start, .., end] = centers.as_slice() else {
        return false;
    };
    let mid = centers[height / 2];
    let monotone = |slice: &[usize], rising| {
        slice
            .windows(2)
            .all(|pair| (pair[0] <= pair[1] && rising) || (pair[0] >= pair[1] && !rising))
    };
    let rises = *start < mid;
    *start != mid
        && *end != mid
        && (*end < mid) == rises
        && monotone(&centers[..=height / 2], rises)
        && monotone(&centers[height / 2..], !rises)
}

// Catmull–Rom weights at output pixel centers, normalized at the source edges.
fn cubic_samples(length: usize, scale: usize) -> Vec<[(usize, f32); 4]> {
    (0..length * scale)
        .map(|i| {
            let center = (i as f32 + 0.5) / scale as f32 - 0.5;
            let first = center.floor() as isize - 1;
            let mut taps = std::array::from_fn(|j| {
                let index = first + j as isize;
                if !(0..length as isize).contains(&index) {
                    return (0, 0.0);
                }
                let d = (center - index as f32).abs();
                let weight = if d < 1.0 {
                    ((1.5 * d - 2.5) * d) * d + 1.0
                } else {
                    ((-0.5 * d + 2.5) * d - 4.0) * d + 2.0
                };
                (index as usize, weight)
            });
            let sum: f32 = taps.iter().map(|&(_, weight)| weight).sum();
            for (_, weight) in &mut taps {
                *weight /= sum;
            }
            taps
        })
        .collect()
}

const OCR_TSV_HEADER: &str =
    "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext";

fn read_label_pages(tsv: &str, extents: &[(usize, usize)]) -> Result<Vec<String>> {
    let mut rows = tsv.lines();
    let invalid = "ocr_invalid_pages";
    require(rows.next() == Some(OCR_TSV_HEADER), invalid)?;
    let mut text = Vec::<String>::with_capacity(extents.len());
    for row in rows {
        let mut fields = row.splitn(12, '\t');
        let level = fields.next().unwrap_or_default();
        let page = fields
            .next()
            .and_then(|field| field.parse::<usize>().ok())
            .filter(|&page| page > 0 && page <= extents.len())
            .ok_or_else(|| Fault::refuse(invalid))?;
        require(page == text.len() + usize::from(level == "1"), invalid)?;
        if matches!(level, "1" | "5") {
            let mut geometry = fields.by_ref().skip(4);
            let [Some(x), Some(y), Some(w), Some(h)] = std::array::from_fn(|_| {
                geometry
                    .next()
                    .and_then(|field| field.parse::<usize>().ok())
            }) else {
                return Err(Fault::refuse(invalid));
            };
            let (width, height) = extents[page - 1];
            if level == "1" {
                require((x, y, w, h) == (0, 0, width, height), invalid)?;
                text.push(String::new());
                continue;
            }
            require(
                w > 0
                    && h > 0
                    && x.checked_add(w).is_some_and(|end| end <= width)
                    && y.checked_add(h).is_some_and(|end| end <= height),
                invalid,
            )?;
            let confidence = fields.next().and_then(|field| field.parse::<f32>().ok());
            require(
                confidence.is_some_and(|value| (0.0..=100.0).contains(&value)),
                invalid,
            )?;
            let word = fields.next().ok_or_else(|| Fault::refuse(invalid))?;
            let label = &mut text[page - 1];
            if !word.is_empty() && label.len() < 4 * LABEL_CHAR_LIMIT {
                if !label.is_empty() {
                    label.push(' ');
                }
                label.push_str(word);
            }
        }
    }
    require(text.len() == extents.len(), invalid)?;
    Ok(text)
}

fn parse_ocr_blocks(
    tsv: &str,
    width: usize,
    height: usize,
) -> Result<(String, Vec<(String, BoxPx)>)> {
    const OCR_BLOCK_LIMIT: usize = 256;
    let mut rows = tsv.lines();
    require(rows.next() == Some(OCR_TSV_HEADER), "ocr_invalid_pages")?;

    let mut lines: Vec<([usize; 3], String, [usize; 4])> = Vec::new();
    for row in rows {
        let mut fields = row.splitn(12, '\t');
        let [
            Some("5"),
            _,
            Some(block),
            Some(paragraph),
            Some(line),
            _,
            Some(x),
            Some(y),
            Some(w),
            Some(h),
            Some(confidence),
            Some(word),
        ] = std::array::from_fn(|_| fields.next())
        else {
            continue;
        };
        let [
            Some(block),
            Some(paragraph),
            Some(line),
            Some(x),
            Some(y),
            Some(w),
            Some(h),
        ] = [block, paragraph, line, x, y, w, h].map(|field| field.parse::<usize>().ok())
        else {
            continue;
        };
        let word = word.trim();
        if word.is_empty()
            || word.chars().any(char::is_control)
            || !confidence
                .parse::<f32>()
                .is_ok_and(|value| (0.0..=100.0).contains(&value))
        {
            continue;
        }
        let (Some(right), Some(bottom)) = (x.checked_add(w), y.checked_add(h)) else {
            continue;
        };
        if w == 0 || h == 0 || right > width || bottom > height {
            continue;
        }

        let key = [block, paragraph, line];
        if let Some((last_key, text, [left, top, max_right, max_bottom])) = lines.last_mut()
            && *last_key == key
        {
            text.push(' ');
            text.push_str(word);
            *left = (*left).min(x);
            *top = (*top).min(y);
            *max_right = (*max_right).max(right);
            *max_bottom = (*max_bottom).max(bottom);
        } else {
            if lines.len() == OCR_BLOCK_LIMIT {
                break;
            }
            lines.push((key, word.to_owned(), [x, y, right, bottom]));
        }
    }

    let mut full_text = String::new();
    let mut blocks = Vec::with_capacity(lines.len());
    for (_, text, [x, y, right, bottom]) in lines {
        if !full_text.is_empty() {
            full_text.push('\n');
        }
        full_text.push_str(&text);
        blocks.push((text, (x, y, right - x, bottom - y)));
    }
    Ok((full_text, blocks))
}

impl Ocr {
    fn check_traineddata(&self) -> Result<()> {
        for file in &self.traineddata {
            file.unchanged(OCR_DATA_UNAVAILABLE)
                .map_err(|fault| ocr_unavailable(fault, OCR_DATA_UNAVAILABLE))?;
        }
        Ok(())
    }

    fn labels(
        &self,
        deadline: Instant,
        workers: usize,
        pages: &[LabelPage],
    ) -> Result<Vec<Option<MarkLabel>>> {
        let first = &pages[0];
        // The CLI uses one segmentation mode for the batch. Reserve block mode for multiline crops.
        let segmentation = if pages
            .iter()
            .all(|page| page.segmentation == first.segmentation)
        {
            first.segmentation
        } else if pages.iter().all(|page| page.segmentation != "6") {
            "7"
        } else {
            "6"
        };
        let whitelist = first
            .whitelist
            .filter(|_| pages.iter().all(|page| page.whitelist == first.whitelist));
        let tsv = self.read(
            deadline,
            workers,
            OcrMode::Labels {
                segmentation,
                whitelist,
            },
            |out| encode_label_pages(pages, out, deadline),
        )?;
        let extents: Vec<_> = pages.iter().map(|page| (page.width, page.height)).collect();
        let labels = read_label_pages(&tsv, &extents)?;
        remaining(deadline)?;
        Ok(labels
            .into_iter()
            .zip(pages)
            .map(|(text, page)| {
                // Small one-band glyphs can be misread as two disconnected bars.
                if (page.ink_height <= 12 && text == "=" && page.ink_bands != 2)
                    || page
                        .whitelist
                        .is_some_and(|allowed| !text.chars().all(|c| allowed.contains(c)))
                {
                    None
                } else {
                    MarkLabel::from_ocr(&text)
                }
            })
            .collect())
    }

    fn read(
        &self,
        deadline: Instant,
        workers: usize,
        mode: OcrMode<'_>,
        encode: impl FnOnce(&mut File) -> Result<()>,
    ) -> Result<String> {
        remaining(deadline)?;
        // An anonymous seekable stdin avoids a blocked input writer if the child stalls.
        let mut input = File::from(
            memfd_create("standpoint-ocr", MemfdFlags::CLOEXEC).map_err(Fault::runtime)?,
        );
        encode(&mut input)?;
        input.rewind()?;
        remaining(deadline)?;
        let (segmentation, config, whitelist) = match mode {
            OcrMode::Text => ("6", None, None),
            OcrMode::Blocks => ("11", Some("tsv"), None),
            OcrMode::Labels {
                segmentation,
                whitelist,
            } => (segmentation, Some("tsv"), whitelist),
        };
        let mut command = self.binary.command();
        command
            .env_clear()
            .env("OMP_THREAD_LIMIT", "1")
            .args(["stdin", "stdout", "--tessdata-dir"])
            .arg(&self.directory)
            .args([
                "-l",
                &self.languages.join("+"),
                "--psm",
                segmentation,
                "-c",
                "preserve_interword_spaces=1",
            ]);
        if let Some(characters) = whitelist {
            command.args(["-c", &format!("tessedit_char_whitelist={characters}")]);
        }
        command
            .args(config)
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let text = OCR_WORKERS.run(&mut command, deadline, workers, || {
            if matches!(mode, OcrMode::Labels { .. }) {
                // Resolution validated the model files. Recheck their identity once before accepting this batch.
                Ok(())
            } else {
                self.check_traineddata()
            }
        })?;
        self.check_traineddata()?;
        remaining(deadline)?;
        Ok(text)
    }
}

fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| Fault::refuse("ocr_timeout"))
}

// Crops and labels in concurrent sessions share the same process-wide capacity.
static OCR_WORKERS: OcrWorkers = OcrWorkers {
    active: Mutex::new(0),
    available: Condvar::new(),
};

#[derive(Default)]
struct OcrWorkers {
    active: Mutex<usize>,
    available: Condvar,
}

impl OcrWorkers {
    fn acquire(&self, limit: usize, deadline: Instant) -> Result<OcrPermit<'_>> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let left = remaining(deadline)?;
            if *active < limit {
                *active += 1;
                return Ok(OcrPermit(self));
            }
            (active, _) = self
                .available
                .wait_timeout(active, left)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    fn run(
        &self,
        command: &mut Command,
        deadline: Instant,
        limit: usize,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<String> {
        let _permit = self.acquire(limit, deadline)?;
        check()?;
        remaining(deadline)?;
        let child = command.spawn().map_err(|e| match e.kind() {
            ErrorKind::NotFound | ErrorKind::PermissionDenied => ocr_unavailable(
                Fault::refuse(OCR_BINARY_UNAVAILABLE),
                OCR_BINARY_UNAVAILABLE,
            ),
            _ => Fault::runtime(e),
        })?;
        OcrChild(child).text(deadline)
    }
}

struct OcrPermit<'a>(&'a OcrWorkers);

impl Drop for OcrPermit<'_> {
    fn drop(&mut self) {
        *self.0.active.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
        self.0.available.notify_all();
    }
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

    fn mark_frame(width: u16, height: u16, rgb: &[u8]) -> Frame {
        Frame {
            host: "a".repeat(48),
            session: "b".repeat(48),
            frame_id: "c".repeat(48),
            pid: 2,
            start_time: 1,
            geometry_epoch: 1,
            control_epoch: 1,
            sequence: 1,
            xid: 1,
            width,
            height,
            stride: usize::from(width) * 3,
            depth: 24,
            bpp: 32,
            source: "x11.GetImage".into(),
            guest: None,
            sha256: crate::frame::digest(rgb),
            capture_ns: 0,
            normalize_ns: 0,
            hash_ns: 0,
            publish_ns: 0,
        }
    }

    #[test]
    fn visual_marks_bind_exact_frame_and_resolve_only_retained_ids() {
        let mut rgb = vec![0; 128 * 64 * 3];
        for row in rgb.chunks_exact_mut(128 * 3).skip(12).take(24) {
            // Deliberately use opposite colors with similar luminance.
            for pixel in row[18 * 3..66 * 3].chunks_exact_mut(3) {
                pixel.copy_from_slice(&[0, 0, 255]);
            }
        }
        let mut frame = mark_frame(128, 64, &rgb);
        let raster = Raster::new(&frame, &rgb).unwrap();
        let marks = raster.marks();
        assert_eq!(marks, raster.marks());
        assert_eq!(marks.rgb_sha256, frame.sha256);
        assert_eq!(marks.marks.len(), 1);
        let mark = &marks.marks[0];
        assert_eq!(mark.area, (18, 12, 48, 24));
        assert_eq!(marks.resolve(&mark.id).unwrap(), (42, 24));
        assert!(mark.label.is_none());
        assert_eq!(
            marks.resolve("unknown").unwrap_err().code,
            "unknown_visual_mark"
        );

        frame.frame_id = "d".repeat(48);
        frame.sequence += 1;
        let later = Raster::new(&frame, &rgb).unwrap();
        assert_ne!(later.marks().marks[0].id, mark.id);
        assert!(later.marks().resolve(&mark.id).is_err());
        assert!(later.label_marks(&marks).is_err());
    }

    #[test]
    fn visual_marks_detect_round_and_bare_icon_controls() {
        let (width, height) = (192, 96);
        let mut rgb = vec![235; width * height * 3];
        for (y, row) in rgb.chunks_exact_mut(width * 3).enumerate() {
            for (x, pixel) in row.chunks_exact_mut(3).enumerate() {
                let rounded = (24..80).contains(&x)
                    && (24..56).contains(&y)
                    && x.abs_diff(x.clamp(39, 64)).pow(2) + y.abs_diff(y.clamp(39, 40)).pow(2)
                        <= 15 * 15;
                let icon = (118..135).contains(&x)
                    && (32..49).contains(&y)
                    && ((x - 118).abs_diff(y - 32) <= 1 || (134 - x).abs_diff(y - 32) <= 1);
                if rounded || icon {
                    pixel.fill(32);
                }
            }
        }
        let frame = mark_frame(width as u16, height as u16, &rgb);
        let raster = Raster::new(&frame, &rgb).unwrap();
        let marks = raster.marks();
        assert_eq!(marks, raster.marks());
        assert_eq!(marks.entries().len(), 2, "{:?}", marks.entries());
        for (mark, point) in marks.entries().iter().zip([(52, 40), (127, 40)]) {
            let (x, y) = marks.resolve(&mark.id).unwrap();
            assert!(x.abs_diff(point.0) <= 2 && y.abs_diff(point.1) <= 2);
            assert!(mark.label.is_none());
        }
    }

    #[test]
    fn visual_marks_bound_oversized_and_pathological_images() {
        let rejected = mark_frame(4096, 4096, &[]);
        assert!(Raster::new(&rejected, &[]).is_err());

        let rgb: Vec<u8> = (0..2560 * 1440)
            .flat_map(|i| [if (i / 9 + i / 2560) % 2 == 0 { 0 } else { 255 }; 3])
            .collect();
        let frame = mark_frame(2560, 1440, &rgb);
        let raster = Raster::new(&frame, &rgb).unwrap();
        let start = Instant::now();
        let marks = raster.marks();
        let limit = Duration::from_secs(if cfg!(debug_assertions) { 10 } else { 2 });
        assert!(start.elapsed() < limit, "{:?}", start.elapsed());
        assert_eq!(marks, raster.marks());
        assert!(marks.sample_step > 1);
        assert!(marks.marks.len() <= MARK_LIMIT);
        for mark in &marks.marks {
            let (x, y) = marks.resolve(&mark.id).unwrap();
            assert!(x < 2560 && y < 1440);
            assert!(mark.label.is_none());
        }
    }

    #[test]
    fn visual_marks_report_truncation_on_a_dense_control_grid() {
        let (width, height) = (800, 600);
        let mut rgb = vec![0; width * height * 3];
        for top in (6..height - 20).step_by(30) {
            for left in (6..width - 20).step_by(30) {
                for row in rgb.chunks_exact_mut(width * 3).skip(top).take(18) {
                    row[left * 3..(left + 20) * 3].fill(255);
                }
            }
        }
        let frame = mark_frame(width as u16, height as u16, &rgb);
        let marks = Raster::new(&frame, &rgb).unwrap().marks();
        assert_eq!(marks.entries().len(), MARK_LIMIT);
        assert!(marks.truncated && marks.omitted > 0 && !marks.scan_complete);
    }

    #[test]
    fn visual_mark_ocr_keeps_narrow_blank_invalid_and_over_limit_marks() {
        let (width, height) = (426, 266);
        let tall = (6, 6, 12, 96);
        let mut rgb = vec![0; width * height * 3];
        let mut draw = |(x, y, w, h): BoxPx| {
            for row in rgb.chunks_exact_mut(width * 3).skip(y).take(h) {
                row[x * 3..(x + w) * 3].fill(255);
            }
        };
        draw(tall);
        for y in (116..=236).step_by(30) {
            for x in (6..=396).step_by(30) {
                draw((x, y, 20, 18));
            }
        }

        let frame = mark_frame(width as u16, height as u16, &rgb);
        let raster = Raster::new(&frame, &rgb).unwrap();
        let mut marks = raster.marks();
        assert_eq!(marks.entries()[0].area, tall);
        assert!(marks.entries().len() > LABEL_LIMIT);
        marks.marks[1].area.0 = width;

        let labeled = raster.label_marks(&marks).unwrap();
        assert_eq!(labeled.entries().len(), marks.entries().len());
        for (index, (before, after)) in marks.entries().iter().zip(labeled.entries()).enumerate() {
            let reason = match index {
                1 => "invalid_crop",
                LABEL_LIMIT.. => "ocr_label_limit",
                _ => "ocr_no_text",
            };
            assert_eq!(after.id, before.id);
            assert_eq!(after.area, before.area);
            assert!(after.label.is_none());
            assert_eq!(after.label_reason.as_deref(), Some(reason), "{index}");
        }

        let expired = OcrBudget::current(Some(0));
        let labeled = raster
            .label_marks_bounded(&marks, Some(&["eng"]), expired)
            .unwrap();
        assert_eq!(labeled.ocr.unwrap()["code"], "ocr_timeout");
        for (index, mark) in labeled.marks.iter().enumerate() {
            let reason = if index < LABEL_LIMIT {
                "ocr_timeout"
            } else {
                "ocr_label_limit"
            };
            assert_eq!(mark.label_reason.as_deref(), Some(reason), "{index}");
            assert!(mark.label.is_none());
        }
        let selected = [LABEL_LIMIT - 1, LABEL_LIMIT];
        let labeled = raster
            .label_mark_indices_bounded(&marks, Some(&selected), Some(&["eng"]), expired)
            .unwrap();
        assert_eq!(labeled.ocr.as_ref().unwrap()["code"], "ocr_timeout");
        for (index, (before, after)) in marks.entries().iter().zip(labeled.entries()).enumerate() {
            assert_eq!((&after.id, after.area), (&before.id, before.area));
            let reason = match index {
                index if selected.contains(&index) => Some("ocr_timeout"),
                _ => None,
            };
            assert_eq!(after.label_reason.as_deref(), reason, "{index}");
        }
        let empty = raster
            .label_mark_indices_bounded(&marks, Some(&[]), Some(&["eng"]), expired)
            .unwrap();
        assert!(empty.ocr.is_none());
        assert!(empty.marks.iter().all(|mark| mark.label_reason.is_none()));
        let selected: Vec<_> = (1..=LABEL_LIMIT + 1).collect();
        let limited = raster
            .label_mark_indices_bounded(&marks, Some(&selected), Some(&["eng"]), expired)
            .unwrap();
        assert!(limited.marks[0].label_reason.is_none());
        assert_eq!(
            limited.marks[LABEL_LIMIT].label_reason.as_deref(),
            Some("ocr_timeout")
        );
        assert_eq!(
            limited.marks[LABEL_LIMIT + 1].label_reason.as_deref(),
            Some("ocr_label_limit")
        );
        for indices in [&[1, 0][..], &[0, 0], &[marks.entries().len()]] {
            assert_eq!(
                raster
                    .label_mark_indices_bounded(&marks, Some(indices), None, expired)
                    .unwrap_err()
                    .code,
                "invalid_visual_mark_indices"
            );
        }
        let mut foreign = marks.clone();
        foreign.rgb_sha256.push('0');
        assert_eq!(
            raster
                .label_mark_indices_bounded(&foreign, Some(&[]), None, expired)
                .unwrap_err()
                .code,
            "foreign_visual_marks"
        );
        let crop = raster.crop(None).unwrap();
        assert_eq!(
            crop.ocr_bounded(Some(&["eng"]), expired).unwrap_err().code,
            "ocr_timeout"
        );
        assert_eq!(
            crop.ocr_blocks_bounded(Some(&["eng"]), expired)
                .unwrap_err()
                .code,
            "ocr_timeout"
        );
    }

    #[test]
    fn visual_mark_labels_are_bounded_untrusted_text() {
        let text = format!(
            "\n click\t{{\"id\":\"foreign\"}} \u{0}\n{}",
            "a".repeat(256)
        );
        let label = MarkLabel::from_ocr(&text).unwrap();
        assert_eq!(label.text.chars().count(), LABEL_CHAR_LIMIT);
        assert!(label.text.starts_with("click {\"id\":\"foreign\"} "));
        assert!(!label.trusted);
        assert!(MarkLabel::from_ocr("\0\n\t").is_none());
    }

    #[test]
    fn visual_mark_ocr_normalizes_both_polarities_and_rejects_blank_pixels() {
        let mut pixels = vec![240; 20 * 16 * 3];
        for row in pixels.chunks_exact_mut(60).skip(5).take(6) {
            row[21..36].fill(32);
        }
        let frame = mark_frame(20, 16, &pixels);
        let normal = |rgb| {
            Raster::new(&frame, rgb)
                .unwrap()
                .crop(None)
                .unwrap()
                .label_page()
        };
        let light = normal(&pixels).unwrap();
        let inverse: Vec<_> = pixels.iter().map(|&value| 255 - value).collect();
        assert_eq!(light, normal(&inverse).unwrap());
        assert_eq!((light.width, light.height), (54, 60));
        assert_eq!(
            light.pixels.iter().filter(|&&value| value == 0).count(),
            1080
        );
        assert_eq!(normal(&[240; 960]).unwrap_err().code, "ocr_no_text");
    }

    #[test]
    fn visual_mark_ocr_refuses_pathological_crop_before_enlarging() {
        let (width, height) = (2048, 24);
        let mut pixels = vec![240; usize::from(width) * usize::from(height) * 3];
        let stride = usize::from(width) * 3;
        for row in pixels.chunks_exact_mut(stride).skip(8).take(7) {
            row[12..stride - 12].fill(32);
        }
        let frame = mark_frame(width, height, &pixels);
        let crop = Raster::new(&frame, &pixels).unwrap().crop(None).unwrap();
        assert_eq!(crop.label_page().err().unwrap().code, "ocr_crop_limit");
    }

    #[test]
    fn visual_mark_ocr_preserves_two_low_contrast_lines_at_both_polarities() {
        let (width, height) = (48, 36);
        let mut pixels = vec![142; usize::from(width) * usize::from(height) * 3];
        for y in (5..13).chain(23..31) {
            let start = (y * usize::from(width) + 10) * 3;
            pixels[start..start + 18 * 3].fill(126);
        }
        let page = |rgb: &[u8]| {
            let frame = mark_frame(width, height, rgb);
            let crop = Raster::new(&frame, rgb).unwrap().crop(None).unwrap();
            crop.label_page().unwrap()
        };
        let light = page(&pixels);
        let inverse: Vec<_> = pixels.iter().map(|&value| 255 - value).collect();
        assert_eq!(light, page(&inverse));
        assert_eq!(light.segmentation, "6");
        assert_eq!(light.ink_bands, 2);
        assert!(light.pixels.contains(&0));
        assert!(light.pixels.contains(&255));
        assert!(light.glyph.is_none());
    }

    #[test]
    fn visual_mark_ocr_keeps_empty_pages_in_place_and_refuses_malformed_order() {
        let page1 = "1\t1\t0\t0\t0\t0\t0\t0\t40\t44\t-1\t";
        let page2 = "1\t2\t0\t0\t0\t0\t0\t0\t40\t44\t-1\t";
        let word2 = "5\t2\t1\t1\t1\t1\t2\t2\t20\t20\t96\tSave";
        let extents = [(40, 44), (40, 44)];
        let tsv = format!("{OCR_TSV_HEADER}\n{page1}\n{page2}\n{word2}");
        let labels = read_label_pages(&tsv, &extents).unwrap();
        assert!(labels[0].is_empty());
        let label = MarkLabel::from_ocr(&labels[1]).unwrap();
        assert_eq!(label.text, "Save");
        assert!(!label.trusted);
        let crossing = "5\t1\t1\t1\t1\t1\t35\t2\t20\t20\t96\tSave";
        for broken in [
            format!("{OCR_TSV_HEADER}\n{page2}\n{page1}\n{word2}"),
            format!("{OCR_TSV_HEADER}\n{page1}\n{word2}"),
            format!("{OCR_TSV_HEADER}\n{page1}"),
            format!("{OCR_TSV_HEADER}\n{page1}\n{crossing}\n{page2}"),
            format!(
                "{OCR_TSV_HEADER}\n{page1}\n{page2}\n{}",
                word2.replacen("\t2\t", "\t1\t", 1)
            ),
        ] {
            assert_eq!(
                read_label_pages(&broken, &extents).unwrap_err().code,
                "ocr_invalid_pages"
            );
        }
    }

    #[test]
    #[ignore = "requires system Tesseract and English traineddata"]
    fn visual_mark_ocr_labels_adjacent_crops_independently() {
        use font8x8::{BASIC_FONTS, UnicodeFonts};

        let (crop_width, height) = (144, 48);
        let width = 2 * crop_width;
        let mut rgb = vec![255; width * height * 3];
        let words = ["ALPHA", "ERASE"];
        for (crop, word) in words.iter().enumerate() {
            for (letter, ch) in word.chars().enumerate() {
                for (y, row) in BASIC_FONTS.get(ch).unwrap().into_iter().enumerate() {
                    for x in 0..8 {
                        if row & (1 << x) != 0 {
                            let left = crop * crop_width + 12 + letter * 24 + x * 3;
                            for y in 12 + y * 3..15 + y * 3 {
                                let start = (y * width + left) * 3;
                                rgb[start..start + 9].fill(0);
                            }
                        }
                    }
                }
            }
        }
        let frame = mark_frame(width as u16, height as u16, &rgb);
        let raster = Raster::new(&frame, &rgb).unwrap();
        let mut marks = raster.marks();
        marks.marks = (0..words.len())
            .map(|index| VisualMark {
                id: index.to_string(),
                area: (index * crop_width, 0, crop_width, height),
                label: None,
                label_reason: None,
            })
            .collect();
        let batch = raster.label_marks_with_languages(&marks, &["eng"]).unwrap();
        for (index, word) in words.into_iter().enumerate() {
            let single = raster
                .label_mark_indices_bounded(
                    &marks,
                    Some(&[index]),
                    Some(&["eng"]),
                    OcrBudget::current(None),
                )
                .unwrap();
            assert_eq!(batch.marks[index].label, MarkLabel::from_ocr(word));
            assert_eq!(batch.marks[index], single.marks[index]);
        }
    }

    #[test]
    fn ocr_blocks_parser_groups_lines_and_skips_invalid_words() {
        let overflow = format!("5\t1\t4\t1\t1\t1\t{}\t20\t5\t16\t90\tWrap", usize::MAX);
        let rows = [
            "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext",
            "1\t1\t0\t0\t0\t0\t0\t0\t400\t200\t-1\t",
            "5\t1\t1\t1\t1\t1\t10\t20\t50\t16\t95.0\tGuardar",
            "5\t1\t1\t1\t1\t2\t68\t18\t42\t20\t93.0\tcambios",
            "5\t1\t2\t1\t1\t1\t150\t20\t60\t16\t91.0\tCancelar",
            "5\t1\t3\t1\t1\t1\t390\t20\t20\t16\t90.0\tOutside",
            "5\t1\t3\t1\t1\t1\t0\t20\t0\t16\t90.0\tEmpty box",
            "5\t1\t3\t1\t1\t1\t10\t20\t50\t16\tNaN\tConfidence",
            "5\t1\t3\t1\t1\t1\t10\t20\t50\t16\t90.0\tControl\tcharacter",
            &overflow,
        ];
        let (text, blocks) = parse_ocr_blocks(&rows.join("\n"), 400, 200).unwrap();
        assert_eq!(text, "Guardar cambios\nCancelar");
        assert_eq!(
            blocks,
            [
                ("Guardar cambios".into(), (10, 18, 100, 20)),
                ("Cancelar".into(), (150, 20, 60, 16)),
            ]
        );
        assert_eq!(
            parse_ocr_blocks(&rows[..2].join("\n"), 400, 200).unwrap(),
            (String::new(), Vec::new())
        );
        assert_eq!(
            parse_ocr_blocks("bad\theader", 400, 200).unwrap_err().code,
            "ocr_invalid_pages"
        );
    }

    #[test]
    fn ocr_blocks_parser_caps_lines_without_splitting_the_last_line() {
        let mut tsv = String::from(
            "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n",
        );
        for line in 1..=257 {
            tsv.push_str(&format!("5\t1\t1\t1\t{line}\t1\t0\t0\t4\t4\t90\t{line}\n"));
            tsv.push_str(&format!("5\t1\t1\t1\t{line}\t2\t5\t0\t4\t4\t90\tend\n"));
        }
        let (text, blocks) = parse_ocr_blocks(&tsv, 10, 10).unwrap();
        assert_eq!(blocks.len(), 256);
        assert_eq!(text.lines().count(), 256);
        assert!(text.ends_with("\n256 end"));
        assert_eq!(blocks.last().unwrap(), &("256 end".into(), (0, 0, 9, 4)));
    }

    #[test]
    fn missing_english_data_is_unavailable() {
        let absent = std::env::temp_dir().join(crate::token().unwrap());
        let fault =
            Ocr::select([absent.as_path()], Some(&["eng"]), Ocr::open_traineddata).unwrap_err();
        assert_eq!(fault.code, "ocr_unavailable");
        assert_eq!(fault.detail, OCR_DATA_UNAVAILABLE);
    }

    #[test]
    fn missing_ocr_engine_preserves_mark_reasons_and_precedes_missing_data() {
        let absent = std::env::temp_dir().join(crate::token().unwrap());
        let ocr = Ocr::resolve_in(
            Executable::open(&absent.join("tesseract"), &absent, OCR_BINARY_UNAVAILABLE),
            [absent.as_path()],
            None,
        );
        let fault = ocr.as_ref().err().unwrap();
        assert_eq!(fault.code, OCR_UNAVAILABLE);
        assert_eq!(fault.detail, OCR_BINARY_UNAVAILABLE);

        let (width, height) = (64, 32);
        let mut rgb = vec![255; width * height * 3];
        for row in rgb.chunks_exact_mut(width * 3).skip(10).take(7) {
            row[12 * 3..24 * 3].fill(0);
        }
        let frame = mark_frame(width as u16, height as u16, &rgb);
        let raster = Raster::new(&frame, &rgb).unwrap();
        let mut marks = raster.marks();
        marks.marks = [
            ("ink", (0, 0, 36, height)),
            ("blank", (36, 0, 28, height)),
            ("invalid", (width, 0, 8, 8)),
        ]
        .into_iter()
        .map(|(id, area)| VisualMark {
            id: id.into(),
            area,
            label: None,
            label_reason: None,
        })
        .collect();
        let budget = OcrBudget::current(None);
        let labeled = raster.label_marks_resolved(&marks, None, ocr, budget, budget.deadline(6.0));
        assert_eq!(
            labeled.ocr.unwrap(),
            json!({"status":"unavailable","code":"ocr_unavailable","reason":"ocr_binary_unavailable"})
        );
        assert_eq!(labeled.marks.len(), marks.marks.len());
        for ((before, after), reason) in marks.marks.iter().zip(&labeled.marks).zip([
            OCR_BINARY_UNAVAILABLE,
            "ocr_no_text",
            "invalid_crop",
        ]) {
            assert_eq!(after.id, before.id);
            assert_eq!(after.area, before.area);
            assert!(after.label.is_none());
            assert_eq!(after.label_reason.as_deref(), Some(reason), "{}", after.id);
        }
    }

    #[test]
    fn ocr_defaults_keep_english_last_within_the_language_limit() {
        let root = std::env::temp_dir().join(crate::token().unwrap());
        let cases: [(&str, &[&str], &[&str]); 5] = [
            ("mixed", &["spa", "eng", "equ", "osd"], &["spa", "eng"]),
            (
                "over-limit",
                &["ara", "deu", "fra", "ita", "jpn", "eng"],
                &["ara", "deu", "fra", "eng"],
            ),
            ("english", &["equ", "eng", "osd"], &["eng"]),
            ("other", &["spa", "jpn", "osd"], &["jpn", "spa"]),
            ("no-text-models", &["equ", "osd"], &[]),
        ];
        let results = cases.map(|(name, installed, expected)| {
            let directory = root.join(name);
            fs::create_dir_all(&directory).unwrap();
            for id in installed {
                fs::write(directory.join(format!("{id}.traineddata")), id).unwrap();
            }
            let open = |directory: &Path, id: &str| {
                let model = directory.join(format!("{id}.traineddata"));
                require(model.is_file(), OCR_DATA_UNAVAILABLE)?;
                Ok(model)
            };
            let selected = Ocr::select([directory.as_path()], None, open)
                .map(|(_, languages, files)| (languages, files));
            let explicit = (name == "mixed").then(|| {
                Ocr::select([directory.as_path()], Some(&["eng", "spa"]), open)
                    .map(|(_, languages, _)| languages)
            });
            (directory, expected, selected, explicit)
        });
        fs::remove_dir_all(&root).unwrap();
        for (directory, expected, selected, explicit) in results {
            if expected.is_empty() {
                let fault = selected.unwrap_err();
                assert_eq!(fault.code, OCR_UNAVAILABLE);
                assert_eq!(fault.detail, OCR_DATA_UNAVAILABLE);
                continue;
            }
            let (languages, files) = selected.unwrap();
            assert_eq!(languages, expected, "{}", directory.display());
            assert_eq!(
                files,
                expected
                    .iter()
                    .map(|id| directory.join(format!("{id}.traineddata")))
                    .collect::<Vec<_>>(),
            );
            if let Some(explicit) = explicit {
                assert_eq!(explicit.unwrap(), ["eng", "spa"]);
            }
        }
    }

    #[test]
    fn crop_and_mark_ocr_refuse_invalid_language_lists_without_reading_pixels() {
        let rgb = [255; 3];
        let frame = mark_frame(1, 1, &rgb);
        let raster = Raster::new(&frame, &rgb).unwrap();
        let crop = raster.crop(None).unwrap();
        let marks = raster.marks();
        for languages in [
            &[][..],
            &["../eng"],
            &["-c"],
            &["eng", "spa+fra"],
            &["eng;id"],
            &["ENG"],
            &["eng", "eng"],
            &["eng", "spa", "fra", "deu", "jpn"],
        ] {
            for fault in [
                crop.ocr_with_languages(languages).unwrap_err(),
                crop.ocr_blocks_bounded(Some(languages), OcrBudget::current(None))
                    .unwrap_err(),
                raster
                    .label_marks_with_languages(&marks, languages)
                    .unwrap_err(),
            ] {
                assert_eq!(fault.code, "ocr_invalid_lang", "{languages:?}");
                assert!(fault.detail.contains("distinct Tesseract language IDs"));
            }
        }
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
        let budget = Duration::from_secs(if cfg!(debug_assertions) { 5 } else { 2 });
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

    #[test]
    fn ocr_queued_worker_expires_without_spawning() {
        let workers = OcrWorkers::default();
        let permit = workers
            .acquire(1, Instant::now() + Duration::from_secs(1))
            .unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 9"]).stdout(Stdio::piped());
        let deadline = Instant::now() + Duration::from_millis(50);
        let run = |command: &mut Command, deadline| workers.run(command, deadline, 1, || Ok(()));
        assert_eq!(run(&mut command, deadline).unwrap_err().code, "ocr_timeout");
        drop(permit);
        assert_eq!(run(&mut command, deadline).unwrap_err().code, "ocr_timeout");
        assert_eq!(
            run(&mut command, Instant::now() + Duration::from_secs(1))
                .unwrap_err()
                .code,
            "ocr_child_failed"
        );
    }
}
