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
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{ErrorKind, Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Condvar, Mutex, MutexGuard},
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
const LABEL_CACHE_LIMIT: usize = 16 * LABEL_LIMIT;

/// Bound local OCR work by the caller's monotonic expiry and a snapshot of LOAD.
#[derive(Clone, Copy)]
pub struct OcrBudget {
    expires: Option<Instant>,
    scale: f64,
    workers: usize,
}

impl OcrBudget {
    pub fn current(expires_ns: Option<u64>) -> Self {
        let expires = expires_ns
            .map(|end| Instant::now() + Duration::from_nanos(end.saturating_sub(mono_ns())));
        let calibration = Calibration::process();
        let cpus = calibration.cpu.effective_cpus;
        Self {
            expires,
            scale: calibration.scale(),
            workers: cpus.map_or(1, |cpus| ((cpus / 2.0) as usize).clamp(1, 4)),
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
    /// The lowest confidence, from 0 to 100, that the reader gave a word of the
    /// text. No reader scored a glyph that its own shape names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<u8>,
}

impl MarkLabel {
    fn from_ocr(text: &str) -> Option<Self> {
        let words: Vec<_> = text
            .split_whitespace()
            .filter(|word| !word.chars().any(char::is_control))
            .take(LABEL_CHAR_LIMIT)
            .collect();
        let text: String = words.join(" ").chars().take(LABEL_CHAR_LIMIT).collect();
        (!text.is_empty()).then_some(Self {
            text,
            trusted: false,
            confidence: None,
        })
    }
}

impl VisualMark {
    fn set_label(&mut self, result: Result<Option<MarkLabel>>) {
        (self.label, self.label_reason) = match result {
            Ok(None) => (None, Some("ocr_no_text".into())),
            Ok(label) => (label, None),
            Err(fault) if fault.code == OCR_UNAVAILABLE => (None, Some(fault.detail)),
            Err(fault) => (None, Some(fault.code)),
        };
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

    fn cleared(&self, ocr: Option<Value>) -> Self {
        let mut result = self.clone();
        result.ocr = ocr;
        for mark in &mut result.marks {
            (mark.label, mark.label_reason) = (None, None);
        }
        result
    }
}

const LIGHTER: u8 = 1;
const DARKER: u8 = 2;
const EDGE_ABOVE: u8 = LIGHTER | DARKER;
const EDGE_LEFT: u8 = 4;
const LOW_CONTRAST: u8 = 8;

fn contrast(pixel: [u8; 3], neighbor: [u8; 3]) -> u8 {
    let diff = |c: usize| pixel[c].abs_diff(neighbor[c]);
    match (0..3).find(|&c| diff(c) >= 20) {
        Some(c) if pixel[c] > neighbor[c] => LIGHTER,
        Some(_) => DARKER,
        None if (0..3).any(|c| diff(c) >= 8) => LOW_CONTRAST,
        None => 0,
    }
}

fn spend(budget: &mut usize, cost: usize) -> Option<()> {
    *budget = budget.saturating_sub(cost);
    (*budget != 0).then_some(())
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
        let (w, h) = (width.div_ceil(step), height.div_ceil(step));
        let rgb = rgb.as_chunks::<3>().0;
        let mut pixels = Vec::with_capacity(w * h);
        for y in (0..height).step_by(step) {
            for x in (0..width).step_by(step) {
                let i = y * width + x;
                let near = |back| contrast(rgb[i], rgb[i - back]);
                let above = if y > 0 { near(width * step) } else { 0 };
                let left = if x > 0 { near(step) } else { 0 };
                pixels.push(
                    above | (left & LOW_CONTRAST) | (u8::from(left & EDGE_ABOVE != 0) * EDGE_LEFT),
                );
            }
        }
        Self {
            pixels,
            width: w,
            height: h,
            step,
        }
    }

    fn row(&self, y: usize) -> &[u8] {
        &self.pixels[y * self.width..(y + 1) * self.width]
    }

    fn span(&self) -> usize {
        12_usize.div_ceil(self.step).max(3)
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
        let (s, min_height) = (self.step, self.span());
        let depth = Some((160 / s).min(self.height - 1 - top)).filter(|&d| d >= min_height)?;
        let radius = 10_usize.div_ceil(s);
        let corner_depth = 12_usize.div_ceil(s).clamp(3, depth);
        spend(budget, 2 * (radius + 2) * corner_depth + depth)?;
        let left = self.side(top, start, corner_depth, radius, 1)?;
        let right = self.side(top, end, corner_depth, 1, radius)?;
        let width = right.checked_sub(left).filter(|&w| w >= min_height)?;
        let closing = (self.row(top)[start] & EDGE_ABOVE) ^ EDGE_ABOVE;
        let (mut left_hits, mut right_hits) = (0, 0);
        for dy in 1..=depth {
            let row = self.row(top + dy);
            if dy >= min_height
                && left_hits.min(right_hits) * 2 >= dy - 1
                && row[left + width / 2] & EDGE_ABOVE == closing
            {
                spend(budget, width)?;
                let bottom = row[left..right].iter();
                if bottom.filter(|&&edge| edge & EDGE_ABOVE == closing).count() * 5 >= width * 3 {
                    return Some((left * s, top * s, width * s, dy * s));
                }
            }
            left_hits += usize::from(row[left] & EDGE_LEFT != 0);
            right_hits += usize::from(row[right] & EDGE_LEFT != 0);
        }
        None
    }

    fn boxes(&self) -> (Vec<BoxPx>, bool) {
        let (mut boxes, mut budget) = (Vec::new(), MARK_PROBE_LIMIT);
        let widths = self.span()..=480 / self.step;
        for y in 1..self.height {
            let mut start = 0;
            for run in self
                .row(y)
                .chunk_by(|a, b| a & EDGE_ABOVE == b & EDGE_ABOVE)
            {
                let end = start + run.len();
                if widths.contains(&run.len())
                    && run[0] & EDGE_ABOVE != 0
                    && let Some(area) = self.close_box(y, start, end, &mut budget)
                    && !boxes.iter().any(|&old| same_box(old, area))
                {
                    boxes.push(area);
                }
                // Bound comparisons even on densely tiled screens.
                if boxes.len() == MARK_CANDIDATE_LIMIT || budget == 0 {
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
                (left, top, right, bottom) = (left.min(x), top.min(y), right.max(x), bottom.max(y));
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
                let pad = (pixel_w.max(pixel_h) / 4).clamp(6, 10);
                let (x, y) = (area.0.saturating_sub(pad), area.1.saturating_sub(pad));
                let end = |last: usize, size: usize| (last * step + pad).min((size - 1) * step + 1);
                area = (x, y, end(right, width) - x, end(bottom, height) - y);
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

fn fits((x, y, w, h): BoxPx, width: usize, height: usize) -> bool {
    w > 0
        && h > 0
        && x.checked_add(w).is_some_and(|end| end <= width)
        && y.checked_add(h).is_some_and(|end| end <= height)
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
const OCR_BLOCK_PSM: &str = "11";
const OCR_BLOCK_CONFIG: &str = "tsv";
const BLOCK_CACHE_LIMIT: usize = 16;
const BLOCK_CACHE_TTL: Duration = Duration::from_secs(30);

struct Ocr {
    binary: Executable,
    directory: PathBuf,
    languages: Vec<String>,
    traineddata: Vec<FileIdentity>,
}

#[derive(PartialEq, Eq)]
struct LabelCropKey {
    mark_area: BoxPx,
    crop_area: BoxPx,
    rgb_sha256: [u8; 32],
}

#[derive(PartialEq, Eq)]
struct OcrScope {
    host: String,
    session: String,
    control_epoch: u64,
    geometry_epoch: u64,
    image: FileIdentity,
    directory: PathBuf,
    languages: Vec<String>,
    traineddata: Vec<FileIdentity>,
}

impl OcrScope {
    fn new(frame: &Frame, ocr: &Ocr) -> Self {
        Self {
            host: frame.host.clone(),
            session: frame.session.clone(),
            control_epoch: frame.control_epoch,
            geometry_epoch: frame.geometry_epoch,
            image: ocr.binary.image.clone(),
            directory: ocr.directory.clone(),
            languages: ocr.languages.clone(),
            traineddata: ocr.traineddata.clone(),
        }
    }
}

#[derive(PartialEq, Eq)]
struct BlockCacheKey {
    scope: OcrScope,
    pid: u32,
    start_time: u64,
    xid: u32,
    extent: (usize, usize),
    rgb_sha256: [u8; 32],
    scale: u64,
    segmentation: &'static str,
    tsv_config: FileIdentity,
}

type OcrBlocks = (String, Vec<(String, BoxPx)>);

struct CachedBlocks {
    key: BlockCacheKey,
    expires: Instant,
    blocks: OcrBlocks,
}

fn block_cache() -> MutexGuard<'static, VecDeque<CachedBlocks>> {
    static CACHE: Mutex<VecDeque<CachedBlocks>> = Mutex::new(VecDeque::new());
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    let now = Instant::now();
    cache.retain(|entry| entry.expires > now);
    cache
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct LabelMode {
    segmentation: &'static str,
    whitelist: Option<&'static str>,
}

impl LabelMode {
    fn combine(self, other: Self) -> Self {
        // The CLI uses one mode for the batch. Reserve block mode for multiline crops.
        let segmentation = match (self.segmentation, other.segmentation) {
            (left, right) if left == right => left,
            ("6", _) | (_, "6") => "6",
            _ => "7",
        };
        Self {
            segmentation,
            whitelist: self.whitelist.filter(|_| self.whitelist == other.whitelist),
        }
    }
}

#[derive(Clone)]
struct CropLabel {
    preferred: LabelMode,
    recognized_with: LabelMode,
    label: Option<MarkLabel>,
}

struct CachedLabelCrop {
    scope: Arc<OcrScope>,
    key: LabelCropKey,
    value: CropLabel,
}

impl CachedLabelCrop {
    fn store(self, cache: &mut VecDeque<Self>) {
        cache.retain(|entry| entry.key != self.key || entry.scope != self.scope);
        if cache.len() == LABEL_CACHE_LIMIT {
            cache.pop_front();
        }
        cache.push_back(self);
    }
}

fn label_cache() -> MutexGuard<'static, VecDeque<CachedLabelCrop>> {
    static CACHE: Mutex<VecDeque<CachedLabelCrop>> = Mutex::new(VecDeque::new());
    CACHE.lock().unwrap_or_else(|error| error.into_inner())
}

struct PendingLabel<'mark, 'rgb> {
    mark: &'mark mut VisualMark,
    key: LabelCropKey,
    crop: Crop<'rgb>,
}

enum LabelSource<'a> {
    Cached(CropLabel, Crop<'a>),
    Page(LabelPage),
}

impl LabelSource<'_> {
    fn preferred(&self) -> LabelMode {
        match self {
            Self::Cached(cached, _) => cached.preferred,
            Self::Page(page) => page.mode(),
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LabelBatchStage {
    Lookup,
    Hit,
    Store,
}

#[cfg(test)]
thread_local! {
    static LABEL_BATCH_TRACE: std::cell::Cell<[usize; 3]> = const { std::cell::Cell::new([0; 3]) };
    static LABEL_BATCH_EXPIRE_AT: std::cell::Cell<Option<LabelBatchStage>> = const { std::cell::Cell::new(None) };
    static LABEL_ENCODED_PAGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn check_label_deadline(deadline: Instant, #[cfg(test)] stage: LabelBatchStage) -> Result<()> {
    #[cfg(test)]
    let deadline = {
        let mut trace = LABEL_BATCH_TRACE.get();
        trace[stage as usize] += 1;
        LABEL_BATCH_TRACE.set(trace);
        if LABEL_BATCH_EXPIRE_AT.get() == Some(stage) {
            Instant::now()
        } else {
            deadline
        }
    };
    remaining(deadline).map(|_| ())
}

enum OcrMode<'a> {
    Text,
    Blocks,
    Labels {
        segmentation: &'a str,
        whitelist: Option<&'a str>,
    },
}

// A missing engine or model degrades to `ocr_unavailable` with the specific reason as detail.
fn unavailable<T>(result: Result<T>, reason: &str) -> Result<T> {
    result.map_err(|fault| {
        if fault.code != reason {
            return fault;
        }
        Fault {
            code: OCR_UNAVAILABLE.into(),
            ..fault
        }
    })
}

// Ok(None) skips a source whose model is unavailable. Other faults stop the search.
fn present<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Err(fault) if fault.code == OCR_UNAVAILABLE => Ok(None),
        other => other.map(Some),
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
        let expected = directory.join(format!("{language}.traineddata"));
        let opened = FileIdentity::open(&expected, directory, OCR_DATA_UNAVAILABLE);
        let checked = opened.and_then(|(identity, file)| {
            let ok = identity.path == expected && file.metadata()?.len() > 0;
            require(ok, OCR_DATA_UNAVAILABLE).map(|_| identity)
        });
        unavailable(checked, OCR_DATA_UNAVAILABLE)
    }

    fn select<'a, T>(
        directories: impl IntoIterator<Item = &'a Path>,
        explicit: Option<&[&str]>,
        open_traineddata: impl Fn(&Path, &str) -> Result<T>,
    ) -> Result<(&'a Path, Vec<String>, Vec<T>)> {
        let mut english = None;
        for directory in directories {
            if let Some(ids) = explicit {
                let opened = ids.iter().map(|id| open_traineddata(directory, id));
                let Some(files) = present(opened.collect::<Result<Vec<_>>>())? else {
                    continue;
                };
                return Ok((directory, ids.iter().map(|&id| id.into()).collect(), files));
            }
            let absent = [
                ErrorKind::NotFound,
                ErrorKind::NotADirectory,
                ErrorKind::PermissionDenied,
            ];
            let entries = match fs::read_dir(directory) {
                Ok(entries) => entries,
                Err(error) if absent.contains(&error.kind()) => continue,
                Err(error) => return Err(error.into()),
            };
            let mut candidates = Vec::new();
            for entry in entries {
                let name = entry?.file_name();
                let id = name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".traineddata"));
                candidates.extend(id.filter(|id| valid_ocr_language(id)).map(str::to_owned));
            }
            // Pin English first to reserve its trailing slot in the selected list.
            candidates.sort_unstable_by(|a, b| (a != "eng", a).cmp(&(b != "eng", b)));
            let (mut fallback, mut languages, mut traineddata) = (None, Vec::new(), Vec::new());
            for id in candidates {
                let Some(file) = present(open_traineddata(directory, &id))? else {
                    continue;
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
            let other = !languages.is_empty();
            if let Some(file) = fallback {
                languages.push("eng".into());
                traineddata.push(file);
            }
            if other {
                return Ok((directory, languages, traineddata));
            }
            if !languages.is_empty() {
                english.get_or_insert((directory, languages, traineddata));
            }
        }
        unavailable(
            english.ok_or_else(|| Fault::refuse(OCR_DATA_UNAVAILABLE)),
            OCR_DATA_UNAVAILABLE,
        )
    }

    fn validate_languages(languages: Option<&[&str]>) -> Result<()> {
        let valid = |ids: &[&str]| {
            (1..=OCR_LANG_LIMIT).contains(&ids.len())
                && ids
                    .iter()
                    .enumerate()
                    .all(|(i, id)| valid_ocr_language(id) && !ids[..i].contains(id))
        };
        if languages.is_none_or(valid) {
            return Ok(());
        }
        Err(Fault {
            detail: format!("expected one to {OCR_LANG_LIMIT} distinct Tesseract language IDs"),
            ..Fault::refuse(OCR_INVALID_LANG)
        })
    }

    fn resolve(explicit: Option<&[&str]>) -> Result<Self> {
        Self::resolve_in(
            Executable::system("tesseract", OCR_BINARY_UNAVAILABLE),
            TESSDATA_DIRS.iter().map(Path::new),
            explicit,
        )
    }

    fn resolve_bounded(languages: Option<&[&str]>, budget: OcrBudget) -> Result<(Self, Instant)> {
        Self::validate_languages(languages)?;
        let deadline = budget.deadline(5.0 * budget.scale);
        remaining(deadline)?;
        Ok((Self::resolve(languages)?, deadline))
    }

    fn resolve_in<'a>(
        binary: Result<Executable>,
        directories: impl IntoIterator<Item = &'a Path>,
        explicit: Option<&[&str]>,
    ) -> Result<Self> {
        let binary = unavailable(binary, OCR_BINARY_UNAVAILABLE)?;
        let (directory, languages, traineddata) =
            Self::select(directories, explicit, Self::open_traineddata)?;
        let directory = directory.into();
        Ok(Self {
            binary,
            directory,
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
        // Run both scans.
        let scan_complete = edges.regions(&mut candidates) && box_scan_complete;
        // A shared outline can span two controls with their own retained boxes.
        let boxes: Vec<_> = candidates
            .iter()
            .copied()
            .filter(|&a| {
                !inside_compact_box(a, &candidates) && !spans_adjacent_boxes(a, &candidates)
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
        let f = self.frame;
        let own = marks.frame_id == f.frame_id && marks.rgb_sha256 == f.sha256;
        require(own, "foreign_visual_marks")?;
        let sorted = indices.is_none_or(|indices| {
            indices
                .last()
                .is_none_or(|&index| index < marks.marks.len())
                && indices.windows(2).all(|pair| pair[0] < pair[1])
        });
        require(sorted, "invalid_visual_mark_indices")?;
        Ocr::validate_languages(languages)?;
        if marks.marks.is_empty() || indices == Some(&[]) {
            return Ok(marks.cleared(None));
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
        let mut result = marks.cleared(Some(Ocr::status(ocr.as_ref())));
        let ocr = ocr.as_ref().map_err(Clone::clone);
        let (mut attempted, mut pending) = (0, vec![]);
        for (index, mark) in result.marks.iter_mut().enumerate() {
            if indices.is_some_and(|indices| indices.binary_search(&index).is_err()) {
                continue;
            }
            if attempted == LABEL_LIMIT {
                mark.label_reason = Some("ocr_label_limit".into());
                continue;
            }
            attempted += 1;
            let prepared = remaining(deadline)
                .and_then(|_| self.mark_label_crop(mark.area))
                .and_then(|(crop_area, crop)| {
                    if let Err(fault) = &ocr {
                        // Keep crop-local failures when the OCR dependency is unavailable.
                        crop.label_page()?;
                        return Err(fault.clone());
                    }
                    crop.check_label_extent()?;
                    let mut rgb = Sha256::new();
                    crop.rows().for_each(|row| rgb.update(row));
                    let key = LabelCropKey {
                        mark_area: mark.area,
                        crop_area,
                        rgb_sha256: rgb.finalize().into(),
                    };
                    Ok((key, crop))
                });
            match prepared {
                Ok((key, crop)) => pending.push(PendingLabel { mark, key, crop }),
                Err(fault) => mark.set_label(Err(fault)),
            }
        }
        if let Ok(ocr) = ocr
            && !pending.is_empty()
        {
            ocr.label_crops(self.frame, deadline, budget.workers, pending);
        }
        result
    }

    pub fn describe(&self, previous: Option<Self>) -> Result<Description<'a>> {
        let start = Instant::now();
        let f = self.frame;
        let mut regions = Vec::new();
        if let Some(ref previous) = previous {
            let p = previous.frame;
            let key = |f: &'a Frame| {
                let epochs = (f.start_time, f.geometry_epoch, f.control_epoch);
                (
                    &f.host, &f.session, f.xid, f.pid, epochs, f.width, f.height, f.depth, f.bpp,
                )
            };
            let later = p.sequence < f.sequence && p.frame_id != f.frame_id;
            require(key(p) == key(f) && later, "incomparable_frames")?;
            // One tight axis-aligned rectangle around all differing RGB pixels.
            let (mut left, mut top) = (usize::from(f.width), usize::from(f.height));
            let (mut right, mut bottom) = (0, 0);
            let rows = self
                .rgb
                .chunks_exact(f.stride)
                .zip(previous.rgb.chunks_exact(f.stride));
            for (y, (a, b)) in rows.enumerate().filter(|(_, (a, b))| a != b) {
                (top, bottom) = (top.min(y), y + 1);
                let pixels = a.as_chunks::<3>().0.iter().zip(b.as_chunks::<3>().0);
                for (x, _) in pixels.enumerate().filter(|(_, (cur, old))| cur != old) {
                    (left, right) = (left.min(x), right.max(x + 1));
                }
            }
            if bottom > top {
                let (x, y, w, h) = (left, top, right - left, bottom - top);
                regions.push(Region { x, y, w, h });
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

    fn mark_label_crop(&self, (x, y, w, h): BoxPx) -> Result<(BoxPx, Crop<'a>)> {
        let dx = (h / 12).clamp(4, 8).min(w.saturating_sub(2) / 2);
        let dy = (h / 7).clamp(4, 10).min(h.saturating_sub(2) / 2);
        let area = (
            x.saturating_add(dx),
            y.saturating_add(dy),
            w - 2 * dx,
            h - 2 * dy,
        );
        Ok((area, self.crop(Some(area))?))
    }

    pub fn crop(&self, area: Option<BoxPx>) -> Result<Crop<'a>> {
        let f = self.frame;
        let (width, height) = (usize::from(f.width), usize::from(f.height));
        let (x, y, w, h) = area.unwrap_or((0, 0, width, height));
        require(fits((x, y, w, h), width, height), "invalid_crop")?;
        // Width and height now fit u16; row and byte offsets fit the parent's verified extent.
        Ok(Crop {
            full_frame: ((x, y, w, h) == (0, 0, width, height)).then_some(f),
            rows: &self.rgb[y * f.stride..(y + h) * f.stride],
            stride: f.stride,
            offset: x * 3,
            width: w,
            height: h,
        })
    }
}

/// Borrowed parent rows. Horizontal crops keep the parent's stride and skip its margins.
pub struct Crop<'a> {
    full_frame: Option<&'a Frame>,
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
            deadline.map(remaining).transpose()?;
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
        let (ocr, deadline) = Ocr::resolve_bounded(languages, budget)?;
        ocr.read(deadline, budget.workers, OcrMode::Text, |out| {
            self.encode(out, Some(deadline))
        })
    }

    /// Read sparse text and crop-local line boxes.
    pub fn ocr_blocks_bounded(
        &self,
        languages: Option<&[&str]>,
        budget: OcrBudget,
    ) -> Result<(String, Vec<(String, BoxPx)>)> {
        let (ocr, deadline) = Ocr::resolve_bounded(languages, budget)?;
        let key = self.block_cache_key(&ocr, budget, deadline)?;
        if let Some(key) = &key {
            let cached = block_cache()
                .iter()
                .find(|entry| &entry.key == key)
                .map(|entry| (entry.expires, entry.blocks.clone()));
            if let Some((expires, blocks)) = cached
                && ocr.check_block_dependencies(&key.tsv_config).is_ok()
                && expires > Instant::now()
            {
                remaining(deadline)?;
                return Ok(blocks);
            }
        }

        let tsv = ocr.read(deadline, budget.workers, OcrMode::Blocks, |out| {
            self.encode(out, Some(deadline))
        })?;
        let blocks = parse_ocr_blocks(&tsv, self.width, self.height)?;
        let entry = key
            .filter(|key| ocr.check_block_dependencies(&key.tsv_config).is_ok())
            .map(|key| CachedBlocks {
                key,
                expires: Instant::now() + BLOCK_CACHE_TTL,
                blocks: blocks.clone(),
            });
        remaining(deadline)?;
        if let Some(entry) = entry {
            let mut cache = block_cache();
            remaining(deadline)?;
            cache.retain(|prior| prior.key != entry.key);
            if cache.len() == BLOCK_CACHE_LIMIT {
                cache.pop_front();
            }
            cache.push_back(entry);
        }
        Ok(blocks)
    }

    fn block_cache_key(
        &self,
        ocr: &Ocr,
        budget: OcrBudget,
        deadline: Instant,
    ) -> Result<Option<BlockCacheKey>> {
        let Some(frame) = self.full_frame else {
            return Ok(None);
        };
        // The named config affects the TSV read. Reuse requires its verified identity.
        let path = ocr.directory.join("configs").join(OCR_BLOCK_CONFIG);
        let Ok((tsv_config, _)) = FileIdentity::open(&path, &ocr.directory, OCR_DATA_UNAVAILABLE)
        else {
            return Ok(None);
        };
        if tsv_config.path != path {
            return Ok(None);
        }
        let mut digest = Sha256::new();
        for chunk in self.rows.chunks(64 * 1024) {
            remaining(deadline)?;
            digest.update(chunk);
        }
        Ok(Some(BlockCacheKey {
            scope: OcrScope::new(frame, ocr),
            pid: frame.pid,
            start_time: frame.start_time,
            xid: frame.xid,
            extent: (self.width, self.height),
            rgb_sha256: digest.finalize().into(),
            scale: budget.scale.to_bits(),
            segmentation: OCR_BLOCK_PSM,
            tsv_config,
        }))
    }

    fn check_label_extent(&self) -> Result<()> {
        let (width, height) = (self.width, self.height);
        let small = width.max(height) <= LABEL_CROP_LIMIT && width * height <= LABEL_PIXEL_LIMIT;
        require(small, "ocr_crop_limit")
    }

    fn label_page(&self) -> Result<LabelPage> {
        self.check_label_extent()?;
        let (width, height) = (self.width, self.height);
        let pixels: Vec<_> = self
            .rows()
            .flat_map(|row| {
                row.as_chunks::<3>().0.iter().map(|&[r, g, b]| {
                    ((u16::from(r) * 77 + u16::from(g) * 150 + u16::from(b) * 29) >> 8) as u8
                })
            })
            .collect();
        let mut histogram = [0; 256];
        pixels
            .iter()
            .for_each(|&value| histogram[usize::from(value)] += 1);
        let threshold = otsu(&histogram).ok_or_else(|| Fault::refuse("ocr_no_text"))?;
        let (mut dark, mut total) = (0, 0);
        for (i, &value) in pixels.iter().enumerate() {
            if i < width || i >= (height - 1) * width || i % width == 0 || i % width == width - 1 {
                dark += usize::from(value <= threshold);
                total += 1;
            }
        }
        let invert = dark * 2 > total;
        let mut ink: Vec<_> = pixels.iter().map(|&v| (v <= threshold) != invert).collect();
        let mut gray: Vec<_> = pixels
            .into_iter()
            .map(|v| if invert { 255 - v } else { v })
            .collect();
        let white = gray.iter().copied().max().unwrap_or(255);
        // Corners of a rounded control can show the surrounding window in the ink polarity.
        let mut edge = vec![0, width - 1, (height - 1) * width, height * width - 1];
        while let Some(i) = edge.pop() {
            if !std::mem::replace(&mut ink[i], false) {
                continue;
            }
            gray[i] = white;
            let x = i % width;
            let next = [
                i.checked_sub(1).filter(|_| x > 0),
                (x + 1 < width).then_some(i + 1),
                i.checked_sub(width),
                Some(i + width).filter(|&below| below < ink.len()),
            ];
            edge.extend(next.into_iter().flatten());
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
    fn mode(&self) -> LabelMode {
        LabelMode {
            segmentation: self.segmentation,
            whitelist: self.whitelist,
        }
    }

    fn label(&self, text: &str, confidence: Option<u8>) -> Option<MarkLabel> {
        // Small one-band glyphs can be misread as two disconnected bars.
        let bars = self.ink_height <= 12 && text == "=" && self.ink_bands != 2;
        let allowed = |set: &str| text.chars().all(|c| set.contains(c));
        if bars || !self.whitelist.is_none_or(allowed) {
            None
        } else {
            MarkLabel::from_ocr(text).map(|label| MarkLabel {
                confidence,
                ..label
            })
        }
    }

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
                    (left, right) = (left.min(x), right.max(x + 1));
                    (top, bottom) = (top.min(y), bottom.max(y + 1));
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
        let rows = move || {
            ink.chunks_exact(width)
                .skip(top)
                .take(h)
                .map(move |r| &r[left..right])
        };
        let glyph = geometric_glyph(rows(), w, h);
        let whitelist = (h >= 7 && h >= 3 * w && parenthesis_ink(rows(), h)).then_some("()");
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
        let bands = occupied[top..bottom].split(|row| !*row);
        let ink_bands = bands.filter(|band| !band.is_empty()).count();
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
        let (out_w, out_h, row_w) = (w * scale + 2 * MARGIN, h * scale + 2 * MARGIN, w * scale);
        let mut pixels = vec![255; out_w * out_h];
        // Keep antialiased strokes through enlargement. Otsu only determines the ink bounds.
        let (horizontal, vertical) = (cubic_samples(w, scale), cubic_samples(h, scale));
        let mut wide = vec![0.0; row_w * h];
        for y in 0..h {
            let start = (top + y) * width + left;
            for (x, taps) in horizontal.iter().enumerate() {
                let taps = taps.iter();
                let value: f32 = taps
                    .map(|&(i, a)| f32::from(normalize(gray[start + i])) * a)
                    .sum();
                wide[y * row_w + x] = value.round().clamp(0.0, 255.0);
            }
        }
        for (y, taps) in vertical.iter().enumerate() {
            for x in 0..row_w {
                let value: f32 = taps.iter().map(|&(i, a)| wide[i * row_w + x] * a).sum();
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
            ink_bands,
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
    #[cfg(test)]
    LABEL_ENCODED_PAGES.set(pages.len());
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
    let (mut previous, mut height) = ((0, width), 0);
    for row in rows.chunks_exact(stride).map(|row| &row[icon_left..right]) {
        let Some(lo) = row.iter().position(|&pixel| pixel) else {
            continue;
        };
        let hi = row.iter().rposition(|&pixel| pixel).unwrap() + 1;
        if lo < previous.0 || hi > previous.1 || row[lo..hi].contains(&false) {
            return None;
        }
        (previous, height) = ((lo, hi), height + 1);
    }
    let (lo, hi) = previous;
    (height >= 3 && height <= width && lo > 0 && hi < width && hi - lo <= width / 2)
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
        .filter(|b| !b.is_empty())
        .collect();
    let full = |band: &[_]| band.iter().all(|span| *span == Some((0, width)));
    match bands.as_slice() {
        [top, bottom]
            if width >= 4 && top.len().max(bottom.len()) <= 2 && full(top) && full(bottom) =>
        {
            Some("=")
        }
        [top, bar, bottom]
            if width >= 5
                && bar.len() <= 2
                && full(bar)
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
            taps.iter_mut().for_each(|(_, weight)| *weight /= sum);
            taps
        })
        .collect()
}

const OCR_TSV_HEADER: &str =
    "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext";

/// The text of each page and the lowest confidence of its words.
fn read_label_pages(tsv: &str, extents: &[(usize, usize)]) -> Result<Vec<(String, Option<u8>)>> {
    let mut rows = tsv.lines();
    let invalid = "ocr_invalid_pages";
    require(rows.next() == Some(OCR_TSV_HEADER), invalid)?;
    let mut text = Vec::<(String, Option<u8>)>::with_capacity(extents.len());
    for row in rows {
        let mut fields = row.splitn(12, '\t');
        let level = fields.next().unwrap_or_default();
        let page = fields
            .next()
            .and_then(|field| field.parse::<usize>().ok())
            .filter(|&page| page > 0 && page <= extents.len())
            .ok_or_else(|| Fault::refuse(invalid))?;
        require(page == text.len() + usize::from(level == "1"), invalid)?;
        if !matches!(level, "1" | "5") {
            continue;
        }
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
            text.push((String::new(), None));
            continue;
        }
        require(fits((x, y, w, h), width, height), invalid)?;
        let confidence = fields
            .next()
            .and_then(|field| field.parse::<f32>().ok())
            .filter(|c| (0.0..=100.0).contains(c))
            .ok_or_else(|| Fault::refuse(invalid))? as u8;
        let word = fields.next().ok_or_else(|| Fault::refuse(invalid))?;
        let (label, lowest) = &mut text[page - 1];
        if !word.is_empty() && label.len() < 4 * LABEL_CHAR_LIMIT {
            if !label.is_empty() {
                label.push(' ');
            }
            label.push_str(word);
            *lowest = Some(lowest.map_or(confidence, |least| least.min(confidence)));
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
        let fields: Vec<_> = row.splitn(12, '\t').collect();
        let ["5", _, b, p, l, _, x, y, w, h, confidence, word] = fields[..] else {
            continue;
        };
        let numbers: Option<Vec<usize>> = [b, p, l, x, y, w, h]
            .iter()
            .map(|f| f.parse().ok())
            .collect();
        let Some(&[block, paragraph, line, x, y, w, h]) = numbers.as_deref() else {
            continue;
        };
        let word = word.trim();
        let confidence = confidence.parse::<f32>();
        if word.is_empty()
            || word.chars().any(char::is_control)
            || !confidence.is_ok_and(|value| (0.0..=100.0).contains(&value))
            || !fits((x, y, w, h), width, height)
        {
            continue;
        }
        let (key, right, bottom) = ([block, paragraph, line], x + w, y + h);
        if let Some((last_key, text, [left, top, max_right, max_bottom])) = lines.last_mut()
            && *last_key == key
        {
            text.push(' ');
            text.push_str(word);
            (*left, *top) = ((*left).min(x), (*top).min(y));
            (*max_right, *max_bottom) = ((*max_right).max(right), (*max_bottom).max(bottom));
        } else {
            if lines.len() == OCR_BLOCK_LIMIT {
                break;
            }
            lines.push((key, word.to_owned(), [x, y, right, bottom]));
        }
    }
    let full_text = lines
        .iter()
        .map(|line| line.1.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let blocks = lines
        .into_iter()
        .map(|(_, text, [x, y, right, bottom])| (text, (x, y, right - x, bottom - y)));
    Ok((full_text, blocks.collect()))
}

impl Ocr {
    fn check_traineddata(&self) -> Result<()> {
        self.traineddata
            .iter()
            .try_for_each(|file| unchanged(file, OCR_DATA_UNAVAILABLE))
    }

    fn check_dependencies(&self) -> Result<()> {
        unchanged(&self.binary.image, OCR_BINARY_UNAVAILABLE)?;
        self.check_traineddata()
    }

    fn check_block_dependencies(&self, tsv_config: &FileIdentity) -> Result<()> {
        self.check_dependencies()?;
        unchanged(tsv_config, OCR_DATA_UNAVAILABLE)
    }

    fn label_crops(
        &self,
        frame: &Frame,
        deadline: Instant,
        workers: usize,
        pending: Vec<PendingLabel<'_, '_>>,
    ) {
        let scope = Arc::new(OcrScope::new(frame, self));
        let cached: Vec<_> = {
            let cache = label_cache();
            let eligible: Vec<_> = cache.iter().filter(|entry| entry.scope == scope).collect();
            pending
                .iter()
                .map(|input| {
                    eligible
                        .iter()
                        .find(|entry| entry.key == input.key)
                        .map(|entry| entry.value.clone())
                })
                .collect()
        };
        let (mut marks, mut sources) = (Vec::new(), Vec::new());
        for (PendingLabel { mark, key, crop }, cached) in pending.into_iter().zip(cached) {
            let source = remaining(deadline).and_then(|_| match cached {
                Some(cached) => Ok(LabelSource::Cached(cached, crop)),
                None => {
                    let page = crop.label_page()?;
                    remaining(deadline)?;
                    Ok(LabelSource::Page(page))
                }
            });
            match source {
                Ok(LabelSource::Page(LabelPage {
                    glyph: Some(glyph), ..
                })) => {
                    mark.set_label(Ok(MarkLabel::from_ocr(glyph)));
                }
                Ok(source) => {
                    marks.push(mark);
                    sources.push((key, source));
                }
                Err(fault) => mark.set_label(Err(fault)),
            }
        }
        if marks.is_empty() {
            return;
        }
        match self.labels(scope, deadline, workers, sources) {
            Ok(labels) => {
                for (mark, label) in marks.into_iter().zip(labels) {
                    mark.set_label(Ok(label));
                }
            }
            Err(fault) => {
                for mark in marks {
                    mark.set_label(Err(fault.clone()));
                }
            }
        }
    }

    fn labels(
        &self,
        scope: Arc<OcrScope>,
        deadline: Instant,
        workers: usize,
        sources: Vec<(LabelCropKey, LabelSource<'_>)>,
    ) -> Result<Vec<Option<MarkLabel>>> {
        check_label_deadline(
            deadline,
            #[cfg(test)]
            LabelBatchStage::Lookup,
        )?;
        // Derive the effective mode from the full batch, including crops read from cache.
        let mode = sources
            .iter()
            .map(|(_, source)| source.preferred())
            .reduce(LabelMode::combine)
            .unwrap();
        let mut labels = vec![None; sources.len()];
        let (mut pages, mut missing) = (Vec::new(), Vec::new());
        for (slot, (key, source)) in sources.into_iter().enumerate() {
            remaining(deadline)?;
            let page = match source {
                LabelSource::Cached(cached, _) if cached.recognized_with == mode => {
                    labels[slot] = cached.label;
                    continue;
                }
                LabelSource::Cached(_, crop) => crop.label_page()?,
                LabelSource::Page(page) => page,
            };
            pages.push(page);
            missing.push((slot, key));
        }
        if pages.len() != labels.len() {
            self.check_dependencies()?;
            check_label_deadline(
                deadline,
                #[cfg(test)]
                LabelBatchStage::Hit,
            )?;
        }
        if pages.is_empty() {
            return Ok(labels);
        }
        let request = OcrMode::Labels {
            segmentation: mode.segmentation,
            whitelist: mode.whitelist,
        };
        let tsv = self.read(deadline, workers, request, |out| {
            encode_label_pages(&pages, out, deadline)
        })?;
        let extents: Vec<_> = pages.iter().map(|page| (page.width, page.height)).collect();
        let text = read_label_pages(&tsv, &extents)?;
        let completed = missing
            .into_iter()
            .zip(pages)
            .zip(text)
            .map(|(((slot, key), page), (text, confidence))| {
                let label = page.label(&text, confidence);
                labels[slot] = label.clone();
                CachedLabelCrop {
                    scope: Arc::clone(&scope),
                    key,
                    value: CropLabel {
                        preferred: page.mode(),
                        recognized_with: mode,
                        label,
                    },
                }
            })
            .collect::<Vec<_>>();
        // Keep only completed label payloads. The cache lock never covers OCR work.
        let mut cache = label_cache();
        check_label_deadline(
            deadline,
            #[cfg(test)]
            LabelBatchStage::Store,
        )?;
        for entry in completed {
            entry.store(&mut cache);
        }
        Ok(labels)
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
        let memfd = memfd_create("standpoint-ocr", MemfdFlags::CLOEXEC).map_err(Fault::runtime)?;
        let mut input = File::from(memfd);
        encode(&mut input)?;
        input.rewind()?;
        remaining(deadline)?;
        let (segmentation, config, whitelist, labels) = match mode {
            OcrMode::Text => ("6", None, None, false),
            OcrMode::Blocks => (OCR_BLOCK_PSM, Some(OCR_BLOCK_CONFIG), None, false),
            OcrMode::Labels {
                segmentation,
                whitelist,
            } => (segmentation, None, whitelist, true),
        };
        let mut command = self.binary.command();
        let languages = self.languages.join("+");
        command
            .env_clear()
            .env("OMP_THREAD_LIMIT", "1")
            .args(["stdin", "stdout", "--tessdata-dir"])
            .arg(&self.directory)
            .args([
                "-l",
                &languages,
                "--psm",
                segmentation,
                "-c",
                "preserve_interword_spaces=1",
            ]);
        if let Some(characters) = whitelist {
            command.args(["-c", &format!("tessedit_char_whitelist={characters}")]);
        }
        if labels {
            // Select the renderer directly and keep recognition independent of earlier pages.
            command.args([
                "-c",
                "tessedit_create_tsv=1",
                "-c",
                "classify_enable_learning=0",
                "-c",
                "tessedit_enable_doc_dict=0",
            ]);
        }
        command
            .args(config)
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let check = || {
            if labels {
                self.check_dependencies()
            } else {
                self.check_traineddata()
            }
        };
        let text = OCR_WORKERS.run(&mut command, deadline, workers, check)?;
        check()?;
        remaining(deadline)?;
        Ok(text)
    }
}

fn unchanged(file: &FileIdentity, reason: &str) -> Result<()> {
    unavailable(file.unchanged(reason), reason)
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
            ErrorKind::NotFound | ErrorKind::PermissionDenied => {
                Fault::refuse(OCR_BINARY_UNAVAILABLE)
            }
            _ => Fault::runtime(e),
        });
        OcrChild(unavailable(child, OCR_BINARY_UNAVAILABLE)?).text(deadline)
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
        let stdout = self.0.stdout.take();
        let mut stdout = stdout.ok_or_else(|| Fault::runtime("missing OCR stdout"))?;
        fcntl_setfl(&stdout, OFlags::NONBLOCK).map_err(Fault::runtime)?;
        let (mut bytes, mut buf) = (Vec::new(), [0; 8192]);
        loop {
            remaining(deadline)?;
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    require(bytes.len() + n <= 64 * 1024, "ocr_output_limit")?;
                    bytes.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let mut fds = [PollFd::new(&stdout, PollFlags::IN | PollFlags::HUP)];
                    let timeout = remaining(deadline)?.try_into().map_err(Fault::runtime)?;
                    match poll(&mut fds, Some(&timeout)) {
                        Ok(0) => return Err(Fault::refuse("ocr_timeout")),
                        Ok(_) | Err(rustix::io::Errno::INTR) => {}
                        Err(err) => return Err(Fault::runtime(err)),
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        let mut delay = Duration::from_millis(1);
        let status = loop {
            let time_left = remaining(deadline)?;
            if let Some(status) = self.0.try_wait()? {
                break status;
            }
            thread::sleep(delay.min(time_left));
            delay = (delay * 2).min(Duration::from_millis(32));
        };
        require(status.success(), "ocr_child_failed")?;
        let mut text = String::from_utf8(bytes).map_err(|_| Fault::refuse("ocr_invalid_utf8"))?;
        text.truncate(text.trim_end_matches(['\n', '\x0c']).len());
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(labels[0], (String::new(), None));
        assert_eq!(labels[1].1, Some(96));
        let label = MarkLabel::from_ocr(&labels[1].0).unwrap();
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
}
