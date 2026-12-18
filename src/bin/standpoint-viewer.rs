//! Native passive X11 presentation. Only an acknowledged take opens an input channel.
use serde_json::json;
use signal_hook::consts::{SIGINT, SIGTERM};
use standpoint_engine::{
    Fault, Result,
    action::mono_ns,
    authority::{
        Operation,
        custody::{Input, retryable_delivery, retryable_reconciliation},
    },
    budget::{Kind, RequestBudget},
    frame::{self, Frame},
    ipc::{self, Control},
    require, token,
    vm::endpoint,
    x11::{self, X},
};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    env,
    io::Write,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use x11rb::{
    connection::Connection,
    errors::{ConnectionError, ReplyError},
    protocol::{ErrorKind, Event, xkb, xproto::*},
    rust_connection::{PollMode, Stream},
    wrapper::ConnectionExt as _,
};

const BAR: u32 = 32;
/// X11 budget of one paint observation, and of releasing the server after it.
const OBSERVE: Duration = Duration::from_secs(3);
/// Receipt lines that may wait behind a stalled stdout reader.
const RECEIPT_QUEUE: usize = 1024;
const POLL: Duration = Duration::from_millis(80);
const EVENT_BATCH: usize = 128;
type PendingPaint = (serde_json::Value, u16, u16, bool);

struct Viewer {
    socket: PathBuf,
    peer: ipc::PeerPin,
    session: String,
    origin: (i16, i16),
    x: X,
    /// The observation's own connection to display `display`, opened on first use and again after a
    /// runtime fault; `x` restores focus and never carries an observation.
    observer: Option<X>,
    display: u16,
    cookie: Vec<u8>,
    surface: Option<Surface>,
    frame: Option<Frame>,
    control: Option<Control>,
    prior_focus: Option<u32>,
    held_keys: BTreeSet<u8>,
    pressed_button: Option<bool>,
    viewport_buttons: BTreeSet<u8>,
    viewport_pointer: Option<(u16, u16)>,
    status: String,
    dirty: bool,
    try_early: bool,
    invalidated: Option<&'static str>,
    paints: u64,
    coalesced: u64,
    steals: u64,
    /// Last submitted presentation awaiting observation: its paint event, content size and
    /// whether the window could still be showing its content from an earlier presentation.
    pending: Option<PendingPaint>,
    shown: Shown,
    trace: bool,
    measurement: Option<ipc::events::Sink>,
    stop: Arc<AtomicBool>,
    poll: Instant,
}
/// Window size of a `width`×`height` frame: content, a gutter up to 300 pixels wide, and the bar.
fn surface(width: u16, height: u16) -> (u32, u32) {
    (u32::from(width).max(300), u32::from(height) + BAR)
}
/// Digests presented since the last proven paint: the window could still show any of them. A fixed
/// Bloom filter bounds the memory; a false hit only withholds a receipt, a presented digest always hits.
struct Shown(Box<[u64]>);
impl Shown {
    fn new() -> Self {
        Self(vec![0; 1 << 16].into_boxed_slice())
    }
    /// Four positions taken from a hex SHA-256; any other string has none and always hits.
    fn bits(sha: &str) -> Option<[usize; 4]> {
        let mut bits = [0; 4];
        for (i, bit) in bits.iter_mut().enumerate() {
            let hex = sha
                .get(6 * i..6 * i + 6)
                .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))?;
            *bit = usize::from_str_radix(hex, 16).ok()? % (64 << 16);
        }
        Some(bits)
    }
    fn contains(&self, sha: &str) -> bool {
        Self::bits(sha)
            .is_none_or(|bits| bits.iter().all(|&i| self.0[i / 64] & (1 << (i % 64)) != 0))
    }
    fn insert(&mut self, sha: &str) {
        for i in Self::bits(sha).into_iter().flatten() {
            self.0[i / 64] |= 1 << (i % 64);
        }
    }
}
/// Receipt lines leave through one writer thread, so a stalled reader costs evidence, never input
/// or cleanup. Lines stay whole and in order; once `RECEIPT_QUEUE` wait, later ones are dropped.
struct Receipts {
    queue: mpsc::SyncSender<String>,
    writer: thread::JoinHandle<()>,
    dropped: Cell<u64>,
}
thread_local! { static RECEIPTS: RefCell<Option<Receipts>> = const { RefCell::new(None) }; }
impl Receipts {
    fn open(mut out: impl Write + Send + 'static) {
        let (queue, lines) = mpsc::sync_channel::<String>(RECEIPT_QUEUE);
        let writer = thread::spawn(move || {
            for line in lines {
                // A closed stdout loses evidence, never the viewer.
                if out
                    .write_all(line.as_bytes())
                    .and_then(|()| out.flush())
                    .is_err()
                {
                    return;
                }
            }
        });
        RECEIPTS.set(Some(Self {
            queue,
            writer,
            dropped: Cell::new(0),
        }));
    }
    /// End the queue and give the writer up to `wait` to deliver it: the lines dropped, and whether
    /// every other line left.
    fn close(wait: Duration) -> (u64, bool) {
        let Some(Self {
            queue,
            writer,
            dropped,
        }) = RECEIPTS.take()
        else {
            return (0, true);
        };
        drop(queue);
        let end = Instant::now() + wait;
        while !writer.is_finished() && Instant::now() < end {
            thread::sleep(Duration::from_millis(2));
        }
        (dropped.get(), writer.is_finished())
    }
}
/// One receipt event per stdout line, queued without waiting for the reader.
fn emit(event: serde_json::Value) {
    RECEIPTS.with_borrow(|receipts| {
        if let Some(r) = receipts
            && r.queue.try_send(format!("{event}\n")).is_err()
        {
            r.dropped.set(r.dropped.get() + 1);
        }
    });
}
/// RGB of the `width`×`height` rectangle at `at` in `drawable`, with the image's depth and visual.
fn read_rgb(
    x: &X,
    drawable: u32,
    at: (i16, i16),
    width: u16,
    height: u16,
) -> Result<(Vec<u8>, u8, u32)> {
    let image = x
        .get_image(
            ImageFormat::Z_PIXMAP,
            drawable,
            at.0,
            at.1,
            width,
            height,
            u32::MAX,
        )?
        .reply()?;
    let setup = x.setup();
    let format = setup.pixmap_formats.iter().find(|f| f.depth == image.depth);
    let visual = setup.roots[0]
        .allowed_depths
        .iter()
        .filter(|d| d.depth == image.depth)
        .flat_map(|d| &d.visuals)
        .find(|v| v.visual_id == image.visual);
    let (Some(format), Some(visual)) = (format, visual) else {
        return Err(Fault::refuse("unsupported_visual"));
    };
    let rgb = frame::normalize(
        width,
        height,
        *format,
        *visual,
        setup.image_byte_order,
        &image.data,
    )?;
    Ok((rgb, image.depth, image.visual))
}
/// The observed window must be exactly the submitted surface, gutter and bar included, on a display
/// whose X11 pixels are what it shows. Returns the content extent: the only pixels sampled.
fn qualify(
    w: &x11::Witness,
    width: u16,
    height: u16,
    xwayland: bool,
    compositor: u32,
) -> Result<usize> {
    require(
        (u32::from(w.width), u32::from(w.height)) == surface(width, height),
        "presentation_geometry_changed",
    )?;
    // Xwayland or a compositing manager can cover the window with pixels X11 never sees; the
    // legacy observer held both unproved too.
    require(!xwayland, "coverage_xwayland")?;
    require(compositor == 0, "coverage_compositor")?;
    frame::extent(width, height)
}
/// One observation under a server grab on the observer's connection, so identity, geometry,
/// stacking, coverage and both pixel samples describe the same moment.
fn observe(x: &X, xid: u32, sha: &str, width: u16, height: u16) -> Result<()> {
    let pid = std::process::id();
    let since = x11::start(pid)?;
    x11::grabbed(x, || {
        let seen = (|| -> Result<()> {
            let w = x11::witness(x, xid, pid, since)?;
            let xwayland = x.query_extension(b"XWAYLAND")?.reply()?.present;
            let compositor = match x.intern_atom(true, b"_NET_WM_CM_S0")?.reply()?.atom {
                0 => 0,
                cm => x.get_selection_owner(cm)?.reply()?.owner,
            };
            qualify(&w, width, height, xwayland, compositor)?;
            x11::unobscured(x, &w)?;
            let (content, depth, visual) = read_rgb(x, xid, (0, 0), width, height)?;
            require((depth, visual) == (w.depth, w.visual), "visual_mismatch")?;
            require(frame::digest(&content) == sha, "digest_mismatch")?;
            let (root, ..) = read_rgb(x, x11::root(x), (w.x, w.y), width, height)?;
            require(frame::digest(&root) == sha, "root_mismatch")
        })();
        // A spent observation budget must still release the server.
        x11::deadline(Instant::now() + OBSERVE);
        Ok(seen)
    })?
}
/// Close a paint with its observation, which runs only when no earlier presentation the window
/// could still show has the same pixels. A runtime fault once `end`, the X11 deadline armed for
/// it, has passed is a timeout. A proof leaves this digest the only one the window can show; any
/// other outcome adds it to them. On redraw, a failed early probe leaves the submission pending
/// for the normal poll, which may see pixels that had not reached the root yet.
fn settle(
    pending: &mut Option<PendingPaint>,
    end: Instant,
    shown: &mut Shown,
    early: bool,
    observe: impl FnOnce(&str, u16, u16) -> Result<()>,
) -> Option<serde_json::Value> {
    let (paint, width, height, repeated) = pending.as_ref()?;
    let sha = paint["sha256"].as_str().unwrap_or_default();
    let seen = if *repeated {
        Err(Fault::refuse("repeated_pixels"))
    } else {
        observe(sha, *width, *height)
    };
    if early && (seen.is_err() || Instant::now() >= end) {
        return None;
    }
    let seen = seen
        .and_then(|()| require(Instant::now() < end, "observation_timeout"))
        .map_err(|e| {
            if e.rc == 1 && Instant::now() >= end {
                "observation_timeout".into()
            } else {
                e.code
            }
        });
    if seen.is_ok() {
        shown.0.fill(0);
    }
    shown.insert(sha);
    let mut paint = pending.take()?.0;
    paint["observed_ns"] = mono_ns().into();
    paint["visible"] = seen.is_ok().into();
    paint["reason"] = seen.err().into();
    Some(paint)
}
/// The paint receipt for one submitted sample. `sampled_ns` precedes the view request, so the
/// coordinator can prove a paint shows the surface as it stood after a capture it holds.
fn paint_event(f: &Frame, sampled_ns: u64, submitted_ns: u64) -> serde_json::Value {
    json!({
        "event": "paint",
        "session": f.session,
        "host": f.host,
        "geometry_epoch": f.geometry_epoch,
        "control_epoch": f.control_epoch,
        "frame_id": f.frame_id,
        "sequence": f.sequence,
        "sha256": f.sha256,
        "width": f.width,
        "height": f.height,
        "sampled_ns": sampled_ns,
        "submitted_ns": submitted_ns,
    })
}
/// One poll: settle the pending paint by the X11 deadline armed for it, then start the update on a
/// full budget, so a slow or timed-out observation never shortens a geometry change or focus restore.
fn poll_step<S, T>(
    s: &mut S,
    arm: impl Fn(Instant),
    witness: impl FnOnce(&mut S, Instant),
    update: impl FnOnce(&mut S, &RequestBudget) -> T,
) -> T {
    let end = Instant::now() + OBSERVE;
    arm(end);
    witness(s, end);
    let budget = RequestBudget::current(Kind::Ordinary);
    arm(budget.operation_deadline());
    update(s, &budget)
}
/// Run `work` on the observer's connection, opening it first when there is none. `x11::grabbed`
/// shuts a connection down when it cannot grab or release the server, and a timed-out request can
/// leave one mid-reply, so a runtime fault drops it and the next observation connects afresh.
fn on_observer<C, T>(
    observer: &mut Option<C>,
    connect: impl FnOnce() -> Result<C>,
    work: impl FnOnce(&C) -> Result<T>,
) -> Result<T> {
    let conn = match observer.take() {
        Some(conn) => conn,
        None => connect()?,
    };
    let result = work(&conn);
    if !result.as_ref().is_err_and(|e| e.rc == 1) {
        *observer = Some(conn);
    }
    result
}

struct ImageLayout {
    depth: u8,
    bytes: usize,
    pad: usize,
    masks: [u32; 3],
    order: ImageOrder,
}

impl ImageLayout {
    fn new(format: Format, visual: Visualtype, order: ImageOrder) -> Result<Self> {
        let masks = [visual.red_mask, visual.green_mask, visual.blue_mask];
        require(
            visual.class == VisualClass::TRUE_COLOR
                && matches!(format.bits_per_pixel, 16 | 24 | 32)
                && matches!(format.scanline_pad, 8 | 16 | 32)
                && matches!(order, ImageOrder::LSB_FIRST | ImageOrder::MSB_FIRST),
            "unsupported_layout",
        )?;
        for (i, &mask) in masks.iter().enumerate() {
            require(
                mask != 0
                    && mask.leading_zeros() >= 32 - u32::from(format.bits_per_pixel)
                    && (mask >> mask.trailing_zeros())
                        .checked_add(1)
                        .is_some_and(u32::is_power_of_two)
                    && masks[..i].iter().all(|other| mask & other == 0),
                "unsupported_visual",
            )?;
        }
        Ok(Self {
            depth: format.depth,
            bytes: usize::from(format.bits_per_pixel / 8),
            pad: usize::from(format.scanline_pad / 8),
            masks,
            order,
        })
    }

    fn stride(&self, width: usize) -> usize {
        (width * self.bytes).next_multiple_of(self.pad)
    }

    fn pixel(&self, rgb: [u8; 3]) -> u32 {
        rgb.into_iter()
            .zip(self.masks)
            .fold(0, |pixel, (channel, mask)| {
                let shift = mask.trailing_zeros();
                let max = u64::from(mask >> shift);
                pixel | ((((u64::from(channel) * max + 127) / 255) as u32) << shift)
            })
    }

    fn row(&self, rgb: &[u8], dst: &mut [u8]) {
        let rgb = rgb.as_chunks::<3>().0;
        if self.bytes == 4
            && self.order == ImageOrder::LSB_FIRST
            && self.masks == [0xff0000, 0xff00, 0xff]
        {
            for (pixel, &[r, g, b]) in dst.as_chunks_mut::<4>().0.iter_mut().zip(rgb) {
                *pixel = [b, g, r, 0];
            }
            return;
        }
        let little = self.order == ImageOrder::LSB_FIRST;
        for (pixel, &channels) in dst.chunks_exact_mut(self.bytes).zip(rgb) {
            let word = self.pixel(channels);
            if little {
                pixel.copy_from_slice(&word.to_le_bytes()[..self.bytes]);
            } else {
                pixel.copy_from_slice(&word.to_be_bytes()[4 - self.bytes..]);
            }
        }
    }
}

struct Surface {
    xid: Window,
    gc: Gcontext,
    width: u16,
    height: u16,
    layout: ImageLayout,
    protocols: Atom,
    delete: Atom,
}

impl Surface {
    fn new(x: &X, width: u16, height: u16, passive: Option<(i16, i16)>) -> Result<Self> {
        let screen = &x.setup().roots[0];
        let depth = screen.root_depth;
        let format = x.setup().pixmap_formats.iter().find(|f| f.depth == depth);
        let visual = screen
            .allowed_depths
            .iter()
            .filter(|d| d.depth == depth)
            .flat_map(|d| &d.visuals)
            .find(|v| v.visual_id == screen.root_visual);
        let (Some(format), Some(visual)) = (format, visual) else {
            return Err(Fault::refuse("unsupported_visual"));
        };
        let layout = ImageLayout::new(*format, *visual, x.setup().image_byte_order)?;
        let xid = x.generate_id().map_err(Fault::runtime)?;
        let gc = x.generate_id().map_err(Fault::runtime)?;
        let font = x.generate_id().map_err(Fault::runtime)?;
        let (left, top) = passive.unwrap_or_default();
        let mut events = EventMask::EXPOSURE
            | EventMask::STRUCTURE_NOTIFY
            | EventMask::KEY_PRESS
            | EventMask::KEY_RELEASE;
        if passive.is_some() {
            events |= EventMask::VISIBILITY_CHANGE
                | EventMask::FOCUS_CHANGE
                | EventMask::BUTTON_PRESS
                | EventMask::BUTTON_RELEASE
                | EventMask::POINTER_MOTION;
        }
        let background = layout.pixel(if passive.is_some() {
            [48, 54, 57]
        } else {
            FORM_BG
        });
        x.create_window(
            depth,
            xid,
            screen.root,
            left,
            top,
            width,
            height,
            0,
            WindowClass::INPUT_OUTPUT,
            screen.root_visual,
            &CreateWindowAux::new()
                .override_redirect(u32::from(passive.is_some()))
                .background_pixel(background)
                .event_mask(events),
        )?
        .check()?;
        let title: &[u8] = if passive.is_some() {
            b"Standpoint"
        } else {
            b"Standpoint endpoints"
        };
        x.change_property8(
            PropMode::REPLACE,
            xid,
            AtomEnum::WM_NAME,
            AtomEnum::STRING,
            title,
        )?
        .check()?;
        x.change_property8(
            PropMode::REPLACE,
            xid,
            AtomEnum::WM_CLASS,
            AtomEnum::STRING,
            b"standpoint-viewer\0Standpoint\0",
        )?
        .check()?;
        let protocols = x.intern_atom(false, b"WM_PROTOCOLS")?.reply()?.atom;
        let delete = x.intern_atom(false, b"WM_DELETE_WINDOW")?.reply()?.atom;
        x.change_property32(PropMode::REPLACE, xid, protocols, AtomEnum::ATOM, &[delete])?
            .check()?;
        if passive.is_none() {
            // Fixed size, with the same minimum and maximum size hints as the original form.
            let mut hints = [0; 18];
            hints[0] = (1 << 4) | (1 << 5);
            hints[5..9].copy_from_slice(&[
                width.into(),
                height.into(),
                width.into(),
                height.into(),
            ]);
            x.change_property32(
                PropMode::REPLACE,
                xid,
                AtomEnum::WM_NORMAL_HINTS,
                AtomEnum::WM_SIZE_HINTS,
                &hints,
            )?
            .check()?;
        }
        let mut options = CreateGCAux::new()
            .background(background)
            .foreground(layout.pixel([244, 247, 250]))
            .graphics_exposures(0);
        let fixed = match x.open_font(font, b"fixed")?.check() {
            Ok(()) => true,
            Err(ReplyError::X11Error(error)) if error.error_kind == ErrorKind::Name => false,
            Err(error) => return Err(error.into()),
        };
        if fixed {
            options = options.font(font);
        }
        x.create_gc(gc, xid, &options)?.check()?;
        if fixed {
            x.close_font(font)?.check()?;
        }
        Ok(Self {
            xid,
            gc,
            width,
            height,
            layout,
            protocols,
            delete,
        })
    }

    fn closes(&self, event: &Event) -> bool {
        matches!(event, Event::DestroyNotify(e) if e.window == self.xid)
            || matches!(event, Event::ClientMessage(e) if e.window == self.xid
                && e.type_ == self.protocols && e.format == 32 && e.data.as_data32()[0] == self.delete)
    }

    fn point(&self, x: i16, y: i16) -> Option<(u16, u16)> {
        let (x, y) = (u16::try_from(x).ok()?, u16::try_from(y).ok()?);
        (x < self.width && y < self.height).then_some((x, y))
    }

    fn put_rgb(&self, x: &X, width: u16, height: u16, rgb: &[u8], limit: usize) -> Result<()> {
        let (w, h) = (usize::from(width), usize::from(height));
        let limit = limit / 4 * 4;
        // Core request length includes the 24-byte PutImage header and final protocol padding.
        let columns = w.min((limit / self.layout.pad * self.layout.pad) / self.layout.bytes);
        require(columns > 0, "image_request_too_small")?;
        let rows = h.min(limit / self.layout.stride(columns));
        require(rows > 0, "image_request_too_small")?;
        // Tile origins are signed. At the far edge a full tile may overlap its predecessor.
        let (last_x, last_y) = (w - columns, h - rows);
        require(
            last_x.max(last_y) <= i16::MAX as usize,
            "presentation_geometry_changed",
        )?;
        let stride = self.layout.stride(columns);
        let mut packed = vec![0; rows * stride];
        let mut uploads = Vec::new();
        let mut y = 0;
        loop {
            let mut left = 0;
            loop {
                for (line, dst) in packed.chunks_exact_mut(stride).enumerate() {
                    let start = 3 * ((y + line) * w + left);
                    self.layout.row(&rgb[start..start + 3 * columns], dst);
                }
                uploads.push(x.put_image(
                    ImageFormat::Z_PIXMAP,
                    self.xid,
                    self.gc,
                    columns as u16,
                    rows as u16,
                    left as i16,
                    y as i16,
                    0,
                    self.layout.depth,
                    &packed,
                )?);
                if left == last_x {
                    break;
                }
                left = (left + columns).min(last_x);
            }
            if y == last_y {
                break;
            }
            y = (y + rows).min(last_y);
        }
        // One barrier covers all tiles, including their protocol errors.
        x.sync()?;
        for upload in uploads {
            upload.check()?;
        }
        Ok(())
    }

    fn fill(&self, x: &X, color: [u8; 3], rect: Rectangle) -> Result<()> {
        x.change_gc(
            self.gc,
            &ChangeGCAux::new().foreground(self.layout.pixel(color)),
        )?;
        x.poly_fill_rectangle(self.xid, self.gc, &[rect])?;
        Ok(())
    }

    fn bar(&self, x: &X, f: &Frame, human: bool, status: &str) -> Result<()> {
        let y =
            i16::try_from(f.height).map_err(|_| Fault::refuse("presentation_geometry_changed"))?;
        let half = self.width / 2;
        let gray = [48, 54, 57];
        let blue = [37, 86, 107];
        let [left, right] = if human { [gray, blue] } else { [blue, gray] };
        if f.width < self.width {
            self.fill(
                x,
                gray,
                Rectangle {
                    x: f.width as i16,
                    y: 0,
                    width: self.width - f.width,
                    height: f.height,
                },
            )?;
        }
        self.fill(
            x,
            left,
            Rectangle {
                x: 0,
                y,
                width: half,
                height: BAR as u16,
            },
        )?;
        self.fill(
            x,
            right,
            Rectangle {
                x: half as i16,
                y,
                width: self.width - half,
                height: BAR as u16,
            },
        )?;
        x.change_gc(
            self.gc,
            &ChangeGCAux::new().foreground(self.layout.pixel([244, 247, 250])),
        )?;
        for (left, top, label) in [
            (8, 14, "Tomar el mando"),
            (half as i16 + 8, 14, "Devolver a la IA"),
            (8, 27, status),
        ] {
            let mut data = vec![0, 0];
            data.extend(
                label
                    .chars()
                    .take(254)
                    .map(|c| if c.is_ascii_graphic() { c as u8 } else { b' ' }),
            );
            data[0] = (data.len() - 2) as u8;
            x.poly_text8(self.xid, self.gc, left, y.saturating_add(top), &data)?;
        }
        x.sync()?;
        Ok(())
    }
}

fn wait_events(x: &X, end: Instant) -> Result<()> {
    x11::deadline(end);
    match x.stream().poll(PollMode::Readable) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn detectable_repeat(x: &X) -> Result<()> {
    use xkb::ConnectionExt as _;
    let version = match x.xkb_use_extension(1, 0) {
        Ok(version) => version.reply()?,
        Err(ConnectionError::UnsupportedExtension) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if version.supported {
        let flag = xkb::PerClientFlag::DETECTABLE_AUTO_REPEAT;
        x.xkb_per_client_flags(
            xkb::ID::USE_CORE_KBD.into(),
            flag,
            flag,
            xkb::BoolCtrl::default(),
            xkb::BoolCtrl::default(),
            xkb::BoolCtrl::default(),
        )?
        .reply()?;
    }
    Ok(())
}

impl Viewer {
    fn update(&mut self, budget: &RequestBudget) -> Result<()> {
        let sampled_ns = mono_ns();
        let mut sample = ipc::call_pinned_with_budget(
            &self.socket,
            Operation::ViewCapture {
                session: self.session.clone(),
            },
            Some(self.peer),
            budget,
        )?;
        let f = sample
            .frame
            .take()
            .ok_or_else(|| Fault::refuse("missing_frame"))?;
        if self.trace {
            eprintln!(
                "view_received frame={} sha256={} ns={}",
                f.frame_id,
                f.sha256,
                mono_ns()
            );
        }
        sample
            .credit
            .take()
            .ok_or_else(|| Fault::refuse("missing_credit"))?
            .release()?;
        let (width, height) = surface(f.width, f.height);
        require(
            width <= i16::MAX as u32 && height <= i16::MAX as u32,
            "presentation_geometry_changed",
        )?;
        let (width, height) = (width as u16, height as u16);
        let fresh = self.surface.is_none();
        if fresh {
            let surface = Surface::new(&self.x, width, height, Some(self.origin))?;
            emit(json!({"event": "ready", "xid": surface.xid, "pid": std::process::id()}));
            self.surface = Some(surface);
        }
        if self.frame.as_ref().is_some_and(|old| {
            old.geometry_epoch != f.geometry_epoch || (old.width, old.height) != (f.width, f.height)
        }) || self
            .control
            .as_ref()
            .is_some_and(|c| c.epoch != f.control_epoch)
        {
            self.teardown()?;
            self.status = "Geometry or custody changed".into();
            self.dirty = true;
        }
        let s = self.surface.as_mut().unwrap();
        let changed = self.frame.as_ref().is_none_or(|old| {
            old.sha256 != f.sha256 || old.width != f.width || old.height != f.height
        });
        if !self.dirty && !changed {
            self.coalesced += 1;
            if let Some(sink) = &mut self.measurement {
                sink.view("viewer.coalesced", self.coalesced, &f);
            }
            self.frame = Some(f);
            return Ok(());
        }
        let size = self.x.get_geometry(s.xid)?.reply()?;
        if (width, height) != (size.width, size.height) {
            self.x
                .configure_window(
                    s.xid,
                    &ConfigureWindowAux::new()
                        .width(u32::from(width))
                        .height(u32::from(height)),
                )?
                .check()?;
            let actual = self.x.get_geometry(s.xid)?.reply()?;
            require(
                (actual.width, actual.height) == (width, height),
                "presentation_geometry_changed",
            )?;
        }
        s.width = width;
        s.height = height;
        if fresh || self.x.get_window_attributes(s.xid)?.reply()?.map_state == MapState::UNMAPPED {
            self.x.map_window(s.xid)?.check()?;
        }
        let submitted_ns = mono_ns();
        let limit = usize::from(self.x.setup().maximum_request_length) * 4;
        s.put_rgb(
            &self.x,
            f.width,
            f.height,
            &sample.bytes,
            limit.saturating_sub(24),
        )?;
        s.bar(&self.x, &f, self.control.is_some(), &self.status)?;
        self.pending = Some((
            paint_event(&f, sampled_ns, submitted_ns),
            f.width,
            f.height,
            self.shown.contains(&f.sha256),
        ));
        self.invalidated = None;
        self.try_early = true;
        self.paints += 1;
        if let Some(sink) = &mut self.measurement {
            sink.view("viewer.paint_frame", self.paints, &f);
        }
        self.frame = Some(f);
        self.dirty = false;
        Ok(())
    }
    /// Report whether the pending presentation is the viewer's own unobscured window showing the
    /// submitted content in both its drawable and the root, by the X11 deadline `end` armed for it.
    /// A failed proof is a reason, never an exit.
    fn witness(&mut self, end: Instant, early: bool) {
        let Some(surface) = self.surface.as_ref() else {
            return;
        };
        let xid = surface.xid;
        let (observer, display, cookie) = (&mut self.observer, self.display, &self.cookie);
        let invalidated = self.invalidated;
        if let Some(paint) = settle(
            &mut self.pending,
            end,
            &mut self.shown,
            early,
            |sha, width, height| {
                if let Some(reason) = invalidated {
                    return Err(Fault::refuse(reason));
                }
                on_observer(
                    observer,
                    || x11::connect(display, cookie, None),
                    |x| observe(x, xid, sha, width, height),
                )
            },
        ) {
            emit(paint);
        }
    }
    fn teardown(&mut self) -> Result<()> {
        self.control.take();
        self.held_keys.clear();
        self.pressed_button = None;
        self.viewport_buttons.clear();
        self.viewport_pointer = None;
        let (Some(prior), Some(s)) = (self.prior_focus, &self.surface) else {
            return Ok(());
        };
        let gone = |err: &ReplyError| matches!(err, ReplyError::X11Error(e) if matches!(e.error_kind, ErrorKind::Window | ErrorKind::Match));
        x11::grabbed(&self.x, || {
            if self.x.get_input_focus()?.reply()?.focus != s.xid {
                return Ok(());
            }
            let root = x11::root(&self.x);
            let mut dest = if prior <= 1 { prior } else { root };
            if prior > 1 && prior != s.xid {
                match self.x.get_window_attributes(prior)?.reply() {
                    Ok(attr) if attr.map_state == MapState::VIEWABLE => dest = prior,
                    Ok(_) => (),
                    Err(e) if gone(&e) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            if let Err(e) = self
                .x
                .set_input_focus(InputFocus::PARENT, dest, 0u32)?
                .check()
            {
                if dest == root || !gone(&e) {
                    return Err(e.into());
                }
                self.x
                    .set_input_focus(InputFocus::PARENT, root, 0u32)?
                    .check()?;
            }
            require(
                self.x.get_input_focus()?.reply()?.focus != s.xid,
                "focus_restore_failed",
            )
        })
        .map_err(Fault::cleanup)?;
        self.prior_focus = None;
        Ok(())
    }
    fn report(&mut self, e: &Fault) {
        self.dirty = true;
        self.status = e.code.clone();
        eprintln!("control {e}");
    }
    fn button(&mut self, take: bool) -> Result<()> {
        let s = self.surface.as_ref().unwrap();
        if take {
            require(self.control.is_none(), "already_acquired")?;
            let prior = self.x.get_input_focus()?.reply()?.focus;
            let lease =
                Control::take_pinned(&self.socket, self.frame.as_ref().unwrap(), self.peer)?;
            self.prior_focus = Some(prior);
            self.status = format!("Human | epoch {}", lease.epoch);
            self.control = Some(lease);
            x11::grabbed(&self.x, || {
                require(
                    self.x.get_input_focus()?.reply()?.focus == prior,
                    "focus_mismatch",
                )?;
                self.x
                    .set_input_focus(InputFocus::PARENT, s.xid, 0u32)?
                    .check()?;
                x11::focus(&self.x, s.xid)
            })?;
        } else {
            let lease = self
                .control
                .as_mut()
                .ok_or_else(|| Fault::refuse("take_required"))?;
            x11::focus(&self.x, s.xid)?;
            let ack = match lease.input(Input::Return) {
                Err(e) if retryable_reconciliation(&e) => {
                    self.report(&e);
                    return Ok(());
                }
                result => result?,
            };
            self.status = format!("AI | epoch {}", ack["control_epoch"]);
            self.teardown()?;
        }
        Ok(())
    }
    fn invalidate(&mut self, reason: &'static str) {
        self.dirty = true;
        self.pressed_button = None;
        if self.pending.is_some() {
            self.invalidated = Some(reason);
        }
    }

    fn input(&mut self, event: Event) -> Result<()> {
        let Some(s) = &self.surface else {
            return Ok(());
        };
        let xid = s.xid;
        match event {
            Event::Expose(e) if e.window == xid && e.count == 0 => self.dirty = true,
            Event::ConfigureNotify(e)
                if e.window == xid && (e.width, e.height) != (s.width, s.height) =>
            {
                self.invalidate("presentation_geometry_changed");
                self.teardown()?;
            }
            Event::UnmapNotify(e) if e.window == xid => {
                self.invalidate("window_not_viewable");
                self.teardown()?;
            }
            Event::VisibilityNotify(e) if e.window == xid => {
                if e.state == Visibility::UNOBSCURED {
                    self.dirty = true;
                } else {
                    self.invalidate("drawable_obscured");
                }
            }
            Event::FocusIn(e)
                if e.event == xid
                    && self.control.is_none()
                    && e.detail != NotifyDetail::POINTER
                    && matches!(e.mode, NotifyMode::NORMAL | NotifyMode::WHILE_GRABBED) =>
            {
                self.steals += 1;
                emit(json!({"event": "steal", "ns": mono_ns()}));
            }
            Event::FocusOut(e)
                if e.event == xid
                    && self.control.is_some()
                    // Explicit focus from PointerRoot ends the pointer's implied focus first.
                    && e.detail != NotifyDetail::POINTER
                    && matches!(e.mode, NotifyMode::NORMAL | NotifyMode::WHILE_GRABBED) =>
            {
                self.dirty = true;
                self.teardown()?;
                self.status = "Focus lost".into();
            }
            _ => {}
        }
        let Some(frame) = &self.frame else {
            return Ok(());
        };
        let Some(s) = &self.surface else {
            return Ok(());
        };
        let content = |x, y| {
            s.point(x, y)
                .filter(|&(x, y)| x < frame.width && y < frame.height)
        };
        match event {
            Event::MotionNotify(e) if e.event == xid && e.response_type & 0x80 == 0 => {
                if let (Some((x, y)), Some(lease)) =
                    (content(e.event_x, e.event_y), &mut self.control)
                {
                    x11::focus(&self.x, xid)?;
                    lease.input(Input::Motion { x, y })?;
                    self.viewport_pointer = Some((x, y));
                }
            }
            Event::ButtonPress(e) | Event::ButtonRelease(e)
                if e.event == xid && e.response_type & 0x80 == 0 && (1..=3).contains(&e.detail) =>
            {
                let down = e.response_type == BUTTON_PRESS_EVENT;
                let number = e.detail;
                let bar = s
                    .point(e.event_x, e.event_y)
                    .filter(|&(_, y)| y >= frame.height)
                    .map(|(x, _)| x < s.width / 2);
                let content = content(e.event_x, e.event_y);
                let previous_bar = if number == 1 {
                    std::mem::replace(&mut self.pressed_button, if down { bar } else { None })
                } else {
                    None
                };
                if !down && self.viewport_buttons.contains(&number) {
                    let (x, y) = content
                        .or(self.viewport_pointer)
                        .expect("acknowledged press position");
                    x11::focus(&self.x, xid)?;
                    self.control.as_mut().unwrap().input(Input::Button {
                        button: number,
                        down,
                        x,
                        y,
                    })?;
                    self.viewport_buttons.remove(&number);
                } else if down
                    && let Some((x, y)) = content
                    && let Some(lease) = &mut self.control
                {
                    x11::focus(&self.x, xid)?;
                    lease.input(Input::Button {
                        button: number,
                        down,
                        x,
                        y,
                    })?;
                    self.viewport_pointer = Some((x, y));
                    self.viewport_buttons.insert(number);
                } else if !down
                    && let Some(take) = previous_bar
                    && bar == Some(take)
                {
                    self.dirty = true;
                    self.button(take)?;
                }
            }
            Event::KeyPress(e) | Event::KeyRelease(e)
                if e.event == xid && e.response_type & 0x80 == 0 =>
            {
                if let Some(lease) = &mut self.control {
                    let code = e.detail;
                    let down = e.response_type == KEY_PRESS_EVENT;
                    if if down {
                        self.held_keys.insert(code)
                    } else {
                        self.held_keys.remove(&code)
                    } {
                        x11::focus(&self.x, xid)?;
                        let symbols = self.x.get_keyboard_mapping(code, 1)?.reply()?.keysyms;
                        lease.input(Input::Key {
                            code,
                            symbols,
                            down,
                        })?;
                    }
                }
            }
            _ => (),
        }
        Ok(())
    }

    fn events(&mut self) -> Result<(bool, bool)> {
        for _ in 0..EVENT_BATCH {
            if self.stop.load(Ordering::Acquire) {
                return Ok((false, true));
            }
            x11::deadline(Instant::now() + OBSERVE);
            let Some(event) = self.x.poll_for_event()? else {
                return Ok((true, false));
            };
            if self.surface.as_ref().is_some_and(|s| s.closes(&event)) {
                return Ok((false, true));
            }
            if let Event::Error(e) = event {
                return Err(Fault::runtime(format!("{e:?}")));
            }
            if let Err(e) = self.input(event) {
                if e.rc == 3 {
                    return Err(e);
                }
                self.report(&e);
                if self.prior_focus.is_some()
                    && !retryable_delivery(&e)
                    && !(e.rc == 2
                        && matches!(e.code.as_str(), "already_acquired" | "unsupported_key"))
                {
                    x11::deadline(Instant::now() + OBSERVE);
                    self.teardown()?;
                }
            }
        }
        Ok((false, false))
    }

    fn run(&mut self) -> Result<()> {
        loop {
            let (drained, closing) = self.events()?;
            if closing {
                return Ok(());
            }
            if Instant::now() >= self.poll {
                if let Err(e) = poll_step(
                    self,
                    x11::deadline,
                    |viewer, end| viewer.witness(end, false),
                    Viewer::update,
                ) && !matches!(
                    e.code.as_str(),
                    "session_busy" | "late_frame" | "view_credit_exhausted"
                ) {
                    return Err(e);
                }
                self.poll = Instant::now() + POLL;
            } else if drained {
                // Keep a slow expose probe within the idle time before the next capture.
                if std::mem::take(&mut self.try_early) && self.invalidated.is_none() {
                    let end = self.poll.min(Instant::now() + Duration::from_millis(25));
                    x11::deadline(end);
                    self.witness(end, true);
                }
                wait_events(&self.x, self.poll)?;
            }
        }
    }

    fn finish(&mut self) -> Result<()> {
        eprintln!(
            "standpoint.viewer paints={} coalesced={}",
            self.paints, self.coalesced
        );
        x11::deadline(Instant::now() + OBSERVE);
        let cleanup = self.teardown();
        let end = Instant::now() + OBSERVE;
        x11::deadline(end);
        self.witness(end, false);
        emit(json!({
            "event": "exit",
            "paints": self.paints,
            "coalesced": self.coalesced,
            "steals": self.steals,
        }));
        cleanup
    }
}

const FORM_WIDTH: u16 = 720;
const FORM_HEIGHT: u16 = 394;
const FORM_BG: [u8; 3] = [0x15, 0x1c, 0x22];

struct EndpointForm {
    socket: PathBuf,
    pin: ipc::PeerPin,
    host: String,
    x: X,
    surface: Surface,
    records: Vec<endpoint::Record>,
    choice: usize,
    target_field: bool,
    label: String,
    target: String,
    key: Option<String>,
    message: String,
}

impl EndpointForm {
    fn request(&self, command: endpoint::Operation) -> Result<serde_json::Value> {
        Ok(ipc::endpoint_call(
            &self.socket,
            self.pin,
            &endpoint::Request {
                host: self.host.clone(),
                command,
            },
        )?
        .result)
    }

    fn refresh(&mut self) -> Result<()> {
        self.records =
            serde_json::from_value(self.request(endpoint::Operation::List)?["records"].take())?;
        self.choice = self.choice.min(self.records.len().saturating_sub(1));
        Ok(())
    }

    fn key(&mut self, symbol: u32, text: Option<char>) -> Result<bool> {
        use endpoint::Operation::*;
        let input = if self.target_field {
            &mut self.target
        } else {
            &mut self.label
        };
        match symbol {
            0xff09 | 0xfe20 => self.target_field = !self.target_field,
            0xff08 => {
                if input.pop().is_some() {
                    self.key = None;
                }
            }
            0xff52 | 0xff97 => self.choice = self.choice.saturating_sub(1),
            0xff54 | 0xff99 => {
                self.choice = (self.choice + 1).min(self.records.len().saturating_sub(1))
            }
            0xffc2 => self.refresh()?,
            0xff0d | 0xff8d => {
                let key = match &self.key {
                    Some(key) => key.clone(),
                    None => {
                        let key = token()?;
                        self.key = Some(key.clone());
                        key
                    }
                };
                let saved = self.request(Add {
                    key,
                    label: self.label.clone(),
                    target: self.target.clone(),
                })?;
                let record: endpoint::Record = serde_json::from_value(saved["record"].clone())?;
                self.key = None;
                self.label.clear();
                self.target.clear();
                self.refresh()?;
                if let Some(position) = self
                    .records
                    .iter()
                    .position(|row| row.handle == record.handle)
                {
                    self.choice = position;
                }
                self.message = format!("Saved {}", record.label);
                emit(saved);
            }
            0xffbf | 0xffc0 => {
                let record = self
                    .records
                    .get(self.choice)
                    .ok_or_else(|| Fault::refuse("select_endpoint"))?;
                let selector = endpoint::Selector {
                    handle: record.handle.clone(),
                    revision: record.revision,
                };
                if symbol == 0xffbf {
                    x11::deadline(Instant::now() + OBSERVE);
                    self.x.unmap_window(self.surface.xid)?.check()?;
                    let opened = self.request(Open { selector });
                    if opened.is_err() {
                        x11::deadline(Instant::now() + OBSERVE);
                        self.x.map_window(self.surface.xid)?.check()?;
                    }
                    emit(opened?);
                    return Ok(true);
                } else {
                    emit(self.request(Retire { selector })?);
                    self.refresh()?;
                    self.message = "Endpoint retired".into();
                }
            }
            _ => {
                let limit = if self.target_field {
                    endpoint::TARGET_LIMIT
                } else {
                    endpoint::LABEL_LIMIT
                };
                if let Some(c) = text
                    && input.len() < limit
                {
                    input.push(c);
                    self.key = None;
                }
            }
        }
        Ok(false)
    }

    fn paint(&self) -> Result<()> {
        let Surface { xid, gc, .. } = self.surface;
        x11::deadline(Instant::now() + OBSERVE);
        self.x.clear_area(false, xid, 0, 0, 0, 0)?;
        let text = |y, label: &str| -> Result<()> {
            let bytes = label.as_bytes();
            self.x
                .image_text8(xid, gc, 18, y, &bytes[..bytes.len().min(110)])?;
            Ok(())
        };
        let cursor = |target| {
            if self.target_field == target {
                ">"
            } else {
                " "
            }
        };
        text(25, "Saved VNC and SPICE endpoints")?;
        text(57, &format!("{} Label: {}", cursor(false), self.label))?;
        let suffix = &self.target[self.target.len().saturating_sub(96)..];
        text(77, &format!("{} Target: {suffix}", cursor(true)))?;
        text(105, "Tab: change field    Enter: save    F5: refresh")?;
        text(130, "Up/Down: select    F2: open console    F3: retire")?;
        let from = self.choice.saturating_sub(8);
        for (i, record) in self.records.iter().enumerate().skip(from).take(9) {
            text(
                162 + (i - from) as i16 * 22,
                &format!(
                    "{} {}  {}",
                    if i == self.choice { ">" } else { " " },
                    record.label,
                    record.target
                ),
            )?;
        }
        text(374, &self.message)?;
        self.x.flush()?;
        Ok(())
    }
}

// Core key events carry the XKB group in bits 13–14. The core map has the first
// two levels of groups one and two first, then the remaining levels and groups.
fn form_key(x: &X, event: KeyPressEvent) -> Result<(u32, Option<char>)> {
    let keys = x.get_keyboard_mapping(event.detail, 1)?.reply()?.keysyms;
    let state = u16::from(event.state);
    let group = usize::from((state >> 13) & 3);
    let pair = |i| keys.get(i).copied().unwrap_or(0);
    let base = group * 2;
    let first = pair(base);
    let (first, second) = if first != 0 {
        (first, pair(base + 1))
    } else {
        (pair(0), pair(1))
    };
    let ascii = |symbol| char::from_u32(symbol).filter(char::is_ascii);
    let shift = event.state.contains(KeyButMask::SHIFT);
    let caps = event.state.contains(KeyButMask::LOCK);
    let alpha = ascii(first).is_some_and(|c| c.is_ascii_alphabetic());
    let mut symbol = if shift ^ (caps && alpha) && second != 0 {
        second
    } else {
        first
    };
    let mut text = ascii(symbol);
    if (0xffb0..=0xffb9).contains(&second) || matches!(second, 0xffae | 0xffac) {
        let modifiers = x.get_modifier_mapping()?.reply()?;
        let width = modifiers.keycodes.len() / 8;
        if width != 0 {
            for (i, codes) in modifiers.keycodes.chunks_exact(width).enumerate() {
                if state & (1 << i) == 0 {
                    continue;
                }
                for &code in codes.iter().filter(|&&c| c != 0) {
                    if x.get_keyboard_mapping(code, 1)?
                        .reply()?
                        .keysyms
                        .contains(&0xff7f)
                    {
                        symbol = if shift { first } else { second };
                    }
                }
            }
        }
        text = match symbol {
            0xffb0..=0xffb9 => char::from_u32(symbol - 0xffb0 + u32::from(b'0')),
            0xffae => Some('.'),
            0xffac => Some(','),
            _ => None,
        };
    } else if let Some(c) = text
        && alpha
        && second == 0
        && shift ^ caps
    {
        text = Some(c.to_ascii_uppercase());
    } else {
        text = text.or(match symbol {
            0xff80 => Some(' '),
            0xffaa => Some('*'),
            0xffab => Some('+'),
            0xffad => Some('-'),
            0xffaf => Some('/'),
            0xffbd => Some('='),
            _ => None,
        });
    }
    Ok((
        symbol,
        text.filter(|c| !event.state.contains(KeyButMask::CONTROL) && matches!(c, ' '..='~')),
    ))
}

fn run_endpoints(x: X, socket: PathBuf, stop: &AtomicBool) -> Result<()> {
    let pin = ipc::pin_peer(&socket)?;
    let host = ipc::identify(&socket, Some(pin))?;
    x11::deadline(Instant::now() + OBSERVE);
    let surface = Surface::new(&x, FORM_WIDTH, FORM_HEIGHT, None)?;
    x.change_window_attributes(
        surface.xid,
        &ChangeWindowAttributesAux::new().event_mask(
            EventMask::EXPOSURE
                | EventMask::STRUCTURE_NOTIFY
                | EventMask::KEY_PRESS
                | EventMask::KEY_RELEASE
                | EventMask::FOCUS_CHANGE,
        ),
    )?
    .check()?;
    let xid = surface.xid;
    let mut form = EndpointForm {
        socket,
        pin,
        host,
        x,
        surface,
        records: vec![],
        choice: 0,
        target_field: false,
        label: String::new(),
        target: String::new(),
        key: None,
        message: String::new(),
    };
    form.refresh()?;
    x11::deadline(Instant::now() + OBSERVE);
    form.x.map_window(xid)?.check()?;
    let mut pressed = BTreeSet::new();
    while !stop.load(Ordering::Acquire) {
        x11::deadline(Instant::now() + OBSERVE);
        let Some(event) = form.x.poll_for_event()? else {
            wait_events(&form.x, Instant::now() + POLL)?;
            continue;
        };
        if form.surface.closes(&event) {
            break;
        }
        match event {
            Event::Error(e) => return Err(Fault::runtime(format!("{e:?}"))),
            Event::Expose(e) if e.window == xid && e.count == 0 => form.paint()?,
            Event::ConfigureNotify(e) if e.window == xid => form.paint()?,
            Event::FocusOut(e) if e.event == xid => pressed.clear(),
            Event::KeyRelease(e) if e.event == xid && e.response_type & 0x80 == 0 => {
                pressed.remove(&e.detail);
            }
            Event::KeyPress(e)
                if e.event == xid && e.response_type & 0x80 == 0 && pressed.insert(e.detail) =>
            {
                let (symbol, text) = form_key(&form.x, e)?;
                match form.key(symbol, text) {
                    Ok(true) => break,
                    Ok(false) => (),
                    Err(error) => {
                        form.message = error.code.clone();
                        eprintln!("{error}");
                    }
                }
                form.paint()?;
            }
            _ => (),
        }
    }
    Ok(())
}

/// Root coordinates `X,Y` of the passive window, each in 0..=32767.
fn origin(v: &str) -> Result<(i16, i16)> {
    let coordinate = |s: &str| {
        s.parse::<i16>()
            .ok()
            .filter(|_| s.bytes().all(|b| b.is_ascii_digit()))
    };
    match v
        .split_once(',')
        .map(|(x, y)| (coordinate(x), coordinate(y)))
    {
        Some((Some(x), Some(y))) => Ok((x, y)),
        _ => Err(Fault::refuse("invalid_origin")),
    }
}

fn local_display(display: &str) -> Result<u16> {
    let display = display.strip_prefix("unix").unwrap_or(display);
    let display = display.strip_suffix(".0").unwrap_or(display);
    display
        .strip_prefix(':')
        .filter(|number| number.bytes().all(|digit| digit.is_ascii_digit()))
        .and_then(|number| number.parse().ok())
        .ok_or_else(|| Fault::refuse("invalid_display"))
}

fn run() -> Result<()> {
    let mut args = env::args().skip(1).peekable();
    let endpoints = args.next_if(|argument| argument == "--endpoints").is_some();

    let mut opts = BTreeMap::new();
    while let Some(k) = args.next() {
        require(
            matches!(
                k.as_str(),
                "--socket" | "--session" | "--display" | "--xauthority"
            ) || (k == "--origin" && !endpoints),
            "invalid_option",
        )?;
        require(
            opts.insert(
                k,
                args.next().ok_or_else(|| Fault::refuse("missing_value"))?,
            )
            .is_none(),
            "duplicate_option",
        )?;
    }
    require(
        opts.contains_key("--socket")
            && opts.contains_key("--display")
            && opts.contains_key("--xauthority")
            && (opts.contains_key("--session") != endpoints),
        "missing_option",
    )?;
    let origin = opts.get("--origin").map_or(Ok((0, 0)), |v| origin(v))?;
    let n = local_display(&opts["--display"])?;
    let auth = PathBuf::from(&opts["--xauthority"]);
    require(auth.is_absolute(), "invalid_authority")?;
    x11::deadline(Instant::now() + Duration::from_secs(12));
    let cookie = x11::cookie(&auth, n)?;
    let x = x11::connect(n, &cookie, None)?;
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGTERM, stop.clone())?;
    signal_hook::flag::register(SIGINT, stop.clone())?;
    detectable_repeat(&x)?;
    Receipts::open(std::io::stdout());
    let socket = PathBuf::from(&opts["--socket"]);
    let result = if endpoints {
        run_endpoints(x, socket, &stop)
    } else {
        run_viewer(
            x,
            socket,
            opts["--session"].clone(),
            origin,
            n,
            cookie,
            stop,
        )
    };
    let (dropped, delivered) = Receipts::close(Duration::from_secs(1));
    if dropped > 0 || !delivered {
        eprintln!("standpoint.viewer receipts_dropped={dropped} receipts_delivered={delivered}");
    }
    result
}

fn run_viewer(
    x: X,
    socket: PathBuf,
    session: String,
    origin: (i16, i16),
    display: u16,
    cookie: Vec<u8>,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let mut viewer = Viewer {
        stop,
        dirty: true,
        try_early: false,
        invalidated: None,
        paints: 0,
        coalesced: 0,
        steals: 0,
        pending: None,
        shown: Shown::new(),
        measurement: env::var_os("STANDPOINT_MEAS_GRANTS").and_then(|grant| {
            let run = env::var("VP_MEAS_RUN").ok()?;
            ipc::events::Sink::enroll(
                &PathBuf::from(grant),
                &run,
                "standpoint.viewer",
                &session,
                None,
            )
            .ok()
        }),
        trace: env::var_os("STANDPOINT_VIEWER_TRACE").is_some(),
        peer: ipc::pin_peer(&socket)?,
        socket,
        session,
        origin,
        x,
        observer: None,
        display,
        cookie,
        surface: None,
        frame: None,
        control: None,
        prior_focus: None,
        held_keys: BTreeSet::new(),
        pressed_button: None,
        viewport_buttons: BTreeSet::new(),
        viewport_pointer: None,
        status: "Passive".into(),
        poll: Instant::now(),
    };
    let result = viewer.run();
    let cleanup = viewer
        .finish()
        .inspect_err(|e| eprintln!("focus cleanup {e}"));
    let result = cleanup.and(result);
    if let Some(sink) = viewer.measurement.take() {
        let outcome = sink.finish(result.is_ok());
        if outcome != "sealed" {
            eprintln!("standpoint.viewer measurement_close={outcome}");
        }
    }
    result
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(i32::from(e.rc));
    }
}

#[test]
fn redraw_witness_keeps_pending_until_pixels_match() {
    let paint = json!({"sequence": 1, "sha256": frame::digest(b"saved"), "submitted_ns": 10});
    let mut pending = Some((paint.clone(), 32, 24, false));
    let mut shown = Shown::new();
    let end = Instant::now() + OBSERVE;
    for reason in ["digest_mismatch", "root_mismatch", "drawable_obscured"] {
        assert!(
            settle(&mut pending, end, &mut shown, true, |_, _, _| {
                Err(Fault::refuse(reason))
            })
            .is_none()
        );
        assert_eq!(pending.as_ref().unwrap().0, paint);
        assert!(!shown.contains(paint["sha256"].as_str().unwrap()));
    }
    let witnessed = settle(&mut pending, end, &mut shown, true, |sha, width, height| {
        assert_eq!(
            (sha, width, height),
            (paint["sha256"].as_str().unwrap(), 32, 24)
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(witnessed["visible"], true);
    assert_eq!(witnessed["submitted_ns"], paint["submitted_ns"]);
    assert!(
        settle(
            &mut pending,
            end,
            &mut shown,
            false,
            |_, _, _| unreachable!()
        )
        .is_none()
    );

    pending = Some((paint, 32, 24, true));
    assert!(
        settle(
            &mut pending,
            end,
            &mut shown,
            true,
            |_, _, _| unreachable!()
        )
        .is_none()
    );
    let repeat = settle(
        &mut pending,
        end,
        &mut shown,
        false,
        |_, _, _| unreachable!(),
    )
    .unwrap();
    assert_eq!(repeat["reason"], "repeated_pixels");
}

#[test]
fn origin_accepts_only_screen_coordinates() {
    assert_eq!(origin("245,20").unwrap(), (245, 20));
    for bad in ["-1,0", "1,", "x,y", "40000,0"] {
        assert_eq!(origin(bad).unwrap_err().code, "invalid_origin");
    }
    for (local, number) in [
        (":0", 0),
        (":0.0", 0),
        ("unix:0", 0),
        ("unix:00000.0", 0),
        (":65535", u16::MAX),
    ] {
        assert_eq!(local_display(local).unwrap(), number, "{local}");
    }
    for bad in ["remote:0", ":65536", ":+0", ":0.1", ":", ":０"] {
        assert_eq!(local_display(bad).unwrap_err().code, "invalid_display");
    }
}
