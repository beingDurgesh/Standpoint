//! Native passive X11 presentation. Only an acknowledged take opens an input channel.
use font8x8::{BASIC_FONTS, UnicodeFonts};
use pixels::{
    Pixels, SurfaceTexture,
    raw_window_handle::{HasWindowHandle, RawWindowHandle},
};
use serde_json::json;
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    iterator::Signals,
};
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
    os::unix::process::CommandExt,
    path::PathBuf,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use winit::{
    application::ApplicationHandler,
    dpi::{PhysicalPosition, PhysicalSize},
    event::{ElementState, MouseButton, WindowEvent},
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    keyboard::{Key, NamedKey},
    platform::{
        scancode::PhysicalKeyExtScancode,
        x11::{EventLoopBuilderExtX11, WindowAttributesExtX11},
    },
    window::{Window, WindowId},
};
use x11rb::{
    connection::Connection,
    errors::ReplyError,
    protocol::{
        ErrorKind,
        xproto::{
            ChangeWindowAttributesAux, ConnectionExt, CreateGCAux, ImageFormat, InputFocus,
            MapState,
        },
    },
};

const BAR: u32 = 32;
/// X11 budget of one paint observation, and of releasing the server after it.
const OBSERVE: Duration = Duration::from_secs(3);
/// Receipt lines that may wait behind a stalled stdout reader.
const RECEIPT_QUEUE: usize = 1024;
struct Surface {
    window: Arc<Window>,
    pixels: Pixels<'static>,
    xid: u32,
    width: u32,
    height: u32,
}
type PendingPaint = (serde_json::Value, u16, u16, bool);

struct Viewer {
    socket: PathBuf,
    session: String,
    origin: (i32, i32),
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
    pointer: Option<(u16, u16)>,
    pressed_button: Option<bool>,
    viewport_buttons: BTreeSet<u8>,
    viewport_pointer: Option<(u16, u16)>,
    status: String,
    dirty: bool,
    probe_redraw: bool,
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
    failure: Option<Fault>,
}
fn paint_row(dst: &mut [[u8; 4]], rgb: &[[u8; 3]]) {
    let (content, gutter) = dst.split_at_mut(rgb.len());
    for (pixel, &[r, g, b]) in content.iter_mut().zip(rgb) {
        *pixel = [r, g, b, 255];
    }
    gutter.fill([48, 54, 57, 255]);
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
    let seen = seen.map_err(|e| {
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
fn redraw_requested(
    owned: bool,
    probe_redraw: &mut bool,
    dirty: &mut bool,
    pending: bool,
    end: Instant,
) -> bool {
    if !owned {
        return false;
    }
    if std::mem::take(probe_redraw) {
        pending && Instant::now() < end
    } else {
        *dirty = true;
        false
    }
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

fn text(pixels: &mut [u8], stride: usize, x: usize, y: usize, label: &str) {
    for (i, c) in label.chars().enumerate() {
        let start = x + 8 * i;
        if start + 8 > stride {
            break;
        }
        if let Some(glyph) = BASIC_FONTS.get(c) {
            for (dy, row) in glyph.into_iter().enumerate() {
                for dx in 0..8 {
                    if row & (1 << dx) != 0 {
                        let j = 4 * ((y + dy) * stride + start + dx);
                        pixels[j..j + 4].copy_from_slice(&[244, 247, 250, 255]);
                    }
                }
            }
        }
    }
}
impl Viewer {
    fn update(&mut self, el: &ActiveEventLoop, budget: &RequestBudget) -> Result<()> {
        let sampled_ns = mono_ns();
        let mut sample = ipc::call_pinned_with_budget(
            &self.socket,
            Operation::ViewCapture {
                session: self.session.clone(),
            },
            None,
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
        if self.surface.is_none() {
            let attrs = Window::default_attributes()
                .with_title("Standpoint")
                .with_active(false)
                .with_visible(false)
                .with_override_redirect(true)
                .with_resizable(false)
                .with_position(PhysicalPosition::new(self.origin.0, self.origin.1))
                .with_inner_size(PhysicalSize::new(width, height));
            let window = Arc::new(el.create_window(attrs).map_err(Fault::runtime)?);
            let xid = window_xid(&window)?;
            require(
                self.x
                    .get_window_attributes(xid)?
                    .reply()?
                    .override_redirect,
                "passive_hint_missing",
            )?;
            let pixels = Pixels::new(
                width,
                height,
                SurfaceTexture::new(width, height, window.clone()),
            )
            .map_err(Fault::runtime)?;
            eprintln!("viewer xid={xid} adapter={:?}", pixels.adapter().get_info());
            self.surface = Some(Surface {
                window,
                pixels,
                xid,
                width,
                height,
            });
            emit(json!({"event": "ready", "xid": xid, "pid": std::process::id()}));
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
        if (width, height) != (s.width, s.height) {
            let _ = s
                .window
                .request_inner_size(PhysicalSize::new(width, height));
            s.pixels
                .resize_buffer(width, height)
                .map_err(Fault::runtime)?;
            s.pixels
                .resize_surface(width, height)
                .map_err(Fault::runtime)?;
            s.width = width;
            s.height = height;
        }
        require(
            s.window.inner_size() == PhysicalSize::new(width, height),
            "presentation_geometry_changed",
        )?;
        let stride = width as usize;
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
        let buf = s.pixels.frame_mut();
        if changed {
            for (dst, src) in buf
                .chunks_exact_mut(4 * stride)
                .zip(sample.bytes.chunks_exact(f.stride))
            {
                paint_row(dst.as_chunks_mut::<4>().0, src.as_chunks::<3>().0);
            }
        }
        let y = usize::from(f.height);
        for (i, p) in buf[4 * y * stride..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .enumerate()
        {
            let enabled = (i % stride < stride / 2) == self.control.is_none();
            p.copy_from_slice(if enabled {
                &[37, 86, 107, 255]
            } else {
                &[48, 54, 57, 255]
            });
        }
        text(buf, stride, 8, y + 5, "Tomar el mando");
        text(buf, stride, stride / 2 + 8, y + 5, "Devolver a la IA");
        text(buf, stride, 8, y + 18, &self.status);
        if self.frame.is_none() {
            s.window.set_visible(true);
        }
        let submitted_ns = mono_ns();
        s.pixels.render().map_err(Fault::runtime)?;
        self.pending = Some((
            paint_event(&f, sampled_ns, submitted_ns),
            f.width,
            f.height,
            self.shown.contains(&f.sha256),
        ));
        self.probe_redraw = true;
        s.window.request_redraw();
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
        if let Some(paint) = settle(
            &mut self.pending,
            end,
            &mut self.shown,
            early,
            |sha, width, height| {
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
            let mut dest = root;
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
            let lease = Control::take(&self.socket, self.frame.as_ref().unwrap())?;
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
    fn input(&mut self, id: WindowId, event: WindowEvent) -> Result<()> {
        let Some(s) = self.surface.as_ref() else {
            return Ok(());
        };
        let Some(frame) = &self.frame else {
            return Ok(());
        };
        match event {
            WindowEvent::RedrawRequested => {
                let end = self.poll;
                if redraw_requested(
                    s.window.id() == id,
                    &mut self.probe_redraw,
                    &mut self.dirty,
                    self.pending.is_some(),
                    end,
                ) {
                    x11::deadline(end);
                    self.witness(end, true);
                }
            }
            WindowEvent::Focused(true) if self.control.is_none() => {
                // Only an acknowledged take sets `control` before it focuses the window.
                self.steals += 1;
                emit(json!({"event": "steal", "ns": mono_ns()}));
            }
            WindowEvent::Focused(false) if self.control.is_some() => {
                self.dirty = true;
                // Losing the active seat disconnects the stream and fences its lease.
                self.teardown()?;
                self.status = "Focus lost".into();
            }
            WindowEvent::CursorLeft { .. } => self.pointer = None,
            WindowEvent::CursorMoved { position, .. } => {
                self.pointer = if position.x >= 0.
                    && position.y >= 0.
                    && position.x < f64::from(s.width)
                    && position.y < f64::from(s.height)
                {
                    Some((position.x as u16, position.y as u16))
                } else {
                    None
                };
                if let (Some((x, y)), Some(lease)) = (self.pointer, &mut self.control)
                    && x < frame.width
                    && y < frame.height
                {
                    lease.input(Input::Motion { x, y })?;
                    self.viewport_pointer = Some((x, y));
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let down = state == ElementState::Pressed;
                let bar = self
                    .pointer
                    .filter(|&(_, y)| y >= frame.height)
                    .map(|(x, _)| u32::from(x) < s.width / 2);
                let content = self
                    .pointer
                    .filter(|&(x, y)| x < frame.width && y < frame.height);
                let previous_bar = if button == MouseButton::Left {
                    std::mem::replace(&mut self.pressed_button, if down { bar } else { None })
                } else {
                    None
                };
                let number = match button {
                    MouseButton::Left => 1,
                    MouseButton::Middle => 2,
                    MouseButton::Right => 3,
                    _ => return Ok(()),
                };
                if !down && self.viewport_buttons.contains(&number) {
                    let (x, y) = content
                        .or(self.viewport_pointer)
                        .expect("acknowledged press position");
                    self.control.as_mut().unwrap().input(Input::Button {
                        button: number,
                        down,
                        x: x.min(frame.width - 1),
                        y: y.min(frame.height - 1),
                    })?;
                    self.viewport_buttons.remove(&number);
                } else if down
                    && let Some((x, y)) = content
                    && let Some(lease) = &mut self.control
                {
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
            WindowEvent::KeyboardInput {
                event,
                is_synthetic: false,
                ..
            } if !event.repeat => {
                if let Some(lease) = &mut self.control {
                    x11::focus(&self.x, s.xid)?;
                    let code = event
                        .physical_key
                        .to_scancode()
                        .and_then(|v| v.checked_add(8))
                        .and_then(|v| u8::try_from(v).ok())
                        .ok_or_else(|| Fault::refuse("unsupported_key"))?;
                    let symbols = self.x.get_keyboard_mapping(code, 1)?.reply()?.keysyms;
                    lease.input(Input::Key {
                        code,
                        symbols,
                        down: event.state == ElementState::Pressed,
                    })?;
                }
            }
            _ => (),
        }
        Ok(())
    }
}
impl ApplicationHandler for Viewer {
    fn resumed(&mut self, _: &ActiveEventLoop) {}
    fn user_event(&mut self, el: &ActiveEventLoop, (): ()) {
        el.exit();
    }

    fn window_event(&mut self, el: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        if !matches!(event, WindowEvent::RedrawRequested) {
            x11::deadline(Instant::now() + Duration::from_secs(3));
            if matches!(event, WindowEvent::CloseRequested | WindowEvent::Destroyed) {
                el.exit();
                return;
            }
        }
        if let Err(e) = self.input(id, event) {
            if e.rc == 3 {
                eprintln!("focus cleanup {e}");
                self.failure = Some(e);
                el.exit();
                return;
            }
            self.report(&e);
            if self.prior_focus.is_some()
                && !retryable_delivery(&e)
                && !(e.rc == 2 && matches!(e.code.as_str(), "already_acquired" | "unsupported_key"))
                && let Err(cleanup) = self.teardown()
            {
                eprintln!("focus cleanup {cleanup}");
                self.failure = Some(cleanup);
                el.exit();
            }
        }
    }
    fn about_to_wait(&mut self, el: &ActiveEventLoop) {
        if self.stop.load(Ordering::Acquire) {
            el.exit();
            return;
        }
        if Instant::now() >= self.poll {
            if let Err(e) = poll_step(
                self,
                x11::deadline,
                |viewer, end| viewer.witness(end, false),
                |viewer, budget| viewer.update(el, budget),
            ) && !matches!(
                e.code.as_str(),
                "session_busy" | "late_frame" | "view_credit_exhausted"
            ) {
                self.failure = Some(e);
                el.exit();
                return;
            }
            self.poll = Instant::now() + Duration::from_millis(80);
        }
        el.set_control_flow(ControlFlow::WaitUntil(self.poll));
    }
    fn exiting(&mut self, _: &ActiveEventLoop) {
        eprintln!(
            "standpoint.viewer paints={} coalesced={}",
            self.paints, self.coalesced
        );
        x11::deadline(Instant::now() + Duration::from_secs(3));
        if let Err(e) = self.teardown() {
            eprintln!("focus cleanup {e}");
            self.failure.get_or_insert(e);
        }
        let end = Instant::now() + OBSERVE;
        x11::deadline(end);
        self.witness(end, false);
        emit(json!({
            "event": "exit",
            "paints": self.paints,
            "coalesced": self.coalesced,
            "steals": self.steals,
        }));
    }
}

fn window_xid(window: &Window) -> Result<u32> {
    match window.window_handle().map_err(Fault::runtime)?.as_raw() {
        RawWindowHandle::Xlib(h) => u32::try_from(h.window).map_err(Fault::runtime),
        RawWindowHandle::Xcb(h) => Ok(h.window.get()),
        _ => Err(Fault::refuse("x11_required")),
    }
}

const FORM_WIDTH: u32 = 720;
const FORM_HEIGHT: u32 = 394;
const FORM_BG: u32 = 0x151c22;

struct EndpointForm {
    socket: PathBuf,
    pin: ipc::PeerPin,
    host: String,
    x: X,
    surface: Option<(Arc<Window>, u32, u32)>,
    records: Vec<endpoint::Record>,
    choice: usize,
    target_field: bool,
    label: String,
    target: String,
    key: Option<String>,
    message: String,
    failure: Option<Fault>,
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

    fn key(&mut self, el: &ActiveEventLoop, event: winit::event::KeyEvent, xid: u32) -> Result<()> {
        use endpoint::Operation::*;
        let input = if self.target_field {
            &mut self.target
        } else {
            &mut self.label
        };
        match event.logical_key {
            Key::Named(NamedKey::Tab) => self.target_field = !self.target_field,
            Key::Named(NamedKey::Backspace) => {
                if input.pop().is_some() {
                    self.key = None;
                }
            }
            Key::Named(NamedKey::ArrowUp) => self.choice = self.choice.saturating_sub(1),
            Key::Named(NamedKey::ArrowDown) => {
                self.choice = (self.choice + 1).min(self.records.len().saturating_sub(1))
            }
            Key::Named(NamedKey::F5) => self.refresh()?,
            Key::Named(NamedKey::Enter) => {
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
                println!("{saved}");
            }
            Key::Named(key @ (NamedKey::F2 | NamedKey::F3)) => {
                let record = self
                    .records
                    .get(self.choice)
                    .ok_or_else(|| Fault::refuse("select_endpoint"))?;
                let selector = endpoint::Selector {
                    handle: record.handle.clone(),
                    revision: record.revision,
                };
                if key == NamedKey::F2 {
                    x11::deadline(Instant::now() + Duration::from_secs(3));
                    self.x.unmap_window(xid)?.check()?;
                    let opened = self.request(Open { selector });
                    if opened.is_err() {
                        x11::deadline(Instant::now() + Duration::from_secs(3));
                        self.x.map_window(xid)?.check()?;
                    }
                    println!("{}", opened?);
                    el.exit();
                } else {
                    println!("{}", self.request(Retire { selector })?);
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
                if let Some(text) = event.text
                    && !text.is_empty()
                    && input.len() + text.len() <= limit
                    && text.bytes().all(|b| (b' '..=b'~').contains(&b))
                {
                    input.push_str(&text);
                    self.key = None;
                }
            }
        }
        Ok(())
    }

    fn paint(&self) -> Result<()> {
        let Some((_, xid, gc)) = self.surface.as_ref() else {
            return Ok(());
        };
        x11::deadline(Instant::now() + Duration::from_secs(3));
        self.x.clear_area(false, *xid, 0, 0, 0, 0)?;
        let text = |y, label: &str| -> Result<()> {
            let bytes = label.as_bytes();
            self.x
                .image_text8(*xid, *gc, 18, y, &bytes[..bytes.len().min(110)])?;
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

impl ApplicationHandler for EndpointForm {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        let create = || -> Result<_> {
            let window = Arc::new(
                el.create_window(
                    Window::default_attributes()
                        .with_title("Standpoint endpoints")
                        .with_resizable(false)
                        .with_inner_size(PhysicalSize::new(FORM_WIDTH, FORM_HEIGHT)),
                )
                .map_err(Fault::runtime)?,
            );
            x11::deadline(Instant::now() + Duration::from_secs(3));
            let xid = window_xid(&window)?;
            let gc = self.x.generate_id().map_err(Fault::runtime)?;
            let font = self.x.generate_id().map_err(Fault::runtime)?;
            self.x.open_font(font, b"fixed")?.check()?;
            self.x
                .change_window_attributes(
                    xid,
                    &ChangeWindowAttributesAux::new().background_pixel(FORM_BG),
                )?
                .check()?;
            self.x
                .create_gc(
                    gc,
                    xid,
                    &CreateGCAux::new()
                        .font(font)
                        .background(FORM_BG)
                        .foreground(0xf4f7fa),
                )?
                .check()?;
            self.x.close_font(font)?.check()?;
            Ok((window, xid, gc))
        };
        match create() {
            Ok(surface) => {
                surface.0.request_redraw();
                self.surface = Some(surface);
            }
            Err(error) => {
                self.failure = Some(error);
                el.exit();
            }
        }
    }

    fn window_event(&mut self, el: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        let Some((window, xid)) = self
            .surface
            .as_ref()
            .map(|(window, xid, _)| (window.clone(), *xid))
        else {
            return;
        };
        if window.id() != id {
            return;
        }
        match event {
            WindowEvent::CloseRequested => el.exit(),
            WindowEvent::RedrawRequested => {
                if let Err(error) = self.paint() {
                    self.failure = Some(error);
                    el.exit();
                }
            }
            WindowEvent::KeyboardInput { event, .. }
                if event.state == ElementState::Pressed && !event.repeat =>
            {
                if let Err(error) = self.key(el, event, xid) {
                    self.message = error.code.clone();
                    eprintln!("{error}");
                }
                window.request_redraw();
            }
            _ => {}
        }
    }
}

fn run_endpoints(el: EventLoop<()>, x: X, socket: PathBuf) -> Result<()> {
    let pin = ipc::pin_peer(&socket)?;
    let host = ipc::identify(&socket, Some(pin))?;
    let mut form = EndpointForm {
        socket,
        pin,
        host,
        x,
        surface: None,
        records: vec![],
        choice: 0,
        target_field: false,
        label: String::new(),
        target: String::new(),
        key: None,
        message: String::new(),
        failure: None,
    };
    form.refresh()?;
    el.run_app(&mut form).map_err(Fault::runtime)?;
    form.failure.map_or(Ok(()), Err)
}

/// Root coordinates `X,Y` of the passive window, each in 0..=32767.
fn origin(v: &str) -> Result<(i32, i32)> {
    let coordinate = |s: &str| {
        s.parse::<i16>()
            .ok()
            .filter(|_| s.bytes().all(|b| b.is_ascii_digit()))
    };
    match v
        .split_once(',')
        .map(|(x, y)| (coordinate(x), coordinate(y)))
    {
        Some((Some(x), Some(y))) => Ok((x.into(), y.into())),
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
    let display = format!(":{n}");
    let auth = PathBuf::from(&opts["--xauthority"]);
    require(auth.is_absolute(), "invalid_authority")?;
    x11::deadline(Instant::now() + Duration::from_secs(12));
    let cookie = x11::cookie(&auth, n)?;
    let x = x11::connect(n, &cookie, None)?;
    if env::var("DISPLAY").as_deref() != Ok(display.as_str())
        || env::var_os("XAUTHORITY").as_deref() != Some(auth.as_os_str())
    {
        return Err(Command::new(env::current_exe()?)
            .args(env::args_os().skip(1))
            .env("DISPLAY", display)
            .env("XAUTHORITY", auth)
            .env_remove("WAYLAND_DISPLAY")
            .exec()
            .into());
    }
    let el = EventLoop::builder()
        .with_x11()
        .build()
        .map_err(Fault::runtime)?;
    if endpoints {
        return run_endpoints(el, x, opts["--socket"].clone().into());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    let handle = signals.handle();
    let proxy = el.create_proxy();
    let stopping = stop.clone();
    let signal_worker = thread::Builder::new().spawn(move || {
        for _ in signals.forever() {
            stopping.store(true, Ordering::Release);
            let _ = proxy.send_event(());
        }
    })?;
    let mut viewer = Viewer {
        stop,
        dirty: true,
        probe_redraw: false,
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
                &opts["--session"],
                None,
            )
            .ok()
        }),
        trace: env::var_os("STANDPOINT_VIEWER_TRACE").is_some(),
        socket: opts["--socket"].clone().into(),
        session: opts["--session"].clone(),
        origin,
        x,
        observer: None,
        display: n,
        cookie,
        surface: None,
        frame: None,
        control: None,
        prior_focus: None,
        pointer: None,
        pressed_button: None,
        viewport_buttons: BTreeSet::new(),
        viewport_pointer: None,
        status: "Passive".into(),
        poll: Instant::now(),
        failure: None,
    };
    Receipts::open(std::io::stdout());
    let result = el
        .run_app(&mut viewer)
        .map_err(Fault::runtime)
        .and_then(|()| viewer.failure.take().map_or(Ok(()), Err));
    let (dropped, delivered) = Receipts::close(Duration::from_secs(1));
    if dropped > 0 || !delivered {
        eprintln!("standpoint.viewer receipts_dropped={dropped} receipts_delivered={delivered}");
    }
    if let Some(sink) = viewer.measurement.take() {
        let outcome = sink.finish(result.is_ok());
        if outcome != "sealed" {
            eprintln!("standpoint.viewer measurement_close={outcome}");
        }
    }
    handle.close();
    let _ = signal_worker.join();
    result
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(i32::from(e.rc));
    }
}

#[test]
fn witness_samples_only_exact_content_on_a_covered_display() {
    // 4096×2730 RGB fits frame::MAX_BODY; the 4096×2762 window with its bar does not.
    let (width, height) = (4096, 2730);
    let w = x11::Witness {
        xid: 7,
        pid: 2,
        start_time: 1,
        executable: "/app/bin/standpoint-viewer".into(),
        class: "standpoint".into(),
        parent: 1,
        x: 0,
        y: 0,
        width: 4096,
        height: 2762,
        depth: 24,
        visual: 33,
    };
    assert_eq!(
        frame::extent(w.width, w.height).unwrap_err().code,
        "invalid_extent"
    );
    assert_eq!(
        qualify(&w, width, height, false, 0).unwrap(),
        frame::extent(width, height).unwrap()
    );
    // Matching X11 pixels prove nothing where Xwayland or a compositor composes the screen.
    assert_eq!(
        qualify(&w, width, height, true, 0).unwrap_err().code,
        "coverage_xwayland"
    );
    assert_eq!(
        qualify(&w, width, height, false, 0x40_0001)
            .unwrap_err()
            .code,
        "coverage_compositor"
    );
    // A window resized after submission no longer shows that paint, even when it grew.
    for (dx, dy) in [(1, 0), (0, 1)] {
        let grown = x11::Witness {
            width: w.width + dx,
            height: w.height + dy,
            ..w.clone()
        };
        assert_eq!(
            qualify(&grown, width, height, false, 0).unwrap_err().code,
            "presentation_geometry_changed"
        );
    }
    // A narrow frame's gutter and bar belong to the surface but are never sampled.
    let narrow = x11::Witness {
        width: 300,
        height: 4 + BAR as u16,
        ..w
    };
    assert_eq!(qualify(&narrow, 200, 4, false, 0).unwrap(), 3 * 200 * 4);
}

#[test]
fn only_a_distinguishable_paint_is_visible() {
    let mut shown = Shown::new();
    let [a, b, c] = [&b"A"[..], b"B", b"C"].map(frame::digest);
    // As `update` records it at render, then as `witness` settles it with the observed pixels.
    let mut paint = |sha: &str, sequence: u64, seen: Result<()>| {
        let repeated = shown.contains(sha);
        let paint = json!({"event": "paint", "sequence": sequence, "sha256": sha});
        let paint = settle(
            &mut Some((paint, 1, 1, repeated)),
            Instant::now() + OBSERVE,
            &mut shown,
            false,
            |_, _, _| seen,
        )
        .unwrap();
        (
            paint["sequence"].clone(),
            paint["visible"].clone(),
            paint["reason"].clone(),
        )
    };
    assert_eq!(paint(&a, 1, Ok(())), (json!(1), json!(true), json!(null)));
    // B is presented but never proven, so the window may still show the first A.
    let obscured = Err(Fault::refuse("drawable_obscured"));
    assert_eq!(
        paint(&b, 2, obscured),
        (json!(2), json!(false), json!("drawable_obscured"))
    );
    assert_eq!(
        paint(&a, 3, Ok(())),
        (json!(3), json!(false), json!("repeated_pixels"))
    );
    // A distinct C is proven; coalesced C frames submit nothing, and a repaint of C proves nothing.
    assert_eq!(paint(&c, 4, Ok(())), (json!(4), json!(true), json!(null)));
    assert_eq!(
        paint(&c, 6, Ok(())),
        (json!(6), json!(false), json!("repeated_pixels"))
    );
    // Once C is proven, no earlier A can still be on screen.
    assert_eq!(paint(&a, 7, Ok(())), (json!(7), json!(true), json!(null)));
}

#[test]
fn external_redraw_marks_dirty_without_a_probe() {
    let end = Instant::now() + OBSERVE;
    let mut dirty = false;
    let mut armed = false;
    assert!(!redraw_requested(true, &mut armed, &mut dirty, false, end));
    assert!(
        dirty,
        "an owned Expose must repaint even with no pending paint"
    );

    dirty = false;
    armed = true;
    assert!(!redraw_requested(false, &mut armed, &mut dirty, true, end));
    assert!(
        armed && !dirty,
        "a foreign redraw changed the owned surface"
    );

    assert!(redraw_requested(true, &mut armed, &mut dirty, true, end));
    assert!(!armed && !dirty);
    assert!(!redraw_requested(true, &mut armed, &mut dirty, true, end));
    assert!(
        dirty,
        "an external redraw with a pending paint must repaint"
    );

    for (pending, end) in [(false, end), (true, Instant::now())] {
        dirty = false;
        armed = true;
        assert!(!redraw_requested(
            true, &mut armed, &mut dirty, pending, end
        ));
        assert!(
            !armed && !dirty,
            "a finished or expired probe must be consumed"
        );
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
fn a_paint_receipt_carries_its_sample_time() {
    let f: Frame = serde_json::from_value(json!({
        "session": "s", "host": "h".repeat(48), "pid": 2, "start_time": 1, "frame_id": "f".repeat(48),
        "sequence": 3, "geometry_epoch": 4, "control_epoch": 5, "xid": 6, "width": 2, "height": 1,
        "stride": 6, "depth": 24, "bpp": 24, "source": "x11.GetImage", "sha256": frame::digest(b"A"),
        "capture_ns": 1, "normalize_ns": 1, "hash_ns": 1, "publish_ns": 1,
    }))
    .unwrap();
    let mut pending = Some((paint_event(&f, 10, 20), f.width, f.height, false));
    let paint = settle(
        &mut pending,
        Instant::now() + OBSERVE,
        &mut Shown::new(),
        false,
        |_, _, _| Ok(()),
    )
    .unwrap();
    // The coordinator admits exactly these fields, with the sample taken before the submission.
    let mut keys: Vec<_> = paint.as_object().unwrap().keys().cloned().collect();
    keys.sort_unstable();
    assert_eq!(
        keys.join(" "),
        "control_epoch event frame_id geometry_epoch height host observed_ns reason sampled_ns \
         sequence session sha256 submitted_ns visible width"
    );
    assert_eq!(paint["sampled_ns"], 10);
    assert_eq!(paint["submitted_ns"], 20);
}

#[test]
fn a_timed_out_witness_leaves_the_update_its_budget() {
    let paint = json!({"event": "paint", "sequence": 1, "sha256": frame::digest(b"A")});
    // The X11 read fails exactly at the deadline armed for the observation, however late after
    // arming it `settle` begins.
    let end = Instant::now() + Duration::from_millis(40);
    thread::sleep(Duration::from_millis(20));
    let late = settle(
        &mut Some((paint.clone(), 1, 1, false)),
        end,
        &mut Shown::new(),
        false,
        |_, _, _| {
            thread::sleep(end.saturating_duration_since(Instant::now()));
            Err(Fault::runtime(std::io::Error::from(
                std::io::ErrorKind::TimedOut,
            )))
        },
    )
    .unwrap();
    assert_eq!(
        (late["visible"].clone(), late["reason"].clone()),
        (json!(false), json!("observation_timeout"))
    );
    // A fault before that deadline is no timeout.
    let early = settle(
        &mut Some((paint, 1, 1, false)),
        Instant::now() + OBSERVE,
        &mut Shown::new(),
        false,
        |_, _, _| Err(Fault::runtime("connection reset")),
    )
    .unwrap();
    assert_eq!(early["reason"], "runtime");
    // The witness settles by the very instant armed for it; the update's budget starts after it.
    let arms = RefCell::new(Vec::new());
    let mut witnessed = None;
    poll_step(
        &mut witnessed,
        |end| arms.borrow_mut().push(end),
        |witnessed, end| {
            assert_eq!(*arms.borrow(), [end]);
            *witnessed = Some(Instant::now());
        },
        |_, budget| assert_eq!(arms.borrow()[1], budget.operation_deadline()),
    );
    assert!(arms.into_inner()[1] >= witnessed.unwrap() + Duration::from_secs(12));
}

#[test]
fn a_failed_grab_costs_only_the_observer_connection() {
    use std::rc::Rc;
    // A connection is its liveness; a failed grab or release shuts its own down, as `x11::grabbed`.
    struct Lab {
        focus: Rc<Cell<bool>>,
        observer: Option<Rc<Cell<bool>>>,
        opened: u32,
        shown: Shown,
        reasons: Vec<serde_json::Value>,
    }
    let mut lab = Lab {
        focus: Rc::new(Cell::new(true)),
        observer: None,
        opened: 0,
        shown: Shown::new(),
        reasons: Vec::new(),
    };
    let outcomes: [fn() -> Result<()>; 3] = [
        || Err(Fault::runtime("grab_server timed out")),
        || Ok(()),
        || Err(Fault::refuse("drawable_obscured")),
    ];
    for (n, outcome) in (1u8..).zip(outcomes) {
        poll_step(
            &mut lab,
            |_| (),
            |lab, end| {
                let Lab {
                    observer,
                    opened,
                    shown,
                    reasons,
                    ..
                } = lab;
                let paint = json!({"event": "paint", "sequence": n, "sha256": frame::digest(&[n])});
                let paint = settle(
                    &mut Some((paint, 1, 1, false)),
                    end,
                    shown,
                    false,
                    |_, _, _| {
                        let connect = || {
                            *opened += 1;
                            Ok(Rc::new(Cell::new(true)))
                        };
                        on_observer(observer, connect, |conn| {
                            assert!(conn.get(), "observed on a closed connection");
                            let seen = outcome();
                            if seen.as_ref().is_err_and(|e| e.rc == 1) {
                                conn.set(false);
                            }
                            seen
                        })
                    },
                )
                .unwrap();
                reasons.push(paint["reason"].clone());
            },
            // The update that restores focus keeps its own connection.
            |lab, _| assert!(lab.focus.get()),
        );
    }
    // The closed connection was replaced once; a refusal keeps the healthy one.
    assert_eq!(lab.opened, 2);
    assert!(lab.observer.as_ref().is_some_and(|conn| conn.get()));
    assert_eq!(
        lab.reasons,
        [json!("runtime"), json!(null), json!("drawable_obscured")]
    );
}

#[test]
fn receipts_never_wait_for_a_stalled_reader() {
    use std::io::Read;
    let (mut reader, writer) = std::io::pipe().unwrap();
    let total = 4 * RECEIPT_QUEUE;
    let (done, outcome) = mpsc::channel();
    // Nobody reads: the pipe fills, then the queue, while focus and exit events keep coming.
    thread::spawn(move || {
        Receipts::open(writer);
        let pad = "x".repeat(1000);
        for n in 0..total {
            emit(json!({"event": "steal", "n": n, "pad": pad}));
        }
        emit(json!({"event": "exit", "n": total}));
        done.send(Receipts::close(Duration::from_millis(100)))
            .unwrap();
    });
    let (dropped, delivered) = outcome
        .recv_timeout(Duration::from_secs(10))
        .expect("a stalled reader blocked the viewer");
    assert!(dropped > 0 && !delivered);
    let mut out = String::new();
    reader.read_to_string(&mut out).unwrap();
    let n: Vec<u64> = out
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["n"]
                .as_u64()
                .unwrap()
        })
        .collect();
    assert!(n.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(n.len() as u64 + dropped, total as u64 + 1);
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
