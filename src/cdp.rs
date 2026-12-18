//! Bound Chromium transport. The trusted launcher selects the page and
//! browser instance. Decisions never contain an endpoint, method or script.
use crate::{
    Fault, Result,
    action::{PointerAction, mono_ns},
    authority::{Gesture, browser_click_focus_deadline, child_deadline},
    profile::{FRESH_BROWSER_BACKGROUNDING, FreshRenderer},
    require,
    run_reactor::{AppLiveness, HoverQualifier, Input, InputTransport, Stamp, StepWindow},
    x11,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{self, BufRead, BufReader, IoSlice, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{ffi::OsStrExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tungstenite::{Message, WebSocket, client::client_with_config, protocol::WebSocketConfig};
use x11rb::{
    connection::Connection,
    protocol::{Event, xproto::*},
};

/// Minimum room required at the owned browser readiness boundary.
pub(crate) const OWNED_READY_ROOM: Duration = Duration::from_secs(3);
const CANVAS_PAINT_WINDOW: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub run: String,
    exe: PathBuf,
    sentinel: u32,
    sentinel_pid: u32,
    sentinel_start: u64,
    endpoint: Option<Endpoint>,
    criteria: Criteria,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    port: u16,
    browser_id: String,
    target: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Criteria {
    initial: String,
    heading: String,
    link: String,
    destination: String,
    effect_heading: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preference: Option<Preference>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Preference {
    label: String,
    value: String,
    storage_key: String,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct PreferenceSample {
    name: String,
    wanted: String,
    values: BTreeMap<String, String>,
    stored: Value,
}

impl Criteria {
    fn validate(&self) -> Result<()> {
        use tungstenite::http::Uri;
        let url = |s: &str| {
            s.parse::<Uri>()
                .map_err(|_| Fault::refuse("invalid_criteria"))
        };
        let a = url(&self.initial)?;
        let b = url(&self.destination)?;
        require(
            matches!(a.scheme_str(), Some("http" | "https"))
                && a.authority().is_some()
                && a.scheme() == b.scheme()
                && a.authority() == b.authority()
                && match &self.preference {
                    None => a != b,
                    Some(p) => {
                        a == b
                            && self.heading == self.effect_heading
                            && [&p.label, &p.value, &p.storage_key]
                                .iter()
                                .all(|s| !s.trim().is_empty() && s.len() <= 128)
                            && p.storage_key.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
                            })
                    }
                }
                && [&self.heading, &self.link, &self.effect_heading]
                    .iter()
                    .all(|s| !s.trim().is_empty() && s.len() <= 512),
            "invalid_criteria",
        )
    }
}

fn field<'a>(v: &'a Value, path: &str) -> Result<&'a str> {
    v.pointer(path)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid_cdp_reply)
}

struct Timed<S> {
    stream: S,
    end: Instant,
}
impl<S: AsFd> Timed<S> {
    fn io(
        &mut self,
        flags: rustix::event::PollFlags,
        mut op: impl FnMut(&mut S) -> io::Result<usize>,
    ) -> io::Result<usize> {
        use rustix::event::{PollFd, poll};
        loop {
            let time = self
                .end
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            let mut fd = [PollFd::new(&self.stream, flags)];
            match poll(&mut fd, Some(&time.try_into().map_err(io::Error::other)?)) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => match op(&mut self.stream) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        continue;
                    }
                    result => return result,
                },
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}
impl<S: Read + AsFd> Read for Timed<S> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.io(rustix::event::PollFlags::IN, |s| s.read(b))
    }
}
impl<S: Write + AsFd> Write for Timed<S> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.io(rustix::event::PollFlags::OUT, |s| s.write(b))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

// Join the accepted TCP socket to the pinned process before speaking HTTP.
// Looking up just a listening port would allow replacement between checks.
fn owns_connection(pid: u32, start: u64, client: &TcpStream) -> Result<()> {
    require(x11::start(pid)? == start, "stale_process")?;
    let endpoint = |port| {
        format!(
            "{:08X}:{port:04X}",
            u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets())
        )
    };
    let local = endpoint(client.peer_addr()?.port());
    let peer = endpoint(client.local_addr()?.port());
    let mut table = String::new();
    fs::File::open(format!("/proc/{pid}/net/tcp"))?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut table)?;
    require(table.len() <= 1024 * 1024, "endpoint_table_limit")?;
    let inode = table
        .lines()
        .find_map(|line| {
            let mut f = line.split_ascii_whitespace().skip(1);
            (f.next()? == local && f.next()? == peer && f.next()? == "01")
                .then(|| f.nth(5))
                .flatten()
        })
        .filter(|i| *i != "0")
        .ok_or_else(|| Fault::refuse("endpoint_owner_mismatch"))?;
    let socket = PathBuf::from(format!("socket:[{inode}]"));
    require(
        fs::read_dir(format!("/proc/{pid}/fd"))?
            .flatten()
            .any(|e| fs::read_link(e.path()).ok().as_ref() == Some(&socket))
            && x11::start(pid)? == start,
        "endpoint_owner_mismatch",
    )
}

// A probe has one absolute cutoff. A busy renderer, an idle pipe and a
// declined lifecycle subscription must all leave room for the next sample.
#[derive(Default)]
struct Backoff(u8);

impl Backoff {
    fn next(&mut self) -> Duration {
        let delay = Duration::from_millis(1 << self.0);
        self.0 = (self.0 + 1).min(3);
        delay
    }

    fn wait(&mut self, end: Instant) -> bool {
        let now = Instant::now();
        let end = end.min(child_deadline(4.0, end.saturating_duration_since(now)));
        if now >= end {
            return false;
        }
        let until = end.min(now + self.next());
        crate::authority::timed("poll_wait", || {
            std::thread::sleep(until.saturating_duration_since(Instant::now()));
        });
        Instant::now() < end
    }
}

impl Timed<UnixStream> {
    // Keep each record NUL-delimited even across short vectored writes.
    fn records(&mut self, suffix: &[u8], records: &[String]) -> Result<()> {
        let mut parts = Vec::with_capacity(records.len() * 2 + usize::from(!suffix.is_empty()));
        if !suffix.is_empty() {
            parts.push(IoSlice::new(suffix));
        }
        for record in records {
            parts.extend([IoSlice::new(record.as_bytes()), IoSlice::new(b"\0")]);
        }
        let mut rest = parts.as_mut_slice();
        while !rest.is_empty() {
            let n = self
                .io(rustix::event::PollFlags::OUT, |stream| {
                    stream.write_vectored(rest)
                })
                .map_err(|error| {
                    transport_fault(
                        "cdp_send_failed",
                        if error.kind() == io::ErrorKind::TimedOut {
                            "timeout"
                        } else {
                            "io"
                        },
                    )
                })?;
            if n == 0 {
                return Err(transport_fault("cdp_send_failed", "io"));
            }
            IoSlice::advance_slices(&mut rest, n);
        }
        Ok(())
    }
}

enum Transport {
    Socket(Box<WebSocket<Timed<TcpStream>>>),
    Pipe {
        reader: BufReader<Timed<UnixStream>>,
        writer: Timed<UnixStream>,
        record: Vec<u8>,
    },
}
impl Transport {
    fn deadline(&mut self, end: Instant) {
        match self {
            Self::Socket(ws) => ws.get_mut().end = end,
            Self::Pipe { reader, writer, .. } => {
                reader.get_mut().end = end;
                writer.end = end;
            }
        }
    }
    fn end(&self) -> Instant {
        match self {
            Self::Socket(ws) => ws.get_ref().end,
            Self::Pipe { writer, .. } => writer.end,
        }
    }
    fn live(&self) -> Result<()> {
        require(Instant::now() < self.end(), "child_deadline")
    }
    fn send(&mut self, data: String) -> Result<()> {
        match self {
            Self::Socket(ws) => ws
                .send(Message::text(data))
                .map_err(|_| Fault::refuse("cdp_send_failed")),
            Self::Pipe { writer, .. } => writer.records(&[], &[data]),
        }
    }
    fn receive(&mut self, owned: bool) -> Result<Message> {
        self.live()?;
        match self {
            Self::Socket(ws) => {
                let msg = ws.read().map_err(|error| {
                    let cause = match error {
                        tungstenite::Error::Io(error)
                            if error.kind() == io::ErrorKind::TimedOut =>
                        {
                            "timeout"
                        }
                        tungstenite::Error::ConnectionClosed
                        | tungstenite::Error::AlreadyClosed => "eof",
                        _ => "io",
                    };
                    transport_fault("cdp_read_failed", cause)
                })?;
                if matches!(msg, Message::Ping(_)) {
                    ws.flush().map_err(|_| Fault::refuse("cdp_send_failed"))?;
                }
                Ok(msg)
            }
            Self::Pipe { reader, record, .. } => Self::pipe_message(reader, record, owned)?
                .ok_or_else(|| transport_fault("cdp_read_failed", "timeout")),
        }
    }

    fn pipe_message(
        reader: &mut BufReader<Timed<UnixStream>>,
        record: &mut Vec<u8>,
        owned: bool,
    ) -> Result<Option<Message>> {
        // An idle wait can expire in the middle of a record. The next read
        // must continue the same frame, including when an RPC is now in flight.
        let limit = if owned { 16 * 1024 * 1024 } else { 256 * 1024 };
        let remaining = (limit + 1_usize).saturating_sub(record.len());
        match reader.take(remaining as u64).read_until(0, record) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => return Ok(None),
            Err(_) => return Err(transport_fault("cdp_read_failed", "io")),
        }
        if record.len() > limit {
            return Err(transport_fault("invalid_cdp_frame", "limit"));
        }
        let empty = record.is_empty();
        if record.pop() != Some(0) {
            return Err(transport_fault(
                "invalid_cdp_frame",
                if empty { "eof" } else { "truncated" },
            ));
        }
        Ok(Some(Message::text(
            String::from_utf8(std::mem::take(record))
                .map_err(|_| transport_fault("invalid_cdp_frame", "encoding"))?,
        )))
    }

    fn receive_idle(&mut self, until: Instant, owned: bool) -> Result<Option<Message>> {
        let Self::Pipe { reader, record, .. } = self else {
            return Ok(None);
        };
        let end = reader.get_ref().end;
        reader.get_mut().end = end.min(until);
        let message = Self::pipe_message(reader, record, owned);
        reader.get_mut().end = end;
        message
    }
}

fn transport_fault(code: &str, cause: &str) -> Fault {
    let mut fault = Fault::refuse(code);
    fault.detail = cause.into();
    fault
}

fn click_rpc(method: &str, params: &Value) -> &'static str {
    match method {
        "Input.dispatchMouseEvent" => match params["type"].as_str() {
            Some("mouseMoved") => "mouse_move",
            Some("mousePressed") => "mouse_press",
            Some("mouseReleased") => "mouse_release",
            _ => "mouse_event",
        },
        "Runtime.awaitPromise" => "wait",
        "Runtime.callFunctionOn" => "call",
        "Runtime.evaluate" => "eval",
        "Runtime.releaseObjectGroup" => "group",
        "DOM.getNodeForLocation" => "hit",
        "DOM.resolveNode" => "node",
        "DOMSnapshot.captureSnapshot" => "dom",
        "Accessibility.getFullAXTree" => "ax",
        "Page.getFrameTree" => "frames",
        "Page.getNavigationHistory" => "history",
        "Page.getLayoutMetrics" => "layout",
        "Page.createIsolatedWorld" => "world",
        "Page.enable" => "page_enable",
        "DOM.enable" => "dom_enable",
        "Accessibility.enable" => "ax_enable",
        "Runtime.enable" => "runtime_on",
        "Page.setLifecycleEventsEnabled" => "lifecycle",
        "Emulation.setFocusEmulationEnabled" => "focus",
        "Target.getTargets" => "targets",
        "Target.getTargetInfo" => "target",
        "Target.attachToTarget" => "attach",
        "Target.detachFromTarget" => "detach",
        "Browser.getWindowForTarget" => "window",
        "Browser.getWindowBounds" => "bounds",
        "Browser.getBrowserCommandLine" => "argv",
        "Target.getBrowserContexts" => "contexts",
        _ => "other",
    }
}

pub(crate) fn click_fault(phase: &str, mut fault: Fault) -> Fault {
    if let Some(rpc) = fault.detail.strip_prefix("rpc_") {
        fault.detail = format!("{}_{phase}_{rpc}", fault.code);
    } else if !fault.detail.starts_with(&format!("{}_", fault.code)) {
        fault.detail = format!("{}_{phase}", fault.code);
    }
    if fault.detail.len() > 64
        && let Some((reason, timing)) = fault.detail.rsplit_once("_t")
        && let Some((elapsed, budget)) = timing.split_once("_b")
        && [elapsed, budget]
            .into_iter()
            .all(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
    {
        fault.detail = reason.into();
    }
    fault
}
const MAX_OWNED_TABS: usize = 16;

struct OwnedTab {
    id: String,
    selected: bool,
}

struct OwnedTabs {
    context: String,
    window: i64,
    targets: Vec<OwnedTab>,
    births: Vec<(String, Option<String>)>,
    creating: bool,
    created: HashSet<String>,
}

impl OwnedTabs {
    fn new(context: &str, window: i64, root: &str) -> Self {
        Self {
            context: context.into(),
            window,
            targets: vec![OwnedTab {
                id: root.into(),
                selected: true,
            }],
            births: Vec::new(),
            creating: false,
            created: HashSet::new(),
        }
    }

    fn event(&mut self, method: &str, params: &Value) {
        match method {
            "Target.targetCreated" => {
                let info = &params["targetInfo"];
                let opener = info["openerId"].as_str();
                if self.in_context(info)
                    && self.births.len() < 4 * MAX_OWNED_TABS
                    && opener.map_or(
                        self.creating
                            || info["targetId"]
                                .as_str()
                                .is_some_and(|id| self.created.contains(id)),
                        |opener| {
                            self.contains(opener) || self.births.iter().any(|(id, _)| id == opener)
                        },
                    )
                    && let Some(id) = info["targetId"].as_str().filter(|id| !id.is_empty())
                    && !self.contains(id)
                    && !self.births.iter().any(|(old, _)| old == id)
                {
                    self.births.push((id.into(), opener.map(str::to_owned)));
                }
            }
            "Target.targetDestroyed" => {
                if let Some(id) = params["targetId"].as_str() {
                    self.remove(id);
                }
            }
            _ => {}
        }
    }

    fn in_context(&self, info: &Value) -> bool {
        info["type"] == "page"
            && info["browserContextId"] == self.context
            && info.get("subtype").is_none()
    }

    fn contains(&self, id: &str) -> bool {
        self.targets.iter().any(|tab| tab.id == id)
    }

    fn remove(&mut self, id: &str) {
        self.targets.retain(|tab| tab.id != id);
        self.births.retain(|(target, _)| target != id);
        self.created.remove(id);
    }

    fn finish_create(&mut self, created: Option<&str>) {
        self.creating = false;
        if let Some(id) = created {
            self.created.insert(id.to_owned());
        }
        let mut openers: HashSet<_> = self.targets.iter().map(|tab| tab.id.clone()).collect();
        // Birth events arrive after their opener was recorded. Dropping an
        // unproved root also discards its descendants from the pending list.
        self.births.retain(|(target, opener)| {
            let keep = opener.as_ref().map_or_else(
                || self.created.contains(target),
                |opener| openers.contains(opener),
            );
            if keep {
                openers.insert(target.clone());
            }
            keep
        });
    }

    fn candidates(&self) -> Vec<String> {
        self.targets
            .iter()
            .map(|tab| tab.id.clone())
            .chain(self.births.iter().map(|(id, _)| id.clone()))
            .collect()
    }

    fn eligible(&self, id: &str) -> bool {
        self.contains(id)
            || self.births.iter().any(|(target, opener)| {
                target == id
                    && opener
                        .as_deref()
                        .map_or_else(|| self.created.contains(id), |opener| self.contains(opener))
            })
    }

    fn admit(&mut self, id: &str, window: i64) -> bool {
        if window != self.window {
            self.remove(id);
            return false;
        }
        if self.contains(id) {
            return true;
        }
        let Some(index) = self.births.iter().position(|(target, _)| target == id) else {
            return false;
        };
        let opener = self.births[index].1.as_deref();
        let created = opener.is_none() && self.created.contains(id);
        if self.targets.len() == MAX_OWNED_TABS
            || !(created || opener.is_some_and(|opener| self.contains(opener)))
        {
            return false;
        }
        self.births.remove(index);
        if created {
            self.created.remove(id);
        }
        // A popup can cross origins during startup. Explicit selection grants it input.
        self.targets.push(OwnedTab {
            id: id.into(),
            selected: created,
        });
        true
    }
}

// Only mutually independent reads belong to a flight. In particular no input,
// focus toggle, context creation or modal handling can cross this boundary.
#[derive(Clone, Copy)]
enum ReadQuery<'a> {
    Contexts,
    Targets,
    Window(&'a str),
    Frames,
    History,
    Metrics,
    Hit([i64; 2]),
    Ax(i64),
}

impl ReadQuery<'_> {
    fn page_bound(self) -> bool {
        !matches!(self, Self::Contexts | Self::Targets | Self::Window(_))
    }

    fn session(self, page: &str) -> Option<&str> {
        self.page_bound().then_some(page)
    }

    fn command(self) -> (&'static str, Value) {
        match self {
            Self::Contexts => ("Target.getBrowserContexts", json!({})),
            Self::Targets => ("Target.getTargets", json!({})),
            Self::Window(id) => ("Browser.getWindowForTarget", json!({"targetId":id})),
            Self::Frames => ("Page.getFrameTree", json!({})),
            Self::History => ("Page.getNavigationHistory", json!({})),
            Self::Metrics => ("Page.getLayoutMetrics", json!({})),
            Self::Hit([x, y]) => ("DOM.getNodeForLocation", json!({"x":x, "y":y})),
            Self::Ax(id) => (
                "Accessibility.getPartialAXTree",
                json!({"backendNodeId":id, "fetchRelatives":true}),
            ),
        }
    }

    fn record(self, page: &str, id: u64) -> String {
        let (method, params) = self.command();
        let mut request = json!({"id":id, "method":method, "params":params});
        if let Some(session) = self.session(page) {
            request["sessionId"] = json!(session);
        }
        request.to_string()
    }
}

struct Port {
    transport: Transport,
    valid: bool,
    seq: u64,
    session: Option<String>,
    root_frame: Option<String>,
    generation: u64,
    owned: bool,
    tabs: Option<OwnedTabs>,
    dialog_serial: u64,
    dialog: Option<JavaScriptDialog>,
    download_triggered: bool,
    owned_world: Option<OwnedWorld>,
    world_revision: u64,
    // The `(world_revision, context)` on which a positive paint barrier was
    // witnessed. Clearing the barrier does not prove the pixels painted.
    paint_barrier_world: Option<(u64, i64)>,
    canvas_paint_world: Option<((u64, i64), CanvasPaint)>,
    // Replies can outlive a modal interruption or a detached batch. Only
    // the exact outstanding ID and its flattened session can be consumed.
    interrupted: HashMap<u64, Option<String>>,
    lifecycle: Option<LifecycleWatch>,
    click_trace: bool,
    click_diagnostic: Option<ClickDiagnostic>,
    gpu_pending: Option<u64>,
    gpu_suffix: Vec<u8>,
    #[cfg(test)]
    gpu_probe_write_fault: Option<io::Result<usize>>,
    lifecycle_retry: Backoff,
    // Lab can time both ACKs without a proxy or a second pipe reader. Keep
    // payloads, field contents and renderer object IDs out of the trace.
    #[cfg(test)]
    trace: Option<Vec<Value>>,
    #[cfg(test)]
    projection_trace: Option<Vec<Value>>,
}

struct ClickDiagnostic {
    entry: Instant,
    phases: Value,
    route: Option<&'static str>,
    request_gpu: bool,
    gpu_id: Option<u64>,
    gpu: Value,
}

enum InterruptedReply {
    Command,
    Gpu,
}

impl ClickDiagnostic {
    fn new(entry: Instant, child: Option<Instant>) -> Self {
        Self {
            entry,
            phases: json!({
                "child_cutoff_ms": child.map(|end| Self::offset(entry, end)),
                "initial_cutoff_ms": null, "document_ms": null, "projection_ms": null,
                "surface_ms": null, "hover_ms": null, "arm_ms": null, "native_start_ms": null,
                "native_end_ms": null, "quiet_start_ms": null, "quiet_end_ms": null,
                "move_ms": null, "move_budget_ms": null, "move_elapsed_ms": null,
                "move_ack": null, "stability_ms": null,
            }),
            route: None,
            request_gpu: true,
            gpu_id: None,
            gpu: Value::Null,
        }
    }

    fn offset(start: Instant, end: Instant) -> u64 {
        end.saturating_duration_since(start).as_millis().min(60_000) as u64
    }

    fn mark(&mut self, name: &'static str, at: Instant) {
        self.phases[name] = json!(Self::offset(self.entry, at));
    }

    fn gpu(reply: &Value) -> Value {
        let gpu = &reply["result"]["gpu"];
        if !gpu.is_object() {
            return Value::Null;
        }
        let feature = |name| match gpu["featureStatus"][name].as_str() {
            value @ Some(
                "enabled"
                | "enabled_on"
                | "enabled_force"
                | "enabled_readback"
                | "disabled_software"
                | "disabled_off"
                | "unavailable_software"
                | "unavailable_off"
                | "disabled"
                | "unavailable",
            ) => value,
            Some(_) => Some("other"),
            None => None,
        };
        let compositor = feature("gpu_compositing");
        let software = match compositor {
            Some("enabled" | "enabled_on" | "enabled_force" | "enabled_readback") => Some(false),
            Some("disabled_software" | "unavailable_software") => Some(true),
            _ => None,
        };
        let swiftshader = gpu["auxAttributes"]["glRenderer"]
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= 512)
            .map(|value| value.to_ascii_lowercase().contains("swiftshader"));
        json!({
            "compositing": compositor, "raster": feature("rasterization"),
            "workarounds": gpu["driverBugWorkarounds"].as_array().map(|list| list.len().min(256)),
            "software": software, "swiftshader": swiftshader,
        })
    }
}

enum LifecycleWatch {
    Startup {
        target: Option<(String, String)>,
        url: String,
        title: Option<String>,
        pending: bool,
    },
    Navigation {
        session: String,
        frame: String,
        old_loader: String,
        wake: NavigationWake,
        committed: Option<String>,
        pending: bool,
        phase: u8,
        chain: Option<ClientChain>,
    },
}

enum NavigationWake {
    ExactUrl(Option<String>),
    ReplyLoader,
}

// A tab URL navigation can continue in the same root frame through a client
// redirect. Chrome announces each hop as a requested navigation of the
// committed document, then starts it under a new loader. Only that ordered
// succession joins a later document to the issued navigation.
const CLIENT_CHAIN_FACTS: usize = 64;
const CLIENT_REDIRECT_HOPS: usize = 4;
const CLIENT_REDIRECT_REASONS: [&str; 3] =
    ["metaTagRefresh", "httpHeaderRefresh", "scriptInitiated"];

#[derive(Clone, Debug, PartialEq)]
enum RootFact {
    Started {
        loader: String,
        url: String,
        document: bool,
    },
    Scheduled {
        due: Instant,
    },
    Cleared,
    Requested {
        url: String,
        redirect: bool,
    },
    Committed {
        loader: String,
        allowed: bool,
    },
    Loaded {
        loader: String,
    },
    Lost,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct ClientChain {
    facts: Vec<RootFact>,
    require_load: bool,
}

#[derive(Debug, Default, PartialEq)]
struct ChainView {
    loaders: Vec<String>,
    head: Option<String>,
    open: bool,
    due: Option<Instant>,
    loaded: bool,
    lost: bool,
}

impl ClientChain {
    fn new(require_load: bool) -> Self {
        Self {
            facts: Vec::new(),
            require_load,
        }
    }

    fn record(&mut self, fact: RootFact) {
        if self.facts.len() + 1 < CLIENT_CHAIN_FACTS {
            self.facts.push(fact);
        } else if self.facts.last() != Some(&RootFact::Lost) {
            // An unbounded event stream cannot be attributed. Keep the loss.
            self.facts.push(RootFact::Lost);
        }
    }

    fn event(&mut self, frame: &str, event: &Value) {
        let params = &event["params"];
        let root = |id: &Value| id == frame;
        let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
        match event["method"].as_str() {
            Some("Page.frameStartedNavigating") if root(&params["frameId"]) => {
                self.record(RootFact::Started {
                    loader: text(&params["loaderId"]),
                    url: text(&params["url"]),
                    document: params["navigationType"] == "differentDocument",
                });
            }
            Some("Page.frameScheduledNavigation") if root(&params["frameId"]) => {
                let delay = params["delay"].as_f64().filter(|delay| delay.is_finite());
                match delay {
                    Some(delay) => self.record(RootFact::Scheduled {
                        due: Instant::now() + Duration::from_secs_f64(delay.clamp(0.0, 86_400.0)),
                    }),
                    None => self.record(RootFact::Lost),
                }
            }
            Some("Page.frameClearedScheduledNavigation") if root(&params["frameId"]) => {
                self.record(RootFact::Cleared);
            }
            Some("Page.frameRequestedNavigation") if root(&params["frameId"]) => {
                let reason = params["reason"].as_str().unwrap_or_default();
                self.record(RootFact::Requested {
                    url: text(&params["url"]),
                    redirect: CLIENT_REDIRECT_REASONS.contains(&reason)
                        && params["disposition"] == "currentTab",
                });
            }
            Some("Page.frameNavigated")
                if params["frame"].get("parentId").is_none() && root(&params["frame"]["id"]) =>
            {
                let committed = &params["frame"];
                let url = format!(
                    "{}{}",
                    committed["url"].as_str().unwrap_or_default(),
                    committed["urlFragment"].as_str().unwrap_or_default()
                );
                self.record(RootFact::Committed {
                    loader: text(&committed["loaderId"]),
                    allowed: committed.get("unreachableUrl").is_none() && http_navigation_url(&url),
                });
            }
            Some("Page.lifecycleEvent") if root(&params["frameId"]) && params["name"] == "load" => {
                self.record(RootFact::Loaded {
                    loader: text(&params["loaderId"]),
                });
            }
            Some("Page.frameDetached") if root(&params["frameId"]) => self.record(RootFact::Lost),
            _ => {}
        }
    }

    // Replay the recorded root facts from the issued navigation. Anything the
    // chain cannot attribute ends it: a matching final URL alone never joins.
    fn view(&self, reply: &str) -> ChainView {
        let mut view = ChainView {
            loaders: vec![reply.to_owned()],
            ..ChainView::default()
        };
        let mut expect = Some(reply.to_owned());
        let mut requested: Option<String> = None;
        for fact in &self.facts {
            let attached = view.head.is_some() && expect.is_none();
            match fact {
                RootFact::Started { loader, .. } if view.head.is_none() && loader == reply => {}
                RootFact::Started {
                    loader,
                    url,
                    document,
                } if attached
                    && *document
                    && !loader.is_empty()
                    && requested.as_deref() == Some(url.as_str())
                    && !view.loaders.contains(loader)
                    && view.loaders.len() <= CLIENT_REDIRECT_HOPS =>
                {
                    view.loaders.push(loader.clone());
                    expect = Some(loader.clone());
                    requested = None;
                }
                RootFact::Scheduled { due } if attached => view.due = Some(*due),
                RootFact::Cleared => view.due = None,
                RootFact::Requested { url, redirect }
                    if attached && requested.is_none() && *redirect && http_navigation_url(url) =>
                {
                    requested = Some(url.clone());
                }
                RootFact::Committed { loader, allowed }
                    if *allowed && expect.as_deref() == Some(loader.as_str()) =>
                {
                    view.head = expect.take();
                    view.due = None;
                    view.loaded = false;
                }
                RootFact::Loaded { loader } => {
                    if view.head.as_deref() == Some(loader.as_str()) && expect.is_none() {
                        view.loaded = true;
                    }
                }
                _ => {
                    view.lost = true;
                    break;
                }
            }
        }
        view.open = expect.is_some() || requested.is_some();
        view
    }

    fn attributes(&self, reply: &str, loader: &str) -> bool {
        let view = self.view(reply);
        !view.lost && view.loaders.iter().any(|known| known == loader)
    }

    // The settled document is the attributed head once no successor is
    // pending inside the original deadline.
    fn settled_head(&self, reply: &str, end: Instant) -> Option<String> {
        let view = self.view(reply);
        (!view.lost
            && !view.open
            && view.due.is_none_or(|due| due >= end)
            && (view.loaded || !self.require_load))
            .then_some(view.head)
            .flatten()
    }
}

impl LifecycleWatch {
    fn startup(url: &str, title: Option<&str>) -> Self {
        Self::Startup {
            target: None,
            url: url.into(),
            title: title.map(str::to_owned),
            pending: false,
        }
    }

    fn navigation(session: &str, frame: &str, old_loader: &str, wake: NavigationWake) -> Self {
        let chain = matches!(wake, NavigationWake::ReplyLoader).then(|| ClientChain::new(false));
        Self::Navigation {
            session: session.into(),
            frame: frame.into(),
            old_loader: old_loader.into(),
            wake,
            committed: None,
            pending: false,
            phase: 0,
            chain,
        }
    }

    fn require_load(mut self, require: bool) -> Self {
        if let Self::Navigation {
            chain: Some(chain), ..
        } = &mut self
        {
            chain.require_load = require;
        }
        self
    }

    // Without a client chain, only the reply loader can settle.
    fn settled_head(&self, reply: &str, end: Instant) -> Option<String> {
        match self {
            Self::Navigation {
                chain: Some(chain), ..
            } => chain.settled_head(reply, end),
            _ => Some(reply.to_owned()),
        }
    }

    fn pin_startup(&mut self, id: &str, context: &str) {
        if let Self::Startup { target, .. } = self
            && target.is_none()
        {
            *target = Some((id.into(), context.into()));
        }
    }

    fn event(&mut self, event: &Value) {
        if let Self::Navigation {
            session,
            frame,
            chain: Some(chain),
            ..
        } = self
            && event["sessionId"] == session.as_str()
        {
            chain.event(frame, event);
        }
        let params = &event["params"];
        match self {
            Self::Startup {
                target: Some((id, context)),
                url,
                title,
                pending,
            } if event.get("sessionId").is_none() => {
                let info = &params["targetInfo"];
                match event["method"].as_str() {
                    Some("Target.targetInfoChanged") if info["targetId"] == id.as_str() => {
                        *pending = info["browserContextId"] == context.as_str()
                            && info["type"] == "page"
                            && info.get("subtype").is_none()
                            && info["url"] == url.as_str()
                            && title.as_ref().is_none_or(|title| info["title"] == *title);
                    }
                    Some("Target.targetDestroyed") if params["targetId"] == id.as_str() => {
                        *pending = false;
                    }
                    _ => {}
                }
            }
            Self::Navigation {
                session,
                frame,
                old_loader,
                wake,
                committed,
                pending,
                phase,
                ..
            } if event["sessionId"] == session.as_str() => match event["method"].as_str() {
                Some("Page.frameNavigated") if params["frame"].get("parentId").is_none() => {
                    let root = &params["frame"];
                    *committed = root["loaderId"]
                        .as_str()
                        .filter(|loader| {
                            !loader.is_empty()
                                && *loader != old_loader
                                && root["id"] == frame.as_str()
                                && root["url"].as_str().is_some_and(|base| {
                                    let fragment = root["urlFragment"].as_str().unwrap_or("");
                                    match wake {
                                        NavigationWake::ExactUrl(Some(url)) => {
                                            url.strip_prefix(base) == Some(fragment)
                                        }
                                        // A script has no issued destination URL.
                                        // Its root commit only wakes the successor probe.
                                        NavigationWake::ExactUrl(None) => !base.is_empty(),
                                        // An error page commits the failed URL as unreachable.
                                        NavigationWake::ReplyLoader => {
                                            root.get("unreachableUrl").is_none()
                                                && http_navigation_url(&format!("{base}{fragment}"))
                                        }
                                    }
                                })
                        })
                        .map(str::to_owned);
                    *pending = committed.is_some();
                    *phase = 0;
                }
                Some("Page.lifecycleEvent")
                    if params["frameId"] == frame.as_str()
                        && committed
                            .as_deref()
                            .is_some_and(|id| params["loaderId"] == id) =>
                {
                    let next = match params["name"].as_str() {
                        Some("DOMContentLoaded") => 1,
                        Some("load") => 2,
                        _ => 0,
                    };
                    if next > *phase {
                        *phase = next;
                        *pending = true;
                    }
                }
                Some("Page.frameDetached" | "Page.navigatedWithinDocument")
                    if params["frameId"] == frame.as_str() =>
                {
                    *committed = None;
                    *pending = false;
                }
                _ => {}
            },
            Self::Navigation {
                session,
                committed,
                pending,
                chain,
                ..
            } if event.get("sessionId").is_none()
                && event["method"] == "Target.detachedFromTarget"
                && params["sessionId"] == session.as_str() =>
            {
                session.clear();
                *committed = None;
                *pending = false;
                if let Some(chain) = chain {
                    chain.record(RootFact::Lost);
                }
            }
            _ => {}
        }
    }

    fn take(&mut self, loader: Option<&str>) -> bool {
        match self {
            Self::Startup { pending, .. } => std::mem::take(pending),
            Self::Navigation {
                wake,
                committed,
                pending,
                chain,
                ..
            } => {
                // A tab URL can commit at a different URL. Accept its wake
                // only after Page.navigate supplies the matching loader, or
                // for a successor that the client chain joins to it.
                (!matches!(wake, NavigationWake::ReplyLoader) || loader.is_some())
                    && std::mem::take(pending)
                    && loader.is_none_or(|id| {
                        committed.as_deref().is_some_and(|committed| {
                            committed == id
                                || chain
                                    .as_ref()
                                    .is_some_and(|chain| chain.attributes(id, committed))
                        })
                    })
            }
        }
    }
}

struct OwnedWorld {
    session: String,
    target: String,
    root: Document,
    context: i64,
    observed: Option<(String, u64)>,
    first_paint_seen: bool,
}

enum CanvasPaint {
    Unseen,
    Watching(Arc<CanvasWatch>),
    Settled,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CanvasFrame {
    Pending,
    Painted,
    Unpainted,
}

struct CanvasWatch {
    until: Instant,
    frame: Mutex<CanvasFrame>,
}

struct CanvasRegion {
    bounds: [usize; 4],
    background: [u8; 3],
}

#[derive(Default)]
pub(crate) struct PaintReadiness {
    pub(crate) document_pending: bool,
    canvas: Option<(Arc<CanvasWatch>, Vec<CanvasRegion>)>,
}

impl PaintReadiness {
    pub(crate) fn canvas_pending(&self, rgb: &[u8], width: u16) -> bool {
        let Some((watch, regions)) = &self.canvas else {
            return false;
        };
        let stride = usize::from(width) * 3;
        if regions.iter().any(|region| {
            let [x, y, w, h] = region.bounds;
            x + w > usize::from(width) || (y + h) * stride > rgb.len()
        }) {
            return false;
        }
        // Verify the visible frame, including when script has drawn into the
        // backing store and the compositor has yet to publish those pixels.
        let blank = regions.iter().any(|region| {
            let [x, y, w, h] = region.bounds;
            (y..y + h).all(|row| {
                let start = row * stride + x * 3;
                rgb[start..start + w * 3]
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .all(|pixel| *pixel == region.background)
            })
        });
        let frame = if !blank {
            CanvasFrame::Painted
        } else if Instant::now() >= watch.until {
            CanvasFrame::Unpainted
        } else {
            CanvasFrame::Pending
        };
        *watch.frame.lock().unwrap() = frame;
        frame == CanvasFrame::Pending
    }
}

const DIALOG_IDENTITY_UNRESOLVED: &str = "js_dialog_identity_unresolved";

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct JavaScriptDialog {
    serial: u64,
    generation: u64,
    frame: Option<String>,
    kind: String,
    url: String,
    default_prompt: Option<String>,
}

impl JavaScriptDialog {
    fn frame(&self) -> Result<&str> {
        self.frame
            .as_deref()
            .ok_or_else(|| Fault::refuse(DIALOG_IDENTITY_UNRESOLVED))
    }

    pub(crate) fn target(&self, frame: &str) -> String {
        crate::frame::digest(format!("{frame}:dialog:{}", self.serial).as_bytes())
    }

    pub(crate) fn kind(&self) -> &str {
        &self.kind
    }
}
impl Port {
    fn attach(r: &Registration, w: &x11::Witness, end: Instant) -> Result<Self> {
        let endpoint = r
            .endpoint
            .as_ref()
            .ok_or_else(|| Fault::refuse("missing_endpoint"))?;
        require(
            endpoint.target.len() == 32 && endpoint.target.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid_registration",
        )?;
        let mut p = Self::socket(endpoint.port, &endpoint.browser_id, w, end)?;
        let (_, pages) = p.pages(None)?;
        require(
            pages.iter().any(|v| v["targetId"] == endpoint.target),
            "foreign_target",
        )?;
        p.bind_target(&endpoint.target, false)?;
        p.call("Accessibility.enable", json!({}))?;
        Ok(p)
    }
    // Each admitted page belongs to the same logical browser window.
    fn pages(&mut self, context: Option<&str>) -> Result<(Value, Vec<Value>)> {
        let list = self.read_query(ReadQuery::Targets)?;
        let rows = list["targetInfos"]
            .as_array()
            .ok_or_else(|| Fault::refuse("invalid_target_list"))?;
        require(rows.len() <= 16, "target_limit")?;
        let mut window = Value::Null;
        let mut pages = Vec::new();
        for row in rows.iter().filter(|v| v["type"] == "page") {
            let next = self.read_query(ReadQuery::Window(field(row, "/targetId")?))?;
            require(next["windowId"].is_i64(), "missing_window")?;
            require(
                window.is_null() || window["windowId"] == next["windowId"],
                "ambiguous_window",
            )?;
            require(
                context.is_none_or(|id| row["browserContextId"] == id),
                "window_profile_unproved",
            )?;
            window = next;
            pages.push(row.clone());
        }
        Ok((window, pages))
    }

    fn new(transport: Transport) -> Self {
        Self {
            transport,
            valid: true,
            seq: 0,
            session: None,
            root_frame: None,
            generation: 0,
            owned: false,
            tabs: None,
            dialog_serial: 0,
            dialog: None,
            download_triggered: false,
            owned_world: None,
            world_revision: 0,
            paint_barrier_world: None,
            canvas_paint_world: None,
            interrupted: HashMap::new(),
            lifecycle: None,
            click_trace: false,
            click_diagnostic: None,
            gpu_pending: None,
            gpu_suffix: Vec::new(),
            #[cfg(test)]
            gpu_probe_write_fault: None,
            lifecycle_retry: Backoff::default(),
            #[cfg(test)]
            trace: None,
            #[cfg(test)]
            projection_trace: None,
        }
    }
    fn socket(port: u16, browser_id: &str, w: &x11::Witness, end: Instant) -> Result<Self> {
        require(
            port != 0
                && browser_id.len() == 36
                && browser_id.bytes().enumerate().all(|(i, c)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        c == b'-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                }),
            "invalid_registration",
        )?;
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let stream =
            TcpStream::connect_timeout(&addr.into(), end.saturating_duration_since(Instant::now()))
                .map_err(|_| Fault::refuse("endpoint_unavailable"))?;
        // Chrome may still be returning from accept(). No protocol bytes have been sent.
        let until = end.min(Instant::now() + Duration::from_millis(250));
        loop {
            match owns_connection(w.pid, w.start_time, &stream) {
                Err(e) if e.code == "endpoint_owner_mismatch" && Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                other => {
                    other?;
                    break;
                }
            }
        }
        stream.set_nonblocking(true)?;
        let url = format!("ws://{addr}/devtools/browser/{browser_id}");
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(256 * 1024))
            .max_frame_size(Some(256 * 1024));
        let (ws, _) = client_with_config(url, Timed { stream, end }, Some(cfg))
            .map_err(|_| Fault::refuse("endpoint_handshake_failed"))?;
        Ok(Self::new(Transport::Socket(Box::new(ws))))
    }
    fn attach_page(&mut self, target: &str) -> Result<String> {
        let reply = self.rpc(
            "Target.attachToTarget",
            json!({"targetId":target,"flatten":true}),
            false,
        )?;
        Ok(field(&reply, "/sessionId")?.to_owned())
    }

    fn detach_page(&mut self, session: &str) -> Result<()> {
        self.rpc(
            "Target.detachFromTarget",
            json!({"sessionId":session}),
            false,
        )
        .map(|_| ())
        // Even a pre-send deadline leaves the attachment outstanding.
        .inspect_err(|_| self.valid = false)
    }

    fn bind_target(&mut self, target: &str, root_only: bool) -> Result<()> {
        self.dialog = None;
        self.clear_owned_world();
        self.session = Some(self.attach_page(target)?);
        let res = self.call("Target.getTargetInfo", json!({}))?;
        require(
            res["targetInfo"]["type"] == "page" && res["targetInfo"]["targetId"] == target,
            "foreign_target",
        )?;
        if root_only {
            self.root_frame = Some(self.root_document(false)?.frame);
        }
        self.call("Page.enable", json!({}))?;
        Ok(())
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.rpc(method, params, true)
    }

    fn read_query(&mut self, query: ReadQuery<'_>) -> Result<Value> {
        let (method, params) = query.command();
        self.rpc(method, params, query.page_bound())
    }

    fn full_ax_tree(&mut self, frame: Option<&str>) -> Result<Value> {
        let params = frame.map_or_else(|| json!({}), |id| json!({"frameId":id}));
        self.call("Accessibility.getFullAXTree", params)
    }

    fn dom_snapshot(&mut self) -> Result<Value> {
        self.call(
            "DOMSnapshot.captureSnapshot",
            json!({"computedStyles":["display","visibility","opacity"]}),
        )
    }

    fn resolve_node(&mut self, backend: i64, world: i64, group: &str) -> Result<Value> {
        self.call(
            "DOM.resolveNode",
            json!({"backendNodeId":backend,"executionContextId":world,"objectGroup":group}),
        )
    }

    fn release_objects(&mut self, group: &str) -> Result<Value> {
        self.call("Runtime.releaseObjectGroup", json!({"objectGroup":group}))
    }

    fn evaluate_in(&mut self, world: i64, expression: &str) -> Result<Value> {
        self.call(
            "Runtime.evaluate",
            json!({"contextId":world,"expression":expression,"returnByValue":true}),
        )
    }

    fn clear_owned_world(&mut self) {
        self.owned_world = None;
        self.paint_barrier_world = None;
        self.canvas_paint_world = None;
        self.world_revision += 1;
    }

    // The setup is reusable only on this live attachment. Document trees,
    // visibility, fields and pixels are still read by their normal brackets.
    fn owned_world(&mut self, target: &str, root: &Document, single_frame: bool) -> Result<i64> {
        let session = self
            .session
            .as_deref()
            .ok_or_else(|| Fault::refuse("stale_target"))?;
        if single_frame
            && let Some(world) = &self.owned_world
            && world.session == session
            && world.target == target
            && world.root == *root
        {
            return Ok(world.context);
        }
        let session = session.to_owned();
        self.paint_barrier_world = None;
        self.canvas_paint_world = None;
        self.owned_world = None;
        let revision = self.world_revision;
        let context = self.call(
            "Page.createIsolatedWorld",
            json!({"frameId":root.frame,"worldName":"Standpoint owned document"}),
        )?["executionContextId"]
            .as_i64()
            .filter(|id| *id > 0)
            .ok_or_else(invalid_cdp_reply)?;
        require(self.generation == root.generation, "rotated_document")?;
        if single_frame && self.world_revision == revision {
            self.owned_world = Some(OwnedWorld {
                session,
                target: target.to_owned(),
                root: root.clone(),
                context,
                observed: None,
                first_paint_seen: false,
            });
        }
        Ok(context)
    }

    fn click_params([x, y]: [i64; 2]) -> [Value; 2] {
        ["mousePressed", "mouseReleased"]
            .map(|kind| json!({"type":kind,"x":x,"y":y,"button":"left","clickCount":1}))
    }

    fn hover_move_params([x, y]: [i64; 2]) -> Value {
        json!({"type":"mouseMoved","x":x,"y":y,"buttons":0})
    }

    fn dispatch_click(&mut self, point: [i64; 2], attempted: &mut bool) -> Result<()> {
        let before = self.seq;
        let result = (|| {
            for (phase, params) in ["press", "release"]
                .into_iter()
                .zip(Self::click_params(point))
            {
                self.call("Input.dispatchMouseEvent", params)
                    .map_err(|fault| click_fault(phase, fault))?;
            }
            Ok(())
        })();
        *attempted = self.seq != before;
        result
    }

    fn dispatch_key(&mut self, key: &EditorKey, attempted: &mut bool) -> Result<()> {
        let enter = key.key == "Enter";
        for kind in [if enter { "keyDown" } else { "rawKeyDown" }, "keyUp"] {
            let mut event = json!({"type":kind,"key":key.key,"code":key.code,
                                  "windowsVirtualKeyCode":key.virtual_key,"modifiers":key.modifiers});
            if enter && kind == "keyDown" {
                event["text"] = json!("\r");
                event["unmodifiedText"] = json!("\r");
            }
            self.input_rpc("Input.dispatchKeyEvent", event, true, attempted)?;
        }
        Ok(())
    }

    fn rpc(&mut self, method: &str, params: Value, target: bool) -> Result<Value> {
        let session = self.session.clone().filter(|_| target);
        self.session_rpc(method, params, session.as_deref())
    }

    fn input_rpc(
        &mut self,
        method: &str,
        params: Value,
        target: bool,
        attempted: &mut bool,
    ) -> Result<Value> {
        let before = self.seq;
        let reply = self.rpc(method, params, target);
        *attempted |= self.seq != before;
        reply
    }

    fn trace_rpc(&self, rpc: &'static str) -> impl Fn(Fault, bool) -> Fault + use<> {
        let timing = self.click_trace.then(|| {
            let started = Instant::now();
            (
                started,
                self.transport.end().saturating_duration_since(started),
            )
        });
        move |mut fault: Fault, blocked: bool| {
            if let Some((started, budget)) = timing {
                let edge = match (fault.code.as_str(), fault.detail.as_str()) {
                    ("cdp_send_failed", "timeout") => "send_timeout",
                    ("cdp_send_failed", _) => "send_io",
                    ("cdp_read_failed", "timeout") => "ack_timeout",
                    ("cdp_read_failed", "eof") => "ack_eof",
                    ("cdp_read_failed", _) => "ack_io",
                    ("invalid_cdp_frame", "eof") => "ack_eof",
                    ("invalid_cdp_frame", "truncated") => "ack_truncated",
                    ("invalid_cdp_frame" | "unexpected_cdp_frame", _) => "ack_frame",
                    ("child_deadline", _) => "ack_deadline",
                    ("foreign_or_failed_reply", "rejected") => "ack_rejected",
                    ("foreign_or_failed_reply", _) => "ack_foreign",
                    ("attachment_lost" | "stale_target" | "rotated_document", _) => "ack_detached",
                    _ => "ack_fault",
                };
                let (elapsed, budget) = if blocked && fault.code == "child_deadline" {
                    (0, 0)
                } else {
                    (
                        started.elapsed().as_millis().min(9999),
                        budget.as_millis().min(9999),
                    )
                };
                fault.detail = format!("rpc_{rpc}_{edge}_t{elapsed}_b{budget}");
            }
            fault
        }
    }

    fn dialog_fence(&self) -> Option<&'static str> {
        self.dialog.as_ref().map(|dialog| {
            if dialog.frame.is_some() {
                "js_dialog_open"
            } else {
                DIALOG_IDENTITY_UNRESOLVED
            }
        })
    }

    fn require_clear_dialog(&self) -> Result<()> {
        self.dialog_fence()
            .map_or(Ok(()), |code| Err(Fault::refuse(code)))
    }

    fn session_rpc(&mut self, method: &str, params: Value, session: Option<&str>) -> Result<Value> {
        let trace_fault = self.trace_rpc(click_rpc(method, &params));
        (|| {
            require(self.valid, "attachment_lost")?;
            self.transport.live()?;
            if method == "Page.handleJavaScriptDialog" {
                self.dialog
                    .as_ref()
                    .filter(|_| session.is_some() && session == self.session.as_deref())
                    .ok_or_else(|| Fault::refuse("stale_browser_target"))?
                    .frame()?;
            } else if session.is_some() {
                self.require_clear_dialog()?;
            }
            Ok(())
        })()
        .map_err(|fault| trace_fault(fault, true))?;
        self.valid = false;
        #[cfg(test)]
        let start = self.trace.as_ref().map(Vec::len);
        let result = self.exchange(method, params, session);
        #[cfg(test)]
        if let (Some(trace), Some(index)) = (&mut self.trace, start) {
            trace[index]["end"] = json!(mono_ns());
        }
        result.map_err(|mut fault| {
            if !self.click_trace
                && matches!(
                    fault.code.as_str(),
                    "cdp_send_failed" | "cdp_read_failed" | "invalid_cdp_frame"
                )
            {
                fault.detail = format!("{method}: {}", fault.code);
            }
            trace_fault(fault, false)
        })
    }

    fn dialog_event(&mut self, event: &str, res: &Value) -> Result<Option<JavaScriptDialog>> {
        let params = &res["params"];
        if !self.owned
            || self.session.is_none()
            || res["sessionId"].as_str() != self.session.as_deref()
        {
            return Ok(None);
        }
        match event {
            "Page.javascriptDialogOpening" => {
                // A later opening cannot supply the identity of an earlier modal.
                if self.dialog_fence() == Some(DIALOG_IDENTITY_UNRESOLVED) {
                    return Ok(None);
                }
                let frame = params["frameId"].as_str().filter(|id| !id.is_empty());
                let kind = field(params, "/type")?;
                // A duplicate opening cannot replace the identity of an open modal.
                require(
                    matches!(kind, "alert" | "confirm" | "prompt" | "beforeunload")
                        && self.dialog.is_none(),
                    "invalid_cdp_reply",
                )?;
                self.dialog_serial = self
                    .dialog_serial
                    .checked_add(1)
                    .ok_or_else(|| Fault::refuse("epoch_exhausted"))?;
                let dialog = JavaScriptDialog {
                    serial: self.dialog_serial,
                    generation: self.generation,
                    frame: frame.map(str::to_owned),
                    kind: kind.to_owned(),
                    url: field(params, "/url")?.to_owned(),
                    default_prompt: if kind == "prompt" {
                        Some(
                            params["defaultPrompt"]
                                .as_str()
                                .ok_or_else(invalid_cdp_reply)?
                                .to_owned(),
                        )
                    } else {
                        None
                    },
                };
                self.dialog = Some(dialog);
                Ok(None)
            }
            "Page.javascriptDialogClosed" => {
                if self.dialog.as_ref().is_some_and(|dialog| {
                    dialog.frame.as_deref().is_some_and(|opening| {
                        params
                            .get("frameId")
                            .is_none_or(|frame| frame.as_str() == Some(opening))
                    })
                }) {
                    return Ok(self.dialog.take());
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn receive_event(&mut self, event: &str, res: &Value) -> Result<Option<JavaScriptDialog>> {
        if let Some(watch) = &mut self.lifecycle {
            watch.event(res);
        }
        if res.get("sessionId").is_none() {
            if self.owned && event == "Browser.downloadWillBegin" {
                self.download_triggered = true;
            }
            if let Some(tabs) = &mut self.tabs {
                tabs.event(event, &res["params"]);
            }
        }
        if event == "Target.detachedFromTarget" && res.get("sessionId").is_none() {
            let id = res["params"]["sessionId"].as_str();
            if id.is_none_or(|id| Some(id) == self.session.as_deref()) {
                require(self.owned && id.is_some(), "attachment_lost")?;
                self.session = None;
                self.root_frame = None;
                self.generation += 1;
                self.dialog = None;
                self.clear_owned_world();
            }
            return Ok(None);
        }
        if self.owned
            && self.session.is_some()
            && res["sessionId"].as_str() == self.session.as_deref()
        {
            match event {
                "Page.frameNavigated"
                | "Page.navigatedWithinDocument"
                | "Page.frameAttached"
                | "Page.frameDetached"
                | "Page.frameStartedLoading"
                | "Page.javascriptDialogOpening"
                | "Runtime.executionContextsCleared" => self.clear_owned_world(),
                "Runtime.executionContextDestroyed"
                    if self.owned_world.as_ref().is_none_or(|world| {
                        res["params"]["executionContextId"].as_i64() == Some(world.context)
                    }) =>
                {
                    self.clear_owned_world()
                }
                _ => {}
            }
        }
        if self.session.is_some()
            && res["sessionId"].as_str() == self.session.as_deref()
            && matches!(
                res["method"].as_str(),
                Some("Page.frameNavigated" | "Page.navigatedWithinDocument" | "Page.frameDetached")
            )
        {
            let dialog_frame = self
                .dialog
                .as_ref()
                .and_then(|dialog| dialog.frame.as_deref());
            if let Some(root) = self.root_frame.as_deref().or(dialog_frame) {
                let path = if res["method"] == "Page.frameNavigated" {
                    "/params/frame/id"
                } else {
                    "/params/frameId"
                };
                let frame = field(res, path)?;
                if frame != root && dialog_frame != Some(frame) {
                    return Ok(None);
                }
            }
            require(
                self.owned || res["method"] != "Page.frameDetached",
                "attachment_lost",
            )?;
            self.generation += 1;
            // Same-document and child events cannot retire an unidentified modal.
            let frame = &res["params"]["frame"];
            let root_navigated = event == "Page.frameNavigated"
                && frame["id"]
                    .as_str()
                    .is_some_and(|id| Some(id) == self.root_frame.as_deref())
                && frame.get("parentId").is_none()
                && frame["loaderId"].as_str().is_some_and(|id| !id.is_empty());
            if dialog_frame.is_some() || root_navigated {
                self.dialog = None;
            }
        }
        if matches!(
            event,
            "Page.javascriptDialogOpening" | "Page.javascriptDialogClosed"
        ) {
            return self.dialog_event(event, res);
        }
        Ok(None)
    }

    fn reserve_gpu_probe(&mut self) -> Option<u64> {
        let trace = self.click_diagnostic.as_mut()?;
        if std::mem::take(&mut trace.request_gpu)
            && self.gpu_pending.is_none()
            && self.owned
            && matches!(self.transport, Transport::Pipe { .. })
        {
            self.seq += 1;
            return Some(self.seq);
        }
        None
    }

    fn send_gpu_probe(&mut self, id: Option<u64>) {
        let (Some(id), Transport::Pipe { writer, .. }) = (id, &mut self.transport) else {
            return;
        };
        if Instant::now() >= writer.end {
            return;
        }
        let record = format!("{{\"id\":{id},\"method\":\"SystemInfo.getInfo\",\"params\":{{}}}}\0");
        #[cfg(test)]
        let begin = self.trace.as_ref().map(|_| mono_ns());
        #[cfg(test)]
        let outcome = self
            .gpu_probe_write_fault
            .take()
            .unwrap_or_else(|| writer.stream.write(record.as_bytes()));
        #[cfg(not(test))]
        let outcome = writer.stream.write(record.as_bytes());
        let wrote = match outcome {
            Ok(n) if n != 0 => n,
            // A probe that wrote no bytes never entered the CDP stream.
            _ => return,
        };
        #[cfg(test)]
        if let (Some(trace), Some(begin)) = (&mut self.trace, begin) {
            trace.push(
                json!({"id":id,"group":id,"method":"SystemInfo.getInfo","begin":begin,"ack":null}),
            );
        }
        self.gpu_suffix
            .extend_from_slice(&record.as_bytes()[wrote..]);
        self.gpu_pending = Some(id);
        self.click_diagnostic
            .as_mut()
            .expect("reserved GPU probe")
            .gpu_id = Some(id);
    }

    fn write_pipe_requests(&mut self, records: &[String]) -> Result<()> {
        let Transport::Pipe { writer, .. } = &mut self.transport else {
            return Err(Fault::refuse("owned_browser_required"));
        };
        writer.records(&self.gpu_suffix, records)?;
        self.gpu_suffix.clear();
        Ok(())
    }

    fn consume_interrupted(&mut self, res: &Value) -> Result<Option<InterruptedReply>> {
        let Some(id) = res["id"].as_u64() else {
            return Ok(None);
        };
        if self.gpu_pending == Some(id) {
            require(
                self.gpu_suffix.is_empty()
                    && res.get("sessionId").is_none()
                    && res.get("method").is_none()
                    && res.get("params").is_none()
                    && (valid_cdp_result(res) || valid_cdp_error(res)),
                "foreign_or_failed_reply",
            )?;
            self.gpu_pending = None;
            #[cfg(test)]
            if let Some(trace) = &mut self.trace
                && let Some(row) = trace
                    .iter_mut()
                    .rev()
                    .find(|row| row["id"] == id && row["method"] == "SystemInfo.getInfo")
            {
                row["ack"] = json!(mono_ns());
            }
            if let Some(trace) = &mut self.click_diagnostic
                && trace.gpu_id == Some(id)
            {
                trace.gpu = ClickDiagnostic::gpu(res);
            }
            return Ok(Some(InterruptedReply::Gpu));
        }
        if let Some(interrupted) = self.interrupted.get(&id)
            && res.get("sessionId").map(Value::as_str) == interrupted.as_deref().map(Some)
        {
            require(
                valid_cdp_result(res) || valid_cdp_error(res),
                "foreign_or_failed_reply",
            )?;
            self.interrupted.remove(&id);
            return Ok(Some(InterruptedReply::Command));
        }
        Ok(None)
    }

    // One pipe write and a single ordered event drain. Page and browser
    // agents may answer in either order. Never leave an ordinary CDP error's
    // siblings behind for a subsequent RPC (including focus restoration).
    fn read_batch<const N: usize>(&mut self, reads: [ReadQuery<'_>; N]) -> Result<[Value; N]> {
        require(self.valid, "attachment_lost")?;
        self.require_clear_dialog()?;
        self.transport.live()?;
        let session = self
            .session
            .clone()
            .ok_or_else(|| Fault::refuse("stale_target"))?;
        // Replies can arrive in either order, so a missing ACK in this read
        // batch cannot be attributed to an individual RPC.
        let trace_fault = self.trace_rpc("other");
        require(
            matches!(self.transport, Transport::Pipe { .. }),
            "owned_browser_required",
        )?;
        let probe = self.reserve_gpu_probe();
        let first = self.seq + 1;
        let records =
            std::array::from_fn::<_, N, _>(|i| reads[i].record(&session, first + i as u64));
        self.valid = false;
        self.seq += N as u64;
        #[cfg(test)]
        let trace_start = self.trace.as_mut().map(|trace| {
            let start = trace.len();
            let begin = mono_ns();
            for record in &records {
                let query: Value = serde_json::from_str(record).expect("serialized read");
                trace.push(
                    json!({"id":query["id"],"group":first,"method":query["method"],"begin":begin,"ack":null}),
                );
            }
            start
        });
        self.write_pipe_requests(&records)
            .map_err(|fault| trace_fault(fault, false))?;
        self.send_gpu_probe(probe);
        self.drain_replies(
            &session,
            reads.map(ReadQuery::page_bound),
            trace_fault,
            #[cfg(test)]
            trace_start,
        )
    }

    // Both read batches and a run edit have a single reader. Modal interrupts
    // and matching detaches retire only the still outstanding IDs.
    fn drain_replies<const N: usize>(
        &mut self,
        session: &str,
        page_bound: [bool; N],
        trace_fault: impl Fn(Fault, bool) -> Fault,
        #[cfg(test)] trace_start: Option<usize>,
    ) -> Result<[Value; N]> {
        let first = self.seq - N as u64 + 1;
        let mut results = [const { Value::Null }; N];
        let mut remaining = N;
        let mut failure = None;
        let mut count = 0;
        while count < 256 {
            let Message::Text(message) = self
                .transport
                .receive(self.owned)
                .map_err(|fault| trace_fault(fault, false))?
            else {
                return Err(trace_fault(Fault::refuse("unexpected_cdp_frame"), false));
            };
            let mut reply: Value = serde_json::from_str(&message)?;
            let interrupted = self.consume_interrupted(&reply)?;
            if matches!(interrupted, Some(InterruptedReply::Gpu)) {
                continue;
            }
            count += 1;
            if reply.get("id").is_none() {
                self.receive_event(field(&reply, "/method")?, &reply)?;
                let interruption = if self.session.as_deref() != Some(session) {
                    Some("stale_target")
                } else {
                    self.dialog_fence()
                };
                if let Some(code) = interruption {
                    require(self.interrupted.len() + remaining <= 256, "cdp_event_limit")?;
                    for (i, &bound) in page_bound.iter().enumerate() {
                        if results[i].is_null() {
                            self.interrupted
                                .insert(first + i as u64, bound.then(|| session.to_owned()));
                        }
                    }
                    self.valid = true;
                    return Err(Fault::refuse(code));
                }
                continue;
            }
            if interrupted.is_some() {
                continue;
            }
            let index = reply["id"]
                .as_u64()
                .and_then(|id| id.checked_sub(first))
                .filter(|&i| i < N as u64)
                .ok_or_else(|| Fault::refuse("foreign_or_failed_reply"))?
                as usize;
            let expected = page_bound[index].then_some(session);
            require(
                results[index].is_null()
                    && reply.get("sessionId").map(Value::as_str) == expected.map(Some),
                "foreign_or_failed_reply",
            )?;
            if valid_cdp_result(&reply) {
                results[index] = reply["result"].take();
            } else {
                require(valid_cdp_error(&reply), "foreign_or_failed_reply")?;
                if expected.is_some() && lost_context(&reply["error"]) {
                    self.clear_owned_world();
                    failure = Some("rotated_document");
                } else {
                    failure.get_or_insert("foreign_or_failed_reply");
                }
                results[index] = Value::Bool(false);
            }
            #[cfg(test)]
            if let (Some(trace), Some(start)) = (&mut self.trace, trace_start) {
                trace[start + index]["ack"] = json!(mono_ns());
            }
            remaining -= 1;
            if remaining == 0 {
                self.valid = true;
                require(self.session.as_deref() == Some(session), "stale_target")?;
                self.transport.live()?;
                return match failure {
                    Some(code) => Err(Fault::refuse(code)),
                    None => Ok(results),
                };
            }
        }
        Err(Fault::refuse("cdp_event_limit"))
    }

    fn wait_lifecycle(&mut self, end: Instant, loader: Option<&str>) -> Result<bool> {
        let tick = self.lifecycle_retry.next();
        self.wait_lifecycle_with_tick(end, loader, tick)
    }

    fn wait_lifecycle_with_tick(
        &mut self,
        end: Instant,
        loader: Option<&str>,
        interval: Duration,
    ) -> Result<bool> {
        require(self.valid, "attachment_lost")?;
        let end = end.min(self.transport.end());
        let tick = end.min(Instant::now() + interval);
        let result = crate::authority::timed("poll_wait", || {
            if self.lifecycle.is_none() || !matches!(self.transport, Transport::Pipe { .. }) {
                std::thread::sleep(tick.saturating_duration_since(Instant::now()));
                return Ok(());
            }
            let mut count = 0;
            while count < 256 {
                if Instant::now() >= tick
                    || self.dialog.is_some()
                    || self
                        .lifecycle
                        .as_mut()
                        .is_some_and(|watch| watch.take(loader))
                {
                    return Ok(());
                }
                let Some(Message::Text(message)) = self.transport.receive_idle(tick, self.owned)?
                else {
                    return Ok(());
                };
                let reply: Value = serde_json::from_str(&message)?;
                let interrupted = self.consume_interrupted(&reply)?;
                if matches!(interrupted, Some(InterruptedReply::Gpu)) {
                    continue;
                }
                count += 1;
                if reply.get("id").is_none() {
                    self.receive_event(field(&reply, "/method")?, &reply)?;
                } else {
                    require(interrupted.is_some(), "foreign_or_failed_reply")?;
                }
            }
            // Keep a noisy pipe from driving unbounded synchronous probes.
            std::thread::sleep(tick.saturating_duration_since(Instant::now()));
            Ok(())
        });
        if result.is_err() {
            self.valid = false;
        }
        result.map(|()| Instant::now() < end)
    }

    fn exchange(&mut self, method: &str, params: Value, session: Option<&str>) -> Result<Value> {
        let probe = self.reserve_gpu_probe();
        self.seq += 1;
        #[cfg(test)]
        let trace_index = self.trace.as_mut().map(|trace| {
            let operation = match method {
                "Input.dispatchMouseEvent" => params["type"].as_str().unwrap_or(method),
                "Runtime.callFunctionOn" if params["functionDeclaration"] == NATIVE_HOVER_WAIT => {
                    "waitForNativeMotion"
                }
                "Runtime.callFunctionOn"
                    if params["arguments"][0]["value"].is_boolean()
                        && params["arguments"][2]["value"].is_string() =>
                {
                    "fieldSample"
                }
                _ => method,
            };
            let index = trace.len();
            trace.push(json!({"id":self.seq,"group":self.seq,"method":operation,
                "begin":mono_ns(),"ack":null}));
            index
        });
        let mut req = json!({"id":self.seq,"method":method,"params":params});
        if let Some(s) = session {
            req["sessionId"] = json!(s);
        }
        let detaching = if self.owned && method == "Target.detachFromTarget" {
            req["params"]["sessionId"].as_str()
        } else {
            None
        };
        let handling = self
            .dialog
            .as_ref()
            .filter(|_| method == "Page.handleJavaScriptDialog")
            .map(|dialog| dialog.serial);
        if self.gpu_suffix.is_empty() {
            self.transport.send(req.to_string())?;
        } else {
            self.write_pipe_requests(&[req.to_string()])?;
        }
        self.send_gpu_probe(probe);
        let mut detached = false;
        let mut detach_confirmed = false;
        let mut closed = false;
        let mut retired = false;
        let mut acknowledged = None;
        let mut count = 0;
        while count < 256 {
            let s = match self.transport.receive(self.owned)? {
                Message::Text(s) => s,
                Message::Ping(_) | Message::Pong(_) => {
                    count += 1;
                    continue;
                }
                _ => return Err(Fault::refuse("unexpected_cdp_frame")),
            };
            let mut res: Value = serde_json::from_str(&s)?;
            let interrupted = self.consume_interrupted(&res)?;
            if matches!(interrupted, Some(InterruptedReply::Gpu)) {
                continue;
            }
            count += 1;
            if res.get("id").is_none() {
                let event = field(&res, "/method")?;
                if event == "Target.detachedFromTarget" && res.get("sessionId").is_none() {
                    let id = res["params"]["sessionId"].as_str();
                    detach_confirmed |= id.is_some() && id == detaching;
                    detached |= session.is_some() && id == session;
                    if session.is_some() && (id.is_none() || id == session) {
                        require(self.owned && id.is_some(), "attachment_lost")?;
                    }
                }
                let serial = self.dialog_serial;
                let generation = self.generation;
                if let Some(dialog) = self.receive_event(event, &res)?
                    && handling == Some(dialog.serial)
                {
                    require(
                        req["params"]["accept"] == res["params"]["result"]
                            && res["params"]["result"].is_boolean(),
                        "unsettled_browser_input",
                    )?;
                    closed = true;
                }
                // A matching detach or rotation can retire the dialog before
                // Chrome sends its close event. The command still needs its ACK.
                retired |= handling.is_some()
                    && self.generation != generation
                    && self.dialog_fence() != Some(DIALOG_IDENTITY_UNRESOLVED);
                if (closed || retired)
                    && let Some(result) = acknowledged
                {
                    self.valid = true;
                    return Ok(result);
                }
                if self.dialog_serial != serial
                    && handling.is_none()
                    && let Some(session) = session
                    && let Some(code) = self.dialog_fence()
                {
                    require(self.interrupted.len() < 256, "cdp_event_limit")?;
                    self.interrupted.insert(self.seq, Some(session.to_owned()));
                    self.valid = true;
                    return Err(Fault::refuse(code));
                }
                continue;
            }
            if interrupted.is_some() {
                continue;
            }
            require(
                res["id"] == self.seq
                    && res.get("sessionId").map(Value::as_str) == session.map(Some),
                "foreign_or_failed_reply",
            )?;
            require(acknowledged.is_none(), "foreign_or_failed_reply")?;
            if let Some(error) = res.get("error") {
                require(valid_cdp_error(&res), "foreign_or_failed_reply")?;
                #[cfg(test)]
                if let (Some(trace), Some(index)) = (&mut self.trace, trace_index) {
                    trace[index]["ack"] = json!(mono_ns());
                }
                // A matching event proves that the requested session is already detached.
                self.valid = detach_confirmed || method != "Target.detachFromTarget";
                if detached {
                    return Err(Fault::refuse("stale_target"));
                }
                if detach_confirmed {
                    return Ok(json!({}));
                }
                if self.owned
                    && session.is_some()
                    && session == self.session.as_deref()
                    && lost_context(error)
                {
                    self.clear_owned_world();
                    return Err(Fault::refuse("rotated_document"));
                }
                let unexposed = method == "Browser.getBrowserCommandLine"
                    && error["code"] == -32000
                    && error["message"]
                        == "Command line not returned because --enable-automation not set.";
                return Err(if unexposed {
                    Fault::refuse("command_line_unavailable")
                } else if self.click_trace {
                    transport_fault("foreign_or_failed_reply", "rejected")
                } else {
                    Fault::refuse("foreign_or_failed_reply")
                });
            }
            require(valid_cdp_result(&res), "foreign_or_failed_reply")?;
            #[cfg(test)]
            if let (Some(trace), Some(index)) = (&mut self.trace, trace_index) {
                trace[index]["ack"] = json!(mono_ns());
            }
            if handling.is_some() && !closed && !retired {
                acknowledged = Some(res["result"].take());
                continue;
            }
            self.valid = true;
            // A modal observed while another was handled is still open. Its
            // unresolved identity cannot settle as a closed dialog; a known
            // chained modal stays open for the next observation.
            if handling.is_some() && self.dialog_fence() == Some(DIALOG_IDENTITY_UNRESOLVED) {
                return Err(Fault::refuse(DIALOG_IDENTITY_UNRESOLVED));
            }
            require(!detached || retired, "stale_target")?;
            return Ok(res["result"].take());
        }
        Err(Fault::refuse("cdp_event_limit"))
    }

    fn document(&mut self) -> Result<Document> {
        self.root_document(true)
    }
    fn root_document(&mut self, single: bool) -> Result<Document> {
        let v = self.read_query(ReadQuery::Frames)?;
        self.document_from(&v, single, self.root_frame.as_deref())
    }

    fn document_from(&self, v: &Value, single: bool, pinned: Option<&str>) -> Result<Document> {
        require(
            !single || v["frameTree"].get("childFrames").is_none(),
            "ambiguous_document",
        )?;
        let frame = &v["frameTree"]["frame"];
        let id = field(frame, "/id")?;
        require(pinned.is_none_or(|root| root == id), "foreign_frame")?;
        let loader = field(frame, "/loaderId")?;
        let url = frame["url"].as_str().ok_or_else(invalid_cdp_reply)?;
        require(!url.is_empty(), "rotated_document")?;
        Ok(Document {
            generation: self.generation,
            frame: id.into(),
            loader: loader.into(),
            url: url.into(),
        })
    }

    fn snapshot(
        &mut self,
        c: &Criteria,
        effect: bool,
        bound_frame: Option<&str>,
    ) -> Result<(Document, Option<u64>)> {
        let doc = self.document()?;
        require(
            bound_frame.is_none_or(|id| id == doc.frame),
            "foreign_frame",
        )?;
        require(
            doc.url == if effect { &c.destination } else { &c.initial }.as_str(),
            "wrong_document",
        )?;
        let v = self.full_ax_tree(Some(&doc.frame))?;
        let nodes = v["nodes"]
            .as_array()
            .ok_or_else(|| Fault::refuse("missing_ax_nodes"))?;
        require(
            nodes
                .iter()
                .all(|n| n["ignored"].is_boolean() && n["role"]["value"].is_string()),
            "invalid_ax_node",
        )?;
        ax_root(nodes, &doc.frame)?;
        let named = |role: &str, name: &str| {
            nodes
                .iter()
                .filter(|n| {
                    n["ignored"] == false
                        && n["role"]["value"] == role
                        && n["name"]["value"] == name
                })
                .collect::<Vec<_>>()
        };
        let headings = named(
            "heading",
            if effect {
                &c.effect_heading
            } else {
                &c.heading
            },
        );
        require(headings.len() <= 1, "ambiguous_heading")?;
        require(!headings.is_empty(), "wrong_heading")?;
        let node = if !effect {
            if c.preference.is_none() {
                require(
                    named("heading", &c.effect_heading).is_empty(),
                    "effect_already_present",
                )?;
            }
            let controls = named(
                if c.preference.is_some() {
                    "button"
                } else {
                    "link"
                },
                &c.link,
            );
            require(controls.len() == 1, "ambiguous_link")?;
            link_enabled(controls[0])?;
            Some(
                controls[0]["backendDOMNodeId"]
                    .as_u64()
                    .filter(|id| *id > 0)
                    .ok_or_else(|| Fault::refuse("missing_node"))?,
            )
        } else {
            None
        };
        let after = self.document()?;
        require(after.frame == doc.frame, "foreign_frame")?;
        require(after == doc, "rotated_document")?;
        Ok((doc, node))
    }
}

fn lost_context(error: &Value) -> bool {
    error["code"] == -32000
        && matches!(
            error["message"].as_str(),
            Some("Cannot find context with specified id" | "Execution context was destroyed.")
        )
}

fn valid_cdp_error(reply: &Value) -> bool {
    reply.get("result").is_none()
        && reply["error"]["code"].is_i64()
        && reply["error"]["message"].is_string()
}

fn valid_cdp_result(reply: &Value) -> bool {
    reply.get("error").is_none() && reply["result"].is_object()
}

fn ax_root(nodes: &[Value], frame: &str) -> Result<()> {
    require(
        nodes
            .iter()
            .filter(|n| {
                n["ignored"] == false
                    && matches!(n["role"]["value"].as_str(), Some("heading" | "link"))
            })
            .all(|n| n["name"]["value"].is_string()),
        "invalid_ax_node",
    )?;
    let mut roots = nodes.iter().filter(|n| n["role"]["value"] == "RootWebArea");
    require(
        roots
            .next()
            .is_some_and(|root| root["frameId"] == frame && root["ignored"] == false)
            && roots.next().is_none(),
        "foreign_ax_root",
    )
}

fn link_enabled(node: &Value) -> Result<()> {
    if let Some(props) = node.get("properties") {
        for p in props
            .as_array()
            .ok_or_else(|| Fault::refuse("invalid_link_state"))?
        {
            let name = field(p, "/name")?;
            require(p["value"].is_object(), "invalid_link_state")?;
            if name == "disabled" {
                require(p["value"]["value"].is_boolean(), "invalid_link_state")?;
                require(p["value"]["value"] == false, "disabled_link")?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
struct Document {
    generation: u64,
    frame: String,
    loader: String,
    url: String,
}

pub(crate) fn browser_url(url: &str) -> Result<()> {
    use tungstenite::http::Uri;
    require(
        url == "about:blank"
            || (url.len() <= 8192
                && !url.contains('\\')
                && url.split('#').next().is_some_and(|s| {
                    s.parse::<Uri>().is_ok_and(|uri| {
                        matches!(uri.scheme_str(), Some("http" | "https"))
                            && uri.authority().is_some_and(|a| {
                                let host = a.host();
                                let valid_host = if let Some(ip) =
                                    host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                                {
                                    ip.parse::<std::net::Ipv6Addr>().is_ok()
                                } else {
                                    !host.is_empty()
                                        && host.bytes().all(|c| {
                                            c.is_ascii_alphanumeric()
                                                || matches!(c, b'.' | b'-' | b'_')
                                        })
                                };
                                valid_host
                                    && !a.as_str().contains('@')
                                    && (a.as_str() == host || a.port_u16().is_some())
                            })
                    })
                })
                && !url.chars().any(|c| c.is_control() || c.is_whitespace())),
        "unsupported_browser_url",
    )
}

/// One caller-selected file, snapshotted for the life of a fresh browser.
/// The opaque data origin gives the renderer no file origin for subresources.
pub(crate) struct LocalDocument {
    source: String,
    content: String,
}

impl LocalDocument {
    pub(crate) fn open(url: &str) -> Result<Self> {
        use rustix::fs::{Mode, OFlags, openat};
        use std::{ffi::OsStr, fmt::Write as _, os::unix::fs::MetadataExt};

        const LIMIT: u64 = 64 * 1024;
        let refuse = || Fault::refuse("unsupported_browser_url");
        let path = url
            .strip_prefix("file:///")
            .filter(|_| url.len() <= 8192)
            .ok_or_else(refuse)?;
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let mut components = path.split('/');
        let filename = components
            .next_back()
            .and_then(Self::decode_component)
            .ok_or_else(refuse)?;
        let filename = OsStr::from_bytes(&filename);
        let mime = match Path::new(filename)
            .extension()
            .and_then(OsStr::to_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("html" | "htm") => "text/html",
            Some("txt") => "text/plain",
            _ => return Err(refuse()),
        };
        let mut dir = fs::File::open("/").map_err(|_| refuse())?;
        for part in components {
            let bytes = Self::decode_component(part).ok_or_else(refuse)?;
            let name = OsStr::from_bytes(&bytes);
            dir = openat(&dir, name, flags | OFlags::DIRECTORY, Mode::empty())
                .map_err(|_| refuse())?
                .into();
        }
        let file =
            fs::File::from(openat(&dir, filename, flags, Mode::empty()).map_err(|_| refuse())?);
        let before = file.metadata().map_err(|_| refuse())?;
        require(
            before.is_file() && before.len() <= LIMIT,
            "unsupported_browser_url",
        )?;
        let mut data = Vec::new();
        (&file)
            .take(LIMIT + 1)
            .read_to_end(&mut data)
            .map_err(|_| refuse())?;
        let after = file.metadata().map_err(|_| refuse())?;
        require(
            before.len() == data.len() as u64
                && before.len() == after.len()
                && (
                    before.mtime(),
                    before.mtime_nsec(),
                    before.ctime(),
                    before.ctime_nsec(),
                ) == (
                    after.mtime(),
                    after.mtime_nsec(),
                    after.ctime(),
                    after.ctime_nsec(),
                ),
            "unsupported_browser_url",
        )?;
        let mut content = format!("data:{mime};charset=utf-8,");
        for byte in data {
            write!(content, "%{byte:02X}").expect("write to string");
        }
        Ok(Self {
            source: url.to_owned(),
            content,
        })
    }

    fn decode_component(part: &str) -> Option<Vec<u8>> {
        let mut input = part.bytes();
        let mut decoded = Vec::new();
        while let Some(byte) = input.next() {
            let byte = match byte {
                b'%' => {
                    let high = char::from(input.next()?).to_digit(16)?;
                    let low = char::from(input.next()?).to_digit(16)?;
                    ((high << 4) | low) as u8
                }
                b if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => b,
                _ => return None,
            };
            if byte.is_ascii_control() || matches!(byte, b'/' | b'\\') {
                return None;
            }
            decoded.push(byte);
        }
        (!matches!(decoded.as_slice(), b"" | b"." | b"..")).then_some(decoded)
    }

    fn fragment<'a>(&self, url: &'a str) -> Option<&'a str> {
        let suffix = url.strip_prefix(&self.content)?;
        (suffix.is_empty() || suffix.starts_with('#')).then_some(suffix)
    }
}

fn qualified_document_url(url: &str, local: Option<&LocalDocument>) -> bool {
    browser_url(url).is_ok() || local.is_some_and(|doc| doc.fragment(url).is_some())
}

fn browser_origin(url: &str) -> String {
    if browser_url(url).is_ok()
        && let Ok(uri) = url
            .split('#')
            .next()
            .unwrap_or_default()
            .parse::<tungstenite::http::Uri>()
        && let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority())
    {
        return format!("{scheme}://{authority}");
    }
    String::new()
}

fn http_navigation_url(url: &str) -> bool {
    url != "about:blank" && browser_url(url).is_ok()
}

fn canonical_navigation_url(url: &str) -> String {
    let origin = browser_origin(url);
    let (path, fragment) = url.split_once('#').unwrap_or((url, ""));
    if path == origin {
        if url.contains('#') {
            return format!("{origin}/#{fragment}");
        }
        return format!("{origin}/");
    }
    url.to_owned()
}

#[derive(Clone, PartialEq)]
pub(crate) struct OwnedDocument {
    target: String,
    window: i64,
    context: String,
    root: Document,
    frames: Value,
    world: i64,
    visibility: u64,
    pub(crate) tab_selected: bool,
    history_entry: Option<i64>,
    history_back: Option<HistoryNeighbor>,
    history_forward: Option<HistoryNeighbor>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HistoryNeighbor {
    id: i64,
    url: String,
}

#[derive(PartialEq, Eq)]
pub(crate) struct TabOffer {
    destinations: Vec<(String, String)>,
    shortcuts: Vec<&'static str>,
    navigate: bool,
}

impl OwnedDocument {
    pub(crate) fn handoff_eligible(&self) -> bool {
        self.world > 0 && self.tab_selected && self.frames["frameTree"].get("childFrames").is_none()
    }

    fn same_page(&self, other: &Self) -> bool {
        self.window == other.window
            && self.context == other.context
            && self.target == other.target
            && self.root.frame == other.root.frame
    }

    fn proves_tab_navigation(&self, before: &Self, loader: &str, url: &str) -> bool {
        self.tab_selected
            && self.same_page(before)
            && self.root.loader == loader
            && http_navigation_url(url)
    }
}

fn tab_view_row(row: &Value, index: usize, active: bool) -> Value {
    let origin = browser_origin(row["url"].as_str().unwrap_or_default());
    let title: String = row["title"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(64)
        .collect();
    json!({"index":index, "title":title, "origin":origin, "active":active})
}

fn checked_frame_url(
    page: &Value,
    root: &Document,
    frames: &Value,
    local: Option<&LocalDocument>,
) -> Result<String> {
    require(
        qualified_document_url(&root.url, local),
        "unsupported_browser_url",
    )?;
    let fragment = frames["frameTree"]["frame"]["urlFragment"]
        .as_str()
        .unwrap_or("");
    let url = format!("{}{fragment}", root.url);
    require(
        page["url"] == root.url || page["url"] == url,
        "rotated_document",
    )?;
    Ok(url)
}

// The observer is installed on the slow, initial document join. Never install
// a missing observer during a subsequent check: it would reset the epoch.
const LIVE_VISIBILITY: &str = r#"({
    visible: document.visibilityState === "visible",
    epoch: globalThis[Symbol.for("standpoint.owned.visibility")](),
    context: globalThis[Symbol.for("standpoint.owned.visibility")].context,
    url: location.href
})"#;

fn navigation_history(
    history: &Value,
    current_url: &str,
    local: Option<&LocalDocument>,
) -> Result<(
    Option<i64>,
    Option<HistoryNeighbor>,
    Option<HistoryNeighbor>,
)> {
    let entries = history["entries"]
        .as_array()
        .ok_or_else(invalid_cdp_reply)?;
    if entries.is_empty() {
        require(
            matches!(history["currentIndex"].as_i64(), Some(-1 | 0)),
            "invalid_cdp_reply",
        )?;
        return Ok((None, None, None));
    }
    let index = history["currentIndex"]
        .as_u64()
        .and_then(|index| usize::try_from(index).ok())
        .filter(|&index| index < entries.len())
        .ok_or_else(invalid_cdp_reply)?;
    fn entry(row: &Value) -> Result<(i64, &str)> {
        let id = row["id"].as_i64().ok_or_else(invalid_cdp_reply)?;
        Ok((id, field(row, "/url")?))
    }
    let (current_id, url) = entry(&entries[index])?;
    require(url == current_url, "rotated_document")?;
    let neighbor = |index: Option<usize>| -> Result<Option<HistoryNeighbor>> {
        let Some(row) = index.and_then(|index| entries.get(index)) else {
            return Ok(None);
        };
        let (id, url) = entry(row)?;
        Ok((id != current_id
            && qualified_document_url(url, local)
            && entries.iter().filter(|row| row["id"] == id).count() == 1)
            .then(|| HistoryNeighbor {
                id,
                url: url.to_owned(),
            }))
    };
    Ok((
        Some(current_id),
        neighbor(index.checked_sub(1))?,
        neighbor(index.checked_add(1))?,
    ))
}

fn frame_url_matches(frame: &Value, url: &str) -> bool {
    frame["url"]
        .as_str()
        .and_then(|base| url.strip_prefix(base))
        .is_some_and(|fragment| {
            fragment.is_empty() || frame["urlFragment"].as_str() == Some(fragment)
        })
}

fn frame_matches(node: &Value, id: &str, url: &str) -> bool {
    let frame = &node["frame"];
    (frame["id"].as_str() == Some(id) && frame_url_matches(frame, url))
        || node["childFrames"]
            .as_array()
            .is_some_and(|children| children.iter().any(|child| frame_matches(child, id, url)))
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserInput {
    Click { target: String },
    Type { target: String, text: String },
    Key { target: String, keysym: String },
    Copy { target: String },
    Paste { target: String },
    TabKey { target: String, keysym: String },
    TabUrl { target: String, url: String },
}

impl BrowserInput {
    pub(crate) fn target(&self) -> &str {
        match self {
            Self::Click { target }
            | Self::Type { target, .. }
            | Self::Key { target, .. }
            | Self::Copy { target }
            | Self::Paste { target }
            | Self::TabKey { target, .. }
            | Self::TabUrl { target, .. } => target,
        }
    }
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Click { .. } => "click",
            Self::Type { .. } => "type",
            Self::Key { .. } => "key",
            Self::Copy { .. } => "copy",
            Self::Paste { .. } => "paste",
            Self::TabKey { .. } => "key_visible",
            Self::TabUrl { .. } => "type_visible",
        }
    }

    pub(crate) fn clipboard_action(&self) -> Option<&'static str> {
        match self {
            Self::Copy { .. } => Some("copy"),
            Self::Paste { .. } => Some("paste"),
            Self::Key { keysym, .. } if keysym.eq_ignore_ascii_case("ctrl+c") => Some("copy"),
            Self::Key { keysym, .. } if keysym.eq_ignore_ascii_case("ctrl+v") => Some("paste"),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq)]
pub(crate) struct BrowserField {
    node: BrowserNode,
    point: [i64; 2],
    pub(crate) row: Value,
}

#[derive(Clone, PartialEq)]
struct BrowserNode {
    backend: i64,
    name: String,
    kind: BrowserControl,
    activation: Value,
}

#[derive(Clone, Copy, PartialEq)]
enum BrowserControl {
    Field,
    SingleLine,
    Select,
    Activate,
    Download,
}

fn check_click_point(sample: &Value, [x, y]: [i64; 2], [sx, sy]: [i64; 2]) -> Result<()> {
    require(
        sample["clientX"] == x
            && sample["clientY"] == y
            && sample["screenX"] == sx
            && sample["screenY"] == sy,
        "stale_geometry",
    )
}

impl BrowserField {
    pub(crate) fn backend(&self) -> i64 {
        self.node.backend
    }

    #[cfg(test)]
    pub(crate) fn test_select() -> Self {
        Self::projected(
            BrowserNode {
                backend: 7,
                name: "Delivery slot".into(),
                kind: BrowserControl::Select,
                activation: Value::Null,
            },
            [40, 40],
            json!({"id":"slot","name":"Delivery slot","role":"combobox","box":[20,20,40,40],
                   "focused":false,"select":{"value":"morning"}}),
        )
    }

    fn projected(node: BrowserNode, point: [i64; 2], row: Value) -> Self {
        let download = node.kind == BrowserControl::Download;
        let mut field = Self { node, point, row };
        field.row["enabled"] = json!(!download);
        field.row["editable"] = json!(field.editable());
        if download {
            field.row["blocked_reason"] = json!("download_unproved");
        }
        field
    }

    pub(crate) fn editable(&self) -> bool {
        matches!(
            self.node.kind,
            BrowserControl::Field | BrowserControl::SingleLine | BrowserControl::Select
        )
    }

    pub(crate) fn text_receiver(&self) -> Option<&'static str> {
        match self.node.kind {
            BrowserControl::SingleLine => Some("single_line"),
            BrowserControl::Field => Some("multiline"),
            _ => None,
        }
    }

    fn refuse_download(&self) -> Result<()> {
        require(
            self.node.kind != BrowserControl::Download,
            "download_unproved",
        )
    }

    fn matches_run_target(&self, frame_id: &str, target: &str) -> bool {
        if self.row["id"] != target {
            return false;
        }
        let id = node_id(frame_id, self.node.backend);
        match target.strip_prefix("datalist-") {
            Some(suffix) => self.node.kind == BrowserControl::SingleLine && suffix == id,
            None => target == id,
        }
    }

    /// A link or form activation, the only one a run proves as a document change.
    pub(crate) fn navigates(&self) -> bool {
        matches!(self.node.activation["kind"].as_str(), Some("link" | "form"))
    }

    pub(crate) fn enters(&self) -> bool {
        // The focused select offers navigation keys through the same key lane.
        self.node.kind == BrowserControl::Select
            || self.node.kind == BrowserControl::SingleLine
                && safe_activation(&self.node.activation)
    }

    pub(crate) fn center(&self) -> [i64; 2] {
        let [left, top, right, bottom] = self.bounds();
        [(left + right) / 2, (top + bottom) / 2]
    }

    pub(crate) fn bounds(&self) -> x11::SurfaceRect {
        let b = &self.row["box"];
        let coord = |i: usize| b[i].as_i64().expect("projected field box");
        let (left, top) = (coord(0), coord(1));
        [left, top, left + coord(2), top + coord(3)]
    }

    fn covers(&self, x: i64, y: i64) -> bool {
        x11::covers(self.bounds(), [x, y])
    }

    /// Stable identity across a page re-render: control kind, role, accessible
    /// name, activation destination, repeated-item placement and a position
    /// band. Live states, value length, node and container IDs may
    /// change. Native selects carry option state and never re-resolve.
    pub(crate) fn same_control(&self, other: &Self) -> bool {
        let ([l, t, r, b], [ol, ot, or, ob]) = (self.bounds(), other.bounds());
        let band = |a0: i64, a1: i64, b0: i64, b1: i64| {
            let slack = ((a1 - a0).max(b1 - b0) / 2).max(16);
            a0 < b1 && b0 < a1 && ((a0 + a1) / 2 - (b0 + b1) / 2).abs() <= slack
        };
        // A link or button keeps its destination. A focused single-line field
        // carries the destination its Enter submits, so two focused fields
        // must agree on it too. An unfocused field publishes none yet.
        let submits = self.node.kind == BrowserControl::Activate
            || self.node.kind == BrowserControl::SingleLine
                && self.row["focused"] == true
                && other.row["focused"] == true;
        let activation = |field: &Self| {
            submits.then(|| {
                (
                    field.node.activation["kind"].clone(),
                    field.node.activation["url"].clone(),
                )
            })
        };
        self.node.kind == other.node.kind
            && self.node.kind != BrowserControl::Select
            && !self.node.name.trim().is_empty()
            && self.node.name == other.node.name
            && self.row["role"] == other.row["role"]
            && self.row["name"] == other.row["name"]
            && self.row["container"].is_null() == other.row["container"].is_null()
            && activation(self) == activation(other)
            && band(l, r, ol, or)
            && band(t, b, ot, ob)
    }

    /// The same node at the same point, re-rendered in place.
    fn same_target(&self, other: &Self) -> bool {
        self.node.backend == other.node.backend
            && self.point == other.point
            && self.row["box"] == other.row["box"]
            && self.row["focused"] == other.row["focused"]
            && self.same_control(other)
    }
}

/// Resolve a published control in a fresh projection of the same document.
/// The exact row wins. Otherwise exactly one control with the same stable
/// identity and focus must remain, either the node itself after an unrelated
/// attribute change or the node that replaced it. Every later proof then binds that
/// current node before dispatch; anything else stays a stale target.
pub(crate) fn current_control<'a>(
    published: &BrowserField,
    current: impl IntoIterator<Item = &'a BrowserField, IntoIter: Clone>,
) -> Result<(&'a BrowserField, bool)> {
    let current = current.into_iter();
    if let Some(exact) = current.clone().find(|field| *field == published) {
        return Ok((exact, false));
    }
    let mut matches = current.filter(|field| {
        field.row["focused"] == published.row["focused"] && published.same_control(field)
    });
    match (matches.next(), matches.next()) {
        (Some(field), None) => Ok((field, field.node.backend != published.node.backend)),
        _ => Err(Fault::refuse("stale_browser_target")),
    }
}

/// After the hover proof, only the hovered node itself may remain.
pub(crate) fn hovered_control(hovered: &BrowserField, current: &[BrowserField]) -> bool {
    current
        .iter()
        .any(|field| field == hovered || hovered.same_target(field))
}

// Call under the same X server grab as browser_surface, which proves ownership
// of the overlapping windows. A tooltip outside the protected pixels leaves
// the focused page field available for text input.
pub(crate) fn check_browser_text_surface(
    x: &x11::X,
    w: &x11::Witness,
    popups: &[x11::SurfaceRect],
    protected: &[x11::SurfaceRect],
) -> Result<()> {
    if popups.is_empty() {
        return Ok(());
    }
    require(
        popups.iter().all(|&[l, t, r, b]| {
            protected.iter().all(|&[left, top, right, bottom]| {
                l >= right || r <= left || t >= bottom || b <= top
            })
        }),
        "unproved_browser_popup",
    )?;
    x11::browser_tooltips(x, w, |_, _| {})
}

fn safe_activation(activation: &Value) -> bool {
    match activation["kind"].as_str() {
        Some("script") => true,
        Some("link" | "form") => activation["url"]
            .as_str()
            .is_some_and(|url| url != "about:blank" && browser_url(url).is_ok()),
        _ => false,
    }
}

#[derive(Clone, Deserialize, PartialEq)]
struct FieldValue {
    focused: bool,
    value: String,
    start: usize,
    end: usize,
    backward: bool,
}

#[derive(Clone, Copy)]
enum EditRead<'a> {
    Click,
    Type,
    Focus(Instant, Option<u64>),
    Replacement(Instant, &'a (String, usize)),
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum FieldBinding {
    Inspect,
    PinClick,
    PinType,
    AfterTooltip,
    Recheck,
}

/// A field actually issued by the browser publication, resolved by the run
/// executor. The caller retains the grant and the writer through settlement.
pub(crate) struct RunField<'a> {
    pub document: &'a OwnedDocument,
    pub field: &'a BrowserField,
    pub frame_id: &'a str,
    pub sequence: u64,
}

type OwnedSurface<'a> = (&'a crate::profile::Candidate, &'a x11::X, &'a x11::Witness);

const INSERT_ROOM: Duration = Duration::from_millis(250);

enum TypingSurface {
    Clear(Vec<u8>),
    Retired(bool),
}

fn popup_fault(error: Fault) -> Fault {
    if error.code == "drawable_obscured" {
        Fault::refuse("unproved_browser_popup")
    } else {
        error
    }
}

impl ProfilePort {
    fn wait_for_tooltips(
        &mut self,
        x: &x11::X,
        w: &x11::Witness,
        bounds: x11::SurfaceRect,
        window: Option<&StepWindow<'_>>,
        clear: impl Fn(&[x11::SurfaceRect]) -> Result<Vec<u8>>,
        prepare: impl FnOnce(&mut Self) -> Result<Vec<[i64; 2]>>,
    ) -> Result<TypingSurface> {
        let [left, top, right, bottom] = bounds;
        let end = self.port.transport.end();
        // Reserve time for the CDP field checks and the insert acknowledgement.
        // Check the latter again after revalidation, while input is still unsent.
        let recheck_room = Duration::from_millis(250);
        let now = Instant::now();
        let until = end
            .checked_sub(recheck_room + INSERT_ROOM)
            .unwrap_or(now)
            .min(now + Duration::from_millis(1500));
        let mut pending = HashSet::new();
        let grace = now + Duration::from_millis(450);
        // Only open_owned_browser (Placement::New) admits this CDP pipe.
        // Consume the opportunity once, even when no safe margin exists.
        let mut prepare = (self.port.owned
            && !self.external
            && matches!(self.port.transport, Transport::Pipe { .. }))
        .then_some(prepare);
        let mut parked = false;
        let mut points = Vec::new();
        // Proposals report the motion as its own stage. The run timing seal
        // accepts only timing-v1 stages, so a run step keeps it inside cdp.
        let stage = window.is_none().then_some("pointer_park");
        loop {
            // Observe run cancellation outside the grab on every iteration.
            if let Some(window) = window {
                window.check()?;
            }
            let ready = x11::grabbed(x, || {
                let popups = x11::browser_surface(x, w).map_err(popup_fault)?;
                let mut overlapping = false;
                if !popups.is_empty() {
                    x11::browser_tooltips(x, w, |id, [l, t, r, b]| {
                        if l < right && r > left && t < bottom && b > top {
                            overlapping = true;
                            pending.insert(id);
                        }
                    })?;
                }
                if pending.is_empty() {
                    return Ok(Some(TypingSurface::Clear(clear(&popups)?)));
                }
                // Consume the candidates only in the first grab after the DOM
                // proof. Recheck ownership, type, overlap and focus in that grab.
                let candidates = std::mem::take(&mut points);
                if overlapping && !candidates.is_empty() {
                    parked =
                        x11::park_owned_pointer(x, w, bounds, &popups, &candidates, stage, || {
                            if let Some(window) = window {
                                window.check()?;
                            }
                            crate::authority::authority_live()?;
                            require(Instant::now() < until, "browser_tooltip_overlap")
                        })?;
                }
                // Moving or lowering a tooltip does not retire it. Destruction
                // and unmap both end its lifetime as a visible obstruction.
                for &id in &pending {
                    if x11::sibling_reply(id, x.get_window_attributes(id)?.reply())?
                        .is_some_and(|attrs| attrs.map_state != MapState::UNMAPPED)
                    {
                        return Ok(None);
                    }
                }
                Ok(Some(TypingSurface::Retired(parked)))
            })?;
            // Never sleep or contact Chrome under the X server grab.
            match ready {
                Some(ready) => {
                    if matches!(ready, TypingSurface::Retired(_)) {
                        require(Instant::now() < until, "browser_tooltip_overlap")?;
                    }
                    return Ok(ready);
                }
                // Preparation issues several CDP reads. Start it only with
                // room for them, so a late deadline cannot cut an RPC and
                // invalidate the attachment. Otherwise the poll refuses.
                None if Instant::now() >= grace
                    && Instant::now() + recheck_room < until
                    && let Some(prepare) = prepare.take() =>
                {
                    points = self.bounded(until, prepare)?;
                }
                None => require(
                    crate::authority::retry_poll(until),
                    "browser_tooltip_overlap",
                )?,
            }
        }
    }
}

struct TypingContext<'a, 'b> {
    port: &'a mut ProfilePort,
    doc: &'a OwnedDocument,
    before: Option<&'a FieldValue>,
    window: Option<&'a StepWindow<'b>>,
}

// Keep the window/clipboard owner and the independent pixel reader on the
// other side of a small boundary from the CDP reader. No renderer call may
// run inside the server grab.
trait EditSurface: Copy {
    fn witness(&self) -> &x11::Witness;
    fn confirm(self) -> Result<()>;
    fn hover_motion(
        self,
        field: &BrowserField,
        admit: impl FnOnce() -> Result<()>,
    ) -> Result<x11::HoverMotion>;
    fn check_document(self, port: &mut ProfilePort, doc: &OwnedDocument) -> Result<()>;
    fn guard(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        clipboard: bool,
        pixels: bool,
    ) -> Result<Vec<u8>>;
    fn guard_type(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        pixels: bool,
        _context: TypingContext<'_, '_>,
    ) -> Result<(Vec<u8>, bool)> {
        Ok((self.guard(field, input, false, pixels)?, false))
    }
    /// The same guard for a legacy click. A surface that owns the display
    /// also samples the passive observer's crop under that grab.
    fn guard_click(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        _feedback: &mut ClickFeedback,
    ) -> Result<()> {
        self.guard(field, input, false, false).map(drop)
    }
    fn clipboard_vacant(self) -> Result<()>;
    fn successor(self, port: &mut ProfilePort, doc: &OwnedDocument) -> Result<OwnedDocument>;
}

impl EditSurface for OwnedSurface<'_> {
    fn witness(&self) -> &x11::Witness {
        self.2
    }

    fn confirm(self) -> Result<()> {
        self.0.recheck()?;
        self.0.confirm(self.1, self.2, true)
    }

    fn hover_motion(
        self,
        field: &BrowserField,
        admit: impl FnOnce() -> Result<()>,
    ) -> Result<x11::HoverMotion> {
        self.confirm()?;
        x11::owned_hover_motion(self.1, self.2, field.center(), admit)
    }

    fn check_document(self, port: &mut ProfilePort, doc: &OwnedDocument) -> Result<()> {
        port.check_owned_document(self.0, self.1, self.2, doc)
    }

    fn guard(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        clipboard: bool,
        pixels: bool,
    ) -> Result<Vec<u8>> {
        guard_owned(self, field, input, clipboard, pixels, None)
    }

    fn guard_click(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        feedback: &mut ClickFeedback,
    ) -> Result<()> {
        guard_owned(self, field, input, false, false, Some(feedback)).map(drop)
    }

    fn guard_type(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        pixels: bool,
        context: TypingContext<'_, '_>,
    ) -> Result<(Vec<u8>, bool)> {
        let TypingContext {
            port,
            doc,
            before,
            window,
        } = context;
        let end = port.port.transport.end();
        let (_, x, w) = self;
        let parked = match port.wait_for_tooltips(
            x,
            w,
            field.bounds(),
            window,
            |popups| {
                if pixels {
                    FeedbackRegion::for_field(field, w, false)?.capture(x, w, popups)
                } else {
                    Ok(Vec::new())
                }
            },
            |port| {
                if !doc.tab_selected || doc.world <= 0 {
                    return Ok(Vec::new());
                }
                let view = port.recheck_after_tooltip(self, doc, field, before)?;
                port.tooltip_parking_points(doc, view)
            },
        )? {
            TypingSurface::Clear(bytes) => return Ok((bytes, false)),
            TypingSurface::Retired(parked) => parked,
        };
        port.recheck_after_tooltip(self, doc, field, before)?;
        let bytes = self
            .guard(field, input, false, pixels)
            .map_err(popup_fault)?;
        require(
            Instant::now() + INSERT_ROOM <= end,
            "browser_tooltip_overlap",
        )?;
        Ok((bytes, parked))
    }

    fn clipboard_vacant(self) -> Result<()> {
        x11::clipboard_vacant(self.1)
    }

    fn successor(self, port: &mut ProfilePort, doc: &OwnedDocument) -> Result<OwnedDocument> {
        port.navigation_successor(self.0, self.1, self.2, doc)
    }
}

fn guard_owned(
    surface: OwnedSurface<'_>,
    field: &BrowserField,
    input: &BrowserInput,
    clipboard: bool,
    pixels: bool,
    feedback: Option<&mut ClickFeedback>,
) -> Result<Vec<u8>> {
    let (_, x, w) = surface;
    x11::grabbed(x, || {
        let popups = x11::browser_surface(x, w)?;
        if clipboard {
            require(popups.is_empty(), "unproved_browser_popup")?;
            surface.clipboard_vacant()?;
        }
        let click = matches!(input, BrowserInput::Click { .. });
        if click {
            require(
                !popups.iter().any(|&rect| x11::covers(rect, field.center())),
                "stale_browser_target",
            )?;
        }
        if let Some(feedback) = feedback {
            feedback.guarded(x, w, popups.is_empty());
        }
        if pixels {
            return FeedbackRegion::for_field(field, w, click)?.capture(x, w, &popups);
        }
        if matches!(input, BrowserInput::Type { .. }) {
            check_browser_text_surface(x, w, &popups, &[field.bounds()])?;
        }
        Ok(Vec::new())
    })
}

// A run click is one handoff of two ordered records. Neither serialization
// nor waiting for the renderer belongs in the reactor's owner critical section.
struct EditTransport<'a, const N: usize> {
    port: &'a mut Port,
    attempted: &'a mut bool,
    method: &'static str,
    params: [Value; N],
}

struct PreparedEdit<'a, const N: usize> {
    port: &'a mut Port,
    attempted: &'a mut bool,
    session: String,
    records: [String; N],
    #[cfg(test)]
    begin: u64,
}

impl<'a, const N: usize> InputTransport<Result<()>> for EditTransport<'a, N> {
    type Prepared = PreparedEdit<'a, N>;
    type Sent = io::Result<usize>;

    fn prepare(self, deadline: Instant) -> Result<Self::Prepared> {
        let port = self.port;
        require(port.valid, "attachment_lost")?;
        port.require_clear_dialog()?;
        require(
            port.owned && matches!(port.transport, Transport::Pipe { .. }),
            "owned_browser_required",
        )?;
        let session = port
            .session
            .clone()
            .ok_or_else(|| Fault::refuse("stale_target"))?;
        let end = deadline.min(port.transport.end());
        port.transport.deadline(end);
        port.transport.live()?;
        let mut id = port.seq;
        require(id.checked_add(N as u64).is_some(), "event_overflow")?;
        let records = self.params.map(|params| {
            id += 1;
            let mut record =
                json!({"id":id,"sessionId":session,"method":self.method,"params":params})
                    .to_string();
            record.push('\0');
            record
        });
        Ok(PreparedEdit {
            port,
            attempted: self.attempted,
            session,
            records,
            #[cfg(test)]
            begin: mono_ns(),
        })
    }

    fn write(ready: &mut Self::Prepared, _: Instant) -> Result<Self::Sent> {
        let Transport::Pipe { writer, .. } = &mut ready.port.transport else {
            unreachable!("prepared owned pipe")
        };
        // ProfilePort::pipe makes this endpoint nonblocking. Bypass Timed::io
        // here: even waiting for POLLOUT would block cancellation.
        let parts = ready.records.each_ref().map(|s| IoSlice::new(s.as_bytes()));
        if Instant::now() >= writer.end {
            return Ok(Err(io::ErrorKind::TimedOut.into()));
        }
        let written = writer.stream.write_vectored(&parts);
        if matches!(written, Ok(n) if n > 0) {
            *ready.attempted = true;
            ready.port.valid = false;
            ready.port.seq += N as u64;
        }
        Ok(written)
    }

    fn finish(ready: Self::Prepared, written: Self::Sent) -> Result<Result<()>> {
        // Zero bytes is known non-delivery. A short write may include the
        // press. Leave the pipe invalid and fence the binding without retry.
        let n = match written {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return Ok(Err(Fault::refuse("child_deadline")));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(Err(Fault::refuse("cdp_send_failed")));
            }
            Err(_) | Ok(0) => {
                ready.port.valid = false;
                return Ok(Err(Fault::refuse("cdp_send_failed")));
            }
            Ok(n) => n,
        };
        require(
            n == ready.records.iter().map(String::len).sum::<usize>(),
            "cdp_send_failed",
        )?;
        let port = ready.port;
        #[cfg(test)]
        let trace_start = port.trace.as_mut().map(|trace| {
            let start = trace.len();
            for record in &ready.records {
                let query: Value = serde_json::from_str(record.trim_end_matches('\0')).unwrap();
                let op = query["params"].get("type").unwrap_or(&query["method"]);
                trace.push(json!({"id":query["id"],"group":port.seq - N as u64 + 1,
                    "method":op,"begin":ready.begin,"ack":null}));
            }
            start
        });
        port.drain_replies(
            &ready.session,
            [true; N],
            port.trace_rpc("other"),
            #[cfg(test)]
            trace_start,
        )?;
        Ok(Ok(()))
    }
}

// Keep delivery separate from proof. In particular a lost release reply
// fences the writer, whereas a lost effect after both replies is unproved.
struct Delivery<'a, 'b> {
    attempted: &'a mut bool,
    window: Option<&'a mut StepWindow<'b>>,
    paint: Option<u64>,
    acknowledged: bool,
    pressed: Vec<u8>,
    verified: Option<FieldValue>,
    // The node that replaced the input target after dispatch, when the
    // verified sample was read from it.
    replaced: Option<BrowserField>,
    // Passive facts of a legacy click. They never decide the delivery.
    feedback: Option<&'a mut ClickFeedback>,
}

impl<'a, 'b> Delivery<'a, 'b> {
    fn new(
        attempted: &'a mut bool,
        window: Option<&'a mut StepWindow<'b>>,
        paint: Option<u64>,
    ) -> Self {
        Self {
            attempted,
            window,
            paint,
            acknowledged: false,
            pressed: Vec::new(),
            verified: None,
            replaced: None,
            feedback: None,
        }
    }

    fn click(&mut self, port: &mut Port, point: [i64; 2]) -> Result<()> {
        if let Some(window) = &mut self.window {
            crate::authority::timed("dispatch_input", || {
                window.dispatch(
                    Input::Browser,
                    EditTransport {
                        port,
                        attempted: self.attempted,
                        method: "Input.dispatchMouseEvent",
                        params: Port::click_params(point),
                    },
                )
            })??;
        } else {
            port.dispatch_click(point, self.attempted)?;
        }
        self.acknowledged = true;
        if let Some(feedback) = &mut self.feedback {
            feedback.acknowledged();
        }
        Ok(())
    }

    fn insert(&mut self, port: &mut Port, text: &str) -> Result<()> {
        let params = json!({"text":text});
        if let Some(window) = &mut self.window {
            crate::authority::timed("dispatch_input", || {
                window.dispatch(
                    Input::Browser,
                    EditTransport {
                        port,
                        attempted: self.attempted,
                        method: "Input.insertText",
                        params: [params],
                    },
                )
            })??;
        } else {
            port.input_rpc("Input.insertText", params, true, self.attempted)?;
        }
        self.acknowledged = true;
        Ok(())
    }

    fn verified(&mut self, value: &FieldValue) {
        if self.window.is_some() {
            self.verified = Some(value.clone());
        }
    }
}

#[derive(Clone, Copy)]
struct FeedbackRegion(u16, u16, u16, u16);

const LOCAL_PAINT: Duration = Duration::from_millis(17);

// Two identical captures can be the same frame of a stepped animation. Watch
// the actual crop in the isolated world across dispatch, paint and readback.
// In particular the focus margin can contain a sibling outside the input.
const WATCH_PAINT: &str = r#"(([l,t,r,b], point, token, timeout) => {
    const key = Symbol.for("standpoint.owned.paint");
    globalThis[key]?.stop();
    const field = document.elementFromPoint(...point);
    if (!field) return false;
    const affects = node => {
        if (!(node instanceof Element) || node.contains(field) || field.contains(node)) return true;
        const rect = node.getBoundingClientRect();
        return rect.left < r && rect.right > l && rect.top < b && rect.bottom > t;
    };
    const quiet = () => !document.getAnimations().some(a =>
        (a.pending || a.playState === "running") && affects(a.effect?.target));
    if (!quiet()) return false;
    const listeners = new AbortController();
    // A trusted click can focus the field and synchronously undo that
    // focus before the first CDP read. Scope the negative witness to the
    // exact edit pin, which is replaced even on another click of this node.
    const edit = Symbol.for("standpoint.owned.edit");
    let click, pin, reverted = false;
    const options = {capture:true, signal:listeners.signal};
    addEventListener("click", e => {
        if (e.isTrusted && e.target === field && document.activeElement === field) {
            click = e;
            pin = globalThis[edit];
            reverted = false;
        }
    }, options);
    addEventListener("blur", e => {
        if (e.isTrusted && e.target === field && click && click.eventPhase !== Event.NONE)
            reverted = true;
    }, options);
    addEventListener("focus", e => {
        if (e.isTrusted && e.target === field && click && click.eventPhase !== Event.NONE)
            reverted = false;
    }, options);
    let frame, timer;
    const stop = () => {
        listeners.abort();
        cancelAnimationFrame(frame);
        clearTimeout(timer);
        delete globalThis[key];
    };
    const sample = () => {
        try {
            if (quiet()) {
                frame = requestAnimationFrame(sample);
                return;
            }
        } catch { /* An incomplete sample cannot establish a quiet crop. */ }
        stop();
    };
    const started = e => { if (affects(e.target)) stop(); };
    for (const name of ["animationstart", "transitionrun"])
        addEventListener(name, started, {capture:true, signal:listeners.signal});
    globalThis[key] = {
        stop: id => { if (id === undefined || id === token) stop(); },
        reverted: (node, id) => id === token && reverted && node === field &&
            pin === globalThis[edit] && pin?.has(node),
        finish: id => {
            if (id !== token) return false;
            stop();
            return quiet();
        }
    };
    // Aborted edits and lost replies must not leave a permanent observer.
    timer = setTimeout(stop, timeout);
    frame = requestAnimationFrame(sample);
    return true;
})"#;

impl FeedbackRegion {
    fn for_field(field: &BrowserField, w: &x11::Witness, click: bool) -> Result<Self> {
        let [l, t, r, b] = field.bounds();
        require(
            0 <= l && l < r && r <= w.width.into() && 0 <= t && t < b && b <= w.height.into(),
            "invalid_expectation_region",
        )?;
        // Include the gap and the focus outline. Text must change inside the field.
        let pad = if click { 8 } else { 0 };
        let left = (l - pad).max(0);
        let top = (t - pad).max(0);
        Ok(Self(
            left as u16,
            top as u16,
            ((r + pad).min(w.width.into()) - left) as u16,
            ((b + pad).min(w.height.into()) - top) as u16,
        ))
    }

    fn capture(self, x: &x11::X, w: &x11::Witness, popups: &[x11::SurfaceRect]) -> Result<Vec<u8>> {
        let Self(l, t, width, height) = self;
        check_browser_text_surface(
            x,
            w,
            popups,
            &[[l.into(), t.into(), (l + width).into(), (t + height).into()]],
        )?;
        x11::captured_region(x, w, (l, t, width, height))
    }

    fn watch(self, port: &mut Port, doc: &OwnedDocument, field: &BrowserField) -> Result<u64> {
        // Project the clipped X11 crop back to the same viewport as the hit.
        let [cx, cy] = field.center();
        let left = i64::from(self.0) + field.point[0] - cx;
        let top = i64::from(self.1) + field.point[1] - cy;
        let bounds = [left, top, left + i64::from(self.2), top + i64::from(self.3)];
        let timeout = port
            .transport
            .end()
            .saturating_duration_since(Instant::now())
            .as_millis();
        require(timeout > 0, "child_deadline")?;
        let token = port.seq;
        let expression = format!(
            r#"{WATCH_PAINT}({},{},"{token}",{timeout})"#,
            json!(bounds),
            json!(field.point)
        );
        Self::check_paint(port, doc, &expression).inspect_err(|_| Self::stop(port, doc, token))?;
        Ok(token)
    }

    fn check_paint(port: &mut Port, doc: &OwnedDocument, expression: &str) -> Result<()> {
        let answer = port.evaluate_in(doc.world, expression)?;
        require(
            answer.get("exceptionDetails").is_none() && answer["result"]["value"] == true,
            "visible_effect_unproved",
        )
    }

    fn stop(port: &mut Port, doc: &OwnedDocument, token: u64) {
        // Preserve the original delivery or proof failure. The renderer timer
        // covers a lost attachment or a deadline that prevents cleanup.
        if port.valid {
            let expression =
                format!(r#"globalThis[Symbol.for("standpoint.owned.paint")]?.stop("{token}")"#);
            let _ = port.evaluate_in(doc.world, &expression);
        }
    }

    fn finish(port: &mut Port, doc: &OwnedDocument, token: u64) -> Result<()> {
        let expression = format!(
            r#"globalThis[Symbol.for("standpoint.owned.paint")]?.finish("{token}") === true"#
        );
        Self::check_paint(port, doc, &expression)
    }

    /// Every run of pixels that differs between the crop before motion and
    /// the crop at the button guard, as crop-relative `[row, left, right)`
    /// in row order. Later feedback can only be credited outside these runs,
    /// pixel for pixel, as the run's own comparison does. `None` marks a
    /// crop of the wrong extent.
    fn moved(self, cold: &[u8], pressed: &[u8]) -> Option<Vec<[u16; 3]>> {
        let width = usize::from(self.2);
        let size = width * usize::from(self.3) * 3;
        if size == 0 || cold.len() != size || pressed.len() != size {
            return None;
        }
        let mut runs: Vec<[u16; 3]> = Vec::new();
        let pixels = cold
            .as_chunks::<3>()
            .0
            .iter()
            .zip(pressed.as_chunks::<3>().0);
        for (i, (before, after)) in pixels.enumerate() {
            if before == after {
                continue;
            }
            let (x, y) = ((i % width) as u16, (i / width) as u16);
            match runs.last_mut() {
                Some(run) if run[0] == y && run[2] == x => run[2] = x + 1,
                _ => runs.push([y, x, x + 1]),
            }
        }
        Some(runs)
    }

    fn verify(
        self,
        cold: &[u8],
        pressed: &[u8],
        end: Instant,
        mut sample: impl FnMut() -> Result<Vec<u8>>,
    ) -> Result<String> {
        let width = usize::from(self.2);
        let size = width * usize::from(self.3) * 3;
        require(
            size != 0 && cold.len() == size && pressed.len() == size,
            "invalid_expectation_region",
        )?;
        let mut candidate: Option<(Instant, Vec<u8>)> = None;
        let mut retry = Backoff::default();
        while Instant::now() < end {
            let pixels = sample()?;
            let now = Instant::now();
            require(pixels.len() == size, "invalid_expectation_region")?;
            if now >= end {
                break;
            }
            if pixels == cold || pixels == pressed {
                candidate = None;
            } else if let Some((since, previous)) = &candidate
                && previous == &pixels
            {
                if now.duration_since(*since) >= LOCAL_PAINT {
                    return Ok(crate::frame::digest(&pixels));
                }
            } else {
                // Pixels already changing during motion can keep fading
                // after the press. Only credit new changes elsewhere.
                let (mut left, mut right, mut top, mut bottom, mut count) = (width, 0, size, 0, 0);
                for (i, pixel) in pixels.as_chunks::<3>().0.iter().enumerate() {
                    if *pixel != pressed.as_chunks::<3>().0[i]
                        && pressed.as_chunks::<3>().0[i] == cold.as_chunks::<3>().0[i]
                    {
                        left = left.min(i % width);
                        right = right.max(i % width);
                        top = top.min(i / width);
                        bottom = bottom.max(i / width);
                        count += 1;
                    }
                }
                candidate =
                    (count >= 6 && right >= left + 2 && bottom >= top + 2).then_some((now, pixels));
            }
            let next = candidate
                .as_ref()
                .map_or(end, |(since, _)| end.min(*since + LOCAL_PAINT));
            retry.wait(next);
        }
        Err(Fault::refuse("visible_effect_unproved"))
    }
}

/// Bounded local facts of one legacy semantic click for the private V1
/// observer: the crop before any motion of the click, the same crop under the
/// grab that guards its button, and the clock of its checked delivery.
/// Collection is passive. A sample that cannot be read is absent evidence and
/// never changes the click.
pub(crate) struct ClickFeedback {
    region: (u16, u16, u16, u16),
    cold: Vec<u8>,
    cold_ns: Option<u64>,
    pressed: Option<(Vec<u8>, u64)>,
    ack_ns: Option<u64>,
}

impl ClickFeedback {
    /// One crop stays small enough to sample under a grab and to compare.
    pub(crate) const PIXELS: usize = 1 << 18;
    /// A pre-button change in more runs than this is not reported.
    const RUNS: usize = 1024;
    // The wire size also depends on the number of digits in each coordinate.
    const MAX_EVIDENCE_BYTES: usize = 4096;

    /// `cold` is the crop of `region` before any motion of this click. A
    /// live sample carries its clock. A crop of the issued publication has none.
    pub(crate) fn new(
        region: (u16, u16, u16, u16),
        cold: Vec<u8>,
        cold_ns: Option<u64>,
    ) -> Option<Self> {
        let pixels = usize::from(region.2) * usize::from(region.3);
        (pixels != 0 && pixels <= Self::PIXELS && cold.len() == pixels * 3).then_some(Self {
            region,
            cold,
            cold_ns,
            pressed: None,
            ack_ns: None,
        })
    }

    /// Sample an editable field's focus crop before the hover of its click.
    /// The caller holds the X grab and read `popups` under it.
    pub(crate) fn for_field(
        x: &x11::X,
        w: &x11::Witness,
        field: &BrowserField,
        popups: &[x11::SurfaceRect],
    ) -> Option<Self> {
        if !field.editable() || field.node.kind == BrowserControl::Select || !popups.is_empty() {
            return None;
        }
        let FeedbackRegion(left, top, width, height) =
            FeedbackRegion::for_field(field, w, true).ok()?;
        if usize::from(width) * usize::from(height) > Self::PIXELS {
            return None;
        }
        let region = (left, top, width, height);
        let cold = x11::captured_region(x, w, region).ok()?;
        Self::new(region, cold, Some(mono_ns()))
    }

    /// Sample the same crop under the grab that guards the button. `clear`
    /// says that no other surface can cover it.
    pub(crate) fn guarded(&mut self, x: &x11::X, w: &x11::Witness, clear: bool) {
        self.pressed = clear
            .then(|| x11::captured_region(x, w, self.region).ok())
            .flatten()
            .map(|rgb| (rgb, mono_ns()));
    }

    /// The checked delivery of this click was acknowledged.
    pub(crate) fn acknowledged(&mut self) {
        self.ack_ns = Some(mono_ns());
    }

    /// The joined facts, or nothing when a sample, its order or the delivery
    /// clock is missing. Pixels stay here. Only digests, the runs that
    /// changed before the button and the clocks leave.
    pub(crate) fn evidence(&self) -> Option<Value> {
        let (pressed, pressed_ns) = self.pressed.as_ref()?;
        let ack_ns = self.ack_ns?;
        if self.cold_ns.is_some_and(|cold| cold > *pressed_ns) || *pressed_ns > ack_ns {
            return None;
        }
        let (left, top, width, height) = self.region;
        let hover = FeedbackRegion(left, top, width, height).moved(&self.cold, pressed)?;
        if hover.len() > Self::RUNS {
            return None;
        }
        let hover = (!hover.is_empty()).then_some(hover);
        let facts = json!({
            "region":[left, top, width, height],
            "cold_sha256":crate::frame::digest(&self.cold),
            "pressed_sha256":crate::frame::digest(pressed),
            "hover":hover,
            "cold_ns":self.cold_ns,
            "pressed_ns":pressed_ns,
            "ack_ns":ack_ns,
        });
        (serde_json::to_vec(&facts).ok()?.len() <= Self::MAX_EVIDENCE_BYTES).then_some(facts)
    }
}

pub(crate) struct BrowserRasterReadback {
    document: OwnedDocument,
    effect: BrowserRasterEffect,
}

enum BrowserRasterEffect {
    Focus(BrowserField, FieldValue),
    Text(BrowserField, FieldValue, String, usize),
    Navigation,
    Key(BrowserField, FieldValue, KeyReadback),
    Selection(BrowserField, FieldValue),
    Dismiss,
    Menu {
        before: Vec<[i64; 4]>,
        region: [i64; 4],
        exposed: std::cell::Cell<bool>,
    },
    Scroll {
        backend: i64,
        before: Vec<ScrollOffset>,
        dx: i16,
        dy: i16,
    },
}

// Passive Lab witness for a narrow case: a uniform opaque canvas crop
// cleared to its own solid CSS background during a trusted click. Never a
// BrowserRasterReadback. The page supplies neither a receipt nor a script.
#[cfg(test)]
pub(crate) struct CanvasProbe {
    document: OwnedDocument,
    token: u64,
    viewport: Viewport,
}

#[cfg(test)]
impl CanvasProbe {
    // Use a private scratch bitmap: requesting a context from the receiver
    // itself could change its rendering mode. A tainted read abstains.
    const ARM: &str = r#"(([x,y,l,t,w,h,before],token) => {
        const key = Symbol.for("standpoint.canvas.probe");
        if (globalThis[key]) return false;
        const c = document.elementFromPoint(x,y);
        if (!(c instanceof HTMLCanvasElement) || c.parentElement !== document.body ||
            c.closest("a,button,[contenteditable]") || devicePixelRatio !== 1) return false;
        const box = c.getBoundingClientRect(), left = l-box.x, top = t-box.y;
        if (![x,y,left,top].every(Number.isInteger) || left<0 || top<0 ||
            left+w>c.width || top+h>c.height || x<l || x>=l+w || y<t || y>=t+h) return false;
        const bg = getComputedStyle(c).backgroundColor;
        const match = /^rgb\((\d+), (\d+), (\d+)\)$/.exec(bg);
        if (!match) return false;
        const background = match.slice(1).map(Number);
        const bitmap = new OffscreenCanvas(w,h).getContext("2d", {willReadFrequently:true});
        bitmap.globalCompositeOperation = "copy";
        const plain = (node, s = getComputedStyle(node)) =>
            s.transform==="none" && s.translate==="none" && s.scale==="none" &&
            s.rotate==="none" && s.zoom==="1" && s.opacity==="1" && s.filter==="none" &&
            s.clipPath==="none" && s.maskImage==="none" && s.mixBlendMode==="normal" &&
            s.boxShadow==="none" &&
            getComputedStyle(node,"::before").content==="none" &&
            getComputedStyle(node,"::after").content==="none";
        // A hit test misses pointer-transparent paint and siblings that
        // overlap the crop away from the button. Recheck on every sample.
        const exposed = () => {
            if (l<0 || t<0 || l+w>innerWidth || t+h>innerHeight ||
                !plain(document.body) || !plain(document.documentElement) ||
                document.querySelector(":modal,:popover-open")) return false;
            for (const node of document.querySelectorAll("*")) {
                if (node===c || node===document.body || node===document.documentElement) continue;
                const r = node.getBoundingClientRect();
                if (r.width>0 && r.height>0 && r.left<l+w && r.top<t+h &&
                    r.right>l && r.bottom>t) return false;
            }
            return true;
        };
        const read = () => {
            const b = c.getBoundingClientRect(), style = getComputedStyle(c);
            if (!c.isConnected || c !== document.elementFromPoint(x,y) ||
                !document.hasFocus() || document.visibilityState !== "visible" ||
                document.getAnimations().length || devicePixelRatio !== 1 ||
                b.x!==box.x || b.y!==box.y || b.width!==box.width || b.height!==box.height ||
                b.width!==c.width || b.height!==c.height || style.backgroundColor!==bg ||
                style.backgroundImage!=="none" || style.padding!=="0px" ||
                style.borderWidth!=="0px" || style.outlineWidth!=="0px" ||
                !plain(c,style) || !exposed()) return null;
            bitmap.drawImage(c,left,top,w,h,0,0,w,h);
            const bytes = bitmap.getImageData(0,0,w,h).data;
            if (bytes.every(v => v===0)) return "clear";
            if (bytes.every((v,i) => i%4===3 ? v===255 : v===before[i%4])) return "before";
            return null;
        };
        if (read()!=="before") return false;
        const controller = new AbortController(), signal = controller.signal;
        const changes = new MutationObserver(() => stop());
        let index = 0, click, result, timer, frame, confirmed = false;
        const stop = () => {
            controller.abort();
            changes.disconnect();
            cancelAnimationFrame(frame);
            clearTimeout(timer);
            delete globalThis[key];
        };
        // Loss of read access or a sampled reversion permanently withdraws
        // this trial, even if a later timer restores the expected pixels.
        const sample = () => {
            try { return read(); } catch { stop(); return null; }
        };
        const confirm = () => {
            if (sample()!=="clear") return stop();
            confirmed = true;
            frame = requestAnimationFrame(confirm);
        };
        // Require the same trusted dispatch at capture and bubble. A later
        // task cannot supply a missing transition, even with identical RGB.
        const capture = e => {
            if (!e.isTrusted) return;
            if (e.type!==["mousedown","mouseup","click"][index++] ||
                e.target!==c || e.clientX!==x || e.clientY!==y || e.button!==0 ||
                e.buttons!==(e.type==="mousedown" ? 1 : 0) || sample()!=="before") return stop();
            if (e.type==="click" && e.pointerType==="mouse") click = e;
        };
        for (const kind of ["mousedown","mouseup","click"])
            addEventListener(kind,capture,{capture:true,passive:true,signal});
        addEventListener("click", e => {
            if (!e.isTrusted) return;
            if (e!==click) return stop();
            result = sample();
            if (result==="clear") frame = requestAnimationFrame(confirm);
        }, {passive:true,signal});
        globalThis[key] = {stop: id => { if (id===token) stop(); }, finish: (id,after) => {
            if (id!==token) return null;
            stop();
            if (!result || sample()!=="clear" || !background.every((v,i)=>v===after[i])) return null;
            if (result==="clear" && !confirmed) return null;
            return result==="clear";
        }};
        changes.observe(document,{subtree:true,childList:true,attributes:true});
        timer = setTimeout(stop, 5000);
        return true;
    })"#;

    fn uniform(rgb: &[u8]) -> Option<&[u8]> {
        let color = rgb.get(..3)?;
        rgb.chunks(3).all(|p| p == color).then_some(color)
    }

    pub(crate) fn arm(
        port: &mut ProfilePort,
        doc: &OwnedDocument,
        witness: &x11::Witness,
        point: (u16, u16),
        region: (u16, u16, u16, u16),
        before: &[u8],
    ) -> Option<Self> {
        let (l, t, w, h) = region;
        if !doc.handoff_eligible() || w == 0 || h == 0 || w > 128 || h > 128 {
            return None;
        }
        let color = Self::uniform(before)?;
        let viewport @ (vw, vh, dx, dy) = port.owned_viewport(doc, witness).ok()?;
        let (x, y) = (f64::from(point.0) - dx, f64::from(point.1) - dy);
        let (l, t) = (f64::from(l) - dx, f64::from(t) - dy);
        if dx.fract() != 0.0
            || dy.fract() != 0.0
            || !(0.0..vw).contains(&x)
            || !(0.0..vh).contains(&y)
            || l < 0.0
            || t < 0.0
            || l + f64::from(w) > vw
            || t + f64::from(h) > vh
        {
            return None;
        }
        let args = json!([x, y, l, t, w, h, color]);
        let token = port.port.seq;
        let expression = format!(r#"{}({args},"{token}")"#, Self::ARM);
        let probe = Self {
            document: doc.clone(),
            token,
            viewport,
        };
        if FeedbackRegion::check_paint(&mut port.port, doc, &expression).is_err() {
            probe.stop(port);
            return None;
        }
        Some(probe)
    }

    pub(crate) fn stop(self, port: &mut ProfilePort) {
        // A lost attachment leaves the renderer's bounded timer as backup.
        if port.port.valid {
            port.owned_deadline();
            let expression = format!(
                r#"globalThis[Symbol.for("standpoint.canvas.probe")]?.stop("{}")"#,
                self.token
            );
            let _ = port.port.evaluate_in(self.document.world, &expression);
        }
    }

    pub(crate) fn check_stopped(port: &mut ProfilePort, doc: &OwnedDocument) -> Result<()> {
        port.owned_deadline();
        FeedbackRegion::check_paint(
            &mut port.port,
            doc,
            r#"!(Symbol.for("standpoint.canvas.probe") in globalThis)"#,
        )
    }

    pub(crate) fn finish(
        &self,
        port: &mut ProfilePort,
        doc: &OwnedDocument,
        witness: &x11::Witness,
        rgb: &[u8],
    ) -> Option<bool> {
        if self.document != *doc || self.viewport != port.owned_viewport(doc, witness).ok()? {
            return None;
        }
        let expression = format!(
            r#"globalThis[Symbol.for("standpoint.canvas.probe")]?.finish("{}",{})"#,
            self.token,
            json!(Self::uniform(rgb)?)
        );
        let answer = port.port.evaluate_in(doc.world, &expression).ok()?;
        answer["result"]["value"].as_bool()
    }
}

impl BrowserRasterReadback {
    pub(crate) fn text_field(&self) -> Option<&BrowserField> {
        match &self.effect {
            BrowserRasterEffect::Text(field, ..) => Some(field),
            _ => None,
        }
    }

    pub(crate) fn text_value_sha256(&self) -> Option<String> {
        match &self.effect {
            BrowserRasterEffect::Text(_, _, value, _) => {
                Some(crate::frame::digest(value.as_bytes()))
            }
            _ => None,
        }
    }

    pub(crate) fn reports_semantic(&self) -> bool {
        match &self.effect {
            BrowserRasterEffect::Menu { exposed, .. } => exposed.get(),
            _ => true,
        }
    }
}

#[derive(Deserialize)]
struct ScrollOffset {
    x: f64,
    y: f64,
    horizontal: bool,
    vertical: bool,
}

struct EditorKey {
    key: &'static str,
    code: &'static str,
    virtual_key: u8,
    modifiers: u8,
}

enum KeyReadback {
    Selection(usize, usize),
    Text(String, usize),
    Focus,
    Vertical(bool),
    History(String),
}

impl EditorKey {
    const CTRL_SHIFT: u8 = 2 | 8;

    fn new(name: &str) -> Option<Self> {
        let (key, code, virtual_key, modifiers) = match name {
            "enter" | "return" => ("Enter", "Enter", 13, 0),
            "tab" => ("Tab", "Tab", 9, 0),
            "shift+tab" => ("Tab", "Tab", 9, 8),
            "left" => ("ArrowLeft", "ArrowLeft", 37, 0),
            "up" => ("ArrowUp", "ArrowUp", 38, 0),
            "right" => ("ArrowRight", "ArrowRight", 39, 0),
            "down" => ("ArrowDown", "ArrowDown", 40, 0),
            "home" => ("Home", "Home", 36, 0),
            "end" => ("End", "End", 35, 0),
            "backspace" => ("Backspace", "Backspace", 8, 0),
            "delete" => ("Delete", "Delete", 46, 0),
            "escape" => ("Escape", "Escape", 27, 0),
            "ctrl+a" => ("a", "KeyA", 65, 2),
            "ctrl+shift+home" => ("Home", "Home", 36, Self::CTRL_SHIFT),
            "ctrl+z" => ("z", "KeyZ", 90, 2),
            "ctrl+y" => ("y", "KeyY", 89, 2),
            _ => return None,
        };
        Some(Self {
            key,
            code,
            virtual_key,
            modifiers,
        })
    }

    fn by_x_keys(keys: &[u32]) -> Option<Self> {
        Self::new(match keys {
            [0xff0d] => "return",
            [0xff09] => "tab",
            [0xffe1, 0xff09] => "shift+tab",
            [0xff51] => "left",
            [0xff52] => "up",
            [0xff53] => "right",
            [0xff54] => "down",
            [0xff50] => "home",
            [0xff57] => "end",
            [0xff08] => "backspace",
            [0xffff] => "delete",
            [0xffe3, 0x61] => "ctrl+a",
            [0xffe3, 0xffe1, 0xff50] => "ctrl+shift+home",
            [0xffe3, 0x7a] => "ctrl+z",
            [0xffe3, 0x79] => "ctrl+y",
            _ => return None,
        })
    }

    fn readback(&self, before: &FieldValue) -> Result<KeyReadback> {
        let (start, end) = before.offsets()?;
        let units = |byte| before.value[..byte].encode_utf16().count();
        let previous = before.value[..start]
            .char_indices()
            .next_back()
            .map_or(start, |(i, _)| i);
        let next = end + before.value[end..].chars().next().map_or(0, char::len_utf8);
        Ok(match self.key {
            "Tab" => KeyReadback::Focus,
            "ArrowUp" => KeyReadback::Vertical(false),
            "ArrowDown" => KeyReadback::Vertical(true),
            "a" => KeyReadback::Selection(0, units(before.value.len())),
            "Home" if self.modifiers == Self::CTRL_SHIFT => {
                let anchor = if before.backward {
                    before.end
                } else {
                    before.start
                };
                KeyReadback::Selection(0, anchor)
            }
            "Backspace" | "Delete" | "Enter" => {
                let (left, right) = match (start == end, self.key) {
                    (true, "Backspace") => (previous, end),
                    (true, "Delete") => (start, next),
                    _ => (start, end),
                };
                let inserted = if self.key == "Enter" { "\n" } else { "" };
                KeyReadback::Text(
                    [&before.value[..left], inserted, &before.value[right..]].concat(),
                    units(left) + inserted.len(),
                )
            }
            "ArrowLeft" | "ArrowRight" | "Home" | "End" => {
                let byte = match self.key {
                    "ArrowLeft" if start == end => previous,
                    "ArrowRight" if start == end => next,
                    "ArrowLeft" => start,
                    "ArrowRight" => end,
                    "Home" => before.value[..start].rfind('\n').map_or(0, |i| i + 1),
                    _ => before.value[end..]
                        .find('\n')
                        .map_or(before.value.len(), |i| end + i),
                };
                KeyReadback::Selection(units(byte), units(byte))
            }
            _ => return Err(Fault::refuse("browser_key_unproved")),
        })
    }
}

impl KeyReadback {
    fn proves(&self, before: &FieldValue, after: &FieldValue) -> bool {
        if before == after {
            return false;
        }
        match self {
            Self::Selection(start, end) => {
                after.focused
                    && before.value == after.value
                    && after.start == *start
                    && after.end == *end
            }
            Self::Text(value, caret) => {
                after.focused
                    && &after.value == value
                    && after.start == *caret
                    && after.end == *caret
            }
            Self::Focus => !after.focused && before.value == after.value,
            Self::Vertical(down) => {
                let line = |value: &FieldValue| {
                    value.offsets().ok().map(|(start, _)| {
                        value.value[..start].bytes().filter(|&b| b == b'\n').count()
                    })
                };
                after.focused
                    && before.value == after.value
                    && after.start == after.end
                    && line(before)
                        .zip(line(after))
                        .is_some_and(|(a, b)| if *down { b > a } else { b < a })
            }
            Self::History(wanted) => {
                after.focused && &after.value == wanted && after.offsets().is_ok()
            }
        }
    }
}

struct BrowserEdit {
    document: OwnedDocument,
    backend: i64,
    before: String,
    after: String,
}

impl FieldValue {
    fn proves_replacement(&self, (value, caret): &(String, usize)) -> bool {
        self.focused && &self.value == value && self.start == *caret && self.end == *caret
    }

    fn offsets(&self) -> Result<(usize, usize)> {
        require(self.start <= self.end, "invalid_field_selection")?;
        let mut units = 0;
        let (mut start, mut end) = (None, None);
        for (byte, ch) in self.value.char_indices().chain([(self.value.len(), '\0')]) {
            if units == self.start {
                start = Some(byte);
            }
            if units == self.end {
                end = Some(byte);
                break;
            }
            units += ch.len_utf16();
        }
        start
            .zip(end)
            .ok_or_else(|| Fault::refuse("invalid_field_selection"))
    }

    fn replace(&self, text: &str) -> Result<(String, usize)> {
        let (start, end) = self.offsets()?;
        let value = [&self.value[..start], text, &self.value[end..]].concat();
        Ok((value, self.start + text.encode_utf16().count()))
    }
}

struct PendingHover {
    motion: Stamp,
    revision: u64,
    session: String,
    field: BrowserField,
    screen: [i64; 2],
    promise: String,
    route: x11::HoverMotion,
}

// A hint for rechecking one already published row. No selector, AX state,
// editable value or pixels are authorized by the hint.
struct FieldScope {
    publication: String,
    sequence: u64,
    revision: u64,
    document: OwnedDocument,
    field: BrowserField,
}

fn simple_policy(sample: &Value) -> bool {
    let Some(attrs) = sample["attrs"].as_object() else {
        return false;
    };
    let mut hints = BTreeMap::new();
    for (name, value) in attrs {
        let Some(value) = value.as_str() else {
            return false;
        };
        if !matches!(
            name.as_str(),
            "aria-label" | "name" | "id" | "autocomplete" | "type"
        ) {
            return false;
        }
        hints.insert(name.clone(), value.to_lowercase());
    }
    sample["simple"] == true
        && hints.get("type").is_none_or(|t| t == "text")
        && hints.get("autocomplete").is_none_or(|a| a == "off")
        && !sensitive(&hints)
}

// Keep the narrow class closed: a single unassociated text box directly
// under an otherwise empty body. In particular a label, datalist, form,
// sibling, custom control, generated content or styled ancestry requires
// the normal inventory. A WeakMap distinguishes a recycled backend ID
// without keeping a detached node or a remote object group alive.
const SIMPLE_FIELD: &str = r#"function(x, y, bind) {
    "use strict";
    const key = Symbol.for("standpoint.owned.scope");
    const old = globalThis[key];
    if (!bind && !old?.has(this)) return {same:false};
    const full = {same:true, simple:false};
    const {head, body, documentElement:html} = document;
    if (!this?.isConnected || this.ownerDocument !== document ||
        this !== document.elementFromPoint(x,y) || !document.hasFocus() ||
        !head || !body || html.children.length !== 2 || html.attributes.length ||
        body.attributes.length || head.attributes.length || head.childNodes.length > 12 ||
        head.getClientRects().length || body.shadowRoot || html.shadowRoot ||
        body.childNodes.length > 4 || body.children.length !== 1 || this.parentElement !== body ||
        this.localName !== "input" || this.type !== "text" || this.form || this.list ||
        this.matches(":disabled") || this.readOnly || this.childNodes.length ||
        this.value.length > 8192 || scrollX || scrollY) return full;
    const space = n => n.nodeType === 3 && !n.data.trim();
    if (![...body.childNodes].every(n => n === this || space(n)) ||
        ![...head.childNodes].every(n => space(n) ||
            (/^(meta|title|script|style)$/.test(n.localName) && !n.children.length && !n.getClientRects().length)) ||
        !this.getAttributeNames().every(n => /^(aria-label|id|name|type|autocomplete|placeholder|value)$/.test(n)) ||
        (this.autocomplete && this.autocomplete !== "off")) return full;
    for (const n of [html,body,this]) {
        const s = getComputedStyle(n);
        if (s.display === "none" || s.visibility !== "visible" || s.opacity !== "1" ||
            s.transform !== "none" || s.clipPath !== "none" || n.getClientRects().length !== 1 ||
            ["::before","::after"].some(p => !["normal","none"].includes(getComputedStyle(n,p).content)))
            return full;
    }
    const attrs = Object.fromEntries(["aria-label","id","name","type","autocomplete"]
        .filter(k => this.hasAttribute(k)).map(k => [k,this.getAttribute(k)]));
    const signature = JSON.stringify(attrs);
    if (signature.length > 8192) return full;
    if (bind) globalThis[key] = new WeakMap([[this,signature]]);
    else if (old.get(this) !== signature) return full;
    const b = this.getBoundingClientRect();
    return {same:true, simple:true, attrs, inner:[innerWidth,innerHeight], bounds:[b.x,b.y,b.width,b.height],
        focused:document.activeElement===this, valueLength:Array.from(this.value).length};
}"#;

// One flattened attachment follows the visible page of an owned browser.
pub(crate) struct ProfilePort {
    fresh: bool,
    gpu_switches: Value,
    port: Port,
    logical: Option<i64>,
    external: bool,
    context: Option<String>,
    need_path: bool,
    owned_target: Option<String>,
    owned_domains_ready: bool,
    lifecycle_events: bool,
    pending_doc: Option<(OwnedDocument, Option<u64>)>,
    clipboard: Option<(OwnedDocument, u64, String)>,
    edit: Option<BrowserEdit>,
    tab_view: Vec<Value>,
    tab_destinations: Vec<(String, String)>,
    local_document: Option<LocalDocument>,
    step_end: Option<Instant>,
    motion: u64,
    pending_hover: Option<PendingHover>,
    deferred_hover_release: Option<String>,
    deferred_h1: Option<h1::Cleanup>,
    deferred_c1: Option<String>,
    scope: Option<FieldScope>,
    download_anchors: Option<(u64, u64)>,
}

impl HoverQualifier for ProfilePort {
    type Target = BrowserField;

    fn qualify_hover(
        &mut self,
        target: &BrowserField,
        motion: Stamp,
        window: &StepWindow<'_>,
    ) -> Result<bool> {
        // The motion already happened. Only consume its own trusted pointer
        // event and stable hit. This proves semantic landing, not inert hover
        // for an accelerated raster profile.
        require(
            self.pending_hover
                .as_ref()
                .is_some_and(|hover| hover.motion == motion),
            "stale_probe",
        )?;
        let result = self.bounded(window.deadline(), |this| {
            this.finish_hover(target, motion, Some(window))
        });
        // A step can expire before bounded invokes finish_hover. Consume
        // the stamp now and release its group when the attachment can read.
        if let Some(hover) = self.pending_hover.take() {
            self.deferred_hover_release = Some(hover.session);
        }
        result.map(|()| true)
    }
}

impl AppLiveness for ProfilePort {
    fn round_trip(&mut self, last_press: Instant, window: &StepWindow<'_>) -> Result<()> {
        window.check()?;
        require(last_press <= Instant::now(), "stale_probe")?;
        let revision = self.port.world_revision;
        let world = self
            .port
            .owned_world
            .as_ref()
            .ok_or_else(rotated_document)?;
        let context = world.context;
        let (url, epoch) = world.observed.as_ref().ok_or_else(rotated_document)?;
        let expected = json!({"visible":true, "url":url, "epoch":epoch, "context":context});
        require(
            self.port.owned
                && !self.external
                && self.owned_domains_ready
                && self.owned_target.as_ref() == Some(&world.target)
                && self.port.session.as_ref() == Some(&world.session)
                && self.port.root_frame.as_ref() == Some(&world.root.frame)
                && self.port.generation == world.root.generation
                && self.port.tabs.as_ref().is_some_and(|tabs| {
                    self.logical == Some(tabs.window)
                        && self.context.as_ref() == Some(&tabs.context)
                        && tabs
                            .targets
                            .iter()
                            .any(|t| t.id == world.target && t.selected)
                }),
            "stale_target",
        )?;
        self.bounded(window.deadline(), |this| {
            let reply = this.port.evaluate_in(context, LIVE_VISIBILITY);
            window.check()?;
            let reply = reply?;
            require(
                this.port.world_revision == revision
                    && this.port.owned_world.as_ref().is_some_and(|w| {
                        this.port
                            .tabs
                            .as_ref()
                            .is_some_and(|tabs| tabs.contains(&w.target))
                    })
                    && reply.get("exceptionDetails").is_none()
                    && reply["result"]["value"] == expected,
                "rotated_document",
            )
        })
    }
}

fn software_renderer_args(
    cmd: &Command,
    policy: impl FnOnce() -> Option<FreshRenderer>,
) -> &'static [&'static str] {
    let args = || cmd.get_args().take_while(|arg| *arg != "--");
    let ozone = args()
        .filter_map(|arg| arg.to_str()?.strip_prefix("--ozone-platform="))
        .last();
    let explicit = args().any(|arg| {
        let name = arg.as_encoded_bytes().split(|byte| *byte == b'=').next();
        matches!(
            name,
            Some(
                b"--use-gl"
                    | b"--use-angle"
                    | b"--use-vulkan"
                    | b"--disable-vulkan"
                    | b"--enable-gpu"
                    | b"--disable-gpu"
                    | b"--disable-gpu-compositing"
                    | b"--enable-gpu-rasterization"
                    | b"--disable-gpu-rasterization"
                    | b"--disable-software-rasterizer"
                    | b"--enable-unsafe-swiftshader"
            )
        )
    });
    if ozone != Some("x11") || explicit || !args().any(|arg| arg == FRESH_BROWSER_BACKGROUNDING) {
        return &[];
    }
    match policy() {
        Some(FreshRenderer::SwiftShader) => {
            &["--use-angle=swiftshader", "--enable-unsafe-swiftshader"]
        }
        Some(FreshRenderer::DisableGpu) => &["--disable-gpu"],
        None => &[],
    }
}

impl ProfilePort {
    pub(crate) fn start_click_trace(
        &mut self,
        entry: Instant,
        child: Option<Instant>,
        direct: bool,
    ) {
        self.port.click_trace = true;
        if direct && self.fresh && self.port.owned && !self.external {
            self.port.click_diagnostic = Some(ClickDiagnostic::new(entry, child));
        }
    }

    pub(crate) fn trace_click_phase(&mut self, phase: &'static str) {
        if let Some(trace) = &mut self.port.click_diagnostic {
            trace.mark(phase, Instant::now());
        }
    }

    pub(crate) fn trace_click_cutoff(&mut self) {
        if let Some(trace) = &mut self.port.click_diagnostic {
            trace.mark("initial_cutoff_ms", self.port.transport.end());
        }
    }

    pub(crate) fn finish_click_trace(&mut self) {
        self.port.click_trace = false;
        if let Some(trace) = self.port.click_diagnostic.take() {
            let record = json!({
                "phases": trace.phases, "route": trace.route,
                "gpu": trace.gpu, "switches": self.gpu_switches,
            });
            let line = format!("standpoint-click-trace {record}\n");
            if line.len() <= 2048 {
                let _ = io::stderr().write_all(line.as_bytes());
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn start_fixture_trace(&mut self) {
        self.port.trace = Some(Vec::new());
        self.port.projection_trace = Some(Vec::new());
    }

    #[cfg(test)]
    pub(crate) fn take_fixture_trace(&mut self) -> (Vec<Value>, Vec<Value>) {
        (
            self.port.trace.take().unwrap(),
            self.port.projection_trace.take().unwrap(),
        )
    }

    #[cfg(test)]
    pub(crate) fn evaluate_browser_fixture(&mut self, expression: &str) -> Result<Value> {
        self.owned_deadline();
        let reply = self.port.call(
            "Runtime.evaluate",
            json!({"expression":expression,"returnByValue":true}),
        )?;
        require(
            reply.get("exceptionDetails").is_none(),
            "browser_fixture_script_failed",
        )?;
        Ok(reply["result"]["value"].clone())
    }

    pub(crate) fn pipe(cmd: &mut Command) -> Result<Self> {
        Self::pipe_with_renderer_policy(cmd, crate::profile::fresh_renderer_policy)
    }

    fn pipe_with_renderer_policy(
        cmd: &mut Command,
        policy: impl FnOnce() -> Option<FreshRenderer>,
    ) -> Result<Self> {
        let (writer, input) = UnixStream::pair()?;
        let (reader, output) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        let input = rustix::io::fcntl_dupfd_cloexec(input, 5).map_err(Fault::runtime)?;
        let output = rustix::io::fcntl_dupfd_cloexec(output, 5).map_err(Fault::runtime)?;
        unsafe extern "C" {
            fn dup2(old: i32, new: i32) -> i32;
        }
        // Both captured sources are CLOEXEC and above Chrome's destination descriptors.
        unsafe {
            cmd.pre_exec(move || {
                if dup2(input.as_raw_fd(), 3) < 0 || dup2(output.as_raw_fd(), 4) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.args(["--remote-debugging-pipe", "--enable-automation"]);
        let fresh = cmd.get_args().any(|arg| arg == FRESH_BROWSER_BACKGROUNDING);
        cmd.args(software_renderer_args(cmd, policy));
        if fresh {
            // Fresh private Xvfb windows can be classified as occluded before the first
            // click. Keep the renderer responsive without waiting for paint on input.
            const PREFIX: &str = "--disable-features=";
            let disabled = cmd
                .get_args()
                .filter_map(|arg| arg.to_str()?.strip_prefix(PREFIX))
                .last()
                .filter(|value| !value.is_empty());
            // Chrome uses the last occurrence, so carry forward Translate or any
            // other disabled features already supplied by the launch path.
            let features = disabled.map_or_else(
                || format!("{PREFIX}CalculateNativeWinOcclusion"),
                |value| format!("{PREFIX}{value},CalculateNativeWinOcclusion"),
            );
            cmd.args([
                "--disable-renderer-backgrounding",
                "--disable-background-timer-throttling",
            ])
            .arg(features);
        }
        let end = Instant::now();
        let mut profile = Self::new(
            Port::new(Transport::Pipe {
                reader: BufReader::new(Timed {
                    stream: reader,
                    end,
                }),
                writer: Timed {
                    stream: writer,
                    end,
                },
                record: Vec::new(),
            }),
            false,
        );
        profile.fresh = fresh;
        Ok(profile)
    }
    fn new(port: Port, external: bool) -> Self {
        Self {
            fresh: false,
            gpu_switches: Value::Null,
            port,
            logical: None,
            external,
            context: None,
            need_path: false,
            owned_target: None,
            owned_domains_ready: false,
            lifecycle_events: false,
            pending_doc: None,
            clipboard: None,
            edit: None,
            tab_view: Vec::new(),
            tab_destinations: Vec::new(),
            local_document: None,
            step_end: None,
            motion: 0,
            pending_hover: None,
            deferred_hover_release: None,
            deferred_h1: None,
            deferred_c1: None,
            scope: None,
            download_anchors: None,
        }
    }
    pub(crate) fn invalidate(&mut self) {
        self.port.valid = false;
        self.clear_owned_world();
    }
    pub(crate) fn clear_owned_world(&mut self) {
        self.scope = None;
        self.download_anchors = None;
        if let Some(hover) = self.pending_hover.take() {
            self.deferred_hover_release = Some(hover.session);
        }
        self.flush_hover_release();
        self.port.clear_owned_world();
    }
    pub(crate) fn owned_world_revision(&self) -> u64 {
        self.port.world_revision
    }
    pub(crate) fn connect(p: &crate::profile::Candidate, w: &x11::Witness) -> Result<Self> {
        p.portable()?;
        let endpoint = p.endpoint()?;
        let port = Port::socket(
            endpoint.0,
            &endpoint.1,
            w,
            child_deadline(4.0, Duration::from_secs(2)),
        )?;
        require(p.endpoint()? == endpoint, "invalid_endpoint")?;
        let mut view = Self::new(port, true);
        let startup_proof = match p.external_switches(w)? {
            Some(proof) => proof,
            None => match view.command_line(p) {
                Err(e) if e.code == "command_line_unavailable" => false,
                result => result?,
            },
        };
        view.need_path = !startup_proof || !p.sole_directory()?;
        Ok(view)
    }
    fn command_line(&mut self, p: &crate::profile::Candidate) -> Result<bool> {
        let cmd = self
            .port
            .rpc("Browser.getBrowserCommandLine", json!({}), false)?;
        let args = cmd["arguments"].as_array().ok_or_else(invalid_cdp_reply)?;
        require(
            args.first()
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
                && args.iter().all(Value::is_string),
            "invalid_cdp_reply",
        )?;
        let verified = p.check_switches(
            args.iter().filter_map(Value::as_str).map(str::as_bytes),
            self.external,
        )?;
        if verified && self.fresh && self.port.owned && !self.external {
            let switches = || {
                args.iter()
                    .skip(1)
                    .filter_map(Value::as_str)
                    .take_while(|arg| *arg != "--")
            };
            let switch = |prefix: &str, allowed: &[&'static str]| match switches()
                .filter_map(|arg| arg.strip_prefix(prefix))
                .last()
            {
                Some(value) => allowed
                    .iter()
                    .copied()
                    .find(|&known| known == value)
                    .unwrap_or("other"),
                None => "absent",
            };
            self.gpu_switches = json!({
                "gl": switch("--use-gl=", &["angle", "desktop", "egl", "swiftshader", "disabled"]),
                "angle": switch("--use-angle=", &["default", "gl", "gles", "vulkan", "swiftshader", "swiftshader-webgl", "null"]),
                "disable_gpu": switches().any(|arg| arg == "--disable-gpu"),
                "unsafe_swiftshader": switches().any(|arg| arg == "--enable-unsafe-swiftshader"),
            });
        }
        Ok(verified)
    }

    fn profile_path(&mut self, p: &crate::profile::Candidate, doc: &Document) -> Result<()> {
        require(doc.url == "chrome://version/", "window_profile_unproved")?;
        let dom = self.port.call("DOM.getDocument", json!({"depth":0}))?;
        let node = self.port.call(
            "DOM.querySelector",
            json!({"nodeId":dom["root"]["nodeId"],"selector":"#profile_path"}),
        )?;
        let value = self.port.call(
            "DOM.describeNode",
            json!({"nodeId":node["nodeId"],"depth":1}),
        )?;
        require(
            value["node"]["children"].as_array().is_some_and(|c| {
                c.len() == 1
                    && c[0]["nodeType"] == 3
                    && c[0]["nodeValue"]
                        .as_str()
                        .map(std::path::Path::new)
                        .is_some_and(|path| {
                            path.is_absolute()
                                && path.file_name() == p.dir.file_name()
                                && path.canonicalize().is_ok_and(|dir| dir == p.dir)
                        })
            }),
            "window_profile_unproved",
        )?;
        p.recheck()
    }

    fn visible(&mut self, target: &str) -> Result<bool> {
        if self.owned_target.as_deref() == Some(target)
            && self.owned_domains_ready
            && self.port.session.is_some()
        {
            let (frames, root) = self.owned_root()?;
            let world = self.port.owned_world(
                target,
                &root,
                frames["frameTree"].get("childFrames").is_none(),
            )?;
            let evaluation = self.port.call(
                "Runtime.evaluate",
                json!({"contextId":world,"expression":"document.visibilityState",
                       "returnByValue":true,"throwOnSideEffect":true}),
            )?;
            require(self.port.generation == root.generation, "rotated_document")?;
            return match field(&evaluation, "/result/value")? {
                "visible" => Ok(true),
                "hidden" => Ok(false),
                _ => Err(Fault::refuse("window_profile_unproved")),
            };
        }
        let session = self.port.attach_page(target)?;
        let mut call = |method, params| self.port.session_rpc(method, params, Some(&session));
        let result = (|| {
            let tree = call("Page.getFrameTree", json!({}))?;
            let frame = field(&tree, "/frameTree/frame/id")?;
            let world = call(
                "Page.createIsolatedWorld",
                json!({"frameId":frame,"worldName":"Standpoint visibility"}),
            )?;
            let id = world["executionContextId"]
                .as_i64()
                .ok_or_else(invalid_cdp_reply)?;
            let evaluation = call(
                "Runtime.evaluate",
                json!({"contextId":id,"expression":"document.visibilityState",
                "returnByValue":true,"throwOnSideEffect":true}),
            )?;
            match field(&evaluation, "/result/value")? {
                "visible" => Ok(true),
                "hidden" => Ok(false),
                _ => Err(Fault::refuse("window_profile_unproved")),
            }
        })();
        if self.port.valid && !matches!(&result, Err(error) if error.code == "stale_target") {
            self.port.detach_page(&session)?;
        }
        result
    }

    fn sample(&mut self, x: &x11::X, w: &x11::Witness, context: &str) -> Result<(i64, Value)> {
        let (window, pages) = self.port.pages(Some(context))?;
        let id = window["windowId"]
            .as_i64()
            .ok_or_else(|| Fault::refuse("window_profile_unproved"))?;
        require(
            self.logical.is_none_or(|old| old == id),
            "window_profile_unproved",
        )?;
        if self.external {
            require(
                profile_bounds(x, w, &window["bounds"])?,
                "window_profile_unproved",
            )?;
        }
        let mut selected = None;
        let sole = pages.len() == 1;
        for page in pages {
            require(page.get("subtype").is_none(), "window_profile_unproved")?;
            if sole || self.visible(field(&page, "/targetId")?)? {
                require(selected.is_none(), "ambiguous_window")?;
                selected = Some((id, page));
            }
        }
        let (window, page) = selected.ok_or_else(|| Fault::refuse("window_profile_unproved"))?;
        if let Some(watch) = &mut self.port.lifecycle {
            watch.pin_startup(field(&page, "/targetId")?, context);
        }
        Ok((window, page))
    }

    fn sample_owned_tabs(&mut self) -> Result<(i64, Value)> {
        let list = self.port.read_query(ReadQuery::Targets)?;
        let rows = list["targetInfos"]
            .as_array()
            .ok_or_else(|| Fault::refuse("invalid_target_list"))?;
        let tabs = self.port.tabs.as_mut().expect("owned tab inventory");
        let window = tabs.window;
        tabs.targets
            .retain(|tab| rows.iter().any(|row| row["targetId"] == tab.id));
        let mut pages = Vec::new();
        for id in tabs.candidates() {
            let tabs = self.port.tabs.as_ref().unwrap();
            if !tabs.eligible(&id) {
                continue;
            }
            let Some(row) = rows
                .iter()
                .find(|row| row["targetId"] == id && tabs.in_context(row))
            else {
                self.port.tabs.as_mut().unwrap().remove(&id);
                continue;
            };
            let result = self.port.read_query(ReadQuery::Window(&id));
            let tabs = self.port.tabs.as_mut().unwrap();
            if result.is_err() && self.port.valid && !tabs.eligible(&id) {
                continue;
            }
            let actual = result?["windowId"]
                .as_i64()
                .ok_or_else(|| Fault::refuse("missing_window"))?;
            if tabs.admit(&id, actual) {
                pages.push((id, row));
            }
        }
        let mut visibility = Vec::new();
        for (id, row) in pages {
            if !self.port.tabs.as_ref().unwrap().contains(&id) {
                continue;
            }
            let result = self.visible(&id);
            if self.port.valid && !self.port.tabs.as_ref().unwrap().contains(&id) {
                continue;
            }
            visibility.push((id, row, result?));
        }
        let tabs = self.port.tabs.as_ref().unwrap();
        let mut selected = None;
        let mut view = Vec::new();
        let mut destinations = Vec::new();
        for (id, row, active) in visibility
            .into_iter()
            .filter(|(id, _, _)| tabs.contains(id))
        {
            if active {
                require(selected.is_none(), "rotated_document")?;
                selected = Some(row.clone());
            }
            view.push(tab_view_row(row, view.len() + 1, active));
            destinations.push((id, row["url"].as_str().unwrap_or_default().to_owned()));
        }
        self.tab_view = view;
        self.tab_destinations = destinations;
        Ok((window, selected.ok_or_else(rotated_document)?))
    }
    pub(crate) fn read(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
    ) -> Result<Value> {
        require(self.port.valid, "attachment_lost")?;
        let end = self.service_deadline(Duration::from_secs(2));
        let starting = !self.external && self.context.is_none();
        if starting {
            self.command_line(p)?;
        }
        loop {
            match self.bracket(p, x, w, |_, _| Ok(())) {
                Err(e) if starting && e.code == "rotated_document" && Instant::now() < end => {
                    continue;
                }
                result => return result.map(|(proof, ())| proof),
            }
        }
    }

    pub(crate) fn during_capture<T>(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        capture: impl FnOnce() -> Result<T>,
    ) -> Result<(Value, T)> {
        self.service_deadline(Duration::from_secs(2));
        self.bracket(p, x, w, |_, _| capture())
    }

    /// The owned fixture shows its entry: the exact URL, then the page title, within 3 s.
    pub(crate) fn ready(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        url: &str,
        title: &str,
    ) -> Result<Value> {
        let end = self.service_deadline(Duration::from_secs(3));
        self.command_line(p)?;
        let watch = self.startup_lifecycle(url, Some(title))?;
        self.with_lifecycle(watch, |this| {
            loop {
                match this.bracket(p, x, w, |_, doc| Ok(doc.url == url)) {
                    Ok((proof, true)) if proof["title"] == title => return Ok(proof),
                    Ok(_) => {}
                    Err(e) if e.code == "rotated_document" => {}
                    Err(e) => return Err(e),
                }
                require(this.port.wait_lifecycle(end, None)?, "wrong_document")?;
            }
        })
    }

    pub(crate) fn owned_ready(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        url: &str,
    ) -> Result<()> {
        let end = self.service_deadline(OWNED_READY_ROOM);
        self.port.owned = true;
        require(self.command_line(p)?, "window_profile_unproved")?;
        // Both normal and modal startup require this browser-level acknowledgement.
        self.port.rpc(
            "Browser.setDownloadBehavior",
            json!({"behavior":"deny","eventsEnabled":true}),
            false,
        )?;
        let watch = self.startup_lifecycle(url, None)?;
        self.with_lifecycle(watch, |this| this.join_owned_ready(p, x, w, url, end))
    }

    pub(crate) fn open_local_document(
        &mut self,
        surface: OwnedSurface<'_>,
        local: LocalDocument,
    ) -> Result<()> {
        let (p, x, w) = surface;
        let before = self.owned_document(p, x, w)?;
        let action = BrowserInput::TabUrl {
            target: before.target.clone(),
            url: local.source.clone(),
        };
        self.local_document = Some(local);
        let (_, offer) = self.tab_projection(&before, false, true);
        self.owned_tab_input(surface, &before, &offer, &action, &mut false)?;
        Ok(())
    }

    fn join_owned_ready(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        url: &str,
        end: Instant,
    ) -> Result<()> {
        loop {
            let ready = match self.owned_document(p, x, w) {
                Ok(doc) if (doc.root.url == "about:blank") == (url == "about:blank") => {
                    Some((doc, None))
                }
                Err(e) if e.code == "js_dialog_open" => self
                    .sample_pending_dialog((p, x, w), Some(url))?
                    .map(|(doc, serial)| (doc, Some(serial))),
                Err(e)
                    if !matches!(
                        e.code.as_str(),
                        "rotated_document" | "unsupported_browser_url"
                    ) =>
                {
                    return Err(e);
                }
                _ => None,
            };
            if let Some((doc, serial)) = ready {
                if self.port.lifecycle.is_none() {
                    self.port
                        .rpc("Target.setDiscoverTargets", json!({"discover":true}), false)?;
                }
                // Begin recording births after synchronous admission of the launch page.
                self.port.tabs = Some(OwnedTabs::new(&doc.context, doc.window, &doc.target));
                self.context = Some(doc.context.clone());
                self.logical = Some(doc.window);
                self.pending_doc = Some((doc, serial));
                return Ok(());
            }
            require(self.port.wait_lifecycle(end, None)?, "wrong_document")?;
        }
    }

    fn startup_lifecycle(
        &mut self,
        url: &str,
        title: Option<&str>,
    ) -> Result<Option<LifecycleWatch>> {
        let result = self
            .port
            .rpc("Target.setDiscoverTargets", json!({"discover":true}), false);
        match result {
            // A CDP implementation can refuse the optional early subscription.
            Err(error) if self.port.valid && error.code == "foreign_or_failed_reply" => Ok(None),
            result => {
                result?;
                Ok(Some(LifecycleWatch::startup(
                    &canonical_navigation_url(url),
                    title,
                )))
            }
        }
    }

    fn with_lifecycle<T>(
        &mut self,
        watch: Option<LifecycleWatch>,
        work: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.port.lifecycle = watch;
        self.port.lifecycle_retry = Backoff::default();
        let result = work(self);
        self.port.lifecycle = None;
        result
    }

    fn navigation_lifecycle(
        &self,
        doc: &OwnedDocument,
        wake: NavigationWake,
    ) -> Option<LifecycleWatch> {
        let session = self.port.session.as_deref()?;
        // The attachment was checked against the target, context and root
        // document before dispatch. Flattened events must keep that session.
        Some(LifecycleWatch::navigation(
            session,
            &doc.root.frame,
            &doc.root.loader,
            wake,
        ))
    }

    fn service_deadline(&mut self, legacy: Duration) -> Instant {
        let mut end = child_deadline(4.0, legacy);
        if let Some(step) = self.step_end {
            end = end.min(step);
        }
        self.port.transport.deadline(end);
        self.flush_hover_release();
        end
    }

    fn bounded<T>(&mut self, end: Instant, work: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        // The transport can still hold the cutoff of a completed request.
        // Only a live enclosing step and the authority budget constrain this one.
        let end = self.step_end.map_or(end, |parent| end.min(parent));
        let remaining = end.saturating_duration_since(Instant::now());
        let end = end.min(child_deadline(4.0, remaining));
        require(Instant::now() < end, "deadline")?;
        let previous = self.port.transport.end();
        let parent = self.step_end.replace(end);
        self.port.transport.deadline(end);
        let result = work(self);
        self.step_end = parent;
        self.port.transport.deadline(previous);
        result
    }

    pub(crate) fn owned_deadline(&mut self) {
        self.service_deadline(Duration::from_secs(2));
    }

    pub(crate) fn clear_download_triggered(&mut self) {
        self.port.download_triggered = false;
    }

    pub(crate) fn download_triggered(&self) -> bool {
        self.port.download_triggered
    }

    fn sample_pending_dialog(
        &mut self,
        (p, x, w): OwnedSurface<'_>,
        startup_url: Option<&str>,
    ) -> Result<Option<(OwnedDocument, u64)>> {
        let Some(dialog) = self.port.dialog.clone() else {
            return Ok(None);
        };
        dialog.frame()?;
        let target = self
            .owned_target
            .clone()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        p.recheck()?;
        p.confirm(x, w, true)?;
        let contexts = self.default_contexts()?;
        let context = field(&contexts, "/defaultBrowserContextId")?;
        // The attached page is already known. Sampling tab visibility would
        // send commands to the paused renderer.
        let reply = self
            .port
            .rpc("Target.getTargetInfo", json!({"targetId":target}), false)?;
        let page = &reply["targetInfo"];
        require(
            page["targetId"] == target
                && page["type"] == "page"
                && page["browserContextId"] == context
                && page.get("subtype").is_none(),
            "stale_browser_target",
        )?;
        let window = self.port.read_query(ReadQuery::Window(&target))?["windowId"]
            .as_i64()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        require(
            self.port.dialog.as_ref() == Some(&dialog)
                && self.logical.is_none_or(|old| old == window)
                && self.port.tabs.as_ref().is_none_or(|tabs| {
                    tabs.window == window
                        && tabs.context == context
                        && tabs
                            .targets
                            .iter()
                            .any(|tab| tab.id == target && tab.selected)
                })
                && (self.port.root_frame.is_some() || startup_url.is_some()),
            "stale_browser_target",
        )?;
        let requested_url = startup_url.unwrap_or(field(page, "/url")?);
        self.pending_dialog_document(window, page, context, requested_url)
    }

    fn pending_dialog_document(
        &self,
        window: i64,
        page: &Value,
        context: &str,
        requested_url: &str,
    ) -> Result<Option<(OwnedDocument, u64)>> {
        let Some(dialog) = &self.port.dialog else {
            return Ok(None);
        };
        let frame = dialog.frame()?;
        let target = field(page, "/targetId")?;
        let page_url = field(page, "/url")?;
        if !qualified_document_url(page_url, self.local_document.as_ref())
            || (page_url == "about:blank") != (requested_url == "about:blank")
        {
            return Ok(None);
        }
        require(
            self.port.session.is_some()
                && self.owned_target.as_deref() == Some(target)
                && dialog.generation == self.port.generation,
            "stale_browser_target",
        )?;
        if let Some(root) = &self.port.root_frame {
            require(
                frame == root && dialog.url == page_url,
                "stale_browser_target",
            )?;
        } else {
            require(
                qualified_document_url(&dialog.url, self.local_document.as_ref()),
                "unsupported_browser_url",
            )?;
            let origin = browser_origin(page_url);
            require(
                dialog.url == page_url
                    || (!origin.is_empty() && browser_origin(&dialog.url) == origin),
                "stale_browser_target",
            )?;
        }
        let (url, fragment) = page_url
            .split_once('#')
            .map_or((page_url, String::new()), |(base, frag)| {
                (base, format!("#{frag}"))
            });
        let frame = self.port.root_frame.clone().unwrap_or_default();
        // The renderer is paused. Retain the sampled page and this dialog's serial
        // without claiming a child tree or a live isolated world.
        let doc = OwnedDocument {
            target: target.to_owned(),
            window,
            context: context.to_owned(),
            frames: json!({"frameTree":{"frame":{"id":frame,"url":url,"urlFragment":fragment}}}),
            root: Document {
                generation: dialog.generation,
                frame,
                loader: String::new(),
                url: url.to_owned(),
            },
            world: 0,
            visibility: 0,
            tab_selected: true,
            history_entry: None,
            history_back: None,
            history_forward: None,
        };
        Ok(Some((doc, dialog.serial)))
    }

    fn dialog_for(&self, doc: &OwnedDocument) -> Result<Option<&JavaScriptDialog>> {
        require(self.port.valid, "attachment_lost")?;
        let Some(dialog) = &self.port.dialog else {
            return Ok(None);
        };
        let frame = dialog.frame()?;
        let root_frame = (!doc.root.frame.is_empty()).then_some(doc.root.frame.as_str());
        let frame_proved = if doc.world == 0 {
            self.pending_doc
                .as_ref()
                .is_some_and(|(pending, serial)| pending == doc && *serial == Some(dialog.serial))
        } else {
            frame_matches(&doc.frames["frameTree"], frame, &dialog.url)
        };
        require(
            self.port.session.is_some()
                && self.owned_target.as_ref() == Some(&doc.target)
                && dialog.generation == doc.root.generation
                && self.port.generation == doc.root.generation
                && self.port.root_frame.as_deref() == root_frame
                && doc.tab_selected
                && frame_proved,
            "stale_browser_target",
        )?;
        Ok(Some(dialog))
    }

    pub(crate) fn dialog_opened(&self, doc: &OwnedDocument) -> Result<Value> {
        let dialog = self
            .dialog_for(doc)?
            .ok_or_else(|| Fault::refuse("js_dialog_open"))?;
        Ok(json!({"kind":"modal_opened","dialog":dialog.kind()}))
    }

    pub(crate) fn capture_document(
        &mut self,
        surface: OwnedSurface<'_>,
        previous: Option<&OwnedDocument>,
    ) -> Result<OwnedDocument> {
        if self.port.dialog.is_none() {
            match self.owned_document(surface.0, surface.1, surface.2) {
                Err(error) if error.code == "js_dialog_open" => {}
                result => return result,
            }
        }
        for doc in previous
            .into_iter()
            .chain(self.pending_doc.as_ref().map(|(doc, _)| doc))
        {
            if matches!(self.dialog_for(doc), Ok(Some(_))) {
                return Ok(doc.clone());
            }
        }
        // A chained launch dialog may arrive before the first live frame tree.
        let startup_url = self.pending_doc.as_ref().and_then(|(doc, serial)| {
            (serial.is_some()
                && doc.root.frame.is_empty()
                && doc.root.generation == self.port.generation)
                .then(|| doc.root.url.clone())
        });
        let (doc, serial) = self
            .sample_pending_dialog(surface, startup_url.as_deref())?
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        self.pending_doc = Some((doc.clone(), Some(serial)));
        Ok(doc)
    }

    pub(crate) fn check_owned_dialog(
        &mut self,
        (p, x, w): OwnedSurface<'_>,
        doc: &OwnedDocument,
    ) -> Result<Option<JavaScriptDialog>> {
        let Some(expected) = self.dialog_for(doc)?.cloned() else {
            return Ok(None);
        };
        p.recheck()?;
        p.confirm(x, w, true)?;
        // The browser-level request can run while the page renderer is paused.
        // Consume queued closure and navigation events before granting a key.
        let reply = self.port.rpc(
            "Target.getTargetInfo",
            json!({"targetId":doc.target}),
            false,
        )?;
        let info = &reply["targetInfo"];
        require(
            self.dialog_for(doc)? == Some(&expected)
                && info["type"] == "page"
                && info["targetId"] == doc.target
                && info["browserContextId"] == doc.context
                && info["url"]
                    .as_str()
                    .is_some_and(|url| frame_url_matches(&doc.frames["frameTree"]["frame"], url)),
            "stale_browser_target",
        )?;
        Ok(Some(expected))
    }

    pub(crate) fn first_paint_pending(
        &mut self,
        doc: &OwnedDocument,
        window: &x11::Witness,
    ) -> PaintReadiness {
        let mut readiness = PaintReadiness::default();
        let Some(world) = self.port.owned_world.as_ref().filter(|world| {
            doc.handoff_eligible()
                && http_navigation_url(&doc.root.url)
                && self.port.session.as_ref() == Some(&world.session)
                && world.context == doc.world
                && world.root == doc.root
                && world.target == doc.target
        }) else {
            return readiness;
        };
        let check_document = !world.first_paint_seen;
        let revision = self.port.world_revision;
        let paint_world = (revision, doc.world);
        let canvas_paint = match &self.port.canvas_paint_world {
            Some((world, paint)) if *world == paint_world => paint,
            _ => &CanvasPaint::Unseen,
        };
        let (check_canvas, watch) = match canvas_paint {
            CanvasPaint::Unseen => (true, None),
            CanvasPaint::Watching(watch) => (
                *watch.frame.lock().unwrap() != CanvasFrame::Painted,
                Some(Arc::clone(watch)),
            ),
            CanvasPaint::Settled => (false, None),
        };
        if !check_document && !check_canvas {
            return readiness;
        }
        let barrier = self.port.paint_barrier_world == Some(paint_world);
        // A matching head stylesheet can block rendering while the document
        // is already interactive. Paint Timing alone is asynchronous and
        // its absence cannot establish that barrier. Active barriers are
        // checked first, so a held stylesheet stays pending whatever the body
        // holds. Once a witnessed barrier clears, its clearance precedes the
        // first paint by a frame or more, so the document stays pending until
        // Paint Timing reports it unless the body is positively empty.
        let sample = self.port.evaluate_in(
            doc.world,
            &format!(
                r#"((checkDocument, barrier, checkCanvas) => {{
                const documentPaint = () => {{
                    if (!PerformanceObserver.supportedEntryTypes.includes("paint"))
                        return null;
                    if (performance.getEntriesByType("paint").some(entry =>
                        entry.name === "first-paint" || entry.name === "first-contentful-paint"))
                        return "painted";
                    if (document.contentType !== "text/html")
                        return null;
                    if (document.readyState !== "complete") {{
                        // The parser has not yet created a body, so the document
                        // has no content to paint.
                        if (document.readyState === "loading" && !document.body &&
                            document.documentElement instanceof HTMLHtmlElement)
                            return "pending";
                        if (!document.head || document.head.children.length > 128)
                            return null;
                        for (const link of document.head.children) {{
                            if (link instanceof HTMLLinkElement && link.rel.trim().toLowerCase() === "stylesheet" &&
                                !link.disabled && !link.title && !link.sheet &&
                                (!link.media || window.matchMedia(link.media).matches) &&
                                link.hasAttribute("href") && /^https?:/.test(link.href) &&
                                !performance.getEntriesByName(link.href, "resource").length)
                                return "pending";
                        }}
                    }}
                    if (barrier && document.documentElement instanceof HTMLHtmlElement) {{
                        const body = document.body;
                        if (!body) return "pending";
                        const inert = ["SCRIPT", "STYLE", "TEMPLATE", "NOSCRIPT", "LINK", "META"];
                        for (const node of body.childNodes) {{
                            if (node.nodeType === Node.TEXT_NODE ? node.data.trim().length > 0 :
                                node.nodeType === Node.ELEMENT_NODE && !inert.includes(node.tagName))
                                return "pending";
                        }}
                    }}
                    return null;
                }};
                // Qualify a solid CSS backdrop and read the canvas content box.
                // The joined X11 frame supplies the evidence of visible paint.
                const solidBackdrop = canvas => {{
                    let node = canvas;
                    for (let depth = 0; node && depth < 32; depth++, node = node.parentElement) {{
                        const style = getComputedStyle(node);
                        if (style.backgroundImage !== "none") return null;
                        const color = /^rgb\((\d+), (\d+), (\d+)\)$/.exec(style.backgroundColor);
                        if (color) return color.slice(1).map(Number);
                        if (style.backgroundColor !== "rgba(0, 0, 0, 0)") return null;
                        if (node === document.documentElement && !style.colorScheme.includes("dark"))
                            return [255, 255, 255];
                    }}
                    return null;
                }};
                const canvasPaint = () => {{
                    if (document.contentType !== "text/html" ||
                        typeof HTMLCanvasElement.prototype.checkVisibility !== "function")
                        return {{rects: [], settled: true}};
                    const canvases = document.getElementsByTagName("canvas");
                    const rects = [];
                    for (let i = 0; i < Math.min(canvases.length, 8); i++) {{
                        const canvas = canvases[i];
                        if (!canvas.width || !canvas.height || canvas.width * canvas.height > 4_194_304 ||
                            !canvas.checkVisibility({{opacityProperty: true, visibilityProperty: true,
                                                     contentVisibilityAuto: true}})) continue;
                        const rect = canvas.getBoundingClientRect();
                        if (rect.right <= 0 || rect.bottom <= 0 || rect.left >= innerWidth || rect.top >= innerHeight ||
                            Math.abs(rect.width - canvas.offsetWidth) > 1 ||
                            Math.abs(rect.height - canvas.offsetHeight) > 1) continue;
                        const style = getComputedStyle(canvas);
                        const paddingLeft = parseFloat(style.paddingLeft);
                        const paddingTop = parseFloat(style.paddingTop);
                        const width = canvas.clientWidth - paddingLeft - parseFloat(style.paddingRight);
                        const height = canvas.clientHeight - paddingTop - parseFloat(style.paddingBottom);
                        if (!(width > 0 && height > 0)) continue;
                        const background = solidBackdrop(canvas);
                        if (background) {{
                            rects.push({{bounds: [rect.left + canvas.clientLeft + paddingLeft,
                                                 rect.top + canvas.clientTop + paddingTop, width, height],
                                        background}});
                        }}
                    }}
                    return {{rects, inner: [innerWidth, innerHeight], settled: document.readyState === "complete"}};
                }};
                const documentState = checkDocument ? documentPaint() : null;
                let canvas = null;
                if (checkCanvas && documentState !== "pending") {{
                    try {{ canvas = canvasPaint(); }} catch {{ /* Keep the document witness. */ }}
                }}
                return {{document: documentState, canvas}};
            }})({check_document}, {barrier}, {check_canvas})"#
            ),
        );
        let Ok(sample) = sample else { return readiness };
        if self.port.world_revision != revision
            || self.port.generation != doc.root.generation
            || sample.get("exceptionDetails").is_some()
        {
            return readiness;
        }
        let sample = &sample["result"]["value"];
        let Some(world) = self.port.owned_world.as_mut() else {
            return readiness;
        };
        match sample["document"].as_str() {
            Some("painted") => {
                world.first_paint_seen = true;
                self.port.paint_barrier_world = None;
            }
            Some("pending") => {
                self.port.paint_barrier_world = Some(paint_world);
                readiness.document_pending = true;
            }
            _ => {}
        }
        let canvas = &sample["canvas"];
        let Some(rects) = canvas["rects"].as_array() else {
            return readiness;
        };
        if rects.is_empty() && canvas["settled"] == true {
            self.port.canvas_paint_world = Some((paint_world, CanvasPaint::Settled));
        }
        if !rects.is_empty()
            && let Ok(metrics) = self.port.read_query(ReadQuery::Metrics)
            && self.port.world_revision == revision
            && let Ok(viewport) = viewport_with_inner(window, &metrics, &canvas["inner"])
        {
            let regions: Vec<_> = rects
                .iter()
                .filter_map(|region| {
                    let bounds = inward_box(finite_box(&region["bounds"]).ok()?, viewport)?;
                    Some(CanvasRegion {
                        bounds: bounds.map(|value| value as usize),
                        background: serde_json::from_value(region["background"].clone()).ok()?,
                    })
                })
                .collect();
            if !regions.is_empty() {
                let watch = watch.unwrap_or_else(|| {
                    let watch = Arc::new(CanvasWatch {
                        until: Instant::now() + CANVAS_PAINT_WINDOW,
                        frame: Mutex::new(CanvasFrame::Pending),
                    });
                    self.port.canvas_paint_world =
                        Some((paint_world, CanvasPaint::Watching(Arc::clone(&watch))));
                    watch
                });
                readiness.canvas = Some((watch, regions));
            }
        }
        readiness
    }

    pub(crate) fn owned_dialog_input(
        &mut self,
        surface: OwnedSurface<'_>,
        doc: &OwnedDocument,
        expected: &JavaScriptDialog,
        accept: bool,
        attempted: &mut bool,
    ) -> Result<Value> {
        require(
            self.check_owned_dialog(surface, doc)?.as_ref() == Some(expected),
            "stale_browser_target",
        )?;
        self.port.transport.live()?;
        let mut params = json!({"accept":accept});
        if accept && let Some(prompt) = &expected.default_prompt {
            params["promptText"] = json!(prompt);
        }
        self.port
            .input_rpc("Page.handleJavaScriptDialog", params, true, attempted)?;
        Ok(json!({"kind":"modal_closed","dialog":expected.kind(),"accepted":accept}))
    }

    pub(crate) fn check_owned_document(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        document: &OwnedDocument,
    ) -> Result<()> {
        let current = if self.can_fuse(document) {
            p.recheck()?;
            p.confirm(x, w, true)?;
            self.fused_document(document)
        } else {
            self.owned_document(p, x, w)
        };
        require(
            self.port
                .tabs
                .as_ref()
                .is_none_or(|tabs| tabs.contains(&document.target)),
            "stale_target",
        )?;
        require(&current? == document, "rotated_document")
    }

    // The full join is still authoritative for discovery, tab changes,
    // subframes, pending births and attachment/world setup.
    fn can_fuse(&self, doc: &OwnedDocument) -> bool {
        !self.external
            && self.port.owned
            && self.port.valid
            && self.port.dialog.is_none()
            && matches!(self.port.transport, Transport::Pipe { .. })
            && doc.handoff_eligible()
            && self.owned_domains_ready
            && self.logical == Some(doc.window)
            && self.context.as_ref() == Some(&doc.context)
            && self.owned_target.as_ref() == Some(&doc.target)
            && self.port.generation == doc.root.generation
            && self.port.root_frame.as_ref() == Some(&doc.root.frame)
            && self.port.owned_world.as_ref().is_some_and(|world| {
                self.port.session.as_ref() == Some(&world.session)
                    && world.target == doc.target
                    && world.root == doc.root
                    && world.context == doc.world
            })
            && self.port.tabs.as_ref().is_some_and(|tabs| {
                tabs.context == doc.context
                    && tabs.window == doc.window
                    && !tabs.creating
                    && tabs.created.is_empty()
                    && tabs.births.is_empty()
                    && matches!(tabs.targets.as_slice(), [t] if t.id == doc.target && t.selected)
            })
    }

    fn unemulated<T>(
        &mut self,
        doc: &OwnedDocument,
        read: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        require(self.can_fuse(doc), "rotated_document")?;
        let revision = self.port.world_revision;
        let session = self.port.session.clone();
        self.port.call(
            "Emulation.setFocusEmulationEnabled",
            json!({"enabled":false}),
        )?;
        let result = read(self);
        self.restore_focus_emulation(session.as_deref())?;
        let value = result?;
        require(
            revision == self.port.world_revision && self.can_fuse(doc),
            "rotated_document",
        )?;
        Ok(value)
    }

    fn enable_focus_emulation(&mut self) -> Result<()> {
        let session = self.port.session.clone();
        self.port
            .call(
                "Emulation.setFocusEmulationEnabled",
                json!({"enabled":true}),
            )
            .map(|_| ())
            .inspect_err(|_| {
                if self.port.session == session && self.port.dialog.is_none() {
                    self.invalidate();
                }
            })
    }

    fn restore_focus_emulation(&mut self, session: Option<&str>) -> Result<()> {
        if self.port.valid
            && session.is_some()
            && self.port.session.as_deref() == session
            && self.port.dialog.is_none()
        {
            self.enable_focus_emulation()?;
        }
        Ok(())
    }

    fn fused_document(&mut self, doc: &OwnedDocument) -> Result<OwnedDocument> {
        self.unemulated(doc, |this| {
            let reply = this.port.evaluate_in(doc.world, LIVE_VISIBILITY)?;
            require(reply.get("exceptionDetails").is_none(), "rotated_document")?;
            this.join_identity(doc, &reply["result"]["value"], None)
        })
    }

    // Every browser-owned member is sampled again. The isolated-world
    // witness can also carry a live field sample from this same bracket.
    fn join_identity(
        &mut self,
        doc: &OwnedDocument,
        status: &Value,
        hit: Option<&BrowserField>,
    ) -> Result<OwnedDocument> {
        let (current, row) =
            self.read_identity(doc, status, hit, |page, _| Ok(tab_view_row(page, 1, true)))?;
        self.tab_view = vec![row];
        self.pending_doc = None;
        Ok(current)
    }

    // Passive reads must not publish a tab view or consume a pending document.
    fn read_identity<T>(
        &mut self,
        doc: &OwnedDocument,
        status: &Value,
        hit: Option<&BrowserField>,
        project: impl FnOnce(&Value, &[Value]) -> Result<T>,
    ) -> Result<(OwnedDocument, T)> {
        use ReadQuery::*;
        require(
            status["visible"] == true && status["context"] == doc.world,
            "foreign_target",
        )?;
        let visibility = status["epoch"].as_u64().ok_or_else(invalid_cdp_reply)?;
        let [contexts, targets, window, frames, history] = if let Some(control) = hit {
            let [contexts, targets, window, frames, history, point] = self.port.read_batch([
                Contexts,
                Targets,
                Window(&doc.target),
                Frames,
                History,
                Hit(control.point),
            ])?;
            require(point["frameId"] == doc.root.frame, "foreign_frame")?;
            require(
                point["backendNodeId"] == control.node.backend,
                "stale_browser_target",
            )?;
            [contexts, targets, window, frames, history]
        } else {
            self.port
                .read_batch([Contexts, Targets, Window(&doc.target), Frames, History])?
        };
        let context = field(&contexts, "/defaultBrowserContextId")?;
        require(context == doc.context, "window_profile_unproved")?;
        let tabs = self
            .port
            .tabs
            .as_ref()
            .ok_or_else(|| Fault::refuse("stale_target"))?;
        let infos = list(&targets, "targetInfos")?;
        let mut pages = infos.iter().filter(|row| row["targetId"] == doc.target);
        let page = pages.next().ok_or_else(|| Fault::refuse("stale_target"))?;
        require(
            pages.next().is_none() && tabs.in_context(page),
            "stale_target",
        )?;
        let window = window["windowId"]
            .as_i64()
            .ok_or_else(|| Fault::refuse("missing_window"))?;
        require(window == tabs.window, "stale_target")?;
        let root = self
            .port
            .document_from(&frames, true, self.port.root_frame.as_deref())?;
        let url = checked_frame_url(page, &root, &frames, self.local_document.as_ref())?;
        require(status["url"] == url, "rotated_document")?;
        let (history_entry, history_back, history_forward) =
            navigation_history(&history, &url, self.local_document.as_ref())?;
        let world = self
            .port
            .owned_world
            .as_ref()
            .ok_or_else(rotated_document)?;
        require(world.root == root && self.can_fuse(doc), "rotated_document")?;
        let current = OwnedDocument {
            target: field(page, "/targetId")?.to_owned(),
            window,
            context: context.to_owned(),
            root,
            frames,
            world: world.context,
            visibility,
            tab_selected: tabs.targets[0].selected,
            history_entry,
            history_back,
            history_forward,
        };
        Ok((current, project(page, infos)?))
    }

    fn owned_root(&mut self) -> Result<(Value, Document)> {
        let frames = self.port.read_query(ReadQuery::Frames)?;
        let root = self.port.document_from(&frames, false, None)?;
        self.port.root_frame = Some(root.frame.clone());
        Ok((frames, root))
    }

    /// Keep a page attachment so navigation events contribute to the document identity.
    pub(crate) fn owned_document(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
    ) -> Result<OwnedDocument> {
        require(!self.external, "owned_browser_required")?;
        self.port.require_clear_dialog()?;
        p.recheck()?;
        p.confirm(x, w, true)?;
        self.sample_document(|this, context| this.sample(x, w, context))
    }

    fn sample_document(
        &mut self,
        initial: impl FnOnce(&mut Self, &str) -> Result<(i64, Value)>,
    ) -> Result<OwnedDocument> {
        let contexts = self.default_contexts()?;
        let context = field(&contexts, "/defaultBrowserContextId")?;
        // Measure the real active tab with focus emulation suspended.
        let mut suspended = None;
        if self.port.session.is_some() {
            let result = self.port.call(
                "Emulation.setFocusEmulationEnabled",
                json!({"enabled":false}),
            );
            if self.port.session.is_some() {
                result?;
                suspended = self.port.session.clone();
            }
        }
        let result = self.sample_document_with_focus_suspended(context, initial, &mut suspended);
        if result.is_err() {
            self.restore_focus_emulation(suspended.as_deref())?;
        }
        result
    }

    fn sample_document_with_focus_suspended(
        &mut self,
        context: &str,
        initial: impl FnOnce(&mut Self, &str) -> Result<(i64, Value)>,
        suspended: &mut Option<String>,
    ) -> Result<OwnedDocument> {
        let (window, page) = if self.port.tabs.is_some() {
            self.sample_owned_tabs()?
        } else {
            initial(self, context)?
        };
        let target = field(&page, "/targetId")?;
        if self.owned_target.as_deref() != Some(target) || self.port.session.is_none() {
            self.owned_target = None;
            self.owned_domains_ready = false;
            self.lifecycle_events = false;
            self.port.clear_owned_world();
            if let Some(session) = self.port.session.take() {
                self.port.root_frame = None;
                self.port.dialog = None;
                self.port.detach_page(&session)?;
            }
            let bound = self.port.bind_target(target, false);
            if bound.is_ok()
                || (matches!(&bound, Err(e) if e.code == "js_dialog_open")
                    && self.port.session.is_some()
                    && self.port.dialog.is_some())
            {
                self.owned_target = Some(target.to_owned());
            }
            bound?;
        }
        if !self.owned_domains_ready {
            self.port.call("DOM.enable", json!({}))?;
            self.port.call("Accessibility.enable", json!({}))?;
            self.port.call("Runtime.enable", json!({}))?;
            let lifecycle = self
                .port
                .call("Page.setLifecycleEventsEnabled", json!({"enabled":true}));
            if !matches!(&lifecycle, Err(error) if self.port.valid && error.code == "foreign_or_failed_reply")
            {
                lifecycle.as_ref().map_err(Clone::clone)?;
            }
            self.lifecycle_events = lifecycle.is_ok();
            self.owned_domains_ready = true;
        }
        let (frames, root) = self.owned_root()?;
        let frame_url = checked_frame_url(&page, &root, &frames, self.local_document.as_ref())?;
        let world = self.port.owned_world(
            target,
            &root,
            frames["frameTree"].get("childFrames").is_none(),
        )?;
        let status = self.port.evaluate_in(
            world,
            &r#"(() => {
                    const key = Symbol.for("standpoint.owned.visibility");
                    if (!(key in globalThis)) {
                        let epoch = 0;
                        document.addEventListener("visibilitychange", () => { epoch += 1; }, true);
                        Object.defineProperty(globalThis, key, {value: Object.assign(() => epoch, {context: $context})});
                    }
                    return {visible: document.visibilityState === "visible", epoch: globalThis[key]()};
                })()"#.replace("$context", &world.to_string()),
        )?;
        let status = &status["result"]["value"];
        require(status["visible"] == true, "foreign_target")?;
        let visibility = status["epoch"].as_u64().ok_or_else(invalid_cdp_reply)?;
        // Structured input also needs page focus when Chrome's omnibox holds it.
        *suspended = None;
        self.enable_focus_emulation()?;
        let (history_entry, history_back, history_forward) = if self.port.tabs.is_some() {
            let history = self.port.read_query(ReadQuery::History)?;
            navigation_history(&history, &frame_url, self.local_document.as_ref())?
        } else {
            (None, None, None)
        };
        require(self.port.generation == root.generation, "rotated_document")?;
        if let Some(current) = &mut self.port.owned_world
            && current.context == world
            && current.root == root
        {
            current.observed = Some((frame_url, visibility));
        }
        self.context = Some(context.to_owned());
        self.logical = Some(window);
        self.pending_doc = None;
        let tab_selected = self.port.tabs.as_ref().is_none_or(|tabs| {
            tabs.targets
                .iter()
                .any(|tab| tab.id == target && tab.selected)
        });
        Ok(OwnedDocument {
            target: target.to_owned(),
            window,
            context: context.to_owned(),
            root,
            frames,
            world,
            visibility,
            tab_selected,
            history_entry,
            history_back,
            history_forward,
        })
    }

    fn tab_shortcuts(&self, doc: &OwnedDocument) -> Vec<&'static str> {
        let count = self.tab_destinations.len();
        let mut shortcuts = Vec::new();
        if let Some(index) = self
            .tab_destinations
            .iter()
            .position(|(id, _)| id == &doc.target)
        {
            if count < MAX_OWNED_TABS {
                shortcuts.push("ctrl+t");
            }
            if count > 1 {
                let (_, next_url) = &self.tab_destinations[(index + 1) % count];
                if qualified_document_url(next_url, self.local_document.as_ref()) {
                    shortcuts.push("ctrl+tab");
                }
                if doc.tab_selected
                    && self.tab_destinations.iter().all(|(id, url)| {
                        id == &doc.target
                            || qualified_document_url(url, self.local_document.as_ref())
                    })
                {
                    shortcuts.push("ctrl+w");
                }
            }
            if doc.tab_selected {
                if doc.history_back.is_some() {
                    shortcuts.push("alt+left");
                }
                if doc.history_forward.is_some() {
                    shortcuts.push("alt+right");
                }
            }
        }
        shortcuts
    }

    pub(crate) fn tab_projection(
        &self,
        doc: &OwnedDocument,
        key: bool,
        typing: bool,
    ) -> (Value, TabOffer) {
        let offer = TabOffer {
            destinations: self.tab_destinations.clone(),
            shortcuts: if key {
                self.tab_shortcuts(doc)
            } else {
                Vec::new()
            },
            navigate: typing && doc.tab_selected && doc.root.url == "about:blank",
        };
        let mut projection = json!({
            "tabs":self.tab_view,
            "tab_shortcuts":offer.shortcuts,
            "tab_url":offer.navigate,
            "tab_selected":doc.tab_selected,
        });
        if doc.handoff_eligible()
            && let Some((world, CanvasPaint::Watching(watch))) = &self.port.canvas_paint_world
            && *world == (self.port.world_revision, doc.world)
            && *watch.frame.lock().unwrap() == CanvasFrame::Unpainted
            && let Some(tab) = projection["tabs"]
                .as_array_mut()
                .and_then(|tabs| tabs.iter_mut().find(|row| row["active"] == true))
        {
            tab["visual_status"] = json!("visual_unpainted");
        }
        (projection, offer)
    }

    pub(crate) fn owned_tab_input(
        &mut self,
        surface: OwnedSurface<'_>,
        doc: &OwnedDocument,
        offer: &TabOffer,
        input: &BrowserInput,
        attempted: &mut bool,
    ) -> Result<(Value, OwnedDocument)> {
        let (p, x, w) = surface;
        require(
            match input {
                BrowserInput::TabKey { keysym, .. } => offer
                    .shortcuts
                    .iter()
                    .any(|key| keysym.eq_ignore_ascii_case(key)),
                BrowserInput::TabUrl { .. } => offer.navigate,
                _ => false,
            },
            "unsupported_capability",
        )?;
        self.check_owned_document(p, x, w, doc)?;
        require(
            offer.destinations == self.tab_destinations
                && self.port.tabs.as_ref().is_some_and(|tabs| {
                    tabs.targets
                        .iter()
                        .map(|tab| &tab.id)
                        .eq(offer.destinations.iter().map(|(id, _)| id))
                }),
            "rotated_document",
        )?;
        x11::grabbed(x, || {
            require(
                x11::browser_surface(x, w)?.is_empty(),
                "unproved_browser_popup",
            )
        })?;
        self.dispatch_tab_input(doc, input, attempted, |this| this.owned_document(p, x, w))
    }

    fn dispatch_tab_input(
        &mut self,
        doc: &OwnedDocument,
        input: &BrowserInput,
        attempted: &mut bool,
        sample: impl FnMut(&mut Self) -> Result<OwnedDocument>,
    ) -> Result<(Value, OwnedDocument)> {
        let watch = match input {
            BrowserInput::TabUrl { url, .. }
                if self
                    .local_document
                    .as_ref()
                    .is_some_and(|local| local.source == *url) =>
            {
                let local = self.local_document.as_ref().unwrap();
                self.navigation_lifecycle(
                    doc,
                    NavigationWake::ExactUrl(Some(local.content.clone())),
                )
            }
            // A loading document can still schedule a refresh. Its load
            // closes that window when the lifecycle subscription is live.
            BrowserInput::TabUrl { .. } => self
                .navigation_lifecycle(doc, NavigationWake::ReplyLoader)
                .map(|watch| watch.require_load(self.lifecycle_events)),
            BrowserInput::TabKey { keysym, .. } if keysym.eq_ignore_ascii_case("alt+left") => {
                doc.history_back.as_ref().and_then(|entry| {
                    self.navigation_lifecycle(
                        doc,
                        NavigationWake::ExactUrl(Some(entry.url.clone())),
                    )
                })
            }
            BrowserInput::TabKey { keysym, .. } if keysym.eq_ignore_ascii_case("alt+right") => {
                doc.history_forward.as_ref().and_then(|entry| {
                    self.navigation_lifecycle(
                        doc,
                        NavigationWake::ExactUrl(Some(entry.url.clone())),
                    )
                })
            }
            _ => None,
        };
        self.with_lifecycle(watch, |this| {
            this.dispatch_watched_tab_input(doc, input, attempted, sample)
        })
    }

    fn dispatch_watched_tab_input(
        &mut self,
        doc: &OwnedDocument,
        input: &BrowserInput,
        attempted: &mut bool,
        mut sample: impl FnMut(&mut Self) -> Result<OwnedDocument>,
    ) -> Result<(Value, OwnedDocument)> {
        let tabs = self.port.tabs.as_mut().expect("owned tab inventory");
        let before: HashSet<_> = tabs.targets.iter().map(|tab| tab.id.clone()).collect();
        let mut next = None;
        let mut switch_url = None;
        let mut navigation = None;
        let mut history = None;
        match input {
            BrowserInput::TabKey { keysym, .. } if keysym.eq_ignore_ascii_case("ctrl+t") => {
                require(before.len() < MAX_OWNED_TABS, "unsupported_capability")?;
                tabs.creating = true;
                let reply = self.port.input_rpc(
                    "Target.createTarget",
                    json!({"url":"about:blank"}),
                    false,
                    attempted,
                );
                let tabs = self.port.tabs.as_mut().expect("owned tab inventory");
                let created = reply.and_then(|reply| {
                    let id = field(&reply, "/targetId")?;
                    require(
                        !before.contains(id) && !tabs.created.contains(id),
                        "foreign_target",
                    )?;
                    Ok(id.to_owned())
                });
                tabs.finish_create(created.as_deref().ok());
                next = Some(created?);
            }
            BrowserInput::TabKey { keysym, .. } if keysym.eq_ignore_ascii_case("ctrl+w") => {
                require(
                    doc.tab_selected && before.len() > 1,
                    "unsupported_capability",
                )?;
                let reply = self.port.input_rpc(
                    "Target.closeTarget",
                    json!({"targetId":doc.target}),
                    false,
                    attempted,
                )?;
                require(reply["success"] == true, "unsettled_browser_input")?;
            }
            BrowserInput::TabKey { keysym, .. } if keysym.eq_ignore_ascii_case("ctrl+tab") => {
                require(before.len() > 1, "unsupported_capability")?;
                let index = tabs
                    .targets
                    .iter()
                    .position(|tab| tab.id == doc.target)
                    .ok_or_else(|| Fault::refuse("stale_target"))?;
                let id = tabs.targets[(index + 1) % tabs.targets.len()].id.clone();
                let (_, url) = self
                    .tab_destinations
                    .get((index + 1) % tabs.targets.len())
                    .filter(|(target, _)| target == &id)
                    .ok_or_else(rotated_document)?;
                switch_url = Some(url.clone());
                self.port.input_rpc(
                    "Target.activateTarget",
                    json!({"targetId":id}),
                    false,
                    attempted,
                )?;
                next = Some(id);
            }
            BrowserInput::TabKey { keysym, .. }
                if keysym.eq_ignore_ascii_case("alt+left")
                    || keysym.eq_ignore_ascii_case("alt+right") =>
            {
                let (operation, entry) = if keysym.eq_ignore_ascii_case("alt+left") {
                    ("back", doc.history_back.as_ref())
                } else {
                    ("forward", doc.history_forward.as_ref())
                };
                let entry = entry
                    .filter(|_| doc.tab_selected)
                    .ok_or_else(unsupported_capability)?;
                self.port.input_rpc(
                    "Page.navigateToHistoryEntry",
                    json!({"entryId":entry.id}),
                    true,
                    attempted,
                )?;
                history = Some((operation, entry));
            }
            BrowserInput::TabUrl { url, .. } => {
                let local = self
                    .local_document
                    .as_ref()
                    .filter(|local| local.source == *url);
                require(
                    doc.tab_selected
                        && doc.root.url == "about:blank"
                        && (local.is_some() || http_navigation_url(url)),
                    "unsupported_capability",
                )?;
                let destination = local.map_or(url, |local| &local.content);
                let reply = self.port.input_rpc(
                    "Page.navigate",
                    json!({"url":destination,"frameId":doc.root.frame}),
                    true,
                    attempted,
                )?;
                require(
                    reply["frameId"] == doc.root.frame
                        && reply.get("errorText").is_none()
                        && reply["isDownload"] != true,
                    "unsettled_browser_input",
                )?;
                let loader = field(&reply, "/loaderId")?;
                require(loader != doc.root.loader, "unsettled_browser_input")?;
                navigation = Some((loader.to_owned(), local.is_some()));
            }
            _ => return Err(Fault::refuse("unsupported_capability")),
        }

        let end = self.service_deadline(Duration::from_secs(4));
        let mut previous_navigation = None;
        loop {
            match sample(self) {
                Ok(mut after) => {
                    let tabs = self.port.tabs.as_mut().unwrap();
                    let ids: HashSet<_> = tabs.targets.iter().map(|tab| tab.id.clone()).collect();
                    let added = ids.difference(&before).count();
                    let removed = before.difference(&ids).count();
                    let active = Some(&after.target) == next.as_ref();
                    let frame = &after.frames["frameTree"]["frame"];
                    let actual = format!(
                        "{}{}",
                        after.root.url,
                        frame["urlFragment"].as_str().unwrap_or("")
                    );
                    // Join the sampled root to the attributed head of the
                    // issued navigation, never to a matching URL alone.
                    let proves_navigation = navigation.as_ref().is_some_and(|(reply, local)| {
                        ids == before
                            && if *local {
                                after.tab_selected
                                    && after.same_page(doc)
                                    && after.root.loader == *reply
                                    && after.history_entry.is_some()
                                    && after.history_entry != doc.history_entry
                                    && self
                                        .local_document
                                        .as_ref()
                                        .is_some_and(|file| file.content == actual)
                            } else {
                                let head = match &self.port.lifecycle {
                                    Some(watch) => watch.settled_head(reply, end),
                                    None => Some(reply.to_owned()),
                                };
                                head.is_some_and(|head| {
                                    after.proves_tab_navigation(doc, &head, &actual)
                                })
                            }
                    });
                    let proves_history = history.is_some_and(|(_, entry)| {
                        ids == before
                            && after.tab_selected
                            && after.same_page(doc)
                            && actual == entry.url
                            && after.history_entry == Some(entry.id)
                    });
                    let effect = if let Some((operation, _)) = history {
                        (proves_history && previous_navigation.as_ref() == Some(&after))
                            .then_some(operation)
                    } else if navigation.is_some() {
                        require(Instant::now() < end, "unsettled_browser_input")?;
                        (proves_navigation && previous_navigation.as_ref() == Some(&after))
                            .then_some("navigate")
                    } else if next.is_none() {
                        (added == 0
                            && removed == 1
                            && !ids.contains(&doc.target)
                            && after.target != doc.target)
                            .then_some("close")
                    } else if next.as_ref().is_some_and(|id| before.contains(id)) {
                        (active
                            && ids == before
                            && switch_url
                                .as_ref()
                                .is_some_and(|url| *url == actual || *url == after.root.url))
                        .then_some("switch")
                    } else {
                        (active && added == 1 && removed == 0 && after.root.url == "about:blank")
                            .then_some("open")
                    };
                    if let Some(operation) = effect {
                        if operation == "switch" {
                            tabs.targets
                                .iter_mut()
                                .find(|tab| tab.id == after.target)
                                .unwrap()
                                .selected = true;
                            after.tab_selected = true;
                        }
                        let mut proof = json!({"kind":"tab_changed","operation":operation,
                                              "before_count":before.len(),"after_count":ids.len()});
                        if navigation.is_some() || history.is_some() {
                            let local = self.local_document.as_ref().and_then(|file| {
                                file.fragment(&actual)
                                    .map(|suffix| format!("{}{suffix}", file.source))
                            });
                            let settled = local.as_deref().unwrap_or(&actual);
                            proof["url_sha256"] = json!(crate::frame::digest(settled.as_bytes()));
                        }
                        return Ok((proof, after));
                    }
                    previous_navigation = (proves_navigation || proves_history).then_some(after);
                }
                Err(e)
                    if matches!(
                        e.code.as_str(),
                        "rotated_document" | "stale_target" | "foreign_or_failed_reply"
                    ) =>
                {
                    previous_navigation = None
                }
                Err(e) => return Err(e),
            }
            require(
                self.port
                    .wait_lifecycle(end, navigation.as_ref().map(|(loader, _)| loader.as_str()))?,
                "unsettled_browser_input",
            )?;
        }
    }

    fn owned_viewport(&mut self, doc: &OwnedDocument, w: &x11::Witness) -> Result<Viewport> {
        let metrics = self.port.read_query(ReadQuery::Metrics)?;
        let reply = self
            .port
            .evaluate_in(doc.world, "[window.innerWidth, window.innerHeight]")?;
        viewport_with_inner(w, &metrics, &reply["result"]["value"])
    }

    /// Resolve a published control in a fresh projection, as `current_control`
    /// does. The fused single-textbox scope proves only its own backend node at
    /// the published point. When the page replaced that node the scope is
    /// spent, so project the whole document once more and let the stable
    /// identity decide. Every later proof binds the returned node.
    pub(crate) fn current_field(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        frame_id: &str,
        sequence: u64,
        published: &BrowserField,
    ) -> Result<(BrowserField, bool)> {
        let scoped = self.scope.is_some();
        let current = match self.owned_fields(doc, w, frame_id, sequence) {
            Err(error) if scoped && error.code == "stale_browser_target" => {
                self.owned_fields(doc, w, frame_id, sequence)?
            }
            current => current?,
        };
        current_control(published, &current).map(|(field, replaced)| (field.clone(), replaced))
    }

    /// A read that fails because the page detached the node: a null sample
    /// from a disconnected element, or a valid renderer that no longer knows
    /// the backend node at all. `replacing_field` proves the detach itself.
    fn detach_candidate(&self, error: &Fault) -> bool {
        error.code == "unproved_browser_field"
            || self.port.valid && error.code == "foreign_or_failed_reply"
    }

    pub(crate) fn owned_fields(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        frame_id: &str,
        sequence: u64,
    ) -> Result<Vec<BrowserField>> {
        require(
            self.port.generation == doc.root.generation,
            "rotated_document",
        )?;
        #[cfg(test)]
        let trace_start = self
            .port
            .projection_trace
            .as_ref()
            .map(|_| (mono_ns(), self.port.seq));
        if let Some(scope) = self.scope.take()
            && scope.publication == frame_id
            && scope.sequence == sequence
            && scope.revision == self.port.world_revision
            && &scope.document == doc
            && self.can_fuse(doc)
        {
            let current = self.scoped_field(doc, w, &scope);
            match current {
                Ok(Some(row)) => {
                    require(
                        scope.revision == self.port.world_revision && self.can_fuse(doc),
                        "rotated_document",
                    )?;
                    #[cfg(test)]
                    if let (Some(trace), Some((begin, previous_id))) =
                        (&mut self.port.projection_trace, trace_start)
                    {
                        trace.push(json!({"route":"scoped","begin":begin,"end":mono_ns(),
                            "previous_id":previous_id,"last_id":self.port.seq,
                            "k":0,"eligible":1,"projected":1,"truncated":false}));
                    }
                    self.scope = Some(scope);
                    return Ok(vec![row]);
                }
                Ok(None) => {}
                Err(e) if self.port.valid && e.code == "foreign_or_failed_reply" => {}
                Err(e) => return Err(e),
            }
            require(
                scope.revision == self.port.world_revision && self.can_fuse(doc),
                "rotated_document",
            )?;
        }
        #[cfg(test)]
        let trace_start = self
            .port
            .projection_trace
            .as_ref()
            .map(|_| (mono_ns(), self.port.seq));
        let revision = self.port.world_revision;
        let ax = self.port.full_ax_tree(Some(&doc.root.frame))?;
        ax_root(list(&ax, "nodes")?, &doc.root.frame)?;
        let dom = self.port.dom_snapshot()?;
        require(
            string(list(&dom, "strings")?, &dom["documents"][0]["frameId"])? == doc.root.frame,
            "foreign_frame",
        )?;
        let view = self.owned_viewport(doc, w)?;
        let window = json!({"id":frame_id,"x":w.x,"y":w.y,"w":w.width,"h":w.height});
        let mut fields = HashMap::new();
        let mut has_download = false;
        let snapshot = element_projection(
            window,
            sequence,
            (&ax, &dom, view),
            (None, None),
            crate::ipc::result_room() / 2,
            Some(&mut fields),
            Some(&mut has_download),
        )?;
        #[cfg(test)]
        let (eligible, mut k) = (fields.len(), 0);
        let result = (|| {
            let mut projected = Vec::new();
            let mut select_room = crate::ipc::result_room() / 3;
            for row in list(&snapshot, "elements")? {
                let Some((mut node, has_list_attribute)) = fields.remove(field(row, "/id")?) else {
                    continue;
                };
                let mut row = row.clone();
                let b = list(&row, "box")?;
                let coordinate = |i: usize| b[i].as_i64().ok_or_else(invalid);
                let bounds = [
                    coordinate(0)?,
                    coordinate(1)?,
                    coordinate(2)?,
                    coordinate(3)?,
                ];
                let point = center_in_view(bounds, view);
                if node.kind == BrowserControl::Activate {
                    #[cfg(test)]
                    {
                        k += 1;
                    }
                    node.activation =
                        self.control_details(doc, node.backend, "activation", point)?;
                    if !safe_activation(&node.activation) {
                        continue;
                    }
                } else if node.kind == BrowserControl::Select {
                    #[cfg(test)]
                    {
                        k += 1;
                    }
                    let id = self.resolve_control(doc, node.backend)?;
                    let projection = self.select_rpc(&id, "project", Value::Null, None)?;
                    if projection.is_null() {
                        continue;
                    }
                    row["focused"] = projection["focused"].clone();
                    let mut details = json!({"select":projection["select"]});
                    let mut bytes = serde_json::to_vec(&details)?.len();
                    while bytes > select_room {
                        let options = details["select"]["options"]
                            .as_array_mut()
                            .ok_or_else(invalid)?;
                        if options.pop().is_none() {
                            break;
                        }
                        details["select"]["options_omitted"] = json!(true);
                        bytes = serde_json::to_vec(&details)?.len();
                    }
                    if bytes > select_room {
                        continue;
                    }
                    select_room -= bytes;
                    row["select"] = details["select"].take();
                } else if node.kind == BrowserControl::SingleLine && row["focused"] == true {
                    #[cfg(test)]
                    {
                        k += 1;
                    }
                    node.activation = self.control_details(doc, node.backend, "enter", point)?;
                }
                if has_list_attribute {
                    #[cfg(test)]
                    {
                        k += 1;
                    }
                    if self.control_details(doc, node.backend, "datalist", point)? == true {
                        // The target ID carries the marker through the public observation shape.
                        let id = field(&row, "/id")?;
                        row["id"] = json!(format!("datalist-{id}"));
                    }
                }
                projected.push(BrowserField::projected(node, point, row));
            }
            let scope = if let [control] = projected.as_slice()
                && !has_download
                && control.node.kind == BrowserControl::SingleLine
                && control.row["role"] == "textbox"
                && control.row["container"].is_null()
                && snapshot["truncated"] == false
                && snapshot["skipped_frames"] == 0
                && self.can_fuse(doc)
                && self.bind_scope(doc, control)?
            {
                Some(FieldScope {
                    publication: frame_id.into(),
                    sequence,
                    revision,
                    document: doc.clone(),
                    field: control.clone(),
                })
            } else {
                None
            };
            Ok((projected, scope))
        })();
        let (fields, scope) = self.release_controls(result)?;
        require(
            revision == self.port.world_revision && self.port.generation == doc.root.generation,
            "rotated_document",
        )?;
        #[cfg(test)]
        if let (Some(trace), Some((begin, previous_id))) =
            (&mut self.port.projection_trace, trace_start)
        {
            trace.push(json!({"route":"full","begin":begin,"end":mono_ns(),
                "previous_id":previous_id,"last_id":self.port.seq,"k":k,
                "eligible":eligible,"projected":fields.len(),"truncated":snapshot["truncated"]}));
        }
        self.scope = scope;
        self.download_anchors = has_download.then_some((doc.root.generation, revision));
        Ok(fields)
    }

    fn bind_scope(&mut self, doc: &OwnedDocument, control: &BrowserField) -> Result<bool> {
        let object = self.resolve_control(doc, control.node.backend)?;
        let [x, y] = control.point;
        let result = self.port.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId":object, "functionDeclaration":SIMPLE_FIELD, "returnByValue":true,
                "arguments":[{"value":x},{"value":y},{"value":true}]
            }),
        )?;
        Ok(result.get("exceptionDetails").is_none() && simple_policy(&result["result"]["value"]))
    }

    fn scoped_field(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        scope: &FieldScope,
    ) -> Result<Option<BrowserField>> {
        use ReadQuery::*;
        let issued = &scope.field;
        let backend = issued.node.backend;
        let [ax, metrics, hit] = self
            .port
            .read_batch([Ax(backend), Metrics, Hit(issued.point)])?;
        require(hit["frameId"] == doc.root.frame, "foreign_frame")?;
        require(hit["backendNodeId"] == backend, "stale_browser_target")?;
        let [x, y] = issued.point;
        let expression =
            format!("({SIMPLE_FIELD}).call(document.elementFromPoint({x},{y}),{x},{y},false)");
        let result = self.port.evaluate_in(doc.world, &expression)?;
        let sample = &result["result"]["value"];
        require(
            result.get("exceptionDetails").is_none() && sample["same"] == true,
            "stale_browser_target",
        )?;
        if !simple_policy(sample) {
            return Ok(None);
        }
        let nodes = list(&ax, "nodes")?;
        if nodes.len() > GRAPH_CAP
            || ax_root(nodes, &doc.root.frame).is_err()
            || nodes.iter().any(|n| {
                !n["ignored"].is_boolean()
                    || property(Some(n), "protected") == true
                    || (n["backendDOMNodeId"] != backend
                        && n["ignored"] == false
                        && !matches!(n["role"]["value"].as_str(), Some("RootWebArea" | "generic")))
            })
        {
            return Ok(None);
        }
        let mut matches = nodes.iter().filter(|n| n["backendDOMNodeId"] == backend);
        let Some(node) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some()
            || node["ignored"] != false
            || node["role"]["value"] != "textbox"
            || property(Some(node), "disabled") == true
            || property(Some(node), "readonly") == true
        {
            return Ok(None);
        }
        let view = viewport_with_inner(w, &metrics, &sample["inner"])?;
        let rect = finite_box(&sample["bounds"])?;
        if rect[0] < 0.0
            || rect[1] < 0.0
            || rect[0] + rect[2] > view.0
            || rect[1] + rect[3] > view.1
        {
            return Ok(None);
        }
        let Some(bounds) = inward_box(rect, view) else {
            return Ok(None);
        };
        let Some(name) = node["name"]["value"].as_str() else {
            return Ok(None);
        };
        let row = element_row(
            node,
            &node_id(&scope.publication, backend),
            name,
            bounds,
            Value::Null,
        );
        // Chrome may omit AX value on an empty input. Keep the published
        // null intact for the exact row comparison below.
        let Some(length) = sample["valueLength"].as_u64() else {
            return Ok(None);
        };
        let same_length = row["value_len"] == length || (length == 0 && row["value_len"].is_null());
        if row["focused"] != sample["focused"] || !same_length {
            return Ok(None);
        }
        let activation = if row["focused"] == true {
            json!({"kind":"script","type":"text"})
        } else {
            Value::Null
        };
        let current = BrowserField::projected(
            BrowserNode {
                backend,
                name: name.to_owned(),
                kind: BrowserControl::SingleLine,
                activation,
            },
            center_in_view(bounds, view),
            row,
        );
        // Even a changed byte count can affect ranking. Let the full reader
        // decide membership whenever any part of the issued row moved.
        Ok((current == *issued).then_some(current))
    }

    fn release_controls<T>(&mut self, result: Result<T>) -> Result<T> {
        let release = self.port.release_objects("standpoint-owned-control");
        result.and_then(|value| release.map(|_| value))
    }

    fn release_hover(&mut self, session: String) -> Result<()> {
        self.release_control_group(session, "standpoint-owned-control")
    }

    fn release_control_group(&mut self, session: String, group: &str) -> Result<()> {
        if !self.port.valid || self.port.session.as_ref() != Some(&session) {
            return Ok(());
        }
        let result = self.port.session_rpc(
            "Runtime.releaseObjectGroup",
            json!({"objectGroup":group}),
            Some(&session),
        );
        if matches!(&result, Err(error) if matches!(error.code.as_str(), "child_deadline" | "js_dialog_open" | DIALOG_IDENTITY_UNRESOLVED))
            && self.port.valid
            && self.port.session.as_ref() == Some(&session)
        {
            if group == c1::GROUP {
                self.deferred_c1 = Some(session);
            } else {
                self.deferred_hover_release = Some(session);
            }
        }
        result.map(|_| ())
    }

    fn flush_hover_release(&mut self) {
        if let Some(session) = self.deferred_hover_release.take() {
            let _ = self.release_hover(session);
        }
        if let Some(pending) = self.deferred_h1.take() {
            let _ = pending.release(self);
        }
        if let Some(session) = self.deferred_c1.take() {
            let _ = self.release_control_group(session, c1::GROUP);
        }
    }

    fn resolve_control(&mut self, doc: &OwnedDocument, backend: i64) -> Result<String> {
        self.resolve_control_in(doc, backend, "standpoint-owned-control")
    }

    fn resolve_control_in(
        &mut self,
        doc: &OwnedDocument,
        backend: i64,
        group: &str,
    ) -> Result<String> {
        let obj = self.port.resolve_node(backend, doc.world, group)?;
        if group == c1::GROUP {
            require(
                obj["object"]["type"] == "object" && obj["object"]["subtype"] == "node",
                "invalid_cdp_reply",
            )?;
        }
        Ok(field(&obj, "/object/objectId")?.to_owned())
    }

    // A press sent to a cold renderer can itself trigger pointer entry and
    // relayout between down and up. Move without a button, witness the actual
    // screen point in the isolated world, then revalidate before pressing.
    pub(crate) fn hover_control(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        control: &BrowserField,
        motion: impl FnOnce() -> Result<x11::HoverMotion>,
    ) -> Result<()> {
        control.refuse_download()?;
        let motion = self.begin_hover(doc, w, control, None, |_| motion())?;
        self.finish_hover(control, motion, None)
    }

    fn begin_hover(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        control: &BrowserField,
        mut window: Option<&mut StepWindow<'_>>,
        send_motion: impl FnOnce(Option<&mut StepWindow<'_>>) -> Result<x11::HoverMotion>,
    ) -> Result<Stamp> {
        require(self.pending_hover.is_none(), "stale_probe")?;
        self.flush_hover_release();
        require(
            self.port.generation == doc.root.generation,
            "rotated_document",
        )?;
        let session = self
            .port
            .session
            .clone()
            .ok_or_else(|| Fault::refuse("stale_target"))?;
        let revision = self.port.world_revision;
        if let Some(window) = window.as_deref_mut() {
            window.prepare_input(Input::Browser)?;
        }
        let [x, y] = control.point;
        let [cx, cy] = control.center();
        let screen = [i64::from(w.x) + cx, i64::from(w.y) + cy];
        let result = (|| {
            let id = self.resolve_control(doc, control.node.backend)?;
            let end = self.port.transport.end();
            let budget = window
                .as_deref()
                .map_or(end, |w| end.min(w.deadline()))
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            let timeout = if window.is_some() {
                budget.min(1000)
            } else {
                // Allow for CDP arming, renderer timer delay, and reply and release.
                budget.saturating_sub(300)
            };
            require(timeout > 0, "child_deadline")?;
            let armed = self.port.call("Runtime.callFunctionOn", json!({
                "objectId":id, "objectGroup":"standpoint-owned-control",
                "arguments":[{"value":x},{"value":y},{"value":timeout},{"value":window.is_some()},
                             {"value":screen[0]},{"value":screen[1]}],
                "functionDeclaration":r#"function(x, y, timeout, run, sx, sy) {
                    if (!this.isConnected || this.ownerDocument !== document) return null;
                    // A page overlay raised by the parked pointer, such as a
                    // link preview card, may cover the point until the pointer
                    // moves. Arm on the unchanged own box; the landing sample
                    // below still requires this node as the hit-test winner.
                    const own = this.getBoundingClientRect();
                    if (!this.contains(document.elementFromPoint(x, y)) &&
                        !(x >= own.left && x < own.right && y >= own.top && y < own.bottom))
                        return null;
                    let landed = false, wrongPoint = false;
                    const sample = new Promise(resolve => {
                        let frame, previous;
                        const finish = value => {
                            removeEventListener("pointermove", moved, true);
                            cancelAnimationFrame(frame);
                            clearTimeout(timer);
                            resolve(value);
                        };
                        const moved = e => {
                            if (!e.isTrusted || e.pointerType !== "mouse" || e.buttons !== 0) return;
                            const {clientX, clientY, screenX, screenY} = e;
                            if (run) {
                                removeEventListener("pointermove", moved, true);
                            } else {
                                // An intermediate move can arrive before the checked X11
                                // landing. A move away also invalidates a pending sample.
                                if (clientX !== x || clientY !== y || screenX !== sx || screenY !== sy) {
                                    cancelAnimationFrame(frame);
                                    previous = null;
                                    landed = false;
                                    wrongPoint = true;
                                    return;
                                }
                                if (landed) return;
                                landed = true;
                            }
                            const sample = () => {
                                const rect = this.getBoundingClientRect();
                                let hit = this.isConnected && document.hasFocus() &&
                                    this.contains(document.elementFromPoint(x, y));
                                // A CSS transition may be in its delay phase
                                // while both the geometry and pixels are still.
                                if (run) for (let n=this; hit && n; n=n.parentElement) {
                                    const animations = n === this ? n.getAnimations({subtree:true}) : n.getAnimations();
                                    if (animations.some(a => a.pending || a.playState === "running"))
                                        hit = false;
                                }
                                if (hit && previous && rect.x === previous.x && rect.y === previous.y &&
                                    rect.width === previous.width && rect.height === previous.height) {
                                    globalThis[Symbol.for("standpoint.owned.hover")] = new WeakSet([this]);
                                    finish({clientX, clientY, screenX, screenY});
                                    return;
                                }
                                previous = hit ? rect : null;
                                frame = requestAnimationFrame(sample);
                            };
                            frame = requestAnimationFrame(sample);
                        };
                        const timer = setTimeout(() => {
                            finish(!run && !landed ? {timeout: wrongPoint ? "point" : "motion"} : null);
                        }, timeout);
                        addEventListener("pointermove", moved, true);
                    });
                    if (run) return sample;
                    return Object.assign(sample, {
                        waitForNativeMotion() {
                            // Count quiet time after the caller has sent native motion.
                            let timer;
                            const quiet = new Promise(resolve => {
                                timer = setTimeout(() => {
                                    if (!landed && !wrongPoint) resolve({quiet: true});
                                }, 150);
                            });
                            return Promise.race([sample, quiet]).finally(() => clearTimeout(timer));
                        }
                    });
                }"#
            }))?;
            let promise = Self::hover_promise(&armed)?.to_owned();
            self.trace_click_phase("arm_ms");
            require(
                self.port.world_revision == revision
                    && self.port.session.as_ref() == Some(&session),
                "rotated_document",
            )?;
            // Arming the listener waited on CDP. Check again at the trusted
            // motion without consuming the later press/release handoff.
            if let Some(window) = window.as_deref_mut() {
                window.prepare_input(Input::Browser)?;
            }
            self.motion = self
                .motion
                .checked_add(1)
                .ok_or_else(|| Fault::refuse("event_overflow"))?;
            let motion = Stamp {
                generation: doc.root.generation,
                sequence: self.motion,
            };
            require(self.port.valid, "attachment_lost")?;
            self.port.require_clear_dialog()?;
            self.port.transport.live()?;
            self.trace_click_phase("native_start_ms");
            let route = send_motion(window);
            self.trace_click_phase("native_end_ms");
            let route = route?;
            if let Some(trace) = &mut self.port.click_diagnostic {
                trace.route = Some(match route {
                    x11::HoverMotion::X11 => "native",
                    x11::HoverMotion::Cdp => "direct_cdp",
                });
            }
            if route == x11::HoverMotion::Cdp {
                self.cdp_hover_motion(control.point)?;
            }
            self.pending_hover = Some(PendingHover {
                motion,
                revision,
                session: session.clone(),
                field: control.clone(),
                screen,
                promise,
                route,
            });
            Ok(motion)
        })();
        if result.is_err() {
            let _ = self.release_hover(session);
        }
        result
    }

    fn hover_promise(reply: &Value) -> Result<&str> {
        reply["result"]["objectId"]
            .as_str()
            .filter(|id| {
                !id.is_empty()
                    && reply.get("exceptionDetails").is_none()
                    && reply["result"]["subtype"] == "promise"
            })
            .ok_or_else(|| click_fault("pre_hover_arm", Fault::refuse("stale_browser_target")))
    }

    fn cdp_hover_motion(&mut self, point: [i64; 2]) -> Result<()> {
        let started = self.port.click_diagnostic.as_ref().map(|_| Instant::now());
        if let (Some(trace), Some(started)) = (&mut self.port.click_diagnostic, started) {
            trace.mark("move_ms", started);
            trace.phases["move_budget_ms"] =
                json!(ClickDiagnostic::offset(started, self.port.transport.end()));
        }
        let result = self
            .port
            .call("Input.dispatchMouseEvent", Port::hover_move_params(point));
        if let (Some(trace), Some(started)) = (&mut self.port.click_diagnostic, started) {
            trace.phases["move_elapsed_ms"] =
                json!(ClickDiagnostic::offset(started, Instant::now()));
            trace.phases["move_ack"] = json!(result.is_ok());
        }
        result.map(|_| ())
    }

    fn finish_hover(
        &mut self,
        target: &BrowserField,
        motion: Stamp,
        window: Option<&StepWindow<'_>>,
    ) -> Result<()> {
        let pending = self
            .pending_hover
            .take()
            .ok_or_else(|| Fault::refuse("stale_probe"))?;
        let original = |port: &Port| {
            port.session.as_ref() == Some(&pending.session)
                && port.generation == motion.generation
                && port.world_revision == pending.revision
        };
        let result = (|| {
            if let Some(window) = window {
                window.check()?;
            }
            require(
                pending.motion == motion && pending.field == *target,
                "stale_probe",
            )?;
            require(original(&self.port), "rotated_document")?;
            let native = window.is_none() && pending.route == x11::HoverMotion::X11;
            let wait = json!({"promiseObjectId":pending.promise,"returnByValue":true});
            let mut reply = if native {
                self.trace_click_phase("quiet_start_ms");
                let reply = self.port.call(
                    "Runtime.callFunctionOn",
                    json!({"objectId":pending.promise,"awaitPromise":true,"returnByValue":true,
                           "functionDeclaration":NATIVE_HOVER_WAIT}),
                );
                self.trace_click_phase("quiet_end_ms");
                reply?
            } else {
                self.port.call("Runtime.awaitPromise", wait.clone())?
            };
            if native
                && reply.get("exceptionDetails").is_none()
                && reply["result"]["value"]["quiet"] == true
            {
                require(original(&self.port), "rotated_document")?;
                self.port.require_clear_dialog()?;
                if let Some(trace) = &mut self.port.click_diagnostic {
                    trace.route = Some("quiet_fallback");
                }
                self.cdp_hover_motion(target.point)?;
                reply = self.port.call("Runtime.awaitPromise", wait)?;
            }
            let sample = &reply["result"]["value"];
            require(
                reply.get("exceptionDetails").is_none() && sample.is_object(),
                "stale_browser_target",
            )
            .map_err(|fault| click_fault("pre_hover_stability", fault))?;
            match sample["timeout"].as_str() {
                Some("motion") => {
                    return Err(click_fault(
                        "pre_hover_motion_timeout",
                        Fault::refuse("stale_browser_target"),
                    ));
                }
                Some("point") => {
                    return Err(click_fault(
                        "pre_hover_point",
                        Fault::refuse("stale_geometry"),
                    ));
                }
                _ => {}
            }
            check_click_point(sample, target.point, pending.screen)
                .map_err(|fault| click_fault("pre_hover_point", fault))?;
            self.trace_click_phase("stability_ms");
            Ok(())
        })();
        let release = self.release_hover(pending.session.clone());
        if let Some(window) = window {
            window.check()?;
        }
        result?;
        release?;
        require(original(&self.port), "rotated_document")
    }

    const CONTROL_DETAILS: &str = r#"function (operation, x, y) {
        if (!this.isConnected || this.ownerDocument !== document ||
            this.matches(":disabled")) return null;
        if (operation === "datalist") {
            return this instanceof HTMLInputElement && this.list instanceof HTMLDataListElement;
        }
        if (!document.hasFocus()) return null;
        const submitKey = Symbol.for("standpoint.owned.submit");
        if (operation === "watch_submit") {
            const form = this.form;
            if (!form) return false;
            globalThis[submitKey]?.abort.abort();
            const abort = new AbortController();
            const watch = {node:this, form, abort, event:null};
            globalThis[submitKey] = watch;
            form.addEventListener("submit", event => {
                if (event.isTrusted && event.submitter === this && event.target === form) watch.event = event;
            }, {capture:true, signal:abort.signal});
            setTimeout(() => {
                abort.abort();
                if (globalThis[submitKey] === watch) delete globalThis[submitKey];
            }, 2000);
            return true;
        }
        if (operation === "watch_effect") {
            const key = Symbol.for("standpoint.owned.effect");
            globalThis[key]?.abort.abort();
            const abort = new AbortController(), signal = abort.signal;
            const watch = {abort, pressed:false, click:null, clicked:false, quiet:true, changed:false};
            // Attribute only records delivered while the trusted click still
            // dispatches. Microtasks of each listener run before its phase ends,
            // even when a handler stops propagation; later tasks run after it.
            const observer = new MutationObserver(() => {
                if (watch.click?.eventPhase) watch.changed = true; else if (!watch.pressed) watch.quiet = false;
            });
            observer.observe(document, {subtree:true, childList:true, attributes:true, characterData:true});
            signal.addEventListener("abort", () => observer.disconnect());
            const own = event => event.isTrusted && this.contains(event.target);
            addEventListener("pointerdown", event => {
                if (!own(event) || watch.pressed) return;
                if (observer.takeRecords().length) watch.quiet = false;
                watch.pressed = true;
            }, {capture:true, signal});
            addEventListener("click", event => {
                if (!watch.pressed || watch.clicked || !own(event)) return;
                observer.takeRecords();
                watch.click = event;
                watch.clicked = true;
            }, {capture:true, signal});
            globalThis[key] = watch;
            setTimeout(() => {
                abort.abort();
                if (globalThis[key] === watch) delete globalThis[key];
            }, 2000);
            return true;
        }
        if (operation === "read_submit") {
            const watch = globalThis[submitKey];
            if (!watch || watch.node !== this) return false;
            watch.abort.abort();
            delete globalThis[submitKey];
            return this.form === watch.form && watch.event?.defaultPrevented === true;
        }
        if (operation === "hit") {
            for (let node = document.elementFromPoint(x, y); node; node = node.parentElement) {
                if (node === this) return true;
                if (!/^(span|div|b|i|em|strong|small|mark|s|u|img|svg|path|g)$/.test(node.localName) ||
                    node.matches("[tabindex],[role],[contenteditable],[onclick],[onmousedown],[onmouseup]")) {
                    return false;
                }
            }
            return false;
        }
        const base = document.querySelector("base[target]");
        const sameTab = target => !target || target.toLowerCase() === "_self";
        const baseTarget = base ? base.getAttribute("target") : "";
        if (this.localName === "a" && this.hasAttribute("href")) {
            const target = this.getAttribute("target") || baseTarget;
            if (!sameTab(target) || this.hasAttribute("download")) return null;
            return {kind:"link", url:this.href, href:this.getAttribute("href"), target,
                    rel:this.getAttribute("rel"), ping:this.getAttribute("ping")};
        }
        const entering = operation === "enter";
        if (entering && document.activeElement !== this) return null;
        const form = this.form;
        let submit = this;
        if (entering && form) {
            submit = Array.from(document.querySelectorAll("button,input")).find(node =>
                node.form === form && /^(submit|image)$/.test(node.type)) || null;
            if (submit && submit.matches(":disabled")) return null;
        }
        if (!form || (!entering && this.type !== "submit")) return {kind:"script", type:this.type};
        const attr = name => submit && submit.hasAttribute("form" + name);
        const target = (attr("target") ? submit.formTarget : form.target) || baseTarget;
        const method = attr("method") ? submit.formMethod : form.method;
        if (!sameTab(target) || !/^(get|post)$/.test(method)) return null;
        return {kind:"form", url:attr("action") ? submit.formAction : form.action, target,
                method, encoding:attr("enctype") ? submit.formEnctype : form.enctype,
                noValidate:form.noValidate || !!(submit && submit.formNoValidate),
                name:submit && submit.name, value:submit && submit.value,
                nativeSelect:!entering && Array.from(form.elements).some(node =>
                    node instanceof HTMLSelectElement && !node.multiple && !node.matches(":disabled"))};
    }"#;

    fn control_details(
        &mut self,
        doc: &OwnedDocument,
        backend: i64,
        operation: &str,
        point: [i64; 2],
    ) -> Result<Value> {
        let id = self.resolve_control(doc, backend)?;
        let mut result = self.port.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId":id, "returnByValue":true,
                "arguments":[{"value":operation},{"value":point[0]},{"value":point[1]}],
                "functionDeclaration":Self::CONTROL_DETAILS
            }),
        )?;
        require(
            result.get("exceptionDetails").is_none(),
            "stale_browser_target",
        )?;
        Ok(result["result"]["value"].take())
    }

    const SELECT_CONTROL: &str = r#"function (operation, argument) {
        const key = Symbol.for("standpoint.owned.select");
        const current = globalThis[key];
        const ready = this.isConnected && this.ownerDocument === document &&
            this instanceof HTMLSelectElement && !this.multiple && !this.matches(":disabled");
        const focused = document.activeElement === this && document.hasFocus();
        const clip = text => {
            const last = text.charCodeAt(119);
            return text.slice(0, text.length > 120 && last >= 0xd800 && last <= 0xdbff ? 119 : 120);
        };
        const optionDetails = option => option ? {
            value: clip(option.value), label: clip(option.label),
        } : {value:"", label:""};
        const omitted = option => option && (option.value.length > 120 || option.label.length > 120);
        if (operation === "project") {
            if (!ready) return null;
            const selected = this.options[this.selectedIndex];
            const options = Array.prototype.slice.call(this.options, 0, 24);
            return {focused, select:{...optionDetails(selected),
                options:options.map(option => ({...optionDetails(option), disabled:option.matches(":disabled")})),
                options_omitted:this.options.length > options.length,
                text_omitted:!!omitted(selected) || options.some(omitted)}};
        }
        if (operation === "read") {
            if (!current || current.node !== this) return null;
            current.abort.abort();
            delete globalThis[key];
            const selected = this.options[this.selectedIndex];
            return ready && selected === current.option && selected.value === current.value &&
                selected.label === current.label && !selected.matches(":disabled") &&
                current.events.join(",") === "input,change"
                ? {...optionDetails(selected), events:current.events} : null;
        }
        if (!ready || !document.hasFocus()) return "stale_browser_target";
        if (operation === "focused") return focused;
        if (operation === "focus") {
            const hit = document.elementFromPoint(...argument);
            if (!this.contains(hit)) return "stale_browser_target";
            if (focused) return "browser_effect_already_present";
            this.focus({preventScroll:true});
            return "sent";
        }
        if (!focused) return "stale_browser_target";
        if (operation === "set") {
            if (!current || current.node !== this || current.index !== this.selectedIndex ||
                this.options[current.wanted] !== current.option || current.option.value !== current.value ||
                current.option.label !== current.label || current.option.matches(":disabled")) {
                return "stale_browser_target";
            }
            this.selectedIndex = current.wanted;
            this.dispatchEvent(new Event("input", {bubbles:true, composed:true}));
            this.dispatchEvent(new Event("change", {bubbles:true}));
            return "sent";
        }
        const index = this.selectedIndex;
        let wanted = -1;
        if (operation === "type") {
            for (let i = 0; i < this.options.length; i++) {
                const option = this.options[i];
                if (option.value !== argument && option.label !== argument) continue;
                if (wanted !== -1) return "browser_option_ambiguous";
                wanted = i;
            }
        } else {
            const forward = argument === "ArrowDown" || argument === "Home";
            const step = forward ? 1 : -1;
            const start = argument === "Home" ? 0 : argument === "End" ? this.options.length - 1 : index + step;
            for (let i = start; i >= 0 && i < this.options.length; i += step) {
                const option = this.options[i];
                if (option.matches(":disabled") || getComputedStyle(option).display === "none") continue;
                wanted = i;
                break;
            }
        }
        if (wanted === -1) return "browser_option_absent";
        const option = this.options[wanted];
        if (option.matches(":disabled")) return "browser_option_disabled";
        if (index === wanted) return "browser_effect_already_present";
        current?.abort.abort();
        const abort = new AbortController();
        const events = [];
        globalThis[key] = {node:this, index, wanted, option, value:option.value, label:option.label, abort, events};
        const record = event => {
            if ((operation === "key" && !event.isTrusted) ||
                this.options[this.selectedIndex] !== option || events.length > 2) return;
            events.push(event.type);
        };
        const listen = {capture:true, signal:abort.signal};
        this.addEventListener("input", record, listen);
        this.addEventListener("change", record, listen);
        if (operation === "key") {
            window.addEventListener("keydown", event => {
                if (event.isTrusted && event.key === argument &&
                    (event.target !== this || !this.isConnected || this.options[wanted] !== option ||
                        this.selectedIndex !== index || option.matches(":disabled"))) {
                    event.preventDefault();
                    event.stopImmediatePropagation();
                }
            }, listen);
        }
        setTimeout(() => {
            abort.abort();
            if (globalThis[key]?.abort === abort) delete globalThis[key];
        }, 2000);
        return "ready";
    }"#;

    fn select_rpc(
        &mut self,
        id: &str,
        operation: &str,
        argument: Value,
        attempted: Option<&mut bool>,
    ) -> Result<Value> {
        let params = json!({
            "objectId":id, "returnByValue":true,
            "arguments":[{"value":operation},{"value":argument}],
            "functionDeclaration":Self::SELECT_CONTROL
        });
        let mut reply = if let Some(attempted) = attempted {
            self.port
                .input_rpc("Runtime.callFunctionOn", params, true, attempted)?
        } else {
            self.port.call("Runtime.callFunctionOn", params)?
        };
        require(
            reply.get("exceptionDetails").is_none(),
            "stale_browser_target",
        )?;
        Ok(reply["result"]["value"].take())
    }

    fn select_input(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
        input: &BrowserInput,
        attempted: &mut bool,
    ) -> Result<Value> {
        let result = (|| {
            surface.check_document(self, doc)?;
            surface.guard(field, input, false, false)?;
            let id = self.resolve_control(doc, field.node.backend)?;
            let (operation, argument, key) = match input {
                BrowserInput::Click { .. } => ("focus", json!(field.point), None),
                BrowserInput::Type { text, .. } => {
                    require(
                        crate::action::valid_text(text, false),
                        "invalid_browser_text",
                    )?;
                    ("type", json!(text), None)
                }
                BrowserInput::Key { keysym, .. } => {
                    let key = EditorKey::new(&keysym.to_ascii_lowercase())
                        .filter(|key| matches!(key.key, "ArrowDown" | "ArrowUp" | "Home" | "End"))
                        .ok_or_else(unsupported_capability)?;
                    ("key", json!(key.key), Some(key))
                }
                _ => return Err(unsupported_capability()),
            };
            if operation != "focus" {
                let ready = self.select_rpc(&id, operation, argument.clone(), None)?;
                require(ready == "ready", select_refusal(&ready))?;
            }
            if let Some(key) = key {
                self.port.dispatch_key(&key, attempted)?;
            } else {
                let operation = if operation == "type" {
                    "set"
                } else {
                    operation
                };
                let sent = self.select_rpc(&id, operation, argument, Some(attempted))?;
                if sent != "sent" {
                    let status = select_refusal(&sent);
                    if sent.is_string() {
                        *attempted = false;
                    }
                    return Err(Fault::refuse(status));
                }
            }
            let readback = (|| {
                let value = self.select_rpc(
                    &id,
                    if operation == "focus" {
                        "focused"
                    } else {
                        "read"
                    },
                    Value::Null,
                    None,
                )?;
                let effect = if operation == "focus" && value == true {
                    json!({"kind":"focused_control"})
                } else if value["events"] == json!(["input", "change"])
                    && value["label"].is_string()
                    && value["value"].is_string()
                {
                    json!({"kind":"select_value","selected":value})
                } else {
                    return Err(Fault::refuse("unsettled_browser_input"));
                };
                surface.check_document(self, doc)?;
                Ok(effect)
            })();
            Ok(readback.unwrap_or_else(unproved))
        })();
        self.release_controls(result)
    }

    fn field_value(&mut self, doc: &OwnedDocument, control: &BrowserField) -> Result<FieldValue> {
        self.bound_field(doc, control, FieldBinding::Inspect)
    }

    fn bound_field(
        &mut self,
        doc: &OwnedDocument,
        control: &BrowserField,
        binding: FieldBinding,
    ) -> Result<FieldValue> {
        serde_json::from_value(self.field_sample(doc, control, false, binding, None)?)
            .map_err(|_| Fault::refuse("unproved_browser_field"))
    }

    fn field_sample(
        &mut self,
        doc: &OwnedDocument,
        control: &BrowserField,
        join: bool,
        binding: FieldBinding,
        paint: Option<u64>,
    ) -> Result<Value> {
        let obj =
            self.port
                .resolve_node(control.node.backend, doc.world, "standpoint-owned-field")?;
        let result = field(&obj, "/object/objectId").and_then(|id| self.port.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId":id, "returnByValue":true,
                "arguments":[{"value":join},{"value":control.point},{"value":binding},
                             {"value":paint.map(|token| token.to_string())}],
                "functionDeclaration":r#"function (join, point, binding, token) {
                const sample = () => {
                if (!this.isConnected || this.ownerDocument !== document ||
                    !document.hasFocus() || this.matches(":disabled") || this.readOnly ||
                    (this.localName !== "textarea" &&
                     !(this.localName === "input" && /^(text|search|tel|url)$/.test(this.type))) ||
                    this.value.length > 8192) return null;
                for (let node = this; node; node = node.parentElement) {
                    const hints = ["name", "id", "aria-label"].map(k => node.getAttribute(k) || "")
                        .join("").toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
                    const tokens = (node.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
                    if ((node.getAttribute("type") || "").toLowerCase() === "password" ||
                        /password|creditcard|cardnumber|ccnumber|onetimecode|otp|cvv|cvc/.test(hints) ||
                        tokens.some(t => /^(?:one-time-code|current-password|new-password)$/.test(t) ||
                                         t.startsWith("cc-"))) return null;
                }
                return {focused:document.activeElement === this, value:this.value,
                        start:this.selectionStart, end:this.selectionEnd,
                        backward:this.selectionDirection === "backward"};
                };
                const key = Symbol.for("standpoint.owned.edit");
                const landed = globalThis[Symbol.for("standpoint.owned.hover")]?.has(this) === true;
                const recheck = binding === "recheck" || binding === "after_tooltip";
                const same = (binding !== "pin_click" || landed) &&
                    (!recheck || globalThis[key]?.has(this) === true);
                if (binding === "after_tooltip") {
                    if (!same || document.elementFromPoint(...point) !== this) return null;
                    const {x, y, width, height} = this.getBoundingClientRect();
                    return {field:sample(), bounds:[x, y, width, height]};
                }
                if (same && (binding === "pin_click" || binding === "pin_type"))
                    globalThis[key] = new WeakSet([this]);
                if (!join) return same ? sample() : null;
                return {...$visibility, field:sample(), pageFocus:document.hasFocus(), same,
                    reverted:token !== null && globalThis[Symbol.for("standpoint.owned.paint")]?.reverted(this, token),
                    hit:document.elementFromPoint(...point) === this,
                    landed};
            }"#.replace("$visibility",LIVE_VISIBILITY)
            }),
        ));
        let release = self.port.release_objects("standpoint-owned-field");
        let mut reply = result?;
        release?;
        require(
            reply.get("exceptionDetails").is_none(),
            "unproved_browser_field",
        )?;
        Ok(reply["result"]["value"].take())
    }

    // Both sides of an edit use a fresh, connected backend object. Read the
    // real visibility epoch and the field in one isolated-world call, then
    // fence it with one flight of browser reads. If suspending emulation
    // removed page focus, use the normal emulated field + full document path.
    fn fused_field(
        &mut self,
        doc: &OwnedDocument,
        field: &BrowserField,
        phase: EditRead<'_>,
        confirm: impl FnOnce() -> Result<()>,
    ) -> Result<Option<FieldValue>> {
        if !self.can_fuse(doc) {
            return Ok(None);
        }
        self.unemulated(doc, |this| {
            let (binding, paint) = match phase {
                EditRead::Click => (FieldBinding::PinClick, None),
                EditRead::Type => (FieldBinding::PinType, None),
                EditRead::Focus(_, paint) => (FieldBinding::Recheck, paint),
                EditRead::Replacement(..) => (FieldBinding::Recheck, None),
            };
            let mut proof = this.field_sample(doc, field, true, binding, paint)?;
            if let EditRead::Focus(end, _) | EditRead::Replacement(end, _) = phase {
                require(Instant::now() < end, "unsettled_browser_input")?;
            }
            require(proof["same"] == true, "stale_browser_target")?;
            if matches!(phase, EditRead::Click) {
                require(
                    proof["landed"] == true && proof["hit"] == true,
                    "stale_browser_target",
                )?;
            }
            if proof["pageFocus"] == false || proof["hit"] == false {
                return Ok(None);
            }
            require(
                proof["pageFocus"] == true && proof["hit"] == true,
                "unproved_browser_field",
            )?;
            let value: FieldValue = serde_json::from_value(proof["field"].take())
                .map_err(|_| Fault::refuse("unproved_browser_field"))?;
            let focus = matches!(phase, EditRead::Focus(..));
            if paint.is_some() && !value.focused && proof["reverted"] == true {
                return Err(Fault::refuse("browser_focus_reverted"));
            }
            // Negative probes can only retry. Never publish them, and do
            // not pay for a history/frame inventory on each missed sample.
            if (focus && !value.focused)
                || matches!(phase,EditRead::Replacement(_,wanted)
                if !value.proves_replacement(wanted))
            {
                return Ok(Some(value));
            }
            if focus {
                this.owned_deadline();
                #[cfg(test)]
                crate::authority::before_browser_click_document_recheck();
            }
            confirm()?;
            let current = this.join_identity(doc, &proof, (!focus).then_some(field))?;
            require(current == *doc, "rotated_document")?;
            Ok(Some(value))
        })
    }

    fn check_owned_text_frame(
        &mut self,
        doc: &OwnedDocument,
        point: Option<[i64; 2]>,
    ) -> Result<()> {
        // A renderer hit on an out-of-process iframe can report its owner element
        // in the root frame. Reject embedding elements as well as a child-frame hit.
        if let Some([x, y]) = point {
            let hit = self.port.read_query(ReadQuery::Hit([x, y]))?;
            require(hit["frameId"] == doc.root.frame, "foreign_frame")?;
        }
        let statement = format!(
            r#"((point) => {{
                const embeds = node => !!node && /^(iframe|frame|object|embed|fencedframe)$/.test(node.localName);
                let active = document.activeElement;
                while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
                if (embeds(active)) return false;
                if (point === null) return true;
                let hit = document.elementFromPoint(...point);
                while (hit?.shadowRoot) {{
                    const inner = hit.shadowRoot.elementFromPoint(...point);
                    if (!inner || inner === hit) break;
                    hit = inner;
                }}
                return !!hit && !embeds(hit);
            }})({})"#,
            json!(point),
        );
        let result = self.port.evaluate_in(doc.world, &statement)?;
        require(result["result"]["value"] == true, "foreign_frame")
    }

    fn refuse_raster_download(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        gesture: &Gesture,
    ) -> Result<()> {
        let points = match gesture {
            Gesture::Click(x, y) | Gesture::Pointer(PointerAction::DoubleClick((x, y))) => {
                Some(((*x, *y), None))
            }
            Gesture::Pointer(PointerAction::Drag(start, end)) => Some((*start, Some(*end))),
            Gesture::Chord(keys) if matches!(keys.last(), Some(0xff0d | 0xff8d)) => None,
            Gesture::VisualText(text) if text.contains('\n') => None,
            _ => return Ok(()),
        };
        let (start, end) = if let Some((start, end)) = points {
            let (width, height, left, top) = self.owned_viewport(doc, w)?;
            let local = |(x, y)| [f64::from(x) - left, f64::from(y) - top];
            let (start, end) = (local(start), end.map(local));
            if std::iter::once(start)
                .chain(end)
                .any(|[x, y]| x < 0.0 || y < 0.0 || x >= width || y >= height)
            {
                return Ok(());
            }
            (Some(start), end)
        } else {
            (None, None)
        };
        // The live hit also covers descendants and links omitted from the AX inventory.
        let expression = format!(
            r#"((start, end) => {{
                if (start === null && !document.hasFocus()) return false;
                const getter = (type, key) => Object.getOwnPropertyDescriptor(type, key).get;
                const shadow = getter(Element.prototype, "shadowRoot");
                const slot = getter(Element.prototype, "assignedSlot");
                const parent = getter(Node.prototype, "parentElement");
                const host = getter(ShadowRoot.prototype, "host");
                const up = node => {{
                    const container = slot.call(node) || parent.call(node);
                    if (container) return container;
                    const root = Node.prototype.getRootNode.call(node);
                    return root instanceof ShadowRoot ? host.call(root) : null;
                }};
                const anchorAt = point => {{
                    const pick = root => point === null ? root.activeElement : root.elementFromPoint(...point);
                    let node = pick(document);
                    for (let root; node && (root = shadow.call(node));) {{
                        const inner = pick(root);
                        if (!inner || inner === node) break;
                        node = inner;
                    }}
                    for (; node; node = up(node)) {{
                        if (Element.prototype.matches.call(node, "a[href][download]")) return node;
                    }}
                    return null;
                }};
                const anchor = anchorAt(start);
                return anchor !== null && (end === null || anchor === anchorAt(end));
            }})({}, {})"#,
            json!(start),
            json!(end),
        );
        let reply = self.port.evaluate_in(doc.world, &expression)?;
        let download = reply["result"]["value"]
            .as_bool()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        require(!download, "download_unproved")
    }

    pub(crate) fn prepare_raster_readback(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        fields: &[BrowserField],
        issued: Option<&[BrowserField]>,
        gesture: &Gesture,
        region: (u16, u16, u16, u16),
    ) -> Result<Option<BrowserRasterReadback>> {
        if matches!(gesture, Gesture::Pointer(PointerAction::RightClick(_))) {
            let (_, _, left, top) = self.owned_viewport(doc, w)?;
            let (x, y, width, height) = region;
            let (x, y) = (i64::from(x) - left as i64, i64::from(y) - top as i64);
            let region = [x, y, x + i64::from(width), y + i64::from(height)];
            let before = self.visible_overlays(doc, region)?;
            return Ok(Some(BrowserRasterReadback {
                document: doc.clone(),
                effect: BrowserRasterEffect::Menu {
                    before,
                    region,
                    exposed: false.into(),
                },
            }));
        }
        if matches!(gesture, Gesture::Chord(keys) if keys.as_slice() == [0xff1b])
            && self.has_dom_overlay(doc)?
        {
            return Ok(Some(BrowserRasterReadback {
                document: doc.clone(),
                effect: BrowserRasterEffect::Dismiss,
            }));
        }
        if let Gesture::Pointer(PointerAction::Scroll((x, y), dx, dy)) = *gesture {
            let (vw, vh, left, top) = self.owned_viewport(doc, w)?;
            let (x, y) = (f64::from(x) - left, f64::from(y) - top);
            if x < 0.0 || y < 0.0 || x >= vw || y >= vh {
                return Ok(None);
            }
            let hit = self.port.read_query(ReadQuery::Hit([x as i64, y as i64]))?;
            if hit["frameId"] != doc.root.frame {
                return Ok(None);
            }
            let backend = hit["backendNodeId"].as_i64().ok_or_else(invalid)?;
            let before = self.scroll_offsets(doc, backend)?;
            return Ok(before
                .iter()
                .any(|offset| dx != 0 && offset.horizontal || dy != 0 && offset.vertical)
                .then(|| BrowserRasterReadback {
                    document: doc.clone(),
                    effect: BrowserRasterEffect::Scroll {
                        backend,
                        before,
                        dx,
                        dy,
                    },
                }));
        }
        if self.download_anchors == Some((doc.root.generation, self.port.world_revision))
            || fields
                .iter()
                .chain(issued.into_iter().flatten())
                .any(|field| field.node.kind == BrowserControl::Download)
        {
            self.refuse_raster_download(doc, w, gesture)?;
        }
        let matches_gesture = |field: &&BrowserField| match gesture {
            Gesture::Click(x, y) | Gesture::Pointer(PointerAction::DoubleClick((x, y))) => {
                field.covers(i64::from(*x), i64::from(*y))
            }
            Gesture::VisualText(_) | Gesture::Chord(_) => {
                field.editable() && field.row["focused"] == true
            }
            Gesture::Pointer(PointerAction::Drag((x, y), (a, b))) => {
                field.editable()
                    && field.covers(i64::from(*x), i64::from(*y))
                    && field.covers(i64::from(*a), i64::from(*b))
            }
            _ => false,
        };
        let matches_gesture = |field: &&BrowserField| {
            !matches!(
                field.node.kind,
                BrowserControl::Select | BrowserControl::Download
            ) && matches_gesture(field)
        };
        let mut candidates = fields.iter().filter(matches_gesture);
        if matches!(gesture, Gesture::VisualText(_)) {
            self.check_owned_text_frame(doc, candidates.clone().next().map(|field| field.point))?;
        }
        if let Some(issued) = issued {
            let mut observed = issued.iter().filter(matches_gesture).peekable();
            require(
                observed.peek().is_none() || observed.eq(candidates.clone()),
                "stale_browser_target",
            )?;
        }
        let Some(first) = candidates.next() else {
            return Ok(None);
        };
        let effect = match gesture {
            Gesture::Click(x, y) | Gesture::Pointer(PointerAction::DoubleClick((x, y))) => {
                let [x, y] = [i64::from(*x), i64::from(*y)];
                let [cx, cy] = first.center();
                let point = [x - cx + first.point[0], y - cy + first.point[1]];
                let hit = self.port.read_query(ReadQuery::Hit(point))?;
                if hit["frameId"] != doc.root.frame {
                    return Ok(None);
                }
                let mut target = None;
                for field in std::iter::once(first).chain(candidates) {
                    let same_node = hit["backendNodeId"] == field.node.backend;
                    if same_node
                        || !field.editable() && {
                            let hit = self.control_details(doc, field.node.backend, "hit", point);
                            self.release_controls(hit)? == true
                        }
                    {
                        require(target.replace(field).is_none(), "stale_browser_target")?;
                    }
                }
                let Some(field) = target else {
                    return Ok(None);
                };
                if field.editable() {
                    BrowserRasterEffect::Focus(field.clone(), self.field_value(doc, field)?)
                } else {
                    let activation =
                        self.control_details(doc, field.node.backend, "activation", point);
                    require(
                        self.release_controls(activation)? == field.node.activation,
                        "stale_browser_target",
                    )?;
                    if !field.navigates() {
                        return Ok(None);
                    }
                    BrowserRasterEffect::Navigation
                }
            }
            _ => {
                require(candidates.next().is_none(), "stale_browser_target")?;
                let field = first;
                match gesture {
                    Gesture::VisualText(text) => {
                        if text.contains('\t') {
                            require(
                                field.node.kind == BrowserControl::Field,
                                "literal_tab_unsupported",
                            )?;
                            require(
                                issued.is_some_and(|fields| fields.contains(field)),
                                "unproved_browser_field",
                            )?;
                        }
                        require(
                            !text.contains('\n') || field.node.kind == BrowserControl::Field,
                            "multiline_text_unsupported",
                        )?;
                        let before = self.field_value(doc, field)?;
                        require(before.focused, "stale_browser_target")?;
                        let (wanted, caret) = before.replace(text)?;
                        require(
                            wanted.encode_utf16().count() <= 8192,
                            "invalid_browser_text",
                        )?;
                        require(
                            wanted != before.value || before.start != before.end,
                            "browser_effect_already_present",
                        )?;
                        BrowserRasterEffect::Text(field.clone(), before, wanted, caret)
                    }
                    Gesture::Chord(key)
                        if key.as_slice() == [0xff0d]
                            && field.node.kind == BrowserControl::SingleLine =>
                    {
                        require(field.enters(), "unsupported_capability")?;
                        let activation =
                            self.control_details(doc, field.node.backend, "enter", field.point);
                        require(
                            self.release_controls(activation)? == field.node.activation,
                            "stale_browser_target",
                        )?;
                        if !field.navigates() {
                            return Ok(None);
                        }
                        BrowserRasterEffect::Navigation
                    }
                    Gesture::Chord(keys) if let Some(key) = EditorKey::by_x_keys(keys) => {
                        let before = self.field_value(doc, field)?;
                        require(before.focused, "stale_browser_target")?;
                        let readback = self.key_readback(doc, field, &before, &key)?;
                        BrowserRasterEffect::Key(field.clone(), before, readback)
                    }
                    Gesture::Pointer(PointerAction::Drag(from, to)) => {
                        let [cx, cy] = field.center();
                        for (x, y) in [from, to] {
                            let point = [
                                i64::from(*x) - cx + field.point[0],
                                i64::from(*y) - cy + field.point[1],
                            ];
                            let hit = self.port.read_query(ReadQuery::Hit(point))?;
                            if hit["frameId"] != doc.root.frame
                                || hit["backendNodeId"] != field.node.backend
                            {
                                return Ok(None);
                            }
                        }
                        BrowserRasterEffect::Selection(field.clone(), self.field_value(doc, field)?)
                    }
                    _ => return Ok(None),
                }
            }
        };
        Ok(Some(BrowserRasterReadback {
            document: doc.clone(),
            effect,
        }))
    }

    fn scroll_offsets(&mut self, doc: &OwnedDocument, backend: i64) -> Result<Vec<ScrollOffset>> {
        let result = (|| {
            let object = self.resolve_control(doc, backend)?;
            let result = self.port.call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId":object, "returnByValue":true,
                    "functionDeclaration":r#"function () {
                    if (!this.isConnected || this.ownerDocument !== document) return null;
                    const offsets = [];
                    const root = document.scrollingElement;
                    function sample(node) {
                        const style = getComputedStyle(node);
                        const permits = value => /^(auto|scroll|overlay)$/.test(value);
                        const horizontal = node.scrollWidth > node.clientWidth &&
                            (node === root || permits(style.overflowX));
                        const vertical = node.scrollHeight > node.clientHeight &&
                            (node === root || permits(style.overflowY));
                        if (horizontal || vertical) offsets.push({
                            x:node.scrollLeft, y:node.scrollTop, horizontal, vertical
                        });
                    }
                    let node = this.nodeType === 1 ? this : this.parentElement;
                    for (let depth = 0; node && depth < 32; node = node.parentElement, depth++) {
                        if (node !== root) sample(node);
                    }
                    if (node) return null;
                    if (root) sample(root);
                    return offsets;
                }"#
                }),
            )?;
            serde_json::from_value(result["result"]["value"].clone())
                .map_err(|_| Fault::refuse("unproved_browser_scroll"))
        })();
        self.release_controls(result)
    }

    fn has_dom_overlay(&mut self, doc: &OwnedDocument) -> Result<bool> {
        self.visible_overlays(doc, [i64::MIN, i64::MIN, i64::MAX, i64::MAX])
            .map(|overlays| !overlays.is_empty())
    }

    fn visible_overlays(&mut self, doc: &OwnedDocument, region: [i64; 4]) -> Result<Vec<[i64; 4]>> {
        let value = self.port.evaluate_in(doc.world, r#"(() => {
                const overlays = document.querySelectorAll('[role="menu"],[role="dialog"],dialog[open]');
                if (overlays.length > 32) return null;
                return Array.from(overlays).flatMap(node => {
                    if (!node.checkVisibility({opacityProperty:true,visibilityProperty:true})) return [];
                    const r = node.getBoundingClientRect();
                    return r.width > 0 && r.height > 0 ?
                        [[Math.floor(r.left),Math.floor(r.top),Math.ceil(r.right),Math.ceil(r.bottom)]] : [];
                });
            })()"#)?;
        let bounds: Vec<[i64; 4]> = serde_json::from_value(value["result"]["value"].clone())
            .map_err(|_| Fault::refuse("unproved_browser_menu"))?;
        let [left, top, right, bottom] = region;
        Ok(bounds
            .into_iter()
            .filter(|&[l, t, r, b]| l < right && r > left && t < bottom && b > top)
            .collect())
    }

    pub(crate) fn prove_raster_readback(
        &mut self,
        surface: OwnedSurface<'_>,
        after: &OwnedDocument,
        proof: &BrowserRasterReadback,
    ) -> Result<bool> {
        let before = &proof.document;
        if matches!(proof.effect, BrowserRasterEffect::Navigation) {
            return Ok(after.same_page(before)
                && after.root.loader != before.root.loader
                && after.root.url != "about:blank");
        }
        if after != before {
            return Ok(false);
        }
        let (p, x, w) = surface;
        let proved = match &proof.effect {
            BrowserRasterEffect::Focus(field, prior) => {
                self.field_value(after, field).map(|current| {
                    current.focused
                        && current.value == prior.value
                        && (!prior.focused
                            || current.start != prior.start
                            || current.end != prior.end)
                })
            }
            BrowserRasterEffect::Text(field, _, value, caret) => {
                self.check_owned_text_frame(after, Some(field.point))?;
                self.field_value(after, field).map(|current| {
                    current.focused
                        && &current.value == value
                        && current.start == *caret
                        && current.end == *caret
                })
            }
            BrowserRasterEffect::Key(field, before, readback) => self
                .field_value(after, field)
                .map(|current| readback.proves(before, &current)),
            BrowserRasterEffect::Selection(field, before) => {
                self.field_value(after, field).map(|current| {
                    current.focused
                        && before.value == current.value
                        && current.start < current.end
                        && (before.start, before.end) != (current.start, current.end)
                })
            }
            BrowserRasterEffect::Menu {
                before,
                region,
                exposed,
            } => self.visible_overlays(after, *region).map(|current| {
                exposed.set(&current != before);
                exposed.get() || current.is_empty()
            }),
            BrowserRasterEffect::Dismiss => self.has_dom_overlay(after).map(|open| !open),
            BrowserRasterEffect::Scroll {
                backend,
                before,
                dx,
                dy,
            } => self.scroll_offsets(after, *backend).map(|offsets| {
                let moved = |axis, sign: i16| {
                    offsets.iter().zip(before).any(|(new, old)| {
                        let delta = if axis { new.x - old.x } else { new.y - old.y };
                        delta * f64::from(sign.signum()) > 0.0
                    })
                };
                offsets.len() == before.len()
                    && (*dx == 0 || moved(true, *dx))
                    && (*dy == 0 || moved(false, *dy))
            }),
            BrowserRasterEffect::Navigation => unreachable!("checked navigation"),
        };
        match self.check_owned_document(p, x, w, after) {
            Err(error) if error.code == "rotated_document" => return Ok(false),
            result => result?,
        }
        if matches!(proved, Ok(true))
            && let BrowserRasterEffect::Text(field, prior, value, _)
            | BrowserRasterEffect::Key(field, prior, KeyReadback::Text(value, _)) = &proof.effect
            && &prior.value != value
        {
            self.edit = Some(BrowserEdit {
                document: after.clone(),
                backend: field.node.backend,
                before: prior.value.clone(),
                after: value.clone(),
            });
        }
        match proved {
            Err(error) if error.code == "unproved_browser_field" => Ok(false),
            result => result,
        }
    }

    pub(crate) fn clear_clipboard(&mut self) {
        self.clipboard = None;
        self.edit = None;
    }

    pub(crate) fn insert_raster_text(
        &mut self,
        surface: OwnedSurface<'_>,
        proof: &BrowserRasterReadback,
        text: &str,
        attempted: &mut bool,
    ) -> Result<()> {
        let BrowserRasterEffect::Text(field, before, _, _) = &proof.effect else {
            return Err(Fault::refuse("unproved_browser_field"));
        };
        require(
            crate::action::valid_visual_text(text)
                && (!text.contains(['\n', '\t']) || field.node.kind == BrowserControl::Field),
            "invalid_browser_text",
        )?;
        let (p, x, w) = surface;
        self.check_owned_document(p, x, w, &proof.document)?;
        self.check_owned_text_frame(&proof.document, Some(field.point))?;
        require(
            self.field_value(&proof.document, field)? == *before,
            "stale_browser_target",
        )?;
        self.check_owned_document(p, x, w, &proof.document)?;
        self.port
            .input_rpc("Input.insertText", json!({"text":text}), true, attempted)?;
        Ok(())
    }

    fn key_readback(
        &self,
        doc: &OwnedDocument,
        field: &BrowserField,
        before: &FieldValue,
        key: &EditorKey,
    ) -> Result<KeyReadback> {
        if matches!(key.key, "y" | "z") {
            let edit = self
                .edit
                .as_ref()
                .filter(|edit| edit.document == *doc && edit.backend == field.node.backend)
                .ok_or_else(|| Fault::refuse("browser_edit_history_unproved"))?;
            let (current, wanted) = if key.key == "z" {
                (&edit.after, &edit.before)
            } else {
                (&edit.before, &edit.after)
            };
            require(&before.value == current, "browser_edit_history_unproved")?;
            Ok(KeyReadback::History(wanted.clone()))
        } else {
            key.readback(before)
        }
    }

    /// Run-only native edit. The caller has already observed and claimed the
    /// publication on this writer. No receipt is settled here. Return a
    /// semantic proof with its independent crop digest, a known delivery
    /// without proof, or an error with the actual attempted bit.
    #[allow(
        dead_code,
        reason = "The run executor calls this entry independently of legacy proposals"
    )]
    pub(crate) fn run_edit(
        &mut self,
        surface: OwnedSurface<'_>,
        issued: RunField<'_>,
        input: &BrowserInput,
        window: &mut StepWindow<'_>,
        attempted: &mut bool,
    ) -> Result<Value> {
        self.run_edit_on(surface, issued, input, window, attempted)
    }

    fn run_edit_on(
        &mut self,
        surface: impl EditSurface,
        issued: RunField<'_>,
        input: &BrowserInput,
        window: &mut StepWindow<'_>,
        attempted: &mut bool,
    ) -> Result<Value> {
        let RunField {
            document: doc,
            field,
            frame_id,
            sequence,
        } = issued;
        let w = surface.witness();
        window.check()?;
        require(
            window.deadline().saturating_duration_since(Instant::now()) >= Input::Browser.room(),
            "deadline",
        )?;
        require(
            !*attempted
                && doc.tab_selected
                && field.editable()
                && field.node.kind != BrowserControl::Select
                && matches!(
                    input,
                    BrowserInput::Click { .. } | BrowserInput::Type { .. }
                ),
            "unsupported_capability",
        )?;
        require(
            field.matches_run_target(frame_id, input.target()),
            "stale_browser_target",
        )?;
        let click = matches!(input, BrowserInput::Click { .. });
        // Refuse an unusable published crop before any renderer read.
        FeedbackRegion::for_field(field, w, click)?;
        let published = field;
        self.service_deadline(Input::Browser.room());
        crate::authority::timed("cdp", || {
            self.bounded(window.deadline(), |this| {
                if click {
                    surface.check_document(this, doc)?;
                }
                // A page can re-render the published node on focus, input or an
                // unrelated mutation. Bind its current stable-identity node and
                // prove that node, its crop and its hover before dispatch.
                let (field, replaced) =
                    this.current_field(doc, w, frame_id, sequence, published)?;
                let field = &field;
                require(
                    field.editable() && field.node.kind != BrowserControl::Select,
                    "unsupported_capability",
                )?;
                let region = FeedbackRegion::for_field(field, w, click)?;
                let capture = || surface.guard(field, input, false, true);
                let cold = if click { Some(capture()?) } else { None };
                if click {
                    let motion = this.begin_hover(doc, w, field, Some(window), |step| {
                        let step = step.expect("run hover step");
                        surface.hover_motion(field, || step.prepare_input(Input::Browser).map(drop))
                    })?;
                    require(
                        this.qualify_hover(field, motion, window)?,
                        "stale_browser_target",
                    )?;
                    require(
                        hovered_control(field, &this.owned_fields(doc, w, frame_id, sequence)?),
                        "stale_browser_target",
                    )?;
                }
                window.prepare_input(Input::Browser)?;
                let paint = region.watch(&mut this.port, doc, field)?;
                let mut delivery = Delivery::new(attempted, Some(window), Some(paint));
                let effect =
                    this.deliver_input(surface, doc, field, input, sequence, &mut delivery);
                let Delivery {
                    acknowledged,
                    pressed,
                    verified,
                    replaced: successor,
                    ..
                } = delivery;
                let mut finished = false;
                let proof = (|| {
                    let (mut effect, _) = effect?;
                    require(acknowledged, "delivery_uncertain")?;
                    if effect["kind"] == "unproved" {
                        return Ok(effect);
                    }
                    if replaced && effect.is_object() {
                        effect["reresolved"] = json!(true);
                    }
                    let expected =
                        verified.ok_or_else(|| Fault::refuse("unsettled_browser_input"))?;
                    let end = this
                        .port
                        .transport
                        .end()
                        .min(Instant::now() + Duration::from_millis(450));
                    let digest =
                        region.verify(cold.as_ref().unwrap_or(&pressed), &pressed, end, || {
                            window.check()?;
                            capture()
                        })?;
                    // Rejoin the independent pixels to the same focused control,
                    // exact value and both UTF-16 offsets after the paint. When
                    // the page replaced the input node after dispatch, that is
                    // the node the delivery read and proved. It was never pinned.
                    window.check()?;
                    let after = match &successor {
                        Some(next) => this.bound_field(doc, next, FieldBinding::Inspect)?,
                        None => this.bound_field(doc, field, FieldBinding::Recheck)?,
                    };
                    require(after == expected, "unsettled_browser_input")?;
                    surface.check_document(this, doc)?;
                    window.check()?;
                    FeedbackRegion::finish(&mut this.port, doc, paint)?;
                    finished = true;
                    // The renderer can undo the paint while the final CDP
                    // queries are in flight. Join the same crop across them.
                    require(
                        crate::frame::digest(&capture()?) == digest,
                        "visible_effect_unproved",
                    )?;
                    window.check()?;
                    effect["backend"] = json!(successor.as_ref().unwrap_or(field).backend());
                    effect["visible_sha256"] = json!(digest);
                    Ok(effect)
                })();
                if !finished {
                    FeedbackRegion::stop(&mut this.port, doc, paint);
                }
                if acknowledged {
                    Ok(proof.unwrap_or_else(unproved))
                } else {
                    proof
                }
            })
        })
    }

    pub(crate) fn owned_input(
        &mut self,
        surface: OwnedSurface<'_>,
        doc: &OwnedDocument,
        field: &BrowserField,
        input: &BrowserInput,
        generation: u64,
        attempted: &mut bool,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        let mut delivery = Delivery::new(attempted, None, None);
        let result = self.deliver_input(surface, doc, field, input, generation, &mut delivery);
        match result {
            Err(error) if delivery.acknowledged && input.clipboard_action() == Some("paste") => {
                Ok((unproved(error), None))
            }
            result => result,
        }
    }

    /// The same legacy input, collecting the passive facts of its click.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_click_observed(
        &mut self,
        surface: OwnedSurface<'_>,
        doc: &OwnedDocument,
        field: &BrowserField,
        input: &BrowserInput,
        generation: u64,
        attempted: &mut bool,
        feedback: &mut ClickFeedback,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        let mut delivery = Delivery::new(attempted, None, None);
        delivery.feedback = Some(feedback);
        self.deliver_input(surface, doc, field, input, generation, &mut delivery)
    }

    // Inspect only the page background in the bound isolated world. No
    // renderer calls under the X grab and no guessing about Chrome toolbar
    // controls, scrollbars, descendants or another frame.
    fn tooltip_parking_points(
        &mut self,
        doc: &OwnedDocument,
        view: Viewport,
    ) -> Result<Vec<[i64; 2]>> {
        let (width, height, dx, dy) = view;
        let (right, bottom) = (width as i64 - 4, height as i64 - 4);
        if right <= 3 || bottom <= 3 {
            return Ok(Vec::new());
        }
        let (middle, center) = (bottom / 2, right / 2);
        let points = [
            [3, bottom],
            [right, bottom],
            [3, 3],
            [right, 3],
            [3, middle],
            [right, middle],
            [center, bottom],
        ];
        // Real pages put layout containers in the margins. Admit plain
        // structural or landmark elements whose whole chain is free of any
        // control, link, label, title, handler attribute or custom cursor.
        let expression = format!(
            r#"{}.map(([x,y]) => {{
            const inert = el => !el.isContentEditable && !el.draggable && !el.shadowRoot &&
                /^(html|body|div|main|header|footer|section|article|aside|nav|p|span|ul|ol|li|h[1-6]|figure|center)$/.test(el.localName) &&
                (!el.hasAttribute('role') || /^(banner|main|contentinfo|navigation|region|complementary|presentation|none)$/.test(el.getAttribute('role'))) &&
                !el.matches('[tabindex],[title],[href],[popover],[aria-haspopup],[aria-describedby]') &&
                !el.getAttributeNames().some(name => /^on(click|mouse|pointer|wheel|focus|blur|key)/.test(name)) &&
                ['auto','default'].includes(getComputedStyle(el).cursor);
            const chain = el => {{ for (let n = el; n; n = n.parentElement) if (!inert(n)) return false; return true; }};
            const stack = document.elementsFromPoint(x,y);
            return document.hasFocus() && window === top && stack.length > 0 && stack.every(chain);
        }})"#,
            json!(points)
        );
        let result = self.port.evaluate_in(doc.world, &expression)?;
        Ok(points
            .into_iter()
            .enumerate()
            .filter(|(index, _)| result["result"]["value"][*index] == true)
            .map(|(_, [x, y])| [x + dx as i64, y + dy as i64])
            .collect())
    }

    fn recheck_after_tooltip(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
        before: Option<&FieldValue>,
    ) -> Result<Viewport> {
        self.owned_deadline();
        surface.check_document(self, doc)?;
        let view = self.owned_viewport(doc, surface.witness())?;
        let hit = self.port.read_query(ReadQuery::Hit(field.point))?;
        require(
            hit["frameId"] == doc.root.frame && hit["backendNodeId"] == field.node.backend,
            "stale_browser_target",
        )?;
        let mut sample = self.field_sample(doc, field, false, FieldBinding::AfterTooltip, None)?;
        let current = serde_json::from_value::<FieldValue>(sample["field"].take())
            .map_err(|_| Fault::refuse("stale_browser_target"))?;
        require(
            Some(&current) == before
                && inward_box(finite_box(&sample["bounds"])?, view).is_some_and(|bounds| {
                    json!(bounds) == field.row["box"] && center_in_view(bounds, view) == field.point
                }),
            "stale_browser_target",
        )?;
        Ok(view)
    }

    fn deliver_input(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
        input: &BrowserInput,
        generation: u64,
        delivery: &mut Delivery<'_, '_>,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        field.refuse_download()?;
        if field.node.kind == BrowserControl::Select {
            return self
                .select_input(surface, doc, field, input, delivery.attempted)
                .map(|effect| (effect, None));
        }
        let confirm = || surface.confirm();
        let sample = match input {
            BrowserInput::Click { .. } if field.editable() => {
                self.fused_field(doc, field, EditRead::Click, confirm)?
            }
            BrowserInput::Type { .. } if field.editable() => {
                self.fused_field(doc, field, EditRead::Type, confirm)?
            }
            _ => None,
        };
        let joined = sample.is_some();
        let before = if field.editable() {
            let before = match sample {
                Some(value) => value,
                None => self.bound_field(
                    doc,
                    field,
                    match input {
                        BrowserInput::Click { .. } => FieldBinding::PinClick,
                        BrowserInput::Type { .. } => FieldBinding::PinType,
                        _ => FieldBinding::Inspect,
                    },
                )?,
            };
            require(
                before.focused == (field.row["focused"] == true),
                "stale_browser_target",
            )?;
            Some(before)
        } else {
            None
        };
        let keysym = match input {
            BrowserInput::Key { keysym, .. } => keysym.to_ascii_lowercase(),
            _ => String::new(),
        };
        let clipboard = input.clipboard_action();
        let copy = clipboard == Some("copy");
        let paste = clipboard == Some("paste");
        if copy || paste {
            surface.clipboard_vacant()?;
        }
        let key = if !keysym.is_empty() && !copy && !paste {
            Some(EditorKey::new(&keysym).ok_or_else(unsupported_capability)?)
        } else {
            None
        };
        let navigates = !field.editable()
            || key
                .as_ref()
                .is_some_and(|key| key.key == "Enter" && field.enters());
        let dismiss = key.as_ref().is_some_and(|key| key.key == "Escape");
        let mut key_readback = None;
        let insertion = match input {
            BrowserInput::Type { text, .. } => Some(text.clone()),
            _ if paste => Some(
                self.clipboard
                    .as_ref()
                    .filter(|(owner, previous, _)| owner == doc && *previous < generation)
                    .ok_or_else(|| Fault::refuse("clipboard_source_unproved"))?
                    .2
                    .clone(),
            ),
            _ => None,
        };
        let copied = if copy {
            let before = before
                .as_ref()
                .filter(|value| value.focused)
                .ok_or_else(|| Fault::refuse("clipboard_source_unproved"))?;
            let (start, end) = before.offsets()?;
            let selected = &before.value[start..end];
            require(
                crate::action::valid_text(selected, false),
                "invalid_clipboard_text",
            )?;
            Some(selected.to_owned())
        } else {
            None
        };
        let wanted = match input {
            BrowserInput::Click { .. } => {
                require(
                    before.as_ref().is_none_or(|value| !value.focused),
                    "browser_effect_already_present",
                )?;
                if !joined {
                    let [x, y] = field.point;
                    let hit = self.port.read_query(ReadQuery::Hit([x, y]))?;
                    require(hit["frameId"] == doc.root.frame, "foreign_frame")?;
                    if hit["backendNodeId"] != field.node.backend {
                        require(!field.editable(), "stale_browser_target")?;
                        let hit = self.control_details(doc, field.node.backend, "hit", field.point);
                        require(self.release_controls(hit)? == true, "stale_browser_target")?;
                    }
                }
                None
            }
            _ if insertion.is_some() => {
                let text = insertion.as_deref().unwrap();
                let before = before.as_ref().ok_or_else(unsupported_capability)?;
                require(
                    before.focused && crate::action::valid_text(text, false),
                    "invalid_browser_text",
                )?;
                let next = before.replace(text)?;
                require(
                    next.0.encode_utf16().count() <= 8192,
                    "invalid_browser_text",
                )?;
                require(
                    next.0 != before.value || before.start != before.end,
                    "browser_effect_already_present",
                )?;
                if !joined {
                    self.check_owned_text_frame(doc, Some(field.point))?;
                }
                Some(next)
            }
            _ if copy => None,
            BrowserInput::Key { keysym, .. } => {
                let before = before
                    .as_ref()
                    .filter(|value| value.focused)
                    .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
                let key = key.as_ref().ok_or_else(unsupported_capability)?;
                if !navigates {
                    require(
                        !keysym.eq_ignore_ascii_case("enter")
                            && !keysym.eq_ignore_ascii_case("return")
                            || field.node.kind == BrowserControl::Field,
                        "unsupported_capability",
                    )?;
                    if dismiss {
                        require(self.has_dom_overlay(doc)?, "browser_overlay_unproved")?;
                    } else {
                        key_readback = Some(self.key_readback(doc, field, before, key)?);
                    }
                }
                None
            }
            _ => return Err(Fault::refuse("unsupported_capability")),
        };
        if !joined {
            surface.check_document(self, doc)?;
        }
        let pixels = delivery.window.is_some();
        let parked;
        (delivery.pressed, parked) = if matches!(input, BrowserInput::Type { .. }) {
            self.owned_deadline();
            surface.guard_type(
                field,
                input,
                pixels,
                TypingContext {
                    port: self,
                    doc,
                    before: before.as_ref(),
                    window: delivery.window.as_deref(),
                },
            )?
        } else if !pixels
            && matches!(input, BrowserInput::Click { .. })
            && let Some(feedback) = delivery.feedback.as_deref_mut()
        {
            surface.guard_click(field, input, feedback)?;
            (Vec::new(), false)
        } else if clipboard.is_some() {
            self.owned_deadline();
            let current = self.field_value(doc, field)?;
            require(Some(&current) == before.as_ref(), "stale_browser_target")?;
            surface.check_document(self, doc)?;
            (surface.guard(field, input, true, pixels)?, false)
        } else {
            (surface.guard(field, input, false, pixels)?, false)
        };
        if let Some(text) = copied {
            *delivery.attempted = true;
            let sha256 = crate::frame::digest(text.as_bytes());
            self.clipboard = Some((doc.clone(), generation, text));
            return Ok((
                json!({"kind":"private-clipboard-copy","sha256":sha256,"generation":generation}),
                None,
            ));
        }
        self.port.transport.live()?;
        let watch = if navigates {
            self.navigation_lifecycle(
                doc,
                NavigationWake::ExactUrl(field.node.activation["url"].as_str().map(str::to_owned)),
            )
        } else {
            None
        };
        if matches!(input, BrowserInput::Click { .. }) {
            let watch_submit = if field.node.activation["nativeSelect"] == true {
                let capture =
                    self.control_details(doc, field.node.backend, "watch_submit", field.point);
                self.release_controls(capture)? == true
            } else {
                false
            };
            // A script control proves its click by a DOM change made while its own
            // trusted click dispatches. Run steps keep their navigation contract.
            let watch_effect = before.is_none()
                && !watch_submit
                && delivery.window.is_none()
                && field.node.activation["kind"] == "script"
                && {
                    let capture =
                        self.control_details(doc, field.node.backend, "watch_effect", field.point);
                    self.release_controls(capture)? == true
                };
            // Give the press/release exchange its own cap after target revalidation.
            self.owned_deadline();
            return self.with_lifecycle(watch, |this| {
                delivery.click(&mut this.port, field.point)?;
                // Both mouse commands were acknowledged. Missing effect evidence must
                // not erase known delivery or trigger a second dispatch.
                let result = if let Some(before) = before.as_ref() {
                    this.editable_click_effect(surface, doc, field, before, delivery)
                        .map(|effect| (effect, None))
                } else if watch_submit && this.handled_select_submit(surface, doc, field) {
                    Ok((
                        json!({"kind":"form_submitted","trusted":true,"default_prevented":true}),
                        None,
                    ))
                } else if watch_effect {
                    this.script_click_effect(surface, doc)
                } else {
                    surface
                        .successor(this, doc)
                        .map(|doc| (json!({"kind":"document_changed"}), Some(doc)))
                };
                match result {
                    Err(error) if error.code != "js_dialog_open" => {
                        let diagnostic = this
                            .port
                            .click_trace
                            .then(|| click_fault("post_effect", error.clone()).detail);
                        let mut effect = unproved(error);
                        if let Some(detail) = diagnostic {
                            effect["diagnostic"] = json!(detail);
                        }
                        Ok((effect, None))
                    }
                    result => result,
                }
            });
        }
        if navigates {
            return self.with_lifecycle(watch, |this| {
                this.port
                    .dispatch_key(key.as_ref().expect("checked key"), delivery.attempted)?;
                // As for a click, a missing successor keeps the known delivery.
                match surface.successor(this, doc) {
                    Ok(successor) => Ok((json!({"kind":"document_changed"}), Some(successor))),
                    Err(error) if error.code != "js_dialog_open" => Ok((unproved(error), None)),
                    Err(error) => Err(error),
                }
            });
        }
        match input {
            _ if insertion.is_some() => {
                self.owned_deadline();
                delivery.insert(&mut self.port, insertion.as_deref().unwrap())?;
            }
            BrowserInput::Key { .. } => {
                self.port
                    .dispatch_key(key.as_ref().expect("checked key"), delivery.attempted)?;
            }
            _ => unreachable!("checked browser input"),
        }
        self.owned_deadline();
        let end = self
            .port
            .transport
            .end()
            .min(Instant::now() + Duration::from_millis(450));
        let mut retry = Backoff::default();
        let mut replacement: Option<BrowserField> = None;
        loop {
            if let Some(window) = &delivery.window {
                window.check()?;
            }
            // A replacing node was never pinned. It is read directly below.
            let sample = if replacement.is_none() && matches!(input, BrowserInput::Type { .. }) {
                match self.fused_field(
                    doc,
                    field,
                    EditRead::Replacement(end, wanted.as_ref().expect("checked type")),
                    confirm,
                ) {
                    // A detached input node fails this joined read. The
                    // separate read below proves the detach or fails itself.
                    Err(error) if self.detach_candidate(&error) => None,
                    sample => sample?,
                }
            } else {
                None
            };
            let joined = sample.is_some();
            if !joined {
                surface.check_document(self, doc)?;
            }
            if dismiss {
                if !self.has_dom_overlay(doc)? {
                    surface.check_document(self, doc)?;
                    return Ok((json!({"kind":"modal_closed"}), None));
                }
                require(retry.wait(end), "unsettled_browser_input")?;
                continue;
            }
            let after = match sample {
                Some(value) => value,
                None => {
                    let current = replacement.as_ref().unwrap_or(field);
                    let read = if replacement.is_some() {
                        self.bound_field(doc, current, FieldBinding::Inspect)
                    } else if matches!(input, BrowserInput::Type { .. }) {
                        self.bound_field(doc, field, FieldBinding::Recheck)
                    } else {
                        self.field_value(doc, field)
                    };
                    let value = match read {
                        Ok(value) => value,
                        // The page re-rendered the field from its input or key
                        // handler, possibly more than once. Follow the node that
                        // replaced the current one under the original deadline
                        // and read that node itself on the next pass.
                        Err(error)
                            if !paste
                                && (wanted.is_some() || key_readback.is_some())
                                && self.detach_candidate(&error) =>
                        {
                            match self.replacing_field(surface, doc, field, current)? {
                                Some(next) => replacement = Some(next),
                                // A replacing node can be briefly unreadable,
                                // for example while its page regains focus.
                                None if replacement.is_some() => {
                                    require(retry.wait(end), "unsettled_browser_input")?;
                                }
                                None => return Err(error),
                            }
                            require(Instant::now() < end, "unsettled_browser_input")?;
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    if wanted.is_some() {
                        require(Instant::now() < end, "unsettled_browser_input")?;
                    }
                    value
                }
            };
            let settled = if let Some(proof) = &key_readback {
                proof.proves(before.as_ref().expect("issued key field"), &after)
            } else {
                wanted
                    .as_ref()
                    .map_or(after.focused, |wanted| after.proves_replacement(wanted))
            };
            if settled {
                let current = replacement.as_ref().unwrap_or(field);
                delivery.verified(&after);
                if !joined {
                    if wanted.is_some() {
                        self.check_owned_text_frame(doc, Some(current.point))?;
                    }
                    surface.check_document(self, doc)?;
                }
                if let Some(before) = before.as_ref().filter(|before| before.value != after.value)
                    && !matches!(key_readback, Some(KeyReadback::History(_)))
                {
                    self.edit = Some(BrowserEdit {
                        document: doc.clone(),
                        backend: current.node.backend,
                        before: before.value.clone(),
                        after: after.value.clone(),
                    });
                }
                let mut effect = if key_readback.is_some() {
                    json!({"kind":"field_key","sha256":crate::frame::digest(after.value.as_bytes()),
                    "focused":after.focused,"selection":[after.start,after.end]})
                } else if let Some((value, _)) = wanted {
                    json!({"kind":"field_value","sha256":crate::frame::digest(value.as_bytes())})
                } else {
                    json!({"kind":"focused_control"})
                };
                if parked {
                    effect["pointer_park"] = json!(true);
                }
                if paste {
                    let text = insertion.as_deref().expect("checked clipboard source");
                    effect["clipboard_sha256"] = json!(crate::frame::digest(text.as_bytes()));
                }
                if replacement.is_some() {
                    effect["reresolved"] = json!(true);
                }
                delivery.replaced = replacement;
                return Ok((effect, None));
            }
            require(retry.wait(end), "unsettled_browser_input")?;
        }
    }

    fn handled_select_submit(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
    ) -> bool {
        let capture = self.control_details(doc, field.node.backend, "read_submit", field.point);
        self.release_controls(capture)
            .is_ok_and(|value| value == true)
            && surface.check_document(self, doc).is_ok()
    }

    // Issue #78: a hit outside the DOM is not observable here. Settle on a
    // witnessed change, refuse a page that was already changing, and hand a
    // replaced document to the navigation proof. Polling stays within the first
    // three quarters of the transport budget and the closing read within the
    // next eighth, so no read is in flight at the cutoff.
    fn script_click_effect(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        const READ: &str = r#"(finish => {
            const key = Symbol.for("standpoint.owned.effect"), watch = globalThis[key];
            if (!watch) return null;
            if (finish || !watch.quiet || watch.changed) {
                watch.abort.abort();
                delete globalThis[key];
            }
            return [watch.clicked, watch.quiet, watch.changed];
        })"#;
        let cutoff = self.service_deadline(Duration::from_secs(2));
        let budget = cutoff.saturating_duration_since(Instant::now());
        let (end, tail) = (cutoff - budget / 4, cutoff - budget / 8);
        let end = end
            .min(browser_click_focus_deadline().min(Instant::now() + Duration::from_millis(300)));
        let mut retry = Backoff::default();
        let mut last = false;
        loop {
            require(
                Instant::now() < if last { tail } else { end },
                "browser_click_effect_unobserved",
            )?;
            let read = match self.port.evaluate_in(doc.world, &format!("{READ}({last})")) {
                Err(error) if error.code == "rotated_document" => {
                    let successor = surface.successor(self, doc)?;
                    return Ok((json!({"kind":"document_changed"}), Some(successor)));
                }
                read => read?,
            };
            require(
                read.get("exceptionDetails").is_none(),
                "browser_click_effect_unobserved",
            )?;
            match read["result"]["value"].as_array().map(Vec::as_slice) {
                Some([Value::Bool(true), Value::Bool(true), Value::Bool(true)]) => {
                    return match surface.check_document(self, doc) {
                        Err(error) if error.code == "rotated_document" => {
                            let successor = surface.successor(self, doc)?;
                            Ok((json!({"kind":"document_changed"}), Some(successor)))
                        }
                        checked => checked.map(|()| (json!({"kind":"dom_changed"}), None)),
                    };
                }
                Some([_, Value::Bool(false), _]) => {
                    return Err(Fault::refuse("browser_dom_changed_before_press"));
                }
                Some(_) if !last => last = !retry.wait(end),
                _ => return Err(Fault::refuse("browser_click_effect_unobserved")),
            }
        }
    }

    /// Whether the page detached this node, as when it re-renders a control.
    fn detached(&mut self, doc: &OwnedDocument, backend: i64) -> Result<bool> {
        const GROUP: &str = "standpoint-owned-replaced";
        let obj = match self.port.resolve_node(backend, doc.world, GROUP) {
            Ok(obj) => obj,
            // The renderer no longer knows the node at all.
            Err(e) if self.port.valid && e.code == "foreign_or_failed_reply" => return Ok(true),
            Err(e) => return Err(e),
        };
        let result = field(&obj, "/object/objectId").and_then(|id| {
            self.port.call(
                "Runtime.callFunctionOn",
                json!({"objectId":id,"returnByValue":true,
                       "functionDeclaration":"function () { return !this.isConnected; }"}),
            )
        });
        let release = self.port.release_objects(GROUP);
        let reply = result?;
        release?;
        Ok(reply.get("exceptionDetails").is_none() && reply["result"]["value"] == true)
    }

    /// After acknowledged input into a field, follow the node that replaced it:
    /// the current input node is detached and exactly one focused control with
    /// the stable identity of the issued field remains in the same document.
    /// A page may replace it again before settling; each step needs the same
    /// proof. The caller reads that node itself before it proves anything.
    fn replacing_field(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
        current: &BrowserField,
    ) -> Result<Option<BrowserField>> {
        if !field.editable() || !self.detached(doc, current.node.backend)? {
            return Ok(None);
        }
        // This private projection never publishes. Keep the fused scope of
        // the issued publication out of it.
        let scope = self.scope.take();
        let fields = self.owned_fields(doc, surface.witness(), "replacement", 1);
        self.scope = scope;
        let mut matches = fields?.into_iter().filter(|candidate| {
            candidate.node.backend != current.node.backend
                && candidate.node.backend != field.node.backend
                && candidate.row["focused"] == true
                && field.same_control(candidate)
        });
        Ok(match (matches.next(), matches.next()) {
            (Some(candidate), None) => Some(candidate),
            _ => None,
        })
    }

    fn editable_click_effect(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
        before: &FieldValue,
        delivery: &mut Delivery<'_, '_>,
    ) -> Result<Value> {
        let mut end = browser_click_focus_deadline();
        if let Some(window) = &delivery.window {
            end = end.min(window.deadline());
        }
        let mut retry = Backoff::default();
        // A read already in flight can finish after the evidence window without
        // invalidating the attachment. Only timely readback can settle the click.
        self.service_deadline(Duration::from_secs(3));
        // The node that replaced the clicked field from a focus handler.
        let mut replacement: Option<BrowserField> = None;
        loop {
            if let Some(window) = &delivery.window {
                window.check()?;
            }
            let current = replacement.as_ref().unwrap_or(field);
            let (sample, joined) = if replacement.is_some() {
                // A replacing node was never pinned. Read it directly.
                let sample = self
                    .bound_field(doc, current, FieldBinding::Inspect)
                    .and_then(|sample| {
                        require(Instant::now() < end, "unsettled_browser_input")?;
                        Ok(sample)
                    });
                (sample, false)
            } else {
                match self.fused_field(doc, field, EditRead::Focus(end, delivery.paint), || {
                    surface.confirm()
                }) {
                    Ok(Some(value)) => (Ok(value), true),
                    Ok(None) => {
                        let sample = self
                            .bound_field(doc, field, FieldBinding::Recheck)
                            .and_then(|sample| {
                                require(Instant::now() < end, "unsettled_browser_input")?;
                                Ok(sample)
                            });
                        (sample, false)
                    }
                    Err(error) => (Err(error), false),
                }
            };
            match sample {
                Ok(after) if after.focused => {
                    delivery.verified(&after);
                    // The field was focused within the effect window. Join that
                    // sample to the owned document under a separate, request-bounded
                    // CDP cap so identity checks do not consume the focus budget.
                    if !joined {
                        self.owned_deadline();
                        #[cfg(test)]
                        crate::authority::before_browser_click_document_recheck();
                        surface.check_document(self, doc)?;
                    }
                    if before.value != after.value {
                        self.edit = Some(BrowserEdit {
                            document: doc.clone(),
                            backend: current.node.backend,
                            before: before.value.clone(),
                            after: after.value,
                        });
                    }
                    if replacement.is_none() {
                        return Ok(json!({"kind":"focused_control"}));
                    }
                    delivery.replaced = replacement;
                    return Ok(json!({"kind":"focused_control","reresolved":true}));
                }
                // Still connected and not yet focused: poll the same node.
                Ok(_) => {}
                // A page can replace the field from its own focus handler,
                // possibly more than once. Only a proved detach with a unique
                // focused successor of the same identity follows it.
                Err(error) if self.detach_candidate(&error) => {
                    if let Some(next) = self.replacing_field(surface, doc, field, current)? {
                        replacement = Some(next);
                        require(Instant::now() < end, "unsettled_browser_input")?;
                        continue;
                    }
                }
                Err(error) => return Err(error),
            }
            require(retry.wait(end), "unsettled_browser_input")?;
        }
    }

    fn navigation_successor(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        before: &OwnedDocument,
    ) -> Result<OwnedDocument> {
        // Sample only within the first three quarters of the transport budget.
        // A read still in flight at the evidence cutoff then completes instead
        // of invalidating the attachment, and its own failure is never masked.
        let cutoff = self.service_deadline(Duration::from_secs(4));
        let end = cutoff - cutoff.saturating_duration_since(Instant::now()) / 4;
        let mut previous = None;
        loop {
            require(Instant::now() < end, "unsettled_browser_input")?;
            match self.owned_document(p, x, w) {
                Ok(after) => {
                    require(after.same_page(before), "foreign_target")?;
                    if after.root.loader != before.root.loader && after.root.url != "about:blank" {
                        if previous.as_ref() == Some(&after) {
                            return Ok(after);
                        }
                        previous = Some(after);
                    } else {
                        previous = None;
                    }
                }
                Err(e)
                    if matches!(
                        e.code.as_str(),
                        "rotated_document" | "foreign_or_failed_reply"
                    ) =>
                {
                    previous = None;
                }
                Err(e) => return Err(e),
            }
            let loader = previous.as_ref().map(|doc| doc.root.loader.as_str());
            require(
                self.port.wait_lifecycle(end, loader)?,
                "unsettled_browser_input",
            )?;
        }
    }

    /// One element projection of the bound entry document, for publication `frame_seq`.
    pub(crate) fn elements(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        entry: &str,
        frame_seq: u64,
        select: (Option<&str>, Option<&str>),
    ) -> Result<(Value, Value)> {
        let hex = |s: &str, max| {
            (4..=max).contains(&s.len())
                && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        };
        require(
            (1..=999_999).contains(&frame_seq)
                && !(select.0.is_some() && select.1.is_some())
                && select.0.is_none_or(|s| hex(s, 64))
                && select.1.is_none_or(|s| hex(s, 128)),
            "invalid_arguments",
        )?;
        self.service_deadline(Duration::from_secs(2));
        let window =
            json!({"id":w.xid.to_string(),"url":entry,"x":w.x,"y":w.y,"w":w.width,"h":w.height});
        self.bracket(p, x, w, |port, doc| {
            require(doc.url == entry, "wrong_document")?;
            port.call("Accessibility.enable", json!({}))?;
            let ax = port.full_ax_tree(None)?;
            let dom = port.dom_snapshot()?;
            let metrics = port.read_query(ReadQuery::Metrics)?;
            let room = crate::ipc::result_room();
            project_elements(window, frame_seq, [&ax, &dom, &metrics], select, room)
        })
    }

    /// The entry origin's localStorage value for one exact key; absence is `null`.
    pub(crate) fn storage(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        (entry, origin): (&str, &str),
        frame_seq: u64,
        key: &str,
    ) -> Result<(Value, Value)> {
        storage_key(key)?;
        self.service_deadline(Duration::from_secs(2));
        self.bracket(p, x, w, |port, doc| {
            require(doc.url == entry, "wrong_document")?;
            let items = port.call(
                "DOMStorage.getDOMStorageItems",
                json!({"storageId":{"securityOrigin":origin,"isLocalStorage":true}}),
            )?;
            stored(&items, origin, frame_seq, key, crate::ipc::result_room())
        })
    }

    // The effect runs on the selected page session and sees the document it was bound to.
    fn bracket<T>(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        effect: impl FnOnce(&mut Port, &Document) -> Result<T>,
    ) -> Result<(Value, T)> {
        let result = self.project(p, x, w, effect);
        if let Err(e) = &result
            && matches!(
                e.code.as_str(),
                "invalid_cdp_reply" | "invalid_target_list" | "missing_window"
            )
        {
            self.port.valid = false;
        }
        if self.port.valid
            && let Some(sid) = self.port.session.take()
        {
            self.port.root_frame = None;
            self.port.detach_page(&sid)?;
        }
        result
    }

    fn default_contexts(&mut self) -> Result<Value> {
        let contexts = self.port.read_query(ReadQuery::Contexts)?;
        let context = field(&contexts, "/defaultBrowserContextId")?;
        require(
            self.context.as_deref().is_none_or(|old| old == context),
            "window_profile_unproved",
        )?;
        Ok(contexts)
    }

    fn project<T>(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        effect: impl FnOnce(&mut Port, &Document) -> Result<T>,
    ) -> Result<(Value, T)> {
        let contexts = self.default_contexts()?;
        let context = field(&contexts, "/defaultBrowserContextId")?;
        let (id, page) = self.sample(x, w, context)?;
        self.port.generation = 0;
        self.port.bind_target(field(&page, "/targetId")?, true)?;
        let doc = self.port.root_document(false)?;
        require(
            page["url"].is_string() && page["title"].is_string(),
            "rotated_document",
        )?;
        if self.need_path {
            require(page["url"] == doc.url, "window_profile_unproved")?;
            self.profile_path(p, &doc)?;
        }
        let output = effect(&mut self.port, &doc)?;
        let (after_id, after) = self.sample(x, w, context)?;
        require(
            id == after_id
                && page["targetId"] == after["targetId"]
                && page["url"] == after["url"]
                && page["title"] == after["title"]
                && self.port.root_document(false)? == doc,
            "rotated_document",
        )?;
        let final_contexts = self.default_contexts()?;
        require(
            field(&final_contexts, "/defaultBrowserContextId")? == context,
            "window_profile_unproved",
        )?;
        require(self.port.generation == doc.generation, "rotated_document")?;
        if self.external && self.context.is_none() && !self.need_path {
            require(p.sole_directory()?, "window_profile_unproved")?;
        }
        self.need_path = false;
        self.context = Some(context.to_owned());
        self.logical = Some(id);
        Ok((
            json!({"xid":w.xid,"window_id":id,"target_id":page["targetId"],"document":doc.frame,
                   "loader":doc.loader,"title":page["title"],"profile_id":p.id}),
            output,
        ))
    }
}

const ACTIONS: [&str; 9] = [
    "button", "link", "textbox", "combobox", "checkbox", "radio", "menuitem", "tab", "option",
];
const REPEATED: [&str; 3] = ["article", "listitem", "row"];
const GRAPH_CAP: usize = 100_000;
const NATIVE_HOVER_WAIT: &str = "function() { return this.waitForNativeMotion(); }";
const ROW_CAP: usize = 300;
const TEXT_CAP: usize = 64 * 1024;
// Header room kept back from the rows for a selected text and its fields.
const TEXT_RESERVE: usize = 1024;

fn invalid() -> Fault {
    Fault::refuse("invalid_snapshot")
}

fn invalid_cdp_reply() -> Fault {
    Fault::refuse("invalid_cdp_reply")
}

fn rotated_document() -> Fault {
    Fault::refuse("rotated_document")
}

fn unsupported_capability() -> Fault {
    Fault::refuse("unsupported_capability")
}

fn select_refusal(status: &Value) -> &'static str {
    match status.as_str() {
        Some("browser_option_absent") => "browser_option_absent",
        Some("browser_option_ambiguous") => "browser_option_ambiguous",
        Some("browser_option_disabled") => "browser_option_disabled",
        Some("browser_effect_already_present") => "browser_effect_already_present",
        _ => "stale_browser_target",
    }
}

fn unproved(error: Fault) -> Value {
    json!({"kind":"unproved","reason":error.code})
}

fn list<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>> {
    v[key].as_array().ok_or_else(invalid)
}
fn finite(v: &Value) -> Result<f64> {
    v.as_f64().filter(|n| n.is_finite()).ok_or_else(invalid)
}
// DOMSnapshot writes -1 for an absent string, such as a boolean attribute's value.
fn string<'a>(strings: &'a [Value], v: &Value) -> Result<&'a str> {
    match v.as_i64() {
        Some(-1) => Ok(""),
        Some(i) => usize::try_from(i)
            .ok()
            .and_then(|i| strings.get(i))
            .and_then(Value::as_str)
            .ok_or_else(invalid),
        None => Err(invalid()),
    }
}
fn property<'a>(node: Option<&'a Value>, name: &str) -> &'a Value {
    node.and_then(|n| n["properties"].as_array())
        .and_then(|props| props.iter().find(|p| p["name"] == name))
        .map_or(&Value::Null, |p| &p["value"]["value"])
}
fn tristate(v: &Value) -> Value {
    match v {
        Value::Bool(_) => v.clone(),
        Value::String(s) if s == "true" || s == "false" => json!(s == "true"),
        _ => Value::Null,
    }
}
fn node_id(window: &str, backend: i64) -> String {
    crate::frame::digest(format!("{window}:{backend}").as_bytes())[..24].to_owned()
}
// The longest char-boundary prefix whose JSON string cost fits `room` and the text cap.
fn cut(text: &str, room: usize) -> (&str, bool) {
    let mut cost = 0;
    for (at, c) in text.char_indices() {
        cost += match c {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            c if c < ' ' => 6,
            c => c.len_utf8(),
        };
        if cost > room || at + c.len_utf8() > TEXT_CAP {
            return (&text[..at], true);
        }
    }
    (text, false)
}

fn bounded_text(out: &mut Value, section: &str, text: &str, room: usize) -> Result<()> {
    let room = room.saturating_sub(serde_json::to_vec(out)?.len() + 5);
    let (kept, short) = cut(text, room);
    let section = &mut out[section];
    section["text"] = json!(kept);
    section["bytes"] = json!(kept.len());
    section["truncated"] = json!(short);
    Ok(())
}
fn sensitive(attrs: &BTreeMap<String, String>) -> bool {
    let attr = |k: &str| attrs.get(k).map_or("", String::as_str);
    let hints: String = [attr("name"), attr("id"), attr("aria-label")]
        .concat()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    attr("type") == "password"
        || attr("autocomplete").split_whitespace().any(|t| {
            matches!(t, "one-time-code" | "current-password" | "new-password")
                || t.starts_with("cc-")
        })
        || [
            "password",
            "creditcard",
            "cardnumber",
            "ccnumber",
            "onetimecode",
            "otp",
            "cvv",
            "cvc",
        ]
        .iter()
        .any(|k| hints.contains(k))
}

/// Map the top document's AX tree, DOMSnapshot and layout metrics to window-local rows.
fn project_elements(
    window: Value,
    frame_seq: u64,
    [ax, snapshot, metrics]: [&Value; 3],
    (text_of, text_container): (Option<&str>, Option<&str>),
    room: usize,
) -> Result<Value> {
    let view = viewport(finite(&window["w"])?, finite(&window["h"])?, metrics, None)?;
    element_projection(
        window,
        frame_seq,
        (ax, snapshot, view),
        (text_of, text_container),
        room,
        None,
        None,
    )
}

type Viewport = (f64, f64, f64, f64);

fn center_in_view([left, top, width, height]: [i64; 4], (_, _, cx, cy): Viewport) -> [i64; 2] {
    [left + width / 2 - cx as i64, top + height / 2 - cy as i64]
}

fn finite_box(bounds: &Value) -> Result<[f64; 4]> {
    Ok([
        finite(&bounds[0])?,
        finite(&bounds[1])?,
        finite(&bounds[2])?,
        finite(&bounds[3])?,
    ])
}

fn inward_box([x, y, w, h]: [f64; 4], (vw, vh, cx, cy): Viewport) -> Option<[i64; 4]> {
    let (right, bottom) = ((x + w).min(vw), (y + h).min(vh));
    let (x, y) = (x.max(0.0), y.max(0.0));
    if right <= x || bottom <= y {
        return None;
    }
    let (left, top) = ((x + cx).ceil(), (y + cy).ceil());
    let (w, h) = ((right + cx).floor() - left, (bottom + cy).floor() - top);
    (w > 0.0 && h > 0.0).then_some([left as i64, top as i64, w as i64, h as i64])
}

fn element_row(n: &Value, id: &str, name: &str, bounds: [i64; 4], container: Value) -> Value {
    let r = n["role"]["value"].as_str().unwrap_or("");
    let prop = |k| property(Some(n), k);
    let value_len = match (&n["value"]["value"], r) {
        (Value::String(v), "textbox" | "searchbox" | "combobox") => json!(v.chars().count()),
        _ => Value::Null,
    };
    let actionable = ACTIONS.contains(&r) || prop("focusable") == true;
    json!({"id":id,"role":r,"name":name.chars().take(120).collect::<String>(),
           "box":bounds,"focused":prop("focused") == true,"actionable":actionable,
           "states":{"enabled":prop("disabled").as_bool().map(|d| !d),"expanded":tristate(prop("expanded")),
                     "checked":tristate(prop("checked")),"selected":tristate(prop("selected"))},
           "container":container,"value_len":value_len})
}

fn viewport(ww: f64, wh: f64, metrics: &Value, inner: Option<[f64; 2]>) -> Result<Viewport> {
    let view = &metrics["cssVisualViewport"];
    let (vw, vh) = (
        finite(&view["clientWidth"])?,
        finite(&view["clientHeight"])?,
    );
    // The visual viewport clips content. Only the inner window includes
    // scrollbars, which must not count towards Chrome's frame or toolbar.
    let [iw, ih] = inner.unwrap_or([vw, vh]);
    let cx = ((ww - iw) / 2.0).floor();
    let cy = wh - ih - cx;
    require(
        0.0 < vw
            && vw <= iw
            && iw <= ww
            && 0.0 < vh
            && vh <= ih
            && ih <= wh
            && cy >= 0.0
            && view["scale"].as_f64() == Some(1.0)
            && view["offsetX"].as_f64() == Some(0.0)
            && view["offsetY"].as_f64() == Some(0.0),
        "invalid_viewport",
    )?;
    Ok((vw, vh, cx, cy))
}

fn viewport_with_inner(w: &x11::Witness, metrics: &Value, inner: &Value) -> Result<Viewport> {
    viewport(
        w.width.into(),
        w.height.into(),
        metrics,
        Some([finite(&inner[0])?, finite(&inner[1])?]),
    )
}

fn element_projection(
    window: Value,
    frame_seq: u64,
    (ax, snapshot, (vw, vh, cx, cy)): (&Value, &Value, Viewport),
    (text_of, text_container): (Option<&str>, Option<&str>),
    room: usize,
    mut owned_fields: Option<&mut HashMap<String, (BrowserNode, bool)>>,
    has_download: Option<&mut bool>,
) -> Result<Value> {
    let strings = list(snapshot, "strings")?;
    let documents = list(snapshot, "documents")?;
    let doc = documents.first().ok_or_else(invalid)?;
    let nodes = &doc["nodes"];
    let (backends, parents) = (list(nodes, "backendNodeId")?, list(nodes, "parentIndex")?);
    let (names, attributes) = (list(nodes, "nodeName")?, list(nodes, "attributes")?);
    let tree = list(ax, "nodes")?;
    let count = backends.len();
    require(
        count <= GRAPH_CAP && tree.len() <= GRAPH_CAP,
        "snapshot_limit",
    )?;
    require(
        [parents.len(), names.len(), attributes.len()] == [count; 3],
        "invalid_snapshot",
    )?;

    let mut by_backend = HashMap::new();
    for n in tree {
        let role = &n["role"]["value"];
        require(
            n["ignored"].is_boolean() && (role.is_null() || role.is_string()),
            "invalid_snapshot",
        )?;
        // Line boxes repeat their StaticText; the first node per backend ID wins.
        if let Some(b) = n["backendDOMNodeId"].as_i64()
            && role != "InlineTextBox"
        {
            by_backend.entry(b).or_insert(n);
        }
    }
    let mut backend = Vec::with_capacity(count);
    let mut parent: Vec<Option<usize>> = Vec::with_capacity(count);
    let mut attrs = Vec::with_capacity(count);
    let mut forbidden = vec![false; count];
    let mut depth = vec![0usize; count];
    let mut unique = HashSet::new();
    for i in 0..count {
        let b = backends[i].as_i64().ok_or_else(invalid)?;
        let up = parents[i].as_i64().ok_or_else(invalid)?;
        require(
            unique.insert(b) && (-1..i as i64).contains(&up),
            "invalid_snapshot",
        )?;
        let up = usize::try_from(up).ok();
        if let Some(u) = up {
            depth[i] = depth[u] + 1;
        }
        require(depth[i] <= 256, "snapshot_limit")?;
        let pairs = attributes[i].as_array().ok_or_else(invalid)?;
        require(pairs.len() % 2 == 0, "invalid_snapshot")?;
        let mut map = BTreeMap::new();
        for pair in pairs.chunks(2) {
            map.insert(
                string(strings, &pair[0])?.to_lowercase(),
                string(strings, &pair[1])?.to_lowercase(),
            );
        }
        forbidden[i] = sensitive(&map)
            || property(by_backend.get(&b).copied(), "protected") == true
            || up.is_some_and(|u| forbidden[u]);
        backend.push(b);
        parent.push(up);
        attrs.push(map);
    }
    // A node at or above a sensitive one encloses it.
    let mut tainted = forbidden.clone();
    for i in (0..count).rev() {
        if let (true, Some(u)) = (tainted[i], parent[i]) {
            tainted[u] = true;
        }
    }
    let captured: HashSet<i64> = nodes["contentDocumentIndex"]["index"]
        .as_array()
        .map(|v| v.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default();
    let mut skipped_frames = documents.len() - 1;
    let mut download_anchor = false;
    for (i, name) in names.iter().enumerate() {
        let name = string(strings, name)?;
        download_anchor |= has_download.is_some()
            && name.eq_ignore_ascii_case("a")
            && attrs[i].contains_key("href")
            && attrs[i].contains_key("download");
        if (name.eq_ignore_ascii_case("iframe") || name.eq_ignore_ascii_case("frame"))
            && !captured.contains(&(i as i64))
        {
            skipped_frames += 1;
        }
    }
    if let Some(has_download) = has_download {
        *has_download = download_anchor;
    }

    let layout = &doc["layout"];
    let (index, styles, bounds) = (
        list(layout, "nodeIndex")?,
        list(layout, "styles")?,
        list(layout, "bounds")?,
    );
    require(
        styles.len() == index.len() && bounds.len() == index.len(),
        "invalid_snapshot",
    )?;
    // DOMSnapshot may omit a scroll offset; a present one must be finite.
    let scroll = |k: &str| doc.get(k).map_or(Ok(0.0), finite);
    let (sx, sy) = (scroll("scrollOffsetX")?, scroll("scrollOffsetY")?);
    let mut hidden = vec![false; count];
    let mut boxes: Vec<Option<[i64; 4]>> = vec![None; count];
    for j in 0..index.len() {
        let i = index[j]
            .as_u64()
            .and_then(|i| usize::try_from(i).ok())
            .filter(|&i| i < count)
            .ok_or_else(invalid)?;
        let style = styles[j].as_array().ok_or_else(invalid)?;
        // Text and document nodes carry no computed styles; their ancestors hide them.
        require(style.is_empty() || style.len() == 3, "invalid_snapshot")?;
        if let [display, visibility, opacity] = style.as_slice() {
            let opacity = match string(strings, opacity)? {
                "" => 1.0,
                s => s
                    .parse::<f64>()
                    .ok()
                    .filter(|o| o.is_finite())
                    .ok_or_else(invalid)?,
            };
            if string(strings, display)? == "none"
                || !matches!(string(strings, visibility)?, "visible" | "")
                || opacity <= 0.0
            {
                hidden[i] = true;
                continue;
            }
        }
        require(
            bounds[j].as_array().is_some_and(|b| b.len() == 4),
            "invalid_snapshot",
        )?;
        let [x, y, w, h] = finite_box(&bounds[j])?;
        if boxes[i].is_none() {
            boxes[i] = inward_box([x - sx, y - sy, w, h], (vw, vh, cx, cy));
        }
    }
    // Display, visibility and opacity hide descendants too; an empty box alone does not.
    let mut visible = vec![false; count];
    for i in 0..count {
        hidden[i] |= parent[i].is_some_and(|u| hidden[u]);
        visible[i] = boxes[i].is_some() && !hidden[i];
    }

    let role = |i: usize| {
        by_backend
            .get(&backend[i])
            .and_then(|n| n["role"]["value"].as_str())
            .unwrap_or("")
    };
    let mut peers: HashMap<(Option<usize>, &str), usize> = HashMap::new();
    for (i, &up) in parent.iter().enumerate() {
        *peers.entry((up, role(i))).or_default() += 1;
    }
    let within = |root: usize, mut i: usize| loop {
        if i == root {
            return true;
        }
        match parent[i] {
            Some(u) => i = u,
            None => return false,
        }
    };
    let window_id = window["id"].as_str().ok_or_else(invalid)?.to_owned();
    let mut rows = Vec::new();
    let mut text = Vec::new();
    for i in (0..count).filter(|&i| visible[i] && !forbidden[i]) {
        let Some(n) = by_backend
            .get(&backend[i])
            .copied()
            .filter(|n| n["ignored"] == false)
        else {
            continue;
        };
        let r = role(i);
        // The document is the page itself, never a target.
        if parent[i].is_none() || r == "RootWebArea" {
            continue;
        }
        let name = match &n["name"]["value"] {
            Value::Null => "",
            Value::String(s) => s.as_str(),
            _ => return Err(invalid()),
        };
        let prop = |k| property(Some(n), k);
        let mut container = Value::Null;
        // The nearest enclosing repeated item; a node never contains itself.
        let mut a = parent[i];
        while let Some(at) = a {
            let ra = role(at);
            if REPEATED.contains(&ra) || (!ra.is_empty() && peers[&(parent[at], ra)] >= 2) {
                container = json!({"id":node_id(&window_id, backend[at])});
                break;
            }
            a = parent[at];
        }
        let bounds = boxes[i].expect("visible box");
        let id = node_id(&window_id, backend[i]);
        if let Some(fields) = owned_fields.as_deref_mut() {
            let native = string(strings, &names[i])?.to_ascii_lowercase();
            let attr = |name| attrs[i].get(name).map(String::as_str);
            let download = native == "a" && attr("href").is_some() && attr("download").is_some();
            if !tainted[i] && (download || prop("disabled") != true && attr("disabled").is_none()) {
                let kind = if download {
                    Some(BrowserControl::Download)
                } else if native == "select"
                    && attr("multiple").is_none()
                    && matches!(r, "combobox" | "listbox")
                {
                    Some(BrowserControl::Select)
                } else if matches!(r, "textbox" | "searchbox" | "combobox")
                    && prop("readonly") != true
                    && attr("readonly").is_none()
                {
                    match native.as_str() {
                        "textarea" => Some(BrowserControl::Field),
                        "input"
                            if matches!(
                                attr("type").unwrap_or("text"),
                                "text" | "search" | "tel" | "url"
                            ) =>
                        {
                            Some(BrowserControl::SingleLine)
                        }
                        _ => None,
                    }
                } else if !name.trim().is_empty()
                    && match (r, native.as_str()) {
                        ("link", "a") => attr("href").is_some(),
                        ("button", "button") => attr("type") != Some("reset"),
                        ("button", "input") => attr("type") == Some("submit"),
                        _ => false,
                    }
                {
                    Some(BrowserControl::Activate)
                } else {
                    None
                };
                if let Some(kind) = kind {
                    let has_list_attribute = kind == BrowserControl::SingleLine
                        && attr("list").is_some_and(|id| !id.is_empty());
                    let node = BrowserNode {
                        backend: backend[i],
                        kind,
                        name: name.to_owned(),
                        activation: Value::Null,
                    };
                    fields.insert(id.clone(), (node, has_list_attribute));
                }
            }
        }
        let row = element_row(n, &id, name, bounds, container);
        rows.push((i, row["actionable"] == true, bounds[2] * bounds[3], row));
        if r == "StaticText" {
            text.push((i, name));
        }
    }

    let mut out = json!({"frame_seq":frame_seq,"window":window,"elements":[],"truncated":false,
                         "skipped_frames":skipped_frames});
    let budget = room.saturating_sub(serde_json::to_vec(&out)?.len() + TEXT_RESERVE);
    let sizes = rows
        .iter()
        .map(|r| serde_json::to_vec(&r.3).map(|v| v.len() + 1))
        .collect::<serde_json::Result<Vec<_>>>()?;
    let truncated = rows.len() > ROW_CAP || sizes.iter().sum::<usize>() > budget;
    let mut order: Vec<usize> = (0..rows.len()).collect();
    if truncated {
        // Actionable rows first, then larger boxes; ties keep document order.
        order.sort_by_key(|&k| (!rows[k].1, std::cmp::Reverse(rows[k].2)));
        let mut used = 0;
        let kept = order
            .iter()
            .take(ROW_CAP)
            .take_while(|&&k| {
                used += sizes[k];
                used <= budget
            })
            .count();
        order.truncate(kept);
    }
    out["truncated"] = json!(truncated);
    out["elements"] = order.iter().map(|&k| rows[k].3.clone()).collect();
    if let Some(id) = text_of {
        let i = order
            .iter()
            .map(|&k| rows[k].0)
            .find(|&i| node_id(&window_id, backend[i]) == id)
            .ok_or_else(|| Fault::refuse("invalid_selector"))?;
        let n = by_backend[&backend[i]];
        let prop = |k| property(Some(n), k);
        let attr = |k: &str| attrs[i].get(k).map(String::as_str);
        let native = string(strings, &names[i])?.to_ascii_uppercase();
        let input_type = attr("type").unwrap_or("text").to_ascii_lowercase();
        let editable = match native.as_str() {
            "TEXTAREA" => true,
            "INPUT" => matches!(
                input_type.as_str(),
                "text" | "search" | "email" | "url" | "tel" | "number"
            ),
            _ => matches!(
                attr("contenteditable"),
                Some("" | "true" | "plaintext-only")
            ),
        } || matches!(prop("editable").as_str(), Some("plaintext" | "richtext"));
        let value = n["value"]["value"].as_str();
        let text_role = matches!(role(i), "textbox" | "combobox" | "searchbox")
            || (role(i) == "spinbutton" && native == "INPUT" && input_type == "number");
        require(
            text_role
                && editable
                && prop("readonly") != true
                && prop("disabled") != true
                && attr("readonly").is_none()
                && attr("disabled").is_none()
                && attr("contenteditable") != Some("false")
                && value.is_some(),
            "invalid_selector",
        )?;
        require(!tainted[i], "sensitive_text")?;
        let value = value.unwrap_or_default();
        out["editable_text"] = json!({"id":id,"text":"","bytes":0,"value_len":value.chars().count(),
                                      "length_unit":"unicode_code_points","truncated":false});
        bounded_text(&mut out, "editable_text", value, room)?;
    }
    if let Some(id) = text_container {
        let mut found = (0..count).filter(|&i| visible[i] && node_id(&window_id, backend[i]) == id);
        let (Some(root), None) = (found.next(), found.next()) else {
            return Err(Fault::refuse("invalid_selector"));
        };
        require(!tainted[root], "sensitive_text")?;
        let joined = text
            .iter()
            .filter(|(i, _)| within(root, *i))
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()
            .join("\n");
        out["text"] = json!({"container_id":id,"text":"","bytes":0,"truncated":false});
        bounded_text(&mut out, "text", &joined, room)?;
    }
    require(serde_json::to_vec(&out)?.len() <= room, "reply_too_large")?;
    Ok(out)
}

fn storage_key(key: &str) -> Result<()> {
    require(crate::action::valid_id(key), "invalid_storage_key")
}
/// One exact localStorage key of the bound origin, whole or refused.
fn stored(items: &Value, origin: &str, frame_seq: u64, key: &str, room: usize) -> Result<Value> {
    let mut value = Value::Null;
    for entry in list(items, "entries").map_err(|_| invalid_cdp_reply())? {
        let pair = entry
            .as_array()
            .filter(|p| p.len() == 2 && p.iter().all(Value::is_string))
            .ok_or_else(invalid_cdp_reply)?;
        if pair[0] == key {
            require(value.is_null(), "invalid_cdp_reply")?;
            value = pair[1].clone();
        }
    }
    require(
        value.as_str().is_none_or(|v| v.len() <= TEXT_CAP),
        "storage_value_too_large",
    )?;
    let out = json!({"frame_seq":frame_seq,"origin":origin,"key":key,"value":value});
    require(
        serde_json::to_vec(&out)?.len() <= room,
        "storage_value_too_large",
    )?;
    Ok(out)
}

fn profile_bounds(x: &x11::X, w: &x11::Witness, b: &Value) -> Result<bool> {
    let matches = |x: i64, y: i64, width: i64, height: i64| {
        b["left"] == x && b["top"] == y && b["width"] == width && b["height"] == height
    };
    let (left, top, width, height) = (
        i64::from(w.x),
        i64::from(w.y),
        i64::from(w.width),
        i64::from(w.height),
    );
    if matches(left, top, width, height) {
        return Ok(true);
    }
    let atom = x.intern_atom(true, b"_NET_FRAME_EXTENTS")?.reply()?.atom;
    if w.parent == x11::root(x) || atom == 0 {
        return Ok(false);
    }
    let ext = x
        .get_property(false, w.xid, atom, AtomEnum::CARDINAL, 0, 4)?
        .reply()?;
    let Some(mut values) = ext.value32().filter(|_| {
        ext.type_ == u32::from(AtomEnum::CARDINAL) && ext.value_len == 4 && ext.bytes_after == 0
    }) else {
        return Ok(false);
    };
    let [l, r, t, d] = std::array::from_fn(|_| i64::from(values.next().unwrap()));
    let (left, top, width, height) = (left - l, top - t, width + l + r, height + t + d);
    if !matches(left, top, width, height) {
        return Ok(false);
    }
    let root = x11::root(x);
    let mut frame = w.parent;
    for _ in 0..32 {
        let tree = x.query_tree(frame)?.reply()?;
        if tree.root != root || tree.parent == 0 {
            return Ok(false);
        }
        if tree.parent == root {
            let g = x.get_geometry(frame)?.reply()?;
            let xy = x.translate_coordinates(frame, root, 0, 0)?.reply()?;
            let border = i64::from(g.border_width);
            return Ok(xy.same_screen
                && i64::from(xy.dst_x) - border == left
                && i64::from(xy.dst_y) - border == top
                && i64::from(g.width) + 2 * border == width
                && i64::from(g.height) + 2 * border == height);
        }
        frame = tree.parent;
    }
    Ok(false)
}

struct Foreground {
    sentinel: x11::Witness,
    active: Atom,
}
impl Foreground {
    fn arm(r: &Registration, x: &x11::X, browser: &x11::Witness) -> Result<Self> {
        require(browser.pid != r.sentinel_pid, "invalid_display_binding")?;
        let sentinel = x11::witness(x, r.sentinel, r.sentinel_pid, r.sentinel_start)?;
        require(
            browser.executable == r.exe
                && browser.parent == x11::root(x)
                && sentinel.parent == browser.parent,
            "ambiguous_window",
        )?;
        let active = x.intern_atom(false, b"_NET_ACTIVE_WINDOW")?.reply()?.atom;
        for (window, mask) in [
            (
                r.sentinel,
                EventMask::FOCUS_CHANGE | EventMask::STRUCTURE_NOTIFY,
            ),
            (browser.xid, EventMask::STRUCTURE_NOTIFY),
            (browser.parent, EventMask::PROPERTY_CHANGE),
        ] {
            x.change_window_attributes(window, &ChangeWindowAttributesAux::new().event_mask(mask))?
                .check()?;
        }
        let guard = Self { sentinel, active };
        guard.check(x, browser)?;
        Ok(guard)
    }
    fn check(&self, x: &x11::X, browser: &x11::Witness) -> Result<()> {
        for w in [&self.sentinel, browser] {
            require(
                x11::witness(x, w.xid, w.pid, w.start_time)? == *w,
                "window_changed",
            )?;
        }
        // The private bare X server has one viewable browser toplevel. Reject
        // another qualifying window, even if it belongs to the same process.
        let children = x.query_tree(browser.parent)?.reply()?.children;
        require(children.len() <= 256, "window_limit")?;
        for id in children
            .into_iter()
            .filter(|id| *id != browser.xid && *id != self.sentinel.xid)
        {
            if x11::sibling_reply(id, x.get_window_attributes(id)?.reply())?
                .is_some_and(|attr| attr.map_state == MapState::VIEWABLE)
                && let Some(class) = x11::sibling_reply(
                    id,
                    x.get_property(false, id, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 256)?
                        .reply(),
                )?
            {
                require(
                    class.value.as_slice() != browser.class.as_bytes(),
                    "ambiguous_window",
                )?;
            }
        }
        require(
            x11::focus(x, self.sentinel.xid)? == self.sentinel.xid,
            "foreground_changed",
        )?;
        let p = x
            .get_property(false, browser.parent, self.active, AtomEnum::WINDOW, 0, 1)?
            .reply()?;
        require(
            p.type_ == 0
                || (p.type_ == u32::from(AtomEnum::WINDOW)
                    && p.value_len == 1
                    && p.bytes_after == 0
                    && p.value32().and_then(|mut i| i.next()) == Some(self.sentinel.xid)),
            "foreground_changed",
        )?;
        let mut active_events = 0;
        for _ in 0..256 {
            match x.poll_for_event()? {
                None => return Ok(()),
                Some(Event::PropertyNotify(e)) if e.atom == self.active => {
                    active_events += 1;
                    require(
                        active_events == 1 && e.sequence < p.sequence && p.type_ != 0,
                        "foreground_transition",
                    )?;
                }
                Some(Event::FocusOut(e)) if e.event == self.sentinel.xid => {
                    return Err(Fault::refuse("foreground_transition"));
                }
                Some(Event::UnmapNotify(e))
                    if [browser.xid, self.sentinel.xid].contains(&e.window) =>
                {
                    return Err(Fault::refuse("foreground_transition"));
                }
                Some(Event::DestroyNotify(e))
                    if [browser.xid, self.sentinel.xid].contains(&e.window) =>
                {
                    return Err(Fault::refuse("foreground_transition"));
                }
                Some(Event::ReparentNotify(e))
                    if [browser.xid, self.sentinel.xid].contains(&e.window) =>
                {
                    return Err(Fault::refuse("foreground_transition"));
                }
                Some(Event::Error(e)) => return Err(Fault::runtime(format!("{e:?}"))),
                Some(_) => (),
            }
        }
        Err(Fault::refuse("foreground_event_limit"))
    }
}

const LINK: &str = r#"function(url, destination, submit) {
    if (!(this instanceof HTMLAnchorElement) || !this.isConnected || this.ownerDocument !== document ||
        document.URL !== url || this.href !== destination || !['','_self'].includes(this.target) ||
        document.querySelector('base[target]') || this.hasAttribute('download') ||
        this.closest('[inert],[aria-disabled="true"]') || !this.getClientRects().length ||
        !this.checkVisibility({opacityProperty:true, visibilityProperty:true})) return false;
    if (submit) HTMLElement.prototype.click.call(this);
    return true;
}"#;

const PREFERENCE: &str = r#"function(url, key, label, wanted, baseline) {
    if (document.URL !== url || !(this instanceof HTMLButtonElement) || this.type !== 'submit' ||
        !this.isConnected || this.ownerDocument !== document || this.disabled ||
        this.closest('[inert],[aria-disabled="true"]') || !this.getClientRects().length ||
        !this.checkVisibility({opacityProperty:true, visibilityProperty:true}) ||
        !this.form || this.form.action !== url || !['','_self'].includes(this.form.target) ||
        document.querySelector('base[target]') || this.hasAttribute('formaction') ||
        this.hasAttribute('formtarget')) return null;
    const text = node => node.textContent.trim().replace(/\s+/g,' ');
    const caption = node => {
        const copy = node.cloneNode(true);
        copy.querySelectorAll('select,input,textarea,button').forEach(child => child.remove());
        return text(copy);
    };
    const inputs = Array.from(this.form.elements).filter(node =>
        node instanceof HTMLSelectElement && !node.disabled && !node.multiple && node.name &&
        Array.from(node.labels).some(item => caption(item) === label));
    if (inputs.length !== 1) return null;
    const input = inputs[0];
    const options = Array.from(input.options).filter(option =>
        !option.disabled && !option.closest('optgroup[disabled]') && text(option) === wanted);
    if (options.length !== 1) return null;
    const entries = Array.from(new FormData(this.form).entries());
    const values = Object.fromEntries(entries);
    if (Object.keys(values).length !== entries.length || entries.some(([,value]) => typeof value !== 'string'))
        return null;
    const sample = {name:input.name,wanted:options[0].value,values,stored:JSON.parse(localStorage.getItem(key))};
    if (baseline !== null) {
        const equal = (a,b) => a === b || (a !== null && b !== null &&
            typeof a === 'object' && typeof b === 'object' &&
            Object.keys(a).length === Object.keys(b).length &&
            Object.keys(a).every(name => Object.hasOwn(b,name) && a[name] === b[name]));
        if (sample.name !== baseline.name || sample.wanted !== baseline.wanted ||
            !equal(sample.values,baseline.values) || !equal(sample.stored,baseline.stored)) return null;
        input.value = sample.wanted;
        input.dispatchEvent(new Event('input',{bubbles:true}));
        input.dispatchEvent(new Event('change',{bubbles:true}));
        if (document.URL !== url || !this.isConnected || this.disabled || input.form !== this.form ||
            this.form.action !== url) return null;
        HTMLElement.prototype.click.call(this);
    }
    return sample;
}"#;

pub(crate) struct Browser {
    port: Port,
    guard: Foreground,
    criteria: Criteria,
    pub(crate) run: String,
    pub(crate) grant: Option<Grant>,
}
pub(crate) struct Grant {
    doc: Document,
    node: u64,
    frame: String,
    target: String,
    element: String,
    preference: Option<PreferenceSample>,
}
impl Browser {
    pub(crate) fn open(r: Registration, x: &x11::X, w: &x11::Witness) -> Result<Self> {
        r.criteria.validate()?;
        let end = child_deadline(4.0, Duration::from_secs(3));
        x11::deadline(end);
        let guard = Foreground::arm(&r, x, w)?;
        let port = Port::attach(&r, w, end)?;
        Ok(Self {
            port,
            guard,
            criteria: r.criteria,
            run: r.run,
            grant: None,
        })
    }
    fn deadline(&mut self, time: Duration) -> Instant {
        let end = child_deadline(4.0, time);
        x11::deadline(end);
        self.port.transport.deadline(end);
        end
    }
    fn resolve(&mut self, doc: &Document, node: u64) -> Result<String> {
        let world = self.port.call(
            "Page.createIsolatedWorld",
            json!({"frameId":doc.frame,"worldName":"standpoint-link"}),
        )?;
        let context = world["executionContextId"]
            .as_u64()
            .ok_or_else(invalid_cdp_reply)?;
        let v = self.port.call(
            "DOM.resolveNode",
            json!({"backendNodeId":node,"executionContextId":context}),
        )?;
        Ok(field(&v, "/object/objectId")?.into())
    }
    fn link(&mut self, object: &str, submit: bool) -> Result<bool> {
        let c = &self.criteria;
        let v=self.port.call("Runtime.callFunctionOn",json!({"objectId":object,"functionDeclaration":LINK,
            "arguments":[{"value":c.initial},{"value":c.destination},{"value":submit}],"returnByValue":true}))?;
        require(v.get("exceptionDetails").is_none(), "click_unconfirmed")?;
        v["result"]["value"]
            .as_bool()
            .ok_or_else(|| Fault::refuse("click_unconfirmed"))
    }
    fn preference(
        &mut self,
        object: &str,
        baseline: Option<&PreferenceSample>,
    ) -> Result<PreferenceSample> {
        let c = &self.criteria;
        let p = c
            .preference
            .as_ref()
            .ok_or_else(|| Fault::refuse("invalid_criteria"))?;
        let v = self.port.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId":object, "functionDeclaration":PREFERENCE,
                "arguments":[{"value":c.initial},{"value":p.storage_key},{"value":p.label},
                             {"value":p.value},{"value":baseline}],"returnByValue":true,
            }),
        )?;
        require(
            v.get("exceptionDetails").is_none(),
            "preference_unavailable",
        )?;
        serde_json::from_value(v["result"]["value"].clone())
            .map_err(|_| Fault::refuse("preference_unavailable"))
    }

    pub(crate) fn observe(&mut self, x: &x11::X, w: &x11::Witness) -> Result<Value> {
        self.grant = None;
        self.deadline(Duration::from_secs(2));
        self.guard.check(x, w)?;
        let (doc, node) = self.port.snapshot(&self.criteria, false, None)?;
        let node = node.ok_or_else(|| Fault::refuse("missing_node"))?;
        let object = self.resolve(&doc, node)?;
        let preference = if self.criteria.preference.is_some() {
            let state = self.preference(&object, None)?;
            require(
                state.values.get(&state.name) != Some(&state.wanted)
                    || state.stored != json!(state.values),
                "effect_already_present",
            )?;
            Some(state)
        } else {
            require(self.link(&object, false)?, "link_changed")?;
            None
        };
        require(self.port.document()? == doc, "rotated_document")?;
        self.guard.check(x, w)?;
        let grant = Grant {
            doc,
            node,
            frame: crate::token()?,
            target: crate::token()?,
            element: if preference.is_some() { "save" } else { "link" }.into(),
            preference,
        };
        let mut result = json!({"frame":grant.frame,"target":grant.target,"element_id":grant.element,
            "heading":self.criteria.heading,"name":self.criteria.link,"url":grant.doc.url,
            "role":if grant.preference.is_some() {"button"} else {"link"}});
        if let Some(state) = &grant.preference {
            result["preference"] = json!(state);
        }
        self.grant = Some(grant);
        Ok(result)
    }
    pub(crate) fn execute(
        &mut self,
        x: &x11::X,
        w: &x11::Witness,
        p: &crate::action::Proposal,
        record: &mut Value,
    ) -> Result<()> {
        let issued = self
            .grant
            .take()
            .ok_or_else(|| Fault::refuse("target_not_issued"))?;
        require(
            p.frame == issued.frame
                && p.target == issued.target
                && p.decision.action.element_id.as_ref() == Some(&issued.element),
            "invalid_target",
        )?;
        let end = self.deadline(Duration::from_secs(3));
        self.guard.check(x, w)?;
        let (doc, node) = self
            .port
            .snapshot(&self.criteria, false, Some(&issued.doc.frame))?;
        require(
            doc == issued.doc && node == Some(issued.node),
            "rotated_document",
        )?;
        let object = self.resolve(&doc, issued.node)?;
        if let Some(before) = &issued.preference {
            require(
                self.preference(&object, None)? == *before,
                "preference_changed",
            )?;
            require(self.port.document()? == doc, "rotated_document")?;
            self.guard.check(x, w)?;
            record["before"] = json!(doc);
            record["dispatch_begin_mono_ns"] = json!(mono_ns());
            record["dispatch_count"] = Value::Null;
            self.preference(&object, Some(before))?;
            record["dispatch_end_mono_ns"] = json!(mono_ns());
            record["dispatch_count"] = json!(1);
            record["ack"] = json!(true);
            return self.preference_reload(x, w, record, &issued, &object, end);
        }
        require(self.link(&object, false)?, "link_changed")?;
        require(self.port.document()? == issued.doc, "rotated_document")?;
        self.guard.check(x, w)?;
        record["before"] = json!(doc);
        record["dispatch_begin_mono_ns"] = json!(mono_ns());
        record["dispatch_count"] = Value::Null;
        let clicked = self.link(&object, true)?;
        record["dispatch_end_mono_ns"] = json!(mono_ns());
        record["dispatch_count"] = json!(u8::from(clicked));
        require(clicked, "link_changed")?;
        record["ack"] = json!(true);
        let until = end - Duration::from_millis(50);
        let mut poll = 0;
        let mut retry = Backoff::default();
        loop {
            poll += 1;
            self.guard.check(x, w)?;
            match self.port.snapshot(&self.criteria, true, Some(&doc.frame)) {
                Ok((later, _)) => {
                    require(later.loader != doc.loader, "wrong_navigation")?;
                    self.guard.check(x, w)?;
                    record["effect"] = json!({"heading":self.criteria.effect_heading,"document":later,
                        "focus":self.guard.sentinel.xid,"polls":poll,"verified_mono_ns":mono_ns()});
                    return Ok(());
                }
                Err(e)
                    if matches!(
                        e.code.as_str(),
                        "wrong_document" | "wrong_heading" | "rotated_document"
                    ) => {}
                Err(e) => return Err(e),
            }
            require(retry.wait(until), "effect_timeout")?;
        }
    }

    fn preference_reload(
        &mut self,
        x: &x11::X,
        w: &x11::Witness,
        record: &mut Value,
        issued: &Grant,
        object: &str,
        end: Instant,
    ) -> Result<()> {
        let doc = &issued.doc;
        let before = issued
            .preference
            .as_ref()
            .ok_or_else(|| Fault::refuse("invalid_criteria"))?;
        let mut expected = before.values.clone();
        expected.insert(before.name.clone(), before.wanted.clone());
        let saved = self.preference(object, None)?;
        require(self.port.document()? == *doc, "rotated_document")?;
        self.guard.check(x, w)?;
        self.port
            .call("Page.reload", json!({"loaderId":doc.loader}))?;
        let mut replacement_loader = None;
        let mut retry = Backoff::default();
        loop {
            self.guard.check(x, w)?;
            match self.port.snapshot(&self.criteria, false, Some(&doc.frame)) {
                Ok((later, Some(node))) if later.loader != doc.loader => {
                    require(
                        replacement_loader.get_or_insert_with(|| later.loader.clone())
                            == &later.loader,
                        "rotated_document",
                    )?;
                    let object = self.resolve(&later, node)?;
                    let ready = self.port.call(
                        "Runtime.callFunctionOn",
                        json!({"objectId":object,"returnByValue":true,
                               "functionDeclaration":"function(){return this.isConnected && this.ownerDocument === document && document.readyState === 'complete'}"}),
                    )?;
                    require(self.port.document()? == later, "rotated_document")?;
                    let complete = ready["result"]["value"]
                        .as_bool()
                        .ok_or_else(invalid_cdp_reply)?;
                    if !complete {
                        require(
                            retry.wait(end - Duration::from_millis(50)),
                            "effect_timeout",
                        )?;
                        continue;
                    }
                    let state = self.preference(&object, None)?;
                    require(self.port.document()? == later, "rotated_document")?;
                    self.guard.check(x, w)?;
                    require(
                        saved.values == expected
                            && saved.stored == json!(expected)
                            && state == saved,
                        "preference_not_persisted",
                    )?;
                    record["effect"] = json!({"document":later,"stored":state.stored,"planner_reload":true,
                                              "focus":self.guard.sentinel.xid,"verified_mono_ns":mono_ns()});
                    return Ok(());
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.code.as_str(),
                        "wrong_heading" | "ambiguous_link" | "rotated_document"
                    ) => {}
                Err(e) => return Err(e),
            }
            require(
                retry.wait(end - Duration::from_millis(50)),
                "effect_timeout",
            )?;
        }
    }
}

// Neither passive probe publishes a tab view, changes focus emulation, or
// supplies a BrowserRasterReadback. Only the owner can bind a checked motion.
mod raster_probe {
    use super::*;
    use sha2::{Digest, Sha256};

    /// The raster publication stamp is independent of CDP's document generation.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Target {
        pub(super) stamp: Stamp,
        point: [u16; 2],
        region: (u16, u16, u16, u16),
    }

    impl Target {
        pub(crate) fn raster(
            stamp: Stamp,
            gesture: &Gesture,
            region: (u16, u16, u16, u16),
            readback: Option<&BrowserRasterReadback>,
        ) -> Result<Self> {
            let Gesture::Click(x, y) = *gesture else {
                return Err(unsupported_capability());
            };
            require(readback.is_none(), "unsupported_capability")?;
            require(region.2 > 0 && region.3 > 0, "invalid_expectation_region")?;
            Ok(Self {
                stamp,
                point: [x, y],
                region,
            })
        }

        pub(super) fn project(self, w: &x11::Witness, view: Viewport) -> Result<Projection> {
            let (vw, vh, left, top) = view;
            require(left.fract() == 0. && top.fract() == 0., "invalid_viewport")?;
            let [x, y] = self.point.map(i64::from);
            let screen = [i64::from(w.x) + x, i64::from(w.y) + y];
            let (left, top) = (left as i64, top as i64);
            let point = [x - left, y - top];
            let (a, b, width, height) = self.region;
            let (a, b) = (i64::from(a) - left, i64::from(b) - top);
            let region = [a, b, a + i64::from(width), b + i64::from(height)];
            require(
                point[0] >= 0
                    && point[1] >= 0
                    && (point[0] as f64) < vw
                    && (point[1] as f64) < vh
                    && a >= 0
                    && b >= 0
                    && region[2] as f64 <= vw
                    && region[3] as f64 <= vh,
                "invalid_viewport",
            )?;
            Ok(Projection {
                point,
                screen,
                region,
                view,
            })
        }
    }

    #[derive(PartialEq)]
    pub(super) struct Projection {
        pub(super) point: [i64; 2],
        pub(super) screen: [i64; 2],
        pub(super) region: x11::SurfaceRect,
        view: Viewport,
    }

    /// Supplied only after the caller has checked its own movement and landing.
    pub(crate) struct Motion {
        pub(crate) stamp: Stamp,
        pub(crate) at: Instant,
        pub(crate) route: x11::HoverMotion,
    }

    pub(super) fn binding(
        profile: &ProfilePort,
        doc: &OwnedDocument,
        w: &x11::Witness,
    ) -> Result<[u8; 32]> {
        fn neighbor(n: &HistoryNeighbor) -> (i64, &str) {
            (n.id, &n.url)
        }
        require(profile.can_fuse(doc), "rotated_document")?;
        let session = profile
            .port
            .session
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(rotated_document)?;
        Ok(Sha256::digest(serde_json::to_vec(&(
            session,
            profile.port.world_revision,
            &doc.target,
            &doc.context,
            doc.window,
            &doc.root,
            &doc.frames,
            doc.world,
            doc.visibility,
            doc.history_entry,
            doc.history_back.as_ref().map(neighbor),
            doc.history_forward.as_ref().map(neighbor),
            w,
        ))?)
        .into())
    }

    // Passive probes never toggle focus emulation. A second page can make the cached
    // selection ambiguous even before the tab tracker sees a birth event.
    pub(super) fn single_page(page: &Value, infos: &[Value]) -> Result<()> {
        for info in infos {
            if field(info, "/type")? == "page"
                && field(info, "/browserContextId")? == page["browserContextId"]
            {
                require(info["targetId"] == page["targetId"], "stale_target")?;
            }
        }
        Ok(())
    }

    pub(super) fn normal(reply: &Value) -> Result<&Value> {
        require(reply.get("exceptionDetails").is_none(), "invalid_cdp_reply")?;
        reply.get("result").ok_or_else(invalid_cdp_reply)
    }
}

/// Passive raster diagnostics for the run owner. Nothing here dispatches input,
/// changes the dwell, or establishes a click effect. R17 owns that later join.
#[allow(dead_code)]
pub(crate) mod h1 {
    pub(crate) use super::raster_probe::{Motion, Target};
    use super::raster_probe::{Projection, binding, normal, single_page};
    use super::*;

    const GROUP: &str = "standpoint-h1";

    /// Fixed-size, read-only handoff. No page text, renderer handles, or verdict.
    pub(crate) struct Evidence {
        target: Target,
        binding: [u8; 32],
        backend: i64,
        depth: u8,
        counters: [u64; 2],
        moved: Instant,
    }

    impl Evidence {
        pub(crate) fn matches(
            &self,
            profile: &ProfilePort,
            doc: &OwnedDocument,
            w: &x11::Witness,
            target: Target,
            moved: Instant,
        ) -> bool {
            self.moved == moved
                && self.target == target
                && binding(profile, doc, w).is_ok_and(|b| b == self.binding)
        }

        pub(crate) fn path_depth(&self) -> u8 {
            self.depth
        }

        pub(crate) fn layout_and_style(&self) -> [u64; 2] {
            self.counters
        }
    }

    #[derive(Deserialize, PartialEq)]
    struct Frame {
        depth: u8,
        eligible: bool,
        clear: bool,
        #[serde(rename = "box")]
        bounds: [f64; 4],
    }

    impl Frame {
        fn check(&self, depth: u8, [x, y]: [i64; 2]) -> Result<()> {
            require(self.eligible && self.depth == depth, "h1_path")?;
            require(self.clear, "h1_animation")?;
            let [l, t, w, h] = self.bounds;
            require(
                l <= x as f64 && (x as f64) < l + w && t <= y as f64 && (y as f64) < t + h,
                "h1_geometry",
            )
        }
    }

    struct Snapshot {
        binding: [u8; 32],
        projection: Projection,
        backend: i64,
        elements: Vec<i64>,
        depth: u8,
        frame: Frame,
        counters: [u64; 2],
    }

    /// A complete path and listener pass is required to construct either snapshot.
    /// This comparison has no transport, clock, or authority side effects.
    fn evaluate(
        target: Target,
        before: &Snapshot,
        motion: Motion,
        event: &Value,
        after: &Snapshot,
    ) -> Result<Evidence> {
        require(
            motion.route == x11::HoverMotion::X11
                && motion.stamp == target.stamp
                && event["trusted"] == true,
            "stale_probe",
        )?;
        require(before.binding == after.binding, "rotated_document")?;
        require(before.projection == after.projection, "stale_geometry")?;
        require(
            before.backend == after.backend
                && before.elements == after.elements
                && before.depth == after.depth,
            "stale_browser_target",
        )?;
        let point = before.projection.point;
        check_click_point(event, point, before.projection.screen)?;
        let frames: [Frame; 2] =
            serde_json::from_value(event["frames"].clone()).map_err(|_| invalid_cdp_reply())?;
        for frame in [&before.frame, &frames[0], &frames[1], &after.frame] {
            frame.check(before.depth, point)?;
            require(frame == &before.frame, "h1_geometry")?;
        }
        require(before.counters == after.counters, "h1_counters")?;
        Ok(Evidence {
            target,
            binding: before.binding,
            backend: before.backend,
            depth: before.depth,
            counters: before.counters,
            moved: motion.at,
        })
    }

    fn counters(reply: &Value) -> Result<[u64; 2]> {
        let mut counts = [None; 2];
        for metric in reply["metrics"].as_array().ok_or_else(invalid_cdp_reply)? {
            let slot = match field(metric, "/name")? {
                "LayoutCount" => &mut counts[0],
                "RecalcStyleCount" => &mut counts[1],
                _ => continue,
            };
            let n = metric["value"]
                .as_f64()
                .filter(|v| v.fract() == 0. && (0.0..(1u64 << 53) as f64).contains(v))
                .ok_or_else(invalid_cdp_reply)?;
            require(slot.replace(n as u64).is_none(), "invalid_cdp_reply")?;
        }
        let [Some(layout), Some(style)] = counts else {
            return Err(invalid_cdp_reply());
        };
        Ok([layout, style])
    }

    // Both listener walks reuse the pinned path. A sparse array, a duplicate
    // descriptor, a getter, or an inaccessible handle is a veto.
    fn objects(reply: &Value) -> Result<Vec<String>> {
        let props = normal(reply)?.as_array().ok_or_else(invalid_cdp_reply)?;
        let n = props
            .len()
            .checked_sub(1)
            .filter(|n| (3..=u8::MAX as usize).contains(n))
            .ok_or_else(invalid_cdp_reply)?;
        let mut nodes = vec![None; n];
        let mut seen = HashSet::new();
        for prop in props {
            let name = field(prop, "/name")?;
            if name == "length" {
                require(prop["value"]["value"] == n, "invalid_cdp_reply")?;
                continue;
            }
            let index = name
                .parse::<usize>()
                .ok()
                .filter(|&i| i < n && i.to_string() == name)
                .ok_or_else(invalid_cdp_reply)?;
            let id = field(prop, "/value/objectId")?;
            require(
                prop["value"]["type"] == "object"
                    && prop.get("get").is_none()
                    && prop.get("wasThrown").is_none_or(|v| v == false)
                    && (index + 1 == n || prop["value"]["subtype"] == "node")
                    && seen.insert(id)
                    && nodes[index].is_none(),
                "invalid_cdp_reply",
            )?;
            nodes[index] = Some(id.to_owned());
        }
        nodes
            .into_iter()
            .map(|id| id.ok_or_else(invalid_cdp_reply))
            .collect()
    }

    const PATH: &str = r#"function(x, y, limit) {
        if (window !== top || this !== document.elementFromPoint(x,y)) return null;
        const path = [];
        for (let n=this; n !== document; n=n.parentNode) {
            if (!(n instanceof HTMLElement) || path.length+2 >= limit) return null;
            path.push(n);
        }
        path.push(document, window);
        return path;
    }"#;

    // This runs only on the array in the pinned isolated world. The sampler
    // is installed after the early walk and removed before the late walk.
    const SAMPLE: &str = r#"function(mode, x, y, region, timeout) {
        const path = this, depth = path.length;
        const [l,t,r,b] = region;
        const read = () => {
            let n = document.elementFromPoint(x,y);
            const viewport = document.compatMode === "CSS1Compat" ? document.documentElement : document.body;
            let eligible = window === top && document.hasFocus() &&
                document.visibilityState === "visible" && devicePixelRatio === 1 &&
                x < viewport.clientWidth && y < viewport.clientHeight &&
                path[depth-2] === document && path[depth-1] === window;
            for (let i=0; eligible && i<depth-2; i++) {
                if (n !== path[i] || !n.isConnected || n.ownerDocument !== document ||
                    n.shadowRoot || n.assignedSlot || n.isContentEditable ||
                    n.matches("a[href],area[href],[title],button,input,select,option,textarea,label,"+
                              "summary,details,progress,meter,object,embed,iframe,frame,video,audio,img")) {
                    eligible = false;
                    break;
                }
                const style = getComputedStyle(n);
                if (style.appearance !== "none" || style.resize !== "none") eligible = false;
                // Refuse ambiguous nested scroll surfaces, including overlay
                // scrollbars whose bounds are not in the DOM hit path.
                if (n !== document.scrollingElement &&
                    [style.overflowX,style.overflowY].some(v => v === "auto" || v === "scroll"))
                    eligible = false;
                n = n.parentNode;
            }
            eligible = eligible && n === document;
            const clear = document.getAnimations().every(a => {
                const target = a.effect?.target;
                if (!(target instanceof Element) || !target.isConnected ||
                    target.ownerDocument !== document || a.effect.pseudoElement) return false;
                const z = target.getBoundingClientRect();
                return z.right <= l || z.bottom <= t || z.left >= r || z.top >= b;
            });
            const z = path[0].getBoundingClientRect();
            return {depth,eligible,clear,box:[z.x,z.y,z.width,z.height]};
        };
        if (mode === "read") return read();
        const initial = read();
        if (!initial.eligible || !initial.clear) return null;
        let cancel;
        const sample = new Promise(resolve => {
            let raf, timer, landed = false;
            const finish = value => {
                removeEventListener("pointermove", moved, true);
                cancelAnimationFrame(raf);
                clearTimeout(timer);
                resolve(value);
            };
            cancel = () => finish(null);
            const moved = e => {
                if (!e.isTrusted) return;
                const chain = e.composedPath();
                if (landed || e.pointerType !== "mouse" || e.buttons !== 0 ||
                    chain.length !== depth || !chain.every((n,i) => n === path[i])) return cancel();
                landed = true;
                const {clientX,clientY,screenX,screenY} = e;
                let at;
                try { at = read(); } catch { return cancel(); }
                if (!at.eligible || !at.clear || !at.box.every((v,i)=>v===initial.box[i])) return cancel();
                const frames = [];
                const sampleFrame = () => {
                    try {
                        frames.push(read());
                        if (frames.length < 2) raf = requestAnimationFrame(sampleFrame);
                        else finish({trusted:true,clientX,clientY,screenX,screenY,frames});
                    } catch { cancel(); }
                };
                raf = requestAnimationFrame(sampleFrame);
            };
            timer = setTimeout(cancel,timeout);
            addEventListener("pointermove",moved,{capture:true,passive:true});
        });
        return Object.assign(sample,{cancel});
    }"#;

    pub(super) struct Cleanup {
        session: String,
        promise: Option<String>,
        performance: bool,
    }

    impl Cleanup {
        pub(super) fn release(mut self, profile: &mut ProfilePort) -> Result<()> {
            let port = &mut profile.port;
            let original = |port: &Port| port.valid && port.session.as_ref() == Some(&self.session);
            require(original(port), "rotated_document")?;
            // A failed cancel must not strand the group. The renderer timer
            // also removes the listener if the pipe or execution context dies.
            let mut result = Ok(());
            if let Some(id) = &self.promise {
                result = port
                    .call(
                        "Runtime.callFunctionOn",
                        json!({
                            "objectId":id, "returnByValue":true,
                            "functionDeclaration":"function(){ this.cancel(); }"
                        }),
                    )
                    .and_then(|v| normal(&v).map(drop));
                if result.is_ok() {
                    self.promise = None;
                }
            }
            if self.performance && original(port) {
                let disabled = port.call("Performance.disable", json!({})).map(drop);
                if disabled.is_ok() {
                    self.performance = false;
                }
                result = result.and(disabled);
            }
            if original(port) {
                let release = port.release_objects(GROUP);
                if matches!(&release, Err(e) if matches!(e.code.as_str(), "child_deadline" | "js_dialog_open" | DIALOG_IDENTITY_UNRESOLVED))
                    && original(port)
                {
                    profile.deferred_h1 = Some(self);
                }
                result = result.and(release.map(drop));
            }
            result
        }
    }

    /// The borrow prevents a second inspection from reusing the group.
    /// Dropping an unconsumed probe (including on motion failure) disarms it.
    struct Inspection<'a, 'writer> {
        profile: &'a mut ProfilePort,
        doc: &'a OwnedDocument,
        witness: &'a x11::Witness,
        window: &'a StepWindow<'writer>,
        revision: u64,
        previous: Instant,
        cleanup: Option<Cleanup>,
    }

    impl Drop for Inspection<'_, '_> {
        fn drop(&mut self) {
            let _ = self.close();
            self.profile.port.transport.deadline(self.previous);
        }
    }

    struct Path {
        array: String,
        nodes: Vec<String>,
        main_window: String,
        backend: i64,
    }

    impl Inspection<'_, '_> {
        fn close(&mut self) -> Result<()> {
            self.cleanup
                .take()
                .map_or(Ok(()), |c| c.release(self.profile))
        }

        fn live(&self) -> Result<()> {
            self.window.check()?;
            self.profile.port.transport.live()?;
            let port = &self.profile.port;
            require(
                self.profile.can_fuse(self.doc)
                    && port.world_revision == self.revision
                    && self
                        .cleanup
                        .as_ref()
                        .is_none_or(|c| port.session.as_ref() == Some(&c.session)),
                "rotated_document",
            )
        }

        fn geometry(&mut self, target: Target) -> Result<(Projection, i64)> {
            self.live()?;
            let viewport = self.profile.owned_viewport(self.doc, self.witness)?;
            let projection = target.project(self.witness, viewport)?;
            let hit = self
                .profile
                .port
                .read_query(ReadQuery::Hit(projection.point))?;
            require(hit["frameId"] == self.doc.root.frame, "foreign_frame")?;
            let backend = hit["backendNodeId"]
                .as_i64()
                .filter(|n| *n > 0)
                .ok_or_else(invalid_cdp_reply)?;
            self.live()?;
            Ok((projection, backend))
        }

        fn path(&mut self, projection: &Projection, backend: i64) -> Result<Path> {
            let port = &mut self.profile.port;
            let node = port.resolve_node(backend, self.doc.world, GROUP)?;
            let [x, y] = projection.point;
            require(node["object"]["subtype"] == "node", "invalid_cdp_reply")?;
            let hit = field(&node, "/object/objectId")?;
            let reply = port.call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId":hit, "objectGroup":GROUP,
                    "functionDeclaration":PATH,"arguments":[{"value":x},{"value":y},{"value":u8::MAX}]
                }),
            )?;
            let value = normal(&reply)?;
            require(value["subtype"] == "array", "h1_path")?;
            let array = field(value, "/objectId")?.to_owned();
            let props = port.call(
                "Runtime.getProperties",
                json!({"objectId":array,"ownProperties":true}),
            )?;
            let nodes = objects(&props)?;
            // Window listeners are world-specific even with pierce enabled.
            // Omit contextId to pin the page's main Window on this attachment.
            // It is an extra listener source, not a second composedPath entry.
            self.live()?;
            let reply = self.profile.port.call(
                "Runtime.evaluate",
                json!({"expression":"this", "objectGroup":GROUP,
                       "silent":true, "throwOnSideEffect":true}),
            )?;
            let window = normal(&reply)?;
            let main_window = field(window, "/objectId")?;
            require(
                window["type"] == "object"
                    && window["className"] == "Window"
                    && main_window != hit
                    && main_window != array
                    && !nodes.iter().any(|id| id == main_window),
                "invalid_cdp_reply",
            )?;
            Ok(Path {
                array,
                nodes,
                main_window: main_window.to_owned(),
                backend,
            })
        }

        fn listeners(&mut self, path: &Path) -> Result<Vec<i64>> {
            let mut elements = Vec::new();
            for (i, id) in path.nodes.iter().chain([&path.main_window]).enumerate() {
                self.live()?;
                if i + 2 < path.nodes.len() {
                    let reply = self.profile.port.call(
                        "DOM.describeNode",
                        json!({"objectId":id,"depth":0,"pierce":true}),
                    )?;
                    let node = &reply["node"];
                    let backend = node["backendNodeId"]
                        .as_i64()
                        .filter(|n| *n > 0)
                        .ok_or_else(invalid_cdp_reply)?;
                    require(
                        node["nodeType"] == 1
                            && node.get("shadowRoots").is_none()
                            && node.get("contentDocument").is_none()
                            && node.get("pseudoType").is_none()
                            && (i != 0 || backend == path.backend),
                        "h1_path",
                    )?;
                    elements.push(backend);
                }
                let reply = self.profile.port.call(
                    "DOMDebugger.getEventListeners",
                    json!({"objectId":id, "depth":1, "pierce":true}),
                )?;
                for listener in reply["listeners"]
                    .as_array()
                    .ok_or_else(invalid_cdp_reply)?
                {
                    let name = field(listener, "/type")?;
                    let suffix = name
                        .strip_prefix("mouse")
                        .or_else(|| name.strip_prefix("pointer"));
                    require(
                        !matches!(suffix, Some("move" | "over" | "out" | "enter" | "leave")),
                        "h1_listener",
                    )?;
                }
            }
            self.live()?;
            Ok(elements)
        }

        fn sample(&mut self, path: &Path, projection: &Projection, mode: &str) -> Result<Value> {
            self.live()?;
            let [x, y] = projection.point;
            let timeout = self
                .profile
                .port
                .transport
                .end()
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(i32::MAX as u128) as u64;
            require(timeout > 0, "child_deadline")?;
            self.profile.port.call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId":path.array,"objectGroup":GROUP,"functionDeclaration":SAMPLE,
                    "returnByValue":mode=="read",
                    "arguments":[{"value":mode},{"value":x},{"value":y},
                                 {"value":projection.region},{"value":timeout}]
                }),
            )
        }

        fn read(&mut self, path: &Path, projection: Projection, backend: i64) -> Result<Snapshot> {
            require(backend == path.backend, "stale_browser_target")?;
            let elements = self.listeners(path)?;
            let reply = self.sample(path, &projection, "read")?;
            let frame: Frame = serde_json::from_value(normal(&reply)?["value"].clone())
                .map_err(|_| invalid_cdp_reply())?;
            let depth = u8::try_from(path.nodes.len()).map_err(|_| invalid_cdp_reply())?;
            frame.check(depth, projection.point)?;
            let status = self
                .profile
                .port
                .evaluate_in(self.doc.world, LIVE_VISIBILITY)?;
            let (current, ()) = self.profile.read_identity(
                self.doc,
                &normal(&status)?["value"],
                None,
                single_page,
            )?;
            require(&current == self.doc, "rotated_document")?;
            let counts = self
                .profile
                .port
                .call("Performance.getMetrics", json!({}))?;
            self.live()?;
            Ok(Snapshot {
                binding: binding(self.profile, &current, self.witness)?,
                projection,
                backend,
                elements,
                depth,
                frame,
                counters: counters(&counts)?,
            })
        }
    }

    pub(crate) struct Probe<'a, 'writer> {
        inspection: Inspection<'a, 'writer>,
        path: Path,
        target: Target,
        before: Snapshot,
        armed: Instant,
    }

    impl<'a, 'writer> Probe<'a, 'writer> {
        /// Call outside any X server grab. An unavailable diagnostic must not
        /// suppress the normal action. Only the owner performs checked XTEST.
        pub(crate) fn arm(
            profile: &'a mut ProfilePort,
            doc: &'a OwnedDocument,
            witness: &'a x11::Witness,
            target: Target,
            window: &'a StepWindow<'writer>,
        ) -> Result<Self> {
            window.check()?;
            require(profile.can_fuse(doc), "rotated_document")?;
            let revision = profile.port.world_revision;
            require(
                profile.pending_hover.is_none() && profile.deferred_h1.is_none(),
                "stale_probe",
            )?;
            let previous = profile.port.transport.end();
            let limit = window.deadline().min(previous);
            let limit = profile.step_end.map_or(limit, |end| end.min(limit));
            let limit = limit.min(child_deadline(
                4.,
                limit.saturating_duration_since(Instant::now()),
            ));
            require(Instant::now() < limit, "child_deadline")?;
            let session = profile
                .port
                .session
                .clone()
                .filter(|s| !s.is_empty())
                .ok_or_else(rotated_document)?;
            profile.port.transport.deadline(limit);
            let mut inspection = Inspection {
                profile,
                doc,
                witness,
                window,
                revision,
                previous,
                cleanup: Some(Cleanup {
                    session,
                    promise: None,
                    performance: false,
                }),
            };
            let (projection, backend) = inspection.geometry(target)?;
            let path = inspection.path(&projection, backend)?;
            inspection.live()?;
            let port = &mut inspection.profile.port;
            let enabled = port.call("Performance.enable", json!({}));
            let cleanup = inspection.cleanup.as_mut().ok_or_else(invalid_cdp_reply)?;
            // A modal can interrupt the ACK of a command already on the wire.
            // Retire that subscription when the original session can drain.
            cleanup.performance = enabled.is_ok() || port.interrupted.contains_key(&port.seq);
            enabled?;
            let before = inspection.read(&path, projection, backend)?;
            let reply = inspection.sample(&path, &before.projection, "arm")?;
            let promise = ProfilePort::hover_promise(&reply)?.to_owned();
            inspection
                .cleanup
                .as_mut()
                .ok_or_else(invalid_cdp_reply)?
                .promise = Some(promise);
            inspection.live()?;
            Ok(Self {
                inspection,
                path,
                target,
                before,
                armed: Instant::now(),
            })
        }

        /// A consumed or failed bracket cannot be polled with a later motion.
        pub(crate) fn finish(mut self, checked: Option<Motion>) -> Result<Evidence> {
            let inspection = &mut self.inspection;
            let motion = checked.ok_or_else(|| Fault::refuse("stale_probe"))?;
            require(
                motion.route == x11::HoverMotion::X11
                    && motion.stamp == self.target.stamp
                    && self.armed <= motion.at
                    && motion.at <= Instant::now(),
                "stale_probe",
            )?;
            inspection.live()?;
            let cleanup = inspection.cleanup.as_mut().ok_or_else(invalid_cdp_reply)?;
            let id = cleanup.promise.as_ref().ok_or_else(invalid_cdp_reply)?;
            let reply = inspection.profile.port.call(
                "Runtime.awaitPromise",
                json!({"promiseObjectId":id,"returnByValue":true}),
            )?;
            let event = &normal(&reply)?["value"];
            cleanup.promise = None;
            require(event.is_object(), "stale_probe")?;
            let (projection, backend) = inspection.geometry(self.target)?;
            let after = inspection.read(&self.path, projection, backend)?;
            let evidence = evaluate(self.target, &self.before, motion, event, &after)?;
            inspection.close()?;
            inspection.live()?;
            Ok(evidence)
        }

        #[cfg(test)]
        pub(super) fn profile(&mut self) -> &mut ProfilePort {
            self.inspection.profile
        }
    }
}

/// Passive, single-use CDP observations for an owned staged raster click.
/// AUTH supplies the checked X11 boundaries. No sampler error authorizes,
/// suppresses or retries input, or contributes to the default proof.
#[allow(dead_code, reason = "The run owner wires passive profiles separately")]
pub(crate) mod c1 {
    use super::raster_probe::{Projection, binding, normal, single_page};
    use super::*;
    use crate::authority::run_executor::StepTrace;
    use crate::run_protocol::{Custody, Receipt, Route, StepStatus};
    use sha2::{Digest, Sha256};

    pub(super) const GROUP: &str = "standpoint-c1";

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Target {
        raster: raster_probe::Target,
        action: [u8; 32],
    }

    fn action(frame: &str, r: &Receipt) -> Result<[u8; 32]> {
        require(
            crate::action::valid_id(frame)
                && r.proposal_id
                    .as_deref()
                    .is_some_and(crate::action::valid_id)
                && [&r.plan_digest, &r.action_digest, &r.expectation_digest]
                    .into_iter()
                    .all(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())),
            "stale_probe",
        )?;
        Ok(Sha256::digest(serde_json::to_vec(&(
            frame,
            r.index,
            &r.proposal_id,
            &r.plan_digest,
            &r.action_digest,
            &r.expectation_digest,
            &r.evidence_policy,
            r.epoch[0],
            r.sequence[0],
        ))?)
        .into())
    }

    impl Target {
        /// Use the original journal identity, even if grounding mapped a locator.
        pub(crate) fn raster(
            r: &Receipt,
            frame: &str,
            gesture: &Gesture,
            region: (u16, u16, u16, u16),
            readback: Option<&BrowserRasterReadback>,
        ) -> Result<Self> {
            let stamp = Stamp {
                generation: r.epoch[0],
                sequence: r.sequence[0],
            };
            let raster = raster_probe::Target::raster(stamp, gesture, region, readback)?;
            let Gesture::Click(x, y) = *gesture else {
                return Err(unsupported_capability());
            };
            let (left, top, width, height) = region;
            require(
                x.checked_sub(left).is_some_and(|dx| dx < width)
                    && y.checked_sub(top).is_some_and(|dy| dy < height),
                "invalid_expectation_region",
            )?;
            Ok(Self {
                raster,
                action: action(frame, r)?,
            })
        }
    }

    /// All timestamps use action::mono_ns, the native StepTrace clock.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Motion {
        pub(crate) target: Target,
        pub(crate) at_ns: u64,
        pub(crate) route: x11::HoverMotion,
    }

    /// Supply only for the owner's checked, ordered pair. Unknown delivery
    /// stays with the owner and consumes the probe with None.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Ack {
        pub(crate) motion: Motion,
        pub(crate) press_ns: u64,
        pub(crate) down_ack_ns: u64,
        pub(crate) release_ack_ns: u64,
    }

    /// Independent local V1 and expectation observations for the same action.
    /// When either is unavailable there is no Feedback to join.
    #[derive(Clone, Copy)]
    pub(crate) struct Feedback {
        binding: [u8; 32],
        pub(crate) ack: Ack,
        pub(crate) observed_ns: u64,
        pub(crate) expected: bool,
        pub(crate) visible: bool,
    }

    impl Feedback {
        /// Seal the owner's final receiver and document recheck with the
        /// independent observations, before the terminal is committed.
        pub(crate) fn observed(
            profile: &ProfilePort,
            doc: &OwnedDocument,
            witness: &x11::Witness,
            ack: Ack,
            observed_ns: u64,
            expected: bool,
            visible: bool,
        ) -> Result<Self> {
            Ok(Self {
                binding: binding(profile, doc, witness)?,
                ack,
                observed_ns,
                expected,
                visible,
            })
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
    #[serde(rename_all = "kebab-case")]
    pub(crate) enum Latch {
        Checked,
        Selected,
        Open,
        AriaChecked,
        AriaPressed,
        AriaSelected,
        AriaExpanded,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        tag: String,
        role: String,
        activation: Value,
        bounds: [f64; 4],
        latch: Latch,
        state: bool,
    }

    impl Sample {
        fn applicable(&self) -> bool {
            use Latch::*;
            let role = self.role.as_str();
            let tag = self.tag.as_str();
            let kind = match self.activation.get("type") {
                None => None,
                Some(Value::String(kind)) => Some(kind.as_str()),
                _ => return false,
            };
            if self.activation["kind"] != "script"
                || !safe_activation(&self.activation)
                || self
                    .activation
                    .as_object()
                    .is_none_or(|a| a.len() != 1 + usize::from(kind.is_some()))
            {
                return false;
            }
            match (tag, kind) {
                ("input", Some("checkbox")) => {
                    self.latch == Checked && matches!(role, "" | "checkbox" | "switch")
                }
                ("input", Some("radio")) => self.latch == Checked && matches!(role, "" | "radio"),
                ("option", None) => self.latch == Selected && matches!(role, "" | "option"),
                ("summary" | "details", None) => {
                    self.latch == Open && matches!(role, "" | "button")
                }
                ("button", Some("button" | "submit"))
                | ("input", Some("button"))
                | ("div" | "span" | "li" | "td" | "th" | "tr", None) => match self.latch {
                    AriaChecked => matches!(
                        role,
                        "checkbox"
                            | "radio"
                            | "switch"
                            | "menuitemcheckbox"
                            | "menuitemradio"
                            | "option"
                            | "treeitem"
                    ),
                    AriaPressed => role == "button",
                    AriaSelected => matches!(
                        role,
                        "option"
                            | "tab"
                            | "treeitem"
                            | "row"
                            | "gridcell"
                            | "columnheader"
                            | "rowheader"
                    ),
                    AriaExpanded => matches!(
                        role,
                        "button"
                            | "combobox"
                            | "menuitem"
                            | "menuitemcheckbox"
                            | "menuitemradio"
                            | "treeitem"
                            | "row"
                            | "gridcell"
                    ),
                    _ => false,
                },
                _ => false,
            }
        }

        fn same_control(&self, other: &Self) -> bool {
            self.tag == other.tag
                && self.role == other.role
                && self.activation == other.activation
                && self.bounds == other.bounds
                && self.latch == other.latch
        }
    }

    // Only the pinned object can supply the latch. A summary is the native
    // activation surface of its *original* details element. Never follow a
    // replacement parent, a label, or a fresh selector to find another latch.
    const SAMPLE: &str = r#"function(owner, x, y) {
        const tag = this.localName;
        if (!(this instanceof HTMLElement) || this.getRootNode() !== document ||
            document.elementFromPoint(x,y) !== this || window !== top ||
            document.visibilityState !== "visible" || devicePixelRatio !== 1 ||
            this.isContentEditable ||
            this.closest('[inert],[hidden],[disabled],[readonly],[aria-disabled="true" i],'+
                         '[aria-readonly="true" i],[aria-hidden="true" i],a[href],label[for]') ||
            this.matches(':disabled,[popovertarget],[commandfor]') ||
            !this.checkVisibility({opacityProperty:true,visibilityProperty:true})) return null;
        const activation = (CONTROL_DETAILS).call(this,"activation",x,y);
        if (!activation || activation.kind !== "script") return null;
        if (tag === "summary") {
            if (!(owner instanceof HTMLDetailsElement) || this.parentElement !== owner ||
                owner.querySelector(":scope > summary") !== this) return null;
        } else if (owner !== this) return null;
        const role = (this.getAttribute("role") ??
            (tag==="button" || (tag==="input" && this.type==="button") ? "button" : "")
        ).trim().toLowerCase();
        if (role.length>32) return null;
        let latch, state;
        if (this instanceof HTMLInputElement && /^(checkbox|radio)$/.test(this.type)) {
            if (this.indeterminate) return null;
            latch="checked"; state=this.checked;
        } else if (this instanceof HTMLOptionElement) {
            if (!this.closest("select")) return null;
            latch="selected"; state=this.selected;
        } else if (owner instanceof HTMLDetailsElement) {
            latch="open"; state=owner.open;
        } else {
            const attrs=["aria-checked","aria-pressed","aria-selected","aria-expanded"]
                .filter(name=>this.hasAttribute(name));
            if (attrs.length!==1) return null;
            latch=attrs[0];
            const value=this.getAttribute(latch).toLowerCase();
            if (value!=="true" && value!=="false") return null;
            state=value==="true";
        }
        const b=this.getBoundingClientRect();
        return {sample:{tag,role,activation,latch,state,bounds:[b.x,b.y,b.width,b.height]},
                status:LIVE_VISIBILITY,inner:[innerWidth,innerHeight]};
    }"#;

    // XTEST acknowledges delivery to X before Chrome necessarily runs the
    // click. Observe it in the pinned node's isolated world. A frame queued
    // from capture runs after handlers and native activation (e.g. summary).
    const CLICK: &str = r#"function(x, y, timeout) {
        let cancel;
        const done = new Promise(resolve => {
            let frame;
            const finish = value => {
                removeEventListener("click", clicked, true);
                clearTimeout(timer);
                if (frame !== undefined) cancelAnimationFrame(frame);
                resolve(value);
            };
            cancel = () => finish(false);
            const clicked = e => {
                if (!e.isTrusted) return;
                if (frame !== undefined || e.target !== this || e.pointerType !== "mouse" ||
                    e.button !== 0 || e.buttons !== 0 || e.clientX !== x || e.clientY !== y)
                    return cancel();
                frame = requestAnimationFrame(() => finish(true));
            };
            const timer = setTimeout(cancel, timeout);
            addEventListener("click", clicked, {capture:true, passive:true});
        });
        return Object.assign(done, {cancel});
    }"#;

    /// A fixed-size handoff. No renderer object, DOM text, page state or
    /// authority survives group release.
    pub(crate) struct Evidence {
        binding: [u8; 32],
        backend: i64,
        latch: Latch,
        ack: Ack,
        before: Reading,
        after: Reading,
        confirmed: Reading,
        finished_ns: u64,
        cutoff_ns: u64,
    }

    #[derive(Clone, Copy)]
    struct Reading {
        state: bool,
        at_ns: u64,
    }

    impl Evidence {
        pub(crate) fn backend(&self) -> i64 {
            self.backend
        }
        pub(crate) fn latch(&self) -> Latch {
            self.latch
        }
        pub(crate) fn lag_ns(&self) -> u64 {
            self.after.at_ns - self.ack.release_ack_ns
        }

        /// Post-hover baseline, first post-ACK read and confirming read.
        pub(crate) fn observations(&self) -> [(u64, bool); 3] {
            [self.before, self.after, self.confirmed].map(|r| (r.at_ns, r.state))
        }

        pub(crate) fn matches(
            &self,
            profile: &ProfilePort,
            doc: &OwnedDocument,
            w: &x11::Witness,
        ) -> bool {
            binding(profile, doc, w).is_ok_and(|b| b == self.binding)
        }

        /// Pure post-barrier join for Report::record_shadow. The native
        /// verdict is never the oracle for an in-page activation.
        pub(crate) fn evaluate(
            &self,
            trace: &StepTrace,
            receipt: &Receipt,
            feedback: Option<Feedback>,
        ) -> Option<bool> {
            let feedback = feedback?;
            let motion = self.ack.motion;
            let ack = trace.ack_ns?;
            let commit = trace.commit_ns?;
            if trace.route != Route::Visual
                || trace.index != receipt.index
                || action(trace.frame_id.as_deref()?, receipt).ok()? != motion.target.action
                || !matches!(receipt.status, StepStatus::Unproved | StepStatus::Settled)
                || receipt.custody != Custody::Released
                || !receipt.motion
                || receipt.dispatch_count != Some(1)
                || receipt.ack != Some(true)
                || receipt.epoch[0].checked_add(1) != Some(receipt.epoch[1])
                || receipt.sequence[1] < receipt.sequence[0]
                || !matches!(receipt.wait_outcome.as_deref(), None | Some("verified"))
                || trace.input_ns? > motion.at_ns
                || ack != self.ack.release_ack_ns
                || feedback.binding != self.binding
                || feedback.ack != self.ack
                || feedback.observed_ns < ack
                || feedback.observed_ns >= self.cutoff_ns
                || feedback.observed_ns >= commit
                || self.finished_ns >= commit
                || trace.effect_ns.is_some_and(|at| at < ack || at >= commit)
            {
                return None;
            }
            Some(
                self.before.state != self.after.state
                    && self.after.state == self.confirmed.state
                    && feedback.expected
                    && feedback.visible,
            )
        }
    }

    // The mutable borrow excludes any other bracket on this attachment. The
    // group is disjoint from H1 and from the normal control/readback handles.
    struct Inspection<'a, 'writer> {
        profile: &'a mut ProfilePort,
        doc: &'a OwnedDocument,
        witness: &'a x11::Witness,
        window: &'a StepWindow<'writer>,
        previous: Instant,
        session: Option<String>,
        click: Option<String>,
        binding: [u8; 32],
        cutoff_ns: u64,
    }

    impl Drop for Inspection<'_, '_> {
        fn drop(&mut self) {
            let _ = self.close();
            self.profile.port.transport.deadline(self.previous);
        }
    }

    impl Inspection<'_, '_> {
        fn close(&mut self) -> Result<()> {
            let Some(session) = self.session.take() else {
                return Ok(());
            };
            // Cancel an unconsumed listener even on lost ACK or drop. The
            // renderer timer also retires it if the session cannot drain.
            let port = &mut self.profile.port;
            let mut result = Ok(());
            if let Some(id) = self.click.take()
                && port.valid
                && port.session.as_ref() == Some(&session)
            {
                result = port
                    .call(
                        "Runtime.callFunctionOn",
                        json!({"objectId":id,"returnByValue":true,
                           "functionDeclaration":"function(){ this.cancel(); }"}),
                    )
                    .and_then(|v| normal(&v).map(drop));
            }
            result.and(self.profile.release_control_group(session, GROUP))
        }

        fn live(&self) -> Result<()> {
            self.window.check()?;
            self.profile.port.transport.live()?;
            require(mono_ns() < self.cutoff_ns, "stale_probe")?;
            require(
                binding(self.profile, self.doc, self.witness)? == self.binding,
                "rotated_document",
            )
        }

        fn listen(&mut self, control: &Control) -> Result<()> {
            self.live()?;
            let [x, y] = control.projection.point;
            let timeout = browser_click_focus_deadline()
                .min(self.profile.port.transport.end())
                .saturating_duration_since(Instant::now())
                .saturating_sub(LOCAL_PAINT)
                .as_millis() as u64;
            require(timeout > 0, "stale_probe")?;
            let reply = self.profile.port.call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId":control.id,"objectGroup":GROUP,"functionDeclaration":CLICK,
                    "arguments":[{"value":x},{"value":y},{"value":timeout}],
                }),
            )?;
            let promise = normal(&reply)?;
            let id = field(promise, "/objectId")?;
            require(
                promise["type"] == "object"
                    && promise["subtype"] == "promise"
                    && id != control.id
                    && id != control.owner,
                "invalid_cdp_reply",
            )?;
            self.click = Some(id.to_owned());
            self.live()
        }

        fn await_click(&mut self) -> Result<()> {
            self.live()?;
            let id = self.click.as_ref().ok_or_else(invalid_cdp_reply)?;
            let reply = self.profile.port.call(
                "Runtime.awaitPromise",
                json!({"promiseObjectId":id,"returnByValue":true}),
            )?;
            let result = normal(&reply)?;
            require(
                result["type"] == "boolean" && result["value"] == true,
                "stale_probe",
            )?;
            self.click = None;
            Ok(())
        }

        fn geometry(&mut self, target: Target) -> Result<(Projection, i64)> {
            self.live()?;
            let viewport = self.profile.owned_viewport(self.doc, self.witness)?;
            let projection = target.raster.project(self.witness, viewport)?;
            let hit = self
                .profile
                .port
                .read_query(ReadQuery::Hit(projection.point))?;
            require(hit["frameId"] == self.doc.root.frame, "foreign_frame")?;
            let backend = hit["backendNodeId"]
                .as_i64()
                .filter(|n| *n > 0)
                .ok_or_else(invalid_cdp_reply)?;
            self.live()?;
            Ok((projection, backend))
        }

        fn resolve(&mut self, target: Target) -> Result<Control> {
            let (projection, backend) = self.geometry(target)?;
            self.session = self.profile.port.session.clone();
            let id = self.profile.resolve_control_in(self.doc, backend, GROUP)?;
            let node = self.profile.port.call(
                "DOM.describeNode",
                json!({
                    "objectId":id,"depth":0,"pierce":true,
                }),
            )?;
            let node = &node["node"];
            require(
                node["nodeType"] == 1
                    && node["backendNodeId"] == backend
                    && node.get("pseudoType").is_none()
                    && node.get("shadowRoots").is_none_or(|roots| {
                        roots.as_array().is_some_and(|items| {
                            items
                                .iter()
                                .all(|root| root["shadowRootType"] == "user-agent")
                        })
                    })
                    && node.get("contentDocument").is_none(),
                "stale_browser_target",
            )?;
            let tag = field(node, "/localName")?.to_owned();
            let owner = if tag == "summary" {
                let parent = self.profile.port.call(
                    "Runtime.callFunctionOn",
                    json!({
                        "objectId":id,"objectGroup":GROUP,
                        "functionDeclaration":"function(){return this.parentElement;}",
                    }),
                )?;
                let parent = normal(&parent)?;
                require(parent["subtype"] == "node", "stale_browser_target")?;
                field(parent, "/objectId")?.to_owned()
            } else {
                id.clone()
            };
            Ok(Control {
                target,
                projection,
                backend,
                id,
                owner,
                tag,
                sample: SAMPLE
                    .replace("CONTROL_DETAILS", ProfilePort::CONTROL_DETAILS)
                    .replace("LIVE_VISIBILITY", LIVE_VISIBILITY),
            })
        }

        fn read(&mut self, control: &Control, landed: bool) -> Result<(Sample, Reading)> {
            self.live()?;
            let [x, y] = control.projection.point;
            let response = self.profile.port.call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId":control.id,"objectGroup":GROUP,"returnByValue":true,
                    "functionDeclaration":control.sample,
                    "arguments":[{"objectId":control.owner},{"value":x},{"value":y}],
                }),
            )?;
            let at_ns = mono_ns();
            let remote = normal(&response)?;
            require(
                remote["type"] == "object" && remote["value"].is_object(),
                "invalid_cdp_reply",
            )?;
            let value = &remote["value"];
            let sample: Sample = serde_json::from_value(value["sample"].clone())
                .map_err(|_| Fault::refuse("c1_latch"))?;
            require(sample.tag == control.tag && sample.applicable(), "c1_latch")?;
            let [l, t, w, h] = sample.bounds;
            require(
                l <= x as f64 && (x as f64) < l + w && t <= y as f64 && (y as f64) < t + h,
                "stale_geometry",
            )?;
            // Read the renderer's dimensions and visibility epoch atomically
            // with the latch, then fence them against browser-owned state.
            self.live()?;
            if landed {
                let [metrics, hit] = self
                    .profile
                    .port
                    .read_batch([ReadQuery::Metrics, ReadQuery::Hit([x, y])])?;
                let view = viewport_with_inner(self.witness, &metrics, &value["inner"])?;
                require(
                    control.target.raster.project(self.witness, view)? == control.projection,
                    "stale_geometry",
                )?;
                require(hit["frameId"] == self.doc.root.frame, "foreign_frame")?;
                require(
                    hit["backendNodeId"] == control.backend,
                    "stale_browser_target",
                )?;
            }
            let (current, ()) =
                self.profile
                    .read_identity(self.doc, &value["status"], None, single_page)?;
            require(&current == self.doc, "rotated_document")?;
            self.live()?;
            let reading = Reading {
                state: sample.state,
                at_ns,
            };
            Ok((sample, reading))
        }
    }

    struct Control {
        target: Target,
        projection: Projection,
        backend: i64,
        id: String,
        owner: String,
        tag: String,
        sample: String,
    }

    pub(crate) struct Probe<'a, 'writer> {
        inspection: Inspection<'a, 'writer>,
        control: Control,
        initial: Sample,
        armed_ns: u64,
    }

    impl<'a, 'writer> Probe<'a, 'writer> {
        /// Before the owner's motion, outside the X grab. Pin the hit and its
        /// policy now. The cold latch is deliberately not the click baseline.
        pub(crate) fn arm(
            profile: &'a mut ProfilePort,
            doc: &'a OwnedDocument,
            witness: &'a x11::Witness,
            target: Target,
            window: &'a StepWindow<'writer>,
        ) -> Result<Self> {
            window.check()?;
            let binding = binding(profile, doc, witness)?;
            require(
                profile.pending_hover.is_none() && profile.deferred_c1.is_none(),
                "stale_probe",
            )?;
            let previous = profile.port.transport.end();
            let limit = window.deadline().min(previous);
            let limit = profile.step_end.map_or(limit, |end| end.min(limit));
            let limit = limit.min(child_deadline(
                4.,
                limit.saturating_duration_since(Instant::now()),
            ));
            let cutoff_ns = mono_ns()
                .saturating_add(limit.saturating_duration_since(Instant::now()).as_nanos() as u64);
            profile.port.transport.deadline(limit);
            let mut inspection = Inspection {
                profile,
                doc,
                witness,
                window,
                previous,
                session: None,
                click: None,
                binding,
                cutoff_ns,
            };
            let control = inspection.resolve(target)?;
            let (initial, _) = inspection.read(&control, false)?;
            Ok(Self {
                inspection,
                control,
                initial,
                armed_ns: mono_ns(),
            })
        }

        fn read(&mut self) -> Result<Reading> {
            let (sample, value) = self.inspection.read(&self.control, true)?;
            require(sample.same_control(&self.initial), "stale_browser_target")?;
            Ok(value)
        }

        /// After the trusted landing and dwell. The owner still rechecks the
        /// receiver and grant under its own grab before pressing.
        pub(crate) fn before_button(
            mut self,
            checked: Option<Motion>,
        ) -> Result<Armed<'a, 'writer>> {
            let motion = checked.ok_or_else(|| Fault::refuse("stale_probe"))?;
            require(
                motion.route == x11::HoverMotion::X11
                    && motion.target == self.control.target
                    && self.armed_ns <= motion.at_ns
                    && motion.at_ns <= mono_ns(),
                "stale_probe",
            )?;
            let before = self.read()?;
            self.inspection.listen(&self.control)?;
            Ok(Armed {
                probe: self,
                before,
                motion,
                ready_ns: mono_ns(),
            })
        }
    }

    pub(crate) struct Armed<'a, 'writer> {
        probe: Probe<'a, 'writer>,
        motion: Motion,
        before: Reading,
        ready_ns: u64,
    }

    impl<'a, 'writer> Armed<'a, 'writer> {
        /// Both the release ACK and renderer dispatch must precede the first
        /// read. The wait spends the original effect budget starting at ACK.
        pub(crate) fn after_ack(
            mut self,
            checked: Option<Ack>,
        ) -> Result<Confirmation<'a, 'writer>> {
            let ack = checked.ok_or_else(|| Fault::refuse("stale_probe"))?;
            require(
                ack.motion == self.motion
                    && self.ready_ns <= ack.press_ns
                    && ack.press_ns < ack.down_ack_ns
                    && ack.down_ack_ns < ack.release_ack_ns
                    && ack.release_ack_ns <= mono_ns(),
                "stale_probe",
            )?;
            let room = browser_click_focus_deadline().saturating_duration_since(Instant::now());
            let cutoff = &mut self.probe.inspection.cutoff_ns;
            *cutoff = (*cutoff).min(ack.release_ack_ns.saturating_add(room.as_nanos() as u64));
            self.probe.inspection.await_click()?;
            let after = self.probe.read()?;
            Ok(Confirmation {
                armed: self,
                ack,
                after,
            })
        }

        #[cfg(test)]
        pub(super) fn profile(&mut self) -> &mut ProfilePort {
            self.probe.inspection.profile
        }
    }

    pub(crate) struct Confirmation<'a, 'writer> {
        armed: Armed<'a, 'writer>,
        ack: Ack,
        after: Reading,
    }

    impl Confirmation<'_, '_> {
        /// Confirm on a later native paint observation. Do not sleep, extend
        /// the step, or keep polling for a more favourable latch transition.
        pub(crate) fn finish(mut self) -> Result<Evidence> {
            let probe = &mut self.armed.probe;
            require(
                mono_ns().saturating_sub(self.after.at_ns) >= LOCAL_PAINT.as_nanos() as u64,
                "stale_probe",
            )?;
            let confirmed = probe.read()?;
            probe.inspection.close()?;
            probe.inspection.live()?;
            let finished_ns = mono_ns();
            require(finished_ns < probe.inspection.cutoff_ns, "stale_probe")?;
            Ok(Evidence {
                binding: probe.inspection.binding,
                backend: probe.control.backend,
                latch: probe.initial.latch,
                ack: self.ack,
                before: self.armed.before,
                after: self.after,
                confirmed,
                finished_ns,
                cutoff_ns: probe.inspection.cutoff_ns,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pv1_click_feedback_bounds_the_pre_button_change_and_needs_ordered_samples() {
        let region = (4, 6, 5, 4);
        let cold = vec![7; 5 * 4 * 3];
        let pixel = |rgb: &mut [u8], x: usize, y: usize| rgb[(y * 5 + x) * 3] = 9;
        // A crop of the wrong extent or beyond the bound is never held.
        assert!(ClickFeedback::new(region, vec![7; 5 * 4 * 3 - 1], None).is_none());
        assert!(ClickFeedback::new((0, 0, 0, 4), Vec::new(), None).is_none());
        let side = (ClickFeedback::PIXELS as f64).sqrt() as u16 + 1;
        let wide = usize::from(side) * usize::from(side) * 3;
        assert!(ClickFeedback::new((0, 0, side, side), vec![0; wide], None).is_none());

        let mut facts = ClickFeedback::new(region, cold.clone(), Some(10)).unwrap();
        // No guarded sample and no acknowledged delivery: absent evidence.
        assert!(facts.evidence().is_none());
        facts.pressed = Some((cold.clone(), 20));
        assert!(facts.evidence().is_none());
        facts.ack_ns = Some(30);
        let still = facts.evidence().unwrap();
        assert_eq!(still["region"], json!([4, 6, 5, 4]));
        assert_eq!(still["hover"], Value::Null);
        assert_eq!(still["cold_sha256"], still["pressed_sha256"]);
        assert_eq!(
            (&still["cold_ns"], &still["pressed_ns"], &still["ack_ns"]),
            (&json!(10), &json!(20), &json!(30))
        );
        assert!(still.get("cold").is_none() && still.as_object().unwrap().len() == 7);

        // A hover highlight before the button is reported run by run, never credited.
        let mut hovered = cold.clone();
        for (x, y) in [(1, 1), (2, 1), (4, 1), (3, 2)] {
            pixel(&mut hovered, x, y);
        }
        facts.pressed = Some((hovered.clone(), 20));
        let moved = facts.evidence().unwrap();
        assert_eq!(moved["hover"], json!([[1, 1, 3], [1, 4, 5], [2, 3, 4]]));
        assert_ne!(moved["cold_sha256"], moved["pressed_sha256"]);
        assert_eq!(
            FeedbackRegion(4, 6, 5, 4).moved(&cold, &hovered),
            Some(vec![[1, 1, 3], [1, 4, 5], [2, 3, 4]])
        );
        assert_eq!(FeedbackRegion(4, 6, 5, 4).moved(&cold, &cold), Some(vec![]));
        assert_eq!(FeedbackRegion(4, 6, 5, 4).moved(&cold, &hovered[3..]), None);
        // A change in more runs than the bound is absent evidence.
        let (wide, tall) = (4u16, ClickFeedback::RUNS as u16 + 1);
        let flat = vec![7; usize::from(wide) * usize::from(tall) * 3];
        let striped: Vec<u8> = (0..flat.len())
            .map(|i| {
                if i % (usize::from(wide) * 3) == 0 {
                    9
                } else {
                    7
                }
            })
            .collect();
        let mut busy = ClickFeedback::new((0, 0, wide, tall), flat, Some(10)).unwrap();
        busy.pressed = Some((striped, 20));
        busy.ack_ns = Some(30);
        assert!(busy.evidence().is_none());

        // Even below the run limit, four-digit coordinates can exhaust the wire budget.
        let flat = vec![7; 2048 * 3];
        let mut stripes = flat.clone();
        for x in (1000..2048).step_by(2) {
            stripes[x * 3] = 9;
        }
        let runs = FeedbackRegion(0, 0, 2048, 1)
            .moved(&flat, &stripes)
            .unwrap();
        assert!(runs.len() < ClickFeedback::RUNS);
        assert!(serde_json::to_vec(&runs).unwrap().len() > 4096);
        let mut wide = ClickFeedback::new((0, 0, 2048, 1), flat, Some(10)).unwrap();
        wide.pressed = Some((stripes, 20));
        wide.ack_ns = Some(30);
        assert!(wide.evidence().is_none());

        // A sample out of order with the motion or the ACK is absent evidence.
        facts.pressed = Some((hovered.clone(), 5));
        assert!(facts.evidence().is_none());
        facts.pressed = Some((hovered, 31));
        assert!(facts.evidence().is_none());
        // The issued publication has no live clock of its own.
        let mut issued = ClickFeedback::new(region, cold.clone(), None).unwrap();
        issued.pressed = Some((cold, 20));
        issued.ack_ns = Some(20);
        assert_eq!(issued.evidence().unwrap()["cold_ns"], Value::Null);
    }

    #[test]
    fn lifecycle_rejects_foreign_replaced_and_wrong_url_progress() {
        let url = "https://example.test/next";
        let mut watch = LifecycleWatch::navigation(
            "session",
            "frame",
            "old",
            NavigationWake::ExactUrl(Some(url.into())),
        );
        let commit = |session: &str, frame: &str, loader: &str, url: &str| {
            json!({"method":"Page.frameNavigated","sessionId":session,
                   "params":{"frame":{"id":frame,"loaderId":loader,"url":url}}})
        };
        let lifecycle = |loader: &str| {
            json!({"method":"Page.lifecycleEvent","sessionId":"session",
                   "params":{"frameId":"frame","loaderId":loader,"name":"DOMContentLoaded"}})
        };
        for event in [
            commit("foreign", "frame", "next", url),
            commit("session", "foreign", "next", url),
            commit("session", "frame", "old", url),
            commit("session", "frame", "next", "https://example.test/wrong"),
            lifecycle("next"),
        ] {
            watch.event(&event);
            assert!(!watch.take(Some("next")));
        }
        watch.event(&commit("session", "frame", "next", url));
        watch.event(&commit("session", "frame", "replacement", url));
        watch.event(&lifecycle("next"));
        assert!(!watch.take(Some("next")));
        watch.event(&commit("session", "frame", "next", url));
        assert!(watch.take(Some("next")));
        assert!(!watch.take(Some("next")));
        watch.event(&lifecycle("next"));
        watch.event(&json!({"method":"Target.detachedFromTarget",
                            "params":{"sessionId":"session"}}));
        watch.event(&lifecycle("next"));
        assert!(!watch.take(Some("next")));
    }

    #[test]
    fn iss45_redirect_lifecycle_requires_the_reply_loader_and_owned_root() {
        let url = "https://example.test/final";
        let mut watch =
            LifecycleWatch::navigation("session", "frame", "old", NavigationWake::ReplyLoader);
        let commit = |session: &str, frame: &str, loader: &str, url: &str| {
            json!({"method":"Page.frameNavigated","sessionId":session,
                   "params":{"frame":{"id":frame,"loaderId":loader,"url":url,"urlFragment":"#part"}}})
        };
        for event in [
            commit("foreign", "frame", "next", url),
            commit("session", "child", "next", url),
            commit("session", "frame", "old", url),
            commit("session", "frame", "replacement", url),
            commit("session", "frame", "next", "file:///final"),
        ] {
            watch.event(&event);
            assert!(!watch.take(Some("next")), "{event}");
        }
        for loader in ["", "old"] {
            watch.event(&commit("session", "frame", loader, url));
            assert!(!watch.take(Some(loader)), "{loader:?}");
        }
        watch.event(&commit("session", "frame", "next", url));
        assert!(!watch.take(None));
        assert!(watch.take(Some("next")));
        assert!(!watch.take(Some("next")));
        let loaded = |loader: &str| {
            json!({"method":"Page.lifecycleEvent","sessionId":"session",
                   "params":{"frameId":"frame","loaderId":loader,"name":"load"}})
        };
        watch.event(&loaded("replacement"));
        assert!(!watch.take(Some("next")));
        watch.event(&loaded("next"));
        assert!(watch.take(Some("next")));
    }

    fn blank_owned_tab() -> OwnedDocument {
        OwnedDocument {
            target: "target".into(),
            window: 1,
            context: "context".into(),
            root: Document {
                generation: 1,
                frame: "frame".into(),
                loader: "old".into(),
                url: "about:blank".into(),
            },
            frames: json!({}),
            world: 1,
            visibility: 0,
            tab_selected: true,
            history_entry: None,
            history_back: None,
            history_forward: None,
        }
    }

    #[test]
    fn iss45_redirect_proof_requires_the_selected_tab_root_and_loader() {
        let before = blank_owned_tab();
        let url = "https://example.test/final";
        let mut after = before.clone();
        after.root.loader = "navigation".into();
        after.root.url = url.into();
        let proves =
            |after: &OwnedDocument| after.proves_tab_navigation(&before, "navigation", url);
        assert!(proves(&after));
        let mut foreign_tab = after.clone();
        foreign_tab.target = "foreign".into();
        assert!(!proves(&foreign_tab));
        let mut foreign_root = after.clone();
        foreign_root.root.frame = "foreign".into();
        assert!(!proves(&foreign_root));
        let mut replacement = after.clone();
        replacement.root.loader = "replacement".into();
        assert!(!proves(&replacement));
        let mut unselected = after.clone();
        unselected.tab_selected = false;
        assert!(!proves(&unselected));
        assert!(!after.proves_tab_navigation(&before, "navigation", "about:blank"));
        assert!(!after.proves_tab_navigation(&before, "navigation", "https://"));
    }

    fn scripted_tab_navigation(
        loader: &str,
        mut sample: impl FnMut(&mut ProfilePort, &OwnedDocument) -> Result<OwnedDocument>,
    ) -> Result<(Value, OwnedDocument)> {
        let url = "https://example.test/requested";
        let before = blank_owned_tab();
        let end = Instant::now() + Duration::from_secs(2);
        let (mut port, mut replies, requests) = duplex_pipe(end);
        port.owned = true;
        port.session = Some("session".into());
        let mut tabs = OwnedTabs::new(&before.context, before.window, &before.target);
        tabs.targets.push(OwnedTab {
            id: "sibling".into(),
            selected: false,
        });
        port.tabs = Some(tabs);
        let mut profile = ProfilePort::new(port, false);
        let commit = json!({"method":"Page.frameNavigated","sessionId":"session","params":{
            "frame":{"id":before.root.frame,"loaderId":loader,"url":"https://example.test/final"}
        }});
        let reply = json!({"id":1,"sessionId":"session","result":{
            "frameId":before.root.frame,"loaderId":loader
        }});
        write!(replies, "{commit}\0{reply}\0").unwrap();

        let mut attempted = false;
        let result = profile.dispatch_tab_input(
            &before,
            &BrowserInput::TabUrl {
                target: before.target.clone(),
                url: url.into(),
            },
            &mut attempted,
            |this| sample(this, &before),
        );
        assert!(attempted);
        assert_eq!(profile.port.seq, 1, "navigation dispatched again");
        let sent = click_request(&mut BufReader::new(requests), "Page.navigate", None);
        assert_eq!(
            sent["params"],
            json!({"url":url,"frameId":before.root.frame})
        );
        assert_eq!(sent["sessionId"], "session");
        result
    }

    #[test]
    fn audiss45_tab_navigation_requires_consecutive_proving_samples() {
        let mut probes = 0;
        let (proof, after) = scripted_tab_navigation("next", |this, before| {
            probes += 1;
            if probes == 3 {
                return Err(Fault::refuse("rotated_document"));
            }
            if probes > 5 {
                return Err(Fault::refuse("test_samples_exhausted"));
            }
            let mut after = before.clone();
            after.root.loader = "next".into();
            after.root.url = "https://example.test/final".into();
            let fragment = if probes == 1 { "#first" } else { "#part" };
            after.frames = json!({"frameTree":{"frame":{"urlFragment":fragment}}});
            if probes == 1 {
                assert!(matches!(
                    this.port.lifecycle,
                    Some(LifecycleWatch::Navigation {
                        wake: NavigationWake::ReplyLoader,
                        pending: true,
                        ..
                    })
                ));
                this.port.lifecycle_retry = Backoff(3);
            }
            if probes == 2 {
                assert!(matches!(
                    this.port.lifecycle,
                    Some(LifecycleWatch::Navigation { pending: false, .. })
                ));
            }
            Ok(after)
        })
        .unwrap();
        assert_eq!(probes, 5);
        assert_eq!(after.root.loader, "next");
        assert_eq!(
            proof,
            json!({"kind":"tab_changed","operation":"navigate","before_count":2,"after_count":2,
                   "url_sha256":crate::frame::digest(b"https://example.test/final#part")})
        );
    }

    #[test]
    fn audiss45_tab_navigation_refuses_wrong_loader_or_inventory() {
        for scenario in [
            "replacement_loader",
            "rotated_after_first_sample",
            "extra_tab",
            "swapped_tab",
            "old_reply_loader",
        ] {
            let mut probes = 0;
            let reply_loader = if scenario == "old_reply_loader" {
                "old"
            } else {
                "next"
            };
            let result = scripted_tab_navigation(reply_loader, |this, before| {
                probes += 1;
                let mut after = before.clone();
                after.root.loader = if scenario == "replacement_loader"
                    || (scenario == "rotated_after_first_sample" && probes > 1)
                {
                    "replacement".into()
                } else {
                    reply_loader.into()
                };
                after.root.url = "https://example.test/final".into();
                let tabs = this.port.tabs.as_mut().unwrap();
                if probes == 1 && scenario == "extra_tab" {
                    tabs.targets.push(OwnedTab {
                        id: "new".into(),
                        selected: false,
                    });
                }
                if scenario == "swapped_tab" {
                    tabs.targets[1].id = "replacement".into();
                }
                if probes == 3 {
                    this.port.transport.deadline(Instant::now());
                }
                Ok(after)
            });
            assert_eq!(
                result.err().map(|fault| fault.code).as_deref(),
                Some("unsettled_browser_input"),
                "{scenario}"
            );
            assert_eq!(
                probes,
                if scenario == "old_reply_loader" { 0 } else { 3 },
                "{scenario}"
            );
        }
    }

    const HV018_META: &str = "https://example.test/meta";
    const HV018_FINAL: &str = "https://example.test/final";

    fn hv018_started(loader: &str, url: &str, kind: &str) -> Value {
        json!({"method":"Page.frameStartedNavigating","sessionId":"session","params":{
            "frameId":"frame","url":url,"loaderId":loader,"navigationType":kind}})
    }

    fn hv018_commit(loader: &str, url: &str) -> Value {
        json!({"method":"Page.frameNavigated","sessionId":"session",
               "params":{"frame":{"id":"frame","loaderId":loader,"url":url}}})
    }

    fn hv018_loaded(loader: &str) -> Value {
        json!({"method":"Page.lifecycleEvent","sessionId":"session",
               "params":{"frameId":"frame","loaderId":loader,"name":"load"}})
    }

    fn hv018_scheduled(delay: f64, url: &str) -> Value {
        json!({"method":"Page.frameScheduledNavigation","sessionId":"session","params":{
            "frameId":"frame","delay":delay,"reason":"metaTagRefresh","url":url}})
    }

    fn hv018_requested(reason: &str, url: &str, disposition: &str) -> Value {
        json!({"method":"Page.frameRequestedNavigation","sessionId":"session","params":{
            "frameId":"frame","reason":reason,"url":url,"disposition":disposition}})
    }

    fn hv018_cleared() -> Value {
        json!({"method":"Page.frameClearedScheduledNavigation","sessionId":"session",
               "params":{"frameId":"frame"}})
    }

    // Chrome 157 order for a zero-delay meta refresh, measured over CDP.
    fn hv018_meta_hop(hop: &str, url: &str) -> Vec<Value> {
        vec![
            hv018_scheduled(0.0, url),
            hv018_requested("metaTagRefresh", url, "currentTab"),
            hv018_started(hop, url, "differentDocument"),
            hv018_cleared(),
            hv018_commit(hop, url),
        ]
    }

    fn hv018_issued() -> Vec<Value> {
        vec![
            hv018_started("next", HV018_META, "differentDocument"),
            hv018_commit("next", HV018_META),
            hv018_loaded("next"),
        ]
    }

    fn hv018_watch() -> LifecycleWatch {
        LifecycleWatch::navigation("session", "frame", "old", NavigationWake::ReplyLoader)
            .require_load(true)
    }

    #[test]
    fn hv018_client_chain_joins_requested_successor_loaders() {
        let end = Instant::now() + Duration::from_secs(4);
        let mut watch = hv018_watch();
        let noise = [
            json!({"method":"Page.frameStartedNavigating","sessionId":"foreign","params":{
                "frameId":"frame","url":HV018_FINAL,"loaderId":"foreign","navigationType":"differentDocument"}}),
            json!({"method":"Page.frameRequestedNavigation","sessionId":"session","params":{
                "frameId":"child","reason":"scriptInitiated","url":HV018_FINAL,"disposition":"currentTab"}}),
            json!({"method":"Page.frameNavigated","sessionId":"session","params":{"frame":{
                "id":"child","parentId":"frame","loaderId":"child","url":HV018_FINAL}}}),
        ];
        for event in [
            hv018_started("next", HV018_META, "differentDocument"),
            hv018_commit("next", HV018_META),
        ] {
            watch.event(&event);
        }
        assert!(watch.take(Some("next")));
        // The issued document can still schedule a refresh until it loads.
        assert_eq!(watch.settled_head("next", end), None);
        watch.event(&hv018_loaded("next"));
        assert!(watch.take(Some("next")));
        assert_eq!(watch.settled_head("next", end).as_deref(), Some("next"));
        for event in &noise {
            watch.event(event);
            assert!(!watch.take(Some("next")), "{event}");
        }
        assert_eq!(watch.settled_head("next", end).as_deref(), Some("next"));

        let hop = hv018_meta_hop("hop", HV018_FINAL);
        for (index, event) in hop.iter().enumerate() {
            watch.event(event);
            if index + 1 < hop.len() {
                assert_eq!(watch.settled_head("next", end), None, "{event}");
                assert!(!watch.take(Some("next")), "{event}");
            }
        }
        assert!(
            watch.take(Some("next")),
            "the attributed successor wakes the waiter"
        );
        assert_eq!(
            watch.settled_head("next", end),
            None,
            "successor not loaded"
        );
        // A late load of the predecessor does not settle its successor.
        watch.event(&hv018_loaded("next"));
        assert_eq!(watch.settled_head("next", end), None);
        watch.event(&hv018_loaded("hop"));
        assert_eq!(watch.settled_head("next", end).as_deref(), Some("hop"));
        assert_eq!(watch.settled_head("hop", end), None, "foreign reply loader");

        // An allowed cross-origin script hop follows from the new head.
        let last = "http://localhost:8080/last";
        for event in [
            hv018_requested("scriptInitiated", last, "currentTab"),
            hv018_started("cross", last, "differentDocument"),
            hv018_commit("cross", last),
            hv018_loaded("cross"),
        ] {
            watch.event(&event);
        }
        assert_eq!(watch.settled_head("next", end).as_deref(), Some("cross"));

        // Without a lifecycle subscription the head settles once committed.
        let mut unsubscribed =
            LifecycleWatch::navigation("session", "frame", "old", NavigationWake::ReplyLoader);
        unsubscribed.event(&hv018_commit("next", HV018_META));
        assert_eq!(
            unsubscribed.settled_head("next", end).as_deref(),
            Some("next")
        );
        // Other watches keep the reply loader as their only head.
        let exact = LifecycleWatch::navigation(
            "session",
            "frame",
            "old",
            NavigationWake::ExactUrl(Some(HV018_FINAL.into())),
        );
        assert_eq!(exact.settled_head("next", end).as_deref(), Some("next"));
    }

    #[test]
    fn hv018_cross_origin_meta_refresh_joins_only_its_announced_loader() {
        let end = Instant::now() + Duration::from_secs(4);
        let cross = "http://localhost:8080/final";
        let issued = |watch: &mut LifecycleWatch| {
            for event in hv018_issued() {
                watch.event(&event);
            }
            watch.take(Some("next"));
        };

        // An allowed cross-origin meta refresh settles on the loader it announced.
        let mut watch = hv018_watch();
        issued(&mut watch);
        for event in hv018_meta_hop("hop", cross) {
            watch.event(&event);
        }
        assert!(watch.take(Some("next")));
        assert_eq!(
            watch.settled_head("next", end),
            None,
            "successor not loaded"
        );
        watch.event(&hv018_loaded("hop"));
        assert_eq!(watch.settled_head("next", end).as_deref(), Some("hop"));

        // The same cross-origin URL under an unannounced loader cannot settle.
        let mut unrelated = hv018_watch();
        issued(&mut unrelated);
        for event in [
            hv018_scheduled(0.0, cross),
            hv018_requested("metaTagRefresh", cross, "currentTab"),
            hv018_started("hop", cross, "differentDocument"),
            hv018_cleared(),
            hv018_commit("unrelated", cross),
            hv018_loaded("unrelated"),
        ] {
            unrelated.event(&event);
        }
        assert_eq!(unrelated.settled_head("next", end), None);
        assert!(
            !unrelated.take(Some("next")),
            "unrelated loader woke the waiter"
        );

        // A cross-origin refresh into a new tab is not the selected tab's successor.
        let mut foreign = hv018_watch();
        issued(&mut foreign);
        for event in [
            hv018_requested("metaTagRefresh", cross, "newTab"),
            hv018_started("hop", cross, "differentDocument"),
            hv018_commit("hop", cross),
            hv018_loaded("hop"),
        ] {
            foreign.event(&event);
        }
        assert_eq!(foreign.settled_head("next", end), None);

        // A cross-origin refresh scheduled beyond the deadline keeps the issued document.
        let mut late = hv018_watch();
        issued(&mut late);
        late.event(&hv018_scheduled(30.0, cross));
        assert_eq!(late.settled_head("next", end).as_deref(), Some("next"));
    }

    #[test]
    fn hv018_client_chain_stops_at_unattributed_or_disallowed_successors() {
        let end = Instant::now() + Duration::from_secs(4);
        let request = || hv018_requested("scriptInitiated", HV018_FINAL, "currentTab");
        let started = |loader: &str| hv018_started(loader, HV018_FINAL, "differentDocument");
        let cases: Vec<(&str, Vec<Value>, &str)> = vec![
            // A commit at the requested URL that no started hop announced.
            (
                "same_url_unrelated_loader",
                vec![
                    request(),
                    started("hop"),
                    hv018_commit("unrelated", HV018_FINAL),
                ],
                "unrelated",
            ),
            (
                "unrequested_commit",
                vec![hv018_commit("unrelated", HV018_FINAL)],
                "unrelated",
            ),
            (
                "unrequested_start",
                vec![started("hop"), hv018_commit("hop", HV018_FINAL)],
                "hop",
            ),
            (
                "started_elsewhere",
                vec![
                    request(),
                    hv018_started("hop", "https://example.test/elsewhere", "differentDocument"),
                    hv018_commit("hop", HV018_FINAL),
                ],
                "hop",
            ),
            (
                "reload",
                vec![
                    hv018_requested("reload", HV018_META, "currentTab"),
                    hv018_started("hop", HV018_META, "reload"),
                    hv018_commit("hop", HV018_META),
                ],
                "hop",
            ),
            (
                "anchor_click",
                vec![
                    hv018_requested("anchorClick", HV018_FINAL, "currentTab"),
                    started("hop"),
                    hv018_commit("hop", HV018_FINAL),
                ],
                "hop",
            ),
            (
                "foreign_tab",
                vec![
                    hv018_requested("scriptInitiated", HV018_FINAL, "newTab"),
                    started("hop"),
                    hv018_commit("hop", HV018_FINAL),
                ],
                "hop",
            ),
            (
                "disallowed_destination",
                vec![
                    hv018_requested("scriptInitiated", "about:blank", "currentTab"),
                    hv018_started("hop", "about:blank", "differentDocument"),
                    hv018_commit("hop", "about:blank"),
                ],
                "hop",
            ),
            (
                "dead_destination",
                vec![
                    request(),
                    started("hop"),
                    json!({"method":"Page.frameNavigated","sessionId":"session","params":{"frame":{
                    "id":"frame","loaderId":"hop","url":"chrome-error://chromewebdata/",
                    "unreachableUrl":HV018_FINAL}}}),
                ],
                "hop",
            ),
            (
                "unreachable_http_commit",
                vec![
                    request(),
                    started("hop"),
                    json!({"method":"Page.frameNavigated","sessionId":"session","params":{"frame":{
                    "id":"frame","loaderId":"hop","url":HV018_FINAL,"unreachableUrl":HV018_FINAL}}}),
                ],
                "hop",
            ),
            (
                "retired_frame",
                vec![
                    request(),
                    started("hop"),
                    json!({"method":"Page.frameDetached","sessionId":"session",
                       "params":{"frameId":"frame"}}),
                    hv018_commit("hop", HV018_FINAL),
                ],
                "hop",
            ),
            (
                "lost_session",
                vec![
                    request(),
                    started("hop"),
                    json!({"method":"Target.detachedFromTarget","params":{"sessionId":"session"}}),
                ],
                "hop",
            ),
            (
                "second_request",
                vec![
                    request(),
                    hv018_requested(
                        "scriptInitiated",
                        "https://example.test/other",
                        "currentTab",
                    ),
                    started("hop"),
                    hv018_commit("hop", HV018_FINAL),
                ],
                "hop",
            ),
            ("request_before_issued_commit", vec![], "hop"),
            ("requested_without_start", vec![request()], "next"),
            (
                "started_without_commit",
                vec![request(), started("hop")],
                "hop",
            ),
            (
                "pending_schedule",
                vec![hv018_scheduled(1.0, HV018_FINAL)],
                "next",
            ),
            (
                "repeated_loader",
                vec![
                    request(),
                    hv018_started("next", HV018_FINAL, "differentDocument"),
                    hv018_commit("next", HV018_FINAL),
                ],
                "next",
            ),
        ];
        for (name, suffix, final_loader) in cases {
            let mut watch = hv018_watch();
            let prefix = if name == "request_before_issued_commit" {
                vec![
                    hv018_started("next", HV018_META, "differentDocument"),
                    request(),
                    started("hop"),
                    hv018_commit("next", HV018_META),
                    hv018_loaded("next"),
                    hv018_commit("hop", HV018_FINAL),
                ]
            } else {
                hv018_issued()
            };
            for event in &prefix {
                watch.event(event);
            }
            // Consume the issued document's own wake before the successor.
            watch.take(Some("next"));
            for event in &suffix {
                watch.event(event);
            }
            watch.event(&hv018_loaded(final_loader));
            assert_eq!(watch.settled_head("next", end), None, "{name}");
            if final_loader != "next" {
                assert!(!watch.take(Some("next")), "{name} woke the waiter");
            }
        }

        // A refresh scheduled beyond the original deadline is not followed.
        let mut late = hv018_watch();
        for event in hv018_issued() {
            late.event(&event);
        }
        late.event(&hv018_scheduled(30.0, HV018_FINAL));
        assert_eq!(late.settled_head("next", end).as_deref(), Some("next"));
        // A cleared schedule leaves the loaded document settled.
        let mut cleared = hv018_watch();
        for event in hv018_issued() {
            cleared.event(&event);
        }
        cleared.event(&hv018_scheduled(0.0, &format!("{HV018_META}#part")));
        assert_eq!(cleared.settled_head("next", end), None);
        cleared.event(&hv018_cleared());
        assert_eq!(cleared.settled_head("next", end).as_deref(), Some("next"));

        // The hop count and the recorded facts are bounded.
        let mut looping = hv018_watch();
        for event in hv018_issued() {
            looping.event(&event);
        }
        let mut last = "next".to_owned();
        for hop in 0..=CLIENT_REDIRECT_HOPS {
            last = format!("hop{hop}");
            let url = format!("{HV018_FINAL}/{hop}");
            for event in hv018_meta_hop(&last, &url) {
                looping.event(&event);
            }
            looping.event(&hv018_loaded(&last));
            assert_eq!(
                looping.settled_head("next", end).is_some(),
                hop < CLIENT_REDIRECT_HOPS,
                "hop {hop}"
            );
        }
        assert!(!last.is_empty());
        let mut flooded = hv018_watch();
        for event in hv018_issued() {
            flooded.event(&event);
        }
        for _ in 0..CLIENT_CHAIN_FACTS {
            flooded.event(&hv018_loaded("next"));
        }
        assert_eq!(flooded.settled_head("next", end), None);
    }

    fn hv018_tab_navigation(
        events: &[Value],
        url_of: impl Fn(&str) -> &'static str,
    ) -> (Result<(Value, OwnedDocument)>, usize) {
        let before = blank_owned_tab();
        let end = Instant::now() + Duration::from_secs(2);
        let (mut port, mut replies, _requests) = duplex_pipe(end);
        port.owned = true;
        port.session = Some("session".into());
        let mut tabs = OwnedTabs::new(&before.context, before.window, &before.target);
        tabs.targets.push(OwnedTab {
            id: "sibling".into(),
            selected: false,
        });
        port.tabs = Some(tabs);
        let mut profile = ProfilePort::new(port, false);
        profile.lifecycle_events = true;
        profile.step_end = Some(Instant::now() + Duration::from_millis(600));
        let reply = json!({"id":1,"sessionId":"session","result":{
            "frameId":before.root.frame,"loaderId":"next"
        }});
        write!(replies, "{reply}\0").unwrap();
        for event in events {
            write!(replies, "{event}\0").unwrap();
        }
        let mut attempted = false;
        let mut probes = 0;
        // The sampled root follows the last root commit the port consumed.
        let result = profile.dispatch_tab_input(
            &before,
            &BrowserInput::TabUrl {
                target: before.target.clone(),
                url: HV018_META.into(),
            },
            &mut attempted,
            |this| {
                probes += 1;
                let mut after = before.clone();
                if let Some(LifecycleWatch::Navigation {
                    committed: Some(loader),
                    ..
                }) = &this.port.lifecycle
                {
                    after.root.loader = loader.clone();
                    after.root.url = url_of(loader).into();
                }
                Ok(after)
            },
        );
        assert!(attempted);
        assert_eq!(profile.port.seq, 1, "navigation dispatched again");
        (result, probes)
    }

    #[test]
    fn hv018_tab_navigation_settles_the_attributed_client_successor() {
        let mut events = hv018_issued();
        events.extend(hv018_meta_hop("hop", HV018_FINAL));
        events.push(hv018_loaded("hop"));
        let url_of = |loader: &str| {
            if loader == "next" {
                HV018_META
            } else {
                HV018_FINAL
            }
        };
        let (result, _) = hv018_tab_navigation(&events, url_of);
        let (proof, after) = result.unwrap();
        assert_eq!(after.root.loader, "hop");
        assert_eq!(
            proof,
            json!({"kind":"tab_changed","operation":"navigate","before_count":2,"after_count":2,
                   "url_sha256":crate::frame::digest(HV018_FINAL.as_bytes())})
        );

        // The same final URL under a loader no hop started never settles,
        // and neither does the abandoned predecessor.
        let mut unrelated = hv018_issued();
        unrelated.extend([
            hv018_requested("metaTagRefresh", HV018_FINAL, "currentTab"),
            hv018_started("hop", HV018_FINAL, "differentDocument"),
            hv018_commit("unrelated", HV018_FINAL),
            hv018_loaded("unrelated"),
        ]);
        let (result, probes) = hv018_tab_navigation(&unrelated, url_of);
        assert_eq!(
            result.err().map(|fault| fault.code).as_deref(),
            Some("unsettled_browser_input")
        );
        assert!(probes > 1);

        // A loaded document with a refresh inside the deadline is not settled.
        let mut scheduled = hv018_issued();
        scheduled.push(hv018_scheduled(0.0, HV018_FINAL));
        let (result, _) = hv018_tab_navigation(&scheduled, url_of);
        assert_eq!(
            result.err().map(|fault| fault.code).as_deref(),
            Some("unsettled_browser_input")
        );
    }

    #[test]
    fn lifecycle_startup_requires_the_sampled_target_context_and_entry() {
        let url = "https://example.test/entry";
        let mut watch = LifecycleWatch::startup(url, Some("Ready"));
        let event = |target: &str, context: &str, url: &str, title: &str| {
            json!({"method":"Target.targetInfoChanged","params":{"targetInfo":{
                "type":"page","targetId":target,"browserContextId":context,"url":url,"title":title
            }}})
        };
        watch.event(&event("target", "context", url, "Ready"));
        assert!(!watch.take(None));
        watch.pin_startup("target", "context");
        for event in [
            event("foreign", "context", url, "Ready"),
            event("target", "foreign", url, "Ready"),
            event("target", "context", "https://example.test/wrong", "Ready"),
            event("target", "context", url, "Loading"),
        ] {
            watch.event(&event);
            assert!(!watch.take(None));
        }
        watch.event(&event("target", "context", url, "Ready"));
        assert!(watch.take(None));
        assert!(!watch.take(None));
    }

    fn duplex_pipe(end: Instant) -> (Port, UnixStream, UnixStream) {
        let (reader, incoming) = UnixStream::pair().unwrap();
        let (writer, requests) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        (
            Port::new(Transport::Pipe {
                reader: BufReader::new(Timed {
                    stream: reader,
                    end,
                }),
                writer: Timed {
                    stream: writer,
                    end,
                },
                record: Vec::new(),
            }),
            incoming,
            requests,
        )
    }

    // Fields drop in order: both clients disconnect before the server stops.
    struct Bt2Tooltip {
        x: x11::X,
        _app: x11::X,
        root: u32,
        w: x11::Witness,
        _display: x11::tests::TestDisplay,
    }

    impl Bt2Tooltip {
        /// A same-client tooltip that stays mapped even after motion.
        fn new() -> Self {
            use x11rb::wrapper::ConnectionExt as _;
            let display = x11::tests::TestDisplay::new();
            let x = display.connect();
            let app = display.connect();
            let root = x11::root(&x);
            let id = x11::tests::window(&app, root, 10, WindowClass::INPUT_OUTPUT);
            app.set_input_focus(InputFocus::PARENT, id, x11rb::CURRENT_TIME)
                .unwrap()
                .check()
                .unwrap();
            let pid = std::process::id();
            let w = x11::witness_with(&x, id, pid, x11::start(pid).unwrap(), false).unwrap();
            let tip = x11::tests::window(&app, root, 70, WindowClass::INPUT_OUTPUT);
            app.change_window_attributes(
                tip,
                &ChangeWindowAttributesAux::new().override_redirect(1),
            )
            .unwrap()
            .check()
            .unwrap();
            let atom = |name| app.intern_atom(false, name).unwrap().reply().unwrap().atom;
            app.change_property32(
                PropMode::REPLACE,
                tip,
                atom(b"_NET_WM_WINDOW_TYPE"),
                AtomEnum::ATOM,
                &[atom(b"_NET_WM_WINDOW_TYPE_TOOLTIP")],
            )
            .unwrap()
            .check()
            .unwrap();
            Self {
                x,
                _app: app,
                root,
                w,
                _display: display,
            }
        }

        fn rest_on_field(&self) {
            x11::inject(&self.x, MOTION_NOTIFY_EVENT, 0, (50, 50)).unwrap();
        }

        fn pointer(&self) -> (i16, i16) {
            let pointer = self.x.query_pointer(self.root).unwrap().reply().unwrap();
            (pointer.root_x, pointer.root_y)
        }

        /// The caller keeps the peers open so the pipe stays attached.
        fn profile(
            &self,
            end: Instant,
            owned: bool,
            external: bool,
        ) -> (ProfilePort, [UnixStream; 2]) {
            let (mut port, incoming, requests) = duplex_pipe(end);
            port.owned = owned;
            (ProfilePort::new(port, external), [incoming, requests])
        }

        /// The first candidates cover the field and the tooltip respectively.
        fn wait(
            &self,
            profile: &mut ProfilePort,
            window: Option<&StepWindow<'_>>,
            attempts: &mut usize,
        ) -> Result<TypingSurface> {
            profile.wait_for_tooltips(
                &self.x,
                &self.w,
                [30, 30, 80, 80],
                window,
                |_| panic!("still covered"),
                |_| {
                    *attempts += 1;
                    Ok(vec![[40, 40], [100, 100], [8, 8]])
                },
            )
        }
    }

    fn bt2_run_window<T>(
        work: impl FnOnce(&StepWindow<'_>, crate::run_reactor::Control) -> T,
    ) -> T {
        let owner = crate::run_reactor::Owner::default();
        let far = Instant::now() + Duration::from_secs(20);
        let clock = crate::run_reactor::RunClock::new(
            crate::budget::RequestBudget::current(crate::budget::Kind::Ordinary),
            10_000,
            far,
            Duration::from_millis(100),
            Duration::from_millis(100),
        )
        .unwrap();
        let ticket = owner.queue(clock).unwrap();
        let control = ticket.control();
        let mut writer = ticket.acquire().unwrap();
        let step: crate::run_protocol::Step =
            serde_json::from_value(json!({"action":{"kind":"key","keysym":"a"},"timeout_ms":5000}))
                .unwrap();
        let window = writer.step(&step, far, far).unwrap();
        work(&window, control)
    }

    fn bt2_stage_names() -> Vec<String> {
        crate::authority::native_timing().map_or_else(Vec::new, |timing| {
            timing["stages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row[0].as_str().unwrap().to_owned())
                .collect()
        })
    }

    #[test]
    fn bt2_stuck_tooltip_refuses_after_park_and_never_moves_unowned_pointer() {
        let fixture = Bt2Tooltip::new();
        for (owned, external) in [(true, false), (false, false), (true, true)] {
            fixture.rest_on_field();
            let end = Instant::now() + Duration::from_millis(1400);
            let (mut profile, _peers) = fixture.profile(end, owned, external);
            let eligible = owned && !external;
            let mut attempts = 0;
            let result = fixture.wait(&mut profile, None, &mut attempts);
            assert!(matches!(result,Err(error) if error.code == "browser_tooltip_overlap"));
            assert!(Instant::now() < end);
            assert_eq!(attempts, usize::from(eligible));
            assert_eq!(
                fixture.pointer(),
                if eligible { (18, 18) } else { (50, 50) }
            );
        }
    }

    #[test]
    fn bt2_pointer_park_stage_only_on_proposals() {
        // Every stage a run seal accepts (src/ipc.rs RunTiming::validate).
        const RUN_STAGES: [&str; 10] = [
            "dispatch",
            "atspi",
            "cdp",
            "dispatch_input",
            "launch",
            "observe_capture",
            "settle_probe",
            "poll_wait",
            "queue_wait",
            "settle_wait",
        ];
        let fixture = Bt2Tooltip::new();
        {
            fixture.rest_on_field();
            let _timing = crate::authority::TimingRequest::start();
            let (mut profile, _peers) =
                fixture.profile(Instant::now() + Duration::from_millis(1400), true, false);
            let mut attempts = 0;
            let result = fixture.wait(&mut profile, None, &mut attempts);
            assert!(matches!(result,Err(error) if error.code == "browser_tooltip_overlap"));
            assert_eq!((attempts, fixture.pointer()), (1, (18, 18)));
            assert!(bt2_stage_names().iter().any(|name| name == "pointer_park"));
        }
        bt2_run_window(|window, _| {
            fixture.rest_on_field();
            let _timing = crate::authority::TimingRequest::start();
            let (mut profile, _peers) =
                fixture.profile(Instant::now() + Duration::from_millis(1400), true, false);
            let mut attempts = 0;
            let result = crate::authority::timed("cdp", || {
                fixture.wait(&mut profile, Some(window), &mut attempts)
            });
            assert!(matches!(result,Err(error) if error.code == "browser_tooltip_overlap"));
            assert_eq!((attempts, fixture.pointer()), (1, (18, 18)));
            let stages = bt2_stage_names();
            assert!(stages.iter().any(|name| name == "cdp"));
            assert!(
                stages
                    .iter()
                    .all(|name| RUN_STAGES.contains(&name.as_str())),
                "{stages:?}"
            );
        });
    }

    #[test]
    fn bt2_tight_deadline_skips_preparation_and_keeps_attachment() {
        let fixture = Bt2Tooltip::new();
        fixture.rest_on_field();
        // until = end - 500 ms lands after the 450 ms grace but with less than
        // the 250 ms recheck room left, so no CDP read may start.
        let end = Instant::now() + Duration::from_millis(1100);
        let (mut profile, _peers) = fixture.profile(end, true, false);
        let mut attempts = 0;
        let result = fixture.wait(&mut profile, None, &mut attempts);
        assert!(matches!(result,Err(error) if error.code == "browser_tooltip_overlap"));
        assert!(Instant::now() < end);
        assert_eq!(attempts, 0);
        assert_eq!(fixture.pointer(), (50, 50));
        assert!(profile.port.valid);
    }

    #[test]
    fn bt2_run_cancellation_interrupts_tooltip_wait() {
        let fixture = Bt2Tooltip::new();
        fixture.rest_on_field();
        bt2_run_window(|window, control| {
            let (mut profile, _peers) =
                fixture.profile(Instant::now() + Duration::from_millis(2500), true, false);
            let started = Instant::now();
            let cancel = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                control.cancel();
            });
            let mut attempts = 0;
            let result = fixture.wait(&mut profile, Some(window), &mut attempts);
            cancel.join().unwrap();
            assert!(matches!(result,Err(error) if error.code == "cancelled"));
            // Cancellation lands within the grace, before any preparation.
            assert!(started.elapsed() < Duration::from_millis(450));
            assert_eq!(attempts, 0);
            assert_eq!(fixture.pointer(), (50, 50));
            assert!(profile.port.valid);
        });
    }

    fn lifecycle_pipe(end: Instant) -> (Port, fs::File) {
        let (port, incoming, _) = duplex_pipe(end);
        (port, fs::File::from(std::os::fd::OwnedFd::from(incoming)))
    }

    fn read_click_request(reader: &mut BufReader<UnixStream>) -> Value {
        let mut bytes = Vec::new();
        reader.read_until(0, &mut bytes).unwrap();
        assert_eq!(bytes.pop(), Some(0));
        serde_json::from_slice(&bytes).unwrap()
    }

    fn click_request(
        reader: &mut BufReader<UnixStream>,
        method: &str,
        subtype: Option<&str>,
    ) -> Value {
        let request = read_click_request(reader);
        assert_eq!(request["method"], method);
        assert_eq!(request["params"]["type"].as_str(), subtype);
        request
    }

    fn click_ack(peer: &mut UnixStream, request: &Value, result: Value) {
        let mut reply = json!({"id":request["id"],"result":result});
        if let Some(session) = request.get("sessionId") {
            reply["sessionId"] = session.clone();
        }
        write!(peer, "{reply}\0").unwrap();
    }

    fn hover_fixture() -> (OwnedDocument, x11::Witness, BrowserField) {
        let doc = OwnedDocument {
            target: "target".into(),
            window: 1,
            context: "context".into(),
            root: Document {
                generation: 1,
                frame: "frame".into(),
                loader: "loader".into(),
                url: "about:blank".into(),
            },
            frames: json!({}),
            world: 1,
            visibility: 0,
            tab_selected: true,
            history_entry: None,
            history_back: None,
            history_forward: None,
        };
        let w = x11::Witness {
            xid: 1,
            pid: 1,
            start_time: 1,
            executable: PathBuf::new(),
            class: String::new(),
            parent: 0,
            x: 10,
            y: 20,
            width: 800,
            height: 600,
            depth: 24,
            visual: 0,
        };
        let control = BrowserField {
            node: BrowserNode {
                backend: 1,
                name: "field".into(),
                kind: BrowserControl::SingleLine,
                activation: Value::Null,
            },
            point: [100, 100],
            row: json!({"box": [100, 120, 20, 20]}),
        };
        (doc, w, control)
    }

    #[test]
    fn raster_download_refuses_before_readback_on_live_hit() {
        let (doc, w, _) = hover_fixture();
        for (gesture, args, hit, refusal) in [
            (
                Gesture::Click(104, 191),
                Some("([100.0,100.0], null)"),
                json!(true),
                Some("download_unproved"),
            ),
            (
                Gesture::Pointer(PointerAction::DoubleClick((104, 191))),
                Some("([100.0,100.0], null)"),
                Value::Null,
                Some("stale_browser_target"),
            ),
            (
                Gesture::Chord(vec![0xff0d]),
                Some("(null, null)"),
                json!(true),
                Some("download_unproved"),
            ),
            (
                Gesture::VisualText("\n".into()),
                Some("(null, null)"),
                json!(true),
                Some("download_unproved"),
            ),
            (Gesture::VisualText("text".into()), None, Value::Null, None),
            (
                Gesture::Pointer(PointerAction::Drag((104, 191), (105, 191))),
                Some("([100.0,100.0], [101.0,100.0])"),
                json!(true),
                Some("download_unproved"),
            ),
            (
                Gesture::Pointer(PointerAction::Drag((104, 191), (204, 191))),
                Some("([100.0,100.0], [200.0,100.0])"),
                json!(false),
                None,
            ),
        ] {
            let budget = Duration::from_secs(2);
            let (mut port, mut replies, requests) = duplex_pipe(Instant::now() + budget);
            port.owned = true;
            port.session = Some("session".into());
            port.generation = doc.root.generation;
            requests.set_read_timeout(Some(budget)).unwrap();
            let mut profile = ProfilePort::new(port, false);
            profile.download_anchors = Some((doc.root.generation, profile.port.world_revision));
            let world = doc.world;
            let peer = std::thread::spawn(move || {
                let mut requests = BufReader::new(requests);
                if args.is_some_and(|args| args.starts_with("([")) {
                    let layout = click_request(&mut requests, "Page.getLayoutMetrics", None);
                    click_ack(&mut replies, &layout, metrics(792.0, 505.0, 1.0));
                    let inner = click_request(&mut requests, "Runtime.evaluate", None);
                    click_ack(&mut replies, &inner, json!({"result":{"value":[792,505]}}));
                }
                let receiver = click_request(&mut requests, "Runtime.evaluate", None);
                assert_eq!(receiver["params"]["contextId"], world);
                let script = receiver["params"]["expression"].as_str().unwrap();
                let hit =
                    if let Some(args) = args {
                        assert!(script.contains(
                            "Element.prototype.matches.call(node, \"a[href][download]\")"
                        ));
                        assert!(script.ends_with(args));
                        hit
                    } else {
                        assert!(
                            script.contains("fencedframe"),
                            "only the text frame check runs"
                        );
                        json!(true)
                    };
                click_ack(&mut replies, &receiver, json!({"result":{"value":hit}}));
            });
            let result =
                profile.prepare_raster_readback(&doc, &w, &[], None, &gesture, (94, 181, 20, 20));
            peer.join().unwrap();
            match refusal {
                Some(code) => assert!(matches!(result, Err(error) if error.code == code)),
                None => assert!(matches!(result, Ok(None))),
            }
        }
    }

    #[test]
    fn raster_download_skips_probe_without_document_witness() {
        let (doc, w, _) = hover_fixture();
        let (mut port, replies, _requests) = duplex_pipe(Instant::now() + Duration::from_secs(2));
        port.owned = true;
        port.session = Some("session".into());
        port.generation = doc.root.generation;
        let mut profile = ProfilePort::new(port, false);
        drop(replies);
        let seq = profile.port.seq;
        profile.port.world_revision = 2;
        for witness in [None, Some((doc.root.generation, 1)), Some((0, 2))] {
            profile.download_anchors = witness;
            let result = profile.prepare_raster_readback(
                &doc,
                &w,
                &[],
                None,
                &Gesture::Click(104, 191),
                (94, 181, 20, 20),
            );
            assert_eq!(profile.port.seq, seq, "an inert click needs no CDP reads");
            assert!(matches!(result, Ok(None)));
        }
    }

    #[test]
    fn x86g_fresh_renderer_launch_preserves_disabled_features() {
        for (fresh, translate) in [(true, true), (true, false), (false, true), (false, false)] {
            for owned in [false, true] {
                let mut command = Command::new("chrome");
                if fresh {
                    command.arg("--disable-backgrounding-occluded-windows");
                }
                if owned {
                    command.arg("--ozone-platform=x11");
                }
                if translate {
                    command.args([
                        "--disable-features=Previous",
                        "--disable-features=Translate",
                    ]);
                }
                let _pipe = ProfilePort::pipe_with_renderer_policy(&mut command, || {
                    assert!(fresh && owned, "ineligible launch inspected the host");
                    Some(FreshRenderer::SwiftShader)
                })
                .unwrap();
                let args: Vec<_> = command.get_args().collect();
                for switch in [
                    "--disable-backgrounding-occluded-windows",
                    "--disable-renderer-backgrounding",
                    "--disable-background-timer-throttling",
                ] {
                    assert_eq!(
                        args.iter().filter(|arg| **arg == switch).count(),
                        usize::from(fresh),
                        "{switch}"
                    );
                }
                for switch in ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"] {
                    assert_eq!(
                        args.iter().filter(|arg| **arg == switch).count(),
                        usize::from(fresh && owned)
                    );
                }
                assert_eq!(
                    command
                        .get_args()
                        .filter(|arg| arg.as_encoded_bytes().starts_with(b"--disable-features="))
                        .last(),
                    match (fresh, translate) {
                        (true, true) => Some(
                            "--disable-features=Translate,CalculateNativeWinOcclusion".as_ref()
                        ),
                        (true, false) =>
                            Some("--disable-features=CalculateNativeWinOcclusion".as_ref()),
                        (false, true) => Some("--disable-features=Translate".as_ref()),
                        (false, false) => None,
                    },
                );
            }
        }
    }

    #[test]
    fn x86g_software_argv() {
        let fresh = || {
            let mut command = Command::new("chrome");
            command.args([
                "--disable-backgrounding-occluded-windows",
                "--ozone-platform=x11",
            ]);
            command
        };
        let count = |command: &Command, switch: &str| {
            command.get_args().filter(|arg| *arg == switch).count()
        };
        let check = |command: &Command, renderer| {
            for switch in ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"] {
                assert_eq!(
                    count(command, switch),
                    usize::from(renderer == Some(FreshRenderer::SwiftShader)),
                    "{switch}"
                );
            }
            assert_eq!(
                count(command, "--disable-gpu"),
                usize::from(renderer == Some(FreshRenderer::DisableGpu))
            );
        };
        for policy in [
            None,
            Some(FreshRenderer::SwiftShader),
            Some(FreshRenderer::DisableGpu),
        ] {
            let mut command = fresh();
            let _pipe = ProfilePort::pipe_with_renderer_policy(&mut command, || policy).unwrap();
            check(&command, policy);
        }
        let mut command = fresh();
        let _pipe = ProfilePort::pipe(&mut command).unwrap();
        check(&command, crate::profile::fresh_renderer_policy());
        for explicit in [
            "--use-gl=egl",
            "--use-angle=gl",
            "--disable-gpu",
            "--enable-unsafe-swiftshader",
            "--disable-software-rasterizer",
            "--ozone-platform=wayland",
        ] {
            let mut command = fresh();
            command.arg(explicit);
            let _pipe =
                ProfilePort::pipe_with_renderer_policy(&mut command, || panic!("{explicit}"))
                    .unwrap();
            assert_eq!(count(&command, explicit), 1);
        }
    }

    #[test]
    fn x86g_probe_interleaving() {
        let started = Instant::now();
        let end = started + Duration::from_secs(2);
        let gpu = json!({"id":1,"result":{"gpu":{
            "featureStatus":{"gpu_compositing":"disabled_software","rasterization":"enabled"},
            "auxAttributes":{"glRenderer":"ANGLE (SwiftShader)"},
            "driverBugWorkarounds":["raw-workaround"],
        }}});
        for scenario in [
            "off",
            "reversed",
            "late",
            "withheld",
            "rejected",
            "duplicate",
            "foreign",
            "malformed",
        ] {
            let (mut port, mut replies, requests) = duplex_pipe(end);
            port.owned = true;
            port.session = Some("session".into());
            if scenario != "off" {
                port.click_diagnostic = Some(ClickDiagnostic::new(started, None));
            }
            let primary = if scenario == "off" { 1 } else { 2 };
            let first = json!({"id":primary,"sessionId":"session","result":{}});
            match scenario {
                "reversed" => write!(replies, "{gpu}\0{first}\0").unwrap(),
                "rejected" => write!(
                    replies,
                    "{}\0{first}\0",
                    json!({"id":1,"error":{"code":-32601,"message":"unavailable"}}),
                )
                .unwrap(),
                "duplicate" => write!(replies, "{gpu}\0{gpu}\0{first}\0").unwrap(),
                "foreign" => write!(
                    replies,
                    "{}\0{first}\0",
                    json!({"id":1,"sessionId":"foreign","result":{}}),
                )
                .unwrap(),
                "malformed" => {
                    write!(replies, "{}\0{first}\0", json!({"id":1,"result":null}),).unwrap()
                }
                _ => write!(replies, "{first}\0").unwrap(),
            }
            let result = if scenario == "reversed" {
                port.read_batch([ReadQuery::Frames]).map(|[value]| value)
            } else {
                port.call("Page.getFrameTree", json!({}))
            };
            assert_eq!(port.transport.end(), end, "{scenario}");
            assert_eq!(port.seq, primary, "{scenario}");
            if matches!(scenario, "duplicate" | "foreign" | "malformed") {
                assert_eq!(
                    result.unwrap_err().code,
                    "foreign_or_failed_reply",
                    "{scenario}"
                );
                assert!(!port.valid, "{scenario}");
            } else {
                assert_eq!(result.unwrap(), json!({}), "{scenario}");
                assert!(port.valid, "{scenario}");
            }
            let mut requests = BufReader::new(requests);
            let sent = click_request(&mut requests, "Page.getFrameTree", None);
            assert_eq!(sent["id"], primary, "{scenario}");
            assert_eq!(sent["sessionId"], "session", "{scenario}");
            if scenario != "off" {
                let probe = click_request(&mut requests, "SystemInfo.getInfo", None);
                assert_eq!(probe["id"], 1, "{scenario}");
                assert!(probe.get("sessionId").is_none(), "{scenario}");
            }
            if matches!(scenario, "late" | "withheld") {
                assert_eq!(port.gpu_pending, Some(1));
                port.click_diagnostic = Some(ClickDiagnostic::new(started, None));
                if scenario == "late" {
                    write!(replies, "{gpu}\0").unwrap();
                }
                write!(
                    replies,
                    "{}\0",
                    json!({"id":3,"sessionId":"session","result":{}})
                )
                .unwrap();
                port.call("Page.getFrameTree", json!({})).unwrap();
                assert_eq!(
                    click_request(&mut requests, "Page.getFrameTree", None)["id"],
                    3
                );
                assert_eq!(port.transport.end(), end);
                assert_eq!(port.gpu_pending, (scenario == "withheld").then_some(1));
            }
            if let Some(trace) = &port.click_diagnostic {
                let expected = if scenario == "reversed" || scenario == "duplicate" {
                    json!({"compositing":"disabled_software","raster":"enabled",
                           "software":true,"swiftshader":true,"workarounds":1})
                } else {
                    Value::Null
                };
                assert_eq!(trace.gpu, expected, "{scenario}");
            }
            drop(port);
            let mut rest = Vec::new();
            requests.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty(), "{scenario}");
        }

        let (mut port, mut replies, requests) = duplex_pipe(end);
        port.owned = true;
        port.seq = 1;
        port.gpu_pending = Some(1);
        let Transport::Pipe { writer, .. } = &mut port.transport else {
            unreachable!()
        };
        writer
            .stream
            .write_all(br#"{"id":1,"method":"SystemInfo.getInfo","params":"#)
            .unwrap();
        port.gpu_suffix = b"{}}\0".to_vec();
        write!(replies, "{gpu}\0{}\0", json!({"id":2,"result":{}})).unwrap();
        port.rpc("Target.getTargets", json!({}), false).unwrap();
        assert!(port.gpu_suffix.is_empty());
        assert!(port.gpu_pending.is_none());
        let mut requests = BufReader::new(requests);
        assert_eq!(
            click_request(&mut requests, "SystemInfo.getInfo", None)["id"],
            1
        );
        assert_eq!(
            click_request(&mut requests, "Target.getTargets", None)["id"],
            2
        );

        let (mut port, _replies, _requests) = duplex_pipe(end);
        port.owned = true;
        port.click_diagnostic = Some(ClickDiagnostic::new(started, None));
        let Transport::Pipe { writer, .. } = &mut port.transport else {
            unreachable!()
        };
        writer.stream.set_nonblocking(true).unwrap();
        loop {
            match writer.stream.write(&[0; 4096]) {
                Ok(n) => assert_ne!(n, 0),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("{error}"),
            }
        }
        let probe = port.reserve_gpu_probe();
        assert_eq!(probe, Some(1));
        port.send_gpu_probe(probe);
        assert!(port.gpu_pending.is_none());
        assert!(port.gpu_suffix.is_empty());
        assert_eq!(port.transport.end(), end);

        for error in [None, Some(io::ErrorKind::BrokenPipe)] {
            for batch in [false, true] {
                let (mut port, mut replies, requests) = duplex_pipe(end);
                port.owned = true;
                port.session = Some("session".into());
                port.click_diagnostic = Some(ClickDiagnostic::new(started, None));
                port.gpu_probe_write_fault =
                    Some(error.map_or(Ok(0), |kind| Err(io::Error::from(kind))));
                write!(
                    replies,
                    "{}\0",
                    json!({"id":2,"sessionId":"session","result":{}})
                )
                .unwrap();
                if batch {
                    assert_eq!(port.read_batch([ReadQuery::Frames]).unwrap(), [json!({})]);
                } else {
                    assert_eq!(
                        port.call("Page.getFrameTree", json!({})).unwrap(),
                        json!({})
                    );
                }
                assert!(port.valid);
                assert!(port.gpu_pending.is_none());
                assert!(port.gpu_suffix.is_empty());
                assert!(port.gpu_probe_write_fault.is_none());
                assert!(port.click_diagnostic.as_ref().unwrap().gpu_id.is_none());
                assert_eq!(port.transport.end(), end);
                let mut requests = BufReader::new(requests);
                assert_eq!(
                    click_request(&mut requests, "Page.getFrameTree", None)["id"],
                    2
                );
                drop(port);
                assert!(requests.fill_buf().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn x86g_cold_renderer_is_ready_before_hover_deadline() {
        let (doc, w, control) = hover_fixture();
        for (quiet_at, acknowledged, landed) in [
            (158, false, false),
            (158, true, true),
            (158, true, false),
            (1200, false, false),
            (1200, true, true),
            (1200, true, false),
        ] {
            let budget = Duration::from_secs(2);
            let started = Instant::now();
            let end = started + budget;
            let (mut port, mut replies, requests) = duplex_pipe(end);
            port.owned = true;
            port.click_trace = true;
            port.session = Some("session".into());
            port.generation = doc.root.generation;
            requests.set_read_timeout(Some(budget * 2)).unwrap();
            let mut requests = BufReader::new(requests);
            let mut profile = ProfilePort::new(port, false);
            let mut diagnostic = ClickDiagnostic::new(started, None);
            diagnostic.request_gpu = false;
            profile.port.click_diagnostic = Some(diagnostic);
            profile.trace_click_cutoff();
            profile.start_fixture_trace();
            std::thread::scope(|scope| {
                let (done, finished) = std::sync::mpsc::channel();
                let peer = scope.spawn(move || {
                    let resolve = click_request(&mut requests, "DOM.resolveNode", None);
                    click_ack(
                        &mut replies,
                        &resolve,
                        json!({"object":{"objectId":"node"}}),
                    );
                    let arm = click_request(&mut requests, "Runtime.callFunctionOn", None);
                    click_ack(
                        &mut replies,
                        &arm,
                        json!({"result":{"objectId":"hover","subtype":"promise"}}),
                    );
                    let quiet = click_request(&mut requests, "Runtime.callFunctionOn", None);
                    assert_eq!(quiet["params"]["objectId"], "hover");
                    assert_eq!(quiet["params"]["awaitPromise"], true);
                    assert!(
                        quiet["params"]["functionDeclaration"]
                            .as_str()
                            .unwrap()
                            .contains("waitForNativeMotion")
                    );
                    // Model the hosted quiet fallback and a slow pre-hover path.
                    std::thread::sleep(
                        (started + Duration::from_millis(quiet_at))
                            .saturating_duration_since(Instant::now()),
                    );
                    click_ack(
                        &mut replies,
                        &quiet,
                        json!({"result":{"value":{"quiet":true}}}),
                    );
                    let moved = click_request(
                        &mut requests,
                        "Input.dispatchMouseEvent",
                        Some("mouseMoved"),
                    );
                    assert_eq!(moved["sessionId"], "session");
                    assert_eq!(moved["params"]["buttons"], 0);
                    if acknowledged {
                        // A late ACK from the renderer still fits
                        // within the original caller deadline.
                        std::thread::sleep(
                            (started + budget * 4 / 5).saturating_duration_since(Instant::now()),
                        );
                        click_ack(&mut replies, &moved, json!({}));
                        let witness = click_request(&mut requests, "Runtime.awaitPromise", None);
                        assert_eq!(witness["params"]["promiseObjectId"], "hover");
                        let sample = if landed {
                            json!({"clientX":100,"clientY":100,"screenX":120,"screenY":150})
                        } else {
                            json!({"timeout":"motion"})
                        };
                        click_ack(&mut replies, &witness, json!({"result":{"value":sample}}));
                        let release =
                            click_request(&mut requests, "Runtime.releaseObjectGroup", None);
                        click_ack(&mut replies, &release, json!({}));
                        if landed {
                            for button in ["mousePressed", "mouseReleased"] {
                                let request = click_request(
                                    &mut requests,
                                    "Input.dispatchMouseEvent",
                                    Some(button),
                                );
                                click_ack(&mut replies, &request, json!({}));
                            }
                        } else {
                            let follow_up = click_request(&mut requests, "Runtime.evaluate", None);
                            click_ack(&mut replies, &follow_up, json!({"result":{"value":true}}));
                        }
                    }
                    // A missing ACK leaves the motion unacknowledged
                    // through the original cutoff, with the pipe open until the refusal.
                    finished.recv_timeout(budget).unwrap();
                    requests.get_mut().set_nonblocking(true).unwrap();
                    assert_eq!(
                        requests.fill_buf().unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                });
                let mut attempted = false;
                let result = profile
                    .hover_control(&doc, &w, &control, || Ok(x11::HoverMotion::X11))
                    .map_err(|fault| click_fault("pre_hover", fault))
                    .and_then(|_| profile.port.dispatch_click(control.point, &mut attempted));
                assert_eq!(profile.port.transport.end(), end);
                assert_eq!(attempted, landed);
                let phases = &profile.port.click_diagnostic.as_ref().unwrap().phases;
                assert!(phases["move_ms"].as_u64().unwrap() >= quiet_at);
                assert_eq!(phases["move_ack"], acknowledged);
                assert_eq!(phases["initial_cutoff_ms"], 2000);
                eprintln!("quiet_at={quiet_at} landed={landed} phases={phases}");
                let (trace, projections) = profile.take_fixture_trace();
                assert!(projections.is_empty());
                let motion = trace
                    .iter()
                    .find(|row| row["method"] == "mouseMoved")
                    .unwrap();
                assert_eq!(motion["ack"].is_u64(), acknowledged);
                if landed {
                    result.unwrap();
                } else if acknowledged {
                    assert_eq!(
                        result.unwrap_err().detail,
                        "stale_browser_target_pre_hover_motion_timeout"
                    );
                    assert!(profile.port.valid);
                    assert!(profile.port.interrupted.is_empty());
                    let reply = profile.port.evaluate_in(doc.world, "true").unwrap();
                    assert_eq!(reply["result"]["value"], true);
                } else {
                    let fault = result.unwrap_err();
                    assert_eq!(fault.code, "cdp_read_failed");
                    let remaining: u32 = fault
                        .detail
                        .strip_prefix("cdp_read_failed_pre_hover_mouse_move_ack_timeout_t")
                        .and_then(|timing| timing.split_once("_b"))
                        .unwrap_or_else(|| panic!("unexpected timeout: {fault}"))
                        .1
                        .parse()
                        .unwrap();
                    assert!(u64::from(remaining) <= 2000 - quiet_at, "{fault}");
                    assert!(Instant::now() >= end);
                }
                done.send(()).unwrap();
                peer.join().unwrap();
            });
        }
    }

    #[test]
    fn x86g_rotated_document_refuses_before_hover_arm() {
        let (doc, w, control) = hover_fixture();
        let (mut port, _replies, requests) = duplex_pipe(Instant::now() + Duration::from_secs(2));
        port.session = Some("session".into());
        port.generation = doc.root.generation + 1;
        let mut profile = ProfilePort::new(port, false);
        let mut attempted = false;
        let fault = profile
            .hover_control(&doc, &w, &control, || {
                panic!("rotated document reached motion")
            })
            .and_then(|_| profile.port.dispatch_click(control.point, &mut attempted))
            .unwrap_err();
        assert_eq!(fault.code, "rotated_document");
        assert!(!attempted);
        requests.set_nonblocking(true).unwrap();
        assert_eq!(
            BufReader::new(requests).fill_buf().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn x86c_hover_without_move_ack() {
        let (doc, w, control) = hover_fixture();
        use x11::HoverMotion;
        let landed = json!({"clientX":100,"clientY":100,"screenX":120,"screenY":150});
        for (route, sample, failure) in [
            (Some(HoverMotion::X11), landed.clone(), None),
            (
                Some(HoverMotion::X11),
                json!({"clientX":100,"clientY":100,"screenX":121,"screenY":150}),
                Some(("stale_geometry", "stale_geometry_pre_hover_point")),
            ),
            (
                Some(HoverMotion::X11),
                Value::Null,
                Some((
                    "stale_browser_target",
                    "stale_browser_target_pre_hover_stability",
                )),
            ),
            (
                Some(HoverMotion::X11),
                json!({"timeout":"motion"}),
                Some((
                    "stale_browser_target",
                    "stale_browser_target_pre_hover_motion_timeout",
                )),
            ),
            (
                Some(HoverMotion::X11),
                json!({"timeout":"point"}),
                Some(("stale_geometry", "stale_geometry_pre_hover_point")),
            ),
            (
                None,
                Value::Null,
                Some(("stale_focus", "stale_focus_pre_hover")),
            ),
            (
                Some(HoverMotion::Cdp),
                Value::Null,
                Some((
                    "cdp_read_failed",
                    "cdp_read_failed_pre_hover_mouse_move_ack_timeout",
                )),
            ),
        ] {
            let (mut port, mut replies, requests) =
                duplex_pipe(Instant::now() + Duration::from_secs(2));
            port.click_trace = true;
            port.session = Some("session".into());
            requests
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let mut requests = BufReader::new(requests);
            port.generation = doc.root.generation;
            let mut profile = ProfilePort::new(port, false);
            let (armed, motion) = std::sync::mpsc::channel();
            let (done, wait) = std::sync::mpsc::channel();
            std::thread::scope(|scope| {
                let peer = scope.spawn(move || {
                    let resolve = click_request(&mut requests, "DOM.resolveNode", None);
                    click_ack(
                        &mut replies,
                        &resolve,
                        json!({"object":{"objectId":"node"}}),
                    );
                    let arm = click_request(&mut requests, "Runtime.callFunctionOn", None);
                    armed.send(()).unwrap();
                    click_ack(
                        &mut replies,
                        &arm,
                        json!({
                            "result":{"objectId":"hover","subtype":"promise"}
                        }),
                    );
                    if route == Some(HoverMotion::Cdp) {
                        let moved = click_request(
                            &mut requests,
                            "Input.dispatchMouseEvent",
                            Some("mouseMoved"),
                        );
                        assert_eq!(moved["params"]["buttons"], 0);
                        // Keep the pipe open and withhold the motion ACK.
                    } else {
                        if route == Some(HoverMotion::X11) {
                            let request =
                                click_request(&mut requests, "Runtime.callFunctionOn", None);
                            assert_eq!(request["params"]["objectId"], "hover");
                            assert_eq!(request["params"]["awaitPromise"], true);
                            click_ack(&mut replies, &request, json!({"result":{"value":sample}}));
                        }
                        let release =
                            click_request(&mut requests, "Runtime.releaseObjectGroup", None);
                        click_ack(&mut replies, &release, json!({}));
                        if failure.is_none() {
                            for button in ["mousePressed", "mouseReleased"] {
                                let request = click_request(
                                    &mut requests,
                                    "Input.dispatchMouseEvent",
                                    Some(button),
                                );
                                click_ack(&mut replies, &request, json!({}));
                            }
                        }
                    }
                    wait.recv_timeout(Duration::from_secs(4)).unwrap();
                    requests.get_mut().set_nonblocking(true).unwrap();
                    assert_eq!(
                        requests.fill_buf().unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                });
                let mut attempted = false;
                let result = profile
                    .hover_control(&doc, &w, &control, || {
                        motion.try_recv().expect("motion follows the armed promise");
                        route.ok_or_else(|| Fault::refuse("stale_focus"))
                    })
                    .map_err(|fault| click_fault("pre_hover", fault))
                    .and_then(|_| profile.port.dispatch_click(control.point, &mut attempted));
                done.send(()).unwrap();
                peer.join().unwrap();
                assert_eq!(attempted, failure.is_none());
                assert_eq!(profile.port.valid, route != Some(HoverMotion::Cdp));
                if let Some((code, reason)) = failure {
                    let fault = result.unwrap_err();
                    assert_eq!(fault.code, code);
                    if route == Some(HoverMotion::Cdp) {
                        assert!(fault.detail.starts_with(reason), "{fault}");
                    } else {
                        assert_eq!(fault.detail, reason);
                    }
                } else {
                    result.unwrap();
                }
            });
        }
    }

    #[test]
    fn x86c_prepress_batch_read_timeout_keeps_provenance() {
        let (mut port, mut replies, requests) =
            duplex_pipe(Instant::now() + Duration::from_secs(1));
        port.click_trace = true;
        port.session = Some("session".into());
        click_ack(&mut replies, &json!({"id":1}), json!({}));

        let fault = port
            .read_batch([ReadQuery::Contexts, ReadQuery::Targets])
            .map_err(|fault| click_fault("pre_doc", fault))
            .unwrap_err();
        assert_eq!(fault.code, "cdp_read_failed");
        assert!(
            fault
                .detail
                .starts_with("cdp_read_failed_pre_doc_other_ack_timeout_t"),
            "{fault}"
        );
        assert!(!port.valid);
        assert_eq!(port.seq, 2);

        requests.set_nonblocking(true).unwrap();
        let mut requests = BufReader::new(requests);
        click_request(&mut requests, "Target.getBrowserContexts", None);
        click_request(&mut requests, "Target.getTargets", None);
        assert_eq!(
            requests.fill_buf().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn x86c_blocked_rpc_keeps_provenance_without_sending() {
        let detached_stem = "attachment_lost_pre_doc_page_enable_ack_detached_t";
        let detached = |detail: &str| {
            detail
                .strip_prefix(detached_stem)
                .and_then(|timing| timing.strip_suffix("_b0"))
                .is_some_and(|elapsed| {
                    (1..=4).contains(&elapsed.len())
                        && elapsed.bytes().all(|byte| byte.is_ascii_digit())
                })
        };
        for timing in ["0_b0", "1_b0", "9999_b0"] {
            assert!(detached(&format!("{detached_stem}{timing}")));
        }
        for detail in [
            "attachment_lost_pre_doc_eval_ack_detached_t0_b0",
            "attachment_lost_pre_doc_page_enable_send_detached_t0_b0",
        ] {
            assert!(!detached(detail));
        }
        for timing in ["1_b1", "_b0", "١_b0", "10000_b0", "1_b0_junk"] {
            assert!(!detached(&format!("{detached_stem}{timing}")));
        }
        for (valid, trace, code, detail) in [
            (
                true,
                true,
                "child_deadline",
                "child_deadline_pre_doc_eval_ack_deadline_t0_b0",
            ),
            (false, true, "attachment_lost", detached_stem),
            (true, false, "child_deadline", "child_deadline"),
        ] {
            let (mut port, _replies, requests) = duplex_pipe(Instant::now());
            port.valid = valid;
            port.click_trace = trace;
            let method = if valid {
                "Runtime.evaluate"
            } else {
                "Page.enable"
            };
            let fault = port.call(method, json!({})).unwrap_err();
            let fault = if trace {
                click_fault("pre_doc", fault)
            } else {
                fault
            };
            assert_eq!(fault.code, code);
            if valid {
                assert_eq!(fault.detail, detail);
            } else {
                assert!(detached(&fault.detail), "{fault}");
            }
            assert_eq!(port.valid, valid);
            assert_eq!(port.seq, 0);
            requests.set_nonblocking(true).unwrap();
            assert_eq!(
                BufReader::new(requests).fill_buf().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }

        let (mut port, mut replies, requests) =
            duplex_pipe(Instant::now() + Duration::from_secs(2));
        port.click_trace = true;
        click_ack(&mut replies, &json!({"id": 1}), json!({"ack": true}));
        assert_eq!(
            port.call("Runtime.evaluate", json!({})).unwrap(),
            json!({"ack": true})
        );
        assert!(port.valid);
        assert_eq!(port.seq, 1);
        click_request(&mut BufReader::new(requests), "Runtime.evaluate", None);
    }

    #[test]
    fn x86c_click_fault_strips_only_terminal_numeric_timings() {
        let stem = "cdp_read_failed_pre_hover_mouse_move_ack_timeout";
        let exact = format!("{stem}{}", "_t123456_b654321");
        assert_eq!(exact.len(), 64);
        let decorated = |reason: &str| {
            let mut fault = Fault::refuse("cdp_read_failed");
            fault.detail = reason.into();
            click_fault("pre_hover", fault)
        };
        assert_eq!(decorated(&exact).detail, exact);
        assert_eq!(decorated(&format!("{exact}0")).detail, stem);
        assert_eq!(
            click_fault("post_input", decorated(&format!("{exact}0"))).detail,
            stem
        );
        for suffix in [
            "_timeout",
            "_truncated",
            "_target",
            "_t_b12",
            "_t12_b",
            "_tX_b12",
            "_t12_bX",
            "_t12_b34_junk",
            "_t١_b2",
        ] {
            let long = format!("{stem}{}{suffix}", "_".repeat(20));
            let fault = decorated(&long);
            assert_eq!(fault.detail, long);
            assert_eq!(click_fault("post_input", fault).detail, long);
        }
    }

    #[test]
    fn x86c_pipe_ack_timeout_distinguishes_motion_press_and_release() {
        for lost in ["mouseMoved", "mousePressed", "mouseReleased", "none"] {
            let (mut port, mut replies, requests) =
                duplex_pipe(Instant::now() + Duration::from_secs(1));
            port.click_trace = true;
            port.session = Some("session".into());
            requests
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut requests = BufReader::new(requests);
            let (done, wait) = std::sync::mpsc::channel();
            std::thread::scope(|scope| {
                let peer = scope.spawn(move || {
                    for kind in ["mouseMoved", "mousePressed", "mouseReleased"] {
                        let request =
                            click_request(&mut requests, "Input.dispatchMouseEvent", Some(kind));
                        if kind == lost {
                            break;
                        }
                        click_ack(&mut replies, &request, json!({}));
                    }
                    wait.recv_timeout(Duration::from_secs(2)).unwrap();
                    requests.get_mut().set_nonblocking(true).unwrap();
                    assert_eq!(
                        requests.fill_buf().unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                });
                let mut attempted = false;
                let result = port
                    .call(
                        "Input.dispatchMouseEvent",
                        json!({"type":"mouseMoved","x":100,"y":100,"buttons":0}),
                    )
                    .map_err(|fault| click_fault("pre_hover", fault))
                    .and_then(|_| port.dispatch_click([100, 100], &mut attempted));
                done.send(()).unwrap();
                peer.join().unwrap();
                assert_eq!(attempted, lost != "mouseMoved");
                if lost == "none" {
                    result.unwrap();
                    assert!(port.valid);
                } else {
                    let error = result.unwrap_err();
                    let reason = match lost {
                        "mouseMoved" => "cdp_read_failed_pre_hover_mouse_move_ack_timeout",
                        "mousePressed" => "cdp_read_failed_press_mouse_press_ack_timeout",
                        _ => "cdp_read_failed_release_mouse_release_ack_timeout",
                    };
                    assert_eq!(error.code, "cdp_read_failed");
                    assert!(error.detail.starts_with(reason), "{error}");
                    assert!(error.detail.len() <= 64, "{error}");
                    assert!(!port.valid);
                }
            });
        }
    }

    #[test]
    fn x86c_pipe_distinguishes_eof_truncation_foreign_and_rejected_replies() {
        let cases: &[(&[u8], &str, &str, bool)] = &[
            (b"", "invalid_cdp_frame", "ack_eof", false),
            (b"{\"id\":1", "invalid_cdp_frame", "ack_truncated", false),
            (b"{\"id\":1,\"sessionId\":\"foreign\",\"result\":{}}\0",
             "foreign_or_failed_reply", "ack_foreign", false),
            (b"{\"id\":1,\"sessionId\":\"page\",\"error\":{\"code\":-32602,\"message\":\"private\"}}\0",
             "foreign_or_failed_reply", "ack_rejected", true),
        ];
        for &(reply, code, cause, valid) in cases {
            let (mut port, mut replies, requests) =
                duplex_pipe(Instant::now() + Duration::from_secs(2));
            port.session = Some("page".into());
            port.click_trace = true;
            replies.write_all(reply).unwrap();
            drop(replies);
            let fault = port.call("DOM.resolveNode", json!({})).unwrap_err();
            assert_eq!(fault.code, code);
            assert!(
                fault.detail.starts_with(&format!("rpc_node_{cause}_t")),
                "{fault}"
            );
            assert!(!fault.detail.contains("private"));
            assert_eq!(port.valid, valid);
            click_request(&mut BufReader::new(requests), "DOM.resolveNode", None);
        }
    }

    #[test]
    fn lifecycle_wakes_between_timer_probes_and_preserves_partial_frames() {
        let event = br#"{"method":"Target.targetInfoChanged","params":{"targetInfo":{"type":"page","targetId":"target","browserContextId":"context","url":"https://example.test/entry"}}}"#;
        let event_tick = Duration::from_secs(2);
        let (mut port, mut incoming) = lifecycle_pipe(Instant::now() + event_tick * 3);
        let mut watch = LifecycleWatch::startup("https://example.test/entry", None);
        watch.pin_startup("target", "context");
        port.lifecycle = Some(watch);

        let (prefix, suffix) = event.split_at(17);
        incoming.write_all(prefix).unwrap();
        let partial_tick = Duration::from_millis(250);
        let begin = Instant::now();
        assert!(
            port.wait_lifecycle_with_tick(begin + event_tick, None, partial_tick)
                .unwrap()
        );
        assert!(
            begin.elapsed() >= partial_tick,
            "an incomplete frame must wait for the timer probe"
        );
        assert!(matches!(&port.transport, Transport::Pipe { record, .. } if record == prefix));
        assert!(port.valid);
        assert_eq!(port.seq, 0);

        // Complete the frame while the waiter is polling the pipe.
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            incoming.write_all(&[suffix, b"\0{}\0"].concat()).unwrap();
            incoming
        });
        // Use the next probe as the outer deadline so true means the wait ended early.
        let woke = port.wait_lifecycle_with_tick(Instant::now() + event_tick, None, event_tick);
        let _incoming = sender.join().unwrap();
        assert!(
            woke.unwrap(),
            "the lifecycle event must wake the waiter before the timer probe"
        );
        assert!(
            !port.lifecycle.as_mut().unwrap().take(None),
            "matching lifecycle event was still pending at the timer probe"
        );
        assert_eq!(
            port.transport.receive(port.owned).unwrap(),
            Message::text("{}"),
            "the matching lifecycle event must wake the waiter before it reads the next frame"
        );
        assert_eq!(port.seq, 0);
        assert!(port.valid);
    }

    #[test]
    fn issue_28_navigation_history_binds_current_and_filters_neighbors() {
        let url = "https://example.test/page#entry";
        let mut history = json!({"currentIndex":1,"entries":[
            {"id":10,"url":"about:blank"},
            {"id":11,"url":url},
            {"id":12,"url":url},
        ]});
        assert_eq!(
            navigation_history(&history, url, None).unwrap(),
            (
                Some(11),
                Some(HistoryNeighbor {
                    id: 10,
                    url: "about:blank".into()
                }),
                Some(HistoryNeighbor {
                    id: 12,
                    url: url.into()
                })
            )
        );
        history["entries"][0]["url"] = json!("chrome://settings/");
        history["entries"][2]["url"] = json!("file:///example");
        assert_eq!(
            navigation_history(&history, url, None).unwrap(),
            (Some(11), None, None)
        );
        history["entries"][2] = history["entries"][1].clone();
        assert_eq!(
            navigation_history(&history, url, None).unwrap(),
            (Some(11), None, None)
        );
        assert_eq!(
            navigation_history(&history, "https://example.test/page", None)
                .unwrap_err()
                .code,
            "rotated_document"
        );
        for index in [json!(-1), json!(3), json!("1"), Value::Null] {
            history["currentIndex"] = index;
            assert_eq!(
                navigation_history(&history, url, None).unwrap_err().code,
                "invalid_cdp_reply"
            );
        }
        history["currentIndex"] = json!(1);
        history["entries"][0]["id"] = json!("10");
        assert_eq!(
            navigation_history(&history, url, None).unwrap_err().code,
            "invalid_cdp_reply"
        );
        for index in [-1, 0] {
            let empty = json!({"currentIndex":index,"entries":[]});
            assert_eq!(
                navigation_history(&empty, url, None).unwrap(),
                (None, None, None)
            );
        }
    }

    #[test]
    fn owned_click_rejects_mismatched_pointer_before_press() {
        let sample = json!({"clientX":399,"clientY":79,"screenX":409,"screenY":242});
        check_click_point(&sample, [399, 79], [409, 242]).unwrap();
        for key in ["screenX", "screenY", "clientX", "clientY"] {
            let mut shifted = sample.clone();
            shifted[key] = json!(shifted[key].as_i64().unwrap() + 1);
            assert_eq!(
                check_click_point(&shifted, [399, 79], [409, 242])
                    .unwrap_err()
                    .code,
                "stale_geometry"
            );
        }
        assert!(check_click_point(&Value::Null, [0, 0], [0, 0]).is_err());
    }

    type Layout = Option<([f64; 4], [&'static str; 3])>;
    type Node = (
        i64,
        &'static str,
        Vec<(&'static str, &'static str)>,
        Layout,
        Value,
    );
    const SHOWN: [&str; 3] = ["block", "visible", "1"];

    fn shown(b: [f64; 4]) -> Layout {
        Some((b, SHOWN))
    }
    fn ax(role: &str, name: &str, props: &[(&str, Value)]) -> Value {
        let props: Vec<Value> = props
            .iter()
            .map(|(k, v)| json!({"name":k,"value":{"type":"boolean","value":v}}))
            .collect();
        json!({"ignored":false,"role":{"type":"role","value":role},
               "name":{"type":"computedString","value":name},"properties":props})
    }
    fn valued(mut node: Value, value: &str) -> Value {
        node["value"] = json!({"type":"string","value":value});
        node
    }
    fn ignored() -> Value {
        json!({"ignored":true,"role":{"type":"role","value":"none"}})
    }
    // Builds Accessibility.getFullAXTree and DOMSnapshot replies; node i has backend 100 + i.
    // As in Chrome, only element nodes carry computed styles.
    fn page(nodes: &[Node]) -> (Value, Value) {
        let mut strings: Vec<String> = Vec::new();
        let mut at = |s: &str| {
            strings.iter().position(|v| v == s).unwrap_or_else(|| {
                strings.push(s.into());
                strings.len() - 1
            })
        };
        let (mut parents, mut names, mut attributes, mut backends) =
            (vec![], vec![], vec![], vec![]);
        let (mut index, mut styles, mut bounds, mut tree) = (vec![], vec![], vec![], vec![]);
        for (i, (parent, name, attrs, layout, node)) in nodes.iter().enumerate() {
            parents.push(*parent);
            names.push(at(name));
            backends.push(100 + i);
            attributes.push(
                attrs
                    .iter()
                    .flat_map(|(k, v)| [at(k), at(v)])
                    .collect::<Vec<_>>(),
            );
            if let Some((b, style)) = layout {
                index.push(i);
                styles.push(if name.starts_with('#') {
                    vec![]
                } else {
                    style.iter().map(|s| at(s)).collect()
                });
                bounds.push(b.to_vec());
            }
            if !node.is_null() {
                let mut node = node.clone();
                node["backendDOMNodeId"] = json!(100 + i);
                tree.push(node);
            }
        }
        let dom = json!({"strings":strings,"documents":[{"scrollOffsetX":0,"scrollOffsetY":0,
            "nodes":{"parentIndex":parents,"nodeName":names,"backendNodeId":backends,"attributes":attributes},
            "layout":{"nodeIndex":index,"styles":styles,"bounds":bounds}}]});
        (json!({ "nodes": tree }), dom)
    }
    fn metrics(vw: f64, vh: f64, scale: f64) -> Value {
        json!({"cssVisualViewport":{"clientWidth":vw,"clientHeight":vh,"scale":scale,"offsetX":0,"offsetY":0}})
    }
    fn window() -> Value {
        json!({"id":"4194305","url":"http://127.0.0.1:8000/","x":0,"y":0,"w":1280,"h":900})
    }
    fn golden() -> Vec<Node> {
        let focus = [("focusable", json!(true))];
        vec![
            (
                -1,
                "#document",
                vec![],
                shown([0.0, 0.0, 1272.0, 809.0]),
                ax("RootWebArea", "Local catalogue", &[]),
            ),
            (
                0,
                "HTML",
                vec![],
                shown([0.0, 0.0, 1272.0, 809.0]),
                ignored(),
            ),
            (
                1,
                "BODY",
                vec![],
                shown([0.0, 0.0, 1272.0, 809.0]),
                ignored(),
            ),
            (
                2,
                "BUTTON",
                vec![],
                shown([0.0, 0.0, 10.0, 10.0]),
                ax("button", "Go", &focus),
            ),
            (
                3,
                "#text",
                vec![],
                shown([1.0, 1.0, 8.0, 8.0]),
                ax("StaticText", "Go", &[]),
            ),
            (
                2,
                "INPUT",
                vec![("type", "password")],
                shown([0.0, 20.0, 100.0, 10.0]),
                valued(ax("textbox", "Pin", &focus), "secret"),
            ),
            (
                2,
                "INPUT",
                vec![],
                shown([10.5, 20.2, 10.4, 5.9]),
                valued(
                    ax(
                        "textbox",
                        "Q",
                        &[("focusable", json!(true)), ("editable", json!("plaintext"))],
                    ),
                    "a\"b\n",
                ),
            ),
            (
                2,
                "DIV",
                vec![],
                Some(([0.0, 40.0, 50.0, 50.0], ["block", "hidden", "1"])),
                ax("generic", "Hidden", &[]),
            ),
            (
                7,
                "SPAN",
                vec![],
                shown([0.0, 40.0, 10.0, 10.0]),
                ax("StaticText", "child", &[]),
            ),
            (
                2,
                "UL",
                vec![],
                shown([0.0, 100.0, 200.0, 40.0]),
                ax("list", "", &[]),
            ),
            (
                9,
                "LI",
                vec![],
                shown([0.0, 100.0, 200.0, 20.0]),
                ax("listitem", "One", &[]),
            ),
            (
                10,
                "#text",
                vec![],
                shown([0.0, 100.0, 30.0, 20.0]),
                ax("StaticText", "One", &[]),
            ),
            (
                2,
                "IFRAME",
                vec![],
                shown([0.0, 200.0, 100.0, 100.0]),
                Value::Null,
            ),
            (
                2,
                "DIV",
                vec![],
                shown([300.0, 0.0, 100.0, 100.0]),
                ax("generic", &"x".repeat(200), &focus),
            ),
            (
                2,
                "DIV",
                vec![],
                shown([0.0, 400.0, 100.0, 50.0]),
                ax("generic", "Form", &[]),
            ),
            (
                14,
                "INPUT",
                vec![("autocomplete", "cc-number")],
                shown([0.0, 400.0, 50.0, 10.0]),
                valued(ax("textbox", "Card", &[]), "4111"),
            ),
            (
                2,
                "INPUT",
                vec![("readonly", "")],
                shown([0.0, 500.0, 100.0, 10.0]),
                valued(ax("textbox", "Ro", &[("readonly", json!(true))]), "ro"),
            ),
        ]
    }
    fn project(nodes: &[Node], select: (Option<&str>, Option<&str>), room: usize) -> Result<Value> {
        let (tree, dom) = page(nodes);
        project_elements(
            window(),
            7,
            [&tree, &dom, &metrics(1272.0, 809.0, 1.0)],
            select,
            room,
        )
    }
    fn code(r: Result<Value>) -> String {
        r.err().map(|e| e.code).unwrap_or_default()
    }
    fn many(rows: usize) -> Vec<Node> {
        let mut nodes = golden()[..3].to_vec();
        for k in 0..rows {
            let (role, side) = if k % 2 == 0 {
                ("button", 10.0)
            } else {
                ("generic", 20.0)
            };
            nodes.push((
                2,
                "DIV",
                vec![],
                shown([0.0, k as f64, side, side]),
                ax(role, "r", &[]),
            ));
        }
        nodes
    }

    #[test]
    fn download_anchor_presence_survives_projection_filtering() {
        let link = || ax("link", "Save", &[]);
        for (layout, ax_node, truncate, has_href) in [
            (None, link(), false, true),
            (shown([0.0, 0.0, 10.0, 10.0]), ignored(), false, true),
            (
                shown([0.0, 0.0, 10.0, 10.0]),
                ax("link", "Save", &[("protected", json!(true))]),
                false,
                true,
            ),
            (shown([0.0, 0.0, 10.0, 10.0]), link(), true, true),
            (None, link(), false, false),
        ] {
            let mut nodes = golden()[..3].to_vec();
            if truncate {
                nodes.extend(std::iter::repeat_n(
                    (
                        2,
                        "BUTTON",
                        vec![],
                        shown([0.0, 0.0, 20.0, 20.0]),
                        ax("button", "Other", &[]),
                    ),
                    ROW_CAP,
                ));
            }
            let id = node_id("4194305", 100 + nodes.len() as i64);
            let mut attrs = vec![("download", "")];
            if has_href {
                attrs.push(("href", "/dl"));
            }
            nodes.push((2, "A", attrs, layout, ax_node));
            let (tree, dom) = page(&nodes);
            let mut has_download = !has_href;
            let projection = element_projection(
                window(),
                7,
                (&tree, &dom, (1272.0, 809.0, 4.0, 87.0)),
                (None, None),
                usize::MAX,
                None,
                Some(&mut has_download),
            )
            .unwrap();
            assert!(
                !list(&projection, "elements")
                    .unwrap()
                    .iter()
                    .any(|row| row["id"] == id)
            );
            assert_eq!(projection["truncated"], truncate);
            assert_eq!(has_download, has_href);
        }
    }

    #[test]
    fn download_targets_are_read_only_in_owned_projection() {
        let mut nodes = golden()[..3].to_vec();
        nodes.extend([
            (
                2,
                "A",
                vec![("href", "/dl"), ("download", "")],
                shown([0.0, 0.0, 20.0, 10.0]),
                ax("link", "Save", &[]),
            ),
            (
                2,
                "A",
                vec![("href", "/dl"), ("download", "asset.txt")],
                shown([0.0, 20.0, 20.0, 10.0]),
                ax("button", "", &[]),
            ),
            (
                2,
                "A",
                vec![("href", "/next")],
                shown([0.0, 40.0, 20.0, 10.0]),
                ax("link", "Next", &[]),
            ),
            (
                2,
                "A",
                vec![("download", "")],
                shown([0.0, 60.0, 20.0, 10.0]),
                ax("link", "Placeholder", &[]),
            ),
        ]);
        let (tree, dom) = page(&nodes);
        let window = window();
        let id = |index| node_id(window["id"].as_str().unwrap(), index);
        let mut fields = HashMap::new();
        let projected = element_projection(
            window.clone(),
            7,
            (&tree, &dom, (1272.0, 809.0, 4.0, 87.0)),
            (None, None),
            crate::ipc::result_room(),
            Some(&mut fields),
            None,
        )
        .unwrap();
        let mut row = |index| {
            let id = id(index);
            let row = projected["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap();
            BrowserField::projected(fields.remove(&id).unwrap().0, [0, 0], row.clone())
        };
        for index in [103, 104] {
            let download = row(index);
            assert_eq!(download.row["blocked_reason"], "download_unproved");
            assert_eq!(download.row["enabled"], false);
            assert!(!download.editable());
        }
        let next = row(105);
        assert_eq!(next.row["enabled"], true);
        assert!(next.row.get("blocked_reason").is_none());
        assert!(fields.is_empty());
    }

    #[test]
    fn elements_maps_golden() {
        let room = crate::ipc::result_room();
        let out = project(&golden(), (None, None), room).unwrap();
        assert_eq!(
            (out["frame_seq"].clone(), out["skipped_frames"].clone()),
            (json!(7), json!(1))
        );
        assert_eq!(out["truncated"], false);
        assert_eq!(out["window"], window());
        let rows = out["elements"].as_array().unwrap();
        let ids: Vec<&str> = rows.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(ids.len(), 9);
        assert_eq!(
            [ids[0], ids[2], ids[4], ids[5]],
            [
                "1e9066ef8a53b3ec9df8692a",
                "141ea6791312f50abccd8ff2",
                "beee91126de932e9f3443d48",
                "93aaa8994b501b39f561c64a"
            ]
        );
        assert_eq!(
            rows[0],
            json!({"id":"1e9066ef8a53b3ec9df8692a","role":"button","name":"Go","box":[4,87,10,10],
                   "focused":false,"actionable":true,"container":null,"value_len":null,
                   "states":{"enabled":null,"expanded":null,"checked":null,"selected":null}})
        );
        assert_eq!(
            (rows[2]["box"].clone(), rows[2]["value_len"].clone()),
            (json!([15, 108, 9, 5]), json!(4))
        );
        assert_eq!(
            rows[5]["container"],
            json!({"id":"beee91126de932e9f3443d48"})
        );
        assert_eq!(
            (rows[1]["actionable"].clone(), rows[6]["actionable"].clone()),
            (json!(false), json!(true))
        );
        assert_eq!(rows[6]["name"].as_str().unwrap().chars().count(), 120);
        // Sensitive and hidden nodes never become rows.
        let names: Vec<&str> = rows.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert!(
            !names
                .iter()
                .any(|n| ["Pin", "Card", "Hidden", "child"].contains(n))
        );
        // Unstyled text nodes stay rows; the document itself never does.
        assert_eq!(
            (&rows[1]["role"], &rows[1]["name"]),
            (&json!("StaticText"), &json!("Go"))
        );
        assert!(rows.iter().all(|r| r["role"] != "RootWebArea"));

        let text = project(&golden(), (Some("141ea6791312f50abccd8ff2"), None), room).unwrap();
        assert_eq!(text["elements"], out["elements"]);
        assert_eq!(
            text["editable_text"],
            json!({"id":"141ea6791312f50abccd8ff2","text":"a\"b\n","bytes":4,"value_len":4,
                   "length_unit":"unicode_code_points","truncated":false})
        );
        let list = project(&golden(), (None, Some("96bc533f2177f37ea7db215f")), room).unwrap();
        assert_eq!(
            list["text"],
            json!({"container_id":"96bc533f2177f37ea7db215f","text":"One","bytes":3,"truncated":false})
        );
        // Protected text, a bad selector or a non-editable target refuses.
        for (select, refusal) in [
            ((Some("214942673b27425bcdbeafb5"), None), "invalid_selector"),
            ((Some("1e9066ef8a53b3ec9df8692a"), None), "invalid_selector"),
            ((Some("ba5a7986a1558e13cbe517db"), None), "invalid_selector"),
            ((Some("abcd"), None), "invalid_selector"),
            ((None, Some("be93e1882ab4de0359b52d88")), "sensitive_text"),
            ((None, Some("e6a2478ad7474e694d5f06e4")), "invalid_selector"),
        ] {
            assert_eq!(code(project(&golden(), select, room)), refusal);
        }

        // A dropped row is never flagged complete.
        let capped = project(&many(301), (None, None), usize::MAX).unwrap();
        let rows = capped["elements"].as_array().unwrap();
        assert!(capped["truncated"] == true && rows.len() == 300);
        assert_eq!(
            rows.iter().take_while(|r| r["actionable"] == true).count(),
            151
        );
        assert_eq!(
            (rows[151]["box"][3].clone(), rows[151]["box"][1].clone()),
            (json!(20), json!(88))
        );
        let fitted = project(&many(301), (None, None), room).unwrap();
        let rows = fitted["elements"].as_array().unwrap();
        assert!(fitted["truncated"] == true && rows.iter().all(|r| r["actionable"] == true));
        let whole = project(&many(20), (None, None), room).unwrap();
        assert!(whole["truncated"] == false && whole["elements"].as_array().unwrap().len() == 20);
        let tight = project(&many(20), (None, None), 2500).unwrap();
        assert!(tight["truncated"] == true && tight["elements"].as_array().unwrap().len() < 20);
        assert!(serde_json::to_vec(&tight).unwrap().len() <= 2500);

        // Worst-case escaping is cut on a character boundary inside the reply room.
        let mut nodes = golden();
        nodes[6].4 = valued(
            ax("textbox", "Q", &[("editable", json!("plaintext"))]),
            &"\"\u{1}é".repeat(3000),
        );
        let cut = project(&nodes, (Some("141ea6791312f50abccd8ff2"), None), room).unwrap();
        let row = &cut["editable_text"];
        assert!(row["truncated"] == true && row["value_len"] == 9000);
        assert_eq!(row["bytes"], row["text"].as_str().unwrap().len());
        let size = serde_json::to_vec(&cut).unwrap().len();
        assert!(size <= room && size + 8 > room, "{size}");

        // Sibling controls resolve to their enclosing item, never to themselves.
        let button = |x: f64, name| {
            (
                3,
                "BUTTON",
                vec![],
                shown([x, 0.0, 50.0, 20.0]),
                ax("button", name, &[]),
            )
        };
        let mut card = golden()[..3].to_vec();
        card.push((
            2,
            "LI",
            vec![],
            shown([0.0, 0.0, 200.0, 40.0]),
            ax("listitem", "", &[]),
        ));
        card.extend([button(0.0, "Save"), button(60.0, "Drop")]);
        let card = project(&card, (None, None), room).unwrap();
        let item = json!({"id": node_id("4194305", 103)});
        let buttons: Vec<&Value> = card["elements"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["role"] == "button")
            .map(|r| &r["container"])
            .collect();
        assert_eq!(buttons, [&item, &item]);
    }

    #[test]
    fn elements_repeat_identical() {
        let room = crate::ipc::result_room();
        let select = (Some("141ea6791312f50abccd8ff2"), None);
        let first = serde_json::to_vec(&project(&golden(), select, room).unwrap()).unwrap();
        let again = serde_json::to_vec(&project(&golden(), select, room).unwrap()).unwrap();
        assert_eq!(first, again);
        let (tree, dom) = page(&golden());
        let view = metrics(1272.0, 809.0, 1.0);
        let other_frame =
            project_elements(window(), 8, [&tree, &dom, &view], select, room).unwrap();
        assert_ne!(serde_json::to_vec(&other_frame).unwrap(), first);
        let mut moved = window();
        moved["x"] = json!(5);
        let moved = project_elements(moved, 7, [&tree, &dom, &view], select, room).unwrap();
        assert_ne!(serde_json::to_vec(&moved).unwrap(), first);
        let narrower = project_elements(
            window(),
            7,
            [&tree, &dom, &metrics(1270.0, 809.0, 1.0)],
            select,
            room,
        )
        .unwrap();
        assert_ne!(narrower["elements"], json!(first));
        assert_eq!(narrower["elements"][0]["box"], json!([5, 86, 10, 10]));
    }

    #[test]
    fn mu16_only_native_text_inputs_with_list_are_datalist_candidates() {
        let cases = [
            ("INPUT", vec![("type", "text"), ("list", "Cities")], true),
            ("INPUT", vec![("aria-controls", "Cities")], false),
            ("INPUT", vec![("list", "")], false),
            ("TEXTAREA", vec![("list", "Cities")], false),
            ("SELECT", vec![("list", "Cities")], false),
        ];
        let mut nodes = golden()[..3].to_vec();
        for (i, (tag, attrs, _)) in cases.iter().enumerate() {
            nodes.push((
                2,
                tag,
                attrs.clone(),
                shown([0.0, i as f64 * 32.0, 100.0, 32.0]),
                ax("combobox", tag, &[]),
            ));
        }
        let (tree, dom) = page(&nodes);
        let mut fields = HashMap::new();
        element_projection(
            window(),
            7,
            (&tree, &dom, (1272.0, 809.0, 4.0, 87.0)),
            (None, None),
            crate::ipc::result_room(),
            Some(&mut fields),
            None,
        )
        .unwrap();
        for (i, (_, _, expected)) in cases.iter().enumerate() {
            let id = node_id("4194305", 103 + i as i64);
            let (_, has_list_attribute) = fields[&id];
            assert_eq!(has_list_attribute, *expected);
        }
    }

    #[test]
    fn mu16_run_edit_binds_native_datalist_target_ids() {
        let frame_id = "issued-frame";
        let backend = 101;
        let id = node_id(frame_id, backend);
        let datalist_id = format!("datalist-{id}");
        let field = |id: &str, backend, kind| {
            BrowserField::projected(
                BrowserNode {
                    backend,
                    name: "Fixture search".into(),
                    kind,
                    activation: Value::Null,
                },
                [0, 0],
                json!({"id": id}),
            )
        };

        let ordinary = field(&id, backend, BrowserControl::SingleLine);
        let datalist = field(&datalist_id, backend, BrowserControl::SingleLine);
        assert!(ordinary.matches_run_target(frame_id, &id));
        assert!(datalist.matches_run_target(frame_id, &datalist_id));
        assert!(!datalist.matches_run_target("foreign-frame", &datalist_id));
        assert!(
            !field(&datalist_id, backend + 1, BrowserControl::SingleLine)
                .matches_run_target(frame_id, &datalist_id)
        );
        assert!(!ordinary.matches_run_target(frame_id, &datalist_id));
        assert!(!datalist.matches_run_target(frame_id, &id));

        let repeated_prefix = format!("datalist-{datalist_id}");
        assert!(
            !field(&repeated_prefix, backend, BrowserControl::SingleLine)
                .matches_run_target(frame_id, &repeated_prefix)
        );

        for kind in [
            BrowserControl::Field,
            BrowserControl::Select,
            BrowserControl::Activate,
        ] {
            assert!(field(&id, backend, kind).matches_run_target(frame_id, &id));
            assert!(!field(&datalist_id, backend, kind).matches_run_target(frame_id, &datalist_id));
        }
    }

    #[test]
    fn storage_key_regex_and_cap() {
        let room = crate::ipc::result_room();
        let origin = "http://127.0.0.1:8000";
        let items =
            json!({"entries":[["standpoint.fixture.B1","done"],["standpoint.fixture.B2",""]]});
        let read = |key| stored(&items, origin, 3, key, room).unwrap()["value"].clone();
        assert_eq!(read("standpoint.fixture.B1"), "done");
        assert_eq!(read("standpoint.fixture.B2"), "");
        assert_eq!(read("standpoint.fixture.B3"), Value::Null);
        assert!(
            storage_key("standpoint.fixture.B1").is_ok() && storage_key(&"a".repeat(128)).is_ok()
        );
        for key in ["", &"a".repeat(129), "a b", "a/b", "clé", "a:b"] {
            assert_eq!(
                code(storage_key(key).map(|()| Value::Null)),
                "invalid_storage_key"
            );
        }
        let duplicate = json!({"entries":[["k","a"],["k","b"]]});
        assert_eq!(
            code(stored(&duplicate, origin, 3, "k", room)),
            "invalid_cdp_reply"
        );
        assert_eq!(
            code(stored(&json!({"entries":[["k",1]]}), origin, 3, "k", room)),
            "invalid_cdp_reply"
        );
        let large = |n: usize| json!({"entries":[["k","a".repeat(n)]]});
        assert!(stored(&large(TEXT_CAP), origin, 3, "k", usize::MAX).is_ok());
        assert_eq!(
            code(stored(&large(TEXT_CAP + 1), origin, 3, "k", usize::MAX)),
            "storage_value_too_large"
        );
        // An indivisible value refuses when the reply header cannot carry it whole.
        assert_eq!(
            code(stored(&large(TEXT_CAP), origin, 3, "k", room)),
            "storage_value_too_large"
        );
        let escaped = json!({"entries":[["k","\"\u{1}".repeat(1000)]]});
        let exact = serde_json::to_vec(&stored(&escaped, origin, 3, "k", usize::MAX).unwrap())
            .unwrap()
            .len();
        assert_eq!(
            exact,
            8000 + serde_json::to_vec(&json!({"frame_seq":3,"origin":origin,"key":"k","value":""}))
                .unwrap()
                .len()
        );
        assert!(stored(&escaped, origin, 3, "k", exact).is_ok());
        assert_eq!(
            code(stored(&escaped, origin, 3, "k", exact - 1)),
            "storage_value_too_large"
        );
        assert_eq!(room, 16_271);
    }

    #[test]
    fn chrome_offsets_1280x900() {
        let room = crate::ipc::result_room();
        let nodes = |extra: Vec<Node>| [golden()[..4].to_vec(), extra].concat();
        let out = project(&nodes(vec![]), (None, None), room).unwrap();
        assert_eq!(out["elements"][0]["box"], json!([4, 87, 10, 10]));
        // Fractional edges round inward; boxes clipped to nothing yield no target.
        let edges = vec![
            (
                2,
                "A",
                vec![],
                shown([10.5, 20.2, 10.4, 5.9]),
                ax("link", "in", &[]),
            ),
            (
                2,
                "A",
                vec![],
                shown([1272.0, 0.0, 10.0, 10.0]),
                ax("link", "right", &[]),
            ),
            (
                2,
                "A",
                vec![],
                shown([5.0, 5.0, 0.5, 0.5]),
                ax("link", "thin", &[]),
            ),
            (
                2,
                "A",
                vec![],
                shown([-20.0, 0.0, 10.0, 10.0]),
                ax("link", "left", &[]),
            ),
        ];
        let out = project(&nodes(edges), (None, None), room).unwrap();
        let boxes: Vec<&Value> = out["elements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| &r["box"])
            .collect();
        assert_eq!(boxes, [&json!([4, 87, 10, 10]), &json!([15, 108, 9, 5])]);
        let (tree, dom) = page(&nodes(vec![]));
        for view in [
            metrics(1272.0, 809.0, 2.0),
            metrics(1272.0, 900.0, 1.0),
            metrics(1281.0, 809.0, 1.0),
            metrics(0.0, 809.0, 1.0),
        ] {
            assert_eq!(
                code(project_elements(
                    window(),
                    7,
                    [&tree, &dom, &view],
                    (None, None),
                    room
                )),
                "invalid_viewport"
            );
        }

        // DOMSnapshot may omit zero scroll offsets; present ones and styles must be well formed.
        let (tree, mut dom) = page(&nodes(vec![]));
        let view = metrics(1272.0, 809.0, 1.0);
        let at =
            |dom: &Value| project_elements(window(), 7, [&tree, dom, &view], (None, None), room);
        let whole = at(&dom).unwrap();
        let document = dom["documents"][0].as_object_mut().unwrap();
        document.remove("scrollOffsetX");
        document.remove("scrollOffsetY");
        assert_eq!(at(&dom).unwrap(), whole);
        dom["documents"][0]["scrollOffsetY"] = json!("0");
        assert_eq!(code(at(&dom)), "invalid_snapshot");
        dom["documents"][0]["scrollOffsetY"] = json!(0);
        dom["documents"][0]["layout"]["styles"][3] = json!([0, 1]);
        assert_eq!(code(at(&dom)), "invalid_snapshot");
    }

    fn wb1_field(
        backend: i64,
        role: &str,
        name: &str,
        at: [i64; 4],
        focused: bool,
    ) -> BrowserField {
        let kind = if role == "link" {
            BrowserControl::Activate
        } else {
            BrowserControl::SingleLine
        };
        let activation = if role == "link" {
            json!({"kind":"link","url":"https://example.test/article"})
        } else {
            Value::Null
        };
        let node = BrowserNode {
            backend,
            name: name.into(),
            kind,
            activation,
        };
        let row = json!({"id":format!("id-{backend}"),"role":role,"name":name,"box":at,
                         "focused":focused,"container":null,"states":{"expanded":null}});
        BrowserField::projected(node, center_in_view(at, (800.0, 600.0, 0.0, 0.0)), row)
    }

    #[test]
    fn wb1_replaced_field_resolves_by_stable_identity_only() {
        let published = wb1_field(7, "searchbox", "Search", [40, 40, 360, 48], true);
        let exact = [published.clone()];
        let (field, replaced) = current_control(&published, &exact).unwrap();
        assert!(field == &published && !replaced);

        // The page replaced the node and changed a live state: the same role,
        // name, focus and position band resolve to the replacing node.
        let mut next = wb1_field(9, "searchbox", "Search", [40, 42, 360, 48], true);
        next.row["states"]["expanded"] = json!(true);
        let other = wb1_field(10, "link", "Search", [40, 140, 120, 18], false);
        let current = [other.clone(), next.clone()];
        let (field, replaced) = current_control(&published, &current).unwrap();
        assert!(field == &next && replaced);

        // An unrelated attribute change on the same node keeps the node.
        let mut same = published.clone();
        same.row["states"]["expanded"] = json!(true);
        let (field, replaced) = current_control(&published, std::slice::from_ref(&same)).unwrap();
        assert!(field == &same && !replaced);
    }

    #[test]
    fn wb1_different_or_ambiguous_replacement_stays_stale() {
        let published = wb1_field(7, "searchbox", "Search", [40, 40, 360, 48], true);
        let stale = |current: &[BrowserField]| {
            let error = current_control(&published, current).err().expect("stale");
            assert_eq!(error.code, "stale_browser_target");
        };
        stale(&[wb1_field(
            9,
            "searchbox",
            "Other field",
            [40, 40, 360, 48],
            true,
        )]);
        stale(&[wb1_field(9, "textbox", "Search", [40, 40, 360, 48], true)]);
        stale(&[wb1_field(9, "link", "Search", [40, 40, 360, 48], true)]);
        stale(&[wb1_field(
            9,
            "searchbox",
            "Search",
            [40, 40, 360, 48],
            false,
        )]);
        stale(&[wb1_field(
            9,
            "searchbox",
            "Search",
            [40, 140, 360, 48],
            true,
        )]);
        stale(&[
            wb1_field(9, "searchbox", "Search", [40, 40, 360, 48], true),
            wb1_field(11, "searchbox", "Search", [44, 44, 360, 48], true),
        ]);
        stale(&[]);
        // Native selects carry option state and never re-resolve.
        let mut select = published.clone();
        select.node.kind = BrowserControl::Select;
        let mut next = select.clone();
        next.node.backend = 9;
        assert!(current_control(&select, &[next]).is_err());
        // A link resolves only to the same destination.
        let link = wb1_field(3, "link", "Article", [40, 140, 120, 18], false);
        let mut moved = wb1_field(4, "link", "Article", [40, 140, 120, 18], false);
        assert!(
            current_control(&link, std::slice::from_ref(&moved))
                .unwrap()
                .1
        );
        moved.node.activation["url"] = json!("https://example.test/other");
        assert!(current_control(&link, &[moved]).is_err());
    }

    #[test]
    fn wb1_hover_proof_binds_the_hovered_node() {
        let hovered = wb1_field(7, "link", "Article", [40, 140, 120, 18], false);
        let mut changed = hovered.clone();
        changed.row["states"]["expanded"] = json!(false);
        assert!(hovered_control(&hovered, &[changed]));
        let replaced = wb1_field(8, "link", "Article", [40, 140, 120, 18], false);
        assert!(!hovered_control(&hovered, &[replaced]));
        let moved = wb1_field(7, "link", "Article", [40, 150, 120, 18], false);
        assert!(!hovered_control(&hovered, &[moved]));
    }

    #[test]
    fn wb1_focused_field_keeps_its_submit_destination() {
        let submit = |backend, focused, kind: &str, url: &str| {
            let mut field = wb1_field(backend, "searchbox", "Search", [40, 40, 360, 48], focused);
            if focused {
                field.node.activation = json!({"kind":kind,"url":url});
            }
            field
        };
        let search = "https://example.test/search";
        let published = submit(7, true, "form", search);
        let same = submit(9, true, "form", search);
        let (field, replaced) = current_control(&published, std::slice::from_ref(&same)).unwrap();
        assert!(field == &same && replaced);
        // Enter on the replacing field would submit elsewhere.
        let stale = |current: BrowserField| {
            let error = current_control(&published, &[current])
                .err()
                .expect("stale");
            assert_eq!(error.code, "stale_browser_target");
        };
        stale(submit(9, true, "form", "https://example.test/elsewhere"));
        stale(submit(9, true, "link", search));
        // An unfocused field publishes no destination until focus, so the
        // focused node that replaced it on focus keeps its identity.
        let unfocused = submit(7, false, "form", search);
        assert!(unfocused.same_control(&submit(9, true, "form", "https://example.test/elsewhere")));
    }
}

/// A linked tab is never enrolled in OwnedTabs. The existing renderer owns
/// authentication and the operator names one already loaded document.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TabLink {
    port: u16,
    browser_id: String,
    target: String,
    loader: String,
}

pub(crate) struct LinkedTab {
    port: Port,
    document: Document,
    object: String,
    id: String,
}

impl TabLink {
    pub(crate) fn open(self, w: &x11::Witness, id: &str) -> Result<LinkedTab> {
        require(
            self.target.len() == 32 && self.target.bytes().all(|c| c.is_ascii_hexdigit()),
            "foreign_target",
        )?;
        let mut port = Port::socket(
            self.port,
            &self.browser_id,
            w,
            child_deadline(2., Duration::from_secs(2)),
        )?;
        port.bind_target(&self.target, true)?;
        let document = port.root_document(true)?;
        require(
            document.loader == self.loader && document.frame == self.target,
            "foreign_target",
        )?;
        let context = port.call(
            "Page.createIsolatedWorld",
            json!({"frameId":document.frame}),
        )?;
        let world = context["executionContextId"]
            .as_i64()
            .ok_or_else(invalid_cdp_reply)?;
        // Retain a remote object, not a selector which could silently rebind.
        let result = port.call(
            "Runtime.evaluate",
            json!({"contextId":world,
            "expression":"document.querySelector('select[data-standpoint]')"}),
        )?;
        let object = field(&result, "/result/objectId")?.to_owned();
        Ok(LinkedTab {
            port,
            document,
            object,
            id: id.to_owned(),
        })
    }
}

impl LinkedTab {
    pub(crate) fn index(&mut self) -> Result<u32> {
        self.port
            .transport
            .deadline(child_deadline(1., Duration::from_secs(1)));
        require(
            self.port.root_document(true)? == self.document,
            "rotated_document",
        )?;
        self.selection(None)?
            .ok_or_else(|| Fault::refuse("receiver_unavailable"))
    }

    pub(crate) fn select(&mut self, before: u32, after: u32, attempted: &mut bool) -> Result<()> {
        self.port
            .transport
            .deadline(child_deadline(1., Duration::from_secs(1)));
        require(
            self.port.root_document(true)? == self.document,
            "rotated_document",
        )?;
        *attempted = true;
        let Some(index) = self.selection(Some((before, after)))? else {
            // The original isolated world explicitly declined before mutation.
            *attempted = false;
            return Err(Fault::refuse("receiver_unavailable"));
        };
        require(index == after, "receiver_unproved")
    }

    fn selection(&mut self, step: Option<(u32, u32)>) -> Result<Option<u32>> {
        // Validate and mutate in one task on the original node. Never read a
        // value, label, storage item or form field from the page.
        const SELECT: &str = r#"function(id, step) {
            const prompt = /sign[ -]?in|log[ -]?in|captcha|challenge|password|verification code|verify you are human|human verification|not a robot|two[ -]?factor|2fa|one[ -]?time (?:code|passcode|password)|passcode|security check|iniciar sesi[oó]n|contrase[nñ]a|verificaci[oó]n humana|verifica que eres humano/i;
            const valid = () => this.isConnected && this.ownerDocument === document &&
              this.dataset.standpoint === id && !this.matches(':disabled') && !this.multiple &&
              document.querySelectorAll('select').length === 1 && document.hasFocus() &&
              !document.hidden && document.readyState === 'complete' && !!document.body &&
              !document.querySelector('input,textarea,form,iframe,dialog,[role=dialog],[role=alertdialog],[contenteditable],[autocomplete],[data-challenge],[data-captcha]') &&
              !prompt.test(document.title+' '+location.pathname) && !prompt.test(document.body.innerText) &&
              this.checkVisibility({opacityProperty:true,visibilityProperty:true});
            const r = this.getBoundingClientRect();
            if (!valid() || document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)!==this) return false;
            if (step) {
                const [before,after] = step;
                if (this.selectedIndex!==before || !this.options[after] || this.options[after].matches(':disabled')) return false;
                this.selectedIndex = after;
                this.dispatchEvent(new Event('input',{bubbles:true}));
                if (!valid() || this.selectedIndex!==after) return null;
                this.dispatchEvent(new Event('change',{bubbles:true}));
            }
            return valid() ? this.selectedIndex : null;
        }"#;
        let reply = self.port.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": self.object, "functionDeclaration": SELECT,
                "arguments": [{"value": self.id}, {"value": step}], "returnByValue": true
            }),
        )?;
        let value = &reply["result"]["value"];
        if value == false {
            return Ok(None);
        }
        value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| Fault::refuse("receiver_unavailable"))
    }
}
