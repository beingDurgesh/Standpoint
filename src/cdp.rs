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
        unix::{ffi::OsStrExt, fs::DirBuilderExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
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

// No node at a point is a complete answer to a hit test: the target moved away.
fn rejected_code(hit: bool, error: &Value) -> &'static str {
    if hit && error["code"] == -32000 && error["message"] == "No node found at given location" {
        "stale_browser_target"
    } else {
        "foreign_or_failed_reply"
    }
}

fn timed_out(fault: &Fault) -> bool {
    fault.code == "child_deadline" || fault.code == "cdp_read_failed" && fault.detail == "timeout"
}

// Repeatable reads and page setup that every full document sample redoes.
fn resumable(method: &str) -> bool {
    matches!(
        method,
        "Accessibility.getFullAXTree"
            | "Accessibility.getPartialAXTree"
            | "Browser.getWindowForTarget"
            | "DOM.getNodeForLocation"
            | "DOM.resolveNode"
            | "DOMSnapshot.captureSnapshot"
            | "Emulation.setFocusEmulationEnabled"
            | "Page.createIsolatedWorld"
            | "Page.getFrameTree"
            | "Page.getLayoutMetrics"
            | "Page.getNavigationHistory"
            | "Runtime.callFunctionOn"
            | "Runtime.evaluate"
            | "Runtime.releaseObjectGroup"
            | "Target.getBrowserContexts"
            | "Target.getTargetInfo"
            | "Target.getTargets"
    )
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

/// The files of one session's download folder hold at most this much together.
const DOWNLOAD_ROOM: u64 = 2 * 1024 * 1024 * 1024;
/// How long after a click its last request can still be on the way here.
const DOWNLOAD_SLACK: u64 = 50;
/// A small file is there at once. A larger one is reported as started.
const DOWNLOAD_WAIT: Duration = Duration::from_millis(500);
/// How long a closed page can still answer the command that it was reading.
const CLOSED_PAGE_GRACE: Duration = Duration::from_millis(100);
/// The newest downloads that one observation carries.
const DOWNLOAD_ROWS: usize = 8;

/// One download as Chrome's own events tell it.
struct Download {
    guid: String,
    frame: String,
    generation: u64,
    url: String,
    name: String,
    state: &'static str,
    bytes: u64,
    total: u64,
    at: u64,
    path: Option<PathBuf>,
    refused: bool,
    clicked: bool,
}

/// A navigation that a page asked for since the last input. A popup has no
/// frame here. Chrome names it when the tab is born.
struct Ask {
    frame: Option<String>,
    url: String,
    at: u64,
    ended: bool,
}

/// What the page did with the last trusted click, in milliseconds of the epoch.
#[derive(Clone, Default, Deserialize)]
struct Clicked {
    start: u64,
    end: u64,
    /// The link that was clicked, and every link its handlers clicked.
    named: Vec<String>,
    /// Links that the page clicked at another time, and when.
    other: Vec<(String, u64)>,
}

#[derive(Default)]
struct Downloads {
    dir: Option<PathBuf>,
    rows: Vec<Download>,
    /// The rows before the last input, when that input began and on which page.
    before: usize,
    since: u64,
    world: i64,
    generation: u64,
    clicked: Option<Clicked>,
    asks: Vec<Ask>,
    popups: Vec<(String, bool)>,
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |now| now.as_millis() as u64)
}

/// The part of a URL that both the page and the download event carry.
fn bare_url(url: &str) -> &str {
    let url = url.split('#').next().unwrap_or_default();
    url.char_indices()
        .nth(2048)
        .map_or(url, |(end, _)| &url[..end])
}

/// A file name that a page suggests, as one harmless name of the folder.
fn download_name(name: &str) -> String {
    let name: String = name
        .chars()
        .map(|c| match c {
            '/'
            | '\\'
            | '\u{200e}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let name = name.trim_start_matches(['.', ' ']).trim_end();
    let (stem, dot, kind) = match name.rfind('.').filter(|at| name.len() - at <= 16) {
        Some(at) => (&name[..at], ".", &name[at + 1..]),
        None => (name, "", ""),
    };
    let mut end = stem.len().min(180);
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    match &stem[..end] {
        "" => "download".into(),
        stem => format!("{stem}{dot}{kind}"),
    }
}

impl Download {
    fn row(&self) -> Value {
        let mut row = json!({"name":self.name,"state":self.state,"bytes":self.bytes});
        if let Some(path) = &self.path {
            row["path"] = json!(path);
        }
        if self.refused {
            row["reason"] = json!("size_limit");
        }
        row
    }

    /// End a download that leaves no file, not even one that Chrome has completed.
    fn drop_file(&mut self, dir: Option<&Path>) {
        self.state = "canceled";
        let saved = dir.filter(|_| !self.guid.contains('/'));
        let saved = saved.map(|dir| dir.join(&self.guid));
        for file in self.path.take().into_iter().chain(saved) {
            let _ = fs::remove_file(file);
        }
    }

    /// Give a finished file its own name, or the next free number of it. A
    /// file that finds no room beside the bytes already `held` goes.
    fn keep(&mut self, dir: &Path, held: u64) {
        let from = dir.join(&self.guid);
        let file = fs::symlink_metadata(&from).ok();
        let file = file.filter(|file| file.is_file() && !self.guid.contains('/'));
        let whole = file.is_some();
        self.bytes = self.bytes.max(file.map_or(0, |file| file.len()));
        self.refused |= held.saturating_add(self.bytes) > DOWNLOAD_ROOM;
        if self.refused {
            return self.drop_file(Some(dir));
        }
        let (stem, kind) = match self.name.rfind('.').filter(|at| *at > 0) {
            Some(at) => self.name.split_at(at),
            None => (self.name.as_str(), ""),
        };
        let named = (0..1000).filter(|_| whole).find_map(|n| {
            let to = dir.join(match n {
                0 => self.name.clone(),
                n => format!("{stem} ({n}){kind}"),
            });
            // A link never replaces a file that has the name already.
            fs::hard_link(&from, &to).ok().map(|()| to)
        });
        if named.is_some() {
            let _ = fs::remove_file(&from);
        }
        self.path = named.or_else(|| whole.then_some(from));
        if self.path.is_none() {
            self.state = "canceled";
        }
    }
}

impl Downloads {
    fn event(&mut self, event: &str, params: &Value, generation: u64) {
        let text = |key: &str| params[key].as_str().unwrap_or_default().to_owned();
        match event {
            "Browser.downloadWillBegin" => self.rows.push(Download {
                guid: text("guid"),
                frame: text("frameId"),
                generation,
                url: text("url"),
                name: download_name(&text("suggestedFilename")),
                state: "started",
                bytes: 0,
                total: 0,
                at: epoch_ms(),
                path: None,
                refused: false,
                clicked: false,
            }),
            "Browser.downloadProgress" => {
                let held = self.held();
                let Some(row) = self
                    .rows
                    .iter_mut()
                    .rfind(|row| row.state == "started" && params["guid"] == row.guid.as_str())
                else {
                    return;
                };
                let bytes = |key: &str| params[key].as_f64().unwrap_or(0.0) as u64;
                row.bytes = row.bytes.max(bytes("receivedBytes"));
                row.total = bytes("totalBytes");
                match params["state"].as_str() {
                    Some("completed") => {
                        row.state = "finished";
                        match &self.dir {
                            Some(dir) => row.keep(dir, held),
                            None => row.state = "canceled",
                        }
                    }
                    Some("canceled") => row.state = "canceled",
                    _ => {}
                }
            }
            "Target.targetCreated" if params["targetInfo"]["openerId"].is_string() => {
                if let Some(id) = params["targetInfo"]["targetId"].as_str() {
                    self.popups.push((id.to_owned(), false));
                }
            }
            // This tab shows a page of its own.
            "Target.targetInfoChanged" if params["targetInfo"]["url"] != "" => {
                for (id, shown) in &mut self.popups {
                    *shown |= params["targetInfo"]["targetId"] == id.as_str();
                }
            }
            _ => {}
        }
    }

    fn page_event(&mut self, event: &str, params: &Value) {
        let frame = params["frameId"].as_str();
        let ask = |frame: Option<&str>| Ask {
            frame: frame.map(str::to_owned),
            url: params["url"].as_str().unwrap_or_default().to_owned(),
            at: epoch_ms(),
            ended: false,
        };
        match event {
            "Page.frameRequestedNavigation" if self.asks.len() < 64 => self.asks.push(ask(frame)),
            "Page.windowOpen" if self.asks.len() < 64 => self.asks.push(ask(None)),
            "Page.frameStartedLoading" | "Page.frameStoppedLoading" => {
                for ask in self
                    .asks
                    .iter_mut()
                    .filter(|ask| ask.frame.as_deref() == frame)
                {
                    ask.ended = event == "Page.frameStoppedLoading";
                }
            }
            "Page.frameNavigated" => {
                let frame = params["frame"]["id"].as_str();
                self.asks
                    .retain(|ask| ask.frame.is_none() || ask.frame.as_deref() != frame);
            }
            _ => {}
        }
    }

    /// Later downloads are weighed against the input that starts now.
    fn arm(&mut self, doc: &OwnedDocument) {
        (self.before, self.since) = (self.rows.len(), epoch_ms());
        (self.world, self.generation) = (doc.world, doc.root.generation);
        self.clicked = None;
        self.asks.clear();
        self.popups.clear();
    }

    /// The download that the last click caused. The page named its URL while
    /// that click ran, or the navigation that the click asked for ended in it.
    /// A page that also downloads by itself gets no benefit of the clock.
    fn caused(&self, clicked: &Clicked) -> Option<usize> {
        let quiet = !self.rows[..self.before]
            .iter()
            .any(|row| row.generation == self.generation && !row.clicked);
        let during =
            |at: u64| quiet && (clicked.start..=clicked.end + DOWNLOAD_SLACK).contains(&at);
        let named = |url: &str| {
            let named = |name: &String| bare_url(name) == bare_url(url);
            clicked.named.iter().any(named)
        };
        (self.before..self.rows.len()).find(|&index| {
            let row = &self.rows[index];
            // The bytes of such a URL are in the page. Nothing delays them.
            let local = ["blob:", "data:"]
                .iter()
                .any(|scheme| row.url.starts_with(scheme));
            named(&row.url)
                || local
                    && during(row.at)
                    && !clicked
                        .other
                        .iter()
                        .any(|(url, at)| *url == row.url && !during(*at))
                || self.asks.iter().any(|ask| {
                    (named(&ask.url) || during(ask.at))
                        && match &ask.frame {
                            // A redirect gives the file another URL than the one asked for.
                            Some(frame) => {
                                *frame == row.frame
                                    && (ask.ended || bare_url(&ask.url) == bare_url(&row.url))
                            }
                            None => self.popups.iter().any(|(id, _)| *id == row.frame),
                        }
                })
        })
    }

    /// An answer to the last input is still on its way.
    fn awaited(&self, clicked: &Clicked) -> bool {
        self.asks
            .iter()
            .any(|ask| ask.frame.is_some() && !ask.ended)
            || self.popups.iter().any(|(_, shown)| !shown)
            || !clicked.named.is_empty()
    }

    /// The bytes of the finished files.
    fn held(&self) -> u64 {
        let finished = self.rows.iter().filter(|row| row.state == "finished");
        finished.fold(0, |held, row| held.saturating_add(row.bytes))
    }

    /// The first running download that finds no room in the folder.
    fn excess(&self) -> Option<usize> {
        let mut used = self.held();
        self.rows.iter().position(|row| {
            let runs = row.state == "started" && !row.refused;
            if runs {
                used = used.saturating_add(row.bytes.max(row.total));
            }
            runs && used > DOWNLOAD_ROOM
        })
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

    // Callers name a point of the window. Chrome tests a point of the document.
    fn scrolled(self, scroll: [f64; 2]) -> Self {
        let [dx, dy] = scroll.map(|offset| offset.round() as i64);
        match self {
            Self::Hit([x, y]) => Self::Hit([x + dx, y + dy]),
            query => query,
        }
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

// The attachment, document and dialog a read was sent under.
type PageMark = (Option<String>, u64, u64);

struct Port {
    transport: Transport,
    valid: bool,
    // A read that ran out of time, by its first request ID.
    cut: Option<(u64, PageMark)>,
    seq: u64,
    // An input went out and the reply to its last event did not come back.
    unanswered: bool,
    session: Option<String>,
    root_frame: Option<String>,
    generation: u64,
    owned: bool,
    tabs: Option<OwnedTabs>,
    dialog_serial: u64,
    dialog: Option<JavaScriptDialog>,
    downloads: Downloads,
    owned_world: Option<OwnedWorld>,
    world_revision: u64,
    view: PageView,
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

/// Where the page stood at its last reading, in CSS pixels.
#[derive(Default)]
struct PageView {
    /// Read together with the boxes or the view that a hit test relies on.
    scroll: [f64; 2],
    /// Read with every document check.
    live: [f64; 2],
}

impl PageView {
    fn held(&self) -> bool {
        (0..2).all(|i| (self.scroll[i] - self.live[i]).abs() < 0.5)
    }
}

fn page_scroll(status: &Value) -> [f64; 2] {
    [0, 1].map(|i| status["scroll"][i].as_f64().unwrap_or(0.0))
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
            cut: None,
            seq: 0,
            unanswered: false,
            session: None,
            root_frame: None,
            generation: 0,
            owned: false,
            tabs: None,
            dialog_serial: 0,
            dialog: None,
            downloads: Downloads::default(),
            owned_world: None,
            world_revision: 0,
            view: PageView::default(),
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
        let (method, params) = query.scrolled(self.view.scroll).command();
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
        self.unanswered = *attempted && result.is_err();
        result
    }

    fn dispatch_key(&mut self, key: &EditorKey, attempted: &mut bool) -> Result<()> {
        let result = key.events().into_iter().try_for_each(|event| {
            self.input_rpc("Input.dispatchKeyEvent", event, true, attempted)
                .map(drop)
        });
        // The key is down until the reply to its release.
        self.unanswered = *attempted && result.is_err();
        result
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
        let sent = self.seq != before;
        *attempted |= sent;
        self.unanswered = sent && reply.is_err();
        if sent && self.cut.take().is_some() {
            // Input without its reply stays uncertain.
            self.valid = false;
        }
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
                    (_, "rejected") => "ack_rejected",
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
            self.resync()?;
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

    fn page_mark(&self) -> PageMark {
        (self.session.clone(), self.generation, self.dialog_serial)
    }

    // Requests that were fully written owe only their replies. Keep the pipe,
    // but drop the world so the next sample proves the whole document again.
    fn cut_read(
        &mut self,
        fault: &Fault,
        first: u64,
        page: PageMark,
        pending: impl Iterator<Item = (u64, Option<String>)>,
    ) {
        if self.owned
            && timed_out(fault)
            && matches!(self.transport, Transport::Pipe { .. })
            && self.interrupted.len() < 240
        {
            self.interrupted.extend(pending);
            self.cut = Some((first, page));
            self.clear_owned_world();
            self.valid = true;
        }
    }

    // Discard exactly the replies of a cut read before sending anything else.
    // The page it was sent under must still be the attached one.
    fn resync(&mut self) -> Result<()> {
        require(self.valid, "attachment_lost")?;
        let Some((first, page)) = self.cut.clone() else {
            return Ok(());
        };
        self.transport.live()?;
        self.valid = false;
        let drained = (|| {
            let mut count = 0;
            loop {
                require(self.page_mark() == page, "rotated_document")?;
                if self.interrupted.keys().all(|id| *id < first) {
                    return Ok(());
                }
                require(count < 256, "cdp_event_limit")?;
                let Message::Text(message) = self.transport.receive(self.owned)? else {
                    return Err(Fault::refuse("unexpected_cdp_frame"));
                };
                let reply: Value = serde_json::from_str(&message)?;
                let interrupted = self.consume_interrupted(&reply)?;
                count += u32::from(!matches!(interrupted, Some(InterruptedReply::Gpu)));
                if reply.get("id").is_none() {
                    self.receive_event(field(&reply, "/method")?, &reply)?;
                } else {
                    require(interrupted.is_some(), "foreign_or_failed_reply")?;
                }
            }
        })();
        // A slow renderer can still answer a later attempt.
        self.valid = drained.as_ref().map_or_else(timed_out, |()| true);
        drained.map_err(|_| Fault::refuse("attachment_lost"))?;
        self.cut = None;
        Ok(())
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
            if self.owned {
                self.downloads.event(event, &res["params"], self.generation);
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
            self.downloads.page_event(event, &res["params"]);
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
            && (res.get("sessionId").map(Value::as_str) == interrupted.as_deref().map(Some)
                || interrupted.is_some() && lost_session(res))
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
        self.resync()?;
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
        let reads = reads.map(|read| read.scrolled(self.view.scroll));
        let probe = self.reserve_gpu_probe();
        let first = self.seq + 1;
        let records =
            std::array::from_fn::<_, N, _>(|i| reads[i].record(&session, first + i as u64));
        let page = self.page_mark();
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
            reads.map(|read| matches!(read, ReadQuery::Hit(_))),
            Some(page),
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
        hits: [bool; N],
        read: Option<PageMark>,
        trace_fault: impl Fn(Fault, bool) -> Fault,
        #[cfg(test)] trace_start: Option<usize>,
    ) -> Result<[Value; N]> {
        let first = self.seq - N as u64 + 1;
        let mut results = [const { Value::Null }; N];
        let mut remaining = N;
        let mut failure = None;
        let mut count = 0;
        while count < 256 {
            let message = self.transport.receive(self.owned).map_err(|fault| {
                if let Some(page) = read.clone() {
                    let pending = (0..N)
                        .filter(|&i| results[i].is_null())
                        .map(|i| (first + i as u64, page_bound[i].then(|| session.to_owned())));
                    self.cut_read(&fault, first, page, pending);
                }
                trace_fault(fault, false)
            })?;
            let Message::Text(message) = message else {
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
                } else if matches!(failure, None | Some("stale_browser_target")) {
                    // A real failure outranks a hit test that found nothing.
                    failure = Some(rejected_code(hits[index], &reply["error"]));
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
        self.resync()?;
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
        let page = self.page_mark();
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
        let mut grace = None;
        while count < 256 {
            let message = match grace {
                Some(until) => self.transport.receive_idle(until, self.owned)?,
                None => Some(self.transport.receive(self.owned).inspect_err(|fault| {
                    if resumable(method) && (session.is_none() || session == page.0.as_deref()) {
                        let pending = (self.seq, session.map(str::to_owned));
                        self.cut_read(fault, self.seq, page.clone(), std::iter::once(pending));
                    }
                })?),
            };
            let Some(message) = message else {
                require(self.interrupted.len() < 256, "cdp_event_limit")?;
                self.interrupted
                    .insert(self.seq, session.map(str::to_owned));
                self.valid = true;
                return Err(Fault::refuse("stale_target"));
            };
            let s = match message {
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
                        // Only a dialog still needs its ACK.
                        grace = handling
                            .is_none()
                            .then(|| self.transport.end().min(Instant::now() + CLOSED_PAGE_GRACE));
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
            let lost = detached && lost_session(&res);
            require(
                res["id"] == self.seq
                    && (lost || res.get("sessionId").map(Value::as_str) == session.map(Some)),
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
                let code = rejected_code(method == "DOM.getNodeForLocation", error);
                return Err(if unexposed {
                    Fault::refuse("command_line_unavailable")
                } else if self.click_trace {
                    transport_fault(code, "rejected")
                } else {
                    Fault::refuse(code)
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

/// Chrome answers a command for a closed page without naming the page.
fn lost_session(reply: &Value) -> bool {
    reply.get("sessionId").is_none()
        && reply["error"] == json!({"code":-32001,"message":"Session with given id not found."})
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
    url: location.href,
    scroll: [scrollX, scrollY]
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
    /// The host of a `contenteditable` region. Its text lives in child nodes.
    Rich,
    Select,
    Slider,
    Activate,
    /// Any of the above while the page disables it. Reported, never operated.
    Disabled,
}

/// A field holds at most this many UTF-16 units before and after an insertion.
const FIELD_UNITS: usize = 64 * 1024;
/// One insertion RPC. A longer text is sent in pieces, each read back in full
/// before the next one leaves.
const CHUNK_UNITS: usize = 4096;
/// Chrome's time for a line break grows with the lines already in the editor.
/// This many still fit one reply.
const CHUNK_BREAKS: usize = 64;
/// How long an inserted text must stay as it was sent.
const STEADY_TEXT: Duration = Duration::from_millis(150);
/// The public key receipt carries selection offsets up to this one.
const KEY_OFFSETS: usize = 8192;
/// Nodes that a page may put in place of one control during a single action.
const REDRAWS: usize = 4;

fn valid_field_text(text: &str, multiline: bool) -> bool {
    !text.is_empty()
        && text.encode_utf16().count() <= FIELD_UNITS
        && text
            .chars()
            .all(|c| !c.is_control() || multiline && c == '\n')
}

/// Cut a text into bounded pieces. A cut inside a word keeps white space and
/// line breaks away from the ends, where an editor would rewrite them. Without
/// such a place, any boundary that splits no combined character will do.
fn chunks(text: &str) -> Vec<&str> {
    let mut rest = text;
    let mut pieces = Vec::new();
    loop {
        let (mut units, mut breaks, mut previous) = (0, 0, None);
        let (mut word, mut any, mut full) = (None, None, None);
        for (at, c) in rest.char_indices() {
            if let Some(before) = previous {
                // U+200D joins emoji. Marks and selectors extend the last character.
                let joined = matches!(before, '\u{200d}')
                    || matches!(c, '\u{200d}' | '\u{300}'..='\u{36f}' | '\u{1ab0}'..='\u{1aff}'
                        | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}' | '\u{fe00}'..='\u{fe0f}'
                        | '\u{fe20}'..='\u{fe2f}' | '\u{1f3fb}'..='\u{1f3ff}');
                if !joined {
                    any = Some(at);
                    if char::is_alphanumeric(before) && c.is_alphanumeric() {
                        word = Some(at);
                    }
                }
            }
            breaks += usize::from(c == '\n');
            if units + c.len_utf16() > CHUNK_UNITS || breaks > CHUNK_BREAKS {
                full = Some(at);
                break;
            }
            units += c.len_utf16();
            previous = Some(c);
        }
        let Some(full) = full else {
            pieces.push(rest);
            return pieces;
        };
        let (piece, tail) = rest.split_at(word.or(any).unwrap_or(full));
        pieces.push(piece);
        rest = tail;
    }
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
        let enabled = node.kind != BrowserControl::Disabled;
        let mut field = Self { node, point, row };
        field.row["enabled"] = json!(enabled);
        field.row["editable"] = json!(field.editable());
        field
    }

    pub(crate) fn editable(&self) -> bool {
        matches!(
            self.node.kind,
            BrowserControl::Field
                | BrowserControl::SingleLine
                | BrowserControl::Rich
                | BrowserControl::Select
                | BrowserControl::Slider
        )
    }

    pub(crate) fn text_receiver(&self) -> Option<&'static str> {
        match self.node.kind {
            BrowserControl::SingleLine => Some("single_line"),
            BrowserControl::Field | BrowserControl::Rich => Some("multiline"),
            _ => None,
        }
    }

    fn multiline(&self) -> bool {
        self.text_receiver() == Some("multiline")
    }

    pub(crate) fn edit_key(&self, keysym: &str) -> bool {
        self.text_receiver().is_some()
            && (browser_edit_key(keysym)
                || self.multiline()
                    && (keysym.eq_ignore_ascii_case("enter")
                        || keysym.eq_ignore_ascii_case("return")))
    }

    fn refuse_inert(&self) -> Result<()> {
        require(
            self.node.kind != BrowserControl::Disabled,
            "unsupported_capability",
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

    fn datalist(&self) -> bool {
        self.row["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("datalist-"))
    }

    /// A link or form activation, the only one a run proves as a document change.
    pub(crate) fn navigates(&self) -> bool {
        matches!(self.node.activation["kind"].as_str(), Some("link" | "form"))
    }

    pub(crate) fn handles_submit(&self) -> bool {
        self.navigates() && self.node.activation["nativeSelect"] == true
    }

    pub(crate) fn script_activation(&self) -> bool {
        self.node.activation["kind"] == "script"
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

    /// A shared edge has no area, so it does not count.
    fn overlaps(&self, (x, y, w, h): (u16, u16, u16, u16)) -> bool {
        let [left, top, right, bottom] = self.bounds();
        let [x, y, w, h] = [x, y, w, h].map(i64::from);
        left < x + w && right > x && top < y + h && bottom > y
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
            && self.datalist() == other.datalist()
            && !self.node.name.trim().is_empty()
            && self.node.name == other.node.name
            && self.row["role"] == other.row["role"]
            && self.row["name"] == other.row["name"]
            && self.row["container"].is_null() == other.row["container"].is_null()
            && activation(self) == activation(other)
            && band(l, r, ol, or)
            && band(t, b, ot, ob)
    }

    /// Another node that now draws this control: same identity, box and focus.
    fn drawn_as(&self, other: &Self) -> bool {
        self.point == other.point
            && self.row["box"] == other.row["box"]
            && self.row["focused"] == other.row["focused"]
            && self.same_control(other)
    }

    /// A script control without a native activation. Its own state is its proof.
    fn scripted(&self) -> bool {
        self.node.kind == BrowserControl::Activate && self.node.activation["aria"] == true
    }

    fn publishes_state(&self) -> bool {
        self.scripted()
            || ["expanded", "checked", "selected"]
                .iter()
                .any(|state| self.row["states"][state].is_boolean())
    }

    /// The same node at the same point, re-rendered in place.
    fn same_target(&self, other: &Self) -> bool {
        self.node.backend == other.node.backend && self.drawn_as(other)
    }
}

/// The controls of one publication and the nodes that draw them now. A page
/// can redraw a control without any visible change. The published control then
/// keeps its identity, and `redrawn` leads to the node that must be proved
/// again before each input.
struct Published {
    frame: String,
    sequence: u64,
    document: OwnedDocument,
    fields: Vec<BrowserField>,
    redrawn: HashMap<i64, i64>,
    untold: Untold,
}

impl Published {
    fn rebind(&mut self, mut current: Vec<BrowserField>) -> Vec<BrowserField> {
        self.redrawn.clear();
        let live: HashSet<i64> = current.iter().map(BrowserField::backend).collect();
        let known: HashSet<i64> = self.fields.iter().map(BrowserField::backend).collect();
        let (gone, fresh): (Vec<_>, Vec<_>) = (
            self.fields
                .iter()
                .filter(|old| !live.contains(&old.backend()))
                .collect(),
            (0..current.len())
                .filter(|&i| !known.contains(&current[i].backend()))
                .collect(),
        );
        for old in &gone {
            let mut matches = fresh.iter().filter(|&&i| old.drawn_as(&current[i]));
            let (Some(&i), None) = (matches.next(), matches.next()) else {
                continue;
            };
            if gone.iter().filter(|old| old.drawn_as(&current[i])).count() != 1 {
                continue;
            }
            let field = &mut current[i];
            self.redrawn.insert(old.backend(), field.node.backend);
            field.node.backend = old.node.backend;
            field.row["id"] = old.row["id"].clone();
            field.row["container"] = old.row["container"].clone();
        }
        current
    }
}

/// Resolve a published control in a fresh projection of the same document.
/// The issued node wins if it still has the same identity and focus. A
/// replacement must have that focus and be the only control with that identity.
pub(crate) fn current_control<'a>(
    published: &BrowserField,
    current: impl IntoIterator<Item = &'a BrowserField, IntoIter: Clone>,
) -> Result<(&'a BrowserField, bool)> {
    let current = current.into_iter();
    if let Some(same_node) = current.clone().find(|field| {
        *field == published
            || field.backend() == published.backend()
                && field.row["focused"] == published.row["focused"]
                && published.same_control(field)
    }) {
        return Ok((same_node, false));
    }
    let mut matches = current.filter(|field| published.same_control(field));
    match (matches.next(), matches.next()) {
        (Some(field), None) if field.row["focused"] == published.row["focused"] => {
            Ok((field, true))
        }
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
    suggestion: Option<x11::SurfaceRect>,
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
    x11::browser_tooltips(x, w, suggestion, |_, _| {})
}

fn safe_activation(activation: &Value) -> bool {
    match activation["kind"].as_str() {
        Some("script") => true,
        Some("link" | "form") => activation["url"].as_str().is_some_and(|url| {
            url != "about:blank" && browser_url(url).is_ok()
                || activation["download"] == true
                    && (url.starts_with("blob:") || url.starts_with("data:"))
        }),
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

#[derive(Deserialize)]
struct InsertSample {
    field: Option<FieldValue>,
    blocked: bool,
}

enum Insertion {
    Proved {
        value: FieldValue,
        pieces: usize,
        reresolved: bool,
    },
    /// Delivery is known, the requested text is not. The rest was never sent.
    Stopped(Value),
}

fn stop_reason(now: Option<&FieldValue>, exact: bool) -> &'static str {
    match now {
        None => "browser_editor_replaced",
        Some(_) if !exact => "browser_text_rewritten",
        Some(now) if now.focused => "browser_caret_moved",
        Some(_) => "browser_focus_moved",
    }
}

/// What the editor holds against what the insertion asked for.
fn insertion_stop(
    reason: &str,
    (wanted, caret): (&str, usize),
    actual: Option<&FieldValue>,
    (inserted, bytes): (usize, usize),
) -> Value {
    let mut stop = json!({"kind":"unproved","reason":reason,"text_bytes":bytes,
        "proved_text_bytes":inserted,"wanted_sha256":crate::frame::digest(wanted.as_bytes()),
        "wanted_units":wanted.encode_utf16().count(),"wanted_caret":caret});
    let Some(actual) = actual else {
        return stop;
    };
    stop["actual_sha256"] = json!(crate::frame::digest(actual.value.as_bytes()));
    stop["actual_units"] = json!(actual.value.encode_utf16().count());
    stop["actual_caret"] = json!([actual.start, actual.end]);
    stop["focused"] = json!(actual.focused);
    let same = wanted
        .char_indices()
        .zip(actual.value.chars())
        .find(|((_, a), b)| a != b)
        .map_or(wanted.len().min(actual.value.len()), |((at, _), _)| at);
    if wanted != actual.value {
        let excerpt = |text: &str| text[same..].chars().take(48).collect::<String>();
        stop["difference"] = json!({"at_unit":wanted[..same].encode_utf16().count(),
            "wanted":excerpt(wanted),"actual":excerpt(&actual.value)});
    }
    stop
}

#[derive(Clone, Deserialize)]
struct SliderState {
    native: bool,
    focused: bool,
    value: f64,
    min: Option<f64>,
    max: Option<f64>,
    blocked: bool,
}

fn slider_number(text: &str) -> Option<f64> {
    (text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-')))
    .then(|| text.parse::<f64>().ok())
    .flatten()
    .filter(|value| value.is_finite())
}

/// Pages write steps such as 0.1 with the usual rounding noise.
fn same_number(a: f64, b: f64) -> bool {
    (a - b).abs() <= 1e-9 * a.abs().max(b.abs()).max(1.0)
}

fn slider_effect(now: &SliderState, wanted: f64, keys: usize) -> Value {
    if !same_number(now.value, wanted) {
        return json!({"kind":"unproved","reason":"browser_slider_value_changed",
                      "value":now.value,"wanted":wanted,"keys":keys});
    }
    let value = now.value.to_string();
    json!({"kind":"field_value","sha256":crate::frame::digest(value.as_bytes()),"keys":keys})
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

// Page-side helpers of the field, inventory and pointer reads. They run in the
// isolated world, where the page cannot replace them. A control can sit in an
// open shadow root, take slotted children, or be drawn again as another node.
macro_rules! composed {
    () => {
        r#"
    const up = node => node.assignedSlot || node.parentElement ||
        (node.getRootNode() instanceof ShadowRoot ? node.getRootNode().host : null);
    const at = (root, x, y) => {
        let hit = root.elementFromPoint?.(x, y) ?? null;
        for (let depth = 0; depth < 64 && hit?.shadowRoot; depth++) {
            const inner = hit.shadowRoot.elementFromPoint(x, y);
            if (!inner || inner === hit) break;
            hit = inner;
        }
        return hit;
    };
    // The hit of a text slotted into a control is the host, outside the control.
    const slotted = (node, hit, x, y) => node.getRootNode() instanceof ShadowRoot &&
        [...node.querySelectorAll("slot")].some(slot => slot.assignedNodes({flatten:true}).some(text => {
            if (text.nodeType !== 3 || text.parentNode !== hit) return false;
            const range = document.createRange();
            range.selectNodeContents(text);
            return [...range.getClientRects()].some(r => x >= r.left && x < r.right && y >= r.top && y < r.bottom);
        }));
    const hits = (node, x, y) => {
        const hit = node.isConnected ? at(node.getRootNode(), x, y) : null;
        for (let n = hit; n; n = up(n)) if (n === node) return true;
        return !!hit && slotted(node, hit, x, y);
    };
    const holdsFocus = node => {
        for (let root; ; node = root.host) {
            root = node.getRootNode();
            if (root.activeElement !== node) return false;
            if (!(root instanceof ShadowRoot)) return root === document;
        }
    };
    const shown = node => node.isConnected && node.getClientRects().length > 0 &&
        node.checkVisibility({opacityProperty:true, visibilityProperty:true});
    const drawing = (node, label) => {
        const {x, y, width, height} = node.getBoundingClientRect();
        return JSON.stringify([node.localName, node.getAttribute("role"), node.getAttribute("type"),
            label && node.getAttribute("aria-label"), x, y, width, height]);
    };
    const heir = (x, y, wanted, label) => {
        for (let n = at(document, x, y); n; n = up(n)) if (drawing(n, label) === wanted) return n;
        return null;
    };
"#
    };
}

// One text model for native fields and `contenteditable` hosts. Each block
// starts a line, `<br>` ends one, and a filler that only props a line open has
// no character. The caret uses the same UTF-16 offsets as the text.
macro_rules! field_text {
    () => {
        r#"
    const LIMIT = 65536;
    // `seek` also finds the innermost place of one offset, as [node, offset].
    const richText = (host, seek = null) => {
        const root = host.getRootNode(), focused = holdsFocus(host);
        let ends = [];
        let backward = false;
        if (focused) {
            const selection = (root.getSelection ? root : document).getSelection();
            if (!selection?.rangeCount) return null;
            let range = selection.getRangeAt(0);
            if (!host.contains(range.startContainer) && selection.getComposedRanges)
                range = selection.getComposedRanges({shadowRoots:root === document ? [] : [root]})[0];
            if (!host.contains(range?.startContainer) || !host.contains(range.endContainer)) return null;
            ends = [[range.startContainer, range.startOffset], [range.endContainer, range.endOffset]];
            backward = selection.direction === "backward";
        }
        const literal = ({whiteSpace, whiteSpaceCollapse}) =>
            /^(preserve|break)/.test(whiteSpaceCollapse || "") || /^(pre|break)/.test(whiteSpace);
        const points = [];
        // line: 0 at its start, 1 with content, 2 closed by the end of a block.
        let out = "", line = 0, held = null, place = null;
        const mark = found => { if (held) held.marks.push(found); else found(out.length); };
        const settle = keep => {
            if (!held) return;
            if (keep) out += held.text;
            for (const found of held.marks) found(out.length);
            held = null;
        };
        const begin = () => { settle(true); if (line === 2) out += "\n"; line = 1; };
        const marks = (node, offset) => {
            ends.forEach(([n, o], k) => { if (n === node && o === offset) mark(at => { points[k] = at; }); });
            if (seek === null || out.length + 2 < seek) return;
            mark(at => {
                if (at === seek && (node.nodeType === 3 || place?.[0].nodeType !== 3)) place = [node, offset];
            });
        };
        const text = (node, exact) => {
            const data = node.data;
            if (/^[\u200b\u2060\ufeff]*$/.test(data)) {
                ends.forEach(([n], k) => { if (n === node) mark(at => { points[k] = at; }); });
                return;
            }
            const own = seek !== null || ends.some(([n]) => n === node);
            for (let i = 0; i < data.length; i++) {
                const c = data[i], space = !exact && /[ \t\n\r\f]/.test(c);
                if (!space) begin();
                if (own) marks(node, i);
                if (space) {
                    if (line === 1 && !held) held = {text:" ", marks:[]};
                } else if (exact && c === "\n") {
                    held = {text:"\n", marks:[]};
                } else {
                    out += c;
                }
            }
            if (own) marks(node, data.length);
        };
        const walk = (node, exact) => {
            let i = 0;
            for (const child of node.childNodes) {
                marks(node, i++);
                if (child.nodeType === 3) { text(child, exact); continue; }
                if (child.nodeType !== 1) continue;
                const style = getComputedStyle(child);
                if (child.localName === "br") {
                    begin();
                    held = {text:"\n", marks:[]};
                } else if (style.display !== "none") {
                    const block = !/^(inline|contents|ruby)/.test(style.display);
                    if (block) {
                        settle(false);
                        if (line) out += "\n";
                        line = 0;
                    }
                    walk(child, literal(style));
                    if (block) {
                        settle(false);
                        if (line === 1) line = 2;
                    }
                }
                if (out.length > LIMIT) return;
            }
            marks(node, i);
        };
        walk(host, literal(getComputedStyle(host)));
        settle(false);
        if (out.length > LIMIT || focused && (points[0] === undefined || points[1] === undefined)) return null;
        if (seek !== null) return place;
        return {focused, value:out, start:points[0] ?? 0, end:points[1] ?? 0, backward};
    };
    const fieldText = node => {
        const rich = node.isContentEditable && !node.parentElement?.isContentEditable;
        if (!node.isConnected || node.ownerDocument !== document || !document.hasFocus() ||
            node.matches(":disabled") || node.readOnly ||
            node.getAttribute("aria-disabled") === "true" || node.getAttribute("aria-readonly") === "true" ||
            !(rich || node.localName === "textarea" ||
              node.localName === "input" && /^(text|search|tel|url)$/.test(node.type)) ||
            !rich && node.value.length > LIMIT) return null;
        for (let n = node; n; n = up(n)) {
            const hints = ["name", "id", "aria-label"].map(k => n.getAttribute(k) || "")
                .join("").toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
            const tokens = (n.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
            if ((n.getAttribute("type") || "").toLowerCase() === "password" ||
                /password|creditcard|cardnumber|ccnumber|onetimecode|otp|cvv|cvc/.test(hints) ||
                tokens.some(t => /^(?:one-time-code|current-password|new-password)$/.test(t) ||
                                 t.startsWith("cc-"))) return null;
        }
        if (rich) return richText(node);
        return {focused:holdsFocus(node), value:node.value,
                start:node.selectionStart, end:node.selectionEnd,
                backward:node.selectionDirection === "backward"};
    };
"#
    };
}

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
    #[cfg(test)]
    #[allow(dead_code, reason = "The Lab overlay exercises the tooltip-only path")]
    fn wait_for_tooltips(
        &mut self,
        x: &x11::X,
        w: &x11::Witness,
        bounds: x11::SurfaceRect,
        window: Option<&StepWindow<'_>>,
        clear: impl Fn(&[x11::SurfaceRect]) -> Result<Vec<u8>>,
        prepare: impl FnOnce(&mut Self) -> Result<Vec<[i64; 2]>>,
    ) -> Result<TypingSurface> {
        self.wait_for_tooltips_with_suggestion((x, w), bounds, None, window, clear, prepare)
    }

    fn wait_for_tooltips_with_suggestion(
        &mut self,
        (x, w): (&x11::X, &x11::Witness),
        bounds @ [left, top, right, bottom]: x11::SurfaceRect,
        suggestion: Option<x11::SurfaceRect>,
        window: Option<&StepWindow<'_>>,
        clear: impl Fn(&[x11::SurfaceRect]) -> Result<Vec<u8>>,
        prepare: impl FnOnce(&mut Self) -> Result<Vec<[i64; 2]>>,
    ) -> Result<TypingSurface> {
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
                    x11::browser_tooltips(x, w, suggestion, |id, [l, t, r, b]| {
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
    fn guard_edit(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        pixels: bool,
        _suggestion: Option<x11::SurfaceRect>,
    ) -> Result<Vec<u8>> {
        self.guard(field, input, false, pixels)
    }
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
        guard_owned(self, field, input, clipboard, pixels, None, None)
    }

    fn guard_edit(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        pixels: bool,
        suggestion: Option<x11::SurfaceRect>,
    ) -> Result<Vec<u8>> {
        guard_owned(self, field, input, false, pixels, None, suggestion)
    }

    fn guard_click(
        self,
        field: &BrowserField,
        input: &BrowserInput,
        feedback: &mut ClickFeedback,
    ) -> Result<()> {
        guard_owned(self, field, input, false, false, Some(feedback), None).map(drop)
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
        let suggestion = port.field_suggestion(doc, field, before)?;
        let parked = match port.wait_for_tooltips_with_suggestion(
            (x, w),
            field.bounds(),
            suggestion,
            window,
            |popups| {
                if pixels {
                    FeedbackRegion::for_field(field, w, false)?.capture(x, w, popups, suggestion)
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
        let bytes = guard_owned(self, field, input, false, pixels, None, suggestion)
            .map_err(popup_fault)?;
        require(
            Instant::now() + INSERT_ROOM <= end,
            "browser_tooltip_overlap",
        )?;
        Ok((bytes, parked))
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
    suggestion: Option<x11::SurfaceRect>,
) -> Result<Vec<u8>> {
    let (_, x, w) = surface;
    x11::grabbed(x, || {
        let popups = x11::browser_surface(x, w)?;
        if clipboard {
            require(popups.is_empty(), "unproved_browser_popup")?;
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
        let typing = matches!(input, BrowserInput::Type { .. });
        if pixels {
            return FeedbackRegion::for_field(field, w, click)?.capture(x, w, &popups, suggestion);
        }
        if typing || field.text_receiver().is_some() && matches!(input, BrowserInput::Key { .. }) {
            check_browser_text_surface(x, w, &popups, &[field.bounds()], suggestion)?;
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
        // The wait for a cut read's replies is part of this edit's time.
        let end = deadline.min(port.transport.end());
        port.transport.deadline(end);
        port.resync()?;
        port.require_clear_dialog()?;
        require(
            port.owned && matches!(port.transport, Transport::Pipe { .. }),
            "owned_browser_required",
        )?;
        let session = port
            .session
            .clone()
            .ok_or_else(|| Fault::refuse("stale_target"))?;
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
            [false; N],
            None,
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
    // The caller asked for this click without proof. No route is waited for.
    requested: bool,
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
            requested: false,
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

    fn key(&mut self, port: &mut Port, key: &EditorKey) -> Result<()> {
        if let Some(window) = &mut self.window {
            crate::authority::timed("dispatch_input", || {
                window.dispatch(
                    Input::Browser,
                    EditTransport {
                        port,
                        attempted: self.attempted,
                        method: "Input.dispatchKeyEvent",
                        params: key.events(),
                    },
                )
            })??;
        } else {
            port.dispatch_key(key, self.attempted)?;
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

    fn capture(
        self,
        x: &x11::X,
        w: &x11::Witness,
        popups: &[x11::SurfaceRect],
        suggestion: Option<x11::SurfaceRect>,
    ) -> Result<Vec<u8>> {
        let Self(l, t, width, height) = self;
        check_browser_text_surface(
            x,
            w,
            popups,
            &[[l.into(), t.into(), (l + width).into(), (t + height).into()]],
            suggestion,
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
    /// The field, its value before, the wanted value and caret, and the value
    /// that an editor held when it proved them.
    Text(
        BrowserField,
        FieldValue,
        String,
        usize,
        std::cell::RefCell<Option<String>>,
    ),
    Navigation,
    Key(BrowserField, FieldValue, KeyReadback),
    Selection(BrowserField, FieldValue),
    /// A script control that publishes a state of its own. The page keeps the
    /// witness of its trusted click until it is read or its time ends.
    Control {
        proved: std::cell::Cell<bool>,
        until: std::cell::Cell<Option<Instant>>,
        run_state: bool,
    },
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
            BrowserRasterEffect::Text(_, _, value, _, held) => Some(crate::frame::digest(
                held.borrow().as_ref().unwrap_or(value).as_bytes(),
            )),
            _ => None,
        }
    }

    pub(crate) fn reports_semantic(&self) -> bool {
        match &self.effect {
            BrowserRasterEffect::Menu { exposed, .. } => exposed.get(),
            // Its pixels carry the public effect. The state only binds them.
            BrowserRasterEffect::Control { .. } => false,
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

    fn events(&self) -> [Value; 2] {
        let enter = self.key == "Enter";
        [if enter { "keyDown" } else { "rawKeyDown" }, "keyUp"].map(|kind| {
            let mut event = json!({"type":kind,"key":self.key,"code":self.code,
                                  "windowsVirtualKeyCode":self.virtual_key,"modifiers":self.modifiers});
            if enter && kind == "keyDown" {
                event["text"] = json!("\r");
                event["unmodifiedText"] = json!("\r");
            }
            event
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

pub(crate) fn browser_edit_key(keysym: &str) -> bool {
    matches!(
        crate::action::chord(keysym)
            .map(|(_, name)| name)
            .unwrap_or_default()
            .as_str(),
        "ctrl+a"
            | "ctrl+shift+home"
            | "left"
            | "right"
            | "home"
            | "end"
            | "backspace"
            | "delete"
            | "ctrl+z"
            | "ctrl+y"
    )
}

/// Whether the focus is in an editor that the page marks as read-only or
/// disabled. Chrome still edits such a `contenteditable`. It is no field of the
/// view, and strokes that need no field must not write into it either.
const CLOSED_EDITOR: &str = r#"(() => {
    let node = document.activeElement;
    while (node?.shadowRoot?.activeElement) node = node.shadowRoot.activeElement;
    if (!node?.isContentEditable) return false;
    while (node.parentElement?.isContentEditable) node = node.parentElement;
    return ["aria-readonly", "aria-disabled"].some(name => node.getAttribute(name) === "true");
})()"#;

/// X keys that change the text of a focused editor.
fn writes_text(keys: &[u32]) -> bool {
    let Some((key, modifiers)) = keys.split_last() else {
        return false;
    };
    match key {
        // BackSpace, Return, keypad Enter and Delete.
        0xff08 | 0xff0d | 0xff8d | 0xffff => true,
        _ if modifiers.contains(&0xffe9) || modifiers.contains(&0xffeb) => false,
        // Ctrl with b, i, u, v, x, y or z.
        _ if modifiers.contains(&0xffe3) => {
            matches!(key, 0x62 | 0x69 | 0x75 | 0x76 | 0x78..=0x7a)
        }
        // Printable characters and the keypad.
        _ => matches!(key, 0x20..=0x7e | 0xffaa..=0xffb9 | 0xffbd),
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

    /// The text of an insertion, up to `caret`, is exactly in place. Around it
    /// Chrome may swap a space and U+00A0, its form of a space that would
    /// otherwise collapse at the edge of a run.
    fn took(&self, before: &FieldValue, wanted: &str, caret: usize) -> bool {
        let (mut now, mut unit) = (self.value.chars(), 0);
        wanted.chars().all(|want| {
            let inserted = (before.start..caret).contains(&unit);
            unit += want.len_utf16();
            now.next().is_some_and(|c| {
                c == want || !inserted && matches!((c, want), (' ', '\u{a0}') | ('\u{a0}', ' '))
            })
        }) && now.next().is_none()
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
    published: Option<Published>,
    /// Session and world where an insertion guard may still be listening.
    armed_insert: Option<(String, i64)>,
    wait: Option<page_wait::Baseline>,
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
            let mut reply = reply?;
            if let Some(status) = reply["result"]["value"].as_object_mut() {
                status.remove("scroll");
            }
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

/// Keeps the timers of a hidden tab at full rate in every private profile.
pub(crate) const BACKGROUND_TIMERS: &str = "--disable-background-timer-throttling";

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
            cmd.args(["--disable-renderer-backgrounding", BACKGROUND_TIMERS])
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
            published: None,
            armed_insert: None,
            wait: None,
        }
    }
    pub(crate) fn invalidate(&mut self) {
        self.port.valid = false;
        self.clear_owned_world();
    }
    pub(crate) fn clear_owned_world(&mut self) {
        self.scope = None;
        self.published = None;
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
        // Chrome names each file by its ID, so a page chooses no path and no type.
        let behavior = match &self.port.downloads.dir {
            Some(dir) => json!({"behavior":"allowAndName","downloadPath":dir,"eventsEnabled":true}),
            None => json!({"behavior":"deny","eventsEnabled":true}),
        };
        self.port
            .rpc("Browser.setDownloadBehavior", behavior, false)?;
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

    /// Let this browser save files, only into `dir`, which is new and private.
    pub(crate) fn allow_downloads(&mut self, dir: PathBuf) -> Result<()> {
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        self.port.downloads.dir = Some(dir);
        Ok(())
    }

    pub(crate) fn arm_downloads(&mut self, doc: &OwnedDocument) {
        self.port.downloads.arm(doc);
    }

    /// The last input opened a tab, and this browser still answers.
    pub(crate) fn opened_tab(&self) -> bool {
        self.port.valid && !self.port.downloads.popups.is_empty()
    }

    /// What the page did with the click since `arm_downloads`. A page that has
    /// lost its session since then keeps its last answer.
    fn clicked(&mut self) -> Option<Clicked> {
        let read = r#"globalThis[Symbol.for("standpoint.owned.visibility")].clicked()"#;
        let world = self.port.downloads.world;
        if let Ok(mut reply) = self.port.evaluate_in(world, read)
            && let Ok(clicked) = serde_json::from_value(reply["result"]["value"].take())
        {
            self.port.downloads.clicked = Some(clicked);
        }
        self.port
            .downloads
            .clicked
            .clone()
            .filter(|clicked| clicked.start >= self.port.downloads.since)
    }

    /// Whether the last click caused a download. Nothing is asked of the page
    /// before a download has begun.
    pub(crate) fn click_downloads(&mut self) -> bool {
        let new = &self.port.downloads.rows[self.port.downloads.before..];
        if new.is_empty() || new.iter().any(|row| row.clicked) {
            return !new.is_empty();
        }
        let Some(clicked) = self.clicked() else {
            return false;
        };
        let cause = self.port.downloads.caused(&clicked);
        if let Some(index) = cause {
            self.port.downloads.rows[index].clicked = true;
        }
        cause.is_some()
    }

    /// The public row of the download that the last click caused, once it has
    /// ended or its short wait is over. Input was sent, so no failure here counts.
    pub(crate) fn clicked_download(&mut self) -> Option<Value> {
        let before = self.port.downloads.before;
        let index = before
            + self.port.downloads.rows[before..]
                .iter()
                .position(|row| row.clicked)?;
        let end = self
            .port
            .transport
            .end()
            .min(Instant::now() + DOWNLOAD_WAIT);
        let mut retry = Backoff::default();
        while self.bound_downloads().is_ok()
            && self.port.downloads.rows[index].state == "started"
            && retry.wait(end)
            && self
                .port
                .rpc("Browser.getVersion", json!({}), false)
                .is_ok()
        {}
        Some(self.port.downloads.rows[index].row())
    }

    /// Stop what does not fit.
    fn bound_downloads(&mut self) -> Result<()> {
        while let Some(index) = self.port.downloads.excess() {
            let row = &mut self.port.downloads.rows[index];
            row.refused = true;
            let guid = json!({"guid":row.guid});
            match self.port.rpc("Browser.cancelDownload", guid, false) {
                Ok(_) => {
                    let downloads = &mut self.port.downloads;
                    downloads.rows[index].drop_file(downloads.dir.as_deref());
                }
                Err(error) if !self.port.valid => return Err(error),
                // It has ended already. Its own event tells how.
                Err(_) => {}
            }
        }
        Ok(())
    }

    /// The newest downloads of this session, whoever caused them.
    pub(crate) fn downloads(&mut self) -> Result<Vec<Value>> {
        self.bound_downloads()?;
        let rows = &self.port.downloads.rows;
        let skip = rows.len().saturating_sub(DOWNLOAD_ROWS);
        Ok(rows[skip..].iter().map(Download::row).collect())
    }

    /// Join a download to the input that caused it. That download is an effect
    /// of its own when nothing else was seen. `wait` lets a request that the
    /// click has made still be answered.
    fn join_download(
        &mut self,
        result: Result<(Value, Option<OwnedDocument>)>,
        wait: bool,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        if matches!(&result, Ok((_, Some(_))))
            || matches!(&result, Err(error) if error.code == "js_dialog_open")
        {
            return result;
        }
        if wait && result.is_err() && !self.click_downloads() {
            let left = self.port.transport.end();
            let end = left - left.saturating_duration_since(Instant::now()) / 4;
            let clicked = self.clicked().unwrap_or_default();
            while self.port.generation == self.port.downloads.generation
                && self.port.downloads.awaited(&clicked)
                && !self.click_downloads()
                && self.port.wait_lifecycle(end, None).is_ok_and(|room| room)
            {}
        }
        if !self.click_downloads() {
            return result;
        }
        let Some(download) = self.clicked_download() else {
            return result;
        };
        let (mut effect, successor) = result.unwrap_or_else(|_| (json!({"kind":"download"}), None));
        effect["download"] = download;
        Ok((effect, successor))
    }

    /// Whether the last input has the reply to its last event.
    pub(crate) fn input_answered(&self) -> bool {
        !self.port.unanswered
    }

    pub(crate) fn read_cut(&self) -> bool {
        self.port.cut.is_some()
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
            .inspect_err(|error| {
                if self.port.session != session || self.port.dialog.is_some() {
                    return;
                }
                if self.port.valid && (self.port.cut.is_some() || error.code == "child_deadline") {
                    // Only a full document sample, which ends by enabling focus
                    // again, can now admit input.
                    self.clear_owned_world();
                } else {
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
        self.port.view.live = page_scroll(status);
        let [contexts, targets, window, frames, history] = if let Some(control) = hit {
            // The same renderer turn proved the control at this window point.
            self.port.view.scroll = self.port.view.live;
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
                point["backendNodeId"] == self.live_node(control.node.backend),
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
        let result = self
            .sample_document_with_focus_suspended(context, initial, &mut suspended)
            .map_err(|error| {
                // A tab that the last click opened can close again under this
                // read, as it does when it becomes a file. Its opener is still there.
                let gone = error.code == "stale_target" && self.port.session.is_none();
                if gone && self.opened_tab() {
                    rotated_document()
                } else {
                    error
                }
            });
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
            if self.port.session.is_some() && !self.port.downloads.popups.is_empty() {
                // The page that opened this tab cannot be asked afterwards.
                self.clicked();
            }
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
                        // Which links the page itself clicks, and whether a trusted click was running then.
                        let last = null;
                        const links = [], cut = url => url.slice(0, 4096);
                        addEventListener("click", event => {
                            const link = event.composedPath().find(node => node.localName === "a" && typeof node.href === "string" && node.href);
                            if (event.isTrusted) {
                                const own = last = {event, start: Date.now(), end: 0, href: link && cut(link.href)};
                                setTimeout(() => { own.end = Date.now(); });
                            } else if (link) {
                                links.push({url: cut(link.href), at: Date.now(), cause: last?.event.eventPhase ? last : null});
                                links.splice(0, links.length - 32);
                            }
                        }, true);
                        const clicked = () => last && {
                            start: last.start, end: last.end || Date.now(),
                            named: [last.href, ...links.filter(link => link.cause === last).map(link => link.url)].filter(Boolean),
                            other: links.filter(link => !link.cause).map(link => [link.url, link.at])};
                        Object.defineProperty(globalThis, key, {value: Object.assign(() => epoch, {context: $context, clicked})});
                    }
                    return {visible: document.visibilityState === "visible", epoch: globalThis[key](),
                        scroll: [scrollX, scrollY]};
                })()"#.replace("$context", &world.to_string()),
        )?;
        let status = &status["result"]["value"];
        require(status["visible"] == true, "foreign_target")?;
        self.port.view.live = page_scroll(status);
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
        self.port.view.scroll =
            ["pageX", "pageY"].map(|k| metrics["cssVisualViewport"][k].as_f64().unwrap_or(0.0));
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
        let mut current = match self.owned_fields(doc, w, frame_id, sequence) {
            Err(error) if scoped && error.code == "stale_browser_target" => {
                self.owned_fields(doc, w, frame_id, sequence)?
            }
            current => current?,
        };
        for _ in 1..REDRAWS {
            // Between two nodes of a redraw the control has none.
            if current_control(published, &current).is_ok()
                || self.published.is_none()
                || !self.detached(doc, published.node.backend)?
            {
                break;
            }
            current = self.owned_fields(doc, w, frame_id, sequence)?;
        }
        current_control(published, &current).map(|(field, replaced)| {
            let redrawn = self.live_node(field.node.backend) != field.node.backend;
            (field.clone(), replaced || redrawn)
        })
    }

    /// The node that draws a published control now.
    fn live_node(&self, backend: i64) -> i64 {
        self.published
            .as_ref()
            .and_then(|published| published.redrawn.get(&backend))
            .copied()
            .unwrap_or(backend)
    }

    /// Project again after the page replaced the node of a published control
    /// and before any input. True only when exactly one node of the same
    /// document now draws that control with the same identity, box and focus.
    /// A pointer that had landed on the old node must also hit the new one.
    fn rebind(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        field: &BrowserField,
        landed: bool,
    ) -> Result<bool> {
        let backend = field.node.backend;
        let Some(published) = self.published.as_ref().filter(|at| at.document == *doc) else {
            return Ok(false);
        };
        let known = published.redrawn.contains_key(&backend);
        let (frame, sequence) = (published.frame.clone(), published.sequence);
        if self.detached(doc, backend)? {
            let current = self.owned_fields(doc, w, &frame, sequence)?;
            if !current.iter().any(|now| field.same_target(now)) {
                return Ok(false);
            }
        } else if !known {
            return Ok(false);
        }
        if !landed {
            return Ok(true);
        }
        let landed = self.control_details(doc, backend, "land", field.point);
        Ok(self.release_controls(landed)? == true)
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
        self.owned_field_projection(doc, w, frame_id, sequence)
            .map(|(fields, _)| fields)
    }

    pub(crate) fn owned_field_projection(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        frame_id: &str,
        sequence: u64,
    ) -> Result<(Vec<BrowserField>, bool)> {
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
                    if let Some(published) = &mut self.published {
                        published.untold = None;
                    }
                    self.scope = Some(scope);
                    return Ok((vec![row], false));
                }
                Ok(None) => {}
                Err(e) if self.port.valid && e.code == "foreign_or_failed_reply" => {}
                // The page drew the field again. The whole document tells which
                // node now holds it, if any does.
                Err(e)
                    if e.code == "stale_browser_target"
                        && self.detached(doc, scope.field.backend())? => {}
                Err(e) => return Err(e),
            }
            require(
                scope.revision == self.port.world_revision && self.can_fuse(doc),
                "rotated_document",
            )?;
        }
        let mut projections = 1;
        let FieldProjection {
            fields,
            mut scope,
            untold,
            truncated,
            ..
        } = loop {
            let projection = self.project_fields(doc, w, frame_id, sequence)?;
            // The page replaced nodes between the reads of one projection. A
            // control is then missing although the page never stopped showing it.
            if !projection.torn || projections == REDRAWS {
                break projection;
            }
            projections += 1;
        };
        let fields = match &mut self.published {
            Some(published)
                if published.frame == frame_id
                    && published.sequence == sequence
                    && published.document == *doc =>
            {
                let fields = published.rebind(fields);
                published.untold = untold;
                if !published.redrawn.is_empty() {
                    scope = None;
                }
                fields
            }
            published => {
                *published = Some(Published {
                    frame: frame_id.into(),
                    sequence,
                    document: doc.clone(),
                    fields: fields.clone(),
                    redrawn: HashMap::new(),
                    untold,
                });
                fields
            }
        };
        self.scope = scope;
        Ok((fields, truncated))
    }

    /// The places of this publication that its fields do not tell.
    pub(crate) fn untold(&self, frame_id: &str) -> Option<&[Place]> {
        let published = self.published.as_ref();
        published
            .filter(|at| at.frame == frame_id)?
            .untold
            .as_deref()
    }

    /// One reading of the whole document, including redraw and cutoff flags
    /// and the places its fields do not tell when the reading is complete.
    fn project_fields(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        frame_id: &str,
        sequence: u64,
    ) -> Result<FieldProjection> {
        #[cfg(test)]
        let trace_start = self
            .port
            .projection_trace
            .as_ref()
            .map(|_| (mono_ns(), self.port.seq));
        let revision = self.port.world_revision;
        let mut torn = false;
        let ax = self.port.full_ax_tree(Some(&doc.root.frame))?;
        ax_root(list(&ax, "nodes")?, &doc.root.frame)?;
        let dom = self.port.dom_snapshot()?;
        require(
            string(list(&dom, "strings")?, &dom["documents"][0]["frameId"])? == doc.root.frame,
            "foreign_frame",
        )?;
        let view = self.owned_viewport(doc, w)?;
        // The snapshot holds the boxes and the scroll of one moment.
        self.port.view.scroll = ["scrollOffsetX", "scrollOffsetY"]
            .map(|k| dom["documents"][0][k].as_f64().unwrap_or(0.0));
        let window = json!({"id":frame_id,"x":w.x,"y":w.y,"w":w.width,"h":w.height});
        let mut fields = HashMap::new();
        let snapshot = element_projection(
            window,
            sequence,
            (&ax, &dom, view),
            (None, None),
            crate::ipc::result_room() / 2,
            Some(&mut fields),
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
                    torn |= node.activation["kind"] == "detached";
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
                } else if node.kind == BrowserControl::Slider {
                    #[cfg(test)]
                    {
                        k += 1;
                    }
                    let state = self.slider_rpc(doc, node.backend, "read", Value::Null, None)?;
                    if state.is_null() {
                        continue;
                    }
                    row["focused"] = state["focused"].clone();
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
        for backend in unmatched_controls(&ax, &dom)?.into_iter().take(3) {
            torn |= !torn && self.detached(doc, backend)?;
        }
        let untold = projection_places(&snapshot, &fields, torn)?;
        Ok(FieldProjection {
            fields,
            scope,
            untold,
            torn,
            truncated: snapshot["truncated"] == true,
        })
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
        let read = self
            .port
            .read_batch([Ax(backend), Metrics, Hit(issued.point)]);
        if self.port.valid && matches!(&read, Err(e) if e.code == "stale_browser_target") {
            return Ok(None);
        }
        let [ax, metrics, hit] = read?;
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
        self.disarm_insert();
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
        let backend = self.live_node(backend);
        let obj = match self.port.resolve_node(backend, doc.world, group) {
            // The renderer is well and no longer knows the node. The page
            // replaced it, and nothing was sent to it.
            Err(error)
                if self.port.valid
                    && self.published.is_some()
                    && error.code == "foreign_or_failed_reply" =>
            {
                return Err(Fault::refuse("stale_browser_target"));
            }
            obj => obj?,
        };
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
        control.refuse_inert()?;
        let motion = self.begin_hover(doc, w, control, None, |_| motion())?;
        self.finish_hover(control, motion, None)
    }

    // Arm the witness of the coming pointer motion. Returns its promise.
    fn arm_hover(
        &mut self,
        doc: &OwnedDocument,
        control: &BrowserField,
        screen: [i64; 2],
        window: Option<&StepWindow<'_>>,
    ) -> Result<String> {
        let [x, y] = control.point;
        let id = self.resolve_control(doc, control.node.backend)?;
        let end = self.port.transport.end();
        let budget = window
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
            "functionDeclaration":concat!("function(x, y, timeout, run, sx, sy) {", composed!(), r#"
                if (!this.isConnected || this.ownerDocument !== document) return null;
                // A page overlay raised by the parked pointer, such as a
                // link preview card, may cover the point until the pointer
                // moves. Arm on the unchanged own box; the landing sample
                // below still requires this node as the hit-test winner.
                const own = this.getBoundingClientRect();
                if (!hits(this, x, y) &&
                    !(x >= own.left && x < own.right && y >= own.top && y < own.bottom))
                    return null;
                // The page can redraw the control under the pointer. The sample
                // then follows the node drawn in the same place. The inventory
                // proves its role, name and box again before the press.
                const drawn = drawing(this, true);
                let node = this;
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
                            if (!run && !node.isConnected) {
                                node = heir(x, y, drawn, true) ?? node;
                                previous = null;
                            }
                            const rect = node.getBoundingClientRect();
                            let hit = node.isConnected && document.hasFocus() && hits(node, x, y);
                            // A CSS transition may be in its delay phase
                            // while both the geometry and pixels are still.
                            if (run) for (let n=this; hit && n; n=n.parentElement) {
                                const animations = n === this ? n.getAnimations({subtree:true}) : n.getAnimations();
                                if (animations.some(a => a.pending || a.playState === "running"))
                                    hit = false;
                            }
                            if (hit && previous && rect.x === previous.x && rect.y === previous.y &&
                                rect.width === previous.width && rect.height === previous.height) {
                                globalThis[Symbol.for("standpoint.owned.hover")] = new WeakSet([node]);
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
            }"#)
        }))?;
        Self::hover_promise(&armed).map(str::to_owned)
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
        let [cx, cy] = control.center();
        let screen = [i64::from(w.x) + cx, i64::from(w.y) + cy];
        let result = (|| {
            let mut redraws = 0;
            let promise = loop {
                match self.arm_hover(doc, control, screen, window.as_deref()) {
                    // Nothing moved yet. The page redrew the control after the
                    // projection, so arm on the node that draws it now.
                    Err(_)
                        if window.is_none()
                            && redraws < REDRAWS
                            && self.rebind(doc, w, control, false)? =>
                    {
                        redraws += 1;
                    }
                    armed => break armed?,
                }
            };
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

    const CONTROL_DETAILS: &str = concat!(
        "function (operation, x, y) {",
        composed!(),
        r#"
        if (!this.isConnected && operation === "activation") return {kind:"detached"};
        if (!this.isConnected || this.ownerDocument !== document ||
            this.matches(":disabled")) return null;
        if (operation === "datalist") {
            return this instanceof HTMLInputElement && this.list instanceof HTMLDataListElement;
        }
        if (!document.hasFocus()) return null;
        if (operation === "suggestion") {
            if (!(this instanceof HTMLInputElement && this.list instanceof HTMLDataListElement) ||
                this !== document.activeElement || this.readOnly ||
                document.elementFromPoint(x,y) !== this) return null;
            const value = this.value, match = value.toLowerCase();
            const options = this.list.options;
            for (let i=0; i<Math.min(options.length,256); i++) {
                const option = options[i];
                if (!option.disabled && option.value &&
                    (option.value.toLowerCase().includes(match) ||
                     option.label.toLowerCase().includes(match))) return value;
            }
            return null;
        }
        const submitKey = Symbol.for("standpoint.owned.submit");
        if (operation === "watch_submit") {
            const form = this.form;
            if (!form) return false;
            globalThis[submitKey]?.abort.abort();
            const abort = new AbortController();
            const watch = {node:this, form, abort, event:null, visible:null};
            globalThis[submitKey] = watch;
            form.addEventListener("submit", event => {
                if (event.isTrusted && event.submitter === this && event.target === form) watch.event = event;
            }, {capture:true, signal:abort.signal});
            const initial = new WeakMap();
            const rendered = node => node instanceof Text ? node.data :
                node instanceof HTMLElement && shown(node) ? node.innerText : "";
            const observer = new MutationObserver(records => {
                if (!watch.event?.eventPhase) return;
                for (const {target, type, oldValue, addedNodes, removedNodes} of records) {
                    const text = type === "characterData";
                    const element = text ? target.parentElement : target;
                    if (!(element instanceof Element) || !shown(element)) continue;
                    const removed = text ? oldValue : Array.from(removedNodes, node => node.textContent).join("");
                    const before = initial.get(target) ?? removed;
                    initial.set(target, before);
                    const current = () => text ? rendered(target) :
                        Array.from(addedNodes).filter(node => node.parentNode === target).map(rendered).join("");
                    const after = current();
                    if (after.trim() && after !== before)
                        watch.visible = () => shown(element) && current() === after;
                }
            });
            observer.observe(document, {subtree:true, childList:true, characterData:true, characterDataOldValue:true});
            abort.signal.addEventListener("abort", () => observer.disconnect());
            setTimeout(() => {
                abort.abort();
                if (globalThis[submitKey] === watch) delete globalThis[submitKey];
            }, 2000);
            return true;
        }
        if (operation === "covers") return hits(this, x, y);
        if (operation === "land") {
            // The pointer already landed at this point on the node that this one replaced.
            const key = Symbol.for("standpoint.owned.hover");
            if (globalThis[key] && hits(this, x, y)) globalThis[key] = new WeakSet([this]);
            return globalThis[key]?.has(this) === true;
        }
        const canvas = operation === "watch_canvas_double";
        if (canvas || ["watch_effect", "watch_raster", "watch_double", "watch_run_state"].includes(operation)) {
            if (canvas && !(this instanceof HTMLCanvasElement)) return false;
            const double = canvas || operation === "watch_double";
            const runState = operation === "watch_run_state";
            const flags = ["aria-checked", "aria-pressed", "aria-selected", "aria-expanded"];
            const flagsPresent = flags.some(flag => this.hasAttribute(flag));
            if (runState && !flagsPresent) return false;
            const key = Symbol.for(runState ? "standpoint.run.state" : "standpoint.owned.effect");
            globalThis[key]?.abort.abort();
            const abort = new AbortController(), signal = abort.signal;
            // A page can answer after the click has been dispatched. Later work of
            // the page is no proof, but the state that this control itself
            // publishes is: its check, its expansion, the popup it announces, or
            // the menu that closes on the chosen item.
            const drawn = drawing(this, false);
            const current = () => this.isConnected ? this : runState ? null : heir(x, y, drawn, false);
            const state = node => node && JSON.stringify([...flags.map(flag => node.getAttribute(flag)),
                node.checked ?? null, node.indeterminate ?? null,
                node.matches(":disabled") || node.getAttribute("aria-disabled") === "true"]);
            const announced = this.getAttribute("aria-haspopup");
            const popup = announced === "true" ? "menu" :
                /^(menu|listbox|tree|grid|dialog)$/.test(announced) ? announced : null;
            const popups = role => {
                const found = [];
                for (let root = this.getRootNode(); root; root = root instanceof ShadowRoot ? root.host.getRootNode() : null) {
                    found.push(...root.querySelectorAll(`[role="${role}"]`));
                }
                return found.filter(shown);
            };
            let menu = null;
            if (/^menuitem/.test(this.getAttribute("role"))) {
                for (menu = up(this); menu && menu.getAttribute("role") !== "menu";) menu = up(menu);
            }
            const closed = () => !shown(menu) && !popups("menu").some(node => {
                const box = node.getBoundingClientRect();
                return x >= box.left && x < box.right && y >= box.top && y < box.bottom;
            });
            const armed = state(this);
            const watch = {abort, pressed:false, click:null, clicked:false, quiet:true, changed:false, since:null,
                held:null, direct:false,
                own() {
                    const {held} = this;
                    if (double || runState || !this.clicked || !held) return false;
                    const now = state(current());
                    return !!now && held.state === armed && now !== held.state ||
                        !!popup && popups(popup).some(node => !held.popups.includes(node)) ||
                        held.menu && closed();
                },
                accepts() { return !runState || this.changedState === state(current()); }};
            // Attribute only records delivered while the trusted click still
            // dispatches. Microtasks of each listener run before its phase ends,
            // even when a handler stops propagation; later tasks run after it.
            const observer = new MutationObserver(records => {
                if (watch.click?.eventPhase) {
                    if (canvas) return;
                    const node = current();
                    if (runState) {
                        const next = state(node);
                        if (next && next !== watch.clickState && records.some(record =>
                            record.target === node && flags.includes(record.attributeName))) {
                            watch.changedState = next;
                            watch.changed = true;
                        }
                        return;
                    }
                    watch.changed ||= !double || !!node && shown(node) &&
                        records.some(record => node.contains(record.target));
                    watch.direct ||= records.some(record => record.target === node && flags.includes(record.attributeName));
                } else if (!watch.pressed) watch.quiet = false;
            });
            for (let root = this.getRootNode(); root; root = root instanceof ShadowRoot ? root.host.getRootNode() : null)
                observer.observe(root, {subtree:true, childList:true, attributes:true, characterData:true});
            signal.addEventListener("abort", () => observer.disconnect());
            const own = event => {
                if (!event.isTrusted) return false;
                const node = current();
                return !!node && (event.composedPath().includes(node) || node.contains(event.target));
            };
            addEventListener("pointerdown", event => {
                if (!own(event) || watch.pressed) return;
                if (observer.takeRecords().length) watch.quiet = false;
                watch.held = {state:state(current()), popups:popup ? popups(popup) : [], menu:!!menu && shown(menu)};
                watch.pressed = true;
            }, {capture:true, signal});
            addEventListener(double ? "dblclick" : "click", event => {
                if (!watch.pressed || watch.clicked || !own(event)) return;
                observer.takeRecords();
                if (runState) watch.clickState = state(current());
                watch.click = event;
                watch.clicked = true;
            }, {capture:true, signal});
            if (canvas) {
                // A canvas can repaint beyond the requested crop. Sample its own
                // pixel at the press across the trusted event's dispatch instead.
                const bitmap = new OffscreenCanvas(1,1).getContext("2d", {willReadFrequently:true});
                bitmap.globalCompositeOperation = "copy";
                const sample = () => {
                    const r = this.getBoundingClientRect();
                    if (!shown(this) || document.elementFromPoint(x,y) !== this || r.width !== this.width ||
                        r.height !== this.height || this.clientWidth !== this.width ||
                        this.clientHeight !== this.height) return null;
                    try {
                        bitmap.drawImage(this, Math.floor(x-r.x), Math.floor(y-r.y), 1,1, 0,0,1,1);
                        return bitmap.getImageData(0,0,1,1).data.toString();
                    } catch { return null; }
                };
                let before, after;
                addEventListener("dblclick", event => {
                    if (watch.click === event && event.clientX === x && event.clientY === y) before = sample();
                }, {capture:true, signal});
                addEventListener("dblclick", event => {
                    if (watch.click !== event || !before) return;
                    after = sample();
                    watch.changed = !!after && before !== after;
                }, {signal});
                watch.accepts = () => sample() === after;
            }
            // A native check changes no markup. Its own trusted event says so.
            addEventListener("change", event => {
                if (watch.clicked && own(event)) watch.direct = true;
            }, {capture:true, signal});
            // The page can still move after the last read. Whatever slid under
            // the point must not take any press of the gesture that follows.
            // The same control drawn again in its place still takes it.
            let foreign;
            const guarded = ["pointerdown", "mousedown", "pointerup", "mouseup", "click"];
            if (double) guarded.push("dblclick");
            for (const type of runState ? [] : guarded)
                addEventListener(type, event => {
                    if (!event.isTrusted) return;
                    if (type === "pointerdown" && foreign === undefined) foreign =
                        event.clientX === x && event.clientY === y &&
                        !event.composedPath().includes(this) && !own(event);
                    if (!foreign) return;
                    event.preventDefault();
                    event.stopImmediatePropagation();
                }, {capture:true, signal});
            globalThis[key] = watch;
            setTimeout(() => {
                abort.abort();
                if (globalThis[key] === watch) delete globalThis[key];
            }, operation === "watch_effect" ? 2000 : 5000);
            return flagsPresent || popup || menu || "checked" in this && /^(checkbox|radio)$/.test(this.type)
                ? "state" : true;
        }
        if (operation === "read_submit") {
            const watch = globalThis[submitKey];
            if (!watch || watch.node !== this) return false;
            watch.abort.abort();
            delete globalThis[submitKey];
            return this.form === watch.form && watch.event?.defaultPrevented === true
                ? (watch.visible?.() ? "changed" : "handled") : false;
        }
        if (operation === "hit") {
            // Content without a role of its own belongs to the control, also when
            // it is a custom element such as an icon. An inner control does not.
            const inner = /^(a|audio|button|details|embed|fencedframe|form|iframe|frame|input|label|object|option|select|summary|textarea|video)$/;
            const hit = at(this.getRootNode(), x, y);
            for (let node = hit; node; node = up(node)) {
                if (node === this) return true;
                const role = (node.getAttribute("role") ?? "").trim().toLowerCase();
                if (inner.test(node.localName) || !/^(|img|image|none|presentation|generic|text)$/.test(role) ||
                    node.matches("[tabindex],[contenteditable],[onclick],[onmousedown],[onmouseup]")) {
                    return !!hit && slotted(this, hit, x, y);
                }
            }
            return !!hit && slotted(this, hit, x, y);
        }
        const base = document.querySelector("base[target]");
        const sameTab = target => !target || target.toLowerCase() === "_self";
        const baseTarget = base ? base.getAttribute("target") : "";
        if (this.localName === "a" && this.hasAttribute("href")) {
            const target = this.getAttribute("target") || baseTarget;
            // A download needs no tab of its own, whatever the target says.
            if (!sameTab(target) && !this.hasAttribute("download")) return null;
            return {kind:"link", url:this.href, href:this.getAttribute("href"), target, download:this.hasAttribute("download"),
                    rel:this.getAttribute("rel"), ping:this.getAttribute("ping")};
        }
        const entering = operation === "enter";
        if (entering && !holdsFocus(this)) return null;
        const form = this.form;
        let submit = this;
        if (entering && form) {
            submit = Array.from(document.querySelectorAll("button,input")).find(node =>
                node.form === form && /^(submit|image)$/.test(node.type)) || null;
            if (submit && submit.matches(":disabled")) return null;
        }
        if (!form || (!entering && this.type !== "submit"))
            return /^(button|input)$/.test(this.localName) && this.type !== "checkbox" &&
                /^(|button)$/.test((this.getAttribute("role") ?? "").trim().toLowerCase())
                ? {kind:"script", type:this.type} : {kind:"script", type:this.type, aria:true};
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
    }"#
    );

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

    // A native range takes its value directly, as a select does. Any other
    // slider only promises its keys, so it is stepped and read after each one.
    const SLIDER: &str = concat!(
        "function (operation, argument) {",
        composed!(),
        r#"
        const native = this instanceof HTMLInputElement && this.type === "range";
        const off = name => this.getAttribute(name) === "true";
        if (!this.isConnected || this.ownerDocument !== document || !document.hasFocus() ||
            this.matches(":disabled") || off("aria-disabled") || off("aria-readonly")) return null;
        const number = text => text === null || !text.trim() || !Number.isFinite(+text) ? null : +text;
        const read = () => ({native, focused:holdsFocus(this),
            value:native ? +this.value : number(this.getAttribute("aria-valuenow")),
            min:number(native ? this.min || "0" : this.getAttribute("aria-valuemin")),
            max:number(native ? this.max || "100" : this.getAttribute("aria-valuemax"))});
        const key = Symbol.for("standpoint.owned.slider"), guard = globalThis[key];
        const state = read();
        if (state.value === null) return null;
        if (operation === "read") return {...state, blocked:guard?.node === this && guard.blocked};
        // A thumb can keep its input hidden behind itself. Only a node around
        // the slider may win the hit instead of it. A cover is neither.
        const reached = () => {
            const [x, y] = argument, hit = at(this.getRootNode(), x, y);
            if (hits(this, x, y)) return true;
            for (let n = up(this); n; n = up(n)) if (n === hit) return true;
            return false;
        };
        if (operation === "reached") return reached();
        if (operation === "focus") {
            if (!reached()) return "stale_browser_target";
            if (state.focused) return "browser_effect_already_present";
            this.focus({preventScroll:true});
            return "sent";
        }
        if (!state.focused) return "stale_browser_target";
        if (operation === "accepts") {
            const probe = this.cloneNode(false);
            probe.value = argument;
            return +probe.value === +argument;
        }
        if (operation === "set") {
            if (+this.value !== argument.from) return "stale_browser_target";
            this.value = argument.to;
            this.dispatchEvent(new Event("input", {bubbles:true, composed:true}));
            this.dispatchEvent(new Event("change", {bubbles:true}));
            return "sent";
        }
        if (operation === "arm") {
            guard?.abort.abort();
            if (state.value !== argument) return "stale_browser_target";
            const abort = new AbortController(), next = {node:this, abort, blocked:false};
            globalThis[key] = next;
            addEventListener("keydown", event => {
                if (!event.isTrusted) return;
                abort.abort();
                if (holdsFocus(this) && read().value === argument) return;
                event.preventDefault();
                event.stopImmediatePropagation();
                next.blocked = true;
            }, {capture:true, signal:abort.signal});
            setTimeout(() => { abort.abort(); if (globalThis[key] === next) delete globalThis[key]; }, 2000);
            return "ready";
        }
        return null;
    }"#
    );

    fn slider_rpc(
        &mut self,
        doc: &OwnedDocument,
        backend: i64,
        operation: &str,
        argument: Value,
        attempted: Option<&mut bool>,
    ) -> Result<Value> {
        let id = self.resolve_control(doc, backend)?;
        let params = json!({
            "objectId":id, "returnByValue":true,
            "arguments":[{"value":operation},{"value":argument}],
            "functionDeclaration":Self::SLIDER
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

    fn slider_state(&mut self, doc: &OwnedDocument, backend: i64) -> Result<SliderState> {
        let state = self.slider_rpc(doc, backend, "read", Value::Null, None)?;
        serde_json::from_value(state).map_err(|_| Fault::refuse("stale_browser_target"))
    }

    fn slider_input(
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
            let backend = field.node.backend;
            let before = self.slider_state(doc, backend)?;
            let point = json!(field.point);
            let sent = |reply: Value, attempted: &mut bool| {
                if reply != "sent" {
                    // The page function answered before it changed anything.
                    *attempted = false;
                    return Err(Fault::refuse(select_refusal(&reply)));
                }
                Ok(())
            };
            let text = match input {
                BrowserInput::Click { .. } => {
                    let reply = self.slider_rpc(doc, backend, "focus", point, Some(attempted))?;
                    sent(reply, attempted)?;
                    let proof = self.slider_state(doc, backend).and_then(|after| {
                        require(after.focused, "unsettled_browser_input")?;
                        surface.check_document(self, doc)
                    });
                    return Ok(proof.map_or_else(unproved, |()| json!({"kind":"focused_control"})));
                }
                BrowserInput::Type { text, .. } => text,
                _ => return Err(unsupported_capability()),
            };
            let wanted = slider_number(text)
                .filter(|wanted| {
                    before.min.is_none_or(|min| min <= *wanted)
                        && before.max.is_none_or(|max| *wanted <= max)
                })
                .ok_or_else(|| Fault::refuse("invalid_browser_text"))?;
            require(before.focused, "stale_browser_target")?;
            require(
                !same_number(before.value, wanted),
                "browser_effect_already_present",
            )?;
            require(
                self.slider_rpc(doc, backend, "reached", point, None)? == true,
                "stale_browser_target",
            )?;
            if !before.native {
                return self.step_slider(surface, doc, backend, &before, wanted, attempted);
            }
            require(
                self.slider_rpc(doc, backend, "accepts", json!(text), None)? == true,
                "invalid_browser_text",
            )?;
            let change = json!({"from":before.value,"to":text});
            let reply = self.slider_rpc(doc, backend, "set", change, Some(attempted))?;
            sent(reply, attempted)?;
            let proof = self.slider_state(doc, backend).and_then(|after| {
                surface.check_document(self, doc)?;
                Ok(slider_effect(&after, wanted, 0))
            });
            Ok(proof.unwrap_or_else(unproved))
        })();
        self.release_controls(result)
    }

    /// Step a slider that only answers to keys. Each key leaves after the
    /// previous one was read back, and only while the value approaches.
    fn step_slider(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        backend: i64,
        before: &SliderState,
        wanted: f64,
        attempted: &mut bool,
    ) -> Result<Value> {
        const KEYS: usize = 250;
        let cutoff = self.service_deadline(Duration::from_secs(3));
        let end = cutoff - cutoff.saturating_duration_since(Instant::now()) / 4;
        let mut now = before.clone();
        let mut forward = wanted > now.value;
        let mut sent = 0;
        let reached = loop {
            if same_number(now.value, wanted) {
                break true;
            }
            if sent == KEYS || Instant::now() >= end || crate::authority::authority_live().is_err()
            {
                break false;
            }
            let armed = self.slider_rpc(doc, backend, "arm", json!(now.value), None);
            match armed {
                Ok(armed) if armed == "ready" => {}
                Ok(_) if sent == 0 => return Err(Fault::refuse("stale_browser_target")),
                Err(error) if sent == 0 => return Err(error),
                _ => break false,
            }
            let name = if forward { "right" } else { "left" };
            let key = EditorKey::new(name).ok_or_else(unsupported_capability)?;
            self.port.dispatch_key(&key, attempted)?;
            sent += 1;
            let settle = end.min(Instant::now() + Duration::from_millis(250));
            let mut retry = Backoff::default();
            let after = loop {
                match self.slider_state(doc, backend) {
                    Ok(after) if after.blocked => {
                        if sent == 1 {
                            // The page never saw the key.
                            *attempted = false;
                            return Err(Fault::refuse("stale_browser_target"));
                        }
                        break None;
                    }
                    Ok(after) if after.value != now.value => break Some(after),
                    Err(error) if !self.port.valid => return Err(error),
                    _ if !retry.wait(settle) => break None,
                    _ => {}
                }
            };
            let Some(after) = after else {
                break false;
            };
            let (old, new) = (wanted - now.value, wanted - after.value);
            let step = (after.value - now.value).abs();
            now = after;
            if new.abs() >= old.abs() && sent == 1 {
                // The page reads the arrows the other way round.
                forward = !forward;
            } else if new.abs() >= old.abs() || new * old < 0.0 {
                break false;
            }
            if new.abs() / step > (KEYS - sent) as f64 {
                break false;
            }
        };
        surface.check_document(self, doc)?;
        let mut effect = slider_effect(&now, wanted, sent);
        if !reached {
            effect["reason"] = json!("browser_slider_value_unreached");
        }
        Ok(effect)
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
        let sample = self.field_sample(doc, control, false, binding, None)?;
        // A pin can lose its hit even when the field's value is still readable.
        require(sample["same"] != false, "stale_browser_target")?;
        serde_json::from_value(sample).map_err(|_| Fault::refuse("unproved_browser_field"))
    }

    fn field_suggestion(
        &mut self,
        doc: &OwnedDocument,
        field: &BrowserField,
        value: Option<&FieldValue>,
    ) -> Result<Option<x11::SurfaceRect>> {
        let Some(value) = value.filter(|_| field.datalist()) else {
            return Ok(None);
        };
        let state = self.control_details(doc, field.node.backend, "suggestion", field.point);
        Ok(
            (self.release_controls(state)?.as_str() == Some(value.value.as_str()))
                .then(|| field.bounds()),
        )
    }

    fn field_sample(
        &mut self,
        doc: &OwnedDocument,
        control: &BrowserField,
        join: bool,
        binding: FieldBinding,
        paint: Option<u64>,
    ) -> Result<Value> {
        let obj = self.port.resolve_node(
            self.live_node(control.node.backend),
            doc.world,
            "standpoint-owned-field",
        )?;
        let result = field(&obj, "/object/objectId").and_then(|id| self.port.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId":id, "returnByValue":true,
                "arguments":[{"value":join},{"value":control.point},{"value":binding},
                             {"value":paint.map(|token| token.to_string())}],
                "functionDeclaration":concat!("function (join, point, binding, token) {",
                    composed!(), field_text!(), r#"
                const key = Symbol.for("standpoint.owned.edit");
                const landed = globalThis[Symbol.for("standpoint.owned.hover")]?.has(this) === true;
                const recheck = binding === "recheck" || binding === "after_tooltip";
                const same = (binding !== "pin_click" || landed) &&
                    (binding !== "pin_type" || hits(this, ...point)) &&
                    (!recheck || globalThis[key]?.has(this) === true);
                if (binding === "after_tooltip") {
                    if (!same || !hits(this, ...point)) return null;
                    const {x, y, width, height} = this.getBoundingClientRect();
                    return {field:fieldText(this), bounds:[x, y, width, height]};
                }
                if (same && (binding === "pin_click" || binding === "pin_type"))
                    globalThis[key] = new WeakSet([this]);
                if (!join) {
                    if (!same && binding === "pin_type") return {same};
                    return same ? fieldText(this) : null;
                }
                return {...$visibility, field:fieldText(this), pageFocus:document.hasFocus(), same,
                    reverted:token !== null && globalThis[Symbol.for("standpoint.owned.paint")]?.reverted(this, token),
                    hit:hits(this, ...point),
                    landed};
            }"#).replace("$visibility",LIVE_VISIBILITY)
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

    // Insertion goes to whatever holds the focus when it arrives. This guard
    // holds the pinned editor to the sample that was proved before it, inside
    // the same page task as the edit. An edit anywhere else is cancelled.
    const INSERT_GUARD: &str = concat!(
        "function (operation, point, offset) {",
        composed!(),
        field_text!(),
        r#"
        const key = Symbol.for("standpoint.owned.insert"), guard = globalThis[key];
        if (operation !== "caret") {
            // An acknowledged insertion or a new one ends the guard of any node.
            guard?.abort.abort();
            delete globalThis[key];
        }
        if (operation === "read") {
            const own = guard?.node === this;
            return {field:fieldText(this), blocked:own && guard.blocked, seen:own && guard.seen};
        }
        if (operation === "caret") {
            // Chrome counts one character per inserted line break and two per
            // paragraph, so its caret stops short of the text it inserted.
            const place = holdsFocus(this) && this.isContentEditable ? richText(this, offset) : null;
            const root = this.getRootNode();
            if (place) (root.getSelection ? root : document).getSelection().collapse(...place);
            return {field:fieldText(this), blocked:false, seen:false};
        }
        const before = hits(this, ...point) ? fieldText(this) : null;
        if (!before?.focused) return {field:before, blocked:false, seen:false};
        const expected = JSON.stringify(before), abort = new AbortController();
        const next = {node:this, abort, blocked:false, seen:false};
        addEventListener("beforeinput", event => {
            if (!event.isTrusted) return;
            // One insertion can raise more events after its first change.
            if (!next.blocked && (next.seen ? holdsFocus(this) : JSON.stringify(fieldText(this)) === expected)) {
                next.seen = true;
                return;
            }
            event.preventDefault();
            event.stopImmediatePropagation();
            next.blocked = true;
        }, {capture:true, signal:abort.signal});
        globalThis[key] = next;
        setTimeout(() => {
            abort.abort();
            if (globalThis[key] === next) delete globalThis[key];
        }, 3000);
        return {field:before, blocked:false, seen:false};
    }"#
    );

    fn insert_guard(
        &mut self,
        doc: &OwnedDocument,
        field: &BrowserField,
        operation: &str,
        caret: usize,
    ) -> Result<InsertSample> {
        let id = self.resolve_control(doc, field.node.backend)?;
        if operation == "arm" {
            self.armed_insert = self.port.session.clone().map(|at| (at, doc.world));
        }
        let reply = self.port.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId":id, "returnByValue":true,
                "arguments":[{"value":operation},{"value":field.point},{"value":caret}],
                "functionDeclaration":Self::INSERT_GUARD
            }),
        );
        let mut reply = self.release_controls(reply)?;
        require(
            reply.get("exceptionDetails").is_none(),
            "unproved_browser_field",
        )?;
        if operation == "read" {
            self.armed_insert = None;
        }
        serde_json::from_value(reply["result"]["value"].take())
            .map_err(|_| Fault::refuse("unproved_browser_field"))
    }

    /// End a guard whose insertion was refused, stopped or failed before its
    /// readback. It would cancel the next edit of the page. The editor may be
    /// gone by now, so this asks the world and not the node. A dialog or a
    /// spent deadline leaves it to the next action.
    fn disarm_insert(&mut self) {
        let Some((session, world)) = self.armed_insert.take() else {
            return;
        };
        if !self.port.valid || self.port.session.as_ref() != Some(&session) {
            return;
        }
        let ended = self.port.evaluate_in(
            world,
            r#"(() => {
                const key = Symbol.for("standpoint.owned.insert");
                globalThis[key]?.abort.abort();
                delete globalThis[key];
            })()"#,
        );
        if ended.is_err_and(|error| error.code != "foreign_or_failed_reply") && self.port.valid {
            self.armed_insert = Some((session, world));
        }
    }

    /// Insert a text into one editor piece by piece. Every piece needs the
    /// exact value and caret left by the previous one, so a page that rewrites
    /// the text, moves the focus or swaps the editor stops the rest. A piece
    /// leaves again only if the guard cancelled it before any field took it.
    fn insert_pieces(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
        before: &FieldValue,
        text: &str,
        attempted: &mut bool,
    ) -> Result<Insertion> {
        let cutoff = self.service_deadline(Duration::from_secs(4));
        // Stop while the closing reads still fit. A read cut by the deadline
        // would cost the document sample that the proof needs.
        let limit = cutoff - cutoff.saturating_duration_since(Instant::now()) / 4;
        let pieces = chunks(text);
        let stop = |reason: &str, wanted: (&str, usize), now: Option<&FieldValue>, proved| {
            let stop = insertion_stop(reason, wanted, now, (proved, text.len()));
            Ok(Insertion::Stopped(stop))
        };
        let mut value = before.clone();
        let mut current = field.clone();
        let (mut sent, mut proved, mut cancelled) = (0, 0, 0);
        while let Some(piece) = pieces.get(sent) {
            let kept = (value.value.as_str(), value.start);
            if Instant::now() >= limit || crate::authority::authority_live().is_err() {
                require(sent > 0, "stale_browser_target")?;
                return stop("deadline", kept, Some(&value), proved);
            }
            let mut armed = self.insert_sample(doc, &current, "arm", 0)?;
            while armed.is_none() && sent + cancelled > 0 && Instant::now() < limit {
                // The page can draw the editor again after each piece.
                match self.replacing_field(surface, doc, field, &current)? {
                    Some(next) => current = next,
                    None => std::thread::sleep(Duration::from_millis(8)),
                }
                armed = self.insert_sample(doc, &current, "arm", 0)?;
            }
            let armed = armed.and_then(|armed| armed.field);
            if armed.as_ref() != Some(&value) {
                let exact = armed.as_ref().is_some_and(|now| now.value == value.value);
                // Nothing left, or the one cancelled piece reached no text.
                require(sent > 0 || cancelled > 0 && !exact, "stale_browser_target")?;
                *attempted = true;
                return stop(
                    stop_reason(armed.as_ref(), exact),
                    kept,
                    armed.as_ref(),
                    proved,
                );
            }
            let wanted = value.replace(piece)?;
            let request = json!({"text":piece});
            self.port
                .input_rpc("Input.insertText", request, true, attempted)?;
            let end = limit.min(Instant::now() + Duration::from_millis(700));
            let mut retry = Backoff::default();
            let mut last = None;
            let mut operation = "read";
            let after = loop {
                match self.insert_sample(doc, &current, operation, wanted.1)? {
                    Some(sample) if sample.blocked => break None,
                    Some(InsertSample {
                        field: Some(now), ..
                    }) => {
                        let exact = now.took(&value, &wanted.0, wanted.1);
                        if exact && now.focused && (now.start, now.end) == (wanted.1, wanted.1) {
                            break Some(now);
                        }
                        operation = if now.focused && exact {
                            "caret"
                        } else {
                            "read"
                        };
                        last = Some(now);
                    }
                    _ => {
                        if let Some(next) = self.replacing_field(surface, doc, field, &current)? {
                            current = next;
                        }
                    }
                }
                if !retry.wait(end) {
                    let exact = last
                        .as_ref()
                        .is_some_and(|now| now.took(&value, &wanted.0, wanted.1));
                    let proved = proved + if exact { piece.len() } else { 0 };
                    let reason = stop_reason(last.as_ref(), exact);
                    return stop(reason, (&wanted.0, wanted.1), last.as_ref(), proved);
                }
            };
            if let Some(after) = after {
                value = after;
                proved += piece.len();
                sent += 1;
                continue;
            }
            // The guard cancelled the piece. The next pass proves the editor
            // and its unchanged text again, or stops.
            *attempted = sent > 0;
            cancelled += 1;
            if cancelled == REDRAWS {
                require(sent > 0, "stale_browser_target")?;
                return stop("browser_focus_moved", kept, None, proved);
            }
        }
        // An editor can turn a mention or a link into its own content just
        // after the edit. The text counts once it has stayed as it was sent.
        let steady = Instant::now() + STEADY_TEXT;
        let limit = limit.max(steady);
        let kept = (value.value.as_str(), value.start);
        let mut retry = Backoff::default();
        loop {
            let last = !retry.wait(steady);
            let sample = self.insert_sample(doc, &current, "read", 0)?;
            match sample.and_then(|sample| sample.field) {
                Some(now) if now == value => {
                    if last {
                        break;
                    }
                }
                None if Instant::now() < limit => {
                    // The next pass reads the node that took over.
                    match self.replacing_field(surface, doc, field, &current)? {
                        Some(next) => current = next,
                        None => std::thread::sleep(Duration::from_millis(8)),
                    }
                }
                now => {
                    let exact = now.as_ref().is_some_and(|now| now.value == value.value);
                    let proved = if exact { proved } else { 0 };
                    return stop(stop_reason(now.as_ref(), exact), kept, now.as_ref(), proved);
                }
            }
        }
        self.check_owned_text_frame(doc, None)?;
        surface.check_document(self, doc)?;
        self.edit = (pieces.len() == 1 && before.value != value.value).then(|| BrowserEdit {
            document: doc.clone(),
            backend: current.node.backend,
            before: before.value.clone(),
            after: value.value.clone(),
        });
        let reresolved = current.node.backend != field.node.backend;
        Ok(Insertion::Proved {
            value,
            pieces: pieces.len(),
            reresolved,
        })
    }

    /// `None` when the page replaced the editor before the sample.
    fn insert_sample(
        &mut self,
        doc: &OwnedDocument,
        field: &BrowserField,
        operation: &str,
        caret: usize,
    ) -> Result<Option<InsertSample>> {
        match self.insert_guard(doc, field, operation, caret) {
            Err(error) if error.code == "stale_browser_target" || self.detach_candidate(&error) => {
                Ok(None)
            }
            Ok(sample) if sample.field.is_none() && !sample.blocked => Ok(None),
            sample => sample.map(Some),
        }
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
            // The hit of an editor is its text, which the sample above joined.
            let hit = (!focus && field.node.kind != BrowserControl::Rich).then_some(field);
            let current = this.join_identity(doc, &proof, hit)?;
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
        let statement = format!(
            r#"((point) => {{
                const embeds = node => !!node && /^(iframe|frame|object|embed|fencedframe)$/.test(node.localName);
                let active = document.activeElement;
                while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
                if (embeds(active)) return false;
                if ({CLOSED_EDITOR}) return "closed";
                if (point === null) return true;
                let hit = document.elementFromPoint(...point);
                while (hit?.shadowRoot) {{
                    const inner = hit.shadowRoot.elementFromPoint(...point);
                    if (!inner || inner === hit) break;
                    hit = inner;
                }}
                return !!hit && !embeds(hit) && {{scroll: [scrollX, scrollY]}};
            }})({})"#,
            json!(point),
        );
        let result = self.port.evaluate_in(doc.world, &statement)?;
        let status = &result["result"]["value"];
        require(*status != "closed", "unproved_browser_field")?;
        require(*status == true || status.is_object(), "foreign_frame")?;
        if let Some(point) = point {
            // The page may have scrolled since its projection.
            self.port.view.scroll = page_scroll(status);
            let hit = self.port.read_query(ReadQuery::Hit(point))?;
            require(hit["frameId"] == doc.root.frame, "foreign_frame")?;
        }
        Ok(())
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
        let mut current: Option<Vec<BrowserField>> = None;
        for _ in 1..REDRAWS {
            let fields = current.as_deref().unwrap_or(fields);
            match self.prepare_raster_once(doc, w, fields, issued, gesture, region) {
                // Nothing was sent. Prove the same controls on their new nodes.
                Err(error)
                    if error.code == "stale_browser_target" || self.detach_candidate(&error) =>
                {
                    let Some(next) = self.redrawn(doc, w, fields)? else {
                        return Err(error);
                    };
                    current = Some(next);
                }
                result => return result,
            }
        }
        let fields = current.as_deref().unwrap_or(fields);
        self.prepare_raster_once(doc, w, fields, issued, gesture, region)
    }

    /// Another projection of the publication, if the page has changed what it
    /// finds: other nodes for the same controls, or other controls.
    fn redrawn(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        fields: &[BrowserField],
    ) -> Result<Option<Vec<BrowserField>>> {
        let Some(published) = self.published.as_ref().filter(|at| at.document == *doc) else {
            return Ok(None);
        };
        let nodes = published.redrawn.clone();
        let (frame, sequence) = (published.frame.clone(), published.sequence);
        let next = self.owned_fields(doc, w, &frame, sequence)?;
        let moved = self
            .published
            .as_ref()
            .is_some_and(|published| published.redrawn != nodes);
        Ok((moved || next != fields).then_some(next))
    }

    fn prepare_raster_once(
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
                BrowserControl::Select | BrowserControl::Slider | BrowserControl::Disabled
            ) && matches_gesture(field)
        };
        let mut candidates = fields.iter().filter(matches_gesture);
        if matches!(gesture, Gesture::VisualText(_)) {
            self.check_owned_text_frame(doc, candidates.clone().next().map(|field| field.point))?;
        }
        if let Some(issued) = issued {
            // A script control only binds its own state below, and only when the
            // view already listed it. Its live states may differ from the view.
            let bound = |field: &&BrowserField| !field.scripted() && matches_gesture(field);
            let mut observed = issued.iter().filter(bound).peekable();
            require(
                observed.peek().is_none()
                    || observed.eq(candidates.clone().filter(|field| !field.scripted())),
                "stale_browser_target",
            )?;
        }
        let Some(first) = candidates.next() else {
            // The text frame check above already covers a text.
            if matches!(gesture, Gesture::Chord(keys) if writes_text(keys)) {
                let closed = self.port.evaluate_in(doc.world, CLOSED_EDITOR)?;
                require(closed["result"]["value"] == false, "unproved_browser_field")?;
            }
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
                    let same_node = hit["backendNodeId"] == self.live_node(field.node.backend);
                    let rich = field.node.kind == BrowserControl::Rich;
                    if same_node
                        || (rich || !field.editable()) && {
                            // An editor owns whatever its text is made of.
                            let rule = if rich { "covers" } else { "hit" };
                            let hit = self.control_details(doc, field.node.backend, rule, point);
                            self.release_controls(hit)? == true
                        }
                    {
                        require(target.replace(field).is_none(), "stale_browser_target")?;
                    }
                }
                let Some(field) = target else {
                    return Ok(None);
                };
                if matches!(gesture, Gesture::Pointer(PointerAction::DoubleClick(_))) {
                    if field.editable() {
                        BrowserRasterEffect::Selection(field.clone(), self.field_value(doc, field)?)
                    } else {
                        let watch =
                            self.control_details(doc, field.node.backend, "watch_double", point);
                        let armed = self.release_controls(watch)?;
                        if armed != true && armed != "state" {
                            return Ok(None);
                        }
                        BrowserRasterEffect::Control {
                            proved: false.into(),
                            until: None.into(),
                            run_state: false,
                        }
                    }
                } else if field.editable() {
                    BrowserRasterEffect::Focus(field.clone(), self.field_value(doc, field)?)
                } else {
                    let activation =
                        self.control_details(doc, field.node.backend, "activation", point);
                    require(
                        self.release_controls(activation)? == field.node.activation,
                        "stale_browser_target",
                    )?;
                    if field.navigates() {
                        BrowserRasterEffect::Navigation
                    } else if field.publishes_state()
                        && matches!(gesture, Gesture::Click(..))
                        && issued.is_some_and(|issued| {
                            issued.iter().any(|old| {
                                old.backend() == field.backend() && old.same_control(field)
                            })
                        })
                    {
                        let watch =
                            self.control_details(doc, field.node.backend, "watch_raster", point);
                        if self.release_controls(watch)? != "state" {
                            return Ok(None);
                        }
                        BrowserRasterEffect::Control {
                            proved: false.into(),
                            until: None.into(),
                            run_state: false,
                        }
                    } else {
                        return Ok(None);
                    }
                }
            }
            _ => {
                require(candidates.next().is_none(), "stale_browser_target")?;
                let field = first;
                match gesture {
                    Gesture::VisualText(text) => {
                        // Focus alone receives the text. Refuse here, because a
                        // filtered candidate would fall through as no field at all.
                        require(field.overlaps(region), "focused_field_outside_region")?;
                        if text.contains('\t') {
                            require(field.multiline(), "literal_tab_unsupported")?;
                            require(
                                issued.is_some_and(|fields| fields.contains(field)),
                                "unproved_browser_field",
                            )?;
                        }
                        // Plain ASCII reaches this route as key strokes. There a line
                        // break is Enter, which sends the message of a chat editor.
                        // `type` inserts the same text without any key.
                        let strokes = text.is_ascii() && !text.contains('\t');
                        require(
                            !text.contains('\n')
                                || field.multiline()
                                    && !(strokes && field.node.kind == BrowserControl::Rich),
                            "multiline_text_unsupported",
                        )?;
                        let before = self.field_value(doc, field)?;
                        require(before.focused, "stale_browser_target")?;
                        let (wanted, caret) = before.replace(text)?;
                        require(
                            wanted.encode_utf16().count() <= FIELD_UNITS,
                            "invalid_browser_text",
                        )?;
                        require(
                            wanted != before.value || before.start != before.end,
                            "browser_effect_already_present",
                        )?;
                        BrowserRasterEffect::Text(field.clone(), before, wanted, caret, None.into())
                    }
                    // Keys in an editor follow its own rules and its visual lines.
                    // Their paint stays the proof.
                    Gesture::Chord(_) if field.node.kind == BrowserControl::Rich => {
                        return Ok(None);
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
                                || hit["backendNodeId"] != self.live_node(field.node.backend)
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

    pub(crate) fn arm_canvas_double(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        (x, y): (u16, u16),
    ) -> Result<Option<BrowserRasterReadback>> {
        let (vw, vh, left, top) = self.owned_viewport(doc, w)?;
        let (x, y) = (f64::from(x) - left, f64::from(y) - top);
        if !(0.0..vw).contains(&x) || !(0.0..vh).contains(&y) {
            return Ok(None);
        }
        let point = [x as i64, y as i64];
        let hit = self.port.read_query(ReadQuery::Hit(point))?;
        let Some(backend) = hit["backendNodeId"]
            .as_i64()
            .filter(|_| hit["frameId"] == doc.root.frame)
        else {
            return Ok(None);
        };
        let watch = self.control_details(doc, backend, "watch_canvas_double", point);
        Ok(
            (self.release_controls(watch)? == true).then(|| BrowserRasterReadback {
                document: doc.clone(),
                effect: BrowserRasterEffect::Control {
                    proved: false.into(),
                    until: None.into(),
                    run_state: false,
                },
            }),
        )
    }

    pub(crate) fn arm_run_state(
        &mut self,
        doc: &OwnedDocument,
        field: &BrowserField,
    ) -> Result<BrowserRasterReadback> {
        let watch = self.control_details(doc, field.node.backend, "watch_run_state", field.point);
        require(
            self.release_controls(watch)? == "state",
            "unsupported_expectation",
        )?;
        Ok(BrowserRasterReadback {
            document: doc.clone(),
            effect: BrowserRasterEffect::Control {
                proved: false.into(),
                until: None.into(),
                run_state: true,
            },
        })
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
        if let BrowserRasterEffect::Control {
            proved,
            until,
            run_state,
        } = &proof.effect
        {
            if !proved.get() && after == before {
                let read = format!("{READ_EFFECT}(false,{run_state})");
                let read = self.port.evaluate_in(after.world, &read)?;
                proved.set(matches!(
                    read["result"]["value"].as_array().map(Vec::as_slice),
                    Some(
                        [Value::Bool(true), Value::Bool(true), Value::Bool(true), ..,]
                            | [Value::Bool(true), _, _, Value::Bool(true)]
                    )
                ));
            }
            if proved.get() {
                let (p, x, w) = surface;
                self.check_owned_document(p, x, w, after)?;
                return Ok(true);
            }
            // The page had its time. Without a state the paint stays unbound,
            // which ends the wait as for any other unbound click.
            let end = until
                .get()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(1));
            until.set(Some(end));
            require(after == before && Instant::now() < end, "child_deadline")?;
            return Ok(false);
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
            BrowserRasterEffect::Text(field, prior, value, caret, held) => {
                self.check_owned_text_frame(after, Some(field.point))?;
                let mut current = self.field_value(after, field);
                if field.node.kind == BrowserControl::Rich
                    && let Err(error) = &current
                    && self.detach_candidate(error)
                    && let Some(next) = self.replacing_field(surface, after, field, field)?
                    && let Some(published) = &mut self.published
                {
                    // The page drew the editor again after the input.
                    published
                        .redrawn
                        .insert(field.node.backend, next.node.backend);
                    current = self.field_value(after, field);
                }
                current.map(|current| {
                    let text = &current.value == value
                        || field.node.kind == BrowserControl::Rich
                            && current.took(prior, value, *caret);
                    let proved =
                        current.focused && text && current.start == *caret && current.end == *caret;
                    if proved {
                        held.replace(Some(current.value));
                    }
                    proved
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
            BrowserRasterEffect::Navigation | BrowserRasterEffect::Control { .. } => {
                unreachable!("checked above")
            }
        };
        match self.check_owned_document(p, x, w, after) {
            Err(error) if error.code == "rotated_document" => return Ok(false),
            result => result?,
        }
        if matches!(proved, Ok(true))
            && let BrowserRasterEffect::Text(field, prior, value, ..)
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

    /// Hold `text` as a `copy` of this document at `generation` does.
    pub(crate) fn hold_clipboard(&mut self, doc: &OwnedDocument, generation: u64, text: String) {
        self.clipboard = Some((doc.clone(), generation, text));
    }

    pub(crate) fn held_clipboard(&self, doc: &OwnedDocument) -> Option<&str> {
        let (owner, _, text) = self.clipboard.as_ref()?;
        (owner == doc).then_some(text)
    }

    pub(crate) fn insert_raster_text(
        &mut self,
        surface: OwnedSurface<'_>,
        proof: &BrowserRasterReadback,
        text: &str,
        attempted: &mut bool,
    ) -> Result<()> {
        let inserted = self.insert_guarded_text(surface, proof, text, attempted);
        self.disarm_insert();
        inserted
    }

    fn insert_guarded_text(
        &mut self,
        surface: OwnedSurface<'_>,
        proof: &BrowserRasterReadback,
        text: &str,
        attempted: &mut bool,
    ) -> Result<()> {
        let BrowserRasterEffect::Text(field, before, wanted, caret, _) = &proof.effect else {
            return Err(Fault::refuse("unproved_browser_field"));
        };
        require(
            crate::action::valid_visual_text(text)
                && (!text.contains(['\n', '\t']) || field.multiline()),
            "invalid_browser_text",
        )?;
        let (p, x, w) = surface;
        let guarded = field.node.kind == BrowserControl::Rich;
        self.check_owned_document(p, x, w, &proof.document)?;
        self.check_owned_text_frame(&proof.document, Some(field.point))?;
        let mut redraws = 0;
        loop {
            let ready = (|| -> Result<()> {
                require(
                    self.field_value(&proof.document, field)? == *before,
                    "stale_browser_target",
                )?;
                self.check_owned_document(p, x, w, &proof.document)?;
                if guarded {
                    let armed = self.insert_guard(&proof.document, field, "arm", 0)?;
                    require(armed.field.as_ref() == Some(before), "stale_browser_target")?;
                }
                Ok(())
            })();
            match ready {
                Err(error)
                    if guarded
                        && redraws < REDRAWS
                        && (error.code == "stale_browser_target"
                            || self.detach_candidate(&error))
                        && self.rebind(&proof.document, w, field, false)? =>
                {
                    redraws += 1;
                }
                ready => break ready?,
            }
        }
        self.port
            .input_rpc("Input.insertText", json!({"text":text}), true, attempted)?;
        if guarded && let Ok(after) = self.insert_guard(&proof.document, field, "read", 0) {
            let now = after.field;
            if after.blocked && now.as_ref().is_none_or(|now| now.value == before.value) {
                // The guard cancelled the edit before it reached any field.
                *attempted = false;
                return Err(Fault::refuse("stale_browser_target"));
            }
            if now.is_some_and(|now| now.start != *caret && now.took(before, wanted, *caret)) {
                let _ = self.insert_guard(&proof.document, field, "caret", *caret);
            }
        }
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
                && field.text_receiver().is_some()
                && field.node.kind != BrowserControl::Rich
                && (matches!(
                    input,
                    BrowserInput::Click { .. } | BrowserInput::Type { .. }
                ) || matches!(input, BrowserInput::Key { keysym, .. } if field.edit_key(keysym))),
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
                let cold = if click {
                    Some(surface.guard(field, input, false, true)?)
                } else {
                    None
                };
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
                    let current = successor.as_ref().unwrap_or(field);
                    let suggestion = if click {
                        None
                    } else {
                        this.field_suggestion(doc, current, Some(&expected))?
                    };
                    let capture = || surface.guard_edit(field, input, true, suggestion);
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
                    effect["backend"] = json!(current.backend());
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
        self.deliver_input(surface, doc, field, input, generation, &mut delivery)
    }

    /// The same click for a caller that asked for its delivery alone.
    pub(crate) fn owned_requested_click(
        &mut self,
        surface: OwnedSurface<'_>,
        doc: &OwnedDocument,
        field: &BrowserField,
        input: &BrowserInput,
        generation: u64,
        attempted: &mut bool,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        let mut delivery = Delivery::new(attempted, None, None);
        delivery.requested = true;
        self.deliver_input(surface, doc, field, input, generation, &mut delivery)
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
        // The sample below proves the hit of an editor, which lands on its text.
        require(
            hit["frameId"] == doc.root.frame
                && (field.node.kind == BrowserControl::Rich
                    || hit["backendNodeId"] == self.live_node(field.node.backend)),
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

    /// Deliver one input. A page can redraw the control while its proof is
    /// read. As long as nothing was sent, the node that draws the same control
    /// now goes through the whole proof again.
    fn deliver_input(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
        input: &BrowserInput,
        generation: u64,
        delivery: &mut Delivery<'_, '_>,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        let click = matches!(input, BrowserInput::Click { .. });
        let mut redraws = 0;
        loop {
            match self.deliver_once(surface, doc, field, input, generation, delivery) {
                Err(error)
                    if !*delivery.attempted
                        && delivery.window.is_none()
                        && self.published.is_some()
                        && redraws < REDRAWS
                        && (error.code == "stale_browser_target"
                            || self.detach_candidate(&error))
                        && self.rebind(doc, surface.witness(), field, click)? =>
                {
                    redraws += 1;
                }
                result => return result,
            }
        }
    }

    fn deliver_once(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
        input: &BrowserInput,
        generation: u64,
        delivery: &mut Delivery<'_, '_>,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        field.refuse_inert()?;
        if field.node.kind == BrowserControl::Slider {
            return self
                .slider_input(surface, doc, field, input, delivery.attempted)
                .map(|effect| (effect, None));
        }
        if field.node.kind == BrowserControl::Select {
            return self
                .select_input(surface, doc, field, input, delivery.attempted)
                .map(|effect| (effect, None));
        }
        let edit_key = matches!(input, BrowserInput::Key { keysym, .. } if field.edit_key(keysym));
        let rich = field.node.kind == BrowserControl::Rich;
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
                None => {
                    let binding = match input {
                        BrowserInput::Click { .. } => FieldBinding::PinClick,
                        BrowserInput::Type { .. } | BrowserInput::Key { .. } => {
                            FieldBinding::PinType
                        }
                        _ => FieldBinding::Inspect,
                    };
                    self.bound_field(doc, field, binding)?
                }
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
            BrowserInput::Key { keysym, .. } => crate::action::chord(keysym)?.1,
            _ => String::new(),
        };
        let clipboard = input.clipboard_action();
        let copy = clipboard == Some("copy");
        let paste = clipboard == Some("paste");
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
                valid_field_text(selected, field.multiline()),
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
                    if hit["backendNodeId"] != self.live_node(field.node.backend) {
                        let rich = field.node.kind == BrowserControl::Rich;
                        require(rich || !field.editable(), "stale_browser_target")?;
                        let rule = if rich { "covers" } else { "hit" };
                        let hit = self.control_details(doc, field.node.backend, rule, field.point);
                        require(self.release_controls(hit)? == true, "stale_browser_target")?;
                    }
                }
                None
            }
            _ if insertion.is_some() => {
                let text = insertion.as_deref().unwrap();
                let before = before.as_ref().ok_or_else(unsupported_capability)?;
                require(
                    before.focused && valid_field_text(text, field.multiline()),
                    "invalid_browser_text",
                )?;
                let next = before.replace(text)?;
                require(
                    next.0.encode_utf16().count() <= FIELD_UNITS,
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
                            || field.multiline(),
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
            // The hit named an element of the document. It is still under the
            // window point only while the page stays where it was read.
            require(
                !matches!(input, BrowserInput::Click { .. }) || self.port.view.held(),
                "stale_browser_target",
            )?;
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
        } else if edit_key {
            let suggestion = self.field_suggestion(doc, field, before.as_ref())?;
            let pressed = surface
                .guard_edit(field, input, pixels, suggestion)
                .map_err(popup_fault)?;
            (pressed, false)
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
            let watch_submit = if !delivery.requested && field.node.activation["kind"] == "form" {
                let capture =
                    self.control_details(doc, field.node.backend, "watch_submit", field.point);
                let armed = self.release_controls(capture)?;
                // Nothing is armed on a node that the page already replaced.
                require(!armed.is_null(), "stale_browser_target")?;
                armed == true
            } else {
                false
            };
            // A script control proves its click by a DOM change made while its own
            // trusted click dispatches. A requested click reports the same change,
            // whatever its control, and never waits for a document that may not come.
            let watch_effect = if before.is_none()
                && !watch_submit
                && (delivery.requested || field.node.activation["kind"] == "script")
            {
                let capture =
                    self.control_details(doc, field.node.backend, "watch_effect", field.point);
                let armed = self.release_controls(capture)?;
                require(!armed.is_null(), "stale_browser_target")?;
                (armed == true || armed == "state").then_some(armed == "state")
            } else {
                None
            };
            // Give the press/release exchange its own cap after target revalidation.
            self.owned_deadline();
            let script = watch_effect.is_some();
            return self.with_lifecycle(watch, |this| {
                this.port.downloads.arm(doc);
                delivery.click(&mut this.port, field.point)?;
                // Both mouse commands were acknowledged. Missing effect evidence must
                // not erase known delivery or trigger a second dispatch.
                let result = if let Some(before) = before.as_ref() {
                    this.editable_click_effect(surface, doc, field, before, delivery)
                        .map(|effect| (effect, None))
                } else if watch_submit && this.handled_submit(surface, doc, field) {
                    Ok((
                        json!({"kind":"form_submitted","trusted":true,"default_prevented":true}),
                        None,
                    ))
                } else if let Some(state) = watch_effect {
                    this.script_click_effect(surface, doc, state)
                } else {
                    surface
                        .successor(this, doc)
                        .map(|doc| (json!({"kind":"document_changed"}), Some(doc)))
                };
                match this.join_download(result, script && !delivery.requested) {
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
                this.port.downloads.arm(doc);
                this.port
                    .dispatch_key(key.as_ref().expect("checked key"), delivery.attempted)?;
                // As for a click, a missing successor keeps the known delivery.
                let result = surface
                    .successor(this, doc)
                    .map(|doc| (json!({"kind":"document_changed"}), Some(doc)));
                match this.join_download(result, false) {
                    Err(error) if error.code != "js_dialog_open" => Ok((unproved(error), None)),
                    result => result,
                }
            });
        }
        if let Some(text) = insertion.as_deref()
            && delivery.window.is_none()
            && (field.node.kind == BrowserControl::Rich || chunks(text).len() > 1)
        {
            let before = before.as_ref().expect("checked editor");
            let inserted =
                self.insert_pieces(surface, doc, field, before, text, delivery.attempted);
            self.disarm_insert();
            let mut effect = match inserted? {
                Insertion::Stopped(effect) => return Ok((effect, None)),
                Insertion::Proved {
                    value,
                    pieces,
                    reresolved,
                } => {
                    let mut effect = json!({"kind":"field_value","pieces":pieces,
                        "sha256":crate::frame::digest(value.value.as_bytes())});
                    if reresolved {
                        effect["reresolved"] = json!(true);
                    }
                    effect
                }
            };
            if parked {
                effect["pointer_park"] = json!(true);
            }
            if paste {
                effect["clipboard_sha256"] = json!(crate::frame::digest(text.as_bytes()));
            }
            return Ok((effect, None));
        }
        match input {
            _ if insertion.is_some() => {
                self.owned_deadline();
                delivery.insert(&mut self.port, insertion.as_deref().unwrap())?;
            }
            BrowserInput::Key { .. } => {
                delivery.key(&mut self.port, key.as_ref().expect("checked key"))?;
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
                    } else if matches!(input, BrowserInput::Type { .. }) || edit_key {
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
                let before = before.as_ref().expect("issued key field");
                // Enter sends the text of a chat editor, which then holds none.
                let submitted = rich
                    && key.as_ref().is_some_and(|key| key.key == "Enter")
                    && after.focused
                    && after.value.is_empty()
                    && !before.value.is_empty();
                submitted || proof.proves(before, &after)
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
                let mut effect = if key_readback.is_some()
                    && delivery.window.is_none()
                    && after.end > KEY_OFFSETS
                {
                    unproved(Fault::refuse("browser_selection_out_of_range"))
                } else if key_readback.is_some() {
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

    fn handled_submit(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        field: &BrowserField,
    ) -> bool {
        let capture = self.control_details(doc, field.node.backend, "read_submit", field.point);
        self.release_controls(capture)
            .is_ok_and(|value| value == "changed" || value == "handled" && field.handles_submit())
            && surface.check_document(self, doc).is_ok()
    }

    // Issue #78: a hit outside the DOM is not observable here. Settle on a
    // witnessed change, refuse a page that was already changing, and hand a
    // replaced document to the navigation proof. Polling stays within the first
    // three quarters of the transport budget and the closing read within the
    // next eighth, so no read is in flight at the cutoff.
    // A control that publishes a state of its own gets a longer window for it.
    fn script_click_effect(
        &mut self,
        surface: impl EditSurface,
        doc: &OwnedDocument,
        state: bool,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        let cutoff = self.service_deadline(Duration::from_secs(2));
        let budget = cutoff.saturating_duration_since(Instant::now());
        let (end, tail) = (cutoff - budget / 4, cutoff - budget / 8);
        let window = Duration::from_millis(if state { 1000 } else { 300 });
        let end = end.min(browser_click_focus_deadline().min(Instant::now() + window));
        let mut retry = Backoff::default();
        let mut last = false;
        loop {
            require(
                Instant::now() < if last { tail } else { end },
                "browser_click_effect_unobserved",
            )?;
            let read = format!("{READ_EFFECT}({last})");
            let read = match self.port.evaluate_in(doc.world, &read) {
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
                Some(
                    [Value::Bool(true), Value::Bool(true), Value::Bool(true), ..]
                    | [Value::Bool(true), _, _, Value::Bool(true)],
                ) => {
                    return match surface.check_document(self, doc) {
                        Err(error) if error.code == "rotated_document" => {
                            let successor = surface.successor(self, doc)?;
                            Ok((json!({"kind":"document_changed"}), Some(successor)))
                        }
                        checked => checked.map(|()| (json!({"kind":"dom_changed"}), None)),
                    };
                }
                Some([_, Value::Bool(false), _, rest @ ..])
                    if last || !state || rest.is_empty() =>
                {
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
        let backend = self.live_node(backend);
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
        // This private projection never publishes. Keep the fused scope and
        // the nodes of the issued publication out of it.
        let (scope, published) = (self.scope.take(), self.published.take());
        let fields = self.owned_fields(doc, surface.witness(), "replacement", 1);
        (self.scope, self.published) = (scope, published);
        let mut matches = fields?.into_iter().filter(|candidate| {
            candidate.node.backend != current.node.backend
                && candidate.node.backend != field.node.backend
                && field.same_control(candidate)
        });
        Ok(match (matches.next(), matches.next()) {
            (Some(candidate), None) if candidate.row["focused"] == true => Some(candidate),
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
            // The click got a file. No document follows.
            require(!self.click_downloads(), "download_started")?;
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

// [clicked, quiet before the press, changed by the click, own state changed].
// An own state that changed after the dispatch must also hold. A page that keeps
// flipping it by itself does not prove this click.
const READ_EFFECT: &str = r#"((finish, runState) => {
    const key = Symbol.for(runState ? "standpoint.run.state" : "standpoint.owned.effect"), watch = globalThis[key];
    if (!watch) return null;
    watch.since = watch.own() ? watch.since ?? performance.now() : null;
    const settled = watch.since !== null && (watch.direct || performance.now() - watch.since >= 150);
    const changed = watch.changed && watch.accepts();
    if (finish || settled || watch.quiet && changed) {
        watch.abort.abort();
        delete globalThis[key];
    }
    return [watch.clicked, watch.quiet, changed, settled];
})"#;

const ACTIONS: [&str; 12] = [
    "button",
    "link",
    "textbox",
    "combobox",
    "checkbox",
    "radio",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "slider",
    "tab",
    "option",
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
/// Named controls of the accessibility tree that the DOM snapshot, taken a
/// moment later, no longer has.
fn unmatched_controls(ax: &Value, snapshot: &Value) -> Result<Vec<i64>> {
    let known: HashSet<i64> = list(&snapshot["documents"][0]["nodes"], "backendNodeId")?
        .iter()
        .filter_map(Value::as_i64)
        .collect();
    Ok(list(ax, "nodes")?
        .iter()
        .filter(|n| {
            n["ignored"] == false
                && n["name"]["value"]
                    .as_str()
                    .is_some_and(|name| !name.trim().is_empty())
                && matches!(
                    n["role"]["value"].as_str(),
                    Some(
                        "button"
                            | "link"
                            | "textbox"
                            | "searchbox"
                            | "combobox"
                            | "checkbox"
                            | "menuitem"
                            | "menuitemcheckbox"
                            | "menuitemradio"
                            | "slider"
                    )
                )
        })
        .filter_map(|n| n["backendDOMNodeId"].as_i64())
        .filter(|backend| !known.contains(backend))
        .collect())
}

fn projection_places(snapshot: &Value, fields: &[BrowserField], torn: bool) -> Result<Untold> {
    (!torn && snapshot["truncated"] == false)
        .then(|| untold_places(&snapshot["places"], fields))
        .transpose()
}

/// The places of a projection that its fields do not tell, without nested ones.
fn untold_places(places: &Value, fields: &[BrowserField]) -> Result<Vec<Place>> {
    let holds = |[x, y, w, h]: Place, [left, top, right, bottom]: x11::SurfaceRect| {
        x <= left && y <= top && right <= x + w && bottom <= y + h
    };
    let mut places: Vec<(i64, bool, Place)> = serde_json::from_value(places.clone())?;
    places.retain(|&(backend, drawn, place @ [x, y, w, h])| {
        !fields.iter().any(|field| {
            let [left, top, right, bottom] = field.bounds();
            if drawn {
                // The name of a control covers the picture on it.
                let area = [left, top, right - left, bottom - top];
                field.node.kind != BrowserControl::Disabled
                    && !field.node.name.trim().is_empty()
                    && holds(area, [x, y, x + w, y + h])
            } else {
                // A control around a field is a container, and the field speaks for it.
                field.backend() == backend || holds(place, field.bounds())
            }
        })
    });
    places.sort_by_key(|&(.., [_, _, w, h])| std::cmp::Reverse(w * h));
    let mut kept: Vec<Place> = Vec::new();
    for (.., place @ [x, y, w, h]) in places {
        if !kept.iter().any(|&outer| holds(outer, [x, y, x + w, y + h])) {
            kept.push(place);
        }
    }
    Ok(kept)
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
    )
}

type Viewport = (f64, f64, f64, f64);
/// Left, top, width and height in the window.
type Place = [i64; 4];
/// Where a complete page reading shows something that its fields do not tell.
type Untold = Option<Vec<Place>>;

struct FieldProjection {
    fields: Vec<BrowserField>,
    scope: Option<FieldScope>,
    untold: Untold,
    torn: bool,
    truncated: bool,
}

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
    // Whether the content of this node belongs to a `contenteditable` region.
    let mut editing = vec![false; count];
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
        editing[i] = match map.get("contenteditable").map(String::as_str) {
            Some("" | "true" | "plaintext-only") => true,
            Some("false") => false,
            _ => up.is_some_and(|u| editing[u]),
        };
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
    for (i, name) in names.iter().enumerate() {
        let name = string(strings, name)?;
        if (name.eq_ignore_ascii_case("iframe") || name.eq_ignore_ascii_case("frame"))
            && !captured.contains(&(i as i64))
        {
            skipped_frames += 1;
        }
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
            if !tainted[i] {
                let named = !name.trim().is_empty();
                let input = attr("type").unwrap_or("text");
                let element = !matches!(native.as_str(), "input" | "select" | "textarea");
                let host = element && editing[i] && !parent[i].is_some_and(|u| editing[u]);
                // Chrome reports no read-only property for an editing host.
                let writable = prop("readonly") != true
                    && attr("readonly").is_none()
                    && attr("aria-readonly") != Some("true");
                let kind = if host {
                    writable.then_some(BrowserControl::Rich)
                } else if native == "select"
                    && attr("multiple").is_none()
                    && matches!(r, "combobox" | "listbox")
                {
                    Some(BrowserControl::Select)
                } else if matches!(r, "textbox" | "searchbox" | "combobox") && !element && writable
                {
                    match native.as_str() {
                        "textarea" => Some(BrowserControl::Field),
                        "input" if matches!(input, "text" | "search" | "tel" | "url") => {
                            Some(BrowserControl::SingleLine)
                        }
                        _ => None,
                    }
                } else if named && r == "slider" && writable && (element || input == "range") {
                    Some(BrowserControl::Slider)
                } else if named
                    && match r {
                        "link" => native == "a" && attr("href").is_some(),
                        "button" if native == "button" => attr("type") != Some("reset"),
                        "button" => element || matches!(input, "submit" | "button"),
                        "checkbox" => element || input == "checkbox",
                        "menuitem" | "menuitemcheckbox" | "menuitemradio" => element,
                        _ => false,
                    }
                {
                    Some(BrowserControl::Activate)
                } else {
                    None
                };
                let disabled = prop("disabled") == true
                    || attr("disabled").is_some()
                    || attr("aria-disabled") == Some("true");
                let kind = match kind {
                    Some(_) if disabled => Some(BrowserControl::Disabled),
                    kind => kind,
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
        let mut row = element_row(n, &id, name, bounds, container);
        if owned_fields
            .as_deref()
            .and_then(|fields| fields.get(&id))
            .is_some_and(|(node, _)| node.kind == BrowserControl::Rich)
            && !matches!(r, "textbox" | "searchbox" | "combobox")
        {
            // An editor without a role still takes text.
            row["role"] = json!("textbox");
        }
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
    if owned_fields.is_some() {
        // Pictures, and every control. The caller takes out the controls that it
        // offers. A reader gets no name here, only the place. The room is for rows
        // that leave the resident, and these do not.
        let clickable: HashSet<usize> = nodes["isClickable"]["index"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| usize::try_from(i.as_u64()?).ok())
            .collect();
        let form_control = |name: &Value| {
            string(strings, name).is_ok_and(|name| {
                ["button", "input", "select", "textarea"]
                    .iter()
                    .any(|native| name.eq_ignore_ascii_case(native))
            })
        };
        let mut ids = HashMap::new();
        for (i, id) in attrs
            .iter()
            .enumerate()
            .filter_map(|(i, a)| Some((i, a.get("id")?)))
        {
            ids.entry(id).or_insert(i);
        }
        let mut places = Vec::new();
        for i in (0..count).filter(|&i| visible[i] && parent[i].is_some()) {
            let native = string(strings, &names[i])?.to_ascii_lowercase();
            let drawn = matches!(
                native.as_str(),
                "canvas" | "img" | "svg" | "video" | "iframe" | "frame" | "object" | "embed"
            );
            let node = by_backend.get(&backend[i]).copied();
            if drawn
                || clickable.contains(&i)
                || form_control(&names[i])
                || node.is_some_and(|n| n["ignored"] == false)
                    && (ACTIONS.contains(&role(i)) || property(node, "focusable") == true)
            {
                // A label speaks for its control, which can be hidden behind it.
                let owner = match attrs[i].get("for") {
                    _ if native != "label" => Some(i),
                    Some(id) => ids.get(id).copied(),
                    None => (i + 1..count)
                        .take_while(|&j| within(i, j))
                        .find(|&j| form_control(&names[j])),
                };
                places.push((backend[owner.unwrap_or(i)], drawn, boxes[i]));
            }
        }
        out["places"] = json!(places);
    }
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

/// Reads of an issued container, for a Run `wait` and for its whole text. Page
/// events wake a wait. Neither sends input, and a match that was there at the
/// start of a wait never counts.
pub(crate) mod page_wait {
    use super::*;
    use crate::run_protocol::{Matched, Rect};

    const GROUP: &str = "standpoint-owned-wait";
    /// The longest silence before the caller's window is checked again.
    const SLICE: Duration = Duration::from_millis(250);
    /// A match, a second match and their absence must outlive one redraw.
    const CONFIRM: Duration = Duration::from_millis(100);
    /// How long a redraw may keep the container out of the document.
    const LOST_MS: f64 = 1000.0;
    /// A style rule can reveal a match without any page event.
    const UNPROMPTED: Duration = Duration::from_secs(1);
    const MATCHES: usize = 256;
    const TEXT: u64 = 4 << 20;

    /// The container of an issued control: the nearest pane around it.
    const CONTAINER: &str = r#"
        const PANE = "main,dialog,aside,nav," + ["main", "log", "feed", "dialog", "alertdialog",
            "tabpanel", "complementary", "navigation"].map(role => `[role=${role}]`).join();
        const up = node => node.parentElement ?? node.getRootNode().host ?? null;
        const pane = node => {
            if (node.matches(PANE)) return true;
            const flow = getComputedStyle(node).overflowY;
            return (flow === "auto" || flow === "scroll") &&
                (node.scrollHeight > node.clientHeight || node.clientHeight * 3 >= innerHeight);
        };
        const around = node => {
            while (node && node !== document.body && !pane(node)) node = up(node);
            return node ?? document.body;
        };
        const anchored = anchor !== null && anchor.isConnected && anchor.ownerDocument === document;"#;

    /// The rendered text of the container in one turn of the page, so it is
    /// never a mix of two versions. Controls keep their values to themselves.
    /// Only editing hosts and masked elements can put a secret in the text, so
    /// their attributes come along. `limits` names what the text lacks and
    /// transparent text that it has.
    const TEXT_OF: &str = r#"
        const root = anchor === null ? document.body : anchored ? around(up(anchor)) : null;
        if (!root) return null;
        const text = root.innerText.toWellFormed();
        if (text.length > limit) return {text: null};
        const limits = new Set(), hosts = [];
        for (const node of [root, ...root.querySelectorAll("*")]) {
            if (node.matches("iframe,frame")) limits.add("frame_text_omitted");
            if (node.shadowRoot) limits.add("shadow_text_omitted");
            const style = getComputedStyle(node), masked = style.webkitTextSecurity !== "none";
            const host = masked || node.hasAttribute("contenteditable");
            if (!host && style.opacity !== "0" || !node.innerText?.trim()) continue;
            if (!node.checkVisibility({visibilityProperty: true})) continue;
            if (!host) limits.add("transparent_text_included");
            else hosts.push({clear: !masked && node.checkVisibility({opacityProperty: true}), attributes:
                Object.fromEntries([...node.attributes].map(a => [a.name, a.value.toLowerCase()]))});
        }
        return {text, hosts, limits: [...limits].sort()};"#;

    /// The isolated world keeps the container and its first text across Runs.
    /// Its observers stop with the wait's own deadline.
    const BEGIN: &str = r#"
        const slot = Symbol.for("standpoint.owned.wait"), last = globalThis[slot];
        // The wait of a click that was never sent stays in front of the one it put aside.
        const held = token => [last, last?.aside].find(state => state?.token === token);
        const old = held(previous);
        // Without a point, the caller named the container of the wait it continues.
        const root = x === null ? old?.locate() :
            around(anchored ? up(anchor) : document.elementFromPoint(x, y));
        if (!root) return null;
        last?.stop();
        const resumed = old !== undefined && old.locate() === root;
        const state = resumed ? old : {revision: 0, base: null, text: null, since: 0, lost: null, aside: held(aside)};
        if (state.aside) state.aside.aside = null;
        const label = node => [node.localName, node.id, node.getAttribute("role"),
                               node.getAttribute("aria-label")].join("\n");
        state.pin = node => {
            state.root = node;
            state.id = node.id;
            state.label = label(node);
            state.path = [];
            for (let at = node; at !== document.body && at.parentElement; at = at.parentElement) {
                const name = label(at), peers = [...at.parentElement.children].filter(n => label(n) === name);
                state.path.push({parent: at.parentElement, name, at: peers.indexOf(at), of: peers.length});
            }
        };
        // A redraw can replace the container. Accept only the element that
        // took its place: the same ID or the same position among its peers.
        state.locate = () => {
            if (state.root.isConnected) return state.root;
            let node = state.id ? document.getElementById(state.id) : null;
            if (node === null || label(node) !== state.label) {
                let i = state.path.findIndex(step => step.parent.isConnected);
                if (i < 0) return null;
                for (node = state.path[i].parent; i >= 0; i--) {
                    const step = state.path[i];
                    const peers = [...node.children].filter(n => label(n) === step.name);
                    if (peers.length !== step.of) return null;
                    node = peers[step.at];
                }
            }
            state.pin(node);
            return node;
        };
        state.sample = () => {
            clearTimeout(state.due);
            state.due = 0;
            const now = performance.now(), root = state.locate();
            if (root === null) {
                state.lost ??= now;
                return;
            }
            state.lost = null;
            if (!text) return;
            const seen = root.innerText;
            state.sampled = performance.now();
            state.cost = state.sampled - now;
            if (seen !== state.text) {
                state.text = seen;
                state.since = state.sampled;
            }
        };
        state.held = () => state.lost === null && state.text !== state.base ? performance.now() - state.since : 0;
        const changed = records => {
            const root = state.root;
            if (records && root.isConnected) {
                const near = records.filter(r => root.contains(r.target) || r.target.contains(root));
                if (!near.length) return;
                if (near.some(r => r.type === "childList" && r.target !== root && r.target.contains(root)))
                    state.pin(root);
            }
            state.revision++;
            if (!text) {
                state.sample();
                state.wake?.();
                return;
            }
            if (state.due) return;
            // Keep the reads of a long text below a tenth of the page's time.
            const rest = state.sampled + 10 * state.cost - performance.now();
            if (rest > 0) state.due = setTimeout(state.sample, rest);
            else state.sample();
        };
        // Resolve on the next relevant event (`seen` is a revision), when the
        // text has been still for `hold`, or after `ms`.
        state.poll = (seen, ms, hold) => new Promise(resolve => {
            const report = () => {
                clearTimeout(state.timer);
                state.wake = null;
                if (!text || state.due || performance.now() - state.sampled > 10 * state.cost) state.sample();
                resolve({revision: state.revision, held: state.held(), length: state.text?.length ?? 0,
                         lost: state.lost === null ? 0 : Math.max(1, performance.now() - state.lost)});
            };
            if (!text && seen !== null && seen !== state.revision) return report();
            if (!text && seen !== null) state.wake = report;
            const held = text ? state.held() : 0;
            state.timer = setTimeout(report, held > 0 ? Math.max(0, Math.min(ms, hold - held)) : ms);
        });
        state.read = hold => {
            state.sample();
            const held = state.held();
            return held >= hold ? {text: state.text, held} : null;
        };
        // What stands before a match in the container, without the names of
        // controls. A redrawn button keeps it, and a later answer has its own.
        state.describe = nodes => nodes.map(node => {
            const rect = node.getBoundingClientRect(), root = state.root;
            const shown = rect.width > 0 && rect.height > 0 && node.checkVisibility({
                opacityProperty: true, visibilityProperty: true, checkOpacity: true, checkVisibilityCSS: true});
            const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
            walker.currentNode = node;
            let before = "";
            for (let i = 0; i < 2000 && before.length < 200 && walker.previousNode(); i++) {
                const parent = walker.currentNode.parentElement;
                if (parent?.closest("button,[role=button],a,select,textarea,script,style")) continue;
                before = (walker.currentNode.data + before).replace(/\s+/g, " ");
            }
            return {shown, before: before.trim().slice(-160), box: [rect.x, rect.y, rect.width, rect.height]};
        });
        const watch = new AbortController();
        const observer = new MutationObserver(changed);
        state.stop = () => {
            watch.abort();
            observer.disconnect();
            clearTimeout(state.life);
            clearTimeout(state.due);
            state.due = 0;
            state.wake?.();
        };
        state.token = token;
        if (!resumed) state.pin(root);
        const every = {subtree: true, childList: true, characterData: true, attributes: true};
        for (const scope of new Set([document, root.getRootNode()])) observer.observe(scope, every);
        for (const name of ["transitionend", "animationend"])
            document.addEventListener(name, () => changed(null), {capture: true, signal: watch.signal});
        state.life = setTimeout(state.stop, life);
        state.sampled = state.cost = 0;
        state.sample();
        // Nothing watched the text between two Runs. Only time seen counts.
        state.since = performance.now();
        if (!resumed) state.base = state.text;
        globalThis[slot] = state;
        return {resumed, anchored};"#;
    const STATE: &str = r#"globalThis[Symbol.for("standpoint.owned.wait")]"#;

    /// The issued control that names a container. It is fixed when the Run starts.
    pub(crate) struct Anchor {
        id: String,
        /// None when no control of the current observation has this ID. It can
        /// still name the container of the wait that this one continues.
        control: Option<Issued>,
    }

    struct Issued {
        backend: i64,
        point: [i64; 2],
        role: String,
        name: String,
    }

    impl Anchor {
        pub(crate) fn new(id: &str, field: Option<&BrowserField>) -> Self {
            Self {
                id: id.to_owned(),
                control: field.map(|field| Issued {
                    backend: field.backend(),
                    point: field.point,
                    role: field.row["role"].as_str().unwrap_or("").to_owned(),
                    name: field.node.name.clone(),
                }),
            }
        }
    }

    #[derive(Clone, PartialEq)]
    pub(crate) enum Want {
        Appears { role: String, name: String },
        TextStable { hold: Duration },
    }

    #[derive(Clone, Debug, PartialEq)]
    pub(super) struct Seen {
        pub(super) backend: i64,
        pub(super) before: String,
    }

    /// The baseline of an unmet wait. The same wait continues from it in the
    /// next Run unless input or another document came between them.
    pub(super) struct Baseline {
        token: String,
        /// The first and the latest issued ID that named this container.
        ids: Vec<String>,
        document: Document,
        control: u64,
        want: Want,
        known: Vec<Seen>,
        /// The unmet wait that a click's own condition put aside until the
        /// click is sent.
        aside: Option<Box<Self>>,
    }

    /// One Run step's progress. It proves nothing across steps.
    pub(crate) struct Progress {
        want: Want,
        reported: Option<u64>,
        probed: Option<(u64, Instant)>,
        /// The slowest read of the matches so far.
        pub(crate) cost: Duration,
        candidate: Option<(Option<i64>, Instant)>,
    }

    /// Return the indexes in `current` that no baseline match accounts for.
    /// A match is old when its node is, or when it replaced a baseline node
    /// that is gone and follows the same text. Each old match counts once.
    pub(super) fn unaccounted(known: &mut [Seen], current: &[Seen]) -> Vec<usize> {
        let mut spent: Vec<bool> = known
            .iter()
            .map(|old| current.iter().any(|now| now.backend == old.backend))
            .collect();
        let mut new = Vec::new();
        for (i, now) in current.iter().enumerate() {
            if known.iter().any(|old| old.backend == now.backend) {
                continue;
            }
            match (0..known.len()).find(|&k| !spent[k] && known[k].before == now.before) {
                Some(k) => {
                    spent[k] = true;
                    known[k].backend = now.backend;
                }
                None => new.push(i),
            }
        }
        new
    }

    #[test]
    fn redrawn_matches_stay_old_and_one_later_match_is_new() {
        let seen = |backend, before: &str| Seen {
            backend,
            before: before.into(),
        };
        let mut known = vec![seen(1, "first"), seen(2, "same"), seen(3, "same")];
        // Every node is new. The text before each one accounts for it.
        let redrawn = [seen(11, "first"), seen(12, "same"), seen(13, "same")];
        assert!(unaccounted(&mut known, &redrawn).is_empty());
        assert_eq!(known, redrawn);
        // One more after equal text is new, and so is one after its own text.
        let mut later = redrawn.to_vec();
        later.push(seen(14, "same"));
        assert_eq!(unaccounted(&mut known, &later), [3]);
        later[3] = seen(14, "later");
        assert_eq!(unaccounted(&mut known, &later), [3]);
        // A match that left keeps its place for the redraw that returns it.
        assert!(unaccounted(&mut known, &redrawn[1..]).is_empty());
        assert!(unaccounted(&mut known, &[seen(21, "first")]).is_empty());
        // A live node stays old when the text before it changes.
        assert!(unaccounted(&mut known, &[seen(12, "edited")]).is_empty());
    }

    impl ProfilePort {
        fn wait_value(
            &mut self,
            doc: &OwnedDocument,
            expression: &str,
            promise: bool,
        ) -> Result<Value> {
            self.owned_deadline();
            let mut reply = self.port.call(
                "Runtime.evaluate",
                json!({"contextId":doc.world,"expression":expression,"returnByValue":true,
                       "awaitPromise":promise}),
            )?;
            self.wait_document(doc)?;
            require(
                reply.get("exceptionDetails").is_none(),
                "stale_browser_target",
            )?;
            Ok(reply["result"]["value"].take())
        }

        fn wait_document(&self, doc: &OwnedDocument) -> Result<()> {
            require(
                self.port.generation == doc.root.generation,
                "rotated_document",
            )
        }

        fn wait_matches(
            &mut self,
            doc: &OwnedDocument,
            role: &str,
            name: &str,
        ) -> Result<Vec<i64>> {
            self.owned_deadline();
            let root = self.port.call(
                "Runtime.evaluate",
                json!({"contextId":doc.world,"expression":format!("{STATE}.root"),"objectGroup":GROUP}),
            )?;
            let tree = self.port.call(
                "Accessibility.queryAXTree",
                json!({"objectId":field(&root, "/result/objectId")?,"role":role,"accessibleName":name}),
            )?;
            self.wait_document(doc)?;
            let mut nodes = Vec::new();
            for node in list(&tree, "nodes")? {
                if node["ignored"] == false
                    && let Some(backend) = node["backendDOMNodeId"].as_i64()
                    && !nodes.contains(&backend)
                {
                    nodes.push(backend);
                }
            }
            require(nodes.len() <= MATCHES, "match_limit")?;
            Ok(nodes)
        }

        /// Keep the matches that are rendered, with the text before each one.
        fn wait_describe(
            &mut self,
            doc: &OwnedDocument,
            nodes: &[i64],
        ) -> Result<Vec<(Seen, Value)>> {
            let mut objects = Vec::with_capacity(nodes.len());
            let mut live = Vec::with_capacity(nodes.len());
            for &backend in nodes {
                self.owned_deadline();
                match self.port.resolve_node(backend, doc.world, GROUP) {
                    Ok(node) => {
                        objects.push(json!({"objectId":field(&node, "/object/objectId")?}));
                        live.push(backend);
                    }
                    // The page dropped the node after the query. The next event probes again.
                    Err(e) if self.port.valid && e.code == "foreign_or_failed_reply" => {}
                    Err(e) => return Err(e),
                }
            }
            if live.is_empty() {
                return Ok(Vec::new());
            }
            let reply = self.port.call(
                "Runtime.callFunctionOn",
                json!({"executionContextId":doc.world,"arguments":objects,"returnByValue":true,
                       "functionDeclaration":format!("function (...nodes) {{ return {STATE}.describe(nodes); }}")}),
            )?;
            self.wait_document(doc)?;
            let rows = reply["result"]["value"]
                .as_array()
                .filter(|rows| rows.len() == live.len())
                .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
            Ok(live
                .into_iter()
                .zip(rows)
                .filter(|(_, row)| row["shown"] == true)
                .map(|(backend, row)| {
                    let before = row["before"].as_str().unwrap_or("").to_owned();
                    (Seen { backend, before }, row["box"].clone())
                })
                .collect())
        }

        fn wait_release<T>(&mut self, result: Result<T>) -> Result<T> {
            let release = if self.port.valid && self.port.session.is_some() {
                self.port.release_objects(GROUP).map(|_| ())
            } else {
                Ok(())
            };
            result.and_then(|value| release.map(|()| value))
        }

        /// Take the baseline, or continue the one that an unmet wait left. A
        /// `fresh` one puts that wait aside.
        pub(crate) fn begin_wait(
            &mut self,
            doc: &OwnedDocument,
            anchor: &Anchor,
            want: Want,
            control: u64,
            life: Duration,
            fresh: bool,
        ) -> Result<Progress> {
            self.wait_document(doc)?;
            let mut previous = self.wait.take().filter(|old| {
                old.control == control && (fresh || old.want == want) && old.document == doc.root
            });
            if fresh {
                self.wait = previous.take();
            }
            let result = self.wait_baseline(doc, anchor, &want, previous, control, life);
            let baseline = self
                .wait_release(result)
                .inspect_err(|_| self.stop_wait(doc))?;
            let aside = self.wait.take().map(Box::new);
            self.wait = Some(Baseline { aside, ..baseline });
            Ok(Progress {
                want,
                reported: None,
                probed: None,
                cost: Duration::ZERO,
                candidate: None,
            })
        }

        fn wait_baseline(
            &mut self,
            doc: &OwnedDocument,
            anchor: &Anchor,
            want: &Want,
            previous: Option<Baseline>,
            control: u64,
            life: Duration,
        ) -> Result<Baseline> {
            require(
                anchor.control.is_some()
                    || previous
                        .as_ref()
                        .is_some_and(|old| old.ids.contains(&anchor.id)),
                "invalid_anchor",
            )?;
            let issued = anchor.control.as_ref();
            let node = match issued
                .map(|at| self.port.resolve_node(at.backend, doc.world, GROUP))
                .transpose()
            {
                Ok(Some(node)) => json!({"objectId":field(&node, "/object/objectId")?}),
                Ok(None) => json!({"value":null}),
                Err(e) if self.port.valid && e.code == "foreign_or_failed_reply" => {
                    json!({"value":null})
                }
                Err(e) => return Err(e),
            };
            let point = issued.map(|at| at.point);
            let token = crate::token()?;
            let reply = self.port.call(
                "Runtime.callFunctionOn",
                json!({"executionContextId":doc.world,"returnByValue":true,
                    "functionDeclaration":format!(
                        "function (anchor, x, y, previous, aside, token, text, life) {{{CONTAINER}{BEGIN}}}"),
                    "arguments":[node, {"value":point.map(|p| p[0])}, {"value":point.map(|p| p[1])},
                        {"value":previous.as_ref().map(|old| &old.token)},
                        {"value":self.wait.as_ref().map(|old| &old.token)}, {"value":token},
                        {"value":matches!(want, Want::TextStable { .. })},
                        {"value":life.as_millis() as u64}]}),
            )?;
            self.wait_document(doc)?;
            let begun = &reply["result"]["value"];
            require(
                reply.get("exceptionDetails").is_none(),
                "stale_browser_target",
            )?;
            require(begun.is_object(), "container_lost")?;
            // The page replaced the issued control. Its place names the same
            // container only while an equal control is still inside.
            if let Some(at) = issued.filter(|_| begun["anchored"] != true) {
                require(
                    !self.wait_matches(doc, &at.role, &at.name)?.is_empty(),
                    "stale_browser_target",
                )?;
            }
            let mut ids = vec![anchor.id.clone()];
            let known = match (want, previous) {
                (_, Some(old)) if begun["resumed"] == true => {
                    if old.ids[0] != anchor.id {
                        ids.insert(0, old.ids[0].clone());
                    }
                    old.known
                }
                (Want::Appears { role, name }, _) => {
                    let nodes = self.wait_matches(doc, role, name)?;
                    self.wait_describe(doc, &nodes)?
                        .into_iter()
                        .map(|(seen, _)| seen)
                        .collect()
                }
                (Want::TextStable { .. }, _) => Vec::new(),
            };
            Ok(Baseline {
                token,
                ids,
                document: doc.root.clone(),
                control,
                want: want.clone(),
                known,
                aside: None,
            })
        }

        /// Wait for the next page event within `end`, then look once.
        pub(crate) fn poll_wait(
            &mut self,
            doc: &OwnedDocument,
            w: &x11::Witness,
            at: &mut Progress,
            end: Instant,
        ) -> Result<Option<Matched>> {
            let now = Instant::now();
            let mut slice = SLICE.min(end.saturating_duration_since(now) / 4);
            let mut seen = json!(at.reported);
            let hold = match at.want {
                Want::TextStable { hold } => hold,
                Want::Appears { .. } => {
                    // Rest between reads of a page that never stops changing,
                    // and let a candidate outlive the redraw that showed it.
                    let rest = at
                        .probed
                        .filter(|(revision, _)| Some(*revision) != at.reported)
                        .map(|(_, when)| when + (3 * at.cost).max(Duration::from_millis(50)));
                    let due = at.candidate.as_ref().map(|(_, since)| *since + CONFIRM);
                    if at.probed.is_none() {
                        // A match may have come between two Runs of one chain.
                        slice = Duration::ZERO;
                    } else if let Some(until) = rest.max(due) {
                        slice = slice.min(until.saturating_duration_since(now));
                        seen = Value::Null;
                    }
                    Duration::ZERO
                }
            };
            let report = self.wait_value(
                doc,
                &format!(
                    "{STATE}.poll({seen},{},{})",
                    slice.as_millis(),
                    hold.as_millis()
                ),
                true,
            )?;
            let lost = finite(&report["lost"])?;
            require(lost < LOST_MS, "container_lost")?;
            let revision = report["revision"].as_u64().ok_or_else(invalid_cdp_reply)?;
            at.reported = Some(revision);
            if lost > 0.0 {
                return Ok(None);
            }
            let Want::Appears { role, name } = at.want.clone() else {
                return self.wait_text(doc, hold, &report);
            };
            let start = Instant::now();
            let settled = |since: Instant| start.duration_since(since) >= CONFIRM;
            let due = match (&at.candidate, at.probed) {
                (Some((_, since)), _) => settled(*since),
                (None, Some((probed, when))) => {
                    let idle = start.duration_since(when);
                    idle >= UNPROMPTED || probed != revision && idle >= 3 * at.cost
                }
                (None, None) => true,
            };
            if !due {
                return Ok(None);
            }
            let result = self.wait_new(doc, &role, &name);
            let mut new = self.wait_release(result)?;
            at.probed = Some((revision, start));
            at.cost = at.cost.max(start.elapsed());
            // One backend names the match. None stands for more than one.
            let found = match new.as_slice() {
                [] => {
                    at.candidate = None;
                    return Ok(None);
                }
                [(only, _)] => Some(only.backend),
                _ => None,
            };
            match &at.candidate {
                Some((prior, since)) if *prior == found && settled(*since) => {}
                Some((prior, _)) if *prior == found => return Ok(None),
                _ => {
                    at.candidate = Some((found, start));
                    return Ok(None);
                }
            }
            require(found.is_some(), "ambiguous_target")?;
            let (_, bounds) = new.remove(0);
            let view = self.owned_viewport(doc, w)?;
            let r#box = inward_box(finite_box(&bounds)?, view).and_then(|bounds| {
                let [x, y, w, h] = bounds.map(|v| u32::try_from(v).ok());
                Some(Rect {
                    x: x?,
                    y: y?,
                    w: w?,
                    h: h?,
                })
            });
            Ok(Some(Matched::Appears { role, name, r#box }))
        }

        fn wait_new(
            &mut self,
            doc: &OwnedDocument,
            role: &str,
            name: &str,
        ) -> Result<Vec<(Seen, Value)>> {
            let nodes = self.wait_matches(doc, role, name)?;
            let mut known = match &self.wait {
                Some(baseline) => baseline.known.clone(),
                None => return Err(Fault::refuse("stale_probe")),
            };
            let (old, fresh): (Vec<_>, Vec<_>) = nodes
                .into_iter()
                .partition(|node| known.iter().any(|seen| seen.backend == *node));
            let mut rows = self.wait_describe(doc, &fresh)?;
            let current: Vec<_> = known
                .iter()
                .filter(|seen| old.contains(&seen.backend))
                .chain(rows.iter().map(|(seen, _)| seen))
                .cloned()
                .collect();
            let kept = current.len() - rows.len();
            let new = unaccounted(&mut known, &current);
            if let Some(baseline) = &mut self.wait {
                baseline.known = known;
            }
            let mut index = kept;
            rows.retain(|_| {
                index += 1;
                new.contains(&(index - 1))
            });
            Ok(rows)
        }

        fn wait_text(
            &mut self,
            doc: &OwnedDocument,
            hold: Duration,
            report: &Value,
        ) -> Result<Option<Matched>> {
            let hold = hold.as_millis();
            if finite(&report["held"])? < hold as f64 {
                return Ok(None);
            }
            require(
                report["length"].as_u64().is_some_and(|n| n <= TEXT),
                "text_too_large",
            )?;
            let read = self.wait_value(doc, &format!("{STATE}.read({hold})"), false)?;
            let Some(text) = read["text"].as_str() else {
                return Ok(None);
            };
            Ok(Some(Matched::TextStable {
                sha256: crate::frame::digest(text.as_bytes()),
                chars: text.chars().count() as u32,
                stable_ms: finite(&read["held"])? as u32,
            }))
        }

        /// An unmet wait continues only until input past this control epoch.
        pub(crate) fn carry_wait(&mut self, control: u64) {
            if let Some(baseline) = &mut self.wait {
                baseline.control = control;
                baseline.aside = None;
            }
        }

        /// Read one page of the text around an issued control, or of the whole
        /// document. Every page comes with the digest of the text it was cut from.
        pub(crate) fn container_text(
            &mut self,
            doc: &OwnedDocument,
            field: Option<&BrowserField>,
            page: usize,
        ) -> Result<Value> {
            self.wait_document(doc)?;
            let result = self.whole_text(doc, field);
            let read = self.wait_release(result)?;
            require(read.is_object(), "stale_browser_target")?;
            let text = read["text"]
                .as_str()
                .ok_or_else(|| Fault::refuse("text_too_large"))?;
            for host in list(&read, "hosts")? {
                let attributes = serde_json::from_value(host["attributes"].clone())?;
                require(
                    host["clear"] == true && !sensitive(&attributes),
                    "sensitive_text",
                )?;
            }
            let room = crate::ipc::result_room() - TEXT_RESERVE;
            let (mut rest, mut shown, mut pages) = (text, "", 0);
            loop {
                let (kept, short) = cut(rest, room);
                pages += 1;
                if pages == page {
                    shown = kept;
                }
                if !short {
                    break;
                }
                rest = &rest[kept.len()..];
            }
            Ok(
                json!({"text":shown,"page":page,"pages":pages,"chars":text.chars().count(),
                     "sha256":crate::frame::digest(text.as_bytes()),"limitations":read["limits"]}),
            )
        }

        fn whole_text(
            &mut self,
            doc: &OwnedDocument,
            field: Option<&BrowserField>,
        ) -> Result<Value> {
            let anchor = match field {
                None => json!({"value":null}),
                Some(field) => match self.port.resolve_node(field.backend(), doc.world, GROUP) {
                    Ok(node) => json!({"objectId":super::field(&node, "/object/objectId")?}),
                    // The page dropped the issued control after the view.
                    Err(e) if self.port.valid && e.code == "foreign_or_failed_reply" => {
                        return Err(Fault::refuse("stale_browser_target"));
                    }
                    Err(e) => return Err(e),
                },
            };
            let mut reply = self.port.call(
                "Runtime.callFunctionOn",
                json!({"executionContextId":doc.world,"returnByValue":true,
                    "functionDeclaration":format!("function (anchor, limit) {{{CONTAINER}{TEXT_OF}}}"),
                    "arguments":[anchor, {"value":TEXT}]}),
            )?;
            self.wait_document(doc)?;
            require(
                reply.get("exceptionDetails").is_none(),
                "stale_browser_target",
            )?;
            Ok(reply["result"]["value"].take())
        }

        /// A wait that ended has no baseline to continue. An unmet one keeps it,
        /// and so does the one behind the wait of a click that was `unsent`.
        pub(crate) fn end_wait(&mut self, doc: &OwnedDocument, unsent: bool) {
            let aside = self.wait.take().and_then(|ended| ended.aside);
            self.wait = aside.filter(|_| unsent).map(|aside| *aside);
            self.stop_wait(doc);
        }

        /// Stop the page's observers. An open dialog pauses the page, so there
        /// they stop at the wait's own deadline.
        fn stop_wait(&mut self, doc: &OwnedDocument) {
            if crate::authority::authority_live().is_ok()
                && self.port.valid
                && self.wait_document(doc).is_ok()
            {
                self.owned_deadline();
                let drop = if self.wait.is_some() {
                    String::new()
                } else {
                    format!("; delete {STATE}")
                };
                let _ = self
                    .port
                    .evaluate_in(doc.world, &format!("{STATE}?.stop(){drop}"));
            }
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
#[allow(unused_macros)]
macro_rules! cdp_unit_tests {
    () => {};
}

#[cfg(test)]
mod tests {
    use super::*;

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

    // Only a hit test can miss, and in one batch a real failure outranks the miss.
    #[test]
    fn hit_miss_never_hides_a_failed_reply() {
        const MISS: &str = "No node found at given location";
        let batch = |replies: &[(u64, &str)]| {
            let end = Instant::now() + Duration::from_secs(5);
            let (stream, mut incoming) = UnixStream::pair().unwrap();
            let (writer, _requests) = UnixStream::pair().unwrap();
            stream.set_nonblocking(true).unwrap();
            let mut port = Port::new(Transport::Pipe {
                reader: BufReader::new(Timed { stream, end }),
                writer: Timed {
                    stream: writer,
                    end,
                },
                record: Vec::new(),
            });
            port.session = Some("page".into());
            for (id, message) in replies {
                let reply =
                    json!({"id":id,"sessionId":"page","error":{"code":-32000,"message":message}});
                write!(incoming, "{reply}\0").unwrap();
            }
            let reads = [ReadQuery::Frames, ReadQuery::Hit([1, 1])];
            let code = match replies {
                [_] => port.read_query(reads[1]).unwrap_err().code,
                _ => port.read_batch(reads).unwrap_err().code,
            };
            assert!(port.valid);
            code
        };
        assert_eq!(batch(&[(1, MISS)]), "stale_browser_target");
        assert_eq!(batch(&[(1, "other")]), "foreign_or_failed_reply");
        for (frames, hit) in [("other", MISS), (MISS, MISS), (MISS, "other")] {
            assert_eq!(batch(&[(1, frames), (2, hit)]), "foreign_or_failed_reply");
            assert_eq!(batch(&[(2, hit), (1, frames)]), "foreign_or_failed_reply");
        }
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

    cdp_unit_tests!();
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
