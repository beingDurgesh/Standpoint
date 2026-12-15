//! Bound Chromium transport. The trusted launcher selects the page and
//! browser instance. Decisions never contain an endpoint, method or script.
use crate::{
    Fault, Result,
    action::{PointerAction, mono_ns},
    authority::{Gesture, browser_click_focus_deadline, child_deadline},
    require, x11,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};
use tungstenite::{Message, WebSocket, client::client_with_config, protocol::WebSocketConfig};
use x11rb::{
    connection::Connection,
    protocol::{Event, xproto::*},
};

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
        .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))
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

enum Transport {
    Socket(Box<WebSocket<Timed<TcpStream>>>),
    Pipe {
        reader: BufReader<Timed<UnixStream>>,
        writer: Timed<UnixStream>,
    },
}
impl Transport {
    fn deadline(&mut self, end: Instant) {
        match self {
            Self::Socket(ws) => ws.get_mut().end = end,
            Self::Pipe { reader, writer } => {
                reader.get_mut().end = end;
                writer.end = end;
            }
        }
    }
    fn live(&self) -> Result<()> {
        let end = match self {
            Self::Socket(ws) => ws.get_ref().end,
            Self::Pipe { writer, .. } => writer.end,
        };
        require(Instant::now() < end, "child_deadline")
    }
    fn send(&mut self, mut data: String) -> Result<()> {
        match self {
            Self::Socket(ws) => ws
                .send(Message::text(data))
                .map_err(|_| Fault::refuse("cdp_send_failed")),
            Self::Pipe { writer, .. } => {
                data.push(char::from(0));
                writer
                    .write_all(data.as_bytes())
                    .map_err(|_| Fault::refuse("cdp_send_failed"))
            }
        }
    }
    fn receive(&mut self, owned: bool) -> Result<Message> {
        self.live()?;
        match self {
            Self::Socket(ws) => {
                let msg = ws.read().map_err(|_| Fault::refuse("cdp_read_failed"))?;
                if matches!(msg, Message::Ping(_)) {
                    ws.flush().map_err(|_| Fault::refuse("cdp_send_failed"))?;
                }
                Ok(msg)
            }
            Self::Pipe { reader, .. } => {
                // Owned observation reads a full accessibility tree and DOM snapshot.
                // Keep the frame bound independent of the smaller public projection.
                let limit = if owned { 16 * 1024 * 1024 } else { 256 * 1024 };
                let mut record = Vec::new();
                reader
                    .take((limit + 1) as u64)
                    .read_until(0, &mut record)
                    .map_err(|_| Fault::refuse("cdp_read_failed"))?;
                require(
                    record.len() <= limit && record.pop() == Some(0),
                    "invalid_cdp_frame",
                )?;
                Ok(Message::text(
                    String::from_utf8(record).map_err(|_| Fault::refuse("invalid_cdp_frame"))?,
                ))
            }
        }
    }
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
    created: Option<String>,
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
            created: None,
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
                        self.creating || self.created.as_deref() == info["targetId"].as_str(),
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
        if self.created.as_deref() == Some(id) {
            self.created = None;
        }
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
                    && opener.as_deref().map_or_else(
                        || self.created.as_deref() == Some(id),
                        |opener| self.contains(opener),
                    )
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
        let created = opener.is_none() && self.created.as_deref() == Some(id);
        if self.targets.len() == MAX_OWNED_TABS
            || !(created || opener.is_some_and(|opener| self.contains(opener)))
        {
            return false;
        }
        self.births.remove(index);
        if created {
            self.created = None;
        }
        // A popup can cross origins during startup. Explicit selection grants it input.
        self.targets.push(OwnedTab {
            id: id.into(),
            selected: created,
        });
        true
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
    // A renderer reply can arrive after the dialog is handled. Only the exact
    // interrupted request and its flattened session can be consumed later.
    interrupted: HashMap<u64, String>,
}

struct OwnedWorld {
    session: String,
    target: String,
    root: Document,
    context: i64,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct JavaScriptDialog {
    serial: u64,
    generation: u64,
    frame: String,
    kind: String,
    url: String,
    default_prompt: Option<String>,
}

impl JavaScriptDialog {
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
        let list = self.rpc("Target.getTargets", json!({}), false)?;
        let rows = list["targetInfos"]
            .as_array()
            .ok_or_else(|| Fault::refuse("invalid_target_list"))?;
        require(rows.len() <= 16, "target_limit")?;
        let mut window = Value::Null;
        let mut pages = Vec::new();
        for row in rows.iter().filter(|v| v["type"] == "page") {
            let next = self.rpc(
                "Browser.getWindowForTarget",
                json!({"targetId":field(row,"/targetId")?}),
                false,
            )?;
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
            interrupted: HashMap::new(),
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

    fn clear_owned_world(&mut self) {
        self.owned_world = None;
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
        self.owned_world = None;
        let revision = self.world_revision;
        let context = self.call(
            "Page.createIsolatedWorld",
            json!({"frameId":root.frame,"worldName":"Standpoint owned document"}),
        )?["executionContextId"]
            .as_i64()
            .filter(|id| *id > 0)
            .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
        require(self.generation == root.generation, "rotated_document")?;
        if single_frame && self.world_revision == revision {
            self.owned_world = Some(OwnedWorld {
                session,
                target: target.to_owned(),
                root: root.clone(),
                context,
            });
        }
        Ok(context)
    }

    fn dispatch_click(&mut self, [x, y]: [i64; 2], attempted: &mut bool) -> Result<()> {
        let before = self.seq;
        let result = (|| {
            for kind in ["mousePressed", "mouseReleased"] {
                self.call(
                    "Input.dispatchMouseEvent",
                    json!({"type":kind,"x":x,"y":y,"button":"left","clickCount":1}),
                )?;
            }
            Ok(())
        })();
        *attempted = self.seq != before;
        result
    }

    fn rpc(&mut self, method: &str, params: Value, target: bool) -> Result<Value> {
        let session = self.session.clone().filter(|_| target);
        self.session_rpc(method, params, session.as_deref())
    }
    fn session_rpc(&mut self, method: &str, params: Value, session: Option<&str>) -> Result<Value> {
        require(self.valid, "attachment_lost")?;
        self.transport.live()?;
        if method == "Page.handleJavaScriptDialog" {
            require(
                self.dialog.is_some() && session.is_some() && session == self.session.as_deref(),
                "stale_browser_target",
            )?;
        } else {
            require(session.is_none() || self.dialog.is_none(), "js_dialog_open")?;
        }
        self.valid = false;
        self.exchange(method, params, session).map_err(|mut fault| {
            if matches!(
                fault.code.as_str(),
                "cdp_send_failed" | "cdp_read_failed" | "invalid_cdp_frame"
            ) {
                fault.detail = format!("{method}: {}", fault.code);
            }
            fault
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
                let Some(frame) = params["frameId"].as_str().filter(|id| !id.is_empty()) else {
                    return Ok(None);
                };
                let kind = field(params, "/type")?;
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
                    frame: frame.to_owned(),
                    kind: kind.to_owned(),
                    url: field(params, "/url")?.to_owned(),
                    default_prompt: if kind == "prompt" {
                        Some(
                            params["defaultPrompt"]
                                .as_str()
                                .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?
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
                    params
                        .get("frameId")
                        .is_none_or(|frame| frame.as_str() == Some(&dialog.frame))
                }) {
                    return Ok(self.dialog.take());
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn exchange(&mut self, method: &str, params: Value, session: Option<&str>) -> Result<Value> {
        self.seq += 1;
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
        self.transport.send(req.to_string())?;
        let mut detached = false;
        let mut detach_confirmed = false;
        let mut closed = false;
        let mut acknowledged = None;
        for _ in 0..256 {
            let s = match self.transport.receive(self.owned)? {
                Message::Text(s) => s,
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => return Err(Fault::refuse("unexpected_cdp_frame")),
            };
            let mut res: Value = serde_json::from_str(&s)?;
            if res.get("id").is_none() {
                let event = field(&res, "/method")?;
                if res.get("sessionId").is_none() {
                    if self.owned && event == "Browser.downloadWillBegin" {
                        self.download_triggered = true;
                    }
                    if let Some(tabs) = &mut self.tabs {
                        tabs.event(event, &res["params"]);
                    }
                }
                if event == "Target.detachedFromTarget" {
                    let id = res["params"]["sessionId"].as_str();
                    detach_confirmed |= id.is_some() && id == detaching;
                    if id
                        .is_none_or(|id| Some(id) == self.session.as_deref() || Some(id) == session)
                    {
                        // The owned pipe can bind a different page after a tab closes.
                        require(self.owned && id.is_some(), "attachment_lost")?;
                        detached |= session.is_some() && id == session;
                        if id == self.session.as_deref() {
                            self.session = None;
                            self.root_frame = None;
                            self.generation += 1;
                            self.dialog = None;
                            self.clear_owned_world();
                        }
                    }
                    continue;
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
                if res["sessionId"].as_str() == self.session.as_deref()
                    && matches!(
                        res["method"].as_str(),
                        Some(
                            "Page.frameNavigated"
                                | "Page.navigatedWithinDocument"
                                | "Page.frameDetached"
                        )
                    )
                {
                    if let Some(root) = &self.root_frame {
                        let path = if res["method"] == "Page.frameNavigated" {
                            "/params/frame/id"
                        } else {
                            "/params/frameId"
                        };
                        let frame = field(&res, path)?;
                        if frame != root && self.dialog.as_ref().is_none_or(|d| d.frame != frame) {
                            continue;
                        }
                    }
                    require(
                        self.owned || res["method"] != "Page.frameDetached",
                        "attachment_lost",
                    )?;
                    self.generation += 1;
                    self.dialog = None;
                }
                if matches!(
                    event,
                    "Page.javascriptDialogOpening" | "Page.javascriptDialogClosed"
                ) {
                    let serial = self.dialog_serial;
                    if let Some(dialog) = self.dialog_event(event, &res)?
                        && handling == Some(dialog.serial)
                    {
                        require(
                            req["params"]["accept"] == res["params"]["result"]
                                && res["params"]["result"].is_boolean(),
                            "unsettled_browser_input",
                        )?;
                        closed = true;
                        if let Some(result) = acknowledged {
                            self.valid = true;
                            return Ok(result);
                        }
                    }
                    if self.dialog_serial != serial
                        && handling.is_none()
                        && let Some(session) = session
                    {
                        require(self.interrupted.len() < 256, "cdp_event_limit")?;
                        self.interrupted.insert(self.seq, session.to_owned());
                        self.valid = true;
                        return Err(Fault::refuse("js_dialog_open"));
                    }
                }
                continue;
            }
            if let Some(id) = res["id"].as_u64()
                && let Some(interrupted) = self.interrupted.get(&id)
                && res["sessionId"].as_str() == Some(interrupted.as_str())
            {
                require(
                    valid_cdp_result(&res) || valid_cdp_error(&res),
                    "foreign_or_failed_reply",
                )?;
                self.interrupted.remove(&id);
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
                    && error["code"] == -32000
                    && matches!(
                        error["message"].as_str(),
                        Some(
                            "Cannot find context with specified id"
                                | "Execution context was destroyed."
                        )
                    )
                {
                    self.clear_owned_world();
                    return Err(Fault::refuse("rotated_document"));
                }
                let unexposed = method == "Browser.getBrowserCommandLine"
                    && error["code"] == -32000
                    && error["message"]
                        == "Command line not returned because --enable-automation not set.";
                return Err(Fault::refuse(if unexposed {
                    "command_line_unavailable"
                } else {
                    "foreign_or_failed_reply"
                }));
            }
            require(valid_cdp_result(&res), "foreign_or_failed_reply")?;
            if handling.is_some() && !closed && !detached {
                acknowledged = Some(res["result"].take());
                continue;
            }
            self.valid = true;
            require(!detached, "stale_target")?;
            return Ok(res["result"].take());
        }
        Err(Fault::refuse("cdp_event_limit"))
    }

    fn document(&mut self) -> Result<Document> {
        self.root_document(true)
    }
    fn root_document(&mut self, single: bool) -> Result<Document> {
        let v = self.call("Page.getFrameTree", json!({}))?;
        self.document_from(&v, single)
    }

    fn document_from(&self, v: &Value, single: bool) -> Result<Document> {
        require(
            !single || v["frameTree"].get("childFrames").is_none(),
            "ambiguous_document",
        )?;
        let frame = &v["frameTree"]["frame"];
        let id = field(frame, "/id")?;
        require(
            self.root_frame.as_ref().is_none_or(|root| root == id),
            "foreign_frame",
        )?;
        let loader = field(frame, "/loaderId")?;
        let url = frame["url"]
            .as_str()
            .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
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
        let v = self.call("Accessibility.getFullAXTree", json!({"frameId":doc.frame}))?;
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
    history_back: Option<i64>,
    history_forward: Option<i64>,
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
}

fn navigation_history(
    history: &Value,
    current_url: &str,
) -> Result<(Option<i64>, Option<i64>, Option<i64>)> {
    let entries = history["entries"]
        .as_array()
        .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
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
        .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
    fn entry(row: &Value) -> Result<(i64, &str)> {
        let id = row["id"]
            .as_i64()
            .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
        Ok((id, field(row, "/url")?))
    }
    let (current_id, url) = entry(&entries[index])?;
    require(url == current_url, "rotated_document")?;
    let neighbor = |index: Option<usize>| -> Result<Option<i64>> {
        let Some(row) = index.and_then(|index| entries.get(index)) else {
            return Ok(None);
        };
        let (id, url) = entry(row)?;
        Ok((id != current_id && browser_url(url).is_ok()).then_some(id))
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
    Activate,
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
    pub(crate) fn editable(&self) -> bool {
        self.node.kind != BrowserControl::Activate
    }

    pub(crate) fn enters(&self) -> bool {
        self.node.kind == BrowserControl::SingleLine && safe_activation(&self.node.activation)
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
    let kind = x.intern_atom(true, b"_NET_WM_WINDOW_TYPE")?.reply()?.atom;
    let tooltip = x
        .intern_atom(true, b"_NET_WM_WINDOW_TYPE_TOOLTIP")?
        .reply()?
        .atom;
    require(kind != 0 && tooltip != 0, "unproved_browser_popup")?;
    x11::overlapped(x, w, |id| {
        let property = x
            .get_property(false, id, kind, AtomEnum::ATOM, 0, 1)?
            .reply()?;
        require(
            property.bytes_after == 0
                && property.value32().is_some_and(|atoms| atoms.eq([tooltip])),
            "unproved_browser_popup",
        )?;
        Ok(true)
    })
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

// One flattened attachment follows the visible page of an owned browser.
pub(crate) struct ProfilePort {
    port: Port,
    logical: Option<i64>,
    external: bool,
    context: Option<String>,
    need_path: bool,
    owned_target: Option<String>,
    owned_domains_ready: bool,
    pending_doc: Option<(OwnedDocument, Option<u64>)>,
    clipboard: Option<(OwnedDocument, u64, String)>,
    edit: Option<BrowserEdit>,
    tab_view: Vec<Value>,
}
impl ProfilePort {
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
        let end = Instant::now();
        Ok(Self::new(
            Port::new(Transport::Pipe {
                reader: BufReader::new(Timed {
                    stream: reader,
                    end,
                }),
                writer: Timed {
                    stream: writer,
                    end,
                },
            }),
            false,
        ))
    }
    fn new(port: Port, external: bool) -> Self {
        Self {
            port,
            logical: None,
            external,
            context: None,
            need_path: false,
            owned_target: None,
            owned_domains_ready: false,
            pending_doc: None,
            clipboard: None,
            edit: None,
            tab_view: Vec::new(),
        }
    }
    pub(crate) fn invalidate(&mut self) {
        self.port.valid = false;
        self.clear_owned_world();
    }
    pub(crate) fn clear_owned_world(&mut self) {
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
        let args = cmd["arguments"]
            .as_array()
            .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
        require(
            args.first()
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
                && args.iter().all(Value::is_string),
            "invalid_cdp_reply",
        )?;
        p.check_switches(
            args.iter().filter_map(Value::as_str).map(str::as_bytes),
            self.external,
        )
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
                .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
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
            self.port.rpc(
                "Target.detachFromTarget",
                json!({"sessionId":session}),
                false,
            )?;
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
        selected.ok_or_else(|| Fault::refuse("window_profile_unproved"))
    }

    fn sample_owned_tabs(&mut self) -> Result<(i64, Value)> {
        let list = self.port.rpc("Target.getTargets", json!({}), false)?;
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
            let result = self
                .port
                .rpc("Browser.getWindowForTarget", json!({"targetId":id}), false);
            let tabs = self.port.tabs.as_mut().unwrap();
            if result.is_err() && !tabs.eligible(&id) {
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
        for (_, row, active) in visibility
            .into_iter()
            .filter(|(id, _, _)| tabs.contains(id))
        {
            if active {
                require(selected.is_none(), "rotated_document")?;
                selected = Some(row.clone());
            }
            let origin = browser_origin(row["url"].as_str().unwrap_or_default());
            let title = row["title"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(64)
                .collect::<String>();
            view.push(json!({"index":view.len()+1,"title":title,"origin":origin,"active":active}));
        }
        self.tab_view = view;
        Ok((
            window,
            selected.ok_or_else(|| Fault::refuse("rotated_document"))?,
        ))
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
        loop {
            match self.bracket(p, x, w, |_, doc| Ok(doc.url == url)) {
                Ok((proof, true)) if proof["title"] == title => return Ok(proof),
                Ok(_) => {}
                Err(e) if e.code == "rotated_document" => {}
                Err(e) => return Err(e),
            }
            require(crate::authority::retry_poll(end), "wrong_document")?;
        }
    }

    pub(crate) fn owned_ready(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        url: &str,
    ) -> Result<()> {
        let end = self.service_deadline(Duration::from_secs(3));
        self.port.owned = true;
        require(self.command_line(p)?, "window_profile_unproved")?;
        // Both normal and modal startup require this browser-level acknowledgement.
        self.port.rpc(
            "Browser.setDownloadBehavior",
            json!({"behavior":"deny","eventsEnabled":true}),
            false,
        )?;
        loop {
            let ready = match self.owned_document(p, x, w) {
                Ok(doc) if (doc.root.url == "about:blank") == (url == "about:blank") => {
                    Some((doc, None))
                }
                Err(e) if e.code == "js_dialog_open" => self
                    .sample_pending_dialog((p, x, w), url)?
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
                self.port
                    .rpc("Target.setDiscoverTargets", json!({"discover":true}), false)?;
                // Begin recording births after the discovery acknowledgement and pin the launch page.
                self.port.tabs = Some(OwnedTabs::new(&doc.context, doc.window, &doc.target));
                self.context = Some(doc.context.clone());
                self.logical = Some(doc.window);
                self.pending_doc = Some((doc, serial));
                return Ok(());
            }
            require(crate::authority::retry_poll(end), "wrong_document")?;
        }
    }

    fn service_deadline(&mut self, legacy: Duration) -> Instant {
        let end = child_deadline(4.0, legacy);
        self.port.transport.deadline(end);
        end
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
        (p, x, w): (&crate::profile::Candidate, &x11::X, &x11::Witness),
        requested_url: &str,
    ) -> Result<Option<(OwnedDocument, u64)>> {
        p.recheck()?;
        p.confirm(x, w, true)?;
        let contexts = self.default_contexts()?;
        let context = field(&contexts, "/defaultBrowserContextId")?;
        let (window, page) = self.sample(x, w, context)?;
        self.pending_dialog_document(window, &page, context, requested_url)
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
        let target = field(page, "/targetId")?;
        let page_url = field(page, "/url")?;
        if browser_url(page_url).is_err()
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
                dialog.frame == *root && dialog.url == page_url,
                "stale_browser_target",
            )?;
        } else {
            browser_url(&dialog.url)?;
            require(
                dialog.url == page_url || browser_origin(&dialog.url) == browser_origin(page_url),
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
        let root_frame = (!doc.root.frame.is_empty()).then_some(doc.root.frame.as_str());
        let frame_proved = if doc.world == 0 {
            self.pending_doc
                .as_ref()
                .is_some_and(|(pending, serial)| pending == doc && *serial == Some(dialog.serial))
        } else {
            frame_matches(&doc.frames["frameTree"], &dialog.frame, &dialog.url)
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
        surface: (&crate::profile::Candidate, &x11::X, &x11::Witness),
        previous: Option<&OwnedDocument>,
    ) -> Result<OwnedDocument> {
        if self.port.dialog.is_none() {
            match self.owned_document(surface.0, surface.1, surface.2) {
                Err(error) if error.code == "js_dialog_open" => {}
                result => return result,
            }
        }
        if let Some((pending, Some(serial))) = &self.pending_doc
            && self
                .port
                .dialog
                .as_ref()
                .is_some_and(|dialog| dialog.serial != *serial)
        {
            let url = pending.root.url.clone();
            self.pending_doc = self
                .sample_pending_dialog(surface, &url)?
                .map(|(doc, serial)| (doc, Some(serial)));
        }
        previous
            .filter(|doc| doc.world != 0)
            .or_else(|| self.pending_doc.as_ref().map(|(doc, _)| doc))
            .cloned()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))
    }

    pub(crate) fn check_owned_dialog(
        &mut self,
        (p, x, w): (&crate::profile::Candidate, &x11::X, &x11::Witness),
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

    pub(crate) fn owned_dialog_input(
        &mut self,
        surface: (&crate::profile::Candidate, &x11::X, &x11::Witness),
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
        let before = self.port.seq;
        let handled = self.port.call("Page.handleJavaScriptDialog", params);
        *attempted = self.port.seq != before;
        handled?;
        Ok(json!({"kind":"modal_closed","dialog":expected.kind(),"accepted":accept}))
    }

    pub(crate) fn check_owned_document(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        document: &OwnedDocument,
    ) -> Result<()> {
        let current = self.owned_document(p, x, w);
        require(
            self.port
                .tabs
                .as_ref()
                .is_none_or(|tabs| tabs.contains(&document.target)),
            "stale_target",
        )?;
        require(&current? == document, "rotated_document")
    }

    fn owned_root(&mut self) -> Result<(Value, Document)> {
        let frames = self.port.call("Page.getFrameTree", json!({}))?;
        self.port.root_frame = None;
        let root = self.port.document_from(&frames, false)?;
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
        require(self.port.dialog.is_none(), "js_dialog_open")?;
        p.recheck()?;
        p.confirm(x, w, true)?;
        let contexts = self.default_contexts()?;
        let context = field(&contexts, "/defaultBrowserContextId")?;
        // Measure the real active tab with focus emulation suspended.
        if self.port.session.is_some() {
            let result = self.port.call(
                "Emulation.setFocusEmulationEnabled",
                json!({"enabled":false}),
            );
            if self.port.session.is_some() {
                result?;
            }
        }
        let (window, page) = if self.port.tabs.is_some() {
            self.sample_owned_tabs()?
        } else {
            self.sample(x, w, context)?
        };
        let target = field(&page, "/targetId")?;
        if self.owned_target.as_deref() != Some(target) || self.port.session.is_none() {
            self.owned_target = None;
            self.owned_domains_ready = false;
            self.port.clear_owned_world();
            if let Some(session) = self.port.session.take() {
                self.port.root_frame = None;
                self.port.dialog = None;
                self.port.rpc(
                    "Target.detachFromTarget",
                    json!({"sessionId":session}),
                    false,
                )?;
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
            self.owned_domains_ready = true;
        }
        let (frames, root) = self.owned_root()?;
        browser_url(&root.url)?;
        // CDP may keep a fragment separate from the frame URL.
        let frame_url = format!(
            "{}{}",
            root.url,
            frames["frameTree"]["frame"]["urlFragment"]
                .as_str()
                .unwrap_or("")
        );
        require(
            page["url"] == root.url || page["url"] == frame_url,
            "rotated_document",
        )?;
        let world = self.port.owned_world(
            target,
            &root,
            frames["frameTree"].get("childFrames").is_none(),
        )?;
        let status = self.port.call(
            "Runtime.evaluate",
            json!({
                "contextId":world,"returnByValue":true,
                "expression":r#"(() => {
                    const key = Symbol.for("standpoint.owned.visibility");
                    if (!(key in globalThis)) {
                        let epoch = 0;
                        document.addEventListener("visibilitychange", () => { epoch += 1; }, true);
                        Object.defineProperty(globalThis, key, {value: () => epoch});
                    }
                    return {visible: document.visibilityState === "visible", epoch: globalThis[key]()};
                })()"#
            }),
        )?;
        let status = &status["result"]["value"];
        require(status["visible"] == true, "foreign_target")?;
        let visibility = status["epoch"]
            .as_u64()
            .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
        // Structured input also needs page focus when Chrome's omnibox holds it.
        self.port.call(
            "Emulation.setFocusEmulationEnabled",
            json!({"enabled":true}),
        )?;
        let (history_entry, history_back, history_forward) = if self.port.tabs.is_some() {
            let history = self.port.call("Page.getNavigationHistory", json!({}))?;
            navigation_history(&history, &frame_url)?
        } else {
            (None, None, None)
        };
        require(self.port.generation == root.generation, "rotated_document")?;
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

    pub(crate) fn tab_projection(&self, doc: &OwnedDocument, key: bool, typing: bool) -> Value {
        let count = self.tab_view.len();
        let mut shortcuts = Vec::new();
        if key {
            if count < MAX_OWNED_TABS {
                shortcuts.push("ctrl+t");
            }
            if count > 1 {
                shortcuts.push("ctrl+tab");
                if doc.tab_selected {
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
        json!({
            "tabs":self.tab_view,
            "tab_shortcuts":shortcuts,
            "tab_url":typing && doc.tab_selected && doc.root.url == "about:blank",
            "tab_selected":doc.tab_selected,
        })
    }

    pub(crate) fn owned_tab_input(
        &mut self,
        surface: (&crate::profile::Candidate, &x11::X, &x11::Witness),
        doc: &OwnedDocument,
        input: &BrowserInput,
        attempted: &mut bool,
    ) -> Result<(Value, OwnedDocument)> {
        let (p, x, w) = surface;
        self.check_owned_document(p, x, w, doc)?;
        x11::grabbed(x, || {
            require(
                x11::browser_surface(x, w)?.is_empty(),
                "unproved_browser_popup",
            )
        })?;
        let tabs = self.port.tabs.as_mut().expect("owned tab inventory");
        let before: HashSet<_> = tabs.targets.iter().map(|tab| tab.id.clone()).collect();
        let mut next = None;
        let mut navigation = None;
        let mut history = None;
        match input {
            BrowserInput::TabKey { keysym, .. } if keysym.eq_ignore_ascii_case("ctrl+t") => {
                require(before.len() < MAX_OWNED_TABS, "unsupported_capability")?;
                tabs.creating = true;
                *attempted = true;
                let reply =
                    self.port
                        .rpc("Target.createTarget", json!({"url":"about:blank"}), false);
                let tabs = self.port.tabs.as_mut().unwrap();
                tabs.creating = false;
                let id = field(&reply?, "/targetId")?.to_owned();
                require(!before.contains(&id), "foreign_target")?;
                tabs.births
                    .retain(|(target, opener)| opener.is_some() || target == &id);
                tabs.created = Some(id.clone());
                next = Some(id);
            }
            BrowserInput::TabKey { keysym, .. } if keysym.eq_ignore_ascii_case("ctrl+w") => {
                require(
                    doc.tab_selected && before.len() > 1,
                    "unsupported_capability",
                )?;
                *attempted = true;
                let reply =
                    self.port
                        .rpc("Target.closeTarget", json!({"targetId":doc.target}), false)?;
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
                *attempted = true;
                self.port
                    .rpc("Target.activateTarget", json!({"targetId":id}), false)?;
                next = Some(id);
            }
            BrowserInput::TabKey { keysym, .. }
                if keysym.eq_ignore_ascii_case("alt+left")
                    || keysym.eq_ignore_ascii_case("alt+right") =>
            {
                let (operation, entry) = if keysym.eq_ignore_ascii_case("alt+left") {
                    ("back", doc.history_back)
                } else {
                    ("forward", doc.history_forward)
                };
                let entry_id = entry
                    .filter(|_| doc.tab_selected)
                    .ok_or_else(|| Fault::refuse("unsupported_capability"))?;
                *attempted = true;
                self.port
                    .call("Page.navigateToHistoryEntry", json!({"entryId":entry_id}))?;
                history = Some((operation, entry_id));
            }
            BrowserInput::TabUrl { url, .. } => {
                let origin = browser_origin(url);
                require(
                    doc.tab_selected && doc.root.url == "about:blank" && !origin.is_empty(),
                    "unsupported_capability",
                )?;
                *attempted = true;
                let reply = self
                    .port
                    .call("Page.navigate", json!({"url":url,"frameId":doc.root.frame}))?;
                require(
                    reply["frameId"] == doc.root.frame
                        && reply.get("errorText").is_none()
                        && reply["isDownload"] != true,
                    "unsettled_browser_input",
                )?;
                let (path, fragment) = url.split_once('#').unwrap_or((url, ""));
                let expected = if path == origin {
                    if url.contains('#') {
                        format!("{origin}/#{fragment}")
                    } else {
                        format!("{origin}/")
                    }
                } else {
                    url.clone()
                };
                navigation = Some((field(&reply, "/loaderId")?.to_owned(), expected));
            }
            _ => return Err(Fault::refuse("unsupported_capability")),
        }

        let end = self.service_deadline(Duration::from_secs(4));
        loop {
            match self.owned_document(p, x, w) {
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
                    let effect = if let Some((operation, entry_id)) = history {
                        (ids == before
                            && after.tab_selected
                            && after.same_page(doc)
                            && after.history_entry == Some(entry_id))
                        .then_some(operation)
                    } else if let Some((loader, url)) = &navigation {
                        (ids == before
                            && after.same_page(doc)
                            && &after.root.loader == loader
                            && &actual == url)
                            .then_some("navigate")
                    } else if next.is_none() {
                        (added == 0
                            && removed == 1
                            && !ids.contains(&doc.target)
                            && after.target != doc.target)
                            .then_some("close")
                    } else if next.as_ref().is_some_and(|id| before.contains(id)) {
                        (active && ids == before).then_some("switch")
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
                            proof["url_sha256"] = json!(crate::frame::digest(actual.as_bytes()));
                        }
                        return Ok((proof, after));
                    }
                }
                Err(e)
                    if matches!(
                        e.code.as_str(),
                        "rotated_document" | "stale_target" | "foreign_or_failed_reply"
                    ) => {}
                Err(e) => return Err(e),
            }
            require(crate::authority::retry_poll(end), "unsettled_browser_input")?;
        }
    }

    fn owned_viewport(&mut self, doc: &OwnedDocument, w: &x11::Witness) -> Result<Viewport> {
        let metrics = self.port.call("Page.getLayoutMetrics", json!({}))?;
        let reply = self.port.call(
            "Runtime.evaluate",
            json!({
                "contextId":doc.world, "returnByValue":true,
                "expression":"[window.innerWidth, window.innerHeight]"
            }),
        )?;
        let inner = &reply["result"]["value"];
        viewport(
            w.width.into(),
            w.height.into(),
            &metrics,
            Some([finite(&inner[0])?, finite(&inner[1])?]),
        )
    }

    pub(crate) fn owned_fields(
        &mut self,
        doc: &OwnedDocument,
        w: &x11::Witness,
        frame_id: &str,
        sequence: u64,
    ) -> Result<Vec<BrowserField>> {
        let ax = self.port.call(
            "Accessibility.getFullAXTree",
            json!({"frameId":doc.root.frame}),
        )?;
        ax_root(list(&ax, "nodes")?, &doc.root.frame)?;
        let dom = self.port.call(
            "DOMSnapshot.captureSnapshot",
            json!({"computedStyles":["display","visibility","opacity"]}),
        )?;
        require(
            string(list(&dom, "strings")?, &dom["documents"][0]["frameId"])? == doc.root.frame,
            "foreign_frame",
        )?;
        let view = self.owned_viewport(doc, w)?;
        let (_, _, cx, cy) = view;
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
        let result = (|| {
            let mut projected = Vec::new();
            for row in list(&snapshot, "elements")? {
                let Some(mut node) = fields.remove(field(row, "/id")?) else {
                    continue;
                };
                let b = list(row, "box")?;
                let coordinate = |i: usize| b[i].as_i64().ok_or_else(invalid);
                let point = [
                    coordinate(0)? + coordinate(2)? / 2 - cx as i64,
                    coordinate(1)? + coordinate(3)? / 2 - cy as i64,
                ];
                if node.kind == BrowserControl::Activate {
                    node.activation =
                        self.control_details(doc, node.backend, "activation", point)?;
                    if !safe_activation(&node.activation) {
                        continue;
                    }
                } else if node.kind == BrowserControl::SingleLine && row["focused"] == true {
                    node.activation = self.control_details(doc, node.backend, "enter", point)?;
                }
                let mut row = row.clone();
                row["enabled"] = json!(true);
                row["editable"] = json!(node.kind != BrowserControl::Activate);
                projected.push(BrowserField { node, point, row });
            }
            Ok(projected)
        })();
        self.release_controls(result)
    }

    fn release_controls<T>(&mut self, result: Result<T>) -> Result<T> {
        let release = self.port.call(
            "Runtime.releaseObjectGroup",
            json!({"objectGroup":"standpoint-owned-control"}),
        );
        result.and_then(|value| release.map(|_| value))
    }

    fn resolve_control(&mut self, doc: &OwnedDocument, backend: i64) -> Result<String> {
        let obj = self.port.call(
            "DOM.resolveNode",
            json!({"backendNodeId":backend,"executionContextId":doc.world,
                   "objectGroup":"standpoint-owned-control"}),
        )?;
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
    ) -> Result<()> {
        let [x, y] = control.point;
        let [cx, cy] = control.center();
        let screen = [i64::from(w.x) + cx, i64::from(w.y) + cy];
        let result = (|| {
            let id = self.resolve_control(doc, control.node.backend)?;
            let armed = self.port.call("Runtime.callFunctionOn", json!({
                "objectId":id, "objectGroup":"standpoint-owned-control",
                "arguments":[{"value":x},{"value":y}],
                "functionDeclaration":r#"function(x, y) {
                    if (!this.contains(document.elementFromPoint(x, y))) return null;
                    return new Promise(resolve => {
                        let frame, previous;
                        const finish = value => {
                            removeEventListener("pointermove", moved, true);
                            cancelAnimationFrame(frame);
                            clearTimeout(timer);
                            resolve(value);
                        };
                        const moved = e => {
                            if (!e.isTrusted || e.pointerType !== "mouse") return;
                            removeEventListener("pointermove", moved, true);
                            const sample = () => {
                                const rect = this.getBoundingClientRect();
                                const hit = this.isConnected && document.hasFocus() &&
                                    this.contains(document.elementFromPoint(x, y));
                                if (hit && previous && rect.x === previous.x && rect.y === previous.y &&
                                    rect.width === previous.width && rect.height === previous.height) {
                                    const {clientX, clientY, screenX, screenY} = e;
                                    finish({clientX, clientY, screenX, screenY});
                                    return;
                                }
                                previous = hit ? rect : null;
                                frame = requestAnimationFrame(sample);
                            };
                            frame = requestAnimationFrame(sample);
                        };
                        const timer = setTimeout(() => finish(null), 1000);
                        addEventListener("pointermove", moved, true);
                    });
                }"#
            }))?;
            let promise = armed["result"]["objectId"]
                .as_str()
                .filter(|_| armed["result"]["subtype"] == "promise")
                .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
            self.port.call(
                "Input.dispatchMouseEvent",
                json!({"type":"mouseMoved","x":x,"y":y,"buttons":0}),
            )?;
            let reply = self.port.call(
                "Runtime.awaitPromise",
                json!({"promiseObjectId":promise,"returnByValue":true}),
            )?;
            let sample = &reply["result"]["value"];
            require(sample.is_object(), "stale_browser_target")?;
            check_click_point(sample, control.point, screen)
        })();
        self.release_controls(result)
    }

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
                "functionDeclaration":r#"function (operation, x, y) {
                    if (!this.isConnected || this.ownerDocument !== document ||
                        this.matches(":disabled") || !document.hasFocus()) return null;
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
                            name:submit && submit.name, value:submit && submit.value};
                }"#
            }),
        )?;
        require(
            result.get("exceptionDetails").is_none(),
            "stale_browser_target",
        )?;
        Ok(result["result"]["value"].take())
    }

    fn field_value(&mut self, doc: &OwnedDocument, control: &BrowserField) -> Result<FieldValue> {
        let obj = self.port.call(
            "DOM.resolveNode",
            json!({
                "backendNodeId":control.node.backend,"executionContextId":doc.world,
                "objectGroup":"standpoint-owned-field"
            }),
        )?;
        let id = field(&obj, "/object/objectId")?;
        let result = self.port.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId":id, "returnByValue":true,
                "functionDeclaration":r#"function () {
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
            }"#
            }),
        );
        self.port.call(
            "Runtime.releaseObjectGroup",
            json!({"objectGroup":"standpoint-owned-field"}),
        )?;
        serde_json::from_value(result?["result"]["value"].take())
            .map_err(|_| Fault::refuse("unproved_browser_field"))
    }

    fn check_owned_text_frame(
        &mut self,
        doc: &OwnedDocument,
        point: Option<[i64; 2]>,
    ) -> Result<()> {
        // A renderer hit on an out-of-process iframe can report its owner element
        // in the root frame. Reject embedding elements as well as a child-frame hit.
        if let Some([x, y]) = point {
            let hit = self
                .port
                .call("DOM.getNodeForLocation", json!({"x":x,"y":y}))?;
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
        let result = self.port.call(
            "Runtime.evaluate",
            json!({"expression":statement,"contextId":doc.world,"returnByValue":true}),
        )?;
        require(result["result"]["value"] == true, "foreign_frame")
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
            let hit = self
                .port
                .call("DOM.getNodeForLocation", json!({"x":x as i64,"y":y as i64}))?;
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
                let hit = self
                    .port
                    .call("DOM.getNodeForLocation", json!({"x":point[0],"y":point[1]}))?;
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
                    if !matches!(
                        field.node.activation["kind"].as_str(),
                        Some("link" | "form")
                    ) {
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
                        if !matches!(
                            field.node.activation["kind"].as_str(),
                            Some("link" | "form")
                        ) {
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
                            let hit = self.port.call(
                                "DOM.getNodeForLocation",
                                json!({"x":point[0],"y":point[1]}),
                            )?;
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
            let object = self.port.call(
                "DOM.resolveNode",
                json!({
                    "backendNodeId":backend,"executionContextId":doc.world,
                    "objectGroup":"standpoint-owned-control"
                }),
            )?;
            let result = self.port.call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId":field(&object, "/object/objectId")?, "returnByValue":true,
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
        let value = self.port.call("Runtime.evaluate", json!({
            "contextId":doc.world, "returnByValue":true,
            "expression":r#"(() => {
                const overlays = document.querySelectorAll('[role="menu"],[role="dialog"],dialog[open]');
                if (overlays.length > 32) return null;
                return Array.from(overlays).flatMap(node => {
                    if (!node.checkVisibility({opacityProperty:true,visibilityProperty:true})) return [];
                    const r = node.getBoundingClientRect();
                    return r.width > 0 && r.height > 0 ?
                        [[Math.floor(r.left),Math.floor(r.top),Math.ceil(r.right),Math.ceil(r.bottom)]] : [];
                });
            })()"#
        }))?;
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
        surface: (&crate::profile::Candidate, &x11::X, &x11::Witness),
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
        surface: (&crate::profile::Candidate, &x11::X, &x11::Witness),
        proof: &BrowserRasterReadback,
        text: &str,
        attempted: &mut bool,
    ) -> Result<()> {
        let BrowserRasterEffect::Text(field, before, _, _) = &proof.effect else {
            return Err(Fault::refuse("unproved_browser_field"));
        };
        require(
            crate::action::valid_text(text, false),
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
        *attempted = true;
        self.port.call("Input.insertText", json!({"text":text}))?;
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

    pub(crate) fn owned_input(
        &mut self,
        surface: (&crate::profile::Candidate, &x11::X, &x11::Witness),
        doc: &OwnedDocument,
        field: &BrowserField,
        input: &BrowserInput,
        generation: u64,
        attempted: &mut bool,
    ) -> Result<(Value, Option<OwnedDocument>)> {
        let (p, x, w) = surface;
        let before = if field.editable() {
            let before = self.field_value(doc, field)?;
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
        let copy = matches!(input, BrowserInput::Copy { .. }) || keysym == "ctrl+c";
        let paste = matches!(input, BrowserInput::Paste { .. }) || keysym == "ctrl+v";
        if copy || paste {
            x11::clipboard_vacant(x)?;
        }
        let key = if !keysym.is_empty() && !copy && !paste {
            Some(EditorKey::new(&keysym).ok_or_else(|| Fault::refuse("unsupported_capability"))?)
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
                let [x, y] = field.point;
                let hit = self
                    .port
                    .call("DOM.getNodeForLocation", json!({"x":x,"y":y}))?;
                require(hit["frameId"] == doc.root.frame, "foreign_frame")?;
                if hit["backendNodeId"] != field.node.backend {
                    require(!field.editable(), "stale_browser_target")?;
                    let hit = self.control_details(doc, field.node.backend, "hit", field.point);
                    require(self.release_controls(hit)? == true, "stale_browser_target")?;
                }
                None
            }
            _ if insertion.is_some() => {
                let text = insertion.as_deref().unwrap();
                let before = before
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("unsupported_capability"))?;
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
                self.check_owned_text_frame(doc, Some(field.point))?;
                Some(next)
            }
            _ if copy => None,
            BrowserInput::Key { keysym, .. } => {
                let before = before
                    .as_ref()
                    .filter(|value| value.focused)
                    .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
                let key = key
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("unsupported_capability"))?;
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
        self.check_owned_document(p, x, w, doc)?;
        x11::grabbed(x, || {
            let popups = x11::browser_surface(x, w)?;
            if copy || paste {
                require(popups.is_empty(), "unproved_browser_popup")?;
                x11::clipboard_vacant(x)?;
            }
            if matches!(input, BrowserInput::Type { .. }) {
                check_browser_text_surface(x, w, &popups, &[field.bounds()])?;
            }
            if matches!(input, BrowserInput::Click { .. }) {
                require(
                    !popups.iter().any(|&rect| x11::covers(rect, field.center())),
                    "stale_browser_target",
                )?;
            }
            Ok(())
        })?;
        if let Some(text) = copied {
            require(
                self.field_value(doc, field).ok().as_ref() == before.as_ref(),
                "stale_browser_target",
            )?;
            self.check_owned_document(p, x, w, doc)?;
            *attempted = true;
            let sha256 = crate::frame::digest(text.as_bytes());
            self.clipboard = Some((doc.clone(), generation, text));
            return Ok((
                json!({"kind":"private-clipboard-copy","sha256":sha256,"generation":generation}),
                None,
            ));
        }
        self.port.transport.live()?;
        if matches!(input, BrowserInput::Click { .. }) {
            // Give the press/release exchange its own cap after target revalidation.
            self.owned_deadline();
            self.port.dispatch_click(field.point, attempted)?;
            // Both mouse commands were acknowledged. Missing effect evidence must
            // not erase known delivery or trigger a second dispatch.
            let result = if let Some(before) = before.as_ref() {
                self.editable_click_effect(surface, doc, field, before)
                    .map(|effect| (effect, None))
            } else {
                self.navigation_successor(p, x, w, doc)
                    .map(|doc| (json!({"kind":"document_changed"}), Some(doc)))
            };
            return match result {
                Err(error) if error.code != "js_dialog_open" => {
                    Ok((json!({"kind":"unproved","reason":error.code}), None))
                }
                result => result,
            };
        }
        *attempted = true;
        match input {
            _ if insertion.is_some() => {
                self.port
                    .call("Input.insertText", json!({"text":insertion.unwrap()}))?;
            }
            BrowserInput::Key { .. } => {
                let key = key.as_ref().expect("checked key");
                for kind in [
                    if key.key == "Enter" {
                        "keyDown"
                    } else {
                        "rawKeyDown"
                    },
                    "keyUp",
                ] {
                    let mut event = json!({"type":kind,"key":key.key,"code":key.code,
                                       "windowsVirtualKeyCode":key.virtual_key,"modifiers":key.modifiers});
                    if kind == "keyDown" && key.key == "Enter" {
                        event["text"] = json!("\r");
                        event["unmodifiedText"] = json!("\r");
                    }
                    self.port.call("Input.dispatchKeyEvent", event)?;
                }
            }
            _ => unreachable!("checked browser input"),
        }
        if navigates {
            let successor = self.navigation_successor(p, x, w, doc)?;
            return Ok((json!({"kind":"document_changed"}), Some(successor)));
        }
        self.owned_deadline();
        let end = Instant::now() + Duration::from_millis(450);
        loop {
            require(&self.owned_document(p, x, w)? == doc, "rotated_document")?;
            if dismiss {
                if !self.has_dom_overlay(doc)? {
                    self.check_owned_document(p, x, w, doc)?;
                    return Ok((json!({"kind":"modal_closed"}), None));
                }
                require(crate::authority::retry_poll(end), "unsettled_browser_input")?;
                continue;
            }
            let after = self.field_value(doc, field)?;
            let settled = if let Some(proof) = &key_readback {
                proof.proves(before.as_ref().expect("issued key field"), &after)
            } else {
                after.focused
                    && wanted.as_ref().is_none_or(|(value, caret)| {
                        &after.value == value && after.start == *caret && after.end == *caret
                    })
            };
            if settled {
                if wanted.is_some() {
                    self.check_owned_text_frame(doc, Some(field.point))?;
                }
                require(&self.owned_document(p, x, w)? == doc, "rotated_document")?;
                if let Some(before) = before.as_ref().filter(|before| before.value != after.value)
                    && !matches!(key_readback, Some(KeyReadback::History(_)))
                {
                    self.edit = Some(BrowserEdit {
                        document: doc.clone(),
                        backend: field.node.backend,
                        before: before.value.clone(),
                        after: after.value.clone(),
                    });
                }
                let effect = if key_readback.is_some() {
                    json!({"kind":"field_key","sha256":crate::frame::digest(after.value.as_bytes()),
                    "focused":after.focused,"selection":[after.start,after.end]})
                } else if let Some((value, _)) = wanted {
                    json!({"kind":"field_value","sha256":crate::frame::digest(value.as_bytes())})
                } else {
                    json!({"kind":"focused_control"})
                };
                return Ok((effect, None));
            }
            require(crate::authority::retry_poll(end), "unsettled_browser_input")?;
        }
    }

    fn editable_click_effect(
        &mut self,
        (p, x, w): (&crate::profile::Candidate, &x11::X, &x11::Witness),
        doc: &OwnedDocument,
        field: &BrowserField,
        before: &FieldValue,
    ) -> Result<Value> {
        let end = browser_click_focus_deadline();
        // A read already in flight can finish after the evidence window without
        // invalidating the attachment. Only timely readback can settle the click.
        self.service_deadline(Duration::from_secs(3));
        loop {
            let sample = self.field_value(doc, field);
            require(Instant::now() < end, "unsettled_browser_input")?;
            match sample {
                Ok(after) if after.focused => {
                    // The field was focused within the effect window. Join that
                    // sample to the owned document under a separate, request-bounded
                    // CDP cap so identity checks do not consume the focus budget.
                    self.owned_deadline();
                    #[cfg(test)]
                    crate::authority::before_browser_click_document_recheck();
                    self.check_owned_document(p, x, w, doc)?;
                    if before.value != after.value {
                        self.edit = Some(BrowserEdit {
                            document: doc.clone(),
                            backend: field.node.backend,
                            before: before.value.clone(),
                            after: after.value,
                        });
                    }
                    return Ok(json!({"kind":"focused_control"}));
                }
                Ok(_) => {}
                Err(error) if error.code == "unproved_browser_field" => {}
                Err(error) => return Err(error),
            }
            require(crate::authority::retry_poll(end), "unsettled_browser_input")?;
        }
    }

    fn navigation_successor(
        &mut self,
        p: &crate::profile::Candidate,
        x: &x11::X,
        w: &x11::Witness,
        before: &OwnedDocument,
    ) -> Result<OwnedDocument> {
        let end = self.service_deadline(Duration::from_secs(4));
        let mut previous = None;
        loop {
            let sample = self.owned_document(p, x, w);
            require(Instant::now() < end, "unsettled_browser_input")?;
            match sample {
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
            require(crate::authority::retry_poll(end), "unsettled_browser_input")?;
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
            let ax = port.call("Accessibility.getFullAXTree", json!({}))?;
            let dom = port.call(
                "DOMSnapshot.captureSnapshot",
                json!({"computedStyles":["display","visibility","opacity"]}),
            )?;
            let metrics = port.call("Page.getLayoutMetrics", json!({}))?;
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
            self.port
                .rpc("Target.detachFromTarget", json!({"sessionId":sid}), false)?;
        }
        result
    }

    fn default_contexts(&mut self) -> Result<Value> {
        let contexts = self
            .port
            .rpc("Target.getBrowserContexts", json!({}), false)?;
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
const ROW_CAP: usize = 300;
const TEXT_CAP: usize = 64 * 1024;
// Header room kept back from the rows for a selected text and its fields.
const TEXT_RESERVE: usize = 1024;

fn invalid() -> Fault {
    Fault::refuse("invalid_snapshot")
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

fn element_projection(
    window: Value,
    frame_seq: u64,
    (ax, snapshot, (vw, vh, cx, cy)): (&Value, &Value, Viewport),
    (text_of, text_container): (Option<&str>, Option<&str>),
    room: usize,
    mut owned_fields: Option<&mut HashMap<String, BrowserNode>>,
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
        let b = bounds[j]
            .as_array()
            .filter(|b| b.len() == 4)
            .ok_or_else(invalid)?;
        let b = [
            finite(&b[0])?,
            finite(&b[1])?,
            finite(&b[2])?,
            finite(&b[3])?,
        ];
        let (x, y) = (b[0] - sx, b[1] - sy);
        let (right, bottom) = ((x + b[2]).min(vw), (y + b[3]).min(vh));
        let (x, y) = (x.max(0.0), y.max(0.0));
        if boxes[i].is_some() || right <= x || bottom <= y {
            continue;
        }
        // Round inward so every box stays inside the witnessed window.
        let (left, top) = ((x + cx).ceil(), (y + cy).ceil());
        let (w, h) = ((right + cx).floor() - left, (bottom + cy).floor() - top);
        if w > 0.0 && h > 0.0 {
            boxes[i] = Some([left as i64, top as i64, w as i64, h as i64]);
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
        let value_len = match (&n["value"]["value"], r) {
            (Value::String(v), "textbox" | "searchbox" | "combobox") => json!(v.chars().count()),
            _ => Value::Null,
        };
        let [left, top, w, h] = boxes[i].expect("visible box");
        let actionable = ACTIONS.contains(&r) || prop("focusable") == true;
        let id = node_id(&window_id, backend[i]);
        if let Some(fields) = owned_fields.as_deref_mut() {
            let native = string(strings, &names[i])?.to_ascii_lowercase();
            let attr = |name| attrs[i].get(name).map(String::as_str);
            if !tainted[i] && prop("disabled") != true && attr("disabled").is_none() {
                let kind = if matches!(r, "textbox" | "searchbox" | "combobox")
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
                        ("link", "a") => attr("href").is_some() && attr("download").is_none(),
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
                    fields.insert(
                        id.clone(),
                        BrowserNode {
                            backend: backend[i],
                            kind,
                            name: name.to_owned(),
                            activation: Value::Null,
                        },
                    );
                }
            }
        }
        rows.push((
            i,
            actionable,
            w * h,
            json!({"id":id,"role":r,"name":name.chars().take(120).collect::<String>(),
                   "box":[left,top,w,h],"focused":prop("focused") == true,"actionable":actionable,
                   "states":{"enabled":prop("disabled").as_bool().map(|d| !d),"expanded":tristate(prop("expanded")),
                             "checked":tristate(prop("checked")),"selected":tristate(prop("selected"))},
                   "container":container,"value_len":value_len}),
        ));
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
    let fit = |out: &Value| serde_json::to_vec(out).map(|v| room.saturating_sub(v.len() + 5));
    if let Some(id) = text_of {
        let i = order
            .iter()
            .map(|&k| rows[k].0)
            .find(|&i| node_id(&window_id, backend[i]) == id)
            .ok_or_else(|| Fault::refuse("invalid_selector"))?;
        let n = by_backend[&backend[i]];
        let prop = |k| property(Some(n), k);
        let attr = |k: &str| attrs[i].get(k).map(String::as_str);
        let editable = match string(strings, &names[i])?.to_ascii_uppercase().as_str() {
            "TEXTAREA" => true,
            "INPUT" => matches!(
                attr("type").unwrap_or("text"),
                "text" | "search" | "email" | "url" | "tel" | "number"
            ),
            _ => matches!(
                attr("contenteditable"),
                Some("" | "true" | "plaintext-only")
            ),
        } || matches!(prop("editable").as_str(), Some("plaintext" | "richtext"));
        let value = n["value"]["value"].as_str();
        require(
            matches!(role(i), "textbox" | "combobox")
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
        let (kept, short) = cut(value, fit(&out)?);
        out["editable_text"]["text"] = json!(kept);
        out["editable_text"]["bytes"] = json!(kept.len());
        out["editable_text"]["truncated"] = json!(short);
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
        let (kept, short) = cut(&joined, fit(&out)?);
        out["text"]["text"] = json!(kept);
        out["text"]["bytes"] = json!(kept.len());
        out["text"]["truncated"] = json!(short);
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
    for entry in list(items, "entries").map_err(|_| Fault::refuse("invalid_cdp_reply"))? {
        let pair = entry
            .as_array()
            .filter(|p| p.len() == 2 && p.iter().all(Value::is_string))
            .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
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
            .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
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
            require(crate::authority::retry_poll(until), "effect_timeout")?;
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
                        .ok_or_else(|| Fault::refuse("invalid_cdp_reply"))?;
                    if !complete {
                        require(
                            crate::authority::retry_poll(end - Duration::from_millis(50)),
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
                crate::authority::retry_poll(end - Duration::from_millis(50)),
                "effect_timeout",
            )?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_birth_requires_context_event_and_owned_opener_or_create_reply() {
        let mut tabs = OwnedTabs::new("context", 1, "initial");
        tabs.creating = true;
        let event = |id: &str, context: &str, opener: Option<&str>| {
            let mut row = json!({"targetId":id,"type":"page","browserContextId":context});
            if let Some(opener) = opener {
                row["openerId"] = json!(opener);
            }
            row
        };
        for info in [
            event("foreign-context", "other", Some("initial")),
            event("foreign-opener", "context", Some("outside")),
            event("same-browser", "context", None),
            event("created", "context", None),
            event("foreign-window", "context", Some("initial")),
            event("popup", "context", Some("initial")),
            event("grandchild", "context", Some("popup")),
        ] {
            tabs.event("Target.targetCreated", &json!({"targetInfo":info}));
        }
        tabs.created = Some("created".into());
        tabs.creating = false;
        assert!(tabs.candidates().iter().any(|id| id == "initial"));
        assert!(tabs.admit("created", 1));
        assert!(!tabs.admit("foreign-window", 2));
        assert!(!tabs.admit("foreign-window", 1));
        assert!(tabs.admit("popup", 1));
        assert!(tabs.admit("grandchild", 1));
        for id in [
            "foreign-context",
            "foreign-opener",
            "same-browser",
            "no-event",
        ] {
            assert!(!tabs.admit(id, 1), "{id}");
        }
        assert!(
            !tabs
                .targets
                .iter()
                .find(|tab| tab.id == "popup")
                .unwrap()
                .selected
        );
        tabs.event("Target.targetDestroyed", &json!({"targetId":"popup"}));
        assert!(!tabs.admit("popup", 1));
        assert!(!tabs.candidates().iter().any(|id| id == "popup"));
    }

    fn test_pipe() -> (Port, UnixStream) {
        let (client, peer) = UnixStream::pair().unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        client.set_nonblocking(true).unwrap();
        let port = Port::new(Transport::Pipe {
            reader: BufReader::new(Timed {
                stream: client.try_clone().unwrap(),
                end,
            }),
            writer: Timed {
                stream: client,
                end,
            },
        });
        (port, peer)
    }

    fn dialog_pipe() -> (Port, UnixStream) {
        let (mut port, peer) = test_pipe();
        port.owned = true;
        port.session = Some("session".into());
        port.root_frame = Some("root".into());
        (port, peer)
    }

    fn dialog_opening(session: &str, frame: &str) -> Value {
        json!({"method":"Page.javascriptDialogOpening","sessionId":session,
            "params":{"frameId":frame,"url":"http://localhost/entry","type":"confirm",
                      "hasBrowserHandler":true,"message":"fixture"}})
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
            navigation_history(&history, url).unwrap(),
            (Some(11), Some(10), Some(12))
        );
        history["entries"][0]["url"] = json!("chrome://settings/");
        history["entries"][2]["url"] = json!("file:///example");
        assert_eq!(
            navigation_history(&history, url).unwrap(),
            (Some(11), None, None)
        );
        history["entries"][2] = history["entries"][1].clone();
        assert_eq!(
            navigation_history(&history, url).unwrap(),
            (Some(11), None, None)
        );
        assert_eq!(
            navigation_history(&history, "https://example.test/page")
                .unwrap_err()
                .code,
            "rotated_document"
        );
        for index in [json!(-1), json!(3), json!("1"), Value::Null] {
            history["currentIndex"] = index;
            assert_eq!(
                navigation_history(&history, url).unwrap_err().code,
                "invalid_cdp_reply"
            );
        }
        history["currentIndex"] = json!(1);
        history["entries"][0]["id"] = json!("10");
        assert_eq!(
            navigation_history(&history, url).unwrap_err().code,
            "invalid_cdp_reply"
        );
        for index in [-1, 0] {
            let empty = json!({"currentIndex":index,"entries":[]});
            assert_eq!(navigation_history(&empty, url).unwrap(), (None, None, None));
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

    #[test]
    fn owned_click_requires_a_matching_release_ack() {
        for session in ["session", "foreign"] {
            let (mut port, mut peer) = dialog_pipe();
            for (id, session) in [(1, "session"), (2, session)] {
                write!(
                    peer,
                    "{}\0",
                    json!({"id":id,"sessionId":session,"result":{}})
                )
                .unwrap();
            }
            let mut attempted = false;
            let result = port.dispatch_click([25, 30], &mut attempted);
            assert!(attempted);
            if session == "session" {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().code, "foreign_or_failed_reply");
            }
        }
    }

    #[test]
    fn owned_dialog_interrupted_mouse_reply_is_drained_once() {
        for delayed_session in ["session", "foreign"] {
            let (mut port, mut peer) = dialog_pipe();
            let open = dialog_opening("session", "root");
            let closed = json!({"method":"Page.javascriptDialogClosed","sessionId":"session",
                "params":{"frameId":"root","result":false,"userInput":""}});
            let reply = |id, session| json!({"id":id,"sessionId":session,"result":{}});
            write!(
                peer,
                "{open}\0{}\0{closed}\0{}\0{}\0",
                reply(2, "session"),
                reply(1, delayed_session),
                reply(3, "session"),
            )
            .unwrap();
            assert_eq!(
                port.call("Input.dispatchMouseEvent", json!({"type":"mouseReleased"}))
                    .unwrap_err()
                    .code,
                "js_dialog_open"
            );
            port.call("Page.handleJavaScriptDialog", json!({"accept":false}))
                .unwrap();
            let next = port.call("Page.getFrameTree", json!({}));
            if delayed_session == "session" {
                next.unwrap();
                write!(peer, "{}\0", reply(1, "session")).unwrap();
                assert_eq!(
                    port.call("Page.getFrameTree", json!({})).unwrap_err().code,
                    "foreign_or_failed_reply"
                );
            } else {
                assert_eq!(next.unwrap_err().code, "foreign_or_failed_reply");
            }
            assert_eq!(
                port.call("Page.getFrameTree", json!({})).unwrap_err().code,
                "attachment_lost"
            );
        }
    }

    #[test]
    fn owned_dialog_foreign_or_stale_events_cannot_authorize_handling() {
        for (session, frame) in [("foreign", Some("root")), ("session", None)] {
            let (mut port, mut peer) = dialog_pipe();
            let mut open = dialog_opening(session, frame.unwrap_or_default());
            if frame.is_none() {
                open["params"].as_object_mut().unwrap().remove("frameId");
            }
            let reply = json!({"id":1,"sessionId":"session","result":{}});
            write!(peer, "{open}\0{reply}\0").unwrap();
            port.call("DOM.getDocument", json!({})).unwrap();
            assert_eq!(
                port.call("Page.handleJavaScriptDialog", json!({"accept":true}))
                    .unwrap_err()
                    .code,
                "stale_browser_target"
            );
            assert_eq!(port.seq, 1, "handling must not dispatch");
        }

        let (mut port, mut peer) = dialog_pipe();
        let open = dialog_opening("session", "retired");
        write!(peer, "{open}\0").unwrap();
        assert_eq!(
            port.call("DOM.getDocument", json!({})).unwrap_err().code,
            "js_dialog_open"
        );
        let mut profile = ProfilePort::new(port, false);
        profile.owned_target = Some("target".into());
        assert_eq!(
            profile
                .dialog_for(&dialog_document("root"))
                .err()
                .unwrap()
                .code,
            "stale_browser_target"
        );
        assert_eq!(profile.port.seq, 1, "handling must not dispatch");
    }

    fn dialog_document(frame: &str) -> OwnedDocument {
        OwnedDocument {
            target: "target".into(),
            window: 1,
            context: "ctx".into(),
            root: Document {
                generation: 0,
                frame: frame.into(),
                loader: "loader".into(),
                url: "http://localhost/entry".into(),
            },
            frames: json!({"frameTree":{
                "frame":{"id":frame,"url":"http://localhost/entry","urlFragment":"#root"},
                "childFrames":[{"frame":{
                    "id":"iframe","url":"http://localhost/frame","urlFragment":"#child"
                }}]
            }}),
            world: 1,
            visibility: 0,
            tab_selected: true,
            history_entry: None,
            history_back: None,
            history_forward: None,
        }
    }

    #[test]
    fn owned_iframe_dialog_matches_child_frame_and_closes_without_frame_id() {
        let (mut port, mut peer) = dialog_pipe();
        let mut open = dialog_opening("session", "iframe");
        open["params"]["url"] = json!("http://localhost/frame#child");
        let ack = json!({"id":2,"sessionId":"session","result":{}});
        let wrong_close = json!({"method":"Page.javascriptDialogClosed","sessionId":"session",
            "params":{"frameId":"root","result":false}});
        let close = json!({"method":"Page.javascriptDialogClosed","sessionId":"session",
            "params":{"result":true}});
        write!(peer, "{open}\0{ack}\0{wrong_close}\0{close}\0").unwrap();
        assert_eq!(
            port.call("DOM.getDocument", json!({})).unwrap_err().code,
            "js_dialog_open"
        );
        let mut profile = ProfilePort::new(port, false);
        profile.owned_target = Some("target".into());
        let mut doc = dialog_document("root");
        assert_eq!(profile.dialog_for(&doc).unwrap().unwrap().kind(), "confirm");
        let root = &doc.frames["frameTree"]["frame"];
        assert!(frame_url_matches(root, "http://localhost/entry#root"));
        assert!(!frame_url_matches(root, "http://localhost/frame#child"));
        doc.frames["frameTree"]["childFrames"][0]["frame"]["urlFragment"] = json!("#other");
        assert_eq!(
            profile.dialog_for(&doc).err().unwrap().code,
            "stale_browser_target"
        );
        profile
            .port
            .call("Page.handleJavaScriptDialog", json!({"accept":true}))
            .unwrap();
        assert!(profile.port.dialog.is_none());
    }

    #[test]
    fn owned_preexisting_dialog_before_frame_tree_matches_pending_doc() {
        let (mut port, mut peer) = test_pipe();
        port.owned = true;
        port.session = Some("session".into());
        let open = dialog_opening("session", "pre-root");
        write!(peer, "{open}\0").unwrap();
        assert_eq!(
            port.call("Page.enable", json!({})).unwrap_err().code,
            "js_dialog_open"
        );
        let mut profile = ProfilePort::new(port, false);
        profile.owned_target = Some("target".into());
        let mut page = json!({"targetId":"target","url":"http://localhost/entry"});
        let (doc, serial) = profile
            .pending_dialog_document(1, &page, "ctx", "http://localhost/entry")
            .unwrap()
            .unwrap();
        assert!(doc.root.frame.is_empty());
        assert_eq!(doc.world, 0);
        profile.pending_doc = Some((doc.clone(), Some(serial)));
        assert_eq!(profile.dialog_for(&doc).unwrap().unwrap().kind(), "confirm");

        page["url"] = json!("http://other.example/entry");
        assert_eq!(
            profile
                .pending_dialog_document(1, &page, "ctx", "http://localhost/entry")
                .err()
                .unwrap()
                .code,
            "stale_browser_target"
        );
        profile.port.dialog.as_mut().unwrap().serial += 1;
        assert_eq!(
            profile.dialog_for(&doc).err().unwrap().code,
            "stale_browser_target"
        );
    }

    #[test]
    fn owned_dialog_checks_expiry_and_does_not_revive_a_lost_connection() {
        let (mut port, mut peer) = dialog_pipe();
        write!(peer, "{}\0", dialog_opening("session", "root")).unwrap();
        assert_eq!(
            port.call("DOM.getDocument", json!({})).unwrap_err().code,
            "js_dialog_open"
        );
        port.transport.deadline(Instant::now());
        assert_eq!(
            port.call("Page.handleJavaScriptDialog", json!({"accept":true}))
                .unwrap_err()
                .code,
            "child_deadline"
        );
        assert_eq!(port.seq, 1);
        assert!(port.valid);
        port.transport
            .deadline(Instant::now() + Duration::from_secs(2));
        drop(peer);
        assert!(
            port.call("Page.handleJavaScriptDialog", json!({"accept":true}))
                .is_err()
        );
        assert_eq!(
            port.call("Page.handleJavaScriptDialog", json!({"accept":true}))
                .unwrap_err()
                .code,
            "attachment_lost"
        );
        assert_eq!(port.seq, 2);
    }

    #[test]
    fn owned_dialog_requires_matching_closure_and_retains_a_chained_dialog() {
        let closed = |session, frame| {
            json!({"method":"Page.javascriptDialogClosed","sessionId":session,
            "params":{"frameId":frame,"result":true,"userInput":""}})
        };
        let (mut port, mut peer) = dialog_pipe();
        let open = dialog_opening("session", "root");
        let ack = json!({"id":2,"sessionId":"session","result":{}});
        write!(
            peer,
            "{open}\0{}\0{}\0{}\0{open}\0{ack}\0",
            closed("foreign", "root"),
            closed("session", "retired"),
            closed("session", "root"),
        )
        .unwrap();
        assert_eq!(
            port.call("DOM.getDocument", json!({})).unwrap_err().code,
            "js_dialog_open"
        );
        let first = port.dialog.as_ref().unwrap().serial;
        port.call("Page.handleJavaScriptDialog", json!({"accept":true}))
            .unwrap();
        assert!(port.dialog.as_ref().unwrap().serial > first);
        assert_eq!(
            port.call("DOM.getDocument", json!({})).unwrap_err().code,
            "js_dialog_open"
        );
        assert_eq!(port.seq, 2);
    }

    #[test]
    fn owned_dialog_ack_without_matching_closure_expires() {
        let (mut port, mut peer) = dialog_pipe();
        let open = dialog_opening("session", "root");
        let ack = json!({"id":2,"sessionId":"session","result":{}});
        let foreign = json!({"method":"Page.javascriptDialogClosed","sessionId":"foreign",
            "params":{"frameId":"root","result":true}});
        let stale = json!({"method":"Page.javascriptDialogClosed","sessionId":"session",
            "params":{"frameId":"retired","result":true}});
        write!(peer, "{open}\0{ack}\0{foreign}\0{stale}\0").unwrap();
        assert_eq!(
            port.call("DOM.getDocument", json!({})).unwrap_err().code,
            "js_dialog_open"
        );
        port.transport
            .deadline(Instant::now() + Duration::from_millis(100));
        assert!(
            port.call("Page.handleJavaScriptDialog", json!({"accept":true}))
                .is_err()
        );
        assert_eq!(
            port.call("Page.handleJavaScriptDialog", json!({"accept":true}))
                .unwrap_err()
                .code,
            "attachment_lost"
        );
        assert_eq!(port.seq, 2);
    }

    #[test]
    fn owned_tab_close_during_visibility_probe_preserves_pipe() {
        let run = |race_at, detached_session| {
            let (mut port, mut peer) = test_pipe();
            port.owned = true;
            let mut tabs = OwnedTabs::new("context", 1, "closing");
            tabs.targets.push(OwnedTab {
                id: "survivor".into(),
                selected: true,
            });
            port.tabs = Some(tabs);
            let mut profile = ProfilePort::new(port, false);
            let mut requests = BufReader::new(peer.try_clone().unwrap());
            let server = std::thread::spawn(move || {
                let targets = ["closing", "survivor"]
                    .map(|id| json!({"targetId":id,"browserContextId":"context","type":"page"}));
                let mut input = Vec::new();
                while requests.read_until(0, &mut input).unwrap() > 0 {
                    let request: Value = serde_json::from_slice(&input[..input.len() - 1]).unwrap();
                    input.clear();
                    let method = request["method"].as_str().unwrap();
                    let params = &request["params"];
                    let probe =
                        request["sessionId"] == "closing" || params["sessionId"] == "closing";
                    let mut reply = json!({"id":request["id"]});
                    if let Some(session) = request.get("sessionId") {
                        reply["sessionId"] = session.clone();
                    }
                    if probe && method == race_at {
                        let detached = json!({"method":"Target.detachedFromTarget",
                            "params":{"sessionId":detached_session,"targetId":"closing"}});
                        let destroyed = json!({"method":"Target.targetDestroyed",
                            "params":{"targetId":"closing"}});
                        write!(peer, "{detached}\0{destroyed}\0").unwrap();
                    }
                    if probe && (method == race_at || race_at == "Page.getFrameTree") {
                        reply["error"] =
                            json!({"code":-32000,"message":"No session with given id"});
                    } else {
                        reply["result"] = match method {
                            "Target.getTargets" => json!({"targetInfos":targets}),
                            "Browser.getWindowForTarget" => json!({"windowId":1}),
                            "Target.attachToTarget" => json!({"sessionId":params["targetId"]}),
                            "Page.getFrameTree" => json!({"frameTree":{"frame":{"id":"root"}}}),
                            "Page.createIsolatedWorld" => json!({"executionContextId":1}),
                            "Runtime.evaluate" => json!({"result":{"value":
                                if probe { "hidden" } else { "visible" }}}),
                            "Target.detachFromTarget" => json!({}),
                            _ => panic!("unexpected CDP request {method}"),
                        };
                    }
                    write!(peer, "{reply}\0").unwrap();
                }
            });
            let active = profile
                .sample_owned_tabs()
                .map(|(_, row)| row["targetId"].as_str().unwrap().to_owned())
                .map_err(|error| error.code);
            let valid = profile.port.valid;
            let view = std::mem::take(&mut profile.tab_view);
            drop(profile);
            server.join().unwrap();
            (active, valid, view)
        };
        for race_at in ["Page.getFrameTree", "Target.detachFromTarget"] {
            let (active, valid, view) = run(race_at, "closing");
            assert!(valid, "{race_at}: {active:?}");
            assert_eq!(active, Ok("survivor".into()), "{race_at}");
            assert_eq!(view.len(), 1, "{race_at}");
            assert_eq!(view[0]["active"], true);
        }
        let (active, valid, _) = run("Target.detachFromTarget", "unrelated");
        assert_eq!(active, Err("foreign_or_failed_reply".into()));
        assert!(!valid);
    }

    fn document_port(frames: Vec<Value>) -> (Port, UnixStream) {
        let (mut port, mut peer) = test_pipe();
        for (index, frame) in frames.into_iter().enumerate() {
            let reply = json!({
                "id": index + 1,
                "sessionId": "session",
                "result": {"frameTree": {"frame": frame}},
            });
            write!(peer, "{reply}\0").unwrap();
        }
        // Keep the peer open for the request writes.
        port.session = Some("session".into());
        port.root_frame = Some("root".into());
        (port, peer)
    }

    #[test]
    fn perf5_owned_world_reuses_setup_and_discards_lost_contexts() {
        let (mut port, mut peer) = test_pipe();
        port.owned = true;
        port.session = Some("session".into());
        let mut root = Document {
            generation: 0,
            frame: "root".into(),
            loader: "loader".into(),
            url: "http://localhost/entry".into(),
        };
        let world_reply = |id, context| {
            json!({"id":id,"sessionId":"session",
                                                "result":{"executionContextId":context}})
        };
        let invalidate = |session| {
            json!({"method":"Runtime.executionContextDestroyed","sessionId":session,
                                         "params":{"executionContextId":11}})
        };
        let empty = |id| json!({"id":id,"sessionId":"session","result":{}});
        let frame_event = json!({"method":"Page.frameNavigated","sessionId":"session",
                                 "params":{"frame":{"id":"root"}}});
        for reply in [
            world_reply(1, 11),
            invalidate("foreign"),
            empty(2),
            invalidate("session"),
            empty(3),
            world_reply(4, 12),
            frame_event,
            empty(5),
            world_reply(6, 13),
            world_reply(7, 13),
            world_reply(8, 13),
            world_reply(9, 14),
        ] {
            write!(peer, "{reply}\0").unwrap();
        }
        assert_eq!(port.owned_world("target", &root, true).unwrap(), 11);
        assert_eq!(port.owned_world("target", &root, true).unwrap(), 11);
        assert_eq!(port.seq, 1, "stable samples create one isolated world");
        port.call("Runtime.evaluate", json!({})).unwrap();
        assert_eq!(port.owned_world("target", &root, true).unwrap(), 11);
        port.call("Runtime.evaluate", json!({})).unwrap();
        assert_eq!(port.owned_world("target", &root, true).unwrap(), 12);
        port.call("Page.getFrameTree", json!({})).unwrap();
        root.generation = port.generation;
        assert_eq!(port.owned_world("target", &root, true).unwrap(), 13);
        assert_eq!(port.owned_world("target", &root, false).unwrap(), 13);
        assert_eq!(port.owned_world("target", &root, false).unwrap(), 13);
        root.loader = "new loader".into();
        assert_eq!(port.owned_world("target", &root, true).unwrap(), 14);
        assert_eq!(port.seq, 9);
    }

    #[test]
    fn root_document_pending_then_valid() {
        let entry = "http://localhost/entry";
        let (mut port, _peer) = document_port(vec![
            json!({"id": "root", "loaderId": "loader", "url": ""}),
            json!({"id": "root", "loaderId": "loader", "url": entry}),
        ]);
        assert_eq!(port.document().unwrap_err().code, "rotated_document");
        assert_eq!(port.document().unwrap().url, entry);
    }

    #[test]
    fn root_document_rejects_malformed_and_foreign_replies() {
        let mut frames = vec![json!({"id": "root", "loaderId": "loader"})];
        frames.extend(
            [Value::Null, json!(7), json!(false)]
                .map(|url| json!({"id": "root", "loaderId": "loader", "url": url})),
        );
        frames.push(json!({"id": "root", "loaderId": "", "url": ""}));
        frames.push(json!({"id": "foreign", "loaderId": "loader", "url": ""}));
        let (mut port, _peer) = document_port(frames);
        for _ in 0..5 {
            assert_eq!(port.document().unwrap_err().code, "invalid_cdp_reply");
        }
        assert_eq!(port.document().unwrap_err().code, "foreign_frame");
    }

    #[test]
    #[ignore = "uses the packaged Chrome identity and private Xvfb"]
    fn fixture_ready_retries_rotation_and_keeps_url_title_and_deadline() {
        const ENTRY: &str = "http://localhost/entry";
        const TITLE: &str = "Fixture";
        let seat = x11::tests::TestDisplay::new();
        fs::create_dir(seat.work.join("Default")).unwrap();
        let profile = crate::profile::fixture(&seat.work).unwrap();
        let x = seat.connect();
        let (_, _, (pid, start_time)) = seat.identity();
        let window = x11::Witness {
            xid: x11::root(&x),
            pid,
            start_time,
            executable: "/usr/bin/Xvfb".into(),
            class: String::new(),
            parent: 0,
            x: 0,
            y: 0,
            width: 640,
            height: 480,
            depth: 24,
            visual: 0,
        };
        for (empty_first, url, title) in [
            (true, ENTRY, TITLE),
            (false, "", TITLE),
            (false, "http://localhost/other", TITLE),
            (false, ENTRY, "Other title"),
        ] {
            let (port, mut peer) = test_pipe();
            let root = profile.root.clone();
            let server = std::thread::spawn(move || {
                let mut requests = BufReader::new(peer.try_clone().unwrap());
                let mut input = Vec::new();
                let mut trees = 0;
                let mut detaches = 0;
                while requests.read_until(0, &mut input).unwrap() > 0 {
                    let request: Value = serde_json::from_slice(&input[..input.len() - 1]).unwrap();
                    let result = match request["method"].as_str().unwrap() {
                        "Browser.getBrowserCommandLine" => json!({"arguments": [
                            "chrome", format!("--user-data-dir={}", root.display()), "--profile-directory=Default"
                        ]}),
                        "Target.getBrowserContexts" => {
                            json!({"defaultBrowserContextId": "context"})
                        }
                        "Target.getTargets" => json!({"targetInfos": [
                            {"type": "page", "targetId": "target", "browserContextId": "context", "url": url, "title": title}
                        ]}),
                        "Browser.getWindowForTarget" => json!({"windowId": 1}),
                        "Target.attachToTarget" => json!({"sessionId": "session"}),
                        "Target.getTargetInfo" => {
                            json!({"targetInfo": {"type": "page", "targetId": "target"}})
                        }
                        "Page.getFrameTree" => {
                            let url = if empty_first && trees == 0 { "" } else { url };
                            trees += 1;
                            json!({"frameTree": {"frame": {"id": "root", "loaderId": "loader", "url": url}}})
                        }
                        "Page.enable" => json!({}),
                        "Target.detachFromTarget" => {
                            detaches += 1;
                            json!({})
                        }
                        method => panic!("unexpected CDP request {method}"),
                    };
                    let mut reply = json!({"id": request["id"], "result": result});
                    if let Some(session) = request.get("sessionId") {
                        reply["sessionId"] = session.clone();
                    }
                    write!(peer, "{reply}\0").unwrap();
                    input.clear();
                }
                detaches
            });
            let started = Instant::now();
            let mut profile_port = ProfilePort::new(port, false);
            let result = profile_port.ready(&profile, &x, &window, ENTRY, TITLE);
            let elapsed = started.elapsed();
            drop(profile_port);
            let detaches = server.join().unwrap();
            if empty_first {
                assert_eq!(result.unwrap()["title"], TITLE);
                assert_eq!(detaches, 2);
            } else {
                assert_eq!(
                    result.unwrap_err().code,
                    "wrong_document",
                    "{url:?} {title}"
                );
                assert!(elapsed >= Duration::from_secs(3) && elapsed < Duration::from_secs(5));
            }
        }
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
}
