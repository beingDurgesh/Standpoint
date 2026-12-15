use crate::{
    Fault, Result,
    authority::{Operation, Service},
    budget::{BudgetReport, Calibration, Kind, RequestBudget, WireBudget},
    frame::{self, Frame, MAX_BODY},
    require, token,
    vm::endpoint as vm_endpoint,
};
use nix::sys::socket::{UnixCredentials, getsockopt, sockopt::PeerCredentials};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::getuid,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs,
    io::{ErrorKind, Read, Write},
    net::Shutdown,
    ops::{Deref, DerefMut},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, LockResult, Mutex, MutexGuard, PoisonError, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const HEADER: usize = 16 * 1024;
// Keep the fixed test envelope used by the private IPC overlay.
#[cfg(test)]
const DEADLINE: Duration = Duration::from_secs(12);

fn request_kind(op: Option<&str>) -> Kind {
    match op {
        Some("open_owned_browser") => Kind::OwnedOpen,
        Some("close" | "detach") => Kind::Teardown,
        _ => Kind::Ordinary,
    }
}

fn request_budget(kind: Kind) -> RequestBudget {
    RequestBudget::current(kind)
}

fn peer(s: &UnixStream, uid: u32) -> Result<UnixCredentials> {
    // A client outside this PID namespace can have a kernel-reported PID of zero.
    let p = getsockopt(s, PeerCredentials).map_err(Fault::runtime)?;
    require(p.uid() == uid, "peer_uid_mismatch")?;
    Ok(p)
}
pub(crate) fn connect_local(path: &Path) -> Result<UnixStream> {
    local_socket(path).map_err(Fault::runtime)
}

fn local_socket(path: &Path) -> rustix::io::Result<UnixStream> {
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let address = SocketAddrUnix::new(path)?;
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    net::connect(&fd, &address)?;
    rustix::io::ioctl_fionbio(&fd, false)?;
    Ok(UnixStream::from(fd))
}

fn connect_until(path: &Path, end: Instant) -> Result<UnixStream> {
    use rustix::io::Errno;
    let mut attempt = 0;
    loop {
        remaining(end)?;
        match local_socket(path) {
            Ok(socket) => {
                remaining(end)?;
                return Ok(socket);
            }
            Err(Errno::AGAIN) => {
                thread::sleep(remaining(end)?.min(RequestBudget::backoff(attempt)));
                attempt += 1;
            }
            Err(Errno::INTR) => continue,
            Err(error) => return Err(Fault::runtime(error)),
        }
    }
}

pub fn check_viewer_placement(
    wayland: Option<&OsStr>,
    display: Option<&str>,
    xauthority: Option<&OsStr>,
) -> Result<()> {
    require(
        wayland.is_none_or(OsStr::is_empty)
            || (display.is_some_and(|d| crate::x11::local_display(d).is_ok())
                && xauthority.is_some_and(|p| !p.is_empty())),
        "wayland_unsupported",
    )
}

pub(crate) fn endpoint(path: &Path) -> Result<&Path> {
    require(
        path.is_absolute()
            && path.as_os_str().len() < 108
            && !path.as_os_str().as_encoded_bytes().contains(&0)
            && path.file_name().is_some(),
        "invalid_endpoint",
    )?;
    let dir = path
        .parent()
        .ok_or_else(|| Fault::refuse("invalid_endpoint"))?;
    let m = fs::symlink_metadata(dir)?;
    require(
        dir.canonicalize()? == dir
            && m.is_dir()
            && m.uid() == getuid().as_raw()
            && m.mode() & 0o777 == 0o700,
        "invalid_endpoint",
    )?;
    for ancestor in dir.ancestors().skip(1) {
        let m = fs::symlink_metadata(ancestor)?;
        let writable = m.mode() & 0o022 != 0;
        require(
            m.is_dir()
                && (m.uid() == 0 || m.uid() == getuid().as_raw())
                && (!writable || (m.uid() == 0 && m.mode() & 0o1000 != 0)),
            "invalid_endpoint",
        )?;
    }
    Ok(dir)
}
fn check_socket(path: &Path) -> Result<fs::Metadata> {
    endpoint(path)?;
    let m = fs::symlink_metadata(path)?;
    require(
        m.file_type().is_socket() && m.uid() == getuid().as_raw() && m.mode() & 0o777 == 0o600,
        "invalid_socket",
    )?;
    Ok(m)
}
fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Fault::refuse("deadline"))
}
fn wire_io(error: std::io::Error, end: Instant) -> Fault {
    if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
        && let Err(expired) = remaining(end)
    {
        return expired;
    }
    Fault::runtime(error)
}
fn read_exact(s: &mut UnixStream, buf: &mut [u8], end: Instant) -> Result<()> {
    read_exact_with(s, buf, end, |_| {})
}
fn read_exact_with(
    s: &mut UnixStream,
    mut buf: &mut [u8],
    end: Instant,
    mut received: impl FnMut(&[u8]),
) -> Result<()> {
    while !buf.is_empty() {
        s.set_read_timeout(Some(remaining(end)?))?;
        let n = match s.read(buf) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            result => result.map_err(|error| wire_io(error, end))?,
        };
        require(n != 0, "truncated_message")?;
        received(&buf[..n]);
        buf = &mut buf[n..];
    }
    remaining(end).map(drop)
}
fn header<T: DeserializeOwned>(s: &mut UnixStream, end: Instant) -> Result<T> {
    let mut size = [0; 4];
    read_exact(s, &mut size, end)?;
    let n = u32::from_be_bytes(size) as usize;
    require(n > 0 && n <= HEADER, "invalid_header_length")?;
    let mut data = vec![0; n];
    read_exact(s, &mut data, end)?;
    Ok(serde_json::from_slice(&data)?)
}
fn send(s: &mut UnixStream, msg: &impl Serialize, body: &[u8], end: Instant) -> Result<()> {
    let h = serde_json::to_vec(msg)?;
    send_header(s, &h, body, end)
}

fn send_header(s: &mut UnixStream, h: &[u8], body: &[u8], end: Instant) -> Result<()> {
    require(
        h.len() <= HEADER && body.len() <= MAX_BODY,
        "invalid_length",
    )?;
    for mut buf in [&(h.len() as u32).to_be_bytes()[..], h, body] {
        while !buf.is_empty() {
            s.set_write_timeout(Some(remaining(end)?))?;
            let n = match s.write(buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                result => result.map_err(|error| wire_io(error, end))?,
            };
            require(n != 0, "short_write")?;
            buf = &buf[n..];
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    request_id: String,
    body_len: usize,
    op: String,
    args: Box<RawValue>,
    custody: Option<Custody>,
    budget: Option<WireBudget>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Custody {
    host: String,
    epoch: u64,
}
impl Request {
    fn validate(&self) -> Result<()> {
        require(
            self.version == 1
                && self.body_len == 0
                && (self.custody.is_none() || matches!(self.op.as_str(), "close" | "detach"))
                && self.request_id.len() == 48
                && self.request_id.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid_request",
        )
    }
    fn operation(&self) -> Result<Operation> {
        self.validate()?;
        Ok(serde_json::from_str(&format!(
            "{{\"op\":{},\"args\":{}}}",
            serde_json::to_string(&self.op)?,
            self.args
        ))?)
    }
}
fn envelope(op: &Operation, id: &str) -> Result<Value> {
    let mut h = serde_json::to_value(op)?;
    h["version"] = json!(1);
    h["request_id"] = json!(id);
    h["body_len"] = json!(0);
    Ok(h)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply<T> {
    version: u8,
    request_id: String,
    body_len: usize,
    result: Option<T>,
    error: Option<Fault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_timing: Option<Value>,
}
/// Bytes an ordinary reply header leaves for its result value.
pub(crate) fn result_room() -> usize {
    let empty = Reply::<()> {
        version: 1,
        request_id: "0".repeat(48),
        body_len: 0,
        result: None,
        error: None,
        native_timing: None,
    };
    let frame = serde_json::to_vec(&empty).map_or(HEADER, |h| h.len());
    HEADER.saturating_sub(frame) + "null".len()
}
fn reply(
    s: &mut UnixStream,
    id: &str,
    result: Result<(Value, Vec<u8>)>,
    end: Instant,
) -> Result<()> {
    let (v, e, body) = match result {
        Ok((v, body)) => (Some(v), None, body),
        Err(e) => (None, Some(e), vec![]),
    };
    let mut envelope = Reply {
        version: 1,
        request_id: id.into(),
        body_len: body.len(),
        result: v,
        error: e,
        native_timing: (!body.is_empty())
            .then(crate::authority::native_timing)
            .flatten(),
    };
    let mut header = serde_json::to_vec(&envelope)?;
    if header.len() > HEADER {
        let frame_timing = envelope.native_timing.take();
        let result_timing = envelope
            .result
            .as_mut()
            .and_then(Value::as_object_mut)
            .and_then(|result| result.remove("_native_timing"));
        // A terminal receipt is persisted and rejoined by exact content.
        if frame_timing.is_some() || result_timing.is_some() {
            header = serde_json::to_vec(&envelope)?;
        }
    }
    send_header(s, &header, &body, end)
}
fn receive(s: &mut UnixStream, id: &str, end: Instant, capture: Option<&str>) -> Result<Received> {
    let r: Reply<Box<RawValue>> = header(s, end)?;
    require(
        r.version == 1
            && r.request_id == id
            && r.body_len <= MAX_BODY
            && r.error.is_some() != r.result.is_some(),
        "invalid_reply",
    )?;
    if let Some(e) = r.error {
        require(r.body_len == 0, "invalid_reply")?;
        return Err(e);
    }
    let raw = r.result.unwrap();
    if let Some(session) = capture {
        let f: Frame = serde_json::from_str(raw.get())?;
        f.verify(session, r.body_len)?;
        let t = Instant::now();
        let mut bytes = vec![0; r.body_len];
        let mut digest = Sha256::new();
        read_exact_with(s, &mut bytes, end, |chunk| digest.update(chunk))?;
        let transfer = frame::ns(t);
        require(
            crate::hex(&digest.finalize()) == f.sha256,
            "invalid_frame_digest",
        )?;
        let mut result = serde_json::to_value(&f)?;
        result["transfer_ns"] = json!(transfer);
        if let Some(timing) = r.native_timing {
            result["_native_timing"] = timing;
        }
        Ok(Received {
            result,
            frame: Some(f),
            bytes,
            credit: None,
            budget: None,
        })
    } else {
        require(r.body_len == 0, "unexpected_body")?;
        Ok(Received {
            result: serde_json::from_str(raw.get())?,
            frame: None,
            bytes: vec![],
            credit: None,
            budget: None,
        })
    }
}

pub struct Credit {
    channel: UnixStream,
    op: Operation,
    id: String,
}
impl Credit {
    /// Pin the exact process that delivered this frame on its retained credit channel.
    pub fn peer_pin(&self, path: &Path) -> Result<PeerPin> {
        let socket = check_socket(path)?;
        peer_pin(&self.channel, &socket)
    }

    pub fn release(mut self) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(2);
        send(&mut self.channel, &envelope(&self.op, &self.id)?, &[], end)?;
        receive(&mut self.channel, &self.id, end, None)?;
        Ok(())
    }
}
pub struct Received {
    pub frame: Option<Frame>,
    pub result: Value,
    pub bytes: Vec<u8>,
    pub credit: Option<Credit>,
    /// Local transport budget frozen before connecting.
    pub budget: Option<BudgetReport>,
}
pub struct Control {
    stream: UnixStream,
    pub epoch: u64,
}
impl Control {
    pub fn take(path: &Path, frame: &Frame) -> Result<Self> {
        let budget = request_budget(Kind::Ordinary);
        check_socket(path)?;
        let mut stream = connect_until(path, budget.connect_deadline())?;
        peer(&stream, getuid().as_raw())?;
        let op = Operation::HumanControl {
            session: frame.session.clone(),
            host: frame.host.clone(),
            geometry: frame.geometry_epoch,
            epoch: frame.control_epoch,
        };
        let result = exchange(&mut stream, &op, &budget)?;
        let epoch = result["control_epoch"]
            .as_u64()
            .ok_or_else(|| Fault::refuse("invalid_reply"))?;
        require(
            result["holder"] == "human" && frame.control_epoch.checked_add(1) == Some(epoch),
            "invalid_reply",
        )?;
        Ok(Self { stream, epoch })
    }
    pub fn input(&mut self, input: crate::authority::custody::Input) -> Result<Value> {
        let returning = matches!(input, crate::authority::custody::Input::Return);
        let result = exchange(
            &mut self.stream,
            &Operation::HumanInput {
                epoch: self.epoch,
                input,
            },
            &request_budget(Kind::Ordinary),
        )?;
        let (holder, epoch) = if returning {
            ("ai", self.epoch.checked_add(1))
        } else {
            ("human", Some(self.epoch))
        };
        require(
            result["holder"] == holder && result["control_epoch"].as_u64() == epoch,
            "invalid_reply",
        )?;
        Ok(result)
    }
}
fn exchange(stream: &mut UnixStream, op: &Operation, budget: &RequestBudget) -> Result<Value> {
    let id = token()?;
    let end = budget.ipc_deadline();
    let mut request = envelope(op, &id)?;
    put_budget(&mut request, budget)?;
    send(stream, &request, &[], end)?;
    Ok(receive(stream, &id, end, None)?.result)
}
pub fn call(path: &Path, op: Operation) -> Result<Received> {
    call_pinned(path, op, None)
}

/// Identity delivered by the supervisor which launched the resident.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PeerPin {
    pub device: u64,
    pub inode: u64,
    pub pid: u32,
    pub start: u64,
}

pub fn call_pinned(path: &Path, op: Operation, pin: Option<PeerPin>) -> Result<Received> {
    checked_call(path, op, pin, None, None)
}

/// Let callers reuse the admission across retries or an encompassing viewer update.
/// The caller constructs the budget for the operation class it is about to execute.
pub fn call_pinned_with_budget(
    path: &Path,
    op: Operation,
    pin: Option<PeerPin>,
    budget: &RequestBudget,
) -> Result<Received> {
    checked_call(path, op, pin, None, Some(budget))
}

pub fn close_owned(
    path: &Path,
    pin: PeerPin,
    session: String,
    host: String,
    epoch: u64,
) -> Result<Received> {
    checked_call(
        path,
        Operation::Close { session },
        Some(pin),
        Some(Custody { host, epoch }),
        None,
    )
}
pub fn detach_borrowed(
    path: &Path,
    pin: PeerPin,
    session: String,
    host: String,
    epoch: u64,
) -> Result<Received> {
    checked_call(
        path,
        Operation::Detach { session },
        Some(pin),
        Some(Custody { host, epoch }),
        None,
    )
}
fn checked_call(
    path: &Path,
    op: Operation,
    pin: Option<PeerPin>,
    custody: Option<Custody>,
    budget: Option<&RequestBudget>,
) -> Result<Received> {
    let mut request = serde_json::to_value(&op)?;
    if let Some(custody) = custody {
        request["custody"] = serde_json::to_value(custody)?;
    }
    let expected = match &op {
        Operation::Capture { session }
        | Operation::ViewCapture { session }
        | Operation::CaptureGuest { session } => Some(session.as_str()),
        _ => None,
    };
    wire_call(
        path,
        pin,
        request,
        expected.map(|s| (s, matches!(op, Operation::CaptureGuest { .. }))),
        matches!(op, Operation::Propose { .. }),
        budget,
    )
}

pub fn pin_peer(path: &Path) -> Result<PeerPin> {
    let budget = request_budget(Kind::Ordinary);
    let before = check_socket(path)?;
    let socket = connect_until(path, budget.connect_deadline())?;
    let pin = peer_pin(&socket, &before)?;
    let after = check_socket(path)?;
    require(
        (before.dev(), before.ino()) == (after.dev(), after.ino()),
        "foreign_endpoint",
    )?;
    Ok(pin)
}

fn peer_pin(socket: &UnixStream, metadata: &fs::Metadata) -> Result<PeerPin> {
    let credentials = peer(socket, getuid().as_raw())?;
    let pid = u32::try_from(credentials.pid()).map_err(Fault::runtime)?;
    require(pid > 1, "peer_pid_unavailable")?;
    Ok(PeerPin {
        device: metadata.dev(),
        inode: metadata.ino(),
        pid,
        start: crate::x11::start(pid)?,
    })
}

pub fn endpoint_call(
    path: &Path,
    pin: PeerPin,
    request: &vm_endpoint::Request,
) -> Result<Received> {
    use vm_endpoint::Operation::*;
    let capture = match &request.command {
        Observe { session, .. } => Some((session.as_str(), true)),
        _ => None,
    };
    let budget = request_budget(
        if matches!(request.command, Detach { .. } | Retire { .. }) {
            Kind::Teardown
        } else {
            Kind::Ordinary
        },
    );
    wire_call(
        path,
        Some(pin),
        json!({"op":"endpoint","args":request}),
        capture,
        matches!(request.command, Submit { rejoin: false, .. }),
        Some(&budget),
    )
}

fn put_budget(request: &mut Value, budget: &RequestBudget) -> Result<()> {
    if let Some(wire) = budget.wire() {
        request["budget"] = serde_json::to_value(wire)?;
    }
    Ok(())
}

fn wire_call(
    path: &Path,
    pin: Option<PeerPin>,
    mut request: Value,
    capture: Option<(&str, bool)>,
    proposing: bool,
    budget: Option<&RequestBudget>,
) -> Result<Received> {
    let local;
    let budget = if let Some(budget) = budget {
        budget
    } else {
        local = request_budget(request_kind(request["op"].as_str()));
        &local
    };
    let mut s = authenticate_budgeted(path, pin, budget)
        .map_err(|error| budget.annotate(error, "connect"))?;
    let end = budget.ipc_deadline();
    let id = token()?;
    request["version"] = json!(1);
    request["request_id"] = json!(id);
    request["body_len"] = json!(0);
    if request["op"] != "identity" {
        put_budget(&mut request, budget)?;
    }
    send(&mut s, &request, &[], end).map_err(|error| budget.annotate(error, "ipc_write"))?;
    let mut received =
        receive(&mut s, &id, end, capture.map(|(session, _)| session)).map_err(|e| {
            let e = if e.detail == "deadline" {
                budget.annotate(e, "ipc_read")
            } else {
                e
            };
            if proposing
                && (e.rc == 1
                    || e.code.starts_with("invalid_message")
                    || matches!(
                        e.code.as_str(),
                        "unexpected_body"
                            | "invalid_reply"
                            | "deadline"
                            | "invalid_header_length"
                            | "truncated_message"
                    ))
            {
                Fault {
                    rc: 1,
                    code: "proposal_reply_uncertain".into(),
                    detail: e.to_string(),
                }
            } else {
                e
            }
        })?;
    if let Some(frame) = &received.frame {
        require(
            frame.guest.is_some() == capture.is_some_and(|(_, guest)| guest),
            "invalid_frame_source",
        )?;
        received.credit = Some(Credit {
            channel: s,
            op: Operation::Release {
                session: frame.session.clone(),
                frame: frame.frame_id.clone(),
            },
            id,
        });
    }
    received.budget = Some(budget.report(None, None)?);
    Ok(received)
}

// Handlers that release the service mutex retain a ticket until they can no longer
// change that binding's holder or epoch. Idle frame credits only release bytes.
#[derive(Default)]
struct Flights {
    enrollment: Option<PathBuf>,
    opened_before: bool,
    live_measured_host: std::collections::HashSet<String>,
    measured: std::collections::HashMap<String, events::Session>,
    retired: std::collections::VecDeque<(String, events::Drain)>,
    active: Vec<std::sync::Weak<str>>,
    endpoints: Option<EndpointOwner>,
    opening: std::collections::HashMap<String, Arc<OpenAck>>,
}
impl Flights {
    fn retirement(&mut self, session: &str) -> Option<events::Drain> {
        self.live_measured_host.remove(session);
        if let Some(measured) = self.measured.remove(session) {
            let drain = measured.sink.request_close(true);
            if self.retired.len() == 128 {
                self.retired.pop_front();
            }
            self.retired.push_back((session.into(), drain.clone()));
            Some(drain)
        } else {
            self.retired
                .iter()
                .find(|(id, _)| id == session)
                .map(|(_, d)| d.clone())
        }
    }

    fn enter(&mut self, session: &str) -> Arc<str> {
        self.active.retain(|ticket| ticket.strong_count() != 0);
        let ticket = Arc::<str>::from(session);
        self.active.push(Arc::downgrade(&ticket));
        ticket
    }
    fn active(&self, session: &str) -> bool {
        self.active
            .iter()
            .filter_map(|t| t.upgrade())
            .any(|s| &*s == session)
    }
}
struct EndpointOwner {
    store: Result<vm_endpoint::Store>,
    viewer: Result<Arc<vm_endpoint::Launch>>,
    display: Option<String>,
    work: PathBuf,
    opening: bool,
    live: Option<EndpointBinding>,
    custody: Option<EndpointCustody>,
}

struct EndpointBinding {
    handle: String,
    revision: u64,
    session: String,
    run: String,
    viewer: vm_endpoint::ViewerChild,
}

// A viewer whose teardown is not proved. It stays held until `close` proves it.
struct EndpointCustody {
    viewer: vm_endpoint::ViewerChild,
    handle: String,
    session: Option<String>,
}

impl EndpointOwner {
    fn store(&self) -> Result<&vm_endpoint::Store> {
        self.store.as_ref().map_err(Clone::clone)
    }

    fn store_mut(&mut self) -> Result<&mut vm_endpoint::Store> {
        self.store.as_mut().map_err(|e| e.clone())
    }

    fn binding(&self, selector: &vm_endpoint::Selector) -> Option<&EndpointBinding> {
        self.live
            .as_ref()
            .filter(|live| live.handle == selector.handle && live.revision == selector.revision)
    }

    fn close_viewer(
        &mut self,
        mut viewer: vm_endpoint::ViewerChild,
        handle: &str,
        session: Option<&str>,
    ) -> Result<()> {
        match viewer.close() {
            Ok(()) => Ok(()),
            Err(error) => {
                // Launch stays refused for this resident; only `settle` clears custody.
                self.viewer = Err(error.clone());
                self.custody = Some(EndpointCustody {
                    viewer,
                    handle: handle.into(),
                    session: session.map(str::to_owned),
                });
                Err(error)
            }
        }
    }

    fn rollback_open(
        &mut self,
        handle: &str,
        staged: Option<vm_endpoint::ViewerChild>,
        cause: Fault,
    ) -> Fault {
        self.opening = false;
        match staged {
            Some(viewer) => self
                .close_viewer(viewer, handle, None)
                .err()
                .unwrap_or(cause),
            None => {
                if cause.rc == 3 {
                    self.viewer = Err(cause.clone());
                }
                cause
            }
        }
    }

    /// Retries a held teardown. `None` does not restrict its selector.
    fn settle(&mut self, handle: Option<&str>, session: Option<&str>) -> Result<()> {
        if let Some(held) = self.custody.as_mut().filter(|held| {
            handle.is_none_or(|handle| held.handle == handle)
                && session.is_none_or(|session| held.session.as_deref() == Some(session))
        }) {
            held.viewer.close()?;
            self.custody = None;
        }
        Ok(())
    }
}

impl Flights {
    fn endpoints(&mut self) -> Result<&mut EndpointOwner> {
        self.endpoints
            .as_mut()
            .ok_or_else(|| Fault::refuse("endpoint_store_unavailable"))
    }

    fn managed(&self, session: &str) -> bool {
        self.endpoints
            .as_ref()
            .and_then(|owner| owner.live.as_ref())
            .is_some_and(|live| live.session == session)
    }

    fn pending_endpoint(&self, op: &vm_endpoint::Operation) -> Result<Option<Arc<OpenAck>>> {
        use vm_endpoint::Operation::*;
        let selector = match op {
            Status { selector }
            | Observe { selector, .. }
            | Submit { selector, .. }
            | Detach { selector }
            | Retire { selector } => selector,
            _ => return Ok(None),
        };
        let pending = self.opening.values().find(|open| {
            open.selector.as_ref().is_some_and(|expected| {
                (expected.handle.as_str(), expected.revision)
                    == (selector.handle.as_str(), selector.revision)
            })
        });
        require(
            pending.is_none() || !matches!(op, Detach { .. } | Retire { .. }),
            "endpoint_display_busy",
        )?;
        Ok(pending.cloned())
    }

    fn finish_retirement(
        &mut self,
        session: &str,
        drain: &mut Option<events::Drain>,
    ) -> Result<()> {
        *drain = self.retirement(session);
        if let Some(owner) = &mut self.endpoints {
            owner.settle(None, Some(session))?;
            if let Some(live) = owner.live.take_if(|live| live.session == session) {
                return owner.close_viewer(live.viewer, &live.handle, Some(session));
            }
        }
        Ok(())
    }

    fn close_epoch(&self, state: &mut Service, session: &str) -> Result<u64> {
        require(!self.active(session), "session_busy")?;
        let (status, _) = state.request(Operation::ViewStatus {
            session: session.into(),
        })?;
        status["control_epoch"]
            .as_u64()
            .ok_or_else(|| Fault::refuse("invalid_binding"))
    }

    fn close_session(
        &mut self,
        state: &mut Service,
        session: &str,
        owned: bool,
        epoch: Option<u64>,
        drain: &mut Option<events::Drain>,
    ) -> Result<crate::authority::Output> {
        let result = state.close(session, owned, epoch)?;
        self.finish_retirement(session, drain)?;
        Ok(result)
    }

    fn detach_endpoint(
        &mut self,
        state: &mut Service,
        session: &str,
        drain: &mut Option<events::Drain>,
    ) -> Result<()> {
        match self.close_epoch(state, session) {
            Ok(epoch) => self
                .close_session(state, session, false, Some(epoch), drain)
                .map(drop),
            Err(error) if error.code == "retired_session" => self.finish_retirement(session, drain),
            Err(error) => Err(error),
        }
    }
}

enum EndpointDispatch {
    Reply(crate::authority::Output),
    Route(Operation),
}

fn endpoint_dispatch(
    state: &mut Service,
    flights: &mut Flights,
    op: vm_endpoint::Operation,
    drain: &mut Option<events::Drain>,
) -> Result<EndpointDispatch> {
    use vm_endpoint::Operation::*;
    let owner = flights.endpoints()?;
    let result = match op {
        Add { key, label, target } => {
            json!({"record":owner.store_mut()?.add(key, label, target, None)?})
        }
        AddPrepared { key, guest } => {
            let label = guest.preparation_id.clone();
            json!({"record":owner.store_mut()?.add(key, label, String::new(), Some(guest))?})
        }
        List => json!({"records":owner.store()?.list()?}),
        Status { selector } => {
            let record = owner.store()?.select(&selector)?;
            let live = owner
                .binding(&selector)
                .map(|live| {
                    let (mut value, _) = state.request(Operation::ViewStatus {
                        session: live.session.clone(),
                    })?;
                    value["run"] = json!(live.run);
                    if let Some(guest) = &record.guest {
                        value["registration_digest"] = json!(guest.digest);
                        value["console_live"] = json!(live.viewer.console_live(Some(guest)));
                    }
                    Ok::<_, Fault>(value)
                })
                .transpose()?;
            json!({"host":state.incarnation,"record":record,"live":live})
        }
        Detach { ref selector } | Retire { ref selector } => {
            let record = owner.store()?.select(selector)?.clone();
            owner.settle(Some(&selector.handle), None)?;
            let session = owner.binding(selector).map(|live| live.session.clone());
            if let Some(session) = session {
                flights.detach_endpoint(state, &session, drain)?;
            }
            if matches!(op, Retire { .. }) {
                json!({"record":flights.endpoints()?.store_mut()?.retire(selector)?})
            } else {
                json!({"record":record,"detached":true})
            }
        }
        Observe { selector, session } => {
            let record = owner.store()?.select(&selector)?;
            require(!record.retired, "endpoint_retired")?;
            let live = owner
                .binding(&selector)
                .filter(|live| live.session == session)
                .ok_or_else(|| Fault::refuse("foreign_endpoint_binding"))?;
            require(
                live.viewer.console_live(record.guest.as_ref()),
                "vm_identity_unproved",
            )?;
            return Ok(EndpointDispatch::Route(Operation::CaptureGuest { session }));
        }
        Submit {
            selector,
            proposal,
            rejoin,
        } => {
            let record = owner.store()?.select(&selector)?;
            require(!record.retired, "endpoint_retired")?;
            let live = owner
                .binding(&selector)
                .filter(|live| {
                    live.session == proposal.session
                        && live.run == proposal.run
                        && proposal.host == state.incarnation
                })
                .ok_or_else(|| Fault::refuse("foreign_endpoint_binding"))?;
            if !rejoin {
                require(
                    live.viewer.console_live(record.guest.as_ref()),
                    "vm_identity_unproved",
                )?;
            }
            return Ok(EndpointDispatch::Route(if rejoin {
                Operation::Rejoin { proposal }
            } else {
                Operation::Propose { proposal }
            }));
        }
        Open { .. } => return Err(Fault::refuse("invalid_endpoint_operation")),
    };
    Ok(EndpointDispatch::Reply((result, vec![])))
}

#[cfg(test)]
#[test]
fn detached_endpoint_refuses_foreign_binding() {
    use std::os::unix::fs::DirBuilderExt;
    use vm_endpoint::Operation::{Observe, Submit};

    let work = std::env::temp_dir().join(format!("sp-endpoint-{}", token().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
    let mut state = Service::new(&work).unwrap();
    let mut store = vm_endpoint::Store::new(&work).unwrap();
    let record = store
        .add(
            "a".repeat(48),
            "guest".into(),
            "vnc://127.0.0.1:5900".into(),
            None,
        )
        .unwrap();
    let selector = || vm_endpoint::Selector {
        handle: record.handle.clone(),
        revision: record.revision,
    };
    let mut flights = Flights {
        endpoints: Some(EndpointOwner {
            store: Ok(store),
            viewer: Err(Fault::refuse("viewer_missing")),
            display: None,
            work: work.clone(),
            opening: false,
            live: None,
            custody: None,
        }),
        ..Default::default()
    };
    let proposal = serde_json::from_value(json!({
        "run": "run", "proposal_id": "click", "host": state.incarnation,
        "session": "session", "frame": "frame", "target": "target",
        "decision": {
            "schema": "cu.action/v1", "observation": "frame", "confidence": 1,
            "need_reasoning": null,
            "action": {"kind": "guest_click", "x": 1, "y": 1, "keysym": null, "text": null,
                       "ms": null, "element_id": null, "mark_id": null},
            "expectation": {"kind": "changed_region", "region": {"x": 1, "y": 1, "w": 1, "h": 1}},
        }
    }))
    .unwrap();
    let failures = [
        Observe {
            selector: selector(),
            session: "session".into(),
        },
        Submit {
            selector: selector(),
            proposal,
            rejoin: false,
        },
    ]
    .map(|op| {
        endpoint_dispatch(&mut state, &mut flights, op, &mut None)
            .err()
            .map(|error| error.code)
    });
    fs::remove_dir_all(work).unwrap();
    assert_eq!(
        failures.each_ref().map(|code| code.as_deref()),
        [Some("foreign_endpoint_binding"); 2]
    );
}

type State = Arc<StateCell>;
type StateData = (Service, Flights);

struct StateCell {
    data: Mutex<StateData>,
    wait_lock: Mutex<()>,
    released: Condvar,
}

impl StateCell {
    fn new(service: Service, flights: Flights) -> Self {
        Self {
            data: Mutex::new((service, flights)),
            wait_lock: Mutex::new(()),
            released: Condvar::new(),
        }
    }

    fn guard<'a>(&'a self, data: MutexGuard<'a, StateData>) -> StateGuard<'a> {
        StateGuard {
            state: self,
            data: Some(data),
        }
    }

    fn lock(&self) -> LockResult<StateGuard<'_>> {
        match self.data.lock() {
            Ok(data) => Ok(self.guard(data)),
            Err(error) => Err(PoisonError::new(self.guard(error.into_inner()))),
        }
    }
}

struct StateGuard<'a> {
    state: &'a StateCell,
    data: Option<MutexGuard<'a, StateData>>,
}

impl Deref for StateGuard<'_> {
    type Target = StateData;

    fn deref(&self) -> &StateData {
        self.data.as_deref().unwrap()
    }
}

impl DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut StateData {
        self.data.as_deref_mut().unwrap()
    }
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        drop(self.data.take());
        // The waiter holds this mutex from its failed try_lock until it starts waiting.
        // No service work holds it, so a timed wait only relocks this short handoff.
        let _wait = self
            .state
            .wait_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.state.released.notify_all();
    }
}

fn queued_state(shared: &State, end: Instant) -> Result<StateGuard<'_>> {
    remaining(end)?;
    let attempt = match shared.data.try_lock() {
        Err(TryLockError::WouldBlock) => crate::authority::timed("queue_wait", || {
            let mut wait = shared.wait_lock.lock().map_err(Fault::runtime)?;
            loop {
                let left = remaining(end)?;
                match shared.data.try_lock() {
                    Err(TryLockError::WouldBlock) => {
                        (wait, _) = shared
                            .released
                            .wait_timeout(wait, left)
                            .map_err(Fault::runtime)?;
                    }
                    attempt => return Ok::<_, Fault>(attempt),
                }
            }
        })?,
        attempt => attempt,
    };
    match attempt {
        Ok(data) => {
            let guard = shared.guard(data);
            remaining(end)?;
            Ok(guard)
        }
        Err(TryLockError::Poisoned(error)) => {
            // Acquiring a poisoned mutex still takes the lock and must notify on release.
            Err(Fault::runtime(PoisonError::new(
                shared.guard(error.into_inner()),
            )))
        }
        Err(TryLockError::WouldBlock) => unreachable!(),
    }
}

// A poisoned lock can recover custody, but can no longer admit or publish an Open.
fn resume_open(shared: &State) -> (StateGuard<'_>, Result<()>) {
    match shared.lock() {
        Ok(guard) => (guard, Ok(())),
        Err(poisoned) => {
            let error = Fault::runtime(&poisoned);
            (poisoned.into_inner(), Err(error))
        }
    }
}

struct OpenAck {
    display: String,
    selector: Option<vm_endpoint::Selector>,
    resolved: Mutex<bool>,
    changed: Condvar,
}

fn await_open<'a>(
    shared: &'a State,
    guard: StateGuard<'a>,
    pending: &OpenAck,
    stop: &AtomicBool,
    end: Instant,
) -> Result<StateGuard<'a>> {
    drop(guard);
    {
        let locked = pending.resolved.lock().map_err(Fault::runtime)?;
        let (resolved, _) = pending
            .changed
            .wait_timeout_while(locked, remaining(end)?, |done| !*done)
            .map_err(Fault::runtime)?;
        require(*resolved, "deadline")?;
    }
    let guard = queued_state(shared, end)?;
    require(!stop.load(Ordering::Acquire), "host_stopping")?;
    remaining(end)?;
    Ok(guard)
}

struct Opened {
    session: String,
    display: String,
    owned: bool,
    endpoint: Option<EndpointBinding>,
}

fn open_reply(
    shared: &State,
    mut guard: StateGuard<'_>,
    stop: &AtomicBool,
    end: Instant,
    opened: Opened,
    send: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let Opened {
        session,
        display,
        owned,
        endpoint,
    } = opened;
    let pending = Arc::new(OpenAck {
        display,
        selector: endpoint.as_ref().map(|binding| vm_endpoint::Selector {
            handle: binding.handle.clone(),
            revision: binding.revision,
        }),
        resolved: Mutex::new(false),
        changed: Condvar::new(),
    });
    guard.1.opening.insert(session.clone(), pending.clone());
    drop(guard);
    let sent = send();
    let (mut guard, usable) = resume_open(shared);
    let (state, flights) = &mut *guard;
    let sent = sent.and(usable).and_then(|()| {
        require(!stop.load(Ordering::Acquire), "host_stopping")?;
        if let Some(selector) = &pending.selector {
            let owner = flights.endpoints()?;
            require(
                owner.live.is_none() && !owner.store()?.select(selector)?.retired,
                "stale_endpoint_revision",
            )?;
        }
        Ok(())
    });
    let mut drain = None;
    let settled = (|| {
        if let Some(binding) = endpoint {
            let owner = flights.endpoints()?;
            owner.opening = false;
            if sent.is_ok() {
                owner.live = Some(binding);
            } else {
                let retired = flights.detach_endpoint(state, &session, &mut drain);
                let closed = flights.endpoints()?.close_viewer(
                    binding.viewer,
                    &binding.handle,
                    Some(&session),
                );
                return closed.and(retired);
            }
        } else if sent.is_err() {
            return flights
                .close_session(state, &session, owned, None, &mut drain)
                .map(drop);
        }
        Ok(())
    })();
    flights.opening.remove(&session);
    *pending.resolved.lock().map_err(Fault::runtime)? = true;
    pending.changed.notify_all();
    drop(guard);
    if let Some(drain) = drain {
        drain.wait(end);
    }
    settled.and(sent)
}

#[cfg(test)]
fn handle(
    s: UnixStream,
    shared: State,
    stop: Arc<AtomicBool>,
    calibration: Calibration,
) -> Result<()> {
    let began_ns = crate::action::mono_ns();
    handle_at(s, shared, stop, Instant::now(), began_ns, calibration)
}

fn handle_at(
    mut s: UnixStream,
    shared: State,
    stop: Arc<AtomicBool>,
    began: Instant,
    began_ns: u64,
    calibration: Calibration,
) -> Result<()> {
    let p = peer(&s, getuid().as_raw())?;
    let intake = RequestBudget::at(began, began_ns, calibration, Kind::Ordinary);
    let req: Request = header(&mut s, intake.operation_deadline())?;
    let _timing = matches!(
        req.op.as_str(),
        "capture"
            | "open_owned_browser"
            | "open_program"
            | "browser_input"
            | "propose"
            | "endpoint"
    )
    .then(crate::authority::TimingRequest::start);
    let kind = if req.op == "endpoint"
        && let Ok(payload) = serde_json::from_str::<Value>(req.args.get())
        && matches!(payload["command"]["op"].as_str(), Some("detach" | "retire"))
    {
        Kind::Teardown
    } else {
        request_kind(Some(&req.op))
    };
    let mut budget = RequestBudget::at(began, began_ns, calibration, kind);
    if let Some(wire) = req.budget.as_ref() {
        budget = wire.admit(began, began_ns, budget);
    }
    let operation_end = budget.operation_deadline();
    let guard = match queued_state(&shared, operation_end) {
        Ok(guard) => guard,
        Err(error) => {
            return reply(
                &mut s,
                &req.request_id,
                Err(budget.annotate(error, "queue")),
                budget.ipc_deadline(),
            );
        }
    };
    handle_queued(s, &shared, &stop, req, p, budget, guard)
}

fn handle_queued<'a>(
    mut s: UnixStream,
    shared: &'a State,
    stop: &AtomicBool,
    req: Request,
    p: UnixCredentials,
    budget: RequestBudget,
    mut guard: StateGuard<'a>,
) -> Result<()> {
    let operation_end = budget.operation_deadline();
    let end = budget.ipc_deadline();
    let operation_fault = |error| budget.annotate(error, "operation");
    let respond = |s: &mut UnixStream, result: Result<_>| {
        reply(s, &req.request_id, result.map_err(operation_fault), end)
    };
    if req.op == "identity" {
        req.validate()?;
        require(
            serde_json::from_str::<Value>(req.args.get())? == json!({}),
            "invalid_request",
        )?;
        let identity = require(!stop.load(Ordering::Acquire), "host_stopping").and_then(|()| {
            remaining(operation_end)?;
            Ok((
                json!({"host":guard.0.incarnation, "request_budget":budget.report(None, None)?}),
                vec![],
            ))
        });
        drop(guard);
        return respond(&mut s, identity);
    }
    if stop.load(Ordering::Acquire) {
        drop(guard);
        let stopped = Fault::refuse("host_stopping");
        // A checked close can distinguish this refusal from a lost teardown reply.
        if req.custody.is_some() && req.operation().is_ok() {
            return reply(&mut s, &req.request_id, Err(stopped), end);
        }
        return Err(stopped);
    }
    if let Err(error) = remaining(operation_end) {
        drop(guard);
        return respond(&mut s, Err(error));
    }
    crate::x11::deadline(operation_end);
    let mut opening = None;
    let scoped = req.op == "endpoint";
    let op = if scoped {
        let request = (|| {
            req.validate()?;
            require(p.pid() > 0, "peer_pid_unavailable")?;
            let request: vm_endpoint::Request = serde_json::from_str(req.args.get())
                .map_err(|_| Fault::refuse("invalid_endpoint_request"))?;
            require(request.host == guard.0.incarnation, "foreign_host")?;
            Ok(request)
        })();
        let request = match request {
            Ok(request) => request,
            Err(e) => {
                drop(guard);
                return reply(&mut s, &req.request_id, Err(e), end);
            }
        };
        match guard.1.pending_endpoint(&request.command) {
            Ok(Some(pending)) => match await_open(shared, guard, &pending, stop, operation_end) {
                Ok(ready) => guard = ready,
                Err(error) => {
                    return reply(
                        &mut s,
                        &req.request_id,
                        Err(budget.annotate(error, "queue")),
                        end,
                    );
                }
            },
            Ok(None) => {}
            Err(e) => {
                drop(guard);
                return reply(&mut s, &req.request_id, Err(e), end);
            }
        }
        if let vm_endpoint::Operation::Open { selector } = request.command {
            let reserved = (|| {
                let owner = guard.1.endpoints()?;
                let record = owner.store()?.select(&selector)?.clone();
                require(!record.retired, "endpoint_retired")?;
                require(
                    !owner.opening && owner.live.is_none(),
                    "endpoint_display_busy",
                )?;
                let viewer = owner.viewer.as_ref().map_err(Clone::clone)?.clone();
                owner.opening = true;
                Ok((record, viewer, owner.work.clone()))
            })();
            let (record, viewer, work) = match reserved {
                Ok(reservation) => reservation,
                Err(e) => {
                    drop(guard);
                    return reply(&mut s, &req.request_id, Err(e), end);
                }
            };
            drop(guard);
            let mut staged = None;
            let prepared = remaining(operation_end)
                .and_then(|_| viewer.prepare(&work, &record, operation_end, stop, &mut staged));
            let (resumed, usable) = resume_open(shared);
            guard = resumed;
            let owner = guard.1.endpoints()?;
            let still_current = usable.and_then(|()| {
                require(!stop.load(Ordering::Acquire), "host_stopping")?;
                remaining(operation_end)?;
                require(
                    owner.store()?.select(&selector)? == &record,
                    "stale_endpoint_revision",
                )
            });
            let prepared = match prepared {
                Ok((child, registration)) => match still_current {
                    Ok(()) => Ok((child, registration)),
                    Err(error) => Err((Some(child), error)),
                },
                Err(error) => {
                    // A cleanup fault before staging has no viewer to retry and takes precedence.
                    let reason = if staged.is_none() && error.rc == 3 {
                        error
                    } else {
                        still_current.err().unwrap_or(error)
                    };
                    Err((staged, reason))
                }
            };
            match prepared {
                Ok((child, registration)) => {
                    opening = Some((record, registration.run().to_owned(), child));
                    Operation::ProviderAttach(Box::new(registration))
                }
                Err((child, reason)) => {
                    let fault = owner.rollback_open(&record.handle, child, reason);
                    drop(guard);
                    return respond(&mut s, Err(fault));
                }
            }
        } else {
            let (state, flights) = &mut *guard;
            let mut drain = None;
            match endpoint_dispatch(state, flights, request.command, &mut drain) {
                Ok(EndpointDispatch::Route(op)) => op,
                result => {
                    drop(guard);
                    let mut result = match result {
                        Ok(EndpointDispatch::Reply(result)) => Ok(result),
                        Err(e) => Err(e),
                        Ok(EndpointDispatch::Route(_)) => unreachable!(),
                    };
                    events::attach_completion(&mut result, drain, end);
                    return respond(&mut s, result);
                }
            }
        }
    } else {
        req.operation()?
    };
    require(
        !matches!(op, Operation::Release { .. }),
        "invalid_credit_channel",
    )?;

    let action = match &op {
        Operation::Type { session, .. }
        | Operation::Key { session, .. }
        | Operation::BrowserInput { session, .. } => Some(session.clone()),
        _ => None,
    };
    let display = match &op {
        Operation::Open { display, .. }
        | Operation::OpenAct { display, .. }
        | Operation::OpenFixture { display, .. }
        | Operation::Attach { display, .. } => Some(display.as_str()),
        Operation::ProfileOpen(q) => Some(q.display.as_str()),
        Operation::OpenProgram(q) => Some(q.display()),
        Operation::OpenOwnedBrowser(q) => Some(q.display()),
        Operation::ProviderAttach(r) => match r.as_ref() {
            crate::provider::Registration::RemoteViewer { surface, .. }
            | crate::provider::Registration::X11Atspi { surface, .. } => {
                Some(surface.display.as_str())
            }
        },
        _ => None,
    }
    .map(str::to_owned);
    let creates = display.is_some();
    let observation = op.observation_kind();
    let session = match &op {
        Operation::HumanControl { session, .. }
        | Operation::Type { session, .. }
        | Operation::Key { session, .. }
        | Operation::BrowserInput { session, .. }
        | Operation::Issue { session, .. }
        | Operation::Cancel { session, .. }
        | Operation::Close { session }
        | Operation::Detach { session }
        | Operation::ViewStatus { session }
        | Operation::FocusProgram { session, .. }
        | Operation::ProgramWindow { session, .. } => Some(session),
        Operation::OpenProgram(q) => match &q.placement {
            crate::authority::Placement::Join { session, .. } => Some(session),
            crate::authority::Placement::New { .. } => None,
        },
        Operation::Propose { proposal } | Operation::Rejoin { proposal } => Some(&proposal.session),
        _ => observation.as_ref().map(|(session, _)| session),
    };
    if let Some(pending) = session.and_then(|id| guard.1.opening.get(id)).cloned() {
        if !scoped && pending.selector.is_some() && !matches!(op, Operation::ViewStatus { .. }) {
            drop(guard);
            return reply(
                &mut s,
                &req.request_id,
                Err(Fault::refuse("endpoint_scope_required")),
                end,
            );
        }
        guard = match await_open(shared, guard, &pending, stop, operation_end) {
            Ok(ready) => ready,
            Err(error) => {
                return reply(
                    &mut s,
                    &req.request_id,
                    Err(budget.annotate(error, "queue")),
                    end,
                );
            }
        };
    }
    let (state, flights) = &mut *guard;
    if !scoped {
        let scope = (|| {
            if let Some(display) = display.as_deref()
                && let Some(reserved) = flights
                    .endpoints
                    .as_ref()
                    .and_then(|owner| owner.display.as_deref())
            {
                crate::x11::local_display(display)?;
                require(display != reserved, "endpoint_scope_required")?;
            }
            require(
                matches!(
                    op,
                    Operation::ViewStatus { .. }
                        | Operation::Close { .. }
                        | Operation::Detach { .. }
                ) || !session.is_some_and(|id| flights.managed(id)),
                "endpoint_scope_required",
            )
        })();
        if let Err(error) = scope {
            drop(guard);
            return reply(&mut s, &req.request_id, Err(error), end);
        }
    }
    if display
        .as_ref()
        .is_some_and(|d| flights.opening.values().any(|open| &open.display == d))
    {
        let mut fault = Fault::refuse("session_busy");
        if let Some((record, _, viewer)) = opening.take() {
            fault = flights
                .endpoints()?
                .rollback_open(&record.handle, Some(viewer), fault);
        }
        drop(guard);
        return reply(&mut s, &req.request_id, Err(fault), end);
    }
    if let Some(expected) = &req.custody {
        let mut drain = None;
        let mut checked = (|| {
            let (Operation::Close { session } | Operation::Detach { session }) = &op else {
                return Err(Fault::refuse("invalid_request"));
            };
            require(!flights.active(session), "session_busy")?;
            require(state.incarnation == expected.host, "foreign_host")?;
            let owned = matches!(op, Operation::Close { .. });
            flights.close_session(state, session, owned, Some(expected.epoch), &mut drain)
        })();
        drop(guard);
        events::attach_completion(&mut checked, drain, end);
        return respond(&mut s, checked);
    }
    if opening.is_none()
        && let Err(error) = remaining(operation_end)
    {
        drop(guard);
        return respond(&mut s, Err(error));
    }
    let rejoin = matches!(op, Operation::Rejoin { .. });
    if let Operation::Propose { proposal } | Operation::Rejoin { proposal } = op {
        let _flight = flights.enter(&proposal.session);
        let job = state.job(&proposal);
        let session = proposal.session.clone();
        let boundary = (!rejoin)
            .then(|| flights.measured.get_mut(&session)?.sink.begin())
            .flatten();
        drop(guard);
        let result = job.run(*proposal, rejoin);
        if let Some(start) = boundary
            && let Ok(mut guard) = shared.lock()
            && let Some(measured) = guard.1.measured.get_mut(&session)
        {
            if let Ok((value, _)) = &result {
                measured.terminal(value, start);
            }
            measured.sink.end(start);
        }
        return respond(&mut s, result);
    }
    if let Operation::HumanControl {
        session,
        host,
        geometry,
        epoch,
    } = op
    {
        let _flight = flights.enter(&session);
        let reservation = state.reserve(&session, &host);
        drop(guard);
        let (lease, epoch) = match reservation.and_then(|lease| lease.acquire(geometry, epoch)) {
            Ok(pair) => pair,
            Err(error) => return respond(&mut s, Err(error)),
        };
        reply(
            &mut s,
            &req.request_id,
            Ok((json!({"holder":"human","control_epoch":epoch}), vec![])),
            end,
        )?;
        loop {
            wait_message(&s, stop)?;
            let began_ns = crate::action::mono_ns();
            let began = Instant::now();
            let mut budget =
                RequestBudget::at(began, began_ns, Calibration::process(), Kind::Ordinary);
            let request: Request = header(&mut s, budget.operation_deadline())?;
            if let Some(wire) = request.budget.as_ref() {
                budget = wire.admit(began, began_ns, budget);
            }
            if let Err(error) = remaining(budget.operation_deadline()) {
                return reply(
                    &mut s,
                    &request.request_id,
                    Err(budget.annotate(error, "operation")),
                    budget.ipc_deadline(),
                );
            }
            crate::x11::deadline(budget.operation_deadline());
            let Operation::HumanInput { epoch, input } = request.operation()? else {
                return Err(Fault::refuse("invalid_control_channel"));
            };
            if lease.reply(epoch, input, |result| {
                reply(
                    &mut s,
                    &request.request_id,
                    result.map_err(|error| budget.annotate(error, "operation")),
                    budget.ipc_deadline(),
                )
            })? {
                return Ok(());
            }
        }
    }
    if let Some((session, kind)) = observation {
        let flight = flights.enter(&session);
        let started = flights
            .measured
            .get_mut(&session)
            .and_then(|m| m.sink.begin());
        let observe = state.observation(session.clone(), kind.clone());
        drop(guard);
        let result = observe.and_then(|observe| observe(Some(operation_end)));
        let ended = started.map(|start| (start, crate::action::mono_ns()));
        if let Some((start, at)) = ended
            && let Ok(mut guard) = shared.lock()
            && let Some(measured) = guard.1.measured.get_mut(&session)
        {
            measured.sink.observe(
                at,
                start,
                result
                    .as_ref()
                    .ok()
                    .map(|(v, _)| v)
                    .filter(|v| v["frame_id"].is_string()),
            );
            measured.sink.end(start);
        }
        drop(flight);
        let frame = result
            .as_ref()
            .ok()
            .and_then(|(v, _)| v["frame_id"].as_str())
            .map(str::to_owned);
        if kind == crate::authority::Observation::View
            && let Some(id) = &frame
            && std::env::var_os("STANDPOINT_VIEWER_TRACE").is_some()
        {
            eprintln!("view_offer frame={id} ns={}", crate::action::mono_ns());
        }
        let sent = respond(&mut s, result);
        if let Some(frame) = frame {
            return settle_lease(
                &mut s,
                &req.request_id,
                &session,
                &frame,
                stop,
                sent,
                || {
                    let release = shared
                        .lock()
                        .map_err(Fault::runtime)?
                        .0
                        .release_credit(&session, frame.clone())?;
                    let result = release();
                    if started.is_some()
                        && result.is_ok()
                        && let Ok(mut guard) = shared.lock()
                        && let Some(measured) = guard.1.measured.get_mut(&session)
                    {
                        measured.sink.release(&frame);
                    }
                    result
                },
            );
        }
        return sent;
    }
    if creates && p.pid() <= 0 {
        drop(guard);
        return reply(
            &mut s,
            &req.request_id,
            Err(Fault::refuse("peer_pid_unavailable")),
            end,
        );
    }
    let enrollment = flights.enrollment.as_ref().and_then(|_| match &op {
        Operation::OpenAct { run, .. } | Operation::OpenFixture { run, .. } => Some(run.clone()),
        Operation::OpenProgram(q) => Some(q.run.clone()),
        Operation::OpenOwnedBrowser(q) => Some(q.run.clone()),
        Operation::ProviderAttach(r) => Some(r.run().to_owned()),
        Operation::Attach {
            browser: Some(b), ..
        } => Some(b.run.clone()),
        Operation::Attach { ax: Some(a), .. } => Some(a.run.clone()),
        _ => None,
    });
    let mut drain = None;
    let mut result = match &op {
        Operation::Close { session } | Operation::Detach { session } => (|| {
            let owned = matches!(op, Operation::Close { .. });
            let epoch = flights
                .managed(session)
                .then(|| flights.close_epoch(state, session))
                .transpose()?;
            flights.close_session(state, session, owned, epoch, &mut drain)
        })(),
        _ => remaining(operation_end).and_then(|_| state.request(op)),
    };
    if let Some(run) = enrollment
        && let Some(grant) = &flights.enrollment
        && let Ok((v, _)) = &mut result
        && let Some(session) = v["session"].as_str()
    {
        let reset = if !flights.opened_before {
            "cold"
        } else if flights.live_measured_host.is_empty() {
            "warm"
        } else {
            "overlap"
        };
        match events::Sink::enroll(grant, &run, "standpoint.surface", session, Some(reset)) {
            Ok(sink) => {
                flights
                    .measured
                    .insert(session.into(), events::Session::new(sink));
            }
            Err(_) => v["measurement"] = json!("invalid_assignment"),
        }
    }
    if creates && let Ok((info, _)) = &mut result {
        if flights.enrollment.is_some()
            && let Some(id) = info["session"].as_str()
        {
            flights.opened_before = true;
            flights.live_measured_host.insert(id.into());
        }
        info["peer_uid"] = json!(p.uid());
        info["peer_pid"] = json!(p.pid());
        info["peer_gid"] = json!(p.gid());
    }
    if let Some(session) = action {
        if let Ok((info, _)) = &mut result {
            attach_native_timing(info);
        }
        return input_reply(
            state,
            &session,
            &mut s,
            &req.request_id,
            result.map_err(operation_fault),
            end,
        );
    }
    if let Some(display) = display
        && let Ok((info, _)) = &mut result
        && let Some(session) = info["session"].as_str().map(str::to_owned)
    {
        let endpoint = opening.take().map(|(record, run, viewer)| {
            info["record"] = json!(record);
            info["run"] = json!(run);
            EndpointBinding {
                handle: record.handle,
                revision: record.revision,
                session: session.clone(),
                run,
                viewer,
            }
        });
        let opened = Opened {
            session,
            display,
            owned: info["mode"] == "owned",
            endpoint,
        };
        attach_native_timing(info);
        let mut expired = false;
        let outcome = open_reply(shared, guard, stop, end, opened, || {
            if let Err(error) = remaining(operation_end) {
                expired = true;
                return Err(error);
            }
            reply(&mut s, &req.request_id, result, end)
        });
        return match outcome {
            Err(error) if expired => respond(&mut s, Err(error)),
            result => result,
        };
    }
    if let Some((record, _, viewer)) = opening {
        let fault = result
            .err()
            .unwrap_or_else(|| Fault::runtime("endpoint attach response missing session"));
        result = Err(flights
            .endpoints()?
            .rollback_open(&record.handle, Some(viewer), fault));
    }
    drop(guard);
    events::attach_completion(&mut result, drain, end);
    if creates && let Ok((info, _)) = &mut result {
        attach_native_timing(info);
    }
    respond(&mut s, result)
}

fn attach_native_timing(info: &mut Value) {
    if let Some(info) = info.as_object_mut()
        && let Some(timing) = crate::authority::native_timing()
    {
        info.insert("_native_timing".into(), timing);
    }
}
fn wait_message(s: &UnixStream, stop: &AtomicBool) -> Result<()> {
    let mut marker = [0u8; 1];
    use rustix::net::{RecvFlags, recv};
    // Held views have no idle expiry. A partial release is subject to the wire deadline.
    s.set_read_timeout(Some(Duration::from_millis(250)))?;
    while !stop.load(Ordering::Acquire) {
        match recv(s, &mut marker[..], RecvFlags::PEEK) {
            Ok((0, _)) => return Err(Fault::refuse("stream_disconnected")),
            Ok(_) => break,
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(Fault::runtime(e)),
        }
    }
    require(!stop.load(Ordering::Acquire), "host_stopping")
}
fn settle_lease(
    s: &mut UnixStream,
    id: &str,
    session: &str,
    frame: &str,
    stop: &AtomicBool,
    sent: Result<()>,
    settle: impl FnOnce() -> Result<(Value, Vec<u8>)>,
) -> Result<()> {
    let released = (|| {
        sent?;
        wait_message(s, stop)?;
        let r: Request = header(s, Instant::now() + Duration::from_secs(2))?;
        require(
            r.request_id == id
                && matches!(r.operation()?,Operation::Release{session:s,frame:f} if s==session && f==frame),
            "invalid_credit_channel",
        )
    })();
    let settlement = settle();
    released?;
    reply(s, id, settlement, Instant::now() + Duration::from_secs(1))
}
struct Endpoint {
    path: PathBuf,
    identity: (u64, u64),
}
impl Endpoint {
    fn remove(&self) -> Result<()> {
        let m = fs::symlink_metadata(&self.path)?;
        require((m.dev(), m.ino()) == self.identity, "endpoint_replaced")?;
        fs::remove_file(&self.path)?;
        Ok(())
    }
}
pub fn serve(path: &Path, work: &Path, stop: Arc<AtomicBool>) -> Result<()> {
    serve_with_viewer(path, work, stop, Err(Fault::refuse("viewer_missing")))
}

pub fn serve_with_viewer(
    path: &Path,
    work: &Path,
    stop: Arc<AtomicBool>,
    viewer: Result<vm_endpoint::Launch>,
) -> Result<()> {
    require(endpoint(path)? == work, "invalid_work_directory")?;
    // Prime the startup probes before publishing a ready endpoint.
    Calibration::process();
    let service = Service::new(work)?;
    let incarnation = service.incarnation.clone();
    let enrollment = std::env::var_os("STANDPOINT_MEAS_GRANTS").map(PathBuf::from);
    if enrollment.is_some() {
        let _ = events::image_digest();
    }
    let state = Arc::new(StateCell::new(
        service,
        Flights {
            enrollment,
            endpoints: Some(EndpointOwner {
                store: vm_endpoint::Store::new(work),
                display: viewer.as_ref().ok().map(|viewer| viewer.display.clone()),
                viewer: viewer.map(Arc::new),
                work: work.into(),
                opening: false,
                live: None,
                custody: None,
            }),
            ..Default::default()
        },
    ));
    let listener = UnixListener::bind(path)?;
    let m = fs::symlink_metadata(path).map_err(Fault::cleanup)?;
    if !m.file_type().is_socket() || m.uid() != getuid().as_raw() {
        return Err(Fault::cleanup("bound socket identity unavailable"));
    }
    let guard = Endpoint {
        path: path.into(),
        identity: (m.dev(), m.ino()),
    };
    let mut workers = vec![];
    let result = (|| {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        check_socket(path)?;
        listener.set_nonblocking(true)?;
        crate::profile::sweep_orphan_clones(work);
        println!(
            "{}",
            json!({"ready":true,"socket":path,"host":incarnation,"pid":std::process::id(),"start_time":crate::x11::start(std::process::id())?,"uid":getuid().as_raw()})
        );
        accept_connections(&mut workers, &state, &stop, &listener)
    })();
    drop(listener);
    finish_connections(result, workers, &state, &stop, &guard)
}

type Worker = (UnixStream, thread::JoinHandle<()>);

fn accept_connections(
    workers: &mut Vec<Worker>,
    state: &State,
    stop: &Arc<AtomicBool>,
    listener: &UnixListener,
) -> Result<()> {
    let mut readiness = [PollFd::new(listener, PollFlags::IN)];
    let stop_check = Duration::from_millis(2)
        .try_into()
        .map_err(Fault::runtime)?;
    while !stop.load(Ordering::Acquire) {
        for i in (0..workers.len()).rev() {
            if workers[i].1.is_finished() {
                workers
                    .swap_remove(i)
                    .1
                    .join()
                    .map_err(|_| Fault::cleanup("connection panicked"))?;
            }
        }
        match listener.accept() {
            Ok((s, _)) if workers.len() < 32 => {
                let began_ns = crate::action::mono_ns();
                let began = Instant::now();
                let shared = state.clone();
                let flag = stop.clone();
                let wake = s.try_clone()?;
                workers.push((
                    wake,
                    thread::Builder::new().spawn(move || {
                        let _ = handle_at(s, shared, flag, began, began_ns, Calibration::process());
                    })?,
                ));
            }
            Ok((s, _)) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                match poll(&mut readiness, Some(&stop_check)) {
                    Ok(0) | Err(rustix::io::Errno::INTR) => {}
                    Ok(_) => require(
                        readiness[0].revents().contains(PollFlags::IN),
                        "listener_unavailable",
                    )?,
                    Err(e) => return Err(Fault::runtime(e)),
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn finish_connections(
    result: Result<()>,
    workers: Vec<Worker>,
    state: &State,
    stop: &AtomicBool,
    guard: &Endpoint,
) -> Result<()> {
    stop.store(true, Ordering::Release);
    for (s, _) in &workers {
        let _ = s.shutdown(Shutdown::Both);
    }
    let mut joined = Ok(());
    for (_, w) in workers {
        joined = joined.and(w.join().map_err(|_| Fault::cleanup("connection panicked")));
    }
    let mut service = match state.lock() {
        Ok(lock) => lock,
        Err(poison) => {
            joined = joined.and(Err(Fault::cleanup("service poisoned")));
            poison.into_inner()
        }
    };
    let cleanup = service.0.shutdown();
    let viewer = (|| {
        if let Some(owner) = &mut service.1.endpoints {
            if let Some(live) = owner.live.take() {
                owner.close_viewer(live.viewer, &live.handle, Some(&live.session))?;
            }
            owner.settle(None, None)?;
        }
        Ok(())
    })();
    let removed = guard.remove().map_err(Fault::cleanup);
    cleanup.and(viewer).and(removed).and(joined).and(result)
}
pub(super) fn input_reply(
    state: &mut Service,
    session: &str,
    stream: &mut UnixStream,
    id: &str,
    result: Result<(Value, Vec<u8>)>,
    end: Instant,
) -> Result<()> {
    let delivered = result.is_ok();
    let ack = reply(stream, id, result, end);
    if delivered && ack.is_err() {
        state.uncertain(session);
    }
    ack
}

pub fn identify(path: &Path, pin: Option<PeerPin>) -> Result<String> {
    identity(path, pin)?["host"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| Fault::refuse("invalid_reply"))
}

/// Query the frozen resident admission without changing its sessions.
pub fn identity(path: &Path, pin: Option<PeerPin>) -> Result<Value> {
    Ok(wire_call(
        path,
        pin,
        json!({"op":"identity","args":{}}),
        None,
        false,
        None,
    )?
    .result)
}

#[cfg(test)]
fn authenticated(path: &Path, pin: Option<PeerPin>) -> Result<UnixStream> {
    authenticate_budgeted(path, pin, &request_budget(Kind::Ordinary))
}

fn authenticate_budgeted(
    path: &Path,
    pin: Option<PeerPin>,
    budget: &RequestBudget,
) -> Result<UnixStream> {
    let end = budget.connect_deadline();
    let stream = authenticate_with(path, pin, |path| connect_until(path, end))?;
    remaining(end)?;
    Ok(stream)
}

fn authenticate_with(
    path: &Path,
    pin: Option<PeerPin>,
    connect: impl FnOnce(&Path) -> Result<UnixStream>,
) -> Result<UnixStream> {
    let before = check_socket(path)?;
    if let Some(pin) = &pin {
        require(
            (before.dev(), before.ino()) == (pin.device, pin.inode),
            "foreign_endpoint",
        )?;
    }
    let s = connect(path)?;
    let credentials = peer(&s, getuid().as_raw())?;
    if let Some(pin) = pin {
        let after = check_socket(path)?;
        require(
            (after.dev(), after.ino()) == (pin.device, pin.inode)
                && Some(pin.pid) == u32::try_from(credentials.pid()).ok()
                && pin.pid > 1
                && crate::x11::start(pin.pid)? == pin.start,
            "foreign_endpoint",
        )?;
    }
    Ok(s)
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    #[test]
    fn perf3_optional_timing_respects_final_header_limit() {
        for body in [vec![], vec![0; 8]] {
            let id = "0".repeat(48);
            let mut final_result = json!({
                "record": {"revision": "test"},
                "run": "test",
                "measurement_close": "closed",
                "padding": ""
            });
            let padding = result_room()
                - serde_json::to_vec(&final_result).unwrap().len()
                - (body.len().to_string().len() - 1);
            for (size, fits, keeps_timing) in [
                (0, true, true),
                (padding, true, false),
                (padding + 1, false, false),
            ] {
                let (mut client, mut server) = UnixStream::pair().unwrap();
                let end = Instant::now() + Duration::from_secs(2);
                let _timing = crate::authority::TimingRequest::start();
                crate::authority::timed("launch", || std::thread::sleep(Duration::from_millis(1)));
                let mut value = final_result.clone();
                value["padding"] = json!("x".repeat(size));
                if body.is_empty() {
                    // This is the final result after the queued route adds its record and completion.
                    attach_native_timing(&mut final_result);
                    value["_native_timing"] = final_result
                        .as_object_mut()
                        .unwrap()
                        .remove("_native_timing")
                        .unwrap();
                }
                let sent = reply(&mut server, &id, Ok((value.clone(), body.clone())), end);
                if !fits {
                    assert_eq!(sent.unwrap_err().code, "invalid_length");
                    continue;
                }
                sent.unwrap();
                let response: Reply<Value> = header(&mut client, end).unwrap();
                let mut delivered = response.result.unwrap();
                let transient = delivered.as_object_mut().unwrap().remove("_native_timing");
                assert_eq!(response.native_timing.or(transient).is_some(), keeps_timing);
                value.as_object_mut().unwrap().remove("_native_timing");
                assert_eq!(delivered, value);
                assert_eq!(response.body_len, body.len());
            }
        }
    }

    #[test]
    fn post_queue_operation_expiry_reaches_the_client() {
        use crate::budget::CpuCapacity;
        use std::os::unix::fs::DirBuilderExt;

        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(token().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        check_socket(&path).unwrap();
        let shared = Arc::new(StateCell::new(
            Service::new(&dir).unwrap(),
            Flights::default(),
        ));
        let calibration = Calibration::from_load(
            None,
            None,
            CpuCapacity {
                affinity_cpus: None,
                quota_cpus: None,
                effective_cpus: None,
            },
        );
        let stop = AtomicBool::new(false);
        let worker = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let intake_end = Instant::now() + DEADLINE;
                let req = header(&mut stream, intake_end).unwrap();
                let peer = peer(&stream, getuid().as_raw()).unwrap();
                let guard = queued_state(&shared, intake_end).unwrap();
                // Inject expiry after lock admission, with the socket reply reserve intact.
                let start = Instant::now() - Duration::from_secs(24);
                let budget = RequestBudget::at(start, 1, calibration, Kind::Ordinary);
                let _ = handle_queued(stream, &shared, &stop, req, peer, budget, guard);
            }
        });
        let faults = ["view_status", "identity"]
            .map(|op| wire_call(&path, None, json!({"op":op,"args":{}}), None, false, None).err());
        worker.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
        for fault in faults {
            let fault = fault.unwrap();
            assert_eq!((fault.rc, fault.code.as_str()), (2, "deadline"));
            let report: Value = serde_json::from_str(&fault.detail).unwrap();
            assert_eq!(report["exhausted_phase"], "operation");
            assert_eq!(report["started_ns"], 1);
        }
    }

    #[test]
    fn identity_reports_frozen_budget_after_delayed_wakeup() {
        let mut calibration = Calibration::process();
        // This probe duration loses a bit when decoded by the wire JSON codec.
        calibration.probe_ms = Some(31.996078999999998);
        check_identity_calibration(calibration);
        check_identity_calibration(Calibration::process());
    }

    fn check_identity_calibration(calibration: Calibration) {
        let dir = std::env::temp_dir().join(token().unwrap());
        fs::create_dir(&dir).unwrap();
        let state = Arc::new(StateCell::new(
            Service::new(&dir).unwrap(),
            Flights::default(),
        ));
        let (mut client, server) = UnixStream::pair().unwrap();
        let id = token().unwrap();
        let end = Instant::now() + DEADLINE;
        let worker = thread::spawn(move || handle(server, state, Arc::default(), calibration));
        let delayed = Instant::now();
        thread::sleep(Duration::from_millis(25));
        send(
            &mut client,
            &json!({"version":1,"request_id":id,"body_len":0,"op":"identity","args":{}}),
            &[],
            end,
        )
        .unwrap();
        let received = receive(&mut client, &id, end, None).unwrap();
        worker.join().unwrap().unwrap();
        fs::remove_dir(dir).unwrap();
        assert!(delayed.elapsed() >= Duration::from_millis(25));
        let timing = &received.result["request_budget"];
        // Compare values decoded by the same JSON codec as the reply.
        let expected: Value =
            serde_json::from_slice(&serde_json::to_vec(&calibration).unwrap()).unwrap();
        assert_eq!(timing["calibration"], expected);
        assert!(timing["elapsed_ns"].as_u64().unwrap() > 0);
    }

    #[test]
    fn overlong_socket_is_refused_before_lookup_or_connect() {
        let path = PathBuf::from(format!("/{}/s", "a".repeat(105)));
        assert_eq!(path.as_os_str().len(), 108);
        let fault = authenticate_with(&path, None, |_| panic!("unexpected connect")).unwrap_err();
        assert_eq!((fault.rc, fault.code.as_str()), (2, "invalid_endpoint"));
        assert_eq!(
            authenticated(&path, None).unwrap_err().code,
            "invalid_endpoint"
        );
    }

    #[test]
    fn stalled_launch_queue_expires_before_dispatch() {
        use crate::budget::{CpuCapacity, PROBE_VERSION, ProbeRound, SAMPLE_COUNT};
        let dir = std::env::temp_dir().join(token().unwrap());
        fs::create_dir(&dir).unwrap();
        let state = Arc::new(StateCell::new(
            Service::new(&dir).unwrap(),
            Flights::default(),
        ));
        let held = state.lock().unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        let probe = ProbeRound {
            version: PROBE_VERSION,
            sample_count: SAMPLE_COUNT,
            raster_hash_p50_ns: Some(100.0),
            wakeup_p50_ns: Some(100.0),
            wakeup_p90_ns: Some(100.0),
            rtt_p50_ns: Some(100.0),
        };
        let cpu = CpuCapacity {
            affinity_cpus: Some(4),
            quota_cpus: Some(2.0),
            effective_cpus: Some(2.0),
        };
        let calibration = Calibration::from_load(Some(probe), Some(probe), cpu);
        let age = Duration::from_secs(114) + Duration::from_millis(850);
        let began = Instant::now();
        let began_ns = crate::action::mono_ns() + age.as_nanos() as u64;
        let started_ns = began_ns - age.as_nanos() as u64;
        let budget = RequestBudget::at(began - age, started_ns, calibration, Kind::OwnedOpen);
        let id = token().unwrap();
        // An invalid launch cannot reach decoding or allocation while the queue is stalled.
        let mut request =
            json!({"version":1,"request_id":id,"body_len":0,"op":"open_owned_browser","args":{}});
        put_budget(&mut request, &budget).unwrap();
        assert!(request["budget"].is_object());
        let end = began + Duration::from_secs(2);
        let worker = {
            let state = state.clone();
            thread::spawn(move || {
                handle_at(server, state, Arc::default(), began, began_ns, calibration)
            })
        };
        send(&mut client, &request, &[], end).unwrap();
        let fault = receive(&mut client, &id, end, None).err().unwrap();
        assert!(held.1.opening.is_empty());
        drop(held);
        worker.join().unwrap().unwrap();
        drop(state);
        fs::remove_dir(dir).unwrap();
        assert_eq!((fault.rc, fault.code.as_str()), (2, "deadline"));
        let budget: Value = serde_json::from_str(&fault.detail).unwrap();
        assert_eq!(budget["exhausted_phase"], "queue");
        assert_eq!(budget["started_ns"], started_ns);
        assert_eq!(
            budget["operation_deadline_ns"],
            started_ns + 115_000_000_000
        );
        assert_eq!(budget["ipc_deadline_ns"], started_ns + 120_000_000_000);
        assert_eq!(budget["calibration"]["status"], "calibrated");
        assert_eq!(
            budget["calibration"]["reference"]["sample_count"],
            SAMPLE_COUNT
        );
        assert_eq!(budget["calibration"]["scale"], 1.0);
    }

    #[test]
    fn full_connect_queue_reuses_the_original_deadline() {
        use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let path = std::env::temp_dir().join(token().unwrap());
        let listener = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        net::bind(&listener, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        net::listen(&listener, 0).unwrap();
        let _held = connect_local(&path).unwrap();
        let started = Instant::now();
        let end = started + Duration::from_millis(75);
        let fault = connect_until(&path, end).unwrap_err();
        let elapsed = started.elapsed();
        let _first = net::accept(&listener).unwrap();
        assert_eq!(
            net::accept(&listener).unwrap_err(),
            rustix::io::Errno::AGAIN
        );
        fs::remove_file(path).unwrap();
        assert_eq!(fault.code, "deadline");
        assert!(
            elapsed >= Duration::from_millis(75) && elapsed < Duration::from_secs(1),
            "{elapsed:?}"
        );
    }
}

pub mod events {
    //! Medición measurement rows (`vp.meas.row.v0`): enrolment against a private
    //! hook-assignment grant, one writer thread per run, and the sealed clock proof.
    use crate::action::{mono_ns, valid_id};
    use crate::frame::{Frame, digest};
    use rustix::fs::{CWD, Mode, OFlags, RenameFlags, renameat_with};
    use serde_json::{Map, Value, json};
    use std::collections::HashSet;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Condvar, LockResult, Mutex, MutexGuard, OnceLock, PoisonError};
    use std::time::{Duration, Instant};

    /// Rows queued ahead of the writer; a row beyond them is dropped.
    const SLOTS: usize = 8;
    const LINE_MAX: usize = 4096;
    const FILE_MAX: u64 = 16 * 1024;
    /// The longest a close waits for the writer's outcome.
    const DRAIN: Duration = Duration::from_secs(2);
    const OWN: OFlags = OFlags::NOFOLLOW.union(OFlags::CLOEXEC);
    const OFFER_LOG: &str = "surface-offers.jsonl";
    const RELEASE_LOG: &str = "surface-releases.jsonl";
    const VIEW_LOG: &str = "viewer-frames.jsonl";
    /// Terminal stages: row name, end stamp, then the stage's own duration (`*_ns`)
    /// or its start stamp (`*_mono_ns`).
    #[rustfmt::skip]
    const STAGES: [(&str, &str, &str); 4] = [
        ("stage.journal_sync", "/admitted_mono_ns", "/journal_sync_ns"),
        ("stage.dispatch", "/dispatch_end_mono_ns", "/dispatch_begin_mono_ns"),
        ("stage.effect_wait", "/settle_end_mono_ns", "/effect_wait_ns"),
        ("stage.effect_verify", "/effect/verified_mono_ns", "/dispatch_end_mono_ns"),
    ];

    fn check(ok: bool, reason: &str) -> io::Result<()> {
        ok.then_some(()).ok_or_else(|| io::Error::other(reason))
    }
    /// Ours, with no group or other permission bits.
    fn owned(meta: &fs::Metadata) -> bool {
        meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0
    }
    /// A small private regular file with one link, read without following a final symlink.
    fn read_owned(path: &Path) -> io::Result<Vec<u8>> {
        let fd = rustix::fs::open(path, OWN | OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())?;
        let (file, mut bytes) = (File::from(fd), Vec::new());
        let meta = file.metadata()?;
        let private = meta.is_file() && meta.nlink() == 1 && owned(&meta);
        check(private && meta.len() <= FILE_MAX, "unsafe_measurement_file")?;
        file.take(FILE_MAX + 1).read_to_end(&mut bytes)?;
        check(bytes.len() as u64 == meta.len(), "unstable_file")?;
        Ok(bytes)
    }
    fn create(path: &Path) -> io::Result<File> {
        let flags = OWN | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::APPEND;
        Ok(rustix::fs::open(path, flags, Mode::RUSR | Mode::WUSR)?.into())
    }
    /// Removes a name this run created; true once the name is gone.
    fn withdraw(path: &Path) -> bool {
        fs::remove_file(path).map_or_else(|e| e.kind() == io::ErrorKind::NotFound, |()| true)
    }
    fn fields(value: Value) -> Map<String, Value> {
        serde_json::from_value(value).unwrap_or_default()
    }
    fn gauge(name: &str, unit: &str, value: u64) -> Value {
        json!({"kind":"gauge","name":name,"unit":unit,"value":value})
    }
    /// A companion line: the frame's identity under Medición's names, plus `extra`.
    fn frame_line(f: &Value, extra: Value) -> Value {
        let mut line = fields(json!({"offer_id":f["frame_id"],"generation":f["sequence"],
            "incarnation":f["host"],"epoch":f["geometry_epoch"],"control_epoch":f["control_epoch"],
            "sha256":f["sha256"]}));
        line.extend(fields(extra));
        Value::Object(line)
    }

    /// A row's time, body and optional companion line.
    type Row = (u64, Value, Option<(&'static str, Value)>);
    /// The producer/writer handoff and the close disposition, under one lock.
    #[derive(Default)]
    struct State {
        queue: Vec<Row>,
        open: Vec<u64>,
        dropped: u64,
        close: Option<bool>,
        outcome: Option<&'static str>,
        verdict: Option<&'static str>,
        proof: Option<PathBuf>,
    }
    type Shared = (Mutex<State>, Condvar);
    fn unpoison<T>(result: LockResult<T>) -> T {
        result.unwrap_or_else(PoisonError::into_inner)
    }
    fn lock(shared: &Shared) -> MutexGuard<'_, State> {
        unpoison(shared.0.lock())
    }
    fn update(shared: &Shared, change: impl FnOnce(&mut State)) {
        change(&mut lock(shared));
        shared.1.notify_all();
    }

    /// One enrolled run. Rows queue without blocking; a row stamped at or after an open
    /// boundary (`begin`) waits for that boundary's `end`, so row times stay monotone.
    pub struct Sink {
        shared: Arc<Shared>,
        pin: String,
        ids: HashSet<String>,
        readers: bool,
    }
    impl Sink {
        pub fn enroll(
            grant: &Path,
            run: &str,
            component: &'static str,
            session: &str,
            reset: Option<&str>,
        ) -> io::Result<Self> {
            let surface = component == "standpoint.surface";
            check(
                (surface || component == "standpoint.viewer")
                    && valid_id(run)
                    && run.starts_with(|c: char| c.is_ascii_alphanumeric())
                    && grant.is_absolute()
                    && fs::canonicalize(grant)? == grant,
                "invalid_enrollment",
            )?;
            let root = grant.join(run);
            for dir in [grant.to_path_buf(), root.clone(), root.join(component)] {
                let meta = fs::symlink_metadata(dir)?;
                check(meta.is_dir() && owned(&meta), "unsafe_measurement_dir")?;
            }
            let raw = read_owned(&root.join("hook-assignment.json"))?;
            let pin = digest(&raw);
            let pinned = read_owned(&grant.join(format!("{run}.sha256")))?;
            check(pinned == pin.as_bytes(), "assignment_digest")?;
            let a: Value = serde_json::from_slice(&raw)?;
            let short = |s: &str| valid_id(s) && s.len() <= 32;
            let ids: Option<HashSet<String>> = (a["proposal_ids"].as_array())
                .filter(|ids| ids.len() <= 32)
                .and_then(|ids| {
                    ids.iter()
                        .map(|i| i.as_str().filter(|i| short(i)).map(Into::into))
                        .collect()
                });
            let labels = a.get("labels").cloned().unwrap_or_else(|| json!({}));
            let labeled = labels.as_object().is_some_and(|l| {
                l.iter().all(|(k, v)| {
                    ["pair_id", "arm", "order", "block"].contains(&k.as_str())
                        && v.as_str().is_some_and(short)
                })
            });
            let registry = digest(&read_owned(&root.join("registry.jsonl"))?);
            let argv = digest(&fs::read("/proc/self/cmdline")?);
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
            let namespace = fs::metadata("/proc/self/ns/time")?.ino();
            let build = image_digest()?;
            let basis =
                json!({"clock_id":"CLOCK_MONOTONIC","boot":boot.trim(),"time_namespace":namespace});
            check(
                a["schema"] == "standpoint.hook-assignment/v1"
                    && a["run_id"] == run
                    && a["planned_run_id"] == run
                    && a["registry_sha256"] == registry
                    && a["writers"][component] == build
                    && a["clock_basis"] == basis
                    && labeled,
                "foreign_assignment",
            )?;
            let assigned = a["reset"]
                .as_str()
                .filter(|r| matches!(*r, "cold" | "warm"));
            let (Some(ids), Some(assigned)) = (ids, assigned) else {
                return Err(io::Error::other("foreign_assignment"));
            };
            let pid = std::process::id();
            let birth = crate::x11::start(pid).map_err(|f| io::Error::other(f.code))?;
            if surface {
                let process = json!([pid, birth]);
                let same = a["surface_process"] == process && a["surface_argv_sha256"] == argv;
                check(same && reset == Some(assigned), "surface_process")?;
            } else {
                let bound: Value =
                    serde_json::from_slice(&read_owned(&grant.join(format!("{run}.viewer")))?)?;
                let session = digest(session.as_bytes());
                check(
                    bound["assignment_sha256"] == pin
                        && bound["argv_sha256"] == argv
                        && bound["session_sha256"] == session,
                    "viewer_binding",
                )?;
            }
            let readers = a["readers"].as_array().is_some_and(|r| !r.is_empty());
            let logs: &[&'static str] = match (surface, readers) {
                (false, _) => &[VIEW_LOG],
                (true, true) => &[OFFER_LOG, RELEASE_LOG],
                (true, false) => &[],
            };
            let mut envelope = fields(labels);
            envelope.extend(fields(
                json!({"schema":"vp.meas.row.v0","component":component,
                "run_id":run,"pid":pid,"clock":"monotonic","build":build}),
            ));
            let res = rustix::time::clock_getres(rustix::time::ClockId::Monotonic);
            let clock = fields(
                json!({"component":component,"clock_id":"CLOCK_MONOTONIC","pid":pid,
                "birth":birth,"boot":boot.trim(),"time_namespace":namespace,"reset":assigned,
                "resolution_ns":res.tv_sec as u64 * 1_000_000_000 + res.tv_nsec as u64}),
            );
            let opened = mono_ns();
            let mut writer = Writer {
                shared: Arc::default(),
                rows: create(&root.join(component).join(format!("{run}.jsonl")))?,
                logs: (logs.iter())
                    .map(|&log| Ok((log, create(&root.join(log))?)))
                    .collect::<io::Result<_>>()?,
                envelope,
                clock,
                root,
                component,
                opened,
                seq: 0,
                last: 0,
                lost: 0,
                failed: false,
            };
            let open = json!({"kind":"run_open","argv_sha256":argv,"config_sha256":pin});
            writer.append((opened, open, None), true)?;
            let shared = writer.shared.clone();
            std::thread::Builder::new()
                .name("measurement".into())
                .spawn(move || writer.run())?;
            Ok(Self {
                shared,
                pin,
                ids,
                readers,
            })
        }
        pub fn view(&mut self, name: &'static str, count: u64, f: &Frame) {
            let at = mono_ns();
            let frame = serde_json::to_value(f).unwrap_or_default();
            let line = frame_line(&frame, json!({"event":"viewer","observed_ns":at}));
            self.push(at, gauge(name, "frames", count), Some((VIEW_LOG, line)));
        }
        pub fn finish(self, ok: bool) -> &'static str {
            self.request_close(ok).wait(Instant::now() + DRAIN)
        }
        pub(super) fn begin(&mut self) -> Option<u64> {
            let mut s = lock(&self.shared);
            if s.open.len() >= SLOTS {
                s.dropped += 1;
                return None;
            }
            let start = mono_ns();
            s.open.push(start);
            Some(start)
        }
        pub(super) fn end(&mut self, start: u64) {
            update(&self.shared, |s| {
                if let Some(i) = s.open.iter().position(|&open| open == start) {
                    s.open.remove(i);
                }
            });
        }
        pub(super) fn release(&mut self, id: &str) {
            if self.readers {
                let at = mono_ns();
                let line = json!({"event":"release","offer_id":id,"observed_ns":at});
                self.push(
                    at,
                    gauge("frame.released", "credits", 1),
                    Some((RELEASE_LOG, line)),
                );
            }
        }
        pub(super) fn observe(&mut self, at: u64, start: u64, frame: Option<&Value>) {
            let offer = frame.filter(|_| self.readers).map(|f| {
                let took = json!({"capture":f["capture_ns"],"normalize":f["normalize_ns"],
                    "hash":f["hash_ns"],"publish":f["publish_ns"]});
                let extra = json!({"format":"RGB24","width":f["width"],"height":f["height"],
                    "stride":f["stride"],"offer_ns":at,"source_durations_ns":took});
                (OFFER_LOG, frame_line(f, extra))
            });
            let span =
                json!({"kind":"span","name":"stage.observe","dur_ns":at.saturating_sub(start)});
            self.push(at, span, offer);
        }
        pub(super) fn request_close(self, ok: bool) -> Drain {
            update(&self.shared, |s| s.close = Some(ok));
            Drain(self.shared.clone(), self.pin.clone())
        }
        fn push(&mut self, at: u64, body: Value, side: Option<(&'static str, Value)>) {
            update(&self.shared, |s| {
                if s.queue.len() < SLOTS {
                    s.queue.push((at, body, side));
                } else {
                    s.dropped += 1;
                }
            });
        }
    }
    impl Drop for Sink {
        /// A run whose sink goes away unclosed ends as a producer error.
        fn drop(&mut self) {
            update(&self.shared, |s| {
                s.close.get_or_insert(false);
            });
        }
    }

    /// The only thread that writes a run's files.
    struct Writer {
        shared: Arc<Shared>,
        rows: File,
        logs: Vec<(&'static str, File)>,
        envelope: Map<String, Value>,
        clock: Map<String, Value>,
        root: PathBuf,
        component: &'static str,
        opened: u64,
        seq: u64,
        last: u64,
        lost: u64,
        failed: bool,
    }
    impl Writer {
        fn run(mut self) {
            let (ok, dropped) = loop {
                let (rows, close, dropped) = self.take();
                for row in rows {
                    self.failed = self.failed || self.append(row, false).is_err();
                }
                if let Some(ok) = close {
                    break (ok, dropped);
                }
            };
            let (outcome, proof) = self.close(ok, dropped);
            update(&self.shared, |s| {
                // A drain that already timed out has disowned the proof.
                match proof {
                    Some(proof) if s.verdict.is_some() => {
                        withdraw(&proof);
                    }
                    proof => s.proof = proof,
                }
                s.outcome = Some(outcome);
            });
        }
        /// Rows stamped before every open boundary, in time order; at close, all rows.
        fn take(&self) -> (Vec<Row>, Option<bool>, u64) {
            let mut s = lock(&self.shared);
            loop {
                if s.close.is_some() {
                    s.dropped += s.open.len() as u64;
                    s.open.clear();
                }
                let open = s.open.iter().copied().min();
                let (mut ready, held): (Vec<Row>, _) = std::mem::take(&mut s.queue)
                    .into_iter()
                    .partition(|row| open.is_none_or(|open| row.0 < open));
                s.queue = held;
                if !ready.is_empty() || s.close.is_some() {
                    ready.sort_by_key(|row| row.0);
                    return (ready, s.close, s.dropped);
                }
                s = unpoison(self.shared.1.wait(s));
            }
        }
        fn append(&mut self, (at, body, side): Row, required: bool) -> io::Result<()> {
            let mut row = self.envelope.clone();
            row.extend(fields(body));
            row.insert("t_mono_ns".into(), at.into());
            row.insert("seq".into(), self.seq.into());
            let text = Value::Object(row).to_string() + "\n";
            let companion = if let Some((name, mut line)) = side {
                let (_, log) = self
                    .logs
                    .iter_mut()
                    .find(|(log, _)| *log == name)
                    .ok_or_else(|| io::Error::other("missing_measurement_companion"))?;
                line["row_ref"] = json!([self.component, self.seq]);
                let line = format!("{line}\n");
                check(
                    line.len() <= LINE_MAX,
                    "measurement_companion_line_too_long",
                )?;
                Some((log, line))
            } else {
                None
            };
            if at < self.last || text.len() > LINE_MAX {
                check(!required, "unwritable_required_measurement_row")?;
                // Writing it would break time order or the line bound: it is lost.
                self.lost += 1;
                return Ok(());
            }
            self.rows.write_all(text.as_bytes())?;
            if let Some((log, line)) = companion {
                log.write_all(line.as_bytes())?;
            }
            (self.seq, self.last) = (self.seq + 1, at);
            Ok(())
        }
        /// Writes the last row and, for a run without loss, publishes the clock proof.
        fn close(&mut self, ok: bool, dropped: u64) -> (&'static str, Option<PathBuf>) {
            let (at, lost) = (mono_ns(), dropped + self.lost);
            if self.failed {
                return ("io_error", None);
            }
            let row = if lost > 0 {
                json!({"kind":"counter","name":"metadata.dropped","value":lost})
            } else {
                let status = if ok { "ok" } else { "error" };
                json!({"kind":"run_close","rows":self.seq + 1,"status":status})
            };
            let written = self
                .append((at, row, None), true)
                .and_then(|()| self.rows.sync_data())
                .and_then(|()| self.logs.iter().try_for_each(|(_, log)| log.sync_data()));
            if written.is_err() {
                return ("io_error", None);
            }
            if lost > 0 {
                return ("metadata_loss", None);
            }
            let pending = self.root.join(format!(".clock-{}.pending", self.component));
            let proof = self.root.join(format!("clock-{}.json", self.component));
            let mut clock = Value::Object(self.clock.clone());
            clock["valid_ns"] = json!([self.opened, at]);
            let Ok(mut file) = create(&pending) else {
                return ("io_error", None);
            };
            let rename = || renameat_with(CWD, &pending, CWD, &proof, RenameFlags::NOREPLACE);
            let sealed = (file.write_all(clock.to_string().as_bytes()))
                .and_then(|()| file.sync_all())
                .and_then(|()| Ok(rename()?));
            match sealed {
                Ok(()) => (if ok { "sealed" } else { "producer_error" }, Some(proof)),
                Err(_) if withdraw(&pending) => ("io_error", None),
                Err(_) => ("cleanup_unproved", None),
            }
        }
    }
    impl Drop for Writer {
        /// A writer that stops without an outcome (a panic) leaves its drain disconnected.
        fn drop(&mut self) {
            update(&self.shared, |s| {
                s.outcome.get_or_insert("disconnected");
            });
        }
    }

    /// A closed run's disposition and assignment pin; clones share the disposition.
    #[derive(Clone)]
    pub(super) struct Drain(Arc<Shared>, String);
    impl Drain {
        /// The writer's outcome if it arrives by `end` (at most `DRAIN` away), else
        /// `timeout`, which withdraws a published proof. The first answer sticks.
        pub(super) fn wait(&self, end: Instant) -> &'static str {
            let end = end.min(Instant::now() + DRAIN);
            let mut s = lock(&self.0);
            loop {
                let now = Instant::now();
                if let Some(verdict) = s.verdict {
                    return verdict;
                } else if now >= end {
                    s.verdict = Some("timeout");
                    if let Some(proof) = s.proof.take() {
                        withdraw(&proof);
                    }
                } else if let Some(outcome) = s.outcome {
                    s.verdict = Some(outcome);
                } else {
                    s = unpoison(self.0.1.wait_timeout(s, end - now)).0;
                }
            }
        }
    }

    /// Adds the measurement disposition to a successful reply.
    pub(super) fn attach_completion(
        result: &mut crate::Result<crate::authority::Output>,
        drain: Option<Drain>,
        end: Instant,
    ) {
        if let (Some(drain), Ok((Value::Object(reply), _))) = (drain, result) {
            reply.insert("measurement_close".into(), drain.wait(end).into());
            reply.insert("measurement_assignment_sha256".into(), drain.1.into());
        }
    }

    /// The sha256 of this process's executable, read once.
    pub(super) fn image_digest() -> io::Result<&'static str> {
        static IMAGE: OnceLock<String> = OnceLock::new();
        if let Some(image) = IMAGE.get() {
            return Ok(image);
        }
        let image = digest(&fs::read("/proc/self/exe")?);
        Ok(IMAGE.get_or_init(|| image))
    }

    /// A surface session's sink and the proposals whose terminal it has counted.
    pub(super) struct Session {
        pub(super) sink: Sink,
        counted: HashSet<String>,
    }
    impl Session {
        pub(super) fn new(sink: Sink) -> Self {
            Self {
                sink,
                counted: HashSet::new(),
            }
        }
        /// Rows for the first terminal of an assigned proposal admitted at or after `start`.
        pub(super) fn terminal(&mut self, value: &Value, start: u64) {
            let (id, t) = (value["proposal_id"].as_str(), &value["terminal"]);
            let (Some(id), Some(admitted)) = (id, t["admitted_mono_ns"].as_u64()) else {
                return;
            };
            if admitted < start || !self.sink.ids.contains(id) || !self.counted.insert(id.into()) {
                return;
            }
            let corr = json!({"proposal_id":id});
            let stamp = |at: &str| t.pointer(at).and_then(Value::as_u64);
            for (name, end, from) in STAGES {
                let Some(at) = stamp(end) else {
                    continue;
                };
                let took = if name == "stage.dispatch"
                    && let Some(duration) = t["dispatch_ns"].as_u64()
                {
                    Some(duration)
                } else {
                    let Some(from_ns) = stamp(from) else {
                        continue;
                    };
                    match from.ends_with("_mono_ns") {
                        true => at.checked_sub(from_ns),
                        false => Some(from_ns),
                    }
                };
                if let Some(took) = took {
                    let span = json!({"kind":"span","name":name,"dur_ns":took,"corr":corr});
                    self.sink.push(at, span, None);
                }
            }
            let mut row = gauge("action.terminal", "terminals", 1);
            row["corr"] = corr;
            self.sink.push(mono_ns(), row, None);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::frame::{Frame, digest};
        use std::{
            fs::Permissions,
            os::unix::fs::{DirBuilderExt, PermissionsExt},
            path::PathBuf,
        };

        const SURFACE: &str = "standpoint.surface";
        const VIEWER: &str = "standpoint.viewer";
        // Golden ABI bytes. Live values replace @A argv, @B build, @D assignment,
        // @H frame, @P pid, @L birth, @U boot, @R resolution, @I time namespace,
        // @C component, @E close time and @0.. the row times.
        const SURFACE_ROWS: &[&str] = &[
            r#"{"argv_sha256":"@A","arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","config_sha256":"@D","kind":"run_open","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":0,"t_mono_ns":@0}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","dur_ns":5,"kind":"span","name":"stage.observe","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":1,"t_mono_ns":@1}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","dur_ns":6,"kind":"span","name":"stage.observe","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":2,"t_mono_ns":@2}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","kind":"gauge","name":"frame.released","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":3,"t_mono_ns":@3,"unit":"credits","value":1}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","corr":{"proposal_id":"p"},"dur_ns":2,"kind":"span","name":"stage.journal_sync","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":4,"t_mono_ns":@4}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","corr":{"proposal_id":"p"},"dur_ns":3,"kind":"span","name":"stage.dispatch","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":5,"t_mono_ns":@5}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","corr":{"proposal_id":"p"},"dur_ns":4,"kind":"span","name":"stage.effect_wait","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":6,"t_mono_ns":@6}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","corr":{"proposal_id":"p"},"dur_ns":0,"kind":"span","name":"stage.effect_verify","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":7,"t_mono_ns":@7}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","corr":{"proposal_id":"p"},"kind":"gauge","name":"action.terminal","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":8,"t_mono_ns":@8,"unit":"terminals","value":1}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.surface","kind":"run_close","order":"o","pair_id":"pair","pid":@P,"rows":10,"run_id":"r","schema":"vp.meas.row.v0","seq":9,"status":"ok","t_mono_ns":@9}"#,
        ];
        const OFFERS: &[&str] = &[
            r#"{"control_epoch":3,"epoch":2,"format":"RGB24","generation":1,"height":1,"incarnation":"h","offer_id":"f","offer_ns":@1,"row_ref":["standpoint.surface",1],"sha256":"@H","source_durations_ns":{"capture":1,"hash":3,"normalize":2,"publish":4},"stride":3,"width":1}"#,
        ];
        const RELEASES: &[&str] = &[
            r#"{"event":"release","observed_ns":@3,"offer_id":"f","row_ref":["standpoint.surface",3]}"#,
        ];
        const VIEWER_ROWS: &[&str] = &[
            r#"{"argv_sha256":"@A","arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.viewer","config_sha256":"@D","kind":"run_open","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":0,"t_mono_ns":@0}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.viewer","kind":"gauge","name":"viewer.coalesced","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":1,"t_mono_ns":@1,"unit":"frames","value":1}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.viewer","kind":"gauge","name":"viewer.paint_frame","order":"o","pair_id":"pair","pid":@P,"run_id":"r","schema":"vp.meas.row.v0","seq":2,"t_mono_ns":@2,"unit":"frames","value":1}"#,
            r#"{"arm":"b","block":"blk","build":"@B","clock":"monotonic","component":"standpoint.viewer","kind":"run_close","order":"o","pair_id":"pair","pid":@P,"rows":4,"run_id":"r","schema":"vp.meas.row.v0","seq":3,"status":"ok","t_mono_ns":@3}"#,
        ];
        const FRAMES: &[&str] = &[
            r#"{"control_epoch":3,"epoch":2,"event":"viewer","generation":1,"incarnation":"h","observed_ns":@1,"offer_id":"f","row_ref":["standpoint.viewer",1],"sha256":"@H"}"#,
            r#"{"control_epoch":3,"epoch":2,"event":"viewer","generation":1,"incarnation":"h","observed_ns":@2,"offer_id":"f","row_ref":["standpoint.viewer",2],"sha256":"@H"}"#,
        ];
        const CLOCK: &str = r#"{"birth":@L,"boot":"@U","clock_id":"CLOCK_MONOTONIC","component":"@C","pid":@P,"reset":"cold","resolution_ns":@R,"time_namespace":@I,"valid_ns":[@0,@E]}"#;

        struct Fixture {
            grant: PathBuf,
            root: PathBuf,
            assignment: String,
            vars: Vec<(String, String)>,
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.grant);
            }
        }
        fn private_dir(path: &Path) {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        fn private_file(path: &Path, bytes: &[u8]) {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
        }
        fn frame() -> Frame {
            serde_json::from_value(json!({"session":"s","host":"h","pid":2,"start_time":1,"frame_id":"f",
                "sequence":1,"geometry_epoch":2,"control_epoch":3,"xid":1,"width":1,"height":1,"stride":3,
                "depth":24,"bpp":24,"source":"x11","sha256":digest(&[0; 3]),"capture_ns":1,"normalize_ns":2,
                "hash_ns":3,"publish_ns":4}))
            .unwrap()
        }
        /// A private grant for run `r` whose assignment pins this test process.
        fn fixture(name: &str, extra: Value) -> Fixture {
            let pid = std::process::id();
            let grant = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("sp-events-{pid}-{name}"));
            let _ = fs::remove_dir_all(&grant);
            let root = grant.join("r");
            for dir in [&grant, &root, &root.join(SURFACE), &root.join(VIEWER)] {
                private_dir(dir);
            }
            let argv = digest(&fs::read("/proc/self/cmdline").unwrap());
            let build = image_digest().unwrap();
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
            let boot = boot.trim();
            let birth = crate::x11::start(pid).unwrap();
            let namespace = fs::metadata("/proc/self/ns/time").unwrap().ino();
            let res = rustix::time::clock_getres(rustix::time::ClockId::Monotonic);
            let mut a = json!({"schema":"standpoint.hook-assignment/v1","run_id":"r","planned_run_id":"r",
                "reset":"cold","surface_process":[pid,birth],"surface_argv_sha256":argv,"readers":[],
                "proposal_ids":["p","q"],"registry_sha256":digest(b""),"writers":{SURFACE:build,VIEWER:build},
                "clock_basis":{"clock_id":"CLOCK_MONOTONIC","boot":boot,"time_namespace":namespace}});
            a.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let bytes = serde_json::to_vec(&a).unwrap();
            let assignment = digest(&bytes);
            private_file(&root.join("hook-assignment.json"), &bytes);
            private_file(&root.join("registry.jsonl"), b"");
            private_file(&grant.join("r.sha256"), assignment.as_bytes());
            let binding = json!({"assignment_sha256":assignment,"argv_sha256":argv,"session_sha256":digest(b"s")});
            private_file(&grant.join("r.viewer"), binding.to_string().as_bytes());
            let vars = [
                ("@A", argv),
                ("@B", build.into()),
                ("@D", assignment.clone()),
                ("@H", frame().sha256),
                ("@P", pid.to_string()),
                ("@L", birth.to_string()),
                ("@U", boot.into()),
                ("@R", (res.tv_sec * 1_000_000_000 + res.tv_nsec).to_string()),
                ("@I", namespace.to_string()),
            ];
            Fixture {
                grant,
                root,
                assignment,
                vars: vars.map(|(k, v)| (k.into(), v)).into(),
            }
        }
        fn fill(text: &str, vars: &[(String, String)]) -> String {
            vars.iter().fold(text.into(), |t, (k, v)| t.replace(k, v))
        }
        fn read_rows(fx: &Fixture, component: &str) -> (String, Vec<Value>) {
            let text = fs::read_to_string(fx.root.join(component).join("r.jsonl")).unwrap();
            let rows = text
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            (text, rows)
        }
        /// A row without the envelope that `golden_rows` pins byte for byte.
        fn body(row: &Value) -> Value {
            let mut row = row.clone();
            let envelope = "build clock component pid run_id schema t_mono_ns";
            row.as_object_mut()
                .unwrap()
                .retain(|key, _| !envelope.split(' ').any(|k| k == key));
            row
        }
        /// Relative paths of every file under `dir`; each must be private.
        fn listing(dir: &Path) -> Vec<String> {
            let (mut files, mut dirs) = (vec![], vec![dir.to_path_buf()]);
            while let Some(next) = dirs.pop() {
                for entry in fs::read_dir(next).unwrap() {
                    let path = entry.unwrap().path();
                    let meta = fs::symlink_metadata(&path).unwrap();
                    if meta.is_dir() {
                        dirs.push(path);
                    } else {
                        assert_eq!(meta.mode() & 0o7777, 0o600, "{path:?}");
                        files.push(path.strip_prefix(dir).unwrap().display().to_string());
                    }
                }
            }
            files.sort();
            files
        }
        /// Compares a component's rows, companions and clock proof with the golden
        /// bytes and returns the row times it substituted.
        fn expect(
            fx: &Fixture,
            component: &str,
            rows: &[&str],
            companions: &[(&str, &[&str])],
        ) -> Vec<u64> {
            let (text, parsed) = read_rows(fx, component);
            let t: Vec<u64> = parsed
                .iter()
                .map(|r| r["t_mono_ns"].as_u64().unwrap())
                .collect();
            assert!(t.is_sorted());
            let mut vars = fx.vars.clone();
            vars.extend(
                t.iter()
                    .enumerate()
                    .map(|(i, t)| (format!("@{i}"), t.to_string())),
            );
            vars.push(("@C".into(), component.into()));
            vars.push(("@E".into(), t.last().unwrap().to_string()));
            let lines = |golden: &[&str]| {
                golden
                    .iter()
                    .map(|l| fill(l, &vars) + "\n")
                    .collect::<String>()
            };
            assert_eq!(text, lines(rows));
            for (name, golden) in companions {
                assert_eq!(
                    fs::read_to_string(fx.root.join(name)).unwrap(),
                    lines(golden)
                );
            }
            let proof = fx.root.join(format!("clock-{component}.json"));
            assert_eq!(fs::read_to_string(proof).unwrap(), fill(CLOCK, &vars));
            t
        }

        #[test]
        fn golden_rows() {
            let labels = json!({"pair_id":"pair","arm":"b","order":"o","block":"blk"});
            let fx = fixture(
                "golden",
                json!({"readers":["coordinator.rgb_digest"],"labels":labels}),
            );
            let f = frame();
            let opened = mono_ns();
            let sink = Sink::enroll(&fx.grant, "r", SURFACE, "s", Some("cold")).unwrap();
            let mut s = Session::new(sink);
            let first = mono_ns();
            s.sink
                .observe(first, first - 5, Some(&serde_json::to_value(&f).unwrap()));
            let second = mono_ns();
            s.sink.observe(second, second - 6, None);
            s.sink.release("f");
            let start = s.sink.begin().unwrap();
            let t = mono_ns();
            let terminal = json!({"proposal_id":"p","terminal":{"admitted_mono_ns":t,"journal_sync_ns":2,
                "dispatch_begin_mono_ns":t - 3,"dispatch_end_mono_ns":t,"settle_end_mono_ns":t,
                "effect_wait_ns":4,"effect":{"verified_mono_ns":t}}});
            // A rejoin, a reply without a terminal, a stale and an unassigned
            // terminal add no rows.
            for value in [
                &terminal,
                &terminal,
                &json!({"proposal_id":"q"}),
                &json!({"proposal_id":"q","terminal":{"admitted_mono_ns":start - 1}}),
                &json!({"proposal_id":"x","terminal":terminal["terminal"]}),
            ] {
                s.terminal(value, start);
            }
            s.sink.end(start);
            let mut reply = Ok((json!({}), vec![]));
            let end = Instant::now() + Duration::from_secs(2);
            attach_completion(&mut reply, Some(s.sink.request_close(true)), end);
            assert_eq!(
                reply.unwrap().0,
                json!({"measurement_close":"sealed","measurement_assignment_sha256":fx.assignment})
            );
            let mut viewer = Sink::enroll(&fx.grant, "r", VIEWER, "s", None).unwrap();
            viewer.view("viewer.coalesced", 1, &f);
            viewer.view("viewer.paint_frame", 1, &f);
            assert_eq!(viewer.finish(true), "sealed");
            let closed = mono_ns();

            let streams: &[(&str, &[&str])] = &[
                ("surface-offers.jsonl", OFFERS),
                ("surface-releases.jsonl", RELEASES),
            ];
            let ts = expect(&fx, SURFACE, SURFACE_ROWS, streams);
            assert!(opened <= ts[0] && [ts[1], ts[2]] == [first, second] && ts[3] <= start);
            assert!(ts[4..8] == [t; 4] && t <= ts[8]);
            let tv = expect(&fx, VIEWER, VIEWER_ROWS, &[("viewer-frames.jsonl", FRAMES)]);
            assert!(ts[9] <= tv[0] && tv[3] <= closed);
            assert_eq!(
                listing(&fx.grant),
                [
                    "r.sha256",
                    "r.viewer",
                    "r/clock-standpoint.surface.json",
                    "r/clock-standpoint.viewer.json",
                    "r/hook-assignment.json",
                    "r/registry.jsonl",
                    "r/standpoint.surface/r.jsonl",
                    "r/standpoint.viewer/r.jsonl",
                    "r/surface-offers.jsonl",
                    "r/surface-releases.jsonl",
                    "r/viewer-frames.jsonl",
                ]
            );
        }

        #[test]
        fn enroll_refusals_create_nothing() {
            let other = json!({"writers":{"standpoint.other":image_digest().unwrap()}});
            let cases: [(_, _, _, fn(&Fixture)); 5] = [
                ("pin", SURFACE, json!({}), |fx| {
                    fs::write(fx.grant.join("r.sha256"), digest(b"")).unwrap()
                }),
                (
                    "writer",
                    SURFACE,
                    json!({"writers":{SURFACE:digest(b"")}}),
                    |_| {},
                ),
                ("component", "standpoint.other", other, |fx| {
                    private_dir(&fx.root.join("standpoint.other"))
                }),
                ("mode", SURFACE, json!({}), |fx| {
                    fs::set_permissions(&fx.grant, Permissions::from_mode(0o750)).unwrap()
                }),
                ("nlink", SURFACE, json!({}), |fx| {
                    let assignment = fx.root.join("hook-assignment.json");
                    fs::hard_link(assignment, fx.root.join("link")).unwrap()
                }),
            ];
            for (name, component, extra, mutate) in cases {
                let fx = fixture(name, extra);
                mutate(&fx);
                let files = listing(&fx.grant);
                let refused = Sink::enroll(&fx.grant, "r", component, "s", Some("cold"));
                assert!(refused.is_err(), "{name}");
                assert_eq!(listing(&fx.grant), files, "{name}");
            }
        }

        #[test]
        fn loss_error_seal_and_timeout_outcomes() {
            let enroll =
                |fx: &Fixture| Sink::enroll(&fx.grant, "r", SURFACE, "s", Some("cold")).unwrap();
            let proof = |fx: &Fixture| fx.root.join("clock-standpoint.surface.json");
            let pending = |fx: &Fixture| fx.root.join(".clock-standpoint.surface.pending");
            let until = |done: &dyn Fn() -> bool| {
                let end = Instant::now() + Duration::from_secs(5);
                while !done() {
                    assert!(Instant::now() < end);
                    std::thread::sleep(Duration::from_millis(2));
                }
            };

            // Nine observations held behind an open boundary overflow the eight slots.
            let fx = fixture("loss", json!({}));
            let mut sink = enroll(&fx);
            let start = sink.begin().unwrap();
            for _ in 0..9 {
                sink.observe(mono_ns(), start, None);
            }
            sink.end(start);
            assert_eq!(sink.finish(true), "metadata_loss");
            let (_, rows) = read_rows(&fx, SURFACE);
            assert_eq!(rows.len(), 10);
            assert!(rows[1..9].iter().all(|r| r["name"] == "stage.observe"));
            let dropped = json!({"kind":"counter","name":"metadata.dropped","value":1,"seq":9});
            assert_eq!(body(&rows[9]), dropped);
            assert!(!proof(&fx).exists() && !pending(&fx).exists());

            // Readers off: no offer or release stream; an error close still seals.
            let fx = fixture("error", json!({}));
            let mut sink = enroll(&fx);
            let at = mono_ns();
            sink.observe(at, at - 1, Some(&serde_json::to_value(frame()).unwrap()));
            sink.release("f");
            assert_eq!(sink.finish(false), "producer_error");
            let rows: Vec<Value> = read_rows(&fx, SURFACE).1.iter().map(body).collect();
            assert_eq!(
                rows[1..],
                [
                    json!({"kind":"span","name":"stage.observe","dur_ns":1,"seq":1}),
                    json!({"kind":"run_close","rows":3,"status":"error","seq":2}),
                ]
            );
            assert_eq!(
                listing(&fx.grant),
                [
                    "r.sha256",
                    "r.viewer",
                    "r/clock-standpoint.surface.json",
                    "r/hook-assignment.json",
                    "r/registry.jsonl",
                    "r/standpoint.surface/r.jsonl",
                ]
            );

            // An occupied proof name fails the seal and withdraws the pending proof.
            let fx = fixture("seal", json!({}));
            private_file(&proof(&fx), b"{}");
            assert_eq!(enroll(&fx).finish(true), "io_error");
            assert_eq!(fs::read(proof(&fx)).unwrap(), b"{}");
            assert!(!pending(&fx).exists());

            // An expired first wait is sticky and the published proof is withdrawn.
            let fx = fixture("timeout", json!({}));
            let drain = enroll(&fx).request_close(true);
            until(&|| proof(&fx).exists());
            assert_eq!(drain.wait(Instant::now()), "timeout");
            let later = Instant::now() + Duration::from_secs(2);
            assert_eq!(drain.clone().wait(later), "timeout");
            until(&|| !proof(&fx).exists());
        }

        fn test_writer(fx: &Fixture) -> Writer {
            Writer {
                shared: Arc::default(),
                rows: create(&fx.root.join(SURFACE).join("r.jsonl")).unwrap(),
                logs: Vec::new(),
                envelope: Map::new(),
                clock: Map::new(),
                root: fx.root.clone(),
                component: SURFACE,
                opened: 0,
                seq: 0,
                last: 0,
                lost: 0,
                failed: false,
            }
        }

        fn assert_no_surface_proof(fx: &Fixture) {
            assert!(!fx.root.join(".clock-standpoint.surface.pending").exists());
            assert!(!fx.root.join("clock-standpoint.surface.json").exists());
        }

        #[test]
        fn terminal_dispatch_duration_precedes_timestamp_fallback() {
            let cases = [
                (
                    "direct",
                    json!({"dispatch_ns":9,"dispatch_end_mono_ns":25}),
                    Some(9),
                ),
                (
                    "both",
                    json!({"dispatch_ns":9,"dispatch_begin_mono_ns":13,"dispatch_end_mono_ns":25}),
                    Some(9),
                ),
                (
                    "fallback",
                    json!({"dispatch_begin_mono_ns":13,"dispatch_end_mono_ns":25}),
                    Some(12),
                ),
                (
                    "bool",
                    json!({"dispatch_ns":true,"dispatch_begin_mono_ns":13,"dispatch_end_mono_ns":25}),
                    Some(12),
                ),
                (
                    "backwards",
                    json!({"dispatch_begin_mono_ns":26,"dispatch_end_mono_ns":25}),
                    None,
                ),
                (
                    "missing end",
                    json!({"dispatch_ns":9,"dispatch_begin_mono_ns":13}),
                    None,
                ),
            ];
            for (case, mut terminal, duration) in cases {
                let mut session = Session::new(Sink {
                    shared: Arc::default(),
                    pin: String::new(),
                    ids: HashSet::from(["p".into()]),
                    readers: false,
                });
                terminal["admitted_mono_ns"] = json!(10);
                let value = json!({"proposal_id":"p","terminal":terminal});
                session.terminal(&value, 10);
                session.terminal(&value, 10);

                let state = lock(&session.sink.shared);
                let mut rows = state.queue.iter();
                if let Some(duration) = duration {
                    let span = json!({"kind":"span","name":"stage.dispatch","dur_ns":duration,
                        "corr":{"proposal_id":"p"}});
                    assert_eq!(rows.next(), Some(&(25, span, None)), "{case}");
                }
                let (_, terminal, side) = rows.next().expect(case);
                assert_eq!(
                    terminal,
                    &json!({"kind":"gauge","name":"action.terminal","unit":"terminals",
                    "value":1,"corr":{"proposal_id":"p"}}),
                    "{case}"
                );
                assert!(side.is_none() && rows.next().is_none(), "{case}");
            }
        }

        #[test]
        fn open_boundaries_are_bounded_and_keep_equal_stamps() {
            let fx = fixture("boundary", json!({}));
            let writer = test_writer(&fx);
            let mut sink = Sink {
                shared: writer.shared.clone(),
                pin: fx.assignment.clone(),
                ids: HashSet::new(),
                readers: false,
            };
            for _ in 0..SLOTS {
                assert!(sink.begin().is_some());
            }
            assert_eq!(sink.begin(), None);
            update(&sink.shared, |s| {
                assert_eq!((s.open.len(), s.dropped), (SLOTS, 1));
                s.open = vec![10, 10];
                s.queue = vec![
                    (12, json!("later"), None),
                    (10, json!("first equal"), None),
                    (9, json!("older"), None),
                    (10, json!("second equal"), None),
                ];
            });

            sink.end(10);
            assert_eq!(writer.take(), (vec![(9, json!("older"), None)], None, 1));
            sink.end(10);
            assert!(lock(&sink.shared).open.is_empty());
            assert_eq!(
                writer.take(),
                (
                    vec![
                        (10, json!("first equal"), None),
                        (10, json!("second equal"), None),
                        (12, json!("later"), None),
                    ],
                    None,
                    1
                )
            );
        }

        #[test]
        fn close_counts_abandoned_boundaries_once() {
            for (case, explicit) in [("abandoned-close", true), ("abandoned-drop", false)] {
                let fx = fixture(case, json!({}));
                let mut sink = Sink::enroll(&fx.grant, "r", SURFACE, "s", Some("cold")).unwrap();
                let start = mono_ns();
                update(&sink.shared, |s| s.open.extend([start, start, start + 1]));
                sink.end(start + 1);
                let (drain, lost, seq) = if explicit {
                    for _ in 0..=SLOTS {
                        sink.observe(mono_ns(), start, None);
                    }
                    (sink.request_close(true), 3, SLOTS + 1)
                } else {
                    let drain = Drain(sink.shared.clone(), sink.pin.clone());
                    drop(sink);
                    (drain, 2, 1)
                };
                assert_eq!(
                    drain.wait(Instant::now() + DRAIN),
                    "metadata_loss",
                    "{case}"
                );
                assert!(lock(&drain.0).open.is_empty(), "{case}");
                let (_, rows) = read_rows(&fx, SURFACE);
                assert_eq!(rows.len(), seq + 1, "{case}");
                assert_eq!(
                    body(&rows[seq]),
                    json!({"kind":"counter","name":"metadata.dropped","value":lost,"seq":seq}),
                    "{case}"
                );
                assert_no_surface_proof(&fx);
            }
        }

        #[test]
        fn required_rows_fail_when_unwritable() {
            let fx = fixture("required-rows", json!({}));
            let mut writer = test_writer(&fx);
            writer.last = 20;
            for mut row in [
                json!({"kind":"run_open","argv_sha256":digest(b"argv"),"config_sha256":fx.assignment}),
                json!({"kind":"run_close","rows":1,"status":"ok"}),
                json!({"kind":"counter","name":"metadata.dropped","value":1}),
            ] {
                assert!(
                    writer.append((19, row.clone(), None), true).is_err(),
                    "{}",
                    row["kind"]
                );
                row["oversized"] = json!("x".repeat(LINE_MAX));
                assert!(writer.append((20, row, None), true).is_err());
            }
            assert_eq!((writer.seq, writer.last, writer.lost), (0, 20, 0));
            assert!(read_rows(&fx, SURFACE).1.is_empty());

            writer.last = u64::MAX;
            for dropped in [0, 1] {
                assert_eq!(writer.close(true, dropped), ("io_error", None));
                assert_no_surface_proof(&fx);
            }
            assert_eq!((writer.seq, writer.last, writer.lost), (0, u64::MAX, 0));
            assert!(read_rows(&fx, SURFACE).1.is_empty());

            writer.last = 20;
            writer
                .append((19, json!({"kind":"span"}), None), false)
                .unwrap();
            assert_eq!((writer.seq, writer.lost), (0, 1));
            assert_eq!(writer.close(true, 0), ("metadata_loss", None));
            let (_, rows) = read_rows(&fx, SURFACE);
            assert_eq!(
                rows.iter().map(body).collect::<Vec<_>>(),
                [json!({"kind":"counter","name":"metadata.dropped","value":1,"seq":0})]
            );
            assert_no_surface_proof(&fx);
        }

        #[test]
        fn companion_preflight_checks_stream_and_encoded_bytes() {
            let fx = fixture("companion-limits", json!({}));
            let mut writer = test_writer(&fx);
            let path = fx.root.join(OFFER_LOG);
            writer.logs.push((OFFER_LOG, create(&path).unwrap()));
            let row = |stream, payload: &str| {
                (
                    10,
                    json!({"kind":"span","name":"stage.observe"}),
                    Some((stream, json!({"payload":payload}))),
                )
            };
            let empty = json!({"payload":"","row_ref":[SURFACE,0]});
            let room = LINE_MAX - empty.to_string().len() - 1;
            let mut payload = "\"".repeat(room / 2);
            if !room.is_multiple_of(2) {
                payload.push('x');
            }
            let oversized = format!("{payload}x");
            assert!(writer.append(row(RELEASE_LOG, ""), false).is_err());
            assert!(writer.append(row(OFFER_LOG, &oversized), false).is_err());
            assert_eq!((writer.seq, writer.last), (0, 0));
            assert!(read_rows(&fx, SURFACE).1.is_empty());
            assert_eq!(fs::metadata(&path).unwrap().len(), 0);

            writer.append(row(OFFER_LOG, &payload), false).unwrap();
            let line = fs::read(&path).unwrap();
            assert_eq!(line.len(), LINE_MAX);
            assert_eq!(line.last(), Some(&b'\n'));
            assert_eq!(
                serde_json::from_slice::<Value>(&line).unwrap(),
                json!({"payload":payload,"row_ref":[SURFACE,0]})
            );
            assert_eq!(read_rows(&fx, SURFACE).1[0]["seq"], 0);

            let shared = writer.shared.clone();
            update(&shared, |s| {
                s.queue.push(row(OFFER_LOG, &oversized));
                s.close = Some(true);
            });
            writer.run();
            assert_eq!(lock(&shared).outcome, Some("io_error"));
            assert_eq!(read_rows(&fx, SURFACE).1.len(), 1);
            assert_no_surface_proof(&fx);
        }

        #[test]
        fn metadata_loss_requires_all_streams_synced() {
            use std::{os::fd::OwnedFd, os::unix::net::UnixStream};

            for (case, bad_stream) in [
                ("loss-synced", None),
                ("loss-rows-sync-fails", Some("rows")),
                ("loss-companion-sync-fails", Some(RELEASE_LOG)),
            ] {
                let fx = fixture(case, json!({}));
                let mut writer = test_writer(&fx);
                for name in [OFFER_LOG, RELEASE_LOG] {
                    writer
                        .logs
                        .push((name, create(&fx.root.join(name)).unwrap()));
                }
                let peer = bad_stream.map(|name| {
                    let (stream, peer) = UnixStream::pair().unwrap();
                    let mut socket = File::from(OwnedFd::from(stream));
                    socket.write_all(b"writable").unwrap();
                    assert!(socket.sync_data().is_err());
                    if name == "rows" {
                        writer.rows = socket;
                    } else {
                        writer.logs[1].1 = socket;
                    }
                    peer
                });
                let expected = if bad_stream.is_some() {
                    "io_error"
                } else {
                    "metadata_loss"
                };
                assert_eq!(writer.close(true, 1), (expected, None), "{case}");
                drop(peer);
                if bad_stream != Some("rows") {
                    let (_, rows) = read_rows(&fx, SURFACE);
                    assert_eq!(
                        rows.iter().map(body).collect::<Vec<_>>(),
                        [json!({"kind":"counter","name":"metadata.dropped","value":1,"seq":0})],
                        "{case}"
                    );
                }
                assert_no_surface_proof(&fx);
            }
        }

        #[test]
        fn viewer_binding_accepts_extras_and_requires_all_pins() {
            let fx = fixture("viewer-binding", json!({}));
            let path = fx.grant.join("r.viewer");
            let mut binding: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            binding["metadata"] = json!({"label":"viewer"});
            let files = listing(&fx.grant);
            for name in ["assignment_sha256", "argv_sha256", "session_sha256"] {
                for change in [None, Some(json!(digest(b"different"))), Some(json!(false))] {
                    let mut invalid = binding.clone();
                    if let Some(change) = change {
                        invalid[name] = change;
                    } else {
                        invalid.as_object_mut().unwrap().remove(name);
                    }
                    private_file(&path, invalid.to_string().as_bytes());
                    let error = Sink::enroll(&fx.grant, "r", VIEWER, "s", None)
                        .err()
                        .expect(name);
                    assert_eq!(error.to_string(), "viewer_binding", "{name}");
                    assert_eq!(listing(&fx.grant), files, "{name}");
                }
            }

            private_file(&path, binding.to_string().as_bytes());
            let sink = Sink::enroll(&fx.grant, "r", VIEWER, "s", None).unwrap();
            assert_eq!(sink.finish(true), "sealed");
            assert!(fx.root.join("clock-standpoint.viewer.json").is_file());
        }
    }
}
