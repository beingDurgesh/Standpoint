use crate::{
    Fault, Result,
    action::{Hold, PointerAction},
    frame, require,
    run_reactor::{AppLiveness, HoverQualifier, Stamp, StepWindow},
};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::{
    io::Errno,
    net::sockopt::socket_peercred,
    process::{Pid, PidfdFlags, Signal, getuid, kill_process_group, pidfd_open, pidfd_send_signal},
};
use serde::Serialize;
use std::{
    fs,
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use std::{
    io,
    os::fd::{AsFd, OwnedFd},
};
use x11rb::{
    connection::{Connection, RequestConnection, SequenceNumber},
    cookie::{Cookie, VoidCookie},
    errors::{ConnectionError, ReplyError},
    protocol::{Event, res, xinput, xproto::*, xtest},
    rust_connection::{DefaultStream, RustConnection},
};
use x11rb::{
    rust_connection::{PollMode, Stream},
    utils::RawFdContainer,
    wrapper::ConnectionExt as _,
};
pub type X = RustConnection<TimedStream>;
pub struct TimedStream(DefaultStream, AtomicBool);
thread_local! { static END:std::cell::Cell<Option<Instant>>=const{std::cell::Cell::new(None)}; }
// All X work for one operation executes on its receiving thread.
pub fn deadline(end: Instant) {
    END.set(Some(end));
}
impl TimedStream {
    fn remaining(&self) -> io::Result<std::time::Duration> {
        END.get()
            .and_then(|end| end.checked_duration_since(Instant::now()))
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}
impl Stream for TimedStream {
    fn poll(&self, mode: PollMode) -> io::Result<()> {
        let mut flags = PollFlags::empty();
        if mode.readable() {
            flags |= PollFlags::IN;
        }
        if mode.writable() {
            flags |= PollFlags::OUT;
        }
        let mut fds = [PollFd::from_borrowed_fd(self.0.as_fd(), flags)];
        loop {
            match poll(
                &mut fds,
                Some(&self.remaining()?.try_into().map_err(io::Error::other)?),
            ) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => return Ok(()),
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    fn read(&self, buf: &mut [u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
        self.remaining()?;
        self.0.read(buf, fds)
    }
    fn write(&self, buf: &[u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
        self.remaining()?;
        self.0.write(buf, fds)
    }
    fn write_vectored(
        &self,
        buf: &[io::IoSlice<'_>],
        fds: &mut Vec<RawFdContainer>,
    ) -> io::Result<usize> {
        self.remaining()?;
        self.0.write_vectored(buf, fds)
    }
}
impl From<x11rb::errors::ConnectionError> for Fault {
    fn from(e: x11rb::errors::ConnectionError) -> Self {
        Self::runtime(e)
    }
}
impl From<x11rb::errors::ReplyError> for Fault {
    fn from(e: x11rb::errors::ReplyError) -> Self {
        Self::runtime(e)
    }
}

pub fn display_number(display: &str) -> Result<u16> {
    let n = local_display(display)?;
    require(n >= 121, "invalid_display")?;
    Ok(n)
}
pub(crate) fn local_display(display: &str) -> Result<u16> {
    let n = display
        .strip_prefix(':')
        .and_then(|n| n.parse::<u16>().ok())
        .ok_or_else(|| Fault::refuse("invalid_display"))?;
    require(display == format!(":{n}"), "invalid_display")?;
    Ok(n)
}
pub fn xsocket(n: u16) -> PathBuf {
    format!("/tmp/.X11-unix/X{n}").into()
}
fn proc_error(e: io::Error) -> Fault {
    if e.kind() == io::ErrorKind::NotFound
        || e.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error())
    {
        Fault::refuse("stale_process")
    } else {
        Fault::runtime(e)
    }
}
pub(crate) fn target_error(id: u32, e: x11rb::errors::ReplyError) -> Fault {
    use x11rb::{errors::ReplyError, protocol::ErrorKind};
    match e {
        ReplyError::X11Error(ref err)
            if err.bad_value == id
                && matches!(err.error_kind, ErrorKind::Window | ErrorKind::Drawable) =>
        {
            Fault::refuse("stale_target")
        }
        other => other.into(),
    }
}
pub(crate) fn xres_error_with(
    id: u32,
    e: x11rb::errors::ReplyError,
    vanished: impl FnOnce() -> Result<bool>,
) -> Fault {
    use x11rb::{errors::ReplyError, protocol::ErrorKind};
    match &e {
        ReplyError::X11Error(err)
            if err.bad_value == id
                && matches!(
                    err.error_kind,
                    ErrorKind::Window | ErrorKind::Drawable | ErrorKind::Value
                ) =>
        {
            Fault::refuse("stale_target")
        }
        ReplyError::X11Error(err) if err.error_kind == ErrorKind::Value && err.bad_value == 0 => {
            match vanished() {
                Ok(true) => Fault::refuse("stale_target"),
                Ok(false) => e.into(),
                Err(err) => err,
            }
        }
        _ => e.into(),
    }
}
fn xres_vanished(x: &X, id: u32) -> Result<bool> {
    Ok(sibling_reply(id, x.get_window_attributes(id)?.reply())?.is_none())
}
pub(crate) fn xres_reply<T>(
    x: &X,
    id: u32,
    reply: std::result::Result<T, x11rb::errors::ReplyError>,
) -> Result<T> {
    reply.map_err(|e| xres_error_with(id, e, || xres_vanished(x, id)))
}
pub(crate) fn xres_sibling_reply<T>(
    x: &X,
    id: u32,
    reply: std::result::Result<T, x11rb::errors::ReplyError>,
) -> Result<Option<T>> {
    match xres_reply(x, id, reply) {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.code == "stale_target" => Ok(None),
        Err(e) => Err(e),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageProbe {
    NotViewable,
    StaleGeometry,
    Unchanged,
}
pub(crate) fn image_error_with(
    id: u32,
    e: x11rb::errors::ReplyError,
    probe: impl FnOnce() -> Result<ImageProbe>,
) -> Fault {
    use x11rb::{errors::ReplyError, protocol::ErrorKind};
    match &e {
        ReplyError::X11Error(err)
            if err.bad_value == id
                && matches!(err.error_kind, ErrorKind::Window | ErrorKind::Drawable) =>
        {
            Fault::refuse("stale_target")
        }
        ReplyError::X11Error(err)
            if err.error_kind == ErrorKind::Match
                && (err.bad_value == 0 || err.bad_value == id) =>
        {
            match probe() {
                Ok(ImageProbe::NotViewable | ImageProbe::Unchanged) => {
                    Fault::refuse("window_not_viewable")
                }
                Ok(ImageProbe::StaleGeometry) => Fault::refuse("stale_geometry"),
                Err(err) => err,
            }
        }
        _ => e.into(),
    }
}
fn probe_image_match(x: &X, w: &Witness) -> Result<ImageProbe> {
    let a = x
        .get_window_attributes(w.xid)?
        .reply()
        .map_err(|e| target_error(w.xid, e))?;
    if a.map_state != MapState::VIEWABLE || a.class != WindowClass::INPUT_OUTPUT {
        return Ok(ImageProbe::NotViewable);
    }
    let g = x
        .get_geometry(w.xid)?
        .reply()
        .map_err(|e| target_error(w.xid, e))?;
    if (g.width, g.height, g.depth) != (w.width, w.height, w.depth) {
        return Ok(ImageProbe::StaleGeometry);
    }
    let pos = x
        .translate_coordinates(w.xid, root(x), 0, 0)?
        .reply()
        .map_err(|e| target_error(w.xid, e))?;
    let screen = &x.setup().roots[0];
    let (left, top) = (i32::from(pos.dst_x), i32::from(pos.dst_y));
    let right = left + i32::from(w.width);
    let bottom = top + i32::from(w.height);
    if (pos.dst_x, pos.dst_y) != (w.x, w.y)
        || left < 0
        || top < 0
        || right > i32::from(screen.width_in_pixels)
        || bottom > i32::from(screen.height_in_pixels)
    {
        return Ok(ImageProbe::StaleGeometry);
    }
    Ok(ImageProbe::Unchanged)
}
pub fn start(pid: u32) -> Result<u64> {
    process_lineage(pid).map(|(_, start)| start)
}

fn process_lineage(pid: u32) -> Result<(u32, u64)> {
    require(pid > 1, "stale_process")?;
    let path = format!("/proc/{pid}");
    require(
        fs::metadata(&path).map_err(proc_error)?.uid() == getuid().as_raw(),
        "target_mismatch",
    )?;
    fs::read_to_string(format!("{path}/stat"))
        .map_err(proc_error)?
        .rsplit_once(')')
        .and_then(|(_, s)| {
            let mut fields = s.split_whitespace();
            let parent = fields.nth(1)?.parse().ok()?;
            let start = fields.nth(17)?.parse().ok()?;
            Some((parent, start))
        })
        .ok_or_else(|| Fault::refuse("stale_process"))
}

pub(crate) fn descends_from(mut pid: u32, root: (u32, u64)) -> bool {
    let mut youngest = u64::MAX;
    for _ in 0..128 {
        let Ok((parent, start)) = process_lineage(pid) else {
            return false;
        };
        if start > youngest || start < root.1 {
            return false;
        }
        if pid == root.0 {
            return start == root.1;
        }
        youngest = start;
        pid = parent;
    }
    false
}

const AUTH: &[u8] = b"MIT-MAGIC-COOKIE-1";
pub fn write_auth(path: &Path, n: u16, cookie: &[u8]) -> Result<()> {
    use rustix::fs as fd;
    use std::io::Write;

    let name = path
        .file_name()
        .ok_or_else(|| Fault::refuse("invalid_authority"))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = fd::openat2(
        fd::CWD,
        parent,
        fd::OFlags::PATH | fd::OFlags::DIRECTORY | fd::OFlags::CLOEXEC,
        fd::Mode::empty(),
        fd::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|e| match e {
        rustix::io::Errno::LOOP => Fault::refuse("invalid_authority"),
        _ => e.into(),
    })?;
    match fd::statat(&dir, name, fd::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(old) => require(
            fd::FileType::from_raw_mode(old.st_mode) == fd::FileType::RegularFile
                && old.st_uid == getuid().as_raw()
                && old.st_nlink == 1,
            "invalid_authority",
        )?,
        Err(rustix::io::Errno::NOENT) => (),
        Err(e) => return Err(e.into()),
    }

    let mut b = vec![255, 255];
    for f in [&[][..], n.to_string().as_bytes(), AUTH, cookie] {
        b.extend((f.len() as u16).to_be_bytes());
        b.extend(f);
    }
    let temporary = format!(".xauthority-{}", crate::token()?);
    let private = fd::Mode::RUSR | fd::Mode::WUSR;
    let mut file = fs::File::from(fd::openat(
        &dir,
        &temporary,
        fd::OFlags::WRONLY | fd::OFlags::CREATE | fd::OFlags::EXCL | fd::OFlags::CLOEXEC,
        private,
    )?);
    // Replace the directory entry atomically and never write through an existing inode.
    let result = (|| {
        fd::fchmod(&file, private)?;
        file.write_all(&b)?;
        fd::renameat(&dir, &temporary, &dir, name)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fd::unlinkat(&dir, &temporary, fd::AtFlags::empty());
    }
    result
}
pub fn cookie(path: &Path, n: u16) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::NONBLOCK.bits() as i32,
        )
        .open(path)?;
    let meta = f.metadata()?;
    require(
        meta.is_file()
            && meta.uid() == getuid().as_raw()
            && meta.mode() & 0o077 == 0
            && meta.len() <= 65536,
        "invalid_authority",
    )?;
    let mut bytes = Vec::new();
    f.take(65537).read_to_end(&mut bytes)?;
    require(bytes.len() <= 65536, "invalid_authority")?;
    let mut s = &bytes[..];
    fn take<'a>(s: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        let (p, q) = s
            .split_at_checked(n)
            .ok_or_else(|| Fault::refuse("invalid_authority"))?;
        *s = q;
        Ok(p)
    }
    while !s.is_empty() {
        let family = take(&mut s, 2)?;
        let mut fields = Vec::new();
        for _ in 0..4 {
            let size = u16::from_be_bytes(take(&mut s, 2)?.try_into().unwrap());
            fields.push(take(&mut s, size.into())?);
        }
        if (family == [1, 0] || family == [255, 255])
            && fields[1] == n.to_string().as_bytes()
            && fields[2] == AUTH
            && fields[3].len() == 16
        {
            return Ok(fields[3].into());
        }
    }
    Err(Fault::refuse("invalid_authority"))
}
pub fn connect(n: u16, auth: &[u8], server: Option<u32>) -> Result<X> {
    let stream = crate::ipc::connect_local(&xsocket(n))?;
    let cred = socket_peercred(&stream).map_err(Fault::runtime)?;
    require(
        cred.uid == getuid() && server.is_none_or(|pid| cred.pid.as_raw_pid() as u32 == pid),
        "display_peer_mismatch",
    )?;
    if server.is_none() {
        let exe = fs::read_link(format!("/proc/{}/exe", cred.pid.as_raw_pid()))?;
        require(
            ["/usr/bin/Xvfb", "/usr/bin/Xwayland", "/usr/lib/xorg/Xorg"]
                .iter()
                .any(|p| Path::new(p) == exe),
            "display_peer_mismatch",
        )?;
    }
    let (stream, _) = DefaultStream::from_unix_stream(stream)?;
    let stream = TimedStream(stream, AtomicBool::new(false));
    let x = X::connect_to_stream_with_auth_info(stream, 0, AUTH.into(), auth.into())
        .map_err(Fault::runtime)?;
    let version = res::query_version(&x, 1, 2)?.reply()?;
    require(
        (version.server_major, version.server_minor) >= (1, 2),
        "xres_unavailable",
    )?;
    Ok(x)
}
pub fn root(x: &X) -> u32 {
    x.setup().roots[0].root
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Witness {
    pub xid: u32,
    pub pid: u32,
    pub start_time: u64,
    pub executable: PathBuf,
    pub class: String,
    pub parent: u32,
    pub x: i16,
    pub y: i16,
    pub width: u16,
    pub height: u16,
    pub depth: u8,
    pub visual: u32,
}
/// The local client PID XRes reports for the window's owner, if any.
pub(crate) fn client_pid(x: &X, id: u32) -> Result<Option<u32>> {
    Ok(client_pids(x, id)?.next())
}
/// An XRes client spec of zero reports all local client PIDs.
pub(crate) fn client_pids(x: &X, id: u32) -> Result<impl Iterator<Item = u32>> {
    let clients = xres_reply(
        x,
        id,
        res::query_client_ids(
            x,
            &[res::ClientIdSpec {
                client: id,
                mask: res::ClientIdMask::LOCAL_CLIENT_PID,
            }],
        )?
        .reply(),
    )?;
    if id != 0 && clients.ids.is_empty() {
        x.get_window_attributes(id)?
            .reply()
            .map_err(|e| target_error(id, e))?;
    }
    Ok(clients
        .ids
        .into_iter()
        .filter(|c| c.spec.mask == res::ClientIdMask::LOCAL_CLIENT_PID && c.value.len() == 1)
        .map(|c| c.value[0]))
}
pub fn witness(x: &X, id: u32, pid: u32, since: u64) -> Result<Witness> {
    witness_with(x, id, pid, since, true)
}
pub(crate) fn process_identity(pid: u32) -> Result<(u64, PathBuf)> {
    let since = start(pid)?;
    let exe = fs::read_link(format!("/proc/{pid}/exe")).map_err(proc_error)?;
    require(start(pid)? == since, "stale_process")?;
    Ok((since, exe))
}
/// Witness a window; only an owned program window may omit WM_CLASS.
pub(crate) fn witness_with(x: &X, id: u32, pid: u32, since: u64, class: bool) -> Result<Witness> {
    let identity = process_identity(pid)?;
    require(id != root(x) && identity.0 == since, "stale_process")?;
    let exe = identity.1;
    let w = drawable(x, id, (pid, since, exe), class, false)?;
    require(start(pid)? == since, "stale_process")?;
    Ok(w)
}
pub(crate) fn live(x: &X, w: &Witness, program: bool) -> Result<()> {
    let owner = (w.pid, w.start_time, w.executable.clone());
    require(
        drawable(x, w.xid, owner, !w.class.is_empty(), program)? == *w,
        "stale_geometry",
    )
}
pub(crate) fn drawable(
    x: &X,
    id: u32,
    owner: (u32, u64, PathBuf),
    class: bool,
    program: bool,
) -> Result<Witness> {
    window_witness(x, id, owner, class, program, true)
}
/// Witness a Program root child that may still be unmapped. It proves identity
/// only. Capture and input require `drawable`.
pub(crate) fn structural(x: &X, id: u32, owner: (u32, u64, PathBuf)) -> Result<Witness> {
    window_witness(x, id, owner, false, true, false)
}
fn window_witness(
    x: &X,
    id: u32,
    (pid, since, executable): (u32, u64, PathBuf),
    class: bool,
    program: bool,
    mapped: bool,
) -> Result<Witness> {
    let a = x
        .get_window_attributes(id)?
        .reply()
        .map_err(|e| target_error(id, e))?;
    require(
        (!mapped || a.map_state == MapState::VIEWABLE)
            && a.class == WindowClass::INPUT_OUTPUT
            && (!program || !a.override_redirect),
        "window_not_viewable",
    )?;
    require(client_pid(x, id)? == Some(pid), "target_mismatch")?;
    let name = x
        .get_property(false, id, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 256)?
        .reply()
        .map_err(|e| target_error(id, e))?
        .value;
    require(!class || !name.is_empty(), "target_mismatch")?;
    let class = name;
    let g = x
        .get_geometry(id)?
        .reply()
        .map_err(|e| target_error(id, e))?;
    let pos = x
        .translate_coordinates(id, root(x), 0, 0)?
        .reply()
        .map_err(|e| target_error(id, e))?;
    let parent = parent(x, id)?;
    require(!program || parent == root(x), "target_mismatch")?;
    Ok(Witness {
        xid: id,
        pid,
        start_time: since,
        executable,
        class: String::from_utf8_lossy(&class).into_owned(),
        parent,
        x: pos.dst_x,
        y: pos.dst_y,
        width: g.width,
        height: g.height,
        depth: g.depth,
        visual: a.visual,
    })
}
pub fn focus(x: &X, id: u32) -> Result<u32> {
    let focus = x.get_input_focus()?.reply()?.focus;
    let mut f = focus;
    for _ in 0..32 {
        if f == id {
            return Ok(focus);
        }
        if f <= 1 || f == root(x) {
            break;
        }
        f = parent(x, f)?;
    }
    Err(Fault::refuse("focus_mismatch"))
}
/// The concrete WM_TRANSIENT_FOR parent, if any.
pub(crate) fn transient(x: &X, id: u32) -> Result<Option<u32>> {
    let (parent_atom, window) = (AtomEnum::WM_TRANSIENT_FOR, AtomEnum::WINDOW);
    let property = x.get_property(false, id, parent_atom, window, 0, 1)?;
    let v = property.reply().map_err(|e| target_error(id, e))?;
    if v.type_ == 0 {
        return Ok(None);
    }
    let parent = v
        .value32()
        .and_then(|mut ids| ids.next())
        .filter(|&id| id != 0);
    let valid = v.type_ == u32::from(window) && v.value_len == 1 && v.bytes_after == 0;
    require(valid && parent.is_some(), "invalid_transient")?;
    // SDL can mark a normal root child transient for the window group.
    // The root sentinel is never a concrete dialog parent or proof of ownership.
    if parent == Some(root(x)) && window_type_normal(x, id)? == Some(true) && top(x, id)? == id {
        return Ok(None);
    }
    Ok(parent)
}
fn window_type_normal(x: &X, id: u32) -> Result<Option<bool>> {
    window_type(x, id, b"_NET_WM_WINDOW_TYPE_NORMAL")
}
/// Whether a typed window declares `name`, or None if it is untyped.
fn window_type(x: &X, id: u32, name: &[u8]) -> Result<Option<bool>> {
    let kind = x.intern_atom(true, b"_NET_WM_WINDOW_TYPE")?.reply()?.atom;
    if kind == 0 {
        return Ok(None);
    }
    let named = x.intern_atom(false, name)?.reply()?.atom;
    let v = x
        .get_property(false, id, kind, AtomEnum::ATOM, 0, 16)?
        .reply()
        .map_err(|e| target_error(id, e))?;
    if v.type_ == 0 {
        return Ok(None);
    }
    Ok(Some(
        v.type_ == u32::from(AtomEnum::ATOM)
            && v.bytes_after == 0
            && v.value32()
                .is_some_and(|mut kinds| kinds.any(|k| k == named)),
    ))
}

/// A primary top-level has no concrete transient parent and is untyped or typed normal.
pub(crate) fn primary(x: &X, id: u32) -> Result<bool> {
    Ok(transient(x, id)?.is_none() && window_type_normal(x, id)?.unwrap_or(true))
}
/// Whether a live window is mapped along with its ancestors.
pub(crate) fn viewable(x: &X, id: u32) -> Result<bool> {
    let attributes = sibling_reply(id, x.get_window_attributes(id)?.reply())?;
    Ok(attributes.is_some_and(|a| a.map_state == MapState::VIEWABLE))
}
/// A window typed as a dialog. An untyped window is never one.
pub(crate) fn dialog(x: &X, id: u32) -> Result<bool> {
    Ok(window_type(x, id, b"_NET_WM_WINDOW_TYPE_DIALOG")? == Some(true))
}
/// Follow a typed dialog's concrete WM_TRANSIENT_FOR links to the primary behind it, which
/// may be unmapped. `link` proves that a window belongs to the program. The path starts at
/// the dialog and ends at its primary. A dialog without a parent is its own startup anchor.
pub(crate) fn startup_chain(
    x: &X,
    mut id: u32,
    mut link: impl FnMut(u32) -> Result<Option<Witness>>,
) -> Result<Vec<Witness>> {
    let mut path: Vec<Witness> = vec![];
    loop {
        let window = link(id)?.ok_or_else(|| Fault::refuse("foreign_transient"))?;
        path.push(window);
        let Some(parent) = transient(x, id)? else {
            let root = if path.len() == 1 {
                dialog(x, id)?
            } else {
                primary(x, id)?
            };
            require(root, "foreign_transient")?;
            return Ok(path);
        };
        require(
            dialog(x, id)?
                && path.len() < 8
                && parent != root(x)
                && path.iter().all(|window| window.xid != parent),
            "foreign_transient",
        )?;
        id = parent;
    }
}
/// The window title: UTF-8 `_NET_WM_NAME`, else `WM_NAME`, bounded to 1 KiB.
pub(crate) fn title(x: &X, id: u32) -> Result<String> {
    let net = x.intern_atom(true, b"_NET_WM_NAME")?.reply()?.atom;
    for name in [net, AtomEnum::WM_NAME.into()] {
        if name == 0 {
            continue;
        }
        let v = x
            .get_property(false, id, name, AtomEnum::ANY, 0, 256)?
            .reply()
            .map_err(|e| target_error(id, e))?;
        if v.format == 8 && !v.value.is_empty() {
            return Ok(String::from_utf8_lossy(&v.value).into_owned());
        }
    }
    Ok(String::new())
}
/// The parent of a live window.
fn parent(x: &X, id: u32) -> Result<u32> {
    let tree = x.query_tree(id)?.reply().map_err(|e| target_error(id, e))?;
    Ok(tree.parent)
}
/// The root child that contains `id`.
pub(crate) fn top(x: &X, mut id: u32) -> Result<u32> {
    for _ in 0..32 {
        let parent = parent(x, id)?;
        if parent == root(x) {
            return Ok(id);
        }
        id = parent;
    }
    Err(Fault::refuse("focus_mismatch"))
}
/// Follow WM_TRANSIENT_FOR from `top`, the top-level holding `focus`, to `main`. Every window
/// on the way and the focus window itself must belong to the instance (`link` gives ownership
/// and transient parent). Returns the transient path, focused top-level first; it is empty
/// when `main` holds focus.
pub(crate) fn chain(
    main: u32,
    focus: u32,
    top: u32,
    mut link: impl FnMut(u32) -> Result<(bool, Option<u32>)>,
) -> Result<Vec<u32>> {
    let mut path = vec![];
    let mut id = top;
    for _ in 0..8 {
        let (owned, parent) = link(id)?;
        if !owned {
            return Err(Fault::refuse(if path.is_empty() {
                "focus_mismatch"
            } else {
                "foreign_transient"
            }));
        }
        if id == main {
            // A foreign client's window embedded in an owned one never holds owned focus.
            require(parent.is_none(), "foreign_transient")?;
            require(focus == top || link(focus)?.0, "foreign_focus")?;
            return Ok(path);
        }
        path.push(id);
        id = parent.ok_or_else(|| Fault::refuse("focus_mismatch"))?;
        require(!path.contains(&id), "foreign_transient")?;
    }
    Err(Fault::refuse("foreign_transient"))
}
pub(crate) type FocusPath = Vec<(u32, u32, Option<u32>)>;
/// Resolve the owned top-level, transient ancestry, and exact focus receiver.
/// `owned` proves a window-owning PID belongs to the instance.
pub(crate) fn owned_focus(x: &X, main: u32, owned: impl Fn(u32) -> bool) -> Result<FocusPath> {
    let focus = x.get_input_focus()?.reply()?.focus;
    require(focus > 1 && focus != root(x), "focus_mismatch")?;
    let mut proof = Vec::new();
    chain(main, focus, top(x, focus)?, |id| {
        let Some(pid) = client_pid(x, id)?.filter(|&pid| owned(pid)) else {
            return Ok((false, None));
        };
        let parent = transient(x, id)?;
        proof.push((id, pid, parent));
        Ok((true, parent))
    })?;
    Ok(proof)
}
/// Find the owned transient ancestry of a top-level candidate.
fn modal_path(
    x: &X,
    main: u32,
    id: u32,
    link: impl FnMut(u32) -> Result<(bool, Option<u32>)>,
) -> Result<Vec<u32>> {
    let path = chain(main, id, id, link)?;
    for &window in &path {
        let a = x
            .get_window_attributes(window)?
            .reply()
            .map_err(|e| target_error(window, e))?;
        require(
            viewable_modal(&a) && top(x, window)? == window,
            "focus_mismatch",
        )?;
    }
    Ok(path)
}

fn viewable_modal(a: &GetWindowAttributesReply) -> bool {
    a.map_state == MapState::VIEWABLE
        && a.class == WindowClass::INPUT_OUTPUT
        && !a.override_redirect
}
pub(crate) fn modal_above(
    x: &X,
    main: u32,
    target: u32,
    id: u32,
    owned: impl Fn(u32) -> bool,
) -> Result<bool> {
    let path = match modal_path(x, main, id, |id| {
        let owned = client_pid(x, id)?.is_some_and(&owned);
        Ok((owned, if owned { transient(x, id)? } else { None }))
    }) {
        Ok(path) => path,
        Err(e) if ["focus_mismatch", "foreign_transient"].contains(&e.code.as_str()) => {
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    Ok(!path.is_empty() && (target == main || path[1..].contains(&target)))
}
/// The deepest live modal chained to `main` through owned WM_TRANSIENT_FOR links: a viewable
/// InputOutput root child that is not override-redirect, topmost among equals; else `main`.
pub(crate) fn owned_modal(x: &X, main: u32, owned: impl Fn(u32) -> bool) -> Result<u32> {
    modal(x, main, owned, false)
}

/// The explicit transfer has a single direct, owned dialog endpoint.
pub(crate) fn direct_modal(x: &X, main: u32, owned: impl Fn(u32) -> bool) -> Result<Option<u32>> {
    let id = modal(x, main, owned, true)?;
    Ok((id != main).then_some(id))
}

fn modal(x: &X, main: u32, owned: impl Fn(u32) -> bool, direct: bool) -> Result<u32> {
    use std::collections::{HashMap, HashSet};

    #[derive(PartialEq, Eq)]
    enum Hint {
        Absent,
        Parent(u32),
        MalformedForeign,
    }

    struct Link {
        pid: Option<u32>,
        member: bool,
        hint: Hint,
    }

    let read_hint = |id, pid: Option<u32>, member: bool| match transient(x, id) {
        Ok(Some(parent)) => Ok(Hint::Parent(parent)),
        Ok(None) => Ok(Hint::Absent),
        // A proven foreign window cannot belong to an owned modal chain.
        // Keep malformed hints distinct from absence for exclusion and revalidation.
        Err(e)
            if !direct
                && id != main
                && pid.is_some()
                && !member
                && e.code == "invalid_transient" =>
        {
            Ok(Hint::MalformedForeign)
        }
        Err(e) => Err(e),
    };

    // The active top-level, the stacking order and the evidence below share one grab.
    let focus = x.get_input_focus()?.reply()?.focus;
    let active = if focus > 1 && focus != root(x) {
        top(x, focus)?
    } else {
        focus
    };
    let children = x.query_tree(root(x))?.reply()?.children;
    // Read every sibling before classifying any: until then a window that
    // fails a read could still be a link of a later candidate.
    let mut inventory = HashMap::new();
    let mut parents = HashSet::new();
    for &id in &children {
        let a = x
            .get_window_attributes(id)?
            .reply()
            .map_err(|e| target_error(id, e))?;
        if viewable_modal(&a) {
            let pid = client_pid(x, id)?;
            let member = pid.is_some_and(&owned);
            let hint = read_hint(id, pid, member)?;
            if let Hint::Parent(parent) = hint {
                parents.insert(parent);
            }
            inventory.insert(id, Link { pid, member, hint });
        }
    }
    // Each later read must repeat the inventory: a window that disappears
    // must not mask a changed owner.
    let link = |id| -> Result<_> {
        let pid = client_pid(x, id)?;
        let member = pid.is_some_and(&owned);
        if let Some(prior) = inventory.get(&id) {
            require(
                (pid, member) == (prior.pid, prior.member),
                "target_mismatch",
            )?;
        }
        let hint = read_hint(id, pid, member)?;
        if let Some(prior) = inventory.get(&id) {
            require(hint == prior.hint, "target_mismatch")?;
        }
        let parent = match hint {
            Hint::Parent(parent) => Some(parent),
            Hint::Absent | Hint::MalformedForeign => None,
        };
        Ok((member, parent))
    };
    let mut deepest = (0, main);
    for id in children {
        let Some(prior) = inventory.get(&id) else {
            continue;
        };
        // The inventory proved this sibling is neither `main`, the active
        // window, a modal owner nor the link of one. Only its own failed read,
        // bound to its XID, is retired; a fault from walking an ancestry is not.
        if id != main
            && id != active
            && prior.pid.is_some()
            && prior.hint == Hint::Absent
            && !parents.contains(&id)
        {
            match link(id) {
                Ok(_) => (),
                Err(e) if e.code == "stale_target" && xres_vanished(x, id)? => (),
                Err(e) => return Err(e),
            }
            continue;
        }
        if direct && id != main && !prior.member {
            link(id)?;
            require(prior.hint != Hint::Parent(main), "foreign_transient")?;
            continue;
        }
        match modal_path(x, main, id, link) {
            Ok(path) if !path.is_empty() => {
                require(
                    !direct || path.len() == 1 && deepest.0 == 0,
                    "unjoined_effect",
                )?;
                if path.len() >= deepest.0 {
                    deepest = (path.len(), id);
                }
            }
            Ok(_) => (),
            Err(e) if ["focus_mismatch", "foreign_transient"].contains(&e.code.as_str()) => {}
            Err(e) => return Err(e),
        }
    }
    require(x.get_input_focus()?.reply()?.focus == focus, "stale_focus")?;
    Ok(deepest.1)
}
pub fn captured(x: &X, w: &Witness) -> Result<(Vec<u8>, u8, u64, u64)> {
    capture_rectangle(
        x,
        w,
        w.xid,
        (0, 0),
        (w.width, w.height),
        (w.depth, w.visual),
    )
}

pub(crate) fn captured_region(
    x: &X,
    w: &Witness,
    (left, top, width, height): (u16, u16, u16, u16),
) -> Result<Vec<u8>> {
    require(
        left.checked_add(width)
            .is_some_and(|right| right <= w.width)
            && top
                .checked_add(height)
                .is_some_and(|bottom| bottom <= w.height),
        "invalid_expectation_region",
    )?;
    let coordinate =
        |value| i16::try_from(value).map_err(|_| Fault::refuse("invalid_expectation_region"));
    let origin = (coordinate(left)?, coordinate(top)?);
    // GetImage samples the drawable without the X server cursor sprite.
    Ok(capture_rectangle(x, w, w.xid, origin, (width, height), (w.depth, w.visual))?.0)
}

fn capture_rectangle(
    x: &X,
    w: &Witness,
    drawable: u32,
    (left, top): (i16, i16),
    (width, height): (u16, u16),
    (depth, visual): (u8, u32),
) -> Result<(Vec<u8>, u8, u64, u64)> {
    let raw = capture_image(
        x,
        w,
        drawable,
        (left, top),
        (width, height),
        (depth, visual),
    )?;
    let now = Instant::now();
    let rgb = frame::normalize(
        width,
        height,
        raw.format,
        raw.visual,
        raw.order,
        &raw.reply.data,
    )?;
    Ok((
        rgb,
        raw.format.bits_per_pixel,
        raw.capture_ns,
        frame::ns(now),
    ))
}

struct DrawableImage {
    reply: GetImageReply,
    format: Format,
    visual: Visualtype,
    order: ImageOrder,
    capture_ns: u64,
}

fn capture_image(
    x: &X,
    w: &Witness,
    drawable: u32,
    (left, top): (i16, i16),
    (width, height): (u16, u16),
    (depth, visual): (u8, u32),
) -> Result<DrawableImage> {
    frame::extent(width, height)?;
    let now = Instant::now();
    let image = x
        .get_image(
            ImageFormat::Z_PIXMAP,
            drawable,
            left,
            top,
            width,
            height,
            u32::MAX,
        )?
        .reply()
        .map_err(|e| image_error_with(w.xid, e, || probe_image_match(x, w)))?;
    let capture = frame::ns(now);
    require(
        image.depth == depth && image.visual == visual,
        "visual_mismatch",
    )?;
    let setup = x.setup();
    let fmt = setup
        .pixmap_formats
        .iter()
        .find(|f| f.depth == image.depth)
        .ok_or_else(|| Fault::refuse("unsupported_layout"))?;
    let screen = &setup.roots[0];
    let v = screen
        .allowed_depths
        .iter()
        .filter(|d| d.depth == depth)
        .flat_map(|d| &d.visuals)
        .find(|v| v.visual_id == visual)
        .ok_or_else(|| Fault::refuse("unsupported_visual"))?;
    let v = if v.class == VisualClass::DIRECT_COLOR {
        // Mesa GLX can choose DirectColor on bare Xvfb. With only the
        // default TrueColor colormap installed, its masks describe the
        // screen colors if they match the drawable's pixel layout.
        let display = screen
            .allowed_depths
            .iter()
            .filter(|d| d.depth == screen.root_depth)
            .flat_map(|d| &d.visuals)
            .find(|v| v.visual_id == screen.root_visual)
            .ok_or_else(|| Fault::refuse("unsupported_visual"))?;
        require(
            display.class == VisualClass::TRUE_COLOR
                && (v.red_mask, v.green_mask, v.blue_mask)
                    == (display.red_mask, display.green_mask, display.blue_mask)
                && x.list_installed_colormaps(drawable)?.reply()?.cmaps
                    == [screen.default_colormap],
            "unsupported_layout",
        )?;
        display
    } else {
        v
    };
    Ok(DrawableImage {
        reply: image,
        format: *fmt,
        visual: *v,
        order: setup.image_byte_order,
        capture_ns: capture,
    })
}

#[derive(PartialEq, Eq)]
struct HoverImageLayout {
    extent: (u16, u16),
    depth: u8,
    visual: u32,
    order: ImageOrder,
    masks: [u32; 3],
    pixel_bytes: usize,
    stride: usize,
}

pub(crate) struct HoverBaseline {
    layout: HoverImageLayout,
    data: Vec<u8>,
}

impl HoverBaseline {
    pub(crate) fn capture(x: &X, w: &Witness) -> Result<Self> {
        // GetImage can return a valid subrectangle of a larger window.
        let extent = (w.width, w.height);
        let raw = capture_image(x, w, w.xid, (0, 0), extent, (w.depth, w.visual))?;
        let geometry = x
            .get_geometry(w.xid)?
            .reply()
            .map_err(|e| target_error(w.xid, e))?;
        require(
            (geometry.width, geometry.height) == extent && geometry.depth == w.depth,
            "stale_geometry",
        )?;
        Self::from_image(extent, raw)
    }

    fn from_image(extent: (u16, u16), raw: DrawableImage) -> Result<Self> {
        let Format {
            depth,
            bits_per_pixel,
            scanline_pad,
        } = raw.format;
        require(
            raw.visual.class == VisualClass::TRUE_COLOR
                && matches!(raw.order, ImageOrder::LSB_FIRST | ImageOrder::MSB_FIRST)
                && matches!(bits_per_pixel, 16 | 24 | 32)
                && matches!(scanline_pad, 8 | 16 | 32)
                && depth > 0
                && depth <= bits_per_pixel
                && raw.reply.depth == depth,
            "unsupported_layout",
        )?;
        let masks = [
            raw.visual.red_mask,
            raw.visual.green_mask,
            raw.visual.blue_mask,
        ];
        for (i, &mask) in masks.iter().enumerate() {
            require(
                mask != 0
                    && mask.leading_zeros() >= 32 - u32::from(bits_per_pixel)
                    && (mask >> mask.trailing_zeros())
                        .checked_add(1)
                        .is_some_and(|bits| bits.is_power_of_two())
                    && masks[..i].iter().all(|other| mask & other == 0),
                "unsupported_visual",
            )?;
        }
        let pixel_bytes = usize::from(bits_per_pixel / 8);
        let stride =
            (usize::from(extent.0) * pixel_bytes).next_multiple_of(usize::from(scanline_pad / 8));
        let len = stride * usize::from(extent.1);
        require(
            raw.reply.data.len() == len.next_multiple_of(4),
            "invalid_stride",
        )?;
        Ok(Self {
            layout: HoverImageLayout {
                extent,
                depth,
                visual: raw.reply.visual,
                order: raw.order,
                masks,
                pixel_bytes,
                stride,
            },
            data: raw.reply.data,
        })
    }

    pub(crate) fn matches(&self, x: &X, w: &Witness) -> Result<bool> {
        Ok(self.same_rgb(&Self::capture(x, w)?))
    }

    fn same_rgb(&self, fresh: &Self) -> bool {
        let layout = &self.layout;
        if *layout != fresh.layout {
            return false;
        }
        // Identical replies can use a byte comparison. If unused bits or padding
        // differ, compare only the bits that belong to a pixel's RGB channels.
        if self.data == fresh.data {
            return true;
        }
        let bytes = layout.pixel_bytes;
        let word_mask = layout.masks[0] | layout.masks[1] | layout.masks[2];
        let mask = if layout.order == ImageOrder::LSB_FIRST {
            word_mask.to_le_bytes()
        } else {
            (word_mask << (8 * (4 - bytes))).to_be_bytes()
        };
        let row_bytes = usize::from(layout.extent.0) * bytes;
        let len = layout.stride * usize::from(layout.extent.1);
        self.data[..len]
            .chunks_exact(layout.stride)
            .zip(fresh.data[..len].chunks_exact(layout.stride))
            .all(|(before, after)| {
                let before = &before[..row_bytes];
                let after = &after[..row_bytes];
                before == after
                    || before
                        .chunks_exact(bytes)
                        .zip(after.chunks_exact(bytes))
                        .all(|(a, b)| {
                            a.iter()
                                .zip(b)
                                .zip(mask)
                                .all(|((&a, &b), m)| (a ^ b) & m == 0)
                        })
            })
    }
}
pub(crate) fn disconnect(x: &X) {
    x.stream().1.store(true, Ordering::Relaxed);
    let _ = rustix::net::shutdown(x.stream().0.as_fd(), rustix::net::Shutdown::Both);
}

pub(crate) fn disconnected(x: &X) -> bool {
    x.stream().1.load(Ordering::Relaxed)
}

struct ServerGrab<'a>(Option<&'a X>);
impl ServerGrab<'_> {
    fn release(&mut self) -> Result<()> {
        let Some(x) = self.0.take() else {
            return Ok(());
        };
        let result = (|| -> Result<()> {
            x.ungrab_server()?.check()?;
            Ok(())
        })();
        if result.is_err() {
            disconnect(x);
        }
        result
    }
}
impl Drop for ServerGrab<'_> {
    fn drop(&mut self) {
        let _ = self.release();
    }
}
pub fn grabbed<T>(x: &X, work: impl FnOnce() -> Result<T>) -> Result<T> {
    let mut grab = ServerGrab(Some(x));
    (|| -> Result<()> {
        x.grab_server()?.check()?;
        Ok(())
    })()
    .inspect_err(|_| disconnect(x))?;
    let result = work();
    grab.release()?;
    result
}

/// Probe current grab availability under the server grab.
pub(crate) fn input_idle(x: &X, id: u32) -> Result<[u16; 4]> {
    let ([keyboard, ungrab_keyboard], taken) = keyboard_probe(x, id)?;
    require(!taken, "stale_focus")?;
    let [pointer, ungrab_pointer] = pointer_idle(x, id)?;
    Ok([keyboard, ungrab_keyboard, pointer, ungrab_pointer])
}

fn pointer_idle(x: &X, id: u32) -> Result<[u16; 2]> {
    let (probe, taken) = pointer_probe(x, id)?;
    require(!taken, "stale_focus")?;
    Ok(probe)
}

/// The requests of one probe, and whether another client holds the device.
fn grab_probe(
    x: &X,
    status: GrabStatus,
    grab: u16,
    release: VoidCookie<'_, X>,
) -> Result<([u16; 2], bool)> {
    // It releases nothing of another client.
    let ungrab = release.sequence_number() as u16;
    release.check().inspect_err(|_| disconnect(x))?;
    require(
        matches!(status, GrabStatus::SUCCESS | GrabStatus::ALREADY_GRABBED),
        "stale_focus",
    )?;
    Ok(([grab, ungrab], status != GrabStatus::SUCCESS))
}

fn keyboard_probe(x: &X, id: u32) -> Result<([u16; 2], bool)> {
    let (mode, time) = (GrabMode::ASYNC, x11rb::CURRENT_TIME);
    let k = x.grab_keyboard(false, id, time, mode, mode)?;
    let grab = k.sequence_number() as u16;
    grab_probe(x, k.reply()?.status, grab, x.ungrab_keyboard(time)?)
}

fn pointer_probe(x: &X, id: u32) -> Result<([u16; 2], bool)> {
    let (mode, time) = (GrabMode::ASYNC, x11rb::CURRENT_TIME);
    let p = x.grab_pointer(false, id, EventMask::NO_EVENT, mode, mode, 0u32, 0u32, time)?;
    let grab = p.sequence_number() as u16;
    grab_probe(x, p.reply()?.status, grab, x.ungrab_pointer(time)?)
}
pub struct Stroke {
    codes: Vec<u8>,
}
impl Stroke {
    pub(crate) fn event_count(&self) -> usize {
        self.codes.len() * 2
    }
}
/// The keys to hold for each level of a keymap: Shift, then the third level key.
const LEVELS: [&[u32]; 4] = [&[], &[0xffe1], &[0xfe03], &[0xfe03, 0xffe1]];

/// Look up the key and level of a keysym once Shift and Control are proved modifiers.
fn keycode(x: &X) -> Result<impl Fn(u32) -> Result<(u8, usize)>> {
    let setup = x.setup();
    let first = setup.min_keycode;
    let map = x
        .get_keyboard_mapping(first, setup.max_keycode - first + 1)?
        .reply()?;
    let mods = x.get_modifier_mapping()?.reply()?;
    let per = mods.keycodes.len() / 8;
    let find = move |sym: u32| {
        // XKB lists the first group, the second group, then the upper levels of the first. A key
        // that needs no third level key goes first.
        [(0, [0, 1]), (2, [4, 5])]
            .iter()
            .find_map(|(level, columns)| {
                map.keysyms
                    .chunks(usize::from(map.keysyms_per_keycode))
                    .enumerate()
                    .find_map(|(i, row)| {
                        let at = columns.iter().position(|&at| row.get(at) == Some(&sym))?;
                        Some((first + i as u8, level + at))
                    })
            })
            .ok_or_else(|| Fault::refuse("unsupported_key"))
    };
    let shift = find(0xffe1)?.0;
    let ctrl = find(0xffe3)?.0;
    require(
        per > 0
            && mods.keycodes[..per].contains(&shift)
            && mods.keycodes[2 * per..3 * per].contains(&ctrl),
        "unsupported_modifier",
    )?;
    Ok(find)
}
/// Editor input: append `text` after Ctrl+End, or save with Ctrl+S when `text` is None.
pub fn strokes(x: &X, text: Option<&str>) -> Result<Vec<Stroke>> {
    let find = keycode(x)?;
    match text {
        Some(text) => typed(&find, text, true),
        None => Ok(vec![Stroke {
            codes: vec![find(0xffe3)?.0, find(b's'.into())?.0],
        }]),
    }
}
/// Visual input: type `text` at the caret, leaving caret and selection where the guest has them.
pub fn text(x: &X, text: &str) -> Result<Vec<Stroke>> {
    typed(&keycode(x)?, text, false)
}
/// Preflight the strokes for the entire string before sending input.
fn typed(
    find: &impl Fn(u32) -> Result<(u8, usize)>,
    text: &str,
    append: bool,
) -> Result<Vec<Stroke>> {
    let ctrl = find(0xffe3)?.0;
    let mut result = Vec::new();
    require(!text.is_empty() && text.len() <= 1024, "invalid_text")?;
    require(crate::action::valid_text(text, true), "unsupported_key")?;
    if append {
        result.push(Stroke {
            codes: vec![ctrl, find(0xff57)?.0],
        });
    }
    for c in text.chars() {
        let sym = match c {
            '\n' => 0xff0d,
            c if u32::from(c) <= 0xff => u32::from(c),
            c => 0x01000000 | u32::from(c),
        };
        let (key, level) = find(sym)?;
        let mut codes = held(find, level)?;
        require(codes.len() < 2, "unsupported_key")?;
        codes.push(key);
        result.push(Stroke { codes });
    }
    Ok(result)
}
fn held(find: &impl Fn(u32) -> Result<(u8, usize)>, level: usize) -> Result<Vec<u8>> {
    let keys = LEVELS[level].iter();
    keys.map(|&sym| Ok(find(sym)?.0)).collect()
}

/// The keypad key that carries an operator or a digit without Shift. Its current state is used:
/// Num Lock is never toggled.
fn keypad(sym: u32) -> Option<u32> {
    const DIGITS: [u32; 10] = [
        0xff9e, 0xff9c, 0xff99, 0xff9b, 0xff96, 0xff9d, 0xff98, 0xff95, 0xff97, 0xff9a,
    ];
    match sym {
        0x2b => Some(0xffab),
        0x2a => Some(0xffaa),
        0xffae => Some(0xff9f),
        0xffb0..=0xffb9 => Some(DIGITS[(sym - 0xffb0) as usize]),
        _ => None,
    }
}

/// One chord pressed in order and released in reverse, with the keys that reach its level.
pub fn chord(x: &X, keysyms: &[u32]) -> Result<Stroke> {
    let find = keycode(x)?;
    let mut codes = Vec::new();
    for &sym in keysyms {
        let mut key = find(sym);
        if !matches!(key, Ok((_, 0)))
            && let Some(sym) = keypad(sym)
        {
            key = find(sym).or(key);
        }
        let (key, level) = key?;
        for code in held(&find, level)?.into_iter().chain([key]) {
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
    }
    Ok(Stroke { codes })
}
pub(crate) fn inject(x: &X, ty: u8, detail: u8, pos: (i16, i16)) -> Result<()> {
    xtest::fake_input(x, ty, detail, 0, root(x), pos.0, pos.1, 0)?.check()?;
    Ok(())
}
pub(crate) fn hit(
    x: &X,
    w: &Witness,
    px: u16,
    py: u16,
    owned: impl Fn(u32) -> bool,
) -> Result<(i16, i16)> {
    let hit = hit_path(x, w, px, py)?;
    require(
        client_pid(x, *hit.windows.last().unwrap())?.is_some_and(owned),
        "foreign_receiver",
    )?;
    Ok(hit.point)
}

#[derive(PartialEq, Eq)]
pub(crate) struct Hit {
    pub(crate) point: (i16, i16),
    windows: Vec<u32>,
}

impl Hit {
    pub(crate) fn geometry(&self, x: &X) -> Result<Vec<[i32; 5]>> {
        self.windows
            .iter()
            .map(|&id| {
                let g = x
                    .get_geometry(id)?
                    .reply()
                    .map_err(|error| target_error(id, error))?;
                Ok([
                    i32::from(g.x),
                    i32::from(g.y),
                    i32::from(g.width),
                    i32::from(g.height),
                    i32::from(g.border_width),
                ])
            })
            .collect()
    }
}

const MAX_PENDING_X_EVENTS: usize = 128;
/// How long a page may take to start an HTML drag after the last motion.
const DRAG_START: Duration = Duration::from_millis(250);
/// Chrome repeats a resting drag position after about 350 ms. It drops only
/// once the page has answered with an operation it accepts.
const DRAG_ACCEPT: Duration = Duration::from_millis(600);
/// Work time kept to return to the source and release after an expired hold.
const DRAG_RELEASE: Duration = Duration::from_millis(100);
const HOVER_DWELL: Duration = Duration::from_millis(450);
const HOVER_DAMAGE_TEARDOWN: Duration = Duration::from_millis(100);

fn wait_x_event(
    x: &X,
    until: Instant,
    window: Option<&StepWindow<'_>>,
) -> Result<Option<(Event, SequenceNumber)>> {
    let until = END.get().map_or(until, |end| end.min(until));
    let mut fds = [PollFd::from_borrowed_fd(
        x.stream().0.as_fd(),
        PollFlags::IN,
    )];
    while let Some(remaining) = until.checked_duration_since(Instant::now()) {
        if let Some(window) = window {
            window.check()?;
        }
        if let Some(event) = x.poll_for_event_with_sequence()? {
            return Ok(Some(event));
        }
        let slice = window.map_or(remaining, |_| remaining.min(Duration::from_millis(10)));
        let timeout = slice.try_into().map_err(Fault::runtime)?;
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => (),
            Err(error) => return Err(Fault::runtime(error)),
        }
    }
    if let Some(window) = window {
        window.check()?;
    }
    Ok(None)
}

/// One pre-motion DAMAGE subscription on the deepest paintable window of an
/// already owner-checked hit. Only server events for this subscription count.
pub(crate) struct HoverDamage<'a> {
    x: &'a X,
    opcode: u8,
    event_type: u8,
    bad_damage: u8,
    drawable: u32,
    id: u32,
    local: (i16, i16),
    motion: SequenceNumber,
}

impl<'a> HoverDamage<'a> {
    pub(crate) fn arm(x: &'a X, hit: &Hit) -> Result<Option<Self>> {
        let Some(extension) = x.extension_information("DAMAGE")? else {
            return Ok(None);
        };
        let opcode = extension.major_opcode;
        // DAMAGE 1.0 suffices for RawRectangles. Use the existing raw extension
        // transport because this build of x11rb has no generated DAMAGE binding.
        let version = ext_reply(x, &ext_words::<12>(opcode, 0, &[1]))?.raw_reply()?;
        if version.len() != 32 || wire_u32(&version, 8) != 1 {
            return Ok(None);
        }
        for &drawable in hit.windows.iter().rev() {
            if x.get_geometry(drawable)?.reply()?.depth == 0 {
                continue;
            }
            let translated = x
                .translate_coordinates(root(x), drawable, hit.point.0, hit.point.1)?
                .reply()?;
            if !translated.same_screen {
                return Ok(None);
            }
            let id = x.generate_id().map_err(Fault::runtime)?;
            let create = ext_words::<16>(opcode, 1, &[id, drawable]);
            require(cleanup_room(), "deadline")?;
            let request = ext_void(x, &create).inspect_err(|_| disconnect(x))?;
            request.check().inspect_err(|error| {
                if !matches!(error, ReplyError::X11Error(_)) {
                    // The server may have created the watch before the check failed.
                    disconnect(x);
                }
            })?;
            return Ok(Some(Self {
                x,
                opcode,
                event_type: extension.first_event,
                bad_damage: extension.first_error,
                drawable,
                id,
                local: (translated.dst_x, translated.dst_y),
                motion: 0,
            }));
        }
        Ok(None)
    }

    pub(crate) fn move_pointer(&mut self, (x, y): (i16, i16)) -> Result<()> {
        let motion = xtest::fake_input(self.x, MOTION_NOTIFY_EVENT, 0, 0, root(self.x), x, y, 0)?;
        self.motion = motion.sequence_number();
        motion.check()?;
        Ok(())
    }

    pub(crate) fn wait(&self, until: Instant, pending: &mut Vec<Event>) -> Result<bool> {
        self.wait_checked(until, pending, None)
    }

    fn wait_checked(
        &self,
        until: Instant,
        pending: &mut Vec<Event>,
        window: Option<&StepWindow<'_>>,
    ) -> Result<bool> {
        loop {
            if pending.len() >= MAX_PENDING_X_EVENTS {
                // PERF9 always replays the prefix and treats the cap as the
                // end of its bounded wait. Run needs explicit loss of coverage.
                if let Some(window) = window {
                    window.check()?;
                    return Err(Fault::refuse("event_overflow"));
                }
                return Ok(false);
            }
            let Some((event, sequence)) = wait_x_event(self.x, until, window)? else {
                return Ok(false);
            };
            if self.retain_or_wake(event, sequence, pending) {
                return Ok(true);
            }
        }
    }

    fn own_damage<'e>(&self, event: &'e Event) -> Option<&'e [u8]> {
        match event {
            Event::Unknown(bytes)
                if bytes.len() == 32
                    && bytes[0] == self.event_type
                    && bytes[1] & 0x7f == 0
                    && wire_u32(bytes, 4) == self.drawable
                    && wire_u32(bytes, 8) == self.id =>
            {
                Some(bytes)
            }
            _ => None,
        }
    }

    fn retain_or_wake(
        &self,
        event: Event,
        sequence: SequenceNumber,
        pending: &mut Vec<Event>,
    ) -> bool {
        if let Some(bytes) = self.own_damage(&event) {
            let left = i32::from(wire_u16(bytes, 16) as i16);
            let top = i32::from(wire_u16(bytes, 18) as i16);
            let right = left + i32::from(wire_u16(bytes, 20));
            let bottom = top + i32::from(wire_u16(bytes, 22));
            return self.motion != 0
                && sequence >= self.motion
                && (left..right).contains(&i32::from(self.local.0))
                && (top..bottom).contains(&i32::from(self.local.1));
        }
        pending.push(event);
        false
    }
}

impl Drop for HoverDamage<'_> {
    fn drop(&mut self) {
        if disconnected(self.x) {
            return;
        }
        {
            // x11rb flushes immediately when its output buffer is empty.
            // With I/O disabled, a failed flush marks queued work that teardown
            // cannot send under a new deadline.
            let _no_io = XDeadline(END.replace(None));
            if self.x.flush().is_err() {
                disconnect(self.x);
                return;
            }
        }

        // Only this destroy and its acknowledgement get a teardown budget.
        // Restore the action cutoff before returning to the caller.
        let _teardown = XDeadline(END.replace(Some(Instant::now() + HOVER_DAMAGE_TEARDOWN)));
        let result = ext_void(self.x, &ext_words::<8>(self.opcode, 2, &[self.id]))
            .map_err(ReplyError::from)
            .and_then(|request| request.check());
        match result {
            Ok(()) => {}
            Err(ReplyError::X11Error(error))
                if error.error_code == self.bad_damage
                    && error.major_opcode == self.opcode
                    && error.minor_opcode == 2
                    && error.bad_value == self.id => {}
            // Closing the X client retires its resources. The binding keeps
            // its display custody and the disconnected reader cannot be reused.
            Err(_) => disconnect(self.x),
        }
    }
}

/// One Run hover attempt on the authority reader. Arm and move under the
/// caller's input grab, then qualify after ungrabbing. Replay pending events
/// even on error. Recheck the full baseline and the proof crop under the final grab.
pub struct HoverQualification<'a> {
    damage: HoverDamage<'a>,
    witness: &'a Witness,
    pixel: (u16, u16),
    hit: Hit,
    geometry: Vec<[i32; 5]>,
    baseline: HoverBaseline,
    pending: &'a mut Vec<Event>,
    motion: Option<(Stamp, Instant)>,
    #[cfg(test)]
    sample: Option<Duration>,
    #[cfg(test)]
    canvas: Option<canvas::Calibration>,
}

impl<'a> HoverQualification<'a> {
    /// Arm and capture before the one checked motion. Unsupported DAMAGE
    /// leaves the full hover dwell to the caller.
    pub fn arm(
        x: &'a X,
        witness: &'a Witness,
        pixel: (u16, u16),
        owned: impl Fn(u32) -> bool,
        pending: &'a mut Vec<Event>,
        window: &StepWindow<'_>,
    ) -> Result<Option<Self>> {
        window.check()?;
        let _deadline = XDeadline::cap(window.deadline());
        live_identity(x, witness)?;
        let hit = program_hit(x, witness, pixel.0, pixel.1, owned)?;
        let geometry = hit.geometry(x)?;
        let Some(damage) = HoverDamage::arm(x, &hit)? else {
            window.check()?;
            return Ok(None);
        };
        let baseline = HoverBaseline::capture(x, witness)?;
        window.check()?;
        Ok(Some(Self {
            damage,
            witness,
            pixel,
            hit,
            geometry,
            baseline,
            pending,
            motion: None,
            #[cfg(test)]
            sample: None,
            #[cfg(test)]
            canvas: None,
        }))
    }

    /// Bind the reader's local motion stamp to the checked XTEST wire sequence.
    pub fn move_pointer(&mut self, stamp: Stamp, window: &StepWindow<'_>) -> Result<Instant> {
        window.check()?;
        let _deadline = XDeadline::cap(window.deadline());
        require(self.damage.motion == 0, "already_dispatched")?;
        self.damage.move_pointer(self.hit.point)?;
        let moved = Instant::now();
        self.motion = Some((stamp, moved));
        window.check()?;
        Ok(moved)
    }

    pub fn take_pending(&mut self) -> Vec<Event> {
        std::mem::take(self.pending)
    }

    /// The caller also rechecks the receiver and proof crop before dispatch.
    pub fn baseline_matches(&self, window: &StepWindow<'_>) -> Result<bool> {
        window.check()?;
        let _deadline = XDeadline::cap(window.deadline());
        let matches = self.baseline.matches(self.damage.x, self.witness)?;
        window.check()?;
        Ok(matches)
    }

    /// The receiver, its stacking and the pointer are those of the armed hit.
    fn validate_hit(&self) -> Result<()> {
        let x = self.damage.x;
        live_identity(x, self.witness)?;
        let hit = hit_path(x, self.witness, self.pixel.0, self.pixel.1)?;
        let pointer = x.query_pointer(root(x))?.reply()?;
        require(
            hit == self.hit
                && hit.geometry(x)? == self.geometry
                && pointer.same_screen
                && (pointer.root_x, pointer.root_y) == self.hit.point,
            "stale_geometry",
        )
    }

    /// Keep the receiver's ordered events in the same queue. True when a later
    /// paint on the hit drawable or interference calls for the full dwell.
    fn drain(&mut self, window: &StepWindow<'_>) -> Result<bool> {
        let mut more_paint = false;
        loop {
            window.check()?;
            require(self.pending.len() < MAX_PENDING_X_EVENTS, "event_overflow")?;
            let Some((event, _)) = self.damage.x.poll_for_event_with_sequence()? else {
                break;
            };
            if self.damage.own_damage(&event).is_some() {
                // Any own Damage after the capture is more paint, on or off
                // the point. A recapture alone would miss paint that reverted.
                more_paint = true;
            } else {
                self.pending.push(event);
            }
        }
        let interference = self.pending.iter().any(|event| match event {
            Event::Unknown(bytes) => bytes
                .first()
                .is_some_and(|ty| ty & 0x7f == self.damage.event_type),
            Event::CirculateNotify(_)
            | Event::ConfigureNotify(_)
            | Event::CreateNotify(_)
            | Event::DestroyNotify(_)
            | Event::GravityNotify(_)
            | Event::MapNotify(_)
            | Event::ReparentNotify(_)
            | Event::UnmapNotify(_)
            | Event::FocusIn(_)
            | Event::FocusOut(_) => true,
            _ => false,
        });
        Ok(more_paint || interference)
    }
}

impl<'a> HoverQualifier for HoverQualification<'a> {
    // The caller's terminal witness must owe its authority to the eligible
    // profile for this receiver and motion. X11 silence and PING cannot supply it.
    type Target = dyn Fn(Stamp, &StepWindow<'_>) -> Result<bool> + 'a;

    fn qualify_hover(
        &mut self,
        terminal: &Self::Target,
        motion: Stamp,
        window: &StepWindow<'_>,
    ) -> Result<bool> {
        window.check()?;
        let (stamp, moved) = self
            .motion
            .take()
            .ok_or_else(|| Fault::refuse("stale_probe"))?;
        require(stamp == motion, "stale_probe")?;
        let cutoff = moved + HOVER_DWELL;
        let _deadline = XDeadline::cap(window.deadline());
        #[cfg(test)]
        if let Some(calibration) = self.canvas.take() {
            return Ok(matches!(calibration, canvas::Calibration::Armed)
                && canvas::approach(self, window)?
                && terminal(motion, window)?
                && Instant::now() < cutoff);
        }
        let until = cutoff.min(window.deadline());
        if !self
            .damage
            .wait_checked(until, self.pending, Some(window))?
        {
            window.check()?;
            return Ok(false);
        }

        let x = self.damage.x;
        #[cfg(test)]
        let woke = Instant::now();
        let fresh = HoverBaseline::capture(x, self.witness)?;
        #[cfg(test)]
        {
            self.sample = Some(woke.elapsed());
        }
        window.check()?;
        if !self.baseline.same_rgb(&fresh) || !terminal(motion, window)? {
            window.check()?;
            return Ok(false);
        }

        // The capture is one sample. A probe can buffer a later paint on the
        // hit drawable, and the validation replies can buffer a restacking of
        // the receiver. Revalidate after each drain: the second pass covers the
        // events buffered by the first pass's replies. The terminal is not
        // repeated, and only both clean passes release the hover early.
        for _ in 0..2 {
            window.check()?;
            self.validate_hit()?;
            if self.drain(window)? {
                window.check()?;
                return Ok(false);
            }
            #[cfg(test)]
            tests::hover_after_drain(x)?;
        }
        window.check()?;
        Ok(Instant::now() < cutoff)
    }
}

/// Evidence for the isolated Lab canvas. A subscription belongs to a single
/// binding and spans calibration, the actual hover, the button and J. It never
/// survives a gap in coverage or transfers to another publication.
#[cfg(test)]
pub(crate) mod canvas {
    use super::*;
    use crate::action::mono_ns;

    thread_local! {
        pub(crate) static DROP_DAMAGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(crate) static DROP_WAIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    type Point = (i16, i16);
    pub(crate) const PAIRS: usize = 4;
    pub(crate) const OBSERVE: Duration = HOVER_DWELL;

    pub(super) enum Calibration {
        Armed,
        Revoked,
    }

    pub(crate) fn root_mask() -> EventMask {
        EventMask::SUBSTRUCTURE_NOTIFY | EventMask::POINTER_MOTION
    }

    pub(crate) fn mask() -> EventMask {
        EventMask::ENTER_WINDOW
            | EventMask::LEAVE_WINDOW
            | EventMask::POINTER_MOTION
            | EventMask::SUBSTRUCTURE_NOTIFY
            | EventMask::STRUCTURE_NOTIFY
            | EventMask::FOCUS_CHANGE
            | EventMask::VISIBILITY_CHANGE
    }

    #[derive(Debug, Serialize)]
    pub(crate) struct Leg {
        pub enter: bool,
        pub point: Point,
        pub wire: SequenceNumber,
        pub motion_ns: u64,
        pub start_ns: Option<u64>,
        pub end_ns: Option<u64>,
    }

    #[derive(Default, Debug, Serialize)]
    pub(crate) struct Audit {
        // The DAMAGE id is scoped to this reader and run, never a global id.
        pub generation: u32,
        pub drawable: u32,
        pub geometry_epoch: u64,
        pub control_epoch: u64,
        pub frame_sequence: u64,
        pub legs: Vec<Leg>,
        pub armed_ns: Option<u64>,
        pub motion_ns: Option<u64>,
        pub qualified_ns: Option<u64>,
        pub button_ns: Option<u64>,
        pub early: bool,
        pub revoked: Option<&'static str>,
        pub revoked_ns: Option<u64>,
        pub taint: Option<&'static str>,
        pub taint_ns: Option<u64>,
        pub events: usize,
        pub samples: usize,
    }

    // One expected server crossing, then one checked motion. A pointer
    // snapshot at the endpoint cannot distinguish leaving and coming back.
    struct Edge {
        wire: u16,
        point: Point,
        enter: bool,
        crossed: bool,
        landed: bool,
    }

    impl Edge {
        fn new(wire: SequenceNumber, point: Point, enter: bool) -> Self {
            Self {
                wire: wire as u16,
                point,
                enter,
                crossed: false,
                landed: false,
            }
        }

        fn accept(&mut self, e: &Event, xid: u32, root: u32) -> bool {
            match e {
                Event::EnterNotify(c) | Event::LeaveNotify(c)
                    if !self.crossed
                        && matches!(e, Event::EnterNotify(_)) == self.enter
                        && c.event == xid
                        && c.root == root
                        && c.mode == NotifyMode::NORMAL
                        && c.sequence == self.wire
                        && (c.root_x, c.root_y) == self.point =>
                {
                    self.crossed = true;
                    true
                }
                Event::MotionNotify(m)
                    if self.crossed
                        && !self.landed
                        && m.sequence == self.wire
                        && (m.root_x, m.root_y) == self.point
                        && m.event == if self.enter { xid } else { root }
                        && m.root == root
                        && m.same_screen
                        && m.child == 0
                        && u16::from(m.state) == 0 =>
                {
                    self.landed = true;
                    true
                }
                _ => false,
            }
        }
    }

    pub(crate) struct Canvas {
        pub audit: Audit,
        reader: std::sync::Weak<X>,
        witness: Witness,
        root: u32,
        geometry: u64,
        map: Vec<u8>,
        baseline: HoverBaseline,
        damage: u8,
        auxiliary: Option<u32>,
        opcode: u8,
        initialized: bool,
        stamp: Stamp,
        edge: Option<Edge>,
        region: (u16, u16, u16, u16),
        click: Point,
        pub moved: bool,
        // F is the first changed capture after the button and its queue is joined.
        pub anchored: bool,
    }

    impl Canvas {
        pub(crate) fn new(
            reader: &std::sync::Arc<X>,
            watch: &HoverDamage<'_>,
            w: &Witness,
            geometry: u64,
            stamp: Stamp,
            region: (u16, u16, u16, u16),
            click: Point,
        ) -> Result<Self> {
            let x = watch.x;
            require(watch.drawable == w.xid, "stale_hover_receiver")?;
            let mut canvas = Self {
                audit: Audit {
                    generation: watch.id,
                    drawable: w.xid,
                    geometry_epoch: geometry,
                    control_epoch: stamp.generation,
                    frame_sequence: stamp.sequence,
                    ..Audit::default()
                },
                reader: std::sync::Arc::downgrade(reader),
                witness: w.clone(),
                root: root(x),
                geometry,
                map: x.get_pointer_mapping()?.reply()?.map,
                baseline: HoverBaseline::capture(x, w)?,
                damage: watch.event_type,
                auxiliary: None,
                opcode: watch.opcode,
                stamp,
                initialized: false,
                edge: None,
                region,
                click,
                moved: false,
                anchored: false,
            };
            canvas.identity(x, w, geometry)?;
            Ok(canvas)
        }

        pub(crate) fn identity(&mut self, x: &X, w: &Witness, geometry: u64) -> Result<()> {
            require(
                std::ptr::eq(self.reader.as_ptr(), x),
                "display_peer_mismatch",
            )?;
            require(
                self.witness == *w && self.geometry == geometry,
                "stale_geometry",
            )?;
            live_identity(x, w)?;
            require(
                root(x) == self.root
                    && w.parent == self.root
                    && focus(x, w.xid)? == w.xid
                    && x.query_tree(self.root)?.reply()?.children == [w.xid]
                    && x.query_tree(w.xid)?.reply()?.children.is_empty(),
                "stale_hover_receiver",
            )?;
            require(
                self.map.first() == Some(&1) && x.get_pointer_mapping()?.reply()?.map == self.map,
                "unsupported_button",
            )?;
            if DROP_DAMAGE.take() {
                ext_void(x, &ext_words::<8>(self.opcode, 2, &[self.audit.generation]))?.check()?;
            }
            // A checked DamageSubtract on our RawRectangles object proves
            // the subscription is still live. It cannot certify inertness.
            match ext_void(
                x,
                &ext_words::<16>(self.opcode, 3, &[self.audit.generation]),
            )?
            .check()
            {
                Ok(()) => (),
                Err(ReplyError::X11Error(_)) => return Err(self.lost_coverage("lost_damage")),
                Err(error) => return Err(error.into()),
            }
            if x.get_window_attributes(w.xid)?.reply()?.your_event_mask & mask() != mask()
                || x.get_window_attributes(self.root)?.reply()?.your_event_mask & root_mask()
                    != root_mask()
            {
                return Err(self.lost_coverage("lost_mask"));
            }
            Ok(())
        }

        fn lost_coverage(&mut self, reason: &'static str) -> Fault {
            if self.audit.armed_ns.is_some() {
                self.invalidate(reason);
            } else {
                self.revoke(reason);
            }
            Fault::refuse("canvas_coverage")
        }

        pub(crate) fn revoke(&mut self, why: &'static str) {
            self.audit.revoked.get_or_insert(why);
            self.audit.revoked_ns.get_or_insert_with(mono_ns);
        }

        pub(crate) fn invalidate(&mut self, why: &'static str) {
            self.revoke(why);
            self.audit.taint.get_or_insert(why);
            self.audit.taint_ns.get_or_insert_with(mono_ns);
        }

        pub(crate) fn sample(&mut self, x: &X) -> Result<()> {
            if !self.baseline.matches(x, &self.witness)? {
                self.revoke("pixels");
            }
            self.audit.samples += 1;
            Ok(())
        }

        pub(crate) fn note(&mut self, e: &Event) {
            self.audit.events += 1;
            if e.raw_response_type() & 0x80 != 0 {
                self.invalidate("synthetic");
                return;
            }
            match e {
                Event::Unknown(raw) if raw.first() == Some(&self.damage) => {
                    if raw.len() != 32
                        || raw[1] & 0x7f != 0
                        || wire_u32(raw, 4) != self.witness.xid
                        || wire_u32(raw, 8) == 0
                        || (wire_u16(raw, 28), wire_u16(raw, 30))
                            != (self.witness.width, self.witness.height)
                    {
                        self.invalidate("damage_extent");
                        return;
                    }
                    let (x, y, w, h) = (
                        wire_u16(raw, 16),
                        wire_u16(raw, 18),
                        wire_u16(raw, 20),
                        wire_u16(raw, 22),
                    );
                    if w == 0
                        || h == 0
                        || x.checked_add(w)
                            .is_none_or(|right| right > self.witness.width)
                        || y.checked_add(h)
                            .is_none_or(|bottom| bottom > self.witness.height)
                    {
                        self.invalidate("damage_extent");
                        return;
                    }
                    // Only the staged probe or its checked-in replacement may
                    // share the reader with the uninterrupted canvas watcher.
                    if wire_u32(raw, 8) != self.audit.generation {
                        if self.auxiliary != Some(wire_u32(raw, 8)) {
                            self.invalidate("foreign_damage");
                        }
                        return;
                    }
                    if !self.initialized
                        && !self.moved
                        && (x, y, w, h) == (0, 0, self.witness.width, self.witness.height)
                    {
                        self.initialized = true;
                        return;
                    }
                    // Before the button every paint ends the calibration. After
                    // an accelerated press the first paint inside R_j is the
                    // click's own effect establishing F. Later paint, and any
                    // paint reaching past R_j, cannot belong to that proof.
                    if self.audit.button_ns.is_none() {
                        self.revoke("damage");
                    } else if self.audit.early {
                        let (rx, ry, rw, rh) = self.region;
                        if self.anchored
                            || x < rx
                            || y < ry
                            || x + w > rx.saturating_add(rw)
                            || y + h > ry.saturating_add(rh)
                        {
                            self.invalidate("late_or_neighbour_paint");
                        }
                    }
                }
                Event::MotionNotify(_) | Event::EnterNotify(_) | Event::LeaveNotify(_) => {
                    if !self
                        .edge
                        .as_mut()
                        .is_some_and(|edge| edge.accept(e, self.witness.xid, self.root))
                    {
                        self.invalidate("crossing");
                    }
                }
                Event::MappingNotify(_) => self.invalidate("mapping"),
                Event::Error(_)
                | Event::Unknown(_)
                | Event::VisibilityNotify(_)
                | Event::CirculateNotify(_)
                | Event::ConfigureNotify(_)
                | Event::CreateNotify(_)
                | Event::DestroyNotify(_)
                | Event::GravityNotify(_)
                | Event::MapNotify(_)
                | Event::ReparentNotify(_)
                | Event::UnmapNotify(_)
                | Event::FocusIn(_)
                | Event::FocusOut(_)
                | Event::PropertyNotify(_) => self.invalidate("interference"),
                _ => {}
            }
        }

        pub(crate) fn available(&self) -> bool {
            self.initialized && self.audit.revoked.is_none()
        }

        // All coordinates are derived from the live, isolated surface. Exit
        // only onto bare root pixels. Never probe a sibling or a descendant.
        pub(crate) fn points(&self, x: &X) -> Result<Option<[(Point, Point); PAIRS]>> {
            let w = &self.witness;
            let p = x.query_pointer(self.root)?.reply()?;
            if !self.available() || !p.same_screen || p.child != 0 || w.width < 4 || w.height < 4 {
                return Ok(None);
            }
            let screen = &x.setup().roots[0];
            let mut out = [((0, 0), (0, 0)); PAIRS];
            let (left, top) = (w.width / 4, w.height / 4);
            let (right, bottom) = (w.width - 1 - left, w.height - 1 - top);
            let click = (
                i32::from(self.click.0) - i32::from(w.x),
                i32::from(self.click.1) - i32::from(w.y),
            );
            let mut quadrants = [(left, top), (right, top), (left, bottom), (right, bottom)]
                .into_iter()
                .filter(|&(px, py)| (i32::from(px), i32::from(py)) != click);
            for (i, pair) in out.iter_mut().enumerate() {
                let landing = if i == 0 {
                    self.click
                } else {
                    let Some((px, py)) = quadrants.next() else {
                        return Ok(None);
                    };
                    let hit = program_hit(x, w, px, py, |pid| pid == w.pid)?;
                    require(hit.windows == [w.xid], "stale_hover_receiver")?;
                    hit.point
                };
                let away = (
                    if i & 1 == 0 {
                        0
                    } else {
                        i16::try_from(screen.width_in_pixels - 1).map_err(Fault::runtime)?
                    },
                    if i & 2 == 0 {
                        0
                    } else {
                        i16::try_from(screen.height_in_pixels - 1).map_err(Fault::runtime)?
                    },
                );
                if x.translate_coordinates(self.root, self.root, away.0, away.1)?
                    .reply()?
                    .child
                    != 0
                {
                    return Ok(None);
                }
                *pair = (landing, away);
            }
            Ok(Some(out))
        }

        pub(crate) fn probe(
            &mut self,
            watch: &mut HoverDamage<'_>,
            point: Point,
            enter: bool,
            window: &StepWindow<'_>,
        ) -> Result<()> {
            let _deadline = XDeadline::cap(window.deadline());
            require(
                self.available()
                    && self.edge.is_none()
                    && self.audit.armed_ns.is_none()
                    && self.audit.legs.len() < PAIRS * 2
                    && std::ptr::eq(self.reader.as_ptr(), watch.x)
                    && watch.id == self.audit.generation,
                "canvas_coverage",
            )?;
            window.check()?;
            let motion_ns = mono_ns();
            self.moved = true;
            watch.move_pointer(point)?;
            self.edge = Some(Edge::new(watch.motion, point, enter));
            self.audit.legs.push(Leg {
                enter,
                point,
                wire: watch.motion,
                motion_ns,
                start_ns: None,
                end_ns: None,
            });
            Ok(())
        }

        pub(crate) fn landed(&self, x: &X) -> Result<()> {
            let p = x.query_pointer(self.root)?.reply()?;
            require(
                self.edge.as_ref().is_some_and(|edge| {
                    edge.landed
                        && edge.point == (p.root_x, p.root_y)
                        && p.same_screen
                        && u16::from(p.mask) == 0
                        && p.child == if edge.enter { self.witness.xid } else { 0 }
                }),
                "canvas_crossing",
            )
        }

        pub(crate) fn start_leg(&mut self, x: &X) -> Result<()> {
            self.landed(x)?;
            self.sample(x)?;
            let leg = self
                .audit
                .legs
                .last_mut()
                .ok_or_else(|| Fault::refuse("stale_probe"))?;
            require(leg.start_ns.is_none(), "stale_probe")?;
            leg.start_ns = Some(mono_ns());
            Ok(())
        }

        pub(crate) fn end_leg(&mut self, x: &X) -> Result<()> {
            self.landed(x)?;
            self.edge = None;
            let leg = self
                .audit
                .legs
                .last_mut()
                .ok_or_else(|| Fault::refuse("stale_probe"))?;
            require(leg.start_ns.is_some(), "stale_probe")?;
            leg.end_ns = Some(mono_ns());
            Ok(())
        }

        pub(crate) fn seal(&mut self) -> bool {
            let legs = &self.audit.legs;
            if !self.available()
                || self.edge.is_some()
                || self.audit.armed_ns.is_some()
                || legs.len() != PAIRS * 2
                || !legs.iter().any(|leg| leg.enter && leg.point == self.click)
                || legs.iter().enumerate().any(|(i, l)| {
                    let (Some(start), Some(end)) = (l.start_ns, l.end_ns) else {
                        return true;
                    };
                    l.enter != (i % 2 == 0)
                        || start < l.motion_ns
                        || end.saturating_sub(start) < OBSERVE.as_nanos() as u64
                        || legs[..i].iter().any(|prior| {
                            prior.point == l.point
                                || prior.wire >= l.wire
                                || prior.end_ns.is_none_or(|t| t > l.motion_ns)
                        })
                })
            {
                return false;
            }
            self.audit.armed_ns = Some(mono_ns());
            true
        }

        pub(crate) fn bind(
            &mut self,
            probe: &mut HoverQualification<'_>,
            stamp: Stamp,
            geometry: u64,
        ) -> Result<()> {
            self.identity(probe.damage.x, probe.witness, geometry)?;
            require(
                self.audit.armed_ns.is_some()
                    && self.audit.motion_ns.is_none()
                    && self.stamp == stamp
                    && probe.hit.point == self.click
                    && probe.hit.windows == [self.witness.xid]
                    && probe.damage.drawable == self.witness.xid,
                "stale_probe",
            )?;
            if !self.baseline.same_rgb(&probe.baseline) {
                self.revoke("pixels");
            }
            require(self.audit.taint.is_none(), "canvas_coverage")?;
            self.auxiliary = Some(probe.damage.id);
            probe.canvas = Some(if self.available() {
                Calibration::Armed
            } else {
                Calibration::Revoked
            });
            Ok(())
        }

        pub(crate) fn replace_probe(&mut self, wake: Option<&HoverDamage<'_>>) {
            self.auxiliary = wake.map(|watch| watch.id);
        }

        pub(crate) fn actual(&mut self, probe: &HoverQualification<'_>) {
            self.audit.motion_ns = Some(mono_ns());
            self.edge = Some(Edge::new(probe.damage.motion, probe.hit.point, true));
        }

        pub(crate) fn qualified(&mut self) {
            // This records a provisional decision. Replay and the final grab
            // can still require the remainder of the dwell or refuse input.
            self.audit.qualified_ns = Some(mono_ns());
        }

        pub(crate) fn final_check(&mut self, x: &X, w: &Witness, geometry: u64) -> Result<bool> {
            self.identity(x, w, geometry)?;
            self.landed(x)?;
            require(self.audit.taint.is_none(), "canvas_coverage")?;
            self.sample(x)?;
            Ok(self.available())
        }

        pub(crate) fn press(&mut self, early: bool) -> Result<()> {
            require(
                self.audit.taint.is_none() && (!early || self.available()),
                "canvas_coverage",
            )?;
            self.edge = None;
            self.audit.early = early;
            self.audit.button_ns = Some(mono_ns());
            Ok(())
        }
    }

    // The usual wake path consumes a matching DAMAGE. Preserve the event
    // itself for the independent, ordered departure guard.
    pub(crate) fn wait(x: &X, until: Instant, pending: &mut Vec<Event>) -> Result<bool> {
        if DROP_WAIT.take() {
            return Ok(false);
        }
        let Some((event, _)) = wait_x_event(x, until, None)? else {
            return Ok(false);
        };
        pending.push(event);
        Ok(true)
    }

    pub(super) fn approach(
        probe: &mut HoverQualification<'_>,
        window: &StepWindow<'_>,
    ) -> Result<bool> {
        let x = probe.damage.x;
        probe.validate_hit()?;
        let mut edge = Edge::new(probe.damage.motion, probe.hit.point, true);
        let mut clean = true;
        for _ in 0..MAX_PENDING_X_EVENTS {
            window.check()?;
            require(probe.pending.len() < MAX_PENDING_X_EVENTS, "event_overflow")?;
            let Some((event, sequence)) = x.poll_for_event_with_sequence()? else {
                return Ok(clean && edge.landed && probe.baseline_matches(window)?);
            };
            // Synthetic input and interference already queued behind the motion
            // owe this hover the full dwell. Only the initial DamageCreate
            // notification may precede the checked wire sequence.
            if event.raw_response_type() & 0x80 != 0 {
                clean = false;
            } else if probe.damage.own_damage(&event).is_some() {
                clean &= sequence < probe.damage.motion;
            } else {
                match &event {
                    Event::EnterNotify(_) | Event::LeaveNotify(_) | Event::MotionNotify(_) => {
                        clean &= sequence == probe.damage.motion
                            && edge.accept(&event, probe.witness.xid, root(x));
                    }
                    Event::Error(_)
                    | Event::Unknown(_)
                    | Event::MappingNotify(_)
                    | Event::VisibilityNotify(_)
                    | Event::CirculateNotify(_)
                    | Event::ConfigureNotify(_)
                    | Event::CreateNotify(_)
                    | Event::DestroyNotify(_)
                    | Event::GravityNotify(_)
                    | Event::MapNotify(_)
                    | Event::ReparentNotify(_)
                    | Event::UnmapNotify(_)
                    | Event::FocusIn(_)
                    | Event::FocusOut(_)
                    | Event::PropertyNotify(_) => clean = false,
                    _ => {}
                }
            }
            probe.pending.push(event);
        }
        Err(Fault::refuse("event_overflow"))
    }
}

/// Isolated Lab builds only: H0 stays off in release. One bounded, ordered
/// tracker on the authority reader follows a pointer that already rests on an
/// owned hit after a checked press. It is armed under the grab of that press,
/// before any baseline, and lives until the first unaccounted event. A sealed
/// certificate lets one later click at the same point skip its motion and
/// hover wait. It never presses, settles or stands in for F, G or J.
#[cfg(test)]
pub(crate) mod rest {
    use super::*;
    use crate::action::mono_ns;
    use std::cell::Cell;

    /// Immobility, idle input and an unchanged R before the press.
    pub(crate) const REST: Duration = HOVER_DWELL;
    /// No baseline older than this is credited.
    pub(crate) const EXPIRY: Duration = Duration::from_secs(10);
    /// Ordered events one tracker accounts for before it gives up.
    pub(crate) const MAX_EVENTS: usize = 4096;
    /// A motion was requested, delivered or reported inside the bracket.
    pub(crate) const MOTION: &str = "rest_motion_observed";
    /// The bracket did not hold exactly the checked press and release.
    pub(crate) const REQUESTS: &str = "rest_request_count";

    thread_local! {
        /// End part of the observer's lifetime before the next coverage check.
        pub(crate) static LOSE: Cell<Option<&'static str>> = const { Cell::new(None) };
        /// Change what the next no-motion delivery really sends.
        pub(crate) static MUTANT: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    /// On every window of the hit path. The deepest reports each motion
    /// inside it and every path window reports the pointer leaving.
    pub(crate) fn mask() -> EventMask {
        EventMask::ENTER_WINDOW
            | EventMask::LEAVE_WINDOW
            | EventMask::POINTER_MOTION
            | EventMask::STRUCTURE_NOTIFY
            | EventMask::FOCUS_CHANGE
    }

    pub(crate) fn root_mask() -> EventMask {
        EventMask::SUBSTRUCTURE_NOTIFY
    }

    fn raw_masks() -> [xinput::EventMask; 2] {
        use xinput::XIEventMask as M;
        [
            xinput::EventMask {
                deviceid: xinput::Device::ALL.into(),
                mask: vec![M::HIERARCHY],
            },
            xinput::EventMask {
                deviceid: xinput::Device::ALL_MASTER.into(),
                mask: vec![
                    M::DEVICE_CHANGED
                        | M::RAW_KEY_PRESS
                        | M::RAW_KEY_RELEASE
                        | M::RAW_BUTTON_PRESS
                        | M::RAW_BUTTON_RELEASE
                        | M::RAW_MOTION,
                ],
            },
        ]
    }

    type Region = (u16, u16, u16, u16);

    /// What one sealed interval attests. The ACK of the no-motion press
    /// carries it unchanged.
    #[derive(Clone, Debug, Serialize)]
    pub(crate) struct Certificate {
        /// The DAMAGE object of this tracker, scoped to its reader.
        pub generation: u32,
        pub drawable: u32,
        pub receiver: u32,
        pub point: (i16, i16),
        pub pixel: (u16, u16),
        pub region: Region,
        pub geometry_epoch: u64,
        pub armed_ns: u64,
        /// The later of the baseline capture and the last accounted input.
        pub since_ns: u64,
        pub sealed_ns: u64,
        pub rested_ns: u64,
        pub events: usize,
        pub repaints: u32,
        pub button: u8,
    }

    #[derive(Clone, Default, Debug, Serialize)]
    pub(crate) struct Audit {
        pub generation: u32,
        pub drawable: u32,
        pub armed_ns: u64,
        pub events: usize,
        /// Own paint of known extent that stayed outside R.
        pub repaints: u32,
        /// Own paint inside R that ended a baseline.
        pub resets: u32,
        pub anchors: u32,
        pub presses: u32,
        pub credits: u32,
        pub invalid: Option<&'static str>,
        pub invalid_ns: Option<u64>,
        pub lost: Option<&'static str>,
        pub note_ns: u64,
        pub anchor_ns: u64,
        pub check_ns: u64,
        pub retired: Option<bool>,
    }

    struct Anchor {
        /// A request sent before the capture. Own paint the server reports at
        /// or after it is later than these pixels, or indistinguishable.
        mark: SequenceNumber,
        at: Instant,
        at_ns: u64,
        rgb: Vec<u8>,
    }

    pub(crate) struct Rest {
        pub audit: Audit,
        reader: std::sync::Weak<X>,
        witness: Witness,
        hit: Hit,
        pixel: (u16, u16),
        geometry: Vec<[i32; 5]>,
        geometry_epoch: u64,
        region: Region,
        map: Vec<u8>,
        device: (u16, u16),
        opcode: u8,
        event_type: u8,
        damage: u32,
        // The masks this reader held before, to give back what was added.
        masks: Vec<(u32, EventMask)>,
        raw: bool,
        armed: Instant,
        anchor: Option<Anchor>,
        input: Option<Instant>,
        // The raw edges of this reader's own checked press, in order.
        owed: Vec<(bool, u8)>,
        own: Vec<u16>,
    }

    fn after(sequence: u16, mark: SequenceNumber) -> bool {
        sequence.wrapping_sub(mark as u16) < 0x8000
    }

    impl Rest {
        /// Call under the grab that has just validated the pointer on `hit`
        /// and is about to press. A failure leaves the reader as it was.
        pub(crate) fn arm(
            reader: &std::sync::Arc<X>,
            w: &Witness,
            hit: &Hit,
            pixel: (u16, u16),
            region: Region,
            geometry_epoch: u64,
        ) -> Result<Self> {
            let x = reader.as_ref();
            let (left, top, width, height) = region;
            require(
                pixel.0.checked_sub(left).is_some_and(|dx| dx < width)
                    && pixel.1.checked_sub(top).is_some_and(|dy| dy < height)
                    && hit.windows.first() == Some(&w.xid),
                "rest_binding",
            )?;
            let unavailable = || Fault::refuse("rest_unavailable");
            let extension = x.extension_information("DAMAGE")?.ok_or_else(unavailable)?;
            let version =
                ext_reply(x, &ext_words::<12>(extension.major_opcode, 0, &[1]))?.raw_reply()?;
            require(
                version.len() == 32 && wire_u32(&version, 8) == 1,
                "rest_unavailable",
            )?;
            x.extension_information(xinput::X11_EXTENSION_NAME)?
                .ok_or_else(unavailable)?;
            let xi = xinput::xi_query_version(x, 2, 1)?.reply()?;
            require(
                (xi.major_version, xi.minor_version) >= (2, 1),
                "rest_unavailable",
            )?;
            let map = x.get_pointer_mapping()?.reply()?.map;
            require(map.first() == Some(&1), "unsupported_button")?;
            let device = xtest_device(x, true)?;
            let pointer = x.query_pointer(root(x))?.reply()?;
            require(
                pointer.same_screen
                    && (pointer.root_x, pointer.root_y) == hit.point
                    && u16::from(pointer.mask) == 0,
                "input_state_changed",
            )?;
            let mut rest = Self {
                audit: Audit {
                    drawable: w.xid,
                    armed_ns: mono_ns(),
                    ..Audit::default()
                },
                reader: std::sync::Arc::downgrade(reader),
                witness: w.clone(),
                hit: Hit {
                    point: hit.point,
                    windows: hit.windows.clone(),
                },
                pixel,
                geometry: hit.geometry(x)?,
                geometry_epoch,
                region,
                map,
                device,
                opcode: extension.major_opcode,
                event_type: extension.first_event,
                damage: 0,
                masks: Vec::new(),
                raw: false,
                armed: Instant::now(),
                anchor: None,
                input: None,
                owed: Vec::new(),
                own: Vec::new(),
            };
            if let Err(error) = rest.subscribe(x) {
                rest.retire(x);
                return Err(error);
            }
            rest.armed = Instant::now();
            Ok(rest)
        }

        fn subscribe(&mut self, x: &X) -> Result<()> {
            let windows = self.hit.windows.iter().map(|&id| (id, mask()));
            for (id, wanted) in windows.chain([(root(x), root_mask())]).collect::<Vec<_>>() {
                let prior = x
                    .get_window_attributes(id)?
                    .reply()
                    .map_err(|e| target_error(id, e))?
                    .your_event_mask;
                self.masks.push((id, prior));
                x.change_window_attributes(
                    id,
                    &ChangeWindowAttributesAux::new().event_mask(prior | wanted),
                )?
                .check()
                .map_err(|e| target_error(id, e))?;
            }
            self.raw = true;
            xinput::xi_select_events(x, root(x), &raw_masks())?.check()?;
            // RawRectangles on the witnessed drawable: every paint to it or to
            // an inferior, in its own coordinates.
            let id = x.generate_id().map_err(Fault::runtime)?;
            let create = ext_words::<16>(self.opcode, 1, &[id, self.witness.xid]);
            self.damage = id;
            self.audit.generation = id;
            ext_void(x, &create)?.check()?;
            Ok(())
        }

        fn wanted(&self, x: &X, id: u32) -> EventMask {
            if id == root(x) { root_mask() } else { mask() }
        }

        /// Give back the masks, the raw selection and the DAMAGE object.
        /// Only what this tracker added is removed.
        pub(crate) fn retire(&mut self, x: &X) -> Audit {
            let mut clean = true;
            if self.damage != 0 {
                clean &= ext_void(x, &ext_words::<8>(self.opcode, 2, &[self.damage]))
                    .map_err(ReplyError::from)
                    .and_then(|request| request.check())
                    .is_ok()
                    || self.audit.lost == Some("lost_damage");
                self.damage = 0;
            }
            if std::mem::take(&mut self.raw) {
                let none = raw_masks().map(|mut m| {
                    m.mask = vec![xinput::XIEventMask::from(0u32)];
                    m
                });
                clean &= xinput::xi_select_events(x, root(x), &none)
                    .map_err(ReplyError::from)
                    .and_then(|request| request.check())
                    .is_ok();
            }
            for (id, prior) in std::mem::take(&mut self.masks) {
                let added = u32::from(self.wanted(x, id)) & !u32::from(prior);
                let restored = (|| -> Result<bool> {
                    let current = x.get_window_attributes(id)?.reply()?.your_event_mask;
                    let next = EventMask::from(u32::from(current) & !added);
                    x.change_window_attributes(
                        id,
                        &ChangeWindowAttributesAux::new().event_mask(next),
                    )?
                    .check()?;
                    Ok(x.get_window_attributes(id)?.reply()?.your_event_mask == next)
                })();
                // A window that is gone holds no mask.
                clean &= match restored {
                    Ok(same) => same,
                    Err(error) => {
                        error.code == "stale_target" || xres_vanished(x, id).unwrap_or(false)
                    }
                };
            }
            self.audit.invalid.get_or_insert("retired");
            self.audit.retired = Some(clean);
            self.audit.clone()
        }

        pub(crate) fn invalidate(&mut self, why: &'static str) {
            if self.audit.invalid.is_none() {
                self.audit.invalid = Some(why);
                self.audit.invalid_ns = Some(mono_ns());
            }
            self.anchor = None;
        }

        fn lost(&mut self, why: &'static str) -> Fault {
            self.audit.lost.get_or_insert(why);
            self.invalidate(why);
            Fault::refuse("rest_coverage")
        }

        /// This reader's own checked press and release come next.
        pub(crate) fn pressed(&mut self, button: u8) {
            self.owed = vec![(true, button), (false, button)];
            self.own.clear();
            self.anchor = None;
            self.audit.presses += 1;
        }

        pub(crate) fn wants_anchor(&self) -> bool {
            self.audit.invalid.is_none() && self.owed.is_empty() && self.anchor.is_none()
        }

        /// A fresh baseline of R. Paint already drained is older than it.
        pub(crate) fn anchor(&mut self, x: &X) -> Result<()> {
            let started = Instant::now();
            require(
                std::ptr::eq(self.reader.as_ptr(), x),
                "display_peer_mismatch",
            )?;
            // Never a NoOperation: those mark a recorded bracket.
            let mark = x.get_input_focus()?;
            let (mark, _) = (mark.sequence_number(), mark.reply()?);
            let rgb = captured_region(x, &self.witness, self.region)?;
            self.anchor = Some(Anchor {
                mark,
                at: Instant::now(),
                at_ns: mono_ns(),
                rgb,
            });
            self.audit.anchors += 1;
            self.audit.anchor_ns += started.elapsed().as_nanos() as u64;
            Ok(())
        }

        fn button(&mut self, press: bool, e: &xinput::RawButtonPressEvent) {
            let own = self
                .owed
                .first()
                .is_some_and(|&(edge, button)| edge == press && e.detail == u32::from(button))
                && e.sourceid == self.device.1
                && (e.deviceid == self.device.0 || e.deviceid == self.device.1);
            if own {
                self.owed.remove(0);
                self.own.push(e.sequence);
                self.input = Some(Instant::now());
                self.anchor = None;
            } else {
                self.invalidate("button");
            }
        }

        fn paint(&mut self, raw: &[u8]) {
            if raw.len() != 32 || wire_u32(raw, 8) != self.damage {
                // Another subscription on this reader reports the same paint.
                if raw.len() != 32 {
                    self.invalidate("damage_extent");
                }
                return;
            }
            let w = &self.witness;
            let (x, y, width, height) = (
                wire_u16(raw, 16),
                wire_u16(raw, 18),
                wire_u16(raw, 20),
                wire_u16(raw, 22),
            );
            if raw[1] & 0x7f != 0
                || wire_u32(raw, 4) != w.xid
                || (wire_u16(raw, 28), wire_u16(raw, 30)) != (w.width, w.height)
                || width == 0
                || height == 0
                || x.checked_add(width).is_none_or(|right| right > w.width)
                || y.checked_add(height).is_none_or(|bottom| bottom > w.height)
            {
                self.invalidate("damage_extent");
                return;
            }
            let (left, top, wide, high) = self.region;
            let inside = u32::from(x) < u32::from(left) + u32::from(wide)
                && u32::from(left) < u32::from(x) + u32::from(width)
                && u32::from(y) < u32::from(top) + u32::from(high)
                && u32::from(top) < u32::from(y) + u32::from(height);
            if !inside {
                self.audit.repaints += 1;
            } else if self
                .anchor
                .as_ref()
                .is_some_and(|anchor| after(wire_u16(raw, 2), anchor.mark))
            {
                self.anchor = None;
                self.audit.resets += 1;
            }
        }

        /// Every event the reader drains, in its order.
        pub(crate) fn note(&mut self, event: &Event) {
            let started = Instant::now();
            self.audit.events += 1;
            if self.audit.events > MAX_EVENTS {
                self.invalidate("overflow");
            }
            if event.raw_response_type() & 0x80 != 0 {
                self.invalidate("synthetic");
            } else {
                match event {
                    Event::Unknown(raw) if raw.first() == Some(&self.event_type) => self.paint(raw),
                    Event::MotionNotify(_) => self.invalidate("motion"),
                    Event::EnterNotify(c) | Event::LeaveNotify(c) => {
                        // Only the implicit grab of the accounted press may
                        // cross, and never with a normal crossing.
                        if c.mode == NotifyMode::NORMAL || !self.own.contains(&c.sequence) {
                            self.invalidate("crossing");
                        }
                    }
                    Event::XinputRawMotion(_) => self.invalidate("raw_motion"),
                    Event::XinputRawButtonPress(e) => self.button(true, e),
                    Event::XinputRawButtonRelease(e) => self.button(false, e),
                    Event::XinputRawKeyPress(_) | Event::XinputRawKeyRelease(_) => {
                        self.invalidate("key")
                    }
                    Event::XinputHierarchy(_) | Event::XinputDeviceChanged(_) => {
                        self.invalidate("device")
                    }
                    Event::MappingNotify(_) => self.invalidate("mapping"),
                    Event::FocusIn(_) | Event::FocusOut(_) => self.invalidate("focus"),
                    Event::CirculateNotify(_)
                    | Event::ConfigureNotify(_)
                    | Event::CreateNotify(_)
                    | Event::DestroyNotify(_)
                    | Event::GravityNotify(_)
                    | Event::MapNotify(_)
                    | Event::ReparentNotify(_)
                    | Event::UnmapNotify(_)
                    | Event::VisibilityNotify(_) => self.invalidate("topology"),
                    // A property is no part of the hit, the input or the pixels.
                    Event::PropertyNotify(_) => {}
                    Event::Error(_) => self.invalidate("error"),
                    _ => self.invalidate("unaccounted"),
                }
            }
            self.audit.note_ns += started.elapsed().as_nanos() as u64;
        }

        /// The round trips of the final guard. Call under the grab of the
        /// press with the hit that grab resolved, then drain the reader and
        /// only then `seal`.
        pub(crate) fn check(
            &mut self,
            x: &X,
            w: &Witness,
            hit: Option<&Hit>,
            pixel: (u16, u16),
            region: Region,
            geometry_epoch: u64,
        ) -> Result<()> {
            let started = Instant::now();
            let result = self.checked(x, w, hit, pixel, region, geometry_epoch);
            self.audit.check_ns += started.elapsed().as_nanos() as u64;
            result
        }

        fn checked(
            &mut self,
            x: &X,
            w: &Witness,
            hit: Option<&Hit>,
            pixel: (u16, u16),
            region: Region,
            geometry_epoch: u64,
        ) -> Result<()> {
            require(
                std::ptr::eq(self.reader.as_ptr(), x),
                "display_peer_mismatch",
            )?;
            require(self.audit.invalid.is_none(), "rest_invalidated")?;
            require(
                self.witness == *w
                    && self.region == region
                    && self.pixel == pixel
                    && self.geometry_epoch == geometry_epoch,
                "rest_binding",
            )?;
            require(hit == Some(&self.hit), "stale_hover_receiver")?;
            require(self.hit.geometry(x)? == self.geometry, "stale_geometry")?;
            live_identity(x, w)?;
            let pointer = x.query_pointer(root(x))?.reply()?;
            require(
                pointer.same_screen
                    && (pointer.root_x, pointer.root_y) == self.hit.point
                    && u16::from(pointer.mask) == 0,
                "rest_pointer",
            )?;
            require(
                x.get_pointer_mapping()?.reply()?.map == self.map,
                "unsupported_button",
            )?;
            require(
                xtest_device(x, true)? == self.device,
                "invalid_input_device",
            )?;
            match LOSE.take() {
                Some("damage") => {
                    ext_void(x, &ext_words::<8>(self.opcode, 2, &[self.damage]))?.check()?;
                }
                Some("mask") => {
                    let id = *self.hit.windows.last().unwrap();
                    let current = x.get_window_attributes(id)?.reply()?.your_event_mask;
                    let kept = u32::from(current) & !u32::from(EventMask::POINTER_MOTION);
                    let aux = ChangeWindowAttributesAux::new().event_mask(EventMask::from(kept));
                    x.change_window_attributes(id, &aux)?.check()?;
                }
                Some("raw") => {
                    let none = raw_masks().map(|mut m| {
                        m.mask = vec![xinput::XIEventMask::from(0u32)];
                        m
                    });
                    xinput::xi_select_events(x, root(x), &none)?.check()?;
                }
                _ => {}
            }
            // A checked DamageSubtract proves the subscription is still live.
            match ext_void(x, &ext_words::<16>(self.opcode, 3, &[self.damage]))?.check() {
                Ok(()) => (),
                Err(ReplyError::X11Error(_)) => return Err(self.lost("lost_damage")),
                Err(error) => return Err(error.into()),
            }
            for i in 0..self.masks.len() {
                let id = self.masks[i].0;
                let wanted = self.wanted(x, id);
                let held = x
                    .get_window_attributes(id)?
                    .reply()
                    .map_err(|e| target_error(id, e))?
                    .your_event_mask;
                if held & wanted != wanted {
                    return Err(self.lost("lost_mask"));
                }
            }
            let selected = xinput::xi_get_selected_events(x, root(x))?.reply()?.masks;
            let covered = raw_masks().iter().all(|wanted| {
                let bits = wanted.mask.iter().fold(0, |all, &m| all | u32::from(m));
                selected.iter().any(|held| {
                    held.deviceid == wanted.deviceid
                        && held.mask.iter().fold(0, |all, &m| all | u32::from(m)) & bits == bits
                })
            });
            if !covered {
                return Err(self.lost("lost_raw"));
            }
            // The 16-bit order of an event against the baseline holds only
            // while fewer than half its range of requests separates them.
            let now = x.get_input_focus()?;
            let (now, _) = (now.sequence_number(), now.reply()?);
            if self
                .anchor
                .as_ref()
                .is_some_and(|anchor| now.saturating_sub(anchor.mark) >= 0x8000)
            {
                return Err(self.lost("lost_order"));
            }
            Ok(())
        }

        /// No I/O. `pixels` is the whole pre-button R of this grab, captured
        /// before `check`, with the reader drained since.
        pub(crate) fn seal(&mut self, pixels: &[u8]) -> Result<Certificate> {
            require(self.audit.invalid.is_none(), "rest_invalidated")?;
            require(self.owed.is_empty(), "rest_input_pending")?;
            let anchor = self
                .anchor
                .as_ref()
                .ok_or_else(|| Fault::refuse("rest_unanchored"))?;
            require(anchor.rgb == pixels, "rest_pixels")?;
            let now = Instant::now();
            require(now.duration_since(anchor.at) <= EXPIRY, "rest_expired")?;
            let (since, since_ns) = match self.input {
                Some(input) if input > anchor.at => (
                    input,
                    anchor.at_ns + input.duration_since(anchor.at).as_nanos() as u64,
                ),
                _ => (anchor.at, anchor.at_ns),
            };
            let rested = now.duration_since(since.max(self.armed));
            require(rested >= REST, "rest_short")?;
            self.audit.credits += 1;
            Ok(Certificate {
                generation: self.damage,
                drawable: self.witness.xid,
                receiver: *self.hit.windows.last().unwrap(),
                point: self.hit.point,
                pixel: self.pixel,
                region: self.region,
                geometry_epoch: self.geometry_epoch,
                armed_ns: self.audit.armed_ns,
                since_ns,
                sealed_ns: mono_ns(),
                rested_ns: rested.as_nanos() as u64,
                events: self.audit.events,
                repaints: self.audit.repaints,
                button: 1,
            })
        }
    }

    impl Drop for Rest {
        /// A tracker dropped without `retire`, on an early exit or an unwind,
        /// still gives its subscriptions back while its reader lives.
        fn drop(&mut self) {
            if (self.damage != 0 || self.raw || !self.masks.is_empty())
                && let Some(x) = self.reader.upgrade()
            {
                self.retire(&x);
            }
        }
    }

    /// Two checked NoOperation requests around the press and the release.
    /// The server records both with their sequence numbers.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Markers(u32, u32);

    /// What this client sends between the markers: the first marker's own
    /// round trip, then the press and the release with one round trip each.
    const ENCLOSED: u32 = 5;

    /// Exactly one checked press and one checked release of a button the
    /// pointer already rests on, between two markers. The release follows a
    /// failed press. Each request completes before the next is sent: this
    /// X.Org build corrupts its heap when a recorded marker shares a batch
    /// with XTEST input.
    pub(crate) fn press_release(x: &X, button: u8, point: (i16, i16)) -> Result<Markers> {
        let mutant = MUTANT.take();
        let fake = |kind| -> Result<(SequenceNumber, Result<()>)> {
            let request = xtest::fake_input(x, kind, button, 0, root(x), 0, 0, 0)?;
            let sequence = request.sequence_number();
            Ok((sequence, request.check().map_err(Fault::from)))
        };
        if mutant == Some("motion") {
            // The count between the markers still holds.
            inject(x, MOTION_NOTIFY_EVENT, 0, point)?;
        }
        let first = record_marker(x)?;
        if mutant == Some("extra") {
            inject(x, MOTION_NOTIFY_EVENT, 0, point)?;
        }
        let (press, pressed) = fake(BUTTON_PRESS_EVENT)?;
        let (release, released) = if mutant == Some("held") {
            (press + 2, Ok(()))
        } else {
            fake(BUTTON_RELEASE_EVENT)?
        };
        pressed.and(released)?;
        let last = record_marker(x)?;
        let pointer = x.query_pointer(root(x))?.reply()?;
        require(u16::from(pointer.mask) == 0, "pointer_release_unproved")?;
        require(
            pointer.same_screen && (pointer.root_x, pointer.root_y) == point,
            MOTION,
        )?;
        require(
            press as u32 == first.wrapping_add(2)
                && release == press + 2
                && last.wrapping_sub(first) == ENCLOSED + 1,
            REQUESTS,
        )?;
        Ok(Markers(first, last))
    }

    /// What the server recorded inside the bracket.
    #[derive(Clone, Debug, Serialize)]
    pub(crate) struct Proof {
        /// Input requests of this client between its two inner markers: the
        /// checked press and the checked release.
        pub requests: u32,
        /// Every request the server read from this client between them.
        pub enclosed: u32,
        /// Core or XI2 button edges delivered to the scoped receiver.
        pub delivered: usize,
    }

    impl InputRecord {
        pub(crate) fn start_rest(connect: impl FnOnce() -> Result<X>) -> Result<Self> {
            Self::open(connect, true)
        }
    }

    // A normal crossing or any motion delivered to a client moved the pointer
    // or the windows under it. The implicit grab of a press crosses otherwise.
    fn motion_free(mut data: &[u8], xi: u8, headers_only: bool) -> Result<()> {
        while !data.is_empty() {
            require(data.len() >= 32, "invalid_input_record")?;
            let (len, kind, mode) = if data[0] & 0x7f == GE_GENERIC_EVENT {
                let wire = 32 + 4 * wire_u32(data, 4) as usize;
                let len = if headers_only { 32 } else { wire };
                let kind = if data[1] == xi { wire_u16(data, 8) } else { 0 };
                (len, kind, data[18])
            } else {
                (32, u16::from(data[0] & 0x7f), data[30])
            };
            require(data.len() >= len, "invalid_input_record")?;
            let moved = match kind {
                6 | 17 => true,
                7 | 8 => mode == 0,
                _ => false,
            };
            require(!moved, MOTION)?;
            data = &data[len..];
        }
        Ok(())
    }

    impl RecordedInput {
        /// As `prove`, and more. Between the inner markers the server read
        /// exactly this client's press and release with their round trips,
        /// it delivered both button edges there and nowhere else, no other
        /// client's marker fell inside the bracket, and no motion was
        /// delivered to any client or reported raw.
        pub(crate) fn prove_rest(self, markers: Markers) -> Result<Proof> {
            let _deadline = XDeadline::limit();
            let invalid = || Fault::refuse("invalid_input_record");
            require(self.record.motionless, "invalid_input_record")?;
            let end = self.end.ok_or_else(invalid)?;
            let (mut started, mut ended) = (false, false);
            // Inner markers seen so far.
            let mut inner = 0;
            let mut bytes = 0;
            let mut delivered = Vec::new();
            for _ in 0..MAX_RECORD_REPLIES {
                let packet = self
                    .record
                    .observer
                    .wait_for_reply_or_error(self.record.sequence)?;
                bytes += packet.len();
                require(bytes <= MAX_RECORD_BYTES, "invalid_input_record")?;
                let data = record_payload(&packet)?;
                let client = wire_u32(&packet, 12);
                match packet[1] {
                    RECORD_FROM_CLIENT if client == self.host => {
                        let (marks, remainder) = data.as_chunks::<8>();
                        require(
                            packet[8] == RECORD_SEQUENCE && packet[9] == 0 && remainder.is_empty(),
                            "invalid_input_record",
                        )?;
                        for mark in marks {
                            require(
                                mark[4] == NO_OPERATION_REQUEST && wire_u16(mark, 6) == 1,
                                "invalid_input_record",
                            )?;
                            let sequence = wire_u32(mark, 0);
                            if sequence == self.begin {
                                require(!started, "invalid_input_record")?;
                                started = true;
                            } else if sequence == end {
                                require(started && !ended && inner == 2, "invalid_input_record")?;
                                ended = true;
                            } else if started && !ended {
                                // The press and release are delivered between
                                // the two inner markers, never around them.
                                let edges = if inner == 0 { 0 } else { self.expected.len() };
                                require(
                                    inner < 2
                                        && sequence == [markers.0, markers.1][inner]
                                        && delivered.len() == edges,
                                    REQUESTS,
                                )?;
                                inner += 1;
                            }
                        }
                    }
                    RECORD_FROM_SERVER if started && !ended => {
                        require(
                            packet[8] == RECORD_SEQUENCE && packet[9] == 0 && client != 0,
                            "invalid_input_record",
                        )?;
                        motion_free(data, self.record.xi, self.record.delivery_headers_only)?;
                        let before = delivered.len();
                        self.prove_events(data, client, &mut delivered)?;
                        require(delivered.len() == before || inner == 1, REQUESTS)?;
                    }
                    RECORD_FROM_SERVER | RECORD_FROM_CLIENT if !started || ended => (),
                    RECORD_END => {
                        require(
                            started && ended && data.is_empty() && packet[9] == 0,
                            "invalid_input_record",
                        )?;
                        // Between the two recorded markers the server read
                        // this client's two inputs and their round trips.
                        let enclosed = markers.1.wrapping_sub(markers.0).wrapping_sub(1);
                        require(enclosed == ENCLOSED, REQUESTS)?;
                        self.prove_raw(&delivered)?;
                        return Ok(Proof {
                            requests: (enclosed - 1) / 2,
                            enclosed,
                            delivered: delivered.len(),
                        });
                    }
                    // Another client's recorded marker inside the bracket.
                    RECORD_FROM_CLIENT => return Err(Fault::refuse("foreign_input_request")),
                    _ => return Err(invalid()),
                }
            }
            Err(invalid())
        }
    }
}

fn live_identity(x: &X, witness: &Witness) -> Result<()> {
    require(
        process_identity(witness.pid)? == (witness.start_time, witness.executable.clone()),
        "stale_process",
    )?;
    live(x, witness, false)
}

pub(crate) fn program_hit(
    x: &X,
    w: &Witness,
    px: u16,
    py: u16,
    owned: impl Fn(u32) -> bool,
) -> Result<Hit> {
    let hit = hit_path(x, w, px, py)?;
    for &id in &hit.windows {
        require(client_pid(x, id)?.is_some_and(&owned), "foreign_receiver")?;
    }
    Ok(hit)
}

fn hit_path(x: &X, w: &Witness, px: u16, py: u16) -> Result<Hit> {
    require(px < w.width && py < w.height, "outside_viewport")?;
    let pos = (
        i16::try_from(i32::from(w.x) + i32::from(px)).map_err(Fault::runtime)?,
        i16::try_from(i32::from(w.y) + i32::from(py)).map_err(Fault::runtime)?,
    );
    let mut id = root(x);
    let mut windows = Vec::new();
    for _ in 0..32 {
        if id == w.xid || !windows.is_empty() {
            windows.push(id);
        }
        let child = x
            .translate_coordinates(root(x), id, pos.0, pos.1)?
            .reply()
            .map_err(|e| target_error(id, e))?
            .child;
        if child == 0 {
            require(!windows.is_empty(), "foreign_receiver")?;
            return Ok(Hit {
                point: pos,
                windows,
            });
        }
        id = child;
    }
    Err(Fault::refuse("foreign_receiver"))
}
pub(crate) fn position(x: &X, w: &Witness, px: u16, py: u16) -> Result<()> {
    inject(
        x,
        MOTION_NOTIFY_EVENT,
        0,
        hit(x, w, px, py, |pid| pid == w.pid)?,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HoverMotion {
    X11,
    Cdp,
}

thread_local! {
    static HOVER_RECHECK: std::cell::Cell<Option<[i64; 2]>> = const { std::cell::Cell::new(None) };
}

/// Reuse the authority's original X11 binding without moving the pointer again.
// Kept for the X86E-r2 Lab alignment unit after 793d113 restored the hosted-proven cdp.rs; no caller today.
#[allow(dead_code)]
pub(crate) fn recheck_owned_hover(
    screen: [i64; 2],
    motion: impl FnOnce() -> Result<HoverMotion>,
) -> Result<()> {
    struct Restore(Option<[i64; 2]>);
    impl Drop for Restore {
        fn drop(&mut self) {
            HOVER_RECHECK.set(self.0);
        }
    }
    let _restore = Restore(HOVER_RECHECK.replace(Some(screen)));
    require(motion()? == HoverMotion::X11, "stale_geometry")
}

/// Move on the owned display with no button injection and prove the root landing.
pub(crate) fn owned_hover_motion(
    x: &X,
    w: &Witness,
    center: [i64; 2],
    authority_live: impl FnOnce() -> Result<()>,
) -> Result<HoverMotion> {
    grabbed(x, || {
        require(
            !browser_surface(x, w)?
                .iter()
                .any(|&rect| covers(rect, center)),
            "stale_browser_target",
        )?;
        let [px, py] =
            center.map(|coord| u16::try_from(coord).map_err(|_| Fault::refuse("stale_geometry")));
        let (px, py) = (px?, py?);
        let point = hit(x, w, px, py, |pid| pid == w.pid)?;
        let root = root(x);
        let pointer = x.query_pointer(root)?.reply()?;
        require(
            pointer.same_screen
                && u16::from(pointer.mask) == 0
                && x.query_keymap()?.reply()?.keys == [0; 32],
            "stale_focus",
        )?;
        pointer_idle(x, w.xid)?;
        let at_point = (pointer.root_x, pointer.root_y) == point;
        if let Some(screen) = HOVER_RECHECK.get() {
            require(
                at_point && [i64::from(point.0), i64::from(point.1)] == screen,
                "stale_geometry",
            )?;
            authority_live()?;
            return Ok(HoverMotion::X11);
        }
        let use_cdp = at_point
            || x.extension_information(xtest::X11_EXTENSION_NAME)?
                .is_none();
        authority_live()?;
        if use_cdp {
            return Ok(HoverMotion::Cdp);
        }
        position(x, w, px, py)?;
        let after = x.query_pointer(root)?.reply()?;
        require(
            after.same_screen
                && (after.root_x, after.root_y) == point
                && u16::from(after.mask) == 0,
            "stale_geometry",
        )?;
        Ok(HoverMotion::X11)
    })
}

/// Move inside the witnessed window, then press and always release button 1.
pub fn click(x: &X, w: &Witness, px: u16, py: u16) -> Result<()> {
    click_at(x, hit(x, w, px, py, |pid| pid == w.pid)?)
}
pub(crate) fn click_at(x: &X, pos: (i16, i16)) -> Result<()> {
    inject(x, MOTION_NOTIFY_EVENT, 0, pos)?;
    button(x, 1, || Ok(()))
}

fn button(x: &X, detail: u8, held: impl FnOnce() -> Result<()>) -> Result<()> {
    let result = inject(x, BUTTON_PRESS_EVENT, detail, (0, 0)).and_then(|_| held());
    result.and(inject(x, BUTTON_RELEASE_EVENT, detail, (0, 0)))
}

/// The private X server behind a connection that may still hold a button down.
pub(crate) struct ButtonServer(OwnedFd);

impl ButtonServer {
    fn pin(x: &X) -> Result<Self> {
        let peer = socket_peercred(&x.stream().0).map_err(Fault::runtime)?;
        let pid = peer.pid.as_raw_pid() as u32;
        let birth = start(pid)?;
        let server = pidfd_open(peer.pid, PidfdFlags::empty()).map_err(Fault::runtime)?;
        require(
            peer.uid == getuid() && start(pid)? == birth,
            "display_peer_mismatch",
        )?;
        // A reply after the pin proves that the peer kept its PID until then.
        x.get_input_focus()?.reply()?;
        Ok(Self(server))
    }

    /// Kill the server and prove its exit. No button outlives its server.
    pub(crate) fn stop(&self, until: Instant) -> Result<()> {
        match pidfd_send_signal(&self.0, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => {}
            Err(error) => return Err(Fault::cleanup(error)),
        }
        let mut exit = [PollFd::new(&self.0, PollFlags::IN)];
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match poll(&mut exit, Some(&left.try_into().map_err(Fault::cleanup)?)) {
                Ok(0) => return Err(Fault::cleanup("display exit unproved")),
                Ok(_) if exit[0].revents().contains(PollFlags::IN) => return Ok(()),
                Ok(_) => return Err(Fault::cleanup("display exit unreadable")),
                Err(Errno::INTR) => {}
                Err(error) => return Err(Fault::cleanup(error)),
            }
        }
    }
}

/// An HTML drag runs in Chrome's own X11 loop, which a server grab stops.
struct BrowserDrag<'a> {
    w: &'a Witness,
    selection: Atom,
    owner: Window,
}

impl<'a> BrowserDrag<'a> {
    fn watch(x: &X, w: &'a Witness) -> Result<Self> {
        let selection = x.intern_atom(false, b"XdndSelection")?.reply()?.atom;
        let owner = x.get_selection_owner(selection)?.reply()?.owner;
        Ok(Self {
            w,
            selection,
            owner,
        })
    }

    /// Rest at `end` without the grab until the page can answer the drag it
    /// started, or until it has started none. Then retake the grab and recheck.
    fn rest(&self, x: &X, end: (i16, i16)) -> Result<()> {
        ServerGrab(Some(x)).release()?;
        let rested = (|| {
            let mut until = Instant::now() + DRAG_START;
            let mut started = false;
            while Instant::now() < until {
                crate::authority::require_child_room(DRAG_RELEASE)?;
                if !started {
                    let owner = x.get_selection_owner(self.selection)?.reply()?.owner;
                    started = owner != 0
                        && owner != self.owner
                        && client_pid(x, owner)? == Some(self.w.pid);
                    if started {
                        until = Instant::now() + DRAG_ACCEPT;
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        })();
        (|| -> Result<()> {
            x.grab_server()?.check()?;
            Ok(())
        })()
        .inspect_err(|_| disconnect(x))?;
        rested.and_then(|()| self.recheck(x, end))
    }

    /// Any foreign window over the browser refuses the drop, even one that only
    /// takes input. The browser's own drag image may cover it, but no other popup.
    fn recheck(&self, x: &X, end: (i16, i16)) -> Result<()> {
        live_identity(x, self.w)?;
        browser_surface(x, self.w)?;
        let owned = |id| require(client_pid(x, id)? == Some(self.w.pid), "foreign_receiver");
        owned(focus(x, self.w.xid)?)?;
        let atom = |name| Ok::<_, Fault>(x.intern_atom(false, name)?.reply()?.atom);
        let kind = atom(b"_NET_WM_WINDOW_TYPE")?;
        let image = atom(b"_NET_WM_WINDOW_TYPE_DND")?;
        overlaps(x, self.w, true, |id, _| {
            owned(id)?;
            let property = x
                .get_property(false, id, kind, AtomEnum::ATOM, 0, 1)?
                .reply()?;
            require(
                property.bytes_after == 0 && property.value32().is_some_and(|v| v.eq([image])),
                "unproved_browser_popup",
            )?;
            Ok(true)
        })?;
        // The drag image hides the browser from a hit test that starts at the root.
        let mut id = self.w.xid;
        for depth in 0.. {
            require(depth < 32, "foreign_receiver")?;
            id = x
                .translate_coordinates(root(x), id, end.0, end.1)?
                .reply()?
                .child;
            if id == 0 {
                break;
            }
            owned(id)?;
        }
        let pointer = x.query_pointer(root(x))?.reply()?;
        require(
            pointer.same_screen
                && (pointer.root_x, pointer.root_y) == end
                && pointer.mask == KeyButMask::BUTTON1
                && x.query_keymap()?.reply()?.keys == [0; 32],
            "input_state_changed",
        )?;
        crate::authority::authority_live()
    }
}

pub(crate) struct PointerInput {
    start: (i16, i16),
    path: Vec<(i16, i16)>,
    clicks: Vec<u8>,
    double_click: bool,
}

impl PointerInput {
    /// Certify every point crossed, including points between injected move events.
    pub(crate) fn prepare(
        x: &X,
        w: &Witness,
        action: PointerAction,
        owned: impl Fn(u32) -> bool,
    ) -> Result<Self> {
        let to = action.destination();
        let from = match action {
            PointerAction::Drag(from, _) => from,
            _ => to,
        };
        let start = program_hit(x, w, from.0, from.1, &owned)?.point;
        let mut path = Vec::new();
        let (dx, dy) = (
            i32::from(to.0) - i32::from(from.0),
            i32::from(to.1) - i32::from(from.1),
        );
        let steps = dx.abs().max(dy.abs());
        for i in 1..=steps {
            let px = (i32::from(from.0) + (i * dx).div_euclid(steps)) as u16;
            let py = (i32::from(from.1) + (i * dy).div_euclid(steps)) as u16;
            let hit = program_hit(x, w, px, py, &owned)?;
            if i % 8 == 0 || i == steps {
                path.push(hit.point);
            }
        }
        let logical = match action {
            PointerAction::Scroll(_, dx, dy) => {
                let horizontal =
                    std::iter::repeat_n(if dx < 0 { 6 } else { 7 }, usize::from(dx.unsigned_abs()));
                let vertical =
                    std::iter::repeat_n(if dy < 0 { 4 } else { 5 }, usize::from(dy.unsigned_abs()));
                vertical.chain(horizontal).collect()
            }
            PointerAction::Drag(..) => vec![1],
            PointerAction::DoubleClick(..) => vec![1, 1],
            PointerAction::RightClick(..) => vec![3],
        };
        let mapping = x.get_pointer_mapping()?.reply()?.map;
        let clicks = logical
            .into_iter()
            .map(|logical| {
                mapping
                    .iter()
                    .position(|&b| b == logical)
                    .and_then(|i| u8::try_from(i + 1).ok())
                    .ok_or_else(|| Fault::refuse("unsupported_button"))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            start,
            path,
            clicks,
            double_click: matches!(action, PointerAction::DoubleClick(_)),
        })
    }

    pub(crate) fn event_count(&self) -> usize {
        1 + self.path.len() + self.clicks.len() * 2
    }

    /// `browser` is the owned Browser window of a drag, never another gesture,
    /// with the slot that keeps its server while the button may be down.
    pub(crate) fn deliver(
        &self,
        x: &X,
        browser: Option<(&Witness, &mut Option<ButtonServer>)>,
    ) -> Result<()> {
        if let Some((w, held)) = browser {
            // Stop X work at the work cutoff. The reserve after it belongs to `held`.
            let previous = END.get();
            END.set(previous.map(crate::authority::before_work_end));
            let result = self.drag_browser(x, w, held);
            if held.is_some() {
                disconnect(x);
            }
            END.set(previous);
            return result;
        }
        inject(x, MOTION_NOTIFY_EVENT, 0, self.start)?;
        let start = Instant::now();
        for (index, &detail) in self.clicks.iter().enumerate() {
            if self.double_click && index == 1 {
                // Give the server distinct event times for the two genuine clicks.
                std::thread::sleep(Duration::from_millis(25));
            }
            button(x, detail, || {
                for &point in &self.path {
                    #[cfg(test)]
                    require(!tests::FAIL_DRAG_MOVE.replace(false), "delivery_uncertain")?;
                    inject(x, MOTION_NOTIFY_EVENT, 0, point)?;
                }
                Ok(())
            })?;
        }
        require(
            !self.double_click || start.elapsed() < Duration::from_millis(200),
            "double_click_interval_unproved",
        )?;
        require(
            u16::from(x.query_pointer(root(x))?.reply()?.mask) == 0,
            "pointer_release_unproved",
        )
    }

    /// `held` is set before the press and cleared only by a proved release.
    fn drag_browser(&self, x: &X, w: &Witness, held: &mut Option<ButtonServer>) -> Result<()> {
        let [button] = self.clicks[..] else {
            return Err(Fault::refuse("unsupported_button"));
        };
        inject(x, MOTION_NOTIFY_EVENT, 0, self.start)?;
        let drag = BrowserDrag::watch(x, w)?;
        *held = Some(ButtonServer::pin(x)?);
        let end = *self.path.last().unwrap_or(&self.start);
        let dragged = inject(x, BUTTON_PRESS_EVENT, button, (0, 0))
            .and_then(|()| {
                self.path
                    .iter()
                    .try_for_each(|&point| inject(x, MOTION_NOTIFY_EVENT, 0, point))
            })
            .and_then(|()| drag.rest(x, end));
        if dragged.is_err() {
            // Release over the source, not over an unproved receiver.
            inject(x, MOTION_NOTIFY_EVENT, 0, self.start)?;
        }
        inject(x, BUTTON_RELEASE_EVENT, button, (0, 0))?;
        require(
            u16::from(x.query_pointer(root(x))?.reply()?.mask) == 0,
            "pointer_release_unproved",
        )?;
        *held = None;
        dragged
    }
}

/// A hold moves in steps this far apart in time.
const HOLD_STEP_MS: u32 = 8;

/// Lets go of what a hold may press when this process, or its connection, is lost before it does.
/// The server keeps a key down after the client that pressed it is gone.
struct Backstop {
    // Its socket belongs to the child, which writes the releases once our end of the pipe closes.
    _x: X,
    child: Child,
}

impl Backstop {
    fn arm(x: X, held: impl Iterator<Item = (u8, u8)>) -> Result<Self> {
        let opcode = x
            .extension_information(xtest::X11_EXTENSION_NAME)?
            .ok_or_else(|| Fault::refuse("xtest_unavailable"))?
            .major_opcode;
        let mut releases = Vec::new();
        for (kind, detail) in held {
            let request = xtest::FakeInputRequest {
                type_: kind + 1,
                detail,
                time: 0,
                root: root(&x),
                root_x: 0,
                root_y: 0,
                deviceid: 0,
            };
            releases.extend_from_slice(&request.serialize(opcode).0[0]);
        }
        let socket = x.stream().0.as_fd().try_clone_to_owned()?;
        let child = Command::new("/bin/sh")
            // The server drops what it has not read yet from a socket that is already closed.
            .args(["-c", "/usr/bin/tail -c 4096; /usr/bin/sleep 1"])
            .env_clear()
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(socket)
            .stderr(Stdio::null())
            .spawn()?;
        let mut armed = Self { _x: x, child };
        let pipe = armed.child.stdin.as_mut().expect("piped stdin");
        io::Write::write_all(pipe, &releases)?;
        Ok(armed)
    }

    fn fire(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

impl Drop for Backstop {
    fn drop(&mut self) {
        // The group goes before the pipe closes, so no late release meets the next input.
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = kill_process_group(Pid::from_child(&self.child), Signal::KILL);
            let _ = self.child.wait();
        }
    }
}

/// What a hold sent before everything it pressed was up again.
#[derive(Default, Serialize)]
pub(crate) struct Held {
    ms: u64,
    moved: [i32; 2],
    taps: usize,
    #[serde(skip)]
    pub(crate) events: usize,
    /// The program had taken the pointer, so the hold went to no place.
    grabbed: bool,
    /// Why it ended before its time.
    #[serde(skip_serializing_if = "Option::is_none")]
    stopped: Option<String>,
}

fn millis(ms: u32) -> Duration {
    Duration::from_millis(ms.into())
}

/// One event of a hold after everything is down. The code of a motion says whether it is relative.
struct Planned {
    at: Duration,
    kind: u8,
    code: u8,
    to: (i16, i16),
}

impl Planned {
    fn steps(ms: u16, code: u8, mut to: impl FnMut(i32, i32) -> (i16, i16)) -> Vec<Self> {
        let n = u32::from(ms).div_ceil(HOLD_STEP_MS);
        let step = |i| Self {
            at: millis(u32::from(ms) * i / n),
            kind: MOTION_NOTIFY_EVENT,
            code,
            to: to(i as i32, n as i32),
        };
        let steps = (1..=n).map(step);
        steps
            .filter(|step| (code, step.to) != (1, (0, 0)))
            .collect()
    }

    fn places(&self) -> bool {
        (self.kind, self.code) == (MOTION_NOTIFY_EVENT, 0)
    }
}

/// Keys and one button held for a time. Every event is known before the first one is sent.
pub(crate) struct HoldInput {
    start: Option<(i16, i16)>,
    /// Event types and codes, down for the whole time.
    held: Vec<(u8, u8)>,
    plan: Vec<Planned>,
    length: Duration,
    has_path: bool,
    focused: u32,
    grabbed: bool,
    backstop: Backstop,
}

impl HoldInput {
    /// `spare` is another connection to the same display. Nothing is sent yet.
    pub(crate) fn arm(
        x: &X,
        w: &Witness,
        hold: &Hold,
        at: Option<(u16, u16)>,
        spare: X,
    ) -> Result<Self> {
        let find = keycode(x)?;
        let mapping = x.get_pointer_mapping()?.reply()?.map;
        let key = |name: &str| {
            let (code, level) = find(Hold::key(name)?)?;
            require(level == 0, "unsupported_key")?;
            Ok::<_, Fault>((KEY_PRESS_EVENT, code))
        };
        let button = |button: crate::action::Button| {
            let code = mapping.iter().position(|&b| b == button as u8);
            let code = code.and_then(|i| u8::try_from(i + 1).ok());
            Ok::<_, Fault>((
                BUTTON_PRESS_EVENT,
                code.ok_or_else(|| Fault::refuse("unsupported_button"))?,
            ))
        };
        let held = hold.keys.iter().map(|name| key(name));
        let held = held
            .chain(hold.button.map(button))
            .collect::<Result<Vec<_>>>()?;

        let mut plan = Vec::new();
        let place = |(px, py): (u16, u16)| {
            let axis = |origin, p| i16::try_from(i32::from(origin) + i32::from(p));
            match (axis(w.x, px), axis(w.y, py)) {
                (Ok(x), Ok(y)) => Ok((x, y)),
                _ => Err(Fault::refuse("outside_viewport")),
            }
        };
        let points = at.into_iter().chain(hold.path.iter().map(|p| (p.x, p.y)));
        let points = points.map(place).collect::<Result<Vec<_>>>()?;
        if let Some(by) = hold.by {
            let part = |whole: i16, i: i32, n: i32| {
                let sum = |i: i32| (i32::from(whole) * i).div_euclid(n);
                (sum(i) - sum(i - 1)) as i16
            };
            plan = Planned::steps(by.ms.unwrap_or(hold.ms), 1, |i, n| {
                (part(by.dx, i, n), part(by.dy, i, n))
            });
        } else if points.len() > 1 {
            let legs: Vec<_> = points
                .windows(2)
                .map(|leg| {
                    let [x, y] = [0, 1].map(|axis| {
                        let at = |(x, y): (i16, i16)| f64::from([x, y][axis]);
                        (at(leg[0]), at(leg[1]) - at(leg[0]))
                    });
                    (x, y, x.1.hypot(y.1))
                })
                .collect();
            let whole: f64 = legs.iter().map(|leg| leg.2).sum();
            plan = Planned::steps(hold.ms, 0, |i, n| {
                let mut left = whole * f64::from(i) / f64::from(n);
                let (last, before) = legs.split_last().expect("a path has a leg");
                let leg = before.iter().find(|leg| {
                    let here = left <= leg.2;
                    left -= if here { 0.0 } else { leg.2 };
                    here
                });
                let &((x, dx), (y, dy), length) = leg.unwrap_or(last);
                let part = if length > 0.0 {
                    (left / length).min(1.0)
                } else {
                    1.0
                };
                let to = |from: f64, by: f64| (from + by * part).round() as i16;
                (to(x, dx), to(y, dy))
            });
        }
        for tap in &hold.taps {
            let (kind, code) = match (&tap.key, tap.button) {
                (Some(name), _) => key(name)?,
                (None, Some(b)) => button(b)?,
                (None, None) => return Err(Fault::refuse("invalid_hold")),
            };
            let (at, end) = tap.span();
            let tap = |ms, kind| Planned {
                at: millis(ms),
                kind,
                code,
                to: (0, 0),
            };
            plan.extend([tap(at, kind), tap(end, kind + 1)]);
        }
        plan.sort_by_key(|event| event.at);
        let pressed = held.iter().rev().copied();
        let tapped = plan
            .iter()
            .filter(|event| matches!(event.kind, KEY_PRESS_EVENT | BUTTON_PRESS_EVENT))
            .map(|event| (event.kind, event.code));
        Ok(Self {
            start: points.first().copied(),
            backstop: Backstop::arm(spare, tapped.chain(pressed))?,
            held,
            plan,
            length: millis(hold.ms.into()),
            has_path: !hold.path.is_empty(),
            focused: 0,
            grabbed: false,
        })
    }

    /// Certify, under the server grab, where the input goes. Return the requests of the probe.
    pub(crate) fn place(
        &mut self,
        x: &X,
        w: &Witness,
        focused: u32,
        owned: impl Fn(u32) -> bool,
    ) -> Result<[u16; 4]> {
        // A program that took the pointer or the keyboard for itself still reads them.
        let ([a, b], _) = keyboard_probe(x, focused)?;
        let ([c, d], grabbed) = pointer_probe(x, focused)?;
        (self.focused, self.grabbed) = (focused, grabbed);
        let hit = |(px, py): (i16, i16)| {
            let local = |p, origin| u16::try_from(i32::from(p) - i32::from(origin));
            match (local(px, w.x), local(py, w.y)) {
                (Ok(px), Ok(py)) => program_hit(x, w, px, py, &owned).map(drop),
                _ => Err(Fault::refuse("outside_viewport")),
            }
        };
        if grabbed {
            require(!self.has_path, "pointer_grabbed")?;
            self.start = None;
        }
        if let Some(start) = self.start {
            hit(start)?;
            let mut last = start;
            for event in self.plan.iter().filter(|event| event.places()) {
                if event.to != last {
                    hit(event.to)?;
                    last = event.to;
                }
            }
        } else if self.held.iter().any(|e| e.0 == BUTTON_PRESS_EVENT)
            || self
                .plan
                .iter()
                .any(|e| e.kind != KEY_PRESS_EVENT && e.kind != KEY_RELEASE_EVENT)
        {
            let pointer = x.query_pointer(root(x))?.reply()?;
            hit((pointer.root_x, pointer.root_y))
                .map_err(|_| Fault::refuse("pointer_outside_window"))?;
        }
        Ok([a, b, c, d])
    }

    /// Press, move and let go. `first` runs before the first event and `live` before every one.
    /// The server serves other clients meanwhile. An error leaves the release unproved.
    pub(crate) fn deliver(
        &mut self,
        x: &X,
        first: impl FnOnce(),
        owned: impl Fn(u32) -> bool,
        live: impl Fn() -> Result<()>,
    ) -> Result<Held> {
        let mut sent = Held {
            grabbed: self.grabbed,
            ..Held::default()
        };
        // What is down, and how late a tap went down on a busy host.
        let mut down: Vec<(u8, u8, Duration)> = Vec::new();
        let mut began = None;
        let origin = self.start;
        let result = (|| -> Result<()> {
            crate::ipc::proposal_input(|| {
                first();
                began = Some(Instant::now());
                if let Some(start) = self.start {
                    inject(x, MOTION_NOTIFY_EVENT, 0, start)?;
                    sent.events += 1;
                }
                for &(kind, detail) in &self.held {
                    down.push((kind, detail, Duration::ZERO));
                    inject(x, kind, detail, (0, 0))?;
                    sent.events += 1;
                }
                x.ungrab_server()?.check()?;
                Ok(())
            })?;
            let start = *began.insert(Instant::now());
            let wait = |until: Duration| -> Result<()> {
                loop {
                    crate::ipc::proposal_input(&live)?;
                    let focus = x.get_input_focus()?.reply()?.focus;
                    require(
                        focus == self.focused
                            || focus > 1 && client_pid(x, focus)?.is_some_and(&owned),
                        "stale_focus",
                    )?;
                    let left = until.saturating_sub(start.elapsed());
                    if left.is_zero() {
                        return Ok(());
                    }
                    std::thread::sleep(left.min(Duration::from_millis(5)));
                }
            };
            for &Planned { at, kind, code, to } in &self.plan {
                let tap = |held: &&(u8, u8, Duration)| (held.0 + 1, held.1) == (kind, code);
                wait(at + down.iter().find(tap).map_or(Duration::ZERO, |held| held.2))?;
                crate::ipc::proposal_input(|| {
                    if matches!(kind, KEY_PRESS_EVENT | BUTTON_PRESS_EVENT) {
                        down.push((kind, code, start.elapsed().saturating_sub(at)));
                        sent.taps += 1;
                    }
                    inject(x, kind, code, to)
                })?;
                sent.events += 1;
                down.retain(|held| !tap(&held));
                if (kind, code) == (MOTION_NOTIFY_EVENT, 1) {
                    sent.moved[0] += i32::from(to.0);
                    sent.moved[1] += i32::from(to.1);
                } else if let (MOTION_NOTIFY_EVENT, Some(from)) = (kind, origin) {
                    let axis = |from, to| i32::from(to) - i32::from(from);
                    sent.moved = [axis(from.0, to.0), axis(from.1, to.1)];
                }
            }
            wait(self.length)
        })();
        let Some(start) = began else {
            return result.map(|()| sent);
        };
        sent.ms = start.elapsed().as_millis() as u64;
        let up = (|| {
            // The operation can be out of time. What is down still has to come up.
            let _deadline = XDeadline::release();
            for &(kind, detail, _) in down.iter().rev() {
                inject(x, kind + 1, detail, (0, 0))?;
                sent.events += 1;
            }
            require(
                u16::from(x.query_pointer(root(x))?.reply()?.mask) & 0x1f00 == 0
                    && x.query_keymap()?.reply()?.keys == [0; 32],
                "input_release_unproved",
            )
        })();
        if up.is_err() {
            self.backstop.fire();
        }
        up?;
        sent.stopped = result.err().map(|error| error.code);
        Ok(sent)
    }
}

pub fn deliver(x: &X, strokes: &[Stroke]) -> Result<()> {
    let send = |kind, key| -> Result<()> {
        xtest::fake_input(x, kind, key, 0, root(x), 0, 0, 0)?.check()?;
        Ok(())
    };
    for stroke in strokes {
        let mut held = Vec::new();
        let result = (|| {
            for &key in &stroke.codes {
                held.push(key);
                send(KEY_PRESS_EVENT, key)?;
            }
            Ok(())
        })();
        let mut released = Ok(());
        for key in held.into_iter().rev() {
            if let Err(e) = send(KEY_RELEASE_EVENT, key) {
                released = Err(e);
            }
        }
        result.and(released)?;
    }
    Ok(())
}

fn clipboard(x: &X) -> Result<(Atom, Window)> {
    let atom = x.intern_atom(false, b"CLIPBOARD")?.reply()?.atom;
    Ok((atom, x.get_selection_owner(atom)?.reply()?.owner))
}

pub(crate) fn clipboard_vacant(x: &X) -> Result<bool> {
    Ok(clipboard(x)?.1 == 0)
}

/// A newer copy replaces what a program of the same session still offers.
pub(crate) fn clear_clipboard(x: &X) -> Result<()> {
    x.set_selection_owner(0u32, clipboard(x)?.0, 0u32)?
        .check()?;
    Ok(())
}

/// The text that a program of an owned display offers. The connection is only for this transfer.
pub(crate) fn clipboard_text(x: X) -> Result<String> {
    let unproved = "clipboard_source_unproved";
    let utf8 = x.intern_atom(false, b"UTF8_STRING")?.reply()?.atom;
    let window = x.generate_id().map_err(Fault::runtime)?;
    let class = WindowClass::INPUT_ONLY;
    let options = CreateWindowAux::new();
    x.create_window(0, window, root(&x), 0, 0, 1, 1, 0, class, 0, &options)?
        .check()?;
    x.convert_selection(window, clipboard(&x)?.0, utf8, utf8, 0u32)?
        .check()?;
    let until = Instant::now() + Duration::from_millis(650);
    let property = loop {
        match x.poll_for_event()? {
            Some(Event::SelectionNotify(reply)) => break reply.property,
            _ => require(crate::authority::retry_poll(until), unproved)?,
        }
    };
    require(property == utf8, unproved)?;
    let text = x
        .get_property(true, window, utf8, utf8, 0, 1 << 14)?
        .reply()?;
    require(text.type_ == utf8 && text.bytes_after == 0, unproved)?;
    String::from_utf8(text.value).map_err(|_| Fault::refuse(unproved))
}

/// A separate authenticated connection owns the selection only for this transfer.
pub(crate) struct Selection {
    x: X,
    window: Window,
    clipboard: Atom,
    targets: Atom,
    utf8: Atom,
    plain: Atom,
}

impl Selection {
    pub(crate) fn offer(x: X) -> Result<Self> {
        let atom = |name| Ok::<_, Fault>(x.intern_atom(false, name)?.reply()?.atom);
        let (clipboard, targets, utf8, plain) = (
            atom(b"CLIPBOARD")?,
            atom(b"TARGETS")?,
            atom(b"UTF8_STRING")?,
            atom(b"text/plain;charset=utf-8")?,
        );
        let window = x.generate_id().map_err(Fault::runtime)?;
        grabbed(&x, || {
            x.create_window(
                0,
                window,
                root(&x),
                0,
                0,
                1,
                1,
                0,
                WindowClass::INPUT_ONLY,
                0,
                &CreateWindowAux::new(),
            )?
            .check()?;
            x.set_selection_owner(window, clipboard, 0u32)?.check()?;
            require(
                x.get_selection_owner(clipboard)?.reply()?.owner == window,
                "clipboard_owner_changed",
            )
        })?;
        Ok(Self {
            x,
            window,
            clipboard,
            targets,
            utf8,
            plain,
        })
    }

    pub(crate) fn check(&self, x: &X) -> Result<()> {
        require(
            x.get_selection_owner(self.clipboard)?.reply()?.owner == self.window,
            "clipboard_owner_changed",
        )
    }

    pub(crate) fn transfer(&self, w: &Witness, text: &str) -> Result<()> {
        let until = Instant::now() + Duration::from_millis(650);
        loop {
            match self.x.poll_for_event()? {
                Some(Event::SelectionClear(_)) => {
                    return Err(Fault::refuse("clipboard_owner_changed"));
                }
                Some(Event::SelectionRequest(request)) if request.response_type & 0x80 == 0 => {
                    if let Some(property) = grabbed(&self.x, || self.answer(w, text, request))? {
                        return self.consumed(request.requestor, property, until);
                    }
                }
                _ => require(
                    crate::authority::retry_poll(until),
                    "clipboard_transfer_unproved",
                )?,
            }
            require(Instant::now() < until, "clipboard_transfer_unproved")?;
        }
    }

    fn answer(
        &self,
        w: &Witness,
        text: &str,
        request: SelectionRequestEvent,
    ) -> Result<Option<Atom>> {
        let x = &self.x;
        self.check(x)?;
        require(
            request.owner == self.window && request.selection == self.clipboard,
            "clipboard_owner_changed",
        )?;
        let allowed = client_pid(x, request.requestor)? == Some(w.pid)
            && process_identity(w.pid)? == (w.start_time, w.executable.clone())
            && focus(x, w.xid).is_ok();
        let property = if request.property == 0 {
            request.target
        } else {
            request.property
        };
        let mut reply = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: request.time,
            requestor: request.requestor,
            selection: request.selection,
            target: request.target,
            property: 0,
        };
        let mut transferred = false;
        if allowed && request.target == self.targets {
            x.change_property32(
                PropMode::REPLACE,
                request.requestor,
                property,
                AtomEnum::ATOM,
                &[self.targets, self.utf8, self.plain],
            )?
            .check()?;
            reply.property = property;
        } else if allowed && (request.target == self.utf8 || request.target == self.plain) {
            x.change_property8(
                PropMode::REPLACE,
                request.requestor,
                property,
                request.target,
                text.as_bytes(),
            )?
            .check()?;
            reply.property = property;
            transferred = true;
        }
        x.send_event(false, request.requestor, EventMask::NO_EVENT, reply)?
            .check()?;
        Ok(transferred.then_some(property))
    }

    fn consumed(&self, requestor: Window, property: Atom, until: Instant) -> Result<()> {
        let x = &self.x;
        loop {
            self.check(x)?;
            if x.get_property(false, requestor, property, AtomEnum::ANY, 0, 0)?
                .reply()?
                .type_
                == 0
            {
                return Ok(());
            }
            if !crate::authority::retry_poll(until) {
                x.delete_property(requestor, property)?.check()?;
                return Err(Fault::refuse("clipboard_transfer_unproved"));
            }
        }
    }

    pub(crate) fn clear(self) -> Result<()> {
        grabbed(&self.x, || {
            let still_owned = self.check(&self.x);
            self.x.destroy_window(self.window)?.check()?;
            still_owned?;
            require(clipboard_vacant(&self.x)?, "clipboard_owner_changed")
        })
    }
}

const RECORD_SEQUENCE: u8 = 4;
const RECORD_FROM_SERVER: u8 = 0;
const RECORD_FROM_CLIENT: u8 = 1;
const RECORD_START: u8 = 4;
const RECORD_END: u8 = 5;
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_RECORD_REPLIES: usize = 256;
const MAX_RAW_NOTIFICATIONS: usize = 8;
// The observer also needs one poll to prove that no unmatched raw event remains.
const MAX_RECORDED_INPUT_EVENTS: usize = MAX_RECORD_REPLIES - MAX_RAW_NOTIFICATIONS - 1;
const XVFB_HEADER_ONLY_RELEASE: u32 = 12_101_011;

struct XDeadline(Option<Instant>);
impl XDeadline {
    fn limit() -> Self {
        Self::cap(Instant::now() + Duration::from_secs(1))
    }

    /// Room for the last releases of a hold, also after the deadline of its operation.
    fn release() -> Self {
        let until = Instant::now() + Duration::from_millis(500);
        Self(END.with(|end| end.replace(Some(end.get().map_or(until, |limit| limit.max(until))))))
    }

    fn cap(until: Instant) -> Self {
        Self(END.with(|end| end.replace(Some(end.get().map_or(until, |limit| limit.min(until))))))
    }
}
impl Drop for XDeadline {
    fn drop(&mut self) {
        END.set(self.0);
    }
}

fn extension_request<const N: usize>(opcode: u8, minor: u8) -> [u8; N] {
    let mut request = [0; N];
    request[..2].copy_from_slice(&[opcode, minor]);
    request[2..4].copy_from_slice(&((N / 4) as u16).to_ne_bytes());
    request
}

fn ext_words<const N: usize>(opcode: u8, minor: u8, words: &[u32]) -> [u8; N] {
    let mut request = extension_request::<N>(opcode, minor);
    let (body, _) = request[4..].as_chunks_mut::<4>();
    for (slot, word) in body[..words.len()].iter_mut().zip(words) {
        *slot = word.to_ne_bytes();
    }
    request
}

fn ext_void<'a>(
    x: &'a X,
    request: &[u8],
) -> std::result::Result<VoidCookie<'a, X>, ConnectionError> {
    x.send_request_without_reply(&[io::IoSlice::new(request)], vec![])
}

fn ext_reply<'a>(
    x: &'a X,
    request: &[u8],
) -> std::result::Result<Cookie<'a, X, u8>, ConnectionError> {
    x.send_request_with_reply(&[io::IoSlice::new(request)], vec![])
}

fn wire_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn wire_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn record_payload(packet: &[u8]) -> Result<&[u8]> {
    require(
        (32..=MAX_RECORD_BYTES).contains(&packet.len())
            && packet[0] == 1
            && packet.len() == 32 + 4 * wire_u32(packet, 4) as usize,
        "invalid_input_record",
    )?;
    Ok(&packet[32..])
}

fn check_record_start(start: &[u8]) -> Result<()> {
    require(
        record_payload(start)?.is_empty() && start[1] == RECORD_START && start[9] == 0,
        "record_unavailable",
    )
}

fn record_opcode(observer: &X) -> Result<u8> {
    let opcode = observer
        .extension_information("RECORD")?
        .ok_or_else(|| Fault::refuse("record_unavailable"))?
        .major_opcode;
    let mut query = extension_request::<8>(opcode, 0);
    query[4..6].copy_from_slice(&1u16.to_ne_bytes());
    query[6..8].copy_from_slice(&13u16.to_ne_bytes());
    let version = ext_reply(observer, &query)?.raw_reply()?;
    require(
        record_payload(&version)?.is_empty()
            && wire_u16(&version, 8) == 1
            && wire_u16(&version, 10) >= 13,
        "record_unavailable",
    )?;
    Ok(opcode)
}

/// EWMH PING liveness for a witnessed window on the owned display. The
/// observer factory opens disposable authenticated connections to the same X
/// server using the active X deadline. Reuse this hook for a receiver's lifetime
/// so consecutive requests cannot reuse a server timestamp.
pub struct WmPing<'a, F> {
    x: &'a X,
    witness: &'a Witness,
    connect: F,
    last_stamp: Option<u32>,
}

impl<'a, F> WmPing<'a, F> {
    pub fn new(x: &'a X, witness: &'a Witness, connect: F) -> Self {
        Self {
            x,
            witness,
            connect,
            last_stamp: None,
        }
    }
}

impl<F: FnMut() -> Result<X>> AppLiveness for WmPing<'_, F> {
    fn round_trip(&mut self, last_press: Instant, window: &StepWindow<'_>) -> Result<()> {
        window.check()?;
        require(last_press <= Instant::now(), "ping_unproved")?;
        let _deadline = XDeadline::cap(window.deadline());
        let result = self.ping(window);
        window.check()?;
        result
    }
}

impl<F: FnMut() -> Result<X>> WmPing<'_, F> {
    fn observer(&mut self) -> Result<X> {
        let observer = {
            let _restore = XDeadline(END.get());
            (self.connect)()?
        };
        require(
            socket_peercred(self.x.stream().0.as_fd())
                .map_err(Fault::runtime)?
                .pid
                == socket_peercred(observer.stream().0.as_fd())
                    .map_err(Fault::runtime)?
                    .pid
                && observer.setup().roots[0].root == root(self.x),
            "display_peer_mismatch",
        )?;
        Ok(observer)
    }

    fn ping(&mut self, window: &StepWindow<'_>) -> Result<()> {
        let deadline = END.get().unwrap_or(window.deadline());
        // Reserve room to disable and free the observer context on silence.
        let wait_until = deadline
            .checked_sub(Duration::from_millis(10))
            .ok_or_else(|| Fault::refuse("deadline"))?;
        window.check()?;
        require(Instant::now() < wait_until, "deadline")?;
        let work_deadline = XDeadline::cap(wait_until);
        let x = self.x;
        let w = self.witness;
        let root = root(x);
        live_identity(x, w)?;
        let protocols = x.intern_atom(true, b"WM_PROTOCOLS")?.reply()?.atom;
        let ping = x.intern_atom(true, b"_NET_WM_PING")?.reply()?.atom;
        require(protocols != 0 && ping != 0, "ping_unavailable")?;
        let advertised = x
            .get_property(false, w.xid, protocols, AtomEnum::ATOM, 0, 256)?
            .reply()?;
        require(
            advertised.bytes_after == 0
                && advertised
                    .value32()
                    .is_some_and(|mut atoms| atoms.any(|atom| atom == ping)),
            "ping_unavailable",
        )?;
        let clients = res::query_clients(x)?.reply()?.clients;
        let mut owners = clients
            .iter()
            .filter(|row| w.xid & !row.resource_mask == row.resource_base);
        let owner = owners
            .next()
            .ok_or_else(|| Fault::refuse("target_mismatch"))?
            .resource_base;
        require(owners.next().is_none(), "target_mismatch")?;

        window.check()?;
        require(Instant::now() < wait_until, "deadline")?;
        let observer = self.observer()?;
        // The timestamp caps its own create and sample. Its marker is removed
        // under the caller's deadline, which still holds the cleanup reserve.
        drop(work_deadline);
        let stamp = ping_timestamp(&observer, self.last_stamp, wait_until, window);
        // Recheck the step and the time, then reapply the work cap.
        let resumed = stamp.and_then(|stamp| {
            window.check()?;
            require(Instant::now() < wait_until, "deadline")?;
            Ok(stamp)
        });
        let work_deadline = XDeadline::cap(wait_until);
        let stamp = resumed?;
        self.last_stamp = Some(stamp);

        observer
            .change_window_attributes(
                root,
                &ChangeWindowAttributesAux::new().event_mask(EventMask::SUBSTRUCTURE_NOTIFY),
            )?
            .check()?;
        observer
            .change_window_attributes(
                w.xid,
                &ChangeWindowAttributesAux::new().event_mask(EventMask::STRUCTURE_NOTIFY),
            )?
            .check()?;
        let host = x.setup().resource_id_base;
        require(host != owner, "target_mismatch")?;
        // The RECORD data stream and the ordinary event observer have separate
        // connections. The latter remains available for the post-echo fence.
        window.check()?;
        require(Instant::now() < wait_until, "deadline")?;
        let recorder = self.observer()?;
        let record = match PingRecord::context(&recorder, host, owner) {
            Err(primary) => {
                drop(work_deadline);
                return Err(primary);
            }
            Ok(mut record) => match record.create().and_then(|()| record.enable()) {
                Ok(()) => record,
                Err(primary) => {
                    drop(work_deadline);
                    record.abandon(x);
                    return Err(primary);
                }
            },
        };
        let words = [ping, stamp, w.xid, 0, 0];
        let message = ClientMessageEvent::new(32, w.xid, protocols, words);
        let echoed = (|| {
            live_identity(x, w)?;
            window.check()?;
            require(Instant::now() < wait_until, "deadline")?;
            x.send_event(false, w.xid, EventMask::NO_EVENT, message)?
                .check()?;
            for _ in 0..MAX_PENDING_X_EVENTS {
                let Some((event, _)) = wait_x_event(&observer, wait_until, Some(window))? else {
                    break;
                };
                ping_receiver_live(&event, w.xid)?;
                if matches!(event, Event::ClientMessage(e)
                    if e.response_type == (CLIENT_MESSAGE_EVENT | 0x80) && e.window == root
                        && e.type_ == protocols && e.format == 32 && e.data.as_data32() == words)
                {
                    return Ok(());
                }
            }
            Err(Fault::refuse("ping_unproved"))
        })();
        drop(work_deadline);
        let disabled = record.control(x, 6);
        let proved = echoed
            .and(disabled)
            .and_then(|()| record.prove(message, root, window));
        let freed = record.control(x, 7);
        proved.and(freed)?;
        live_identity(x, w)?;
        observer.get_input_focus()?.reply()?;
        for _ in 0..MAX_PENDING_X_EVENTS {
            window.check()?;
            let Some(event) = observer.poll_for_event()? else {
                return Ok(());
            };
            ping_receiver_live(&event, w.xid)?;
        }
        Err(Fault::refuse("ping_unproved"))
    }
}

fn ping_receiver_live(event: &Event, xid: u32) -> Result<()> {
    let changed = match event {
        Event::DestroyNotify(e) => e.window == xid,
        Event::UnmapNotify(e) => e.window == xid,
        Event::ReparentNotify(e) => e.window == xid,
        Event::ConfigureNotify(e) => e.window == xid,
        _ => false,
    };
    require(!changed, "stale_geometry")
}

/// Whether an X request can still leave. A send that fails on the deadline
/// consumes a sequence number the server never sees.
fn cleanup_room() -> bool {
    END.get().is_none_or(|end| Instant::now() < end)
}

fn ping_timestamp(
    x: &X,
    previous: Option<u32>,
    until: Instant,
    window: &StepWindow<'_>,
) -> Result<u32> {
    window.check()?;
    require(Instant::now() < until, "ping_unproved")?;
    let id = x.generate_id().map_err(Fault::runtime)?;
    // Only the create and the sample are capped by `until`. The caller's
    // deadline covers the marker's removal as well.
    let sample = XDeadline::cap(until);
    let created = x
        .create_window(
            0,
            id,
            root(x),
            0,
            0,
            1,
            1,
            0,
            WindowClass::INPUT_ONLY,
            0,
            &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
        )
        .map_err(ReplyError::from)
        .and_then(|created| created.check())
        .map_err(Fault::from);
    if let Err(primary) = created {
        drop(sample);
        // The request may have reached the server before its reply was lost.
        // A void request waits for a flush; its error is not this one's.
        if cleanup_room()
            && let Ok(destroy) = x.destroy_window(id)
        {
            destroy.ignore_error();
            let _ = x.flush();
        }
        return Err(primary);
    }
    let stamp = ping_stamp_loop(
        previous,
        until,
        window,
        Instant::now,
        std::thread::sleep,
        || {
            let marker = x
                .change_property8(
                    PropMode::REPLACE,
                    id,
                    AtomEnum::WM_NAME,
                    AtomEnum::STRING,
                    b"time",
                )
                .map_err(|error| ping_marker_error(error.into(), until, window))?;
            let fence = marker.sequence_number();
            marker
                .check()
                .map_err(|error| ping_marker_error(error, until, window))?;
            let Some((Event::PropertyNotify(e), sequence)) = wait_x_event(x, until, Some(window))?
            else {
                return Err(Fault::refuse("ping_unproved"));
            };
            require(
                sequence >= fence
                    && e.response_type == PROPERTY_NOTIFY_EVENT
                    && e.window == id
                    && e.atom == u32::from(AtomEnum::WM_NAME),
                "ping_unproved",
            )?;
            Ok(e.time)
        },
    );
    drop(sample);
    let removed = remove_marker(x, id);
    let stamp = stamp?;
    removed?;
    Ok(stamp)
}

/// Remove the marker while the caller's deadline has room.
fn remove_marker(x: &X, id: u32) -> Result<()> {
    if !cleanup_room() {
        return Err(Fault::refuse("deadline"));
    }
    x.destroy_window(id)?.check().map_err(Fault::from)
}

fn ping_stamp_loop(
    previous: Option<u32>,
    until: Instant,
    window: &StepWindow<'_>,
    now: impl Fn() -> Instant,
    mut sleep: impl FnMut(Duration),
    mut read: impl FnMut() -> Result<u32>,
) -> Result<u32> {
    loop {
        window.check()?;
        require(now() < until, "ping_unproved")?;
        let stamp = read()?;
        window.check()?;
        let remaining = until
            .checked_duration_since(now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| Fault::refuse("ping_unproved"))?;
        if stamp != 0 && previous != Some(stamp) {
            return Ok(stamp);
        }
        // X timestamps have millisecond resolution. Budget the next tick.
        sleep(remaining.min(Duration::from_millis(1)));
    }
}

fn ping_marker_error(error: ReplyError, until: Instant, window: &StepWindow<'_>) -> Fault {
    if let Err(fault) = window.check() {
        return fault;
    }
    if Instant::now() >= until
        && matches!(&error, ReplyError::ConnectionError(ConnectionError::IoError(io))
            if io.kind() == io::ErrorKind::TimedOut)
    {
        return Fault::refuse("ping_unproved");
    }
    error.into()
}

/// ClientMessage carries no sender. RECORD independently attributes the
/// SendEvent requests to the authority client and the receiver's XRes client.
struct PingRecord<'a> {
    observer: &'a X,
    host: u32,
    owner: u32,
    opcode: u8,
    context: u32,
    sequence: SequenceNumber,
    /// The enable request left this client, so the server may have started it.
    enabling: bool,
}

impl<'a> PingRecord<'a> {
    /// Identify the context. Nothing exists on the server before `create`.
    fn context(observer: &'a X, host: u32, owner: u32) -> Result<Self> {
        let opcode = record_opcode(observer)?;
        let context = observer.generate_id().map_err(Fault::runtime)?;
        #[cfg(test)]
        tests::ping_context(context);
        Ok(Self {
            observer,
            host,
            owner,
            opcode,
            context,
            sequence: 0,
            enabling: false,
        })
    }

    fn create(&self) -> Result<()> {
        let mut create = ext_words::<52>(
            self.opcode,
            1,
            &[self.context, 0, 2, 1, self.host, self.owner],
        );
        create[28..30].fill(SEND_EVENT_REQUEST);
        ext_void(self.observer, &create)?
            .check()
            .map_err(Fault::from)
    }

    /// Enable recording, then require the server's RECORD_START reply.
    fn enable(&mut self) -> Result<()> {
        let enable = ext_words::<8>(self.opcode, 5, &[self.context]);
        #[cfg(test)]
        if tests::ping_enable_unsent() {
            return Err(Fault::refuse("record_unavailable"));
        }
        let enabled = ext_reply(self.observer, &enable)?;
        self.sequence = enabled.sequence_number();
        self.enabling = true;
        let start = enabled.raw_reply()?;
        #[cfg(test)]
        let start = tests::ping_start(start);
        check_record_start(&start)
    }

    /// Release a context whose startup failed. Cleanup is best effort under
    /// the caller's deadline and never replaces the startup error.
    fn abandon(&self, x: &X) {
        if !cleanup_room() {
            return;
        }
        if self.enabling {
            let _ = self.control(x, 6);
        }
        let _ = self.control(x, 7);
    }

    /// Release or free the context. A send on a spent deadline fails on the
    /// stream and only spends a sequence number the server never sees, so
    /// it is refused before it reaches the connection.
    fn control(&self, x: &X, request: u8) -> Result<()> {
        if !cleanup_room() {
            return Err(Fault::refuse("deadline"));
        }
        ext_void(x, &ext_words::<8>(self.opcode, request, &[self.context]))?.check()?;
        Ok(())
    }

    fn prove(&self, message: ClientMessageEvent, root: u32, window: &StepWindow<'_>) -> Result<()> {
        let mut sent = false;
        let mut replied = false;
        let mut bytes = 0;
        for _ in 0..MAX_RECORD_REPLIES {
            window.check()?;
            let packet = self.observer.wait_for_reply_or_error(self.sequence)?;
            bytes += packet.len();
            require(
                bytes <= MAX_RECORD_BYTES && packet.len() >= 32,
                "ping_unproved",
            )?;
            let data = record_payload(&packet)?;
            require(packet[8] == 0 && packet[9] == 0, "ping_unproved")?;
            if packet[1] == RECORD_END {
                return require(data.is_empty() && sent && replied, "ping_unproved");
            }
            require(packet[1] == RECORD_FROM_CLIENT, "ping_unproved")?;
            let client = wire_u32(&packet, 12);
            let (requests, remainder) = data.as_chunks::<44>();
            require(remainder.is_empty(), "ping_unproved")?;
            for request in requests {
                require(
                    request[0] == SEND_EVENT_REQUEST && wire_u16(request, 2) == 11,
                    "ping_unproved",
                )?;
                if request[12] & 0x7f != CLIENT_MESSAGE_EVENT
                    || request[13] != 32
                    || wire_u32(request, 20) != message.type_
                    || !(0..5).all(|index| {
                        wire_u32(request, 24 + 4 * index) == message.data.as_data32()[index]
                    })
                {
                    continue;
                }
                let destination = wire_u32(request, 4);
                let mask = wire_u32(request, 8);
                let event_window = wire_u32(request, 16);
                if client == self.host
                    && destination == message.window
                    && event_window == destination
                    && mask == 0
                {
                    sent = true;
                }
                let substructure =
                    u32::from(EventMask::SUBSTRUCTURE_NOTIFY | EventMask::SUBSTRUCTURE_REDIRECT);
                if sent
                    && client == self.owner
                    && destination == root
                    && event_window == root
                    && mask & substructure != 0
                {
                    replied = true;
                }
            }
        }
        Err(Fault::refuse("ping_unproved"))
    }
}

pub(crate) struct InputRecord {
    observer: X,
    opcode: u8,
    xi: u8,
    delivery_headers_only: bool,
    context: u32,
    sequence: SequenceNumber,
    // Lab only: a bracket that must also prove that no motion was
    // requested, delivered or reported raw.
    #[cfg(test)]
    motionless: bool,
}

impl InputRecord {
    pub(crate) fn start(connect: impl FnOnce() -> Result<X>) -> Result<Self> {
        Self::open(connect, false)
    }

    /// `motionless` adds raw motion to the observer's selection.
    fn open(connect: impl FnOnce() -> Result<X>, motionless: bool) -> Result<Self> {
        let _deadline = XDeadline::limit();
        let observer = connect()?;
        let setup = observer.setup();
        let delivery_headers_only = setup.vendor == b"The X.Org Foundation"
            && setup.release_number == XVFB_HEADER_ONLY_RELEASE;
        let opcode = record_opcode(&observer)?;
        let xi = observer
            .extension_information(xinput::X11_EXTENSION_NAME)?
            .ok_or_else(|| Fault::refuse("record_unavailable"))?
            .major_opcode;
        let xi_version = xinput::xi_query_version(&observer, 2, 1)?.reply()?;
        require(
            (xi_version.major_version, xi_version.minor_version) >= (2, 1),
            "record_unavailable",
        )?;
        use xinput::XIEventMask;
        let mut raw = XIEventMask::RAW_KEY_PRESS
            | XIEventMask::RAW_KEY_RELEASE
            | XIEventMask::RAW_BUTTON_PRESS
            | XIEventMask::RAW_BUTTON_RELEASE;
        if motionless {
            raw |= XIEventMask::RAW_MOTION;
        }
        xinput::xi_select_events(
            &observer,
            root(&observer),
            &[xinput::EventMask {
                deviceid: xinput::Device::ALL_MASTER.into(),
                mask: vec![raw],
            }],
        )?
        .check()?;
        let context = observer.generate_id().map_err(Fault::runtime)?;
        let mut create = ext_words::<48>(opcode, 1, &[context, 0, 1, 1, 3]); // AllClients
        create[8] = RECORD_SEQUENCE;
        create[24..26].fill(NO_OPERATION_REQUEST);
        create[40..42].copy_from_slice(&[KEY_PRESS_EVENT, GE_GENERIC_EVENT]);
        ext_void(&observer, &create)?.check()?;
        let enabled = ext_reply(&observer, &ext_words::<8>(opcode, 5, &[context]))?;
        let sequence = enabled.sequence_number();
        check_record_start(&enabled.raw_reply()?)?;
        Ok(Self {
            observer,
            opcode,
            xi,
            delivery_headers_only,
            context,
            sequence,
            #[cfg(test)]
            motionless,
        })
    }

    pub(crate) fn begin(
        self,
        x: &X,
        target: &Witness,
        hit: Option<&Hit>,
        strokes: &[Stroke],
        owned: impl Fn(u32) -> bool,
    ) -> Result<RecordedInput> {
        let event_count = if hit.is_some() {
            2
        } else {
            strokes.iter().map(Stroke::event_count).sum()
        };
        require(
            (1..=MAX_RECORDED_INPUT_EVENTS).contains(&event_count),
            "invalid_input_record",
        )?;
        let root = root(x);
        let pointer = x.query_pointer(root)?.reply()?;
        require(
            pointer.same_screen
                && u16::from(pointer.mask) & 0x1f00 == 0
                && x.query_keymap()?.reply()?.keys == [0; 32],
            "input_state_changed",
        )?;
        let windows = if let Some(hit) = hit {
            hit.windows.clone()
        } else {
            let px = i32::from(pointer.root_x) - i32::from(target.x);
            let py = i32::from(pointer.root_y) - i32::from(target.y);
            if (0..i32::from(target.width)).contains(&px)
                && (0..i32::from(target.height)).contains(&py)
            {
                program_hit(x, target, px as u16, py as u16, owned)?.windows
            } else {
                vec![target.xid]
            }
        };
        let clients = res::query_clients(x)?.reply()?.clients;
        let mut receivers = Vec::new();
        for id in windows {
            let mut matching = clients
                .iter()
                .filter(|client| id & !client.resource_mask == client.resource_base);
            let client = matching
                .next()
                .ok_or_else(|| Fault::refuse("invalid_input_record"))?;
            require(matching.next().is_none(), "invalid_input_record")?;
            receivers.push((id, client.resource_base));
        }

        let device = xtest_device(x, hit.is_some())?;
        let expected = if hit.is_some() {
            vec![(BUTTON_PRESS_EVENT, 1), (BUTTON_RELEASE_EVENT, 1)]
        } else {
            strokes
                .iter()
                .flat_map(|s| {
                    s.codes
                        .iter()
                        .map(|&code| (KEY_PRESS_EVENT, code))
                        .chain(s.codes.iter().rev().map(|&code| (KEY_RELEASE_EVENT, code)))
                })
                .collect()
        };
        let begin = record_marker(x)?;
        Ok(RecordedInput {
            record: self,
            host: x.setup().resource_id_base,
            begin,
            end: None,
            root,
            point: hit.map(|hit| hit.point),
            receivers,
            device,
            expected,
        })
    }
}

impl Drop for InputRecord {
    fn drop(&mut self) {
        // The data connection owns the context, including on partial or failed capture.
        disconnect(&self.observer);
    }
}

fn xtest_device(x: &X, mouse: bool) -> Result<(u16, u16)> {
    use xinput::DeviceType;
    let devices = xinput::xi_query_device(x, xinput::Device::ALL)?
        .reply()?
        .infos;
    let (master_type, slave_type, master_name, slave_name, xvfb_name) = if mouse {
        (
            DeviceType::MASTER_POINTER,
            DeviceType::SLAVE_POINTER,
            &b"Virtual core pointer"[..],
            &b"Virtual core XTEST pointer"[..],
            &b"Xvfb mouse"[..],
        )
    } else {
        (
            DeviceType::MASTER_KEYBOARD,
            DeviceType::SLAVE_KEYBOARD,
            &b"Virtual core keyboard"[..],
            &b"Virtual core XTEST keyboard"[..],
            &b"Xvfb keyboard"[..],
        )
    };
    let mut masters = devices
        .iter()
        .filter(|d| d.enabled && d.type_ == master_type);
    let master = masters
        .next()
        .ok_or_else(|| Fault::refuse("invalid_input_device"))?;
    require(
        masters.next().is_none() && master.name == master_name,
        "invalid_input_device",
    )?;
    let mut slaves = devices
        .iter()
        .filter(|d| d.enabled && d.type_ == slave_type && d.name != xvfb_name);
    let slave = slaves
        .next()
        .ok_or_else(|| Fault::refuse("invalid_input_device"))?;
    require(
        slaves.next().is_none() && slave.name == slave_name && slave.attachment == master.deviceid,
        "invalid_input_device",
    )?;
    Ok((master.deviceid, slave.deviceid))
}

fn record_marker(x: &X) -> Result<u32> {
    let request = x.no_operation()?;
    let sequence = request.sequence_number() as u32;
    request.check()?;
    Ok(sequence)
}

pub(crate) struct RecordedInput {
    record: InputRecord,
    host: u32,
    begin: u32,
    end: Option<u32>,
    root: u32,
    point: Option<(i16, i16)>,
    receivers: Vec<(u32, u32)>,
    device: (u16, u16),
    expected: Vec<(u8, u8)>,
}

impl RecordedInput {
    pub(crate) fn end(mut self, x: &X) -> Result<Self> {
        if let Some(point) = self.point {
            let pointer = x.query_pointer(self.root)?.reply()?;
            require(
                pointer.same_screen && (pointer.root_x, pointer.root_y) == point,
                "invalid_input_record",
            )?;
        }
        self.end = Some(record_marker(x)?);
        ext_void(
            x,
            &ext_words::<8>(self.record.opcode, 6, &[self.record.context]),
        )?
        .check()?;
        Ok(self)
    }

    pub(crate) fn prove(self) -> Result<()> {
        let _deadline = XDeadline::limit();
        let end = self
            .end
            .ok_or_else(|| Fault::refuse("invalid_input_record"))?;
        let mut started = false;
        let mut ended = false;
        let mut bytes = 0;
        let mut delivered = Vec::new();
        for _ in 0..MAX_RECORD_REPLIES {
            let packet = self
                .record
                .observer
                .wait_for_reply_or_error(self.record.sequence)?;
            bytes += packet.len();
            require(bytes <= MAX_RECORD_BYTES, "invalid_input_record")?;
            let data = record_payload(&packet)?;
            let client = wire_u32(&packet, 12);
            match packet[1] {
                RECORD_FROM_CLIENT if client == self.host => {
                    let (markers, remainder) = data.as_chunks::<8>();
                    require(
                        packet[8] == RECORD_SEQUENCE && packet[9] == 0 && remainder.is_empty(),
                        "invalid_input_record",
                    )?;
                    for marker in markers {
                        require(
                            marker[4] == NO_OPERATION_REQUEST && wire_u16(marker, 6) == 1,
                            "invalid_input_record",
                        )?;
                        let sequence = wire_u32(marker, 0);
                        if sequence == self.begin {
                            require(!started, "invalid_input_record")?;
                            started = true;
                        } else if sequence == end {
                            require(
                                started && !ended && delivered.len() == self.expected.len(),
                                "invalid_input_record",
                            )?;
                            ended = true;
                        } else {
                            require(!started || ended, "invalid_input_record")?;
                        }
                    }
                }
                RECORD_FROM_SERVER if started && !ended => {
                    require(
                        packet[8] == RECORD_SEQUENCE && packet[9] == 0 && client != 0,
                        "invalid_input_record",
                    )?;
                    self.prove_events(data, client, &mut delivered)?;
                }
                RECORD_FROM_SERVER | RECORD_FROM_CLIENT if !started || ended => (),
                RECORD_END => {
                    require(
                        started && ended && data.is_empty() && packet[9] == 0,
                        "invalid_input_record",
                    )?;
                    return self.prove_raw(&delivered);
                }
                _ => return Err(Fault::refuse("invalid_input_record")),
            }
        }
        Err(Fault::refuse("invalid_input_record"))
    }

    fn prove_events(&self, mut data: &[u8], client: u32, delivered: &mut Vec<u32>) -> Result<()> {
        while !data.is_empty() {
            require(
                data.len() >= 32 && data[0] & 0x80 == 0,
                "invalid_input_record",
            )?;
            let (kind, code, root, window, time) = if data[0] == GE_GENERIC_EVENT {
                let wire_len = 32 + 4 * wire_u32(data, 4) as usize;
                // Xorg RECORD projects each delivered event to its fixed header.
                // The independent, complete XI2 Raw event proves the device source.
                let len = if self.record.delivery_headers_only {
                    32
                } else {
                    wire_len
                };
                let packet = data
                    .get(..len)
                    .ok_or_else(|| Fault::refuse("invalid_input_record"))?;
                data = &data[len..];
                require(packet[1] == self.record.xi, "invalid_input_record")?;
                let kind = wire_u16(packet, 8);
                if matches!(kind, 1 | 6..=8 | 13..=17) {
                    // DeviceChanged, motion/crossing and raw reports do not route a press or release.
                    continue;
                }
                require(
                    matches!(kind, 2..=5)
                        && (80..=MAX_RECORD_BYTES).contains(&wire_len)
                        && self.virtual_device(wire_u16(packet, 10)),
                    "invalid_input_record",
                )?;
                if len != 32 {
                    let buttons = 4 * usize::from(wire_u16(packet, 48));
                    let valuators = 4 * usize::from(wire_u16(packet, 50));
                    let masks = packet
                        .get(80 + buttons..80 + buttons + valuators)
                        .ok_or_else(|| Fault::refuse("invalid_input_record"))?;
                    let values: usize = masks.iter().map(|byte| byte.count_ones() as usize).sum();
                    require(
                        len == 80 + buttons + valuators + 8 * values
                            && wire_u16(packet, 52) == self.device.1
                            && wire_u32(packet, 56) == 0
                            && self.point.is_none_or(|(x, y)| {
                                (wire_u32(packet, 32) as i32, wire_u32(packet, 36) as i32)
                                    == (i32::from(x) << 16, i32::from(y) << 16)
                            }),
                        "invalid_input_record",
                    )?;
                }
                (
                    kind as u8,
                    wire_u32(packet, 16),
                    wire_u32(packet, 20),
                    wire_u32(packet, 24),
                    wire_u32(packet, 12),
                )
            } else {
                let (packet, remaining) = data.split_at(32);
                data = remaining;
                if !matches!(packet[0], KEY_PRESS_EVENT..=BUTTON_RELEASE_EVENT) {
                    require(
                        (MOTION_NOTIFY_EVENT..GE_GENERIC_EVENT).contains(&packet[0]),
                        "invalid_input_record",
                    )?;
                    continue;
                }
                require(
                    packet[30] == 1
                        && self.point.is_none_or(|point| {
                            (wire_u16(packet, 20) as i16, wire_u16(packet, 22) as i16) == point
                        }),
                    "invalid_input_record",
                )?;
                (
                    packet[0],
                    u32::from(packet[1]),
                    wire_u32(packet, 8),
                    wire_u32(packet, 12),
                    wire_u32(packet, 4),
                )
            };
            require(
                self.receivers.contains(&(window, client)) && root == self.root,
                "foreign_receiver",
            )?;
            require(
                self.expected
                    .get(delivered.len())
                    .is_some_and(|&(ty, detail)| kind == ty && code == u32::from(detail)),
                "invalid_input_record",
            )?;
            delivered.push(time);
        }
        Ok(())
    }

    fn virtual_device(&self, id: u16) -> bool {
        id == self.device.0 || id == self.device.1
    }

    fn prove_raw(&self, delivered: &[u32]) -> Result<()> {
        require(
            delivered.len() == self.expected.len()
                && (1..=MAX_RECORDED_INPUT_EVENTS).contains(&delivered.len()),
            "invalid_raw_input",
        )?;
        let mut events = self.expected.iter().zip(delivered);
        let mut notifications = 0;
        for _ in 0..MAX_RECORD_REPLIES {
            let Some(packet) = self.record.observer.poll_for_raw_event()? else {
                return require(events.next().is_none(), "missing_raw_input");
            };
            if packet.len() == 32 && packet[0] == MAPPING_NOTIFY_EVENT {
                notifications += 1;
                require(notifications <= MAX_RAW_NOTIFICATIONS, "invalid_raw_input")?;
                continue;
            }
            #[cfg(test)]
            require(
                !self.record.motionless
                    || packet.len() < 32
                    || packet[0] != GE_GENERIC_EVENT
                    || packet[1] != self.record.xi
                    || wire_u16(&packet, 8) != xinput::RAW_MOTION_EVENT,
                rest::MOTION,
            )?;
            let (&(kind, code), &time) = events
                .next()
                .ok_or_else(|| Fault::refuse("invalid_raw_input"))?;
            require(
                (32..=MAX_RECORD_BYTES).contains(&packet.len())
                    && packet[0] == GE_GENERIC_EVENT
                    && packet[1] == self.record.xi
                    && packet.len() == 32 + 4 * wire_u32(&packet, 4) as usize
                    && wire_u16(&packet, 8)
                        == xinput::RAW_KEY_PRESS_EVENT + u16::from(kind - KEY_PRESS_EVENT)
                    && self.virtual_device(wire_u16(&packet, 10))
                    && wire_u32(&packet, 12) == time
                    && wire_u32(&packet, 16) == u32::from(code)
                    && wire_u16(&packet, 20) == self.device.1
                    && wire_u32(&packet, 24) == 0,
                "invalid_raw_input",
            )?;
            let masks_end = 32 + 4 * usize::from(wire_u16(&packet, 22));
            let masks = packet
                .get(32..masks_end)
                .ok_or_else(|| Fault::refuse("invalid_raw_input"))?;
            let values: usize = masks.iter().map(|byte| byte.count_ones() as usize).sum();
            require(packet.len() == masks_end + 16 * values, "invalid_raw_input")?;
        }
        Err(Fault::refuse("invalid_raw_input"))
    }
}

pub(crate) fn sibling_reply<T>(
    id: u32,
    reply: std::result::Result<T, x11rb::errors::ReplyError>,
) -> Result<Option<T>> {
    match reply.map_err(|e| target_error(id, e)) {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.code == "stale_target" => Ok(None),
        Err(e) => Err(e),
    }
}
pub fn unobscured(x: &X, w: &Witness) -> Result<()> {
    overlapped(x, w, |_| Ok(false))
}
pub(crate) fn owned_pixels(x: &X, id: u32, owned: impl Fn(u32) -> bool) -> Result<()> {
    checked_pixels(x, id, |child| Ok(client_pid(x, child)?.is_some_and(&owned)))
}

fn checked_pixels(x: &X, id: u32, owned: impl Fn(u32) -> Result<bool>) -> Result<()> {
    let mut todo = vec![id];
    let mut visited = 0;
    while let Some(id) = todo.pop() {
        let tree = x.query_tree(id)?.reply().map_err(|e| target_error(id, e))?;
        for child in tree.children {
            let Some(a) = sibling_reply(child, x.get_window_attributes(child)?.reply())? else {
                continue;
            };
            if a.map_state == MapState::VIEWABLE && a.class == WindowClass::INPUT_OUTPUT {
                match owned(child) {
                    Ok(owned) => require(owned, "foreign_drawable")?,
                    Err(e) if e.code == "stale_target" => continue,
                    Err(e) => return Err(e),
                }
                todo.push(child);
            }
            visited += 1;
            require(visited <= 4096, "window_limit")?;
        }
    }
    Ok(())
}
/// Refuse clipping and every viewable sibling above `w` or an ancestor that overlaps it,
/// unless `allowed` admits that sibling.
pub(crate) fn overlapped(
    x: &X,
    w: &Witness,
    mut allowed: impl FnMut(u32) -> Result<bool>,
) -> Result<()> {
    intersections(x, w, |id, _| allowed(id))
}

pub(crate) type SurfaceRect = [i64; 4];

pub(crate) fn covers([left, top, right, bottom]: SurfaceRect, [x, y]: [i64; 2]) -> bool {
    (left..right).contains(&x) && (top..bottom).contains(&y)
}

/// A popup with a foreign child is an obstacle.
fn cover_fault(e: Fault) -> Fault {
    if e.code == "foreign_drawable" {
        Fault::refuse("drawable_obscured")
    } else {
        e
    }
}

/// The popups of a Program over its window `w`, under a server grab. `owned` proves the process
/// of the client that XRes names, for each popup and its children. `other` judges any other cover.
/// While a client holds an input grab, a popup is a menu or a list and still refuses.
pub(crate) fn program_popups(
    x: &X,
    w: &Witness,
    owned: impl Fn(u32) -> bool,
    mut other: impl FnMut(u32) -> Result<bool>,
) -> Result<Vec<SurfaceRect>> {
    let mut popups = Vec::new();
    intersections(x, w, |id, rect| {
        let attributes = x
            .get_window_attributes(id)?
            .reply()
            .map_err(|e| target_error(id, e))?;
        if !attributes.override_redirect || !client_pid(x, id)?.is_some_and(&owned) {
            return other(id);
        }
        owned_pixels(x, id, &owned).map_err(cover_fault)?;
        popups.push(rect);
        Ok(popups.len() <= 16)
    })?;
    if !popups.is_empty() {
        // A grab on an unmapped window never activates, so no client sees an event. The server
        // answers AlreadyGrabbed first if another client holds the device.
        let (probe, mode) = (x.generate_id().map_err(Fault::runtime)?, GrabMode::ASYNC);
        let (events, now) = (EventMask::NO_EVENT, x11rb::CURRENT_TIME);
        let (class, aux) = (WindowClass::INPUT_ONLY, CreateWindowAux::new());
        x.create_window(0, probe, root(x), 0, 0, 1, 1, 0, class, 0, &aux)?
            .check()?;
        let keyboard = x.grab_keyboard(false, probe, now, mode, mode)?.reply()?;
        let pointer = x
            .grab_pointer(false, probe, events, mode, mode, 0u32, 0u32, now)?
            .reply()?;
        x.destroy_window(probe)?.check()?;
        require(
            [keyboard.status, pointer.status] == [GrabStatus::NOT_VIEWABLE; 2],
            "drawable_obscured",
        )?;
    }
    Ok(popups)
}

/// Validate the browser rectangle under a server grab. Resource ownership comes from
/// XRes, including for popups and their viewable children.
pub(crate) fn browser_surface(x: &X, w: &Witness) -> Result<Vec<SurfaceRect>> {
    require(w.parent == root(x), "stale_geometry")?;
    require(start(w.pid)? == w.start_time, "stale_process")?;
    live(x, w, false)?;
    let clients = res::query_clients(x)?.reply()?.clients;
    let client = |id| {
        let mut matches = clients
            .iter()
            .filter(|row| id & !row.resource_mask == row.resource_base);
        matches.next().filter(|_| matches.next().is_none())
    };
    let owner = client(w.xid).ok_or_else(|| Fault::refuse("target_mismatch"))?;
    let same_client = |id| {
        Ok(client(id).is_some_and(|row| {
            row.resource_base == owner.resource_base && row.resource_mask == owner.resource_mask
        }) && client_pid(x, id)? == Some(w.pid))
    };
    let mut popups = Vec::new();
    intersections(x, w, |id, rect| {
        let attrs = x
            .get_window_attributes(id)?
            .reply()
            .map_err(|e| target_error(id, e))?;
        if !attrs.override_redirect || !same_client(id)? {
            return Ok(false);
        }
        checked_pixels(x, id, same_client).map_err(cover_fault)?;
        popups.push(rect);
        Ok(true)
    })?;
    checked_pixels(x, w.xid, same_client).map_err(cover_fault)?;
    require(start(w.pid)? == w.start_time, "stale_process")?;
    focus(x, w.xid)?;
    Ok(popups)
}

// browser_surface has already checked override-redirect, XRes client and
// PID (including children), and focus in the browser tree under this grab.
pub(crate) fn browser_tooltips(
    x: &X,
    w: &Witness,
    mut suggestion: Option<SurfaceRect>,
    mut visit: impl FnMut(u32, SurfaceRect),
) -> Result<()> {
    let kind = x.intern_atom(true, b"_NET_WM_WINDOW_TYPE")?.reply()?.atom;
    let tooltip = x
        .intern_atom(true, b"_NET_WM_WINDOW_TYPE_TOOLTIP")?
        .reply()?
        .atom;
    let notification = if suggestion.is_some() {
        x.intern_atom(true, b"_NET_WM_WINDOW_TYPE_NOTIFICATION")?
            .reply()?
            .atom
    } else {
        0
    };
    require(kind != 0, "unproved_browser_popup")?;
    intersections(x, w, |id, rect| {
        let property = x
            .get_property(false, id, kind, AtomEnum::ATOM, 0, 1)?
            .reply()?;
        let is_type = |atom| {
            atom != 0
                && property.bytes_after == 0
                && property.value32().is_some_and(|atoms| atoms.eq([atom]))
        };
        if is_type(tooltip) {
            visit(id, rect);
        } else {
            require(is_type(notification), "unproved_browser_popup")?;
            let [left, top, right, bottom] = suggestion
                .take()
                .ok_or_else(|| Fault::refuse("unproved_browser_popup"))?;
            let [l, t, r, b] = rect;
            // A native suggestion window is attached above or below the
            // focused field, with its midpoint inside the field's width.
            require(
                (left..right).contains(&((l + r) / 2))
                    && ((0..=2).contains(&(t - bottom)) || (0..=2).contains(&(top - b))),
                "unproved_browser_popup",
            )?;
            let role = x.intern_atom(true, b"WM_WINDOW_ROLE")?.reply()?.atom;
            require(role != 0, "unproved_browser_popup")?;
            let role = x
                .get_property(false, id, role, AtomEnum::STRING, 0, 2)?
                .reply()?;
            require(
                role.bytes_after == 0 && role.value == b"popup",
                "unproved_browser_popup",
            )?;
        }
        Ok(true)
    })
}

/// Called under the same grab as browser_surface and browser_tooltips, only
/// for an owned Chrome pipe. Never move a pointer that has left the field.
pub(crate) fn park_owned_pointer(
    x: &X,
    w: &Witness,
    field: SurfaceRect,
    popups: &[SurfaceRect],
    candidates: &[[i64; 2]],
    stage: Option<&'static str>,
    admit: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let Some(&[px, py]) = candidates
        .iter()
        .find(|&&point| !covers(field, point) && !popups.iter().any(|&rect| covers(rect, point)))
    else {
        return Ok(false);
    };
    let pointer = x.query_pointer(w.xid)?.reply()?;
    if !pointer.same_screen
        || !covers(field, [pointer.win_x.into(), pointer.win_y.into()])
        || u16::from(pointer.mask) != 0
        || x.query_keymap()?.reply()?.keys != [0; 32]
        || x.extension_information(xtest::X11_EXTENSION_NAME)?
            .is_none()
    {
        return Ok(false);
    }
    let point = hit(
        x,
        w,
        px.try_into().map_err(Fault::runtime)?,
        py.try_into().map_err(Fault::runtime)?,
        |pid| pid == w.pid,
    )?;
    pointer_idle(x, w.xid)?;
    admit()?;
    let park = || {
        inject(x, MOTION_NOTIFY_EVENT, 0, point)?;
        let after = x.query_pointer(root(x))?.reply()?;
        require(
            after.same_screen
                && (after.root_x, after.root_y) == point
                && u16::from(after.mask) == 0,
            "stale_geometry",
        )?;
        Ok(true)
    };
    // A run seal admits only the timing-v1 stages, so its caller passes None
    // and the motion stays inside the enclosing stage.
    match stage {
        Some(stage) => crate::authority::timed(stage, park),
        None => park(),
    }
}

pub(crate) fn capture_browser(
    x: &X,
    w: &Witness,
    popups: &mut Vec<SurfaceRect>,
) -> Result<(Vec<u8>, u8, u64, u64)> {
    grabbed(x, || {
        *popups = browser_surface(x, w)?;
        captured_screen(x, w)
    })
}

/// The screen where `w` is, with the popups above it.
pub(crate) fn captured_screen(x: &X, w: &Witness) -> Result<(Vec<u8>, u8, u64, u64)> {
    let screen = &x.setup().roots[0];
    capture_rectangle(
        x,
        w,
        screen.root,
        (w.x, w.y),
        (w.width, w.height),
        (screen.root_depth, screen.root_visual),
    )
}

fn intersections(
    x: &X,
    w: &Witness,
    allowed: impl FnMut(u32, SurfaceRect) -> Result<bool>,
) -> Result<()> {
    overlaps(x, w, false, allowed)
}

/// `input_only` also visits windows that take input without painting.
fn overlaps(
    x: &X,
    w: &Witness,
    input_only: bool,
    mut allowed: impl FnMut(u32, SurfaceRect) -> Result<bool>,
) -> Result<()> {
    let screen = &x.setup().roots[0];
    let (left, top) = (i32::from(w.x), i32::from(w.y));
    let right = left + i32::from(w.width);
    let bottom = top + i32::from(w.height);
    require(
        left >= 0
            && top >= 0
            && right <= i32::from(screen.width_in_pixels)
            && bottom <= i32::from(screen.height_in_pixels),
        "drawable_clipped",
    )?;
    let mut id = w.xid;
    while id != screen.root {
        let parent = parent(x, id)?;
        let siblings = x
            .query_tree(parent)?
            .reply()
            .map_err(|e| target_error(parent, e))?
            .children;
        let pos = siblings
            .iter()
            .position(|&s| s == id)
            .ok_or_else(|| Fault::refuse("stale_target"))?;
        for &above in &siblings[pos + 1..] {
            let Some(a) = sibling_reply(above, x.get_window_attributes(above)?.reply())? else {
                continue;
            };
            if a.map_state != MapState::VIEWABLE
                || (a.class == WindowClass::INPUT_ONLY && !input_only)
            {
                continue;
            }
            let Some(g) = sibling_reply(above, x.get_geometry(above)?.reply())? else {
                continue;
            };
            let Some(p) = sibling_reply(
                above,
                x.translate_coordinates(above, screen.root, 0, 0)?.reply(),
            )?
            else {
                continue;
            };
            let (px, py, b) = (
                i32::from(p.dst_x),
                i32::from(p.dst_y),
                i32::from(g.border_width),
            );
            let l = (px - b).max(left);
            let t = (py - b).max(top);
            let r = (px + i32::from(g.width) + b).min(right);
            let b = (py + i32::from(g.height) + b).min(bottom);
            if l < r && t < b {
                let rect = [l - left, t - top, r - left, b - top].map(i64::from);
                require(allowed(above, rect)?, "drawable_obscured")?;
            }
        }
        id = parent;
    }
    Ok(())
}
#[cfg(test)]
#[allow(unused_macros)]
macro_rules! x11_unit_tests {
    () => {};
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixListener},
        },
        process::{Child, Command, Stdio},
        sync::{Mutex, MutexGuard, mpsc},
        time::Duration,
    };

    static XVFB: Mutex<()> = Mutex::new(());

    pub(crate) const XMESSAGE: &str = "/usr/bin/xmessage";

    pub(crate) fn require_xmessage(test: &str) -> bool {
        use rustix::fs::{Access, access};
        use std::io::Write;

        let strict = std::env::var_os("STANDPOINT_REQUIRE_ENV_TESTS").is_some();
        let installed = Path::new(XMESSAGE).is_file() && access(XMESSAGE, Access::EXEC_OK).is_ok();
        // The fixture launches the pinned binary. Qualification also respects PATH omissions.
        let visible_on_path = || {
            std::env::var_os("PATH").is_some_and(|path| {
                std::env::split_paths(&path).any(|dir| {
                    let candidate = dir.join("xmessage");
                    candidate.is_file() && access(candidate, Access::EXEC_OK).is_ok()
                })
            })
        };
        if installed && (!strict || visible_on_path()) {
            return true;
        }
        assert!(
            !strict,
            "{test}: {XMESSAGE} is required when STANDPOINT_REQUIRE_ENV_TESTS is set"
        );
        // Write directly to stderr so libtest exposes the skip on successful tests.
        writeln!(std::io::stderr(), "SKIP {test}: {XMESSAGE} unavailable")
            .expect("could not report the xmessage prerequisite skip");
        false
    }

    thread_local! {
        pub(super) static FAIL_DRAG_MOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static HOVER_AFTER_DRAIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static PING_CONTEXT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        static PING_BAD_START: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static PING_ENABLE_UNSENT: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    pub(crate) fn fail_next_drag_move() {
        FAIL_DRAG_MOVE.set(true);
    }

    pub(crate) fn fail_next_hover_after_drain() {
        HOVER_AFTER_DRAIN.set(true);
    }

    pub(crate) fn fail_next_ping_start() {
        PING_BAD_START.set(true);
    }

    pub(crate) fn fail_next_ping_enable() {
        PING_ENABLE_UNSENT.set(true);
    }

    pub(crate) fn ping_context_id() -> u32 {
        PING_CONTEXT.with(|id| id.get())
    }

    /// Move the pointer off the receiver after a clean drain.
    pub(super) fn hover_after_drain(x: &X) -> Result<()> {
        if HOVER_AFTER_DRAIN.replace(false) {
            inject(x, MOTION_NOTIFY_EVENT, 0, (210, 210))?;
        }
        Ok(())
    }

    pub(super) fn ping_context(context: u32) {
        PING_CONTEXT.with(|id| id.set(context));
    }

    /// Refuse the enable before it leaves this client.
    pub(super) fn ping_enable_unsent() -> bool {
        PING_ENABLE_UNSENT.replace(false)
    }

    /// Corrupt a real RECORD_START reply so that its validation refuses.
    pub(super) fn ping_start(mut start: Vec<u8>) -> Vec<u8> {
        if PING_BAD_START.replace(false) && !start.is_empty() {
            start[1] = 0;
        }
        start
    }

    pub(crate) struct TestDisplay {
        pub(crate) work: PathBuf,
        n: u16,
        auth: [u8; 16],
        server: Child,
        _reservation: UnixListener,
        _serial: MutexGuard<'static, ()>,
    }

    impl TestDisplay {
        pub(crate) fn new() -> Self {
            Self::with_args(&[])
        }
        pub(crate) fn raster() -> Self {
            Self::new()
        }
        pub(crate) fn without_record() -> Self {
            Self::with_args(&["-extension", "RECORD"])
        }
        fn with_args(args: &[&str]) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let _serial = XVFB.lock().unwrap_or_else(|e| e.into_inner());
            let (n, reservation) = Self::reserve();
            let work = std::env::temp_dir().join(format!("sp-modal-{}", crate::token().unwrap()));
            fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
            let auth: [u8; 16] = crate::token().unwrap().as_bytes()[..16].try_into().unwrap();
            write_auth(&work.join("auth"), n, &auth).unwrap();
            let server = Command::new("/usr/bin/Xvfb")
                .env_clear()
                .args([
                    &format!(":{n}"),
                    "-displayfd",
                    "1",
                    "-nolisten",
                    "tcp",
                    "-auth",
                ])
                .arg(work.join("auth"))
                .args(["-screen", "0", "640x480x24"])
                .args(args)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut display = Self {
                work,
                n,
                auth,
                server,
                _reservation: reservation,
                _serial,
            };
            let stdout = display.server.stdout.take().unwrap();
            let (ready, wait) = mpsc::channel();
            std::thread::spawn(move || {
                let mut line = String::new();
                let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
                let _ = ready.send(result);
            });
            let line = wait
                .recv_timeout(Duration::from_secs(8))
                .expect("Xvfb readiness deadline")
                .expect("Xvfb displayfd read");
            assert_eq!(line.trim(), n.to_string(), "Xvfb readiness on :{n}");
            display
        }

        fn reserve() -> (u16, UnixListener) {
            let until = Instant::now() + Duration::from_secs(8);
            loop {
                for n in 150..=155 {
                    // Use the same abstract address as standpoint.session._reserve_display.
                    let address =
                        SocketAddr::from_abstract_name(format!("standpoint-display-{n}")).unwrap();
                    let reservation = match UnixListener::bind_addr(&address) {
                        Ok(reservation) => reservation,
                        Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                        Err(e) => panic!("Xvfb reservation on :{n}: {e}"),
                    };
                    if crate::environment::tests::display_unused(n) {
                        return (n, reservation);
                    }
                }
                assert!(
                    crate::authority::retry_poll(until),
                    "no free Xvfb display in :150–:155"
                );
            }
        }
        pub(crate) fn connect(&self) -> X {
            deadline(Instant::now() + Duration::from_secs(8));
            connect(self.n, &self.auth, Some(self.server.id())).unwrap()
        }
        pub(crate) fn identity(&self) -> (u16, [u8; 16], (u32, u64)) {
            let pid = self.server.id();
            (self.n, self.auth, (pid, start(pid).unwrap()))
        }
    }

    impl Drop for TestDisplay {
        fn drop(&mut self) {
            if self.server.try_wait().unwrap().is_none() {
                let pid = rustix::process::Pid::from_raw(self.server.id() as i32).unwrap();
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            }
            let _ = self.server.wait();
            fs::remove_dir_all(&self.work).unwrap();
        }
    }

    pub(crate) fn key_for(x: &X, symbol: impl Into<u32>) -> u8 {
        keycode(x).unwrap()(symbol.into()).unwrap().0
    }

    pub(crate) fn window(x: &X, parent: u32, at: i16, class: WindowClass) -> u32 {
        let w = x.generate_id().unwrap();
        let options = CreateWindowAux::new();
        let options = if class == WindowClass::INPUT_OUTPUT {
            options.background_pixel(0x224466)
        } else {
            options
        };
        x.create_window(0, w, parent, at, at, 120, 120, 0, class, 0, &options)
            .unwrap()
            .check()
            .unwrap();
        x.map_window(w).unwrap().check().unwrap();
        w
    }

    x11_unit_tests!();
}
