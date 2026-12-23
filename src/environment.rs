use crate::{
    Fault, OsCause, Result,
    atspi::ProgramAccess,
    authority::{
        authority_live, child_deadline, deadline_display_lock, open_cleanup_end,
        open_cleanup_grace, open_deadline, retry_poll, with_open_cleanup_grace,
    },
    budget::{Kind, RequestBudget},
    cdp::{BACKGROUND_TIMERS, ProfilePort},
    frame::digest,
    profile::{self, Candidate, Persistent},
    require, token,
    x11::{self, Witness, X},
};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, WaitIdStatus, WaitOptions, getpgid, getpgrp,
    getuid, kill_process_group, pidfd_open, pidfd_send_signal, test_kill_process,
    test_kill_process_group, waitid, waitpgid,
};
use rustix::{fs as fd, io::Errno};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, FileTypeExt, OpenOptionsExt};
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{ffi::OsStrExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, TryLockError, mpsc},
    thread,
    time::{Duration, Instant},
};
use x11rb::{
    connection::Connection,
    protocol::{Event, xproto::*, xtest},
};

const SYSTEM_BIN: &str = "/usr/bin";
const SYSTEM_GAMES: &str = "/usr/games";
const DEPENDENCY_SCHEMA: &str = "standpoint.effective-dependencies/v1";
const BROWSER_WINDOW_TIMEOUT: Duration = Duration::from_secs(25);

struct BrowserWindowEvents {
    x: X,
    root: Window,
    properties: [Atom; 4],
}

impl BrowserWindowEvents {
    fn arm(x: X) -> Result<Self> {
        let root = x11::root(&x);
        let net_name = x.intern_atom(false, b"_NET_WM_NAME")?.reply()?.atom;
        let role = x.intern_atom(false, b"WM_WINDOW_ROLE")?.reply()?.atom;
        x.change_window_attributes(
            root,
            &ChangeWindowAttributesAux::new().event_mask(EventMask::SUBSTRUCTURE_NOTIFY),
        )?
        .check()?;
        Ok(Self {
            x,
            root,
            properties: [
                AtomEnum::WM_NAME.into(),
                AtomEnum::WM_CLASS.into(),
                net_name,
                role,
            ],
        })
    }

    fn watch(self, group: Pid, until: Instant) -> io::Result<BrowserWindowWake> {
        let Self {
            x,
            root,
            properties,
        } = self;
        let x = Arc::new(x);
        let observer = Arc::clone(&x);
        let (send, ready) = mpsc::sync_channel(1);
        let worker = thread::Builder::new().spawn(move || {
            let x = &*observer;
            x11::deadline(until);
            let owned = |window| {
                x11::client_pid(x, window)
                    .is_ok_and(|pid| pid.is_some_and(|pid| member(pid, group)))
            };
            while Instant::now() < until && !x11::disconnected(x) {
                let Ok(event) = x.wait_for_event() else {
                    break;
                };
                let window = match event {
                    Event::CreateNotify(e)
                        if e.response_type == CREATE_NOTIFY_EVENT
                            && e.parent == root
                            && !e.override_redirect
                            && owned(e.window) =>
                    {
                        // Chrome can set the role or title after mapping.
                        if let Ok(cookie) = x.change_window_attributes(
                            e.window,
                            &ChangeWindowAttributesAux::new()
                                .event_mask(EventMask::PROPERTY_CHANGE),
                        ) {
                            let _ = cookie.check();
                        }
                        continue;
                    }
                    Event::MapNotify(e)
                        if e.response_type == MAP_NOTIFY_EVENT
                            && e.event == root
                            && !e.override_redirect =>
                    {
                        e.window
                    }
                    Event::PropertyNotify(e)
                        if e.response_type == PROPERTY_NOTIFY_EVENT
                            && e.state == Property::NEW_VALUE
                            && properties.contains(&e.atom) =>
                    {
                        e.window
                    }
                    _ => continue,
                };
                if owned(window) {
                    let _ = send.try_send(());
                }
            }
        })?;
        Ok(BrowserWindowWake {
            x,
            ready,
            worker: Some(worker),
        })
    }
}

struct BrowserWindowWake {
    x: Arc<X>,
    ready: mpsc::Receiver<()>,
    worker: Option<thread::JoinHandle<()>>,
}

impl BrowserWindowWake {
    fn wait(&self, until: Instant) {
        let now = Instant::now();
        let until = until.min(child_deadline(4.0, until.saturating_duration_since(now)));
        let tick = until.min(now + Duration::from_millis(25));
        crate::authority::timed("poll_wait", || {
            // Events are hints: keep the bounded retry for marker changes and early events.
            if self
                .ready
                .recv_timeout(tick.saturating_duration_since(Instant::now()))
                == Err(mpsc::RecvTimeoutError::Disconnected)
            {
                thread::sleep(tick.saturating_duration_since(Instant::now()));
            }
        });
    }
}

impl Drop for BrowserWindowWake {
    fn drop(&mut self) {
        x11::disconnect(&self.x);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct ProfileStartup {
    deadline: Instant,
    seed_home: Option<PathBuf>,
}

impl ProfileStartup {
    fn current(kind: Kind) -> Self {
        Self {
            deadline: startup_deadline(kind),
            seed_home: std::env::var_os("HOME").map(PathBuf::from),
        }
    }
}

fn startup_deadline(kind: Kind) -> Instant {
    open_deadline().unwrap_or_else(|| RequestBudget::current(kind).operation_deadline())
}

pub(crate) fn startup_span(seconds: f64) -> Duration {
    Duration::from_secs_f64(seconds * crate::budget::Calibration::process().scale())
}

/// Refuse with `reason` unless `end` is still ahead.
fn in_time(end: Instant, reason: &str) -> Result<()> {
    require(Instant::now() < end, reason)
}

fn refusal_detail(code: &str, detail: impl Into<String>) -> Fault {
    Fault {
        detail: detail.into(),
        ..Fault::refuse(code)
    }
}

pub(crate) fn startup_io(error: impl Into<io::Error>) -> Fault {
    error.into().into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileIdentity {
    pub(crate) path: PathBuf,
    dev: u64,
    ino: u64,
    bytes: u64,
    ctime: (i64, i64),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    launcher: Option<Box<LauncherIdentity>>,
}

fn system_io(error: io::Error, reason: &str) -> Fault {
    use io::ErrorKind::*;
    match error.kind() {
        NotFound | NotADirectory | PermissionDenied => Fault::refuse(reason),
        _ => error.into(),
    }
}

/// `Ok(None)` for a missing entry.
fn existing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

fn access(path: impl AsRef<Path>, mode: fd::Access) -> rustix::io::Result<()> {
    fd::accessat(fd::CWD, path.as_ref(), mode, fd::AtFlags::EACCESS)
}

/// Replace a refusal (rc 2) and pass any other fault through.
fn on_refusal(refusal: impl Fn() -> Fault) -> impl Fn(Fault) -> Fault {
    move |e| if e.rc == 2 { refusal() } else { e }
}

impl FileIdentity {
    fn new(path: PathBuf, m: &fs::Metadata) -> Self {
        Self {
            path,
            dev: m.dev(),
            ino: m.ino(),
            bytes: m.len(),
            ctime: (m.ctime(), m.ctime_nsec()),
            launcher: None,
        }
    }

    fn trusted(m: &fs::Metadata, system_owner: u32) -> bool {
        m.uid() == system_owner && m.mode() & 0o022 == 0
    }

    fn check_trust(ok: bool, path: &Path, m: &fs::Metadata, reason: &str) -> Result<()> {
        if !ok && reason == "wrong_owner_or_mode" {
            return Err(refusal_detail(
                reason,
                format!(
                    "{reason}: {} uid={} mode={:04o}",
                    path.display(),
                    m.uid(),
                    m.mode() & 0o7777
                ),
            ));
        }
        require(ok, reason)
    }

    pub(crate) fn open(path: &Path, root: &Path, reason: &str) -> Result<(FileIdentity, fs::File)> {
        let real = path.canonicalize().map_err(|e| system_io(e, reason))?;
        require(real.starts_with(root), reason)?;
        // A private user namespace may show the system owner as an overflow UID.
        let system_owner = fs::metadata("/usr")?.uid();
        let namespace_root = fs::symlink_metadata("/")?;
        Self::check_trust(
            namespace_root.is_dir() && namespace_root.mode() & 0o022 == 0,
            Path::new("/"),
            &namespace_root,
            reason,
        )?;
        let root_owner = namespace_root.uid();
        for dir in real
            .ancestors()
            .skip(1)
            .take_while(|p| p.parent().is_some())
        {
            let m = fs::symlink_metadata(dir).map_err(|e| system_io(e, reason))?;
            // A private mount layout can add ancestors above the system-owned root.
            let trusted = Self::trusted(&m, system_owner)
                || (!dir.starts_with(root) && Self::trusted(&m, root_owner));
            Self::check_trust(m.is_dir() && trusted, dir, &m, reason)?;
        }
        let file = fd::openat2(
            fd::CWD,
            &real,
            fd::OFlags::RDONLY | fd::OFlags::NONBLOCK | fd::OFlags::CLOEXEC,
            fd::Mode::empty(),
            fd::ResolveFlags::NO_SYMLINKS,
        )
        .map(fs::File::from)
        .map_err(|e| match e {
            Errno::LOOP => Fault::refuse(reason),
            _ => system_io(e.into(), reason),
        })?;
        let m = file.metadata()?;
        Self::check_trust(
            m.is_file() && Self::trusted(&m, system_owner),
            &real,
            &m,
            reason,
        )?;
        Ok((Self::new(real, &m), file))
    }

    pub(crate) fn unchanged(&self, reason: &str) -> Result<()> {
        let m = fs::symlink_metadata(&self.path).map_err(|e| system_io(e, reason))?;
        require(m.is_file() && self.matches(&m), reason)
    }

    pub(crate) fn executable(&self, reason: &str) -> Result<()> {
        access(&self.path, fd::Access::EXEC_OK).map_err(|e| system_io(e.into(), reason))
    }

    fn matches(&self, m: &fs::Metadata) -> bool {
        self.inode() == (m.dev(), m.ino())
            && self.bytes == m.len()
            && self.ctime == (m.ctime(), m.ctime_nsec())
    }

    pub(crate) fn inode(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    pub(crate) fn witness(&self, pid: u32, start: u64, reason: &str) -> Result<()> {
        require(
            x11::start(pid).ok() == Some(start)
                && fs::metadata(format!("/proc/{pid}/exe")).is_ok_and(|m| self.matches(&m))
                && x11::start(pid).ok() == Some(start),
            reason,
        )
    }

    fn witnessed(&self, pid: u32, start: u64, reason: &str) -> Result<Value> {
        self.witness(pid, start, reason)?;
        Ok(json!({"status":"witnessed","image":self,"pid":pid,"start_time":start}))
    }
}

pub(crate) struct Executable {
    pub(crate) image: FileIdentity,
    file: fs::File,
}

impl Executable {
    pub(crate) fn system(name: &str, reason: &str) -> Result<Self> {
        Self::pinned(SYSTEM_BIN, name, reason)
    }

    fn pinned(root: &str, name: &str, reason: &str) -> Result<Self> {
        let path = Path::new(root).join(name);
        let binary = Self::open(&path, Path::new(root), reason)?;
        require(binary.image.path == path, reason)?;
        Ok(binary)
    }

    pub(crate) fn open(path: &Path, root: &Path, reason: &str) -> Result<Self> {
        let (image, file) = FileIdentity::open(path, root, reason)?;
        Self::from_file(image, file, reason)
    }

    fn from_file(image: FileIdentity, mut file: fs::File, reason: &str) -> Result<Self> {
        crate::native::check_elf(&mut file, true).map_err(on_refusal(|| Fault::refuse(reason)))?;
        image.executable(reason)?;
        image.unchanged(reason)?;
        Ok(Self { image, file })
    }

    pub(crate) fn command(&self) -> Command {
        // Keep this file open through spawn: the kernel execs this exact image.
        let mut command = Command::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()));
        command.arg0(&self.image.path);
        command
    }
}

pub(crate) fn editor() -> Result<Executable> {
    Executable::system("gedit", "editor_unavailable")
}

fn trusted_program_directory(path: &Path, system_owner: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && FileIdentity::trusted(&m, system_owner))
}

fn program_roots() -> Vec<&'static Path> {
    let mut roots = vec![Path::new(SYSTEM_BIN), Path::new("/bin")];
    let games = Path::new(SYSTEM_GAMES);
    if fs::metadata("/usr").is_ok_and(|usr| trusted_program_directory(games, usr.uid())) {
        roots.push(games);
    }
    roots
}

const LAUNCH_POLICY: &str = "unsupported_launch_policy";
const REPLACED: &str = "executable_replaced";

#[derive(Clone, Copy)]
struct InstalledPath(&'static str, &'static str);

impl InstalledPath {
    fn path(self) -> PathBuf {
        Path::new(self.0).join(self.1)
    }

    fn executable(self) -> Result<Executable> {
        Executable::pinned(self.0, self.1, LAUNCH_POLICY)
    }
}

#[derive(Clone, Copy)]
enum InterpreterKind {
    Python3,
    PosixSh,
    Perl,
}

impl InterpreterKind {
    fn name(self) -> &'static str {
        match self {
            Self::Python3 => "python3",
            Self::PosixSh => "posix_sh",
            Self::Perl => "perl",
        }
    }

    fn accepts(self, name: &str) -> bool {
        match self {
            Self::Python3 => {
                name == "python3"
                    || name.strip_prefix("python3.").is_some_and(|version| {
                        !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
                    })
            }
            Self::PosixSh => matches!(name, "sh" | "dash" | "bash"),
            Self::Perl => name == "perl",
        }
    }
}

#[derive(Clone, Copy)]
enum LauncherMode {
    PrivateBus(&'static str),
    Direct {
        prepare: fn(&Path) -> Result<()>,
        args: &'static [&'static str],
    },
}

struct AuditedLauncher {
    names: &'static [&'static str],
    script: InstalledPath,
    script_sha256: &'static str,
    shebang: &'static str,
    interpreter_kind: InterpreterKind,
    companion: InstalledPath,
    owner: InstalledPath,
    mode: LauncherMode,
    window_class: Option<&'static str>,
    /// The exact WM_CLASS of a startup dialog and the unmapped primary behind it.
    startup_class: Option<&'static str>,
}

const AUDITED_LAUNCHERS: &[AuditedLauncher] = &[
    AuditedLauncher {
        names: &["gnome-terminal"],
        script: InstalledPath(SYSTEM_BIN, "gnome-terminal"),
        script_sha256: "3a216a90f1285c1f59bb00f88728856b18d196ead203881d94e9739f588428ec",
        shebang: "#!/usr/bin/python3",
        interpreter_kind: InterpreterKind::Python3,
        companion: InstalledPath(SYSTEM_BIN, "gnome-terminal.real"),
        owner: InstalledPath("/usr/libexec", "gnome-terminal-server"),
        mode: LauncherMode::PrivateBus("org.gnome.Terminal"),
        window_class: None,
        startup_class: None,
    },
    AuditedLauncher {
        names: &["libreoffice", "soffice"],
        script: InstalledPath("/usr/lib", "libreoffice/program/soffice"),
        script_sha256: "eef555c71025262c67274dc6e98d00168c2a2ce0fcd16473c38609ff3ce2ace9",
        shebang: "#!/bin/sh",
        interpreter_kind: InterpreterKind::PosixSh,
        companion: InstalledPath("/usr/lib", "libreoffice/program/oosplash"),
        owner: InstalledPath("/usr/lib", "libreoffice/program/soffice.bin"),
        mode: LauncherMode::Direct {
            prepare: libreoffice_profile,
            args: &["--nologo"],
        },
        window_class: Some("libreoffice"),
        startup_class: Some("soffice\0Soffice\0"),
    },
];

impl AuditedLauncher {
    fn select(exe: &str, roots: &[&Path]) -> Option<&'static Self> {
        let path = Path::new(exe);
        AUDITED_LAUNCHERS.iter().find(|launcher| {
            launcher.names.iter().any(|name| {
                path == Path::new(name) || roots.iter().any(|root| path == root.join(name))
            })
        })
    }

    fn interpreter(&self) -> &Path {
        Path::new(&self.shebang[2..])
    }
}

fn launch_policy_detail(detail: &str) -> Fault {
    refusal_detail(LAUNCH_POLICY, detail)
}

fn require_launch_policy(proved: bool, detail: &str) -> Result<()> {
    proved
        .then_some(())
        .ok_or_else(|| launch_policy_detail(detail))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LauncherFile {
    image: FileIdentity,
    mtime: (i64, i64),
    sha256: Option<String>,
}

impl LauncherFile {
    fn read(image: FileIdentity, file: &fs::File) -> Result<Self> {
        let m = file.metadata()?;
        let sha256 = if image.bytes <= 8 * 1024 * 1024 {
            let mut bytes = vec![0; image.bytes as usize];
            file.read_exact_at(&mut bytes, 0)
                .map_err(|e| system_io(e, REPLACED))?;
            Some(digest(&bytes))
        } else {
            None
        };
        let pin = Self {
            image,
            mtime: (m.mtime(), m.mtime_nsec()),
            sha256,
        };
        pin.check(file)?;
        Ok(pin)
    }

    fn executable(exe: &Executable) -> Result<Self> {
        Self::read(exe.image.clone(), &exe.file)
    }

    fn check(&self, file: &fs::File) -> Result<()> {
        self.image.unchanged(REPLACED)?;
        let m = file.metadata()?;
        require(
            self.image.matches(&m) && self.mtime == (m.mtime(), m.mtime_nsec()),
            REPLACED,
        )
    }
}

fn launcher_interpreter(path: &Path, kind: InterpreterKind) -> Result<Executable> {
    let interpreter = Executable::open(path, Path::new(SYSTEM_BIN), LAUNCH_POLICY)?;
    let name = interpreter.image.path.file_name().and_then(|n| n.to_str());
    require_launch_policy(
        name.is_some_and(|n| kind.accepts(n)),
        "unexpected_launcher_interpreter",
    )?;
    Ok(interpreter)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LauncherIdentity {
    script: LauncherFile,
    interpreter: LauncherFile,
    companion: LauncherFile,
    owner: LauncherFile,
    interpreter_kind: String,
    bus_name: Option<String>,
}

struct LauncherFiles {
    spec: Option<&'static AuditedLauncher>,
    script: fs::File,
    interpreter_path: PathBuf,
    interpreter: Executable,
    companion: Option<Executable>,
    target_entry: Option<PathBuf>,
}

struct ProgramExecutable {
    owner: Executable,
    launcher: Option<LauncherFiles>,
}

impl ProgramExecutable {
    fn command(&self) -> Command {
        let mut command = self.launch_image().command();
        if let Some(entry) = self
            .launcher
            .as_ref()
            .and_then(|files| files.target_entry.as_ref())
        {
            command.arg0(entry);
        }
        command
    }

    fn launch_image(&self) -> &Executable {
        match &self.launcher {
            Some(files)
                if files
                    .spec
                    .is_some_and(|spec| matches!(spec.mode, LauncherMode::Direct { .. })) =>
            {
                files.companion.as_ref().unwrap()
            }
            _ => &self.owner,
        }
    }

    fn audited(spec: &'static AuditedLauncher, path: &Path) -> Result<Self> {
        let (script_image, script) =
            FileIdentity::open(path, Path::new(spec.script.0), LAUNCH_POLICY)?;
        script_image.executable(LAUNCH_POLICY)?;
        let script_pin = LauncherFile::read(script_image, &script)?;
        let mut header = vec![0; spec.shebang.len() + 1];
        require_launch_policy(
            script.read_exact_at(&mut header, 0).is_ok()
                && header.strip_suffix(b"\n") == Some(spec.shebang.as_bytes()),
            "unexpected_launcher_interpreter",
        )?;
        require_launch_policy(
            script_pin.sha256.as_deref() == Some(spec.script_sha256),
            "unaudited_launcher_revision",
        )?;

        let interpreter_path = spec.interpreter();
        let interpreter = launcher_interpreter(interpreter_path, spec.interpreter_kind)?;
        let companion = spec.companion.executable()?;
        let mut owner = spec.owner.executable()?;
        owner.image.launcher = Some(Box::new(LauncherIdentity {
            script: script_pin,
            interpreter: LauncherFile::executable(&interpreter)?,
            companion: LauncherFile::executable(&companion)?,
            owner: LauncherFile::executable(&owner)?,
            interpreter_kind: spec.interpreter_kind.name().into(),
            bus_name: match spec.mode {
                LauncherMode::PrivateBus(name) => Some(name.into()),
                LauncherMode::Direct { .. } => None,
            },
        }));
        Ok(Self {
            owner,
            launcher: Some(LauncherFiles {
                spec: Some(spec),
                script,
                interpreter_path: interpreter_path.to_owned(),
                interpreter,
                companion: Some(companion),
                target_entry: None,
            }),
        })
    }

    fn game_wrapper(image: FileIdentity, script: fs::File, roots: &[&Path]) -> Result<Self> {
        let unaudited = || launch_policy_detail("unaudited_wrapper");
        // The whole script must be a fixed exec forwarding its arguments.
        // The pinned ELF runs directly, so no script code runs.
        const MAX_SCRIPT_BYTES: u64 = 4096;
        require_launch_policy(image.bytes <= MAX_SCRIPT_BYTES, "unaudited_wrapper")?;
        let mut bytes = vec![0; image.bytes as usize];
        script
            .read_exact_at(&mut bytes, 0)
            .map_err(|e| system_io(e, REPLACED))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| unaudited())?;
        let (interpreter, body) = text
            .strip_prefix("#!")
            .and_then(|text| text.split_once('\n'))
            .ok_or_else(unaudited)?;
        let body = body.strip_suffix('\n').unwrap_or(body);
        let (kind, target) = match interpreter {
            "/bin/sh" | "/usr/bin/sh" | "/bin/bash" | "/usr/bin/bash" => {
                let word = body
                    .strip_prefix("exec ")
                    .and_then(|b| b.strip_suffix(" \"$@\""));
                let path = word.map(|w| {
                    w.strip_prefix('"')
                        .and_then(|p| p.strip_suffix('"'))
                        .or_else(|| w.strip_prefix('\'').and_then(|p| p.strip_suffix('\'')))
                        .unwrap_or(w)
                });
                (InterpreterKind::PosixSh, path)
            }
            "/usr/bin/perl" => (
                InterpreterKind::Perl,
                body.strip_prefix("exec '")
                    .and_then(|b| b.strip_suffix("', @ARGV;")),
            ),
            _ => return Err(unaudited()),
        };
        let target = target
            .filter(|t| t.starts_with('/') && t.split('/').skip(1).all(program_name))
            .ok_or_else(unaudited)?;
        let target_entry = Path::new(target);
        require_launch_policy(
            roots.iter().any(|root| target_entry.starts_with(root)),
            "unaudited_target_outside_program_roots",
        )?;
        let unaudited_target = || launch_policy_detail("unaudited_wrapper_target");
        let (path, root) = program_path(target, roots, None).map_err(|e| {
            if e.rc == 2 && e.code != LAUNCH_POLICY {
                unaudited_target()
            } else {
                e
            }
        })?;
        let mut owner =
            Executable::open(&path, &root, LAUNCH_POLICY).map_err(on_refusal(unaudited_target))?;
        let interpreter_path = Path::new(interpreter);
        let interpreter = launcher_interpreter(interpreter_path, kind)?;
        image.executable(LAUNCH_POLICY)?;
        let mut target_pin = LauncherFile::executable(&owner)?;
        if target_pin.sha256.is_none() {
            let row = crate::native::file_row(&mut owner.file.try_clone()?)?;
            target_pin.check(&owner.file)?;
            target_pin.sha256 = Some(row.sha256);
        }
        owner.image.launcher = Some(Box::new(LauncherIdentity {
            script: LauncherFile::read(image, &script)?,
            interpreter: LauncherFile::executable(&interpreter)?,
            companion: target_pin.clone(),
            owner: target_pin,
            interpreter_kind: kind.name().into(),
            bus_name: None,
        }));
        Ok(Self {
            owner,
            launcher: Some(LauncherFiles {
                spec: None,
                script,
                interpreter_path: interpreter_path.to_owned(),
                interpreter,
                companion: None,
                target_entry: Some(target_entry.to_owned()),
            }),
        })
    }

    fn check(&self, exe: &str) -> Result<()> {
        let spec = self.launcher.as_ref().and_then(|files| files.spec);
        let (path, _) = program_path(exe, &program_roots(), spec.map(|spec| spec.script))
            .map_err(|_| Fault::refuse(REPLACED))?;
        if let Some((files, proof)) = self
            .launcher
            .as_ref()
            .zip(self.owner.image.launcher.as_ref())
        {
            require(path == proof.script.image.path, REPLACED)?;
            let interpreter = files
                .interpreter_path
                .canonicalize()
                .map_err(|e| system_io(e, REPLACED))?;
            require(interpreter == proof.interpreter.image.path, REPLACED)?;
            proof.script.check(&files.script)?;
            proof.interpreter.check(&files.interpreter.file)?;
            if let Some(companion) = &files.companion {
                proof.companion.check(&companion.file)?;
            }
            if let Some(target) = &files.target_entry {
                let target = target.canonicalize().map_err(|e| system_io(e, REPLACED))?;
                require(target == self.owner.image.path, REPLACED)?;
            }
            proof.owner.check(&self.owner.file)?;
        } else {
            require(path == self.owner.image.path, REPLACED)?;
            self.owner.image.unchanged(REPLACED)?;
            require(
                self.owner.image.matches(&self.owner.file.metadata()?),
                REPLACED,
            )?;
        }
        Ok(())
    }
}

fn program_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
}

fn argv_bytes_valid(argv: &[String]) -> bool {
    argv.len() <= 128
        && argv.iter().map(|a| a.len() + 1).sum::<usize>() <= 8192
        && !argv.iter().any(|a| a.contains('\0'))
}

fn program_argv(argv: &[String]) -> Result<&str> {
    let exe = argv
        .first()
        .ok_or_else(|| Fault::refuse("invalid_arguments"))?;
    let path = Path::new(exe);
    require(
        argv_bytes_valid(argv)
            && (program_name(exe)
                || (path.is_absolute()
                    && !path
                        .components()
                        .any(|c| c == std::path::Component::ParentDir))),
        "invalid_arguments",
    )?;
    Ok(exe)
}

fn canonical_program_path(path: &Path) -> Result<Option<PathBuf>> {
    existing(path.canonicalize()).map_err(|e| system_io(e, LAUNCH_POLICY))
}

fn program_roots_on_disk(roots: &[&Path]) -> Result<BTreeSet<PathBuf>> {
    let mut canonical = BTreeSet::new();
    for root in roots {
        canonical.extend(canonical_program_path(root)?);
    }
    require(!canonical.is_empty(), LAUNCH_POLICY)?;
    Ok(canonical)
}

fn program_path(
    exe: &str,
    roots: &[&Path],
    script: Option<InstalledPath>,
) -> Result<(PathBuf, PathBuf)> {
    let canonical = program_roots_on_disk(roots)?;
    let path = Path::new(exe);
    let entries: Vec<_> = if path.is_absolute() {
        require(
            roots.iter().any(|root| path.starts_with(root)),
            LAUNCH_POLICY,
        )?;
        vec![path.to_owned()]
    } else {
        canonical.iter().map(|root| root.join(path)).collect()
    };
    let mut matches = BTreeMap::new();
    for entry in entries {
        let Some(real) = canonical_program_path(&entry)? else {
            continue;
        };
        // Audited launchers may pin targets outside the roots; games entries may not.
        let root = if let Some(script) = script
            && !entry.starts_with(SYSTEM_GAMES)
        {
            require_launch_policy(real == script.path(), "unexpected_launcher_path")?;
            PathBuf::from(script.0)
        } else {
            canonical
                .iter()
                .find(|r| real.starts_with(r))
                .cloned()
                .ok_or_else(|| launch_policy_detail("unaudited_target_outside_program_roots"))?
        };
        matches.insert(real, root);
    }
    require(matches.len() <= 1, "ambiguous_executable")?;
    matches
        .pop_first()
        .ok_or_else(|| Fault::refuse("program_not_found"))
}

fn program_executable(argv: &[String]) -> Result<ProgramExecutable> {
    let exe = program_argv(argv)?;
    let roots = program_roots();
    let spec = AuditedLauncher::select(exe, &roots);
    let (path, root) = program_path(exe, &roots, spec.map(|spec| spec.script))?;
    if let Some(spec) = spec.filter(|spec| path == spec.script.path()) {
        return ProgramExecutable::audited(spec, &path);
    }
    let (image, file) = FileIdentity::open(&path, &root, LAUNCH_POLICY)?;
    let mut header = [0; 2];
    if file.read_at(&mut header, 0)? == header.len() && &header == b"#!" {
        if root == Path::new(SYSTEM_GAMES) {
            return ProgramExecutable::game_wrapper(image, file, &roots);
        }
        return Err(launch_policy_detail("unaudited_wrapper"));
    }
    Ok(ProgramExecutable {
        owner: Executable::from_file(image, file, LAUNCH_POLICY)?,
        launcher: None,
    })
}

/// Inspect the installed executable selected by argv without starting a process.
pub fn resolve_program(argv: &[String]) -> Result<FileIdentity> {
    Ok(program_executable(argv)?.owner.image)
}

fn pin_program(argv: &[String], expected: &FileIdentity) -> Result<ProgramExecutable> {
    program_argv(argv)?;
    let binary = program_executable(argv).map_err(on_refusal(|| Fault::refuse(REPLACED)))?;
    require(binary.owner.image == *expected, REPLACED)?;
    Ok(binary)
}

/// Enumerate executable basenames in the authorized installation roots.
pub fn installed_program_names() -> Result<Vec<String>> {
    let mut names = BTreeSet::new();
    for root in program_roots_on_disk(&program_roots())? {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if let Ok(name) = entry.file_name().into_string()
                && program_name(&name)
                && entry.path().is_file()
                && access(entry.path(), fd::Access::EXEC_OK).is_ok()
            {
                names.insert(name);
            }
        }
    }
    Ok(names.into_iter().collect())
}

pub(crate) fn dependency_result(result: Result<Value>) -> Value {
    match result {
        Ok(row) => row,
        Err(e) => json!({"status":"unavailable","reason":e.code}),
    }
}

fn launch_dependencies() -> Value {
    json!({"schema":DEPENDENCY_SCHEMA,"ocr":crate::vision::ocr_dependency()})
}

/// Inspect installed graphical dependencies without opening or enumerating browser profiles.
pub fn effective_dependencies() -> Value {
    let mut report = launch_dependencies();
    let executable = |result: Result<Executable>| {
        dependency_result(result.map(|e| json!({"status":"resolved","image":e.image})))
    };
    report["xvfb"] = executable(Executable::system("Xvfb", "xvfb_unavailable"));
    report["session_bus"] = executable(Executable::system("dbus-daemon", "bus_unavailable"));
    report["editor"] = executable(editor());
    report["chrome"] = profile::chrome_dependency();
    report
}

fn present(path: &Path) -> std::io::Result<bool> {
    Ok(profile::optional_meta(path)?.is_some())
}

fn pin_path(path: &Path) -> Result<fs::File> {
    Ok(fd::open(
        path,
        fd::OFlags::PATH | fd::OFlags::NOFOLLOW | fd::OFlags::CLOEXEC,
        fd::Mode::empty(),
    )
    .map(fs::File::from)?)
}

// Readiness only wakes; the caller still proves exit, reap or absence.
fn wait_for_exit_wake(handles: &[OwnedFd], until: Instant, fallback: Duration) {
    let mut fds: Vec<_> = handles
        .iter()
        .map(|fd| PollFd::new(fd, PollFlags::IN))
        .collect();
    while !fds.is_empty() {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        let Ok(timeout) = remaining.try_into() else {
            break;
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => return,
            Ok(_) if fds.iter().any(|fd| fd.revents().contains(PollFlags::IN)) => return,
            Err(Errno::INTR) => continue,
            _ => break,
        }
    }
    thread::sleep(fallback.min(until.saturating_duration_since(Instant::now())));
}

fn recorded_pidfd(pid: Pid, birth: u64) -> Option<OwnedFd> {
    let handle = pidfd_open(pid, PidfdFlags::empty()).ok()?;
    (x11::start(pid.as_raw_pid() as u32).ok() == Some(birth)).then_some(handle)
}

/// A Linux PTY with no reopen-by-name step. The locked nix/rustix features lack
/// termios/pty wrappers: keep the ioctl ABI here and never pass an unowned fd.
pub(crate) struct SerialPty {
    master: Option<OwnedFd>,
    slave: Option<OwnedFd>,
    pub(crate) path: PathBuf,
    identity: (u64, u64),
    removed: bool,
}

impl SerialPty {
    pub(crate) fn open() -> Result<Self> {
        use nix::libc;
        use std::os::fd::FromRawFd;

        let master = fd::open(
            "/dev/ptmx",
            fd::OFlags::RDWR | fd::OFlags::NOCTTY | fd::OFlags::NONBLOCK | fd::OFlags::CLOEXEC,
            fd::Mode::empty(),
        )?;
        let raw = master.as_raw_fd();
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        // SAFETY: master stays open; TIOCGPTPEER's fresh fd is owned by slave at once.
        let slave = unsafe {
            if libc::grantpt(raw) < 0 || libc::unlockpt(raw) < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let peer = libc::ioctl(raw, libc::TIOCGPTPEER, flags);
            if peer < 0 {
                return Err(io::Error::last_os_error().into());
            }
            OwnedFd::from_raw_fd(peer)
        };
        // SAFETY: TIOCSPTLCK reads an int; tcgetattr fills the local termios; neither
        // keeps a pointer. Relocking blocks another open of the guest's slave.
        unsafe {
            let mut attrs = std::mem::zeroed::<libc::termios>();
            if libc::ioctl(raw, libc::TIOCSPTLCK, &1_i32) < 0
                || libc::tcgetattr(slave.as_raw_fd(), &mut attrs) < 0
            {
                return Err(io::Error::last_os_error().into());
            }
            libc::cfmakeraw(&mut attrs);
            if libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &attrs) < 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        let path = Self::name(&master)?;
        let stat = fd::fstat(&slave)?;
        let tty = Self {
            master: Some(master),
            slave: Some(slave),
            path,
            identity: (stat.st_dev, stat.st_ino),
            removed: false,
        };
        tty.verify_master()?;
        Ok(tty)
    }

    fn name(master: &OwnedFd) -> Result<PathBuf> {
        use nix::libc;
        let mut index = 0_u32;
        let mut locked = 0_i32;
        // SAFETY: the getters write one u32 and one i32.
        unsafe {
            if libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut index) < 0
                || libc::ioctl(master.as_raw_fd(), libc::TIOCGPTLCK, &mut locked) < 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        require(locked == 1, "VM_IDENTITY_UNPROVED")?;
        Ok(PathBuf::from(format!("/dev/pts/{index}")))
    }

    pub(crate) fn master(&self) -> Result<&OwnedFd> {
        self.master.as_ref().ok_or_else(|| Fault::refuse("closed"))
    }

    fn matches(&self, meta: &fs::Metadata) -> bool {
        meta.file_type().is_char_device() && (meta.dev(), meta.ino()) == self.identity
    }

    fn verify_master(&self) -> Result<()> {
        let master = self.master()?;
        require(
            Self::name(master)? == self.path
                && self.matches(&fs::symlink_metadata(&self.path)?)
                && fd::fcntl_getfl(master)?.contains(fd::OFlags::NONBLOCK),
            "VM_IDENTITY_UNPROVED",
        )
    }

    pub(crate) fn attach(&mut self, command: &mut Command) -> Result<()> {
        let slave = self.slave.take().ok_or_else(|| Fault::refuse("closed"))?;
        command
            .stdin(slave.try_clone()?)
            .stdout(slave)
            .stderr(Stdio::null());
        Ok(())
    }

    pub(crate) fn verify_guest(&self, pid: u32) -> Result<()> {
        self.verify_master()?;
        for n in [0, 1] {
            let file = fs::metadata(format!("/proc/{pid}/fd/{n}"))?;
            require(self.matches(&file), "VM_IDENTITY_UNPROVED")?;
        }
        Ok(())
    }

    pub(crate) fn check_supervisor(&self) -> Result<()> {
        for entry in fs::read_dir("/proc/self/fd")? {
            if let Some(m) = existing(fs::metadata(entry?.path()))? {
                require(!self.matches(&m), "VM_IDENTITY_UNPROVED")?;
            }
        }
        Ok(())
    }

    pub(crate) fn close(&mut self) -> Result<()> {
        if self.removed {
            return Ok(()); // A later guest may already own this devpts index.
        }
        self.slave.take();
        if self.master.is_some() {
            self.check_supervisor()?;
            self.verify_master()?;
            self.master.take();
        }
        match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.removed = true;
                Ok(())
            }
            _ => Err(Fault::cleanup("serial PTY disappearance unproved")),
        }
    }
}

/// The leader stays waitable through the last group signal. A reaped leader never
/// authorizes another signal, even if its PGID still exists.
pub(crate) struct SerialChild {
    child: Child,
    birth: Option<u64>,
    pidfd: Option<OwnedFd>,
    exit: Option<SerialExit>,
    method: &'static str,
    grace: Duration,
    released: bool,
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct SerialExit {
    pub(crate) exit_code: i32,
    pub(crate) close_method: &'static str,
    pub(crate) exit_to_reap_ns: u128,
    pub(crate) grace_ns: u128,
}

impl SerialChild {
    /// A KVM registration must never silently launch an emulated or fake guest.
    pub(crate) fn require_kvm() -> Result<()> {
        use nix::libc;
        const KVM_GET_API_VERSION: libc::Ioctl = libc::_IO(0xae, 0);
        const KVM_API_VERSION: i32 = 12;
        let device = fd::open(
            "/dev/kvm",
            fd::OFlags::RDWR | fd::OFlags::CLOEXEC | fd::OFlags::NOFOLLOW,
            fd::Mode::empty(),
        )
        .map(fs::File::from)
        .map_err(|_| Fault::refuse("kvm_unavailable"))?;
        // SAFETY: KVM_GET_API_VERSION takes no pointer; the fd outlives the ioctl.
        require(
            device.metadata()?.file_type().is_char_device()
                && unsafe { libc::ioctl(device.as_raw_fd(), KVM_GET_API_VERSION, 0) }
                    == KVM_API_VERSION,
            "kvm_unavailable",
        )
    }

    pub(crate) fn launcher(path: &Path, file: fs::File) -> Result<Executable> {
        let image = FileIdentity::new(path.to_owned(), &file.metadata()?);
        Executable::from_file(image, file, "VM_PIN_MISMATCH")
    }

    pub(crate) fn spawn(mut command: Command, images: [fs::File; 2], end: Instant) -> Result<Self> {
        use nix::libc;
        // SAFETY: only async-signal-safe fd operations and setsid run between fork and
        // exec. CLOEXEC is never cleared in the supervisor; the closure owns both sealed fds.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0
                    || libc::syscall(
                        libc::SYS_close_range,
                        3_u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                for file in &images {
                    if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        // Other session censuses must not claim this group as an escapee.
        let mut launched = LAUNCHED.lock().map_err(Fault::cleanup)?;
        in_time(end, "deadline")?;
        let child = command.spawn().map_err(startup_io)?;
        launched.insert(Pid::from_child(&child).as_raw_pid());
        // No fallible work until the caller has retained the child.
        Ok(Self {
            child,
            birth: None,
            pidfd: None,
            exit: None,
            method: "natural",
            grace: Duration::ZERO,
            released: false,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    // setsid made this waitable child both the session and group leader.
    fn pgid(&self) -> Pid {
        Pid::from_child(&self.child)
    }

    pub(crate) fn bind(&mut self) -> Result<u64> {
        let birth = x11::start(self.pid())?;
        self.birth = Some(birth);
        self.pidfd = recorded_pidfd(self.pgid(), birth);
        self.pidfd()?;
        self.check_leader()?;
        Ok(birth)
    }

    pub(crate) fn pidfd(&self) -> Result<&OwnedFd> {
        self.pidfd
            .as_ref()
            .ok_or_else(|| Fault::refuse("VM_IDENTITY_UNPROVED"))
    }

    fn check_leader(&self) -> Result<()> {
        let pgid = self.pgid();
        require(
            self.exit.is_none()
                && pgid.as_raw_pid() > 1
                && getpgid(Some(pgid))? == pgid
                && self
                    .birth
                    .is_some_and(|birth| x11::start(self.pid()).ok() == Some(birth)),
            "VM_IDENTITY_UNPROVED",
        )
    }

    fn status(&self) -> Result<Option<WaitIdStatus>> {
        peek_exit(self.pgid())
    }

    fn wait_exit(&self, end: Instant) -> Result<bool> {
        while self.status()?.is_none() {
            if Instant::now() >= end {
                return Ok(false);
            }
            wait_for_exit_wake(self.pidfd.as_slice(), end, Duration::from_millis(5));
        }
        Ok(true)
    }

    pub(crate) fn verify_live(&self, image: &FileIdentity) -> Result<()> {
        self.check_leader()?;
        let since = self
            .birth
            .ok_or_else(|| Fault::refuse("VM_IDENTITY_UNPROVED"))?;
        image.witness(self.pid(), since, "VM_IDENTITY_UNPROVED")?;
        require(self.status()?.is_none(), "VM_LAUNCH_EXITED")
    }

    fn group_member(&self, pid: Pid) -> Result<bool> {
        // A group outside this namespace reads as PGID zero: compare the raw value.
        // SAFETY: getpgid takes a process ID and no pointers.
        let group = unsafe { nix::libc::getpgid(pid.as_raw_pid()) };
        if group >= 0 {
            return Ok(group == self.pgid().as_raw_pid());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(Errno::SRCH.raw_os_error()) {
            return Ok(false);
        }
        Err(Fault::cleanup(error))
    }

    fn group_members(&self) -> Result<Vec<Pid>> {
        let leader = self.pgid();
        let mut members = Vec::new();
        // setsid isolates the guest's group, reparented members included.
        // The waitable leader pins the PGID during the scan.
        for entry in fs::read_dir("/proc").map_err(Fault::cleanup)? {
            let entry = entry.map_err(Fault::cleanup)?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok())
                .and_then(Pid::from_raw)
                .filter(|&pid| pid != leader)
            else {
                continue;
            };
            if self.group_member(pid)? {
                members.push(pid);
            }
        }
        Ok(members)
    }

    fn collect(&mut self, observed: WaitIdStatus) -> Result<SerialExit> {
        use std::os::unix::process::ExitStatusExt;
        let code =
            wait_exit_code(observed).ok_or_else(|| Fault::cleanup("missing serial exit status"))?;
        let seen = Instant::now();
        let status = self
            .child
            .try_wait()?
            .ok_or_else(|| Fault::cleanup("lost serial exit"))?;
        let exit = SerialExit {
            exit_code: code,
            close_method: self.method,
            exit_to_reap_ns: seen.elapsed().as_nanos(),
            grace_ns: self.grace.as_nanos(),
        };
        // Record the reap before any fallible check.
        self.exit = Some(exit);
        self.pidfd.take();
        require(
            status.code().or_else(|| status.signal().map(|n| -n)) == Some(code),
            "VM_IDENTITY_UNPROVED",
        )?;
        Ok(exit)
    }

    fn release_group(&mut self) -> Result<()> {
        if !self.released {
            let mut launched = LAUNCHED.lock().map_err(Fault::cleanup)?;
            require(
                test_kill_process_group(self.pgid()) == Err(Errno::SRCH),
                "serial_group_live",
            )?;
            launched.remove(&self.pgid().as_raw_pid());
            self.released = true;
        }
        Ok(())
    }

    pub(crate) fn collect_poweroff(&mut self) -> Result<bool> {
        self.check_leader()?;
        let Some(status) = self.status()? else {
            return Ok(false);
        };
        require(
            self.method == "natural" && status.exit_status() == Some(0),
            "serial_exit",
        )?;
        require(self.group_members()?.is_empty(), "serial_group_live")?;
        self.collect(status)?;
        self.release_group()?;
        Ok(true)
    }

    fn signal(&mut self, signal: Signal, method: &'static str) -> Result<()> {
        self.check_leader()?;
        self.status()?; // WNOWAIT also proves the leader is our child.
        match kill_process_group(self.pgid(), signal) {
            Ok(()) => self.method = method,
            Err(Errno::SRCH) => (),
            Err(e) => return Err(Fault::cleanup(e)),
        }
        Ok(())
    }

    pub(crate) fn close(&mut self, end: Instant) -> Result<SerialExit> {
        if let Some(exit) = self.exit {
            self.release_group()?;
            return Ok(exit);
        }
        if self.birth.is_none() {
            self.birth = Some(x11::start(self.pid())?);
        }
        self.check_leader()?;
        let mut gone = self.status()?.is_some();
        if !gone && self.method == "natural" {
            in_time(end, "deadline")?;
            self.signal(Signal::TERM, "term")?;
            let start = Instant::now();
            let grace = Duration::from_secs(2).min(end.saturating_duration_since(start) / 2);
            gone = self.wait_exit(start + grace)?;
            self.grace = start.elapsed();
        }
        if !gone {
            in_time(end, "deadline")?;
            self.signal(Signal::KILL, "kill")?;
            require(self.wait_exit(end)?, "deadline")?;
        }
        let status = self
            .status()?
            .ok_or_else(|| Fault::cleanup("serial child still live"))?;
        let mut members = self.group_members()?;
        if !members.is_empty() {
            in_time(end, "deadline")?;
            // Sweep survivors while the exited leader pins the group, then reap
            // adopted descendants by their own pidfds.
            self.signal(Signal::KILL, self.method)?;
            loop {
                in_time(end, "deadline")?;
                for pid in members {
                    let handle = match pidfd_open(pid, PidfdFlags::empty()) {
                        Ok(handle) => handle,
                        Err(Errno::SRCH) => continue,
                        Err(error) => return Err(Fault::cleanup(error)),
                    };
                    if !self.group_member(pid)? {
                        continue;
                    }
                    match waitid(
                        WaitId::PidFd(handle.as_fd()),
                        WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
                    ) {
                        Ok(_) | Err(Errno::INTR | Errno::CHILD) => (),
                        Err(error) => return Err(Fault::cleanup(error)),
                    }
                }
                members = self.group_members()?;
                if members.is_empty() {
                    break;
                }
                wait_for_exit_wake(&[], end, Duration::from_millis(5));
            }
        }
        let exit = self.collect(status)?;
        self.release_group()?;
        Ok(exit)
    }
}

fn open_cleanup_deadline(until: Instant) -> Instant {
    // Only the rollback scope receives the separate teardown allowance.
    open_cleanup_end()
        .or_else(open_deadline)
        .map_or(until, |end| until.min(end))
}

fn reap_profile_crashpad(root: &Path) -> Result<()> {
    let mut database = OsString::from("--database=");
    database.push(root.join("Crash Reports"));
    let until = open_cleanup_deadline(Instant::now() + Duration::from_secs(2));
    // Crashpad detaches from Chrome's group and the resident adopts it.
    for pid in host_children()? {
        let proc = PathBuf::from(format!("/proc/{pid}"));
        if existing(fs::read_to_string(proc.join("comm")))?
            .is_none_or(|c| c.trim() != "chrome_crashpad")
        {
            continue;
        }
        let birth = match x11::start(pid.as_raw_pid() as u32) {
            Ok(birth) => birth,
            Err(e) if e.code == "stale_process" => continue,
            Err(e) => return Err(e),
        };
        let handle = match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(handle) => handle,
            Err(Errno::SRCH) => continue,
            Err(e) => return Err(e.into()),
        };
        let Some(args) = existing(fs::read(proc.join("cmdline")))? else {
            continue;
        };
        // An empty command line is an exited helper; another clone's live helper stays.
        if !args.is_empty() && !args.split(|&b| b == 0).any(|a| a == database.as_bytes()) {
            continue;
        }
        match x11::start(pid.as_raw_pid() as u32) {
            Ok(current) if current == birth => (),
            Ok(_) => continue,
            Err(e) if e.code == "stale_process" => continue,
            Err(e) => return Err(e),
        }
        loop {
            match waitid(
                WaitId::PidFd(handle.as_fd()),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
            ) {
                Ok(Some(_)) | Err(Errno::CHILD | Errno::SRCH) => break,
                Ok(None) if Instant::now() < until => {
                    wait_for_exit_wake(
                        std::slice::from_ref(&handle),
                        until,
                        Duration::from_millis(5),
                    );
                }
                Ok(None) => return Err(Fault::cleanup("profile crash handler still running")),
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

/// Every host thread's children; the host is a subreaper of detached descendants.
fn host_children() -> Result<Vec<Pid>> {
    process_children(Path::new("/proc/self"))
}

fn process_children(proc: &Path) -> Result<Vec<Pid>> {
    let mut pids = vec![];
    for task in fs::read_dir(proc.join("task"))? {
        let Some(children) = existing(fs::read_to_string(task?.path().join("children")))? else {
            continue;
        };
        let parsed = children
            .split_whitespace()
            .map(|raw| raw.parse::<i32>().ok());
        pids.extend(
            parsed
                .flatten()
                .filter(|&p| p > 1)
                .filter_map(Pid::from_raw),
        );
    }
    Ok(pids)
}
// A managed client has WM_STATE; a bare client is a root child. Stopping at clients
// keeps toolkit children from posing as top-levels.
pub(crate) fn profile_clients(x: &X, pid: u32, birth: u64) -> Result<Vec<Witness>> {
    let role = x.intern_atom(true, b"WM_WINDOW_ROLE")?.reply()?.atom;
    let mut result = vec![];
    clients(x, |id| match x11::witness(x, id, pid, birth) {
        Ok(w) => {
            // Confirm a browser toplevel; under a reparenting WM, WM_STATE marks the client.
            let browser = role != 0
                && x11::sibling_reply(
                    id,
                    x.get_property(false, id, role, AtomEnum::STRING, 0, 32)?
                        .reply(),
                )?
                .is_some_and(|v| v.bytes_after == 0 && v.value == b"browser");
            if browser {
                result.push(w);
            }
            Ok(true)
        }
        Err(e) if racing(&e) => Ok(false),
        Err(e) => Err(e),
    })?;
    Ok(result)
}

fn racing(e: &Fault) -> bool {
    matches!(
        e.code.as_str(),
        "target_mismatch" | "stale_target" | "window_not_viewable"
    )
}

fn focus_program_window(x: &X, xid: u32, fresh: bool) -> Result<()> {
    // Only the first open focuses, and only from a neutral display.
    let focus = x.get_input_focus()?.reply()?.focus;
    if fresh && (focus <= 1 || focus == x11::root(x)) {
        x.set_input_focus(InputFocus::PARENT, xid, 0u32)?.check()?;
    }
    Ok(())
}

/// Recheck a selected window inside the caller's server grab. `window_unproved` means that
/// the candidate was lost, so the bounded poll may select again.
fn ready_program_window(x: &X, main: &Witness, fresh: bool) -> Result<(Witness, String)> {
    x11::primary(x, main.xid)
        .and_then(|primary| require(primary, "window_unproved"))
        .and_then(|()| ready_window(x, main, fresh))
        .map_err(lost_candidate)
}

fn ready_window(x: &X, main: &Witness, fresh: bool) -> Result<(Witness, String)> {
    // Ownership, viewability and focus hold on one live window; geometry and class may change.
    let owner = (main.pid, main.start_time, main.executable.clone());
    let ready = x11::drawable(x, main.xid, owner, false, true)?;
    focus_program_window(x, ready.xid, fresh)?;
    let title = x11::title(x, ready.xid)?;
    Ok((ready, title))
}

fn lost_candidate(error: Fault) -> Fault {
    if racing(&error)
        || matches!(
            error.code.as_str(),
            "invalid_transient" | "foreign_transient" | "stale_process"
        )
    {
        Fault::refuse("window_unproved")
    } else {
        error
    }
}

/// Focus must rest on this program's windows, and exactly on a dialog that stands in for
/// its primary.
fn proved_program_focus(x: &X, root: u32, dialog: Option<u32>, group: Pid) -> Result<()> {
    let owned = |pid| member(pid, group);
    let proved = match dialog {
        Some(dialog) => x11::owned_focus(x, root, owned)
            .map(|path| path.first().is_some_and(|entry| entry.0 == dialog)),
        None => {
            let focus = x.get_input_focus()?.reply()?.focus;
            Ok(focus > 1 && focus != x11::root(x) && x11::client_pid(x, focus)?.is_some_and(owned))
        }
    };
    match proved {
        Ok(true) => Ok(()),
        Err(e)
            if !matches!(
                e.code.as_str(),
                "focus_mismatch" | "foreign_focus" | "foreign_transient"
            ) =>
        {
            Err(e)
        }
        _ => Err(Fault::refuse(FOCUS_UNPROVED.1)),
    }
}

/// The primary behind the dialog that a Program shows first. It may stay unmapped until
/// the dialog closes, and a dialog without a parent is its own primary.
#[derive(Clone)]
pub(crate) struct Startup {
    pub(crate) root: Witness,
    /// The class component an audited primary takes once its document is ready.
    pub(crate) class: Option<&'static str>,
}

/// One selected window inside its readiness attempt.
pub(crate) struct Opening {
    pub(crate) drawable: Witness,
    pub(crate) startup: Option<Startup>,
    pub(crate) title: String,
}

/// What an attempt binds: the display, the app group and its first process.
pub(crate) struct OpeningSeat<'a> {
    pub(crate) x: &'a X,
    pub(crate) display: &'a Display,
    pub(crate) group: Pid,
    pub(crate) process: (u32, u64),
}

/// Bind one attempt. The callee takes display custody, grabs the server once, runs `ready`
/// and enrolls its watches before it releases either.
pub(crate) type Enroll<'a> =
    &'a mut dyn FnMut(&OpeningSeat<'_>, &mut dyn FnMut() -> Result<Opening>) -> Result<Opening>;

/// The stage and rule that refused the last Program candidate.
type CandidateRule = (&'static str, &'static str);
const CANDIDATE_LOST: CandidateRule = ("readiness", "candidate_lost");
const FOCUS_UNPROVED: CandidateRule = ("readiness", "focus_unproved");
const AMBIGUOUS_CANDIDATES: CandidateRule = ("selection", "ambiguous_window");

/// Why a discovery scan selected nothing, from the least to the most specific rule.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rejection {
    NoCandidate,
    OutsideGroup,
    NotViewable,
    ForeignTransient,
    InvalidTransient,
}

impl Rejection {
    fn rule(self) -> CandidateRule {
        (
            "discovery",
            match self {
                Self::NoCandidate => "no_candidate",
                Self::OutsideGroup => "outside_group_or_no_owner",
                Self::NotViewable => "window_not_viewable",
                Self::ForeignTransient => "foreign_transient",
                Self::InvalidTransient => "invalid_transient",
            },
        )
    }

    fn of(error: &Fault) -> Option<Self> {
        Some(match error.code.as_str() {
            "window_not_viewable" => Self::NotViewable,
            "foreign_transient" => Self::ForeignTransient,
            "invalid_transient" => Self::InvalidTransient,
            _ if racing(error) || error.code == "stale_process" => Self::NoCandidate,
            _ => return None,
        })
    }
}

#[derive(Default)]
struct OpenTrace {
    /// The launched application's child, once it exists.
    application: Option<usize>,
    candidate: Option<CandidateRule>,
}

impl OpenTrace {
    /// Add the candidate diagnostic to an ordinary refusal or to one cut off by its deadline.
    fn attach(&self, mut error: Fault) -> Fault {
        let expired = crate::authority::open_deadline().is_some_and(|end| Instant::now() >= end);
        if let Some((stage, reason)) = self.candidate
            && error.rc != 3
            && (expired
                || matches!(
                    error.code.as_str(),
                    "window_unproved" | "ambiguous_window" | "deadline"
                ))
            && let Ok(mut detail) = serde_json::from_str::<Value>(&error.detail)
            && detail.is_object()
        {
            detail["candidate_stage"] = json!(stage);
            detail["candidate_reason"] = json!(reason);
            error.detail = detail.to_string();
        }
        error
    }
}

/// Walk candidate clients; a client `claim` recognises has its subtree skipped.
fn clients(x: &X, mut claim: impl FnMut(u32) -> Result<bool>) -> Result<()> {
    let root = x11::root(x);
    let state = x.intern_atom(true, b"WM_STATE")?.reply()?.atom;
    let mut todo: Vec<_> = x
        .query_tree(root)?
        .reply()?
        .children
        .into_iter()
        .map(|id| (id, true))
        .collect();
    let list = x.intern_atom(true, b"_NET_CLIENT_LIST")?.reply()?.atom;
    let mut listed = BTreeSet::new();
    if list != 0 {
        let v = x
            .get_property(false, root, list, AtomEnum::WINDOW, 0, 4096)?
            .reply()?;
        if v.type_ != 0 {
            require(
                v.type_ == u32::from(AtomEnum::WINDOW) && v.format == 32 && v.bytes_after == 0,
                "invalid_client_list",
            )?;
            listed.extend(
                v.value32()
                    .ok_or_else(|| Fault::refuse("invalid_client_list"))?,
            );
        }
    }
    let mut visited = 0;
    while let Some((id, direct)) = todo.pop() {
        visited += 1;
        require(visited + todo.len() <= 4096, "window_limit")?;
        let Some(a) = x11::sibling_reply(id, x.get_window_attributes(id)?.reply())? else {
            continue;
        };
        if a.class != WindowClass::INPUT_OUTPUT {
            continue;
        }
        let managed = if state != 0 {
            let Some(v) =
                x11::sibling_reply(id, x.get_property(false, id, state, state, 0, 2)?.reply())?
            else {
                continue;
            };
            v.type_ == state && v.format == 32 && v.value_len == 2 && v.bytes_after == 0
        } else {
            false
        };
        if !a.override_redirect && (direct || managed || listed.contains(&id)) && claim(id)? {
            continue;
        }
        if !managed
            && a.map_state == MapState::VIEWABLE
            && let Some(tree) = x11::sibling_reply(id, x.query_tree(id)?.reply())?
        {
            require(
                visited + todo.len() + tree.children.len() <= 4096,
                "window_limit",
            )?;
            todo.extend(tree.children.into_iter().map(|id| (id, false)));
        }
    }
    Ok(())
}

/// Standalone gedit: private keyfile settings, no session or system bus.
fn gedit(
    binary: &Executable,
    home: &Path,
    display: &str,
    auth: &Path,
    cwd: &Path,
) -> Result<Command> {
    let conf = home.join(".config/glib-2.0/settings");
    fs::create_dir_all(&conf)?;
    fs::write(
        conf.join("keyfile"),
        "[org/gnome/gedit/preferences/editor]\nensure-trailing-newline=false\n",
    )?;
    let mut editor = binary.command();
    private_env(&mut editor, home, display, auth)
        .current_dir(cwd)
        .env("GSETTINGS_BACKEND", "keyfile")
        .env("GTK_USE_PORTAL", "0")
        .env("NO_AT_BRIDGE", "1")
        .env("GIO_USE_VFS", "local")
        .env("DBUS_SESSION_BUS_ADDRESS", "disabled:")
        .args(["--standalone", "--wait"]);
    Ok(editor)
}

#[derive(Serialize)]
struct ClosePhase {
    elapsed_ns: u128,
    outcome: &'static str,
}

impl ClosePhase {
    fn finished(started: Instant, outcome: &'static str) -> Self {
        Self {
            elapsed_ns: started.elapsed().as_nanos(),
            outcome,
        }
    }

    fn waited(started: Instant, reached: bool, success: &'static str) -> Self {
        Self::finished(started, if reached { success } else { "expired" })
    }
}

#[derive(Default, Serialize)]
struct BrowserClosePhases {
    #[serde(skip_serializing_if = "Option::is_none")]
    window_notify: Option<ClosePhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cdp_release: Option<ClosePhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_idle_after_notify: Option<ClosePhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_idle_after_owner_term: Option<ClosePhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_term: Option<ClosePhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_term_grace: Option<GroupTermGrace>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_reap: Option<ClosePhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_cleanup: Option<ClosePhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    program_exit_after_notify: Option<ClosePhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    escapee_term_grace: Option<GroupTermGrace>,
}

/// A Program's WM_DELETE_WINDOW allowance before its group drains.
const PROGRAM_NOTIFY_GRACE: Duration = Duration::from_secs(1);
const BROWSER_HELPER_TERM_GRACE: Duration = Duration::from_millis(100);
/// A persistent profile outlives the session, so its browser gets longer to write it.
const PERSISTENT_EXIT_GRACE: Duration = Duration::from_secs(5);
/// An instance escapee's TERM allowance before KILL.
const ESCAPEE_TERM_GRACE: Duration = Duration::from_secs(1);

/// comm is mutable: publish only a simple name.
fn simple_name(name: &str) -> Option<String> {
    (!name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'_')))
    .then(|| name.to_owned())
}

fn process_name(pid: impl std::fmt::Display) -> Option<String> {
    let comm = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    simple_name(comm.trim_end_matches('\n'))
}

/// Whether a host adoptee names this instance's private HOME. Only a process the
/// instance started inherits it; an unreadable environment proves nothing.
fn instance_escapee(pid: i32, home: &Path) -> bool {
    let mut entry = b"HOME=".to_vec();
    entry.extend_from_slice(home.as_os_str().as_bytes());
    fs::read(format!("/proc/{pid}/environ"))
        .is_ok_and(|environ| environ.split(|&b| b == 0).any(|e| e == entry))
}

#[derive(Serialize)]
struct GroupTermGrace {
    #[serde(flatten)]
    timing: ClosePhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    survivors: Option<Vec<TermSurvivor>>,
    #[serde(skip)]
    escalated: bool,
}

#[derive(Serialize)]
struct TermSurvivor {
    pid: i32,
    class: &'static str,
    name: Option<String>,
}

fn wait_idle(profile: &Candidate, timeout: Duration) -> ClosePhase {
    let started = Instant::now();
    let end = open_cleanup_grace(started + timeout);
    while profile.native_idle().is_err() {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return ClosePhase::waited(started, false, "idle");
        }
        // Chrome may still be shutting down when it removes its singleton files.
        thread::sleep(remaining.min(Duration::from_millis(25)));
    }
    ClosePhase::waited(started, true, "idle")
}

/// Send WM_DELETE_WINDOW to the sealed window while it still advertises the protocol.
fn delete_window(x: &X, w: &Witness, check: impl FnOnce(&Witness) -> Result<()>) -> Result<bool> {
    let stamp = server_time(x)?;
    // Reacquire the sealed XID under the grab so a replacement never gets the close.
    x11::grabbed(x, || {
        let now = match x11::witness(x, w.xid, w.pid, w.start_time) {
            Err(e) if e.code == "stale_target" => return Ok(false),
            result => result?,
        };
        // The subscription survives reparenting but not XID destruction or reuse.
        if !x
            .get_window_attributes(w.xid)?
            .reply()?
            .your_event_mask
            .contains(EventMask::STRUCTURE_NOTIFY)
        {
            return Ok(false);
        }
        require(
            now.executable == w.executable && now.class == w.class,
            "target_mismatch",
        )?;
        check(&now)?;
        let protocols = x.intern_atom(true, b"WM_PROTOCOLS")?.reply()?.atom;
        let delete = x.intern_atom(true, b"WM_DELETE_WINDOW")?.reply()?.atom;
        if protocols == 0
            || delete == 0
            || !x
                .get_property(false, w.xid, protocols, AtomEnum::ATOM, 0, 64)?
                .reply()?
                .value32()
                .is_some_and(|mut atoms| atoms.any(|a| a == delete))
        {
            return Ok(false);
        }
        let event = ClientMessageEvent::new(32, w.xid, protocols, [delete, stamp, 0, 0, 0]);
        x.send_event(false, w.xid, EventMask::NO_EVENT, event)?
            .check()?;
        Ok(true)
    })
}

fn server_time(x: &X) -> Result<u32> {
    use x11rb::wrapper::ConnectionExt as _;
    let id = x.generate_id().map_err(Fault::runtime)?;
    x.create_window(
        0,
        id,
        x11::root(x),
        0,
        0,
        1,
        1,
        0,
        WindowClass::INPUT_ONLY,
        0,
        &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
    )?
    .check()?;
    let result = (|| {
        x.change_property8(
            PropMode::REPLACE,
            id,
            AtomEnum::WM_NAME,
            AtomEnum::STRING,
            b"time",
        )?
        .check()?;
        loop {
            if let Event::PropertyNotify(e) = x.wait_for_event().map_err(Fault::runtime)?
                && e.window == id
            {
                return Ok(e.time);
            }
        }
    })();
    x.destroy_window(id)?.check()?;
    result
}

/// Field `n` after the command name of `/proc/<pid>/stat`.
fn stat_field<T: std::str::FromStr>(pid: impl std::fmt::Display, n: usize) -> Option<T> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(n)?
        .parse()
        .ok()
}

// A process group led outside this PID namespace can be reported as zero.
fn in_profile_group(pid: Pid, group: Pid) -> bool {
    group.as_raw_pid() > 1 && stat_field(pid.as_raw_pid(), 2) == Some(group.as_raw_pid())
}

fn owned_profile_process(pid: u32, pgid: Pid) -> Result<Pid> {
    let owner = Pid::from_raw(i32::try_from(pid).map_err(Fault::runtime)?)
        .ok_or_else(|| Fault::refuse("invalid_child_group"))?;
    require(in_profile_group(owner, pgid), "singleton_forward")?;
    Ok(owner)
}

struct Group {
    child: Child,
    pgid: Pid,
    since: Option<u64>,
    reaped: bool,
    launch_stderr: Option<LaunchStderr>,
}

const STDERR_TAIL_BYTES: usize = 512;
const STDERR_TAIL_LINES: usize = 3;
const STDERR_CAPTURE_BYTES: usize = 8192;

#[derive(Default)]
enum StderrEscape {
    #[default]
    Text,
    Escape,
    Sequence,
    ControlString,
    ControlStringEscape,
}

impl StderrEscape {
    fn keeps(&mut self, byte: u8) -> bool {
        use StderrEscape::*;
        if byte == b'\n' {
            *self = Text;
            return true;
        }
        *self = match (&*self, byte) {
            (Text, 0x1b) => Escape,
            (Text, _) => return true,
            (Escape, b'[') => Sequence,
            (Escape, b']' | b'P' | b'X' | b'^' | b'_') => ControlString,
            (Escape, 0x20..=0x2f) => Sequence,
            (Sequence, 0x20..=0x3f) => Sequence,
            (ControlString | ControlStringEscape, 0x07) | (ControlStringEscape, b'\\') => Text,
            (ControlString | ControlStringEscape, 0x1b) => ControlStringEscape,
            (ControlString | ControlStringEscape, _) => ControlString,
            (_, 0x1b) => Escape,
            _ => Text,
        };
        false
    }
}

struct StderrBuffer {
    bytes: Vec<u8>,
    partial_start: bool,
}

struct LaunchStderr {
    reader: Arc<UnixStream>,
    buffer: Arc<Mutex<StderrBuffer>>,
    done: mpsc::Receiver<bool>,
}

impl LaunchStderr {
    fn start() -> io::Result<(Self, Stdio)> {
        let (reader, writer) = UnixStream::pair()?;
        let reader = Arc::new(reader);
        let buffer = Arc::new(Mutex::new(StderrBuffer {
            bytes: Vec::with_capacity(STDERR_CAPTURE_BYTES),
            partial_start: false,
        }));
        let (finished, done) = mpsc::channel();
        let source = Arc::clone(&reader);
        let output = Arc::clone(&buffer);
        thread::Builder::new().spawn(move || {
            let mut chunk = [0; 4096];
            let mut escape = StderrEscape::default();
            let eof = loop {
                let count = match (&*source).read(&mut chunk) {
                    Ok(0) => break true,
                    Ok(count) => count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break false,
                };
                let mut retained = 0;
                for j in 0..count {
                    let byte = chunk[j];
                    if escape.keeps(byte) {
                        chunk[retained] = byte;
                        retained += 1;
                    }
                }
                let mut tail = output.lock().unwrap();
                let overflow = (tail.bytes.len() + retained).saturating_sub(STDERR_CAPTURE_BYTES);
                if overflow > 0 {
                    tail.partial_start = tail.bytes[overflow - 1] != b'\n';
                    tail.bytes.drain(..overflow);
                }
                tail.bytes.extend_from_slice(&chunk[..retained]);
            };
            let _ = finished.send(eof);
        })?;
        let writer = Stdio::from(OwnedFd::from(writer));
        let capture = Self {
            reader,
            buffer,
            done,
        };
        Ok((capture, writer))
    }

    fn tail(&self, exited: bool) -> String {
        // A descendant can inherit stderr and outlive the launcher.
        let eof = if exited {
            self.done
                .recv_timeout(Duration::from_millis(40))
                .unwrap_or(false)
        } else {
            self.done.try_recv().unwrap_or(false)
        };
        let tail = self.buffer.lock().unwrap();
        let mut lines = tail.bytes.split(|&byte| byte == b'\n');
        if tail.partial_start {
            lines.next();
        }
        if !eof || tail.bytes.ends_with(b"\n") {
            lines.next_back();
        }
        // A clipped prefix may hold part of a path or secret: never publish it.
        let clipped = tail.partial_start.then_some(b"[truncated]".as_slice());
        redact_stderr_tail(clipped.into_iter().chain(lines))
    }
}

impl Drop for LaunchStderr {
    fn drop(&mut self) {
        let _ = self.reader.shutdown(std::net::Shutdown::Read);
    }
}

fn redact_stderr_tail<'a>(lines: impl DoubleEndedIterator<Item = &'a [u8]>) -> String {
    let paths = ["HOME", "TMPDIR", "XDG_RUNTIME_DIR"]
        .map(|key| std::env::var(key).ok().filter(|value| !value.is_empty()));
    let secrets = stderr_secret_values(std::env::vars_os());
    let mut tail = Vec::new();
    let mut remaining = STDERR_TAIL_BYTES;
    for line in lines.rev() {
        let line: String = String::from_utf8_lossy(line)
            .chars()
            .filter(|&c| c == '\t' || (!c.is_control() && !matches!(
                c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            )))
            .collect();
        if line.trim().is_empty() {
            continue;
        }
        let mut line = redact_stderr_line(line.trim(), &paths, &secrets);
        if line.len() > remaining {
            let mut end = remaining;
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
        }
        remaining -= line.len();
        tail.push(line);
        if remaining <= 1 || tail.len() == STDERR_TAIL_LINES {
            break;
        }
        remaining -= 1;
    }
    tail.reverse();
    tail.join("\n")
}

fn secret_name(name: &str) -> bool {
    name.to_ascii_uppercase().split(['_', '-']).any(|part| {
        [
            "TOKEN",
            "TOKENS",
            "SECRET",
            "SECRETS",
            "KEY",
            "APIKEY",
            "ACCESSTOKEN",
            "AUTHTOKEN",
            "REFRESHTOKEN",
            "IDTOKEN",
            "SESSIONTOKEN",
            "CLIENTSECRET",
            "PRIVATEKEY",
            "PASS",
            "PASSWD",
            "PASSWORD",
            "PASSPHRASE",
            "AUTH",
            "AUTHORIZATION",
            "COOKIE",
            "COOKIES",
            "CREDENTIAL",
            "CREDENTIALS",
            "BEARER",
            "JWT",
        ]
        .contains(&part)
    })
}

fn stderr_secret_values(env: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<String> {
    // Keep credential components and scalar exclusions in sync with the MCP projection.
    let mut secrets = Vec::new();
    for (_, value) in env
        .into_iter()
        .filter(|(key, _)| secret_name(&key.to_string_lossy()))
    {
        let Ok(value) = value.into_string() else {
            continue;
        };
        secrets.extend(
            value
                .lines()
                .map(str::trim)
                .filter(|part| {
                    !part.is_empty()
                        && !(part.len() == 1 && part.as_bytes()[0].is_ascii_digit())
                        && ![
                            "true", "false", "yes", "no", "on", "off", "none", "null", "auto",
                            "always", "never", "x11", "wayland", "tty", "user", "root",
                        ]
                        .contains(&part.to_ascii_lowercase().as_str())
                })
                .map(str::to_owned),
        );
    }
    secrets.sort_unstable_by_key(|value| std::cmp::Reverse(value.len()));
    secrets
}

fn stderr_credential_header(name: &str) -> bool {
    [
        "authorization",
        "proxy-authorization",
        "api-key",
        "x-api-key",
        "x-auth-token",
        "token",
        "secret",
        "pass",
        "password",
        "passwd",
        "passphrase",
        "cookie",
        "set-cookie",
        "credential",
        "credentials",
        "jwt",
    ]
    .contains(&name.to_ascii_lowercase().as_str())
}

fn stderr_path_root(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('/');
    !root.is_empty()
        && path.strip_prefix(root).is_some_and(|suffix| {
            suffix.is_empty()
                || suffix.starts_with(|c: char| {
                    c.is_whitespace() || matches!(c, '/' | ':' | ',' | ')' | ']' | '}' | '\'' | '"')
                })
        })
}

fn stderr_path_label(word: &str, paths: &[Option<String>; 3]) -> Option<&'static str> {
    if stderr_path_root(word, "/home")
        || paths[0]
            .as_deref()
            .is_some_and(|root| stderr_path_root(word, root))
    {
        return Some("[home]");
    }
    if ["/tmp", "/var/tmp", "/run"]
        .into_iter()
        .chain(paths[1..].iter().flatten().map(String::as_str))
        .any(|root| stderr_path_root(word, root))
    {
        return Some("[runtime path]");
    }
    let lower = word.to_ascii_lowercase();
    // Chromium's log prefix holds a numeric MMDD/HHMMSS.microseconds field.
    if lower.contains('\\')
        || lower.contains("%2f")
        || lower.contains("%5c")
        || word.split_once('/').is_some_and(|(prefix, suffix)| {
            let digits =
                |part: &str, width| part.len() == width && part.bytes().all(|b| b.is_ascii_digit());
            let timestamp = prefix
                .rsplit_once(':')
                .is_some_and(|(_, day)| digits(day, 4))
                && suffix.split_once(':').is_some_and(|(clock, _)| {
                    clock
                        .split_once('.')
                        .is_some_and(|(time, fraction)| digits(time, 6) && digits(fraction, 6))
                });
            !timestamp
        })
    {
        return Some("[path]");
    }
    None
}

fn stderr_token(word: &str) -> bool {
    word.len() >= 24
        && !word.starts_with("--")
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && (word.bytes().any(|b| b.is_ascii_digit())
            || word.bytes().any(|b| b.is_ascii_lowercase())
                && word.bytes().any(|b| b.is_ascii_uppercase()))
}

fn redact_stderr_line(line: &str, paths: &[Option<String>; 3], secrets: &[String]) -> String {
    // Parse the original text so a secret cannot rewrite a flag or hide a path.
    let mut spans = Vec::new();
    let mut rest = line;
    let mut secret_value = false;
    let mut profile_value = false;
    while !rest.is_empty() {
        let space = rest.len() - rest.trim_start().len();
        rest = &rest[space..];
        let offset = line.len() - rest.len();
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let word = rest[..end].trim_start_matches(['(', '[', '{']);
        let leading = end - word.len();
        let (key, value) = word
            .split_once('=')
            .filter(|(key, _)| {
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
            .unwrap_or(("", word));
        let start = end - value.len();
        let env_assignment = !key.is_empty()
            && key.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
            && key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        let profile_flag = match key {
            "--user-data-dir" => Some("--user-data-dir=[profile]"),
            "--profile-directory" => Some("--profile-directory=[profile]"),
            _ => None,
        };
        let profile = profile_value;
        profile_value = matches!(word, "--user-data-dir" | "--profile-directory");
        if profile_value {
            spans.push((offset + leading, offset + end, word));
        }
        let credential =
            env_assignment || (!key.is_empty() && key != "--password-store" && secret_name(key));
        let quoted = value.starts_with(['\'', '"']);
        let content = &rest[start + usize::from(quoted)..];
        let (raw, stop) = if quoted {
            let quote = rest.as_bytes()[start] as char;
            let close = content
                .char_indices()
                .find(|&(at, c)| c == quote && !content[..at].ends_with('\\'));
            let count = close.map_or(content.len(), |(at, _)| at);
            (
                &content[..count],
                start + 1 + count + usize::from(close.is_some()),
            )
        } else {
            // A configured root may contain spaces, even unquoted.
            let count = paths
                .iter()
                .flatten()
                .filter(|root| stderr_path_root(content, root))
                .map(|root| root.trim_end_matches('/').len())
                .max()
                .unwrap_or(0);
            let length = count
                + content[count..]
                    .find(char::is_whitespace)
                    .unwrap_or(content.len() - count);
            (&content[..length], start + length)
        };
        let suffix = raw.trim_end_matches(['.', ',', ':', ')', ']', '}', ';']);
        let path = stderr_path_label(suffix, paths);
        let scheme = word.eq_ignore_ascii_case("bearer") || word.eq_ignore_ascii_case("basic");
        let redact = credential || (secret_value && !scheme) || stderr_token(suffix);
        secret_value = (secret_value && scheme)
            || word.eq_ignore_ascii_case("bearer")
            || (path.is_none() && word.strip_suffix(':').is_some_and(stderr_credential_header));

        let replacement = if let Some(flag) = profile_flag {
            Some((leading, flag))
        } else if profile {
            Some((start, "[profile]"))
        } else if redact {
            Some((leading, "[redacted]"))
        } else {
            path.map(|label| (start, label))
        };
        if let Some((from, label)) = replacement {
            let punctuation = if quoted { 0 } else { raw.len() - suffix.len() };
            spans.push((offset + from, offset + stop - punctuation, label));
            rest = &rest[stop..];
        } else {
            rest = &rest[end..];
        }
    }

    for value in secrets {
        for (start, _) in line.match_indices(value) {
            let end = start + value.len();
            // A short value can also occur inside ordinary words.
            if value.len() >= 4
                || !(line[..start].ends_with(char::is_alphanumeric)
                    || line[end..].starts_with(char::is_alphanumeric))
            {
                spans.push((start, end, "[redacted]"));
            }
        }
    }
    spans.sort_by_key(|&(start, end, _)| (start, std::cmp::Reverse(end)));
    let mut clean = String::new();
    let mut copied = 0;
    let mut spans = spans.into_iter().peekable();
    while let Some((start, mut end, mut label)) = spans.next() {
        while let Some((_, next_end, _)) = spans.next_if(|&(next_start, _, _)| next_start < end) {
            if next_end > end {
                end = next_end;
                label = "[redacted]";
            }
        }
        clean.push_str(&line[copied..start]);
        clean.push_str(label);
        copied = end;
    }
    clean.push_str(&line[copied..]);
    clean
}

fn child_first_line(child: &mut Child, cap: u64) -> Option<mpsc::Receiver<String>> {
    let pipe = child.stdout.take()?;
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut buf = String::new();
        if BufReader::new(pipe.take(cap)).read_line(&mut buf).is_ok() {
            let _ = tx.send(buf);
        }
    });
    Some(rx)
}

fn display_fault(code: &str, display: u16, reason: impl std::fmt::Display) -> Fault {
    refusal_detail(code, format!("display :{display}: {reason}"))
}

fn display_lock_path(display: u16) -> PathBuf {
    PathBuf::from(format!("/tmp/.X{display}-lock"))
}

fn wait_exit_code(status: WaitIdStatus) -> Option<i32> {
    status
        .exit_status()
        .or_else(|| status.terminating_signal().map(|n| -n))
}

/// The exit of `pid`, if any, without reaping it.
fn peek_exit(pid: Pid) -> Result<Option<WaitIdStatus>> {
    waitid(
        WaitId::Pid(pid),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
    )
    .map_err(Fault::cleanup_io)
}

impl Group {
    fn status(&self) -> Result<Option<WaitIdStatus>> {
        peek_exit(self.pgid)
    }

    fn exited(&self) -> Result<bool> {
        Ok(self.status()?.is_some())
    }

    fn exit_code(&self) -> Result<Option<i32>> {
        Ok(self.status()?.and_then(wait_exit_code))
    }

    fn check_display_running(&self, display: u16) -> Result<()> {
        if let Some(status) = self.status()? {
            let exit =
                wait_exit_code(status).map_or_else(|| "unavailable".into(), |n| n.to_string());
            return Err(display_fault(
                "display_not_ready",
                display,
                format!("Xvfb exited with status {exit}"),
            ));
        }
        Ok(())
    }

    fn wait_display(&mut self, display: u16, until: Instant) -> Result<()> {
        let began = Instant::now();
        let mut line = child_first_line(&mut self.child, 16);
        let expected = format!("{display}\n");
        loop {
            self.check_display_running(display)?;
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(display_fault(
                    "display_not_ready",
                    display,
                    format!(
                        "Xvfb readiness timed out after {} ms",
                        began.elapsed().as_millis()
                    ),
                ));
            }
            let interval = remaining.min(Duration::from_millis(20));
            if let Some(rx) = &line {
                match rx.recv_timeout(interval) {
                    Ok(value) if !value.is_empty() => {
                        self.check_display_running(display)?;
                        if value == expected {
                            return Ok(());
                        }
                        return Err(display_fault(
                            "display_not_ready",
                            display,
                            "Xvfb reported an invalid display number",
                        ));
                    }
                    Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => line = None,
                    Err(mpsc::RecvTimeoutError::Timeout) => (),
                }
            } else {
                thread::sleep(interval);
            }
        }
    }

    fn wait_exit(
        &self,
        handle: Option<&OwnedFd>,
        until: Instant,
        interval: Duration,
    ) -> Result<bool> {
        loop {
            if self.exited()? {
                return Ok(true);
            }
            if Instant::now() >= until {
                return Ok(false);
            }
            wait_for_exit_wake(
                handle.map(std::slice::from_ref).unwrap_or_default(),
                until,
                interval,
            );
        }
    }

    fn close(&mut self) -> Result<()> {
        self.close_with_term_grace(None, false)
    }

    fn live_members(&self) -> io::Result<Vec<TermSurvivor>> {
        let mut members = Vec::new();
        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
            else {
                continue;
            };
            // A group in an outer PID namespace reads as zero: compare the raw value first.
            // SAFETY: getpgid takes a numeric PID and no pointers.
            let pgid = unsafe { nix::libc::getpgid(pid) };
            if pgid != self.pgid.as_raw_pid() {
                continue;
            }
            let Some(stat) = existing(fs::read(entry.path().join("stat")))? else {
                continue;
            };
            let stat = String::from_utf8_lossy(&stat);
            let invalid = || io::Error::other("owned group member stat unreadable");
            let (header, fields) = stat.rsplit_once(')').ok_or_else(invalid)?;
            let (_, name) = header.split_once(" (").ok_or_else(invalid)?;
            let mut fields = fields.split_whitespace();
            let state = fields.next().ok_or_else(invalid)?;
            let group = fields
                .nth(1)
                .and_then(|n| n.parse::<i32>().ok())
                .ok_or_else(invalid)?;
            let threads = fields
                .nth(14)
                .and_then(|n| n.parse::<u32>().ok())
                .ok_or_else(invalid)?;
            if self.pgid.as_raw_pid() != group || (matches!(state, "Z" | "X") && threads <= 1) {
                continue;
            }
            let name = simple_name(name);
            members.push(TermSurvivor {
                pid,
                class: if pid == self.pgid.as_raw_pid() {
                    "leader"
                } else {
                    "member"
                },
                name,
            });
        }
        members.sort_unstable_by_key(|member| member.pid);
        Ok(members)
    }

    fn close_with_term_grace(
        &mut self,
        mut phases: Option<&mut BrowserClosePhases>,
        browser_notified: bool,
    ) -> Result<()> {
        let reap_started;
        if !self.reaped {
            // The unreaped direct child pins the PGID through the last signal.
            require(
                self.pgid.as_raw_pid() > 1
                    && Pid::from_child(&self.child) == self.pgid
                    && getpgid(Some(self.pgid)).map_err(Fault::cleanup_io)? == self.pgid,
                "invalid_child_group",
            )?;
            if let Some(birth) = self.since {
                require(
                    x11::start(self.child.id()).ok() == Some(birth),
                    "stale_process",
                )?;
            }
            self.status()?;
            let handle = pidfd_open(self.pgid, PidfdFlags::empty()).ok();
            let signal = |sig, leader_only| {
                let result = if leader_only {
                    rustix::process::kill_process(self.pgid, sig)
                } else {
                    kill_process_group(self.pgid, sig)
                };
                match result {
                    Ok(()) => Ok("sent"),
                    Err(Errno::SRCH) => Ok("absent"),
                    Err(e) => Err(Fault::cleanup_io(e)),
                }
            };
            // Profile idle can precede Chrome's exit. Signal the browser first
            // so it can shut down its children through the normal exit path.
            let term_started = Instant::now();
            let mut term =
                ClosePhase::finished(term_started, signal(Signal::TERM, browser_notified)?);
            let started = Instant::now();
            let deadline = open_cleanup_grace(started + Duration::from_secs(2));
            let leader_exited =
                self.wait_exit(handle.as_ref(), deadline, Duration::from_millis(10))?;
            if let Some(phases) = phases.as_deref_mut() {
                let helper_signal_ns = if browser_notified && leader_exited {
                    let group_started = Instant::now();
                    let group_term =
                        ClosePhase::finished(group_started, signal(Signal::TERM, false)?);
                    if group_term.outcome == "sent" {
                        term.outcome = group_term.outcome;
                    }
                    term.elapsed_ns += group_term.elapsed_ns;
                    group_term.elapsed_ns
                } else {
                    0
                };
                phases.group_term = Some(term);
                // The leader stays unreaped while survivors get the rest of the grace.
                // A zombie cannot respond to TERM.
                let (deadline, interval) = if browser_notified {
                    (
                        deadline.min(Instant::now() + BROWSER_HELPER_TERM_GRACE),
                        Duration::from_millis(5),
                    )
                } else {
                    (deadline, Duration::from_millis(25))
                };
                let (exited, survivors) = loop {
                    let members = self.live_members().ok();
                    if leader_exited && members.as_ref().is_some_and(Vec::is_empty) {
                        break (true, None);
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if !leader_exited || remaining.is_zero() {
                        break (false, members);
                    }
                    thread::sleep(remaining.min(interval));
                };
                // Report this wait; keep the close method across retries.
                let escalated = !exited
                    || phases
                        .group_term_grace
                        .as_ref()
                        .is_some_and(|phase| phase.escalated);
                let mut timing = ClosePhase::waited(started, exited, "exited");
                // The follow-up signal is already counted in group_term.
                timing.elapsed_ns = timing.elapsed_ns.saturating_sub(helper_signal_ns);
                phases.group_term_grace = Some(GroupTermGrace {
                    timing,
                    survivors,
                    escalated,
                });
            }
            reap_started = Instant::now();
            // Descendants can outlive a leader that exited during TERM grace.
            signal(Signal::KILL, false)?;
            if !self.wait_exit(
                handle.as_ref(),
                open_cleanup_deadline(Instant::now() + Duration::from_secs(2)),
                Duration::from_millis(5),
            )? {
                return Err(Fault::cleanup("child termination unproved"));
            }
            self.child.wait().map_err(Fault::cleanup_io)?;
            self.reaped = true;
        } else {
            reap_started = Instant::now();
        }
        let until = open_cleanup_deadline(Instant::now() + Duration::from_secs(2));
        loop {
            match waitpgid(self.pgid, WaitOptions::NOHANG) {
                Ok(Some(_)) | Err(Errno::INTR) if Instant::now() < until => continue,
                Ok(Some(_)) | Err(Errno::INTR) => {
                    return Err(Fault::cleanup("child group reap timed out"));
                }
                Ok(None) | Err(Errno::CHILD) => (),
                Err(e) => return Err(Fault::cleanup_io(e)),
            }
            match test_kill_process_group(self.pgid) {
                Err(Errno::SRCH) => {
                    if let Some(phases) = phases {
                        phases.group_reap = Some(ClosePhase::finished(reap_started, "reaped"));
                    }
                    return Ok(());
                }
                Ok(()) if Instant::now() < until => {
                    let handles: Vec<_> = host_children()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|&pid| in_profile_group(pid, self.pgid))
                        .filter_map(|pid| {
                            let birth = x11::start(pid.as_raw_pid() as u32).ok()?;
                            let handle = recorded_pidfd(pid, birth)?;
                            in_profile_group(pid, self.pgid).then_some(handle)
                        })
                        .collect();
                    // Group exit and adoption do not depend on any one pidfd.
                    let interval = Duration::from_millis(5);
                    wait_for_exit_wake(&handles, until.min(Instant::now() + interval), interval);
                }
                _ => return Err(Fault::cleanup("child group disappearance unproved")),
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChromeTempDiagnostic {
    detail: String,
    cause: Option<OsCause>,
}

fn launch_stage_detail(error: &mut Fault, stage: &str, exit_status: Option<i32>) -> Value {
    if error.code.is_empty()
        || !error
            .code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        error.code = "launch_failed".into();
    }
    let mut detail = json!({"stage":stage,"reason":error.code,"exit_status":exit_status});
    if let Ok(cause) = serde_json::from_str::<OsCause>(&error.detail) {
        detail["cause"] = json!(cause);
    } else if matches!(
        error.code.as_str(),
        "socket_path_too_long" | "invalid_message"
    ) {
        detail["detail"] = json!(error.detail);
    } else if stage == "browser_launch"
        && let Ok(diagnostic) = serde_json::from_str::<ChromeTempDiagnostic>(&error.detail)
    {
        detail["detail"] = json!(diagnostic.detail);
        if let Some(cause) = diagnostic.cause {
            detail["cause"] = json!(cause);
        }
    }
    if error.code == "browser_window_timeout" {
        // Clients classify a proved open refusal by this code.
        error.code = "window_profile_unproved".into();
    }
    detail
}

pub(crate) fn browser_open_stage(mut error: Fault, stage: &str, exit_status: Option<i32>) -> Fault {
    error.detail = launch_stage_detail(&mut error, stage, exit_status).to_string();
    error
}

fn with_launch_stderr(mut error: Fault, stage: &str, group: Option<&Group>) -> Fault {
    let exit_status = group.and_then(|group| group.exit_code().ok().flatten());
    let mut tail = group
        .and_then(|group| group.launch_stderr.as_ref())
        .map(|stderr| stderr.tail(exit_status.is_some()));
    if stage == "browser_launch"
        && error.code == "launcher_exited"
        && group.is_some()
        && tail.as_ref().is_none_or(String::is_empty)
    {
        tail = Some("[launcher exited without captured stderr]".into());
    }
    let mut detail = launch_stage_detail(&mut error, stage, exit_status);
    detail["child_stderr_tail"] = json!(tail);
    if tail.is_none() {
        detail["launch_reason"] = detail["reason"].clone();
    }
    error.detail = detail.to_string();
    error
}

fn temporary_root() -> Result<PathBuf> {
    let configured = std::env::var_os("TMPDIR")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    validate_temporary_root(&configured)
}

pub(crate) fn temporary_overflow_uid() -> Option<u32> {
    let uid_map = fs::read_to_string("/proc/self/uid_map").ok()?;
    let overflow_uid = fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()?
        .trim()
        .parse()
        .ok()?;
    unmapped_overflow_uid(&uid_map, overflow_uid)
}

fn unmapped_overflow_uid(uid_map: &str, overflow_uid: u32) -> Option<u32> {
    if uid_map.is_empty() {
        return None;
    }
    for mapping in uid_map.lines() {
        let mut fields = mapping.split_ascii_whitespace().map(|field| {
            if field.len() > 10 || !field.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            field.parse::<u32>().ok()
        });
        let inside = fields.next()??;
        let _outside = fields.next()??;
        let count = fields.next()??;
        // A mapped overflow UID can be a real owner in the namespace.
        if inside == 0
            || count == 0
            || fields.next().is_some()
            || (overflow_uid >= inside && overflow_uid - inside < count)
        {
            return None;
        }
    }
    Some(overflow_uid)
}

pub(crate) fn trusted_temporary_owner_mode(
    uid: u32,
    mode: u32,
    overflow_uid: Option<u32>,
    final_path: bool,
) -> bool {
    let caller = getuid().as_raw();
    let sticky = mode & 0o1000 != 0;
    if overflow_uid == Some(uid) && uid != caller {
        // An unmapped final directory must be sticky; an unmapped ancestor may
        // instead be read-only to group and other, as on a typical /home.
        return if final_path {
            sticky
        } else {
            mode & 0o022 == 0 || mode & 0o002 != 0 && sticky
        };
    }
    (uid == 0 || uid == caller) && (mode & 0o022 == 0 || uid == 0 && sticky)
}

fn private_runtime_owner_mode(uid: u32, mode: u32) -> bool {
    uid == getuid().as_raw() && mode & 0o7777 == 0o700
}

#[derive(Clone, Copy)]
enum PrivateParent {
    Staging,
    Temporary,
    Runtime,
}

impl PrivateParent {
    fn trusts(self, uid: u32, mode: u32) -> bool {
        mode & 0o2000 == 0
            && match self {
                Self::Staging => true,
                Self::Temporary => {
                    trusted_temporary_owner_mode(uid, mode, temporary_overflow_uid(), true)
                }
                Self::Runtime => private_runtime_owner_mode(uid, mode),
            }
    }
}

fn validate_temporary_root(configured: &Path) -> Result<PathBuf> {
    let unusable = || {
        refusal_detail(
            "tmpdir_unusable",
            format!("unusable TMPDIR: {}", configured.display()),
        )
    };
    let root = configured.canonicalize().map_err(|_| unusable())?;
    let overflow_uid = temporary_overflow_uid();
    for path in root.ancestors() {
        let info = fs::symlink_metadata(path).map_err(|_| unusable())?;
        let mode = info.mode();
        if !info.is_dir()
            || !trusted_temporary_owner_mode(info.uid(), mode, overflow_uid, path == root)
            || (path == root && mode & 0o2000 != 0)
        {
            return Err(unusable());
        }
    }
    access(&root, fd::Access::WRITE_OK | fd::Access::EXEC_OK).map_err(|_| unusable())?;
    Ok(root)
}

fn create_private_socket_directory(
    root: &Path,
    prefix: &str,
    socket_suffix: &Path,
    parent_policy: PrivateParent,
) -> Result<(PathBuf, fs::File)> {
    for _ in 0..4 {
        let path = root.join(format!("{prefix}{}", &token()?[..8]));
        crate::ipc::check_socket_length(&path.join(socket_suffix))?;
        match create_private_directory_under(&path, parent_policy) {
            Ok(directory) => return Ok((path, directory)),
            Err(error) if error.code == "staging_exists" => continue,
            Err(error) => return Err(error),
        }
    }
    Err(Fault::refuse("staging_exists"))
}

fn private_directory_error_message(error: &Fault) -> String {
    serde_json::from_str::<OsCause>(&error.detail)
        .ok()
        .and_then(|cause| cause.errno)
        .map_or_else(
            || error.detail.clone(),
            |errno| io::Error::from_raw_os_error(errno).to_string(),
        )
}

fn chrome_tmpdir_fault(mut fault: Fault, detail: String) -> Fault {
    fault.detail = json!(ChromeTempDiagnostic {
        detail,
        cause: serde_json::from_str(&fault.detail).ok(),
    })
    .to_string();
    fault
}

const STAGING_CLEANUP_UNPROVED: &str = "staging_cleanup_unproved";

fn chrome_temporary_directory(
    configured: &Path,
    runtime: Option<&Path>,
    fallback: &Path,
) -> Result<(PathBuf, fs::File)> {
    let runtime = runtime.filter(|path| !path.as_os_str().is_empty());
    // Chromium's singleton socket lives in a random subdirectory of TMPDIR.
    let singleton = Path::new(".org.chromium.Chromium.XXXXXX/SingletonSocket");
    let socket_path = |prefix| configured.join(format!("{prefix}00000000")).join(singleton);
    let create_configured = |prefix| {
        create_private_socket_directory(configured, prefix, singleton, PrivateParent::Temporary)
            .map_err(|error| {
                let detail = format!(
                    "Chrome TMPDIR {}: {}",
                    configured.display(),
                    private_directory_error_message(&error)
                );
                chrome_tmpdir_fault(error, detail)
            })
    };
    if crate::ipc::check_socket_length(&socket_path("standpoint-chrome-")).is_ok() {
        return create_configured("standpoint-chrome-");
    }
    let mut fault = match crate::ipc::check_socket_length(&socket_path("c-")) {
        Ok(()) => return create_configured("c-"),
        Err(fault) => fault,
    };

    let private_runtime = runtime.filter(|path| {
        fs::symlink_metadata(path)
            .is_ok_and(|info| info.is_dir() && private_runtime_owner_mode(info.uid(), info.mode()))
    });
    let mut failures = Vec::new();
    let mut creation_failure = None;
    for (root, parent_policy) in private_runtime
        .map(|root| (root, PrivateParent::Runtime))
        .into_iter()
        .chain([(fallback, PrivateParent::Temporary)])
    {
        if !root.is_absolute() || !validate_temporary_root(root).is_ok_and(|path| path == root) {
            continue;
        }
        match create_private_socket_directory(root, "sp-", singleton, parent_policy) {
            Ok(directory) => return Ok(directory),
            Err(error) => {
                failures.push(format!(
                    "{}: {}",
                    root.display(),
                    private_directory_error_message(&error)
                ));
                let fatal = matches!(
                    error.code.as_str(),
                    "staging_parent_unproved" | "staging_replaced" | STAGING_CLEANUP_UNPROVED
                );
                if error.code != "socket_path_too_long" {
                    creation_failure = Some(error);
                }
                if fatal {
                    break;
                }
            }
        }
    }
    let mut detail = format!(
        "Chrome TMPDIR {}: {}; no short private directory under XDG_RUNTIME_DIR {} or {}",
        configured.display(),
        fault.detail,
        runtime.map_or_else(|| "<unset>".into(), |path| path.display().to_string()),
        fallback.display(),
    );
    for failure in failures {
        detail.push_str("; ");
        detail.push_str(&failure);
    }
    if let Some(error) = creation_failure {
        Err(chrome_tmpdir_fault(error, detail))
    } else {
        fault.detail = detail;
        Err(fault)
    }
}

fn create_private_directory(path: &Path) -> Result<fs::File> {
    create_private_directory_under(path, PrivateParent::Staging)
}

#[cfg(test)]
thread_local! {
    static FAIL_SHORT_DIRECTORY_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SECRETS_PROXY_FIXTURE: std::cell::Cell<Option<Executable>> = const { std::cell::Cell::new(None) };
}

fn create_private_directory_under(path: &Path, parent_policy: PrivateParent) -> Result<fs::File> {
    let (parent, name) = path
        .parent()
        .zip(path.file_name())
        .ok_or_else(|| Fault::refuse("staging_parent_unproved"))?;
    let parent = fd::openat2(
        fd::CWD,
        parent,
        fd::OFlags::PATH | fd::OFlags::DIRECTORY | fd::OFlags::CLOEXEC,
        fd::Mode::empty(),
        fd::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(startup_io)?;
    let info = fd::fstat(&parent).map_err(startup_io)?;
    if !parent_policy.trusts(info.st_uid, info.st_mode) {
        return Err(refusal_detail(
            "staging_parent_unproved",
            format!(
                "untrusted staging parent (mode={:04o})",
                info.st_mode & 0o7777
            ),
        ));
    }
    fd::mkdirat(
        &parent,
        name,
        fd::Mode::RUSR | fd::Mode::WUSR | fd::Mode::XUSR,
    )
    .map_err(|e| match e {
        Errno::EXIST => Fault::refuse("staging_exists"),
        _ => startup_io(e),
    })?;
    let unproved = |detail: String| Fault {
        code: STAGING_CLEANUP_UNPROVED.into(),
        ..Fault::cleanup(format!("private directory {}: {detail}", path.display()))
    };
    // Capture the identity without another fd so rollback works even on EMFILE.
    let created = fd::statat(&parent, name, fd::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|error| unproved(error.to_string()))?;
    if fd::FileType::from_raw_mode(created.st_mode) != fd::FileType::Directory
        || created.st_uid != getuid().as_raw()
        || created.st_dev != info.st_dev
        || created.st_mode & 0o7077 != 0
    {
        return Err(unproved("directory identity unproved after mkdirat".into()));
    }
    let opened = (|| {
        let dir = fs::File::from(
            fd::openat(
                &parent,
                name,
                fd::OFlags::RDONLY
                    | fd::OFlags::DIRECTORY
                    | fd::OFlags::NOFOLLOW
                    | fd::OFlags::CLOEXEC,
                fd::Mode::empty(),
            )
            .map_err(startup_io)?,
        );
        let actual = fd::fstat(&dir).map_err(startup_io)?;
        require(
            (created.st_dev, created.st_ino) == (actual.st_dev, actual.st_ino),
            "staging_replaced",
        )?;
        #[cfg(test)]
        if matches!(parent_policy, PrivateParent::Temporary)
            && name.as_bytes().starts_with(b"sp-")
            && FAIL_SHORT_DIRECTORY_OPEN.replace(false)
        {
            fd::mkdirat(&dir, "residual", fd::Mode::RWXU)?;
            return Err(Fault::runtime("injected post-create failure"));
        }
        check_private_directory(path, &dir)?;
        Ok(dir)
    })();
    opened.map_err(
        |error| match rollback_private_directory(&parent, name, &created) {
            Ok(()) => error,
            Err(cleanup) => unproved(format!(
                "{}; rollback failed: {cleanup}",
                private_directory_error_message(&error)
            )),
        },
    )
}

fn rollback_private_directory(
    parent: &OwnedFd,
    name: &std::ffi::OsStr,
    created: &fd::Stat,
) -> Result<()> {
    let current = fd::statat(parent, name, fd::AtFlags::SYMLINK_NOFOLLOW)?;
    require(
        (created.st_dev, created.st_ino) == (current.st_dev, current.st_ino),
        "staging_replaced",
    )?;
    Ok(fd::unlinkat(parent, name, fd::AtFlags::REMOVEDIR)?)
}

fn check_private_directory(path: &Path, directory: &fs::File) -> Result<()> {
    let current = profile::read_directory(path)?.metadata()?;
    let owned = directory.metadata()?;
    require(
        (current.dev(), current.ino()) == (owned.dev(), owned.ino())
            && current.uid() == getuid().as_raw()
            && current.mode() & 0o7777 == 0o700,
        "staging_replaced",
    )
}

fn remove_private_directory(path: &Path, directory: &fs::File) -> Result<()> {
    if open_cleanup_end().is_some_and(|end| Instant::now() >= end) {
        return Err(Fault::cleanup("startup staging cleanup deadline"));
    }
    check_private_directory(path, directory)?;
    profile::drain_directory(directory).map_err(Fault::cleanup)?;
    check_private_directory(path, directory)?;
    fs::remove_dir(path).map_err(Fault::cleanup)
}

fn remove_optional_directory(directory: &Option<(PathBuf, fs::File)>) -> Result<()> {
    if let Some((path, pin)) = directory {
        remove_private_directory(path, pin)?;
    }
    Ok(())
}

fn cleanup_proved(result: Result<()>, first: &mut Option<Fault>) -> bool {
    match result {
        Ok(()) => true,
        Err(error) => {
            first.get_or_insert_with(|| Fault::cleanup(error));
            false
        }
    }
}

static LAUNCHED: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

/// A program launched into an instance: an absolute argv or the gedit preset.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Launch {
    Argv { argv: Vec<String> },
    Gedit { open: Option<String> },
}
impl Launch {
    pub(crate) fn check(&self) -> Result<()> {
        match self {
            Self::Argv { argv } => require(
                argv.first().is_some_and(|a| a.starts_with('/')) && argv_bytes_valid(argv),
                "invalid_arguments",
            ),
            Self::Gedit { open } => require(open.as_deref().is_none_or(seed_name), "invalid_seed"),
        }
    }
}

/// A run-owned seed directory pinned by identity and its `manifest.json` digest.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedRef {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub manifest_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Seed {
    name: String,
    length: u64,
    sha256: String,
}
const MANIFEST: &str = "manifest.json";
fn seed_name(name: &str) -> bool {
    name.strip_suffix(".txt").is_some_and(|stem| {
        !stem.is_empty()
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn entries(dir: &fs::File) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for e in fd::Dir::read_from(dir)? {
        authority_live()?;
        let name = e?.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            names.insert(name);
        }
    }
    Ok(names)
}

/// Copy the pinned seeds into the leased exchange in order; return their names.
fn stage_seeds(seeds: &SeedRef, exchange: &fs::File) -> Result<Vec<String>> {
    require(seeds.path.is_absolute(), "seed_mismatch")?;
    let source =
        profile::read_directory(&seeds.path).map_err(|_| Fault::refuse("seed_mismatch"))?;
    let m = source.metadata()?;
    require(
        (m.dev(), m.ino()) == (seeds.dev, seeds.ino)
            && m.uid() == getuid().as_raw()
            && m.mode() & 0o077 == 0,
        "seed_mismatch",
    )?;
    // A FIFO or device must refuse, never block the host.
    let read = |name: &str, cap: u64| -> Result<Vec<u8>> {
        authority_live()?;
        let flags =
            fd::OFlags::RDONLY | fd::OFlags::NOFOLLOW | fd::OFlags::NONBLOCK | fd::OFlags::CLOEXEC;
        let f = fs::File::from(
            fd::openat(&source, name, flags, fd::Mode::empty())
                .map_err(|_| Fault::refuse("seed_mismatch"))?,
        );
        let m = f.metadata()?;
        require(
            m.is_file() && m.nlink() == 1 && m.len() <= cap,
            "seed_mismatch",
        )?;
        let mut bytes = vec![];
        (&f).take(cap + 1).read_to_end(&mut bytes)?;
        let now = fd::statat(&source, name, fd::AtFlags::SYMLINK_NOFOLLOW)?;
        require(
            bytes.len() as u64 == m.len() && (now.st_dev, now.st_ino) == (m.dev(), m.ino()),
            "seed_mismatch",
        )?;
        Ok(bytes)
    };
    let manifest = read(MANIFEST, 1 << 16)?;
    require(digest(&manifest) == seeds.manifest_sha256, "seed_mismatch")?;
    let list: Vec<Seed> =
        serde_json::from_slice(&manifest).map_err(|_| Fault::refuse("invalid_seed"))?;
    let names: Vec<String> = list.iter().map(|s| s.name.clone()).collect();
    let unique: BTreeSet<String> = names.iter().cloned().collect();
    require(
        (1..=64).contains(&list.len())
            && unique.len() == list.len()
            && list
                .iter()
                .all(|s| seed_name(&s.name) && s.length <= 1 << 20)
            && list.iter().map(|s| s.length).sum::<u64>() <= 16 << 20,
        "invalid_seed",
    )?;
    let mut inventory = unique.clone();
    inventory.insert(MANIFEST.into());
    require(entries(&source)? == inventory, "seed_mismatch")?;
    for s in &list {
        let bytes = read(&s.name, s.length)?;
        require(
            bytes.len() as u64 == s.length
                && digest(&bytes) == s.sha256
                && std::str::from_utf8(&bytes).is_ok(),
            "seed_mismatch",
        )?;
        authority_live()?;
        let flags = fd::OFlags::RDWR
            | fd::OFlags::CREATE
            | fd::OFlags::EXCL
            | fd::OFlags::NOFOLLOW
            | fd::OFlags::CLOEXEC;
        let f = fs::File::from(
            fd::openat(
                exchange,
                s.name.as_str(),
                flags,
                fd::Mode::RUSR | fd::Mode::WUSR,
            )
            .map_err(|e| match e {
                Errno::EXIST => Fault::refuse("staging_exists"),
                e => e.into(),
            })?,
        );
        (&f).write_all(&bytes)?;
        f.sync_all()?;
        let mut back = vec![0; bytes.len()];
        f.read_exact_at(&mut back, 0)?;
        require(
            back == bytes && f.metadata()?.len() == s.length,
            "seed_mismatch",
        )?;
    }
    require(
        entries(exchange)? == unique && digest(&read(MANIFEST, 1 << 16)?) == seeds.manifest_sha256,
        "seed_mismatch",
    )?;
    Ok(names)
}

/// A canonical `WxHx24` screen within signed X11 coordinates and the frame extent.
pub(crate) fn screen(s: &str) -> Result<String> {
    let mut parts = s.split('x').map(|p| {
        p.parse::<u16>()
            .ok()
            .filter(|&v| (1..=32767).contains(&v) && p == v.to_string())
    });
    let (Some(Some(w)), Some(Some(h)), Some(Some(24)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Fault::refuse("invalid_screen"));
    };
    crate::frame::extent(w, h)?;
    Ok(s.into())
}

/// The shared private Xvfb; the last member instance to leave closes it.
pub(crate) struct DisplayCustody {
    server: Owned,
    screen: String,
    cookie: [u8; 16],
    pid: (u32, u64),
    /// Member instance directories and their launched app groups.
    members: BTreeMap<PathBuf, Option<Pid>>,
    /// The HUMAN lease that holds display-wide input.
    input: Option<String>,
    /// The last focus activation and the display custody revision.
    pub(crate) focus: u64,
    pub(crate) revision: u64,
}
pub(crate) type Display = Arc<Mutex<DisplayCustody>>;

impl DisplayCustody {
    fn new(server: Owned, screen: String) -> Display {
        Arc::new(Mutex::new(Self {
            server,
            screen,
            cookie: [0; 16],
            pid: (0, 0),
            members: BTreeMap::new(),
            input: None,
            focus: 0,
            revision: 0,
        }))
    }
    pub(crate) fn observe_display(&self) -> Result<X> {
        let (pid, birth) = self.pid;
        require(x11::start(pid)? == birth, "display_replaced")?;
        let x = x11::connect(self.server.display, &self.cookie, Some(pid))?;
        require(x11::start(pid)? == birth, "display_replaced")?;
        Ok(x)
    }

    /// Admit an instance before spawn; a join inherits the screen and refuses held input.
    fn admit(&mut self, dir: &Path, asked: Option<&str>) -> Result<()> {
        if let Some(asked) = asked {
            require(screen(asked)? == self.screen, "screen_mismatch")?;
        }
        self.idle()?;
        self.members.insert(dir.into(), None);
        self.advance();
        Ok(())
    }
    pub(crate) fn advance(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }
    pub(crate) fn activate(&mut self) -> Result<()> {
        self.idle()?;
        self.advance();
        self.focus = self.revision;
        Ok(())
    }
    /// Refuse AI input, activation and focus while a HUMAN lease holds the display.
    pub(crate) fn idle(&self) -> Result<()> {
        require(self.revision != u64::MAX, "epoch_exhausted")?;
        require(self.input.is_none(), "custody_unavailable")
    }
    /// Hold display-wide input for one HUMAN lease.
    pub(crate) fn take(&mut self, lease: &str) -> Result<()> {
        self.idle()?;
        self.input = Some(lease.into());
        self.advance();
        Ok(())
    }
    /// Release input only to the lease that holds it.
    pub(crate) fn give(&mut self, lease: &str) {
        if self.input.as_deref() == Some(lease) {
            self.input = None;
            self.advance();
        }
    }
    pub(crate) fn owns(&self, pid: u32) -> bool {
        self.members.values().flatten().any(|&g| member(pid, g))
    }
}

/// A new private display with this screen, or a member's display.
pub(crate) enum Seat<'a> {
    New(String),
    Join(Display, Option<&'a str>),
}

struct Program {
    display: Option<Display>,
    exchange: Option<fs::File>,
    /// Host adoptees before launch; any later one escaped.
    baseline: BTreeSet<(i32, u64)>,
    escaped: Vec<(i32, u64)>,
    audited_launcher: bool,
    /// The launched app group, which receives the close notification and TERM grace.
    app: Option<Pid>,
    /// The display release receipt, kept until every other custody is proved gone.
    released: Option<Value>,
}

/// A dialog must stand alone this long before it is bound, so that a primary mapped just
/// behind it is still preferred.
const STARTUP_DIALOG_DWELL: Duration = Duration::from_millis(500);

impl Program {
    fn new(display: Option<Display>, baseline: BTreeSet<(i32, u64)>) -> Self {
        Self {
            display,
            exchange: None,
            baseline,
            escaped: vec![],
            audited_launcher: false,
            app: None,
            released: None,
        }
    }
}

/// Whether a window-owning PID is in a recorded app group.
pub(crate) fn member(pid: u32, group: Pid) -> bool {
    owned_profile_process(pid, group).is_ok()
}

/// The unique primary window, else the unique focused primary; None while none is mapped.
fn select_main(found: Vec<Witness>, focus: Option<u32>) -> Result<Option<Witness>> {
    let tied = found.len() > 1;
    let mut pick = found.into_iter().filter(|w| !tied || Some(w.xid) == focus);
    match (pick.next(), pick.next()) {
        (Some(w), None) => Ok(Some(w)),
        _ if tied => Err(Fault::refuse("ambiguous_window")),
        _ => Ok(None),
    }
}

fn launch_ancestry(pid: u32, birth: u64, root: (u32, u64), group: Pid) -> Option<Vec<(u32, u64)>> {
    let mut ancestry = vec![(pid, birth)];
    loop {
        let &(pid, birth) = ancestry.last()?;
        if birth < root.1 || !member(pid, group) || x11::start(pid).ok()? != birth {
            return None;
        }
        if (pid, birth) == root {
            return Some(ancestry);
        }
        let parent = stat_field(pid, 1)?;
        let start = x11::start(parent).ok()?;
        if start > birth || ancestry.contains(&(parent, start)) {
            return None;
        }
        ancestry.push((parent, start));
    }
}

async fn private_bus_stream(
    socket: &Path,
    bus: (u32, u64),
    reason: &str,
) -> Result<tokio::net::UnixStream> {
    let stream = tokio::net::UnixStream::connect(socket).await?;
    let peer = stream.peer_cred()?;
    require(
        peer.uid() == getuid().as_raw()
            && peer.pid() == i32::try_from(bus.0).ok()
            && x11::start(bus.0)? == bus.1,
        reason,
    )?;
    Ok(stream)
}

fn private_bus_owner(
    socket: &Path,
    bus: (u32, u64),
    name: &str,
    owner: (u32, u64),
    deadline: Instant,
) -> Result<String> {
    const UNPROVED: &str = "launcher_bus_owner_unproved";
    let until = deadline.min(Instant::now() + startup_span(4.0));
    in_time(until, UNPROVED)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(async {
            tokio::time::timeout_at(until.into(), async {
                let stream = private_bus_stream(socket, bus, UNPROVED).await?;
                let connection = zbus::connection::Builder::unix_stream(stream)
                    .auth_mechanism(zbus::AuthMechanism::External)
                    .build()
                    .await
                    .map_err(Fault::runtime)?;
                let proxy = zbus::fdo::DBusProxy::new(&connection)
                    .await
                    .map_err(Fault::runtime)?;
                let name = zbus::names::BusName::try_from(name).map_err(Fault::runtime)?;
                loop {
                    match proxy.get_name_owner(name.clone()).await {
                        Ok(unique) => {
                            let pid = proxy
                                .get_connection_unix_process_id(
                                    unique.as_str().try_into().map_err(Fault::runtime)?,
                                )
                                .await
                                .map_err(Fault::runtime)?;
                            require(
                                pid == owner.0
                                    && x11::start(pid)? == owner.1
                                    && proxy.get_name_owner(name).await.ok()
                                        == Some(unique.clone())
                                    && x11::start(bus.0)? == bus.1,
                                UNPROVED,
                            )?;
                            in_time(until, UNPROVED)?;
                            return Ok(unique.to_string());
                        }
                        Err(zbus::fdo::Error::NameHasNoOwner(_)) => {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                        Err(error) => return Err(Fault::runtime(error)),
                    }
                }
            })
            .await
            .map_err(|_| Fault::refuse(UNPROVED))?
        })
        .map_err(|_| Fault::refuse(UNPROVED))
}

struct AccessibilityBus(String);

#[zbus::interface(name = "org.a11y.Bus")]
impl AccessibilityBus {
    fn get_address(&self) -> &str {
        &self.0
    }
}

struct AccessibilityStatus;

#[zbus::interface(name = "org.a11y.Status")]
impl AccessibilityStatus {
    #[zbus(property)]
    fn is_enabled(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn screen_reader_enabled(&self) -> bool {
        false
    }
}

fn publish_accessibility_bus(
    access: &ProgramAccess,
    address: &str,
    deadline: Instant,
) -> Result<(zbus::Connection, tokio::runtime::Runtime)> {
    const UNAVAILABLE: &str = "ax_discovery_unavailable";
    const PATH: &str = "/org/a11y/bus";
    let until = deadline.min(Instant::now() + startup_span(4.0));
    in_time(until, UNAVAILABLE)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let connection = runtime.block_on(async {
        tokio::time::timeout_at(until.into(), async {
            let stream = private_bus_stream(&access.socket, access.bus, UNAVAILABLE).await?;
            // Both discovery and the explicit AT-SPI address lead to the verified registry.
            zbus::connection::Builder::unix_stream(stream)
                .auth_mechanism(zbus::AuthMechanism::External)
                .serve_at(PATH, AccessibilityBus(address.to_owned()))
                .and_then(|builder| builder.serve_at(PATH, AccessibilityStatus))
                .and_then(|builder| builder.name("org.a11y.Bus"))
                .map_err(Fault::runtime)?
                .build()
                .await
                .map_err(Fault::runtime)
        })
        .await
        .map_err(|_| Fault::refuse(UNAVAILABLE))?
    })?;
    Ok((connection, runtime))
}

fn libreoffice_profile(home: &Path) -> Result<()> {
    // The first-run tip covers Writer with no X11 transient link to its window.
    let profile = home.join(".config/libreoffice/4/user");
    fs::create_dir_all(&profile)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(profile.join("registrymodifications.xcu"))?
        .write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry">
  <item oor:path="/org.openoffice.Office.Common/Misc">
    <prop oor:name="ShowTipOfTheDay" oor:op="fuse"><value>false</value></prop>
  </item>
</oor:items>"#,
        )?;
    Ok(())
}

/// A cleared environment: private HOME and XDG trees, the display, no system bus.
/// Same-UID private state is isolation, not a sandbox.
fn private_env<'a>(
    cmd: &'a mut Command,
    home: &Path,
    display: &str,
    auth: &Path,
) -> &'a mut Command {
    cmd.env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("XDG_RUNTIME_DIR", home)
        .env("TMPDIR", home)
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .env("DISPLAY", display)
        .env("XAUTHORITY", auth)
        .env("GDK_BACKEND", "x11")
        .env("DBUS_SYSTEM_BUS_ADDRESS", "disabled:")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
}

fn seed_fontconfig_cache(home: &Path, target: &fs::File, deadline: Instant) -> io::Result<()> {
    const FILES: usize = 64;
    const BYTES: u64 = 16 * 1024 * 1024;
    let until = deadline.min(Instant::now() + Duration::from_secs(1));
    if Instant::now() >= until {
        return Ok(());
    }
    let dir_flags = fd::OFlags::RDONLY | fd::OFlags::DIRECTORY | fd::OFlags::CLOEXEC;
    let file_flags = fd::OFlags::NOFOLLOW | fd::OFlags::NONBLOCK | fd::OFlags::CLOEXEC;
    let private = fd::Mode::RUSR | fd::Mode::WUSR;
    let verified = |m: &fs::Metadata| m.uid() == getuid().as_raw() && m.mode() & 0o022 == 0;
    if !home.is_absolute()
        || home
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Ok(());
    }
    let source = fs::File::from(fd::openat2(
        fd::CWD,
        home.join(".cache/fontconfig"),
        dir_flags,
        fd::Mode::empty(),
        fd::ResolveFlags::NO_SYMLINKS,
    )?);
    if !verified(&source.metadata()?) {
        return Ok(());
    }
    let mut target = target.try_clone()?;
    for name in [c".cache", c"fontconfig"] {
        if Instant::now() >= until {
            return Ok(());
        }
        match fd::mkdirat(&target, name, private | fd::Mode::XUSR) {
            Ok(()) | Err(Errno::EXIST) => (),
            Err(error) => return Err(error.into()),
        }
        target = fd::openat(
            &target,
            name,
            dir_flags | fd::OFlags::NOFOLLOW,
            fd::Mode::empty(),
        )?
        .into();
        if !verified(&target.metadata()?) {
            return Ok(());
        }
    }
    let (mut files, mut bytes) = (0, 0);
    for entry in fd::Dir::read_from(&source)?.take(4 * FILES) {
        if Instant::now() >= until || files == FILES || bytes == BYTES {
            break;
        }
        let entry = entry?;
        let name = entry.file_name();
        if !name
            .to_str()
            .ok()
            .and_then(|n| n.rsplit_once(".cache-"))
            .is_some_and(|(stem, suffix)| {
                !stem.is_empty() && !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
            })
            || entry.file_type() != fd::FileType::RegularFile
        {
            continue;
        }
        let input = match fd::openat(
            &source,
            name,
            fd::OFlags::RDONLY | file_flags,
            fd::Mode::empty(),
        ) {
            Ok(input) => fs::File::from(input),
            Err(_) => continue,
        };
        let before = input.metadata()?;
        if !before.is_file()
            || !verified(&before)
            || before.nlink() != 1
            || before.len() > BYTES - bytes
        {
            continue;
        }
        let Ok(output) = fd::openat(
            &target,
            name,
            fd::OFlags::WRONLY | fd::OFlags::CREATE | fd::OFlags::EXCL | file_flags,
            private,
        ) else {
            continue;
        };
        files += 1;
        bytes += before.len();
        let mut remaining = before.len();
        let mut output = fs::File::from(output);
        while remaining > 0 && Instant::now() < until {
            match io::copy(&mut (&input).take(remaining.min(64 * 1024)), &mut output) {
                Ok(n) if n > 0 => remaining -= n,
                _ => break,
            }
        }
        if remaining != 0
            || Instant::now() >= until
            || !input.metadata().is_ok_and(|after| {
                (after.len(), after.ctime(), after.ctime_nsec())
                    == (before.len(), before.ctime(), before.ctime_nsec())
            })
        {
            fd::unlinkat(&target, name, fd::AtFlags::empty())?;
        }
    }
    Ok(())
}

fn program_env(cmd: &mut Command, bus: &str, accessibility: bool) {
    // Keep desktop helpers inside the owned app group.
    cmd.env("GIO_USE_VFS", "local")
        .env("GTK_USE_PORTAL", "0")
        .env("GSETTINGS_BACKEND", "keyfile");
    if accessibility {
        cmd.env("AT_SPI_BUS_ADDRESS", bus);
    } else {
        cmd.env("NO_AT_BRIDGE", "1");
    }
}

/// Host children outside every launched group and the host's own, as (pid, birth,
/// zombie). Unreadable evidence leaves the census unproved.
fn adoptees() -> Result<Vec<(i32, u64, bool)>> {
    let launched = LAUNCHED.lock().map_err(Fault::cleanup)?;
    let own = getpgrp().as_raw_pid();
    let mut found = vec![];
    for pid in host_children().map_err(Fault::cleanup)? {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"));
        #[cfg(test)]
        let stat = gte_census_stat(pid, stat);
        let Some(stat) = existing(stat).map_err(Fault::cleanup)? else {
            continue;
        };
        let f: Vec<_> = stat
            .rsplit_once(')')
            .map_or(vec![], |(_, s)| s.split_whitespace().collect());
        match (
            f.first(),
            f.get(2).and_then(|g| g.parse::<i32>().ok()),
            f.get(19).and_then(|t| t.parse::<u64>().ok()),
        ) {
            (Some(&state), Some(pgid), Some(start)) => {
                if pgid != own && !launched.contains(&pgid) {
                    found.push((pid.as_raw_pid(), start, state == "Z"));
                }
            }
            _ => return Err(Fault::cleanup(format!("host child {pid} unproved"))),
        }
    }
    Ok(found)
}

/// Census host adoptees after the groups drained. One outside `baseline` escaped, whatever
/// its environment; only a recorded, exited escapee is reaped, by identity.
fn census(baseline: &BTreeSet<(i32, u64)>, escaped: &mut Vec<(i32, u64)>) -> Result<()> {
    let found = adoptees()?;
    // The pidfd pins the escapee before its birth is rechecked.
    let reap =
        |pid: i32, start| match Pid::from_raw(pid).map(|p| pidfd_open(p, PidfdFlags::empty())) {
            Some(Ok(handle)) => {
                let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG;
                x11::start(pid as u32).ok() == Some(start)
                    && matches!(
                        waitid(WaitId::PidFd(handle.as_fd()), options),
                        Ok(Some(_)) | Err(Errno::CHILD)
                    )
            }
            Some(Err(Errno::SRCH)) => true,
            _ => false,
        };
    *escaped = found
        .into_iter()
        .filter(|&(pid, start, zombie)| {
            !baseline.contains(&(pid, start))
                && !(zombie && escaped.contains(&(pid, start)) && reap(pid, start))
        })
        .map(|(pid, start, _)| (pid, start))
        .collect();
    if escaped.is_empty() {
        return Ok(());
    }
    Err(Fault::cleanup(format!("escaped children {escaped:?}")))
}

struct SourceAccess {
    source: profile::SourceIdentity,
    samples: u64,
    peak: Option<u64>,
    complete: bool,
    clone_argv: Option<bool>,
}

impl SourceAccess {
    fn new(source: profile::SourceIdentity) -> Self {
        Self {
            source,
            samples: 0,
            peak: None,
            complete: true,
            clone_argv: None,
        }
    }

    fn receipt(&self) -> Value {
        json!({
            "user_data_dir_is_clone": self.clone_argv,
            "samples": self.samples,
            "source_fd_count": self.peak.filter(|&peak| peak > 0 || self.complete),
            "scan_complete": self.samples > 0 && self.complete,
        })
    }
}

/// The owned browser's keyring route: one filtering proxy from a private instance socket to
/// the caller's session bus, open to `org.freedesktop.secrets` alone. The product only asks
/// the bus which names exist, never calls the keyring, and keeps two counts of the proxy log.
const SECRETS: &str = "org.freedesktop.secrets";
// As short as the instance's own bus socket name, so any directory fitting one fits both.
const SECRETS_SOCKET: &str = "bus";
const DB: &str = "org.freedesktop.DBus";

#[derive(Default)]
struct SecretsCalls {
    /// Calls passed on to the keyring service.
    keyring: u64,
    /// Messages stopped for a destination outside the scope.
    refused: u64,
    /// The keyring owner's unique name as the bus last told it; never written to a receipt.
    owner: Option<String>,
}

struct SecretsProxy {
    pid: u32,
    start: Option<u64>,
    socket: PathBuf,
    socket_pending: bool,
}

#[derive(Default)]
struct Secrets {
    /// The caller's session bus, until the proxy is up.
    upstream: Option<String>,
    /// The proxy holding the route, or that held it until a failed check.
    proxy: Option<SecretsProxy>,
    image: Option<FileIdentity>,
    calls: Arc<Mutex<SecretsCalls>>,
    reason: Option<&'static str>,
    /// The password store named to Chrome.
    store: Option<&'static str>,
    /// Whether the keyring had an owner when the bus was last asked.
    owner: Option<bool>,
    /// Whether the proxy then showed only the scope's names.
    proved: Option<bool>,
    granted: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Granted,
    Failed(&'static str),
}

pub(crate) fn bus_address(socket: &Path) -> String {
    let mut address = String::from("unix:path=");
    for &byte in socket.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-_/.\\*".contains(&byte) {
            address.push(char::from(byte));
        } else {
            address.push_str(&format!("%{byte:02x}"));
        }
    }
    address
}

/// Only one session bus Unix socket, `unix:path=/…` with an optional GUID, may be forwarded to.
fn session_bus(address: &str) -> bool {
    let Some(rest) = address.strip_prefix("unix:path=") else {
        return false;
    };
    let (path, tail) = rest.split_once(',').unwrap_or((rest, ""));
    !address.contains(['\0', ';'])
        && !path.contains(',')
        && Path::new(path).is_absolute()
        && path.len() < 104
        && (tail.is_empty()
            || tail.strip_prefix("guid=").is_some_and(|guid| {
                guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit())
            }))
}

/// Questions to a bus socket in the documented wire format: the greeting, then one call at a time.
struct BusAsk {
    stream: std::os::unix::net::UnixStream,
    serial: u32,
    until: Instant,
}

enum Answer {
    Body(Vec<u8>),
    Error(String),
}

const NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";

impl BusAsk {
    fn connect(socket: &Path, until: Instant) -> Result<Self> {
        Self::remaining(until)?;
        crate::ipc::endpoint(socket)?;
        let m = fs::symlink_metadata(socket)?;
        require(
            m.file_type().is_socket() && m.uid() == getuid().as_raw(),
            "invalid_secrets_socket",
        )?;
        let mut ask = Self {
            stream: crate::ipc::connect_local(socket)?,
            serial: 0,
            until,
        };
        // The UID check also covers a kernel-reported PID of zero.
        require(
            getsockopt(&ask.stream, PeerCredentials)
                .map_err(Fault::runtime)?
                .uid()
                == getuid().as_raw(),
            "secrets_peer_mismatch",
        )?;
        // The bus authenticates the kernel-reported peer.
        let uid = getuid().as_raw().to_string();
        let hex: String = uid.bytes().map(|byte| format!("{byte:02x}")).collect();
        write!(ask, "\0AUTH EXTERNAL {hex}\r\n")?;
        let consent = ask.line(until)?;
        require(consent.starts_with("OK "), "secrets_bus_refused")?;
        // The bus may send its identity after consent.
        let _ = ask.line(until.min(Instant::now() + Duration::from_millis(50)));
        ask.write_all(b"BEGIN\r\n")?;
        Ok(ask)
    }

    fn remaining(until: Instant) -> io::Result<Duration> {
        until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }

    fn line(&mut self, until: Instant) -> Result<String> {
        let mut line = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            self.stream
                .set_read_timeout(Some(Self::remaining(until)?))?;
            match self.stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
            if byte[0] == b'\n' {
                break;
            }
            require(line.len() < 256, "invalid_bus_message")?;
            line.push(byte[0]);
        }
        Ok(String::from_utf8_lossy(&line)
            .trim_end_matches('\r')
            .to_owned())
    }

    /// A bus daemon method call with `body` marshalled under `signature`.
    fn call(&mut self, member: &str, signature: &str, body: &[u8]) -> Result<Answer> {
        // Each field is padded to eight bytes; the array ends with its last field.
        let (mut fields, mut end) = (Vec::new(), 0);
        let mut field = |code: u8, kind: u8, value: &[u8]| {
            fields.extend([code, 1, kind, 0]);
            // A string or path is four-byte aligned with a u32 length; a signature has a u8 one.
            while kind != b'g' && fields.len() % 4 != 0 {
                fields.push(0);
            }
            if kind == b'g' {
                fields.push(value.len() as u8);
            } else {
                fields.extend((value.len() as u32).to_le_bytes());
            }
            fields.extend(value);
            fields.push(0);
            end = fields.len();
            while fields.len() % 8 != 0 {
                fields.push(0);
            }
        };
        field(1, b'o', b"/org/freedesktop/DBus");
        field(6, b's', DB.as_bytes());
        field(2, b's', DB.as_bytes());
        field(3, b's', member.as_bytes());
        if !signature.is_empty() {
            field(8, b'g', signature.as_bytes());
        }
        self.serial += 1;
        let mut message = vec![b'l', 1, 0, 1];
        message.extend((body.len() as u32).to_le_bytes());
        message.extend(self.serial.to_le_bytes());
        message.extend((end as u32).to_le_bytes());
        message.extend(&fields[..end]);
        while message.len() % 8 != 0 {
            message.push(0);
        }
        // No padding after the body: it would read as the next message.
        message.extend(body);
        self.write_all(&message)?;
        // Skip the bus's own signals; return only this call's answer.
        let serial = self.serial;
        loop {
            let (reply, answer) = self.answer()?;
            if reply == Some(serial) {
                return Ok(answer);
            }
        }
    }

    /// One message: the call it answers, if any, and its answer.
    fn answer(&mut self) -> Result<(Option<u32>, Answer)> {
        let invalid = || Fault::refuse("invalid_bus_message");
        let mut message = [0u8; 16].to_vec();
        self.read_exact(&mut message[..16])?;
        let (body_len, fields_len) = (
            word(&message, 4).ok_or_else(invalid)? as usize,
            word(&message, 12).ok_or_else(invalid)? as usize,
        );
        require(
            message[0] == b'l' && message[3] == 1 && body_len <= 1 << 20 && fields_len <= 1 << 16,
            "invalid_bus_message",
        )?;
        // The header ends on an eight-byte boundary.
        let header = (16 + fields_len).div_ceil(8) * 8;
        message.resize(header + body_len, 0);
        self.read_exact(&mut message[16..])?;
        let (mut at, mut reply, mut error) = (16, None, None);
        while at + 2 < 16 + fields_len && message[at] != 0 {
            let code = message[at];
            // A field is a code, a one-type signature and its value.
            require(
                message.get(at + 1) == Some(&1) && message.get(at + 3) == Some(&0),
                "invalid_bus_message",
            )?;
            let kind = message[at + 2];
            at += 4;
            match kind {
                b's' | b'o' => {
                    at += (4 - at % 4) % 4;
                    let size = word(&message, at).ok_or_else(invalid)?;
                    require(
                        size < 256 && at + 5 + size as usize <= message.len(),
                        "invalid_bus_message",
                    )?;
                    let size = size as usize;
                    let value =
                        String::from_utf8_lossy(&message[at + 4..at + 4 + size]).into_owned();
                    at += 5 + size;
                    if code == 4 {
                        error = Some(value);
                    }
                }
                b'u' => {
                    at += (4 - at % 4) % 4;
                    if code == 5 {
                        reply = word(&message, at);
                    }
                    at += 4;
                }
                b'g' => {
                    let end = message[at..]
                        .iter()
                        .position(|&byte| byte == 0)
                        .unwrap_or(0);
                    at += end + 1;
                }
                _ => return Err(invalid()),
            }
            at += (8 - at % 8) % 8;
        }
        // Body offsets count from the body's start.
        let body = message[header..].to_vec();
        Ok((reply, error.map_or(Answer::Body(body), Answer::Error)))
    }
}

/// The little-endian u32 at `at`, if present.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .and_then(|word| word.try_into().ok())
        .map(u32::from_le_bytes)
}

/// A body's single string.
fn text(body: &[u8]) -> Result<String> {
    let size = word(body, 0).unwrap_or(u32::MAX);
    // The body may end with padding.
    require(
        size < 256 && body.len() >= 5 + size as usize && body[4 + size as usize] == 0,
        "invalid_bus_message",
    )?;
    let size = size as usize;
    Ok(String::from_utf8_lossy(&body[4..4 + size]).into_owned())
}

/// A body's string array.
fn texts(body: &[u8]) -> Result<Vec<String>> {
    let end = 4 + word(body, 0).unwrap_or(u32::MAX) as usize;
    require(end <= body.len(), "invalid_bus_message")?;
    let (mut at, mut names) = (4, Vec::new());
    while at < end {
        // A name never starts with zero; padding does.
        while at < end && body[at] == 0 {
            at += 1;
        }
        require(at + 5 <= end, "invalid_bus_message")?;
        let size = word(body, at).unwrap_or(u32::MAX);
        require(
            size < 256 && at + 5 + size as usize <= end,
            "invalid_bus_message",
        )?;
        let size = size as usize;
        names.push(String::from_utf8_lossy(&body[at + 4..at + 4 + size]).into_owned());
        at += 5 + size;
    }
    require(!names.is_empty(), "invalid_bus_message")?;
    Ok(names)
}

impl Read for BusAsk {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(Self::remaining(self.until)?))?;
        self.stream.read(buf)
    }
}

impl Write for BusAsk {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(Self::remaining(self.until)?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn text_body(value: &str) -> Vec<u8> {
    let mut body = (value.len() as u32).to_le_bytes().to_vec();
    body.extend(value.bytes());
    body.push(0);
    body
}

/// Ask the bus daemon behind the route (never the keyring) for the keyring owner's unique
/// name and whether the proxy shows only the scope's names.
fn names_behind(socket: &Path, until: Instant) -> Result<(Option<String>, bool)> {
    let refused = || Fault::refuse("secrets_bus_refused");
    let mut ask = BusAsk::connect(socket, until)?;
    let me = match ask.call("Hello", "", &[])? {
        Answer::Body(body) => text(&body)?,
        Answer::Error(_) => return Err(refused()),
    };
    // The later list proves the stream stayed aligned past this call's body.
    let owner = match ask.call("GetNameOwner", "s", &text_body(SECRETS))? {
        Answer::Body(body) => Some(text(&body)?),
        Answer::Error(name) if name == NO_OWNER => None,
        Answer::Error(_) => return Err(refused()),
    };
    let listed = match ask.call("ListNames", "", &[])? {
        Answer::Body(body) => texts(&body)?,
        Answer::Error(_) => return Err(refused()),
    };
    let scope =
        |name: &str| matches!(name, DB | SECRETS) || name == me || owner.as_deref() == Some(name);
    let scoped = listed.len() <= 256 && listed.iter().all(|name| scope(name));
    Ok((owner, scoped))
}

/// Split `bytes` at the first `separator`.
fn cut<'a>(bytes: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = bytes
        .windows(separator.len())
        .position(|window| window == separator)?;
    Some((&bytes[..at], &bytes[at + separator.len()..]))
}

/// Count the proxy's output on one pipe without keeping it.
fn tally(mut pipe: impl Read, calls: Arc<Mutex<SecretsCalls>>) {
    let (mut line, mut buffer, mut signal) = (Vec::new(), [0u8; 4096], false);
    loop {
        let read = match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        for &byte in &buffer[..read] {
            if byte == b'\n' {
                account(&line, &mut signal, &calls);
                line.clear();
            } else if line.len() < 4096 {
                line.push(byte);
            }
        }
    }
    account(&line, &mut signal, &calls);
}

/// One proxy log line, in order; `signal` marks a preceding bus-to-browser signal line.
///
/// A browser call `C7: -> <destination> call <iface>.<member> at <path>` reached the keyring
/// when its destination is the scope's name or the owner's unique name. A stopped call logs
/// the same way, then `Filtering message …` and/or `*HIDDEN* (ping)`, and the proxy answers
/// it itself: `B4: <- (no sender) return from C7`; each such answer counts one refusal. A
/// signal not passed on is followed by `*FILTERED IN*`. Nothing else is kept.
fn account(line: &[u8], signal: &mut bool, calls: &Arc<Mutex<SecretsCalls>>) {
    let Ok(mut calls) = calls.lock() else {
        return;
    };
    // `C7: -> <destination> call …`
    let call = cut(line, b" -> ").and_then(|(_, rest)| cut(rest, b" "));
    if let Some((name, kind)) = call
        && kind.starts_with(b"call")
    {
        calls.keyring += u64::from(
            name == SECRETS.as_bytes()
                || calls
                    .owner
                    .as_deref()
                    .is_some_and(|owner| owner.as_bytes() == name),
        );
    }
    // `B4: <- <sender> return|signal …`: only the proxy's own answers lack a sender.
    let (unsent, kind) = cut(line, b" <- ")
        .map(|(_, rest)| match rest.strip_prefix(b"(no sender) ") {
            Some(kind) => (true, Some(kind)),
            None => (false, cut(rest, b" ").map(|(_, kind)| kind)),
        })
        .unwrap_or((false, None));
    let stopped = unsent && kind.is_some_and(|kind| kind.starts_with(b"return"));
    let filtered = *signal && line == b"*FILTERED IN*";
    *signal = kind.is_some_and(|kind| kind.starts_with(b"signal"));
    calls.refused += u64::from(stopped || filtered);
}

fn process_path(pid: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}"))
}

/// Read only fd metadata of a witnessed process; hits survive fds vanishing mid-sample.
fn source_fds(source: &profile::SourceIdentity, pid: u32, birth: u64) -> (u64, bool) {
    if x11::start(pid).ok() != Some(birth) {
        return (0, false);
    }
    let Ok(fds) = fs::read_dir(process_path(pid).join("fd")) else {
        return (0, false);
    };
    let mut count = 0;
    let mut complete = true;
    for fd in fds {
        let Ok(fd) = fd else {
            complete = false;
            continue;
        };
        let path = fd.path();
        let target = fs::read_link(&path);
        let meta = fs::metadata(&path);
        if target.as_ref().is_ok_and(|target| {
            let bytes = target.as_os_str().as_bytes();
            let target = Path::new(std::ffi::OsStr::from_bytes(
                bytes.strip_suffix(b" (deleted)").unwrap_or(bytes),
            ));
            target.starts_with(&source.root)
        }) || meta
            .as_ref()
            .is_ok_and(|m| source.inodes.contains(&(m.dev(), m.ino())))
        {
            count += 1;
        }
        complete &= target.is_ok() && meta.is_ok();
    }
    if x11::start(pid).ok() != Some(birth) {
        return (0, false);
    }
    (count, complete)
}

fn browser_processes(
    root: &Path,
    group: &Group,
    owner: (Pid, u64),
) -> Result<BTreeSet<(u32, u64)>> {
    let (owner_pid, owner_birth) = (owner.0.as_raw_pid() as u32, owner.1);
    let leader = group.child.id();
    let birth = group.since.ok_or_else(|| Fault::refuse("stale_process"))?;
    require(
        x11::start(leader)? == birth
            && in_profile_group(owner.0, group.pgid)
            && x11::start(owner_pid)? == owner_birth,
        "stale_process",
    )?;
    let mut queue = vec![(leader, birth), (owner_pid, owner_birth)];
    let mut database = OsString::from("--database=");
    database.push(root.join("Crash Reports"));
    // A reparented crashpad joins this clone by its database argument.
    for pid in host_children()? {
        let pid = pid.as_raw_pid() as u32;
        let proc = process_path(pid);
        let Some(comm) = existing(fs::read_to_string(proc.join("comm")))? else {
            continue;
        };
        if comm.trim() == "chrome_crashpad" {
            let birth = x11::start(pid)?;
            let mut args = Vec::new();
            fs::File::open(proc.join("cmdline"))?
                .take(65537)
                .read_to_end(&mut args)?;
            require(
                args.len() <= 65536 && x11::start(pid)? == birth,
                "stale_process",
            )?;
            if args
                .split(|&byte| byte == 0)
                .any(|arg| arg == database.as_bytes())
            {
                queue.push((pid, birth));
            }
        }
    }
    let mut processes = BTreeSet::new();
    while let Some((pid, birth)) = queue.pop() {
        if !processes.insert((pid, birth)) {
            continue;
        }
        require(x11::start(pid)? == birth, "stale_process")?;
        for child in process_children(&process_path(pid))? {
            let child = child.as_raw_pid() as u32;
            queue.push((child, x11::start(child)?));
        }
        require(x11::start(pid)? == birth, "stale_process")?;
    }
    Ok(processes)
}

pub struct Owned {
    temp_root: PathBuf,
    dir: PathBuf,
    display: u16,
    children: Vec<Group>,
    resources: Vec<(PathBuf, fs::File)>,
    reaped: Vec<Value>,
    profile_lease: Option<fs::File>,
    profile_child: Option<Pid>,
    profile_launch_attempted: bool,
    profile: Option<Candidate>,
    profile_cloned: bool,
    owned_browser: bool,
    source_access: Option<SourceAccess>,
    secrets: Secrets,
    profile_markers: Option<profile::NativeMarkers>,
    profile_tmp: Option<(PathBuf, fs::File)>,
    external_tmp_cleanup_error: Option<Fault>,
    socket_dir: Option<(PathBuf, fs::File)>,
    /// The user-data root when it is not the staging directory itself.
    fixture_root: Option<(PathBuf, fs::File)>,
    /// That root is a persistent profile outside the staging tree, kept through teardown.
    persistent: bool,
    staging_removed: bool,
    notified: bool,
    close_phases: BrowserClosePhases,
    owner: Option<(Pid, u64)>,
    directory: fs::File,
    bound_display: bool,
    display_image: Option<FileIdentity>,
    program: Option<Program>,
    program_access: Option<ProgramAccess>,
    program_bus_service: Option<(zbus::Connection, tokio::runtime::Runtime)>,
}
impl Owned {
    pub fn new(work: &Path, display: u16) -> Result<Self> {
        let temp_root = temporary_root()?;
        let dir = work.join(format!("e-{}", &token()?[..16]));
        let directory = create_private_directory(&dir)?;
        profile::sweep_orphan_clones(work);
        Ok(Self {
            temp_root,
            profile_lease: None,
            profile_child: None,
            profile_launch_attempted: false,
            profile: None,
            profile_cloned: false,
            owned_browser: false,
            source_access: None,
            secrets: Secrets::default(),
            profile_markers: None,
            profile_tmp: None,
            external_tmp_cleanup_error: None,
            socket_dir: None,
            fixture_root: None,
            persistent: false,
            staging_removed: false,
            notified: false,
            close_phases: BrowserClosePhases::default(),
            owner: None,
            directory,
            dir,
            display,
            children: vec![],
            resources: vec![],
            reaped: vec![],
            bound_display: false,
            display_image: None,
            program: None,
            program_access: None,
            program_bus_service: None,
        })
    }

    pub(crate) fn take_program_access(&mut self) -> Option<ProgramAccess> {
        self.program_access.take()
    }
    fn check_staging(&self) -> Result<()> {
        check_private_directory(&self.dir, &self.directory)
    }

    fn bus_socket(&self) -> PathBuf {
        self.socket_dir
            .as_ref()
            .map_or(&self.dir, |(path, _)| path)
            .join(SECRETS_SOCKET)
    }

    fn retain_external_tmp_failure(&mut self, error: &Fault) {
        if error.code == STAGING_CLEANUP_UNPROVED {
            self.external_tmp_cleanup_error = Some(error.clone());
        }
    }

    /// Another connection to the private display of a browser.
    pub(crate) fn observe_display(&self) -> Result<X> {
        let cookie = x11::cookie(&self.dir.join("Xauthority"), self.display)?;
        x11::connect(self.display, &cookie, None)
    }

    fn allocate_bus_socket(&mut self) -> Result<PathBuf> {
        if self.socket_dir.is_none() && crate::ipc::check_socket_length(&self.bus_socket()).is_err()
        {
            let directory = create_private_socket_directory(
                &self.temp_root,
                "sp-",
                Path::new(SECRETS_SOCKET),
                PrivateParent::Temporary,
            )
            .inspect_err(|error| self.retain_external_tmp_failure(error))?;
            self.socket_dir = Some(directory);
        }
        if let Some((path, directory)) = &self.socket_dir {
            check_private_directory(path, directory)?;
        }
        let socket = self.bus_socket();
        crate::ipc::endpoint(&socket)?;
        Ok(socket)
    }

    // Chrome's singleton markers live in the user-data root: the fixture root, else the clone.
    fn singleton_root(&self) -> &fs::File {
        self.fixture_root
            .as_ref()
            .map_or(&self.directory, |(_, root)| root)
    }

    fn check_root(&self) -> Result<()> {
        self.check_staging()?;
        match &self.fixture_root {
            // Teardown never touches a persistent root by path, only through its handle.
            Some((path, root)) if !self.persistent => check_private_directory(path, root),
            _ => Ok(()),
        }
    }

    pub(crate) fn check_profile_roots(&self) -> Result<()> {
        self.check_root()?;
        if let Some((path, directory)) = &self.profile_tmp {
            check_private_directory(path, directory)?;
        }
        Ok(())
    }

    fn remember(&mut self, path: PathBuf) -> Result<()> {
        let entry = pin_path(&path)?;
        self.resources.push((path, entry));
        Ok(())
    }
    fn launch(&mut self, cmd: &mut Command) -> Result<(u32, u64)> {
        self.spawn(cmd, Stdio::null(), None)
    }

    fn launch_application(&mut self, cmd: &mut Command) -> Result<(u32, u64)> {
        let (capture, errors) = LaunchStderr::start()
            .map(|(capture, errors)| (Some(capture), errors))
            .unwrap_or_else(|_| (None, Stdio::null()));
        let launched = self.spawn(cmd, errors, capture);
        // Drop the command's writer so an exited child yields EOF.
        cmd.stderr(Stdio::null());
        launched
    }

    fn spawn(
        &mut self,
        cmd: &mut Command,
        errors: Stdio,
        launch_stderr: Option<LaunchStderr>,
    ) -> Result<(u32, u64)> {
        let mut launched = LAUNCHED.lock().map_err(Fault::runtime)?;
        if let Some(end) = open_deadline() {
            in_time(end, "deadline")?;
        }
        let child = cmd
            .stderr(errors)
            .process_group(0)
            .spawn()
            .map_err(startup_io)?;
        #[cfg(test)]
        AUDISS39_STARTUP_SPAWNS.set(AUDISS39_STARTUP_SPAWNS.get() + 1);
        let pid = child.id();
        let pgid = Pid::from_child(&child);
        self.children.push(Group {
            child,
            pgid,
            since: None,
            reaped: false,
            launch_stderr,
        });
        launched.insert(pgid.as_raw_pid());
        drop(launched);
        #[cfg(test)]
        if GTE_GROUP_BIRTH_ERROR.replace(false) {
            return Err(Fault::runtime("injected group birth read failure"));
        }
        let since = x11::start(pid)?;
        self.children.last_mut().unwrap().since = Some(since);
        Ok((pid, since))
    }
    fn private_display(
        &mut self,
        screen: &str,
        deadline: Instant,
    ) -> Result<(X, PathBuf, u32, u64, [u8; 16])> {
        let until = deadline.min(Instant::now() + startup_span(6.0));
        let n = self.display;
        let socket = x11::xsocket(n);
        let lock = display_lock_path(n);
        if present(&lock)? || present(&socket)? {
            return Err(display_fault(
                "display_occupied",
                n,
                "X11 lock or socket already exists",
            ));
        }
        let check_startup_deadline = || {
            in_time(until, "display_not_ready")
                .map_err(|_| display_fault("display_not_ready", n, "Xvfb startup timed out"))
        };
        check_startup_deadline()?;
        let binary = Executable::system("Xvfb", "xvfb_unavailable")?;
        let auth = self.dir.join("Xauthority");
        let mut secret = [0; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
        x11::write_auth(&auth, n, &secret)?;
        self.remember(auth.clone())?;
        let display = format!(":{n}");
        let mut server = binary.command();
        server
            .env_clear()
            .current_dir(&self.dir)
            .args([
                &display,
                "-displayfd",
                "1",
                "-screen",
                "0",
                screen,
                "-nolisten",
                "tcp",
                "-noreset",
                "-auth",
            ])
            .arg(&auth)
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        #[cfg(test)]
        if let Some(wait) = BEFORE_STARTUP_DISPLAY_SPAWN.take() {
            wait(deadline, &self.dir);
        }
        check_startup_deadline()?;
        let launched = self.launch(&mut server);
        self.bound_display = !self.children.is_empty();
        let (server_pid, server_start) = launched?;
        self.children[0].wait_display(n, until)?;
        // displayfd only announces readiness; the authenticated peer PID proves custody.
        let connect = || {
            // Hold the inode so an unlinked socket cannot pass as inode reuse.
            let pinned = pin_path(&socket)?;
            let before = pinned.metadata()?;
            let x = x11::connect(n, &secret, Some(server_pid))?;
            let after = fs::symlink_metadata(&socket)?;
            require(
                before.file_type().is_socket()
                    && after.uid() == getuid().as_raw()
                    && (before.dev(), before.ino()) == (after.dev(), after.ino()),
                "display_peer_mismatch",
            )?;
            Ok((x, pinned))
        };
        let (x, socket_info) = connect().map_err(|error| {
            self.children[0]
                .check_display_running(n)
                .err()
                .unwrap_or(error)
        })?;
        self.resources.push((socket, socket_info));
        if present(&lock)? {
            let f = fs::OpenOptions::new()
                .read(true)
                .custom_flags((fd::OFlags::NOFOLLOW | fd::OFlags::NONBLOCK).bits() as i32)
                .open(&lock)?;
            let m = f.metadata()?;
            require(
                m.is_file() && m.uid() == getuid().as_raw() && m.len() <= 32,
                "invalid_display_lock",
            )?;
            let mut bytes = vec![];
            (&f).take(33).read_to_end(&mut bytes)?;
            let entry = fs::symlink_metadata(&lock)?;
            require(
                bytes.len() <= 32
                    && bytes.trim_ascii() == server_pid.to_string().as_bytes()
                    && (entry.dev(), entry.ino()) == (m.dev(), m.ino()),
                "invalid_display_lock",
            )?;
            self.resources.push((lock, f));
        }
        binary
            .image
            .witness(server_pid, server_start, "display_unproved")?;
        if Instant::now() >= until {
            return Err(display_fault(
                "display_not_ready",
                n,
                "Xvfb authentication timed out",
            ));
        }
        self.display_image = Some(binary.image);
        Ok((x, auth, server_pid, server_start, secret))
    }

    fn display_dependency(&self, pid: u32, start: u64) -> Result<Value> {
        self.display_image
            .as_ref()
            .ok_or_else(|| Fault::refuse("display_unproved"))?
            .witnessed(pid, start, "display_unproved")
    }

    pub fn open(&mut self, seed: &str) -> Result<(X, Witness, Value)> {
        let deadline = startup_deadline(Kind::Ordinary);
        let binary = editor()?;
        let (x, auth, server_pid, server_start, _) =
            self.private_display("1024x768x24", deadline)?;
        let display = format!(":{}", self.display);
        xtest::get_version(&x, 2, 2)?.reply()?;
        let output = self.dir.join("note.txt");
        fs::write(&output, seed)?;
        let mut editor = gedit(&binary, &self.dir, &display, &auth, &self.dir)?;
        let until = deadline.min(Instant::now() + startup_span(6.0));
        in_time(until, "missing_editor_window")?;
        let (pid, since) = self.launch(editor.arg(&output))?;
        let mut dependencies = launch_dependencies();
        dependencies["xvfb"] = self.display_dependency(server_pid, server_start)?;
        loop {
            in_time(until, "missing_editor_window")?;
            require(!self.children[1].exited()?, "editor_exited")?;
            let mut found = Vec::new();
            for id in x.query_tree(x11::root(&x))?.reply()?.children {
                if let Ok(w) = x11::witness(&x, id, pid, since)
                    && w.class.split('\0').any(|c| c.eq_ignore_ascii_case("gedit"))
                    && w.executable == binary.image.path
                    && x.get_property(false, id, AtomEnum::WM_NAME, AtomEnum::ANY, 0, 256)?
                        .reply()?
                        .value
                        .windows(8)
                        .any(|s| s == b"note.txt")
                {
                    found.push(w);
                }
            }
            require(found.len() <= 1, "ambiguous_editor")?;
            if let Some(w) = found.pop() {
                in_time(until, "missing_editor_window")?;
                dependencies["editor"] =
                    binary
                        .image
                        .witnessed(w.pid, w.start_time, "editor_unproved")?;
                x.set_input_focus(InputFocus::PARENT, w.xid, 0u32)?
                    .check()?;
                let focus = x11::focus(&x, w.xid)?;
                in_time(until, "missing_editor_window")?;
                return Ok((
                    x,
                    w,
                    json!({"display":display,"xauthority":auth,"output_path":output,"xvfb_pid":server_pid,"xvfb_start":server_start,"focus":focus,"effective_dependencies":dependencies}),
                ));
            }
            retry_poll(until);
        }
    }
    pub(crate) fn is_profile(&self) -> bool {
        self.profile.is_some()
    }

    pub(crate) fn is_program(&self) -> bool {
        self.program.is_some()
    }

    pub(crate) fn has_custody(&self, remove_staging: bool) -> bool {
        self.external_tmp_cleanup_error.is_some() || self.retryable_custody(remove_staging)
    }

    fn retryable_custody(&self, remove_staging: bool) -> bool {
        !self.children.is_empty()
            || !self.resources.is_empty()
            || self.bound_display
            || self.profile_lease.is_some()
            || self
                .secrets
                .proxy
                .as_ref()
                .is_some_and(|proxy| proxy.socket_pending)
            || self.socket_dir.is_some()
            || (remove_staging && (!self.staging_removed || self.profile_tmp.is_some()))
            || self
                .program
                .as_ref()
                .is_some_and(|p| p.display.is_some() || !p.escaped.is_empty())
    }

    pub(crate) fn owns_display(&self, n: u16) -> bool {
        let member = self.program.as_ref().is_some_and(|p| p.display.is_some());
        (self.bound_display || member) && self.display == n
    }

    // The X socket can vanish before other owned resources; a saved external
    // cleanup fault alone leaves nothing to retry.
    pub(crate) fn blocks_display(&self, n: u16, remove_staging: bool) -> bool {
        self.display == n && self.retryable_custody(remove_staging)
    }

    /// Launch a program on a new or joined private display. Membership and groups are
    /// recorded before their fallible checks, so rollback releases them.
    pub(crate) fn open_program_enrolled(
        &mut self,
        seat: Seat,
        launch: &Launch,
        seeds: Option<&SeedRef>,
        expected: Option<&FileIdentity>,
        enroll: Enroll<'_>,
    ) -> Result<(X, Witness, Display, Pid, Value)> {
        let mut trace = OpenTrace::default();
        self.open_program_inner(seat, launch, seeds, expected, enroll, &mut trace)
            .map_err(|error| {
                let Some(i) = trace.application else {
                    return error;
                };
                let error = with_launch_stderr(error, "program_open", self.children.get(i));
                if expected.is_some() {
                    trace.attach(error)
                } else {
                    error
                }
            })
    }

    /// Open without an authority binding to enroll.
    #[cfg(test)]
    pub(crate) fn open_program(
        &mut self,
        seat: Seat,
        launch: &Launch,
        seeds: Option<&SeedRef>,
        expected: Option<&FileIdentity>,
    ) -> Result<(X, Witness, Display, Pid, Value)> {
        self.open_program_enrolled(seat, launch, seeds, expected, &mut |seat, ready| {
            x11::grabbed(seat.x, ready)
        })
    }

    fn open_program_inner(
        &mut self,
        seat: Seat,
        launch: &Launch,
        seeds: Option<&SeedRef>,
        expected: Option<&FileIdentity>,
        enroll: Enroll<'_>,
        trace: &mut OpenTrace,
    ) -> Result<(X, Witness, Display, Pid, Value)> {
        let deadline = startup_deadline(Kind::Ordinary);
        let binary = match (launch, expected) {
            (Launch::Argv { argv }, Some(image)) => Some(pin_program(argv, image)?),
            (_, None) => {
                launch.check()?;
                None
            }
            _ => return Err(Fault::refuse("invalid_arguments")),
        };
        let baseline = adoptees()?.into_iter().map(|(p, t, _)| (p, t)).collect();
        let n = self.display;
        let (d, asked, fresh) = match seat {
            Seat::New(screen) => {
                let server = Owned::new(self.dir.parent().unwrap_or(&self.dir), n)?;
                (DisplayCustody::new(server, screen), None, true)
            }
            Seat::Join(d, asked) => (d, asked, false),
        };
        let mut c = if fresh {
            // No other holders: record it before the cutoff check so rollback
            // removes the new server staging.
            d.try_lock().map_err(Fault::runtime)?
        } else {
            deadline_display_lock(&d)?
        };
        c.admit(&self.dir, asked)?;
        self.program = Some(Program::new(Some(d.clone()), baseline));
        authority_live()?;
        self.program.as_mut().unwrap().audited_launcher =
            binary.as_ref().is_some_and(|b| b.launcher.is_some());
        let x = if fresh {
            let screen = c.screen.clone();
            let (x, _, pid, start, cookie) = c.server.private_display(&screen, deadline)?;
            (c.cookie, c.pid) = (cookie, (pid, start));
            x
        } else {
            require(x11::start(c.pid.0)? == c.pid.1, "display_replaced")?;
            x11::connect(n, &c.cookie, Some(c.pid.0))?
        };
        let (auth, screen, server) = (c.server.dir.join("Xauthority"), c.screen.clone(), c.pid);
        let mut dependencies = launch_dependencies();
        dependencies["xvfb"] = c.server.display_dependency(server.0, server.1)?;
        drop(c);
        xtest::get_version(&x, 2, 2)?.reply()?;
        let display = format!(":{n}");
        let exchange = self.dir.join("exchange");
        let mut info = json!({"display":display,"screen":screen,"xauthority":auth,
            "xvfb_pid":server.0,"xvfb_start":server.1});
        let mut names = vec![];
        if let Some(seeds) = seeds {
            let dir = profile::create_directory(&self.directory, c"exchange")?;
            let dir = profile::exclusive(dir, "exchange_busy")?;
            let m = dir.metadata()?;
            (info["exchange"], info["exchange_dev"], info["exchange_ino"]) =
                (json!(exchange), json!(m.dev()), json!(m.ino()));
            let program = self.program.as_mut().unwrap();
            names = stage_seeds(seeds, program.exchange.insert(dir))?;
            info["seeds"] = json!(names);
        }
        let seeded_cwd = seeds.map(|_| exchange.as_path());
        let mut terminal = None;
        let (mut cmd, editor) = match launch {
            Launch::Gedit { open } => {
                require(
                    open.as_ref().is_none_or(|o| names.contains(o)),
                    "invalid_seed",
                )?;
                // A named seed is the last argument; otherwise gedit browses the exchange.
                let browse = open.is_none() && seeds.is_some();
                let cwd = if browse { &exchange } else { &self.dir };
                let binary = editor()?;
                let mut cmd = gedit(&binary, &self.dir, &display, &auth, cwd)?;
                if browse {
                    use std::fmt::Write as _;
                    let mut uri = String::from("file://");
                    for &b in exchange.canonicalize()?.as_os_str().as_bytes() {
                        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
                            uri.push(char::from(b));
                        } else {
                            write!(uri, "%{b:02X}").unwrap();
                        }
                    }
                    let settings = format!(
                        "[org/gnome/gedit/preferences/ui]\nside-panel-visible=true\n\
                        [org/gnome/gedit/plugins]\nactive-plugins=['filebrowser']\n\
                        [org/gnome/gedit/plugins/filebrowser]\ntree-view=true\nroot='{uri}'\nvirtual-root='{uri}'\nopen-at-first-doc=false\n\
                        [org/gnome/gedit/state/window]\nside-panel-active-page='GeditFileBrowserPanel'\n"
                    );
                    fs::OpenOptions::new()
                        .append(true)
                        .open(self.dir.join(".config/glib-2.0/settings/keyfile"))?
                        .write_all(settings.as_bytes())?;
                }
                cmd.args(open.iter().map(|o| exchange.join(o)));
                (cmd, Some(binary))
            }
            Launch::Argv { argv } => {
                let (bus, dependency) = self.bus(&display, &auth, binary.is_some(), deadline)?;
                let bus_process = self.children.last().unwrap();
                let identity = (bus_process.child.id(), bus_process.since.unwrap());
                dependencies["session_bus"] = dependency;
                info["bus"] = self.last_group();
                info["bus"]["address"] = json!(bus);
                if self.socket_dir.is_some() {
                    info["bus"]["home"] = json!(self.dir);
                }
                let mut cmd = match &binary {
                    Some(binary) => {
                        binary.check(&argv[0])?;
                        binary.command()
                    }
                    None => Command::new(&argv[0]),
                };
                private_env(&mut cmd, &self.dir, &display, &auth)
                    .current_dir(seeded_cwd.unwrap_or(&self.dir))
                    .env("DBUS_SESSION_BUS_ADDRESS", &bus);
                let mode = binary
                    .as_ref()
                    .and_then(|b| b.launcher.as_ref())
                    .and_then(|files| files.spec)
                    .map(|spec| spec.mode);
                match mode {
                    Some(LauncherMode::PrivateBus(name)) => {
                        // The server stays our direct child; the client joins the owned group.
                        cmd.arg(format!("--app-id={name}"));
                        terminal = Some((name, identity, bus.clone()));
                    }
                    Some(LauncherMode::Direct { prepare, args }) => {
                        prepare(&self.dir)?;
                        cmd.args(args).args(&argv[1..]);
                    }
                    None => {
                        cmd.args(&argv[1..]);
                    }
                }
                if binary.is_some() {
                    match self.program_registry(&display, &auth, &bus, identity, deadline) {
                        Ok((access, dependency)) => {
                            info["accessibility"] = dependency;
                            self.program_access = Some(access);
                        }
                        Err(error) if error.rc == 3 => return Err(error),
                        Err(error) => {
                            info["accessibility"] =
                                json!({"status":"unavailable","reason":error.code});
                        }
                    }
                    program_env(&mut cmd, &bus, self.program_access.is_some());
                }
                (cmd, None)
            }
        };
        in_time(deadline, "deadline")?;
        trace.application = Some(self.children.len());
        let (pid, start) = self.launch_application(&mut cmd)?;
        let group = self.children.last().unwrap().pgid;
        info["app"] = self.last_group();
        let mut c = deadline_display_lock(&d)?;
        c.members.insert(self.dir.clone(), Some(group));
        c.advance();
        drop(c);
        self.program.as_mut().unwrap().app = Some(group);
        #[cfg(test)]
        if let Some(started) = AUDISS39_PROGRAM_SPAWNED.take() {
            started(pid, server.0);
        }
        let mut terminal_client = None;
        if let Some((name, bus_pid, address)) = &terminal {
            let (Some(binary), Launch::Argv { argv }) = (&binary, launch) else {
                unreachable!("audited terminal command");
            };
            binary.owner.image.witness(pid, start, REPLACED)?;
            let bus = self.bus_socket();
            private_bus_owner(&bus, *bus_pid, name, (pid, start), deadline)?;
            binary.check(&argv[0])?;
            let mut client = binary
                .launcher
                .as_ref()
                .unwrap()
                .companion
                .as_ref()
                .unwrap()
                .command();
            private_env(&mut client, &self.dir, &display, &auth)
                .current_dir(seeded_cwd.unwrap_or(&self.dir))
                .env("DBUS_SESSION_BUS_ADDRESS", address)
                .arg(format!("--app-id={name}"))
                .args(&argv[1..])
                .process_group(group.as_raw_pid())
                .stderr(Stdio::null());
            program_env(&mut client, address, self.program_access.is_some());
            in_time(deadline, "deadline")?;
            terminal_client = Some(client.spawn()?);
        }
        let until = deadline.min(Instant::now() + startup_span(10.0));
        #[cfg(test)]
        let until = GTE_PROGRAM_WINDOW
            .take()
            .map_or(until, |span| until.min(Instant::now() + span));
        let application = self.children.last().unwrap();
        let mut launcher_exited = || -> Result<bool> {
            if let Some(client) = &mut terminal_client
                && let Some(status) = client.try_wait()?
            {
                terminal_client = None;
                if !status.success() {
                    return Ok(true);
                }
            }
            application.exited()
        };
        trace.candidate = Some(Rejection::NoCandidate.rule());
        if Instant::now() >= until {
            require(!launcher_exited()?, "launcher_exited")?;
            return Err(Fault::refuse("window_unproved"));
        }
        let spec = binary
            .as_ref()
            .and_then(|binary| binary.launcher.as_ref())
            .and_then(|launcher| launcher.spec);
        // Prove one link of a startup dialog's chain. A None is no window of this program.
        let link = |id: u32| -> Result<Option<Witness>> {
            let Some(binary) = &binary else {
                return Ok(None);
            };
            let Some(owner) = x11::client_pid(&x, id)?
                .filter(|&owner| member(owner, group) && x11::descends_from(owner, (pid, start)))
            else {
                return Ok(None);
            };
            let (birth, executable) = x11::process_identity(owner)?;
            if executable != binary.owner.image.path
                || binary.launcher.is_some()
                    && launch_ancestry(owner, birth, (pid, start), group).is_none()
            {
                return Ok(None);
            }
            binary
                .owner
                .image
                .witness(owner, birth, "unsupported_handoff")?;
            let window = x11::structural(&x, id, (owner, birth, executable))?;
            let class = spec.and_then(|spec| spec.startup_class);
            Ok(class
                .is_none_or(|class| window.class == class)
                .then_some(window))
        };
        // The bounded poll covers readiness: a candidate lost after selection is replaced
        // or reported, never bound.
        let mut waiting: Option<(u32, Instant)> = None;
        let (main, ready) = loop {
            if binary.is_some() {
                require(!launcher_exited()?, "launcher_exited")?;
            }
            let mut found = vec![];
            let mut dialogs = vec![];
            let mut rejected = Rejection::NoCandidate;
            clients(&x, |id| {
                // XRes names the owner, which must be in the app group around its witness.
                let owner = (|| {
                    let Some(window_pid) = x11::client_pid(&x, id)?.filter(|&p| member(p, group))
                    else {
                        if x11::viewable(&x, id)? {
                            rejected = rejected.max(Rejection::OutsideGroup);
                        }
                        return Ok(None);
                    };
                    let w = x11::witness_with(&x, id, window_pid, x11::start(window_pid)?, false)?;
                    if !member(window_pid, group)
                        || binary.is_some() && !x11::descends_from(window_pid, (pid, start))
                    {
                        return Ok(Some(None));
                    }
                    if !x11::primary(&x, id)? {
                        if binary.is_some() && x11::dialog(&x, id)? {
                            dialogs.push(id);
                        }
                        return Ok(Some(None));
                    }
                    if let Some(binary) = &binary {
                        if binary.launcher.is_some()
                            && (w.executable != binary.owner.image.path
                                || spec
                                    .and_then(|spec| spec.window_class)
                                    .is_some_and(|class| w.class.split('\0').next() != Some(class))
                                || launch_ancestry(w.pid, w.start_time, (pid, start), group)
                                    .is_none())
                        {
                            return Ok(Some(None));
                        }
                        require(
                            w.executable == binary.owner.image.path,
                            "unsupported_handoff",
                        )?;
                        binary.owner.image.witness(
                            window_pid,
                            w.start_time,
                            "unsupported_handoff",
                        )?;
                    }
                    Ok(Some(Some(w)))
                })();
                match owner {
                    Ok(owned) => Ok(owned.map(|w| found.extend(w)).is_some()),
                    Err(e) if racing(&e) || e.code == "stale_process" => {
                        rejected = rejected.max(Rejection::of(&e).unwrap_or(rejected));
                        Ok(false)
                    }
                    Err(e) if binary.is_some() && e.code == "invalid_transient" => {
                        rejected = Rejection::InvalidTransient;
                        Ok(true)
                    }
                    Err(e) => Err(e),
                }
            })?;
            // Only without a viewable primary does a startup dialog stand in for it.
            let mut startups = vec![];
            if found.is_empty() {
                for id in dialogs {
                    let path = x11::startup_chain(&x, id, |at| match link(at) {
                        Err(e) if at != id && racing(&e) => Ok(None),
                        proved => proved,
                    });
                    match path {
                        Ok(path) => startups.push(path),
                        Err(e) => {
                            let rule = Rejection::of(&e).ok_or(e)?;
                            rejected = rejected.max(rule);
                        }
                    }
                }
                // The front of each chain is the window that blocks the rest.
                found = startups
                    .iter()
                    .map(|path| &path[0])
                    .filter(|front| {
                        !startups
                            .iter()
                            .any(|path| path[1..].iter().any(|behind| behind.xid == front.xid))
                    })
                    .cloned()
                    .collect();
            }
            let focus = if binary.is_none() || found.len() > 1 {
                let focus = x.get_input_focus()?.reply()?.focus;
                (focus > 1
                    && focus != x11::root(&x)
                    && (binary.is_none()
                        || x11::client_pid(&x, focus)
                            .ok()
                            .flatten()
                            .is_some_and(|owner| member(owner, group))))
                .then(|| x11::top(&x, focus).ok())
                .flatten()
            } else {
                None
            };
            let empty = found.is_empty();
            if empty {
                waiting = None;
            }
            // Without an owned focus, equal primaries of a pinned launch follow XID order and
            // stay selectable. Startup dialogs have no such order, so a tie between them refuses.
            let preferred = if binary.is_some() && startups.is_empty() {
                found
                    .iter()
                    .min_by_key(|w| (Some(w.xid) != focus, w.xid))
                    .map(|w| w.xid)
            } else {
                focus
            };
            let selected = select_main(found, preferred);
            // A lost candidate stays the diagnosis, and a scan without windows adds none.
            if selected.is_err() {
                trace.candidate = Some(AMBIGUOUS_CANDIDATES);
            } else if empty
                && trace.candidate != Some(CANDIDATE_LOST)
                && (rejected != Rejection::NoCandidate
                    || trace.candidate == Some(AMBIGUOUS_CANDIDATES))
            {
                trace.candidate = Some(rejected.rule());
            }
            let selected = selected.map(|selected| {
                let window = selected?;
                let startup = startups
                    .iter()
                    .find(|path| path[0].xid == window.xid)
                    .map(|path| Startup {
                        root: path[path.len() - 1].clone(),
                        class: spec.and_then(|spec| spec.window_class),
                    });
                if startup.is_none() {
                    waiting = None;
                } else if waiting.is_none_or(|(id, _)| id != window.xid) {
                    waiting = Some((window.xid, Instant::now()));
                }
                waiting
                    .is_none_or(|(_, since)| since.elapsed() >= STARTUP_DIALOG_DWELL)
                    .then_some((window, startup))
            });
            match selected {
                Ok(Some((window, startup))) if Instant::now() < until => {
                    #[cfg(test)]
                    PROGRAM_SELECTED.with_borrow_mut(|observer| {
                        if let Some(observer) = observer {
                            observer(&x, window.xid);
                        }
                    });
                    let Some(binary) = &binary else {
                        break (window, None);
                    };
                    let mut ready = || {
                        let mut startup = startup.clone();
                        let (drawable, title) = if let Some(startup) = &mut startup {
                            let root = x11::startup_chain(&x, window.xid, link)?
                                .pop()
                                .filter(|root| root.xid == startup.root.xid)
                                .ok_or_else(|| Fault::refuse("window_unproved"))?;
                            startup.root = root;
                            ready_window(&x, &window, fresh)?
                        } else {
                            ready_program_window(&x, &window, fresh)?
                        };
                        if fresh {
                            let dialog = startup.as_ref().map(|_| drawable.xid);
                            let root = startup.as_ref().map_or(drawable.xid, |s| s.root.xid);
                            proved_program_focus(&x, root, dialog, group)?;
                        }
                        Ok(Opening {
                            drawable,
                            startup,
                            title,
                        })
                    };
                    let seat = OpeningSeat {
                        x: &x,
                        display: &d,
                        group,
                        process: (pid, start),
                    };
                    let opening = enroll(&seat, &mut ready).map_err(lost_candidate);
                    require(!launcher_exited()?, "launcher_exited")?;
                    binary
                        .launch_image()
                        .image
                        .witness(pid, start, "unsupported_handoff")?;
                    match opening {
                        Ok(opening) => {
                            trace.candidate = None;
                            break (opening.drawable, Some(opening.title));
                        }
                        Err(e) if e.code == "window_unproved" => {
                            trace.candidate = Some(CANDIDATE_LOST);
                            waiting = None;
                        }
                        Err(e) if e.code == FOCUS_UNPROVED.1 => {
                            trace.candidate = Some(FOCUS_UNPROVED);
                            return Err(Fault::refuse("window_unproved"));
                        }
                        Err(e) => return Err(e),
                    }
                    if !retry_poll(until) {
                        return Err(Fault::refuse("window_unproved"));
                    }
                }
                last if !retry_poll(until) => {
                    last?;
                    require(!launcher_exited()?, "launcher_exited")?;
                    return Err(Fault::refuse("window_unproved"));
                }
                _ => (),
            }
        };
        // The preset fills the screen from the origin before it is ready.
        let main = if let Some(binary) = editor {
            dependencies["editor"] =
                binary
                    .image
                    .witnessed(main.pid, main.start_time, "editor_unproved")?;
            let mut size = screen.split('x').map(|v| v.parse::<u16>().unwrap_or(0));
            let (width, height) = (size.next().unwrap_or(0), size.next().unwrap_or(0));
            let aux = ConfigureWindowAux::new()
                .x(0)
                .y(0)
                .width(u32::from(width))
                .height(u32::from(height));
            x.configure_window(main.xid, &aux)?.check()?;
            let until = deadline.min(Instant::now() + Duration::from_secs(3));
            loop {
                in_time(until, "geometry_unproved")?;
                let w = x11::witness_with(&x, main.xid, main.pid, main.start_time, false)?;
                in_time(until, "geometry_unproved")?;
                if (w.x, w.y, w.width, w.height) == (0, 0, width, height) {
                    break w;
                }
                retry_poll(until);
            }
        } else {
            main
        };
        let (main, title) = if let (Some(binary), Some(title)) = (&binary, ready) {
            require(member(main.pid, group), "window_unproved")?;
            if let Launch::Argv { argv } = launch {
                binary.check(&argv[0])?;
            }
            if binary.launcher.is_some() {
                let chain = launch_ancestry(main.pid, main.start_time, (pid, start), group)
                    .ok_or_else(|| Fault::refuse("window_unproved"))?;
                let processes: Vec<_> = chain
                    .into_iter()
                    .map(|(pid, start)| json!({"pid":pid,"start_time":start}))
                    .collect();
                let mut proof = json!({"route":"audited_entrypoint","processes":processes});
                if let Some((name, bus_pid, _)) = terminal {
                    let owner = private_bus_owner(
                        &self.bus_socket(),
                        bus_pid,
                        name,
                        (main.pid, main.start_time),
                        deadline,
                    )?;
                    proof["bus_owner"] = json!({"name":name,"unique_name":owner,"pid":main.pid,"start_time":main.start_time});
                }
                info["program_launcher"] = proof;
            }
            info["program_image"] =
                binary
                    .owner
                    .image
                    .witnessed(main.pid, main.start_time, "unsupported_handoff")?;
            (main, title)
        } else {
            focus_program_window(&x, main.xid, fresh)?;
            let title = x11::title(&x, main.xid)?;
            (main, title)
        };
        info["title"] = json!(title);
        info["effective_dependencies"] = dependencies;
        in_time(deadline, "deadline")?;
        Ok((x, main, d, group, info))
    }

    fn program_registry(
        &mut self,
        display: &str,
        auth: &Path,
        address: &str,
        bus: (u32, u64),
        deadline: Instant,
    ) -> Result<(ProgramAccess, Value)> {
        const UNAVAILABLE: &str = "ax_registry_unavailable";
        let unavailable = |_| Fault::refuse(UNAVAILABLE);
        let root = Path::new("/usr/libexec");
        let binary = Executable::open(&root.join("at-spi2-registryd"), root, UNAVAILABLE)
            .map_err(unavailable)?;
        let mut cmd = binary.command();
        private_env(&mut cmd, &self.dir, display, auth)
            .current_dir(&self.dir)
            .env("DBUS_SESSION_BUS_ADDRESS", address)
            .env("AT_SPI_BUS_ADDRESS", address)
            .stderr(Stdio::null())
            .process_group(i32::try_from(bus.0).map_err(|_| Fault::refuse(UNAVAILABLE))?);
        // The bus group's close reaps the registry; it never shares the app's X11 custody.
        in_time(deadline, UNAVAILABLE)?;
        let mut child = cmd.spawn().map_err(|_| Fault::refuse(UNAVAILABLE))?;
        let pid = child.id();
        let startup = (|| {
            let start = x11::start(pid).map_err(unavailable)?;
            let access = ProgramAccess {
                socket: self.bus_socket(),
                bus,
                registry: (pid, start),
                image: binary.image,
            };
            access.wait_ready()?;
            let mut dependency = access.image.witnessed(pid, start, UNAVAILABLE)?;
            dependency["discovery"] = dependency_result(
                publish_accessibility_bus(&access, address, deadline).map(|service| {
                    self.program_bus_service = Some(service);
                    json!({"status":"witnessed","name":"org.a11y.Bus"})
                }),
            );
            Ok((access, dependency))
        })();
        if startup.is_err() {
            // The child stays waitable; the bus group owns it if this cleanup cannot prove exit.
            child.kill().map_err(Fault::cleanup)?;
            let end = deadline.min(Instant::now() + Duration::from_secs(2));
            while child.try_wait().map_err(Fault::cleanup)?.is_none() {
                in_time(deadline, "deadline")?;
                in_time(end, "ax_registry_cleanup_timeout").map_err(Fault::cleanup)?;
                wait_for_exit_wake(&[], end, Duration::from_millis(5));
            }
        }
        startup
    }

    /// Start the private session bus in the foreground; return its verified address.
    fn bus(
        &mut self,
        display: &str,
        auth: &Path,
        qualified: bool,
        deadline: Instant,
    ) -> Result<(String, Value)> {
        let until = deadline.min(Instant::now() + startup_span(4.0));
        in_time(until, "bus_unproved")?;
        let socket = self.allocate_bus_socket()?;
        let address = bus_address(&socket);
        let binary = Executable::system("dbus-daemon", "bus_unavailable")?;
        let mut cmd = binary.command();
        if qualified {
            // No activation: installed service files could spawn helpers outside the app group.
            let config = self.dir.join("session-bus.conf");
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&config)?;
            write!(
                file,
                r#"<busconfig>
<type>session</type>
<listen>{address}</listen>
<auth>EXTERNAL</auth>
<policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
</policy>
</busconfig>"#
            )?;
            cmd.arg("--config-file").arg(config);
        } else {
            cmd.arg("--session").arg(format!("--address={address}"));
        }
        private_env(&mut cmd, &self.dir, display, auth)
            .current_dir(&self.dir)
            .stdout(Stdio::piped())
            .args(["--nofork", "--nopidfile", "--print-address=1"]);
        in_time(until, "bus_unproved")?;
        let (pid, start) = self.launch(&mut cmd)?;
        let group = self.children.last_mut().unwrap();
        let line = child_first_line(&mut group.child, 4096).and_then(|line| {
            line.recv_timeout(until.saturating_duration_since(Instant::now()))
                .ok()
        });
        if let Some(status) = group.exit_code()? {
            return Err(refusal_detail(
                "bus_unproved",
                format!("private bus exited with status {status}"),
            ));
        }
        if Instant::now() >= until {
            return Err(refusal_detail(
                "bus_unproved",
                "private bus readiness timed out",
            ));
        }
        let line = line.as_deref().unwrap_or_default();
        let line = line.trim_end();
        require(
            line.starts_with(&format!("{address},guid=")),
            "bus_unproved",
        )?;
        let dependency = binary.image.witnessed(pid, start, "bus_unproved")?;
        in_time(until, "bus_unproved")?;
        Ok((line.into(), dependency))
    }

    fn last_group(&self) -> Value {
        let g = self.children.last().unwrap();
        json!({"pid":g.child.id(),"start_time":g.since,"pgid":g.pgid.as_raw_pid()})
    }

    /// Drain groups, census and drain escapes, remove staging, then leave the display
    /// (the last member closes the server). The display goes even when other custody
    /// stays, so no private X server outlives a failed close; the failure names what
    /// remains and keeps it for a retry.
    fn close_instance(&mut self) -> Result<Value> {
        let p = self.program.as_mut().unwrap();
        p.exchange.take();
        let result = self.close_owned().and_then(|mut receipt| {
            // Staging stays while an escapee may still use it.
            let drained = self.census_escapes();
            if self.close_phases.escapee_term_grace.is_some() {
                receipt["close_method"] = json!("group_drain");
                receipt["close_phases"] = json!(self.close_phases);
            }
            drained?;
            self.remove_staging()?;
            Ok(receipt)
        });
        let left = self.leave_display();
        let mut receipt = match (result, left) {
            (Ok(receipt), Ok(())) => receipt,
            (Err(error), _) | (_, Err(error)) => return Err(self.residual_fault(error)),
        };
        if let Some(Value::Object(released)) = &self.program.as_ref().unwrap().released {
            for (key, value) in released {
                receipt[key] = value.clone();
            }
        }
        self.finish_cleanup(receipt)
    }

    /// Census host adoptees. TERM, then KILL after a grace, each escapee proved to be
    /// this instance's; an unproved one is only named.
    fn census_escapes(&mut self) -> Result<()> {
        let home = self.dir.clone();
        let p = self.program.as_mut().unwrap();
        let started = Instant::now();
        let deadline = open_cleanup_deadline(started + Duration::from_secs(2));
        let term_until = open_cleanup_grace(started + ESCAPEE_TERM_GRACE).min(deadline);
        let (mut termed, mut killed) = (BTreeMap::new(), BTreeSet::new());
        let result = loop {
            let before = p.escaped.clone();
            let error = match census(&p.baseline, &mut p.escaped) {
                Ok(()) => break Ok(()),
                Err(error) => error,
            };
            // Only a recorded escapee is reaped: a new one earns one more census.
            let fresh = p.escaped.iter().any(|id| !before.contains(id));
            let now = Instant::now();
            let mut handles = vec![];
            for &(pid, birth) in &p.escaped {
                let Some(handle) = Pid::from_raw(pid).and_then(|q| recorded_pidfd(q, birth)) else {
                    continue;
                };
                // Ownership, once proved, survives an exit or a rewritten environment.
                if termed.contains_key(&(pid, birth)) || instance_escapee(pid, &home) {
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        termed.entry((pid, birth))
                    {
                        entry.insert(process_name(pid));
                        let _ = pidfd_send_signal(&handle, Signal::TERM);
                    }
                    if now >= term_until && killed.insert((pid, birth)) {
                        let _ = pidfd_send_signal(&handle, Signal::KILL);
                    }
                } else if !p.audited_launcher {
                    // A terminal's PTY child may exit on hangup after its server.
                    continue;
                }
                handles.push(handle);
            }
            if (handles.is_empty() && !fresh) || now >= deadline {
                break Err(error);
            }
            let interval = Duration::from_millis(25);
            let wake = deadline.min(now + interval);
            let wake = if killed.len() < termed.len() {
                wake.min(term_until.max(now))
            } else {
                wake
            };
            wait_for_exit_wake(&handles, wake, interval);
        };
        if !termed.is_empty() {
            let live = |id: &(i32, u64)| p.escaped.contains(id);
            let survivors: Vec<_> = termed
                .iter()
                .filter(|(id, _)| killed.contains(*id) || live(id))
                .map(|(&(pid, _), name)| TermSurvivor {
                    pid,
                    class: "escapee",
                    name: name.clone(),
                })
                .collect();
            let exited = result.is_ok() && survivors.is_empty();
            self.close_phases.escapee_term_grace = Some(GroupTermGrace {
                timing: ClosePhase::waited(started, exited, "exited"),
                escalated: !exited,
                survivors: (!survivors.is_empty()).then_some(survivors),
            });
        }
        result
    }

    /// Leave the shared display once; the last member closes the server. The release
    /// receipt stays with the instance until its close is proved.
    fn leave_display(&mut self) -> Result<()> {
        let p = self.program.as_mut().unwrap();
        let Some(d) = p.display.clone() else {
            return Ok(());
        };
        // An expired rollback can still release an uncontended display; waiting
        // for a sibling respects the request cutoff.
        let mut c = match d.try_lock() {
            Ok(c) => c,
            Err(TryLockError::WouldBlock) => deadline_display_lock(&d).map_err(Fault::cleanup)?,
            Err(TryLockError::Poisoned(error)) => return Err(Fault::cleanup(error)),
        };
        c.members.remove(&self.dir);
        c.advance();
        let released = if c.members.is_empty() {
            match c.server.rollback() {
                Ok(server) => json!({"outcome":"closed","server":server}),
                Err(e) => {
                    c.members.insert(self.dir.clone(), None);
                    c.advance();
                    return Err(e);
                }
            }
        } else {
            let live = x11::start(c.pid.0).ok() == Some(c.pid.1);
            json!({"outcome":"retained","display_clean":false,
                "members":c.members.keys().collect::<Vec<_>>(),
                "server":{"pid":c.pid.0,"start_time":c.pid.1,"live":live}})
        };
        drop(c);
        p.display = None;
        p.released = Some(released);
        Ok(())
    }

    /// Name what a failed close left: live groups, escapees, the display and staging.
    fn residual_fault(&self, error: Fault) -> Fault {
        let mut residual: Vec<Value> = self
            .children
            .iter()
            .map(|g| json!({"kind":"process_group","pid":g.child.id(),"name":process_name(g.child.id())}))
            .collect();
        let p = self.program.as_ref().unwrap();
        residual.extend(
            p.escaped.iter().map(
                |&(pid, _)| json!({"kind":"escaped_child","pid":pid,"name":process_name(pid)}),
            ),
        );
        if p.display.is_some() {
            residual.push(json!({"kind":"private_display","display":self.display}));
        }
        if !self.staging_removed {
            residual.push(json!({"kind":"staging"}));
        }
        let display = p
            .released
            .as_ref()
            .map_or(json!("held"), |released| released["outcome"].clone());
        Fault {
            code: error.code.clone(),
            detail: json!({"cause":error.to_string(),"residual":residual,"display":display})
                .to_string(),
            rc: error.rc,
        }
    }

    pub(crate) fn open_profile(
        &mut self,
        p: &mut Candidate,
        lease: Option<fs::File>,
        desktop: Option<&Path>,
        cdp: bool,
        observer: &mut Option<ProfilePort>,
        entry: Option<(&str, Option<&str>)>,
    ) -> Result<(X, Witness, Value)> {
        self.open_profile_until(
            p,
            lease,
            desktop,
            cdp,
            observer,
            entry,
            ProfileStartup::current(Kind::Ordinary),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_profile_until(
        &mut self,
        p: &mut Candidate,
        lease: Option<fs::File>,
        desktop: Option<&Path>,
        cdp: bool,
        observer: &mut Option<ProfilePort>,
        entry: Option<(&str, Option<&str>)>,
        startup: ProfileStartup,
    ) -> Result<(X, Witness, Value)> {
        self.profile_launch_attempted = false;
        let ProfileStartup {
            deadline,
            seed_home,
        } = startup;
        in_time(deadline, "deadline")?;
        let mut copy = None;
        self.profile_lease = Some(if let Some(lease) = lease {
            lease
        } else {
            // The staging directory is the user-data root.
            self.profile_cloned = true;
            self.check_staging()?;
            let (clone, report) = p.copy_to(&self.dir, &self.directory, deadline)?;
            self.check_staging()?;
            let lease = clone.lease_until(deadline)?;
            *p = clone;
            copy = Some(report);
            lease
        });
        self.profile = Some(p.clone());
        let mut dependencies = launch_dependencies();
        let (x, auth, window_events) = if let Some(auth) = desktop {
            (
                x11::connect(self.display, &x11::cookie(auth, self.display)?, None)?,
                auth.to_owned(),
                None,
            )
        } else {
            // A fixture entry opens at the legacy browser geometry.
            let screen = match entry {
                Some((_, screen)) => screen.unwrap_or("1280x900x24"),
                None => "1024x768x24",
            };
            let (x, auth, pid, start, cookie) = self.private_display(screen, deadline)?;
            dependencies["xvfb"] = self.display_dependency(pid, start)?;
            let events = self
                .owned_browser
                .then(|| {
                    x11::connect(self.display, &cookie, Some(pid))
                        .and_then(BrowserWindowEvents::arm)
                        .ok()
                })
                .flatten();
            (x, auth, events)
        };
        let display = format!(":{}", self.display);
        let mut cmd = p.command()?;
        if let Some((url, screen)) = entry {
            let dimensions = screen.unwrap_or("1280x900x24").rsplit_once('x').unwrap().0;
            cmd.arg("--window-position=0,0")
                .arg(format!("--window-size={}", dimensions.replace('x', ",")))
                .arg(url);
        }
        if self.profile_cloned {
            private_env(&mut cmd, &self.dir, &display, &auth).current_dir(&self.dir);
            if let Some(home) = seed_home {
                // Chrome builds a cache when no verified source exists.
                let _ = seed_fontconfig_cache(&home, &self.directory, deadline);
            }
            if !p.is_fresh() {
                // Fresh launches get this with the rest of their background policy.
                cmd.arg(BACKGROUND_TIMERS);
            }
            if self.owned_browser {
                cmd.args([
                    "--ozone-platform=x11",
                    "--hide-crash-restore-bubble",
                    "--disable-features=Translate",
                ]);
                let routed = match self.secrets.upstream.take() {
                    Some(upstream) => {
                        match self.secrets_route(&upstream, &display, &auth, deadline)? {
                            Route::Granted => true,
                            Route::Failed(reason) => {
                                self.secrets.reason = Some(reason);
                                false
                            }
                        }
                    }
                    None => false,
                };
                // Without the route Chrome keeps the basic store.
                if routed {
                    self.secrets.store = Some("gnome-libsecret");
                    cmd.env("DBUS_SESSION_BUS_ADDRESS", bus_address(&self.bus_socket()))
                        .arg("--password-store=gnome-libsecret");
                } else {
                    self.secrets.store = Some("basic");
                    cmd.env("DBUS_SESSION_BUS_ADDRESS", "disabled:")
                        .arg("--password-store=basic");
                }
            }
            let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
            let (tmp, directory) =
                chrome_temporary_directory(&self.temp_root, runtime.as_deref(), Path::new("/tmp"))
                    .inspect_err(|error| self.retain_external_tmp_failure(error))?;
            cmd.env("TMPDIR", &tmp);
            self.profile_tmp = Some((tmp, directory));
            // Otherwise Chrome's crash service uses the default data directory.
            cmd.env("BREAKPAD_DUMP_LOCATION", self.dir.join("Crash Reports"))
                .arg("--disable-breakpad");
        } else {
            cmd.env("DISPLAY", &display)
                .env("XAUTHORITY", &auth)
                .env("GDK_BACKEND", "x11")
                .env("PATH", "/usr/bin:/bin")
                .env_remove("WAYLAND_DISPLAY")
                .stdin(Stdio::null())
                .stdout(Stdio::null());
        }
        if cdp {
            *observer = Some(ProfilePort::pipe(&mut cmd)?);
        }
        let until = deadline.min(Instant::now() + BROWSER_WINDOW_TIMEOUT);
        let w = self.launch_profile(p, &x, cmd, until, window_events)?;
        dependencies["chrome"] = p.witnessed_dependency(&w)?;
        in_time(deadline, "browser_window_timeout")?;
        let mut info =
            json!({"display":display,"xauthority":auth,"effective_dependencies":dependencies});
        if let Some((tmp, _)) = &self.profile_tmp {
            info["chrome_tmpdir"] = json!(tmp.to_string_lossy());
        }
        if let Some(copy) = copy {
            info["clone"] = copy;
        }
        Ok((x, w, info))
    }

    /// Launch Chrome on a fresh private root in this staging tree, leased through teardown.
    pub(crate) fn open_fixture(
        &mut self,
        url: &str,
        observer: &mut Option<ProfilePort>,
    ) -> Result<(X, Witness, Candidate, Value)> {
        let startup = ProfileStartup::current(Kind::Ordinary);
        let mut p = self.fresh_browser_profile()?;
        let lease = p.lease()?;
        let (x, w, info) = self.open_profile_until(
            &mut p,
            Some(lease),
            None,
            true,
            observer,
            Some((url, None)),
            startup,
        )?;
        Ok((x, w, p, info))
    }

    fn fresh_browser_profile(&mut self) -> Result<Candidate> {
        self.profile_cloned = true;
        self.check_staging()?;
        let path = self.dir.join("chrome");
        let root = create_private_directory(&path)?;
        let default = profile::create_directory(&root, c"Default")?;
        self.fixture_root = Some((path.clone(), root));
        let preferences = fd::openat(
            &default,
            "Preferences",
            fd::OFlags::WRONLY
                | fd::OFlags::CREATE
                | fd::OFlags::EXCL
                | fd::OFlags::NOFOLLOW
                | fd::OFlags::CLOEXEC,
            fd::Mode::RUSR | fd::Mode::WUSR,
        )?;
        fs::File::from(preferences).write_all(b"{}")?;
        self.check_root()?;
        profile::fixture(&path)
    }

    /// `secrets_bus` is the keyring bus for a clone of a real profile; `secrets_access` is the
    /// caller's opt-out. Fresh and `seeded` (handle-seeded, not the account's) profiles never
    /// get the route.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_owned_browser(
        &mut self,
        source: Option<Candidate>,
        url: &str,
        screen: &str,
        identity: &FileIdentity,
        observer: &mut Option<ProfilePort>,
        secrets_access: bool,
        secrets_bus: Option<String>,
        seeded: bool,
    ) -> Result<(X, Witness, Candidate, Value, Option<Value>)> {
        self.open_owned_browser_until(
            source,
            url,
            screen,
            identity,
            observer,
            secrets_access,
            secrets_bus,
            seeded,
            ProfileStartup::current(Kind::OwnedOpen),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_owned_browser_until(
        &mut self,
        source: Option<Candidate>,
        url: &str,
        screen: &str,
        identity: &FileIdentity,
        observer: &mut Option<ProfilePort>,
        secrets_access: bool,
        secrets_bus: Option<String>,
        seeded: bool,
        startup: ProfileStartup,
    ) -> Result<(X, Witness, Candidate, Value, Option<Value>)> {
        in_time(startup.deadline, "deadline")?;
        self.owned_browser = true;
        let account = source.is_some() && !seeded;
        let secrets_bus = secrets_bus.filter(|_| account && secrets_access);
        self.secrets = Secrets {
            reason: if !account {
                Some("disabled_by_policy")
            } else if !secrets_access {
                Some("opt_out")
            } else if secrets_bus.is_none() {
                Some("bus_unavailable")
            } else {
                None
            },
            upstream: secrets_bus,
            ..Secrets::default()
        };
        let prepare_fault = |error| browser_open_stage(error, "profile_prepare", None);
        let (mut p, clone) = if let Some(source) = source {
            self.profile_cloned = true;
            self.check_staging()?;
            let (mut clone, receipt, source) = source
                .copy_owned_to(&self.dir, &self.directory, startup.deadline)
                .map_err(|e| browser_open_stage(e, "profile_clone", None))?;
            self.source_access = Some(SourceAccess::new(source));
            self.check_staging()?;
            clone.prepare().map_err(prepare_fault)?;
            (clone, Some(receipt))
        } else {
            (self.fresh_browser_profile().map_err(prepare_fault)?, None)
        };
        p.check_browser_image(identity)?;
        let lease = p.lease_until(startup.deadline)?;
        let (x, w, info) =
            self.launch_owned_browser(&mut p, lease, observer, (url, screen), startup)?;
        Ok((x, w, p, info, clone))
    }

    /// Open Chrome on a leased persistent profile. The profile stays outside the staging tree,
    /// so teardown removes everything but the profile. It never gets the account's keyring.
    pub(crate) fn open_persistent_browser(
        &mut self,
        profile: Persistent,
        url: &str,
        screen: &str,
        identity: &FileIdentity,
        observer: &mut Option<ProfilePort>,
    ) -> Result<(X, Witness, Candidate, Value)> {
        let startup = ProfileStartup::current(Kind::OwnedOpen);
        in_time(startup.deadline, "deadline")?;
        self.owned_browser = true;
        self.secrets.reason = Some("disabled_by_policy");
        self.profile_cloned = true;
        self.persistent = true;
        let Persistent {
            candidate: mut p,
            root,
            ..
        } = profile;
        let lease = root.try_clone().map_err(startup_io)?;
        self.check_staging()
            .and_then(|()| check_private_directory(&p.root, &root))
            .and_then(|()| profile::track_staging(&self.dir))
            .map_err(|e| browser_open_stage(e, "profile_prepare", None))?;
        self.fixture_root = Some((p.root.clone(), root));
        p.check_browser_image(identity)?;
        let (x, w, info) =
            self.launch_owned_browser(&mut p, lease, observer, (url, screen), startup)?;
        Ok((x, w, p, info))
    }

    fn launch_owned_browser(
        &mut self,
        p: &mut Candidate,
        lease: fs::File,
        observer: &mut Option<ProfilePort>,
        (url, screen): (&str, &str),
        startup: ProfileStartup,
    ) -> Result<(X, Witness, Value)> {
        self.open_profile_until(
            p,
            Some(lease),
            None,
            true,
            observer,
            Some((url, Some(screen))),
            startup,
        )
        .map_err(|e| {
            if self.profile_launch_attempted {
                with_launch_stderr(e, "browser_launch", self.profile_group())
            } else {
                browser_open_stage(e, "browser_launch", None)
            }
        })
    }

    /// After owned_ready checked the exact browser switches on the CDP pipe.
    pub(crate) fn confirm_clone_argv(&mut self) {
        if let Some(access) = &mut self.source_access {
            access.clone_argv = Some(true);
        }
    }

    pub(crate) fn sample_source_access(&mut self) -> Option<Value> {
        let access = self.source_access.as_ref()?;
        let mut complete = false;
        let mut peak = 0;
        if let Some((group, owner)) = self.profile_group().zip(self.owner) {
            // Repeat a racing sample; hits from incomplete attempts count.
            for _ in 0..3 {
                let Ok(processes) = browser_processes(&self.dir, group, owner) else {
                    continue;
                };
                let mut hits = 0;
                let mut covered = true;
                for &(pid, birth) in &processes {
                    let (count, scanned) = source_fds(&access.source, pid, birth);
                    hits += count;
                    covered &= scanned;
                }
                peak = peak.max(hits);
                if covered
                    && browser_processes(&self.dir, group, owner)
                        .is_ok_and(|after| after == processes)
                {
                    complete = true;
                    break;
                }
            }
        }
        let access = self.source_access.as_mut().unwrap();
        access.samples += 1;
        access.peak = Some(access.peak.unwrap_or_default().max(peak));
        access.complete &= complete;
        Some(access.receipt())
    }

    /// Ask the bus behind the route which names exist; keep its owner answer.
    fn names_behind(&mut self, until: Instant) -> Result<(Option<String>, bool)> {
        let answer = names_behind(&self.bus_socket(), until);
        let scoped = match &answer {
            Ok((owner, true)) => Some(owner.as_ref()),
            _ => None,
        };
        self.secrets.owner = scoped.map(|owner| owner.is_some());
        self.secrets.proved = answer.as_ref().ok().map(|(_, proved)| *proved);
        if let Ok(mut calls) = self.secrets.calls.lock() {
            calls.owner = scoped.flatten().cloned();
        }
        answer
    }

    /// Start and scope-check the keyring route before the browser sees it; an unavailable
    /// route leaves the basic store. No browser or keyring message is read.
    fn secrets_route(
        &mut self,
        upstream: &str,
        display: &str,
        auth: &Path,
        deadline: Instant,
    ) -> Result<Route> {
        let until = deadline.min(Instant::now() + startup_span(4.0));
        if !session_bus(upstream) {
            return Ok(Route::Failed("bus_unavailable"));
        }
        if Instant::now() >= until {
            return Ok(Route::Failed("bus_unreachable"));
        }
        let binary = Executable::system("xdg-dbus-proxy", "secrets_proxy_unavailable");
        #[cfg(test)]
        let binary = binary.or_else(|error| SECRETS_PROXY_FIXTURE.take().ok_or(error));
        let Ok(binary) = binary else {
            return Ok(Route::Failed("proxy_unavailable"));
        };
        let socket = match self.allocate_bus_socket() {
            Ok(socket) => socket,
            Err(error) if error.code == STAGING_CLEANUP_UNPROVED => return Err(error),
            Err(_) => return Ok(Route::Failed("socket_path_unavailable")),
        };
        if present(&socket)? {
            return Ok(Route::Failed("socket_path_unavailable"));
        }
        let mut cmd = binary.command();
        cmd.arg(upstream).arg(&socket).args([
            "--filter",
            "--log",
            "--talk=org.freedesktop.secrets",
        ]);
        private_env(&mut cmd, &self.dir, display, auth)
            .current_dir(&self.dir)
            .stdout(Stdio::piped());
        if Instant::now() >= until {
            return Ok(Route::Failed("bus_unreachable"));
        }
        let index = self.children.len();
        let spawned = self.spawn(&mut cmd, Stdio::piped(), None);
        let Some(group) = self.children.get_mut(index) else {
            return Ok(Route::Failed("proxy_unavailable"));
        };
        self.secrets.proxy = Some(SecretsProxy {
            pid: group.child.id(),
            start: group.since,
            socket,
            socket_pending: true,
        });
        let (pid, start) = match spawned {
            Ok(identity) => identity,
            Err(_) => {
                self.retire_failed_proxy(index, deadline)?;
                return Ok(Route::Failed("proxy_unavailable"));
            }
        };
        let (out, err) = (group.child.stdout.take(), group.child.stderr.take());
        let pipes: [Option<Box<dyn Read + Send>>; 2] =
            [out.map(|p| Box::new(p) as _), err.map(|p| Box::new(p) as _)];
        for pipe in pipes.into_iter().flatten() {
            let calls = Arc::clone(&self.secrets.calls);
            thread::spawn(move || tally(pipe, calls));
        }
        // The socket exists before the proxy listens: ask until the bus answers.
        let mut answer = Err("bus_unreachable");
        while Instant::now() < until {
            if self.children.last().unwrap().exited()? {
                answer = Err("proxy_failed");
                break;
            }
            match self.names_behind(until) {
                // An on-demand service may have an owner by now.
                Ok((_, true)) if Instant::now() < until => {
                    answer = Ok(());
                    break;
                }
                Ok((_, true)) => break,
                Ok(_) => {
                    answer = Err("scope_unproved");
                    break;
                }
                Err(_) => {
                    retry_poll(until);
                }
            }
        }
        self.secrets.image = Some(binary.image.clone());
        let reason = answer
            .err()
            .or_else(|| {
                binary
                    .image
                    .witnessed(pid, start, "secrets_proxy_unproved")
                    .err()
                    .map(|_| "proxy_failed")
            })
            .or_else(|| (Instant::now() >= until).then_some("bus_unreachable"));
        match reason {
            None => {
                self.remember(self.bus_socket())?;
                self.secrets.proxy.as_mut().unwrap().socket_pending = false;
                self.secrets.granted = true;
                Ok(Route::Granted)
            }
            Some(reason) => {
                self.retire_failed_proxy(index, deadline)?;
                self.secrets.owner = None;
                self.secrets.proved = None;
                if let Ok(mut calls) = self.secrets.calls.lock() {
                    calls.owner = None;
                }
                Ok(Route::Failed(reason))
            }
        }
    }

    fn retire_failed_proxy(&mut self, index: usize, deadline: Instant) -> Result<()> {
        // At the cutoff, rollback owns the group and pending socket.
        in_time(deadline, "deadline")?;
        if let Err(error) = self.reap_group(index) {
            in_time(deadline, "deadline")?;
            return Err(error);
        }
        self.remove_pending_proxy_socket()
    }

    fn remove_pending_proxy_socket(&mut self) -> Result<()> {
        let Some(proxy) = self
            .secrets
            .proxy
            .as_mut()
            .filter(|proxy| proxy.socket_pending)
        else {
            return Ok(());
        };
        let (path, directory) = self
            .socket_dir
            .as_ref()
            .map_or((self.dir.as_path(), &self.directory), |(path, dir)| {
                (path.as_path(), dir)
            });
        check_private_directory(path, directory).map_err(Fault::cleanup)?;
        match fd::statat(directory, SECRETS_SOCKET, fd::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(entry) => {
                require(
                    fd::FileType::from_raw_mode(entry.st_mode) == fd::FileType::Socket,
                    "proxy_socket_replaced",
                )
                .map_err(Fault::cleanup)?;
                fd::unlinkat(directory, SECRETS_SOCKET, fd::AtFlags::empty())
                    .map_err(Fault::cleanup)?;
            }
            Err(Errno::NOENT) => (),
            Err(error) => return Err(Fault::cleanup(error)),
        }
        proxy.socket_pending = false;
        Ok(())
    }

    /// Release the group and record its receipt only after proving disappearance.
    fn reap_group(&mut self, index: usize) -> Result<()> {
        let group = &mut self.children[index];
        let app = self.program.as_ref().and_then(|p| p.app);
        let is_profile = self.profile_child == Some(group.pgid);
        if is_profile || app == Some(group.pgid) {
            group.close_with_term_grace(
                Some(&mut self.close_phases),
                is_profile && self.owned_browser && self.notified,
            )?;
        } else {
            group.close()?;
        }
        let group = self.children.remove(index);
        if let Ok(mut launched) = LAUNCHED.lock() {
            launched.remove(&group.pgid.as_raw_pid());
        }
        self.reaped
            .push(json!({"pid":group.child.id(),"start_time":group.since}));
        Ok(())
    }

    /// The route once the browser is open: grant, store, and whether the keyring is
    /// unreachable rather than refused by the site.
    pub(crate) fn secrets_receipt(&mut self) -> Value {
        // Only a standing route is asked again; a failed one's socket is gone.
        if self.secrets.granted {
            let until = child_deadline(4.0, startup_span(4.0));
            let _ = self.names_behind(until);
        }
        let secrets = &self.secrets;
        let granted = secrets.granted;
        let calls = secrets
            .calls
            .lock()
            .map(|calls| (calls.keyring, calls.refused))
            .unwrap_or_default();
        let (keyring_reachability, diagnosis) = match (granted, secrets.owner) {
            (true, Some(true)) => ("reachable", "keyring_reachable"),
            (true, Some(false)) => ("unreachable", "keyring_unreachable"),
            (true, None) => ("unknown", "unknown"),
            (false, _) if matches!(secrets.reason, Some("disabled_by_policy" | "opt_out")) => {
                ("not_requested", "secrets_disabled")
            }
            (false, _) => ("unreachable", "keyring_unreachable"),
        };
        let mut receipt = json!({
            "secrets_grant": if granted { "scoped_proxy" } else { "none" },
            "session_bus": if granted { "scoped_proxy" } else { "disabled_by_policy" },
            "scope": if granted && secrets.proved == Some(true) { SECRETS } else { "none" },
            "route": granted.then_some("xdg-dbus-proxy"),
            "proxy_identity": granted.then(|| json!({
                "pid": secrets.proxy.as_ref().map(|proxy| proxy.pid),
                "start_time": secrets.proxy.as_ref().and_then(|proxy| proxy.start),
                "image": secrets.image,
            })),
            "reason": secrets.reason,
            "password_store_requested": secrets.store,
            "service_owner": secrets.owner,
            "scope_proved": secrets.proved.filter(|_| granted),
            "browser_calls": granted.then(|| json!({"keyring": calls.0, "refused": calls.1})),
            "keyring_reachability": keyring_reachability,
            "diagnosis": diagnosis,
            "site_decision": "unknown",
        });
        if granted && self.socket_dir.is_some() {
            receipt["socket_path"] = json!(self.bus_socket());
        }
        receipt
    }

    /// Whether the proxy is gone and its socket left the staging tree.
    fn secrets_removal(&self) -> Value {
        let Some(proxy) = &self.secrets.proxy else {
            return json!({"proxy":null,"proxy_lifecycle":"not_created","socket_absent":null,
                          "removal_proved":true});
        };
        let reaped = self
            .reaped
            .iter()
            .any(|row| row["pid"] == proxy.pid && row["start_time"] == json!(proxy.start));
        let absent = present(&proxy.socket).ok().map(|exists| !exists);
        json!({
            "proxy": {"pid": proxy.pid, "start_time": proxy.start},
            "proxy_lifecycle": if !reaped {
                "unproved"
            } else if self.secrets.granted {
                "reaped"
            } else {
                "retired_at_open"
            },
            "socket_absent": absent,
            "removal_proved": reaped && absent == Some(true),
        })
    }

    fn launch_profile(
        &mut self,
        p: &mut Candidate,
        x: &X,
        mut cmd: Command,
        until: Instant,
        window_events: Option<BrowserWindowEvents>,
    ) -> Result<Witness> {
        in_time(until, "browser_window_timeout")?;
        let next = self.children.len();
        self.profile_launch_attempted = true;
        let launched = self.launch_application(&mut cmd);
        self.profile_child = self.children.get(next).map(|group| group.pgid);
        launched?;
        drop(cmd);
        let group = self.children.last().unwrap();
        let wake = window_events.and_then(|events| events.watch(group.pgid, until).ok());
        let mut saw_window = false;
        loop {
            require(!group.exited()?, "launcher_exited")?;
            if Instant::now() >= until {
                return Err(Fault::refuse(if saw_window {
                    "window_profile_unproved"
                } else {
                    "browser_window_timeout"
                }));
            }
            if let Some(holder) = p.native_owner()? {
                let pid = holder.pid;
                let owner = owned_profile_process(pid, group.pgid)?;
                let birth = x11::start(pid)?;
                let mut found = None;
                if self.profile_cloned && self.profile_markers.is_none() {
                    self.profile_markers = Some(self.witness_markers(holder)?);
                }
                self.owner = Some((owner, birth));
                let clients = profile_clients(x, pid, birth)?;
                saw_window |= !clients.is_empty();
                for w in clients {
                    match p.startup_seal(x, &w) {
                        Ok(seal) => {
                            require(found.replace((w, seal)).is_none(), "ambiguous_window")?
                        }
                        Err(e)
                            if matches!(
                                e.code.as_str(),
                                "application_mismatch"
                                    | "profile_uninitialized"
                                    | "window_profile_unproved"
                                    | "stale_target"
                            ) => {}
                        Err(e) => return Err(e),
                    }
                }
                if let Some((w, seal)) = found {
                    require(!group.exited()?, "launcher_exited")?;
                    in_time(until, "window_profile_unproved")?;
                    if self.profile_cloned {
                        self.profile_markers = Some(self.witness_markers(holder)?);
                    }
                    in_time(until, "window_profile_unproved")?;
                    p.seal(seal);
                    self.profile = Some(p.clone());
                    return Ok(w);
                }
            }
            if let Some(wake) = &wake {
                wake.wait(until);
            } else {
                retry_poll(until);
            }
        }
    }

    fn witness_markers(&self, holder: profile::NativeOwner) -> Result<profile::NativeMarkers> {
        if self.persistent {
            profile::NativeMarkers::witnessed_persistent(self.singleton_root(), holder)
        } else {
            profile::NativeMarkers::witnessed(self.singleton_root(), holder)
        }
    }

    fn profile_group(&self) -> Option<&Group> {
        self.children
            .iter()
            .find(|g| !g.reaped && Some(g.pgid) == self.profile_child)
    }

    fn notify(&self, x: &X, w: &Witness, p: &Candidate) -> Result<bool> {
        let pid = Pid::from_raw(i32::try_from(w.pid).map_err(Fault::runtime)?)
            .ok_or_else(|| Fault::refuse("invalid_child_group"))?;
        let Some(group) = self
            .profile_group()
            .filter(|g| in_profile_group(pid, g.pgid))
        else {
            return Ok(false);
        };
        // A browser that already left (as when its session bus goes) has nothing to
        // notify; its group drains as not notified.
        if group.exited()? {
            return Ok(false);
        }
        delete_window(x, w, |now| p.witness(x, now, false))
    }

    /// Ask a live Program's main window to close and give its app group a bounded exit.
    /// A refusal, an unsupported protocol or a late exit leaves the group to drain.
    fn notify_program(&mut self, x: &X, w: &Witness) {
        self.notified = false;
        let app = self.program.as_ref().and_then(|p| p.app);
        let Some(group) = self
            .children
            .iter()
            .find(|g| !g.reaped && Some(g.pgid) == app)
        else {
            return;
        };
        let owner = i32::try_from(w.pid).ok().and_then(Pid::from_raw);
        if !owner.is_some_and(|pid| in_profile_group(pid, group.pgid))
            || group.exited().unwrap_or(true)
        {
            return;
        }
        let handle = pidfd_open(group.pgid, PidfdFlags::empty()).ok();
        if !matches!(
            with_open_cleanup_grace(|| delete_window(x, w, |_| Ok(()))),
            Ok(true)
        ) {
            return;
        }
        let started = Instant::now();
        let until = open_cleanup_grace(started + PROGRAM_NOTIFY_GRACE);
        let exited = group
            .wait_exit(handle.as_ref(), until, Duration::from_millis(10))
            .unwrap_or(false);
        self.notified = exited;
        self.close_phases.program_exit_after_notify =
            Some(ClosePhase::waited(started, exited, "exited"));
    }

    pub(crate) fn finish_with(
        &mut self,
        x: &X,
        w: &Witness,
        after_notify: impl FnOnce(),
    ) -> Result<Value> {
        if self.profile.is_none() && self.program.is_some() {
            self.notify_program(x, w);
        }
        self.finish_with_notification(|owned, profile| owned.notify(x, w, profile), after_notify)
    }

    fn finish_with_notification(
        &mut self,
        notify: impl FnOnce(&Self, &Candidate) -> Result<bool>,
        after_notify: impl FnOnce(),
    ) -> Result<Value> {
        self.sample_source_access();
        let Some(profile) = &self.profile else {
            after_notify();
            return if self.program.is_some() {
                self.close_instance()
            } else {
                self.close()
            };
        };
        // The closing pipe asks a persistent browser to end with all its windows.
        let notification = if self.persistent {
            Ok(false)
        } else if !self.profile_cloned || self.check_profile_roots().is_ok() {
            let started = Instant::now();
            let notification = with_open_cleanup_grace(|| notify(self, profile));
            if self.owned_browser
                && let Ok(sent) = notification
            {
                self.close_phases.window_notify = Some(ClosePhase::finished(
                    started,
                    if sent { "sent" } else { "not_sent" },
                ));
            }
            notification
        } else {
            Ok(false)
        };
        let release_started = Instant::now();
        after_notify();
        if self.owned_browser {
            self.close_phases.cdp_release = Some(ClosePhase::finished(release_started, "released"));
        }
        self.notified = false;
        if matches!(notification, Ok(true)) {
            let phase = wait_idle(profile, Duration::from_secs(3));
            self.notified = phase.outcome == "idle";
            self.close_phases.profile_idle_after_notify = Some(phase);
        }
        match (notification, self.rollback()) {
            (Err(first), Err(residual)) => Err(Fault::cleanup(format!("{first}; {residual}"))),
            (Err(e), _) | (_, Err(e)) => Err(e),
            (_, Ok(receipt)) => Ok(receipt),
        }
    }
    pub fn rollback(&mut self) -> Result<Value> {
        #[cfg(test)]
        AUDISS39_ROLLBACK_CUTOFF.set(open_cleanup_end());
        if self.program.is_some() {
            return self.close_instance();
        }
        self.teardown()
    }
    fn teardown(&mut self) -> Result<Value> {
        let receipt = self.close_owned()?;
        self.remove_staging()?;
        self.finish_cleanup(receipt)
    }
    /// Unlink the pinned staging tree once nothing it holds is outstanding.
    fn remove_staging(&mut self) -> Result<()> {
        if !self.profile_cloned
            && self.children.is_empty()
            && self.resources.is_empty()
            && !self.bound_display
            && !self.staging_removed
        {
            remove_private_directory(&self.dir, &self.directory)?;
            self.staging_removed = true;
        }
        Ok(())
    }
    pub fn close(&mut self) -> Result<Value> {
        let receipt = self.close_owned()?;
        self.finish_cleanup(receipt)
    }

    fn finish_cleanup(&self, receipt: Value) -> Result<Value> {
        // The saved fault keeps custody after all other proved cleanup.
        if let Some(error) = &self.external_tmp_cleanup_error {
            return Err(Fault::cleanup(error));
        }
        Ok(receipt)
    }

    /// Chrome ends by itself once its CDP pipe closes, and writes its state first. TERM ends it
    /// at once and can lose the last cookies, so a persistent profile gets this wait before it.
    fn await_persistent_exit(&mut self) {
        let Some((profile, group)) =
            self.profile.as_ref().zip(self.profile_group()).filter(|_| {
                self.persistent && self.close_phases.profile_idle_after_notify.is_none()
            })
        else {
            return;
        };
        let started = Instant::now();
        let until = open_cleanup_grace(started + PERSISTENT_EXIT_GRACE);
        // The network helper that holds the cookies can outlive the browser, so wait for both.
        while !group.live_members().is_ok_and(|live| live.is_empty()) && Instant::now() < until {
            thread::sleep(Duration::from_millis(20));
        }
        let idle = profile.native_idle().is_ok();
        self.notified = idle;
        self.close_phases.profile_idle_after_notify =
            Some(ClosePhase::waited(started, idle, "idle"));
    }

    fn prove_clone_idle(&self) -> Result<()> {
        if self.persistent {
            return self
                .fixture_root
                .as_ref()
                .map_or(Ok(()), |(_, root)| Persistent::retire(root));
        }
        let profile = self.profile.as_ref();
        if let Some(profile) = profile {
            let root = self
                .fixture_root
                .as_ref()
                .map_or(&self.dir, |(path, _)| path);
            require(&profile.root == root, "staging_replaced")?;
        }
        // Only a symlink is Chrome's native lock; other entries drain with the tree.
        match fd::statat(
            self.singleton_root(),
            "SingletonLock",
            fd::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(entry) if fd::FileType::from_raw_mode(entry.st_mode) == fd::FileType::Symlink => (),
            Ok(_) | Err(Errno::NOENT) => return Ok(()),
            Err(error) => return Err(Fault::cleanup(error)),
        }
        let profile = profile.ok_or_else(|| Fault::cleanup("clone profile unproved"))?;
        if let Some(owner) = profile.native_owner()? {
            let pid = Pid::from_raw(i32::try_from(owner.pid).map_err(Fault::cleanup)?)
                .ok_or_else(|| Fault::cleanup("clone owner unproved"))?;
            require(test_kill_process(pid) == Err(Errno::SRCH), "profile_busy")?;
        }
        Ok(())
    }

    fn close_owned(&mut self) -> Result<Value> {
        let mut first = None;
        self.await_persistent_exit();
        if let Some((pid, birth)) = self.owner.take()
            && pid.as_raw_pid() > 1
            && let Some(group) = self.profile_group()
            && !self.notified
            && let Ok(handle) = pidfd_open(pid, PidfdFlags::empty())
            && in_profile_group(pid, group.pgid)
            && x11::start(pid.as_raw_pid() as u32).ok() == Some(birth)
        {
            match pidfd_send_signal(handle, Signal::TERM) {
                Ok(()) => {
                    if let Some(profile) = &self.profile
                        && (!self.profile_cloned || self.check_profile_roots().is_ok())
                    {
                        self.close_phases.profile_idle_after_owner_term =
                            Some(wait_idle(profile, Duration::from_secs(2)));
                    }
                }
                Err(Errno::SRCH) => (),
                Err(e) => first = Some(Fault::cleanup(e)),
            }
        }
        for i in (0..self.children.len()).rev() {
            cleanup_proved(self.reap_group(i), &mut first);
        }
        if !self.children.is_empty() {
            return Err(first.unwrap());
        }
        self.program_bus_service.take();
        let cleanup_started = Instant::now();
        let proxy_socket_gone = cleanup_proved(self.remove_pending_proxy_socket(), &mut first);
        let helpers_gone = !self.profile_cloned
            || self.staging_removed
            || cleanup_proved(reap_profile_crashpad(&self.dir), &mut first);
        let staging_proved = !self.profile_cloned
            || self.staging_removed
            || cleanup_proved(self.check_root(), &mut first);
        self.resources.retain(|(path, entry)| {
            let (dir, name) = match path.strip_prefix(&self.dir) {
                Ok(name) if self.profile_cloned => {
                    if !staging_proved {
                        return true;
                    }
                    (self.directory.as_fd(), name)
                }
                _ => (fd::CWD, path.as_path()),
            };
            let result = (|| {
                let pinned = fd::fstat(entry).map_err(Fault::cleanup)?;
                match fd::statat(dir, name, fd::AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(m) if (m.st_dev, m.st_ino) == (pinned.st_dev, pinned.st_ino) => {
                        fd::unlinkat(dir, name, fd::AtFlags::empty()).map_err(Fault::cleanup)
                    }
                    Ok(_) => Err(Fault::cleanup("owned path replaced")),
                    Err(Errno::NOENT) => Ok(()),
                    Err(e) => Err(Fault::cleanup(e)),
                }
            })();
            if let Err(e) = result {
                first.get_or_insert(e);
                true
            } else {
                false
            }
        });
        if self.bound_display {
            let lock = display_lock_path(self.display);
            match present(&x11::xsocket(self.display))
                .and_then(|socket| present(&lock).map(|lock| socket || lock))
            {
                Ok(false) => self.bound_display = false,
                Ok(true) => {
                    first.get_or_insert_with(|| Fault::cleanup("residual display socket or lock"));
                }
                Err(e) => {
                    first.get_or_insert_with(|| Fault::cleanup(e));
                }
            }
        }
        if !self.profile_cloned {
            if self.profile_child.is_none() {
                self.profile_lease.take();
            } else if !self.owned_browser
                && let Some(p) = &self.profile
            {
                // A retained or foreign marker blocks a new lease on its own.
                let native = p.native_idle();
                if native.is_ok() || native.as_ref().is_err_and(|e| e.code == "profile_busy") {
                    self.profile_lease.take();
                }
                if cleanup_proved(native, &mut first) {
                    self.profile_child = None;
                }
            }
        }
        if self.profile_cloned && helpers_gone {
            if staging_proved
                && proxy_socket_gone
                && !self.staging_removed
                && self
                    .resources
                    .iter()
                    .all(|(path, _)| !path.starts_with(&self.dir))
                && cleanup_proved(self.prove_clone_idle(), &mut first)
            {
                // Retire witnessed legacy markers in order; the tree drain covers later ones.
                if !self.owned_browser
                    && let Some(markers) = &self.profile_markers
                {
                    let _ = markers.release(self.singleton_root());
                }
                if cleanup_proved(
                    remove_private_directory(&self.dir, &self.directory),
                    &mut first,
                ) {
                    self.staging_removed = true;
                    self.profile_child = None;
                    self.profile_lease.take();
                    if self.persistent {
                        // The profile stays. Its lease ends with the last handle on it.
                        self.fixture_root = None;
                    }
                }
            }
            if cleanup_proved(remove_optional_directory(&self.profile_tmp), &mut first) {
                self.profile_tmp = None;
            }
        }
        if let Some(e) = first {
            return Err(e);
        }
        remove_optional_directory(&self.socket_dir)?;
        if self.owned_browser && self.profile_cloned && self.staging_removed {
            self.close_phases.profile_cleanup = Some(ClosePhase::finished(
                cleanup_started,
                if self.persistent { "kept" } else { "removed" },
            ));
        }
        let forced = self
            .close_phases
            .group_term_grace
            .as_ref()
            .is_some_and(|phase| phase.escalated);
        let method = if self.notified && !forced {
            "graceful"
        } else {
            "group_drain"
        };
        let mut receipt = json!({"reaped":self.reaped,"display_clean":true,"close_method":method});
        if self.owned_browser || forced || self.program.is_some() {
            receipt["close_phases"] = json!(self.close_phases);
        }
        if self.owned_browser {
            receipt["outcome"] = json!("closed");
            if let Some(access) = &self.source_access {
                receipt["source_access"] = access.receipt();
            }
            receipt["secrets"] = self.secrets_removal();
        }
        self.socket_dir = None;
        Ok(receipt)
    }
}

pub fn attach(display: u16, auth: &Path, xid: u32, pid: u32, since: u64) -> Result<(X, Witness)> {
    let x = x11::connect(display, &x11::cookie(auth, display)?, None)?;
    let w = x11::witness(&x, xid, pid, since)?;
    Ok((x, w))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{SocketAddr, UnixListener},
    };

    // Tests that census or spawn share the host's child table.
    static SERIAL: Mutex<()> = Mutex::new(());
    pub(super) const FIXTURE_READY: Duration =
        Duration::from_secs(if cfg!(debug_assertions) { 10 } else { 3 });
    pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn work() -> PathBuf {
        work_at(&std::env::temp_dir().canonicalize().unwrap())
    }

    pub(super) fn work_at(root: &Path) -> PathBuf {
        let dir = root.join(format!("sp-program-{}", &token().unwrap()[..16]));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    #[test]
    fn expired_startup_spawn_guard_refuses_without_a_child() {
        let _serial = serial();
        let work = work();
        let mut owned = Owned::new(&work, 159).unwrap();
        let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::from_millis(500));
        let before = AUDISS39_STARTUP_SPAWNS.get();
        let result = crate::authority::with_open_budget(budget, Kind::Ordinary, || {
            owned.spawn(&mut Command::new("/usr/bin/true"), Stdio::null(), None)
        });
        owned.rollback().unwrap();
        fs::remove_dir(&work).unwrap();
        assert_eq!(AUDISS39_STARTUP_SPAWNS.get(), before);
        assert_eq!(result.unwrap_err().code, "deadline");
    }

    #[test]
    fn expired_startup_secrets_probe_never_connects() {
        let work = work();
        let mut owned = Owned::new(&work, 159).unwrap();
        let socket = owned.bus_socket();
        let bus = UnixListener::bind(&socket).unwrap();
        bus.set_nonblocking(true).unwrap();
        owned.secrets.granted = true;
        let budget = RequestBudget::current(Kind::OwnedOpen).limit(Duration::from_millis(500));
        let receipt =
            crate::authority::with_open_budget(budget, Kind::OwnedOpen, || owned.secrets_receipt());
        let connection = bus.accept();
        drop(bus);
        fs::remove_file(socket).unwrap();
        owned.rollback().unwrap();
        fs::remove_dir(&work).unwrap();
        assert_eq!(receipt["secrets_grant"], "scoped_proxy");
        assert_eq!(connection.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn gtcx_uncaptured_stderr_keeps_native_launch_reason() {
        for stage in ["browser_launch", "program_open"] {
            let error = with_launch_stderr(Fault::refuse("launcher_exited"), stage, None);
            let detail: Value = serde_json::from_str(&error.detail).unwrap();
            assert_eq!(detail["reason"], "launcher_exited");
            assert_eq!(detail["child_stderr_tail"], Value::Null);
        }
        let parse = serde_json::from_str::<Value>("!").unwrap_err();
        let error = browser_open_stage(parse.into(), "cdp_attach", None);
        let detail: Value = serde_json::from_str(&error.detail).unwrap();
        assert_eq!(error.code, "invalid_message");
        assert_eq!(detail["reason"], error.code);
        assert!(
            detail["detail"]
                .as_str()
                .unwrap()
                .contains("expected value")
        );
    }

    #[test]
    fn temporary_root_refuses_unusable_paths() {
        let work = work();
        let file = work.join("file");
        fs::File::create(&file).unwrap();
        let mut refused = vec![work.join("missing"), file];
        for (name, mode) in [
            ("group-writable", 0o770),
            ("setgid", 0o2700),
            ("read-only", 0o500),
            ("sticky", 0o1777),
        ] {
            if getuid().as_raw() == 0 && matches!(name, "read-only" | "sticky") {
                continue;
            }
            let path = work.join(name);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            if name == "sticky" {
                let child = path.join("private");
                fs::DirBuilder::new().mode(0o700).create(&child).unwrap();
                refused.push(child);
            }
            refused.push(path);
        }
        let admitted = validate_temporary_root(&work);
        let results: Vec<_> = refused
            .iter()
            .map(|path| validate_temporary_root(path))
            .collect();
        fs::remove_dir_all(&work).unwrap();

        assert_eq!(admitted.unwrap(), work);
        for (path, result) in refused.iter().zip(results) {
            let fault = result.expect_err("an unusable temporary directory was admitted");
            assert_eq!(fault.code, "tmpdir_unusable");
            assert_eq!(fault.detail, format!("unusable TMPDIR: {}", path.display()));
        }
    }

    #[test]
    fn chrome_temporary_directory_selects_short_trusted_root() {
        let work = work_at(Path::new("/tmp"));
        let configured = work.join("configured");
        let long_configured = work.join("t".repeat(90));
        let runtime = work.join("runtime");
        let public_runtime = work.join("public");
        let long_runtime = work.join("x".repeat(90));
        let fallback = work.join("fallback");
        for path in [
            &configured,
            &long_configured,
            &runtime,
            &public_runtime,
            &long_runtime,
            &fallback,
        ] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        fs::set_permissions(&public_runtime, fs::Permissions::from_mode(0o755)).unwrap();

        for (root, xdg, expected, prefix) in [
            (&work, Some(&runtime), &work, "standpoint-chrome-"),
            (&configured, Some(&runtime), &configured, "c-"),
            (&long_configured, Some(&runtime), &runtime, "sp-"),
            (&long_configured, None, &fallback, "sp-"),
            (&long_configured, Some(&public_runtime), &fallback, "sp-"),
            (&long_configured, Some(&long_runtime), &fallback, "sp-"),
        ] {
            let (path, directory) =
                chrome_temporary_directory(root, xdg.map(PathBuf::as_path), &fallback).unwrap();
            assert_eq!(path.parent(), Some(expected.as_path()));
            let name = path.file_name().unwrap().to_str().unwrap();
            let token = name.strip_prefix(prefix).unwrap();
            assert_eq!(token.len(), 8);
            assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
            let metadata = directory.metadata().unwrap();
            assert_eq!(metadata.uid(), getuid().as_raw());
            assert_eq!(metadata.mode() & 0o7777, 0o700);
            remove_private_directory(&path, &directory).unwrap();
            assert!(!path.exists());
        }
        for path in [
            configured,
            long_configured,
            runtime,
            public_runtime,
            long_runtime,
            fallback,
            work,
        ] {
            fs::remove_dir(path).unwrap();
        }
    }

    #[test]
    fn chrome_temporary_directory_refuses_untrusted_short_roots() {
        let work = work_at(Path::new("/tmp"));
        let configured = work.join("t".repeat(90));
        let runtime = work.join("runtime");
        let fallback = work.join("fallback");
        for path in [&configured, &runtime, &fallback] {
            fs::create_dir(path).unwrap();
        }
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&fallback, fs::Permissions::from_mode(0o777)).unwrap();

        let fault = chrome_temporary_directory(&configured, Some(&runtime), &fallback).unwrap_err();
        let fault = browser_open_stage(fault, "browser_launch", None);
        assert_eq!(fault.code, "socket_path_too_long");
        let attempt: Value = serde_json::from_str(&fault.detail).unwrap();
        let detail = attempt["detail"].as_str().unwrap();
        for path in [&configured, &runtime, &fallback] {
            assert!(detail.contains(path.to_str().unwrap()), "{detail}");
            assert_eq!(fs::read_dir(path).unwrap().count(), 0);
        }
        assert!(detail.contains("limit 107 bytes"), "{detail}");
        let [unset, empty] = [None, Some(Path::new(""))].map(|runtime| {
            chrome_temporary_directory(&configured, runtime, &fallback).unwrap_err()
        });
        for path in [&configured, &runtime, &fallback] {
            assert_eq!(fs::read_dir(path).unwrap().count(), 0);
        }
        fs::remove_dir_all(&work).unwrap();
        assert_eq!(unset.code, "socket_path_too_long");
        assert!(unset.detail.contains("XDG_RUNTIME_DIR <unset> or"));
        assert_eq!(empty.code, unset.code);
        assert_eq!(empty.detail, unset.detail);
    }

    #[test]
    fn audtmp2_unproved_external_cleanup_retains_custody() {
        let work = work_at(Path::new("/tmp"));
        let [clean, unproved] = [false, true].map(|unproved| {
            let mut owned = Owned::new(&work, 145).unwrap();
            owned.profile_cloned = true;
            if unproved {
                owned.external_tmp_cleanup_error = Some(Fault {
                    code: STAGING_CLEANUP_UNPROVED.into(),
                    ..Fault::cleanup("injected external directory rollback failure")
                });
            }
            let result = owned.rollback();
            assert!(owned.staging_removed);
            assert!(!owned.dir.exists());
            (result, owned.has_custody(true), owned.has_custody(false))
        });
        fs::remove_dir(&work).unwrap();

        assert!(clean.0.is_ok());
        assert!(!clean.1 && !clean.2);
        assert_eq!(unproved.0.unwrap_err().code, "cleanup_unproved");
        assert!(unproved.1 && unproved.2);
    }

    #[test]
    fn audtmp2_short_bus_socket_rechecks_temporary_parent() {
        let work = work_at(Path::new("/tmp"));
        let staging = work.join("s".repeat(90));
        fs::DirBuilder::new().mode(0o700).create(&staging).unwrap();
        let temporary = work.join("temporary");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&temporary)
            .unwrap();
        let mut owned = Owned::new(&staging, 145).unwrap();
        owned.temp_root = validate_temporary_root(&temporary).unwrap();
        let socket = owned.allocate_bus_socket().unwrap();
        let short_directory = socket.parent().unwrap();
        assert_eq!(short_directory.parent(), Some(temporary.as_path()));
        assert_eq!(socket.file_name().unwrap(), SECRETS_SOCKET);
        assert_eq!(
            fs::metadata(short_directory).unwrap().mode() & 0o7777,
            0o700
        );
        owned.rollback().unwrap();
        assert!(!short_directory.exists());
        assert!(!owned.has_custody(true));

        let mut owned = Owned::new(&staging, 145).unwrap();
        owned.temp_root = validate_temporary_root(&temporary).unwrap();
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o777)).unwrap();
        let result = owned.allocate_bus_socket();
        let created = fs::read_dir(&temporary).unwrap().next().is_some();
        owned.rollback().unwrap();
        assert!(!owned.has_custody(true));
        fs::remove_dir_all(&work).unwrap();

        assert!(!created);
        assert_eq!(result.unwrap_err().code, "staging_parent_unproved");
    }

    struct ShortBusFixture {
        work: PathBuf,
        staging: PathBuf,
        temporary: PathBuf,
    }

    impl ShortBusFixture {
        fn new() -> Self {
            let work = work_at(Path::new("/tmp"));
            let fixture = Self {
                staging: work.join("s".repeat(90)),
                temporary: work.join("temporary"),
                work,
            };
            for path in [&fixture.staging, &fixture.temporary] {
                fs::DirBuilder::new().mode(0o700).create(path).unwrap();
            }
            fixture
        }

        fn owned(&self, display: u16) -> Owned {
            let mut owned = Owned::new(&self.staging, display).unwrap();
            owned.temp_root = validate_temporary_root(&self.temporary).unwrap();
            assert!(crate::ipc::check_socket_length(&owned.bus_socket()).is_err());
            crate::ipc::check_socket_length(
                &self.temporary.join("sp-00000000").join(SECRETS_SOCKET),
            )
            .unwrap();
            owned
        }

        fn fail_open(&self, action: impl FnOnce() -> Fault) -> Fault {
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    FAIL_SHORT_DIRECTORY_OPEN.set(false);
                }
            }
            let _reset = Reset;
            assert!(!FAIL_SHORT_DIRECTORY_OPEN.replace(true));
            let fault = action();
            assert!(
                !FAIL_SHORT_DIRECTORY_OPEN.get(),
                "short-directory hook did not fire: {fault}"
            );
            assert_eq!(fault.code, STAGING_CLEANUP_UNPROVED);
            assert!(fault.detail.contains("injected post-create failure"));
            assert!(fault.detail.contains("rollback failed"));
            let mut entries = self.temporary.read_dir().unwrap();
            let short = entries.next().unwrap().unwrap().path();
            assert!(short.file_name().unwrap().as_bytes().starts_with(b"sp-"));
            assert!(short.join("residual").is_dir());
            assert!(fault.detail.contains(short.to_str().unwrap()));
            assert!(entries.next().is_none());
            fault
        }
    }

    impl Drop for ShortBusFixture {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.work) {
                assert!(thread::panicking(), "fixture cleanup failed: {error}");
            }
        }
    }

    fn assert_saved_bus_failure(owned: &Owned, expected: &Fault) {
        let saved = owned
            .external_tmp_cleanup_error
            .as_ref()
            .expect("external fault was lost");
        assert_eq!(
            (&saved.code, &saved.detail, saved.rc),
            (&expected.code, &expected.detail, expected.rc)
        );
        assert!(owned.socket_dir.is_none());
        assert!(owned.has_custody(true) && owned.has_custody(false));
    }

    fn assert_sticky_bus_rollback(owned: &mut Owned, expected: &Fault) {
        let error = owned.rollback().unwrap_err();
        assert_eq!((error.code.as_str(), error.rc), ("cleanup_unproved", 3));
        assert_eq!(error.detail, expected.to_string());
        assert_saved_bus_failure(owned, expected);
    }

    #[test]
    fn audtmp2_plain_teardown_retry() {
        let fixture = ShortBusFixture::new();
        let mut owned = fixture.owned(145);
        let error = fixture.fail_open(|| owned.allocate_bus_socket().unwrap_err());
        assert_saved_bus_failure(&owned, &error);
        assert_eq!(owned.close().unwrap_err().detail, error.to_string());
        assert!(!owned.staging_removed && owned.dir.is_dir());
        assert_sticky_bus_rollback(&mut owned, &error);
        assert!(
            owned.staging_removed && !owned.dir.exists(),
            "plain staging survived rollback"
        );
        assert_sticky_bus_rollback(&mut owned, &error);
        assert!(owned.staging_removed && !owned.dir.exists());

        let mut clean = fixture.owned(145);
        clean.rollback().unwrap();
        assert!(clean.staging_removed && !clean.dir.exists() && !clean.has_custody(true));
    }

    #[test]
    fn audtmp2_secrets_route_cleanup() {
        let fixture = ShortBusFixture::new();
        let proxy = fixture.work.join("inert-proxy");
        fs::write(&proxy, b"inert fixture").unwrap();
        let upstream = bus_address(&fixture.work.join("upstream"));
        let auth = fixture.work.join("auth");
        let mut owned = fixture.owned(145);
        owned.profile_cloned = true;
        let route = |owned: &mut Owned| {
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    SECRETS_PROXY_FIXTURE.take();
                }
            }
            let _reset = Reset;
            let file = fs::File::open(&proxy).unwrap();
            let image = FileIdentity::new(proxy.clone(), &file.metadata().unwrap());
            SECRETS_PROXY_FIXTURE.set(Some(Executable { image, file }));
            owned.secrets_route(&upstream, ":145", &auth, Instant::now() + FIXTURE_READY)
        };
        let error = fixture.fail_open(|| route(&mut owned).unwrap_err());
        assert!(owned.children.is_empty());
        assert_saved_bus_failure(&owned, &error);
        assert_sticky_bus_rollback(&mut owned, &error);
        assert!(owned.staging_removed && !owned.dir.exists());
        assert_sticky_bus_rollback(&mut owned, &error);

        let fixture = ShortBusFixture::new();
        let mut refused = fixture.owned(145);
        refused.profile_cloned = true;
        fs::set_permissions(&fixture.temporary, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            refused.allocate_bus_socket().unwrap_err().code,
            "staging_parent_unproved"
        );
        assert_eq!(
            route(&mut refused).unwrap(),
            Route::Failed("socket_path_unavailable")
        );
        assert!(refused.children.is_empty() && refused.external_tmp_cleanup_error.is_none());
        assert!(fixture.temporary.read_dir().unwrap().next().is_none());
        refused.rollback().unwrap();
        assert!(refused.staging_removed && !refused.dir.exists() && !refused.has_custody(true));
    }

    #[test]
    fn chrome_temporary_directory_rolls_back_after_open_error() {
        const WORK: &str = "STANDPOINT_TEST_CHROME_TMP_WORK";
        if let Some(work) = std::env::var_os(WORK).map(PathBuf::from) {
            use rustix::process::{Resource, getrlimit, setrlimit};

            let mut limit = getrlimit(Resource::Nofile);
            limit.current = Some(32);
            setrlimit(Resource::Nofile, limit).unwrap();
            let mut files = Vec::new();
            loop {
                match fs::File::open("/dev/null") {
                    Ok(file) => files.push(file),
                    Err(error) => {
                        assert_eq!(error.raw_os_error(), Some(Errno::MFILE.raw_os_error()));
                        break;
                    }
                }
            }
            // Leave room for token generation and opening the parent, but not the new directory.
            drop(files.pop().unwrap());
            let fault = chrome_temporary_directory(
                &work.join("t".repeat(90)),
                Some(&work.join("runtime")),
                &work.join("fallback"),
            )
            .unwrap_err();
            drop(files);
            let fault = browser_open_stage(fault, "browser_launch", None);
            println!("{}", fault.detail);
            return;
        }

        let work = work_at(Path::new("/tmp"));
        let runtime = work.join("runtime");
        let fallback = work.join("fallback");
        let configured = work.join("t".repeat(90));
        for path in [&runtime, &fallback, &configured] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "environment::tests::chrome_temporary_directory_rolls_back_after_open_error",
                "--nocapture",
            ])
            .env(WORK, &work)
            .output()
            .unwrap();
        let candidates = [&runtime, &fallback].map(|root| fs::read_dir(root).unwrap().count());
        fs::remove_dir_all(&work).unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{stdout}\n{:?}", output.stderr);
        assert_eq!(candidates, [0, 0], "{stdout}");
        let attempt: Value =
            serde_json::from_str(stdout.lines().find(|line| line.starts_with('{')).unwrap())
                .unwrap();
        assert_eq!(attempt["reason"], "runtime");
        assert_eq!(attempt["cause"]["errno"], Errno::MFILE.raw_os_error());
        let detail = attempt["detail"].as_str().unwrap();
        assert!(detail.contains(runtime.to_str().unwrap()), "{detail}");
        assert!(detail.contains(fallback.to_str().unwrap()), "{detail}");
        assert!(detail.contains("Too many open files"), "{detail}");
    }

    #[test]
    fn chrome_temporary_directory_rechecks_parent_at_creation() {
        let work = work_at(Path::new("/tmp"));
        let runtime = work.join("runtime");
        fs::DirBuilder::new().mode(0o700).create(&runtime).unwrap();
        assert_eq!(validate_temporary_root(&runtime).unwrap(), runtime);
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o777)).unwrap();

        let results = [PrivateParent::Runtime, PrivateParent::Temporary].map(|policy| {
            create_private_socket_directory(
                &runtime,
                "sp-",
                Path::new(".org.chromium.Chromium.XXXXXX/SingletonSocket"),
                policy,
            )
        });
        let empty = fs::read_dir(&runtime).unwrap().next().is_none();
        fs::remove_dir_all(&work).unwrap();
        for result in results {
            assert_eq!(result.unwrap_err().code, "staging_parent_unproved");
        }
        assert!(empty);
    }

    #[test]
    fn chrome_temporary_directory_rollback_leaves_replaced_name_alone() {
        let work = work_at(Path::new("/tmp"));
        let parent = fd::open(
            &work,
            fd::OFlags::PATH | fd::OFlags::DIRECTORY | fd::OFlags::CLOEXEC,
            fd::Mode::empty(),
        )
        .unwrap();
        let path = work.join("sp-test");
        let directory = create_private_directory(&path).unwrap();
        let created = fd::fstat(&directory).unwrap();
        let moved = work.join("moved");
        fs::rename(&path, &moved).unwrap();
        fs::create_dir(&path).unwrap();
        let result = rollback_private_directory(&parent, path.file_name().unwrap(), &created);
        let intact = path.is_dir() && moved.is_dir();
        fs::remove_dir_all(&work).unwrap();
        assert_eq!(result.unwrap_err().code, "staging_replaced");
        assert!(intact);
    }

    #[test]
    fn chrome_temporary_directory_never_reuses_existing_candidate() {
        let path = Path::new("/tmp").join(format!("sp-{}", &token().unwrap()[..8]));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(path.join("marker"), b"existing").unwrap();

        let fault = create_private_directory(&path).unwrap_err();
        assert_eq!(fault.code, "staging_exists");
        assert_eq!(fs::read(path.join("marker")).unwrap(), b"existing");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o755);
        fs::remove_dir_all(&path).unwrap();
    }

    pub(crate) fn hold_cdp_until_eof(owned: &mut Owned) -> (crate::cdp::ProfilePort, u32) {
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "trap '' TERM; printf 'ready\\n'; read -r line <&3; exit 0",
            ])
            .stdout(Stdio::piped());
        let port = crate::cdp::ProfilePort::pipe(&mut command).unwrap();
        let (pid, _) = owned.launch(&mut command).unwrap();
        drop(command);
        let child = &mut owned.children.last_mut().unwrap().child;
        let ready = child_first_line(child, 16).unwrap();
        assert_eq!(
            ready.recv_timeout(Duration::from_secs(2)).unwrap(),
            "ready\n"
        );
        (port, pid)
    }

    #[test]
    fn natp_setgid_parent_is_refused_without_leaving_staging() {
        let work = work();
        fs::set_permissions(&work, fs::Permissions::from_mode(0o2770)).unwrap();
        let result = Owned::new(&work, 145);
        let empty = fs::read_dir(&work).unwrap().next().is_none();
        fs::remove_dir_all(&work).unwrap();
        let Err(fault) = result else {
            panic!("a setgid work directory admitted new staging");
        };
        assert_eq!(fault.code, "staging_parent_unproved");
        assert!(fault.detail.contains("2770"));
        assert!(!fault.detail.contains(work.to_str().unwrap()));
        assert!(empty);
    }

    /// A display is unused only when neither its files nor its abstract X socket exist:
    /// a server whose files were removed, or that lives in another mount namespace,
    /// still holds `@/tmp/.X11-unix/X{n}` and makes a fresh Xvfb exit with status 1.
    pub(crate) fn display_unused(n: u16) -> bool {
        let address = SocketAddr::from_abstract_name(format!("/tmp/.X11-unix/X{n}")).unwrap();
        !x11::xsocket(n).exists()
            && !display_lock_path(n).exists()
            && UnixListener::bind_addr(&address).is_ok()
    }

    pub(super) fn natp_display() -> (u16, UnixListener) {
        let until = Instant::now() + FIXTURE_READY;
        loop {
            for n in 140..160 {
                let address =
                    SocketAddr::from_abstract_name(format!("standpoint-display-{n}")).unwrap();
                let reservation = match UnixListener::bind_addr(&address) {
                    Ok(reservation) => reservation,
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                    Err(error) => panic!("display reservation on :{n}: {error}"),
                };
                if display_unused(n) {
                    return (n, reservation);
                }
            }
            assert!(
                crate::authority::retry_poll(until),
                "no free private display"
            );
        }
    }

    fn mu18_service(test: impl FnOnce(u16, &mut crate::authority::Service)) {
        let _serial = serial();
        let (display, _reservation) = natp_display();
        let work = work();
        let mut service = crate::authority::Service::new(&work).unwrap();
        x11::deadline(Instant::now() + FIXTURE_READY);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            test(display, &mut service);
        }));
        x11::deadline(Instant::now() + FIXTURE_READY);
        service.shutdown().unwrap();
        fs::remove_dir_all(work).unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    fn mu18_open(display: u16, argv: &[&str]) -> crate::authority::Operation {
        use crate::authority::{Operation, Placement, ProgramOpen};

        let argv = argv.iter().map(|arg| (*arg).into()).collect::<Vec<_>>();
        Operation::OpenProgram(Box::new(ProgramOpen {
            run: format!("mu18-{}", &token().unwrap()[..8]),
            placement: Placement::New {
                display: format!(":{display}"),
                screen: "640x480x24".into(),
            },
            executable_identity: Some(resolve_program(&argv).unwrap()),
            launch: Launch::Argv { argv },
            seeds: None,
        }))
    }

    #[test]
    fn mu18_pinned_open_excludes_foreign_primaries() {
        use std::{cell::OnceCell, rc::Rc};

        mu18_service(|display, service| {
            let foreign = Rc::new(OnceCell::new());
            let keep_alive = foreign.clone();
            AUDISS39_PROGRAM_SPAWNED.set(Some(Box::new(move |app, server| {
                assert_ne!(app, std::process::id());
                let staging = fs::read_link(format!("/proc/{server}/cwd")).unwrap();
                let auth = x11::cookie(&staging.join("Xauthority"), display).unwrap();
                let actor = x11::connect(display, &auth, Some(server)).unwrap();
                let root = x11::root(&actor);
                for at in [10, 160] {
                    let id = x11::tests::window(&actor, root, at, WindowClass::INPUT_OUTPUT);
                    assert!(x11::primary(&actor, id).unwrap());
                    assert_eq!(
                        x11::client_pid(&actor, id).unwrap(),
                        Some(std::process::id())
                    );
                }
                assert!(keep_alive.set(actor).is_ok());
            })));
            GTE_PROGRAM_WINDOW.set(Some(Duration::from_millis(900)));
            let result = service.request(mu18_open(display, &["/bin/sleep", "30"]));
            assert!(foreign.get().is_some());
            let refused = result.err().expect("foreign windows bound");
            assert_eq!(refused.code, "window_unproved");
            assert_eq!(
                mu18_candidate(&refused),
                ("discovery".into(), "outside_group_or_no_owner".into())
            );
        });

        // The hard cutoff keeps the last rule. A launcher or cleanup fault never carries one.
        let trace = OpenTrace {
            application: None,
            candidate: Some(CANDIDATE_LOST),
        };
        let stage = |error| trace.attach(with_launch_stderr(error, "program_open", None));
        let rule = |error: &Fault| {
            let detail: Value = serde_json::from_str(&error.detail).unwrap();
            detail.get("candidate_reason").cloned()
        };
        let cutoff = stage(Fault::refuse("deadline"));
        assert_eq!(cutoff.code, "deadline");
        assert_eq!(rule(&cutoff), Some(json!("candidate_lost")));
        assert_eq!(rule(&stage(Fault::refuse("launcher_exited"))), None);
        assert_eq!(rule(&stage(Fault::cleanup("held"))), None);
    }

    fn mu18_candidate(refused: &Fault) -> (String, String) {
        let detail: Value = serde_json::from_str(&refused.detail).unwrap();
        assert_eq!(detail["stage"], "program_open", "{detail}");
        assert_eq!(detail["reason"], json!(refused.code), "{detail}");
        let text = |key: &str| detail[key].as_str().unwrap_or_default().to_owned();
        (text("candidate_stage"), text("candidate_reason"))
    }

    const MU18_WINDOWS: &str = r#"
from ctypes import CDLL, c_ulong, c_void_p
import sys
from time import sleep

x = CDLL('libX11.so.6')
x.XOpenDisplay.restype = c_void_p
x.XDefaultRootWindow.restype = c_ulong
x.XCreateSimpleWindow.restype = c_ulong
display = c_void_p(x.XOpenDisplay(None))
assert display.value
root = c_ulong(x.XDefaultRootWindow(display))
x.XGrabServer(display)
windows = {}
for at, name in [(45, 'sibling'), (10, 'primary')]:
    win = c_ulong(x.XCreateSimpleWindow(display, root, at, at, 120, 120, 0, 0, 0x224466))
    x.XStoreName(display, win, name.encode())
    windows[name] = win
if sys.argv[1].startswith('dialog'):
    x.XInternAtom.restype = c_ulong
    kind, dialog = [x.XInternAtom(display, b'_NET_WM_WINDOW_TYPE' + name, 0) for name in (b'', b'_DIALOG')]
    for name in ['primary', 'sibling'][:1 + sys.argv[1].endswith('s')]:
        x.XChangeProperty(display, windows[name], c_ulong(kind), c_ulong(4), 32, 0, (c_ulong * 1)(dialog), 1)
for name in sys.argv[2].split(','):
    x.XMapWindow(display, windows[name])
if sys.argv[1] == 'focused':
    x.XSetInputFocus(display, windows['primary'], 2, c_ulong(0))
x.XUngrabServer(display)
x.XSync(display, 0)
sleep(30)
"#;

    fn mu18_windows(display: u16, focus: &str, mapped: &str) -> crate::authority::Operation {
        mu18_open(
            display,
            &["/usr/bin/python3", "-IBc", MU18_WINDOWS, focus, mapped],
        )
    }

    /// Open one owned window while `act` interferes after each selection.
    fn mu18_interrupted(
        display: u16,
        service: &mut crate::authority::Service,
        (focus, window): (&str, Duration),
        act: impl Fn(&X, u32, u32) + 'static,
    ) -> (Result<Value>, Vec<u32>) {
        use std::{cell::RefCell, rc::Rc};

        x11::deadline(Instant::now() + FIXTURE_READY);
        let selected = Rc::new(RefCell::new(Vec::new()));
        let seen = selected.clone();
        PROGRAM_SELECTED.set(Some(Box::new(move |x, id| {
            let owner = x11::client_pid(x, id).unwrap();
            let other = x
                .query_tree(x11::root(x))
                .unwrap()
                .reply()
                .unwrap()
                .children
                .into_iter()
                .find(|&other| other != id && x11::client_pid(x, other).unwrap() == owner)
                .unwrap();
            seen.borrow_mut().push(id);
            act(x, id, other);
        })));
        GTE_PROGRAM_WINDOW.set(Some(window));
        let opened = service.request(mu18_windows(display, focus, "primary"));
        PROGRAM_SELECTED.set(None);
        let selected = selected.borrow().clone();
        (opened.map(|(opened, _)| opened), selected)
    }

    fn mu18_lost_candidates(display: u16, service: &mut crate::authority::Service) {
        use crate::authority::Operation;

        let ample = ("neutral", Duration::from_secs(4));
        // The replacement binds in a later scan of the same poll.
        let (opened, selected) = mu18_interrupted(display, service, ample, |x, id, other| {
            let title = x11::title(x, id).unwrap();
            if title == "primary" {
                x.unmap_window(id).unwrap().check().unwrap();
                x.map_window(other).unwrap().check().unwrap();
            }
        });
        let opened = opened.unwrap();
        assert_eq!(selected.len(), 2, "{opened}");
        assert_ne!(selected[0], selected[1]);
        assert_eq!(opened["binding"]["xid"], selected[1]);
        assert_eq!(opened["title"], "sibling");
        let session = opened["session"].as_str().unwrap().to_owned();
        x11::deadline(Instant::now() + FIXTURE_READY);
        service.request(Operation::Close { session }).unwrap();

        // Loss without a replacement keeps its rule through the empty scans that follow.
        let brief = ("neutral", Duration::from_millis(900));
        let (refused, selected) = mu18_interrupted(display, service, brief, |x, id, _| {
            x.destroy_window(id).unwrap().check().unwrap();
        });
        let refused = refused.expect_err("a lost candidate bound");
        assert_eq!(refused.code, "window_unproved");
        assert_eq!(
            mu18_candidate(&refused),
            ("readiness".into(), "candidate_lost".into())
        );
        assert_eq!(selected.len(), 1);

        // Foreign focus and a dead launcher end the open at the first attempt.
        let (refused, selected) = mu18_interrupted(display, service, ample, |x, _, _| {
            let foreign = x11::tests::window(x, x11::root(x), 200, WindowClass::INPUT_OUTPUT);
            x.set_input_focus(InputFocus::PARENT, foreign, 0u32)
                .unwrap()
                .check()
                .unwrap();
        });
        let refused = refused.expect_err("a foreign focus bound");
        assert_eq!(refused.code, "window_unproved");
        assert_eq!(
            mu18_candidate(&refused),
            ("readiness".into(), "focus_unproved".into())
        );
        assert_eq!(selected.len(), 1);
        let (refused, selected) = mu18_interrupted(display, service, ample, |x, id, _| {
            let owner = x11::client_pid(x, id).unwrap().unwrap();
            let owner = Pid::from_raw(owner as i32).unwrap();
            rustix::process::kill_process(owner, rustix::process::Signal::KILL).unwrap();
            thread::sleep(Duration::from_millis(200));
        });
        let refused = refused.expect_err("a dead launcher bound");
        assert_eq!(refused.code, "launcher_exited");
        assert_eq!(mu18_candidate(&refused), (String::new(), String::new()));
        assert_eq!(selected.len(), 1);
    }

    /// A selected startup dialog that stops being one binds later as an ordinary primary.
    fn mu18_retyped_dialog(display: u16, service: &mut crate::authority::Service) {
        use crate::authority::Operation;
        use x11rb::wrapper::ConnectionExt as _;

        for kind in [Some(&b"_NET_WM_WINDOW_TYPE_NORMAL"[..]), None] {
            let window = ("dialog", Duration::from_secs(4));
            let (opened, selected) = mu18_interrupted(display, service, window, move |x, id, _| {
                if !x11::dialog(x, id).unwrap() {
                    return;
                }
                let atom = |name| x.intern_atom(false, name).unwrap().reply().unwrap().atom;
                let property = atom(b"_NET_WM_WINDOW_TYPE");
                match kind {
                    Some(kind) => x.change_property32(
                        PropMode::REPLACE,
                        id,
                        property,
                        AtomEnum::ATOM,
                        &[atom(kind)],
                    ),
                    None => x.delete_property(id, property),
                }
                .unwrap()
                .check()
                .unwrap();
                assert!(x11::primary(x, id).unwrap());
            });
            let opened = opened.unwrap();
            assert_eq!(selected.len(), 2, "{opened}");
            assert_eq!(selected[0], selected[1]);
            assert_eq!(opened["binding"]["xid"], selected[0]);
            assert_eq!(opened["title"], "primary");
            let session = opened["session"].as_str().unwrap().to_owned();
            x11::deadline(Instant::now() + FIXTURE_READY);
            let status = Operation::ViewStatus {
                session: session.clone(),
            };
            let windows = service.request(status).unwrap().0["program_windows"].take();
            assert_eq!(windows["root"]["xid"], selected[0], "{windows}");
            assert!(windows["startup_dialog"].is_null(), "{windows}");
            service.request(Operation::Close { session }).unwrap();
        }
    }

    #[test]
    fn mu18_pinned_open_selects_overlapping_owned_windows() {
        use crate::authority::{Operation, Service};

        // Both windows map atomically, so the first open scan sees the overlap.
        mu18_service(|display, service| {
            GTE_PROGRAM_WINDOW.set(Some(Duration::from_millis(900)));
            let refused = service
                .request(mu18_windows(display, "dialogs", "primary,sibling"))
                .err()
                .expect("an unfocused dialog tie bound");
            assert_eq!(refused.code, "ambiguous_window");
            assert_eq!(
                mu18_candidate(&refused),
                ("selection".into(), "ambiguous_window".into())
            );
            mu18_lost_candidates(display, service);
            mu18_retyped_dialog(display, service);

            // The sibling has the lower XID. It wins on a neutral display and stays first of two.
            x11::deadline(Instant::now() + FIXTURE_READY);
            GTE_PROGRAM_WINDOW.set(Some(Duration::from_secs(2)));
            let (opened, _) = service
                .request(mu18_windows(display, "neutral", "primary,sibling"))
                .unwrap();
            assert_eq!(opened["title"], "sibling");
            let session = opened["session"].as_str().unwrap().to_owned();
            let status = Operation::ViewStatus {
                session: session.clone(),
            };
            assert_eq!(
                service.request(status).unwrap().0["program_windows"]["windows"],
                json!([
                    {"index":0,"title":"sibling","focused":true},
                    {"index":1,"title":"primary","focused":false}
                ])
            );
            service.request(Operation::Close { session }).unwrap();

            // It also covers the focused winner.
            x11::deadline(Instant::now() + FIXTURE_READY);
            GTE_PROGRAM_WINDOW.set(Some(Duration::from_secs(2)));
            let (opened, _) = service
                .request(mu18_windows(display, "focused", "primary,sibling"))
                .unwrap();
            let session = opened["session"].as_str().unwrap().to_owned();
            let primary = opened["binding"]["xid"].as_u64().unwrap() as u32;
            let pid = opened["binding"]["pid"].as_u64().unwrap() as u32;
            let server = opened["xvfb_pid"].as_u64().unwrap() as u32;
            let auth =
                x11::cookie(Path::new(opened["xauthority"].as_str().unwrap()), display).unwrap();
            let actor = x11::connect(display, &auth, Some(server)).unwrap();
            let root = x11::root(&actor);
            let sibling = actor
                .query_tree(root)
                .unwrap()
                .reply()
                .unwrap()
                .children
                .into_iter()
                .find(|&id| id != primary && x11::client_pid(&actor, id).unwrap() == Some(pid))
                .unwrap();
            let status = || Operation::ViewStatus {
                session: session.clone(),
            };
            let capture = |service: &mut Service| {
                x11::deadline(Instant::now() + FIXTURE_READY);
                service.request(Operation::Capture {
                    session: session.clone(),
                })
            };
            let key = |frame: &str, chord: &str| Operation::Key {
                session: session.clone(),
                frame: frame.into(),
                chord: chord.into(),
            };
            let key_receivers = || {
                actor.get_input_focus().unwrap().reply().unwrap();
                let mut receivers = Vec::new();
                while let Some(event) = actor.poll_for_event().unwrap() {
                    if let Event::KeyPress(event) = event {
                        receivers.push(event.event);
                    }
                }
                receivers
            };
            let first = json!({"index":0,"title":"primary","focused":true});
            let second = json!({"index":1,"title":"sibling","focused":false});
            assert_eq!(
                service.request(status()).unwrap().0["program_windows"]["windows"],
                json!([first, second])
            );

            let (frame, _) = capture(service).unwrap();
            assert_eq!(frame["xid"], primary);
            let frame = frame["frame_id"].as_str().unwrap();
            let cover = x11::tests::window(&actor, root, 70, WindowClass::INPUT_OUTPUT);
            assert_eq!(
                x11::client_pid(&actor, cover).unwrap(),
                Some(std::process::id())
            );
            for id in [primary, sibling, cover] {
                actor
                    .change_window_attributes(
                        id,
                        &ChangeWindowAttributesAux::new()
                            .event_mask(EventMask::KEY_PRESS | EventMask::KEY_RELEASE),
                    )
                    .unwrap()
                    .check()
                    .unwrap();
            }
            assert_eq!(
                service
                    .request(key(frame, "ctrl+n"))
                    .err()
                    .expect("covered input sent")
                    .code,
                "drawable_obscured"
            );
            assert!(key_receivers().is_empty(), "covered key was delivered");
            service.release_credit(&session, frame.into()).unwrap()().unwrap();
            assert_eq!(
                capture(service)
                    .err()
                    .expect("covered capture accepted")
                    .code,
                "drawable_obscured"
            );
            assert_eq!(
                service.request(status()).unwrap().0["program_windows"]["windows"],
                json!([first, second])
            );
            actor.destroy_window(cover).unwrap().check().unwrap();

            let (frame, _) = capture(service).unwrap();
            let id = frame["frame_id"].as_str().unwrap();
            service.release_credit(&session, id.into()).unwrap()().unwrap();
            actor
                .set_input_focus(InputFocus::PARENT, sibling, 0u32)
                .unwrap()
                .check()
                .unwrap();
            assert_eq!(
                service
                    .request(key(id, "ctrl+n"))
                    .err()
                    .expect("sibling input sent")
                    .code,
                "invalid_grant"
            );
            assert_eq!(
                actor.get_input_focus().unwrap().reply().unwrap().focus,
                primary
            );
            assert!(key_receivers().is_empty(), "refused key was delivered");

            let (frame, _) = capture(service).unwrap();
            let id = frame["frame_id"].as_str().unwrap();
            let (selected, _) = service.request(key(id, "select_window:1")).unwrap();
            assert_eq!(selected["focus"], sibling);
            assert_eq!(
                actor.get_input_focus().unwrap().reply().unwrap().focus,
                sibling
            );
            service.release_credit(&session, id.into()).unwrap()().unwrap();
            let (frame, _) = capture(service).unwrap();
            assert_eq!(frame["xid"], sibling);
            let id = frame["frame_id"].as_str().unwrap();
            service.request(key(id, "ctrl+n")).unwrap();
            assert_eq!(key_receivers(), [sibling, sibling]);
        });
    }

    #[test]
    fn cl1_abstract_only_x_server_keeps_its_display_occupied() {
        let (display, _reservation) = natp_display();
        let address = SocketAddr::from_abstract_name(format!("/tmp/.X11-unix/X{display}")).unwrap();
        let foreign = UnixListener::bind_addr(&address).unwrap();
        assert!(!x11::xsocket(display).exists() && !display_lock_path(display).exists());
        assert!(
            !display_unused(display),
            ":{display} offered over a live abstract X socket"
        );
        drop(foreign);
        assert!(display_unused(display));
    }

    #[test]
    fn natp_foreign_display_lock_and_socket_survive_refusal() {
        let _serial = serial();
        let (display, _reservation) = natp_display();
        let work = work();
        let lock = PathBuf::from(format!("/tmp/.X{display}-lock"));
        fs::File::create_new(&lock)
            .unwrap()
            .write_all(b"foreign lock")
            .unwrap();
        let mut owned = Owned::new(&work, display).unwrap();
        let without_lock = owned
            .private_display("640x480x24", Instant::now() + FIXTURE_READY)
            .err()
            .unwrap();
        let contents = fs::read(&lock).unwrap();
        fs::remove_file(&lock).unwrap();
        let socket = x11::xsocket(display);
        let listener = UnixListener::bind(&socket).unwrap();
        let without_socket = owned
            .private_display("640x480x24", Instant::now() + FIXTURE_READY)
            .err()
            .unwrap();
        assert!(owned.children.is_empty());
        owned.rollback().unwrap();
        let socket_survived = fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_socket();
        drop(listener);
        fs::remove_file(&socket).unwrap();
        fs::remove_dir_all(work).unwrap();
        assert_eq!(without_lock.code, "display_occupied");
        assert_eq!(without_socket.code, "display_occupied");
        assert_eq!(contents, b"foreign lock");
        assert!(socket_survived);
    }

    #[test]
    fn natp_expired_parent_prevents_display_bus_and_proxy_spawns() {
        let _serial = serial();
        let (display, _reservation) = natp_display();
        let work = work_at(Path::new("/tmp"));
        let mut owned = Owned::new(&work, display).unwrap();
        let deadline = RequestBudget::current(Kind::OwnedOpen)
            .limit(Duration::ZERO)
            .operation_deadline();
        let auth = owned.dir.join("Xauthority");
        let display_name = format!(":{display}");
        let bus = owned.dir.join("bus");
        let upstream = format!("unix:path={}", bus.display());

        let server = owned.private_display("640x480x24", deadline);
        let address = owned.bus(&display_name, &auth, true, deadline);
        let route = owned.secrets_route(&upstream, &display_name, &auth, deadline);
        let spawned = !owned.children.is_empty();
        let staged = auth.exists() || bus.exists();
        let removed = owned.rollback();
        let custody = owned.has_custody(true);
        let staging_exists = owned.dir.exists();
        removed.unwrap();
        fs::remove_dir(&work).unwrap();
        assert_eq!(server.err().unwrap().code, "display_not_ready");
        assert_eq!(address.unwrap_err().code, "bus_unproved");
        assert!(matches!(route.unwrap(), Route::Failed("bus_unreachable")));
        assert!(!spawned && !staged && !custody && !staging_exists);
    }

    #[test]
    fn lerr1_stderr_redacts_spans_without_erasing_diagnostics() {
        let paths = [Some("/srv/fixture home".into()), None, None];
        let secrets = ["fixture value".to_owned(), "ab".to_owned()];
        let line = "Cannot open /srv/fixture home/data=private or --profile-directory='Profile One'; \
                    Authorization: Bearer abcdef1234\
                    567890abcdefgh DISPLAY=:0 fixture value ab able";
        assert_eq!(
            redact_stderr_line(line, &paths, &secrets),
            "Cannot open [home] or --profile-directory=[profile]; \
             Authorization: Bearer [redacted] [redacted] [redacted] [redacted] able"
        );
    }

    #[test]
    fn lerr1_stderr_preserves_diagnostic_prefixes() {
        for (line, expected) in [
            (
                "/usr/bin/xauth: timeout in locking authority file",
                "[path]: timeout in locking authority file",
            ),
            (
                "/usr/bin/gnome-session: cannot open display",
                "[path]: cannot open display",
            ),
            (
                "/usr/lib/chromium/chrome_password_manager: error while loading shared libraries",
                "[path]: error while loading shared libraries",
            ),
            (
                "WARNING: password_store_linux.cc(100): Failed to connect",
                "WARNING: password_store_linux.cc(100): Failed to connect",
            ),
            (
                "session: unavailable; private: enabled",
                "session: unavailable; private: enabled",
            ),
            (
                "Authorization: Bearer abc",
                "Authorization: Bearer [redacted]",
            ),
            (
                "Authorization: Basic abc",
                "Authorization: Basic [redacted]",
            ),
            ("X-Api-Key: value", "X-Api-Key: [redacted]"),
            ("X-Auth-Token: value", "X-Auth-Token: [redacted]"),
            ("x-AuTh-ToKeN: value", "x-AuTh-ToKeN: [redacted]"),
            ("Token: value", "Token: [redacted]"),
            ("Password: value", "Password: [redacted]"),
            ("Cookie: name=value", "Cookie: [redacted]"),
        ] {
            assert_eq!(
                redact_stderr_line(line, &[None, None, None], &[]),
                expected,
                "{line}"
            );
        }
        for header in ["X-Auth-Token", "x-AuTh-ToKeN"] {
            assert!(stderr_credential_header(header), "{header}");
        }
    }

    #[test]
    fn lerr1_stderr_secret_names_exclude_desktop_metadata() {
        for name in [
            "XDG_SESSION_TYPE",
            "XDG_SESSION_CLASS",
            "XDG_SESSION_DESKTOP",
            "XDG_SESSION_ID",
            "DESKTOP_SESSION",
            "GDMSESSION",
            "GNOME_SHELL_SESSION_MODE",
            "GNOME_DESKTOP_SESSION_ID",
            "SESSION_MANAGER",
            "SSH_ASKPASS_REQUIRE",
            "BYPASS_ENABLED",
        ] {
            assert!(!secret_name(name), "{name}");
        }
        for name in [
            "SESSION_TOKEN",
            "ACCESSTOKEN",
            "AUTHTOKEN",
            "REFRESHTOKEN",
            "IDTOKEN",
            "SESSIONTOKEN",
            "App_IdToken",
            "App-SessionToken",
            "APP_SECRET",
            "API_KEY",
            "APP_PASS",
            "APP_PASSWD",
            "APP_PASSWORD",
            "APP_PASSPHRASE",
        ] {
            assert!(secret_name(name), "{name}");
        }
    }

    #[test]
    fn lerr1_stderr_redacts_compound_token_values() {
        let paths = [None, None, None];
        for (name, value) in [
            ("IDTOKEN", "ivorygem"),
            ("SESSIONTOKEN", "opalgem"),
            ("App_IdToken", "amberdot"),
            ("App-SessionToken", "peachdot"),
        ] {
            assert_eq!(redact_stderr_line(value, &paths, &[]), value);
            let secrets = stderr_secret_values([(name.into(), value.into())]);
            assert_eq!(secrets, [value], "{name}");
            assert_eq!(redact_stderr_line(value, &paths, &secrets), "[redacted]");
        }
    }

    #[test]
    fn lerr1_stderr_redacts_overlapping_values_and_preserves_profile_flags() {
        let paths = [None, None, None];
        let secrets = stderr_secret_values(
            [
                ("APP_SECRET", "fixture credential\nseparate credential line"),
                ("SESSION_TOKEN", "fixture credential suffix"),
                ("API_KEY", "data"),
                ("APP_PASSWORD", "1\nroot\nauto\nx11"),
                ("XDG_SESSION_CLASS", "user"),
                ("DESKTOP_SESSION", "ubuntu"),
            ]
            .map(|(key, value)| (key.into(), value.into())),
        );
        assert_eq!(
            secrets,
            [
                "fixture credential suffix",
                "separate credential line",
                "fixture credential",
                "data"
            ]
        );
        let line = "Details at step 1: fixture credential suffix and separate credential line; \
                    --user-data-dir='Profile One' --profile-directory='Profile Two' \
                    --ozone-platform=x11 Cannot run in user namespace on ubuntu as root in auto mode";
        assert_eq!(
            redact_stderr_line(line, &paths, &secrets),
            "Details at step 1: [redacted] and [redacted]; --user-data-dir=[profile] --profile-directory=[profile] \
             --ozone-platform=x11 Cannot run in user namespace on ubuntu as root in auto mode"
        );
    }

    #[test]
    #[ignore = "requires installed Google Chrome and Xvfb on a private display"]
    fn lerr1_browser_prespawn_failure_preserves_reason() {
        let _serial = serial();
        let display = x11::tests::TestDisplay::new();
        let work = work();
        let chrome = crate::profile::browser_identity("google-chrome").unwrap();
        for (deadline, reason) in [
            (Instant::now(), "deadline"),
            (Instant::now() + FIXTURE_READY, "display_occupied"),
        ] {
            let mut owned = Owned::new(&work, display.identity().0).unwrap();
            let failure = owned.open_owned_browser_until(
                None,
                "about:blank",
                "640x480x24",
                &chrome,
                &mut None,
                false,
                None,
                false,
                ProfileStartup {
                    deadline,
                    seed_home: None,
                },
            );
            let fault = failure.err().expect("startup should fail before spawn");
            assert!(owned.children.is_empty());
            owned.rollback().unwrap();
            assert_eq!(fault.code, reason);
            if reason == "display_occupied" {
                let detail: Value = serde_json::from_str(&fault.detail).unwrap();
                assert_eq!(detail["reason"], reason);
                assert!(detail.get("child_stderr_tail").is_none());
            }
        }
        fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn mu29_silent_browser_launcher_exit_has_diagnostic() {
        let _serial = serial();
        let work = work();
        let launcher = work.join("chrome");
        fs::write(&launcher, b"#!/bin/sh\nulimit -c 0\nkill -TRAP $$\n").unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        let mut owned = Owned::new(&work, 159).unwrap();
        owned
            .launch_application(Command::new(&launcher).env_clear().current_dir(&work))
            .unwrap();
        let group = owned.children.last().unwrap();
        let until = Instant::now() + FIXTURE_READY;
        while !group.exited().unwrap() {
            in_time(until, "fixture_launcher_alive").unwrap();
            retry_poll(until);
        }
        let fault = with_launch_stderr(
            Fault::refuse("launcher_exited"),
            "browser_launch",
            Some(group),
        );
        owned.rollback().unwrap();
        fs::remove_dir_all(work).unwrap();
        let detail: Value = serde_json::from_str(&fault.detail).unwrap();
        assert_eq!(detail["reason"], "launcher_exited");
        assert_eq!(detail["exit_status"], -Signal::TRAP.as_raw());
        assert_eq!(
            detail["child_stderr_tail"],
            "[launcher exited without captured stderr]"
        );
    }

    // The installed issue_16 guard invokes this ID on the plain Product checkout.
    #[test]
    #[ignore = "requires installed Google Chrome and Xvfb on a private display"]
    fn natp_browser_exit_timeout_and_unproved_cleanup() {
        let _serial = serial();
        let display = x11::tests::TestDisplay::new();
        let x = display.connect();
        let work = work();
        let mut expired = Owned::new(&work, display.identity().0).unwrap();
        let mut profile = expired.fresh_browser_profile().unwrap();
        let mut cmd = Command::new("/bin/sleep");
        cmd.env_clear().arg("30");
        let fault = expired
            .launch_profile(&mut profile, &x, cmd, Instant::now(), None)
            .unwrap_err();
        let spawned = !expired.children.is_empty();
        expired.rollback().unwrap();
        assert_eq!(fault.code, "browser_window_timeout");
        assert!(!spawned, "an expired startup spawned a child");

        let root_refusal = "Running as root without --no-sandbox is not supported";
        let timestamp = format!(
            "{:02}{:02}/{:02}{:02}{:02}.{:06}",
            12, 16, 2, 39, 52, 123456
        );
        let prefix =
            format!("[1234:1234:{timestamp}:ERROR:zygote_host_impl_linux.cc(100)] {root_refusal}");
        let diagnostic = format!("{prefix} See [path].");
        let fake_browser =
            format!("printf '%s\\n\\n\\n' '{prefix} See https://crbug.com/638180.' >&2; exit 1");
        for (command, budget, reason, exit, stderr) in [
            (
                "exit 37",
                FIXTURE_READY,
                "launcher_exited",
                Some(37),
                "[launcher exited without captured stderr]",
            ),
            (
                &fake_browser,
                FIXTURE_READY,
                "launcher_exited",
                Some(1),
                &diagnostic,
            ),
            (
                "exec sleep 30",
                Duration::from_millis(80),
                "browser_window_timeout",
                None,
                "",
            ),
        ] {
            let mut owned = Owned::new(&work, display.identity().0).unwrap();
            let mut profile = owned.fresh_browser_profile().unwrap();
            owned.profile = Some(profile.clone());
            owned.profile_lease = Some(profile.lease().unwrap());
            let mut cmd = Command::new("/bin/sh");
            cmd.env_clear().args(["-c", command]);
            let started = Instant::now();
            let fault = owned
                .launch_profile(&mut profile, &x, cmd, started + budget, None)
                .unwrap_err();
            assert!(started.elapsed() < FIXTURE_READY);
            let child = owned.profile_group().unwrap();
            let pid = child.child.id();
            let detail = with_launch_stderr(fault, "browser_launch", Some(child));
            let detail: Value = serde_json::from_str(&detail.detail).unwrap();
            assert_eq!(detail["reason"], reason);
            assert_eq!(detail["exit_status"], json!(exit));
            assert_eq!(detail["child_stderr_tail"], stderr);

            let held = work.join("held");
            fs::rename(&owned.dir, &held).unwrap();
            fs::create_dir(&owned.dir).unwrap();
            fs::write(owned.dir.join("foreign"), b"untouched").unwrap();
            assert_eq!(owned.rollback().unwrap_err().rc, 3);
            assert!(owned.has_custody(true));
            assert_eq!(fs::read(owned.dir.join("foreign")).unwrap(), b"untouched");
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
            fs::remove_dir_all(&owned.dir).unwrap();
            fs::rename(held, &owned.dir).unwrap();
            owned.rollback().unwrap();
            assert!(!owned.has_custody(true));
            assert!(!owned.dir.exists());
        }
        fs::remove_dir_all(work).unwrap();
    }

    pub(crate) fn custody(work: &Path) -> Display {
        DisplayCustody::new(Owned::new(work, 200).unwrap(), "1024x768x24".into())
    }

    pub(crate) fn authenticated_custody(display: &x11::tests::TestDisplay) -> Display {
        let custody = custody(&display.work);
        {
            let mut d = custody.lock().unwrap();
            (d.server.display, d.cookie, d.pid) = display.identity();
        }
        custody
    }

    #[test]
    fn game1_fixed_game_wrappers_pin_the_elf_and_refuse_other_targets() {
        let dir = work();
        let path = dir.join("launcher");
        let audit = |bytes: &str| {
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            let file = fs::File::open(&path).unwrap();
            let image = FileIdentity::new(path.clone(), &file.metadata().unwrap());
            ProgramExecutable::game_wrapper(image, file, &program_roots())
        };
        for (script, interpreter) in [
            ("#!/bin/sh\nexec /usr/bin/true \"$@\"\n", "posix_sh"),
            ("#!/usr/bin/perl\nexec '/usr/bin/true', @ARGV;\n", "perl"),
        ] {
            let admitted = audit(script).unwrap();
            let pin = admitted.owner.image.launcher.as_ref().unwrap();
            let expected = fs::read("/usr/bin/true").unwrap();
            assert_eq!(
                pin.script.sha256.as_deref(),
                Some(digest(script.as_bytes()).as_str())
            );
            assert_eq!(
                pin.owner.sha256.as_deref(),
                Some(digest(&expected).as_str())
            );
            assert_eq!(pin.interpreter_kind, interpreter);
            assert_eq!(
                admitted.launch_image().image.path,
                Path::new("/usr/bin/true")
            );
            assert!(admitted.command().status().unwrap().success());
        }
        let alias = audit("#!/bin/sh\nexec /bin/bash \"$@\"\n").unwrap();
        let output = alias
            .command()
            .args(["-c", "printf %s \"$0\""])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"/bin/bash");
        let outside = dir.join("untrusted-target");
        fs::copy("/usr/bin/true", &outside).unwrap();
        for (script, detail) in [
            (
                format!("#!/bin/sh\nexec {} \"$@\"\n", outside.display()),
                "unaudited_target_outside_program_roots",
            ),
            (
                "#!/bin/sh\nprintf side-effect\nexec /usr/bin/true \"$@\"\n".into(),
                "unaudited_wrapper",
            ),
            (
                "#!/bin/sh\nexec /usr/bin/zless \"$@\"\n".into(),
                "unaudited_wrapper_target",
            ),
        ] {
            let error = audit(&script).err().unwrap();
            assert_eq!(
                (error.code.as_str(), error.detail.as_str()),
                (LAUNCH_POLICY, detail)
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn program_join_geometry_and_limit() {
        assert_eq!(screen("1280x900x24").unwrap(), "1280x900x24");
        for bad in [
            "1280x900",
            "1280x900x16",
            "0x9x24",
            "01x9x24",
            "32768x1x24",
            "+1x1x24",
        ] {
            assert_eq!(screen(bad).unwrap_err().code, "invalid_screen", "{bad}");
        }
        assert_eq!(screen("32767x32767x24").unwrap_err().code, "invalid_extent");
        let work = work();
        let d = custody(&work);
        let mut c = d.lock().unwrap();
        let asked = c.admit(&work.join("a"), Some("1280x900x24"));
        assert_eq!(asked.unwrap_err().code, "screen_mismatch");
        c.admit(&work.join("a"), Some("1024x768x24")).unwrap();
        c.admit(&work.join("b"), None).unwrap();
        assert_eq!(c.members.len(), 2);
        let argv = |argv: &[&str]| {
            let argv = argv.iter().map(|a| a.to_string()).collect();
            Launch::Argv { argv }.check().map_err(|e| e.code)
        };
        assert!(argv(&["/usr/bin/xclock", "-digital"]).is_ok());
        let long = "a".repeat(8192);
        for bad in [
            &[][..],
            &["xclock"],
            &["/bin/x\0"],
            &["/bin/x", &long],
            &["/x"; 129],
        ] {
            assert_eq!(argv(bad).unwrap_err(), "invalid_arguments");
        }
        let open = Some("../note.txt".into());
        assert_eq!(
            Launch::Gedit { open }.check().unwrap_err().code,
            "invalid_seed"
        );
        c.server.rollback().unwrap();
        drop(c);
        fs::remove_dir_all(&work).unwrap();
    }

    fn in_partial_close_child(case: &str) -> bool {
        // The real census inspects the whole process. Run this case in a process
        // without the unrelated children of the other graphical tests.
        const ISOLATED: &str = "STANDPOINT_TEST_ISOLATED_PARTIAL_CLOSE";
        if std::env::var_os(ISOLATED).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &format!("environment::tests::{case}")])
                .env(ISOLATED, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return false;
        }
        true
    }

    #[test]
    fn program_partial_close_retry() {
        if !in_partial_close_child("program_partial_close_retry") {
            return;
        }
        let _serial = serial();
        let work = work();
        let d = custody(&work);
        let server = d.lock().unwrap().server.dir.clone();
        let instance = || {
            let mut env = Owned::new(&work, 200).unwrap();
            d.lock().unwrap().admit(&env.dir, None).unwrap();
            let baseline = adoptees().unwrap().into_iter().map(|(p, t, _)| (p, t));
            env.program = Some(Program::new(Some(d.clone()), baseline.collect()));
            env
        };
        let (mut a, mut b) = (instance(), instance());
        let revision = || d.lock().unwrap().revision;
        let joined = revision();
        let first = a.rollback().unwrap();
        assert!(revision() > joined);
        assert_eq!(first["outcome"], "retained");
        assert_eq!(first["display_clean"], false);
        assert!(!a.has_custody(true) && !a.dir.exists() && server.exists());
        // The last member keeps its membership while the server staging is unproved.
        let retired = revision();
        fs::set_permissions(&server, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(b.rollback().is_err());
        assert!(b.has_custody(true) && b.owns_display(200));
        assert!(revision() > retired);
        fs::set_permissions(&server, fs::Permissions::from_mode(0o700)).unwrap();
        let last = b.rollback().unwrap();
        assert_eq!(last["outcome"], "closed");
        assert_eq!(last["display_clean"], true);
        assert!(!b.has_custody(true) && !server.exists());
        fs::remove_dir_all(&work).unwrap();
        audtmp2_program_cleanup_retry();
    }

    fn audtmp2_program_cleanup_retry() {
        for shared in [false, true] {
            let fixture = ShortBusFixture::new();
            let display = 145;
            let d = DisplayCustody::new(
                Owned::new(&fixture.work, display).unwrap(),
                "640x480x24".into(),
            );
            let member = || {
                let mut owned = fixture.owned(display);
                d.lock().unwrap().admit(&owned.dir, None).unwrap();
                let baseline = adoptees().unwrap().into_iter().map(|(p, t, _)| (p, t));
                let mut program = Program::new(Some(d.clone()), baseline.collect());
                program.exchange = Some(owned.directory.try_clone().unwrap());
                owned.program = Some(program);
                assert!(owned.owns_display(display));
                owned
            };
            let mut owned = member();
            let mut peer = shared.then(member);
            let remaining: Vec<_> = peer.iter().map(|p| p.dir.clone()).collect();
            let before = d.lock().unwrap().revision;
            assert!(d.lock().unwrap().members.contains_key(&owned.dir));
            let error = fixture.fail_open(|| owned.allocate_bus_socket().unwrap_err());

            let released = || {
                let c = d.lock().unwrap();
                assert_eq!(
                    c.members.keys().cloned().collect::<Vec<_>>(),
                    remaining,
                    "failed Program retained display membership"
                );
                assert_eq!(c.server.dir.exists(), shared);
                c.revision
            };
            assert_sticky_bus_rollback(&mut owned, &error);
            let after = released();
            assert!(after > before);
            assert!(owned.staging_removed && !owned.dir.exists());
            assert!(!owned.owns_display(display));
            let program = owned.program.as_ref().unwrap();
            assert!(
                program.display.is_none()
                    && program.exchange.is_none()
                    && program.escaped.is_empty()
            );

            assert_sticky_bus_rollback(&mut owned, &error);
            assert_eq!(released(), after);
            assert!(owned.staging_removed && !owned.dir.exists());
            if let Some(peer) = &mut peer {
                assert!(peer.owns_display(display) && peer.dir.is_dir());
                let receipt = peer.rollback().unwrap();
                assert_eq!(receipt["outcome"], "closed");
                let c = d.lock().unwrap();
                assert!(c.members.is_empty() && !c.server.dir.exists());
                assert!(!peer.has_custody(true));
            }
        }
    }

    #[test]
    fn audtmp2_live_bus_rollback() {
        if !in_partial_close_child("audtmp2_live_bus_rollback") {
            return;
        }
        let _serial = serial();
        let (display, _reservation) = natp_display();
        let fixture = ShortBusFixture::new();
        // Even a parent-red run must reap the Xvfb started by this fixture.
        struct LiveProgram(Owned);
        impl Drop for LiveProgram {
            fn drop(&mut self) {
                self.0.external_tmp_cleanup_error.take();
                if let Err(error) = self.0.rollback() {
                    assert!(thread::panicking(), "live fixture cleanup failed: {error}");
                }
            }
        }
        let mut live = LiveProgram(fixture.owned(display));
        let owned = &mut live.0;
        let launch = Launch::Argv {
            argv: vec!["/bin/true".into()],
        };
        x11::deadline(Instant::now() + FIXTURE_READY);
        let error = fixture.fail_open(|| {
            owned
                .open_program(Seat::New("640x480x24".into()), &launch, None, None)
                .err()
                .expect("Program launch succeeded despite the injected bus fault")
        });
        assert!(owned.owns_display(display) && owned.children.is_empty());
        let d = owned
            .program
            .as_ref()
            .unwrap()
            .display
            .as_ref()
            .unwrap()
            .clone();
        let (pid, birth) = d.lock().unwrap().pid;
        assert_eq!(x11::start(pid).ok(), Some(birth));
        let socket = x11::xsocket(display);
        let lock = PathBuf::from(format!("/tmp/.X{display}-lock"));
        assert!(socket.exists());

        assert_sticky_bus_rollback(owned, &error);
        assert_ne!(x11::start(pid).ok(), Some(birth), "Xvfb survived rollback");
        assert!(owned.staging_removed && !owned.dir.exists());
        assert!(!owned.owns_display(display) && !socket.exists() && !lock.exists());
        let c = d.lock().unwrap();
        assert!(c.members.is_empty() && !c.server.dir.exists());
        assert_eq!(c.server.reaped, [json!({"pid": pid, "start_time": birth})]);
        let revision = c.revision;
        drop(c);
        assert_sticky_bus_rollback(owned, &error);
        assert_eq!(d.lock().unwrap().revision, revision);
    }

    #[test]
    fn perf12_close_rejects_stale_child_identity_and_wrong_group() {
        let _serial = serial();
        let work = work();
        let mut env = Owned::new(&work, 200).unwrap();
        let (pid, birth) = env.launch(Command::new("/bin/sleep").arg("30")).unwrap();
        let (sibling, sibling_birth) = env.launch(Command::new("/bin/sleep").arg("30")).unwrap();
        let group = &mut env.children[0];
        let pgid = group.pgid;
        group.since = Some(birth.wrapping_add(1));
        let stale = group.close();
        let after_stale = x11::start(pid).ok();
        if stale.is_err() {
            group.since = Some(birth);
            group.pgid = Pid::from_raw(sibling as i32).unwrap();
            let wrong_group = group.close();
            group.pgid = pgid;
            assert!(wrong_group.is_err());
            assert_eq!(x11::start(sibling).ok(), Some(sibling_birth));
        }
        env.rollback().unwrap();
        fs::remove_dir_all(&work).unwrap();
        assert!(stale.is_err());
        assert_eq!(after_stale, Some(birth));
    }

    #[test]
    fn perf12_close_escalates_and_reaps_the_owned_child() {
        let _serial = serial();
        let work = work();
        let mut env = Owned::new(&work, 200).unwrap();
        let (pid, birth) = env
            .launch(
                Command::new("/bin/sh")
                    .args(["-c", "trap '' TERM; echo ready; exec /bin/sleep 30"])
                    .stdout(Stdio::piped()),
            )
            .unwrap();
        let group = &mut env.children[0];
        let ready = child_first_line(&mut group.child, 16).unwrap();
        assert_eq!(
            ready.recv_timeout(Duration::from_secs(2)).unwrap(),
            "ready\n"
        );
        let start = Instant::now();
        let closed = env.rollback().unwrap();
        assert!(start.elapsed() >= Duration::from_secs(2));
        assert_eq!(closed["reaped"], json!([{"pid":pid,"start_time":birth}]));
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert!(!env.has_custody(true));
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn perf12_close_wait_wakes_between_checks_without_reaping() {
        let _serial = serial();
        let work = work();
        let mut env = Owned::new(&work, 200).unwrap();
        let pidfds = pidfd_open(
            Pid::from_raw(std::process::id() as i32).unwrap(),
            PidfdFlags::empty(),
        )
        .is_ok();
        let mut trials = 0;
        for use_pidfd in [true, false] {
            if use_pidfd && !pidfds {
                continue;
            }
            let (pid, birth) = env
                .launch(
                    Command::new("/bin/sh")
                        .args(["-c", "read line; exit 0"])
                        .stdin(Stdio::piped()),
                )
                .unwrap();
            let group = env.children.last_mut().unwrap();
            let handle = use_pidfd.then(|| recorded_pidfd(group.pgid, birth).unwrap());
            let mut input = group.child.stdin.take().unwrap();
            let let_exit = thread::spawn(move || {
                thread::sleep(Duration::from_millis(15));
                writeln!(input, "exit").unwrap();
            });
            let tick = Duration::from_secs(1);
            let began = Instant::now();
            assert!(
                group
                    .wait_exit(handle.as_ref(), began + tick * 2, tick)
                    .unwrap()
            );
            assert_eq!(began.elapsed() < tick, use_pidfd);
            let_exit.join().unwrap();
            // Readiness and WNOWAIT must leave the child's identity pinned until group drain.
            assert_eq!(x11::start(pid).unwrap(), birth);
            assert_eq!(group.exit_code().unwrap(), Some(0));
            trials += 1;
        }
        let closed = env.rollback().unwrap();
        assert_eq!(closed["reaped"].as_array().unwrap().len(), trials);
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn perf12_close_retains_custody_for_unreaped_group_member() {
        let _serial = serial();
        let work = work();
        let mut env = Owned::new(&work, 200).unwrap();
        let (pid, _) = env.launch(Command::new("/bin/sleep").arg("30")).unwrap();
        // The helper remains outside the group and keeps its exited child unreaped until EOF.
        let mut parent = Command::new("/usr/bin/python3")
            .env_clear()
            .args([
                "-IBc",
                r#"
import os, sys
child = os.fork()
if child == 0:
    os.setpgid(0, int(sys.argv[1]))
    os._exit(0)
os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
print(child, flush=True)
sys.stdin.read()
os.waitpid(child, 0)
"#,
                &pid.to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let child = child_first_line(&mut parent, 32)
            .unwrap()
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        let child: u32 = child.trim().parse().unwrap();
        let birth = x11::start(child).unwrap();
        let pending = env.rollback();
        let still_owned = env.has_custody(true) && env.dir.exists();
        let still_unreaped = x11::start(child).ok() == Some(birth);
        assert!(parent.wait().unwrap().success());
        env.rollback().unwrap();
        assert!(!env.has_custody(true));
        fs::remove_dir_all(&work).unwrap();
        assert_eq!(pending.unwrap_err().code, "cleanup_unproved");
        assert!(still_owned && still_unreaped);
    }

    #[test]
    fn program_escape_unproved() {
        let _serial = serial();
        let detached = || {
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("30").env_clear().process_group(0).spawn().unwrap()
        };
        // A detached child the host had before launch is outside the instance's census.
        let mut earlier = detached();
        let work = work();
        let mut env = Owned::new(&work, 200).unwrap();
        let baseline = adoptees().unwrap().into_iter();
        env.program = Some(Program::new(
            None,
            baseline.map(|(p, t, _)| (p, t)).collect(),
        ));
        // A later one escaped, whatever its environment names: this one has no HOME at all.
        let mut child = detached();
        let id = (child.id() as i32, x11::start(child.id()).unwrap());
        let pending = env.rollback();
        let live_after_rollback = x11::start(child.id()).ok();
        let escaped = env.program.as_ref().unwrap().escaped.clone();
        let retained = env.has_custody(true) && env.dir.exists();
        child.kill().unwrap();
        let stat = format!("/proc/{}/stat", id.0);
        let until = Instant::now() + Duration::from_secs(5);
        while !fs::read_to_string(&stat).unwrap().contains(") Z ") {
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(5));
        }
        env.rollback().unwrap();
        // The census reaped the recorded escapee by identity, then staging went.
        assert!(!Path::new(&stat).exists() && child.wait().is_err());
        assert!(!env.has_custody(true) && !env.dir.exists());
        earlier.kill().unwrap();
        earlier.wait().unwrap();
        fs::remove_dir_all(&work).unwrap();
        assert_eq!(live_after_rollback, Some(id.1));
        assert_eq!(pending.unwrap_err().code, "cleanup_unproved");
        assert_eq!(escaped, [id]);
        assert!(retained, "staging was released while the escapee was alive");
    }
}

#[cfg(test)]
type StartupDisplayBarrier = std::cell::RefCell<Option<Box<dyn FnOnce(Instant, &Path)>>>;

#[cfg(test)]
type StartupProgramBarrier = std::cell::RefCell<Option<Box<dyn FnOnce(u32, u32)>>>;

#[cfg(test)]
type ProgramSelectionObserver = std::cell::RefCell<Option<Box<dyn FnMut(&X, u32)>>>;

#[cfg(test)]
thread_local! {
    pub(crate) static BEFORE_STARTUP_DISPLAY_SPAWN: StartupDisplayBarrier = const { std::cell::RefCell::new(None) };
    pub(crate) static AUDISS39_STARTUP_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static AUDISS39_PROGRAM_SPAWNED: StartupProgramBarrier = const { std::cell::RefCell::new(None) };
    pub(crate) static AUDISS39_ROLLBACK_CUTOFF: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    static GTE_GROUP_BIRTH_ERROR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static GTE_CENSUS_READ_ERROR: std::cell::Cell<Option<(u32, Errno)>> = const { std::cell::Cell::new(None) };
    static GTE_PROGRAM_WINDOW: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
    static PROGRAM_SELECTED: ProgramSelectionObserver = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn gte_census_stat(pid: Pid, stat: io::Result<String>) -> io::Result<String> {
    match GTE_CENSUS_READ_ERROR.get() {
        Some((target, error)) if pid.as_raw_pid() as u32 == target => {
            Err(io::Error::from_raw_os_error(error.raw_os_error()))
        }
        _ => stat,
    }
}
