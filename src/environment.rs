use crate::{
    Fault, Result,
    budget::{Kind, RequestBudget},
    frame::digest,
    require, token,
    x11::{self, Witness, X},
};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, WaitOptions, getpgid, getpgrp, getuid,
    kill_process_group, pidfd_open, test_kill_process_group, waitid, waitpgid,
};
use rustix::{fs as fd, io::Errno};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{FileExt, FileTypeExt, OpenOptionsExt};
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
use x11rb::protocol::{xproto::*, xtest};

const SYSTEM_BIN: &str = "/usr/bin";
const SYSTEM_GAMES: &str = "/usr/games";
const DEPENDENCY_SCHEMA: &str = "standpoint.effective-dependencies/v1";
const UNIX_SOCKET_PATH_BYTES: usize = 108;
const BROWSER_WINDOW_TIMEOUT: Duration = Duration::from_secs(25);

struct ProfileStartup {
    deadline: Instant,
    seed_home: Option<PathBuf>,
}

impl ProfileStartup {
    fn current(kind: Kind) -> Self {
        Self {
            deadline: RequestBudget::current(kind).operation_deadline(),
            seed_home: std::env::var_os("HOME").map(PathBuf::from),
        }
    }
}

pub(crate) fn startup_span(seconds: f64) -> Duration {
    Duration::from_secs_f64(seconds * crate::budget::Calibration::process().scale())
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum OsKind {
    NotFound,
    PermissionDenied,
    InvalidInput,
    Unsupported,
    TimedOut,
    AlreadyExists,
    StorageFull,
    Other,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OsCause {
    kind: OsKind,
    errno: Option<i32>,
}

pub(crate) fn startup_io(error: impl Into<io::Error>) -> Fault {
    let error = error.into();
    let kind = match error.kind() {
        io::ErrorKind::NotFound => OsKind::NotFound,
        io::ErrorKind::PermissionDenied => OsKind::PermissionDenied,
        io::ErrorKind::InvalidInput => OsKind::InvalidInput,
        io::ErrorKind::Unsupported => OsKind::Unsupported,
        io::ErrorKind::TimedOut => OsKind::TimedOut,
        io::ErrorKind::AlreadyExists => OsKind::AlreadyExists,
        io::ErrorKind::StorageFull => OsKind::StorageFull,
        _ => OsKind::Other,
    };
    Fault::runtime(json!(OsCause {
        kind,
        errno: error.raw_os_error()
    }))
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

fn system_io(error: std::io::Error, reason: &str) -> Fault {
    match error.kind() {
        std::io::ErrorKind::NotFound
        | std::io::ErrorKind::NotADirectory
        | std::io::ErrorKind::PermissionDenied => Fault::refuse(reason),
        _ => Fault::runtime(error),
    }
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
        require(ok, reason).map_err(|mut fault| {
            if reason == "wrong_owner_or_mode" {
                fault.detail = format!(
                    "{reason}: {} uid={} mode={:04o}",
                    path.display(),
                    m.uid(),
                    m.mode() & 0o7777
                );
            }
            fault
        })
    }

    pub(crate) fn open(path: &Path, root: &Path, reason: &str) -> Result<(FileIdentity, fs::File)> {
        let real = path.canonicalize().map_err(|e| system_io(e, reason))?;
        require(real.starts_with(root), reason)?;
        // A private user namespace may represent the system installation's owner with an overflow UID.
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
            // A private mount layout can create ancestors above the system-owned dependency root.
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
        fd::accessat(
            fd::CWD,
            &self.path,
            fd::Access::EXEC_OK,
            fd::AtFlags::EACCESS,
        )
        .map_err(|e| system_io(e.into(), reason))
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
        let root = Path::new(SYSTEM_BIN);
        let path = root.join(name);
        let binary = Self::open(&path, root, reason)?;
        require(binary.image.path == path, reason)?;
        Ok(binary)
    }

    pub(crate) fn open(path: &Path, root: &Path, reason: &str) -> Result<Self> {
        let (image, file) = FileIdentity::open(path, root, reason)?;
        Self::from_file(image, file, reason)
    }

    fn from_file(image: FileIdentity, mut file: fs::File, reason: &str) -> Result<Self> {
        crate::native::check_elf(&mut file, true)
            .map_err(|e| if e.rc == 2 { Fault::refuse(reason) } else { e })?;
        image.executable(reason)?;
        image.unchanged(reason)?;
        Ok(Self { image, file })
    }

    pub(crate) fn command(&self) -> Command {
        // Keep this file open through spawn. The kernel opens the same image before closing it.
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
        let path = self.path();
        let executable = Executable::open(&path, Path::new(self.0), LAUNCH_POLICY)?;
        require(executable.image.path == path, LAUNCH_POLICY)?;
        Ok(executable)
    }
}

#[derive(Clone, Copy)]
enum InterpreterKind {
    Python3,
    PosixSh,
}

impl InterpreterKind {
    fn name(self) -> &'static str {
        match self {
            Self::Python3 => "python3",
            Self::PosixSh => "posix_sh",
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

    fn bus_name(&self) -> Option<&'static str> {
        match self.mode {
            LauncherMode::PrivateBus(name) => Some(name),
            LauncherMode::Direct { .. } => None,
        }
    }
}

fn launch_policy_detail(detail: &str) -> Fault {
    Fault {
        detail: detail.into(),
        ..Fault::refuse(LAUNCH_POLICY)
    }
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
    spec: &'static AuditedLauncher,
    script: fs::File,
    interpreter: Executable,
    companion: Executable,
}

struct ProgramExecutable {
    owner: Executable,
    launcher: Option<LauncherFiles>,
}

impl ProgramExecutable {
    fn launch_image(&self) -> &Executable {
        match &self.launcher {
            Some(files) if matches!(files.spec.mode, LauncherMode::Direct { .. }) => {
                &files.companion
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
        require(
            script.read_exact_at(&mut header, 0).is_ok()
                && header.strip_suffix(b"\n") == Some(spec.shebang.as_bytes()),
            "unsupported_launch_policy",
        )
        .map_err(|_| launch_policy_detail("unexpected_launcher_interpreter"))?;
        require(
            script_pin.sha256.as_deref() == Some(spec.script_sha256),
            LAUNCH_POLICY,
        )
        .map_err(|_| launch_policy_detail("unaudited_launcher_revision"))?;

        let interpreter =
            Executable::open(spec.interpreter(), Path::new(SYSTEM_BIN), LAUNCH_POLICY)?;
        let name = interpreter
            .image
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        require(spec.interpreter_kind.accepts(name), LAUNCH_POLICY)
            .map_err(|_| launch_policy_detail("unexpected_launcher_interpreter"))?;
        let companion = spec.companion.executable()?;
        let mut owner = spec.owner.executable()?;
        owner.image.launcher = Some(Box::new(LauncherIdentity {
            script: script_pin,
            interpreter: LauncherFile::executable(&interpreter)?,
            companion: LauncherFile::executable(&companion)?,
            owner: LauncherFile::executable(&owner)?,
            interpreter_kind: spec.interpreter_kind.name().into(),
            bus_name: spec.bus_name().map(str::to_owned),
        }));
        Ok(Self {
            owner,
            launcher: Some(LauncherFiles {
                spec,
                script,
                interpreter,
                companion,
            }),
        })
    }

    fn check(&self, exe: &str) -> Result<()> {
        let spec = self.launcher.as_ref().map(|files| files.spec);
        let (path, _) = program_path(exe, &program_roots(), spec.map(|spec| spec.script))
            .map_err(|_| Fault::refuse(REPLACED))?;
        if let Some((files, proof)) = self
            .launcher
            .as_ref()
            .zip(self.owner.image.launcher.as_ref())
        {
            require(path == proof.script.image.path, REPLACED)?;
            let interpreter = files
                .spec
                .interpreter()
                .canonicalize()
                .map_err(|e| system_io(e, REPLACED))?;
            require(interpreter == proof.interpreter.image.path, REPLACED)?;
            proof.script.check(&files.script)?;
            proof.interpreter.check(&files.interpreter.file)?;
            proof.companion.check(&files.companion.file)?;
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

fn program_roots_on_disk(roots: &[&Path]) -> Result<BTreeSet<PathBuf>> {
    let mut canonical = BTreeSet::new();
    for root in roots {
        match root.canonicalize() {
            Ok(path) => {
                canonical.insert(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(system_io(e, "unsupported_launch_policy")),
        }
    }
    require(!canonical.is_empty(), "unsupported_launch_policy")?;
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
            "unsupported_launch_policy",
        )?;
        vec![path.to_owned()]
    } else {
        canonical.iter().map(|root| root.join(path)).collect()
    };
    let mut matches = BTreeMap::new();
    for entry in entries {
        let real = match entry.canonicalize() {
            Ok(real) => real,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(system_io(e, "unsupported_launch_policy")),
        };
        // Audited launchers can have pinned targets outside the program roots.
        // Entries from the games directory use the ordinary root boundary.
        let root = if let Some(script) = script
            && !entry.starts_with(SYSTEM_GAMES)
        {
            require(real == script.path(), LAUNCH_POLICY)
                .map_err(|_| launch_policy_detail("unexpected_launcher_path"))?;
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
        return Err(launch_policy_detail("unaudited_wrapper"));
    }
    let owner = Executable::from_file(image, file, LAUNCH_POLICY)?;
    Ok(ProgramExecutable {
        owner,
        launcher: None,
    })
}

/// Inspect the installed executable selected by argv without starting a process.
pub fn resolve_program(argv: &[String]) -> Result<FileIdentity> {
    Ok(program_executable(argv)?.owner.image)
}

fn pin_program(argv: &[String], expected: &FileIdentity) -> Result<ProgramExecutable> {
    program_argv(argv)?;
    let binary = program_executable(argv).map_err(|error| {
        if error.rc == 2 {
            Fault::refuse("executable_replaced")
        } else {
            error
        }
    })?;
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
                && fd::accessat(
                    fd::CWD,
                    entry.path(),
                    fd::Access::EXEC_OK,
                    fd::AtFlags::EACCESS,
                )
                .is_ok()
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
    report["chrome"] = crate::profile::chrome_dependency();
    report
}

fn present(path: &Path) -> std::io::Result<bool> {
    Ok(crate::profile::optional_meta(path)?.is_some())
}

fn reap_profile_crashpad(root: &Path) -> Result<()> {
    let mut database = OsString::from("--database=");
    database.push(root.join("Crash Reports"));
    let until = Instant::now() + Duration::from_secs(2);
    // Crashpad detaches from Chrome's group and the resident adopts it.
    for pid in host_children()? {
        let proc = PathBuf::from(format!("/proc/{pid}"));
        match fs::read_to_string(proc.join("comm")) {
            Ok(comm) if comm.trim() == "chrome_crashpad" => (),
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
        let handle = match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(handle) => handle,
            Err(Errno::SRCH) => continue,
            Err(e) => return Err(e.into()),
        };
        let args = match fs::read(proc.join("cmdline")) {
            Ok(args) => args,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        // An empty command line identifies an exited helper. A running
        // helper for another clone must be left alone.
        if !args.is_empty() && !args.split(|&b| b == 0).any(|a| a == database.as_bytes()) {
            continue;
        }
        loop {
            match waitid(
                WaitId::PidFd(handle.as_fd()),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
            ) {
                Ok(Some(_)) | Err(Errno::CHILD | Errno::SRCH) => break,
                Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(5)),
                Ok(None) => return Err(Fault::cleanup("profile crash handler still running")),
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

/// Every host thread's children. The host is a child subreaper, so it adopts detached
/// descendants.
fn host_children() -> Result<Vec<Pid>> {
    process_children(Path::new("/proc/self"))
}

fn process_children(proc: &Path) -> Result<Vec<Pid>> {
    let mut pids = vec![];
    for task in fs::read_dir(proc.join("task"))? {
        let children = match fs::read_to_string(task?.path().join("children")) {
            Ok(children) => children,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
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
// A managed client has WM_STATE; a bare client is a root child. Stop at
// client boundaries so toolkit children cannot masquerade as top-levels.
pub(crate) fn profile_clients(x: &X, pid: u32, birth: u64) -> Result<Vec<Witness>> {
    let role = x.intern_atom(true, b"WM_WINDOW_ROLE")?.reply()?.atom;
    let mut result = vec![];
    clients(x, |id| match x11::witness(x, id, pid, birth) {
        Ok(w) => {
            // For a bare X server, confirm this is a browser toplevel.
            // On a reparenting WM, WM_STATE identifies the client instead of its frame.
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
    // Only the first open may focus, and only from a neutral display.
    let focus = x.get_input_focus()?.reply()?.focus;
    if fresh && (focus <= 1 || focus == x11::root(x)) {
        x.set_input_focus(InputFocus::PARENT, xid, 0u32)?.check()?;
    }
    Ok(())
}

fn ready_program_window(x: &X, main: &Witness, fresh: bool) -> Result<(Witness, String)> {
    // Keep ownership, viewability, and focus checks on the same live window while
    // allowing its geometry and class to change between selection and readiness.
    x11::grabbed(x, || {
        let owner = (main.pid, main.start_time, main.executable.clone());
        let ready = x11::drawable(x, main.xid, owner, false, true)?;
        require(x11::primary(x, ready.xid)?, "window_unproved")?;
        focus_program_window(x, ready.xid, fresh)?;
        let title = x11::title(x, ready.xid)?;
        Ok((ready, title))
    })
    .map_err(|error| {
        if racing(&error) || error.code == "invalid_transient" {
            Fault::refuse("window_unproved")
        } else {
            error
        }
    })
}

/// Walk candidate client windows; `claim` returns true for a client it recognises,
/// whose subtree is then skipped.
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
    let mut listed = std::collections::BTreeSet::new();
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

/// The golden standalone gedit recipe: private keyfile settings and no session or system bus.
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
    // A standalone editor uses a private settings tree and never activates the user's desktop.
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

fn wait_idle(profile: &crate::profile::Candidate, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    while profile.native_idle().is_err() {
        if Instant::now() >= end {
            return false;
        }
        thread::sleep(Duration::from_millis(25));
    }
    true
}

fn server_time(x: &X) -> Result<u32> {
    use x11rb::{connection::Connection, protocol::Event, wrapper::ConnectionExt as _};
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

// A process group led outside this PID namespace can be reported as zero.
fn in_profile_group(pid: Pid, group: Pid) -> bool {
    group.as_raw_pid() > 1
        && fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_pid()))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(')')?
                    .1
                    .split_whitespace()
                    .nth(2)?
                    .parse::<i32>()
                    .ok()
            })
            == Some(group.as_raw_pid())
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
    let mut fault = Fault::refuse(code);
    fault.detail = format!("display :{display}: {reason}");
    fault
}

impl Group {
    fn status(&self) -> Result<Option<rustix::process::WaitIdStatus>> {
        waitid(
            WaitId::Pid(self.pgid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        )
        .map_err(Fault::cleanup)
    }

    fn exited(&self) -> Result<bool> {
        Ok(self.status()?.is_some())
    }

    fn exit_code(&self) -> Result<Option<i32>> {
        Ok(self.status()?.and_then(|status| {
            status
                .exit_status()
                .or_else(|| status.terminating_signal().map(|n| -n))
        }))
    }

    fn check_display_running(&self, display: u16) -> Result<()> {
        if let Some(status) = self.status()? {
            let exit = status
                .exit_status()
                .or_else(|| status.terminating_signal().map(|n| -n))
                .map_or_else(|| "unavailable".into(), |n| n.to_string());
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

    fn close(&mut self) -> Result<()> {
        if !self.reaped {
            // The unreaped direct child pins the process group ID through the last signal.
            require(
                self.pgid.as_raw_pid() > 1
                    && getpgid(Some(self.pgid)).map_err(Fault::cleanup)? == self.pgid,
                "invalid_child_group",
            )?;
            let signal = |sig| match kill_process_group(self.pgid, sig) {
                Ok(()) | Err(Errno::SRCH) => Ok(()),
                Err(e) => Err(Fault::cleanup(e)),
            };
            signal(Signal::TERM)?;
            let until = Instant::now() + Duration::from_secs(2);
            while !self.exited()? && Instant::now() < until {
                thread::sleep(Duration::from_millis(10));
            }
            signal(Signal::KILL)?;
            let until = Instant::now() + Duration::from_secs(2);
            while !self.exited()? {
                if Instant::now() >= until {
                    return Err(Fault::cleanup("child termination unproved"));
                }
                thread::sleep(Duration::from_millis(5));
            }
            self.child.wait().map_err(Fault::cleanup)?;
            self.reaped = true;
        }
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match waitpgid(self.pgid, WaitOptions::NOHANG) {
                Ok(Some(_)) | Err(Errno::INTR) if Instant::now() < until => continue,
                Ok(Some(_)) | Err(Errno::INTR) => {
                    return Err(Fault::cleanup("child group reap timed out"));
                }
                Ok(None) | Err(Errno::CHILD) => (),
                Err(e) => return Err(Fault::cleanup(e)),
            }
            match test_kill_process_group(self.pgid) {
                Err(Errno::SRCH) => return Ok(()),
                Ok(()) if Instant::now() < until => thread::sleep(Duration::from_millis(5)),
                _ => return Err(Fault::cleanup("child group disappearance unproved")),
            }
        }
    }
}

pub(crate) fn browser_open_stage(mut error: Fault, stage: &str, exit_status: Option<i32>) -> Fault {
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
    }
    if error.code == "browser_window_timeout" {
        // Existing clients use this code to classify a proved open refusal.
        error.code = "window_profile_unproved".into();
    }
    error.detail = detail.to_string();
    error
}

fn create_private_directory(path: &Path) -> Result<fs::File> {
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
    let mode = fd::fstat(&parent).map_err(startup_io)?.st_mode & 0o7777;
    if mode & 0o2000 != 0 {
        let mut fault = Fault::refuse("staging_parent_unproved");
        fault.detail = format!("setgid staging parent (mode={mode:04o})");
        return Err(fault);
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
    let dir = fd::openat(
        &parent,
        name,
        fd::OFlags::RDONLY | fd::OFlags::DIRECTORY | fd::OFlags::NOFOLLOW | fd::OFlags::CLOEXEC,
        fd::Mode::empty(),
    )
    .map(fs::File::from)
    .map_err(startup_io)?;
    check_private_directory(path, &dir)?;
    Ok(dir)
}

fn check_private_directory(path: &Path, directory: &fs::File) -> Result<()> {
    let current = crate::profile::read_directory(path)?.metadata()?;
    let owned = directory.metadata()?;
    require(
        (current.dev(), current.ino()) == (owned.dev(), owned.ino())
            && current.uid() == getuid().as_raw()
            && current.mode() & 0o7777 == 0o700,
        "staging_replaced",
    )
}

fn remove_private_directory(path: &Path, directory: &fs::File) -> Result<()> {
    check_private_directory(path, directory)?;
    crate::profile::drain_directory(directory).map_err(Fault::cleanup)?;
    check_private_directory(path, directory)?;
    fs::remove_dir(path).map_err(Fault::cleanup)
}

static LAUNCHED: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

/// A program the host launches into an instance: an absolute argv or the gedit preset.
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

/// A run-owned seed directory, pinned by identity and the digest of its `manifest.json`.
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
        let name = e?.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            names.insert(name);
        }
    }
    Ok(names)
}

/// Copy the pinned seeds into the leased exchange in listed order; return their names.
fn stage_seeds(seeds: &SeedRef, exchange: &fs::File) -> Result<Vec<String>> {
    require(seeds.path.is_absolute(), "seed_mismatch")?;
    let source =
        crate::profile::read_directory(&seeds.path).map_err(|_| Fault::refuse("seed_mismatch"))?;
    let m = source.metadata()?;
    require(
        (m.dev(), m.ino()) == (seeds.dev, seeds.ino)
            && m.uid() == getuid().as_raw()
            && m.mode() & 0o077 == 0,
        "seed_mismatch",
    )?;
    // A FIFO or device in the seed directory must refuse, never block the host.
    let read = |name: &str, cap: u64| -> Result<Vec<u8>> {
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

/// A canonical `WxHx24` screen within signed X11 coordinate reach and the frame extent.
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

/// The shared private Xvfb. Instances are members; the last one to leave closes it.
pub(crate) struct DisplayCustody {
    server: Owned,
    screen: String,
    cookie: [u8; 16],
    pid: (u32, u64),
    /// Member instance directories and, once launched, their app groups.
    members: BTreeMap<PathBuf, Option<Pid>>,
    /// The HUMAN lease that holds display-wide input.
    input: Option<String>,
    /// The last explicit focus activation and the revision of display custody.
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

    /// Admit an instance before spawn: a join inherits the screen and waits out held input.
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
    /// Refuse AI input, activation and focus changes while a HUMAN lease holds the display.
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
    /// Whether a window-owning PID is in any member's app group.
    pub(crate) fn owns(&self, pid: u32) -> bool {
        self.members.values().flatten().any(|&g| member(pid, g))
    }
}

/// Where an instance runs: a new private display with this screen, or a member's display.
pub(crate) enum Seat<'a> {
    New(String),
    Join(Display, Option<&'a str>),
}

/// An instance's program custody beside its staging tree.
struct Program {
    display: Option<Display>,
    exchange: Option<fs::File>,
    /// Host adoptees before launch; any later one escaped this instance.
    baseline: BTreeSet<(i32, u64)>,
    escaped: Vec<(i32, u64)>,
    audited_launcher: bool,
}

impl Program {
    fn new(display: Option<Display>, baseline: BTreeSet<(i32, u64)>) -> Self {
        let (exchange, escaped) = (None, vec![]);
        Self {
            display,
            exchange,
            baseline,
            escaped,
            audited_launcher: false,
        }
    }
}

/// Whether a window-owning PID is in an instance's recorded app group.
pub(crate) fn member(pid: u32, group: Pid) -> bool {
    owned_profile_process(pid, group).is_ok()
}

/// The unique primary window, else the unique primary holding focus; None while none is mapped.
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
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let parent = stat
            .rsplit_once(')')?
            .1
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()?;
        let start = x11::start(parent).ok()?;
        if start > birth || ancestry.contains(&(parent, start)) {
            return None;
        }
        ancestry.push((parent, start));
    }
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
    require(Instant::now() < until, UNPROVED)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(async {
            tokio::time::timeout_at(until.into(), async {
                let stream = tokio::net::UnixStream::connect(socket).await?;
                let peer = stream.peer_cred()?;
                require(
                    peer.uid() == getuid().as_raw()
                        && peer.pid() == i32::try_from(bus.0).ok()
                        && x11::start(bus.0)? == bus.1,
                    UNPROVED,
                )?;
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
                            require(Instant::now() < until, UNPROVED)?;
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

fn libreoffice_profile(home: &Path) -> Result<()> {
    // The first-run tip covers Writer without an X11 transient link to its main window.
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

/// The cleared environment of a generic instance: private HOME and XDG trees, its display
/// and no system bus. Same-UID private state is isolation, not a sandbox.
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
    // Keep desktop integration helpers from escaping the owned app group.
    cmd.env("GIO_USE_VFS", "local")
        .env("GTK_USE_PORTAL", "0")
        .env("GSETTINGS_BACKEND", "keyfile");
    if accessibility {
        cmd.env("AT_SPI_BUS_ADDRESS", bus);
    } else {
        cmd.env("NO_AT_BRIDGE", "1");
    }
}

/// Host children outside every launched group and the host's own (its OCR and viewer
/// children), as (pid, birth, zombie). Unreadable evidence leaves the census unproved.
fn adoptees() -> Result<Vec<(i32, u64, bool)>> {
    let launched = LAUNCHED.lock().map_err(Fault::cleanup)?.clone();
    let own = getpgrp().as_raw_pid();
    let mut found = vec![];
    for pid in host_children()? {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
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

/// Census the host's adoptees after an instance's groups drained. One that is not in the
/// pre-launch `baseline` escaped, whatever its environment names; only a recorded escapee that
/// has exited is reaped, by identity.
fn census(baseline: &BTreeSet<(i32, u64)>, escaped: &mut Vec<(i32, u64)>) -> Result<()> {
    let found = adoptees()?;
    // The pidfd pins the exited escapee before its birth is rechecked.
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
    source: crate::profile::SourceIdentity,
    samples: u64,
    peak: Option<u64>,
    complete: bool,
    clone_argv: Option<bool>,
}

impl SourceAccess {
    fn new(source: crate::profile::SourceIdentity) -> Self {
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

/// The session keyring route of an owned browser: one filtering proxy from a private socket of
/// the instance to the caller's session bus, open to `org.freedesktop.secrets` alone. The
/// product asks the bus behind that proxy which names exist. It never calls the keyring, and
/// keeps nothing the proxy prints but two counts.
const SECRETS: &str = "org.freedesktop.secrets";
// Where an instance's own session bus would listen. The name is kept as short as that one,
// so that an instance directory long enough for a session is long enough for the route.
const SECRETS_SOCKET: &str = "bus";
const DB: &str = "org.freedesktop.DBus";

#[derive(Default)]
struct SecretsCalls {
    /// Calls the proxy passed on to the keyring service.
    keyring: u64,
    /// Messages it stopped because their destination is outside the scope.
    refused: u64,
    /// The unique name of the keyring service's owner, as the bus behind the route last told it.
    /// A bus name alone: it says where a call went, and is never written to a receipt.
    owner: Option<String>,
}

#[derive(Default)]
struct Secrets {
    /// The session bus the caller named for the route, until the proxy is up.
    upstream: Option<String>,
    /// The proxy that holds the route, or held it until the route failed its check.
    proxy: Option<(u32, u64)>,
    image: Option<FileIdentity>,
    calls: Arc<Mutex<SecretsCalls>>,
    reason: Option<&'static str>,
    /// The password store named to Chrome.
    store: Option<&'static str>,
    /// Whether the keyring service had an owner when the bus behind the route was last asked.
    owner: Option<bool>,
    /// Whether the proxy then showed the scope's own names alone.
    proved: bool,
    /// Whether the route stands for this browser.
    granted: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Granted,
    Failed(&'static str),
}

/// Whether `address` is one Unix socket of a session bus, `unix:path=/…`, with an optional
/// GUID. Nothing else is a bus the proxy may forward to.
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

/// The product's own questions to a bus socket, in the wire format the bus documents: the
/// greeting, then one call at a time. An answer is read as one string or as a list of names.
struct BusAsk {
    stream: std::os::unix::net::UnixStream,
    serial: u32,
    until: Instant,
}

/// One answer of the bus: a body, or the name of an error.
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
        require(
            getsockopt(&ask.stream, PeerCredentials)
                .map_err(Fault::runtime)?
                .uid()
                == getuid().as_raw(),
            "secrets_peer_mismatch",
        )?;
        // The bus takes the account of the peer the kernel reports for this connection.
        let uid = getuid().as_raw().to_string();
        let hex: String = uid.bytes().map(|byte| format!("{byte:02x}")).collect();
        write!(ask, "\0AUTH EXTERNAL {hex}\r\n")?;
        let consent = ask.line(until)?;
        require(consent.starts_with("OK "), "secrets_bus_refused")?;
        // The bus may follow its consent with its identity before the first message.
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

    /// One authentication line, with its own limit within the bus deadline.
    fn line(&mut self, until: Instant) -> Result<String> {
        let mut line = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            self.stream
                .set_read_timeout(Some(Self::remaining(until)?))?;
            match self.stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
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

    /// A method call on the bus daemon, with `body` marshalled under `signature`.
    fn call(&mut self, member: &str, signature: &str, body: &[u8]) -> Result<Answer> {
        // Each field ends on an eight-byte boundary; the array itself ends with its last field.
        let (mut fields, mut end) = (Vec::new(), 0);
        let mut field = |code: u8, kind: u8, value: &[u8]| {
            fields.extend([code, 1, kind, 0]);
            // A string or a path stands on a four-byte boundary; a signature does not.
            while kind != b'g' && fields.len() % 4 != 0 {
                fields.push(0);
            }
            if kind == b'g' {
                // A signature is its own length, its characters and a terminator.
                fields.extend([value.len() as u8]);
                fields.extend(value);
                fields.push(0);
            } else {
                fields.extend((value.len() as u32).to_le_bytes());
                fields.extend(value);
                fields.push(0);
            }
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
        // The frame ends with the body the header counts. Padding after it would be read as
        // the start of the next message on the stream.
        message.extend(body);
        self.write_all(&message)?;
        // The bus sends its own signals as well; only the answer to this call is returned.
        let serial = self.serial;
        loop {
            let (reply, answer) = self.answer()?;
            if reply == Some(serial) {
                return Ok(answer);
            }
        }
    }

    /// One message as it arrives: the call it answers, if any, and its answer.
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
        // The header ends on an eight-byte boundary, whatever its fields array says.
        let header = (16 + fields_len).div_ceil(8) * 8;
        message.resize(header + body_len, 0);
        self.read_exact(&mut message[16..])?;
        let (mut at, mut reply, mut error) = (16, None, None);
        while at + 2 < 16 + fields_len && message[at] != 0 {
            let code = message[at];
            // Each field is a code, a signature of one type and its value.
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
        // Offsets count from the start of the message, where the body starts too.
        let body = message[header..].to_vec();
        Ok(match error {
            Some(error) => (reply, Answer::Error(error)),
            None => (reply, Answer::Body(body)),
        })
    }
}

/// The little-endian word at `at`, when four bytes stand there.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .and_then(|word| word.try_into().ok())
        .map(u32::from_le_bytes)
}

/// The one string of a body.
fn text(body: &[u8]) -> Result<String> {
    let size = word(body, 0).unwrap_or(u32::MAX);
    // The body may end on padding of its own.
    require(
        size < 256 && body.len() >= 5 + size as usize && body[4 + size as usize] == 0,
        "invalid_bus_message",
    )?;
    let size = size as usize;
    Ok(String::from_utf8_lossy(&body[4..4 + size]).into_owned())
}

/// The strings of a body: the list an array holds.
fn texts(body: &[u8]) -> Result<Vec<String>> {
    let end = 4 + word(body, 0).unwrap_or(u32::MAX) as usize;
    require(end <= body.len(), "invalid_bus_message")?;
    let (mut at, mut names) = (4, Vec::new());
    while at < end {
        // A name never starts with a zero byte; alignment and end padding do.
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

/// A body holding the one string `value`.
fn text_body(value: &str) -> Vec<u8> {
    let mut body = (value.len() as u32).to_le_bytes().to_vec();
    body.extend(value.bytes());
    body.push(0);
    body
}

/// What the bus behind the route answered when asked which names exist: the unique name of
/// the keyring service's owner, when it has one, and whether the proxy showed the scope's own
/// names alone. The questions go to the bus daemon; the keyring service is not called.
fn names_behind(socket: &Path, until: Instant) -> Result<(Option<String>, bool)> {
    let refused = || Fault::refuse("secrets_bus_refused");
    let mut ask = BusAsk::connect(socket, until)?;
    let me = match ask.call("Hello", "", &[])? {
        Answer::Body(body) => text(&body)?,
        Answer::Error(_) => return Err(refused()),
    };
    // This call is the one with a body: the list asked after it shows the stream stands past it.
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

/// The first `separator` in `bytes`, with what stands on either side of it.
fn cut<'a>(bytes: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = bytes
        .windows(separator.len())
        .position(|window| window == separator)?;
    Some((&bytes[..at], &bytes[at + separator.len()..]))
}

/// Count what the proxy prints on one pipe, without keeping it.
fn tally(mut pipe: impl Read, calls: Arc<Mutex<SecretsCalls>>) {
    let (mut line, mut buffer, mut signal) = (Vec::new(), [0u8; 4096], false);
    loop {
        let read = match pipe.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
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

/// One line of the proxy's log, in the order the proxy prints them. `signal` says the line
/// before was a signal on its way from the bus to the browser.
///
/// A call of the browser, `C7: -> <destination> call <interface>.<member> at <path>`, reached
/// the keyring service when its destination is the scope's name or the unique name of the
/// service's owner. The line alone does not say whether the proxy passed the call: one it
/// stopped is logged the same way, then marked with one line or two (`Filtering message …`,
/// `*HIDDEN* (ping)`), and answered by the proxy itself, `B4: <- (no sender) return from C7`.
/// That answer is what is counted, once for each stopped message. A signal it did not pass on
/// is marked by `*FILTERED IN*` on the line after the signal's own. Nothing else is kept.
fn account(line: &[u8], signal: &mut bool, calls: &Arc<Mutex<SecretsCalls>>) {
    let Ok(mut calls) = calls.lock() else {
        return;
    };
    // `C7: -> <destination> call …`: the destination stands between the arrow and the kind.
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
    // `B4: <- <sender> return …` and `B4: <- <sender> signal …`. The proxy writes no sender
    // on the answers it makes itself; a service's answer always has one.
    let (unsent, kind) = cut(line, b" <- ")
        .map(|(_, rest)| {
            // `(no sender)` is two words; every other name is one.
            match rest.strip_prefix(b"(no sender) ") {
                Some(kind) => (true, Some(kind)),
                None => (false, cut(rest, b" ").map(|(_, kind)| kind)),
            }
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

/// Read only descriptor metadata for a witnessed process. Retain positive hits when
/// descriptors disappear or become unreadable during a sample.
fn source_fds(source: &crate::profile::SourceIdentity, pid: u32, birth: u64) -> (u64, bool) {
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
    // Crashpad can detach and be reparented to the resident. Join its private
    // database argument to this clone before inspecting any descriptors.
    for pid in host_children()? {
        let pid = pid.as_raw_pid() as u32;
        let proc = process_path(pid);
        let crashpad = match fs::read_to_string(proc.join("comm")) {
            Ok(comm) => comm.trim() == "chrome_crashpad",
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if crashpad {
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
    dir: PathBuf,
    display: u16,
    children: Vec<Group>,
    resources: Vec<(PathBuf, u64, u64)>,
    reaped: Vec<Value>,
    profile_lease: Option<fs::File>,
    profile_child: Option<Pid>,
    profile: Option<crate::profile::Candidate>,
    profile_cloned: bool,
    owned_browser: bool,
    source_access: Option<SourceAccess>,
    secrets: Secrets,
    profile_markers: Option<crate::profile::NativeMarkers>,
    profile_tmp: Option<(PathBuf, fs::File)>,
    fixture_root: Option<(PathBuf, fs::File)>,
    staging_removed: bool,
    notified: bool,
    owner: Option<(Pid, u64)>,
    directory: fs::File,
    bound_display: bool,
    display_image: Option<FileIdentity>,
    program: Option<Program>,
    program_access: Option<crate::atspi::ProgramAccess>,
}
impl Owned {
    pub fn new(work: &Path, display: u16) -> Result<Self> {
        let dir = work.join(format!("e-{}", &token()?[..16]));
        let directory = create_private_directory(&dir)?;
        crate::profile::sweep_orphan_clones(work);
        Ok(Self {
            profile_lease: None,
            profile_child: None,
            profile: None,
            profile_cloned: false,
            owned_browser: false,
            source_access: None,
            secrets: Secrets::default(),
            profile_markers: None,
            profile_tmp: None,
            fixture_root: None,
            staging_removed: false,
            notified: false,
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
        })
    }

    pub(crate) fn take_program_access(&mut self) -> Option<crate::atspi::ProgramAccess> {
        self.program_access.take()
    }
    fn check_staging(&self) -> Result<()> {
        check_private_directory(&self.dir, &self.directory)
    }

    // Chrome's singleton markers live in the user-data root: the fixture's own root, else the clone.
    fn singleton_root(&self) -> &fs::File {
        self.fixture_root
            .as_ref()
            .map_or(&self.directory, |(_, root)| root)
    }

    fn check_root(&self) -> Result<()> {
        self.check_staging()?;
        match &self.fixture_root {
            Some((path, root)) => check_private_directory(path, root),
            None => Ok(()),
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
        let m = fs::symlink_metadata(&path)?;
        self.resources.push((path, m.dev(), m.ino()));
        Ok(())
    }
    fn launch(&mut self, cmd: &mut Command) -> Result<(u32, u64)> {
        self.spawn(cmd, Stdio::null())
    }
    fn spawn(&mut self, cmd: &mut Command, errors: Stdio) -> Result<(u32, u64)> {
        let child = cmd
            .stderr(errors)
            .process_group(0)
            .spawn()
            .map_err(startup_io)?;
        let pid = child.id();
        let pgid = Pid::from_child(&child);
        self.children.push(Group {
            child,
            pgid,
            since: None,
            reaped: false,
        });
        LAUNCHED
            .lock()
            .map_err(Fault::runtime)?
            .insert(pgid.as_raw_pid());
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
        let lock = PathBuf::from(format!("/tmp/.X{n}-lock"));
        if present(&lock)? || present(&socket)? {
            return Err(display_fault(
                "display_occupied",
                n,
                "X11 lock or socket already exists",
            ));
        }
        if Instant::now() >= until {
            return Err(display_fault(
                "display_not_ready",
                n,
                "Xvfb startup timed out",
            ));
        }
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
        if Instant::now() >= until {
            return Err(display_fault(
                "display_not_ready",
                n,
                "Xvfb startup timed out",
            ));
        }
        let launched = self.launch(&mut server);
        self.bound_display = !self.children.is_empty();
        let (server_pid, server_start) = launched?;
        self.children[0].wait_display(n, until)?;
        // Xvfb's displayfd announces listener readiness. Only the authenticated
        // connection and its peer PID establish custody of the socket.
        let connect = || {
            let before = fs::symlink_metadata(&socket)?;
            let x = x11::connect(n, &secret, Some(server_pid))?;
            let after = fs::symlink_metadata(&socket)?;
            require(
                before.file_type().is_socket()
                    && after.uid() == getuid().as_raw()
                    && (before.dev(), before.ino()) == (after.dev(), after.ino()),
                "display_peer_mismatch",
            )?;
            Ok((x, after))
        };
        let (x, socket_info) = connect().map_err(|error| {
            self.children[0]
                .check_display_running(n)
                .err()
                .unwrap_or(error)
        })?;
        self.resources
            .push((socket, socket_info.dev(), socket_info.ino()));
        if present(&lock)? {
            let f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
                )
                .open(&lock)?;
            let m = f.metadata()?;
            require(
                m.is_file() && m.uid() == getuid().as_raw() && m.len() <= 32,
                "invalid_display_lock",
            )?;
            let mut bytes = vec![];
            f.take(33).read_to_end(&mut bytes)?;
            let entry = fs::symlink_metadata(&lock)?;
            require(
                bytes.len() <= 32
                    && bytes.trim_ascii() == server_pid.to_string().as_bytes()
                    && (entry.dev(), entry.ino()) == (m.dev(), m.ino()),
                "invalid_display_lock",
            )?;
            self.resources.push((lock, m.dev(), m.ino()));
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
        let deadline = RequestBudget::current(Kind::Ordinary).operation_deadline();
        let binary = editor()?;
        let (x, auth, server_pid, server_start, _) =
            self.private_display("1024x768x24", deadline)?;
        let display = format!(":{}", self.display);
        xtest::get_version(&x, 2, 2)?.reply()?;
        let output = self.dir.join("note.txt");
        fs::write(&output, seed)?;
        let mut editor = gedit(&binary, &self.dir, &display, &auth, &self.dir)?;
        let until = deadline.min(Instant::now() + startup_span(6.0));
        require(Instant::now() < until, "missing_editor_window")?;
        let (pid, since) = self.launch(editor.arg(&output))?;
        let mut dependencies = launch_dependencies();
        dependencies["xvfb"] = self.display_dependency(server_pid, server_start)?;
        loop {
            require(Instant::now() < until, "missing_editor_window")?;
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
                require(Instant::now() < until, "missing_editor_window")?;
                dependencies["editor"] =
                    binary
                        .image
                        .witnessed(w.pid, w.start_time, "editor_unproved")?;
                x.set_input_focus(InputFocus::PARENT, w.xid, 0u32)?
                    .check()?;
                let focus = x11::focus(&x, w.xid)?;
                require(Instant::now() < until, "missing_editor_window")?;
                return Ok((
                    x,
                    w,
                    json!({"display":display,"xauthority":auth,"output_path":output,"xvfb_pid":server_pid,"xvfb_start":server_start,"focus":focus,"effective_dependencies":dependencies}),
                ));
            }
            crate::authority::retry_poll(until);
        }
    }
    pub(crate) fn is_profile(&self) -> bool {
        self.profile.is_some()
    }

    pub(crate) fn is_program(&self) -> bool {
        self.program.is_some()
    }

    pub(crate) fn has_custody(&self, remove_staging: bool) -> bool {
        !self.children.is_empty()
            || !self.resources.is_empty()
            || self.bound_display
            || self.profile_lease.is_some()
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

    /// Launch a program into this instance on a new or joined private display. Membership and
    /// each group are recorded before their fallible checks, so rollback releases them.
    pub(crate) fn open_program(
        &mut self,
        seat: Seat,
        launch: &Launch,
        seeds: Option<&SeedRef>,
        expected: Option<&FileIdentity>,
    ) -> Result<(X, Witness, Display, Pid, Value)> {
        let deadline = RequestBudget::current(Kind::Ordinary).operation_deadline();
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
        let mut c = d.lock().map_err(Fault::runtime)?;
        c.admit(&self.dir, asked)?;
        self.program = Some(Program::new(Some(d.clone()), baseline));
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
            let dir = crate::profile::create_directory(&self.directory, c"exchange")?;
            let dir = crate::profile::exclusive(dir, "exchange_busy")?;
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
                // A named seed opens as the final argument; without one gedit starts in the exchange.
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
                let mut cmd = match &binary {
                    Some(binary) => {
                        binary.check(&argv[0])?;
                        binary.launch_image().command()
                    }
                    None => Command::new(&argv[0]),
                };
                private_env(&mut cmd, &self.dir, &display, &auth)
                    .current_dir(seeded_cwd.unwrap_or(&self.dir))
                    .env("DBUS_SESSION_BUS_ADDRESS", &bus);
                let mode = binary
                    .as_ref()
                    .and_then(|b| b.launcher.as_ref())
                    .map(|files| files.spec.mode);
                match mode {
                    Some(LauncherMode::PrivateBus(name)) => {
                        // Keep the server as our direct child and the client in the owned group.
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
        require(Instant::now() < deadline, "deadline")?;
        let (pid, start) = self.launch(&mut cmd)?;
        let group = self.children.last().unwrap().pgid;
        info["app"] = self.last_group();
        let mut c = d.lock().map_err(Fault::runtime)?;
        c.members.insert(self.dir.clone(), Some(group));
        c.advance();
        drop(c);
        let mut terminal_client = None;
        if let Some((name, bus_pid, address)) = &terminal {
            let (Some(binary), Launch::Argv { argv }) = (&binary, launch) else {
                unreachable!("audited terminal command");
            };
            binary.owner.image.witness(pid, start, REPLACED)?;
            let bus = self.dir.join("bus");
            private_bus_owner(&bus, *bus_pid, name, (pid, start), deadline)?;
            binary.check(&argv[0])?;
            let mut client = binary.launcher.as_ref().unwrap().companion.command();
            private_env(&mut client, &self.dir, &display, &auth)
                .current_dir(seeded_cwd.unwrap_or(&self.dir))
                .env("DBUS_SESSION_BUS_ADDRESS", address)
                .arg(format!("--app-id={name}"))
                .args(&argv[1..])
                .process_group(group.as_raw_pid())
                .stderr(Stdio::null());
            program_env(&mut client, address, self.program_access.is_some());
            require(Instant::now() < deadline, "deadline")?;
            terminal_client = Some(client.spawn()?);
        }
        let until = deadline.min(Instant::now() + startup_span(10.0));
        let main = loop {
            require(Instant::now() < until, "window_unproved")?;
            if binary.is_some() {
                require(!self.children.last().unwrap().exited()?, "launcher_exited")?;
            }
            if let Some(client) = &mut terminal_client
                && let Some(status) = client.try_wait()?
            {
                require(status.success(), "launcher_exited")?;
                terminal_client = None;
            }
            let mut found = vec![];
            clients(&x, |id| {
                // XRes names the owning child, which must be in the app group around its witness.
                let owner = (|| {
                    let Some(window_pid) = x11::client_pid(&x, id)?.filter(|&p| member(p, group))
                    else {
                        return Ok(None);
                    };
                    let w = x11::witness_with(&x, id, window_pid, x11::start(window_pid)?, false)?;
                    if !member(window_pid, group) || !x11::primary(&x, id)? {
                        return Ok(Some(None));
                    }
                    if let Some(binary) = &binary {
                        if let Some(launcher) = &binary.launcher
                            && (w.executable != binary.owner.image.path
                                || launcher
                                    .spec
                                    .window_class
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
                    Err(e) if racing(&e) || e.code == "stale_process" => Ok(false),
                    Err(e) => Err(e),
                }
            })?;
            let focus = if binary.is_none() {
                let focus = x.get_input_focus()?.reply()?.focus;
                (focus > 1 && focus != x11::root(&x))
                    .then(|| x11::top(&x, focus).ok())
                    .flatten()
            } else {
                None
            };
            match select_main(found, focus) {
                Ok(Some(w)) if Instant::now() < until => break w,
                Err(e) if Instant::now() >= until => return Err(e),
                Ok(_) if Instant::now() >= until => {
                    let exited = self.children.last().unwrap().exited()?;
                    return Err(Fault::refuse(if exited {
                        "launcher_exited"
                    } else {
                        "window_unproved"
                    }));
                }
                _ => {
                    crate::authority::retry_poll(until);
                }
            }
        };
        // The preset fills the task screen from the origin before it is ready.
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
                require(Instant::now() < until, "geometry_unproved")?;
                let w = x11::witness_with(&x, main.xid, main.pid, main.start_time, false)?;
                require(Instant::now() < until, "geometry_unproved")?;
                if (w.x, w.y, w.width, w.height) == (0, 0, width, height) {
                    break w;
                }
                crate::authority::retry_poll(until);
            }
        } else {
            main
        };
        let (main, title) = if let Some(binary) = binary {
            let ready = ready_program_window(&x, &main, fresh);
            require(!self.children.last().unwrap().exited()?, "launcher_exited")?;
            binary
                .launch_image()
                .image
                .witness(pid, start, "unsupported_handoff")?;
            require(member(main.pid, group), "window_unproved")?;
            let (main, title) = ready?;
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
                        &self.dir.join("bus"),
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
        require(Instant::now() < deadline, "deadline")?;
        Ok((x, main, d, group, info))
    }

    fn program_registry(
        &mut self,
        display: &str,
        auth: &Path,
        address: &str,
        bus: (u32, u64),
        deadline: Instant,
    ) -> Result<(crate::atspi::ProgramAccess, Value)> {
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
        // The bus group's close drains and reaps its registry alongside the
        // bus daemon. The registry must never share the app's X11 custody.
        require(Instant::now() < deadline, UNAVAILABLE)?;
        let pid = cmd.spawn().map_err(|_| Fault::refuse(UNAVAILABLE))?.id();
        let start = x11::start(pid).map_err(unavailable)?;
        let access = crate::atspi::ProgramAccess {
            socket: self.dir.join("bus"),
            bus,
            registry: (pid, start),
            image: binary.image,
        };
        access.wait_ready()?;
        let dependency = access.image.witnessed(pid, start, UNAVAILABLE)?;
        Ok((access, dependency))
    }

    /// Start the instance's private session bus in the foreground; return its verified address.
    fn bus(
        &mut self,
        display: &str,
        auth: &Path,
        qualified: bool,
        deadline: Instant,
    ) -> Result<(String, Value)> {
        let until = deadline.min(Instant::now() + startup_span(4.0));
        let socket = self.dir.join("bus");
        let bytes = socket.as_os_str().as_bytes();
        if bytes.len() >= UNIX_SOCKET_PATH_BYTES {
            let mut fault = Fault::refuse("bus_socket_path_too_long");
            fault.detail = format!(
                "private bus socket path is {} bytes (maximum {} before the terminator)",
                bytes.len(),
                UNIX_SOCKET_PATH_BYTES - 1
            );
            return Err(fault);
        }
        require(Instant::now() < until, "bus_unproved")?;
        let mut address = String::from("unix:path=");
        for &b in bytes {
            if b.is_ascii_alphanumeric() || b"-_/.\\*".contains(&b) {
                address.push(char::from(b));
            } else {
                address.push_str(&format!("%{b:02x}"));
            }
        }
        let binary = Executable::system("dbus-daemon", "bus_unavailable")?;
        let mut cmd = binary.command();
        if qualified {
            // Bus clients can communicate within the instance. Activation via installed
            // session service files can spawn helpers outside the app's process group.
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
        require(Instant::now() < until, "bus_unproved")?;
        let (pid, start) = self.launch(&mut cmd)?;
        let group = self.children.last_mut().unwrap();
        let line = child_first_line(&mut group.child, 4096).and_then(|line| {
            line.recv_timeout(until.saturating_duration_since(Instant::now()))
                .ok()
        });
        if let Some(status) = group.exit_code()? {
            let mut fault = Fault::refuse("bus_unproved");
            fault.detail = format!("private bus exited with status {status}");
            return Err(fault);
        }
        if Instant::now() >= until {
            let mut fault = Fault::refuse("bus_unproved");
            fault.detail = "private bus readiness timed out".into();
            return Err(fault);
        }
        let line = line.as_deref().unwrap_or_default();
        let line = line.trim_end();
        require(
            line.starts_with(&format!("{address},guid=")),
            "bus_unproved",
        )?;
        let dependency = binary.image.witnessed(pid, start, "bus_unproved")?;
        require(Instant::now() < until, "bus_unproved")?;
        Ok((line.into(), dependency))
    }

    /// The receipt identity of the group launched last.
    fn last_group(&self) -> Value {
        let g = self.children.last().unwrap();
        json!({"pid":g.child.id(),"start_time":g.since,"pgid":g.pgid.as_raw_pid()})
    }

    /// Drain this instance's groups, census escapes, remove its staging, then leave the
    /// display: the last member closes the server. A failure keeps the outstanding custody.
    fn close_instance(&mut self) -> Result<Value> {
        let mut receipt = self.close()?;
        let p = self.program.as_mut().unwrap();
        p.exchange.take();
        // Staging stays while an escapee may still use it.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match census(&p.baseline, &mut p.escaped) {
                Ok(()) => break,
                // A terminal's PTY child may exit on hangup after its server does.
                Err(_) if p.audited_launcher && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(error),
            }
        }
        self.remove_staging()?;
        let p = self.program.as_mut().unwrap();
        let Some(d) = p.display.clone() else {
            return Ok(receipt);
        };
        let mut c = d.lock().map_err(Fault::cleanup)?;
        c.members.remove(&self.dir);
        c.advance();
        if c.members.is_empty() {
            match c.server.rollback() {
                Ok(server) => (receipt["outcome"], receipt["server"]) = (json!("closed"), server),
                Err(e) => {
                    c.members.insert(self.dir.clone(), None);
                    c.advance();
                    return Err(e);
                }
            }
        } else {
            let live = x11::start(c.pid.0).ok() == Some(c.pid.1);
            receipt["outcome"] = json!("retained");
            receipt["display_clean"] = json!(false);
            receipt["members"] = json!(c.members.keys().collect::<Vec<_>>());
            receipt["server"] = json!({"pid":c.pid.0,"start_time":c.pid.1,"live":live});
        }
        drop(c);
        p.display = None;
        Ok(receipt)
    }
    pub(crate) fn open_profile(
        &mut self,
        p: &mut crate::profile::Candidate,
        lease: Option<fs::File>,
        desktop: Option<&Path>,
        cdp: bool,
        observer: &mut Option<crate::cdp::ProfilePort>,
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
        p: &mut crate::profile::Candidate,
        lease: Option<fs::File>,
        desktop: Option<&Path>,
        cdp: bool,
        observer: &mut Option<crate::cdp::ProfilePort>,
        entry: Option<(&str, Option<&str>)>,
        startup: ProfileStartup,
    ) -> Result<(X, Witness, Value)> {
        let ProfileStartup {
            deadline,
            seed_home,
        } = startup;
        require(Instant::now() < deadline, "deadline")?;
        let mut copy = None;
        self.profile_lease = Some(if let Some(lease) = lease {
            lease
        } else {
            // This staging directory is the user-data root, with one custody identity.
            self.profile_cloned = true;
            self.check_staging()?;
            let (clone, report) = p.copy_to(&self.dir, &self.directory, deadline)?;
            self.check_staging()?;
            let lease = clone.lease()?;
            *p = clone;
            copy = Some(report);
            lease
        });
        self.profile = Some(p.clone());
        let mut dependencies = launch_dependencies();
        let (x, auth) = if let Some(auth) = desktop {
            (
                x11::connect(self.display, &x11::cookie(auth, self.display)?, None)?,
                auth.to_owned(),
            )
        } else {
            // A fixture entry opens at the measured legacy browser geometry.
            let screen = match entry {
                Some((_, screen)) => screen.unwrap_or("1280x900x24"),
                None => "1024x768x24",
            };
            let (x, auth, pid, start, _) = self.private_display(screen, deadline)?;
            dependencies["xvfb"] = self.display_dependency(pid, start)?;
            (x, auth)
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
                // Chrome can generate a cache when no verified source is available.
                let _ = seed_fontconfig_cache(&home, &self.directory, deadline);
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
                // Chrome is told which store holds its keys. Without the route it keeps the
                // basic store, as it did with the session bus disabled for it.
                if routed {
                    self.secrets.store = Some("gnome-libsecret");
                    cmd.env(
                        "DBUS_SESSION_BUS_ADDRESS",
                        format!("unix:path={}", self.dir.join(SECRETS_SOCKET).display()),
                    )
                    .arg("--password-store=gnome-libsecret");
                } else {
                    self.secrets.store = Some("basic");
                    cmd.env("DBUS_SESSION_BUS_ADDRESS", "disabled:")
                        .arg("--password-store=basic");
                }
            }
            // Chrome embeds TMPDIR in its Singleton Unix socket address.
            let tmp = Path::new("/tmp").join(format!("standpoint-chrome-{}", &token()?[..16]));
            let directory = create_private_directory(&tmp)?;
            cmd.env("TMPDIR", &tmp);
            self.profile_tmp = Some((tmp, directory));
            // Chrome's crash service otherwise uses the default data directory.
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
            *observer = Some(crate::cdp::ProfilePort::pipe(&mut cmd)?);
        }
        let until = deadline.min(Instant::now() + BROWSER_WINDOW_TIMEOUT);
        let w = self.launch_profile(p, &x, cmd, until)?;
        dependencies["chrome"] = p.witnessed_dependency(&w)?;
        require(Instant::now() < deadline, "browser_window_timeout")?;
        let mut info =
            json!({"display":display,"xauthority":auth,"effective_dependencies":dependencies});
        if let Some(copy) = copy {
            info["clone"] = copy;
        }
        Ok((x, w, info))
    }

    /// Launch Google Chrome on a fresh private root inside this staging tree.
    /// The root is removed with the staging tree; its lease is held through teardown.
    pub(crate) fn open_fixture(
        &mut self,
        url: &str,
        observer: &mut Option<crate::cdp::ProfilePort>,
    ) -> Result<(X, Witness, crate::profile::Candidate, Value)> {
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

    fn fresh_browser_profile(&mut self) -> Result<crate::profile::Candidate> {
        self.profile_cloned = true;
        self.check_staging()?;
        let path = self.dir.join("chrome");
        let root = create_private_directory(&path)?;
        let default = crate::profile::create_directory(&root, c"Default")?;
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
        crate::profile::fixture(&path)
    }

    /// `secrets_bus` is the session bus a clone of a real profile may reach the keyring on.
    /// `secrets_access` is the caller's opt-out. A fresh profile never gets the route.
    /// `seeded` names the clone of a profile a handle seeded, which is not one of the account's
    /// own: it never gets the route either, whatever the caller asked.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_owned_browser(
        &mut self,
        source: Option<crate::profile::Candidate>,
        url: &str,
        screen: &str,
        identity: &FileIdentity,
        observer: &mut Option<crate::cdp::ProfilePort>,
        secrets_access: bool,
        secrets_bus: Option<String>,
        seeded: bool,
    ) -> Result<(X, Witness, crate::profile::Candidate, Value, Option<Value>)> {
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
        source: Option<crate::profile::Candidate>,
        url: &str,
        screen: &str,
        identity: &FileIdentity,
        observer: &mut Option<crate::cdp::ProfilePort>,
        secrets_access: bool,
        secrets_bus: Option<String>,
        seeded: bool,
        startup: ProfileStartup,
    ) -> Result<(X, Witness, crate::profile::Candidate, Value, Option<Value>)> {
        require(Instant::now() < startup.deadline, "deadline")?;
        self.owned_browser = true;
        // The account's keyring is for clones of the account's own profiles alone.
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
        let (mut p, clone) = if let Some(source) = source {
            self.profile_cloned = true;
            self.check_staging()?;
            let (mut clone, receipt, source) = source
                .copy_owned_to(&self.dir, &self.directory, startup.deadline)
                .map_err(|e| browser_open_stage(e, "profile_clone", None))?;
            self.source_access = Some(SourceAccess::new(source));
            self.check_staging()?;
            clone
                .prepare()
                .map_err(|e| browser_open_stage(e, "profile_prepare", None))?;
            (clone, Some(receipt))
        } else {
            (
                self.fresh_browser_profile()
                    .map_err(|e| browser_open_stage(e, "profile_prepare", None))?,
                None,
            )
        };
        p.check_browser_image(identity)?;
        let lease = p.lease()?;
        let (x, w, info) = self
            .open_profile_until(
                &mut p,
                Some(lease),
                None,
                true,
                observer,
                Some((url, Some(screen))),
                startup,
            )
            .map_err(|e| {
                let exit_status = self
                    .profile_group()
                    .and_then(|group| group.exit_code().ok().flatten());
                browser_open_stage(e, "browser_launch", exit_status)
            })?;
        Ok((x, w, p, info, clone))
    }

    /// owned_ready has checked the exact browser switches on the owned CDP pipe.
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
            // Repeat a racing sample. A hit from an incomplete attempt still counts.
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

    /// Ask the bus behind the route which names exist, keeping what it said of the owner.
    fn names_behind(&mut self, until: Instant) -> Result<(Option<String>, bool)> {
        let answer = names_behind(&self.dir.join(SECRETS_SOCKET), until);
        if let Ok((owner, true)) = &answer {
            self.secrets.owner = Some(owner.is_some());
            if let Ok(mut calls) = self.secrets.calls.lock() {
                calls.owner = owner.clone();
            }
        }
        answer
    }

    /// Start the route to the caller's session bus and check its scope before the browser sees
    /// it. The browser then opens without the route when the route fails. Nothing here reads a
    /// message the browser or the keyring sends.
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
        let socket = self.dir.join(SECRETS_SOCKET);
        if socket.as_os_str().len() >= UNIX_SOCKET_PATH_BYTES {
            return Ok(Route::Failed("socket_path_unavailable"));
        }
        if Instant::now() >= until {
            return Ok(Route::Failed("bus_unreachable"));
        }
        let Ok(binary) = Executable::system("xdg-dbus-proxy", "secrets_proxy_unavailable") else {
            return Ok(Route::Failed("proxy_unavailable"));
        };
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
        let Ok((pid, start)) = self.spawn(&mut cmd, Stdio::piped()) else {
            return Ok(Route::Failed("proxy_unavailable"));
        };
        let group = self.children.last_mut().unwrap();
        let pipes = [
            group
                .child
                .stdout
                .take()
                .map(|pipe| Box::new(pipe) as Box<dyn Read + Send>),
            group
                .child
                .stderr
                .take()
                .map(|pipe| Box::new(pipe) as Box<dyn Read + Send>),
        ];
        for pipe in pipes.into_iter().flatten() {
            let calls = Arc::clone(&self.secrets.calls);
            thread::spawn(move || tally(pipe, calls));
        }
        // The socket exists before the proxy listens on it: ask until the bus answers.
        let mut answer = Err("bus_unreachable");
        while Instant::now() < until {
            if self.children.last().unwrap().exited()? {
                answer = Err("proxy_failed");
                break;
            }
            match self.names_behind(until) {
                // A service the bus starts on demand may have an owner by now.
                Ok((_, true)) if Instant::now() < until => {
                    self.secrets.proved = true;
                    answer = Ok(());
                    break;
                }
                Ok((_, true)) => break,
                Ok(_) => {
                    answer = Err("scope_unproved");
                    break;
                }
                Err(_) => {
                    crate::authority::retry_poll(until);
                }
            }
        }
        self.secrets.proxy = Some((pid, start));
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
                self.remember(socket)?;
                self.secrets.granted = true;
                Ok(Route::Granted)
            }
            Some(reason) => {
                self.retire()?;
                // The proxy leaves its socket behind when it is stopped.
                match fs::remove_file(&socket) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
                Ok(Route::Failed(reason))
            }
        }
    }

    /// Stop the group launched last now, recorded as the close records a drained group.
    fn retire(&mut self) -> Result<()> {
        let last = self.children.len() - 1;
        self.children[last].close()?;
        let group = self.children.remove(last);
        if let Ok(mut launched) = LAUNCHED.lock() {
            launched.remove(&group.pgid.as_raw_pid());
        }
        self.reaped
            .push(json!({"pid":group.child.id(),"start_time":group.since}));
        Ok(())
    }

    /// The route as it stands once the browser is open: the grant, the store named to Chrome,
    /// and what separates a keyring the browser cannot reach from a session the site refuses.
    pub(crate) fn secrets_receipt(&mut self) -> Value {
        // Only a route that stands is asked again. One that failed its check is gone, and its
        // socket with it: nothing is sent to where it listened.
        if self.secrets.granted {
            let _ = self.names_behind(Instant::now() + startup_span(4.0));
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
        json!({
            "secrets_grant": if granted { "scoped_proxy" } else { "none" },
            "session_bus": if granted { "scoped_proxy" } else { "disabled_by_policy" },
            "scope": if granted { SECRETS } else { "none" },
            "route": granted.then_some("xdg-dbus-proxy"),
            "proxy_identity": granted.then(|| json!({
                "pid": secrets.proxy.map(|proxy| proxy.0),
                "start_time": secrets.proxy.map(|proxy| proxy.1),
                "image": secrets.image,
            })),
            "reason": secrets.reason,
            "password_store_requested": secrets.store,
            "service_owner": secrets.owner,
            "scope_proved": granted.then_some(secrets.proved),
            "browser_calls": granted.then(|| json!({"keyring": calls.0, "refused": calls.1})),
            "keyring_reachability": keyring_reachability,
            "diagnosis": diagnosis,
            "site_decision": "unknown",
        })
    }

    /// The route's end: whether its proxy is gone and its socket left the staging tree.
    fn secrets_removal(&self) -> Value {
        let Some(&(pid, start)) = self.secrets.proxy.as_ref() else {
            return json!({"proxy":null,"proxy_lifecycle":"not_created","socket_absent":null,
                          "removal_proved":true});
        };
        let reaped = self
            .reaped
            .iter()
            .any(|row| row["pid"] == pid && row["start_time"] == start);
        let absent = !present(&self.dir.join(SECRETS_SOCKET)).unwrap_or(true);
        json!({
            "proxy": {"pid": pid, "start_time": start},
            "proxy_lifecycle": if !reaped {
                "unproved"
            } else if self.secrets.granted {
                "reaped"
            } else {
                "retired_at_open"
            },
            "socket_absent": absent,
            "removal_proved": reaped && absent,
        })
    }

    fn launch_profile(
        &mut self,
        p: &mut crate::profile::Candidate,
        x: &X,
        mut cmd: Command,
        until: Instant,
    ) -> Result<Witness> {
        require(Instant::now() < until, "browser_window_timeout")?;
        let next = self.children.len();
        let launched = self.launch(&mut cmd);
        self.profile_child = self.children.get(next).map(|group| group.pgid);
        launched?;
        drop(cmd);
        let group = self.children.last().unwrap();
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
                    self.profile_markers = Some(crate::profile::NativeMarkers::witnessed(
                        self.singleton_root(),
                        holder,
                    )?);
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
                    require(Instant::now() < until, "window_profile_unproved")?;
                    if self.profile_cloned {
                        self.profile_markers = Some(crate::profile::NativeMarkers::witnessed(
                            self.singleton_root(),
                            holder,
                        )?);
                    }
                    require(Instant::now() < until, "window_profile_unproved")?;
                    p.seal(seal);
                    self.profile = Some(p.clone());
                    return Ok(w);
                }
            }
            crate::authority::retry_poll(until);
        }
    }

    fn profile_group(&self) -> Option<&Group> {
        self.children
            .iter()
            .find(|g| !g.reaped && Some(g.pgid) == self.profile_child)
    }

    fn notify(&self, x: &X, w: &Witness, p: &crate::profile::Candidate) -> Result<bool> {
        let pid = Pid::from_raw(i32::try_from(w.pid).map_err(Fault::runtime)?)
            .ok_or_else(|| Fault::refuse("invalid_child_group"))?;
        let Some(group) = self
            .profile_group()
            .filter(|g| in_profile_group(pid, g.pgid))
        else {
            return Ok(false);
        };
        // A browser that has already left, as Chrome does when the session bus it was
        // given goes away, has nothing to notify. Its exit is the host's own child, and
        // the group is drained below as one that was not notified.
        if group.exited()? {
            return Ok(false);
        }
        let stamp = server_time(x)?;
        // A WM may reparent the client. Reacquire its sealed XID under the
        // server grab so a replacement cannot receive the close notification.
        x11::grabbed(x, || {
            let now = match x11::witness(x, w.xid, w.pid, w.start_time) {
                Err(e) if e.code == "stale_target" => return Ok(false),
                result => result?,
            };
            // The binding's per-connection subscription survives reparenting but
            // is lost when the XID is destroyed, even if its owner reuses the ID.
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
            p.witness(x, &now, false)?;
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

    pub(crate) fn finish_with(
        &mut self,
        x: &X,
        w: &Witness,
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
        let notification = if !self.profile_cloned || self.check_profile_roots().is_ok() {
            self.notify(x, w, profile)
        } else {
            Ok(false)
        };
        after_notify();
        self.notified =
            matches!(notification, Ok(true)) && wait_idle(profile, Duration::from_secs(3));
        match (notification, self.rollback()) {
            (Err(first), Err(residual)) => Err(Fault::cleanup(format!("{first}; {residual}"))),
            (Err(e), _) | (_, Err(e)) => Err(e),
            (_, Ok(receipt)) => Ok(receipt),
        }
    }
    pub fn rollback(&mut self) -> Result<Value> {
        if self.program.is_some() {
            return self.close_instance();
        }
        self.teardown()
    }
    fn teardown(&mut self) -> Result<Value> {
        let receipt = self.close()?;
        self.remove_staging()?;
        Ok(receipt)
    }
    /// Unlink the staging tree by its pinned identity once nothing it holds is outstanding.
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
        let mut first = None;
        if let Some((pid, birth)) = self.owner.take()
            && pid.as_raw_pid() > 1
            && let Some(group) = self.profile_group()
            && !self.notified
            && let Ok(handle) =
                rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
            && in_profile_group(pid, group.pgid)
            && x11::start(pid.as_raw_pid() as u32).ok() == Some(birth)
        {
            match rustix::process::pidfd_send_signal(handle, Signal::TERM) {
                Ok(()) => {
                    if let Some(profile) = &self.profile
                        && (!self.profile_cloned || self.check_profile_roots().is_ok())
                    {
                        wait_idle(profile, Duration::from_secs(2));
                    }
                }
                Err(Errno::SRCH) => (),
                Err(e) => first = Some(Fault::cleanup(e)),
            }
        }
        for i in (0..self.children.len()).rev() {
            match self.children[i].close() {
                Ok(()) => {
                    let g = self.children.remove(i);
                    if let Ok(mut launched) = LAUNCHED.lock() {
                        launched.remove(&g.pgid.as_raw_pid());
                    }
                    self.reaped
                        .push(json!({"pid":g.child.id(),"start_time":g.since}));
                }
                Err(e) => {
                    first.get_or_insert_with(|| Fault::cleanup(e));
                }
            }
        }
        if !self.children.is_empty() {
            return Err(first.unwrap());
        }
        let helpers_gone = !self.profile_cloned
            || self.staging_removed
            || match reap_profile_crashpad(&self.dir) {
                Ok(()) => true,
                Err(e) => {
                    first.get_or_insert_with(|| Fault::cleanup(e));
                    false
                }
            };
        let staging_proved = !self.profile_cloned
            || self.staging_removed
            || match self.check_root() {
                Ok(()) => true,
                Err(e) => {
                    first.get_or_insert_with(|| Fault::cleanup(e));
                    false
                }
            };
        self.resources.retain(|(path, dev, ino)| {
            let (dir, name) = match path.strip_prefix(&self.dir) {
                Ok(name) if self.profile_cloned => {
                    if !staging_proved {
                        return true;
                    }
                    (self.directory.as_fd(), name)
                }
                _ => (fd::CWD, path.as_path()),
            };
            let result = match fd::statat(dir, name, fd::AtFlags::SYMLINK_NOFOLLOW) {
                Ok(m) if (m.st_dev, m.st_ino) == (*dev, *ino) => {
                    fd::unlinkat(dir, name, fd::AtFlags::empty()).map_err(Fault::cleanup)
                }
                Ok(_) => Err(Fault::cleanup("owned path replaced")),
                Err(Errno::NOENT) => Ok(()),
                Err(e) => Err(Fault::cleanup(e)),
            };
            if let Err(e) = result {
                first.get_or_insert(e);
                true
            } else {
                false
            }
        });
        if self.bound_display {
            let lock = format!("/tmp/.X{}-lock", self.display);
            match present(&x11::xsocket(self.display))
                .and_then(|socket| present(Path::new(&lock)).map(|lock| socket || lock))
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
        if self.profile_child.is_none() {
            self.profile_lease.take();
        } else if !self.owned_browser
            && staging_proved
            && let Some(p) = &self.profile
        {
            // A retained or foreign marker independently blocks a new lease.
            let native = p.native_idle().or_else(|e| {
                if e.code == "profile_busy"
                    && let Some(markers) = &self.profile_markers
                {
                    self.check_root()?;
                    markers.release(self.singleton_root())?;
                    p.native_idle()
                } else {
                    Err(e)
                }
            });
            if native.is_ok()
                || !self.profile_cloned && native.as_ref().is_err_and(|e| e.code == "profile_busy")
            {
                self.profile_lease.take();
            }
            match native {
                Ok(()) => self.profile_child = None,
                Err(e) => {
                    first.get_or_insert_with(|| Fault::cleanup(e));
                }
            }
        }
        if self.profile_cloned && helpers_gone {
            if staging_proved
                && !self.staging_removed
                && (self.profile_child.is_none() || self.owned_browser)
                && self
                    .resources
                    .iter()
                    .all(|(path, _, _)| !path.starts_with(&self.dir))
            {
                match remove_private_directory(&self.dir, &self.directory) {
                    Ok(()) => {
                        // An owned browser can die before startup observes all its singleton
                        // symlinks. The drained groups and pinned staging tree prove cleanup.
                        self.staging_removed = true;
                        self.profile_child = None;
                        self.profile_lease.take();
                    }
                    Err(e) => {
                        first.get_or_insert_with(|| Fault::cleanup(e));
                    }
                }
            }
            if let Some((path, directory)) = &self.profile_tmp {
                match remove_private_directory(path, directory) {
                    Ok(()) => self.profile_tmp = None,
                    Err(e) => {
                        first.get_or_insert_with(|| Fault::cleanup(e));
                    }
                }
            }
        }
        if let Some(e) = first {
            return Err(e);
        }
        let mut receipt = json!({"reaped":self.reaped,"display_clean":true,"close_method":if self.notified {"graceful"} else {"group_drain"}});
        if self.owned_browser {
            receipt["outcome"] = json!("closed");
            if let Some(access) = &self.source_access {
                receipt["source_access"] = access.receipt();
            }
            receipt["secrets"] = self.secrets_removal();
        }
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
        fs::{DirBuilderExt, PermissionsExt, symlink},
        net::{SocketAddr, UnixListener},
    };

    // Tests that census or spawn share the host's child table.
    static SERIAL: Mutex<()> = Mutex::new(());
    const FIXTURE_READY: Duration =
        Duration::from_secs(if cfg!(debug_assertions) { 10 } else { 3 });
    const STARTUP_ASSERT_LIMIT: Duration =
        Duration::from_secs(if cfg!(debug_assertions) { 5 } else { 1 });
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn work() -> PathBuf {
        work_at(&std::env::temp_dir().canonicalize().unwrap())
    }

    fn work_at(root: &Path) -> PathBuf {
        let dir = root.join(format!("sp-program-{}", &token().unwrap()[..16]));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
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
    fn group_kills_and_reaps_child_that_ignores_cdp_eof() {
        use std::os::unix::process::ExitStatusExt;

        let _serial = serial();
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "trap '' TERM; printf 'ready\\n'; read -r line <&3; printf 'eof\\n'; exec sleep 30",
            ])
            .process_group(0)
            .stdout(Stdio::piped());
        let port = crate::cdp::ProfilePort::pipe(&mut command).unwrap();
        let mut child = command.spawn().unwrap();
        drop(command);
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        drop(port);
        line.clear();
        output.read_line(&mut line).unwrap();
        assert_eq!(line, "eof\n");

        let pgid = Pid::from_child(&child);
        let mut group = Group {
            child,
            pgid,
            since: None,
            reaped: false,
        };
        let began = Instant::now();
        group.close().unwrap();
        assert!((Duration::from_secs(2)..Duration::from_secs(4)).contains(&began.elapsed()));
        assert!(group.reaped);
        assert_eq!(
            group.child.wait().unwrap().signal(),
            Some(Signal::KILL.as_raw())
        );
        assert_eq!(test_kill_process_group(pgid), Err(Errno::SRCH));
    }

    #[test]
    fn natp_bus_rejects_long_raw_path_before_spawn() {
        let _serial = serial();
        // The socket needs an exact byte count even when TMPDIR resolves to a long root.
        let work = work_at(Path::new("/tmp"));
        let width = UNIX_SOCKET_PATH_BYTES
            .checked_sub(work.as_os_str().len() + "/e-0123456789abcdef/bus".len() + 1)
            .expect("short socket fixture root");
        let parent = work.join("%".repeat(width));
        fs::create_dir(&parent).unwrap();
        let mut owned = Owned::new(&parent, 145).unwrap();
        let socket = owned.dir.join("bus");
        assert_eq!(socket.as_os_str().len(), UNIX_SOCKET_PATH_BYTES);
        let result = owned.bus(
            ":145",
            &work.join("auth"),
            true,
            Instant::now() + FIXTURE_READY,
        );
        let spawned = !owned.children.is_empty();
        let configured = owned.dir.join("session-bus.conf").exists();
        owned.rollback().unwrap();
        fs::remove_dir_all(&work).unwrap();
        let fault = result.unwrap_err();
        assert_eq!(fault.code, "bus_socket_path_too_long");
        assert!(!spawned && !configured && !socket.exists());
        assert!(!fault.detail.contains(work.to_str().unwrap()));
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

    #[test]
    fn natp_fontconfig_copies_only_verified_entries() {
        let source = work();
        let target = work();
        let cache = source.join(".cache/fontconfig");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cache)
            .unwrap();
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(cache.join("clean.cache-12"))
            .unwrap()
            .write_all(b"fixture cache")
            .unwrap();
        fs::write(source.join("foreign-cache"), b"foreign").unwrap();
        symlink(source.join("foreign-cache"), cache.join("linked.cache-12")).unwrap();
        let oversized = fs::File::create(cache.join("large.cache-12")).unwrap();
        oversized.set_len(16 * 1024 * 1024 + 1).unwrap();
        let target_dir = crate::profile::read_directory(&target).unwrap();
        let seeded = target.join(".cache/fontconfig");
        seed_fontconfig_cache(&source, &target_dir, Instant::now()).unwrap();
        assert!(!seeded.exists());
        seed_fontconfig_cache(&source, &target_dir, Instant::now() + FIXTURE_READY).unwrap();
        assert_eq!(
            fs::read(seeded.join("clean.cache-12")).unwrap(),
            b"fixture cache"
        );
        assert_eq!(fs::read_dir(&seeded).unwrap().count(), 1);

        // A link in either directory chain cannot redirect a read or a write.
        fs::rename(source.join(".cache"), source.join("cache-original")).unwrap();
        symlink(source.join("cache-original"), source.join(".cache")).unwrap();
        fs::remove_dir_all(&seeded).unwrap();
        assert!(
            seed_fontconfig_cache(&source, &target_dir, Instant::now() + FIXTURE_READY).is_err()
        );
        assert!(!seeded.exists());
        fs::remove_file(source.join(".cache")).unwrap();
        fs::rename(source.join("cache-original"), source.join(".cache")).unwrap();
        fs::create_dir(target.join("foreign-dir")).unwrap();
        symlink(target.join("foreign-dir"), &seeded).unwrap();
        assert!(
            seed_fontconfig_cache(&source, &target_dir, Instant::now() + FIXTURE_READY).is_err()
        );
        assert_eq!(fs::read_dir(target.join("foreign-dir")).unwrap().count(), 0);
        assert_eq!(fs::read(source.join("foreign-cache")).unwrap(), b"foreign");
        fs::remove_dir_all(source).unwrap();
        fs::remove_dir_all(target).unwrap();
    }

    fn natp_display() -> (u16, UnixListener) {
        (140..150)
            .find_map(|n| {
                let address =
                    SocketAddr::from_abstract_name(format!("standpoint-display-{n}")).unwrap();
                let reservation = UnixListener::bind_addr(&address).ok()?;
                (!x11::xsocket(n).exists() && !Path::new(&format!("/tmp/.X{n}-lock")).exists())
                    .then_some((n, reservation))
            })
            .expect("free private display")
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
    fn natp_browser_stage_redacts_os_cause() {
        let fault = startup_io(Errno::ACCESS);
        let staged = browser_open_stage(fault, "profile_clone", None);
        let detail: Value = serde_json::from_str(&staged.detail).unwrap();
        assert_eq!(
            detail["cause"],
            json!({"kind":"permission_denied","errno":Errno::ACCESS.raw_os_error()})
        );
        let fault = Fault::runtime("fixture error at /some/private/path");
        let staged = browser_open_stage(fault, "browser_launch", Some(37));
        assert_eq!(
            serde_json::from_str::<Value>(&staged.detail).unwrap(),
            json!({"stage":"browser_launch","reason":"runtime","exit_status":37})
        );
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
    #[ignore = "requires installed Google Chrome and Xvfb on a private display"]
    fn natp_cold_browser_open_and_rollback() {
        use x11rb::wrapper::ConnectionExt as _;

        let _serial = serial();
        rustix::process::set_child_subreaper(Some(Pid::INIT)).unwrap();
        let (display, _reservation) = natp_display();
        let work = work();
        let image = crate::profile::browser_identity("google-chrome").unwrap();
        let mut owned = Owned::new(&work, display).unwrap();
        let cold_home = work.join("cold-home");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&cold_home)
            .unwrap();
        assert!(!owned.dir.join(".cache/fontconfig").exists());
        let deadline = RequestBudget::current(Kind::OwnedOpen).operation_deadline();
        x11::deadline(deadline);
        let mut observer = None;
        let opened = owned
            .open_owned_browser_until(
                None,
                "about:blank",
                "640x480x24",
                &image,
                &mut observer,
                false,
                None,
                false,
                ProfileStartup {
                    deadline,
                    seed_home: Some(cold_home),
                },
            )
            .and_then(|(x, witness, profile, _, _)| {
                observer
                    .as_mut()
                    .unwrap()
                    .owned_ready(&profile, &x, &witness, "about:blank")?;
                let mut foreign_profile = Owned::new(&work, display)?;
                let other = foreign_profile.fresh_browser_profile()?;
                let foreign = other.startup_seal(&x, &witness);
                foreign_profile.rollback()?;
                require(
                    foreign.is_err_and(|e| e.code == "window_profile_unproved"),
                    "foreign window accepted",
                )?;

                // Preserve the launch nonce only in the modern X11 title property.
                let name = x11::title(&x, witness.xid)?;
                let net = x.intern_atom(false, b"_NET_WM_NAME")?.reply()?.atom;
                let utf8 = x.intern_atom(false, b"UTF8_STRING")?.reply()?.atom;
                x.delete_property(witness.xid, AtomEnum::WM_NAME.into())?
                    .check()?;
                x.change_property8(PropMode::REPLACE, witness.xid, net, utf8, b"wrong nonce")?
                    .check()?;
                require(
                    profile
                        .startup_seal(&x, &witness)
                        .is_err_and(|e| e.code == "window_profile_unproved"),
                    "window with a mismatched nonce accepted",
                )?;
                x.change_property8(PropMode::REPLACE, witness.xid, net, utf8, name.as_bytes())?
                    .check()?;
                profile.startup_seal(&x, &witness)?;
                Ok(())
            });
        drop(observer);
        let chrome_tmp = owned.profile_tmp.as_ref().map(|(path, _)| path.clone());
        let pids: Vec<_> = owned
            .children
            .iter()
            .map(|group| group.child.id())
            .collect();
        let copied_seed_marker = owned.dir.join(".cache/fontconfig/clean.cache-12").exists();
        let removed = owned.rollback();
        opened.unwrap();
        assert!(!copied_seed_marker);
        assert_eq!(removed.unwrap()["outcome"], "closed");
        assert!(!owned.has_custody(true));
        assert!(!owned.dir.exists() && !chrome_tmp.unwrap().exists());
        assert!(
            !x11::xsocket(display).exists()
                && !Path::new(&format!("/tmp/.X{display}-lock")).exists()
        );
        assert!(
            pids.into_iter()
                .all(|pid| !Path::new(&format!("/proc/{pid}")).exists())
        );
        fs::remove_dir_all(work).unwrap();
    }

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
            .launch_profile(&mut profile, &x, cmd, Instant::now())
            .unwrap_err();
        let spawned = !expired.children.is_empty();
        expired.rollback().unwrap();
        assert_eq!(fault.code, "browser_window_timeout");
        assert!(!spawned, "an expired startup spawned a child");

        for (command, budget, reason, exit) in [
            ("exit 37", FIXTURE_READY, "launcher_exited", Some(37)),
            (
                "exec sleep 30",
                Duration::from_millis(80),
                "browser_window_timeout",
                None,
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
                .launch_profile(&mut profile, &x, cmd, started + budget)
                .unwrap_err();
            assert!(started.elapsed() < FIXTURE_READY);
            let child = owned.profile_group().unwrap();
            let pid = child.child.id();
            let detail = browser_open_stage(fault, "browser_launch", child.exit_code().unwrap());
            let detail: Value = serde_json::from_str(&detail.detail).unwrap();
            assert_eq!(detail["reason"], reason);
            assert_eq!(detail["exit_status"], json!(exit));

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

    #[test]
    #[ignore = "requires installed Google Chrome for fresh profile preparation"]
    fn cix_failed_open_drains_unwitnessed_singletons() {
        let _serial = serial();
        let work = work();
        let (display, _reservation) = natp_display();
        let mut owned = Owned::new(&work, display).unwrap();
        owned.owned_browser = true;
        let profile = owned.fresh_browser_profile().unwrap();
        owned.profile_lease = Some(profile.lease().unwrap());
        owned.profile = Some(profile.clone());
        let (pid, _) = owned
            .launch(&mut Command::new("/bin/sleep").arg("30"))
            .unwrap();
        owned.profile_child = Some(Pid::from_raw(pid as i32).unwrap());
        // Model a browser killed just after publishing its lock, before the startup poll.
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        std::os::unix::fs::symlink(
            format!("{}-{pid}", hostname.trim_end()),
            profile.root.join("SingletonLock"),
        )
        .unwrap();
        fs::write(profile.dir.join("Login Data"), b"disposable fixture store").unwrap();
        let marker = owned.dir.join(".standpoint-clone-owner.json");
        assert!(marker.is_file());
        owned.children.last_mut().unwrap().child.kill().unwrap();
        let removed = owned.rollback();
        let absent = !owned.dir.exists() && !marker.exists() && !profile.root.exists();
        let has_custody = owned.has_custody(true);
        fs::remove_dir_all(work).unwrap();
        assert_eq!(removed.unwrap()["outcome"], "closed");
        assert!(absent && !has_custody);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn chrome_trust_rejects_group_writable_binary() {
        let dir = work();
        let path = dir.join("chrome");
        fs::write(&path, b"fixture").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let clean = fs::metadata(&path).unwrap();
        assert!(FileIdentity::trusted(&clean, clean.uid()));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o775)).unwrap();
        let writable = fs::metadata(&path).unwrap();
        let failure = FileIdentity::check_trust(
            FileIdentity::trusted(&writable, clean.uid()),
            &path,
            &writable,
            "wrong_owner_or_mode",
        )
        .unwrap_err();
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            failure.detail,
            format!(
                "wrong_owner_or_mode: {} uid={} mode=0775",
                path.display(),
                clean.uid()
            )
        );
    }

    fn check_display_child(command: &str, budget: Duration) -> Result<()> {
        let _guard = serial();
        let child = Command::new("/bin/sh")
            .args(["-c", command])
            .process_group(0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut group = Group {
            pgid: Pid::from_child(&child),
            child,
            since: None,
            reaped: false,
        };
        let result = group.wait_display(145, Instant::now() + budget);
        group.close().unwrap();
        result
    }

    #[test]
    fn display_readiness_reports_exit_status() {
        let fault = check_display_child("exit 37", Duration::from_secs(2)).unwrap_err();
        assert_eq!(fault.code, "display_not_ready");
        assert_eq!(fault.detail, "display :145: Xvfb exited with status 37");
    }

    #[test]
    fn display_readiness_reports_elapsed_timeout() {
        let fault = check_display_child("exec sleep 30", Duration::from_millis(40)).unwrap_err();
        assert_eq!(fault.code, "display_not_ready");
        let elapsed = fault
            .detail
            .strip_prefix("display :145: Xvfb readiness timed out after ")
            .and_then(|value| value.strip_suffix(" ms"))
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(elapsed >= 40);
    }

    #[test]
    fn display_readiness_uses_displayfd_and_refuses_a_mismatched_number() {
        let budget = Duration::from_secs(2);
        check_display_child("printf '145\n'; exec sleep 30", budget).unwrap();
        let fault = check_display_child("printf '146\n'; exec sleep 30", budget).unwrap_err();
        assert_eq!(
            fault.detail,
            "display :145: Xvfb reported an invalid display number"
        );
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

    mod program_startup {
        use super::*;
        use crate::atspi::{ProgramAccess, ProgramReader, ProgramSnapshot};
        use atspi_common::{Role, State, StateSet};
        use zbus::{Connection, zvariant::ObjectPath};

        const ROOT: &str = "/org/a11y/atspi/accessible/root";
        const WINDOW: &str = "/test/window";
        const ENTRY: &str = "/test/entry";
        const BUTTON: &str = "/test/button";
        const BUDGET: Duration = Duration::from_millis(200);
        type Children = Vec<(String, ObjectPath<'static>)>;

        struct Registry {
            app: String,
            hidden_reads: Mutex<usize>,
        }

        #[zbus::interface(name = "org.a11y.atspi.Accessible")]
        impl Registry {
            fn get_children(&self) -> Children {
                if delay(&self.hidden_reads) {
                    return vec![];
                }
                vec![(self.app.clone(), ROOT.try_into().unwrap())]
            }
        }

        fn delay(reads: &Mutex<usize>) -> bool {
            let mut reads = reads.lock().unwrap();
            let pending = *reads != 0;
            *reads = reads.saturating_sub(1);
            pending
        }

        struct Node {
            role: Role,
            name: &'static str,
            children: &'static [&'static str],
            hidden_reads: Mutex<usize>,
            unfocused_reads: Mutex<usize>,
            text: bool,
        }

        impl Node {
            fn new(role: Role, name: &'static str, children: &'static [&'static str]) -> Self {
                Self {
                    role,
                    name,
                    children,
                    hidden_reads: Mutex::new(0),
                    unfocused_reads: Mutex::new(0),
                    text: false,
                }
            }
        }

        #[zbus::interface(name = "org.a11y.atspi.Accessible")]
        impl Node {
            fn get_children(&self, #[zbus(connection)] bus: &Connection) -> Children {
                if delay(&self.hidden_reads) {
                    return vec![];
                }
                self.children
                    .iter()
                    .map(|&path| {
                        (
                            bus.unique_name().unwrap().to_string(),
                            path.try_into().unwrap(),
                        )
                    })
                    .collect()
            }

            fn get_role(&self) -> u32 {
                self.role as u32
            }

            fn get_state(&self) -> StateSet {
                let mut states =
                    State::Showing | State::Visible | State::Enabled | State::Sensitive;
                if self.role == Role::Entry {
                    states |= State::Editable | State::Focusable;
                    if !delay(&self.unfocused_reads) {
                        states |= State::Focused;
                    }
                }
                StateSet::new(states)
            }

            fn get_interfaces(&self) -> Vec<&str> {
                if self.text {
                    vec!["org.a11y.atspi.Text"]
                } else {
                    vec![]
                }
            }

            #[zbus(property)]
            fn name(&self) -> &str {
                self.name
            }
        }

        struct Component(i32, i32, i32, i32);

        #[zbus::interface(name = "org.a11y.atspi.Component")]
        impl Component {
            fn get_extents(&self, _coordinates: u32) -> (i32, i32, i32, i32) {
                (self.0, self.1, self.2, self.3)
            }
        }

        struct Text;

        #[zbus::interface(name = "org.a11y.atspi.Text")]
        impl Text {
            #[zbus(property)]
            fn character_count(&self) -> i32 {
                5
            }

            #[zbus(property)]
            fn caret_offset(&self) -> i32 {
                0
            }

            fn get_range_extents(
                &self,
                _start: i32,
                _end: i32,
                _coord: u32,
            ) -> (i32, i32, i32, i32) {
                (10, 10, 30, 20)
            }

            fn get_text(&self, _start: i32, _end: i32) -> &str {
                "hello"
            }

            fn get_n_selections(&self) -> i32 {
                0
            }
        }

        fn with_tree<T>(
            registration_reads: usize,
            window_reads: usize,
            unfocused_reads: usize,
            text: bool,
            read: impl FnOnce(ProgramAccess, Witness, Witness) -> T,
        ) -> T {
            let _serial = serial();
            let work = work();
            let mut env = Owned::new(&work, 200).unwrap();
            let (address, _) = env
                .bus(
                    ":140",
                    &work.join("unused-auth"),
                    true,
                    Instant::now() + FIXTURE_READY,
                )
                .unwrap();
            let bus = env.children.last().unwrap();
            let bus = (bus.child.id(), bus.since.unwrap());
            let pid = std::process::id();
            let birth = x11::start(pid).unwrap();
            let exe = Path::new("/proc/self/exe");
            let access = ProgramAccess {
                socket: env.dir.join("bus"),
                bus,
                registry: (pid, birth),
                image: FileIdentity::new(exe.read_link().unwrap(), &fs::metadata(exe).unwrap()),
            };
            let owned = Witness {
                xid: 1,
                pid,
                start_time: birth,
                executable: exe.read_link().unwrap(),
                class: String::new(),
                parent: 0,
                x: 0,
                y: 0,
                width: 120,
                height: 120,
                depth: 24,
                visual: 0,
            };
            let unregistered = Witness {
                pid: bus.0,
                start_time: bus.1,
                executable: PathBuf::from("dbus-daemon"),
                ..owned.clone()
            };
            let result = thread::scope(|scope| {
                let (ready, start) = mpsc::sync_channel(0);
                let (release, hold) = tokio::sync::oneshot::channel();
                scope.spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            let mut root = Node::new(Role::Application, "", &[WINDOW]);
                            root.hidden_reads = Mutex::new(window_reads);
                            let mut entry = Node::new(Role::Entry, "", &[]);
                            entry.unfocused_reads = Mutex::new(unfocused_reads);
                            entry.text = text;
                            let app = zbus::connection::Builder::address(address.as_str())
                                .unwrap()
                                .serve_at(ROOT, root)
                                .unwrap()
                                .serve_at(WINDOW, Node::new(Role::Frame, "owned", &[ENTRY, BUTTON]))
                                .unwrap()
                                .serve_at(WINDOW, Component(0, 0, 120, 120))
                                .unwrap()
                                .serve_at(ENTRY, entry)
                                .unwrap()
                                .serve_at(ENTRY, Component(10, 10, 50, 20))
                                .unwrap()
                                .serve_at(ENTRY, Text)
                                .unwrap()
                                .serve_at(BUTTON, Node::new(Role::Button, "Primary", &[]))
                                .unwrap()
                                .serve_at(BUTTON, Component(10, 40, 50, 20))
                                .unwrap()
                                .build()
                                .await
                                .unwrap();
                            let registry = zbus::connection::Builder::address(address.as_str())
                                .unwrap()
                                .name("org.a11y.atspi.Registry")
                                .unwrap()
                                .serve_at(
                                    ROOT,
                                    Registry {
                                        app: app.unique_name().unwrap().to_string(),
                                        hidden_reads: Mutex::new(registration_reads),
                                    },
                                )
                                .unwrap()
                                .build()
                                .await
                                .unwrap();
                            ready.send(()).unwrap();
                            let _ = hold.await;
                            drop((app, registry));
                        });
                });
                start
                    .recv_timeout(FIXTURE_READY)
                    .expect("accessibility fixture readiness");
                let result = read(access, owned, unregistered);
                release.send(()).unwrap();
                result
            });
            env.rollback().unwrap();
            fs::remove_dir_all(&work).unwrap();
            result
        }

        #[test]
        fn program_registration_timeout_ignores_foreign_application() {
            let (error, later) = with_tree(0, 0, 0, true, |access, _, unregistered| {
                let mut reader = ProgramReader::with_startup_budget(access, BUDGET).unwrap();
                (
                    reader.read(&unregistered, "owned", false, None),
                    reader.read(&unregistered, "owned", false, None),
                )
            });
            let error = error.err().expect("foreign application was adopted");
            assert_eq!((error.rc, error.code.as_str()), (2, "ax_app_unregistered"));
            let waited_ms = error
                .detail
                .strip_prefix("ax_app_unregistered (waited_ms=")
                .and_then(|ms| ms.strip_suffix(')'))
                .and_then(|ms| ms.parse::<u128>().ok())
                .expect("timed refusal");
            assert!(
                (BUDGET.as_millis()..STARTUP_ASSERT_LIMIT.as_millis()).contains(&waited_ms),
                "{error}"
            );
            let later = later
                .err()
                .expect("foreign application was adopted on repeat");
            assert_eq!((later.rc, later.code.as_str()), (2, "ax_app_unregistered"));
            assert_eq!(later.detail, later.code, "startup budget was used again");
        }

        #[test]
        fn program_startup_waits_for_registration_window_and_focus() {
            let snapshot = with_tree(1, 1, 1, true, |access, owned, _| {
                ProgramReader::new(access)
                    .unwrap()
                    .read(&owned, "owned", false, None)
            })
            .unwrap();
            let edit = snapshot.editable.unwrap();
            assert!(edit.focused);
            assert_eq!(edit.view("frame")["text"], "hello");
            assert_primary(&snapshot.targets);
        }

        #[test]
        fn program_zero_startup_budget_reads_ready_tree() {
            let snapshot = with_tree(0, 0, 0, true, |access, owned, _| {
                ProgramReader::with_startup_budget(access, Duration::ZERO)
                    .unwrap()
                    .read(&owned, "owned", false, None)
            })
            .unwrap();
            assert!(snapshot.editable.unwrap().focused);
            assert_primary(&snapshot.targets);
        }

        #[test]
        fn program_startup_timeout_preserves_verified_targets() {
            for text in [true, false] {
                let (elapsed, snapshot) = with_tree(0, 0, usize::MAX, text, |access, owned, _| {
                    let mut reader = ProgramReader::with_startup_budget(access, BUDGET).unwrap();
                    let began = Instant::now();
                    let result = reader.read(&owned, "owned", false, None);
                    (began.elapsed(), result)
                });
                assert!(
                    (BUDGET..STARTUP_ASSERT_LIMIT).contains(&elapsed),
                    "{elapsed:?}"
                );
                let ProgramSnapshot { editable, targets } = snapshot.unwrap();
                if text {
                    let edit = editable.unwrap();
                    assert!(!edit.focused);
                    assert_eq!(edit.view("frame")["text"], "hello");
                } else {
                    assert_eq!(editable.err().as_deref(), Some("ax_editable_unavailable"));
                }
                assert_primary(&targets);
            }
        }

        fn assert_primary(targets: &[crate::atspi::ClickTarget]) {
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].point().unwrap(), (35, 50));
        }
    }

    #[test]
    fn program_registry_waits_for_the_pinned_name_owner() {
        let _serial = serial();
        let work = work();
        let mut env = Owned::new(&work, 200).unwrap();
        let (address, _) = env
            .bus(
                ":140",
                &work.join("unused-auth"),
                true,
                Instant::now() + FIXTURE_READY,
            )
            .unwrap();
        let bus = env.children.last().unwrap();
        let bus = (bus.child.id(), bus.since.unwrap());
        let pid = std::process::id();
        let exe = Path::new("/proc/self/exe");
        let mut access = crate::atspi::ProgramAccess {
            socket: env.dir.join("bus"),
            bus,
            registry: (pid, x11::start(pid).unwrap()),
            image: FileIdentity::new(exe.read_link().unwrap(), &fs::metadata(exe).unwrap()),
        };
        let (ready, foreign, exited) = thread::scope(|scope| {
            let (connected, start) = mpsc::sync_channel(0);
            let (release, hold) = tokio::sync::oneshot::channel();
            let owner = scope.spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let bus = zbus::connection::Builder::address(address.as_str())
                            .unwrap()
                            .build()
                            .await
                            .unwrap();
                        connected.send(()).unwrap();
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        bus.request_name("org.a11y.atspi.Registry").await.unwrap();
                        hold.await.unwrap();
                    });
            });
            start
                .recv_timeout(FIXTURE_READY)
                .expect("registry fixture readiness");
            let ready = access.wait_ready();
            let image = Executable::system("sleep", "unproved").unwrap();
            let mut child = image.command().arg("30").spawn().unwrap();
            access.registry = (child.id(), x11::start(child.id()).unwrap());
            access.image = image.image;
            let foreign = access.wait_ready();
            release.send(()).unwrap();
            owner.join().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
            let exited = access.wait_ready();
            (ready, foreign, exited)
        });
        env.rollback().unwrap();
        fs::remove_dir_all(&work).unwrap();
        ready.unwrap();
        assert_eq!(foreign.unwrap_err().code, "ax_registry_unavailable");
        assert_eq!(exited.unwrap_err().code, "ax_registry_unavailable");
    }

    #[test]
    fn program_ready_refreshes_geometry_and_refuses_vanished_window() {
        use x11rb::wrapper::ConnectionExt as _;

        let display = x11::tests::TestDisplay::new();
        let x = display.connect();
        let xid = x11::tests::window(&x, x11::root(&x), 0, WindowClass::INPUT_OUTPUT);
        let pid = std::process::id();
        let selected = x11::witness_with(&x, xid, pid, x11::start(pid).unwrap(), false).unwrap();
        x.configure_window(xid, &ConfigureWindowAux::new().x(10).width(240))
            .unwrap()
            .check()
            .unwrap();
        x.change_property8(
            PropMode::REPLACE,
            xid,
            AtomEnum::WM_CLASS,
            AtomEnum::STRING,
            b"ready\0Ready\0",
        )
        .unwrap()
        .check()
        .unwrap();
        let (ready, _) = ready_program_window(&x, &selected, true).unwrap();
        assert_eq!(
            (ready.xid, ready.pid, ready.start_time),
            (selected.xid, selected.pid, selected.start_time)
        );
        assert_eq!(
            (ready.x, ready.width, ready.class.as_str()),
            (10, 240, "ready\0Ready\0")
        );
        x.unmap_window(xid).unwrap().check().unwrap();
        assert_eq!(
            ready_program_window(&x, &selected, true).unwrap_err().code,
            "window_unproved"
        );
        x.destroy_window(xid).unwrap().check().unwrap();
        assert_eq!(
            ready_program_window(&x, &selected, true).unwrap_err().code,
            "window_unproved"
        );
    }

    #[test]
    fn program_qualified_argv_refuses_invalid_arguments() {
        for argv in [
            vec![],
            vec!["".into()],
            vec![".".into()],
            vec!["..".into()],
            vec!["../bin/gedit".into()],
            vec!["bin/gedit".into()],
            vec!["gedit".into(), "a\0b".into()],
            vec!["gedit".into(); 129],
            vec!["gedit".into(), "é".repeat(4093)],
        ] {
            assert_eq!(program_argv(&argv).unwrap_err().code, "invalid_arguments");
        }
        assert_eq!(
            program_argv(&["gedit".into(), "é".repeat(4092), "".into()]).unwrap(),
            "gedit"
        );
    }

    #[test]
    fn program_root_refuses_writable_directory_and_symlink() {
        let dir = work();
        let games = dir.join("games");
        fs::create_dir(&games).unwrap();
        fs::set_permissions(&games, fs::Permissions::from_mode(0o755)).unwrap();
        let owner = fs::metadata(&games).unwrap().uid();
        assert!(trusted_program_directory(&games, owner));
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&games, &alias).unwrap();
        assert!(!trusted_program_directory(&alias, owner));
        fs::set_permissions(&games, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!trusted_program_directory(&games, owner));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn program_resolution_refuses_ambiguous_names_and_accepts_root_aliases() {
        let dir = work();
        let first = dir.join("first");
        let second = dir.join("second");
        let games = dir.join("games");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        fs::create_dir(&games).unwrap();
        let file = first.join("editor");
        let game = games.join("editor");
        for exe in [&file, &second.join("editor"), &game] {
            fs::write(exe, "test").unwrap();
            fs::set_permissions(exe, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(
            program_path("editor", &[&first, &second], None)
                .unwrap_err()
                .code,
            "ambiguous_executable"
        );
        assert_eq!(
            program_path("editor", &[&first, &games], None)
                .unwrap_err()
                .code,
            "ambiguous_executable"
        );
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&first, &alias).unwrap();
        assert_eq!(
            program_path("editor", &[&first, &alias], None).unwrap().0,
            file
        );
        assert_eq!(
            program_path("missing", &[&first], None).unwrap_err().code,
            "program_not_found"
        );
        let outside = games.join("outside");
        std::os::unix::fs::symlink(second.join("editor"), &outside).unwrap();
        assert_eq!(
            program_path("outside", &[&first, &games], None)
                .unwrap_err()
                .detail,
            "unaudited_target_outside_program_roots"
        );
        assert_eq!(
            program_path(
                second.join("editor").to_str().unwrap(),
                &[&first, &games],
                None
            )
            .unwrap_err()
            .code,
            "unsupported_launch_policy"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audited_launchers_resolve_to_their_window_images() {
        for (launcher, installed, owner) in [
            (
                "gnome-terminal",
                "/usr/bin/gnome-terminal",
                "gnome-terminal-server",
            ),
            ("libreoffice", "/usr/bin/libreoffice", "soffice.bin"),
            ("soffice", "/usr/bin/soffice", "soffice.bin"),
        ] {
            if Path::new(installed).is_file() {
                let identity = resolve_program(&[launcher.into()]).unwrap();
                assert_eq!(identity.path.file_name().unwrap(), owner);
                assert_eq!(resolve_program(&[installed.into()]).unwrap(), identity);
            }
        }
    }

    #[test]
    fn audited_launcher_refuses_changed_script_bytes() {
        let dir = work();
        let path = dir.join("launcher");
        fs::write(&path, "#!/bin/sh\nexec image\n").unwrap();
        let file = fs::File::open(&path).unwrap();
        let pin = LauncherFile::read(
            FileIdentity::new(path.clone(), &file.metadata().unwrap()),
            &file,
        )
        .unwrap();
        fs::write(&path, "#!/bin/sh\nexec other\n").unwrap();
        assert_eq!(pin.check(&file).unwrap_err().code, REPLACED);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audited_launcher_refuses_invalid_window_image() {
        static INVALID_OWNER: AuditedLauncher = AuditedLauncher {
            owner: AUDITED_LAUNCHERS[0].script,
            ..AUDITED_LAUNCHERS[0]
        };
        let spec = &AUDITED_LAUNCHERS[0];
        let script = spec.script.path();
        if !script.is_file() {
            return;
        }
        let binary = ProgramExecutable::audited(spec, &script).unwrap();
        let error = ProgramExecutable::audited(&INVALID_OWNER, &script)
            .err()
            .unwrap();
        assert_eq!(error.code, LAUNCH_POLICY);

        let pid = std::process::id();
        let birth = x11::start(pid).unwrap();
        let exe = Path::new("/proc/self/exe");
        let own = FileIdentity::new(exe.read_link().unwrap(), &fs::metadata(exe).unwrap());
        own.witness(pid, birth, "unsupported_handoff").unwrap();
        let error = binary
            .owner
            .image
            .witness(pid, birth, "unsupported_handoff")
            .unwrap_err();
        assert_eq!(error.code, "unsupported_handoff");
    }

    #[test]
    fn audited_launcher_refuses_unexpected_interpreter() {
        static WRONG_SHEBANG: AuditedLauncher = AuditedLauncher {
            shebang: AUDITED_LAUNCHERS[1].shebang,
            ..AUDITED_LAUNCHERS[0]
        };
        static WRONG_KIND: AuditedLauncher = AuditedLauncher {
            interpreter_kind: InterpreterKind::PosixSh,
            ..AUDITED_LAUNCHERS[0]
        };
        let script = AUDITED_LAUNCHERS[0].script.path();
        if !script.is_file() {
            return;
        }
        for spec in [&WRONG_SHEBANG, &WRONG_KIND] {
            let error = ProgramExecutable::audited(spec, &script).err().unwrap();
            assert_eq!(error.code, LAUNCH_POLICY);
            assert_eq!(error.detail, "unexpected_launcher_interpreter");
        }
    }

    #[test]
    fn unaudited_program_wrapper_explains_its_refusal() {
        if Path::new("/usr/bin/zless").is_file() {
            let error = resolve_program(&["zless".into()]).unwrap_err();
            assert_eq!(error.code, "unsupported_launch_policy");
            assert!(error.detail.contains("unaudited_wrapper"), "{error}");
        }
    }

    #[test]
    fn program_resident_refuses_substituted_image() {
        let argv = vec!["/usr/bin/true".into()];
        let mut identity = resolve_program(&argv).unwrap();
        assert_eq!(pin_program(&argv, &identity).unwrap().owner.image, identity);
        identity.ino ^= 1;
        assert_eq!(
            pin_program(&argv, &identity).err().unwrap().code,
            "executable_replaced"
        );
    }

    #[test]
    fn dependency_witness_refuses_a_substituted_image_or_process() {
        let pid = std::process::id();
        let start = x11::start(pid).unwrap();
        let exe = Path::new("/proc/self/exe");
        let mut image = FileIdentity::new(
            exe.read_link().unwrap(),
            fs::metadata(exe).as_ref().unwrap(),
        );
        image.witness(pid, start, "unproved").unwrap();
        assert_eq!(
            image.witness(pid, start ^ 1, "unproved").unwrap_err().code,
            "unproved"
        );
        image.ino ^= 1;
        assert_eq!(
            image.witness(pid, start, "unproved").unwrap_err().code,
            "unproved"
        );
    }

    #[test]
    fn exchange_listed_order_excl() {
        let work = work();
        let source = work.join("seeds");
        fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
        let mut list = vec![];
        for (name, text) in [("b.txt", "second\n"), ("a.txt", "first")] {
            fs::write(source.join(name), text).unwrap();
            list.push(json!({"name":name,"length":text.len(),"sha256":digest(text.as_bytes())}));
        }
        let manifest = serde_json::to_vec(&list).unwrap();
        fs::write(source.join(MANIFEST), &manifest).unwrap();
        let m = fs::metadata(&source).unwrap();
        let mut seeds = SeedRef {
            path: source.clone(),
            dev: m.dev(),
            ino: m.ino(),
            manifest_sha256: digest(&manifest),
        };
        let path = work.join("exchange");
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let exchange = crate::profile::read_directory(&path).unwrap();
        assert_eq!(stage_seeds(&seeds, &exchange).unwrap(), ["b.txt", "a.txt"]);
        assert_eq!(fs::read_to_string(path.join("a.txt")).unwrap(), "first");
        assert_eq!(
            fs::metadata(path.join("b.txt")).unwrap().mode() & 0o777,
            0o600
        );
        assert!(!path.join(MANIFEST).exists());
        // Members are created exclusively, never overwritten.
        let refused = |seeds: &SeedRef| stage_seeds(seeds, &exchange).unwrap_err().code;
        assert_eq!(refused(&seeds), "staging_exists");
        // An unlisted member or another manifest digest refuses before any write.
        fs::write(source.join("c.txt"), "x").unwrap();
        assert_eq!(refused(&seeds), "seed_mismatch");
        fs::remove_file(source.join("c.txt")).unwrap();
        seeds.manifest_sha256 = digest(b"other");
        assert_eq!(refused(&seeds), "seed_mismatch");
        // A relative or missing source refuses as a seed mismatch, never as a profile path.
        seeds.path = PathBuf::from("seeds");
        assert_eq!(refused(&seeds), "seed_mismatch");
        seeds.path = work.join("absent");
        assert_eq!(refused(&seeds), "seed_mismatch");
        // A FIFO in place of the manifest refuses without blocking on an absent writer.
        seeds.path = source.clone();
        fs::remove_file(source.join(MANIFEST)).unwrap();
        fd::mkfifoat(fd::CWD, source.join(MANIFEST), fd::Mode::RUSR).unwrap();
        assert_eq!(refused(&seeds), "seed_mismatch");
        // Count, name, uniqueness and size limits refuse before any member is read; the
        // boundaries pass validation and stop at the inventory check.
        fs::remove_file(source.join(MANIFEST)).unwrap();
        let seed = |name: String, length: u64| json!({"name":name,"length":length,"sha256":""});
        let many = |n: u64, length| (0..n).map(|i| seed(format!("s{i}.txt"), length)).collect();
        let one = |name: &str, length| vec![seed(name.into(), length)];
        for (list, code) in [
            (vec![], "invalid_seed"),
            (many(65, 1), "invalid_seed"),
            (many(64, 1), "seed_mismatch"),
            (vec![seed("a.txt".into(), 1); 2], "invalid_seed"),
            (one("../a.txt", 1), "invalid_seed"),
            (one(".txt", 1), "invalid_seed"),
            (one("a.md", 1), "invalid_seed"),
            (one("a.txt", (1 << 20) + 1), "invalid_seed"),
            (one("a.txt", 1 << 20), "seed_mismatch"),
            (many(17, 1 << 20), "invalid_seed"),
            (many(16, 1 << 20), "seed_mismatch"),
        ] {
            let manifest = serde_json::to_vec(&list).unwrap();
            fs::write(source.join(MANIFEST), &manifest).unwrap();
            seeds.manifest_sha256 = digest(&manifest);
            assert_eq!(refused(&seeds), code, "{list:?}");
        }
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn program_child_pid_and_ambiguous_window() {
        let _serial = serial();
        let mut leader = Command::new("/bin/sh")
            .args(["-c", "sleep 30 & wait"])
            .process_group(0)
            .spawn()
            .unwrap();
        let group = Pid::from_child(&leader);
        LAUNCHED.lock().unwrap().insert(group.as_raw_pid());
        let children = format!("/proc/{0}/task/{0}/children", leader.id());
        let until = Instant::now() + Duration::from_secs(5);
        let child = loop {
            if let Some(pid) = fs::read_to_string(&children)
                .unwrap()
                .split_whitespace()
                .next()
            {
                break pid.parse().unwrap();
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(5));
        };
        // A window-owning child proves membership; a process outside the group never does.
        assert!(member(child, group) && member(leader.id(), group));
        assert!(!member(std::process::id(), group));
        kill_process_group(group, Signal::KILL).unwrap();
        leader.wait().unwrap();
        LAUNCHED.lock().unwrap().remove(&group.as_raw_pid());
        let window = |xid| Witness {
            xid,
            pid: child,
            start_time: 70,
            executable: "/usr/bin/x".into(),
            class: String::new(),
            parent: 1,
            x: 0,
            y: 0,
            width: 10,
            height: 10,
            depth: 24,
            visual: 33,
        };
        let tied = || vec![window(5), window(6)];
        assert_eq!(select_main(vec![], None).unwrap(), None);
        assert_eq!(select_main(vec![window(5)], None).unwrap(), Some(window(5)));
        assert_eq!(select_main(tied(), Some(6)).unwrap(), Some(window(6)));
        assert_eq!(
            select_main(tied(), None).unwrap_err().code,
            "ambiguous_window"
        );
        assert_eq!(
            select_main(tied(), Some(9)).unwrap_err().code,
            "ambiguous_window"
        );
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

    #[test]
    fn program_human_blocks_sibling() {
        let work = work();
        let d = custody(&work);
        let revision = || d.lock().unwrap().revision;
        let initial = revision();
        d.lock().unwrap().take("lease-a").unwrap();
        let held = revision();
        assert!(held > initial);
        // Sibling AI input, activation and joins all wait for the display's HUMAN lease.
        let idle = || d.lock().unwrap().idle();
        assert_eq!(idle().unwrap_err().code, "custody_unavailable");
        let taken = d.lock().unwrap().take("lease-b");
        assert_eq!(taken.unwrap_err().code, "custody_unavailable");
        let join = d.lock().unwrap().admit(&work.join("b"), None);
        assert_eq!(join.unwrap_err().code, "custody_unavailable");
        d.lock().unwrap().give("lease-b");
        assert_eq!(d.lock().unwrap().input.as_deref(), Some("lease-a"));
        assert_eq!(revision(), held);
        assert!(idle().is_err());
        d.lock().unwrap().give("lease-a");
        idle().unwrap();
        let returned = revision();
        assert!(returned > held);
        d.lock().unwrap().admit(&work.join("b"), None).unwrap();
        assert!(revision() > returned);
        d.lock().unwrap().server.rollback().unwrap();
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn program_partial_close_retry() {
        // The real census inspects the whole process. Run this case in a process
        // without the unrelated children of the other graphical tests.
        const ISOLATED: &str = "STANDPOINT_TEST_ISOLATED_PARTIAL_CLOSE";
        if std::env::var_os(ISOLATED).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "environment::tests::program_partial_close_retry"])
                .env(ISOLATED, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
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
        assert_eq!(pending.unwrap_err().code, "cleanup_unproved");
        assert_eq!(env.program.as_ref().unwrap().escaped, [id]);
        // Staging stays while the escapee may still use it.
        assert!(env.has_custody(true) && env.dir.exists());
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
    }

    #[test]
    fn secrets_route_accepts_one_unix_session_socket() {
        for address in [
            "unix:path=/run/user/7/bus",
            "unix:path=/run/user/7/bus,guid=0123456789abcdef0123456789abcdef",
            "unix:path=/run/session-bus",
        ] {
            assert!(session_bus(address), "{address}");
        }
        for address in [
            "",
            "disabled:",
            "unix:abstract=/run/user/7/bus",
            "unix:path=relative/bus",
            "unix:path=/a;unix:path=/b",
            "unix:path=/run/user/7/bus,guid=short",
            "unix:path=/run/user/7/bus,guid=0123456789abcdef0123456789abcdeg",
            "unix:path=/run/user/7/bus,other=x",
            "unixexec:path=/bin/sh",
            "unix:path=/run/user/7/bus\0",
        ] {
            assert!(!session_bus(address), "{address:?}");
        }
    }

    #[test]
    fn secrets_frames_end_where_their_bodies_end() {
        use std::os::unix::net::UnixStream;

        /// The other end of the stream, reading each frame as far as its header says it goes.
        struct Peer(UnixStream);
        impl Peer {
            fn take(&mut self, count: usize) -> Vec<u8> {
                let mut bytes = vec![0u8; count];
                self.0.read_exact(&mut bytes).unwrap();
                bytes
            }

            /// One frame: all of it, the length of its head, its serial and its body.
            fn frame(&mut self) -> (Vec<u8>, usize, u32, Vec<u8>) {
                let mut all = self.take(16);
                assert_eq!(&all[..4], b"l\x01\x00\x01");
                let (body, serial, fields) = (
                    word(&all, 4).unwrap() as usize,
                    word(&all, 8).unwrap(),
                    word(&all, 12).unwrap() as usize,
                );
                let header = (16 + fields).div_ceil(8) * 8;
                all.extend(self.take(header - 16));
                let end = all.len();
                all.extend(self.take(body));
                let body = all[end..].to_vec();
                (all, header, serial, body)
            }

            /// A method return to the call `reply_to`, carrying `body`.
            fn answer(&mut self, reply_to: u32, body: &[u8]) {
                let mut reply = vec![b'l', 2, 0, 1];
                reply.extend((body.len() as u32).to_le_bytes());
                reply.extend(1u32.to_le_bytes());
                reply.extend(8u32.to_le_bytes());
                reply.extend([5, 1, b'u', 0]);
                reply.extend(reply_to.to_le_bytes());
                reply.extend(body);
                self.0.write_all(&reply).unwrap();
            }
        }

        // Three calls on one stream. The second carries a body, so the third shows where the
        // second ended.
        let (stream, peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(FIXTURE_READY)).unwrap();
        peer.set_write_timeout(Some(FIXTURE_READY)).unwrap();
        let mut peer = Peer(peer);
        let asked = thread::spawn(move || {
            let mut ask = BusAsk {
                stream,
                serial: 0,
                until: Instant::now() + FIXTURE_READY,
            };
            (
                ask.call("ListNames", "", &[]).unwrap(),
                ask.call("GetNameOwner", "s", &text_body(SECRETS)).unwrap(),
                ask.call("ListNames", "", &[]).unwrap(),
            )
        });
        let (first, header, serial, body) = peer.frame();
        assert_eq!((header % 8, serial, body), (0, 1, Vec::<u8>::new()));
        peer.answer(serial, &[]);
        let (_, header, serial, sent) = peer.frame();
        assert_eq!(
            (serial, sent.as_slice()),
            (2, text_body(SECRETS).as_slice())
        );
        // The body ends off an eight-byte boundary.
        assert_ne!((header + sent.len()) % 8, 0);
        peer.answer(serial, &text_body(":1.0"));
        // The byte after that body is the first of the next frame, not padding.
        let mut third = peer.take(1);
        assert_eq!(third, b"l");
        third.extend(peer.take(first.len() - 1));
        assert_eq!(&third[..8], &first[..8]);
        assert_eq!((word(&third, 8), &third[12..]), (Some(3), &first[12..]));
        peer.answer(3, &[]);
        // Each answer is the one to its own call, body included.
        let (first, second, third) = asked.join().unwrap();
        assert!(matches!(first, Answer::Body(ref body) if body.is_empty()));
        assert!(matches!(second, Answer::Body(ref body) if *body == text_body(":1.0")));
        assert!(matches!(third, Answer::Body(ref body) if body.is_empty()));
    }

    #[test]
    fn secrets_log_keeps_counts_of_destinations_and_nothing_else() {
        // Lines of the proxy's own log, as it prints them on one pipe.
        fn counted(owner: Option<&str>, lines: &[&str], expected: (u64, u64)) {
            let calls = Arc::new(Mutex::new(SecretsCalls {
                owner: owner.map(str::to_owned),
                ..SecretsCalls::default()
            }));
            let mut signal = false;
            for line in lines {
                account(line.as_bytes(), &mut signal, &calls);
            }
            let counts = calls.lock().unwrap();
            assert_eq!((counts.keyring, counts.refused), expected, "{lines:?}");
        }
        const KEYRING: [&str; 4] = [
            "C16: -> org.freedesktop.secrets call org.freedesktop.Secret.Service.ReadAlias \
             at /org/freedesktop/secrets",
            "B6: <- :1.1 return from C16",
            "C17: -> :1.0 call org.freedesktop.Secret.Collection.SearchItems \
             at /org/freedesktop/secrets/collection/login",
            "B7: <- :1.0 return from C17",
        ];
        const STOPPED: [&str; 17] = [
            "C18: -> org.freedesktop.portal.Desktop call org.freedesktop.DBus.Properties.Get \
             at /org/freedesktop/portal/desktop",
            "*HIDDEN* (ping)",
            "B8: <- (no sender) return from C18",
            "*REWRITTEN*",
            "C19: -> org.freedesktop.DBus call org.freedesktop.DBus.GetNameOwner \
             at /org/freedesktop/DBus",
            "Filtering message due to arg0 org.freedesktop.portal.Desktop, policy: 0 (required 1)",
            "B9: <- (no sender) return from C19",
            "*REWRITTEN*",
            "C20: -> org.freedesktop.DBus call org.freedesktop.DBus.StartServiceByName \
             at /org/freedesktop/DBus",
            "Filtering message due to arg0 org.freedesktop.portal.Desktop, policy: 0 (required 2)",
            "*HIDDEN* (ping)",
            "B10: <- (no sender) return from C20",
            "*REWRITTEN*",
            "C21: -> :1.5 call org.standpoint.Sentinel.Ping at /org/standpoint/Sentinel",
            "*HIDDEN* (ping)",
            "B11: <- (no sender) return from C21",
            "*REWRITTEN*",
        ];
        const QUIET: [&str; 12] = [
            "C1: -> org.freedesktop.DBus call org.freedesktop.DBus.Hello at /org/freedesktop/DBus",
            "B1: <- org.freedesktop.DBus return from C1",
            "C2: -> org.freedesktop.DBus fake AddMatch for org.freedesktop.secrets",
            "C3: -> org.freedesktop.DBus fake GetNameOwner for org.freedesktop.secrets",
            "B3: <- org.freedesktop.DBus return from C2",
            "*SKIPPED*",
            "C22: -> org.freedesktop.DBus call org.freedesktop.DBus.AddMatch at /org/freedesktop/DBus",
            "B12: <- org.freedesktop.DBus return from C22",
            "B13: <- :1.0 signal org.freedesktop.Secret.Service.CollectionChanged \
             at /org/freedesktop/secrets",
            "B2: <- org.freedesktop.DBus signal org.freedesktop.DBus.NameAcquired \
             at /org/freedesktop/DBus",
            "C23: -> :1.0 return from B13",
            "Failed to connect to bus",
        ];

        // A call reaches the keyring service by its name, and by the unique name of its owner,
        // which the bus behind the route told.
        counted(Some(":1.0"), &KEYRING, (2, 0));
        // Until the bus names the owner, a call to a unique name is not known to be the keyring's.
        counted(None, &KEYRING, (1, 0));
        // A call the proxy stops is logged like any call. Then comes a mark, or two, and the
        // answer the proxy writes itself. Each stopped call is counted once.
        counted(Some(":1.0"), &STOPPED, (0, 4));
        counted(None, &STOPPED, (0, 4));
        // Calls to the bus daemon, the answers the proxy gives within the scope itself, the
        // service's own signal and what is not a message count for nothing.
        counted(Some(":1.0"), &QUIET, (0, 0));
        counted(
            Some(":1.0"),
            &[KEYRING.as_slice(), STOPPED.as_slice(), QUIET.as_slice()].concat(),
            (2, 4),
        );
        // A signal the proxy keeps from the browser is stopped too: the mark after its line.
        counted(
            None,
            &[
                "B14: <- :1.5 signal org.standpoint.Sentinel.Announced \
                 at /org/standpoint/Sentinel",
                "*FILTERED IN*",
                "*FILTERED IN*",
            ],
            (0, 1),
        );
    }

    #[test]
    fn secrets_receipt_separates_the_keyring_from_the_site() {
        let work = work();
        let mut owned = Owned::new(&work, 200).unwrap();
        owned.owned_browser = true;
        for (reason, reachability, diagnosis) in [
            ("disabled_by_policy", "not_requested", "secrets_disabled"),
            ("opt_out", "not_requested", "secrets_disabled"),
            ("bus_unavailable", "unreachable", "keyring_unreachable"),
            ("bus_unreachable", "unreachable", "keyring_unreachable"),
        ] {
            owned.secrets = Secrets {
                reason: Some(reason),
                store: Some("basic"),
                ..Secrets::default()
            };
            let receipt = owned.secrets_receipt();
            assert!(receipt["proxy_identity"].is_null(), "{reason}");
            assert_eq!(
                (
                    receipt["secrets_grant"].as_str(),
                    receipt["password_store_requested"].as_str(),
                    receipt["keyring_reachability"].as_str(),
                    receipt["diagnosis"].as_str(),
                ),
                (
                    Some("none"),
                    Some("basic"),
                    Some(reachability),
                    Some(diagnosis)
                ),
                "{reason}"
            );
        }
        // Behind a standing route, the bus answers whether the keyring service exists. The
        // product never learns what the site decided.
        for (owner, reachability, diagnosis) in [
            (true, "reachable", "keyring_reachable"),
            (false, "unreachable", "keyring_unreachable"),
        ] {
            owned.secrets = Secrets {
                proxy: Some((1, 1)),
                store: Some("gnome-libsecret"),
                owner: Some(owner),
                proved: true,
                granted: true,
                ..Secrets::default()
            };
            let receipt = owned.secrets_receipt();
            assert_eq!(
                (
                    receipt["secrets_grant"].as_str(),
                    receipt["scope"].as_str(),
                    receipt["service_owner"].as_bool(),
                    receipt["scope_proved"].as_bool(),
                    receipt["keyring_reachability"].as_str(),
                    receipt["diagnosis"].as_str(),
                    receipt["site_decision"].as_str(),
                ),
                (
                    Some("scoped_proxy"),
                    Some(SECRETS),
                    Some(owner),
                    Some(true),
                    Some(reachability),
                    Some(diagnosis),
                    Some("unknown"),
                ),
                "owner={owner}"
            );
        }
        owned.secrets = Secrets::default();
        assert_eq!(owned.secrets_removal()["proxy_lifecycle"], "not_created");
        owned.rollback().unwrap();
        fs::remove_dir_all(&work).unwrap();
    }

    fn secrets_route_prerequisites() -> std::result::Result<(), String> {
        // The runtime uses pinned system paths. The test also respects tools hidden by PATH.
        let path = std::env::var_os("PATH").unwrap_or_default();
        for name in ["dbus-daemon", "xdg-dbus-proxy"] {
            if !std::env::split_paths(&path).any(|dir| {
                let path = dir.join(name);
                path.is_file() && fd::access(path, fd::Access::EXEC_OK).is_ok()
            }) {
                return Err(format!("{name} unavailable on PATH"));
            }
        }
        let proxy = Executable::system("xdg-dbus-proxy", "secrets_proxy_unavailable")
            .map_err(|error| format!("xdg-dbus-proxy unavailable: {error}"))?;
        let mut probe = proxy
            .command()
            .env_clear()
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("xdg-dbus-proxy could not start: {error}"))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let reason = loop {
            match probe.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => {
                    return Err(format!("xdg-dbus-proxy --version returned {status}"));
                }
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Ok(None) => break "xdg-dbus-proxy --version timed out".into(),
                Err(error) => break format!("could not check xdg-dbus-proxy --version: {error}"),
            }
        };
        let _ = probe.kill();
        let reap_by = Instant::now() + FIXTURE_READY;
        loop {
            match probe.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if crate::authority::retry_poll(reap_by) => (),
                result => panic!("could not reap the xdg-dbus-proxy version probe: {result:?}"),
            }
        }
        Err(reason)
    }

    fn skip_secrets_route(reason: impl std::fmt::Display) {
        // Write directly to stderr so the skip is visible with libtest's default capture.
        writeln!(
            std::io::stderr(),
            "SKIP secrets_route_is_scoped_and_removed: {reason}"
        )
        .expect("could not report the D-Bus prerequisite skip");
    }

    #[test]
    fn secrets_route_is_scoped_and_removed() {
        if let Err(reason) = secrets_route_prerequisites() {
            skip_secrets_route(reason);
            return;
        }
        let _serial = serial();
        let (work, other) = (work(), work());
        let auth = work.join("Xauthority");
        // The caller's session bus, which is another instance's own private bus here: a
        // browser's instance has the one socket of its route, and no bus of its own.
        let mut caller = Owned::new(&other, 199).unwrap();
        let (bus, _) = match caller.bus(":199", &auth, false, Instant::now() + FIXTURE_READY) {
            Ok(bus) => bus,
            Err(error) => {
                caller.rollback().unwrap();
                fs::remove_dir_all(&other).unwrap();
                fs::remove_dir_all(&work).unwrap();
                skip_secrets_route(format_args!("private session bus could not start: {error}"));
                return;
            }
        };
        let mut owned = Owned::new(&work, 200).unwrap();
        owned.owned_browser = true;
        let socket = owned.dir.join(SECRETS_SOCKET);
        // A session bus the caller did not name, or named in a form that is not one socket.
        // Nothing is started for any of them, so no socket is left.
        for address in [
            "disabled:",
            "unixexec:path=/bin/sh",
            "unix:abstract=/run/user/7/bus",
        ] {
            assert!(
                matches!(
                    owned
                        .secrets_route(address, ":200", &auth, Instant::now() + FIXTURE_READY)
                        .unwrap(),
                    Route::Failed("bus_unavailable")
                ),
                "{address}"
            );
            assert!(owned.children.is_empty() && !socket.exists(), "{address}");
        }
        // A route to a bus that cannot be reached fails once its proxy is up. The proxy is
        // stopped there and its socket removed at once, as the browser opens without the route.
        let absent = format!("unix:path={}", work.join("absent").display());
        assert!(matches!(
            owned
                .secrets_route(&absent, ":200", &auth, Instant::now() + FIXTURE_READY)
                .unwrap(),
            Route::Failed("bus_unreachable")
        ));
        assert!(owned.children.is_empty() && !socket.exists());
        let removal = owned.secrets_removal();
        let proxy = removal["proxy"].clone();
        assert_ne!(
            (proxy["pid"].as_u64(), proxy["start_time"].as_u64()),
            (Some(0), Some(0))
        );
        assert_eq!(
            (
                removal["proxy_lifecycle"].as_str(),
                removal["socket_absent"].as_bool(),
                removal["removal_proved"].as_bool(),
            ),
            (Some("retired_at_open"), Some(true), Some(true))
        );
        assert!(
            x11::start(proxy["pid"].as_u64().unwrap() as u32).ok() != proxy["start_time"].as_u64()
        );
        // The receipt of that failed route connects to nothing: a listener put where the
        // route's socket stood hears no connection.
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let receipt = owned.secrets_receipt();
        listener.set_nonblocking(true).unwrap();
        assert!(matches!(
            listener.accept(),
            Err(ref refused) if refused.kind() == std::io::ErrorKind::WouldBlock
        ));
        drop(listener);
        fs::remove_file(&socket).unwrap();
        assert_eq!(
            (
                receipt["secrets_grant"].as_str(),
                receipt["proxy_identity"].is_null(),
                receipt["service_owner"].is_null(),
                receipt["keyring_reachability"].as_str(),
                receipt["diagnosis"].as_str(),
            ),
            (
                Some("none"),
                true,
                true,
                Some("unreachable"),
                Some("keyring_unreachable")
            )
        );
        // A route to a bus that answers stands, and shows the scope's names alone. This bus
        // has no keyring service.
        let route = owned
            .secrets_route(&bus, ":200", &auth, Instant::now() + FIXTURE_READY)
            .unwrap();
        assert!(matches!(route, Route::Granted));
        assert!(socket.metadata().unwrap().file_type().is_socket());
        assert!(owned.resources.iter().any(|(path, _, _)| path == &socket));
        assert_eq!(
            owned.names_behind(Instant::now() + FIXTURE_READY).unwrap(),
            (None, true)
        );
        let receipt = owned.secrets_receipt();
        assert_eq!(
            (
                receipt["secrets_grant"].as_str(),
                receipt["service_owner"].as_bool(),
                receipt["diagnosis"].as_str(),
            ),
            (
                Some("scoped_proxy"),
                Some(false),
                Some("keyring_unreachable")
            )
        );
        let proxy = &receipt["proxy_identity"];
        let (pid, start) = (
            proxy["pid"].as_u64().unwrap(),
            proxy["start_time"].as_u64().unwrap(),
        );
        assert_ne!((pid, start), (0, 0));
        let receipt = owned.rollback().unwrap();
        assert_eq!(
            (
                receipt["secrets"]["proxy_lifecycle"].as_str(),
                receipt["secrets"]["socket_absent"].as_bool(),
                receipt["secrets"]["removal_proved"].as_bool(),
            ),
            (Some("reaped"), Some(true), Some(true))
        );
        assert!(x11::start(pid as u32).ok() != Some(start) && !socket.exists());
        assert!(!owned.has_custody(true));
        // An instance directory too long to hold the route's socket gets no route, and nothing
        // is started for it: the browser then opens as one that has no route.
        let deep = work.join("d".repeat(96));
        fs::DirBuilder::new().mode(0o700).create(&deep).unwrap();
        let mut far = Owned::new(&deep, 201).unwrap();
        far.owned_browser = true;
        assert!(far.dir.join(SECRETS_SOCKET).as_os_str().len() >= 108);
        assert!(matches!(
            far.secrets_route(&bus, ":201", &auth, Instant::now() + FIXTURE_READY)
                .unwrap(),
            Route::Failed("socket_path_unavailable")
        ));
        assert!(far.children.is_empty());
        assert_eq!(far.secrets_receipt()["diagnosis"], "keyring_unreachable");
        assert_eq!(
            far.rollback().unwrap()["secrets"]["proxy_lifecycle"],
            "not_created"
        );
        caller.rollback().unwrap();
        fs::remove_dir_all(&other).unwrap();
        fs::remove_dir_all(&work).unwrap();
    }
}
