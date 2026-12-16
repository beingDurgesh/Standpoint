//! Resident standpoint-line/v1 adapter. The caller authenticates the scope
//! and retains this handle until close is proved.
//! Nothing here registers a public route or transfers a Python-owned PTY.
use crate::{
    Fault, Result,
    action::{
        Ledger,
        run_journal::{Run, RunAdmission, RunScope},
    },
    environment::{Executable, SerialChild, SerialExit, SerialPty},
    frame::digest,
    require,
    run_protocol::{
        Action, Capabilities, Custody, Expect, Locator, MAX_RECEIPT_BYTES, Observation, Receipt,
        Route, Step, StepStatus,
    },
    run_reactor::{
        Consumer, Input, Owner, Probe, RunClock, Source, Stamp, StepExecutor, StepWindow, Ticket,
        Transport, Watermark,
    },
    token,
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{self as fd, Mode, OFlags, ResolveFlags, SealFlags},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{Read, Seek, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const IDENTITY: &str = "VM_IDENTITY_UNPROVED";
const PIN: &str = "VM_PIN_MISMATCH";
const INVALID: &str = "VM_RECORD_INVALID";
const EXITED: &str = "VM_LAUNCH_EXITED";
const LIMIT: usize = 64 << 10;
const PROTOCOL: &str = "standpoint-line/v1";

fn before(end: Instant) -> Result<()> {
    require(Instant::now() < end, "deadline")
}

fn open(path: &Path, flags: OFlags) -> Result<File> {
    require(
        path.is_absolute()
            && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
            && !path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            && !path.as_os_str().as_encoded_bytes().iter().any(|b| *b < 32),
        "VM_PATH_INVALID",
    )?;
    Ok(fd::openat2(
        fd::CWD,
        path,
        flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?
    .into())
}

fn identity(m: &fs::Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

fn private(file: &File, directory: bool) -> Result<()> {
    let m = file.metadata()?;
    require(
        m.uid() == rustix::process::getuid().as_raw()
            && if directory {
                m.is_dir() && m.mode() & 0o7777 == 0o700
            } else {
                m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600
            },
        "VM_RECORD_UNSAFE",
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    path: PathBuf,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    mode: String,
    argv: [String; 7],
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Console {
    kind: String,
    protocol: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Readiness {
    kind: String,
    timeout_ms: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: String,
    id: String,
    label: String,
    revision: u64,
    digest: String,
    launch: Launch,
    assets: [Asset; 2],
    console: Console,
    readiness: Readiness,
}

impl Record {
    fn read(file: &File, id: &str, revision: u64, expected: &str) -> Result<Self> {
        let mut bytes = vec![];
        file.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        require(bytes.len() <= LIMIT, INVALID)?;
        let mut row: Self = serde_json::from_slice(&bytes).map_err(|_| Fault::refuse(INVALID))?;
        let mut body = serde_json::to_value(&row)?;
        body.as_object_mut()
            .ok_or_else(|| Fault::refuse(INVALID))?
            .remove("digest");
        require(
            row.digest == expected && digest(&serde_json::to_vec(&body)?) == expected,
            "VM_RECORD_DIGEST_MISMATCH",
        )?;
        require(
            row.revision == revision && revision > 0,
            "VM_REVISION_MISMATCH",
        )?;
        let [_, accel, mode, kernel_flag, kernel, initrd_flag, initrd] = &row.launch.argv;
        // Path equality normalizes "." and repeated separators. The prepared
        // argv must use the exact names whose bytes the registration covers.
        if row.assets[1].path.as_os_str() == kernel.as_str() {
            row.assets.swap(0, 1);
        }
        require(
            row.schema == "standpoint.prepared-vm/v1"
                && row.id == id
                && !row.label.trim().is_empty()
                && row.console.kind == "serial"
                && row.console.protocol == PROTOCOL
                && row.readiness.kind == "serial_prompt"
                && (1..=60_000).contains(&row.readiness.timeout_ms)
                && row.launch.mode == "supervised"
                && accel == "-accel"
                && matches!(mode.as_str(), "kvm" | "tcg")
                && kernel_flag == "-kernel"
                && initrd_flag == "-initrd"
                && kernel != initrd
                && row.assets[0].path.as_os_str() == kernel.as_str()
                && row.assets[1].path.as_os_str() == initrd.as_str(),
            INVALID,
        )?;
        row.profile()?;
        Ok(row)
    }

    fn profile(&self) -> Result<(&'static str, &'static str)> {
        match Path::new(&self.launch.argv[0])
            .file_name()
            .and_then(|s| s.to_str())
        {
            Some("qemu-system-aarch64") => Ok(("virt", "ttyAMA0")),
            Some("qemu-system-x86_64") => Ok(("q35", "ttyS0")),
            _ => Err(Fault::refuse(INVALID)),
        }
    }
}

/// Check the still-open inode and its name on each side of the digest pass.
/// Only immutable sealed snapshots of the hashed image bytes reach QEMU.
struct Pin {
    path: PathBuf,
    meta: fs::Metadata,
}

impl Pin {
    fn verify(&self, current: &fs::Metadata) -> Result<()> {
        let m = &self.meta;
        require(
            current.is_file()
                && identity(m) == identity(current)
                && m.len() == current.len()
                && (m.ctime(), m.ctime_nsec()) == (current.ctime(), current.ctime_nsec()),
            PIN,
        )
    }

    fn unchanged(&self) -> Result<()> {
        self.verify(&fs::symlink_metadata(&self.path)?)
    }

    fn read(path: &Path, expected: &str, copy: bool, end: Instant) -> Result<(Self, File)> {
        before(end)?;
        let mut input = open(path, OFlags::RDONLY)?;
        let pin = Self {
            path: path.into(),
            meta: input.metadata()?,
        };
        require(pin.meta.is_file(), "VM_PIN_UNSAFE")?;
        let mut image = if copy {
            Some(File::from(fd::memfd_create(
                "standpoint-serial",
                fd::MemfdFlags::CLOEXEC | fd::MemfdFlags::ALLOW_SEALING,
            )?))
        } else {
            None
        };
        let mut hash = Sha256::new();
        let mut buf = [0; LIMIT];
        let mut total = 0;
        loop {
            before(end)?;
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            require(total <= pin.meta.len(), PIN)?;
            hash.update(&buf[..n]);
            if let Some(output) = &mut image {
                output.write_all(&buf[..n])?;
            }
        }
        require(
            total == pin.meta.len() && crate::hex(&hash.finalize()) == expected,
            PIN,
        )?;
        pin.verify(&input.metadata()?)?;
        pin.unchanged()?;
        if let Some(mut file) = image {
            fd::fcntl_add_seals(
                &file,
                SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
            )?;
            file.rewind()?;
            return Ok((pin, file));
        }
        Ok((pin, input))
    }
}

/// Share the prepared registry's lock and crash marker with the legacy path.
/// A pending or unproved reservation must outlive a failed teardown.
struct Lease {
    home: PathBuf,
    directory: File,
    lock: File,
    name: String,
    record: Pin,
    marker: Vec<u8>,
}

impl Lease {
    fn acquire(home: &Path, id: &str, revision: u64, pin: &str) -> Result<(Self, Record)> {
        require(
            (1..=48).contains(&id.len())
                && id.as_bytes()[0].is_ascii_alphanumeric()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
            "VM_PREPARATION_ID_INVALID",
        )?;
        let directory = open(home, OFlags::DIRECTORY | OFlags::RDONLY)?;
        private(&directory, true)?;
        let flags = OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let name = format!(".{id}.lock");
        let lock = File::from(fd::openat(
            &directory,
            &name,
            flags | OFlags::RDWR | OFlags::CREATE,
            Mode::RUSR | Mode::WUSR,
        )?);
        private(&lock, false)?;
        fd::flock(&lock, fd::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| Fault::refuse("VM_RESERVED"))?;
        require(lock.metadata()?.len() == 0, "VM_RESERVED")?;
        directory.sync_all()?;
        let path = format!("{id}.json");
        let file = File::from(fd::openat(
            &directory,
            &path,
            flags | OFlags::RDONLY,
            Mode::empty(),
        )?);
        private(&file, false)?;
        let record = Pin {
            path: home.join(path),
            meta: file.metadata()?,
        };
        let row = Record::read(&file, id, revision, pin)?;
        let lease = Self {
            home: home.into(),
            directory,
            lock,
            name,
            record,
            marker: vec![],
        };
        lease.verify()?;
        Ok((lease, row))
    }

    fn verify(&self) -> Result<()> {
        self.verify_lock()?;
        self.record.unchanged()
    }

    fn verify_lock(&self) -> Result<()> {
        private(&self.directory, true)?;
        private(&self.lock, false)?;
        let mut contents = vec![0; self.marker.len() + 1];
        require(
            identity(&self.directory.metadata()?) == identity(&fs::symlink_metadata(&self.home)?)
                && identity(&self.lock.metadata()?)
                    == identity(&fs::symlink_metadata(self.home.join(&self.name))?)
                && self.lock.read_at(&mut contents, 0)? == self.marker.len()
                && contents.starts_with(&self.marker),
            IDENTITY,
        )
    }

    fn record(&mut self, data: Vec<u8>) -> Result<()> {
        if !data.is_empty() {
            require(
                self.lock.write_at(&data, 0)? == data.len(),
                "VM_LOCK_UNSAFE",
            )?;
        }
        self.lock.set_len(data.len() as u64)?;
        self.lock.sync_all()?;
        self.marker = data;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Operation<'a> {
    Type(&'a str),
    Enter,
    Clear,
    Poweroff,
}

impl<'a> Operation<'a> {
    fn select(step: &'a Step) -> Result<Self> {
        require(
            matches!(step.target, Some(Locator::Session {}))
                && step.precondition.is_none()
                && step.wait_until.is_none(),
            "unsupported",
        )?;
        match (&step.action, &step.expect) {
            (Action::Type { text }, Some(Expect::Value {})) => {
                require(
                    matches!(text.as_str(), "true" | "false" | "count")
                        || text.strip_prefix("echo ").is_some_and(|s| {
                            (16..=64).contains(&s.len())
                                && s.bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        }),
                    "unsupported",
                )?;
                Ok(Self::Type(text))
            }
            (Action::Key { keysym }, Some(Expect::State {})) => {
                match keysym.to_ascii_lowercase().as_str() {
                    "enter" | "return" => Ok(Self::Enter),
                    "ctrl+c" => Ok(Self::Clear),
                    "ctrl+d" => Ok(Self::Poweroff),
                    _ => Err(Fault::refuse("unsupported")),
                }
            }
            _ => Err(Fault::refuse("unsupported")),
        }
    }

    fn packet(self, nonce: &str) -> String {
        match self {
            Self::Type(text) => format!("T {nonce} {text}\n"),
            Self::Enter => format!("K {nonce} \r\n"),
            Self::Clear => format!("K {nonce} \x03\n"),
            Self::Poweroff => format!("K {nonce} \x04\n"),
        }
    }
}

/// Keep partial records private. The projected screen is reconstructed only
/// from the allowlisted line, canonical statuses, counts and the prompt.
#[derive(Default)]
struct ConsoleState {
    fragment: Vec<u8>,
    discard: bool,
    ready: bool,
    line: Option<String>,
    screen: VecDeque<String>,
}

struct Exchange<'a> {
    nonce: &'a str,
    operation: Operation<'a>,
    matched: bool,
    status: Option<u8>,
}

impl ConsoleState {
    fn project(&mut self, text: String) {
        self.screen.push_back(text);
        while self.screen.len() > 12 || self.screen.iter().map(|s| s.len() + 1).sum::<usize>() > 448
        {
            self.screen.pop_front();
        }
    }

    fn record(&mut self, bytes: &[u8], reply: Option<&mut Exchange<'_>>) -> Result<()> {
        let bytes = bytes
            .strip_suffix(b"\r\r")
            .or_else(|| bytes.strip_suffix(b"\r"))
            .unwrap_or(bytes);
        if bytes == b"SP-READY" {
            if reply.is_none_or(|r| r.matched) {
                self.ready = true;
                if self.screen.back().is_none_or(|s| s != "guest>") {
                    self.project("guest>".into());
                }
            }
            return Ok(());
        }
        let Some(reply) = reply else { return Ok(()) };
        let Ok(line) = std::str::from_utf8(bytes) else {
            return Ok(());
        };
        let Some((tag, body)) = line.split_once(' ') else {
            return Ok(());
        };
        let (nonce, value) = body
            .split_once(' ')
            .map_or((body, None), |(n, v)| (n, Some(v)));
        if nonce != reply.nonce {
            return Ok(());
        }
        require(!reply.matched, "event_order")?;
        match (reply.operation, tag, value) {
            (Operation::Type(text), "SP-ECHO", Some(v)) if v == text => {
                self.line = Some(text.into());
                self.project(text.into());
                self.ready = true; // T has no subsequent prompt.
            }
            (Operation::Enter, "SP-OUT", Some(v))
                if self.line.as_deref().and_then(|l| l.strip_prefix("echo ")) == Some(v) =>
            {
                self.project(v.into());
                return Ok(());
            }
            (Operation::Enter, "SP-COUNT", Some(v))
                if self.line.as_deref() == Some("count")
                    && (1..=9).contains(&v.len())
                    && v.bytes().all(|b| b.is_ascii_digit()) =>
            {
                self.project(format!("executions {v}"));
                return Ok(());
            }
            (Operation::Enter, "SP-DONE", Some(v)) => {
                // This fixture has a closed command grammar. A valid status
                // belonging to another command is not the expected result.
                let expected = u8::from(self.line.as_deref() == Some("false"));
                require(v == expected.to_string(), "serial_status")?;
                self.line = None;
                self.project(format!("exit {v}"));
                reply.status = Some(expected);
            }
            (Operation::Clear, "SP-CLEAR", None) => {
                self.line = None;
                self.project("^C".into());
            }
            _ => return Err(Fault::refuse("serial_record")),
        }
        reply.matched = true;
        Ok(())
    }

    fn feed(&mut self, bytes: &[u8], mut reply: Option<&mut Exchange<'_>>) -> Result<()> {
        for &byte in bytes {
            if byte == b'\n' {
                if !self.discard {
                    let mut line = std::mem::take(&mut self.fragment);
                    self.record(&line, reply.as_deref_mut())?;
                    line.clear();
                    self.fragment = line;
                }
                self.discard = false;
            } else if !self.discard {
                if self.fragment.len() == 512 {
                    self.discard = true;
                    self.fragment.clear();
                } else {
                    self.fragment.push(byte);
                }
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct Snapshot {
    pub context: String,
    pub generation: String,
    pub sequence: u64,
    pub epoch: u64,
    pub text: String,
    pub ready_to_record_ns: u128,
}

#[derive(Clone, Serialize)]
pub struct Effect {
    pub kind: &'static str,
    pub nonce: String,
    pub value_sha256: Option<String>,
    pub exit_status: Option<u8>,
    pub generation: String,
    pub before_sequence: u64,
    pub sequence: u64,
    pub ready_to_record_ns: Option<u128>,
    pub rtt_ns: u128,
}

#[derive(Clone, Serialize)]
pub struct Cleanup {
    #[serde(flatten)]
    exit: Option<SerialExit>,
    pub guest_absent: bool,
    pub pty_absent: bool,
}

struct Grant {
    context: String,
    generation: String,
    sequence: u64,
    end: Instant,
}

/// Give the control reader only revocation, never a serial writer or a
/// consumer. Linearize takeover with the single nonblocking PTY write.
#[derive(Clone)]
pub struct SerialControl {
    owner: Owner,
    stopped: Arc<Mutex<Option<&'static str>>>,
}

impl SerialControl {
    fn live(&self) -> Result<std::sync::MutexGuard<'_, Option<&'static str>>> {
        let guard = self
            .stopped
            .lock()
            .map_err(|_| Fault::refuse("input_uncertain"))?;
        if let Some(reason) = *guard {
            return Err(Fault::refuse(reason));
        }
        Ok(guard)
    }

    fn stop(&self, reason: &'static str) {
        self.stopped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(reason);
    }

    pub fn takeover(&self) {
        self.stop("takeover");
        self.owner.takeover();
    }

    pub fn close(&self) {
        self.stop("closed");
        self.owner.close();
    }
}

pub struct Serial {
    binding: [String; 3],
    control: SerialControl,
    reader: Consumer,
    stamp: Stamp,
    record: Record,
    lease: Option<Lease>,
    launcher: Executable,
    pins: [Pin; 3],
    images: Option<[File; 2]>,
    tty: SerialPty,
    child: Option<SerialChild>,
    open_end: Instant,
    cleanup_end: Instant,
    startup_ns: Option<u128>,
    generation: String,
    sequence: u64,
    epoch: u64,
    console: ConsoleState,
    grant: Option<Grant>,
    effect: Option<Effect>,
    fenced: bool,
    cleanup: Option<Cleanup>,
}

impl Serial {
    /// Scope comes from the authenticated holder, never a request field.
    /// Reserve before spawning so the actor can retry cleanup after an
    /// unsuccessful open.
    pub fn reserve(
        home: &Path,
        id: &str,
        revision: u64,
        pin: &str,
        scope: RunScope<'_>,
        epoch: u64,
        clock: &RunClock,
    ) -> Result<Self> {
        let binding = [scope.principal, scope.incarnation, scope.session];
        require(binding.iter().all(|s| !s.is_empty()), "wrong_binding")?;
        before(clock.work_end())?;
        let (lease, record) = Lease::acquire(home, id, revision, pin)?;
        let end = clock
            .work_end()
            .min(Instant::now() + Duration::from_millis(u64::from(record.readiness.timeout_ms)));
        let (binary, file) = Pin::read(
            Path::new(&record.launch.argv[0]),
            &record.launch.sha256,
            false,
            end,
        )?;
        let launcher = SerialChild::launcher(&binary.path, file)?;
        let image = |a: &Asset| Pin::read(&a.path, &a.sha256, true, end);
        let (kernel, kernel_fd) = image(&record.assets[0])?;
        let (initrd, initrd_fd) = image(&record.assets[1])?;
        require(identity(&kernel.meta) != identity(&initrd.meta), INVALID)?;
        let owner = Owner::default();
        let stamp = Stamp {
            generation: u64::from_str_radix(&token()?[..16], 16).map_err(Fault::runtime)?,
            sequence: 0,
        };
        let reader = owner.consumer(Transport::Serial, stamp)?;
        before(end)?;
        Ok(Self {
            binding: binding.map(str::to_owned),
            control: SerialControl {
                owner,
                stopped: Arc::default(),
            },
            reader,
            stamp,
            record,
            lease: Some(lease),
            launcher,
            pins: [binary, kernel, initrd],
            images: Some([kernel_fd, initrd_fd]),
            tty: SerialPty::open()?,
            child: None,
            open_end: end,
            cleanup_end: clock.cleanup_end(),
            startup_ns: None,
            generation: token()?[..32].into(),
            sequence: 0,
            epoch,
            console: ConsoleState::default(),
            grant: None,
            effect: None,
            fenced: false,
            cleanup: None,
        })
    }

    fn lease(&self) -> Result<&Lease> {
        self.lease.as_ref().ok_or_else(|| Fault::refuse("closed"))
    }

    fn child(&self) -> Result<&SerialChild> {
        self.child.as_ref().ok_or_else(|| Fault::refuse("closed"))
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(SerialChild::pid)
    }

    fn pins(&self) -> Result<()> {
        self.lease()?.verify()?;
        for pin in &self.pins {
            pin.unchanged()?;
        }
        Ok(())
    }

    pub fn start(&mut self, clock: &RunClock) -> Result<()> {
        require(
            !self.fenced && self.images.is_some() && self.child.is_none(),
            "closed",
        )?;
        let end = self.open_end.min(clock.work_end());
        if let Err(error) = self.launch(end) {
            self.finish(self.cleanup_end.min(clock.cleanup_end()))?;
            return Err(error);
        }
        Ok(())
    }

    fn launch(&mut self, end: Instant) -> Result<()> {
        before(end)?;
        drop(self.control.live()?);
        self.pins()?;
        let (machine, console) = self.record.profile()?;
        let accel = self.record.launch.argv[2].as_str();
        let cpu = if accel == "kvm" {
            SerialChild::require_kvm()?;
            "host"
        } else {
            "max"
        };
        let mut cmd = self.launcher.command();
        let images = self.images.take().ok_or_else(|| Fault::refuse("closed"))?;
        let path = |file: &File| format!("/proc/self/fd/{}", file.as_raw_fd());
        let lease = self.lease()?;
        cmd.env_clear()
            .env("HOME", &lease.home)
            .current_dir(path(&lease.directory))
            .args([
                "-no-user-config",
                "-machine",
                machine,
                "-accel",
                accel,
                "-cpu",
                cpu,
                "-m",
                "512",
                "-nodefaults",
                "-display",
                "none",
                "-nic",
                "none",
                "-monitor",
                "none",
                "-chardev",
                "stdio,id=console,signal=off",
                "-serial",
                "chardev:console",
                "-kernel",
                &path(&images[0]),
                "-initrd",
                &path(&images[1]),
                "-append",
                &format!("console={console} quiet rdinit=/init"),
            ]);
        self.tty.attach(&mut cmd)?;
        let lease = self.lease.as_mut().ok_or_else(|| Fault::refuse("closed"))?;
        lease.record(b"pending".to_vec())?;
        lease.verify()?;
        {
            let _live = self.control.live()?;
            self.child = Some(SerialChild::spawn(cmd, images, end)?);
        }
        let child = self.child.as_mut().ok_or_else(|| Fault::refuse(EXITED))?;
        let birth = child.bind()?;
        lease.record(serde_json::to_vec(
            &json!([child.pid(),birth,{"pty":self.tty.path}]),
        )?)?;
        self.tty.check_supervisor()?;
        self.startup_ns = Some(self.wait_record(end, None, None)?);
        Ok(())
    }

    fn verify(&self) -> Result<()> {
        require(!self.fenced, "input_uncertain")?;
        self.pins()?;
        let child = self.child()?;
        child.verify_live(&self.launcher.image)?;
        self.tty.verify_guest(child.pid())?;
        Ok(())
    }

    fn advance(&mut self) -> Result<()> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Fault::refuse("event_overflow"))?;
        self.stamp.sequence = self.sequence;
        self.reader.event(self.stamp)
    }

    fn fence(&mut self) {
        self.fenced = true;
        self.grant = None;
        self.control.owner.input_uncertain();
    }

    fn holder(&self, scope: RunScope<'_>) -> Result<()> {
        require(
            self.binding == [scope.principal, scope.incarnation, scope.session],
            "wrong_binding",
        )?;
        drop(self.control.live()?);
        require(self.startup_ns.is_some() && !self.fenced, "unsupported")
    }

    pub fn ticket(&self, scope: RunScope<'_>, clock: RunClock) -> Result<Ticket> {
        self.holder(scope)?;
        self.control.owner.queue(clock).inspect_err(|error| {
            if error.code == "queue_overflow" {
                self.control.stop("queue_overflow");
            }
        })
    }

    pub fn control(&self) -> SerialControl {
        self.control.clone()
    }

    pub fn text(&self) -> String {
        self.console
            .screen
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn last_effect(&self) -> Option<&Effect> {
        self.effect.as_ref()
    }

    pub fn snapshot(&mut self, scope: RunScope<'_>, clock: &RunClock) -> Result<Snapshot> {
        self.holder(scope)?;
        self.grant = None;
        let end = clock.work_end();
        before(end)?;
        let mut remaining = LIMIT;
        if let Err(error) = self
            .drain_bytes(end, &mut remaining, None)
            .and_then(|_| self.verify())
        {
            self.fence();
            return Err(error);
        }
        require(self.console.ready, "stale_probe")?;
        let context = token()?;
        let _live = self.control.live()?;
        before(end)?;
        self.grant = Some(Grant {
            context: context.clone(),
            generation: self.generation.clone(),
            sequence: self.sequence,
            end,
        });
        Ok(Snapshot {
            context,
            generation: self.generation.clone(),
            sequence: self.sequence,
            epoch: self.epoch,
            text: self.text(),
            ready_to_record_ns: self
                .startup_ns
                .ok_or_else(|| Fault::refuse("unsupported"))?,
        })
    }
}

impl Serial {
    /// One cumulative byte budget per exchange, including fragmented wakes.
    /// A marker in the prefix of a saturated drain is never an acknowledgement.
    fn drain_bytes(
        &mut self,
        end: Instant,
        remaining: &mut usize,
        mut exchange: Option<&mut Exchange<'_>>,
    ) -> Result<()> {
        let mut buf = [0; 4096];
        loop {
            before(end)?;
            require(*remaining > 0, "event_overflow")?;
            let size = buf.len().min(*remaining);
            match rustix::io::read(self.tty.master()?, &mut buf[..size]) {
                Err(Errno::AGAIN) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(_) | Ok(0) => return Err(Fault::refuse(EXITED)),
                Ok(n) => {
                    *remaining -= n;
                    self.advance()?;
                    self.console.feed(&buf[..n], exchange.as_deref_mut())?;
                }
            }
        }
    }

    /// PTY and pidfd readiness are hints. Polling in bounded slices also
    /// observes the reactor's control reader when the guest is silent.
    fn wake(&self, end: Instant, watch_tty: bool) -> Result<(Instant, bool, PollFlags)> {
        let mut fds = [
            PollFd::new(self.child()?.pidfd()?, PollFlags::IN),
            PollFd::new(self.tty.master()?, PollFlags::IN),
        ];
        let timeout = end
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(25));
        let count = if watch_tty { 2 } else { 1 };
        match poll(
            &mut fds[..count],
            Some(&timeout.try_into().map_err(Fault::runtime)?),
        ) {
            Err(Errno::INTR) => return Ok((Instant::now(), false, PollFlags::empty())),
            Err(e) => return Err(e.into()),
            Ok(_) => (),
        }
        let now = Instant::now();
        let child = fds[0].revents();
        let tty = fds[1].revents();
        require(
            !child.intersects(PollFlags::ERR | PollFlags::NVAL) && !tty.contains(PollFlags::NVAL),
            EXITED,
        )?;
        Ok((now, !child.is_empty(), tty))
    }

    fn wait_record(
        &mut self,
        end: Instant,
        window: Option<&StepWindow<'_>>,
        mut reply: Option<&mut Exchange<'_>>,
    ) -> Result<u128> {
        let mut remaining = LIMIT;
        loop {
            drop(self.control.live()?);
            if let Some(window) = window {
                window.check()?;
            }
            before(end)?;
            let (wake, exited, tty) = self.wake(end, true)?;
            require(
                !exited && !tty.intersects(PollFlags::HUP | PollFlags::ERR),
                EXITED,
            )?;
            if !tty.contains(PollFlags::IN) {
                continue;
            }
            self.drain_bytes(end, &mut remaining, reply.as_deref_mut())?;
            if self.console.ready
                && reply.as_ref().is_none_or(|r| r.matched)
                && self.console.fragment.is_empty()
                && !self.console.discard
            {
                let accepted = wake.elapsed();
                self.verify()?;
                // The descriptor and pin witnesses can race a late record or
                // a hangup. Do not publish a prefix invalidated during them.
                let accepted_sequence = self.sequence;
                self.drain_bytes(end, &mut remaining, reply.as_deref_mut())?;
                require(self.sequence == accepted_sequence, "event_order")?;
                before(end)?;
                return Ok(accepted.as_nanos());
            }
        }
    }

    /// There is no poweroff message. Only a *natural* zero status collected
    /// from this waitable leader plus an absent process group proves Ctrl+D.
    fn poweroff(&mut self, window: &StepWindow<'_>, end: Instant) -> Result<()> {
        let mut watch = true;
        let mut remaining = LIMIT;
        loop {
            window.check()?;
            before(end)?;
            let child = self.child.as_mut().ok_or_else(|| Fault::refuse(EXITED))?;
            if let Some(exit) = child.collect()? {
                require(
                    exit.close_method == "natural" && exit.exit_code == 0,
                    "serial_exit",
                )?;
                require(child.absent()?, "serial_group_live")?;
                self.tty.close()?;
                self.pins()?;
                self.advance()?;
                return window.check();
            }
            let (_, exited, tty) = self.wake(end, watch)?;
            if exited {
                continue;
            }
            if tty.intersects(PollFlags::HUP | PollFlags::ERR) {
                watch = false; // Avoid a level-triggered hangup spin.
            } else if tty.contains(PollFlags::IN)
                && let Err(error) = self.drain_bytes(end, &mut remaining, None)
            {
                if error.code != EXITED {
                    return Err(error);
                }
                watch = false;
            }
        }
    }

    fn confirm(
        &mut self,
        operation: Operation<'_>,
        nonce: &str,
        sent: Instant,
        end: Instant,
        window: &StepWindow<'_>,
    ) -> Result<Effect> {
        window.check()?;
        let before_sequence = self.sequence;
        self.console.ready = false;
        let mut reply = Exchange {
            operation,
            nonce,
            matched: false,
            status: None,
        };
        let wake = if operation == Operation::Poweroff {
            self.poweroff(window, end)?;
            reply.status = Some(0);
            None
        } else {
            Some(self.wait_record(end, Some(window), Some(&mut reply))?)
        };
        let rtt_ns = sent.elapsed().as_nanos();
        let (kind, value_sha256) = match operation {
            Operation::Type(text) => ("guest-serial-echo", Some(digest(text.as_bytes()))),
            Operation::Enter => ("guest-serial-exit", None),
            Operation::Clear => ("guest-serial-clear", None),
            Operation::Poweroff => ("guest-serial-poweroff", None),
        };
        Ok(Effect {
            kind,
            nonce: nonce.into(),
            value_sha256,
            exit_status: reply.status,
            generation: self.generation.clone(),
            before_sequence,
            sequence: self.sequence,
            ready_to_record_ns: wake,
            rtt_ns,
        })
    }

    pub fn close(&mut self, clock: &RunClock) -> Result<Cleanup> {
        self.finish(clock.cleanup_end())
    }

    fn finish(&mut self, end: Instant) -> Result<Cleanup> {
        if let Some(cleanup) = &self.cleanup {
            return Ok(cleanup.clone());
        }
        self.control.close();
        self.fenced = true;
        self.grant = None;
        self.cleanup_end = end;
        let cleanup = self.cleanup_resources(end).map_err(Fault::cleanup)?;
        self.lease.take();
        self.cleanup = Some(cleanup.clone());
        Ok(cleanup)
    }

    fn cleanup_resources(&mut self, end: Instant) -> Result<Cleanup> {
        self.images.take();
        let exit = self
            .child
            .as_mut()
            .map(|child| child.close(end))
            .transpose()?;
        self.tty.close()?;
        before(end)?;
        if let Some(lease) = &mut self.lease {
            lease.verify_lock()?;
            if !lease.marker.is_empty() {
                lease.record(vec![])?;
            }
        }
        Ok(Cleanup {
            exit,
            guest_absent: true,
            pty_absent: true,
        })
    }
}

impl Drop for Serial {
    fn drop(&mut self) {
        if self.cleanup.is_none() {
            // Drop cannot report success. Leave the durable reservation
            // occupied on any failure, including an exhausted teardown cut.
            let _ = self.finish(self.cleanup_end);
        }
    }
}

impl Source for Serial {
    type Output = ();

    fn arm(&mut self, window: &StepWindow<'_>) -> Result<()> {
        window.check()?;
        self.verify()
    }

    fn drain(&mut self, window: &StepWindow<'_>) -> Result<()> {
        let mut remaining = LIMIT;
        self.drain_bytes(window.deadline(), &mut remaining, None)
    }

    fn fence(&mut self, _: &StepWindow<'_>) -> Result<()> {
        self.verify()
    }

    fn probe(&mut self, baseline: &Watermark, _: &StepWindow<'_>) -> Result<Probe<()>> {
        // The private random consumer stamp also binds a StepWindow to this
        // serial owner. Another session's writer cannot authorize our PTY.
        require(
            baseline.stamp(Transport::Serial) == Some(self.stamp),
            "wrong_binding",
        )?;
        require(self.console.ready, "stale_probe")?;
        Ok(Probe::Ready(()))
    }
}

pub struct SerialExecutor<'a, 'ledger> {
    run: Run<'ledger>,
    receiver: Receiver<'a>,
}

struct Receiver<'a> {
    serial: &'a mut Serial,
    grant: Grant,
    steps: usize,
    minimum: Duration,
}

impl Serial {
    /// Claim the plan under the very same scope that holds the PTY. An
    /// externally supplied Run could belong to a different journal scope
    /// even if it named this context. Rejoin remains a read on the ledger.
    pub fn executor<'a, 'ledger>(
        &'a mut self,
        scope: RunScope<'_>,
        ledger: &'ledger Ledger,
        request: &[u8],
        capabilities: &Capabilities,
    ) -> Result<SerialExecutor<'a, 'ledger>> {
        self.holder(scope)?;
        let ms = capabilities
            .min_room_ms
            .get(&Route::Serial)
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let live = self.grant.as_ref().map(|grant| Observation {
            context: &grant.context,
            capabilities,
            route: Route::Serial,
            width: 0,
            height: 0,
            regions: &[],
        });
        let RunAdmission::Execute(run) = ledger.admit_run(scope, request, live.as_ref())? else {
            return Err(Fault::refuse("already_dispatched"));
        };
        let grant = self
            .grant
            .take()
            .ok_or_else(|| Fault::refuse("stale_probe"))?;
        let receiver = Receiver {
            serial: self,
            grant,
            steps: run.plan().steps.len(),
            minimum: Duration::from_millis(u64::from(*ms)),
        };
        Ok(SerialExecutor { run, receiver })
    }
}

impl StepExecutor for SerialExecutor<'_, '_> {
    fn execute(&mut self, index: u8, step: &Step, window: &mut StepWindow<'_>) -> Result<Receipt> {
        self.execute_with(index, step, window, |fd, packet| {
            rustix::io::write(fd, packet)
        })
    }
}

impl SerialExecutor<'_, '_> {
    fn execute_with(
        &mut self,
        index: u8,
        step: &Step,
        window: &mut StepWindow<'_>,
        send: impl FnOnce(&OwnedFd, &[u8]) -> rustix::io::Result<usize>,
    ) -> Result<Receipt> {
        let start = Instant::now();
        let admitted = self
            .run
            .plan()
            .steps
            .get(usize::from(index))
            .ok_or_else(|| Fault::refuse("unknown_step"))?;
        require(
            serde_json::to_vec(admitted)? == serde_json::to_vec(step)?,
            "run_body_changed",
        )?;
        // Bind the durable intent to the exact challenge before the write.
        // A lost terminal can still be joined to a captured guest packet
        // without exposing the challenge in the public receipt.
        let nonce = &token()?[..32];
        let proposal = (!step.is_read()).then(|| digest(nonce.as_bytes()));
        let receiver = &mut self.receiver;
        receiver.serial.effect = None;
        // The journal owns the ordinal and proposal. Its intent is durable
        // before any receiver checks or input. Only publish a synced terminal.
        let committed = self.run.step(
            index,
            proposal.as_deref(),
            receiver.serial.epoch,
            receiver.grant.sequence,
            |step, receipt| receiver.dispatch(start, step, window, receipt, nonce, send),
        );
        committed
            .and_then(|r| Receipt::decode(&r.encode()?))
            .inspect_err(|_| {
                receiver.serial.effect = None;
                receiver.serial.fence();
            })
    }
}

impl Receiver<'_> {
    // Account for escaped policy bytes, progression and the longest terminal
    // fields before input. A valid policy in a request can still overflow an
    // individual receipt. Do not lose the outcome after a physical write.
    fn reserve_receipt(receipt: &Receipt) -> Result<()> {
        let mut bound = serde_json::to_value(receipt)?;
        bound["status"] = json!(StepStatus::CancelledBeforeInput);
        bound["reason"] = json!("guest-serial-poweroff");
        bound["sequence"][1] = json!(u64::MAX);
        bound["epoch"][1] = json!(u64::MAX);
        bound["elapsed_ms"] = json!(u32::MAX);
        bound["dispatch_count"] = serde_json::Value::Null;
        bound["evidence_digest"] = json!(receipt.plan_digest);
        bound["stability_policy"] = json!(PROTOCOL);
        bound["native_outcome"] = json!("verified");
        require(
            serde_json::to_vec(&bound)?.len() <= MAX_RECEIPT_BYTES,
            "receipt_too_large",
        )
    }

    fn prepare(&mut self, index: u8, op: Operation<'_>, window: &mut StepWindow<'_>) -> Result<()> {
        let serial = &mut *self.serial;
        window.observe(serial)?;
        serial.verify()?;
        // Catch bytes that arrived during the final process/descriptor checks.
        // A changed sequence also invalidates the reactor's admission stamp.
        serial.drain(window)?;
        require(
            self.grant.generation == serial.generation
                && self.grant.sequence == serial.sequence
                && serial.console.fragment.is_empty()
                && !serial.console.discard,
            "stale_probe",
        )?;
        require(
            serial.console.line.is_some() == matches!(op, Operation::Enter | Operation::Clear),
            "serial_line",
        )?;
        require(
            op != Operation::Poweroff || usize::from(index) + 1 == self.steps,
            "serial_final",
        )?;
        require(
            serial.epoch < u64::MAX && serial.sequence < u64::MAX,
            "event_overflow",
        )?;
        window.check()
    }

    fn write_once(
        &self,
        window: &mut StepWindow<'_>,
        end: Instant,
        packet: &[u8],
        receipt: &mut Receipt,
        send: impl FnOnce(&OwnedFd, &[u8]) -> rustix::io::Result<usize>,
    ) -> Result<Instant> {
        let fd = self.serial.tty.master()?;
        // Take the takeover guard before the reactor's last control check.
        // Between admission and the one write, check only the absolute cut.
        let _live = self.serial.control.live()?;
        let sent = window
            .dispatch(Input::Direct, |_| {
                let now = Instant::now();
                if now >= end || end - now < self.minimum {
                    return Ok(None); // known non-delivery
                }
                // A reactor interruption can discard the return value after
                // delivery. Keep the attempt and byte count at the syscall.
                receipt.status = StepStatus::InputUncertain;
                receipt.dispatch_count = None;
                let written = send(fd, packet);
                let sent = Instant::now();
                if written == Ok(packet.len()) {
                    receipt.dispatch_count = Some(1);
                }
                Ok(Some(sent))
            })?
            .ok_or_else(|| Fault::refuse("deadline"))?;
        require(receipt.dispatch_count == Some(1), "serial_write")?;
        Ok(sent)
    }

    fn dispatch(
        &mut self,
        start: Instant,
        step: &Step,
        window: &mut StepWindow<'_>,
        receipt: &mut Receipt,
        nonce: &str,
        send: impl FnOnce(&OwnedFd, &[u8]) -> rustix::io::Result<usize>,
    ) -> Result<()> {
        let index = receipt.index;
        let end = window
            .deadline()
            .min(self.grant.end)
            .min(start + Duration::from_millis(u64::from(step.timeout_ms)));
        receipt.status = StepStatus::Refused;
        receipt.dispatch_count = Some(0);
        receipt.custody = Custody::Released;
        let attempt: Result<()> = (|| {
            Self::reserve_receipt(receipt)?;
            window.check()?;
            before(end)?;
            let op = Operation::select(step)?;
            let packet = op.packet(nonce);
            self.prepare(index, op, window)?;
            let sent = self.write_once(window, end, packet.as_bytes(), receipt, send)?;
            let effect = self.serial.confirm(op, nonce, sent, end, window)?;
            let evidence = digest(&serde_json::to_vec(&(
                &self.serial.record.digest,
                &receipt.plan_digest,
                index,
                &receipt.proposal_id,
                &effect,
            ))?);
            let live = self.serial.control.live()?;
            window.check()?;
            before(end)?;
            self.serial.epoch += 1;
            self.grant.sequence = self.serial.sequence;
            receipt.evidence_digest = Some(evidence);
            receipt.ack = Some(true);
            receipt.native_outcome = Some("verified".into());
            receipt.reason = effect.kind.into();
            receipt.stability_policy = Some(PROTOCOL.into());
            receipt.stability_ms = Some(0);
            receipt.status = StepStatus::Settled;
            self.serial.effect = Some(effect);
            drop(live);
            if op == Operation::Poweroff {
                self.serial.fenced = true;
                self.serial.control.close();
            }
            Ok(())
        })();
        if let Err(error) = attempt {
            if receipt.status == StepStatus::InputUncertain
                || matches!(
                    error.code.as_str(),
                    EXITED
                        | PIN
                        | IDENTITY
                        | "VM_RECORD_UNSAFE"
                        | "cleanup_unproved"
                        | "event_order"
                        | "event_overflow"
                        | "input_uncertain"
                        | "queue_overflow"
                        | "runtime"
                        | "closed"
                        | "takeover"
                )
            {
                self.serial.fence();
                receipt.custody = Custody::Fenced;
            } else if matches!(error.code.as_str(), "cancelled" | "disconnected") {
                receipt.status = StepStatus::CancelledBeforeInput;
            }
            receipt.reason = error.code;
        }
        receipt.epoch[1] = self.serial.epoch;
        receipt.sequence[1] = self.serial.sequence;
        receipt.elapsed_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
        Ok(())
    }
}
