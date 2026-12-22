//! Discovery and native window custody for existing Google Chrome profiles.
use crate::{
    Fault, Result,
    environment::{FileIdentity, dependency_result, startup_io},
    frame::digest,
    require,
    x11::{self, Witness, X},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self as fd, AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags},
    io::Errno,
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env,
    ffi::{CStr, CString, OsStr},
    fs,
    fs::File,
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const CHROME_ROOT: &str = "/opt/google/chrome";
const LAUNCHER: &str = "/opt/google/chrome/google-chrome";
const CHROME: &[&str] = &["google-chrome", "google-chrome-stable"];
const CHROME_ALIAS_DIRS: &[&str] = &["/usr/bin", "/bin"];
const SINGLETONS: [&str; 3] = ["SingletonLock", "SingletonCookie", "SingletonSocket"];

fn application(app: &str) -> Result<&'static [&'static str]> {
    match app {
        "chrome" => Ok(CHROME),
        "gedit" => Ok(&["gedit"]),
        _ => Err(Fault::refuse("unknown_application")),
    }
}

fn identity(path: &Path) -> Result<(u64, u64)> {
    Ok(file_id(&fs::symlink_metadata(path)?))
}
pub(crate) fn optional_meta(path: &Path) -> std::io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn local_dir(base: &Path, path: &Path) -> Result<()> {
    require(
        path.starts_with(base) && path.canonicalize()? == path && path.is_dir(),
        "profile_path_unproved",
    )
}

fn initialized(dir: &File, advisory: bool) -> Result<bool> {
    let m = match lstat(dir, "Preferences") {
        Ok(m) => m,
        Err(Errno::NOENT) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    require(
        kind(&m) == FileType::RegularFile
            && (!advisory || (metadata_owner(m.st_uid, m.st_mode) && m.st_nlink == 1)),
        "profile_path_unproved",
    )?;
    Ok(m.st_size > 0)
}

fn metadata_owner(uid: u32, mode: u32) -> bool {
    uid == rustix::process::getuid().as_raw() && mode & 0o022 == 0
}

fn path_fault(e: Errno, code: &str) -> Fault {
    let mut fault = startup_io(e);
    fault.code = code.into();
    fault.rc = 2;
    fault
}

fn directory_handle(path: &Path) -> Result<File> {
    open_directory(path, OFlags::PATH).map_err(|e| match e {
        Errno::NOENT => path_fault(e, "profile_replaced"),
        _ => path_fault(e, "profile_path_unproved"),
    })
}

fn directory_identity(path: &Path) -> Result<(u64, u64)> {
    Ok(file_id(
        &directory_handle(path)?.metadata().map_err(startup_io)?,
    ))
}

fn singleton_idle(root: &File) -> Result<()> {
    for name in SINGLETONS {
        require(
            matches!(lstat(root, name), Err(Errno::NOENT)),
            "profile_busy",
        )?;
    }
    Ok(())
}

fn lstat(dir: impl AsFd, name: impl rustix::path::Arg) -> rustix::io::Result<fd::Stat> {
    fd::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
}

fn kind(m: &fd::Stat) -> FileType {
    FileType::from_raw_mode(m.st_mode)
}

#[cfg(not(test))]
use fd::openat2;
#[cfg(test)]
use unit_tests::openat2;

/// Open with `flags`, again without NOATIME where the caller may not set it.
fn noatime(
    flags: OFlags,
    open: impl Fn(OFlags) -> rustix::io::Result<OwnedFd>,
) -> rustix::io::Result<File> {
    match open(flags) {
        Err(Errno::PERM) if flags.contains(OFlags::NOATIME) => open(flags - OFlags::NOATIME),
        result => result,
    }
    .map(File::from)
}

fn open_directory(path: &Path, flags: OFlags) -> rustix::io::Result<File> {
    let flags = flags | OFlags::DIRECTORY | OFlags::CLOEXEC;
    noatime(flags, |f| {
        openat2(fd::CWD, path, f, Mode::empty(), ResolveFlags::NO_SYMLINKS)
    })
}

pub(crate) fn read_directory(path: &Path) -> Result<File> {
    open_directory(path, SOURCE_FLAGS).map_err(|e| path_fault(e, "profile_path_unproved"))
}

fn read_lease(path: &Path) -> Result<File> {
    let root = read_directory(path)?;
    // Share reads while excluding a resident's in-place writer.
    fd::flock(&root, fd::FlockOperation::NonBlockingLockShared)
        .map_err(|_| Fault::refuse("profile_busy"))?;
    Ok(root)
}

fn is_entry(entry: &rustix::io::Result<fd::DirEntry>) -> bool {
    !entry
        .as_ref()
        .is_ok_and(|entry| matches!(entry.file_name().to_bytes(), b"." | b".."))
}

fn entries(dir: &File) -> Result<impl Iterator<Item = rustix::io::Result<fd::DirEntry>>> {
    Ok(Dir::read_from(dir)?.filter(is_entry))
}

const DESCEND: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);
const SOURCE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOATIME)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

fn open_source(parent: &File, name: &CStr, kind: OFlags) -> rustix::io::Result<File> {
    open_source_with(parent, name, SOURCE_FLAGS | kind)
}

fn open_source_with(parent: &File, name: &CStr, flags: OFlags) -> rustix::io::Result<File> {
    noatime(flags, |f| openat2(parent, name, f, Mode::empty(), DESCEND))
}

pub(crate) struct SourceIdentity {
    pub(crate) root: PathBuf,
    pub(crate) inodes: HashSet<(u64, u64)>,
}

#[derive(Default)]
struct CopyAccess {
    transferred: HashSet<((u64, u64), CString)>,
    inodes: HashSet<(u64, u64)>,
    write_attempts: u64,
    create_attempts: u64,
    credential_copied: u64,
    credential_skipped: u64,
}

impl CopyAccess {
    fn admit(&mut self, flags: OFlags) -> Result<()> {
        let write = flags & OFlags::ACCMODE != OFlags::RDONLY || flags.contains(OFlags::TRUNC);
        let create = flags.contains(OFlags::CREATE) || flags.contains(OFlags::TMPFILE);
        self.write_attempts += u64::from(write);
        self.create_attempts += u64::from(create);
        require(
            !write
                && !create
                && flags.contains(SOURCE_FLAGS)
                && DESCEND.contains(ResolveFlags::NO_SYMLINKS),
            "profile_source_flags",
        )
    }

    fn witness(&mut self, handle: &File) -> Result<()> {
        use rustix::io::{FdFlags, fcntl_getfd};
        let actual = fd::fcntl_getfl(handle).map_err(startup_io)?;
        require(
            actual & OFlags::ACCMODE == OFlags::RDONLY
                && actual.contains(OFlags::NOFOLLOW)
                && fcntl_getfd(handle)
                    .map_err(startup_io)?
                    .contains(FdFlags::CLOEXEC),
            "profile_source_flags",
        )?;
        self.inodes
            .insert(file_id(&handle.metadata().map_err(startup_io)?));
        Ok(())
    }

    fn open(&mut self, parent: &File, name: &CStr, kind: OFlags) -> Result<Option<File>> {
        let flags = SOURCE_FLAGS | kind;
        self.admit(flags)?;
        match open_source_with(parent, name, flags) {
            Ok(file) => {
                self.witness(&file)?;
                Ok(Some(file))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(entry_fault(e)),
        }
    }

    fn receipt(&self) -> Value {
        json!({
            "entries_read": self.transferred.len(),
            "read_only": self.write_attempts == 0,
            "no_follow": true,
            "write_attempts": self.write_attempts,
            "create_attempts": self.create_attempts,
            "credential_entries_copied": self.credential_copied,
            "credential_entries_skipped": self.credential_skipped,
        })
    }
}

fn credential_entry(path: &str, name: &CStr) -> bool {
    path.as_bytes()
        .split(|&b| b == b'/')
        .chain([name.to_bytes()])
        .any(|part| {
            let part = part.to_ascii_lowercase();
            [
                b"cookie".as_slice(),
                b"login data",
                b"web data",
                b"token",
                b"credential",
            ]
            .iter()
            .any(|needle| part.windows(needle.len()).any(|window| window == *needle))
        })
}

fn entry_fault(e: Errno) -> Fault {
    match e {
        Errno::LOOP | Errno::XDEV | Errno::NOTDIR => path_fault(e, "profile_clone_entry"),
        _ => startup_io(e),
    }
}

/// Errors after which a reflink or sendfile falls back to the next transfer method.
fn fallback(e: Errno) -> bool {
    matches!(
        e,
        Errno::OPNOTSUPP | Errno::NOTTY | Errno::XDEV | Errno::INVAL | Errno::NOSYS | Errno::PERM
    )
}

fn source_entry(parent: &File, name: &CStr, kind: OFlags) -> Result<File> {
    open_source(parent, name, kind).map_err(entry_fault)
}

fn stamp(m: &fs::Metadata) -> (u64, i64, i64, i64, i64) {
    (
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

const CLONE_SECONDS: f64 = 6.0;
// Owned opens leave room after the copy for display startup, CDP checks and rollback.
const OWNED_CLONE_BASE: Duration = Duration::from_secs(12);
const OWNED_CLONE_LIMIT: Duration = Duration::from_secs(100);
const CLONE_BYTES_PER_SECOND: u64 = 64 * 1024 * 1024;
// Reads of one store that kept changing under the copy.
const RESTING_READS: usize = 16;
const RESTING_PAUSE: Duration = Duration::from_millis(5);
const ENTRY_LIMIT: usize = 65536;

/// Whether a profile entry stays out of every clone.
fn excluded(bytes: &[u8], depth: usize) -> bool {
    // A `-shm` is the mapped index of a `-wal`; SQLite rebuilds it when it is absent.
    bytes.ends_with(b"-shm")
        || bytes.starts_with(b"Singleton")
        || bytes == b"DevToolsActivePort"
        || depth == 0
            && matches!(
                bytes,
                b"Cache" | b"Code Cache" | b"GPUCache" | b"DawnGraphiteCache" | b"DawnWebGPUCache"
            )
}

/// Whether `bytes` names a journal of one of `stores`, the unexcluded regular files beside it.
fn journal(bytes: &[u8], stores: &[CString]) -> bool {
    bytes
        .strip_suffix(b"-wal")
        .or_else(|| bytes.strip_suffix(b"-journal"))
        .is_some_and(|store| stores.iter().any(|name| name.as_bytes() == store))
}

#[cfg(test)]
thread_local! {
    pub(crate) static AFTER_OWNED_CHUNK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    pub(crate) static AFTER_OWNED_REFLINK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// One copy of a profile tree its browser may still be writing.
struct CopyProfile {
    deadline: Instant,
    owned_window: Option<(Instant, Instant)>,
    buffer: Vec<u8>,
    bytes: u64,
    reflink: u64,
    copied: u64,
    excluded: u64,
    skipped: Vec<String>,
    unstable: Vec<String>,
    access: CopyAccess,
    #[cfg(test)]
    clone_error: Option<Errno>,
    #[cfg(test)]
    sendfile_error: Option<Errno>,
    #[cfg(test)]
    before_store_metadata: Option<Box<dyn FnOnce()>>,
    #[cfg(test)]
    after_store_read: Option<Box<dyn FnMut()>>,
    #[cfg(test)]
    after_first_chunk: Option<Box<dyn FnOnce()>>,
    #[cfg(test)]
    after_first_reflink: Option<Box<dyn FnOnce()>>,
    #[cfg(test)]
    on_short_read: Option<Box<dyn FnOnce()>>,
}

/// One store member held open on both sides until the store rests.
struct Member {
    name: CString,
    source: File,
    dest: File,
    after: Option<(fs::Metadata, bool)>,
    /// Whether the source changed between the two ends of its last read.
    changed: bool,
    opaque: bool,
}

impl CopyProfile {
    fn new(began: Instant) -> Self {
        Self {
            deadline: began + crate::environment::startup_span(CLONE_SECONDS),
            owned_window: None,
            buffer: Vec::new(),
            bytes: 0,
            reflink: 0,
            copied: 0,
            excluded: 0,
            skipped: Vec::new(),
            unstable: Vec::new(),
            access: CopyAccess::default(),
            #[cfg(test)]
            clone_error: None,
            #[cfg(test)]
            sendfile_error: None,
            #[cfg(test)]
            before_store_metadata: None,
            #[cfg(test)]
            after_store_read: None,
            #[cfg(test)]
            after_first_chunk: None,
            #[cfg(test)]
            after_first_reflink: None,
            #[cfg(test)]
            on_short_read: None,
        }
    }

    fn allow_owned_copy(&mut self, began: Instant, parent: Instant) {
        let ceiling = parent.min(began + OWNED_CLONE_LIMIT);
        self.owned_window = Some((began, ceiling));
        self.deadline = ceiling.min(began + OWNED_CLONE_BASE);
    }

    fn account_for(&mut self, len: u64) {
        if let Some((began, ceiling)) = self.owned_window {
            let seconds = self
                .bytes
                .saturating_add(len)
                .div_ceil(CLONE_BYTES_PER_SECOND);
            let seconds = seconds.saturating_add((self.copied + self.reflink) / 1024);
            let span = OWNED_CLONE_BASE.saturating_add(Duration::from_secs(seconds));
            self.deadline = self
                .deadline
                .max(ceiling.min(began + span.min(OWNED_CLONE_LIMIT)));
        }
    }

    fn receipt(&self, dest: &Path, id: &str, label: &str, began: Instant) -> Value {
        let method = match (self.reflink, self.copied) {
            (0, _) => "copy",
            (_, 0) => "reflink",
            _ => "mixed",
        };
        json!({
            "root":dest,"source_profile_id":id,"source_label":label,"method":method,
            "files":self.reflink + self.copied,
            "logical_bytes":self.bytes,"reflink_files":self.reflink,"copied_files":self.copied,
            "excluded_entries":self.excluded,"skipped_files":self.skipped,"unstable_files":self.unstable,
            "elapsed_ns":began.elapsed().as_nanos() as u64,
        })
    }

    fn check_time(&self) -> Result<()> {
        require(Instant::now() < self.deadline, "profile_clone_timeout")
    }

    fn left(&mut self, path: &str, name: &CStr) -> Result<()> {
        if credential_entry(path, name) {
            self.access.credential_skipped += 1;
        } else {
            self.skipped
                .push(format!("{path}{}", name.to_string_lossy()));
        }
        Ok(())
    }

    /// Copy one file; report its metadata after, reflink, and whether it changed under the read.
    fn transfer(
        &mut self,
        source: &mut File,
        dest: &mut File,
        opaque: bool,
    ) -> Result<Option<(fs::Metadata, bool, bool)>> {
        self.check_time()?;
        dest.set_len(0).map_err(startup_io)?;
        dest.seek(SeekFrom::Start(0)).map_err(startup_io)?;
        // A store read again starts over on both sides.
        source.seek(SeekFrom::Start(0)).map_err(startup_io)?;
        let before = source.metadata().map_err(startup_io)?;
        self.account_for(before.len());
        let mut truncated = false;
        let clone = || fd::ioctl_ficlone(&*dest, &*source);
        #[cfg(test)]
        let clone = || {
            if let Some(error) = self.clone_error {
                return Err(error);
            }
            if !opaque && self.after_first_chunk.is_some() {
                Err(Errno::OPNOTSUPP)
            } else {
                clone()
            }
        };
        #[cfg(test)]
        let mut injected_short_read = false;
        let reflink = match clone() {
            Ok(()) => {
                #[cfg(test)]
                if let Some(after_first_reflink) = self.after_first_reflink.take() {
                    after_first_reflink();
                }
                true
            }
            Err(e) if fallback(e) && opaque => {
                let mut offset = 0;
                while offset < before.len() {
                    self.check_time()?;
                    let chunk = (before.len() - offset).min(256 * 1024) as usize;
                    let sendfile = |offset| fd::sendfile(&*dest, &*source, Some(offset), chunk);
                    #[cfg(test)]
                    let sendfile =
                        |offset| self.sendfile_error.map_or_else(|| sendfile(offset), Err);
                    match sendfile(&mut offset) {
                        Ok(0) => {
                            truncated = true;
                            break;
                        }
                        Ok(_) | Err(Errno::INTR) => (),
                        Err(e) if fallback(e) => return Ok(None),
                        Err(e) => return Err(startup_io(e)),
                    }
                }
                false
            }
            Err(e) if fallback(e) => {
                if self.buffer.is_empty() {
                    self.buffer.resize(256 * 1024, 0);
                }
                let mut left = before.len();
                while left > 0 {
                    self.check_time()?;
                    let chunk = left.min(self.buffer.len() as u64) as usize;
                    match source.read_exact(&mut self.buffer[..chunk]) {
                        Ok(()) => {
                            dest.write_all(&self.buffer[..chunk]).map_err(startup_io)?;
                            #[cfg(test)]
                            if let Some(after_first_chunk) = self.after_first_chunk.take() {
                                after_first_chunk();
                            }
                        }
                        // Truncated under the read: read again, not refused.
                        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                            truncated = true;
                            #[cfg(test)]
                            if let Some(on_short_read) = self.on_short_read.take() {
                                on_short_read();
                                injected_short_read = true;
                            }
                            break;
                        }
                        Err(e) => return Err(startup_io(e)),
                    }
                    left -= chunk as u64;
                }
                false
            }
            Err(e) => return Err(startup_io(e)),
        };
        #[cfg(test)]
        if let Some(before_store_metadata) = self.before_store_metadata.take() {
            before_store_metadata();
        }
        self.check_time()?;
        let after = source.metadata().map_err(startup_io)?;
        // Simulate a same-tick rewrite so only the short read can force a retry.
        #[cfg(test)]
        let before = if injected_short_read {
            assert_eq!(before.len(), after.len());
            after.clone()
        } else {
            before
        };
        // A store truncated under the read is not at rest even if its stamps match afterwards.
        let changed = truncated || stamp(&before) != stamp(&after);
        Ok(Some((after, reflink, changed)))
    }

    /// Copy a store and its listed journals as one snapshot; `path` is its directory in the clone.
    fn store(&mut self, from: &File, to: &File, names: &[CString], path: &str) -> Result<()> {
        let parent = file_id(&from.metadata().map_err(startup_io)?);
        let mut members = Vec::new();
        for name in names {
            self.check_time()?;
            let Some(source) = self.access.open(from, name, OFlags::empty())? else {
                self.left(path, name)?;
                continue;
            };
            let source = regular(source)?;
            let dest = File::from(
                fd::openat2(
                    to,
                    name,
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR,
                    DESCEND,
                )
                .map_err(startup_io)?,
            );
            members.push(Member {
                name: name.clone(),
                source,
                dest,
                after: None,
                changed: false,
                opaque: credential_entry(path, name),
            });
        }
        let mut resting = false;
        for read in 0..RESTING_READS {
            if read > 0 {
                thread::sleep(
                    RESTING_PAUSE.min(self.deadline.saturating_duration_since(Instant::now())),
                );
            }
            for member in &mut members {
                self.check_time()?;
                member.after = None;
                if let Some((after, reflink, changed)) =
                    self.transfer(&mut member.source, &mut member.dest, member.opaque)?
                {
                    self.access
                        .transferred
                        .insert((parent, member.name.clone()));
                    member.after = Some((after, reflink));
                    member.changed = changed;
                }
            }
            // A member unlinked under its read left or was renamed over: reopen before dropping it.
            let mut present = 0;
            for i in 0..members.len() {
                let gone = match &members[i].after {
                    None => true,
                    Some((after, _)) if after.nlink() == 0 => {
                        match self.access.open(from, &members[i].name, OFlags::empty())? {
                            Some(source) => {
                                members[i].source = regular(source)?;
                                members[i].changed = true;
                                false
                            }
                            None => true,
                        }
                    }
                    Some(_) => false,
                };
                if gone {
                    let gone = &members[i];
                    fd::unlinkat(to, &gone.name, AtFlags::empty()).map_err(startup_io)?;
                    self.left(path, &gone.name)?;
                } else {
                    members.swap(present, i);
                    present += 1;
                }
            }
            members.truncate(present);
            if members.is_empty() {
                return Ok(());
            }
            #[cfg(test)]
            if let Some(after_store_read) = &mut self.after_store_read {
                after_store_read();
            }
            // The snapshot rests when no member changed from before its read to the round's end.
            resting = true;
            for member in &members {
                let (after, _) = member.after.as_ref().unwrap();
                if member.changed
                    || stamp(&member.source.metadata().map_err(startup_io)?) != stamp(after)
                {
                    resting = false;
                    break;
                }
            }
            if resting {
                break;
            }
        }
        for member in &members {
            // The clone is accounted as it stands, short when a read was cut short.
            let (_, reflink) = member.after.as_ref().unwrap();
            if member.opaque {
                self.access.credential_copied += 1;
            }
            self.bytes += member.dest.metadata().map_err(startup_io)?.len();
            if *reflink {
                self.reflink += 1;
            } else {
                self.copied += 1;
            }
            if !resting && !member.opaque {
                self.unstable
                    .push(format!("{path}{}", member.name.to_string_lossy()));
            }
        }
        Ok(())
    }

    /// Copy the tree at `from` into `to`; `path` is `from` in the clone.
    fn directory(&mut self, from: &File, to: &File, depth: usize, path: &str) -> Result<()> {
        self.check_time()?;
        require(depth < 128, "profile_clone_depth")?;
        // One listing orders the walk; later entries belong to a later copy.
        let mut names: Vec<CString> = Vec::new();
        let listing = self
            .access
            .open(from, c".", OFlags::DIRECTORY)?
            .ok_or_else(|| Fault::refuse("profile_source_changed"))?;
        for (i, entry) in Dir::new(listing)
            .map_err(startup_io)?
            .filter(is_entry)
            .enumerate()
        {
            self.check_time()?;
            require(i < ENTRY_LIMIT, "metadata_limit")?;
            names.push(entry.map_err(startup_io)?.file_name().to_owned());
        }
        names.sort();
        names.dedup();
        // A journal is copied with its store.
        let mut stores = Vec::new();
        for name in &names {
            self.check_time()?;
            if excluded(name.as_bytes(), depth) {
                continue;
            }
            match lstat(from, name) {
                Ok(m) if kind(&m) == FileType::RegularFile => stores.push(name.clone()),
                Ok(_) | Err(Errno::NOENT) => (),
                Err(error) => return Err(startup_io(error)),
            }
        }
        for name in &names {
            self.check_time()?;
            let bytes = name.as_bytes();
            if excluded(bytes, depth) {
                self.excluded += 1;
                if credential_entry(path, name) {
                    self.access.credential_skipped += 1;
                }
                continue;
            }
            if journal(bytes, &stores) {
                continue;
            }
            let m = match lstat(from, name) {
                Ok(m) => m,
                Err(Errno::NOENT) => {
                    self.left(path, name)?;
                    continue;
                }
                Err(e) => return Err(startup_io(e)),
            };
            if kind(&m) == FileType::Directory {
                let Some(source) = self.access.open(from, name, OFlags::DIRECTORY)? else {
                    self.left(path, name)?;
                    continue;
                };
                let nested = format!("{path}{}/", name.to_string_lossy());
                self.directory(&source, &create_directory(to, name)?, depth + 1, &nested)?;
            } else {
                require(kind(&m) == FileType::RegularFile, "profile_clone_entry")?;
                let mut group = vec![name.clone()];
                for suffix in ["-journal", "-wal"] {
                    let sibling = CString::new([bytes, suffix.as_bytes()].concat())
                        .map_err(Fault::runtime)?;
                    if names.contains(&sibling) {
                        group.push(sibling);
                    }
                }
                self.store(from, to, &group, path)?;
            }
        }
        Ok(())
    }
}

/// A store opened nonblocking may be anything; only a regular file is a store.
fn regular(file: File) -> Result<File> {
    require(
        file.metadata().map_err(startup_io)?.is_file(),
        "profile_clone_entry",
    )?;
    Ok(file)
}

/// Hold the nonblocking exclusive flock of an opened directory inode; `busy` names the refusal.
pub(crate) fn exclusive(dir: File, busy: &str) -> Result<File> {
    fd::flock(&dir, fd::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Fault::refuse(busy))?;
    Ok(dir)
}

pub(crate) fn create_directory(parent: &File, name: &CStr) -> Result<File> {
    fd::mkdirat(parent, name, Mode::RWXU).map_err(startup_io)?;
    Ok(File::from(open_child(parent, name).map_err(startup_io)?))
}

fn open_child(parent: impl AsFd, name: &CStr) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    fd::openat2(parent, name, flags, Mode::empty(), DESCEND)
}

fn unlink_owned(dir: BorrowedFd<'_>, name: &CStr, inode: (u64, u64), flags: AtFlags) -> Result<()> {
    let m = lstat(dir, name)?;
    require(stat_id(&m) == inode, "staging_replaced")?;
    Ok(fd::unlinkat(dir, name, flags)?)
}

pub(crate) fn drain_directory(dir: &File) -> Result<()> {
    // Keep the ownership marker until the credential files are gone, so a drain can be retried.
    let run =
        clone_directory_path(dir).filter(|path| path.file_name().and_then(clone_run_id).is_some());
    let tracked = run
        .as_deref()
        .and_then(Path::file_name)
        .and_then(clone_run_id)
        .is_some_and(|run| CloneOwner::read(dir, run).is_ok());
    drain_entries(dir, tracked.then_some(CLONE_OWNER))?;
    if tracked {
        fd::unlinkat(dir, CLONE_OWNER, AtFlags::empty())?;
    }
    // A failed launch owes only its own tree: a sibling sweep could outlast the rollback deadline.
    if crate::authority::open_cleanup_end().is_none()
        && let Some(work) = run.as_deref().and_then(Path::parent)
    {
        sweep_orphan_clones(work);
    }
    Ok(())
}

/// Remove every entry but the top-level `keep`.
fn drain_entries(dir: &File, keep: Option<&CStr>) -> Result<()> {
    // Legacy rollback can outlive the request that triggered it.
    let end = crate::authority::open_cleanup_end().or_else(crate::authority::open_deadline);
    let mut walk = vec![(Dir::read_from(dir)?, None)];
    while let Some((parent, entry_in_parent)) = walk.last_mut() {
        if end.is_some_and(|end| Instant::now() >= end) {
            return Err(Fault::cleanup("deadline"));
        }
        if let Some(entry) = parent.find(is_entry).transpose()? {
            let name = entry.file_name();
            if entry_in_parent.is_none() && Some(name) == keep {
                continue;
            }
            let parent = parent.fd()?;
            let m = lstat(parent, name)?;
            let inode = stat_id(&m);
            if kind(&m) == FileType::Directory {
                let child = open_child(parent, name)?;
                require(stat_id(&fd::fstat(&child)?) == inode, "staging_replaced")?;
                walk.push((Dir::new(child)?, Some((name.to_owned(), inode))));
            } else {
                unlink_owned(parent, name, inode, AtFlags::empty())?;
            }
        } else if let Some((_, Some((name, inode)))) = walk.pop() {
            let (parent, _) = walk.last().unwrap();
            unlink_owned(parent.fd()?, &name, inode, AtFlags::REMOVEDIR)?;
        }
    }
    Ok(())
}

const CLONE_OWNER: &CStr = c".standpoint-clone-owner.json";
const CLONE_OWNER_UPDATE: &CStr = c".standpoint-clone-owner.pending";
const OWNER_LIMIT: u64 = 1024;

fn clone_run_id(name: &OsStr) -> Option<&str> {
    let run = name.to_str()?.strip_prefix("e-")?;
    (run.len() == 16 && run.bytes().all(|b| b.is_ascii_hexdigit())).then_some(run)
}

fn clone_directory_path(dir: &File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd())).ok()
}

fn private_mode(meta: &fs::Metadata, mode: u32) -> bool {
    meta.uid() == rustix::process::getuid().as_raw() && meta.mode() & 0o7777 == mode
}

fn file_id(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn stat_id(m: &fd::Stat) -> (u64, u64) {
    (m.st_dev, m.st_ino)
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CloneOwner {
    pid: u32,
    start_time: u64,
    run_id: String,
    boot: String,
    pid_namespace: (u64, u64),
    work: (u64, u64),
    directory: (u64, u64),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser: Option<BrowserProcess>,
}

#[derive(Deserialize, PartialEq, Serialize)]
struct BrowserProcess {
    pid: u32,
    start_time: u64,
    image: (u64, u64),
}

fn process_pid(pid: u32) -> Option<Pid> {
    i32::try_from(pid)
        .ok()
        .filter(|&p| p > 1)
        .and_then(Pid::from_raw)
}

fn process_exited(handle: &impl AsFd, timeout: Timespec) -> bool {
    let mut events = [PollFd::new(handle, PollFlags::IN)];
    poll(&mut events, Some(&timeout)).is_ok() && events[0].revents().contains(PollFlags::IN)
}

const IMMEDIATE: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

fn process_scope() -> Result<(String, (u64, u64))> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(startup_io)?;
    let namespace = fs::metadata("/proc/self/ns/pid").map_err(startup_io)?;
    Ok((boot.trim().to_owned(), file_id(&namespace)))
}

impl CloneOwner {
    fn record(path: &Path, dir: &File, meta: &fs::Metadata) -> Result<()> {
        // Only a native Owned staging directory gets a marker; copy-only fixtures leave none.
        let Some(run_id) = path.file_name().and_then(clone_run_id) else {
            return Ok(());
        };
        let work = read_directory(
            path.parent()
                .ok_or_else(|| Fault::refuse("staging_replaced"))?,
        )?
        .metadata()
        .map_err(startup_io)?;
        require(
            private_mode(meta, 0o700) && private_mode(&work, 0o700),
            "staging_replaced",
        )?;
        let (boot, pid_namespace) = process_scope()?;
        let pid = std::process::id();
        Self {
            pid,
            start_time: x11::start(pid)?,
            run_id: run_id.to_owned(),
            boot,
            pid_namespace,
            work: file_id(&work),
            directory: file_id(meta),
            browser: None,
        }
        .write(dir)
    }

    fn write(&self, dir: &File) -> Result<()> {
        self.write_marker(dir, CLONE_OWNER)
    }

    fn write_marker(&self, dir: &File, name: &CStr) -> Result<()> {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let marker =
            File::from(fd::openat(dir, name, flags, Mode::RUSR | Mode::WUSR).map_err(startup_io)?);
        serde_json::to_writer(&marker, self).map_err(startup_io)?;
        marker.sync_all().map_err(startup_io)?;
        dir.sync_all().map_err(startup_io)
    }

    fn read(dir: &File, run: &str) -> Result<Self> {
        let entry = lstat(dir, CLONE_OWNER)?;
        require(
            kind(&entry) == FileType::RegularFile,
            "clone_owner_unproved",
        )?;
        let marker = open_source(dir, CLONE_OWNER, OFlags::empty())?;
        let meta = marker.metadata()?;
        let directory = dir.metadata()?;
        require(
            private_mode(&directory, 0o700)
                && meta.is_file()
                && file_id(&meta) == stat_id(&entry)
                && private_mode(&meta, 0o600)
                && meta.nlink() == 1
                && meta.len() <= OWNER_LIMIT,
            "clone_owner_unproved",
        )?;
        let owner: Self = serde_json::from_reader(marker.take(OWNER_LIMIT))?;
        require(
            owner.run_id == run && owner.directory == file_id(&directory) && owner.start_time > 0,
            "clone_owner_unproved",
        )?;
        Ok(owner)
    }

    fn witness_browser(root: &File, pid: u32) -> Result<()> {
        let replaced = || Fault::refuse("staging_replaced");
        let path = clone_directory_path(root).ok_or_else(replaced)?;
        let stage = if path.file_name() == Some(OsStr::new("chrome")) {
            path.parent().ok_or_else(replaced)?
        } else {
            path.as_path()
        };
        let Some(run) = stage.file_name().and_then(clone_run_id) else {
            return Ok(());
        };
        let dir = read_directory(stage)?;
        let mut owner = Self::read(&dir, run)?;
        require(owner.pid == std::process::id(), "clone_owner_unproved")?;
        let browser = Some(BrowserProcess {
            pid,
            start_time: x11::start(pid)?,
            image: file_id(&fs::metadata(format!("/proc/{pid}/exe"))?),
        });
        if owner.browser == browser {
            return Ok(());
        }
        owner.browser = browser;
        owner.write_marker(&dir, CLONE_OWNER_UPDATE)?;
        fd::renameat(&dir, CLONE_OWNER_UPDATE, &dir, CLONE_OWNER)?;
        Ok(dir.sync_all()?)
    }

    fn gone(&self, boot: &str, pid_namespace: (u64, u64)) -> bool {
        let Some(pid) = process_pid(self.pid) else {
            return false;
        };
        if self.boot != boot {
            return true;
        }
        if self.pid_namespace != pid_namespace {
            return false;
        }
        match pidfd_open(pid, PidfdFlags::empty()) {
            Err(Errno::SRCH) => true,
            Err(_) => false,
            Ok(handle) => {
                matches!(x11::start(self.pid), Ok(birth) if birth != self.start_time)
                    || process_exited(&handle, IMMEDIATE)
            }
        }
    }

    fn stop_browser(&self, boot: &str) -> Result<()> {
        let Some(browser) = self.browser.as_ref().filter(|_| self.boot == boot) else {
            return Ok(());
        };
        let pid = process_pid(browser.pid).ok_or_else(|| Fault::refuse("clone_owner_unproved"))?;
        let handle = match pidfd_open(pid, PidfdFlags::empty()) {
            Err(Errno::SRCH) => return Ok(()),
            result => result?,
        };
        if process_exited(&handle, IMMEDIATE) || x11::start(browser.pid)? != browser.start_time {
            return Ok(());
        }
        require(
            file_id(&fs::metadata(format!("/proc/{}/exe", browser.pid))?) == browser.image,
            "clone_browser_image_unproved",
        )?;
        // A pinned process handle cannot signal a later user of the same PID.
        match pidfd_send_signal(&handle, Signal::KILL) {
            Err(Errno::SRCH) => return Ok(()),
            result => result?,
        }
        let wait = Duration::from_secs(1);
        let wait = crate::authority::open_deadline().map_or(wait, |end| {
            wait.min(end.saturating_duration_since(Instant::now()))
        });
        require(
            process_exited(&handle, wait.try_into().map_err(Fault::runtime)?),
            "clone_browser_exit_unproved",
        )
    }
}

fn private_child(parent: &File, name: &CStr) -> Option<File> {
    let dir = open_source(parent, name, OFlags::DIRECTORY).ok()?;
    private_mode(&dir.metadata().ok()?, 0o700).then_some(dir)
}

fn sweep_work(work: &File, scope: &(String, (u64, u64))) -> Result<()> {
    let meta = work.metadata()?;
    if !private_mode(&meta, 0o700) {
        return Ok(());
    }
    for entry in entries(work)? {
        crate::authority::authority_live()?;
        let entry = entry?;
        let name = entry.file_name();
        let Some(run) = clone_run_id(OsStr::from_bytes(name.to_bytes())) else {
            continue;
        };
        let Some(dir) = private_child(work, name) else {
            continue;
        };
        let Ok(owner) = CloneOwner::read(&dir, run) else {
            continue;
        };
        if owner.work != file_id(&meta) || !owner.gone(&scope.0, scope.1) {
            continue;
        }
        // Check the owner before locking so an active clone can take its own lease; only one
        // sweeper may remove a dead owner's directory and publish its receipt.
        if fd::flock(&dir, fd::FlockOperation::NonBlockingLockExclusive).is_err() {
            continue;
        }
        if !CloneOwner::read(&dir, run).is_ok_and(|confirmed| confirmed == owner) {
            continue;
        }
        let remove = || {
            require(
                stat_id(&lstat(work, name)?) == owner.directory,
                "staging_replaced",
            )?;
            drain_entries(&dir, Some(CLONE_OWNER))?;
            fd::unlinkat(&dir, CLONE_OWNER, AtFlags::empty())?;
            if let Err(error) =
                unlink_owned(work.as_fd(), name, owner.directory, AtFlags::REMOVEDIR)
            {
                // Keep ownership for a retry if a member appeared during the drain.
                let _ = owner.write(&dir);
                return Err(error);
            }
            require(
                matches!(lstat(work, name), Err(Errno::NOENT)),
                "staging_replaced",
            )
        };
        // A recorded browser can outlive its resident and recreate the clone: stop it first.
        let outcome = owner.stop_browser(&scope.0).and_then(|()| {
            let mut outcome = remove();
            for _ in 0..4 {
                if outcome.is_ok()
                    || !CloneOwner::read(&dir, run).is_ok_and(|confirmed| confirmed == owner)
                {
                    break;
                }
                let pause = Duration::from_millis(20);
                if crate::authority::open_deadline()
                    .is_some_and(|end| Instant::now() + pause >= end)
                {
                    break;
                }
                thread::sleep(pause);
                outcome = remove();
            }
            outcome
        });
        let _ = writeln!(
            io::stderr().lock(),
            "{}",
            json!({"schema":"standpoint.clone-removal/v1", "run_id":owner.run_id,
                   "pid":owner.pid, "start_time":owner.start_time,
                   "status":if outcome.is_ok() {"removed"} else {"removal_unproved"}}),
        );
    }
    Ok(())
}

fn managed_run(name: &CStr) -> bool {
    let name = name.to_bytes();
    (name.len() == 23
        && name[0] == b's'
        && name[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
        || name
            .strip_prefix(b"sp-")
            .is_some_and(|id| id.len() == 32 && id.iter().all(u8::is_ascii_hexdigit))
}

/// Sweep this private work directory and the other hosts in its runs directory.
pub(crate) fn sweep_orphan_clones(work: &Path) {
    let (Ok(scope), Ok(dir)) = (process_scope(), read_directory(work)) else {
        return;
    };
    let _ = sweep_work(&dir, &scope);
    sweep_runs(work, &scope);
}

/// A task-free controller creates a run/host per allocation; the host name and run id confine
/// discovery to that layout, even with custom --runs roots.
fn sweep_runs(work: &Path, scope: &(String, (u64, u64))) -> Option<()> {
    let run = work
        .parent()
        .filter(|_| work.file_name() == Some(OsStr::new("host")))?;
    let name = CString::new(run.file_name()?.as_bytes())
        .ok()
        .filter(|n| managed_run(n))?;
    let runs = read_directory(run.parent()?).ok()?;
    runs.metadata()
        .ok()
        .filter(|meta| private_mode(meta, 0o700))?;
    for sibling in entries(&runs).ok()?.flatten() {
        crate::authority::authority_live().ok()?;
        let candidate = sibling.file_name();
        if candidate != name.as_c_str()
            && managed_run(candidate)
            && let Some(sibling_run) = private_child(&runs, candidate)
            && let Some(host) = private_child(&sibling_run, c"host")
        {
            let _ = sweep_work(&host, scope);
        }
    }
    Some(())
}

#[derive(Clone, PartialEq, Eq)]
struct ChromePackage {
    launcher: FileIdentity,
    image: FileIdentity,
}

fn chrome_fault(detail: &str) -> Fault {
    let mut fault = Fault::refuse("launcher_unqualified");
    fault.detail = detail.into();
    fault
}

fn chrome_path_fault(error: io::Error) -> Fault {
    chrome_fault(match error.kind() {
        ErrorKind::NotFound | ErrorKind::NotADirectory => "not_found",
        ErrorKind::PermissionDenied => "wrong_owner_or_mode",
        _ => "launcher_identity_mismatch",
    })
}

fn check_chrome_target(path: &Path, expected: &Path, roots: &[&Path]) -> Result<()> {
    let real = path.canonicalize().map_err(chrome_path_fault)?;
    if real == expected {
        return Ok(());
    }
    Err(chrome_fault(
        if roots.iter().any(|root| real.starts_with(root)) {
            "launcher_identity_mismatch"
        } else {
            "outside_roots"
        },
    ))
}

fn check_chrome_alias(path: &Path, launcher: &Path, roots: &[&Path]) -> Result<()> {
    if optional_meta(path).map_err(chrome_path_fault)?.is_some() {
        check_chrome_target(path, launcher, roots)?;
    }
    Ok(())
}

fn chrome_package_file(path: &Path, root: &Path) -> Result<(FileIdentity, File)> {
    check_chrome_target(path, path, &[root])?;
    let mode = "wrong_owner_or_mode";
    let (identity, file) = FileIdentity::open(path, root, mode).map_err(|error| {
        if error.code == mode {
            chrome_fault(&error.detail)
        } else {
            error
        }
    })?;
    if identity.path != path {
        return Err(chrome_fault("launcher_identity_mismatch"));
    }
    let meta = file.metadata()?;
    // The .deb's setuid chrome-sandbox is separate from the wrapper and main ELF.
    if meta.mode() & 0o7000 != 0 || identity.executable(mode).is_err() {
        return Err(chrome_fault(&format!(
            "{mode}: {} uid={} mode={:04o}",
            path.display(),
            meta.uid(),
            meta.mode() & 0o7777
        )));
    }
    Ok((identity, file))
}

impl ChromePackage {
    fn resolve(launcher: &Path) -> Result<Self> {
        let mismatch = "launcher_identity_mismatch";
        if launcher != Path::new(LAUNCHER) {
            return Err(chrome_fault(mismatch));
        }
        let root = Path::new(CHROME_ROOT);
        let (script_id, file) = chrome_package_file(launcher, root)?;
        let script = bounded(file, 16384).map_err(|_| chrome_fault(mismatch))?;
        check_chrome_wrapper(&script)?;
        let (image, mut binary) = chrome_package_file(&root.join("chrome"), root)?;
        crate::native::check_elf(&mut binary, true).map_err(|error| {
            if error.rc == 2 {
                chrome_fault(mismatch)
            } else {
                error
            }
        })?;
        for identity in [&script_id, &image] {
            identity
                .unchanged(mismatch)
                .map_err(|_| chrome_fault(mismatch))?;
        }
        Ok(Self {
            launcher: script_id,
            image,
        })
    }

    fn resolved(&self) -> Value {
        json!({"status":"resolved","launcher":self.launcher,"image":self.image})
    }
}

fn check_chrome_wrapper(script: &str) -> Result<()> {
    // The .deb wrapper uses bash's exec -a to hand off to the sibling ELF image.
    if !matches!(
        script.lines().next(),
        Some("#!/bin/bash" | "#!/usr/bin/bash")
    ) || script.trim_end().lines().last() != Some(r#"exec -a "$0" "$HERE/chrome" "$@""#)
    {
        return Err(chrome_fault("launcher_identity_mismatch"));
    }
    Ok(())
}

fn package(launcher: &Path) -> Option<ChromePackage> {
    ChromePackage::resolve(launcher).ok()
}

pub(crate) fn chrome_dependency() -> Value {
    let result = ChromePackage::resolve(Path::new(LAUNCHER)).map(|p| p.resolved());
    let ownership_detail = result
        .as_ref()
        .err()
        .map(|error| error.detail.clone())
        .filter(|detail| detail.starts_with("wrong_owner_or_mode: "));
    let mut row = dependency_result(result);
    if let Some(detail) = ownership_detail {
        row["detail"] = json!(detail);
    }
    row
}

/// Resolve the packaged Chrome image used by the interactive browser route.
pub fn browser_identity(executable: &str) -> Result<FileIdentity> {
    let path = Path::new(executable);
    let launcher = Path::new(LAUNCHER);
    let roots = [CHROME_ROOT, "/usr/bin", "/bin", "/etc/alternatives"].map(Path::new);
    if CHROME.contains(&executable) {
        // Alternatives may be absent, but an existing alias must name the package launcher.
        for dir in CHROME_ALIAS_DIRS {
            check_chrome_alias(&Path::new(dir).join(path), launcher, &roots)?;
        }
    } else if path.is_absolute() {
        if !path.parent().is_some_and(|parent| roots.contains(&parent)) {
            let mut fault = Fault::refuse("unsupported_browser_family");
            fault.detail = "outside_roots".into();
            return Err(fault);
        }
        check_chrome_target(path, launcher, &roots).map_err(|fault| {
            if path
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| CHROME.contains(&name))
            {
                fault
            } else {
                Fault::refuse("unsupported_browser_family")
            }
        })?;
    } else {
        return Err(Fault::refuse("unsupported_browser_family"));
    }
    ChromePackage::resolve(launcher)
        .map(|package| package.image)
        .map_err(|mut fault| {
            // Inventory reads this detail as a refusal identifier.
            if fault.detail.starts_with("wrong_owner_or_mode: ") {
                fault.detail = "wrong_owner_or_mode".into();
            }
            fault
        })
}

fn profile_label(label: &str) -> bool {
    label == "Default"
        || label
            .strip_prefix("Profile ")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Identify `Default` at an explicit root without searching the user's browser directories.
pub fn browser_seed_identity(root: &Path) -> Result<String> {
    require(root.is_absolute(), "profile_path_unproved")?;
    let launcher = Path::new(LAUNCHER);
    let package = ChromePackage::resolve(launcher)?;
    let dir = root.join("Default");
    local_dir(root, root)?;
    local_dir(root, &dir)?;
    let candidate = Candidate::new(launcher, root, &dir, Some(package))?;
    Ok(format!(
        "{}:{}",
        candidate.id,
        root.to_str()
            .ok_or_else(|| Fault::refuse("profile_path_unproved"))?
    ))
}

fn unavailable(e: Errno) -> Fault {
    match e {
        Errno::NOENT => Fault::refuse("profile_unavailable"),
        _ => Fault::refuse("profile_path_unproved"),
    }
}

fn verify_image(pid: u32, package: Option<(u64, u64)>) -> Result<()> {
    let image = fs::metadata(format!("/proc/{pid}/exe"))
        .map_err(|_| Fault::refuse("window_profile_unproved"))?;
    require(package == Some(file_id(&image)), "window_profile_unproved")
}

struct Catalogue {
    config: PathBuf,
    bins: Vec<PathBuf>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct NativeOwner {
    pub pid: u32,
    inode: (u64, u64),
}
pub(crate) struct NativeMarkers([Option<(u64, u64)>; SINGLETONS.len()]);

impl NativeMarkers {
    fn read(root: &File) -> Result<Self> {
        let mut markers = [None; SINGLETONS.len()];
        for (marker, name) in markers.iter_mut().zip(SINGLETONS) {
            match lstat(root, name) {
                Ok(m) => {
                    require(
                        kind(&m) == FileType::Symlink
                            && m.st_uid == rustix::process::getuid().as_raw(),
                        "profile_busy",
                    )?;
                    *marker = Some(stat_id(&m));
                }
                Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Self(markers))
    }

    fn held(root: &File, owner: NativeOwner) -> Result<Self> {
        let markers = Self::read(root)?;
        require(markers.0[0] == Some(owner.inode), "window_profile_unproved")?;
        Ok(markers)
    }

    pub(crate) fn witnessed(root: &File, owner: NativeOwner) -> Result<Self> {
        let markers = Self::held(root, owner)?;
        CloneOwner::witness_browser(root, owner.pid)?;
        Ok(markers)
    }

    /// As `witnessed`, with the browser recorded in the persistent profile itself.
    pub(crate) fn witnessed_persistent(root: &File, owner: NativeOwner) -> Result<Self> {
        let markers = Self::held(root, owner)?;
        PersistentOwner::witness_browser(root, owner)?;
        Ok(markers)
    }

    pub(crate) fn release(&self, root: &File) -> Result<()> {
        let current = Self::read(root)?;
        require(
            current
                .0
                .iter()
                .zip(self.0)
                .all(|(&seen, owned)| seen.is_none() || seen == owned),
            "profile_busy",
        )?;
        for (name, seen) in SINGLETONS.into_iter().zip(current.0).rev() {
            if let Some(inode) = seen {
                let m = lstat(root, name)?;
                require(stat_id(&m) == inode, "profile_busy")?;
                fd::unlinkat(root, name, AtFlags::empty())?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowSeal {
    owner: NativeOwner,
    xid: u32,
    start: u64,
}
#[derive(Clone)]
pub(crate) struct Candidate {
    pub executable: PathBuf,
    pub root: PathBuf,
    pub dir: PathBuf,
    pub id: String,
    window_name: Option<String>,
    fresh: bool,
    package: Option<ChromePackage>,
    sealed: Option<WindowSeal>,
}
impl Candidate {
    /// The source of an owned clone named by the seed handle `<id>:<root>`.
    pub(crate) fn owned_source(handle: &str, work: &Path) -> Result<Self> {
        let (id, root) = handle
            .split_once(':')
            .ok_or_else(|| Fault::refuse("profile_unavailable"))?;
        require(
            id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()),
            "profile_unavailable",
        )?;
        Self::owned_profile(Some(id), Path::new(root), Some("Default"), work)
    }

    /// Resolve an owned clone's source at an explicit root, whose browser may be running: no
    /// lock is read. Without `label`, `id` (candidate or inventory row) selects the profile.
    pub(crate) fn owned_profile(
        id: Option<&str>,
        root: &Path,
        label: Option<&str>,
        work: &Path,
    ) -> Result<Self> {
        require(root.is_absolute(), "profile_path_unproved")?;
        require(
            !root.starts_with(work) && !work.starts_with(root),
            "profile_clone_overlap",
        )?;
        let launcher = Path::new(LAUNCHER);
        let package = ChromePackage::resolve(launcher)?;
        // The root's profiles are listed and read through this handle.
        let handle = open_directory(root, OFlags::RDONLY | OFlags::NOATIME).map_err(unavailable)?;
        // The root is the named directory, not an alias or one another account could write.
        let r = handle.metadata()?;
        require(
            local_dir(root, root).is_ok() && metadata_owner(r.uid(), r.mode()),
            "profile_path_unproved",
        )?;
        let label = match label {
            Some(label) => label.to_owned(),
            None => {
                let id = id.ok_or_else(|| Fault::refuse("profile_unavailable"))?;
                Self::owned_label(root, &handle, launcher, id)?
            }
        };
        require(profile_label(&label), "profile_path_unproved")?;
        let dir = root.join(&label);
        let name = CString::new(label.as_bytes()).map_err(Fault::runtime)?;
        let child = source_entry(&handle, &name, OFlags::DIRECTORY)
            .map_err(|_| Fault::refuse("profile_unavailable"))?;
        let c = child.metadata()?;
        require(metadata_owner(c.uid(), c.mode()), "profile_path_unproved")?;
        require(initialized(&child, false)?, "profile_uninitialized")?;
        // The candidate must be the root and directory just read, not later ones at their paths.
        let candidate = Self::new(launcher, root, &dir, Some(package))?;
        let pinned = Self::profile_id([launcher, root, &dir], [file_id(&r), file_id(&c)])?;
        require(candidate.id == pinned, "profile_replaced")?;
        if let Some(id) = id {
            require(Self::named(&candidate.id, id), "profile_replaced")?;
        }
        Ok(candidate)
    }

    fn owned_label(root: &Path, handle: &File, launcher: &Path, id: &str) -> Result<String> {
        let r = handle.metadata()?;
        for (i, entry) in entries(handle)?.enumerate() {
            crate::authority::authority_live()?;
            require(i < ENTRY_LIMIT, "metadata_limit")?;
            let entry = entry?;
            let Ok(label) = entry.file_name().to_str() else {
                continue;
            };
            if !profile_label(label) {
                continue;
            }
            // A file, symlink or vanished entry is passed over, not refused.
            let Ok(child) = source_entry(handle, entry.file_name(), OFlags::DIRECTORY) else {
                continue;
            };
            let c = child.metadata()?;
            let candidate = Self::profile_id(
                [launcher, root, &root.join(label)],
                [file_id(&r), file_id(&c)],
            )?;
            if Self::named(&candidate, id) {
                return Ok(label.to_owned());
            }
        }
        Err(Fault::refuse("profile_unavailable"))
    }

    /// Whether `id` identifies `candidate` or its inventory row.
    fn named(candidate: &str, id: &str) -> bool {
        candidate == id || Self::inventory_id(candidate) == id
    }

    fn inventory_id(candidate: &str) -> String {
        digest(format!("browser-profile-metadata:{candidate}").as_bytes())
    }

    fn profile_id(
        [binary, root, dir]: [&Path; 3],
        [root_id, dir_id]: [(u64, u64); 2],
    ) -> Result<String> {
        let mut bytes = Vec::new();
        let mut field = |value: &[u8]| {
            bytes.extend(value.len().to_le_bytes());
            bytes.extend(value);
        };
        field(b"chrome");
        for (path, (dev, ino)) in [(binary, identity(binary)?), (root, root_id), (dir, dir_id)] {
            field(path.as_os_str().as_bytes());
            field(&dev.to_le_bytes());
            field(&ino.to_le_bytes());
        }
        Ok(digest(&bytes))
    }

    /// The identity of `binary` with the directories now at `root` and `dir`.
    fn path_id(binary: &Path, root: &Path, dir: &Path) -> Result<String> {
        let ids = [directory_identity(root)?, directory_identity(dir)?];
        Self::profile_id([binary, root, dir], ids)
    }

    fn new(binary: &Path, root: &Path, dir: &Path, package: Option<ChromePackage>) -> Result<Self> {
        Ok(Self {
            id: Self::path_id(binary, root, dir)?,
            executable: binary.into(),
            root: root.into(),
            dir: dir.into(),
            window_name: None,
            fresh: false,
            package,
            sealed: None,
        })
    }

    fn fresh(binary: &Path, root: &Path, package: Option<ChromePackage>) -> Result<Self> {
        let mut candidate = Self::new(binary, root, &root.join("Default"), package)?;
        candidate.fresh = true;
        Ok(candidate)
    }

    pub(crate) fn is_fresh(&self) -> bool {
        self.fresh
    }

    pub fn recheck(&self) -> Result<()> {
        require(self.executable.exists(), "profile_replaced")?;
        let id = Self::path_id(&self.executable, &self.root, &self.dir)?;
        require(
            id == self.id && package(&self.executable) == self.package,
            "profile_replaced",
        )
    }

    // The same profile is the same canonical root and directory, not only the same id.
    pub(crate) fn same_profile(&self, other: &Self) -> bool {
        self.id == other.id
            && self.root == other.root
            && self.dir == other.dir
            && self.executable == other.executable
    }

    pub(crate) fn clone_allowed(&self, work: &Path) -> Result<()> {
        require(
            !self.root.starts_with(work) && !work.starts_with(&self.root),
            "profile_clone_overlap",
        )
    }

    pub(crate) fn copy_to(
        &self,
        dest: &Path,
        target: &File,
        until: Instant,
    ) -> Result<(Self, Value)> {
        let (clone, receipt, _) = self.copy_profile(dest, target, until, false)?;
        Ok((clone, receipt))
    }

    pub(crate) fn copy_owned_to(
        &self,
        dest: &Path,
        target: &File,
        until: Instant,
    ) -> Result<(Self, Value, SourceIdentity)> {
        // The size-based extension never borrows owned_ready's room, and a local transfer
        // timeout stays distinct from exhausting the caller's budget.
        let cutoff = until
            .checked_sub(crate::cdp::OWNED_READY_ROOM)
            .ok_or_else(|| Fault::refuse("deadline"))?;
        require(Instant::now() < cutoff, "deadline")?;
        self.copy_profile(dest, target, cutoff, true)
            .map_err(|error| {
                if error.code == "profile_clone_timeout" && Instant::now() >= cutoff {
                    Fault::refuse("deadline")
                } else {
                    error
                }
            })
    }

    fn copy_profile(
        &self,
        dest: &Path,
        target: &File,
        until: Instant,
        owned: bool,
    ) -> Result<(Self, Value, SourceIdentity)> {
        let began = Instant::now();
        let mut copy = CopyProfile::new(began);
        if owned {
            copy.allow_owned_copy(began, until);
            #[cfg(test)]
            {
                copy.after_first_chunk = AFTER_OWNED_CHUNK.take();
                copy.after_first_reflink = AFTER_OWNED_REFLINK.take();
            }
        } else {
            copy.deadline = copy.deadline.min(until);
        }
        copy.check_time()?;
        self.clone_allowed(dest)?;
        let meta = target.metadata().map_err(startup_io)?;
        require(
            dest.canonicalize().map_err(startup_io)? == dest
                && directory_identity(dest)? == file_id(&meta),
            "staging_replaced",
        )?;
        copy.check_time()?;
        CloneOwner::record(dest, target, &meta)?;
        let mut copy = CopySource::open(self, began, copy)?;
        copy.local_state(target)?;
        let directory = copy.profile(target)?;
        if owned {
            copy.copy.check_time()?;
            normalize_owned_exit(&directory)?;
        }
        copy.copy.check_time()?;
        let result = copy.finish(dest, owned)?;
        require(Instant::now() < until, "profile_clone_timeout")?;
        Ok(result)
    }

    fn root_handle(&self) -> Result<File> {
        Ok(File::options()
            .read(true)
            .custom_flags((OFlags::DIRECTORY | OFlags::NOFOLLOW).bits() as i32)
            .open(&self.root)?)
    }

    pub fn lease(&self) -> Result<File> {
        self.lease_checked(crate::authority::open_deadline())
    }

    pub(crate) fn lease_until(&self, deadline: Instant) -> Result<File> {
        self.lease_checked(Some(deadline))
    }

    fn lease_checked(&self, deadline: Option<Instant>) -> Result<File> {
        let live = || require(deadline.is_none_or(|end| Instant::now() < end), "deadline");
        live()?;
        self.recheck()?;
        live()?;
        // flock the existing directory inode shared by every resident, never a browser lock file.
        let lease = exclusive(self.root_handle()?, "profile_busy")?;
        require(
            file_id(&lease.metadata()?) == identity(&self.root)?,
            "profile_replaced",
        )?;
        live()?;
        self.idle()?;
        live()?;
        Ok(lease)
    }

    pub fn idle(&self) -> Result<()> {
        self.native_idle()?;
        require(
            initialized(&directory_handle(&self.dir)?, false)?,
            "profile_uninitialized",
        )
    }

    pub(crate) fn native_idle(&self) -> Result<()> {
        self.recheck()?;
        let root = directory_handle(&self.root)?;
        singleton_idle(&root)
    }

    pub fn prepare(&mut self) -> Result<()> {
        require(self.package.is_some(), "launcher_unqualified")?;
        self.window_name = Some(format!("Standpoint-{}", crate::token()?));
        Ok(())
    }

    pub(crate) fn check_browser_image(&self, image: &FileIdentity) -> Result<()> {
        require(
            self.package.as_ref().is_some_and(|p| &p.image == image),
            "executable_replaced",
        )?;
        image.unchanged("executable_replaced")
    }

    fn verify_package_image(&self, pid: u32) -> Result<()> {
        verify_image(pid, self.package.as_ref().map(|p| p.image.inode()))
    }

    pub(crate) fn witnessed_dependency(&self, w: &Witness) -> Result<Value> {
        let p = self
            .package
            .as_ref()
            .ok_or_else(|| Fault::refuse("launcher_unqualified"))?;
        p.image
            .witness(w.pid, w.start_time, "window_profile_unproved")?;
        Ok(json!({
            "status":"witnessed","launcher":p.launcher,"image":p.image,
            "pid":w.pid,"start_time":w.start_time
        }))
    }

    pub(crate) fn switches(&self) -> Result<[(&'static str, &std::ffi::OsStr); 2]> {
        let directory = self
            .dir
            .file_name()
            .ok_or_else(|| Fault::refuse("profile_path_unproved"))?;
        Ok([
            ("--user-data-dir", self.root.as_os_str()),
            ("--profile-directory", directory),
        ])
    }

    pub(crate) fn check_switches<'a>(
        &self,
        args: impl Iterator<Item = &'a [u8]>,
        external: bool,
    ) -> Result<bool> {
        let [(root_name, root), (dir_name, dir)] = self.switches()?;
        let mut has_root = false;
        let mut has_dir = false;
        for arg in args.take_while(|arg| *arg != b"--") {
            let mut parts = arg.splitn(2, |&b| b == b'=');
            let name = parts.next().unwrap();
            let value = parts.next().filter(|v| !v.is_empty());
            if name == root_name.as_bytes() {
                let bytes = value.ok_or_else(|| Fault::refuse("window_profile_unproved"))?;
                require(!has_root, "window_profile_unproved")?;
                if bytes != root.as_bytes() {
                    let path = Path::new(std::ffi::OsStr::from_bytes(bytes));
                    // Chrome can report a canonical spelling of the launch switch.
                    require(path.is_absolute(), "window_profile_unproved")?;
                    let m =
                        fs::metadata(path).map_err(|_| Fault::refuse("window_profile_unproved"))?;
                    require(
                        m.is_dir() && file_id(&m) == identity(&self.root)?,
                        "window_profile_unproved",
                    )?;
                }
                has_root = true;
            } else if name == dir_name.as_bytes() {
                require(
                    !has_dir && value == Some(dir.as_bytes()),
                    "window_profile_unproved",
                )?;
                has_dir = true;
            }
        }
        require(external || (has_root && has_dir), "window_profile_unproved")?;
        Ok(has_root && (has_dir || dir == "Default"))
    }

    // A startup directory cannot identify the default context after a profile switch.
    pub(crate) fn sole_directory(&self) -> Result<bool> {
        for (i, entry) in fs::read_dir(&self.root)?.enumerate() {
            require(i < 4096, "metadata_limit")?;
            let entry = entry?;
            let name = entry.file_name();
            if entry.path() == self.dir || name == "System Profile" || name == "Guest Profile" {
                continue;
            }
            if name == "Default"
                || name.as_bytes().starts_with(b"Profile ")
                || (entry.file_type()?.is_dir()
                    && initialized(&directory_handle(&entry.path())?, false)?)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn external_switches(&self, w: &Witness) -> Result<Option<bool>> {
        self.verify_package_image(w.pid)?;
        require(x11::start(w.pid)? == w.start_time, "stale_process")?;
        let mut bytes = vec![];
        File::open(format!("/proc/{}/cmdline", w.pid))?
            .take(65537)
            .read_to_end(&mut bytes)?;
        require(
            bytes.len() <= 65536 && bytes.pop() == Some(0),
            "window_profile_unproved",
        )?;
        // Chrome may replace argv with one process title: never split it on whitespace.
        let mut args = bytes
            .split(|b| *b == 0)
            .skip(1)
            .filter(|arg| !arg.is_empty())
            .peekable();
        let proof = args
            .peek()
            .is_some()
            .then(|| self.check_switches(args, true))
            .transpose()?;
        self.verify_package_image(w.pid)?;
        require(x11::start(w.pid)? == w.start_time, "stale_process")?;
        Ok(proof)
    }

    pub fn command(&self) -> Result<std::process::Command> {
        self.idle()?;
        let package = self
            .package
            .as_ref()
            .ok_or_else(|| Fault::refuse("launcher_unqualified"))?;
        // The packaged launcher locates its sibling Chrome image from its own path.
        self.command_for(&package.launcher.path)
    }

    fn command_for(&self, launcher: &Path) -> Result<std::process::Command> {
        let mut cmd = std::process::Command::new(launcher);
        for (prefix, path) in self.switches()? {
            let mut arg = std::ffi::OsString::from(prefix);
            arg.push("=");
            arg.push(path);
            cmd.arg(arg);
        }
        cmd.args([
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
        ]);
        if let Some(name) = &self.window_name {
            cmd.arg(format!("--window-name={name}"));
        }
        if self.fresh {
            cmd.arg(FRESH_BROWSER_BACKGROUNDING);
        }
        Ok(cmd)
    }

    pub fn seal(&mut self, seal: WindowSeal) {
        self.sealed = Some(seal);
    }

    pub(crate) fn native_owner(&self) -> Result<Option<NativeOwner>> {
        let lock = self.root.join("SingletonLock");
        let Some(m) = optional_meta(&lock)? else {
            return Ok(None);
        };
        require(
            m.is_symlink() && m.uid() == rustix::process::getuid().as_raw(),
            "window_profile_unproved",
        )?;
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname")?;
        let holder = fs::read_link(&lock)?;
        let pid = holder
            .to_str()
            .and_then(|v| v.rsplit_once('-'))
            .filter(|(h, _)| *h == hostname.trim_end())
            .and_then(|(_, pid)| pid.parse::<u32>().ok())
            .filter(|pid| *pid > 1)
            .ok_or_else(|| Fault::refuse("window_profile_unproved"))?;
        let inode = file_id(&m);
        require(identity(&lock)? == inode, "window_profile_unproved")?;
        Ok(Some(NativeOwner { pid, inode }))
    }

    pub(crate) fn portable(&self) -> Result<()> {
        let default = Catalogue::current()?.config.join("google-chrome");
        require(self.root != default, "chrome_debugging_policy")?;
        match fs::metadata(default) {
            Ok(m) => require(
                file_id(&m) != identity(&self.root)?,
                "chrome_debugging_policy",
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn endpoint(&self) -> Result<(u16, String, (u64, u64))> {
        self.recheck()?;
        let root = self.root_handle()?;
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let f = File::from(
            fd::openat(&root, "DevToolsActivePort", flags, Mode::empty()).map_err(|e| match e {
                Errno::NOENT => Fault::refuse("missing_endpoint"),
                _ => Fault::refuse("invalid_endpoint"),
            })?,
        );
        let m = f.metadata()?;
        let inode = file_id(&m);
        require(
            m.is_file() && m.uid() == rustix::process::getuid().as_raw() && m.len() <= 256,
            "invalid_endpoint",
        )?;
        let data = bounded(f, 256)?;
        let mut lines = data.lines();
        let invalid = || Fault::refuse("invalid_endpoint");
        let port = lines
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or_else(invalid)?;
        let id = lines
            .next()
            .and_then(|v| v.strip_prefix("/devtools/browser/"))
            .ok_or_else(invalid)?;
        let rm = root.metadata()?;
        self.recheck()?;
        require(
            lines.next().is_none()
                && identity(&self.root)? == file_id(&rm)
                && identity(&self.root.join("DevToolsActivePort"))? == inode,
            "invalid_endpoint",
        )?;
        Ok((port, id.to_owned(), inode))
    }

    pub(crate) fn native_seal(&self, w: &Witness) -> Result<WindowSeal> {
        self.recheck()?;
        require(
            initialized(&directory_handle(&self.dir)?, false)?,
            "profile_uninitialized",
        )?;
        let owner = self
            .native_owner()?
            .filter(|owner| owner.pid == w.pid)
            .ok_or_else(|| Fault::refuse("window_profile_unproved"))?;
        let seal = WindowSeal {
            owner,
            xid: w.xid,
            start: w.start_time,
        };
        self.verify_package_image(w.pid)?;
        require(
            x11::start(w.pid)? == w.start_time,
            "window_profile_unproved",
        )?;
        let class = w.class.split('\0').nth(1).unwrap_or_default();
        require(
            class.eq_ignore_ascii_case("chrome")
                || CHROME.iter().any(|name| class.eq_ignore_ascii_case(name)),
            "application_mismatch",
        )?;
        Ok(seal)
    }

    pub fn confirm(&self, x: &X, w: &Witness, sole: bool) -> Result<()> {
        let now = x11::witness(x, w.xid, w.pid, w.start_time)?;
        require(&now == w, "target_mismatch")?;
        self.witness(x, &now, sole)
    }

    pub fn witness(&self, x: &X, w: &Witness, sole: bool) -> Result<()> {
        let clients = crate::environment::profile_clients(x, w.pid, w.start_time)?;
        require(!sole || clients.len() <= 1, "ambiguous_window")?;
        require(clients.contains(w), "window_profile_unproved")?;
        require(
            self.sealed == Some(self.native_seal(w)?),
            "window_profile_unproved",
        )
    }

    pub(crate) fn startup_seal(&self, x: &X, w: &Witness) -> Result<WindowSeal> {
        use x11rb::protocol::xproto::{AtomEnum, ConnectionExt};
        let seal = self.native_seal(w)?;
        let name = self
            .window_name
            .as_deref()
            .ok_or_else(|| Fault::refuse("launcher_unqualified"))?;
        let net = x.intern_atom(true, b"_NET_WM_NAME")?.reply()?.atom;
        let utf8 = x.intern_atom(true, b"UTF8_STRING")?.reply()?.atom;
        for (atom, kind) in [
            (net, utf8),
            (AtomEnum::WM_NAME.into(), AtomEnum::ANY.into()),
        ] {
            if atom == 0 || (atom == net && utf8 == 0) {
                continue;
            }
            let reply = x.get_property(false, w.xid, atom, kind, 0, 96)?.reply();
            let title =
                x11::sibling_reply(w.xid, reply)?.ok_or_else(|| Fault::refuse("stale_target"))?;
            if title.format == 8 && title.bytes_after == 0 && title.value == name.as_bytes() {
                return Ok(seal);
            }
        }
        Err(Fault::refuse("window_profile_unproved"))
    }
}

/// Persistent profiles live only at `<config home>/standpoint/browser-profiles/<name>`.
const PERSISTENT_STORE: [&CStr; 2] = [c"standpoint", c"browser-profiles"];
const PERSISTENT_OWNER: &CStr = c".standpoint-profile.json";
const PERSISTENT_OWNER_UPDATE: &CStr = c".standpoint-profile.pending";
const PERSISTENT_SCHEMA: &str = "standpoint.browser-profile/v1";
const PERSISTENT_NAME_LIMIT: usize = 64;
/// How long a lease waits for a listing that is only looking, or for a session that is just closing.
const PERSISTENT_LEASE_WAIT: Duration = Duration::from_secs(1);
/// A killed session's browser writes its state and ends once its CDP pipe closes, and its helpers
/// follow it. TERM and KILL reach the browser alone, and only when it does not end.
const ORPHAN_EXIT: [(Option<Signal>, Duration); 3] = [
    (None, Duration::from_secs(5)),
    (Some(Signal::TERM), Duration::from_secs(1)),
    (Some(Signal::KILL), Duration::from_secs(1)),
];

fn unsafe_profile<E>(_: E) -> Fault {
    Fault::refuse("persistent_profile_unsafe")
}

fn locked_profile<E>(_: E) -> Fault {
    Fault::refuse("persistent_profile_locked")
}

/// A profile name is one plain path component that no option or hidden file can imitate.
fn persistent_name(name: &OsStr) -> Result<CString> {
    let bytes = name.as_bytes();
    require(
        bytes.len() <= PERSISTENT_NAME_LIMIT
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "persistent_profile_name",
    )?;
    CString::new(bytes).map_err(Fault::runtime)
}

/// Make `name` in `parent`, owner only, unless something is already there.
fn ensure_directory(parent: &File, name: &CStr) -> Result<()> {
    match fd::mkdirat(parent, name, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(e) => Err(startup_io(e)),
    }
}

fn open_component(
    parent: &File,
    name: &CStr,
    resolve: ResolveFlags,
) -> Result<Option<(File, fs::Metadata)>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match fd::openat2(parent, name, flags, Mode::empty(), resolve) {
        Ok(fd) => {
            let dir = File::from(fd);
            let meta = dir.metadata().map_err(startup_io)?;
            Ok(Some((dir, meta)))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR | Errno::XDEV | Errno::ACCESS) => Err(unsafe_profile(())),
        Err(e) => Err(startup_io(e)),
    }
}

/// Open Standpoint's profile store. A path of any other shape is some other user-data directory.
fn persistent_store(store: &Path, create: bool) -> Result<Option<File>> {
    let mut home = store;
    let plain = store.is_absolute()
        && store
            .components()
            .skip(1)
            .all(|part| matches!(part, Component::Normal(_)));
    for name in PERSISTENT_STORE.iter().rev() {
        require(
            plain
                && home
                    .file_name()
                    .is_some_and(|part| part.as_bytes() == name.to_bytes()),
            "persistent_profile_outside",
        )?;
        home = home.parent().unwrap_or(home);
    }
    let mut parent = match open_directory(home, OFlags::RDONLY) {
        Ok(home) => home,
        Err(Errno::NOENT) if !create => return Ok(None),
        Err(e) => return Err(path_fault(e, "persistent_profile_unsafe")),
    };
    for name in PERSISTENT_STORE {
        if create {
            ensure_directory(&parent, name)?;
        }
        // Either level may be a volume of its own, never a link.
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
        let Some((dir, meta)) = open_component(&parent, name, resolve)? else {
            return Ok(None);
        };
        require(
            metadata_owner(meta.uid(), meta.mode())
                && (name != PERSISTENT_STORE[1] || private_mode(&meta, 0o700)),
            "persistent_profile_unsafe",
        )?;
        parent = dir;
    }
    Ok(Some(parent))
}

/// Standpoint's record inside a persistent profile. It marks the directory as Standpoint's own
/// and names the browser that last ran there, never anything the browser stored.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PersistentOwner {
    schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser: Option<PersistentBrowser>,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PersistentBrowser {
    boot: String,
    pid_namespace: (u64, u64),
    /// The `SingletonLock` this browser made. A file system can give a removed lock's inode to the
    /// next one, so the link's target and change time tell them apart.
    lock: (u64, u64),
    lock_target: String,
    lock_ctime: (i64, i64),
    process: BrowserProcess,
}

/// A lock's inode, target and change time.
type LockIdentity = ((u64, u64), String, (i64, i64));

/// Identify the `SingletonLock` in `root`, if there is one.
fn lock_identity(root: &File) -> Result<Option<LockIdentity>> {
    let found = lstat(root, SINGLETONS[0])
        .and_then(|m| Ok((m, fd::readlinkat(root, SINGLETONS[0], Vec::new())?)));
    let (m, target) = match found {
        Ok(found) => found,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(locked_profile(e)),
    };
    let target = target.into_string().map_err(locked_profile)?;
    Ok(Some((
        stat_id(&m),
        target,
        (m.st_ctime, m.st_ctime_nsec as i64),
    )))
}

impl PersistentOwner {
    /// The record under a held lease. An empty directory is a first use, interrupted or not.
    fn adopt(root: &File) -> Result<Self> {
        match fd::unlinkat(root, PERSISTENT_OWNER_UPDATE, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => (),
            Err(e) => return Err(unsafe_profile(e)),
        }
        if let Some(owner) = Self::read(root)? {
            return Ok(owner);
        }
        require(entries(root)?.next().is_none(), "persistent_profile_unsafe")?;
        let owner = Self {
            schema: PERSISTENT_SCHEMA.into(),
            browser: None,
        };
        owner.write(root)?;
        Ok(owner)
    }

    fn read(root: &File) -> Result<Option<Self>> {
        let marker = match open_source(root, PERSISTENT_OWNER, OFlags::empty()) {
            Ok(marker) => marker,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(unsafe_profile(e)),
        };
        let meta = marker.metadata().map_err(startup_io)?;
        require(
            meta.is_file()
                && private_mode(&meta, 0o600)
                && meta.nlink() == 1
                && meta.len() <= OWNER_LIMIT,
            "persistent_profile_unsafe",
        )?;
        let owner: Self =
            serde_json::from_reader(marker.take(OWNER_LIMIT)).map_err(unsafe_profile)?;
        require(
            owner.schema == PERSISTENT_SCHEMA,
            "persistent_profile_unsafe",
        )?;
        Ok(Some(owner))
    }

    fn write(&self, root: &File) -> Result<()> {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let marker =
            File::from(fd::openat(root, PERSISTENT_OWNER_UPDATE, flags, mode).map_err(startup_io)?);
        serde_json::to_writer(&marker, self).map_err(startup_io)?;
        marker.sync_all().map_err(startup_io)?;
        fd::renameat(root, PERSISTENT_OWNER_UPDATE, root, PERSISTENT_OWNER).map_err(startup_io)?;
        root.sync_all().map_err(startup_io)
    }

    fn witness_browser(root: &File, holder: NativeOwner) -> Result<()> {
        let mut owner = Self::adopt(root)?;
        let (boot, pid_namespace) = process_scope()?;
        let (lock, lock_target, lock_ctime) = lock_identity(root)?
            .filter(|(inode, ..)| *inode == holder.inode)
            .ok_or_else(|| Fault::refuse("window_profile_unproved"))?;
        let browser = Some(PersistentBrowser {
            boot,
            pid_namespace,
            lock,
            lock_target,
            lock_ctime,
            process: BrowserProcess {
                pid: holder.pid,
                start_time: x11::start(holder.pid)?,
                image: file_id(&fs::metadata(format!("/proc/{}/exe", holder.pid))?),
            },
        });
        if owner.browser == browser {
            return Ok(());
        }
        owner.browser = browser;
        owner.write(root)
    }

    /// Prove that no browser runs on the leased profile, then clear the lock one left behind.
    /// The recorded browser of a killed session is ended. Any other live browser keeps its lock.
    fn settle(&self, root: &File) -> Result<()> {
        if let Some(browser) = &self.browser {
            browser.end(root)?;
        }
        let markers = NativeMarkers::read(root).map_err(locked_profile)?;
        if markers.0[0].is_some() {
            let ended = match &self.browser {
                Some(browser) => browser.left_lock(root)?,
                None => false,
            };
            require(
                ended || foreign_holder_ended(root),
                "persistent_profile_locked",
            )?;
        }
        markers.release(root).map_err(locked_profile)
    }
}

impl PersistentBrowser {
    /// Prove the recorded process gone, once it had its chance to end by itself.
    fn end(&self, root: &File) -> Result<()> {
        let (boot, pid_namespace) = process_scope()?;
        if self.boot != boot {
            return Ok(());
        }
        if self.pid_namespace != pid_namespace {
            // Its PID means nothing here, so only its own lock already gone proves the exit.
            return require(!self.left_lock(root)?, "persistent_profile_locked");
        }
        let mut live = self.group();
        for (signal, wait) in ORPHAN_EXIT {
            if live.is_empty() {
                break;
            }
            let browser = live.iter().find(|(pid, _)| *pid == self.process.pid);
            if let Some((signal, (_, handle))) = signal.zip(browser) {
                match pidfd_send_signal(handle, signal) {
                    Ok(()) | Err(Errno::SRCH) => (),
                    Err(e) => return Err(locked_profile(e)),
                }
            }
            let end = Instant::now() + wait;
            let end = crate::authority::open_deadline().map_or(end, |cutoff| end.min(cutoff));
            live.retain(|(_, handle)| {
                let left = end.saturating_duration_since(Instant::now());
                !process_exited(handle, left.try_into().unwrap_or(IMMEDIATE))
            });
        }
        require(live.is_empty(), "persistent_profile_locked")
    }

    /// Whether the lock in `root` is still the one this browser made.
    fn left_lock(&self, root: &File) -> Result<bool> {
        Ok(lock_identity(root)?.is_some_and(|(inode, target, ctime)| {
            inode == self.lock && target == self.lock_target && ctime == self.lock_ctime
        }))
    }

    /// Handles on the recorded browser and the helpers of its process group. Chrome's launcher
    /// leads that group, and the kernel keeps the group's number while any member lives.
    fn group(&self) -> Vec<(u32, OwnedFd)> {
        let image = |pid: u32| {
            fs::metadata(format!("/proc/{pid}/exe"))
                .is_ok_and(|exe| file_id(&exe) == self.process.image)
        };
        let leader = self.process.pid;
        let recycled = x11::start(leader).is_ok_and(|birth| birth != self.process.start_time);
        if recycled {
            return Vec::new();
        }
        fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
            .filter_map(|pid| {
                let process = process_pid(pid)?;
                let handle = pidfd_open(process, PidfdFlags::empty()).ok()?;
                // A kernel thread's group reads as zero, which the safe wrapper cannot return.
                // SAFETY: getpgid takes a numeric PID and no pointers.
                let group = unsafe { nix::libc::getpgid(process.as_raw_pid()) };
                ((pid == leader || u32::try_from(group) == Ok(leader))
                    && image(pid)
                    && !process_exited(&handle, IMMEDIATE))
                .then_some((pid, handle))
            })
            .collect()
    }
}

/// Whether the process a `SingletonLock` names is gone from this host. Chrome writes
/// `<host>-<pid>`, so a lock of another host, a live Chrome or Chromium, or any process started
/// on this directory cannot be called ended.
fn foreign_holder_ended(root: &File) -> bool {
    let holder = (|| {
        let lock = fd::readlinkat(root, SINGLETONS[0], Vec::new()).ok()?;
        let (host, pid) = lock.to_str().ok()?.rsplit_once('-')?;
        let name = fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
        (host == name.trim_end()).then_some(pid.parse::<u32>().ok().filter(|pid| *pid > 1)?)
    })();
    let Some(pid) = holder else {
        return false;
    };
    match fs::metadata(format!("/proc/{pid}")) {
        Err(e) => e.kind() == ErrorKind::NotFound,
        // Another account cannot open this directory. The PID was used again.
        Ok(process) if process.uid() != rustix::process::getuid().as_raw() => true,
        Ok(_) => {
            let other = fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| {
                !exe.file_name()
                    .is_some_and(|name| name.as_bytes().starts_with(b"chrom"))
            });
            let elsewhere = clone_directory_path(root).is_some_and(|path| {
                let path = path.as_os_str().as_bytes();
                fs::read(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|args| !args.windows(path.len()).any(|part| part == path))
            });
            other && elsewhere
        }
    }
}

/// A persistent profile under its exclusive lease, held through the open directory.
pub(crate) struct Persistent {
    pub(crate) candidate: Candidate,
    pub(crate) name: String,
    pub(crate) root: File,
}

impl Persistent {
    /// Lease the profile at `path`, made on its first use, with no browser left on it. Nothing
    /// was launched yet, so a failed read or write is a refusal too.
    pub(crate) fn open(path: &Path, work: &Path) -> Result<Self> {
        Self::lease(path, work).map_err(|fault| match fault.rc {
            2 => fault,
            _ => Fault {
                code: "persistent_profile_unavailable".into(),
                rc: 2,
                ..fault
            },
        })
    }

    fn lease(path: &Path, work: &Path) -> Result<Self> {
        let launcher = Path::new(LAUNCHER);
        let package = ChromePackage::resolve(launcher)?;
        let (store, name) = persistent_parts(path)?;
        require(
            !store.starts_with(work) && !work.starts_with(store),
            "persistent_profile_outside",
        )?;
        let parent = persistent_store(store, true)?.ok_or_else(|| unsafe_profile(()))?;
        ensure_directory(&parent, &name)?;
        let (root, mut owner) =
            persistent_lease(&parent, &name)?.ok_or_else(|| unsafe_profile(()))?;
        owner.settle(&root)?;
        if owner.browser.take().is_some() {
            owner.write(&root)?;
        }
        Self::initialize(&root)?;
        let mut candidate = Candidate::new(launcher, path, &path.join("Default"), Some(package))?;
        require(
            directory_identity(path)? == file_id(&root.metadata().map_err(startup_io)?),
            "profile_replaced",
        )?;
        candidate.prepare()?;
        Ok(Self {
            candidate,
            name: name.to_string_lossy().into_owned(),
            root,
        })
    }

    /// Give Chrome the directory it needs on first use, or after a power loss emptied the file.
    fn initialize(root: &File) -> Result<()> {
        ensure_directory(root, c"Default")?;
        let (default, _) =
            open_component(root, c"Default", DESCEND)?.ok_or_else(|| unsafe_profile(()))?;
        if initialized(&default, false).map_err(unsafe_profile)? {
            return Ok(());
        }
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        File::from(fd::openat(&default, c"Preferences", flags, mode).map_err(startup_io)?)
            .write_all(b"{}")
            .map_err(startup_io)
    }

    /// After teardown reaped the browser: clear what it left of its lock and forget it.
    pub(crate) fn retire(root: &File) -> Result<()> {
        if root.metadata().map_err(startup_io)?.nlink() == 0 {
            // Someone removed the directory under the session.
            return Ok(());
        }
        let mut owner = PersistentOwner::adopt(root)?;
        owner.settle(root)?;
        if owner.browser.take().is_some() {
            // A stale record costs the next open one check. It does not hold this close.
            let _ = owner.write(root);
        }
        Ok(())
    }
}

fn persistent_parts(path: &Path) -> Result<(&Path, CString)> {
    let outside = || Fault::refuse("persistent_profile_outside");
    let name = persistent_name(path.file_name().ok_or_else(outside)?)?;
    Ok((path.parent().ok_or_else(outside)?, name))
}

/// Hold a profile's exclusive lease and read its record. `None` means there is no such profile.
fn persistent_lease(parent: &File, name: &CStr) -> Result<Option<(File, PersistentOwner)>> {
    let Some((root, meta)) = open_component(parent, name, DESCEND)? else {
        return Ok(None);
    };
    require(private_mode(&meta, 0o700), "persistent_profile_unsafe")?;
    let until = Instant::now() + PERSISTENT_LEASE_WAIT;
    while fd::flock(&root, fd::FlockOperation::NonBlockingLockExclusive).is_err() {
        require(Instant::now() < until, "persistent_profile_in_use")?;
        thread::sleep(Duration::from_millis(10));
    }
    // A deletion can win the lease first and leave this handle on a removed directory.
    require(
        matches!(lstat(parent, name), Ok(m) if stat_id(&m) == file_id(&meta)),
        "persistent_profile_in_use",
    )?;
    let owner = PersistentOwner::adopt(&root)?;
    Ok(Some((root, owner)))
}

/// Name the profiles in Standpoint's store and whether a session holds each one.
/// Only directory metadata and Standpoint's own record are read.
pub fn persistent_profiles(store: &Path) -> Result<Vec<(String, &'static str)>> {
    let Some(parent) = persistent_store(store, false)? else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for (i, entry) in entries(&parent)?.enumerate() {
        require(i < ENTRY_LIMIT, "metadata_limit")?;
        let entry = entry.map_err(startup_io)?;
        let Ok(name) = persistent_name(OsStr::from_bytes(entry.file_name().to_bytes())) else {
            continue;
        };
        let state = match open_component(&parent, &name, DESCEND) {
            Ok(None) => continue,
            Ok(Some((root, meta)))
                if private_mode(&meta, 0o700)
                    && matches!(PersistentOwner::read(&root), Ok(Some(_))) =>
            {
                match fd::flock(&root, fd::FlockOperation::NonBlockingLockShared) {
                    Ok(()) => "available",
                    Err(_) => "in_use",
                }
            }
            _ => "unsafe",
        };
        rows.push((name.to_string_lossy().into_owned(), state));
    }
    rows.sort();
    Ok(rows)
}

/// Delete one profile by name, with the sign-ins it keeps, once no session holds it.
pub fn delete_persistent_profile(store: &Path, name: &str) -> Result<()> {
    let name = persistent_name(OsStr::new(name))?;
    let missing = || Fault::refuse("persistent_profile_missing");
    let parent = persistent_store(store, false)?.ok_or_else(missing)?;
    let (root, owner) = persistent_lease(&parent, &name)?.ok_or_else(missing)?;
    owner.settle(&root)?;
    // The record goes last, so an interrupted deletion is still listed and can be repeated.
    drain_entries(&root, Some(PERSISTENT_OWNER))?;
    fd::unlinkat(&root, PERSISTENT_OWNER, AtFlags::empty()).map_err(startup_io)?;
    let inode = file_id(&root.metadata().map_err(startup_io)?);
    unlink_owned(parent.as_fd(), &name, inode, AtFlags::REMOVEDIR)
}

/// A profile leased and pinned by path for one copy.
struct CopySource<'a> {
    candidate: &'a Candidate,
    root: File,
    profile: File,
    label: CString,
    copy: CopyProfile,
    began: Instant,
}

impl<'a> CopySource<'a> {
    fn open(candidate: &'a Candidate, began: Instant, mut copy: CopyProfile) -> Result<Self> {
        copy.check_time()?;
        candidate.recheck()?;
        // The owning browser holds no lease, so it may keep running on the source.
        copy.access.admit(SOURCE_FLAGS | OFlags::DIRECTORY)?;
        copy.check_time()?;
        let root = read_lease(&candidate.root)?;
        copy.check_time()?;
        copy.access.witness(&root)?;
        let label = candidate
            .dir
            .file_name()
            .ok_or_else(|| Fault::refuse("profile_path_unproved"))?;
        let name = CString::new(label.as_bytes()).map_err(Fault::runtime)?;
        let profile = copy
            .access
            .open(&root, &name, OFlags::DIRECTORY)?
            .ok_or_else(|| Fault::refuse("profile_replaced"))?;
        let r = root.metadata().map_err(startup_io)?;
        let s = profile.metadata().map_err(startup_io)?;
        require(
            Candidate::profile_id(
                [&candidate.executable, &candidate.root, &candidate.dir],
                [file_id(&r), file_id(&s)],
            )? == candidate.id,
            "profile_replaced",
        )?;
        Ok(Self {
            candidate,
            root,
            profile,
            label: name,
            copy,
            began,
        })
    }

    fn local_state(&mut self, target: &File) -> Result<()> {
        self.copy.check_time()?;
        match lstat(&self.root, c"Local State") {
            Ok(m) => {
                require(kind(&m) == FileType::RegularFile, "profile_clone_entry")?;
                self.copy
                    .store(&self.root, target, &[c"Local State".to_owned()], "")?;
            }
            Err(Errno::NOENT) => {}
            Err(e) => return Err(startup_io(e)),
        }
        Ok(())
    }

    fn profile(&mut self, target: &File) -> Result<File> {
        self.copy.check_time()?;
        let mut path = self.label.to_string_lossy().into_owned();
        path.push('/');
        let directory = create_directory(target, &self.label)?;
        self.copy.directory(&self.profile, &directory, 0, &path)?;
        Ok(directory)
    }

    /// Refuse a root or profile directory replaced under the copy, then identify the clone.
    fn finish(self, dest: &Path, owned: bool) -> Result<(Candidate, Value, SourceIdentity)> {
        self.candidate.recheck()?;
        self.copy.check_time()?;
        let mut clone = Candidate::new(
            &self.candidate.executable,
            dest,
            &dest.join(OsStr::from_bytes(self.label.as_bytes())),
            self.candidate.package.clone(),
        )?;
        self.copy.check_time()?;
        clone.window_name = self.candidate.window_name.clone();
        let mut receipt = self.copy.receipt(
            dest,
            &self.candidate.id,
            &self.label.to_string_lossy(),
            self.began,
        );
        if owned {
            // `source_profile_id` identifies seed handles; this is launch_list's ID.
            receipt["source_inventory_profile_id"] =
                json!(Candidate::inventory_id(&self.candidate.id));
            receipt["source_access"] = self.copy.access.receipt();
        }
        let source = SourceIdentity {
            root: self.candidate.root.clone(),
            inodes: self.copy.access.inodes,
        };
        Ok((clone, receipt, source))
    }
}

fn normalize_owned_exit(directory: &File) -> Result<()> {
    let mut file = match fd::openat2(
        directory,
        c"Preferences",
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        DESCEND,
    ) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(startup_io(e)),
    };
    let entry = file.metadata().map_err(startup_io)?;
    require(entry.is_file() && entry.nlink() == 1, "profile_clone_entry")?;
    // Chrome recovers malformed preferences; the launch switch suppresses the restore bubble.
    let reader = std::io::BufReader::new(&mut file);
    let mut preferences: Value = match serde_json::from_reader(reader) {
        Ok(preferences) => preferences,
        Err(error) if error.is_io() => return Err(startup_io(error)),
        Err(_) => return Ok(()),
    };
    let Some(profile) = preferences
        .get_mut("profile")
        .and_then(Value::as_object_mut)
    else {
        return Ok(());
    };
    if profile.get("exit_type").is_some_and(|v| v != "Normal")
        || profile.get("exited_cleanly").is_some_and(|v| v != true)
    {
        profile.insert("exit_type".into(), json!("Normal"));
        profile.insert("exited_cleanly".into(), json!(true));
        let bytes = serde_json::to_vec(&preferences)?;
        file.rewind().map_err(startup_io)?;
        file.write_all(&bytes).map_err(startup_io)?;
        file.set_len(bytes.len() as u64).map_err(startup_io)?;
    }
    Ok(())
}

fn bounded(f: File, max: usize) -> Result<String> {
    let mut bytes = Vec::new();
    f.take((max + 1) as u64).read_to_end(&mut bytes)?;
    require(bytes.len() <= max, "metadata_limit")?;
    String::from_utf8(bytes).map_err(|_| Fault::refuse("invalid_metadata"))
}
impl Catalogue {
    fn system_bins() -> Vec<PathBuf> {
        ["/usr/bin", CHROME_ROOT]
            .into_iter()
            .map(PathBuf::from)
            .collect()
    }

    fn current() -> Result<Self> {
        let config = match ["CHROME_CONFIG_HOME", "XDG_CONFIG_HOME"]
            .iter()
            .find_map(|k| env::var_os(k).filter(|v| !v.is_empty()))
        {
            Some(path) => PathBuf::from(path),
            None => {
                PathBuf::from(env::var_os("HOME").ok_or_else(|| Fault::refuse("missing_home"))?)
                    .join(".config")
            }
        };
        require(config.is_absolute(), "invalid_config_home")?;
        Ok(Self {
            config,
            bins: Self::system_bins(),
        })
    }
    fn scan(
        &self,
        app: &str,
        names: &[&str],
        root: Option<&Path>,
    ) -> Result<(Vec<PathBuf>, Vec<Candidate>)> {
        let default = self.config.join("google-chrome");
        let custom = env::var_os("CHROME_USER_DATA_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::scan_root(
            &self.bins,
            app,
            names,
            root.or(custom.as_deref()).unwrap_or(&default),
            None,
        )
    }

    fn scan_root(
        bins: &[PathBuf],
        app: &str,
        names: &[&str],
        root: &Path,
        work: Option<&Path>,
    ) -> Result<(Vec<PathBuf>, Vec<Candidate>)> {
        let local = Instant::now() + crate::environment::startup_span(7.5);
        let launch = crate::authority::open_deadline();
        let check_time = || {
            let now = Instant::now();
            require(launch.is_none_or(|end| now < end), "deadline")?;
            require(now < local, "profile_discovery_timeout")
        };
        let mut binaries = vec![];
        for name in names {
            for bin in bins {
                let path = bin.join(name);
                if let Ok(m) = fs::metadata(&path)
                    && m.is_file()
                    && m.mode() & 0o111 != 0
                {
                    let real = path.canonicalize()?;
                    if !binaries.contains(&real) {
                        binaries.push(real);
                    }
                }
            }
        }
        if app == "gedit" {
            check_time()?;
            return Ok((binaries, vec![]));
        }
        // package() admits one canonical launcher: inspect it once per discovery.
        let image = binaries.iter().find_map(|b| package(b));
        if image.is_some() {
            binaries.retain(|b| b == Path::new(LAUNCHER));
        }
        let mut items = vec![];
        require(
            root.is_absolute()
                && root
                    .components()
                    .all(|c| matches!(c, Component::Normal(_) | Component::RootDir)),
            "profile_path_unproved",
        )?;
        if let Some(work) = work {
            require(image.is_some(), "launcher_unqualified")?;
            require(
                !work.starts_with(root) && !root.starts_with(work),
                "profile_clone_overlap",
            )?;
        }
        let advisory = work.is_some();
        check_time()?;
        let expected = if advisory {
            let m = open_directory(root, OFlags::PATH)
                .map_err(unavailable)?
                .metadata()?;
            require(metadata_owner(m.uid(), m.mode()), "profile_path_unproved")?;
            Some(file_id(&m))
        } else {
            if optional_meta(root)?.is_none() {
                return Ok((binaries, items));
            }
            local_dir(root, root)?;
            None
        };
        let handle = read_directory(root)?;
        let root_meta = handle.metadata()?;
        let root_inode = file_id(&root_meta);
        if let Some(expected) = expected {
            require(expected == root_inode, "profile_replaced")?;
            require(
                metadata_owner(root_meta.uid(), root_meta.mode()),
                "profile_path_unproved",
            )?;
        }
        for (i, e) in entries(&handle)?.enumerate() {
            check_time()?;
            require(i < 4096, "metadata_limit")?;
            let e = e?;
            let name = OsStr::from_bytes(e.file_name().to_bytes());
            if profile_label(name.to_str().unwrap_or("")) {
                let dir = root.join(name);
                let child = if advisory {
                    source_entry(&handle, e.file_name(), OFlags::DIRECTORY)
                        .map_err(|_| Fault::refuse("profile_path_unproved"))?
                } else {
                    local_dir(root, &dir)?;
                    directory_handle(&dir)?
                };
                let child_meta = child.metadata()?;
                if advisory {
                    require(
                        metadata_owner(child_meta.uid(), child_meta.mode()),
                        "profile_path_unproved",
                    )?;
                    require(
                        child_meta.ino() == e.ino()
                            && file_id(&child_meta) == directory_identity(&dir)?,
                        "profile_replaced",
                    )?;
                }
                if initialized(&child, advisory)? {
                    for binary in &binaries {
                        let candidate = Candidate::new(binary, root, &dir, image.clone())?;
                        if advisory {
                            require(
                                candidate.id
                                    == Candidate::profile_id(
                                        [binary, root, &dir],
                                        [root_inode, file_id(&child_meta)],
                                    )?,
                                "profile_replaced",
                            )?;
                        }
                        items.push(candidate);
                    }
                }
                if advisory {
                    require(
                        file_id(&child_meta) == directory_identity(&dir)?,
                        "profile_replaced",
                    )?;
                }
            }
        }
        if advisory {
            require(root_inode == directory_identity(root)?, "profile_replaced")?;
        }
        items.sort_by(|a, b| a.dir.cmp(&b.dir).then(a.id.cmp(&b.id)));
        check_time()?;
        Ok((binaries, items))
    }
}

/// Read only initialized sibling labels and IDs scoped to advisory discovery.
pub fn browser_profile_metadata(root: &Path, work: &Path) -> Result<Vec<(String, String)>> {
    require(work.is_absolute(), "profile_path_unproved")?;
    let (_, items) = Catalogue::scan_root(
        &Catalogue::system_bins(),
        "chrome",
        CHROME,
        root,
        Some(work),
    )?;
    Ok(items
        .into_iter()
        .filter_map(|c| {
            let label = c.dir.file_name()?.to_str()?.to_owned();
            Some((Candidate::inventory_id(&c.id), label))
        })
        .collect())
}

pub(crate) fn discover(app: Option<&str>, root: Option<&Path>) -> Result<Value> {
    let name = app.unwrap_or("chrome");
    let names = application(name)?;
    let dependencies = crate::environment::effective_dependencies();
    if name == "gedit" {
        let editor = &dependencies["editor"];
        let (status, binaries) = if editor["status"] == "resolved" {
            ("editor", vec![&editor["image"]["path"]])
        } else {
            ("binary_unavailable", vec![])
        };
        return Ok(json!({
            "applications":[{"app":name,"status":status,"binaries":binaries,"profiles":[]}],
            "effective_dependencies":dependencies
        }));
    }
    if dependencies["chrome"]["status"] != "resolved" {
        return Ok(json!({
            "applications":[{"app":name,"status":dependencies["chrome"]["reason"],"binaries":[],"profiles":[]}],
            "effective_dependencies":dependencies
        }));
    }
    let c = Catalogue::current()?;
    let row = match c.scan(name, names, root) {
        Ok((binaries, items)) => {
            let status = if binaries.is_empty() {
                "binary_unavailable"
            } else if items.is_empty() {
                "profile_unavailable"
            } else {
                "discovered"
            };
            let profiles: Vec<_> = items
                .iter()
                .map(|p| {
                    json!({
                        "id": p.id, "directory": p.dir.file_name().and_then(|n| n.to_str()),
                        "root": p.root, "executable": p.executable
                    })
                })
                .collect();
            json!({"app":name,"status":status,"binaries":binaries,"profiles":profiles})
        }
        Err(e) => json!({"app":name,"status":e.code,"profiles":[]}),
    };
    Ok(json!({"applications":[row],"effective_dependencies":dependencies}))
}
pub(crate) const FRESH_BROWSER_BACKGROUNDING: &str = "--disable-backgrounding-occluded-windows";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FreshRenderer {
    SwiftShader,
    DisableGpu,
}

pub(crate) fn fresh_renderer_policy() -> Option<FreshRenderer> {
    renderer_for(Path::new("/dev/dri"), Path::new(CHROME_ROOT))
}

fn renderer_for(dri: &Path, chrome: &Path) -> Option<FreshRenderer> {
    if !gpu_less(dri)? {
        return None;
    }
    Some(if swiftshader_bundle(chrome).is_some() {
        FreshRenderer::SwiftShader
    } else {
        FreshRenderer::DisableGpu
    })
}

const RENDERER_SCAN_LIMIT: usize = 256;

fn gpu_less(path: &Path) -> Option<bool> {
    let dir = match open_directory(path, OFlags::RDONLY) {
        Ok(dir) => dir,
        // A dangling symlink or another ambiguous entry is not confirmed absent.
        Err(Errno::NOENT) => return matches!(optional_meta(path), Ok(None)).then_some(true),
        Err(_) => return None,
    };
    for (index, entry) in entries(&dir).ok()?.enumerate() {
        if index >= RENDERER_SCAN_LIMIT {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let bytes = name.to_bytes();
        let number = bytes
            .strip_prefix(b"renderD")
            .or_else(|| bytes.strip_prefix(b"card"));
        if !number.is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit)) {
            continue;
        }
        if kind(&lstat(&dir, name).ok()?) != FileType::CharacterDevice {
            return None;
        }
        let access = fd::Access::READ_OK | fd::Access::WRITE_OK;
        let flags = AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW;
        if graphics_device_access(fd::accessat(&dir, name, access, flags))? {
            return Some(false);
        }
    }
    Some(true)
}

fn graphics_device_access(access: rustix::io::Result<()>) -> Option<bool> {
    match access {
        Ok(()) => Some(true),
        Err(Errno::ACCESS | Errno::PERM) => Some(false),
        Err(_) => None,
    }
}

fn swiftshader_bundle(root: &Path) -> Option<()> {
    let mut manifest = None;
    let mut library = None;
    for (index, entry) in fs::read_dir(root).ok()?.enumerate() {
        if index >= RENDERER_SCAN_LIMIT {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| name.contains("swiftshader")) else {
            continue;
        };
        let slot = if name.starts_with("lib") && name.ends_with(".so") {
            &mut library
        } else if name.ends_with(".json") {
            &mut manifest
        } else {
            continue;
        };
        if !entry.file_type().ok()?.is_file() || slot.replace(entry.path()).is_some() {
            return None;
        }
    }
    let reason = "swiftshader_bundle_unproved";
    let manifest = manifest?;
    let (manifest_id, contents) = FileIdentity::open(&manifest, root, reason).ok()?;
    let library = library?;
    let (library_id, mut file) = FileIdentity::open(&library, root, reason).ok()?;
    if manifest_id.path != manifest
        || library_id.path != library
        || !swiftshader_manifest(
            &bounded(contents, 4096).ok()?,
            library.file_name()?.to_str()?,
        )
    {
        return None;
    }
    crate::native::check_elf(&mut file, false).ok()?;
    manifest_id.unchanged(reason).ok()?;
    library_id.unchanged(reason).ok()
}

fn swiftshader_manifest(contents: &str, library: &str) -> bool {
    let Ok(data) = serde_json::from_str::<Value>(contents) else {
        return false;
    };
    let version = |value: &Value| {
        value.as_str().is_some_and(|value| {
            let mut parts = value.split('.');
            (0..3).all(|_| {
                parts.next().is_some_and(|part| {
                    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                })
            }) && parts.next().is_none()
        })
    };
    version(&data["file_format_version"])
        && version(&data["ICD"]["api_version"])
        && data["ICD"]["library_path"]
            .as_str()
            .is_some_and(|path| path.strip_prefix("./").unwrap_or(path) == library)
}

/// Packaged Chrome on a fresh owned root, prepared for its startup window name.
pub(crate) fn fixture(root: &Path) -> Result<Candidate> {
    let launcher = Path::new(LAUNCHER);
    let package = ChromePackage::resolve(launcher)?;
    let mut p = Candidate::fresh(launcher, root, Some(package))?;
    p.prepare()?;
    // A fresh profile can acquire credentials: track its staging directory like a clone's,
    // with the owner record outside the user-data root.
    let stage = root
        .parent()
        .ok_or_else(|| Fault::refuse("staging_replaced"))?;
    track_staging(stage)?;
    Ok(p)
}

/// Let a later resident sweep this staging tree if its own is killed.
pub(crate) fn track_staging(stage: &Path) -> Result<()> {
    let staging = read_directory(stage)?;
    CloneOwner::record(stage, &staging, &staging.metadata()?)
}

pub(crate) fn select(app: &str, id: Option<&str>, root: Option<&Path>) -> Result<Candidate> {
    require(app == "chrome", "unknown_application")?;
    ChromePackage::resolve(Path::new(LAUNCHER))?;
    let (binaries, items) = Catalogue::current()?.scan(app, CHROME, root)?;
    require(!binaries.is_empty(), "binary_unavailable")?;
    choose(items, id)
}
fn choose(mut items: Vec<Candidate>, id: Option<&str>) -> Result<Candidate> {
    if let Some(id) = id {
        items.retain(|p| p.id == id);
    }
    require(!items.is_empty(), "profile_unavailable")?;
    require(items.len() == 1, "selection_required")?;
    Ok(items.remove(0))
}

fn default_app() -> String {
    "chrome".into()
}

fn supplied_placement<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(value).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    #[serde(default = "default_app")]
    pub app: String,
    pub user_data_dir: Option<PathBuf>,
    pub profile_id: Option<String>,
    pub mode: String,
    #[serde(
        default,
        deserialize_with = "supplied_placement",
        skip_serializing_if = "Option::is_none"
    )]
    pub placement: Option<String>,
    pub viewer: String,
    #[serde(default)]
    pub proof_page: bool,
    pub route: String,

    pub display: String,
    pub xauthority: Option<PathBuf>,
    pub xid: Option<u32>,
    pub pid: Option<u32>,
    pub start_time: Option<u64>,
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::{
        cell::RefCell,
        ops::Deref,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
    };

    pub(super) struct OpenFault {
        pub(super) errno: Errno,
        pub(super) attempts: Vec<(OFlags, ResolveFlags)>,
    }

    thread_local! {
        pub(super) static OPEN_FAULT: RefCell<Option<OpenFault>> = const { RefCell::new(None) };
    }

    pub(super) fn openat2(
        dir: impl AsFd,
        path: impl rustix::path::Arg,
        flags: OFlags,
        mode: Mode,
        resolve: ResolveFlags,
    ) -> rustix::io::Result<std::os::fd::OwnedFd> {
        OPEN_FAULT.with_borrow_mut(|fault| {
            if let Some(fault) = fault {
                fault.attempts.push((flags, resolve));
                if flags.contains(OFlags::NOATIME) {
                    return Err(fault.errno);
                }
            }
            fd::openat2(dir, path, flags, mode, resolve)
        })
    }

    #[test]
    fn owned_clone_budget_accounts_for_measured_bytes() {
        let began = Instant::now();
        let mut copy = CopyProfile::new(began);
        copy.deadline = began;
        assert_eq!(copy.check_time().unwrap_err().code, "profile_clone_timeout");
        copy.allow_owned_copy(began, began + OWNED_CLONE_LIMIT);
        copy.account_for(20 * CLONE_BYTES_PER_SECOND);
        assert_eq!(
            copy.deadline,
            began + OWNED_CLONE_BASE + Duration::from_secs(20)
        );
        copy.check_time().unwrap();
        copy.account_for(u64::MAX);
        assert_eq!(copy.deadline, began + OWNED_CLONE_LIMIT);

        let parent = began + Duration::from_secs(2);
        copy.allow_owned_copy(began, parent);
        copy.account_for(u64::MAX);
        assert_eq!(copy.deadline, parent);
    }

    #[test]
    fn browser_identity_refuses_non_chrome_absolute_path_as_unsupported() {
        assert_eq!(
            browser_identity("/usr/bin/true").unwrap_err().code,
            "unsupported_browser_family"
        );
    }

    #[test]
    fn chrome_aliases_admit_the_packaged_alternatives_chain() {
        let scratch = Scratch::new("chrome-alias");
        let bin = scratch.join("bin");
        let alternatives = scratch.join("alternatives");
        let package = scratch.join("package");
        for dir in [&bin, &alternatives, &package] {
            private_dir(dir).unwrap();
        }
        let launcher = package.join("google-chrome");
        let generic = bin.join("google-chrome");
        let stable = bin.join("google-chrome-stable");
        let alternative = alternatives.join("google-chrome");
        let roots = [bin.as_path(), alternatives.as_path(), package.as_path()];
        private_write(&launcher, b"wrapper").unwrap();
        std::os::unix::fs::symlink(&alternative, &generic).unwrap();
        std::os::unix::fs::symlink(&stable, &alternative).unwrap();
        assert_eq!(
            check_chrome_alias(&generic, &launcher, &roots)
                .unwrap_err()
                .detail,
            "not_found"
        );
        std::os::unix::fs::symlink(&launcher, &stable).unwrap();
        check_chrome_alias(&generic, &launcher, &roots).unwrap();
        check_chrome_alias(&stable, &launcher, &roots).unwrap();
        fs::remove_file(&stable).unwrap();
        check_chrome_alias(&stable, &launcher, &roots).unwrap();
        private_write(&stable, b"substitute").unwrap();
        assert_eq!(
            check_chrome_alias(&generic, &launcher, &roots)
                .unwrap_err()
                .detail,
            "launcher_identity_mismatch"
        );
        fs::remove_file(&stable).unwrap();
        let foreign = scratch.join("foreign");
        private_write(&foreign, b"substitute").unwrap();
        std::os::unix::fs::symlink(&foreign, &stable).unwrap();
        assert_eq!(
            check_chrome_alias(&generic, &launcher, &roots)
                .unwrap_err()
                .detail,
            "outside_roots"
        );
        let external_alias = scratch.join("google-chrome");
        std::os::unix::fs::symlink(LAUNCHER, &external_alias).unwrap();
        assert_eq!(
            browser_identity(external_alias.to_str().unwrap())
                .unwrap_err()
                .detail,
            "outside_roots"
        );
    }

    #[test]
    fn chrome_wrapper_refuses_a_substitute_with_the_same_exec_line() {
        let handoff = r#"exec -a "$0" "$HERE/chrome" "$@""#;
        check_chrome_wrapper(&format!("#!/bin/bash\n{handoff}\n")).unwrap();
        assert_eq!(
            check_chrome_wrapper(&format!("#!/bin/sh\n{handoff}\n"))
                .unwrap_err()
                .detail,
            "launcher_identity_mismatch"
        );
    }

    #[test]
    fn chrome_package_reports_unsafe_mode() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("chrome-mode");
        let binary = scratch.join("chrome");
        private_write(&binary, b"binary").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o775)).unwrap();
        let failure = chrome_package_file(&binary, &scratch).unwrap_err();
        assert_eq!(failure.code, "launcher_unqualified");
        let detail = failure.detail;
        assert!(detail.starts_with("wrong_owner_or_mode: /"), "{detail}");
        let (element, fields) = detail["wrong_owner_or_mode: ".len()..]
            .rsplit_once(" uid=")
            .unwrap();
        let metadata = fs::symlink_metadata(element).unwrap();
        assert!(binary.starts_with(element));
        assert_eq!(
            fields,
            format!("{} mode={:04o}", metadata.uid(), metadata.mode() & 0o7777)
        );
    }

    #[test]
    fn editor_discovery_reports_the_effective_image() {
        // Editor discovery ignores browser roots, including paths it must never inspect.
        let report = discover(Some("gedit"), Some(Path::new("relative-root"))).unwrap();
        let dependencies = &report["effective_dependencies"];
        assert_eq!(
            dependencies["schema"],
            "standpoint.effective-dependencies/v1"
        );
        let image = &dependencies["editor"]["image"];
        let application = &report["applications"][0];
        if dependencies["editor"]["status"] == "resolved" {
            assert_eq!(application["binaries"], json!([image["path"]]));
            assert_eq!(application["status"], "editor");
        } else {
            assert_eq!(application["binaries"], json!([]));
            assert_eq!(dependencies["editor"]["reason"], "editor_unavailable");
        }
    }

    pub(super) struct Scratch(PathBuf);

    impl Scratch {
        pub(super) fn new(name: &str) -> Self {
            let path = env::temp_dir().canonicalize().unwrap().join(format!(
                "sp-clone-{name}-{}",
                &crate::token().unwrap()[..16]
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Deref for Scratch {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0)
                && !thread::panicking()
            {
                panic!("private fixture cleanup failed: {error}");
            }
        }
    }

    pub(super) fn private_dir(path: impl AsRef<Path>) -> io::Result<()> {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)
    }

    pub(super) fn private_write(path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> io::Result<()> {
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .mode(0o600)
            .open(path)?
            .write_all(data.as_ref())
    }

    #[test]
    fn cix_owned_switches_prove_the_canonical_root_and_label() {
        let scratch = Scratch::new("switches");
        let root = scratch.join("chrome");
        let default = root.join("Default");
        private_dir(&default).unwrap();
        let candidate =
            Candidate::new(&env::current_exe().unwrap(), &root, &default, None).unwrap();
        let check = |path: &Path, label: &[u8]| {
            let switch = [b"--user-data-dir=".as_slice(), path.as_os_str().as_bytes()].concat();
            candidate.check_switches([switch.as_slice(), label].into_iter(), false)
        };
        for (path, label) in [
            (&*scratch, b"--profile-directory=Default".as_slice()),
            (
                Path::new("chrome"),
                b"--profile-directory=Default".as_slice(),
            ),
            (root.as_path(), b"--profile-directory=Profile 1".as_slice()),
        ] {
            assert_eq!(
                check(path, label).unwrap_err().code,
                "window_profile_unproved"
            );
        }
        assert!(check(&root.join("."), b"--profile-directory=Default").unwrap());
    }

    #[test]
    fn x86g_fresh_command() {
        let scratch = Scratch::new("fresh-command");
        let dri = scratch.join("dri");
        let chrome = scratch.join("chrome");
        assert_eq!(renderer_for(&dri, &chrome), Some(FreshRenderer::DisableGpu));
        private_dir(&dri).unwrap();
        assert_eq!(gpu_less(&dri), Some(true));
        assert_eq!(graphics_device_access(Ok(())), Some(true));
        assert_eq!(graphics_device_access(Err(Errno::ACCESS)), Some(false));
        assert_eq!(graphics_device_access(Err(Errno::PERM)), Some(false));
        assert_eq!(graphics_device_access(Err(Errno::IO)), None);
        private_write(dri.join("card0"), b"").unwrap();
        assert_eq!(renderer_for(&dri, &chrome), None);
        fs::remove_file(dri.join("card0")).unwrap();
        std::os::unix::fs::symlink("missing", dri.join("renderD128")).unwrap();
        assert_eq!(renderer_for(&dri, &chrome), None);
        fs::remove_file(dri.join("renderD128")).unwrap();
        for index in 0..=RENDERER_SCAN_LIMIT {
            private_write(dri.join(format!("unrelated-{index}")), b"").unwrap();
        }
        assert_eq!(renderer_for(&dri, &chrome), None);

        assert!(swiftshader_manifest(
            r#"{"file_format_version":"1.0.0","ICD":{"api_version":"1.0.5","library_path":"./libvk_swiftshader.so"}}"#,
            "libvk_swiftshader.so",
        ));
        for path in [
            "../libvk_swiftshader.so",
            "/libvk_swiftshader.so",
            "other.so",
        ] {
            assert!(!swiftshader_manifest(
                &json!({
                    "file_format_version": "1.0.0",
                    "ICD": {"api_version": "1.0.5", "library_path": path},
                })
                .to_string(),
                "libvk_swiftshader.so"
            ));
        }
        assert!(!swiftshader_manifest("{malformed", "libvk_swiftshader.so"));
        let default = scratch.join("Default");
        private_dir(&default).unwrap();
        private_write(default.join("Preferences"), b"{}").unwrap();
        let launcher = env::current_exe().unwrap();
        for fresh in [false, true] {
            let candidate = if fresh {
                Candidate::fresh(&launcher, &scratch, None)
            } else {
                Candidate::new(&launcher, &scratch, &default, None)
            }
            .unwrap();
            assert_eq!(
                candidate.command().unwrap_err().code,
                "launcher_unqualified"
            );
            for translate in [false, true] {
                let mut cmd = candidate.command_for(&launcher).unwrap();
                if translate {
                    cmd.arg("--disable-features=Translate");
                }
                let count = |cmd: &std::process::Command, switch: &str| {
                    cmd.get_args().filter(|arg| *arg == switch).count()
                };
                assert_eq!(
                    count(&cmd, "--disable-backgrounding-occluded-windows"),
                    usize::from(fresh)
                );
                let _pipe = crate::cdp::ProfilePort::pipe(&mut cmd).unwrap();
                for switch in [
                    "--disable-backgrounding-occluded-windows",
                    "--disable-renderer-backgrounding",
                    "--disable-background-timer-throttling",
                ] {
                    assert_eq!(count(&cmd, switch), usize::from(fresh), "{switch}");
                }
                assert_eq!(
                    cmd.get_args()
                        .filter_map(|arg| arg.to_str()?.strip_prefix("--disable-features="))
                        .last(),
                    match (fresh, translate) {
                        (true, true) => Some("Translate,CalculateNativeWinOcclusion"),
                        (true, false) => Some("CalculateNativeWinOcclusion"),
                        (false, true) => Some("Translate"),
                        (false, false) => None,
                    }
                );
            }
        }
    }

    #[test]
    fn clone_classifies_profile_entries() {
        let stores: Vec<_> = ["Cookies", "Login Data"]
            .iter()
            .map(|name| CString::new(*name).unwrap())
            .collect();
        assert!(journal(b"Cookies-wal", &stores));
        assert!(journal(b"Cookies-journal", &stores));
        assert!(journal(b"Login Data-journal", &stores));
        // A journal whose store is not a regular file beside it is an entry of its own.
        assert!(!journal(b"orphan-wal", &stores));
        assert!(!journal(b"Cache-wal", &stores));
        assert!(!journal(b"Cookies-shm-wal", &stores));
        assert!(!journal(b"Cookies", &stores));
        assert!(excluded(b"Cookies-shm", 3));
        assert!(excluded(b"SingletonLock", 3));
        assert!(excluded(b"DevToolsActivePort", 3));
        assert!(excluded(b"Cache", 0));
        assert!(!excluded(b"Cache", 1));
        for (label, valid) in [
            ("Default", true),
            ("Profile 7", true),
            ("Profile ", false),
            ("Profile 7a", false),
            ("Guest Profile", false),
        ] {
            assert_eq!(profile_label(label), valid, "{label:?}");
        }
    }

    #[test]
    fn persistent_store_admits_only_its_own_private_directories() {
        let scratch = Scratch::new("persistent-store");
        let store = scratch.join("standpoint/browser-profiles");
        let code = |result: Result<()>| result.unwrap_err().code;
        let long = "a".repeat(PERSISTENT_NAME_LIMIT + 1);
        for name in [
            "", ".", "..", ".hidden", "-flag", "a/b", "../a", "/a", "a\0b", "\u{e1}", &long,
        ] {
            let refused = code(delete_persistent_profile(&store, name));
            assert_eq!(refused, "persistent_profile_name", "{name:?}");
        }
        assert!(persistent_profiles(&store).unwrap().is_empty());
        assert_eq!(
            code(delete_persistent_profile(&store, "absent")),
            "persistent_profile_missing"
        );
        assert!(!scratch.join("standpoint").exists());

        for path in [
            scratch.join("google-chrome"),
            scratch.join("standpoint/profiles"),
            scratch.join("other/../standpoint/browser-profiles"),
            PathBuf::from("standpoint/browser-profiles"),
        ] {
            let refused = persistent_store(&path, true).unwrap_err().code;
            assert_eq!(refused, "persistent_profile_outside", "{path:?}");
        }
        drop(persistent_store(&store, true).unwrap().unwrap());
        assert!(private_mode(&store.metadata().unwrap(), 0o700));

        let daily = scratch.join("daily");
        private_dir(daily.join("Default")).unwrap();
        std::os::unix::fs::symlink(&daily, store.join("link")).unwrap();
        for (name, mode) in [
            ("group", 0o770),
            ("listable", 0o755),
            ("foreign-content", 0o700),
        ] {
            private_dir(store.join(name)).unwrap();
            private_write(store.join(name).join("Local State"), b"{}").unwrap();
            fs::set_permissions(store.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }
        let rows = persistent_profiles(&store).unwrap();
        assert_eq!(rows.len(), 4);
        for (name, state) in rows {
            assert_eq!(state, "unsafe", "{name}");
            assert_eq!(
                code(delete_persistent_profile(&store, &name)),
                "persistent_profile_unsafe",
                "{name}"
            );
            assert!(fs::symlink_metadata(store.join(name)).is_ok());
        }
        assert!(daily.join("Default").exists());
        // A directory of another account has the wrong owner whatever its mode.
        if rustix::process::getuid().as_raw() != 0 {
            let foreign = fs::metadata("/").unwrap();
            assert!(!private_mode(&foreign, foreign.mode() & 0o7777));
            assert!(!metadata_owner(foreign.uid(), foreign.mode()));
        }

        fs::set_permissions(&store, fs::Permissions::from_mode(0o750)).unwrap();
        let refused = persistent_profiles(&store).unwrap_err().code;
        assert_eq!(refused, "persistent_profile_unsafe");
    }

    #[test]
    fn persistent_lock_is_cleared_only_for_an_ended_browser() {
        let scratch = Scratch::new("persistent-lock");
        let store = scratch.join("standpoint/browser-profiles");
        let parent = persistent_store(&store, true).unwrap().unwrap();
        ensure_directory(&parent, c"name").unwrap();
        let (root, mut owner) = persistent_lease(&parent, c"name").unwrap().unwrap();
        assert_eq!(
            persistent_lease(&parent, c"name").err().unwrap().code,
            "persistent_profile_in_use"
        );
        let rows = persistent_profiles(&store).unwrap();
        assert_eq!(rows, [("name".into(), "in_use")]);

        let lock = store.join("name/SingletonLock");
        let hold = |holder: String| {
            let _ = fs::remove_file(&lock);
            std::os::unix::fs::symlink(holder, &lock).unwrap();
            identity(&lock).unwrap()
        };
        let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let host = host.trim_end();
        let live = std::process::id();
        let mut ended = std::process::Command::new("true").spawn().unwrap();
        ended.wait().unwrap();
        // This test's own image is not Chrome, as when another program was given the PID.
        for holder in [ended.id(), live] {
            hold(format!("{host}-{holder}"));
            owner.settle(&root).unwrap();
            assert!(fs::symlink_metadata(&lock).is_err());
        }
        for holder in [
            format!("other-{host}-{}", ended.id()),
            format!("{host}-"),
            "unnamed".into(),
        ] {
            hold(holder.clone());
            let refused = owner.settle(&root).unwrap_err().code;
            assert_eq!(refused, "persistent_profile_locked", "{holder}");
            assert_eq!(fs::read_link(&lock).unwrap(), Path::new(&holder));
        }

        // The record outranks the name: it proves an exit across a reboot or a new host name,
        // and it withholds one that this PID namespace cannot see.
        let (boot, pid_namespace) = process_scope().unwrap();
        let record = |boot: &str, pid_namespace, pid| {
            let (lock, lock_target, lock_ctime) = lock_identity(&root).unwrap().unwrap();
            Some(PersistentBrowser {
                boot: boot.into(),
                pid_namespace,
                lock,
                lock_target,
                lock_ctime,
                process: BrowserProcess {
                    pid,
                    start_time: x11::start(pid).unwrap(),
                    image: file_id(&fs::metadata(format!("/proc/{pid}/exe")).unwrap()),
                },
            })
        };
        hold(format!("other-{host}-{live}"));
        owner.browser = record("another boot", pid_namespace, live);
        owner.settle(&root).unwrap();
        assert!(fs::symlink_metadata(&lock).is_err());
        hold(format!("{host}-{}", ended.id()));
        owner.browser = record(&boot, (0, 0), live);
        assert_eq!(
            owner.settle(&root).unwrap_err().code,
            "persistent_profile_locked"
        );
        assert!(fs::symlink_metadata(&lock).is_ok());
        // Another lock on the recorded inode is not that browser's, so its own name decides.
        owner.browser.as_mut().unwrap().lock_target = format!("{host}-{live}");
        owner.settle(&root).unwrap();
        assert!(fs::symlink_metadata(&lock).is_err());

        // A recorded browser that is already ending is waited for, not signalled.
        let mut browser = std::process::Command::new("sleep")
            .arg("0.3")
            .spawn()
            .unwrap();
        hold(format!("{host}-{}", browser.id()));
        owner.browser = record(&boot, pid_namespace, browser.id());
        owner.settle(&root).unwrap();
        assert!(browser.wait().unwrap().success());
        assert!(fs::symlink_metadata(&lock).is_err());

        // ext4 gives the inode of a removed lock to the next one, so the record of a browser
        // that is gone can name the inode of a live Chrome's lock.
        let chrome = scratch.join("chrome");
        // `cp` holds the only writable handle, so no child of a parallel test keeps it busy.
        let mut copy = std::process::Command::new("cp");
        assert!(copy.arg("/bin/sh").arg(&chrome).status().unwrap().success());
        let start = || {
            // It ends with its input, also when this test panics.
            std::process::Command::new(&chrome)
                .args(["-c", "read _"])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut recorded = start();
        let pid = recorded.id();
        let inode = hold(format!("{host}-{pid}"));
        let witness = |inode| PersistentOwner::witness_browser(&root, NativeOwner { pid, inode });
        assert_eq!(
            witness((inode.0, inode.1 + 1)).unwrap_err().code,
            "window_profile_unproved"
        );
        witness(inode).unwrap();
        fs::remove_file(&lock).unwrap();
        recorded.kill().unwrap();
        recorded.wait().unwrap();

        let mut desktop = start();
        let reused = hold(format!("{host}-{}", desktop.id()));
        let current = lock_identity(&root).unwrap().unwrap();
        owner = PersistentOwner::read(&root).unwrap().unwrap();
        // Where the file system numbers each inode anew, the record supplies the reuse.
        owner.browser.as_mut().unwrap().lock = reused;
        owner.write(&root).unwrap();
        let refused = |result: Result<()>, case: &str| {
            let refused = result.unwrap_err().code;
            assert_eq!(refused, "persistent_profile_locked", "{case}");
            let kept = File::open(store.join("name")).unwrap();
            assert_eq!(lock_identity(&kept).unwrap().as_ref(), Some(&current));
        };
        refused(owner.settle(&root), "stale record");
        // Deletion reads the same record from the profile.
        private_write(store.join("name/Local State"), b"{}").unwrap();
        drop(root);
        refused(delete_persistent_profile(&store, "name"), "deletion");
        assert!(store.join("name/Local State").exists());
        let (root, _) = persistent_lease(&parent, c"name").unwrap().unwrap();
        // Any one difference makes it another lock, also for a record of another PID namespace.
        for pid_namespace in [pid_namespace, (0, 0)] {
            for part in ["inode", "target", "ctime"] {
                let browser = owner.browser.as_mut().unwrap();
                browser.pid_namespace = pid_namespace;
                (browser.lock, browser.lock_target, browser.lock_ctime) = current.clone();
                match part {
                    "inode" => browser.lock.1 += 1,
                    "target" => browser.lock_target.push('0'),
                    _ => browser.lock_ctime.1 ^= 1,
                }
                refused(owner.settle(&root), part);
            }
        }
        // The lock an earlier boot left is still the recorded browser's, whatever Chrome has
        // its PID now.
        let browser = owner.browser.as_mut().unwrap();
        browser.boot = "another boot".into();
        (browser.lock, browser.lock_target, browser.lock_ctime) = current.clone();
        owner.settle(&root).unwrap();
        assert!(fs::symlink_metadata(&lock).is_err());
        assert!(desktop.try_wait().unwrap().is_none());
        drop(desktop.stdin.take());
        desktop.wait().unwrap();

        owner.write(&root).unwrap();
        assert!(
            PersistentOwner::read(&root)
                .unwrap()
                .unwrap()
                .browser
                .is_some()
        );
        drop(root);
        delete_persistent_profile(&store, "name").unwrap();
        assert!(!store.join("name").exists());
    }

    #[test]
    fn exclusive_busy() {
        let dir = Scratch::new("exclusive");
        let open = || read_directory(&dir).unwrap();
        let held = exclusive(open(), "exchange_busy").unwrap();
        assert_eq!(
            exclusive(open(), "exchange_busy").unwrap_err().code,
            "exchange_busy"
        );
        assert_eq!(
            exclusive(open(), "profile_busy").unwrap_err().code,
            "profile_busy"
        );
        drop(held);
        drop(exclusive(open(), "exchange_busy").unwrap());
    }
}
