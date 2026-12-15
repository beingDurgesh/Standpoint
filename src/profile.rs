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
    os::fd::{AsFd, BorrowedFd},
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
    let m = fs::symlink_metadata(path)?;
    Ok((m.dev(), m.ino()))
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
    let m = match fd::statat(dir, "Preferences", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(m) => m,
        Err(Errno::NOENT) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    require(
        FileType::from_raw_mode(m.st_mode) == FileType::RegularFile
            && (!advisory || (metadata_owner(m.st_uid, m.st_mode) && m.st_nlink == 1)),
        "profile_path_unproved",
    )?;
    Ok(m.st_size > 0)
}

fn metadata_owner(uid: u32, mode: u32) -> bool {
    uid == rustix::process::getuid().as_raw() && mode & 0o022 == 0
}

fn directory_handle(path: &Path) -> Result<File> {
    open_directory(path, OFlags::PATH).map_err(|e| {
        let mut fault = startup_io(e);
        fault.rc = 2;
        fault.code = if e == Errno::NOENT {
            "profile_replaced"
        } else {
            "profile_path_unproved"
        }
        .into();
        fault
    })
}

fn directory_identity(path: &Path) -> Result<(u64, u64)> {
    let m = directory_handle(path)?.metadata().map_err(startup_io)?;
    Ok((m.dev(), m.ino()))
}

fn singleton_idle(root: &File) -> Result<()> {
    for name in SINGLETONS {
        require(
            matches!(
                fd::statat(root, name, AtFlags::SYMLINK_NOFOLLOW),
                Err(Errno::NOENT)
            ),
            "profile_busy",
        )?;
    }
    Ok(())
}

#[cfg(not(test))]
use fd::openat2;
#[cfg(test)]
use unit_tests::openat2;

fn open_directory(path: &Path, flags: OFlags) -> rustix::io::Result<File> {
    let open = |flags| {
        openat2(
            fd::CWD,
            path,
            flags | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
    };
    match open(flags) {
        Err(Errno::PERM) if flags.contains(OFlags::NOATIME) => open(flags - OFlags::NOATIME),
        result => result,
    }
    .map(File::from)
}

pub(crate) fn read_directory(path: &Path) -> Result<File> {
    open_directory(path, SOURCE_FLAGS).map_err(|error| {
        let mut fault = startup_io(error);
        fault.code = "profile_path_unproved".into();
        fault.rc = 2;
        fault
    })
}

fn read_lease(path: &Path) -> Result<File> {
    let root = open_directory(path, SOURCE_FLAGS).map_err(|error| {
        let mut fault = crate::environment::startup_io(error);
        fault.code = "profile_path_unproved".into();
        fault.rc = 2;
        fault
    })?;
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
    let open = |flags| openat2(parent, name, flags, Mode::empty(), DESCEND);
    match open(flags) {
        Err(Errno::PERM) if flags.contains(OFlags::NOATIME) => open(flags - OFlags::NOATIME),
        result => result,
    }
    .map(File::from)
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
        let meta = handle.metadata().map_err(startup_io)?;
        self.inodes.insert((meta.dev(), meta.ino()));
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
    let mut fault = crate::environment::startup_io(e);
    if matches!(e, Errno::LOOP | Errno::XDEV | Errno::NOTDIR) {
        fault.code = "profile_clone_entry".into();
        fault.rc = 2;
    }
    fault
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
// Owned browser opens have a separate IPC window. Leave time for display startup,
// CDP verification and rollback after the copy.
const OWNED_CLONE_BASE: Duration = Duration::from_secs(12);
const OWNED_CLONE_LIMIT: Duration = Duration::from_secs(100);
const CLONE_BYTES_PER_SECOND: u64 = 64 * 1024 * 1024;
// Reads of one store whose source kept changing under the copy.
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

/// Whether `bytes` names a journal of one of the `stores` listed beside it. Only a regular
/// file no clone leaves out is a store: a journal beside a directory or an excluded entry
/// is an entry of its own.
fn journal(bytes: &[u8], stores: &[CString]) -> bool {
    bytes
        .strip_suffix(b"-wal")
        .or_else(|| bytes.strip_suffix(b"-journal"))
        .is_some_and(|store| stores.iter().any(|name| name.as_bytes() == store))
}

/// One copy of a profile tree. The source stays in use by its own browser: entries are
/// read through held descriptors, a store that changed under the read is read again, an
/// entry that left the source is skipped and recorded, and nothing here else refuses.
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

    /// Record the entry `name` of the directory at `path` as one that left the source.
    fn left(&mut self, path: &str, name: &CStr) -> Result<()> {
        if credential_entry(path, name) {
            self.access.credential_skipped += 1;
        } else {
            self.skipped
                .push(format!("{path}{}", name.to_string_lossy()));
        }
        Ok(())
    }

    /// Write one source file into its created copy and report how it then stood, how it was
    /// written and whether it changed under the read.
    fn transfer(
        &mut self,
        source: &mut File,
        dest: &mut File,
        opaque: bool,
    ) -> Result<Option<(fs::Metadata, bool, bool)>> {
        use crate::environment::startup_io;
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
            Ok(()) => true,
            Err(
                Errno::OPNOTSUPP
                | Errno::NOTTY
                | Errno::XDEV
                | Errno::INVAL
                | Errno::NOSYS
                | Errno::PERM,
            ) if opaque => {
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
                        Err(
                            Errno::OPNOTSUPP
                            | Errno::NOTTY
                            | Errno::XDEV
                            | Errno::INVAL
                            | Errno::NOSYS
                            | Errno::PERM,
                        ) => {
                            return Ok(None);
                        }
                        Err(e) => return Err(startup_io(e)),
                    }
                }
                false
            }
            Err(
                Errno::OPNOTSUPP
                | Errno::NOTTY
                | Errno::XDEV
                | Errno::INVAL
                | Errno::NOSYS
                | Errno::PERM,
            ) => {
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
                        // A file truncated under the read is read again, not refused.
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
        // A store truncated under the read is not at rest, whatever it then stands as: it may
        // have been written back to the same size within one tick of its stamps.
        let changed = truncated || stamp(&before) != stamp(&after);
        Ok(Some((after, reflink, changed)))
    }

    /// Copy a store and the journal siblings listed with it as one snapshot. `path` is the
    /// store's directory below the root of the clone, for the names it records.
    fn store(&mut self, from: &File, to: &File, names: &[CString], path: &str) -> Result<()> {
        let parent = from.metadata().map_err(startup_io)?;
        let parent = (parent.dev(), parent.ino());
        let mut members = Vec::new();
        for name in names {
            self.check_time()?;
            let Some(source) = self.access.open(from, name, OFlags::empty())? else {
                self.left(path, name)?;
                continue;
            };
            // Opened without blocking: a journal may be anything, and only a regular file is a store.
            require(
                source.metadata().map_err(startup_io)?.is_file(),
                "profile_clone_entry",
            )?;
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
            // A member unlinked under its read left the source, or its browser replaced it
            // under an atomic rename. The name is opened again before its copy is dropped.
            let mut present = 0;
            for i in 0..members.len() {
                let gone = match &members[i].after {
                    None => true,
                    Some((after, _)) if after.nlink() == 0 => {
                        match self.access.open(from, &members[i].name, OFlags::empty())? {
                            Some(source) => {
                                require(
                                    source.metadata().map_err(startup_io)?.is_file(),
                                    "profile_clone_entry",
                                )?;
                                // The replacement is read again from its start on the next round.
                                members[i].source = source;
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
            // The snapshot rests when every member stood still from before its own read to
            // the end of the round. A member changed under its read may be torn, so it is
            // read again whatever it stands as afterwards.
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
            // The clone is accounted as it stands, which is less than the source when a read
            // of it was cut short.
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
            // One snapshot that never rested is unproved for each of its members.
            if !resting && !member.opaque {
                self.unstable
                    .push(format!("{path}{}", member.name.to_string_lossy()));
            }
        }
        Ok(())
    }

    /// Copy the tree at `from` into `to`; `path` is `from` below the root of the clone.
    fn directory(&mut self, from: &File, to: &File, depth: usize, path: &str) -> Result<()> {
        self.check_time()?;
        require(depth < 128, "profile_clone_depth")?;
        // One listing orders the walk; an entry that appears afterwards belongs to a later copy.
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
        // A journal is copied with its store: a regular file beside it that no clone leaves out.
        let mut stores = Vec::new();
        for name in &names {
            self.check_time()?;
            if excluded(name.as_bytes(), depth) {
                continue;
            }
            match fd::statat(from, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(m) if FileType::from_raw_mode(m.st_mode) == FileType::RegularFile => {
                    stores.push(name.clone())
                }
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
            let m = match fd::statat(from, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(m) => m,
                Err(Errno::NOENT) => {
                    self.left(path, name)?;
                    continue;
                }
                Err(e) => return Err(startup_io(e)),
            };
            if FileType::from_raw_mode(m.st_mode) == FileType::Directory {
                let Some(source) = self.access.open(from, name, OFlags::DIRECTORY)? else {
                    self.left(path, name)?;
                    continue;
                };
                let nested = format!("{path}{}/", name.to_string_lossy());
                self.directory(&source, &create_directory(to, name)?, depth + 1, &nested)?;
            } else {
                require(
                    FileType::from_raw_mode(m.st_mode) == FileType::RegularFile,
                    "profile_clone_entry",
                )?;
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

/// Hold the nonblocking exclusive flock of an opened directory inode; `busy` names the refusal.
pub(crate) fn exclusive(dir: File, busy: &str) -> Result<File> {
    fd::flock(&dir, fd::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Fault::refuse(busy))?;
    Ok(dir)
}

pub(crate) fn create_directory(parent: &File, name: &CStr) -> Result<File> {
    fd::mkdirat(parent, name, Mode::RWXU).map_err(startup_io)?;
    Ok(File::from(
        fd::openat2(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            DESCEND,
        )
        .map_err(startup_io)?,
    ))
}

fn unlink_owned(dir: BorrowedFd<'_>, name: &CStr, inode: (u64, u64), flags: AtFlags) -> Result<()> {
    let m = fd::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    require((m.st_dev, m.st_ino) == inode, "staging_replaced")?;
    Ok(fd::unlinkat(dir, name, flags)?)
}

pub(crate) fn drain_directory(dir: &File) -> Result<()> {
    // The existing close and rollback paths drain the pinned clone directory. Keep its ownership
    // marker until the credential files are gone, so an interrupted drain can be retried.
    let staging =
        clone_directory_path(dir).filter(|path| path.file_name().and_then(clone_run_id).is_some());
    let tracked = staging.as_deref().is_some_and(|path| {
        path.file_name()
            .and_then(clone_run_id)
            .is_some_and(|run| CloneOwner::read(dir, run).is_ok())
    });
    drain_entries(dir, tracked)?;
    if tracked {
        fd::unlinkat(dir, CLONE_OWNER, AtFlags::empty())?;
    }
    if let Some(work) = staging.as_deref().and_then(Path::parent) {
        sweep_orphan_clones(work);
    }
    Ok(())
}

fn drain_entries(dir: &File, keep_owner: bool) -> Result<()> {
    let mut walk = vec![(Dir::read_from(dir)?, None)];
    while let Some((parent, entry_in_parent)) = walk.last_mut() {
        if let Some(entry) = parent.find(is_entry).transpose()? {
            let name = entry.file_name();
            if keep_owner && entry_in_parent.is_none() && name == CLONE_OWNER {
                continue;
            }
            let parent = parent.fd()?;
            let m = fd::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let inode = (m.st_dev, m.st_ino);
            if FileType::from_raw_mode(m.st_mode) == FileType::Directory {
                let child = fd::openat2(
                    parent,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    DESCEND,
                )?;
                let actual = fd::fstat(&child)?;
                require((actual.st_dev, actual.st_ino) == inode, "staging_replaced")?;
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
        // Production copies target a native Owned staging directory. Copy-only fixtures can
        // use their own private destinations and leave no marker for the resident to sweep.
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
        let owner = Self {
            pid,
            start_time: x11::start(pid)?,
            run_id: run_id.to_owned(),
            boot,
            pid_namespace,
            work: file_id(&work),
            directory: file_id(meta),
            browser: None,
        };
        owner.write(dir)
    }

    fn write(&self, dir: &File) -> Result<()> {
        self.write_marker(dir, CLONE_OWNER)
    }

    fn write_marker(&self, dir: &File, name: &CStr) -> Result<()> {
        let marker = File::from(
            fd::openat(
                dir,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(startup_io)?,
        );
        serde_json::to_writer(&marker, self).map_err(startup_io)?;
        marker.sync_all().map_err(startup_io)?;
        dir.sync_all().map_err(startup_io)?;
        Ok(())
    }

    fn read(dir: &File, run: &str) -> Result<Self> {
        let entry = fd::statat(dir, CLONE_OWNER, AtFlags::SYMLINK_NOFOLLOW)?;
        require(
            FileType::from_raw_mode(entry.st_mode) == FileType::RegularFile,
            "clone_owner_unproved",
        )?;
        let marker = open_source(dir, CLONE_OWNER, OFlags::empty())?;
        let meta = marker.metadata()?;
        let directory = dir.metadata()?;
        require(
            private_mode(&directory, 0o700)
                && meta.is_file()
                && file_id(&meta) == (entry.st_dev, entry.st_ino)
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
        let path = clone_directory_path(root).ok_or_else(|| Fault::refuse("staging_replaced"))?;
        let stage = if path.file_name() == Some(OsStr::new("chrome")) {
            path.parent()
                .ok_or_else(|| Fault::refuse("staging_replaced"))?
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
        dir.sync_all()?;
        Ok(())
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
                if matches!(x11::start(self.pid), Ok(birth) if birth != self.start_time) {
                    return true;
                }
                process_exited(&handle, IMMEDIATE)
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
        // The resident witnessed this member of its browser launch group before publishing
        // the session. A pinned process handle cannot signal a later user of the same PID.
        match pidfd_send_signal(&handle, Signal::KILL) {
            Err(Errno::SRCH) => return Ok(()),
            result => result?,
        }
        require(
            process_exited(
                &handle,
                Timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                },
            ),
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
        // Check the owner before locking, so an active clone can acquire its own lease. Only
        // one sweeper may remove the dead owner's directory and publish its receipt.
        if fd::flock(&dir, fd::FlockOperation::NonBlockingLockExclusive).is_err() {
            continue;
        }
        if !CloneOwner::read(&dir, run).is_ok_and(|confirmed| confirmed == owner) {
            continue;
        }
        let remove = || {
            let current = fd::statat(work, name, AtFlags::SYMLINK_NOFOLLOW)?;
            require(
                (current.st_dev, current.st_ino) == owner.directory,
                "staging_replaced",
            )?;
            drain_entries(&dir, true)?;
            fd::unlinkat(&dir, CLONE_OWNER, AtFlags::empty())?;
            if let Err(error) =
                unlink_owned(work.as_fd(), name, owner.directory, AtFlags::REMOVEDIR)
            {
                // Preserve ownership for retry if another member appeared during the drain.
                let _ = owner.write(&dir);
                return Err(error);
            }
            require(
                matches!(
                    fd::statat(work, name, AtFlags::SYMLINK_NOFOLLOW),
                    Err(Errno::NOENT)
                ),
                "staging_replaced",
            )
        };
        // A recorded browser can outlive its resident and recreate the clone. Stop it by
        // its witnessed process identity before removing the directory it was writing.
        let outcome = owner.stop_browser(&scope.0).and_then(|()| {
            let mut outcome = remove();
            for _ in 0..4 {
                if outcome.is_ok()
                    || !CloneOwner::read(&dir, run).is_ok_and(|confirmed| confirmed == owner)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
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

/// Sweep this private resident work directory and the other hosts in its dynamic runs directory.
pub(crate) fn sweep_orphan_clones(work: &Path) {
    let (Ok(scope), Ok(dir)) = (process_scope(), read_directory(work)) else {
        return;
    };
    let _ = sweep_work(&dir, &scope);
    // A task-free controller creates a new run/host for each allocation. The work directory
    // name and the run id constrain discovery to that layout, even with custom --runs roots.
    let Some(run) = work
        .parent()
        .filter(|_| work.file_name() == Some(OsStr::new("host")))
    else {
        return;
    };
    let Some(name) = run
        .file_name()
        .and_then(|n| CString::new(n.as_bytes()).ok())
    else {
        return;
    };
    if !managed_run(&name) {
        return;
    }
    let Some(runs) = run.parent().and_then(|path| read_directory(path).ok()) else {
        return;
    };
    if !runs.metadata().is_ok_and(|meta| private_mode(&meta, 0o700)) {
        return;
    }
    let Ok(siblings) = entries(&runs) else {
        return;
    };
    for sibling in siblings.flatten() {
        let candidate = sibling.file_name();
        if candidate != name.as_c_str()
            && managed_run(candidate)
            && let Some(sibling_run) = private_child(&runs, candidate)
            && let Some(host) = private_child(&sibling_run, c"host")
        {
            let _ = sweep_work(&host, &scope);
        }
    }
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
    let ownership_detail = result.as_ref().err().and_then(|error| {
        error
            .detail
            .starts_with("wrong_owner_or_mode: ")
            .then(|| error.detail.clone())
    });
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
    let roots = [
        Path::new(CHROME_ROOT),
        Path::new("/usr/bin"),
        Path::new("/bin"),
        Path::new("/etc/alternatives"),
    ];
    if CHROME.contains(&executable) {
        // Chrome may be visible through the package mount even when its alternatives
        // are absent. An existing alias must still name that same package launcher.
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
            // Inventory reads this field as a refusal identifier. The native
            // dependency report carries the metadata for the packaged image.
            if fault.detail.starts_with("wrong_owner_or_mode: ") {
                fault.detail = "wrong_owner_or_mode".into();
            }
            fault
        })
}

/// Whether `label` names a Chrome profile directory.
fn profile_label(label: &str) -> bool {
    label == "Default"
        || label
            .strip_prefix("Profile ")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Identify `Default` at an explicit root without searching the user's browser directories.
pub fn browser_seed_identity(root: &Path) -> Result<String> {
    let candidate = Candidate::browser_seed(root)?;
    Ok(format!(
        "{}:{}",
        candidate.id,
        root.to_str()
            .ok_or_else(|| Fault::refuse("profile_path_unproved"))?
    ))
}

fn verify_image(pid: u32, package: Option<(u64, u64)>) -> Result<()> {
    let image = fs::metadata(format!("/proc/{pid}/exe"))
        .map_err(|_| Fault::refuse("window_profile_unproved"))?;
    require(
        package == Some((image.dev(), image.ino())),
        "window_profile_unproved",
    )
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
            match fd::statat(root, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(m) => {
                    require(
                        FileType::from_raw_mode(m.st_mode) == FileType::Symlink
                            && m.st_uid == rustix::process::getuid().as_raw(),
                        "profile_busy",
                    )?;
                    *marker = Some((m.st_dev, m.st_ino));
                }
                Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Self(markers))
    }

    pub(crate) fn witnessed(root: &File, owner: NativeOwner) -> Result<Self> {
        let markers = Self::read(root)?;
        require(markers.0[0] == Some(owner.inode), "window_profile_unproved")?;
        CloneOwner::witness_browser(root, owner.pid)?;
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
                let m = fd::statat(root, name, AtFlags::SYMLINK_NOFOLLOW)?;
                require((m.st_dev, m.st_ino) == inode, "profile_busy")?;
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
    package: Option<ChromePackage>,
    sealed: Option<WindowSeal>,
}
impl Candidate {
    fn browser_seed(root: &Path) -> Result<Self> {
        require(root.is_absolute(), "profile_path_unproved")?;
        let launcher = Path::new(LAUNCHER);
        let package = ChromePackage::resolve(launcher)?;
        let dir = root.join("Default");
        local_dir(root, root)?;
        local_dir(root, &dir)?;
        Self::new(launcher, root, &dir, Some(package))
    }

    /// The source of an owned private clone named by the seed handle `<id>:<root>`.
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

    /// Resolve the source of an owned private clone at an explicit root. The browser that
    /// owns the profile may be running: nothing here reads a lock or requires it idle.
    /// `label` names the profile directory; without it `id` selects the profile among the
    /// root's own, as the identity of a candidate or of its inventory row.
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
        // Opened for reading: the root's profiles are listed and read through this handle.
        let handle = match open_directory(root, OFlags::RDONLY | OFlags::NOATIME) {
            Ok(handle) => handle,
            Err(Errno::NOENT) => return Err(Fault::refuse("profile_unavailable")),
            Err(_) => return Err(Fault::refuse("profile_path_unproved")),
        };
        // The root is the directory that was named, neither an alias of it nor one that
        // another account could plant a profile in.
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
        let child = match source_entry(&handle, &name, OFlags::DIRECTORY) {
            Ok(child) => child,
            Err(_) => return Err(Fault::refuse("profile_unavailable")),
        };
        let c = child.metadata()?;
        require(metadata_owner(c.uid(), c.mode()), "profile_path_unproved")?;
        require(initialized(&child, false)?, "profile_uninitialized")?;
        // The candidate is the root and profile directory whose ownership and contents were
        // just read, not whichever directory stands at their paths by the time it is built.
        let candidate = Self::new(launcher, root, &dir, Some(package))?;
        let pinned = Self::profile_id(
            [launcher, root, &dir],
            [(r.dev(), r.ino()), (c.dev(), c.ino())],
        )?;
        require(candidate.id == pinned, "profile_replaced")?;
        if let Some(id) = id {
            require(candidate.identified(id), "profile_replaced")?;
        }
        Ok(candidate)
    }

    /// The label of the root's profile whose candidate, or whose inventory row, has `id`.
    fn owned_label(root: &Path, handle: &File, launcher: &Path, id: &str) -> Result<String> {
        let r = handle.metadata()?;
        for (i, entry) in entries(handle)?.enumerate() {
            require(i < ENTRY_LIMIT, "metadata_limit")?;
            let entry = entry?;
            let Ok(label) = entry.file_name().to_str() else {
                continue;
            };
            if !profile_label(label) {
                continue;
            }
            // Only a directory beside the others can be a profile: a file, a symlink or an
            // entry that left under the listing is passed over, not refused.
            let Ok(child) = source_entry(handle, entry.file_name(), OFlags::DIRECTORY) else {
                continue;
            };
            let c = child.metadata()?;
            let candidate = Self::profile_id(
                [launcher, root, &root.join(label)],
                [(r.dev(), r.ino()), (c.dev(), c.ino())],
            )?;
            if Self::named(&candidate, id) {
                return Ok(label.to_owned());
            }
        }
        Err(Fault::refuse("profile_unavailable"))
    }

    /// Whether `id` is the identity of the candidate `candidate` or of its inventory row.
    fn named(candidate: &str, id: &str) -> bool {
        candidate == id || Self::inventory_id(candidate) == id
    }

    fn inventory_id(candidate: &str) -> String {
        digest(format!("browser-profile-metadata:{candidate}").as_bytes())
    }

    /// Whether `id` is this candidate's identity or that of its inventory row.
    fn identified(&self, id: &str) -> bool {
        Self::named(&self.id, id)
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

    fn new(binary: &Path, root: &Path, dir: &Path, package: Option<ChromePackage>) -> Result<Self> {
        Ok(Self {
            id: Self::profile_id(
                [binary, root, dir],
                [directory_identity(root)?, directory_identity(dir)?],
            )?,
            executable: binary.into(),
            root: root.into(),
            dir: dir.into(),
            window_name: None,
            package,
            sealed: None,
        })
    }

    pub fn recheck(&self) -> Result<()> {
        require(self.executable.exists(), "profile_replaced")?;
        let id = Self::profile_id(
            [&self.executable, &self.root, &self.dir],
            [
                directory_identity(&self.root)?,
                directory_identity(&self.dir)?,
            ],
        )?;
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

    /// The private copy of this profile at `dest`, with its receipt.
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
        self.copy_profile(dest, target, until, true)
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
        } else {
            copy.deadline = copy.deadline.min(until);
        }
        copy.check_time()?;
        self.clone_allowed(dest)?;
        let meta = target.metadata().map_err(startup_io)?;
        require(
            dest.canonicalize().map_err(startup_io)? == dest
                && directory_identity(dest)? == (meta.dev(), meta.ino()),
            "staging_replaced",
        )?;
        CloneOwner::record(dest, target, &meta)?;
        let mut copy = CopySource::open(self, began, copy)?;
        copy.local_state(target)?;
        let directory = copy.profile(target)?;
        if owned {
            copy.copy.check_time()?;
            normalize_owned_exit(&directory)?;
        }
        copy.finish(dest, owned)
    }

    fn root_handle(&self) -> Result<File> {
        Ok(File::options()
            .read(true)
            .custom_flags((OFlags::DIRECTORY | OFlags::NOFOLLOW).bits() as i32)
            .open(&self.root)?)
    }

    pub fn lease(&self) -> Result<File> {
        self.recheck()?;
        let root = &self.root;
        // flock the already existing directory inode, shared by every resident,
        // without creating, removing or taking over a browser-owned lock file.
        let lease = exclusive(self.root_handle()?, "profile_busy")?;
        let m = lease.metadata()?;
        require((m.dev(), m.ino()) == identity(root)?, "profile_replaced")?;
        self.idle()?;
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
                        m.is_dir() && (m.dev(), m.ino()) == identity(&self.root)?,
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

    // A startup directory cannot identify the current default context after a
    // profile switch. Require a sole normal directory when first pinning it.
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
        // Chrome may replace the whole argv with one process-title string.
        // Never reconstruct arguments by splitting that string on whitespace.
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
        // The packaged shell launcher uses its own path to locate its sibling Chrome image.
        let mut cmd = std::process::Command::new(&package.launcher.path);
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
        let check = || Fault::refuse("window_profile_unproved");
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
            .ok_or_else(check)?;
        let inode = (m.dev(), m.ino());
        require(identity(&lock)? == inode, "window_profile_unproved")?;
        Ok(Some(NativeOwner { pid, inode }))
    }

    pub(crate) fn portable(&self) -> Result<()> {
        let default = Catalogue::current()?.config.join("google-chrome");
        require(self.root != default, "chrome_debugging_policy")?;
        match fs::metadata(default) {
            Ok(m) => require(
                (m.dev(), m.ino()) != identity(&self.root)?,
                "chrome_debugging_policy",
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn endpoint(&self) -> Result<(u16, String, (u64, u64))> {
        use rustix::fs::{Mode, openat};
        self.recheck()?;
        let root = self.root_handle()?;
        let fd = openat(
            &root,
            "DevToolsActivePort",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| {
            Fault::refuse(if e == rustix::io::Errno::NOENT {
                "missing_endpoint"
            } else {
                "invalid_endpoint"
            })
        })?;
        let f = File::from(fd);
        let m = f.metadata()?;
        let inode = (m.dev(), m.ino());
        require(
            m.is_file() && m.uid() == rustix::process::getuid().as_raw() && m.len() <= 256,
            "invalid_endpoint",
        )?;
        let data = bounded(f, 256)?;
        let mut lines = data.lines();
        let port = lines
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| Fault::refuse("invalid_endpoint"))?;
        let id = lines
            .next()
            .and_then(|v| v.strip_prefix("/devtools/browser/"))
            .ok_or_else(|| Fault::refuse("invalid_endpoint"))?;
        let rm = root.metadata()?;
        self.recheck()?;
        require(
            lines.next().is_none()
                && identity(&self.root)? == (rm.dev(), rm.ino())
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

/// A profile leased for one copy of it and pinned by path until the copy ends.
struct CopySource<'a> {
    candidate: &'a Candidate,
    root: File,
    profile: File,
    label: CString,
    copy: CopyProfile,
    began: Instant,
}

impl<'a> CopySource<'a> {
    /// Share the root lease and pin the root and profile directory by path.
    fn open(candidate: &'a Candidate, began: Instant, mut copy: CopyProfile) -> Result<Self> {
        copy.check_time()?;
        candidate.recheck()?;
        // The lease shares reads while excluding a resident's in-place writer. The browser
        // that owns the profile holds no lease, so it may keep running on the source.
        copy.access.admit(SOURCE_FLAGS | OFlags::DIRECTORY)?;
        let root = read_lease(&candidate.root)?;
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
                [(r.dev(), r.ino()), (s.dev(), s.ino())],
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
        match fd::statat(&self.root, c"Local State", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(m) => {
                require(
                    FileType::from_raw_mode(m.st_mode) == FileType::RegularFile,
                    "profile_clone_entry",
                )?;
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
            // `source_profile_id` identifies seed handles. This is the ID from launch_list.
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
    // This directory and its Preferences file belong to the clone staging tree.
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
    // Chrome owns recovery of malformed preferences. The launch switch also suppresses
    // the restore bubble if there is no usable exit record here.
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
        let until = Instant::now() + crate::environment::startup_span(7.5);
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
            require(Instant::now() < until, "profile_discovery_timeout")?;
            return Ok((binaries, vec![]));
        }
        // package() admits one canonical launcher. Inspect it once per discovery.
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
        require(Instant::now() < until, "profile_discovery_timeout")?;
        let expected = if advisory {
            match open_directory(root, OFlags::PATH) {
                Ok(handle) => {
                    let m = handle.metadata()?;
                    require(metadata_owner(m.uid(), m.mode()), "profile_path_unproved")?;
                    Some((m.dev(), m.ino()))
                }
                Err(Errno::NOENT) => return Err(Fault::refuse("profile_unavailable")),
                Err(_) => return Err(Fault::refuse("profile_path_unproved")),
            }
        } else {
            if optional_meta(root)?.is_none() {
                return Ok((binaries, items));
            }
            local_dir(root, root)?;
            None
        };
        let handle = read_directory(root)?;
        let root_meta = handle.metadata()?;
        let root_inode = (root_meta.dev(), root_meta.ino());
        if let Some(expected) = expected {
            require(expected == root_inode, "profile_replaced")?;
            require(
                metadata_owner(root_meta.uid(), root_meta.mode()),
                "profile_path_unproved",
            )?;
        }
        for (i, e) in entries(&handle)?.enumerate() {
            require(Instant::now() < until, "profile_discovery_timeout")?;
            require(i < 4096, "metadata_limit")?;
            let e = e?;
            let name = OsStr::from_bytes(e.file_name().to_bytes());
            let n = name.to_str().unwrap_or("");
            if n == "Default"
                || n.strip_prefix("Profile ")
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            {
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
                            && (child_meta.dev(), child_meta.ino()) == directory_identity(&dir)?,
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
                                        [root_inode, (child_meta.dev(), child_meta.ino())],
                                    )?,
                                "profile_replaced",
                            )?;
                        }
                        items.push(candidate);
                    }
                }
                if advisory {
                    require(
                        (child_meta.dev(), child_meta.ino()) == directory_identity(&dir)?,
                        "profile_replaced",
                    )?;
                }
            }
        }
        if advisory {
            require(root_inode == directory_identity(root)?, "profile_replaced")?;
        }
        items.sort_by(|a, b| a.dir.cmp(&b.dir).then(a.id.cmp(&b.id)));
        require(Instant::now() < until, "profile_discovery_timeout")?;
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
        .filter_map(|candidate| {
            let label = candidate.dir.file_name()?.to_str()?.to_owned();
            let id = Candidate::inventory_id(&candidate.id);
            Some((id, label))
        })
        .collect())
}

pub(crate) fn discover(app: Option<&str>, root: Option<&Path>) -> Result<Value> {
    let name = app.unwrap_or("chrome");
    let names = application(name)?;
    let dependencies = crate::environment::effective_dependencies();
    if name == "gedit" {
        let editor = &dependencies["editor"];
        let available = editor["status"] == "resolved";
        let binaries = if available {
            vec![&editor["image"]["path"]]
        } else {
            vec![]
        };
        let status = if available {
            "editor"
        } else {
            "binary_unavailable"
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
/// The packaged Google Chrome on a fresh owned root, prepared for its startup window name.
pub(crate) fn fixture(root: &Path) -> Result<Candidate> {
    let launcher = Path::new(LAUNCHER);
    let package = ChromePackage::resolve(launcher)?;
    let mut p = Candidate::new(launcher, root, &root.join("Default"), Some(package))?;
    p.prepare()?;
    // A fresh profile can acquire credentials once its browser runs. Track the same private
    // staging directory as a clone, with the owner record outside the browser's user-data root.
    let stage = root
        .parent()
        .ok_or_else(|| Fault::refuse("staging_replaced"))?;
    let staging = read_directory(stage)?;
    CloneOwner::record(stage, &staging, &staging.metadata()?)?;
    Ok(p)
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
        cell::{Cell, RefCell},
        ops::Deref,
        os::unix::fs::DirBuilderExt,
        rc::Rc,
        sync::{
            Mutex, MutexGuard, PoisonError,
            atomic::{AtomicBool, Ordering},
        },
    };

    /// The tests that read or change a store beside a copy run one at a time, and not beside a
    /// profile being copied: a writer waiting for a processor is a browser that stands still,
    /// which is no fault of the copy.
    static CHANGING: Mutex<()> = Mutex::new(());

    struct OpenFault {
        errno: Errno,
        attempts: Vec<(OFlags, ResolveFlags)>,
    }

    thread_local! {
        static OPEN_FAULT: RefCell<Option<OpenFault>> = const { RefCell::new(None) };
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

    fn with_open_fault<T>(
        errno: Errno,
        open: impl FnOnce() -> T,
    ) -> (T, Vec<(OFlags, ResolveFlags)>) {
        assert!(
            OPEN_FAULT
                .replace(Some(OpenFault {
                    errno,
                    attempts: Vec::new(),
                }))
                .is_none()
        );
        let result = open();
        (result, OPEN_FAULT.take().unwrap().attempts)
    }

    fn changing() -> MutexGuard<'static, ()> {
        CHANGING.lock().unwrap_or_else(PoisonError::into_inner)
    }

    const STORE_CHANGE_TIMEOUT: Duration =
        Duration::from_secs(if cfg!(debug_assertions) { 12 } else { 5 });

    struct StoreChange {
        stop: AtomicBool,
        deadline: Instant,
    }

    #[derive(Clone, Copy)]
    enum StoreChangeError {
        Stopped,
        TimedOut,
    }

    impl StoreChangeError {
        fn message(self) -> &'static str {
            match self {
                Self::Stopped => "copy exited before the fixture observed the required state",
                Self::TimedOut => "timed out waiting for the required clone state",
            }
        }
    }

    impl StoreChange {
        fn new() -> Self {
            Self {
                stop: AtomicBool::new(false),
                deadline: Instant::now() + STORE_CHANGE_TIMEOUT,
            }
        }

        fn pending(&self) -> std::result::Result<(), StoreChangeError> {
            if Instant::now() >= self.deadline {
                return Err(StoreChangeError::TimedOut);
            }
            if self.stop.load(Ordering::Acquire) {
                return Err(StoreChangeError::Stopped);
            }
            Ok(())
        }

        fn wait_for(
            &self,
            interval: Duration,
            mut ready: impl FnMut() -> bool,
        ) -> std::result::Result<(), &'static str> {
            loop {
                self.pending().map_err(StoreChangeError::message)?;
                if ready() {
                    return Ok(());
                }
                thread::sleep(interval);
            }
        }
    }

    struct StopStoreChange<'a>(&'a StoreChange);

    impl Drop for StopStoreChange<'_> {
        fn drop(&mut self) {
            self.0.stop.store(true, Ordering::Release);
        }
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

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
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

    fn private_dir(path: impl AsRef<Path>) -> io::Result<()> {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)
    }

    fn private_write(path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> io::Result<()> {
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
    fn private_scratch_is_removed_during_unwind() {
        let mut path = PathBuf::new();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let root = Scratch::new("unwind");
            path = root.to_path_buf();
            private_write(root.join("Cookies"), b"synthetic fixture").unwrap();
            assert!(private_mode(&root.metadata().unwrap(), 0o700));
            assert!(private_mode(
                &root.join("Cookies").metadata().unwrap(),
                0o600
            ));
            panic!("fixture unwind contrast");
        }));
        assert_eq!(
            failed.unwrap_err().downcast_ref::<&str>(),
            Some(&"fixture unwind contrast")
        );
        assert!(!path.as_os_str().is_empty() && !path.exists());
    }

    #[test]
    fn clone_close_sweeps_stale_birth_and_keeps_live_and_replaced_directories() {
        let work = Scratch::new("sweep");
        let stage = |label| {
            let path = work.join(format!("e-{label:016x}"));
            private_dir(&path).unwrap();
            let dir = read_directory(&path).unwrap();
            CloneOwner::record(&path, &dir, &dir.metadata().unwrap()).unwrap();
            private_write(path.join("Cookies"), b"synthetic fixture").unwrap();
            (path, dir)
        };
        let (closing, directory) = stage(1);
        let (live, _) = stage(2);
        let (orphan, orphan_dir) = stage(3);
        let mut stale = CloneOwner::read(&orphan_dir, "0000000000000003").unwrap();
        stale.start_time += 1;
        fd::unlinkat(&orphan_dir, CLONE_OWNER, AtFlags::empty()).unwrap();
        stale.write(&orphan_dir).unwrap();

        let (foreign, foreign_dir) = stage(4);
        stale.run_id = "0000000000000004".to_owned();
        fd::unlinkat(&foreign_dir, CLONE_OWNER, AtFlags::empty()).unwrap();
        stale.write(&foreign_dir).unwrap();
        std::os::unix::fs::symlink(&foreign, orphan.join("outside")).unwrap();

        drain_directory(&directory).unwrap();
        assert!(fs::read_dir(closing).unwrap().next().is_none());
        assert!(!orphan.exists());
        assert!(live.join("Cookies").is_file());
        assert!(foreign.join("Cookies").is_file());
    }

    /// A profile tree standing in for one its browser may be using.
    fn profile_in_use(name: &str) -> (Scratch, PathBuf, Candidate) {
        let scratch = Scratch::new(name);
        let root = scratch.join("root");
        let profile = root.join("Default");
        for dir in [
            root.clone(),
            profile.clone(),
            profile.join("nested/deeper"),
            profile.join("Cache"),
        ] {
            private_dir(&dir).unwrap();
        }
        for (path, data) in [
            (root.join("Local State"), &b"state"[..]),
            (profile.join("Preferences"), &b"{}"[..]),
            (profile.join("Cookies"), &b"cookies"[..]),
            (profile.join("Cookies-wal"), &b"wal"[..]),
            (profile.join("Cookies-shm"), &b"index"[..]),
            (profile.join("Login Data"), &b"logins"[..]),
            (profile.join("Login Data-journal"), &b"journal"[..]),
            (profile.join("nested/deeper/blob"), &b"blob"[..]),
            (profile.join("Cache/entry"), &b"cache"[..]),
        ] {
            private_write(path, data).unwrap();
        }
        std::os::unix::fs::symlink("browser-in-use", root.join("SingletonLock")).unwrap();
        let candidate =
            Candidate::new(&env::current_exe().unwrap(), &root, &profile, None).unwrap();
        (scratch, root, candidate)
    }

    #[test]
    fn clone_destination_collision_preserves_redacted_os_cause() {
        let (scratch, root, candidate) = profile_in_use("collision");
        let dest = scratch.join("clone");
        private_dir(&dest).unwrap();
        let directory = read_directory(&dest).unwrap();
        let local_state = dest.join("Local State");
        private_write(&local_state, b"existing destination").unwrap();

        let deadline = Instant::now() + OWNED_CLONE_LIMIT;
        let fault = match candidate.copy_owned_to(&dest, &directory, deadline) {
            Ok(_) => panic!("a clone replaced an existing destination"),
            Err(error) => crate::environment::browser_open_stage(error, "profile_clone", None),
        };
        assert_eq!(fault.code, "runtime");
        assert_eq!(
            serde_json::from_str::<Value>(&fault.detail).unwrap(),
            json!({
                "stage": "profile_clone",
                "reason": "runtime",
                "exit_status": null,
                "cause": {"kind": "already_exists", "errno": Errno::EXIST.raw_os_error()}
            })
        );
        assert_eq!(fs::read(&local_state).unwrap(), b"existing destination");
        assert_eq!(fs::read(root.join("Local State")).unwrap(), b"state");
        fs::remove_file(&local_state).unwrap();
        candidate
            .copy_owned_to(&dest, &directory, deadline)
            .unwrap();
        assert_eq!(fs::read(&local_state).unwrap(), b"state");
        drain_directory(&directory).unwrap();
        assert!(fs::read_dir(&dest).unwrap().next().is_none());
    }

    #[test]
    fn clone_copies_a_profile_its_browser_may_be_using() {
        let (scratch, _root, candidate) = profile_in_use("in-use");
        let dest = scratch.join("clone");
        private_dir(&dest).unwrap();
        let directory = read_directory(&dest).unwrap();
        let (clone, receipt) = candidate
            .copy_to(&dest, &directory, Instant::now() + OWNED_CLONE_LIMIT)
            .unwrap();
        let mut fields: Vec<_> = receipt.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        assert_eq!(
            fields,
            [
                "copied_files",
                "elapsed_ns",
                "excluded_entries",
                "files",
                "logical_bytes",
                "method",
                "reflink_files",
                "root",
                "skipped_files",
                "source_label",
                "source_profile_id",
                "unstable_files"
            ]
        );
        assert_eq!(receipt["source_label"], "Default");
        assert_eq!(receipt["source_profile_id"], candidate.id);
        assert_eq!(receipt["root"], json!(dest));
        // The volatile `-shm` index and the cache stay out; nothing left the source.
        assert_eq!(receipt["files"], 7);
        assert_eq!(
            receipt["files"].as_u64().unwrap(),
            receipt["copied_files"].as_u64().unwrap() + receipt["reflink_files"].as_u64().unwrap()
        );
        assert_eq!(receipt["logical_bytes"], 5 + 2 + 7 + 3 + 6 + 7 + 4);
        assert_eq!(receipt["excluded_entries"], 2);
        assert_eq!(receipt["skipped_files"], json!([]));
        assert_eq!(receipt["unstable_files"], json!([]));
        assert!(receipt["elapsed_ns"].as_u64().unwrap() > 0);
        assert_eq!(clone.dir, dest.join("Default"));
        assert_ne!(clone.id, candidate.id);
        for (name, data) in [
            ("Local State", &b"state"[..]),
            ("Default/Preferences", &b"{}"[..]),
            ("Default/Cookies", &b"cookies"[..]),
            ("Default/Cookies-wal", &b"wal"[..]),
            ("Default/Login Data", &b"logins"[..]),
            ("Default/Login Data-journal", &b"journal"[..]),
            ("Default/nested/deeper/blob", &b"blob"[..]),
        ] {
            assert_eq!(fs::read(dest.join(name)).unwrap(), data, "{name}");
        }
        assert!(!dest.join("Default/Cookies-shm").exists());
        assert!(!dest.join("Default/Cache").exists());
        assert!(!dest.join("SingletonLock").exists());
        drain_directory(&directory).unwrap();
    }

    #[test]
    fn issue_12_opaque_profile_copy_preserves_source() {
        let (scratch, root, candidate) = profile_in_use("opaque-copy");
        let dest = scratch.join("clone");
        private_dir(&dest).unwrap();
        let directory = read_directory(&dest).unwrap();
        let (clone, receipt, _) = candidate
            .copy_owned_to(&dest, &directory, Instant::now() + OWNED_CLONE_LIMIT)
            .unwrap();
        assert_eq!(fs::read(dest.join("Local State")).unwrap(), b"state");
        let mut copied = 0;
        let mut skipped = 0;
        for (name, expected) in [
            ("Cookies", &b"cookies"[..]),
            ("Cookies-wal", &b"wal"[..]),
            ("Login Data", &b"logins"[..]),
            ("Login Data-journal", &b"journal"[..]),
        ] {
            assert_eq!(fs::read(root.join("Default").join(name)).unwrap(), expected);
            match fs::read(clone.dir.join(name)) {
                Ok(bytes) => {
                    assert_eq!(bytes, expected);
                    copied += 1;
                }
                Err(error) if error.kind() == ErrorKind::NotFound => skipped += 1,
                Err(error) => panic!("{name}: {error}"),
            }
        }
        assert_eq!(
            fs::read(root.join("Default/Cookies-shm")).unwrap(),
            b"index"
        );
        assert!(!clone.dir.join("Cookies-shm").exists());
        skipped += 1;
        let access = &receipt["source_access"];
        assert_eq!(access["credential_entries_copied"], copied);
        assert_eq!(access["credential_entries_skipped"], skipped);
        assert_eq!(access["write_attempts"], 0);
        assert_eq!(access["create_attempts"], 0);
        eprintln!("credential_entries_copied={copied} credential_entries_skipped={skipped}");
        drain_directory(&directory).unwrap();
    }

    fn assert_noatime_retry(
        file: &File,
        attempts: Vec<(OFlags, ResolveFlags)>,
        flags: OFlags,
        resolve: ResolveFlags,
    ) {
        assert_eq!(
            attempts,
            [(flags, resolve), (flags - OFlags::NOATIME, resolve)]
        );
        assert!(!fd::fcntl_getfl(file).unwrap().contains(OFlags::NOATIME));
        CopyAccess::default().witness(file).unwrap();
    }

    fn assert_access_denied(fault: Fault) {
        assert_eq!(
            serde_json::from_str::<Value>(&fault.detail).unwrap(),
            json!({"kind": "permission_denied", "errno": Errno::ACCESS.raw_os_error()})
        );
    }

    #[test]
    fn issue_12_directory_noatime_eperm_retries() {
        let scratch = Scratch::new("directory-noatime");
        let (file, attempts) = with_open_fault(Errno::PERM, || read_directory(&scratch));
        assert_noatime_retry(
            &file.expect("directory open should retry after EPERM"),
            attempts,
            SOURCE_FLAGS | OFlags::DIRECTORY,
            ResolveFlags::NO_SYMLINKS,
        );
    }

    #[test]
    fn issue_12_entry_noatime_eperm_retries() {
        let scratch = Scratch::new("entry-noatime");
        private_write(scratch.join("Preferences"), b"{}").unwrap();
        let dir = read_directory(&scratch).unwrap();
        let mut access = CopyAccess::default();
        let (file, attempts) = with_open_fault(Errno::PERM, || {
            access.open(&dir, c"Preferences", OFlags::empty())
        });
        assert_noatime_retry(
            &file.expect("entry open should retry after EPERM").unwrap(),
            attempts,
            SOURCE_FLAGS,
            DESCEND,
        );
    }

    #[test]
    fn issue_12_noatime_eacces_refuses_both_opens() {
        let scratch = Scratch::new("noatime-refusal");
        private_write(scratch.join("Preferences"), b"{}").unwrap();
        let dir = read_directory(&scratch).unwrap();
        let (directory, attempts) = with_open_fault(Errno::ACCESS, || read_directory(&scratch));
        assert_eq!(
            attempts,
            [(SOURCE_FLAGS | OFlags::DIRECTORY, ResolveFlags::NO_SYMLINKS)]
        );
        assert_access_denied(directory.unwrap_err());

        let (entry, attempts) = with_open_fault(Errno::ACCESS, || {
            CopyAccess::default().open(&dir, c"Preferences", OFlags::empty())
        });
        assert_eq!(attempts, [(SOURCE_FLAGS, DESCEND)]);
        assert_access_denied(entry.unwrap_err());
    }

    fn transfer_fixture() -> (Scratch, File, File) {
        let scratch = Scratch::new("transfer");
        let source = scratch.join("source");
        let dest = scratch.join("dest");
        private_dir(&source).unwrap();
        private_dir(&dest).unwrap();
        private_write(source.join("Cookies"), b"opaque fixture").unwrap();
        private_write(source.join("Preferences"), b"{}").unwrap();
        let from = read_directory(&source).unwrap();
        let to = read_directory(&dest).unwrap();
        (scratch, from, to)
    }

    #[test]
    fn issue_12_ficlone_eperm_copies_nonopaque_with_buffer() {
        let (scratch, from, to) = transfer_fixture();
        let mut copy = CopyProfile::new(Instant::now());
        copy.clone_error = Some(Errno::PERM);
        copy.store(&from, &to, &[c"Preferences".into()], "")
            .expect("non-opaque FICLONE EPERM should fall back to buffered copy");
        assert_eq!(fs::read(scratch.join("dest/Preferences")).unwrap(), b"{}");
        assert_eq!(&copy.buffer[..2], b"{}");
    }

    #[test]
    fn issue_12_ficlone_eperm_copies_opaque_with_sendfile() {
        let (scratch, from, to) = transfer_fixture();
        let mut copy = CopyProfile::new(Instant::now());
        copy.clone_error = Some(Errno::PERM);
        copy.store(&from, &to, &[c"Cookies".into()], "")
            .expect("opaque FICLONE EPERM should fall back to sendfile");
        assert_eq!(
            fs::read(scratch.join("dest/Cookies")).unwrap(),
            b"opaque fixture"
        );
        assert_eq!(copy.access.receipt()["credential_entries_copied"], 1);
        assert_eq!(copy.buffer.capacity(), 0);
    }

    #[test]
    fn issue_12_sendfile_eperm_skips_only_opaque() {
        // EOPNOTSUPP also takes the parent into sendfile, isolating its EPERM handling.
        for clone_error in [Errno::OPNOTSUPP, Errno::PERM] {
            let (scratch, from, to) = transfer_fixture();
            let mut copy = CopyProfile::new(Instant::now());
            copy.clone_error = Some(clone_error);
            copy.sendfile_error = Some(Errno::PERM);
            copy.store(&from, &to, &[c"Cookies".into()], "")
                .expect("opaque sendfile EPERM should skip the entry");
            assert_eq!(
                fs::read(scratch.join("dest/Cookies")).unwrap_err().kind(),
                ErrorKind::NotFound
            );
            assert_eq!(
                fs::read(scratch.join("source/Cookies")).unwrap(),
                b"opaque fixture"
            );
            assert_eq!(copy.access.receipt()["credential_entries_skipped"], 1);
            assert_eq!(copy.access.receipt()["credential_entries_copied"], 0);
            assert_eq!(copy.buffer.capacity(), 0);
            copy.store(&from, &to, &[c"Preferences".into()], "")
                .unwrap();
            assert_eq!(fs::read(scratch.join("dest/Preferences")).unwrap(), b"{}");
        }
    }

    #[test]
    fn issue_12_transfer_eacces_refuses_without_fallback() {
        for (name, clone_error, sendfile_error) in [
            (c"Preferences", Errno::ACCESS, Errno::PERM),
            (c"Cookies", Errno::ACCESS, Errno::PERM),
            (c"Cookies", Errno::OPNOTSUPP, Errno::ACCESS),
        ] {
            let (scratch, from, to) = transfer_fixture();
            let mut copy = CopyProfile::new(Instant::now());
            copy.clone_error = Some(clone_error);
            copy.sendfile_error = Some(sendfile_error);
            assert_access_denied(copy.store(&from, &to, &[name.into()], "").unwrap_err());
            let dest = scratch
                .join("dest")
                .join(OsStr::from_bytes(name.to_bytes()));
            assert_eq!(fs::metadata(dest).unwrap().len(), 0);
            assert_eq!(copy.access.receipt()["credential_entries_skipped"], 0);
            assert_eq!(copy.buffer.capacity(), 0);
        }
    }

    #[test]
    fn clone_refuses_only_a_replaced_root_or_profile() {
        for changed in ["root", "Default", "in place", "none"] {
            let (scratch, root, candidate) = profile_in_use(changed.replace(' ', "-").as_str());
            let dest = scratch.join("clone");
            private_dir(&dest).unwrap();
            let directory = read_directory(&dest).unwrap();
            let began = Instant::now();
            let mut copy = CopySource::open(&candidate, began, CopyProfile::new(began)).unwrap();
            copy.local_state(&directory).unwrap();
            copy.profile(&directory).unwrap();
            match changed {
                "root" => {
                    fs::rename(&root, scratch.join("held")).unwrap();
                    private_dir(root.join("Default")).unwrap();
                }
                "Default" => {
                    fs::rename(&candidate.dir, scratch.join("held")).unwrap();
                    private_dir(&candidate.dir).unwrap();
                }
                // The browser that owns the profile keeps writing it under the copy.
                "in place" => private_write(candidate.dir.join("history"), b"new page").unwrap(),
                _ => (),
            }
            let outcome = copy.finish(&dest, false).map(|_| ());
            let replaced = if matches!(changed, "root" | "Default") {
                Err("profile_replaced")
            } else {
                Ok(())
            };
            assert_eq!(
                outcome.as_ref().map(|_| ()).map_err(|e| e.code.as_str()),
                replaced,
                "{changed}"
            );
        }
    }

    #[test]
    fn clone_records_an_entry_that_left_the_source() {
        let (scratch, _root, candidate) = profile_in_use("left");
        let from = read_directory(&candidate.dir).unwrap();
        let out = scratch.join("out");
        private_dir(&out).unwrap();
        let to = read_directory(&out).unwrap();
        let mut copy = CopyProfile::new(Instant::now());
        copy.store(
            &from,
            &to,
            &[
                c"Cookies".to_owned(),
                c"Cookies-wal".to_owned(),
                c"gone".to_owned(),
                c"Preferences".to_owned(),
            ],
            "Default/",
        )
        .unwrap();
        assert_eq!(copy.skipped, ["Default/gone"]);
        assert!(copy.unstable.is_empty());
        assert_eq!((copy.copied + copy.reflink, copy.bytes), (3, 7 + 3 + 2));
        assert!(!out.join("gone").exists());
        assert_eq!(fs::read(out.join("Cookies-wal")).unwrap(), b"wal");
        drain_directory(&to).unwrap();
    }

    /// The fixture with a journal long enough for a read of it to meet an append.
    fn restless(name: &str) -> (Scratch, File, File, PathBuf, PathBuf) {
        let (scratch, _root, candidate) = profile_in_use(name);
        let from = read_directory(&candidate.dir).unwrap();
        let out = scratch.join("out");
        private_dir(&out).unwrap();
        let to = read_directory(&out).unwrap();
        private_write(candidate.dir.join("SampleStore"), b"fixture").unwrap();
        let wal = candidate.dir.join("SampleStore-wal");
        private_write(&wal, vec![b'w'; 512 << 10]).unwrap();
        (scratch, from, to, wal, out.join("SampleStore-wal"))
    }

    #[test]
    fn clone_rereads_a_store_that_changed_under_its_read() {
        let _changing = changing();
        let (_scratch, from, to, wal, dest) = restless("reread");
        let mut expected = fs::read(&wal).unwrap();
        expected.push(b'x');
        let mut journal = fs::OpenOptions::new().append(true).open(&wal).unwrap();
        let began = Instant::now();
        let mut copy = CopyProfile::new(began);
        let rounds = Rc::new(Cell::new(0));
        let read_rounds = Rc::clone(&rounds);
        // Append after the first read, before the store checks its members for changes.
        copy.after_store_read = Some(Box::new(move || {
            let round = read_rounds.get() + 1;
            read_rounds.set(round);
            if round == 1 {
                journal.write_all(b"x").unwrap();
            }
        }));
        copy.store(
            &from,
            &to,
            &[c"SampleStore".to_owned(), c"SampleStore-wal".to_owned()],
            "",
        )
        .unwrap();
        let (rested, copied) = (fs::read(&wal).unwrap(), fs::read(&dest).unwrap());
        assert_eq!(rested, expected);
        assert_eq!(copied.len(), expected.len(), "copy must include the append");
        assert_eq!(copied, expected);
        assert_eq!(rounds.get(), 2);
        assert_eq!(copy.copied + copy.reflink, 2);
        assert_eq!(copy.bytes, 7 + copied.len() as u64);
        assert!(copy.skipped.is_empty() && copy.unstable.is_empty());
        assert!(began.elapsed() >= RESTING_PAUSE);
        drain_directory(&to).unwrap();
    }

    #[test]
    fn clone_names_a_store_that_never_rests() {
        let _changing = changing();
        let (_scratch, from, to, wal, dest) = restless("restless");
        let mut journal = fs::OpenOptions::new().append(true).open(&wal).unwrap();
        let initial_len = journal.metadata().unwrap().len() as usize;
        let mut copy = CopyProfile::new(Instant::now());
        // Change the journal after each round's reads and before the resting check.
        copy.after_store_read = Some(Box::new(move || journal.write_all(b"x").unwrap()));
        copy.store(
            &from,
            &to,
            &[c"SampleStore".to_owned(), c"SampleStore-wal".to_owned()],
            "",
        )
        .unwrap();
        let (source, copied) = (fs::read(&wal).unwrap(), fs::read(&dest).unwrap());
        assert_eq!(source.len(), initial_len + RESTING_READS);
        assert_eq!(source.len(), copied.len() + 1);
        assert!(source.starts_with(&copied));
        assert!(copy.skipped.is_empty());
        assert_eq!(copy.unstable, ["SampleStore", "SampleStore-wal"]);
        assert_eq!(copy.copied + copy.reflink, 2);
        assert_eq!(copy.bytes, 7 + copied.len() as u64);
        drain_directory(&to).unwrap();
    }

    #[test]
    fn clone_keeps_a_journal_beside_an_entry_that_is_no_store() {
        let _changing = changing();
        let (scratch, _root, candidate) = profile_in_use("orphan-journal");
        // A journal beside a directory, or beside an entry no clone keeps, is an entry of its own.
        private_write(candidate.dir.join("Cache-wal"), b"cache-wal").unwrap();
        private_dir(candidate.dir.join("Sessions")).unwrap();
        private_write(candidate.dir.join("Sessions-wal"), b"sessions-wal").unwrap();
        private_write(candidate.dir.join("Cookies-shm-wal"), b"index-wal").unwrap();
        let dest = scratch.join("clone");
        private_dir(&dest).unwrap();
        let directory = read_directory(&dest).unwrap();
        let (_, receipt) = candidate
            .copy_to(&dest, &directory, Instant::now() + OWNED_CLONE_LIMIT)
            .unwrap();
        for (name, data) in [
            ("Default/Cache-wal", &b"cache-wal"[..]),
            ("Default/Sessions-wal", &b"sessions-wal"[..]),
            ("Default/Cookies-shm-wal", &b"index-wal"[..]),
        ] {
            assert_eq!(fs::read(dest.join(name)).unwrap(), data, "{name}");
        }
        // The cache and the `-shm` index alone stay out.
        assert_eq!(receipt["excluded_entries"], 2);
        assert!(!dest.join("Default/Cache").exists());
        assert!(!dest.join("Default/Cookies-shm").exists());
        assert_eq!(receipt["skipped_files"], json!([]));
        assert_eq!(receipt["files"], 10);
        drain_directory(&directory).unwrap();
    }

    #[test]
    fn clone_refuses_a_journal_that_is_not_a_file() {
        let _changing = changing();
        for kind in ["fifo", "directory"] {
            let (scratch, _root, candidate) = profile_in_use(kind);
            let journal = candidate.dir.join(if kind == "fifo" {
                "Cookies-wal"
            } else {
                "Login Data-journal"
            });
            fs::remove_file(&journal).unwrap();
            if kind == "fifo" {
                fd::mkfifoat(fd::CWD, &journal, Mode::RUSR | Mode::WUSR).unwrap();
            } else {
                private_dir(&journal).unwrap();
            }
            let dest = scratch.join("clone");
            private_dir(&dest).unwrap();
            let directory = read_directory(&dest).unwrap();
            let refused = candidate
                .copy_to(&dest, &directory, Instant::now() + OWNED_CLONE_LIMIT)
                .err()
                .map(|e| e.code);
            // A journal is opened without blocking, so what it is decides before anything copies.
            assert_eq!(refused.as_deref(), Some("profile_clone_entry"), "{kind}");
            assert!(!dest.join("Default/Preferences").exists());
            drain_directory(&directory).unwrap();
        }
    }

    #[test]
    fn clone_records_a_nested_entry_that_left_the_source() {
        let _changing = changing();
        let (scratch, _root, candidate) = profile_in_use("nested-left");
        let deeper = candidate.dir.join("nested/deeper");
        // The stores copied ahead of it give the walk time to list it before it leaves.
        for index in 0..400 {
            private_write(deeper.join(format!("{index:04}")), vec![b'n'; 64 << 10]).unwrap();
        }
        private_write(deeper.join("gone"), b"gone").unwrap();
        let dest = scratch.join("clone");
        private_dir(&dest).unwrap();
        let directory = read_directory(&dest).unwrap();
        let change = StoreChange::new();
        thread::scope(|scope| {
            let (copied, left) = (dest.join("Default/nested/deeper"), deeper.join("gone"));
            let change = &change;
            let remove = scope.spawn(move || {
                // The clone receives files only once the source directory is listed.
                change.wait_for(RESTING_PAUSE, || {
                    fs::read_dir(&copied).is_ok_and(|listed| listed.count() >= 100)
                })?;
                fs::remove_file(left).unwrap();
                Ok::<(), &str>(())
            });
            let (_, receipt) = {
                let _stop = StopStoreChange(change);
                candidate
                    .copy_to(&dest, &directory, Instant::now() + OWNED_CLONE_LIMIT)
                    .unwrap()
            };
            remove
                .join()
                .unwrap()
                .expect("nested removal fixture did not run");
            // An entry that left a nested directory is named below that directory.
            assert_eq!(
                receipt["skipped_files"],
                json!(["Default/nested/deeper/gone"])
            );
            assert!(!dest.join("Default/nested/deeper/gone").exists());
            assert_eq!(
                fs::metadata(dest.join("Default/nested/deeper/0399"))
                    .unwrap()
                    .len(),
                64 << 10
            );
        });
        drain_directory(&directory).unwrap();
    }

    fn assert_store_reread(
        name: &str,
        original: &'static [u8],
        replacement: &[u8],
        rewrite: impl FnOnce(&Path) + 'static,
    ) {
        let (scratch, _root, candidate) = profile_in_use(name);
        let from = read_directory(&candidate.dir).unwrap();
        let out = scratch.join("out");
        private_dir(&out).unwrap();
        let to = read_directory(&out).unwrap();
        let store = candidate.dir.join("SampleStore");
        let dest = out.join("SampleStore");
        let first_copy = dest.clone();
        private_write(&store, original).unwrap();
        let mut copy = CopyProfile::new(Instant::now());
        // Change the source synchronously after the first transfer, before its metadata check.
        copy.before_store_metadata = Some(Box::new(move || {
            assert_eq!(fs::read(first_copy).unwrap(), original);
            rewrite(&store);
        }));
        copy.store(&from, &to, &[c"SampleStore".to_owned()], "")
            .unwrap();
        assert_eq!(
            fs::read(dest).unwrap(),
            replacement,
            "the clone must contain the complete replacement"
        );
        assert!(copy.skipped.is_empty() && copy.unstable.is_empty());
        assert_eq!(
            (copy.copied + copy.reflink, copy.bytes),
            (1, replacement.len() as u64)
        );
        drain_directory(&to).unwrap();
    }

    #[test]
    fn clone_rereads_a_store_replaced_under_its_read() {
        let _changing = changing();
        let replacement = b"replacement";
        assert_store_reread(
            "renamed",
            b"original store contents",
            replacement,
            move |store| {
                let staged = store.with_extension("new");
                private_write(&staged, replacement).unwrap();
                fs::rename(staged, store).unwrap();
            },
        );
    }

    #[test]
    fn clone_rereads_a_store_truncated_and_rewritten_under_its_read() {
        let _changing = changing();
        let (scratch, _root, candidate) = profile_in_use("truncated");
        let from = read_directory(&candidate.dir).unwrap();
        let out = scratch.join("out");
        private_dir(&out).unwrap();
        let to = read_directory(&out).unwrap();
        let store = candidate.dir.join("SampleStore");
        let size = 2 << 20;
        private_write(&store, vec![b'c'; size]).unwrap();
        let began = Instant::now();
        let mut copy = CopyProfile::new(began);
        let chunk = 256;
        copy.buffer = vec![0; chunk];
        let dest = out.join("SampleStore");
        let phase = Rc::new(Cell::new(0));
        let truncated = Rc::clone(&phase);
        let first_chunk_dest = dest.clone();
        let source = fs::OpenOptions::new().write(true).open(&store).unwrap();
        copy.after_first_chunk = Some(Box::new(move || {
            assert_eq!(fs::metadata(first_chunk_dest).unwrap().len(), chunk as u64);
            source.set_len(0).unwrap();
            assert_eq!(truncated.replace(1), 0);
        }));
        let rewritten = Rc::clone(&phase);
        let short_read_dest = dest.clone();
        copy.on_short_read = Some(Box::new(move || {
            assert_eq!(rewritten.get(), 1);
            assert_eq!(fs::read(short_read_dest).unwrap(), vec![b'c'; chunk]);
            private_write(&store, vec![b'w'; size]).unwrap();
            rewritten.set(2);
        }));
        let rounds = Rc::new(Cell::new(0));
        let read_rounds = Rc::clone(&rounds);
        copy.after_store_read = Some(Box::new(move || read_rounds.set(read_rounds.get() + 1)));
        copy.store(&from, &to, &[c"SampleStore".to_owned()], "")
            .unwrap();
        // A read cut short is never at rest: the store is read again, whole.
        assert!(
            fs::read(dest).unwrap() == vec![b'w'; size],
            "copy must contain the complete rewritten store"
        );
        assert_eq!(phase.get(), 2);
        assert_eq!(rounds.get(), 2);
        assert_eq!((copy.copied + copy.reflink, copy.bytes), (1, size as u64));
        assert!(copy.unstable.is_empty() && copy.skipped.is_empty());
        assert!(began.elapsed() >= RESTING_PAUSE);
        drain_directory(&to).unwrap();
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
    fn owned_profile_finds_a_listed_identity_without_its_label() {
        // A listed identity is that of the installed launcher's candidate of the profile.
        if !Path::new(LAUNCHER).exists() {
            return;
        }
        let (scratch, root, _) = profile_in_use("listed");
        let profile = root.join("Default");
        fs::remove_file(root.join("SingletonLock")).unwrap();
        let launcher = Path::new(LAUNCHER);
        let candidate = Candidate::new(
            launcher,
            &root,
            &profile,
            Some(ChromePackage::resolve(launcher).unwrap()),
        )
        .unwrap();
        let work = scratch.join("work");
        let (listed, label) = browser_profile_metadata(&root, &work).unwrap().remove(0);
        assert_eq!(label, "Default");
        // The identity of the inventory row and the candidate's own both select the profile.
        for id in [&listed, &candidate.id] {
            let found = Candidate::owned_profile(Some(id), &root, None, &work).unwrap();
            assert_eq!(
                (found.dir.clone(), found.id.clone()),
                (profile.clone(), candidate.id.clone())
            );
        }
        let absent = match Candidate::owned_profile(Some(&"0".repeat(64)), &root, None, &work) {
            Err(fault) => fault.code,
            Ok(_) => panic!("an identity that is not at the root selected a profile"),
        };
        assert_eq!(absent, "profile_unavailable");
    }

    #[test]
    fn owned_profile_passes_over_a_name_that_is_no_profile() {
        let _changing = changing();
        // A listed identity is that of the installed launcher's candidate of the profile.
        if !Path::new(LAUNCHER).exists() {
            return;
        }
        let (scratch, root, _) = profile_in_use("decoy");
        fs::remove_file(root.join("SingletonLock")).unwrap();
        // A file and a symlink named like a profile are listed ahead of the profile itself.
        private_write(root.join("Profile 1"), b"stray").unwrap();
        std::os::unix::fs::symlink(root.join("Default"), root.join("Profile 2")).unwrap();
        let listed = root.join("Profile 7");
        private_dir(&listed).unwrap();
        private_write(listed.join("Preferences"), b"{}").unwrap();
        let launcher = Path::new(LAUNCHER);
        let candidate = Candidate::new(
            launcher,
            &root,
            &listed,
            Some(ChromePackage::resolve(launcher).unwrap()),
        )
        .unwrap();
        let work = scratch.join("work");
        // The candidate's own identity and its inventory row both select the profile.
        for id in [
            candidate.id.clone(),
            digest(format!("browser-profile-metadata:{}", candidate.id).as_bytes()),
        ] {
            let found = Candidate::owned_profile(Some(&id), &root, None, &work).unwrap();
            assert_eq!(
                (found.dir.clone(), found.id.clone()),
                (listed.clone(), candidate.id.clone())
            );
        }
        // What was passed over is left as it stood.
        assert_eq!(fs::read(root.join("Profile 1")).unwrap(), b"stray");
        assert!(root.join("Profile 2").is_symlink());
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
