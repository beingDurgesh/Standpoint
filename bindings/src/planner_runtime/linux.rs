use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    ptr,
};

use super::{Deadline, attest::Launch};
use standpoint_engine::{Fault, Result, frame, require};

const MAX_EXECUTABLE: usize = 64 * 1024 * 1024;

pub(super) struct Executable {
    file: File,
    pub path: PathBuf,
    pub device: u64,
    pub inode: u64,
}

impl Executable {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::other("executable is not absolute"));
        }
        let path = path.canonicalize()?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
            return Err(io::Error::other("invalid executable"));
        }
        Ok(Self {
            file: above_stdio(file.into())?.into(),
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    pub fn verified(path: &Path, sha256: &str, deadline: &Deadline<'_>) -> Result<Self> {
        require(path.is_absolute(), "command_executable_identity")?;
        let opened = Self::open(path).map_err(|_| Fault::refuse("command_executable_identity"))?;
        // Reopen the pinned inode for reading. Execute a sealed copy of the exact
        // verified bytes so path replacement or in-place writes cannot change it.
        let mut source = File::open(format!("/proc/self/fd/{}", opened.file.as_raw_fd()))
            .map_err(|_| Fault::refuse("command_executable_identity"))?;
        let mut bytes = Vec::new();
        let mut chunk = [0; 64 * 1024];
        loop {
            deadline.check(true)?;
            let count = source.read(&mut chunk)?;
            if count == 0 {
                break;
            }
            require(
                bytes.len() + count <= MAX_EXECUTABLE,
                "command_executable_limit",
            )?;
            bytes.extend_from_slice(&chunk[..count]);
        }
        require(
            frame::digest(&bytes) == sha256,
            "command_executable_identity",
        )?;
        deadline.check(true)?;
        let fd = cvt(unsafe {
            libc::memfd_create(
                c"standpoint-command".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        })?;
        let mut file = File::from(above_stdio(unsafe { OwnedFd::from_raw_fd(fd) })?);
        file.write_all(&bytes)?;
        cvt(unsafe { libc::fchmod(file.as_raw_fd(), 0o500) })?;
        cvt(unsafe {
            libc::fcntl(
                file.as_raw_fd(),
                libc::F_ADD_SEALS,
                libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
            )
        })?;
        // execveat needs a descriptor with no writable open file description.
        let file = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        Ok(Self {
            file: above_stdio(file.into())?.into(),
            ..opened
        })
    }
}

pub(super) struct Command<'a> {
    pub executable: &'a Executable,
    pub argv: &'a [CString],
    pub env: &'a [CString],
    pub cwd: &'a CStr,
    pub private_workspace: bool,
}

pub(super) struct Child {
    pub pidfd: OwnedFd,
    pub stdin: Option<OwnedFd>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
    pub witness: Launch,
}

fn cvt(value: libc::c_int) -> io::Result<libc::c_int> {
    if value < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

fn above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() > libc::STDERR_FILENO {
        return Ok(fd);
    }
    let raw = cvt(unsafe {
        libc::fcntl(
            fd.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            libc::STDERR_FILENO + 1,
        )
    })?;
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn fd_pair(socket: bool) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    let rc = unsafe {
        if socket {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        } else {
            libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC)
        }
    };
    cvt(rc)?;
    let (a, b) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((above_stdio(a)?, above_stdio(b)?))
}

fn nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    let flags = cvt(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    cvt(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    Ok(())
}

pub(super) fn socket_write(fd: BorrowedFd<'_>, bytes: &[u8]) -> io::Result<usize> {
    let n = unsafe {
        libc::send(
            fd.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

impl Child {
    /// Start a namespace init directly. Descendants, including new sessions,
    /// are killed and collected by Linux before exit of that init is waitable.
    /// No blanket wait or process-group signal is needed in the interpreter.
    pub fn spawn(command: &Command<'_>) -> io::Result<(Self, io::Result<()>)> {
        let (stdin, child_in) = fd_pair(true)?;
        let (stdout, child_out) = fd_pair(false)?;
        let (stderr, child_err) = fd_pair(false)?;
        let (admit, child_admit) = fd_pair(true)?;
        for fd in [&stdin, &stdout, &stderr] {
            nonblocking(fd.as_fd())?;
        }

        let argv = pointers(command.argv);
        let env = pointers(command.env);
        let effective_uid = unsafe { libc::geteuid() };
        let effective_gid = unsafe { libc::getegid() };
        verify_procfs()?;
        let parent_ns = fs::read_link("/proc/self/ns/pid")?;
        let parent_pidfd =
            cvt(unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) } as libc::c_int)?;
        let parent_pidfd = above_stdio(unsafe { OwnedFd::from_raw_fd(parent_pidfd) })?;
        let mut pidfd = -1;
        let args = CloneArgs {
            flags: (libc::CLONE_NEWUSER
                | libc::CLONE_NEWPID
                | libc::CLONE_NEWNS
                | libc::CLONE_PIDFD) as u64,
            pidfd: ptr::from_mut(&mut pidfd) as u64,
            exit_signal: libc::SIGCHLD as u64,
            ..CloneArgs::default()
        };
        let launch = Exec {
            fd: command.executable.file.as_raw_fd(),
            cwd: command.cwd.as_ptr(),
            argv: argv.as_ptr(),
            env: env.as_ptr(),
            stdio: [
                child_in.as_raw_fd(),
                child_out.as_raw_fd(),
                child_err.as_raw_fd(),
            ],
            admission: child_admit.as_raw_fd(),
            parent_admission: admit.as_raw_fd(),
            parent_pidfd: parent_pidfd.as_raw_fd(),
            private_workspace: command.private_workspace,
        };
        // SAFETY: clone3 creates a separate process with its own address space
        // and stack. The child uses only raw fds, prebuilt C data and syscalls
        // until exec/_exit. In particular it never touches Rust or Python locks.
        let pid = unsafe { libc::syscall(libc::SYS_clone3, &args, size_of::<CloneArgs>()) };
        if pid == 0 {
            unsafe { launch.exec() }
        }
        let pid = cvt(pid as libc::c_int)?;
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) }; // CLONE_PIDFD on successful clone3
        drop((child_in, child_out, child_err, child_admit));

        let mut child = Self {
            pidfd,
            stdin: Some(stdin),
            stdout: Some(stdout.into()),
            stderr: Some(stderr.into()),
            witness: Launch {
                pid,
                ..Launch::default()
            },
        };
        let admitted = (|| {
            if pid <= 1 {
                return Err(io::Error::other("invalid init pid"));
            }
            let proc = PathBuf::from(format!("/proc/{pid}"));
            fs::write(
                proc.join("uid_map"),
                format!("{effective_uid} {effective_uid} 1\n"),
            )?;
            fs::write(proc.join("setgroups"), b"deny\n")?;
            fs::write(
                proc.join("gid_map"),
                format!("{effective_gid} {effective_gid} 1\n"),
            )?;
            let namespace = fs::read_link(proc.join("ns/pid"))?;
            let name = namespace.to_str().unwrap_or("");
            if namespace == parent_ns || !name.starts_with("pid:[") || !name.ends_with(']') {
                return Err(io::Error::other("unproved pid namespace"));
            }
            child.witness.namespace = Some(name.into());
            if socket_write(admit.as_fd(), b"1")? != 1 {
                return Err(io::Error::other("namespace admission write"));
            }
            Ok(())
        })();
        Ok((child, admitted))
    }

    pub fn reap(&mut self) -> io::Result<bool> {
        if self.witness.reaped {
            return Ok(true);
        }
        let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
        cvt(unsafe {
            libc::waitid(
                libc::P_PIDFD,
                self.pidfd.as_raw_fd() as _,
                &mut info,
                libc::WEXITED | libc::WNOHANG,
            )
        })?;
        let pid = unsafe { info.si_pid() };
        if pid == 0 {
            return Ok(false);
        }
        if pid != self.witness.pid {
            return Err(io::Error::other("pidfd wait returned a different pid"));
        }
        let status = unsafe { info.si_status() };
        self.witness.exit = (info.si_code == libc::CLD_EXITED).then_some(status);
        self.witness.signal = (info.si_code != libc::CLD_EXITED).then_some(status);
        self.witness.reaped = true;
        Ok(true)
    }

    pub fn signal(&self, signal: libc::c_int) -> io::Result<()> {
        if self.witness.pid <= 1 || self.witness.reaped {
            return Err(io::Error::other("unowned or collected pid"));
        }
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                signal,
                ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if rc < 0 {
            let error = io::Error::last_os_error();
            // The namespace init may have exited between checking and signaling.
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }
}

fn verify_procfs() -> io::Result<()> {
    let myself = unsafe { libc::getpid() }.to_string();
    let mut fs_info = unsafe { std::mem::zeroed::<libc::statfs>() };
    cvt(unsafe { libc::statfs(c"/proc".as_ptr(), &mut fs_info) })?;
    if fs_info.f_type != libc::PROC_SUPER_MAGIC
        || fs::read_link("/proc/self")? != Path::new(&myself)
        || !fs::read_to_string("/proc/self/status")?
            .lines()
            .any(|line| {
                line.strip_prefix("NSpid:").is_some_and(|ids| {
                    let mut ids = ids.split_whitespace();
                    ids.next() == Some(myself.as_str()) && ids.next().is_none()
                })
            })
    {
        return Err(io::Error::other(
            "procfs is outside the caller's PID namespace",
        ));
    }
    Ok(())
}

fn pointers(values: &[CString]) -> Vec<*const libc::c_char> {
    values
        .iter()
        .map(|value| value.as_ptr())
        .chain(std::iter::once(ptr::null()))
        .collect()
}

struct Exec {
    fd: RawFd,
    cwd: *const libc::c_char,
    argv: *const *const libc::c_char,
    env: *const *const libc::c_char,
    stdio: [RawFd; 3],
    admission: RawFd,
    parent_admission: RawFd,
    parent_pidfd: RawFd,
    private_workspace: bool,
}

impl Exec {
    unsafe fn exec(&self) -> ! {
        let mut byte = 0u8;
        let mut parent = libc::pollfd {
            fd: self.parent_pidfd,
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe {
            libc::close(self.parent_admission);
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || libc::poll(&mut parent, 1, 0) != 0
                || libc::read(self.admission, ptr::from_mut(&mut byte).cast(), 1) != 1
                || byte != b'1'
                || libc::getpid() != 1
            {
                libc::_exit(125);
            }
            for (dst, src) in self.stdio.into_iter().enumerate() {
                if libc::dup2(src, dst as RawFd) == -1 {
                    libc::_exit(125);
                }
            }
            let mut mask = std::mem::zeroed::<libc::sigset_t>();
            libc::sigemptyset(&mut mask);
            if libc::sigprocmask(libc::SIG_SETMASK, &mask, ptr::null_mut()) != 0
                || libc::setsid() != 1
                || libc::mount(
                    ptr::null(),
                    c"/".as_ptr(),
                    ptr::null(),
                    libc::MS_PRIVATE | libc::MS_REC,
                    ptr::null(),
                ) != 0
                || libc::mount(
                    c"proc".as_ptr(),
                    c"/proc".as_ptr(),
                    c"proc".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
                    ptr::null(),
                ) != 0
                || (self.private_workspace
                    && libc::mount(
                        c"tmpfs".as_ptr(),
                        self.cwd,
                        c"tmpfs".as_ptr(),
                        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                        c"size=32m,nr_inodes=1024,mode=0700".as_ptr().cast(),
                    ) != 0)
                || libc::chdir(self.cwd) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
            {
                libc::_exit(125);
            }
            libc::syscall(
                libc::SYS_execveat,
                self.fd,
                c"".as_ptr(),
                self.argv,
                self.env,
                libc::AT_EMPTY_PATH,
            );
            // A shebang needs the pinned executable fd open in the interpreter.
            if *libc::__errno_location() == libc::ENOENT
                && libc::fcntl(self.fd, libc::F_SETFD, 0) == 0
            {
                libc::syscall(
                    libc::SYS_execveat,
                    self.fd,
                    c"".as_ptr(),
                    self.argv,
                    self.env,
                    libc::AT_EMPTY_PATH,
                );
            }
            libc::_exit(125);
        }
    }
}

pub(super) fn cwd(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

pub(super) fn ready(polls: &mut [libc::pollfd], wait: std::time::Duration) -> io::Result<()> {
    let millis = wait.as_millis().min(i32::MAX as u128) as i32;
    let rc = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as _, millis) };
    if rc == -1 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}
