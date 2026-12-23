#!/bin/sh
set -eu
if [ "${1-}" = bootstrap ]; then
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
    exec /usr/bin/python3 -IB "$script_dir/release.py" "$@"
fi
if [ "${1-}" = native ]; then
    shift
    if [ "$#" -lt 6 ] || [ "$1" != --installer ] || [ "$3" != --installer-sha256 ] || [ "$5" != -- ]; then
        echo 'usage: install.sh native --installer PATH --installer-sha256 SHA256 -- install|verify|uninstall ...' >&2
        exit 2
    fi
    exec /usr/bin/python3 -IBS -c '
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys

# An LSM such as the Ubuntu 26.04 AppArmor "bwrap" profile can deny executing a
# memfd (a disconnected path). The verified bytes then run once from a private
# regular file, or the wrapper refuses with a named reason.
LSM_DENIED = (errno.EACCES, errno.EPERM)
REMEDY = ("remedy: run the installer outside the confining sandbox, or set TMPDIR to an owner-only "
          "directory on a filesystem that permits exec (see docs/AGENT_INSTALL.md, Ubuntu 26.04)")


class Refusal(Exception):
    pass


def executable_elf(fd):
    header = os.pread(fd, 64, 0)
    machine = {"aarch64": 183, "x86_64": 62}.get(os.uname().machine)
    return (len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
            and int.from_bytes(header[16:18], "little") in (2, 3)
            and int.from_bytes(header[18:20], "little") == machine
            and any(header[24:32]))


def digest(fd):
    with os.fdopen(os.dup(fd), "rb") as copy:
        copy.seek(0)
        return hashlib.file_digest(copy, "sha256").hexdigest()


WHEEL_TAG_PROBE = """
import contextlib, ensurepip, json, pathlib, sys, sysconfig
minor, platform = sys.argv[1:]
if (sys.implementation.name != "cpython" or sys.platform != "linux" or sys.abiflags
        or sys.version_info[:2] < (3, int(minor)) or sys.version_info.major != 3
        or sysconfig.get_platform().replace("-", "_").replace(".", "_") != platform):
    sys.exit(1)
with contextlib.ExitStack() as held:
    if hasattr(ensurepip, "_get_pip_whl_path_ctx"):
        seed = held.enter_context(ensurepip._get_pip_whl_path_ctx())
    else:
        package = ensurepip._get_packages()["pip"]
        seed = package.wheel_path or pathlib.Path(ensurepip.__file__).with_name("_bundled") / package.wheel_name
    sys.path.insert(0, str(seed))
    from pip._internal.models.wheel import Wheel
    from pip._internal.utils.compatibility_tags import get_supported
    tags = get_supported()
    python = f"cp3{sys.version_info.minor}"
    print(json.dumps([f"{python}-{python}-{platform}", [Wheel(name).supported(tags) for name in json.load(sys.stdin)]]))
"""


def check_dependencies(args, installer_pin, installer_size):
    # Native admission stays authoritative. This preflight only diagnoses pinned
    # dependency names for an abi3 release and a trusted, supported interpreter.
    if len(args) != 11 or args[0] != "install":
        return
    options = dict(zip(args[1::2], args[2::2], strict=True))
    paths = {"--prefix", "--manifest", "--python", "--wheelhouse"}
    if options.keys() != paths | {"--manifest-sha256"} or not all(os.path.isabs(options[key]) for key in paths):
        return
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    wh_fd = None
    try:
        with os.fdopen(os.open(options["--manifest"], flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return
            data = stream.read((4 << 20) + 1)
        if len(data) > 4 << 20 or hashlib.sha256(data).hexdigest() != options["--manifest-sha256"]:
            return
        release = json.loads(data)
        if release.get("dependencies_by_python") is not None:
            return  # The native installer selects the pinned closure for the admitted interpreter.
        arch = os.uname().machine
        abi = release["abi"]
        tag = abi["tag"]
        minimum = re.fullmatch(rf"cp3([0-9]{{1,3}})-abi3-linux_{arch}", tag)
        installer = release["installer"]
        if (release["schema"] != "standpoint.native-release/v1" or release["arch"] != arch
                or installer["sha256"] != installer_pin
                or type(installer["bytes"]) is not int or installer["bytes"] != installer_size
                or minimum is None or int(minimum[1]) < 12
                or abi["soabi"] != "abi3" or abi["ext_suffix"] != ".abi3.so"):
            return
        wheel = release["wheel"]["filename"]
        if not re.fullmatch(rf"standpoint-[A-Za-z0-9_.-]+-{re.escape(tag)}\.whl", wheel):
            return
        names = [entry["filename"] for entry in release["dependencies"]]
        if (not names or not all(re.fullmatch(r"[a-zA-Z0-9_.-]+\.whl", name) for name in names)
                or len(set(names)) != len(names) or wheel in names):
            return
        wheelhouse = options["--wheelhouse"]
        if os.path.basename(wheelhouse) in ("", ".", ".."):
            return
        wh_fd = os.open(wheelhouse, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        python = os.path.realpath(options["--python"])
        with os.fdopen(os.open(python, flags), "rb") as stream:
            fd = stream.fileno()
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o7022
                    or info.st_uid not in (0, os.geteuid()) or not executable_elf(fd)):
                return
            pinned = release["interpreter"]
            if info.st_size != pinned["bytes"] and digest(fd) == pinned["sha256"]:
                return
            probe = subprocess.run(
                [python, "-IBS", "-c", WHEEL_TAG_PROBE, minimum[1], f"linux_{arch}"],
                executable=f"/proc/self/fd/{fd}", pass_fds=(fd,), timeout=15, cwd="/",
                env={"PATH": os.defpath, "LC_ALL": "C.UTF-8"}, text=True,
                input=json.dumps(names), capture_output=True, check=True,
            )
        tag, supported = json.loads(probe.stdout)
        for name, compatible in zip(names, supported, strict=True):
            need = f"requires a wheel compatible with {tag}. Pin the offline wheelhouse for this interpreter."
            if not compatible:
                raise Refusal(f"dependency_wheel_incompatible: {name}: {need}")
            try:
                os.lstat(name, dir_fd=wh_fd)
            except FileNotFoundError:
                raise Refusal(f"artifact_unavailable: {name}: missing from the offline wheelhouse, {need}") from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        return
    finally:
        if wh_fd is not None:
            os.close(wh_fd)


def private_dir():
    base = os.environ.get("TMPDIR") or "/tmp"
    if not os.path.isabs(base):
        raise Refusal(f"installer_private_dir_unsafe: TMPDIR must be absolute: {base}")
    try:
        info = os.stat(base)
    except OSError as error:
        raise Refusal(f"installer_private_dir_unsafe: {base}: {error.strerror}") from None
    mode = info.st_mode
    if (not stat.S_ISDIR(mode) or info.st_uid not in (0, os.geteuid())
            or (mode & 0o002 and not mode & stat.S_ISVTX)):
        raise Refusal(f"installer_private_dir_unsafe: {base} mode={stat.S_IMODE(mode):o} uid={info.st_uid}")
    for _ in range(16):
        path = os.path.join(base, "standpoint-install-" + secrets.token_hex(8))
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            continue
        except OSError as error:
            raise Refusal(f"installer_private_dir_unsafe: {base}: {error.strerror}") from None
        dfd = None
        try:
            dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            info = os.fstat(dfd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise Refusal(f"installer_private_dir_unsafe: {path} is not owned by this user")
            os.fchmod(dfd, 0o700)
            if stat.S_IMODE(os.fstat(dfd).st_mode) != 0o700:
                raise Refusal(f"installer_private_dir_unsafe: {path} is not owner-only")
            return path, dfd
        except BaseException as error:
            if dfd is not None:
                os.close(dfd)
            try:
                os.rmdir(path)
            except OSError:
                pass
            if isinstance(error, OSError):
                raise Refusal(f"installer_private_dir_unsafe: {path}: {error.strerror}") from None
            raise
    raise Refusal(f"installer_private_dir_unsafe: no fresh directory under {base}")


def private_copy(sealed, size, pin, dfd):
    out = os.open("standpoint-install", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                  0o700, dir_fd=dfd)
    try:
        offset = 0
        while offset < size:
            chunk = os.pread(sealed, min(size - offset, 1 << 20), offset)
            if not chunk:
                raise ValueError("sealed installer shortened")
            offset += os.write(out, chunk)
        os.fchmod(out, 0o500)
        os.fsync(out)
    finally:
        os.close(out)
    copy = os.open("standpoint-install", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    info = os.fstat(copy)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o500 or info.st_size != size or digest(copy) != pin):
        os.close(copy)
        raise Refusal("installer_private_copy_mismatch: private installer copy differs from the pinned digest")
    return copy


class Forward:
    """Forward termination signals to the running private installer; queue them otherwise."""
    SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM)

    def __init__(self):
        self.child = self.pid = None
        self.pending = []
        for sig in self.SIGNALS:
            signal.signal(sig, self.handle)

    def handle(self, number, _frame):
        if self.pid is None:
            self.pending.append(number)
            return
        try:
            os.kill(self.pid, number)
        except ProcessLookupError:
            pass

    def bind(self, pid):
        """Forward to pid only once it runs the installer, not the pre-exec wrapper copy."""
        self.pid, pending, self.pending = pid, self.pending, []
        for number in pending:
            self.handle(number, None)

    def reap(self):
        """Wait for the child; later signals queue so a reused pid is never signalled."""
        _, status = os.waitpid(self.child, 0)
        self.child = self.pid = None
        return status

    def abandon(self):
        if self.child is not None:
            try:
                os.kill(self.child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.reap()

    def restore(self):
        for sig in self.SIGNALS:
            signal.signal(sig, signal.SIG_DFL)
        for number in self.pending:
            os.kill(os.getpid(), number)


def run_private(copy, argv, forward):
    """Exec the verified copy in a child and report its exec failure, if any."""
    ready, failed = os.pipe2(os.O_CLOEXEC)
    # Signals stay blocked across fork so the child can only take them with default
    # dispositions, never through the inherited queueing handler.
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, Forward.SIGNALS)
    try:
        pid = os.fork()
        if pid == 0:
            try:
                os.close(ready)
                for sig in Forward.SIGNALS:
                    signal.signal(sig, signal.SIG_DFL)
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
                os.execve(copy, argv, os.environ)
            except BaseException as error:
                os.write(failed, str(getattr(error, "errno", None) or errno.EIO).encode())
            finally:
                os._exit(127)
        forward.child = pid
    except BaseException:
        os.close(ready)
        os.close(failed)
        raise
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    os.close(failed)
    with os.fdopen(ready, "rb") as reply:
        report = reply.read()
    if report:
        return int(report)
    # The close-on-exec pipe closed without a report: the child now runs the installer.
    forward.bind(pid)
    return None


def finish(status):
    print("standpoint installer: route=private_file", file=sys.stderr, flush=True)
    if os.WIFSIGNALED(status):
        number = os.WTERMSIG(status)
        try:
            signal.signal(number, signal.SIG_DFL)
        except (OSError, ValueError):
            pass  # SIGKILL and SIGSTOP keep their default disposition.
        os.kill(os.getpid(), number)
        sys.exit(128 + number)
    sys.exit(os.WEXITSTATUS(status))


try:
    source, pin = sys.argv[2], sys.argv[4]
    if not os.path.isabs(source) or not re.fullmatch(r"[a-f0-9]{64}", pin):
        raise ValueError("invalid bootstrap path or digest")
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        mode = info.st_mode
        if not stat.S_ISREG(mode) or mode & 0o7000 or not mode & 0o111:
            raise ValueError("installer must be a regular executable")
        size = left = info.st_size
        if not 64 <= left <= 64 << 20:
            raise ValueError("bootstrap size out of bounds")
        fd = os.memfd_create("standpoint-install", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        with os.fdopen(os.dup(fd), "wb") as copy:
            while left:
                chunk = src.read(min(left, 1 << 20))
                if not chunk:
                    raise ValueError("bootstrap shortened during copy")
                copy.write(chunk)
                left -= len(chunk)
            if src.read(1):
                raise ValueError("bootstrap grew during copy")
    os.fchmod(fd, 0o500)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    if digest(fd) != pin:
        raise ValueError("bootstrap digest mismatch")
    if not executable_elf(fd):
        raise ValueError("bootstrap ELF architecture or role mismatch")
    check_dependencies(sys.argv[6:], pin, size)
    argv = [source, *sys.argv[6:]]
    try:
        os.execve(fd, argv, os.environ)
    except OSError as error:
        if error.errno not in LSM_DENIED:
            raise
        denied = error
    # The private copy and its directory stay until the installer is reaped: the
    # installer hashes /proc/self/exe and refuses if its ctime or link count changes.
    # A termination signal that arrives before launch cancels it: the cleanup below
    # runs and forward.restore() re-raises the queued signal.
    forward = Forward()
    failure = status = None
    try:
        path, dfd = private_dir()
        try:
            if not forward.pending:
                copy = private_copy(fd, size, pin, dfd)
                try:
                    if not forward.pending:
                        failure = run_private(copy, argv, forward)
                finally:
                    os.close(copy)
            if forward.child is not None:
                status = forward.reap()
        finally:
            forward.abandon()
            try:
                os.unlink("standpoint-install", dir_fd=dfd)
            except FileNotFoundError:
                pass
            os.close(dfd)
            os.rmdir(path)
    finally:
        forward.restore()
    if failure in LSM_DENIED:
        raise Refusal(f"installer_exec_denied_by_lsm: memfd exec: {denied.strerror}; private file exec under "
                      f"{os.path.dirname(path)}: {os.strerror(failure)}\n{REMEDY}")
    if failure is not None:
        raise OSError(failure, f"private installer exec: {os.strerror(failure)}")
    finish(status)
except Refusal as refusal:
    print(refusal, file=sys.stderr)
    sys.exit(2)
except (OSError, ValueError) as error:
    sys.exit(f"standpoint installer: {error}")
' "$@"
fi
echo 'usage: install.sh bootstrap --revision REV --prefix DIR --json [--python PATH] [--wheelhouse DIR]' >&2
echo '       [--release DIR | --release-tag TAG] [--manifest-sha256 SHA256 --installer-sha256 SHA256]' >&2
echo 'usage: install.sh native --installer PATH --installer-sha256 SHA256 -- install|verify|uninstall ...' >&2
exit 2
