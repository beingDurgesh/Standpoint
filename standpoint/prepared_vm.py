"""Owner-private registrations for supervised Linux guests with Unix consoles.

The console template expands {preparation_id} to the record's ID. The resulting
absolute socket path replaces {console} in the registered launcher arguments.
The console's directory must already be private to the owner.

The viewer manifest hashes compact ASCII JSON of sorted [path, sha256] pairs.
Paths are relative to the runtime and start with the list name and zero-based
root index, for example "library_dirs/0/libviewer.so".
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import fcntl
import hashlib
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import subprocess
from threading import Lock
from time import monotonic, sleep
from weakref import ReferenceType, ref

from standpoint.session import ENV, digest, identifier, json_bytes

SCHEMA = "standpoint.prepared-vm/v1"
_RECORD_LIMIT = 64 << 10
_ORIGIN_LIMIT = 16 << 10
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_RUNTIME_UNSAFE = "VM_VIEWER_RUNTIME_UNSAFE"


class PreparedVmError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class LauncherReceipt:
    argv: tuple[str, ...]
    sha256: str
    pid: int
    birth: int


@dataclass(frozen=True)
class ViewerRuntime:
    library_dirs: tuple[Path, ...]
    data_dirs: tuple[Path, ...]
    manifest_sha256: str


@dataclass(frozen=True)
class ViewerPin:
    path: Path
    sha256: str
    origin_record: Path
    origin_sha256: str
    runtime: ViewerRuntime | None = None


@dataclass(frozen=True)
class PreparedVmHandle:
    preparation_id: str
    revision: int
    record_digest: str
    console_kind: str
    console_path: Path
    socket_inode: int
    launcher: LauncherReceipt
    viewer: ViewerPin


def record_digest(record):
    return digest(json_bytes({k: v for k, v in record.items() if k != "digest"}, allow_nan=False))


def _require(condition, code):
    if not condition:
        raise PreparedVmError(code)


def _path(value):
    if isinstance(value, str) and value.startswith("/") and not any(ord(ch) < 32 for ch in value):
        path = Path(value)
        if path.anchor == "/" and str(path) == value and ".." not in path.parts:
            return path
    raise PreparedVmError("VM_PATH_INVALID")


@contextmanager
def _directory(path):
    fd = os.open("/", _DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            next_fd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def _private(fd, mode, code):
    info = os.fstat(fd)
    _require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode, code)
    if mode == 0o600:
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, code)


@contextmanager
def _private_directory(path, code, *, missing=None):
    with ExitStack() as stack:
        try:
            directory = stack.enter_context(_directory(path))
        except FileNotFoundError as error:
            raise PreparedVmError(missing or code) from error
        except OSError as error:
            raise PreparedVmError(code) from error
        _private(directory, 0o700, code)
        yield directory


def _unique_pairs(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate key")
    return value


def _json(raw, code):
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs)
    except (ValueError, RecursionError) as error:
        raise PreparedVmError(code) from error


def _fields(row, keys, code="VM_RECORD_INVALID"):
    _require(isinstance(row, dict) and row.keys() == set(keys.split()), code)


def _pin_text(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)


def _runtime_pin(row):
    _fields(row, "library_dirs data_dirs manifest_sha256")
    library, data, pin = (row[key] for key in ("library_dirs", "data_dirs", "manifest_sha256"))
    _require(_pin_text(pin) and isinstance(library, list) and isinstance(data, list), "VM_RECORD_INVALID")
    # The dynamic loader expands dollar tokens and splits on both separators.
    _require(all(isinstance(value, str) and not any(ch in value for ch in ":;$")
                 for value in library + data), "VM_PATH_INVALID")
    return ViewerRuntime(tuple(map(_path, library)), tuple(map(_path, data)), pin)


def _read_record(directory, name):
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=directory)
    except FileNotFoundError as error:
        raise PreparedVmError("VM_NOT_REGISTERED") from error
    except OSError as error:
        raise PreparedVmError("VM_RECORD_UNSAFE") from error
    try:
        with os.fdopen(fd, "rb") as stream:
            _private(stream.fileno(), 0o600, "VM_RECORD_UNSAFE")
            raw = stream.read(_RECORD_LIMIT + 1)
    except OSError as error:
        raise PreparedVmError("VM_RECORD_UNSAFE") from error
    _require(len(raw) <= _RECORD_LIMIT, "VM_RECORD_INVALID")
    return _json(raw, "VM_RECORD_INVALID")


def _registration(directory, preparation_id):
    _require(identifier(preparation_id), "VM_PREPARATION_ID_INVALID")
    row = _read_record(directory, preparation_id + ".json")
    _fields(row, "schema id label revision digest launch assets console readiness viewer")
    _require(row["schema"] == SCHEMA and row["id"] == preparation_id and
             isinstance(row["label"], str) and row["label"].strip() and
             type(row["revision"]) is int and row["revision"] > 0 and
             _pin_text(row["digest"]), "VM_RECORD_INVALID")
    try:
        actual_digest = record_digest(row)
    except (ValueError, RecursionError) as error:
        raise PreparedVmError("VM_RECORD_INVALID") from error
    _require(compare_digest(row["digest"], actual_digest), "VM_RECORD_DIGEST_MISMATCH")

    launch, console, readiness, viewer = (row[key] for key in ("launch", "console", "readiness", "viewer"))
    _fields(launch, "argv mode sha256")
    _fields(console, "kind socket_template")
    _fields(readiness, "kind timeout_ms")
    viewer_fields = "kind path sha256 origin_record origin_sha256"
    has_runtime = isinstance(viewer, dict) and "runtime" in viewer
    _fields(viewer, viewer_fields + (" runtime" if has_runtime else ""))
    if has_runtime:
        _runtime_pin(viewer["runtime"])
    argv = launch["argv"]
    _require(launch["mode"] == "supervised" and isinstance(argv, list) and argv and
             all(isinstance(arg, str) and "\0" not in arg for arg in argv) and
             sum(arg.count("{console}") for arg in argv[1:]) == 1 and
             _pin_text(launch["sha256"]), "VM_RECORD_INVALID")
    _path(argv[0])
    _require(console["kind"] in ("vnc", "spice") and isinstance(console["socket_template"], str),
             "VM_RECORD_INVALID")
    socket_path = _path(console["socket_template"].replace("{preparation_id}", preparation_id))
    _require(socket_path.name and len(os.fsencode(socket_path)) < 108 and
             "{" not in str(socket_path) and "}" not in str(socket_path), "VM_PATH_INVALID")
    _require(readiness["kind"] == "launcher_receipt" and type(readiness["timeout_ms"]) is int and
             0 < readiness["timeout_ms"] <= 60_000, "VM_RECORD_INVALID")
    _require(viewer["kind"] == "remote-viewer" and _pin_text(viewer["sha256"]) and
             _pin_text(viewer["origin_sha256"]), "VM_RECORD_INVALID")
    _path(viewer["path"])
    _path(viewer["origin_record"])
    _require(isinstance(row["assets"], list), "VM_RECORD_INVALID")
    for asset in row["assets"]:
        _fields(asset, "path sha256")
        _require(_pin_text(asset["sha256"]), "VM_RECORD_INVALID")
        _path(asset["path"])
    return row, socket_path


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _runtime_entries(directory, prefix, entries):
    info = os.fstat(directory)
    _require(info.st_uid == os.getuid() and not info.st_mode & 0o022, _RUNTIME_UNSAFE)
    for name in os.listdir(directory):
        relative = f"{prefix}/{name}"
        entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if stat.S_ISDIR(entry.st_mode):
            child = os.open(name, _DIR_FLAGS, dir_fd=directory)
            try:
                _require(_stamp(entry) == _stamp(os.fstat(child)), "VM_PIN_MISMATCH")
                _runtime_entries(child, relative, entries)
            finally:
                os.close(child)
        else:
            _require(stat.S_ISREG(entry.st_mode) and entry.st_uid == os.getuid() and
                     not entry.st_mode & 0o022, _RUNTIME_UNSAFE)
            with os.fdopen(os.open(name, _FILE_FLAGS, dir_fd=directory), "rb") as stream:
                _require(_stamp(entry) == _stamp(os.fstat(stream.fileno())), "VM_PIN_MISMATCH")
                entries.append((relative, hashlib.file_digest(stream, "sha256").hexdigest()))
                _require(_stamp(entry) == _stamp(os.fstat(stream.fileno())), "VM_PIN_MISMATCH")
        _require(_stamp(entry) == _stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)),
                 "VM_PIN_MISMATCH")
    _require(_stamp(info) == _stamp(os.fstat(directory)), "VM_PIN_MISMATCH")


def _verify_runtime(runtime):
    entries = []
    try:
        for kind in ("library_dirs", "data_dirs"):
            for index, path in enumerate(getattr(runtime, kind)):
                with _directory(path) as directory:
                    info = os.fstat(directory)
                    _runtime_entries(directory, f"{kind}/{index}", entries)
                    _require(_stamp(info) == _stamp(os.stat(path, follow_symlinks=False)), "VM_PIN_MISMATCH")
    except (OSError, RecursionError) as error:
        raise PreparedVmError(_RUNTIME_UNSAFE) from error
    manifest = json.dumps(sorted(entries), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    _require(compare_digest(digest(manifest), runtime.manifest_sha256), "VM_PIN_MISMATCH")


@contextmanager
def _pinned(path, expected, *, executable=False, limit=None):
    path = _path(path)
    with ExitStack() as stack:
        try:
            with _directory(path.parent) as directory:
                stream = stack.enter_context(os.fdopen(os.open(path.name, _FILE_FLAGS, dir_fd=directory), "rb"))
                info = os.fstat(stream.fileno())
                _require(stat.S_ISREG(info.st_mode) and (not executable or info.st_mode & 0o111),
                         "VM_PIN_UNSAFE")
                raw = stream.read(limit + 1) if limit is not None else None
                if raw is not None:
                    _require(len(raw) <= limit, "VM_PIN_UNSAFE")
                actual = digest(raw) if raw is not None else hashlib.file_digest(stream, "sha256").hexdigest()
                current = os.stat(path, follow_symlinks=False)
                _require(_stamp(info) == _stamp(os.fstat(stream.fileno())) == _stamp(current) and
                         compare_digest(actual, expected), "VM_PIN_MISMATCH")
        except OSError as error:
            raise PreparedVmError("VM_PIN_UNAVAILABLE") from error
        yield stream.fileno(), raw


@contextmanager
def _verify_pins(row):
    viewer = row["viewer"]
    origin_error = "VM_VIEWER_ORIGIN_MISMATCH"
    for asset in row["assets"]:
        with _pinned(asset["path"], asset["sha256"]):
            pass
    with _pinned(viewer["path"], viewer["sha256"], executable=True):
        pass
    with _pinned(viewer["origin_record"], viewer["origin_sha256"], limit=_ORIGIN_LIMIT) as (_, raw):
        origin = _json(raw, origin_error)
        _fields(origin, "schema executable sha256 origin", origin_error)
        _fields(origin["origin"], "package version source", origin_error)
        try:
            origin_fields_valid = all(isinstance(value, str) and 0 < len(value.encode()) <= 512
                                      for value in origin["origin"].values())
        except UnicodeError as error:
            raise PreparedVmError(origin_error) from error
        _require(origin["schema"] == "standpoint.viewer-origin/v1" and origin["executable"] == viewer["path"] and
                 origin["sha256"] == viewer["sha256"] and origin_fields_valid, origin_error)
    runtime = _runtime_pin(viewer["runtime"]) if "runtime" in viewer else None
    if runtime is not None:
        _verify_runtime(runtime)
    with _pinned(row["launch"]["argv"][0], row["launch"]["sha256"], executable=True) as (fd, _):
        yield fd, runtime


def _birth(pid):
    try:
        return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])
    except FileNotFoundError:
        return None


def _listeners(path):
    inodes = set()
    for line in Path("/proc/net/unix").read_text().splitlines():
        fields = line.split(maxsplit=7)
        if len(fields) == 8 and fields[7] == str(path) and fields[4] == "0001" and int(fields[3], 16) & 0x10000:
            inodes.add(int(fields[6]))
    return inodes


def _socket_stat(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _file_id(info):
    return info.st_dev, info.st_ino


@dataclass
class _Reservation:
    resources: ExitStack
    path: Path
    directory: int
    lease: int
    owner: ReferenceType
    proc: subprocess.Popen | None = None
    birth: int | None = None
    pidfd: int | None = None
    socket_file: tuple[int, int] | None = None
    handle: PreparedVmHandle | None = None
    quarantined: bool = False
    guard: Lock = field(default_factory=Lock)

    def record_custody(self, data):
        # A partial or interrupted update is read as unresolved. Never
        # truncate the file to zero before recording the launcher identity.
        if os.pwrite(self.lease, data, 0) != len(data):
            raise OSError("incomplete VM custody record")
        os.ftruncate(self.lease, len(data))
        os.fsync(self.lease)

    def clear_custody(self):
        os.ftruncate(self.lease, 0)
        os.fsync(self.lease)

    def console_inode(self, timeout):
        info = _socket_stat(self.directory, self.path.name)
        if info is None or not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            return None
        try:
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(timeout)
                probe.connect(str(self.path))
                peer_pid, peer_uid, _ = struct.unpack("3i", probe.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        except (ConnectionRefusedError, FileNotFoundError, TimeoutError, BlockingIOError):
            return None
        _require(peer_pid == self.proc.pid and peer_uid == os.getuid(), "VM_IDENTITY_UNPROVED")
        inodes = _listeners(self.path)
        if len(inodes) != 1 or _birth(self.proc.pid) != self.birth:
            return None
        inode, = inodes
        for fd in Path(f"/proc/{self.proc.pid}/fd").iterdir():
            try:
                target = os.readlink(fd)
            except FileNotFoundError:
                continue
            if target == f"socket:[{inode}]":
                current = _socket_stat(self.directory, self.path.name)
                if current is not None and _file_id(info) == _file_id(current):
                    self.socket_file = _file_id(info)
                    return inode
        return None

    def stop(self):
        if self.proc.poll() is None:
            _require(_birth(self.proc.pid) == self.birth and self.birth is not None, "CLEANUP_UNPROVED")
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    if self.pidfd is not None:
                        signal.pidfd_send_signal(self.pidfd, sig)
                    else:
                        # pidfd setup can fail after spawn. This is still our unreaped child.
                        self.proc.send_signal(sig)
                except ProcessLookupError:
                    pass
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    continue
                break
        observed_birth = _birth(self.proc.pid)
        _require(self.proc.returncode is not None and (observed_birth is None or
                 self.birth is not None and observed_birth != self.birth), "CLEANUP_UNPROVED")
        _require(not _listeners(self.path), "CLEANUP_UNPROVED")
        info = _socket_stat(self.directory, self.path.name)
        if info is not None:
            _require(stat.S_ISSOCK(info.st_mode) and _file_id(info) == self.socket_file, "CLEANUP_UNPROVED")
            os.unlink(self.path.name, dir_fd=self.directory)
        _require(_socket_stat(self.directory, self.path.name) is None and
                 _socket_stat(None, self.path) is None and not _listeners(self.path), "CLEANUP_UNPROVED")


class PreparedVmRegistry:
    """List checked registrations, reserve a guest and release the returned handle."""

    # A failed open returns no handle and its allocation can be discarded.
    # Keep the live ExitStack and pidfd reachable independently of callers.
    _reservations = {}
    _lock = Lock()

    def __init__(self):
        config = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        self._root = _path(config) / "standpoint" / "vms"

    def _registry(self):
        return _private_directory(self._root, "VM_REGISTRY_UNSAFE", missing="VM_NOT_REGISTERED")

    def list(self):
        candidates, invalid = [], []
        try:
            with self._registry() as directory:
                for name in sorted(os.listdir(directory)):
                    if not name.endswith(".json"):
                        continue
                    preparation_id = name[:-5]
                    try:
                        row, path = _registration(directory, preparation_id)
                        with _private_directory(path.parent, "VM_CONSOLE_UNSAFE"), _verify_pins(row):
                            pass
                        candidates.append({
                            "preparation_id": preparation_id, "label": row["label"],
                            "revision": row["revision"], "digest": row["digest"],
                        })
                    except PreparedVmError as error:
                        invalid.append({"preparation_id": preparation_id, "code": error.code})
        except PreparedVmError as error:
            if error.code != "VM_NOT_REGISTERED":
                invalid.append({"preparation_id": None, "code": error.code})
        return {"candidates": candidates, "invalid": invalid}

    @staticmethod
    def _lease(resources, directory, preparation_id):
        try:
            fd = os.open(f".{preparation_id}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW |
                         os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=directory)
        except OSError as error:
            raise PreparedVmError("VM_LOCK_UNSAFE") from error
        resources.callback(os.close, fd)
        _private(fd, 0o600, "VM_LOCK_UNSAFE")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise PreparedVmError("VM_RESERVED") from error
        try:
            data = os.pread(fd, _RECORD_LIMIT + 1, 0)
            if data:
                # The flock alone goes away on process death. Recover only
                # when the recorded launcher identity and console are absent.
                _require(len(data) <= _RECORD_LIMIT, "VM_RESERVED")
                row = _json(data, "VM_RESERVED")
                _require(isinstance(row, list) and len(row) == 3, "VM_RESERVED")
                pid, birth, console = row
                _require(type(pid) is int and 0 < pid <= 2**31 - 1 and
                         type(birth) is int and birth >= 0, "VM_RESERVED")
                path = _path(console)
                _require(_birth(pid) != birth and _socket_stat(None, path) is None and
                         not _listeners(path), "VM_RESERVED")
        except (OSError, PreparedVmError) as error:
            raise PreparedVmError("VM_RESERVED") from error
        os.fsync(directory)
        return fd

    def _lookup(self, key):
        with self._lock:
            return self._reservations.get(key)

    def _discard(self, key, reservation):
        with self._lock:
            reservation.resources.close()
            if self._reservations.get(key) is reservation:
                del self._reservations[key]

    def _finish(self, key, reservation):
        try:
            reservation.stop()
            reservation.clear_custody()
        except BaseException as error:
            reservation.quarantined = True
            if isinstance(error, (OSError, PreparedVmError)):
                raise PreparedVmError("CLEANUP_UNPROVED") from error
            raise
        self._discard(key, reservation)

    def _recover_quarantine(self, key):
        reservation = self._lookup(key)
        if reservation is None:
            return
        with reservation.guard:
            if self._lookup(key) is not reservation:
                return
            _require(reservation.quarantined, "VM_RESERVED")
            # Only the originating registry may retry signalling a launcher
            # from a failed open. Competitors can verify an already dead one.
            owner = reservation.owner()
            if owner is self and reservation.handle is None:
                self._finish(key, reservation)
                return
            _require(reservation.handle is None or owner is None, "VM_RESERVED")
            _require(reservation.proc.poll() is not None, "VM_RESERVED")
            try:
                self._finish(key, reservation)
            except PreparedVmError as error:
                raise PreparedVmError("VM_RESERVED") from error

    def reserve(self, preparation_id, revision):
        resources = ExitStack()
        reservation = None
        try:
            with self._registry() as directory:
                row, path = _registration(directory, preparation_id)
                _require(type(revision) is int and row["revision"] == revision, "VM_REVISION_MISMATCH")
                key = self._root, preparation_id
                self._recover_quarantine(key)
                lease = self._lease(resources, directory, preparation_id)
            console_directory = resources.enter_context(_private_directory(path.parent, "VM_CONSOLE_UNSAFE"))
            reservation = _Reservation(resources, path, console_directory, lease, ref(self))
            argv = (row["launch"]["argv"][0], *(
                part.replace("{console}", str(path)) for part in row["launch"]["argv"][1:]
            ))
            with _verify_pins(row) as (launcher_fd, runtime):
                _require(_file_id(os.stat(path.parent, follow_symlinks=False)) ==
                         _file_id(os.fstat(console_directory)), "VM_CONSOLE_UNSAFE")
                _require(_socket_stat(console_directory, path.name) is None and not _listeners(path),
                         "VM_CONSOLE_IN_USE")
                # The executed file is the same open file whose bytes were hashed.
                reservation.record_custody(b"pending")
                with self._lock:
                    self._reservations[key] = reservation
                try:
                    reservation.proc = subprocess.Popen(
                        argv, executable=f"/proc/self/fd/{launcher_fd}", pass_fds=(launcher_fd,),
                        cwd=path.parent, env=dict(ENV, HOME=str(path.parent)), start_new_session=True,
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                except OSError:
                    reservation.clear_custody()
                    raise
                reservation.birth = _birth(reservation.proc.pid)
                _require(reservation.birth is not None, "VM_IDENTITY_UNPROVED")
                reservation.record_custody(json_bytes([reservation.proc.pid, reservation.birth, str(path)]))
            reservation.pidfd = os.pidfd_open(reservation.proc.pid)
            resources.callback(os.close, reservation.pidfd)
            deadline = monotonic() + row["readiness"]["timeout_ms"] / 1000
            while (remaining := deadline - monotonic()) > 0:
                _require(reservation.proc.poll() is None, "VM_LAUNCH_EXITED")
                inode = reservation.console_inode(min(0.05, remaining))
                if inode is not None:
                    receipt = LauncherReceipt(argv, row["launch"]["sha256"], reservation.proc.pid, reservation.birth)
                    pin = row["viewer"]
                    viewer = ViewerPin(Path(pin["path"]), pin["sha256"], Path(pin["origin_record"]),
                                       pin["origin_sha256"], runtime)
                    handle = PreparedVmHandle(preparation_id, revision, row["digest"], row["console"]["kind"], path,
                                              inode, receipt, viewer)
                    reservation.handle = handle
                    return handle
                sleep(min(0.05, max(0, deadline - monotonic())))
            raise PreparedVmError("VM_READINESS_TIMEOUT")
        except BaseException as error:
            if reservation is None:
                resources.close()
            elif reservation.proc is None:
                self._discard(key, reservation)
            else:
                with reservation.guard:
                    self._finish(key, reservation)
            if isinstance(error, OSError):
                raise PreparedVmError("VM_LAUNCH_UNAVAILABLE") from error
            raise

    def release(self, handle):
        _require(isinstance(handle, PreparedVmHandle), "VM_HANDLE_UNOWNED")
        key = self._root, handle.preparation_id
        reservation = self._lookup(key)
        _require(reservation is not None and reservation.owner() is self and reservation.handle is handle,
                 "VM_HANDLE_UNOWNED")
        with reservation.guard:
            _require(self._lookup(key) is reservation, "VM_HANDLE_UNOWNED")
            self._finish(key, reservation)
        return {
            "status": "CLOSED", "pid": handle.launcher.pid, "birth": handle.launcher.birth,
            "exit_code": reservation.proc.returncode, "guest_absent": True, "console_absent": True,
        }
