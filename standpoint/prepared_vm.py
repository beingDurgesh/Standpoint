"""Owner-private registrations for supervised Linux guests.

The console template expands {preparation_id} to the record's ID. The resulting
absolute socket path replaces {console} in the registered launcher arguments.
The console's directory must already be private to the owner.

A serial record omits the viewer and selects protocol standpoint-line/v1.
The QEMU argv contains qemu-system-aarch64 or qemu-system-x86_64 and the
-accel, -kernel and -initrd pairs in that order. These profiles use virt/ttyAMA0
and q35/ttyS0, respectively. A Firecracker launch sets backend to "firecracker",
names only the executable in argv and gives absolute kernel and initrd paths.
Optional drives are absolute paths to pinned read-only images. Optional
network_interfaces are names of preconfigured host TAP devices. Every image
must have an assets entry. Firecracker requires KVM.

The guest prints SP-READY after initialization.
Host requests are LF-terminated records containing T, nonce, and line text
or K, nonce, and a Return, Ctrl+C or Ctrl+D byte, separated by spaces.
SP-ECHO returns the nonce and the exact typed line. SP-DONE returns the nonce
and exit status. SP-CLEAR returns the nonce after discarding a line. Exit
and clear proofs require a subsequent SP-READY. Ctrl+D at an empty prompt
requires the owned launcher to exit cleanly and be reaped. SP-OUT and SP-COUNT
carry nonce-bound fixture readback. The projection discards unsolicited output.
On Firecracker close the supervisor sends a private Ctrl+D record to request
guest poweroff, then uses the launcher identity to stop an unresponsive guest.

The viewer manifest hashes compact ASCII JSON of sorted [path, sha256] pairs.
Paths are relative to the runtime and start with the list name and zero-based
root index, for example "library_dirs/0/libviewer.so".
"""

from collections import deque
from contextlib import ExitStack, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
import fcntl
import hashlib
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
from threading import Lock
from time import monotonic, sleep
import tty
from uuid import uuid4
from weakref import ReferenceType, ref

from standpoint.session import ENV, digest, identifier, json_bytes

SCHEMA = "standpoint.prepared-vm/v1"
_RECORD_LIMIT = 64 << 10
_ORIGIN_LIMIT = 16 << 10
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_RUNTIME_UNSAFE = "VM_VIEWER_RUNTIME_UNSAFE"
SERIAL_PROTOCOL = "standpoint-line/v1"
SERIAL_KEYS = {"enter": b"\r", "return": b"\r", "ctrl+c": b"\x03", "ctrl+d": b"\x04"}
_SERIAL_TEXT = re.compile(r"(?:echo [0-9a-f]{16,64}|count|true|false)")
_QEMU_SERIAL_PROFILES = {
    "qemu-system-aarch64": ("virt", "ttyAMA0"),
    "qemu-system-x86_64": ("q35", "ttyS0"),
}
_SCREEN_LINES = 12
_SCREEN_BYTES = 448
_TAP_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")


def serial_action_allowed(action):
    kind = action["kind"]
    if kind == "type":
        return _SERIAL_TEXT.fullmatch(action["text"]) is not None
    return kind == "key" and action["keysym"].lower() in SERIAL_KEYS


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
    console_path: Path | None
    socket_inode: int | None
    launcher: LauncherReceipt
    viewer: ViewerPin | None
    serial: "_SerialConsole | _NativeSerial | None" = None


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
    console = row.get("console") if isinstance(row, dict) else None
    serial = isinstance(console, dict) and console.get("kind") == "serial"
    _fields(row, "schema id label revision digest launch assets console readiness" + ("" if serial else " viewer"))
    _require(row["schema"] == SCHEMA and row["id"] == preparation_id and
             isinstance(row["label"], str) and row["label"].strip() and
             type(row["revision"]) is int and row["revision"] > 0 and
             _pin_text(row["digest"]), "VM_RECORD_INVALID")
    try:
        actual_digest = record_digest(row)
    except (ValueError, RecursionError) as error:
        raise PreparedVmError("VM_RECORD_INVALID") from error
    _require(compare_digest(row["digest"], actual_digest), "VM_RECORD_DIGEST_MISMATCH")

    launch, readiness = row["launch"], row["readiness"]
    firecracker = serial and isinstance(launch, dict) and launch.get("backend") == "firecracker"
    launch_fields = "argv mode sha256"
    if firecracker:
        launch_fields += " backend kernel initrd"
        for field in ("drives", "network_interfaces"):
            if field in launch:
                launch_fields += " " + field
    _fields(launch, launch_fields)
    argv = launch["argv"]
    _require(launch["mode"] == "supervised" and isinstance(argv, list) and argv and
             all(isinstance(arg, str) and "\0" not in arg for arg in argv) and
             _pin_text(launch["sha256"]), "VM_RECORD_INVALID")
    _path(argv[0])
    _fields(readiness, "kind timeout_ms")
    _require(type(readiness["timeout_ms"]) is int and 0 < readiness["timeout_ms"] <= 60_000,
             "VM_RECORD_INVALID")
    _require(isinstance(row["assets"], list), "VM_RECORD_INVALID")
    for asset in row["assets"]:
        _fields(asset, "path sha256")
        _require(_pin_text(asset["sha256"]), "VM_RECORD_INVALID")
        _path(asset["path"])
    if serial:
        _fields(console, "kind protocol")
        _require(console["protocol"] == SERIAL_PROTOCOL and readiness["kind"] == "serial_prompt",
                 "VM_RECORD_INVALID")
        if firecracker:
            drives = launch.get("drives", [])
            interfaces = launch.get("network_interfaces", [])
            _require(len(argv) == 1 and isinstance(drives, list) and isinstance(interfaces, list) and
                     all(isinstance(name, str) and _TAP_NAME.fullmatch(name) for name in interfaces) and
                     len(set(interfaces)) == len(interfaces), "VM_RECORD_INVALID")
            images = [launch["kernel"], launch["initrd"], *drives]
            for image in images:
                _path(image)
        else:
            _require(Path(argv[0]).name in _QEMU_SERIAL_PROFILES and len(argv) == 7
                     and argv[1] == "-accel" and argv[2] in {"kvm", "tcg"}
                     and argv[3::2] == ["-kernel", "-initrd"], "VM_RECORD_INVALID")
            images = argv[4::2]
        _require(len(set(images)) == len(images) and sorted(images) == sorted(a["path"] for a in row["assets"]),
                 "VM_RECORD_INVALID")
        return row, None
    _fields(console, "kind socket_template")
    viewer = row["viewer"]
    viewer_fields = "kind path sha256 origin_record origin_sha256"
    has_runtime = isinstance(viewer, dict) and "runtime" in viewer
    _fields(viewer, viewer_fields + (" runtime" if has_runtime else ""))
    if has_runtime:
        _runtime_pin(viewer["runtime"])
    _require(sum(arg.count("{console}") for arg in argv[1:]) == 1, "VM_RECORD_INVALID")
    _require(console["kind"] in ("vnc", "spice") and isinstance(console["socket_template"], str),
             "VM_RECORD_INVALID")
    socket_path = _path(console["socket_template"].replace("{preparation_id}", preparation_id))
    _require(socket_path.name and len(os.fsencode(socket_path)) < 108 and
             "{" not in str(socket_path) and "}" not in str(socket_path), "VM_PATH_INVALID")
    _require(readiness["kind"] == "launcher_receipt", "VM_RECORD_INVALID")
    _require(viewer["kind"] == "remote-viewer" and _pin_text(viewer["sha256"]) and
             _pin_text(viewer["origin_sha256"]), "VM_RECORD_INVALID")
    _path(viewer["path"])
    _path(viewer["origin_record"])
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
    if row["console"]["kind"] == "serial":
        with ExitStack() as stack:
            assets = {asset["path"]: stack.enter_context(_pinned(asset["path"], asset["sha256"]))[0]
                      for asset in row["assets"]}
            fd, _ = stack.enter_context(_pinned(row["launch"]["argv"][0], row["launch"]["sha256"], executable=True))
            yield fd, None, assets
        return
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
        yield fd, runtime, {}


def _require_kvm():
    try:
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            # KVM_GET_API_VERSION is _IO(KVMIO, 0x00).
            _require(stat.S_ISCHR(os.fstat(fd).st_mode) and fcntl.ioctl(fd, 0xAE00) == 12,
                     "kvm_unavailable")
        finally:
            os.close(fd)
    except OSError as error:
        raise PreparedVmError("kvm_unavailable") from error


def _check_accelerator(launch):
    argv = launch["argv"]
    if launch.get("backend") == "firecracker" or ("-accel", "kvm") in zip(argv[1:], argv[2:]):
        _require_kvm()


def _serial_launch(launch, assets, home, resources):
    registered = launch["argv"]
    paths = {path: f"/proc/self/fd/{fd}" for path, fd in assets.items()}
    if launch.get("backend") == "firecracker":
        home = Path(resources.enter_context(TemporaryDirectory(prefix=".firecracker-", dir=home)))
        config = {
            "boot-source": {
                "kernel_image_path": paths[launch["kernel"]],
                "initrd_path": paths[launch["initrd"]],
                "boot_args": "console=ttyS0 reboot=k panic=1 rdinit=/init quiet",
            },
            "machine-config": {"vcpu_count": 1, "mem_size_mib": 128},
            "drives": [
                {"drive_id": f"drive{index}", "path_on_host": paths[path],
                 "is_root_device": False, "is_read_only": True}
                for index, path in enumerate(launch.get("drives", []))
            ],
            "network-interfaces": [
                {"iface_id": f"eth{index}", "host_dev_name": name}
                for index, name in enumerate(launch.get("network_interfaces", []))
            ],
        }
        config_path = home / "vm.json"
        fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(json_bytes(config))
        return (registered[0], "--no-api", "--config-file", str(config_path)), home
    qemu, _, accel, _, kernel, _, initrd = registered
    machine, console = _QEMU_SERIAL_PROFILES[Path(qemu).name]
    return (qemu, "-no-user-config", "-machine", machine, "-accel", accel,
            "-cpu", "host" if accel == "kvm" else "max", "-m", "512",
            "-nodefaults", "-display", "none", "-nic", "none", "-monitor", "none",
            "-chardev", "stdio,id=console,signal=off", "-serial", "chardev:console",
            "-kernel", paths[kernel], "-initrd", paths[initrd],
            "-append", f"console={console} quiet rdinit=/init"), home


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


class _SerialConsole:
    def __init__(self):
        self.lock = Lock()
        self.master, self.slave = os.openpty()
        try:
            self.path = Path(os.ttyname(self.slave))
            self.slave_id = _file_id(os.fstat(self.slave))
            tty.setraw(self.slave)
            os.set_blocking(self.master, False)
        except BaseException:
            os.close(self.slave)
            os.close(self.master)
            raise
        self.proc = self.birth = self.pidfd = None
        self.generation = uuid4().hex
        self.sequence = 0
        self.ready = self.fenced = False
        self.line = None
        self.fragment = b""
        self.discard_line = False
        self.screen = deque(maxlen=_SCREEN_LINES)

    def close_slave(self):
        if self.slave is not None:
            os.close(self.slave)
            self.slave = None

    def close(self):
        with self.lock:
            self.fenced = True
            self.close_slave()
            # A duplicated supervisor slave must be detected before devpts
            # removes its name when the final master is closed.
            for entry in Path("/proc/self/fd").iterdir():
                try:
                    same = os.readlink(entry) == str(self.path) and _file_id(entry.stat()) == self.slave_id
                except FileNotFoundError:
                    continue
                _require(not same, "CLEANUP_UNPROVED")
            if self.master is not None:
                _require(self._owns_master(), "CLEANUP_UNPROVED")
                os.close(self.master)
                self.master = None
            _require(_socket_stat(None, self.path) is None, "CLEANUP_UNPROVED")

    def _owns_master(self):
        if self.master is None:
            return False
        try:
            lines = Path(f"/proc/self/fdinfo/{self.master}").read_text().splitlines()
        except OSError:
            return False
        return f"tty-index:\t{self.path.name}" in lines

    def owns_channel(self):
        if not self._owns_master():
            return False
        if self.proc is None or self.proc.poll() is not None or _birth(self.proc.pid) != self.birth:
            return False
        try:
            fds = Path(f"/proc/{self.proc.pid}/fd")
            return all(_file_id((fds / fd).stat()) == self.slave_id for fd in ("0", "1"))
        except OSError:
            return False

    def _check(self):
        if not self.fenced and not self.owns_channel():
            self.fenced = True
        return not self.fenced

    def _project(self, line):
        self.screen.append(line)
        while sum(len(row) + 1 for row in self.screen) > _SCREEN_BYTES:
            self.screen.popleft()

    def _interpret(self, line, action, nonce, proof):
        if line == b"SP-READY":
            # After a control key the prompt alone proves no transition.
            if action is None or proof:
                self.ready = True
                if not self.screen or self.screen[-1] != "guest>":
                    self._project("guest>")
            return
        if action is None or proof:
            return
        tag, _, body = line.partition(b" ")
        challenge, _, value = body.partition(b" ")
        if challenge != nonce:
            return
        if action["kind"] == "type":
            text = action["text"]
            if tag == b"SP-ECHO" and value == text.encode("ascii"):
                self.line = text
                self._project(text)
                proof.update(kind="guest-serial-echo", value_sha256=digest(value))
            return
        key = action["keysym"].lower()
        if SERIAL_KEYS[key] == b"\r":
            if tag == b"SP-OUT" and self.line and self.line.startswith("echo ") and value == self.line[5:].encode():
                self._project(self.line[5:])
            if tag == b"SP-COUNT" and self.line == "count" and re.fullmatch(rb"[0-9]{1,9}", value):
                self._project("executions " + value.decode("ascii"))
            if tag == b"SP-DONE" and re.fullmatch(rb"(?:0|[1-9][0-9]{0,2})", value) and int(value) <= 255:
                self.line = None
                self._project("exit " + value.decode("ascii"))
                proof.update(kind="guest-serial-exit", exit_status=int(value))
        if key == "ctrl+c" and self.line is not None and line == b"SP-CLEAR " + nonce:
            self.line = None
            self._project("^C")
            proof.update(kind="guest-serial-clear")

    def _feed(self, chunk, action, nonce, proof):
        # LF delimits records. Strip only the CR immediately before LF (or
        # the doubled CR emitted by stacked terminal drivers).
        for line in chunk.split(b"\n")[:-1]:
            if not self.discard_line and len(self.fragment) + len(line) <= 512:
                line = self.fragment + line
                line = line[:-2] if line.endswith(b"\r\r") else line.removesuffix(b"\r")
                self._interpret(line, action, nonce, proof)
            self.fragment = b""
            self.discard_line = False
        tail = chunk.rsplit(b"\n", 1)[-1]
        if not self.discard_line:
            if len(self.fragment) + len(tail) <= 512:
                self.fragment += tail
            else:
                self.fragment = b""
                self.discard_line = True

    def _drain(self, action=None, nonce=None, proof=None):
        if not self._check():
            return
        remaining = 64 << 10
        while remaining:
            try:
                chunk = os.read(self.master, min(4096, remaining))
            except BlockingIOError:
                return
            except OSError:
                chunk = b""
            if not chunk:
                self.fenced = True
                return
            remaining -= len(chunk)
            self.sequence += 1
            self._feed(chunk, action, nonce, proof)
        # The next unread byte may invalidate the observed line. Never send
        # input into a continuously flooding or unbounded backlog.
        self.fenced = True

    def snapshot(self):
        with self.lock:
            self._drain()
            return self.sequence, "\n".join(self.screen), self.ready and not self.fenced

    def wait_ready(self, deadline):
        poll = select.poll()
        poll.register(self.master, select.POLLIN)
        if self.pidfd is not None:
            poll.register(self.pidfd, select.POLLIN)
        while monotonic() < deadline:
            _, _, ready = self.snapshot()
            _require(not self.fenced, "VM_LAUNCH_EXITED")
            if ready:
                return
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            events = dict(poll.poll(remaining * 1000))
            if not events:
                break
            _require(not (events.get(self.pidfd, 0) & (select.POLLERR | select.POLLNVAL)),
                     "VM_LAUNCH_EXITED")
        raise PreparedVmError("VM_READINESS_TIMEOUT")

    def request_poweroff(self):
        with self.lock:
            self._drain()
            can_write = self.ready and self._check()
            self.fenced = True
            if not can_write:
                return False
            packet = b"K " + uuid4().hex.encode("ascii") + b" " + SERIAL_KEYS["ctrl+d"] + b"\n"
            try:
                return os.write(self.master, packet) == len(packet)
            except OSError:
                return False

    def _poweroff_effect(self, nonce, deadline):
        # The guest can drop its PTY and input grant before the launcher exits.
        # Once the key has been written, join it to the owned child's exit.
        poll = None
        watch_pty = self.pidfd is not None
        if watch_pty:
            poll = select.poll()
            poll.register(self.pidfd, select.POLLIN)
            poll.register(self.master, select.POLLIN)
        while monotonic() < deadline and self.proc.poll() is None:
            self._drain()
            remaining = deadline - monotonic()
            if remaining <= 0:
                return None
            if poll is None:
                sleep(min(0.02, remaining))
                continue
            if watch_pty and self.fenced:
                # Once the channel is gone, a persistent hangup must not spin.
                poll.unregister(self.master)
                watch_pty = False
            events = dict(poll.poll(remaining * 1000))
            if not events or events.get(self.pidfd, 0) & (select.POLLERR | select.POLLNVAL):
                return None
            if self.pidfd in events:
                break
        if monotonic() < deadline and self.proc.poll() == 0 and _group_absent(self.proc.pid):
            self.sequence += 1
            return dict(kind="guest-serial-poweroff", exit_status=0,
                        nonce=nonce.decode("ascii"), sequence=self.sequence)
        return None

    def perform(self, action, generation, sequence, nonce, cancelled):
        with self.lock:
            self._drain()
            if self.fenced:
                return "fenced", None
            if generation != self.generation or sequence != self.sequence or not self.ready:
                return "stale", None
            typing = action["kind"] == "type"
            key = None if typing else action["keysym"].lower()
            if ((typing or key == "ctrl+d") and self.line is not None
                    or not typing and key != "ctrl+d" and self.line is None):
                return "unavailable", None
            if cancelled.is_set():
                return "cancelled", None
            if not self._check():
                return "fenced", None
            nonce = nonce.encode("ascii")
            verb, payload = ((b"T", action["text"].encode("ascii")) if typing else (b"K", SERIAL_KEYS[key]))
            packet = b" ".join((verb, nonce, payload)) + b"\n"
            try:
                written = os.write(self.master, packet)
            except OSError:
                written = None
            if written != len(packet):
                self.fenced = True
                return "uncertain", None
            if not typing:
                self.ready = False
            deadline = monotonic() + 3
            if key == "ctrl+d":
                proof = self._poweroff_effect(nonce, deadline)
                self.fenced = True
                return "delivered", proof
            proof = {}
            poll = select.poll()
            poll.register(self.master, select.POLLIN)
            while not self.fenced and not cancelled.is_set() and monotonic() < deadline:
                poll.poll(20)
                self._drain(action, nonce, proof)
                if proof and self.ready and self._check():
                    return "delivered", dict(proof, nonce=nonce.decode("ascii"), sequence=self.sequence)
            self.fenced = True
            return "delivered", None


_serial_provider = ContextVar("serial_provider", default=None)


@contextmanager
def serial_provider(factory, ingress_ns):
    """Scope the negotiated extension to this actor's allocation.open call."""
    token = _serial_provider.set((factory, ingress_ns) if factory is not None else None)
    try:
        yield
    finally:
        _serial_provider.reset(token)


class _NativeSerial:
    """VM allocation facade. Rust alone holds the lock, child and PTY."""

    def __init__(self, owner, native):
        self.owner = ref(owner)
        self.native = native
        self.guard = Lock()
        self.resources = ExitStack()
        self.quarantined = self.fenced = False
        self.handle = self.cleanup = self.context = None
        self.pidfd = None

    def start(self, row):
        ready = json.loads(self.native.start())
        self.id = self.generation = ready["generation"]
        pid, birth = ready["pid"], ready["birth"]
        self.pidfd = os.pidfd_open(pid)
        self.resources.callback(os.close, self.pidfd)
        _require(_birth(pid) == birth, "VM_IDENTITY_UNPROVED")
        launcher = LauncherReceipt(tuple(row["launch"]["argv"]), row["launch"]["sha256"], pid, birth)
        self.handle = PreparedVmHandle(row["id"], row["revision"], row["digest"], "serial",
                                       None, None, launcher, None, self)
        return self.handle

    def bind(self, directory):
        policy = json.loads(self.native.bind(directory))
        room = policy["min_room_ms"]["serial"]
        _require(type(room) is int and room > 0 and policy["evidence_policy"] == "v1", "VM_IDENTITY_UNPROVED")
        self.room = room

    def owns_channel(self):
        try:
            return self.native.status(self.generation) > 0
        except (ValueError, OSError):
            return False

    def status(self):
        epoch = self.native.status(self.generation)
        return json_bytes(dict(session=self.id, host=self.generation, control_epoch=epoch, holder="ai"))

    def snapshot(self):
        snap = json.loads(self.native.snapshot())
        if snap["generation"] != self.generation:
            raise ValueError("foreign serial generation")
        self.context, self.sequence = snap["context"], snap["sequence"]
        self.expires_ns = snap["expires_ns"]
        return self.sequence, snap["text"], True

    def cancel(self, context):
        self.native.cancel(context)

    def negotiate_run(self, host, body, *, ingress_ns):
        if host != self.generation:
            raise ValueError("foreign serial host")
        return self.native.negotiate_run(host, body, ingress_ns=ingress_ns)

    def stop(self):
        try:
            cleanup = json.loads(self.native.close())
        except (ValueError, OSError) as exc:
            raise PreparedVmError("CLEANUP_UNPROVED") from exc
        _require(cleanup.get("guest_absent") is True and cleanup.get("pty_absent") is True,
                 "CLEANUP_UNPROVED")
        self.cleanup = cleanup
        self.handle = None


@dataclass
class _Reservation:
    resources: ExitStack
    path: Path | None
    directory: int
    lease: int
    owner: ReferenceType
    proc: subprocess.Popen | None = None
    birth: int | None = None
    pidfd: int | None = None
    socket_file: tuple[int, int] | None = None
    handle: PreparedVmHandle | None = None
    quarantined: bool = False
    serial: _SerialConsole | None = None
    graceful_serial_stop: bool = False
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
        if self.graceful_serial_stop and self.serial is not None and self.serial.request_poweroff():
            try:
                self.proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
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
        if self.serial is not None:
            _require(_group_absent(self.proc.pid), "CLEANUP_UNPROVED")
            self.serial.close()
            return
        _require(not _listeners(self.path), "CLEANUP_UNPROVED")
        info = _socket_stat(self.directory, self.path.name)
        if info is not None:
            _require(stat.S_ISSOCK(info.st_mode) and _file_id(info) == self.socket_file, "CLEANUP_UNPROVED")
            os.unlink(self.path.name, dir_fd=self.directory)
        _require(_socket_stat(self.directory, self.path.name) is None and
                 _socket_stat(None, self.path) is None and not _listeners(self.path), "CLEANUP_UNPROVED")


def _group_absent(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    return False


class PreparedVmRegistry:
    """List registrations, reserve a guest and release the returned handle."""

    # A failed open returns no handle and its allocation can be discarded.
    # Keep the live ExitStack and pidfd reachable independently of callers.
    _reservations = {}
    _lock = Lock()

    def __init__(self):
        config = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        self._root = _path(config) / "standpoint" / "vms"

    def _registry(self):
        return _private_directory(self._root, "VM_REGISTRY_UNSAFE", missing="VM_NOT_REGISTERED")

    def list(self, *, strict=False):
        """Read registration records only unless strict verification is requested.

        A verified listing is a snapshot. Reserve always rechecks the selected pins.
        """
        strict = bool(strict)
        candidates, invalid = [], []
        try:
            with self._registry() as directory:
                for name in sorted(os.listdir(directory)):
                    if not name.endswith(".json"):
                        continue
                    preparation_id = name[:-5]
                    try:
                        row, path = _registration(directory, preparation_id)
                        if strict:
                            console = _private_directory(path.parent, "VM_CONSOLE_UNSAFE") if path else nullcontext()
                            with console, _verify_pins(row):
                                _check_accelerator(row["launch"])
                        candidates.append({
                            "preparation_id": preparation_id, "label": row["label"],
                            "revision": row["revision"], "digest": row["digest"], "verified": strict,
                        })
                    except PreparedVmError as error:
                        invalid.append({"preparation_id": preparation_id, "code": error.code})
        except PreparedVmError as error:
            if error.code != "VM_NOT_REGISTERED":
                invalid.append({"preparation_id": None, "code": error.code})
        return {"candidates": candidates, "invalid": invalid}

    @staticmethod
    def _lease(resources, directory, preparation_id, *, recover_serial=False):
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
                _require(_birth(pid) != birth, "VM_RESERVED")
                if isinstance(console, dict):
                    _fields(console, "pty", "VM_RESERVED")
                    path = _path(console["pty"])
                    _require(path.parent == Path("/dev/pts") and path.name.isascii() and path.name.isdecimal()
                             and _socket_stat(None, path) is None and _group_absent(pid), "VM_RESERVED")
                    if recover_serial:
                        # The native owner refuses any nonempty marker. Clear
                        # only this exact, independently retired serial claim
                        # while holding the same exclusive registry lock.
                        name = f".{preparation_id}.lock"
                        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                        _require(_file_id(current) == _file_id(os.fstat(fd))
                                 and os.pread(fd, _RECORD_LIMIT + 1, 0) == data, "VM_RESERVED")
                        os.ftruncate(fd, 0)
                        os.fsync(fd)
                else:
                    _require(not recover_serial, "VM_RESERVED")
                    path = _path(console)
                    _require(_socket_stat(None, path) is None and not _listeners(path), "VM_RESERVED")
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
            if not isinstance(reservation, _NativeSerial):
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
            if isinstance(reservation, _NativeSerial):
                _require(owner is None and reservation.pidfd is not None
                         and select.select([reservation.pidfd], [], [], 0)[0], "VM_RESERVED")
            else:
                _require(reservation.proc.poll() is not None, "VM_RESERVED")
            try:
                self._finish(key, reservation)
            except PreparedVmError as error:
                raise PreparedVmError("VM_RESERVED") from error

    def _reserve_native(self, key, row, factory, ingress_ns):
        reservation = None
        try:
            native = factory(self._root, row["id"], row["revision"], row["digest"], ingress_ns)
            reservation = _NativeSerial(self, native)
            with self._lock:
                self._reservations[key] = reservation
            return reservation.start(row)
        except BaseException as exc:
            if reservation is not None:
                with reservation.guard:
                    self._finish(key, reservation)
            if isinstance(exc, (ValueError, OSError, OverflowError)):
                code = getattr(exc, "code", "runtime")
                if code == "deadline":
                    code = "VM_READINESS_TIMEOUT"
                elif not code.startswith("VM_") and code != "kvm_unavailable":
                    code = "VM_LAUNCH_UNAVAILABLE"
                raise PreparedVmError(code) from exc
            raise

    def retry_native_cleanup(self, preparation_id):
        key = self._root, preparation_id
        reservation = self._lookup(key)
        if (isinstance(reservation, _NativeSerial) and reservation.owner() is self
                and reservation.handle is None and reservation.quarantined):
            self._recover_quarantine(key)
            return True
        return False

    def reserve(self, preparation_id, revision):
        resources = ExitStack()
        reservation = None
        try:
            with self._registry() as directory:
                row, path = _registration(directory, preparation_id)
                _require(type(revision) is int and row["revision"] == revision, "VM_REVISION_MISMATCH")
                key = self._root, preparation_id
                self._recover_quarantine(key)
                provider = _serial_provider.get()
                if provider is not None and path is None and row["launch"].get("backend") != "firecracker":
                    # Interpreted launchers have no matching /proc/pid/exe.
                    # Select once from the pinned executable before any lease
                    # or PTY is opened. A native refusal cannot fall through.
                    with _pinned(row["launch"]["argv"][0], row["launch"]["sha256"], executable=True) as (fd, _):
                        if os.pread(fd, 4, 0) == b"\x7fELF":
                            marker = _socket_stat(directory, f".{preparation_id}.lock")
                            if marker is not None and marker.st_size:
                                with ExitStack() as check:
                                    self._lease(check, directory, preparation_id, recover_serial=True)
                            return self._reserve_native(key, row, *provider)
                lease = self._lease(resources, directory, preparation_id)
            home = path.parent if path is not None else self._root
            console_directory = resources.enter_context(_private_directory(home, "VM_CONSOLE_UNSAFE"))
            reservation = _Reservation(resources, path, console_directory, lease, ref(self))
            launch = row["launch"]
            registered = launch["argv"]
            with _verify_pins(row) as (launcher_fd, runtime, asset_fds):
                _require(_file_id(os.stat(home, follow_symlinks=False)) ==
                         _file_id(os.fstat(console_directory)), "VM_CONSOLE_UNSAFE")
                _check_accelerator(launch)
                stdio = subprocess.DEVNULL
                if path is None:
                    argv, home = _serial_launch(launch, asset_fds, home, resources)
                    reservation.graceful_serial_stop = launch.get("backend") == "firecracker"
                    serial = reservation.serial = _SerialConsole()
                    stdio = serial.slave
                else:
                    _require(_socket_stat(console_directory, path.name) is None and not _listeners(path),
                             "VM_CONSOLE_IN_USE")
                    argv = (registered[0], *(part.replace("{console}", str(path)) for part in registered[1:]))
                # The executed file is the same open file whose bytes were hashed.
                reservation.record_custody(b"pending")
                with self._lock:
                    self._reservations[key] = reservation
                try:
                    reservation.proc = subprocess.Popen(
                        argv, executable=f"/proc/self/fd/{launcher_fd}", pass_fds=(launcher_fd, *asset_fds.values()),
                        cwd=home, env=dict(ENV, HOME=str(home)), start_new_session=True,
                        stdin=stdio, stdout=stdio, stderr=subprocess.DEVNULL,
                    )
                except OSError:
                    reservation.clear_custody()
                    raise
                finally:
                    if reservation.serial is not None:
                        reservation.serial.close_slave()
                reservation.birth = _birth(reservation.proc.pid)
                _require(reservation.birth is not None, "VM_IDENTITY_UNPROVED")
                console = str(path) if path is not None else {"pty": str(reservation.serial.path)}
                reservation.record_custody(json_bytes([reservation.proc.pid, reservation.birth, console]))
            reservation.pidfd = os.pidfd_open(reservation.proc.pid)
            resources.callback(os.close, reservation.pidfd)
            deadline = monotonic() + row["readiness"]["timeout_ms"] / 1000
            receipt = LauncherReceipt(argv, row["launch"]["sha256"], reservation.proc.pid, reservation.birth)
            if reservation.serial is not None:
                serial = reservation.serial
                serial.proc, serial.birth, serial.pidfd = reservation.proc, reservation.birth, reservation.pidfd
                serial.wait_ready(deadline)
                reservation.handle = PreparedVmHandle(preparation_id, revision, row["digest"], "serial",
                                                      None, None, receipt, None, serial)
                return reservation.handle
            while (remaining := deadline - monotonic()) > 0:
                _require(reservation.proc.poll() is None, "VM_LAUNCH_EXITED")
                inode = reservation.console_inode(min(0.05, remaining))
                if inode is not None:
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
                try:
                    if reservation.serial is not None:
                        reservation.serial.close()
                finally:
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
        if isinstance(reservation, _NativeSerial):
            return dict(reservation.cleanup, status="CLOSED", pid=handle.launcher.pid,
                        birth=handle.launcher.birth, console_absent=True)
        receipt = {
            "status": "CLOSED", "pid": handle.launcher.pid, "birth": handle.launcher.birth,
            "exit_code": reservation.proc.returncode, "guest_absent": True, "console_absent": True,
        }
        if handle.serial is not None:
            receipt["pty_absent"] = True
        return receipt
