"""Linux session admission and custody over the resident `standpoint-host`.

The standpoint-host owns sessions, frames and input. Only lifecycle and
admission checks originate here.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import errno
import hashlib
import html
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import chain
import json
import logging
import mimetypes
import os
from pathlib import Path
import re
import socket
import sys
import stat
import threading
from urllib.parse import urlsplit
import urllib.request
from uuid import uuid4

from contracts import standpoint_l1 as wire

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT = 100
ENV = {"PATH": os.defpath, "LANG": "C.UTF-8"}


def require(ok, message):
    if not ok:
        raise wire.WireError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value, *, allow_nan=True):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=allow_nan).encode()


def read(path):
    return json.loads(path.read_bytes())


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", value)


class LaunchPrerequisiteError(wire.WireError):
    """Keep local diagnostics separate from the path-free launch reply."""

    def __init__(self, message, reason, next_action, **fields):
        super().__init__(message)
        self.error_detail = {"stage": "allocation", "reason": reason, "next_action": next_action, **fields}


def _private_directory_unavailable(path, error):
    if error.errno == errno.ENOENT:
        return LaunchPrerequisiteError(f"private directory {path} does not exist",
                                       "private_directory_missing", "Provide an existing owner-only directory.")
    return LaunchPrerequisiteError(f"private directory {path} unavailable: {error.strerror}",
                                   "private_directory_unavailable", "Check directory access and ownership.")


def _require_private_mode(path, info):
    mode, uid = stat.S_IMODE(info.st_mode), os.getuid()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or mode != 0o700:
        raise LaunchPrerequisiteError(
            f"private directory {path} must be an owner-only directory owned by uid={uid} with mode=0700 "
            f"(found mode={mode:04o} uid={info.st_uid})",
            "private_prefix_required", "Choose a directory owned by the current user with mode 0700.",
            mode=f"{mode:04o}")


def private_directory(path):
    action = "Choose a canonical absolute directory without symbolic links."
    if not path.is_absolute():
        raise LaunchPrerequisiteError(f"private directory {path} must be absolute", "private_prefix_required", action)
    try:
        info = path.stat()
        canonical = path.resolve(strict=True)
    except OSError as exc:
        raise _private_directory_unavailable(path, exc) from exc
    if canonical != path:
        raise LaunchPrerequisiteError(f"private directory {path} must be canonical", "private_prefix_required", action)
    _require_private_mode(path, info)


def _check_socket_path(path, purpose):
    # Linux sockaddr_un.sun_path holds 108 bytes including the trailing NUL.
    length, limit = len(os.fsencode(path)), 107
    if length > limit:
        raise LaunchPrerequisiteError(
            f"{purpose} path exceeds AF_UNIX limit ({length} > {limit} bytes). Choose a shorter run directory.",
            "af_unix_path_too_long", "Choose a shorter run directory.",
            length_bytes=length, limit_bytes=limit)
    return path


def _host_socket(run_dir):
    return _check_socket_path(run_dir / "host/h.sock", "private socket")


def _display_address(number):
    return f"\0standpoint-display-{number}".encode("ascii")


def _display_paths(number):
    return Path(f"/tmp/.X{number}-lock"), Path(f"/tmp/.X11-unix/X{number}")


def _x_socket_absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        # Linux X11 also binds an abstract socket with the same name.
        abstract = f"@{path}"
        with Path("/proc/net/unix").open() as sockets:
            for line in sockets:
                fields = line.rstrip("\n").split(maxsplit=7)
                if len(fields) == 8 and fields[7] == abstract:
                    return False
        return True
    return False


def _display_blocker(lock, path):
    # A dead PID does not establish that Standpoint created the lock, even at our UID.
    try:
        if not _x_socket_absent(path):
            return "socket"
        try:
            fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
            if stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 32:
                match = re.fullmatch(rb"[ \t]*([1-9][0-9]{0,9})\n?", os.read(fd, 33))
                if match is not None:
                    try:
                        os.kill(int(match[1]), 0)
                    except ProcessLookupError:
                        return "stale_lock"
            return "lock"
        finally:
            os.close(fd)
    except (OSError, OverflowError):
        return "unavailable"


class DisplayRangeExhausted(wire.WireError):
    """All private display numbers in the requested range are occupied."""


@contextmanager
def _reserve_display(numbers=None):
    # The kernel serializes binds across processes. Xvfb still arbitrates
    # against callers outside this namespace and proves the X11 peer itself.
    range_label = " in the explicit display selection"
    if numbers is None:
        first, last = 121, 32767
        range_label = f" in display range {first}-{last}"
        configured = os.environ.get("STANDPOINT_DISPLAY_RANGE")
        if configured is not None:
            message = "invalid STANDPOINT_DISPLAY_RANGE: expected FIRST-LAST with 1 <= FIRST <= LAST <= 32767"
            match = re.fullmatch(r"0*([0-9]{1,5})-0*([0-9]{1,5})", configured)
            require(match is not None, message)
            first, last = map(int, match.groups())
            require(1 <= first <= last <= 32767, message)
            range_label = f" in STANDPOINT_DISPLAY_RANGE={first}-{last}"
        end = last + 1
        start = first + int.from_bytes(os.urandom(2), "big") % (end - first)
        numbers = chain(range(start, end), range(first, start))
    stale = []
    stale_count = 0
    for number in numbers:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as reservation:
            try:
                reservation.bind(_display_address(number))
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
                continue
            blocker = _display_blocker(*_display_paths(number))
            if blocker == "stale_lock":
                stale_count += 1
                if len(stale) < 8:
                    stale.append(f":{number}")
            if blocker is not None:
                continue
            yield f":{number}", reservation
            return
    message = f"no unused private display{range_label} (stale X11 locks: {stale_count}"
    if stale:
        message += f" at {', '.join(stale)}"
    message += ")"
    logging.getLogger(__name__).warning("%s", message)
    raise DisplayRangeExhausted(message)


TASK_FILE_LIMIT = 16 * 1024
FIXTURE_FILE_LIMIT = 1024 * 1024
FIXTURE_TOTAL_LIMIT = 16 * FIXTURE_FILE_LIMIT
FIXTURE_MEMBER_LIMIT = 64
FIXTURE_DECLARATION = "standpoint.json"
FIXTURE_DECLARATION_LIMIT = 4 * 1024
_BROWSER_ASSETS = {".html", ".js", ".css", ".txt", ".svg", ".png", ".jpg",
                   ".jpeg", ".webp", ".gif", ".ico", ".woff", ".woff2"}


def fixture_manifest(files):
    members = [{"path": name, "size": len(data), "sha256": digest(data)}
               for name, data in sorted(files.items())]
    return {"files": members, "sha256": digest(json_bytes(members))}


@contextmanager
def _input_directory(path, label):
    path = path.absolute()
    require(".." not in path.parts, f"{label} path contains '..'")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            try:
                child = os.open(component, flags, dir_fd=fd)
            except OSError as exc:
                raise wire.WireError(f"{label} unavailable or contains a symlink") from exc
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _input_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _input_file(directory, name, limit, label):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except OSError as exc:
        raise wire.WireError(f"{label} unavailable") from exc
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            f"{label} must be a regular file without links")
    require(info.st_size <= limit, f"{label} exceeds {limit} bytes")
    identity = _input_identity(info)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
            require(_input_identity(os.fstat(stream.fileno())) == identity, f"{label} changed during read")
            data = stream.read(info.st_size + 1)
            require(len(data) == info.st_size and _input_identity(os.fstat(stream.fileno())) == identity
                    and _input_identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == identity,
                    f"{label} changed during read")
    except OSError as exc:
        raise wire.WireError(f"{label} unavailable or changed during read") from exc
    return data


def _fixture_snapshot(directory, suffixes, *, program=False, allow_declaration=True):
    files = {}
    size = count = 0
    with os.scandir(directory) as entries:
        for member in entries:
            name = member.name
            declaration = name == FIXTURE_DECLARATION
            counted = not (program and declaration)
            if counted:
                require(count < FIXTURE_MEMBER_LIMIT, f"fixture exceeds {FIXTURE_MEMBER_LIMIT} members")
                count += 1
            if declaration:
                admitted = allow_declaration
            elif program:
                admitted = program_seed_name(name)
            else:
                admitted = (len(name) <= 81 and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*[.][a-z0-9]+", name)
                            and Path(name).suffix in suffixes)
            require(admitted, f"unsupported fixture member {name!r}")
            limit = FIXTURE_DECLARATION_LIMIT if declaration else FIXTURE_FILE_LIMIT
            data = _input_file(directory, name, limit, f"fixture member {name!r}")
            if counted:
                size += len(data)
                require(size <= FIXTURE_TOTAL_LIMIT, f"fixture exceeds {FIXTURE_TOTAL_LIMIT} bytes total")
            if program and not declaration:
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise wire.WireError("fixture Program seeds must be UTF-8") from exc
            files[name] = data
    return files


def _unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate fixture declaration field")
    return fields


def _fixture_options(data, browser):
    try:
        fields = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields) if data is not None else {}
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise wire.WireError("invalid fixture declaration JSON") from exc
    allowed = {"entry", "storage_key"} if browser else {"open_on_start"}
    require(isinstance(fields, dict) and fields.keys() <= allowed
            and all(isinstance(value, str) and value for value in fields.values()),
            "fixture declaration has unsupported fields or values")
    if browser:
        return {"entry": fields.get("entry", "index.html"),
                "storage_key": fields.get("storage_key", "standpoint.fixture")}
    return {"open_file": fields.get("open_on_start")}


class LinuxProfiles:
    def __init__(self, root=ROOT):
        self.root = Path(root)
        manifest = read(self.root / "profiles/linux.json")
        public = read(self.root / "profiles/public/tasks.json")
        tasks = public["tasks"]
        self.files = {k: v for k, v in public["fixture_lock"]["files"].items()
                      if k.startswith(("fixtures/browser/", "fixtures/program/"))}
        self.stimuli = {t["id"]: t for t in tasks}
        require(manifest["platform"] == "linux/arm64"
                and digest(json_bytes(tasks)) == manifest["task_map_sha256"]
                and digest(json_bytes(self.files)) == manifest["public_stimuli_sha256"],
                "task map or public stimulus identity differs")
        self.tasks = {}
        self.surface = None
        self.external_input = None
        self.profiles = {}
        self.policies = manifest["profiles"]
        for name, spec in self.policies.items():
            kind = spec["kind"]
            if kind == "browser":
                origin = urlsplit(spec["fixture_origin"])
                require(origin.scheme == "http" and origin.hostname == "127.0.0.1"
                        and origin.port and spec["fixture_origin"] == f"http://127.0.0.1:{origin.port}",
                        "browser fixture origin is not the admitted loopback")
            else:
                require(spec["fixture_origin"] is None, "program endpoints are forbidden")
            self.profiles[name] = wire.Profile(spec["id"], kind, None, "arm64", None, spec["program"])
        for row in tasks:
            task, name, task_id, entry = row["text"], row["profile_class"], row["id"], row.get("entry")
            require(task not in self.tasks and name in self.profiles, "ambiguous task or profile")
            self.tasks[task] = (name, task_id, entry)

    def with_surface(self, task, profile_id, directory, *, entry=None, storage_key=None, open_file=None):
        """Admit explicit surface inputs for private staging."""
        require(task not in self.tasks, "explicit surface cannot replace a frozen task")
        matches = [name for name, profile in self.profiles.items() if profile.profile_id == profile_id]
        require(len(matches) == 1 and task.strip(), "explicit surface needs a profile and task")
        name, = matches
        browser = self.profiles[name].kind == "browser"
        require(bool(entry and storage_key) if browser else entry is None and storage_key is None,
                "browser needs an entry and storage key")
        require(not browser or open_file is None, "browser cannot open a program seed")
        if storage_key is not None:
            require(re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", storage_key), "invalid browser storage key")
        directory = Path(directory).absolute()
        if not browser:
            with _input_directory(directory, "fixture directory") as fd:
                files = _fixture_snapshot(fd, (), program=True, allow_declaration=False)
            require(files and (open_file is None or open_file in files), "surface entry or seed unavailable")
            self._admit_surface(task, name, files, open_file=open_file)
            return self
        require(directory.resolve(strict=True) == directory and directory.is_dir(), "invalid surface payload directory")
        suffixes = {".html", ".js", ".css", ".txt", ".svg", ".png", ".jpg"}
        files = {}
        for path in sorted(directory.iterdir()):
            require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*[.][a-z]+", path.name)
                    and path.suffix in suffixes and path.resolve(strict=True) == path and path.is_file()
                    and path.stat().st_size <= 1024 * 1024, "unsupported surface payload file")
            files[path.name] = path.read_bytes()
        require(files and len(files) <= 64 and entry in files, "surface entry or seed unavailable")
        require(entry.endswith(".html"), "browser entry must be HTML")
        self._admit_surface(task, name, files, entry=entry, storage_key=storage_key)
        return self

    def with_task_file(self, task_file, directory, name):
        require(name in self.profiles, "--task-file requires --profile Browser or Program")
        require(task_file.name, "task file unavailable")
        with _input_directory(task_file.parent, "task file directory") as fd:
            raw_task = _input_file(fd, task_file.name, TASK_FILE_LIMIT, "task file")
        try:
            task = raw_task.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise wire.WireError("task file must be UTF-8") from exc
        require(task, "task file is empty")
        require("\0" not in task, "task file contains NUL")
        browser = self.profiles[name].kind == "browser"
        with _input_directory(directory, "fixture directory") as fd:
            source = fixture_manifest(_fixture_snapshot(fd, _BROWSER_ASSETS, program=not browser))
            files = _fixture_snapshot(fd, _BROWSER_ASSETS, program=not browser)
            require(fixture_manifest(files) == source, "fixture changed between manifest and staging")
        options = _fixture_options(files.pop(FIXTURE_DECLARATION, None), browser)
        require(files, "fixture payload is empty")
        if browser:
            entry, key = options["entry"], options["storage_key"]
            require(entry in files and entry.endswith(".html"), "fixture Browser entry must name an admitted HTML file")
            require(re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", key), "invalid fixture Browser storage key")
            try:
                document = files[entry].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise wire.WireError("fixture Browser entry must be UTF-8") from exc
            require(re.search(r"<title>[^<]+</title>", document), "fixture Browser entry lacks a title")
        else:
            require(options["open_file"] is None or options["open_file"] in files,
                    "fixture open_on_start must name an admitted Program seed")
        self._admit_surface(task, name, files, **options)
        self.external_input = {"task_sha256": digest(raw_task), "fixture_source_manifest": source}
        return task

    def _admit_surface(self, task, name, files, *, entry=None, storage_key=None, open_file=None):
        self.surface = (task, name, files, {"id": "request", "text": task, "entry": entry,
                        "profile_class": name, "readback_storage_key": storage_key, "seed_files": tuple(sorted(files)),
                        "open_on_start": open_file})

    def stimulus(self, task):
        if self.surface is not None and task == self.surface[0]:
            return self.surface[3]
        return self.stimuli[self.tasks[task][1]]

    def request(self, runs, run_id, task, *, profile_id=None, workspace=None, entry_url=None):
        runs = Path(runs)
        private_directory(runs)
        require(identifier(run_id) and (task in self.tasks or self.surface is not None and task == self.surface[0]),
                "unknown run or task surface")
        row = self.stimulus(task)
        name, entry = row["profile_class"], row.get("entry")
        profile = self.profiles[name]
        require(profile_id in (None, profile.profile_id), "unknown or conflicting profile")
        exchange = runs / run_id / "exchange"
        _host_socket(exchange.parent)
        require(workspace is None or Path(workspace) == exchange, "foreign exchange")
        origin = self.policies[name]["fixture_origin"]
        require(entry_url is None or (origin and entry_url == f"{origin}/{entry}"),
                "entry URL differs from the capsule fixture")
        return wire.OpenRequest(run_id, task, profile, exchange, origin)

    def fixture_files(self, task):
        if self.surface is not None and task == self.surface[0]:
            _, scope, files, row = self.surface
            return ({name: files[name] for name in row["seed_files"]} if self.profiles[scope].kind == "program"
                    else dict(files))
        name, task_id, entry = self.tasks[task]
        if self.profiles[name].kind == "browser":
            folder, files = "fixtures/browser", [entry, "fixture.css", "storage.js"]
            files.extend(self.stimuli[task_id].get("seed_files", []))
        else:
            folder, files = f"fixtures/program/{task_id}", self.stimuli[task_id]["seed_files"]
        result = {}
        for filename in files:
            require(re.fullmatch(r"[a-zA-Z0-9_-]+[.][a-z]+", filename), "invalid fixture filename")
            relative = f"{folder}/{filename}"
            path = self.root / "profiles/public" / relative
            require(path == path.resolve(strict=True), "foreign fixture file")
            data = path.read_bytes()
            require(digest(data) == self.files[relative], "public stimulus digest differs")
            result[filename] = data
        return result


@dataclass(frozen=True)
class ProgramWindow:
    drawable: tuple[int, int, int]
    main: int
    title: str | None
    root_origin: tuple[int, int]
    size: tuple[int, int]
    parent: int | None

    @property
    def dialog(self):
        return self.drawable[0] != self.main


@dataclass(frozen=True)
class Capture:
    frame: wire.Frame
    publication: wire.Binding
    width: int
    height: int
    rgb24: bytes
    capture_us: int
    # Local monotonic arrival of the copied bytes; the host publishes no source clock.
    received_ns: int
    geometry_epoch: int
    verified_ns: int
    # The host's ve.cu_describe/v1 projection of this publication, taken while its credit was held.
    description: dict = field(compare=False)
    program: ProgramWindow | None = None


class FixtureRefused(wire.WireError):
    """An integrity refusal raised before the host holds any fixture binding."""

    rc = 2

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def stage_fixture(exchange, files):
    """Write the admitted fixture exclusively, then return the digests reread from the stage."""
    with _input_directory(exchange, "staged fixture directory") as fd:
        for filename, data in files.items():
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            with os.fdopen(os.open(filename, flags, 0o600, dir_fd=fd), "wb") as stream:
                stream.write(data)
        with os.scandir(fd) as members:
            staged = {item.name: _input_file(fd, item.name, FIXTURE_FILE_LIMIT, "staged fixture member")
                      for item in members}
    if fixture_manifest(staged) != fixture_manifest(files):
        raise FixtureRefused("fixture_seed_mismatch")
    return {name: digest(data) for name, data in staged.items()}


def program_seed_name(name):
    return isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_-]+\.txt", name) is not None


def program_screen(value):
    match = re.fullmatch(r"([1-9][0-9]{0,4})x([1-9][0-9]{0,4})x24", value) if isinstance(value, str) else None
    return bool(match and all(int(n) <= 32767 for n in match.groups())
                and int(match[1]) * int(match[2]) * 3 <= 32 * 1024 * 1024)


def stage_program(exchange, fd, files):
    """Publish the ordered SeedRef in the run exchange held by the caller."""
    require(0 < len(files) <= FIXTURE_MEMBER_LIMIT and all(program_seed_name(name) for name in files)
            and all(len(data) <= FIXTURE_FILE_LIMIT for data in files.values())
            and sum(map(len, files.values())) <= FIXTURE_TOTAL_LIMIT, "invalid Program seeds")
    for data in files.values():
        data.decode("utf-8")
    manifest = json_bytes([{"name": name, "length": len(data), "sha256": digest(data)}
                           for name, data in files.items()])
    require(len(manifest) <= 64 * 1024, "Program seed manifest exceeds host limit")
    staged = {**files, "manifest.json": manifest}
    pin = os.fstat(fd)
    require(os.path.samestat(pin, exchange.lstat()), "Program seed directory changed")
    for name, data in staged.items():
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(name, flags, 0o600, dir_fd=fd), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    os.fsync(fd)
    require(set(os.listdir(fd)) == staged.keys()
            and all(_input_file(fd, name, FIXTURE_FILE_LIMIT, "staged Program member") == data
                    for name, data in staged.items())
            and os.path.samestat(pin, exchange.lstat()), "Program seed handoff changed")
    return {"path": str(exchange), "dev": pin.st_dev, "ino": pin.st_ino, "manifest_sha256": digest(manifest)}


class FixtureServer:
    """Serve only the admitted in-memory fixture bytes on the loopback fixture origin."""

    def __init__(self, origin, files):
        self.origin = origin
        types = mimetypes.MimeTypes()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                name = self.path.removeprefix("/")
                data = files.get(name) if self.path.startswith("/") else None
                if data is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", types.guess_type(name)[0] or "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", urlsplit(origin).port), Handler)
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                raise FixtureRefused("fixture_origin_busy") from exc
            raise
        self.thread = threading.Thread(target=self.server.serve_forever, name="standpoint-fixture", daemon=True)
        self.thread.start()

    def probe(self, name):
        """The SHA-256 of what the origin serves for name, fetched without any proxy."""
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(f"{self.origin}/{name}", timeout=5) as response:
                return digest(response.read())
        except (OSError, http.client.HTTPException) as exc:
            raise FixtureRefused("fixture_seed_mismatch") from exc

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def serve_fixture(request, entry, files):
    """Stage and serve the admitted fixture and witness its entry bytes before the host opens anything.

    Return the server, the staged digests and the title the host must find on the entry document.
    """
    seeds = stage_fixture(request.exchange, files)
    title = re.search(rb"<title>([^<]+)</title>", files[entry])
    try:
        # The host compares the page's document.title: entities decoded, ASCII whitespace collapsed.
        title = title and re.sub(r"[\t\n\f\r ]+", " ", html.unescape(title[1].decode("utf-8"))).strip(" ")
    except UnicodeDecodeError:
        title = None
    require(title, "browser entry lacks a UTF-8 title")
    server = FixtureServer(request.fixture_origin, files)
    try:
        if server.probe(entry) != seeds[entry]:
            raise FixtureRefused("fixture_seed_mismatch")
    except BaseException:
        server.close()
        raise
    return server, seeds, title


class _LocalFault(Exception):
    def __init__(self, rc, code, detail):
        self.rc, self.code, self.detail = rc, code, str(detail)
        super().__init__(self.detail)


def _host_seed(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("seed must be a regular file")
            data = stream.read(4097)
            if len(data) > 4096:
                raise ValueError("seed exceeds 4096 bytes")
            return data.decode("utf-8")
    except (OSError, ValueError) as exc:
        raise _LocalFault(2, "invalid_seed", exc) from exc


def _host_capture(session, path):
    if path is None:
        return session.capture().metadata
    if path.name in ("", ".."):
        raise _LocalFault(2, "output_failed", "RGB output requires a filename")
    frame = None
    stage = ".standpoint-" + uuid4().hex
    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            try:
                os.stat(path.name, follow_symlinks=False, dir_fd=directory)
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError(path)
            fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
            identity = os.fstat(fd)
            def same_stage():
                return os.path.samestat(identity, os.stat(stage, dir_fd=directory, follow_symlinks=False))
            try:
                with os.fdopen(fd, "wb") as stream:
                    frame = session.capture()
                    with memoryview(frame) as view:
                        if stream.write(view) != view.nbytes:
                            raise OSError("short RGB write")
                if not same_stage():
                    raise _LocalFault(3, "cleanup_unproved", "RGB staging inode replaced")
                os.link(stage, path.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            finally:
                try:
                    if not same_stage():
                        raise _LocalFault(3, "cleanup_unproved", "RGB staging inode replaced")
                    os.unlink(stage, dir_fd=directory)
                except OSError as exc:
                    raise _LocalFault(3, "cleanup_unproved", exc) from exc
        finally:
            os.close(directory)
    except (OSError, _LocalFault) as exc:
        if frame is not None:
            try:
                session.cancel(json.loads(frame.metadata)["frame_id"])
            except ValueError as cancel:
                if getattr(cancel, "code", None) != "already_terminal":
                    raise _LocalFault(3, "cleanup_unproved", cancel) from exc
            finally:
                del frame
        if isinstance(exc, _LocalFault):
            raise
        raise _LocalFault(2 if isinstance(exc, FileExistsError) else 1, "output_failed", exc) from exc
    return frame.metadata


def host_request(args):
    """Project a single installed CLI invocation onto the resident native client."""
    try:
        from standpoint._native import Client, HostError
    except ImportError as exc:
        print(json.dumps({"code": "runtime", "detail": str(exc), "rc": 1}), file=sys.stderr)
        return 1
    try:
        client = Client(args.socket)
        if args.op == "open":
            raw = client.open(args.display, _host_seed(args.seed_file)).metadata
        elif args.op == "attach":
            raw = client.attach(args.display, args.xauthority, args.xid, args.pid, args.start_time).metadata
        else:
            session = client.session(args.session)
            if args.op == "observe-profile":
                raw = session.observe_profile()
            elif args.op == "capture":
                raw = _host_capture(session, args.rgb_out)
            elif args.op == "type":
                raw = session.type_text(args.frame, args.text)
            elif args.op == "key":
                raw = session.key(args.frame, args.chord)
            elif args.op == "cancel":
                raw = session.cancel(args.frame)
            elif args.op == "detach":
                raw = session.detach()
            else:
                require(args.op == "close", "unknown_host_operation")
                raw = session.close()
        print(raw)
        return 0
    except (HostError, _LocalFault) as exc:
        rc, code, detail = exc.rc, exc.code, exc.detail
    except OverflowError as exc:
        rc, code, detail = 2, "argument_out_of_range", str(exc)
    except ValueError as exc:
        rc, code, detail = 2, "invalid_arguments", str(exc)
    except OSError as exc:
        rc, code, detail = 1, "runtime", str(exc)
    print(json.dumps({"code": code, "detail": detail, "rc": rc}), file=sys.stderr)
    return rc
