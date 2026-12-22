"""Open a dynamic Program through the resident's executable identity check."""

import ctypes
import inspect
import json
import math
import os
import re
import stat
import struct
import subprocess
import time
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, replace
from functools import partial
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace


_dispatch_trace = ContextVar("program_dispatch_trace", default=None)
_PROGRAM_READBACK_LIMIT = 64 * 1024 * 1024  # Match the resident's bounded snapshot.


@contextmanager
def _dispatch_span(name, *, enabled=True, spans=None):
    if spans is None and enabled:
        spans = _dispatch_trace.get()
    if spans is None:
        yield
        return
    begin = time.monotonic_ns()
    try:
        yield
    finally:
        spans.append((name, begin, time.monotonic_ns()))


class ParentDeadline(Exception):
    """A native child stopped at the allowance its parent passed down."""


_CHILD_DEADLINES = frozenset({"deadline", "child_deadline"})


def bounded_child(call, deadline):
    """Run native child work inside the parent's absolute monotonic deadline.

    A native that accepts ``deadline_ns`` refuses once the allowance is spent and
    carries the remainder as the resident's operation budget, so capture and its
    AX reads end with the parent. Other callables keep their own budget once
    started. ``None`` and positive infinity mean no parent allowance. Any other
    deadline, including NaN and negative infinity, must still be ahead of the
    clock, so a queued or late caller never starts child work.
    """
    if deadline is None or deadline == math.inf:
        return call()
    if not time.monotonic() < deadline:
        raise ParentDeadline("deadline")
    try:
        accepts = "deadline_ns" in inspect.signature(call).parameters
    except (TypeError, ValueError):
        accepts = False
    if not accepts:
        return call()
    try:
        return call(deadline_ns=max(0, int(deadline * 1_000_000_000)))
    except (OSError, ValueError) as error:
        if getattr(error, "code", None) in _CHILD_DEADLINES:
            raise ParentDeadline(error.code) from error
        raise


class LaunchUnavailable(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class ProgramActionRefused(Exception):
    """Program input stopped before native dispatch."""

    def __init__(self, code, reason=None):
        super().__init__(code)
        self.code = code
        self.error_detail = {"stage": "program_input", "reason": reason} if reason else None


def program_window(session, binding, meta, status=None, *, project=None):
    from standpoint.computer_use import _program_window, native_status
    from standpoint.session import require

    status = native_status(session) if status is None else status
    if "program_windows" in status:
        require(status["host"] == meta["host"] and status["session"] == meta["session"]
                and status["control_epoch"] == meta["control_epoch"], "stale Program window set")
        binding = status["program_windows"]["root"]
    if project is None:
        project = _program_window
    return project(session, binding, meta)


_WINDOW_KEY_REFUSALS = {
    "stale_window": "STALE_WINDOW",
    "stale_process": "STALE_WINDOW",
    "stale_frame": "STALE_FRAME",
    "stale_focus": "STALE_FRAME",
    "focus_mismatch": "STALE_FRAME",
    "stale_geometry": "STALE_FRAME",
    "invalid_grant": "STALE_FRAME",
    "stale_target": "STALE_FRAME",
    "target_mismatch": "STALE_FRAME",
    "window_not_viewable": "STALE_FRAME",
    "foreign_focus": "UNSUPPORTED_CAPABILITY",
    "modal_blocks_window": "UNSUPPORTED_CAPABILITY",
    "occluded": "UNSUPPORTED_CAPABILITY",
    "drawable_obscured": "UNSUPPORTED_CAPABILITY",
    "drawable_clipped": "UNSUPPORTED_CAPABILITY",
    "foreign_drawable": "UNSUPPORTED_CAPABILITY",
    "window_limit": "UNSUPPORTED_CAPABILITY",
    "unsupported_key": "UNSUPPORTED_CAPABILITY",
    "unsupported_chord": "UNSUPPORTED_CAPABILITY",
    "custody_unavailable": "CANCELLED",
}


def program_window_key(session, frame_id, chord):
    try:
        raw = session.key(frame_id, chord)
    except ValueError as error:
        if getattr(error, "rc", None) != 2:
            raise
        reason = getattr(error, "code", None)
        code = _WINDOW_KEY_REFUSALS.get(reason)
        if code is None:
            raise
        raise ProgramActionRefused(code, reason) from error
    return json.loads(raw)


def select_program_window(session, frame_id, index):
    return program_window_key(session, frame_id, f"select_window:{index}")


def resolve_program(argv):
    from standpoint import _native

    return json.loads(_native.resolve_program(argv))


_PROGRAM_REFUSALS = {
    "invalid_arguments": "LAUNCH_FAILED",
    "program_not_found": "LAUNCH_NOT_FOUND",
    "ambiguous_executable": "AMBIGUOUS_EXECUTABLE",
    "unsupported_launch_policy": "UNSUPPORTED_CAPABILITY",
    "executable_replaced": "EXECUTABLE_REPLACED",
    "unsupported_handoff": "UNSUPPORTED_HANDOFF",
    "launcher_bus_owner_unproved": "WINDOW_UNPROVED",
    "launcher_exited": "LAUNCHER_EXITED",
    "window_unproved": "WINDOW_UNPROVED",
    "ambiguous_window": "AMBIGUOUS_WINDOW",
}

_RESIDENT_PROGRAM_REFUSALS = {
    "xvfb_unavailable",
    "display_not_ready",
    "invalid_display_lock",
    "display_unproved",
    "display_peer_mismatch",
    "xres_unavailable",
    "bus_unavailable",
    "bus_unproved",
    "host_stopping",
    "invalid_request",
    "invalid_client_list",
    "window_limit",
    "staging_exists",
}


@dataclass(frozen=True)
class ProgramDocument:
    path: Path
    title: str
    parent_identity: tuple[int, int]
    file_identity: tuple[int, int] | None = None

    def matches(self, window):
        return (window is not None and not window.dialog
                and window.title in (self.title, "*" + self.title))

    def sample(self):
        from standpoint.computer_use import _exchange_file_info, _exchange_file_read

        parent = self.path.parent
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if (info.st_dev, info.st_ino) != self.parent_identity:
                raise OSError("Program document directory changed")
            identity = _exchange_file_info(directory, self.path.name)
            if self.file_identity is not None and identity[:2] != self.file_identity:
                raise OSError("Program document replaced")
            data = _exchange_file_read(directory, self.path.name, identity)
            if not os.path.samestat(info, parent.lstat()):
                raise OSError("Program document directory changed")
            return identity, data
        finally:
            os.close(directory)

    def read(self):
        return self.sample()[1]


class SaveAsUnproved(ValueError):
    pass


class _SaveAsPending(SaveAsUnproved):
    pass


# Linux inotify records directory changes even when a path is replaced with identical bytes.
_MODIFY, _ATTRIB, _CLOSE_WRITE, _MOVED_FROM, _MOVED_TO, _CREATE, _DELETE = 2, 4, 8, 64, 128, 256, 512
_FILE_CHANGES = _MODIFY | _ATTRIB | _CLOSE_WRITE | _MOVED_FROM | _MOVED_TO | _CREATE | _DELETE
_DIR_CHANGES = 1024 | 2048
_INOTIFY_EVENT = struct.Struct("=iIII")
_LIBC = ctypes.CDLL(None)


@dataclass(frozen=True)
class ProgramDocuments:
    path: Path
    identity: tuple[int, int]

    @classmethod
    def create(cls, path):
        path.mkdir(mode=0o700)
        info = path.lstat()
        return cls(path, (info.st_dev, info.st_ino))

    def destination(self, folder, value):
        from standpoint.computer_use import _program_filename

        parent, _, name = value.rpartition("/")
        if not value.startswith("/") and folder is not None:
            parent = os.path.join(folder, parent) if parent else str(folder)
        if parent != str(self.path):
            raise SaveAsUnproved("save_as_outside_document_directory")
        if not _program_filename(name):
            raise SaveAsUnproved("save_as_invalid_filename")
        return name

    @contextmanager
    def watch(self, name, *, original=None):
        try:
            directory = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as error:
            raise SaveAsUnproved("save_as_document_directory_changed") from error
        try:
            self.check(directory)
            fd = _LIBC.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
            if fd < 0:
                raise SaveAsUnproved("save_as_document_watch_unavailable")
            try:
                if _LIBC.inotify_add_watch(fd, f"/proc/self/fd/{directory}".encode(),
                                          _FILE_CHANGES | _DIR_CHANGES) < 0:
                    raise SaveAsUnproved("save_as_document_watch_unavailable")
                watch = _SaveAsWatch(self, directory, fd, name, original)
                watch.arm()
                yield watch
            finally:
                os.close(fd)
        finally:
            os.close(directory)

    def check(self, directory):
        info = os.fstat(directory)
        if ((info.st_dev, info.st_ino) != self.identity or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700 or not os.path.samestat(info, self.path.lstat())):
            raise SaveAsUnproved("save_as_document_directory_changed")


class _SaveAsWatch:
    def __init__(self, documents, directory, fd, name, original):
        self.documents, self.directory, self.fd, self.name = documents, directory, fd, name
        self.original = original
        self.events = []

    def arm(self):
        try:
            os.stat(self.name, dir_fd=self.directory, follow_symlinks=False)
        except FileNotFoundError:
            if self.original is not None:
                raise SaveAsUnproved("save_document_replaced") from None
        else:
            if self.original is None:
                raise SaveAsUnproved("save_as_destination_exists")
        try:
            self.inventory = self._inventory()
        except OSError as error:
            raise SaveAsUnproved("save_as_document_inventory_unproved") from error
        candidate = self.inventory.pop(self.name, None)
        if candidate != self.original:
            raise SaveAsUnproved("save_as_destination_exists" if self.original is None else "save_document_replaced")
        if self._events():
            raise SaveAsUnproved("save_as_directory_changed_before_dispatch")

    def _inventory(self):
        from standpoint.computer_use import _exchange_file_info

        self.documents.check(self.directory)
        return {name: _exchange_file_info(self.directory, name) for name in os.listdir(self.directory)}

    def _events(self):
        # A saturated queue is itself a loss of evidence. Bound ingestion under churn.
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return self.events
        offset = 0
        while offset < len(data):
            wd, mask, cookie, size = _INOTIFY_EVENT.unpack_from(data, offset)
            start = offset + _INOTIFY_EVENT.size
            offset = start + size
            if wd < 0 or not size or offset > len(data):
                raise SaveAsUnproved("save_as_document_watch_lost")
            name = os.fsdecode(data[start:offset].split(b"\0", 1)[0])
            self.events.append((name, mask, cookie))
        if len(self.events) > 256:
            raise SaveAsUnproved("save_as_document_watch_lost")
        return self.events

    def _check_events(self):
        events = self._events()
        target = [(mask, cookie) for name, mask, cookie in events if name == self.name]
        born = [(mask, cookie) for mask, cookie in target if mask & (_CREATE | _MOVED_TO)]
        if len(born) > 1 or any(mask & (_DELETE | _MOVED_FROM) for mask, _ in target):
            raise SaveAsUnproved("save_as_file_replaced")
        sibling = [(name, mask, move) for name, mask, move in events if name != self.name]
        target_closes = sum(mask == _CLOSE_WRITE for mask, _ in target)
        old_inode_only = {_ATTRIB, _CLOSE_WRITE}
        if not sibling:
            if not born and target_closes <= 1 and all(mask in old_inode_only for mask, _ in target):
                # GIO may first close the unchanged old inode, then create its temporary file.
                raise _SaveAsPending("save_as_file_not_created")
            if target_closes > 1 or target_closes == 1 and target[-1][0] != _CLOSE_WRITE:
                raise SaveAsUnproved("save_as_file_replaced")
            if not born:
                if self.original is not None and target_closes:
                    return False
                raise _SaveAsPending("save_as_file_not_created")
            if born[0][0] == _CREATE and self.original is None:
                if target_closes:
                    return True
                raise _SaveAsPending("save_as_file_not_created")
            raise SaveAsUnproved("save_as_file_replaced")

        # A GIO sibling may still be open or awaiting its paired rename. Any
        # other sibling event invalidates the proof, even before the target exists.
        temp, first, _ = sibling[0]
        temp_closes = sum(mask == _CLOSE_WRITE for _, mask, _ in sibling)
        if (temp in self.inventory or not temp.startswith(".goutputstream-") or first != _CREATE
                or any(name != temp or mask not in {_ATTRIB, _MODIFY, _CLOSE_WRITE, _MOVED_FROM}
                       for name, mask, _ in sibling[1:]) or temp_closes > 1
                or any(mask == _MOVED_FROM for _, mask, _ in sibling[:-1])):
            raise SaveAsUnproved("save_as_other_file_changed")
        if not born:
            if (not target or self.original is not None and target_closes <= 1
                    and all(mask in old_inode_only for mask, _ in target)):
                raise _SaveAsPending("save_as_file_not_created")
            raise SaveAsUnproved("save_as_other_file_changed")
        origin, cookie = born[0]
        if origin == _MOVED_TO:
            transfer = target.index((origin, cookie))
            before, after = target[:transfer], target[transfer + 1:]
            closes = temp_closes + sum(mask == _CLOSE_WRITE for mask, _ in after)
            if (sibling[-1][1:] == (_MOVED_FROM, cookie) and cookie
                    # GIO can open and close the old inode before publishing its
                    # replacement. The old name must receive no modification.
                    and all(self.original is not None and mask in old_inode_only for mask, _ in before)
                    and sum(mask == _CLOSE_WRITE for mask, _ in before) <= 1
                    and all(mask in old_inode_only for mask, _ in after) and closes <= 1):
                if closes:
                    return True
                raise _SaveAsPending("save_as_file_not_created")
        raise SaveAsUnproved("save_as_other_file_changed")

    def verify(self, expected):
        from standpoint.computer_use import _exchange_file_info, _exchange_file_read

        try:
            self.documents.check(self.directory)
        except OSError as error:
            raise SaveAsUnproved("save_as_document_directory_changed") from error
        moved = self._check_events()
        try:
            identity = _exchange_file_info(self.directory, self.name)
            if not moved and identity[:2] != self.original[:2]:
                raise SaveAsUnproved("save_document_replaced")
            data = _exchange_file_read(self.directory, self.name, identity)
            inventory = self._inventory()
            if inventory.pop(self.name) != identity:
                raise SaveAsUnproved("save_as_file_replaced")
        except (OSError, KeyError) as error:
            raise SaveAsUnproved("save_as_file_replaced") from error
        if inventory != self.inventory:
            raise SaveAsUnproved("save_as_other_file_changed")
        if self._check_events() != moved:
            raise SaveAsUnproved("save_as_file_replaced")
        if data not in expected:
            raise SaveAsUnproved("save_as_buffer_mismatch")
        return identity, data


class _ProgramSession:
    """Publish the proved document on its existing Program window row."""

    def __init__(self, session, allocation):
        self.session, self.allocation = session, allocation

    def __getattr__(self, name):
        return getattr(self.session, name)

    def status(self):
        status = json.loads(self.session.status())
        document = self.allocation.program_document
        if document is not None and document.file_identity is not None:
            rows = status.get("program_windows", {}).get("windows", ())
            matches = [row for row in rows if row["title"] in (document.title[:80], ("*" + document.title)[:80])]
            if len(matches) == 1:
                row, = matches
                row["title"] = document.path.name
                try:
                    size = document.sample()[0][4]
                except OSError:
                    pass
                else:
                    row["document"] = {"basename": document.path.name, "size": size}
        return json.dumps(status)


_KEYS = {"tab", "return", "escape"}
WINDOW_CHANGED = "program_window_changed"  # Delivered input left another window of the Program active.
_CALCULATOR_BUTTONS = frozenset("0 1 2 3 4 5 6 7 8 9 + − × ÷ = . ( )".split())


@dataclass(frozen=True)
class ProgramControls:
    application: str
    window: str
    focus: tuple[str, str] | None
    values: tuple[tuple[str, str], ...]
    controls: tuple[tuple[str, str, tuple[int, ...], int], ...] = ()
    dialog: bool = False
    entry: tuple[str, str] | None = None
    entry_box: tuple[int, ...] | None = None
    folder: Path | None = None
    documents_box: tuple[int, ...] | None = None
    controls_complete: bool = True

    def chooser(self):
        return (self.application, self.window, self.focus, self.entry, self.entry_box,
                self.folder, self.documents_box)

    def control(self, target):
        if not self.controls_complete:
            return None
        bounds = tuple(target["box"][k] for k in ("x", "y", "w", "h"))
        matched = [(node, state) for node, name, box, state in self.controls
                   if (name, box) == (target["name"], bounds)]
        return matched[0] if len(matched) == 1 else None

    def click_refusal(self, target, *, calculator):
        if calculator:
            if target["role"] != "button" or target["name"] not in _CALCULATOR_BUTTONS or len(self.values) != 1:
                return "calculator_value_unavailable"
        elif target["role"] == "button" or self.control(target) is None:
            return "control_effect_unavailable"
        return None


def _process_stat(pid, birth):
    path = Path("/proc") / str(pid)
    if path.stat().st_uid != os.getuid():
        raise ValueError("foreign Program process")
    fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
    if int(fields[19]) != birth:
        raise ValueError("Program process identity changed")
    return fields


class ProgramReadback:
    """Read live controls from the private bus of a resident-owned Program."""

    def __init__(self, allocation, session, argv):
        self.allocation, self.session = allocation, session
        self.binding = allocation.binding
        executable = Path(self.binding["binding"]["executable"]).name
        self.calculator = executable == "gnome-calculator"
        self.editor = executable == "gedit"
        self.question = executable == "zenity" and argv[1:] == ["--question"]

    def window(self, meta):
        return program_window(self.session, self.binding["binding"], meta)

    def _pinned_path(self, key):
        pin = self.allocation.resources[key]
        path = Path(pin["path"])
        info = path.lstat()
        if (info.st_dev, info.st_ino, info.st_uid) != (pin["dev"], pin["ino"], os.getuid()):
            raise ValueError("Program resource changed")
        return str(path)

    def read(self, window, *, deadline=None):
        if window is None:
            return None
        try:
            with _dispatch_span("program_readback"):
                return self._read(window, deadline=deadline)
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            return None

    def _read(self, window, *, deadline):
        bus = self.binding["bus"]
        access = self.binding["accessibility"]
        if access["status"] != "witnessed" or window.title is None:
            return None
        self._pinned_path("bus_socket")
        _process_stat(bus["pid"], bus["start_time"])
        _process_stat(access["pid"], access["start_time"])
        _, pid, birth = window.drawable
        _process_stat(pid, birth)
        if deadline is None:
            deadline = time.monotonic() + 3
        if time.monotonic() >= deadline:
            return None

        kind = "controls"
        if self.question:
            kind = "question"
        elif self.editor and _save_as_window(window):
            kind = "save_as"
        request = dict(drawable=window.drawable, main=window.main, title=window.title,
                       root_origin=window.root_origin, size=window.size, parent=window.parent,
                       kind=kind, deadline_ns=int(deadline * 1e9))
        row = json.loads(self.session.program_window("readback:" + json.dumps(request, ensure_ascii=False)))
        if "readback_page" in row:
            page = row["readback_page"]
            token, total = page["token"], page["total"]
            if (not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{48}", token)
                    or type(total) is not int or not 0 < total <= _PROGRAM_READBACK_LIMIT):
                return None
            payload = bytearray()
            while True:
                if (time.monotonic() >= deadline
                        or (page["token"], page["total"], page["offset"]) != (token, total, len(payload))
                        or not isinstance(page["data"], str)):
                    return None
                chunk = page["data"].encode()
                if not chunk or len(payload) + len(chunk) > total:
                    return None
                payload.extend(chunk)
                if len(payload) == total:
                    break
                request = dict(token=token, offset=len(payload))
                page = json.loads(self.session.program_window("readback:" + json.dumps(request)))["readback_page"]
            row = json.loads(payload)

        self._pinned_path("bus_socket")
        _process_stat(pid, birth)
        if time.monotonic() >= deadline:
            return None
        app = row["application"]
        return ProgramControls(
            app, row["window"], (app, row["focus"]) if row["focus"] else None,
            tuple(tuple(value) for value in row["values"]),
            tuple((node, name, tuple(bounds), states) for node, name, bounds, states in row["controls"]),
            row["question"], tuple(row["entry"]) if row["entry"] is not None else None,
            tuple(row["entry_box"]) if row["entry_box"] is not None else None,
            Path(row["folder"]) if row["folder"] is not None else None,
            tuple(row["documents_box"]) if row["documents_box"] is not None else None,
            controls_complete=row.get("controls_complete") is True,
        )

    def exit_status(self, window):
        """Join a retained child exit status to disappearance on its owned display."""
        _, pid, birth = window.drawable
        app = self.binding["app"]
        if not self.question or window.main != window.drawable[0] or (app["pid"], app["start_time"]) != (pid, birth):
            return None
        try:
            proc = _process_stat(pid, birth)
            if proc[0] != "Z" or int(proc[2]) != app["pgid"]:
                return None
            status = int(proc[49])  # /proc/PID/stat field 52, exit_code, in waitpid form.
            if not os.WIFEXITED(status):
                return None
            self._pinned_path("display_socket")
            authority = self._pinned_path("xauthority")
            _process_stat(self.binding["xvfb_pid"], self.binding["xvfb_start"])
            tree = subprocess.run(
                ["/usr/bin/xwininfo", "-root", "-tree"],
                env={"DISPLAY": self.binding["display"], "XAUTHORITY": authority, "LC_ALL": "C"},
                capture_output=True, check=True, timeout=1,
            ).stdout
            _process_stat(self.binding["xvfb_pid"], self.binding["xvfb_start"])
            self._pinned_path("display_socket")
            if (b"Root window id:" in tree
                    and re.search(rb"(?m)^\s*" + hex(window.main).encode() + rb"\s", tree) is None):
                return os.WEXITSTATUS(status)
        except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
            pass
        return None


def program_interaction(action):
    return action["kind"] == "click" or (
        action["kind"] == "key" and (action["keysym"] or "").lower() in _KEYS)


def program_reply(reply, action):
    # P1 click terminals acknowledge delivery but lack an effect member.
    terminal = reply["terminal"]
    if action["kind"] == "click" and terminal["status"] == "settled" and "effect" not in terminal:
        return dict(reply, terminal=dict(terminal, effect={}))
    # The common exchange validator predates the native raster terminal. Keep
    # the original terminal for settlement, including the distinction from a proved effect.
    from standpoint.observation import RASTER_ACTIONS
    if (window_receipt(terminal, action) or action["kind"] in RASTER_ACTIONS and terminal["status"] == "unproved"
            and terminal.get("reason") in {"region_change_unproved", "download_unproved"}):
        return dict(reply, terminal=dict(terminal, status="settled"))
    return reply


def window_receipt(terminal, action):
    """Whether a delivered key or raster action names the window that the resident joined after it."""
    from standpoint.observation import RASTER_ACTIONS

    before, after = terminal.get("before"), (terminal.get("effect") or {}).get("after")
    return (terminal["status"] == "unproved" and (action["kind"] == "key" or action["kind"] in RASTER_ACTIONS)
            and isinstance(before, dict) and isinstance(after, dict)
            and terminal.get("reason") == ("region_change_unproved" if after.get("xid") == before.get("xid")
                                           else WINDOW_CHANGED))


def startup_successor(terminal):
    """The frame of the primary that a settled confirmation put in place of its startup dialog."""
    effect = terminal.get("effect")
    if (terminal.get("status") == "settled" and isinstance(effect, dict)
            and effect.get("kind") == "program-startup-dialog-closed" and isinstance(effect.get("after"), dict)):
        return effect["after"]
    return None


def _interaction_witness(observed, action, readback):
    controls = observed.program_controls
    target = None
    key = (action["keysym"] or "").lower()
    if readback is None or controls is None or observed.window is None:
        raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "control_readback_unavailable")
    if action["kind"] == "click":
        target = next((row for row in observed.targets if row["id"] == action["element_id"]
                       and "click" in row["actions"] and row["source"] == "atspi"), None)
        if target is None:
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "click_target_not_issued")
        if reason := controls.click_refusal(target, calculator=readback.calculator):
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", reason)
    elif action["element_id"] is not None or controls.focus is None or key != "tab" and not controls.dialog:
        raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "key_effect_unavailable")
    return controls, target


def _recheck_interaction(observed, readback, controls):
    try:
        if (readback.read(observed.window) == controls
                and readback.window(observed.metadata) == observed.window):
            return
    except (OSError, ValueError):
        pass
    raise ProgramActionRefused("STALE_FRAME", "program_focus_or_control_changed")


def _save_bytes(text):
    buffer = text.encode("utf-8")
    return (buffer,) if buffer.endswith(b"\n") else (buffer, buffer + b"\n")


def _save_delta(document, text, *, sample_identity=False):
    identity = None
    try:
        if sample_identity:
            identity, before = document.sample()
        else:
            before = document.read()
        before.decode("utf-8")
        expected = _save_bytes(text)
    except (OSError, ValueError) as error:
        raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "save_parent_unproved") from error
    if b"\r" in before or before.startswith(b"\xef\xbb\xbf") or before in expected:
        raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
    return identity, before, expected


def _wait_for_save(probe, session, epoch):
    deadline = time.monotonic() + 1
    while True:
        try:
            return probe()
        except _SaveAsPending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.025, remaining))
            if time.monotonic() >= deadline:
                raise
            # The dispatch guard checks the pre-action epoch. Retrying requires
            # custody at the epoch proved by the action's own native receipt.
            try:
                status = json.loads(session.status())
            except (OSError, ValueError) as error:
                raise SaveAsUnproved("save_as_custody_unproved") from error
            if status.get("holder") != "ai" or status.get("control_epoch") != epoch:
                raise SaveAsUnproved("save_as_custody_unproved")


def _save_as_window(window):
    return window is not None and window.dialog and window.title == "Save As"


def _focused_filename(controls):
    if controls.entry is not None and controls.focus == (controls.application, controls.entry[0]):
        return controls.entry[1]
    return None


def _save_as_enter_focus(window, decision):
    action = decision["action"]
    return (_save_as_window(window)
            and action["kind"] == "key" and (action["keysym"] or "").lower() == "enter"
            and action["element_id"] is None
            and decision["expectation"] == {"kind": "state_change", "region": None})


class _GeditSaveAs:
    def __init__(self, allocation, readback):
        self.allocation, self.readback = allocation, readback
        self.documents = allocation.program_documents
        self.pending = None

    def admit(self, observed, action, document):
        window = observed.window
        key = (action.get("keysym") or "").lower()
        kind = action["kind"]
        if window is None:
            return None, None, None
        if not window.dialog:
            self.pending = None
            if kind == "key" and (key == "ctrl+shift+s" or (
                    key == "ctrl+s" and document is None and window.title
                    and window.title.lstrip("*").startswith("Untitled Document "))):
                return "open", None, None
            return None, None, None
        if not _save_as_window(window):
            return None, None, None
        if kind == "key" and key == "escape":
            return "cancel", None, None
        if self.pending is None or self.pending[0] != window.drawable:
            raise ProgramActionRefused("UNPROVED", "save_as_dialog_unproved")
        controls = observed.program_controls
        if controls is None:
            raise ProgramActionRefused("STALE_FRAME", "save_as_chooser_readback_unproved")
        if kind == "double_click" and controls.folder == self.documents.path.parent:
            if self._hit(action, controls.documents_box):
                return "edit", None, controls
        if kind == "click_at" and self._hit(action, controls.entry_box):
            return "edit", None, controls
        filename = _focused_filename(controls)
        if filename is None:
            raise ProgramActionRefused("UNPROVED", "save_as_filename_focus_unproved")
        if kind == "key" and key in {"return", "enter"}:
            try:
                return "save", self.documents.destination(controls.folder, filename), controls
            except SaveAsUnproved as error:
                raise ProgramActionRefused("UNPROVED", str(error)) from error
        if (kind == "type_visible" and "\n" not in action["text"]
                or kind == "key_visible" and key in {"ctrl+a", "backspace", "delete", "home", "end", "left", "right"}):
            return "edit", None, controls
        raise ProgramActionRefused("UNPROVED", "save_as_use_filename_and_return")

    @staticmethod
    def _hit(action, box):
        if box is None:
            return False
        x, y, w, h = box
        return x <= action["x"] < x + w and y <= action["y"] < y + h

    def recheck(self, observed, controls):
        try:
            current = self.readback.read(observed.window)
            if (current is not None and current.chooser() == controls.chooser()
                    and self.readback.window(observed.metadata) == observed.window):
                return
        except (OSError, ValueError):
            pass
        raise ProgramActionRefused("STALE_FRAME", "save_as_chooser_changed")

    def settle(self, command, observed, terminal, edit, watch):
        from standpoint.observation import program_editable

        original = observed.metadata
        source = observed.window
        native = terminal.get("effect", {})
        after, transition = native.get("after", {}), native.get("activation", {})
        opening = command == "open"
        if not (terminal["status"] == "settled" and terminal["dispatch_count"] == 1
                and transition.get("operation") == "FocusProgram"
                and transition.get("trigger") == ("map" if opening else "unmap")
                and transition.get("main") == source.main and transition.get("to_focus") == after.get("xid")
                and transition.get("before", {}).get("xid") == source.drawable[0]
                and transition.get("control_epoch") == after.get("control_epoch")
                and after["control_epoch"] > original["control_epoch"] + 1):
            raise SaveAsUnproved("save_as_dialog_transition_unproved")

        if command == "save":
            _, buffer = self.pending
            self.pending = None
            expected = _save_bytes(buffer)
            relative = self.documents.path.relative_to(self.allocation.resources["home"]["path"])
            titles = {f"{watch.name} ({parent}) - gedit"
                      for parent in (self.documents.path, Path("~") / relative)}

            def saved_editor():
                saved = watch.verify(expected)
                with self._modal_readback(source, after, opening) as (frame, meta, current):
                    current_edit, _ = program_editable(frame, meta)
                    if (current.title not in titles or current_edit is None or not current_edit["focused"]
                            or current_edit["text"] != buffer):
                        raise _SaveAsPending("save_as_editor_readback_unproved")
                if watch.verify(expected) != saved:
                    raise SaveAsUnproved("save_as_file_replaced")
                return saved, meta, current

            (identity, data), meta, current = _wait_for_save(saved_editor, self.readback.session, after["control_epoch"])
            self.allocation.program_document = ProgramDocument(self.documents.path / watch.name, current.title,
                                                               self.documents.identity, identity[:2])
            return {"kind": "persisted-program-copy", "target": str(current.drawable[0]),
                    "after_frame": meta["frame_id"], "value_sha256": sha256(data).hexdigest()}

        with self._modal_readback(source, after, opening) as (_, meta, current):
            proof = {"target": str(current.drawable[0]), "after_frame": meta["frame_id"]}
            if opening:
                if current.title != "Save As" or current.parent != source.main:
                    raise SaveAsUnproved("save_as_dialog_transition_unproved")
                self.pending = current.drawable, edit["text"]
                proof["kind"] = "save-as-dialog-open"
            else:
                self.pending = None
                proof["kind"] = "save-as-dialog-cancelled"
            return proof

    @contextmanager
    def _modal_readback(self, source, after, opening):
        from standpoint.computer_use import cancel_native_frame, describe_native_frame

        with _dispatch_span("discarded_capture"):
            frame = self.readback.session.capture()
        meta = None
        try:
            meta, _, _ = describe_native_frame(frame)
            current = self.readback.window(meta)
            if not (current is not None and current.dialog == opening and current.main == source.main
                    and current.drawable[1:] == source.drawable[1:]
                    and all(meta[key] == after[key] for key in ("xid", "pid", "start_time", "control_epoch",
                                                               "geometry_epoch", "host", "session"))
                    and meta["sequence"] > after["sequence"] and meta["frame_id"] != after["frame_id"]):
                raise SaveAsUnproved("save_as_dialog_transition_unproved")
            yield frame, meta, current
        finally:
            cancel_native_frame(self.readback.session, frame, meta)


def _execute_edit(client, run, observed, decision, identity, cancellation, *, document=None, readback=None,
                  save_as=None):
    from standpoint import computer_use as cu
    from standpoint.coordinator import Settlement
    from standpoint.observation import RASTER_ACTIONS, program_editable
    from standpoint.protocol import clipboard_action
    from standpoint.session import json_bytes, require

    meta = observed.metadata
    frame_id = meta["frame_id"]
    action = decision["action"]
    if cancellation.is_set():
        raise ProgramActionRefused("CANCELLED")
    require(decision["observation"] == observed.identity, "foreign Program decision")
    command = name = chooser = None
    if save_as is not None:
        document = save_as.allocation.program_document
        command, name, chooser = save_as.admit(observed, action, document)
    interaction = program_interaction(action)
    raster = action["kind"] in RASTER_ACTIONS
    clipboard = clipboard_action(action)
    save_key = action["kind"] == "key" and (action["keysym"] or "").lower() == "ctrl+s"
    save = save_key and command is None
    controls = target = edit = None
    if clipboard is not None:
        edit, _ = program_editable(observed.frame, meta)
    elif interaction and command is None:
        controls, target = _interaction_witness(observed, action, readback)
    elif not raster and (command in (None, "open")):
        edit, _ = program_editable(observed.frame, meta)
        if (action["kind"] != "type" and not (save or command == "open") or edit is None or not edit["focused"]
                or action["kind"] == "type" and edit["selection"] is not None
                or command == "open" and action["element_id"] is not None
                or action["element_id"] not in (None, edit["element_id"])):
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "editable_unavailable")
    expected_save = ()
    save_identity = None
    if save:
        if document is None or not document.matches(observed.window):
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
        save_identity, before, expected_save = _save_delta(
            document, edit["text"], sample_identity=save_as is not None and document.file_identity is not None)
    native_action = (action if interaction or raster or command or clipboard is not None
                     else dict(action, element_id=edit["element_id"]))
    body = {"run": run, "proposal_id": identity, "host": meta["host"], "session": meta["session"],
            "frame": frame_id, "target": frame_id,
            "decision": dict(decision, observation=frame_id, action=native_action)}
    if command == "save" and _save_as_enter_focus(observed.window, decision):
        # The resident arms its unmap witness implicitly for Return.
        body["focus_program"] = "main"
    expected = cu._proposal_digest(json_bytes(body).decode(), "visual")
    trace = {}

    def persist(submitted):
        if cancellation.is_set():
            raise ProgramActionRefused("CANCELLED")
        if observed.persist_native is not None:
            observed.persist_native(submitted, expected)
        if chooser is not None:
            save_as.recheck(observed, chooser)
        elif interaction and command is None:
            _recheck_interaction(observed, readback, controls)
        if watch is not None and watch._events():
            raise ProgramActionRefused("UNPROVED", "save_as_directory_changed_before_dispatch")
        if save:
            try:
                if document.read() != before:
                    raise ValueError("Program document changed")
            except (OSError, ValueError) as error:
                raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "save_parent_unproved") from error
        if not raster and cancellation.is_set():
            raise ProgramActionRefused("CANCELLED")

    original_reply = None

    def program_proposal(raw, rejoin):
        nonlocal original_reply
        if raster and not rejoin and cancellation.is_set():
            raise ProgramActionRefused("CANCELLED")
        if raster and not rejoin and getattr(cancellation, "request_scoped", False):
            control = client.proposal_control(raw)
            cancellation.attach_native(control)
            try:
                reply = control.execute()
            except ValueError as error:
                if getattr(error, "rc", None) == 2 and getattr(error, "code", None) in {"cancelled", "disconnected"}:
                    raise ProgramActionRefused("CANCELLED") from error
                raise
        else:
            reply = client.proposal(raw, rejoin)
        original_reply = json.loads(reply, object_pairs_hook=cu.check_pins.unique_object)
        return json.dumps(program_reply(original_reply, action))

    verified_save = expected_save if save_identity is None else ()
    watch = None
    try:
        port = SimpleNamespace(proposal=program_proposal) if raster or interaction and command is None else client
        if save_identity is not None:
            name = document.path.name
        files = save_as.documents.watch(name, original=save_identity) if name is not None else nullcontext()
        with files as watch:
            terminal = cu.exchange_proposal(port, body, trace, persist, expected_digest=expected,
                                            compare_journal=False)
            if command in {"open", "save", "cancel"} and terminal["status"] == "settled":
                try:
                    proof = save_as.settle(command, observed, terminal, edit, watch)
                    terminal["program_document_effect"] = proof
                except (SaveAsUnproved, OSError, ValueError) as error:
                    terminal["reason"] = str(error) if isinstance(error, SaveAsUnproved) else "save_as_readback_unproved"
            if save_identity is not None and terminal["status"] == "settled":
                try:
                    saved, _ = _wait_for_save(lambda: watch.verify(expected_save), save_as.readback.session,
                                              meta["control_epoch"] + 1)
                except SaveAsUnproved as error:
                    terminal["reason"] = str(error)
                else:
                    # GIO can replace the existing inode atomically. The checked
                    # write is the only point where the bound handle may rotate.
                    save_as.allocation.program_document = replace(document, file_identity=saved[:2])
                    verified_save = expected_save
    except SaveAsUnproved as error:
        raise ProgramActionRefused("UNPROVED", str(error)) from error
    except cu.UnsettledAction as error:
        error.trace = trace
        raise
    delivered = terminal["dispatch_count"] == 1 and (interaction or clipboard is not None and
                                                      terminal["status"] == "unproved")
    epoch = meta["control_epoch"] + int(terminal["status"] == "settled" or delivered)
    if command in {"open", "save", "cancel"} and terminal.get("program_document_effect"):
        epoch = terminal["effect"]["after"]["control_epoch"]
    elif (successor := startup_successor(terminal)) is not None:
        epoch = successor["control_epoch"]
    return Settlement(epoch, native_reply=original_reply or trace["reply"], native_body=body,
                      issued_editable=edit, expected_save=verified_save, program_controls=controls,
                      program_target=target)


_EDITOR_STARTUP_SECONDS = 4.0


def _editor_startup_unready(failure):
    if failure is not None:
        return {"ax_readiness": "unavailable", "reason": failure}, failure
    return {"ax_readiness": "pending", "reason": "ax_deadline", "next_action": "observe"}, "ax_deadline"


@contextmanager
def _startup_capture_span(progress):
    captures = getattr(progress, "captures", None)
    if captures is None:
        with _dispatch_span("discarded_capture"):
            yield
        return
    # Publish the start before calling capture. The waiter can snapshot this
    # interval at its deadline while the worker still owns the frame.
    interval = [time.monotonic_ns(), None]
    captures.append(interval)
    try:
        yield
    finally:
        interval[1] = time.monotonic_ns()


def _editor_startup_limitation(session, binding, deadline, stopping, progress):
    from standpoint.computer_use import cancel_native_frame
    from standpoint.observation import _edit_witness, _program_witness

    # The parent's absolute deadline bounds every child. The worker never
    # starts a fresh allowance, even when it was queued behind other work.
    last = None
    while not stopping() and time.monotonic() < deadline:
        frame = meta = None
        try:
            with _startup_capture_span(progress):
                frame = bounded_child(session.capture, deadline)
            meta = json.loads(frame.metadata)
            if (meta["host"] != binding["host"] or meta["session"] != session.id
                    or any(meta[key] != binding["binding"][key] for key in ("xid", "pid", "start_time"))):
                progress.failure = "ax_witness_unavailable"
                return _editor_startup_unready(progress.failure)
            if stopping() or time.monotonic() >= deadline:
                break
            witness_frame = frame
            if callable(read := getattr(frame, "program_editable", None)):
                witness_frame = SimpleNamespace(program_editable=partial(bounded_child, read, deadline))
            witness, witness_reason, ax = _program_witness(witness_frame, meta)
            edit, reason = _edit_witness(witness, witness_reason, meta)
            if ax.get("ax_readiness") == "unavailable" or reason == "ax_witness_unavailable":
                progress.failure = reason
                return _editor_startup_unready(reason)
            if stopping():
                break
            progress.failure = None
            # The bounded read returned inside the allowance. Its focus proof
            # survives a clock tick and the frame disposal that follow it, so
            # record it before either can reach the waiter.
            if edit is not None and edit["focused"] and edit["selection"] is None:
                progress.ready = ax, None
                return progress.ready
            if time.monotonic() >= deadline:
                break
            last = ax, reason or "editable_unavailable"
        except ParentDeadline:
            break
        except (OSError, ValueError, KeyError, TypeError):
            if last is None:
                progress.failure = "ax_witness_unavailable"
        finally:
            if frame is not None:
                cancel_native_frame(session, frame, meta)
                del frame
        time.sleep(max(0, min(0.05, deadline - time.monotonic())))
    if last is not None and last[0].get("ax_readiness") != "pending":
        return last
    return _editor_startup_unready(progress.failure)


def open_program(allocation, argv):
    from standpoint import cli

    # The transport allocator also serves browser and existing test adapters. Its
    # native Program route uses the same custody and teardown methods as those callers.
    if not isinstance(allocation, cli._DynamicAllocation):
        return allocation.open(), None

    runtime = cli.admit_native_runtime(cli.ROOT, cli._host_binary(), selected_release=allocation.selected_release)
    try:
        image = json.loads(runtime.module.resolve_program(argv))
    except runtime.module.HostError as error:
        raise LaunchUnavailable(_PROGRAM_REFUSALS.get(error.code, "LAUNCH_FAILED")) from error

    allocation._claim()
    display, reservation = allocation.paths.enter_context(cli._reserve_display())
    allocation.display = display
    allocation.display_endpoint = f"display:{display[1:]}"
    info = os.fstat(reservation.fileno())
    allocation.resources["reservation"] = {"display": display, "dev": info.st_dev, "ino": info.st_ino}
    allocation._record("reservation.json", status="starting")
    allocation._check_paths()
    allocation.resources["host"] = host = {}
    client, _, allocation.incarnation = allocation.host.enter_context(
        cli._owned_host(allocation.run, runtime=runtime, display_reservation=(display, reservation),
                        evidence=host, temp_root=allocation.temp_root))
    allocation._record("resident.json", status="starting")
    allocation._check_paths()
    allocation._check_reservation(reservation)

    request = {
        "run": allocation.run_id,
        "placement": {"kind": "new", "display": display, "screen": "1280x900x24"},
        "launch": {"kind": "argv", "argv": argv},
        "executable_identity": image,
    }
    try:
        session = cli._attempt_open(allocation.receipt, client.open_program, request, program=request)
    except runtime.module.HostError as error:
        if error.rc == cli.REFUSED and (
            cli._open_refused(error, program=request)
            or error.code in _PROGRAM_REFUSALS
            or error.code in _RESIDENT_PROGRAM_REFUSALS
        ):
            allocation.receipt["open_attempt"]["outcome"] = "refused"
            raise LaunchUnavailable(_PROGRAM_REFUSALS.get(error.code, "LAUNCH_FAILED")) from error
        raise
    allocation.session = session
    binding = cli._visual_session(session, allocation.incarnation, display, False, program=request)
    allocation.receipt["session"] = binding
    allocation.binding = binding
    window = binding["binding"]
    cli.require(binding.get("program_image") == {
        "image": image, "status": "witnessed", "pid": window["pid"], "start_time": window["start_time"],
    } and window["executable"] == image["path"], "unproved Program executable")
    allocation._check_reservation(reservation)
    allocation._surface_resources(binding)
    allocation._check_paths()
    document = None
    editor = Path(image["path"]).name == "gedit"
    if editor and len(argv) == 2:
        path = Path(argv[1])
        if path.is_absolute():
            try:
                if path.resolve(strict=True) == path and path.is_file():
                    info = path.parent.stat()
                    # The title at launch may still be Untitled Document. Each
                    # publication must prove the requested file including its directory.
                    title = f"{path.name} ({path.parent}) - gedit"
                    document = ProgramDocument(path, title, (info.st_dev, info.st_ino))
            except OSError:
                pass
    allocation.program_document = document
    readback = ProgramReadback(allocation, session, argv) if "bus" in binding else None
    allocation.program_readback = readback
    save_as = None
    if editor and readback is not None:
        allocation.program_documents = ProgramDocuments.create(Path(allocation.resources["home"]["path"]) / "documents")
        save_as = _GeditSaveAs(allocation, readback)
        session = _ProgramSession(session, allocation)
    allocation._record("allocation.json", status="open")
    allocation.execute_decision = partial(_execute_edit, client, allocation.run_id, document=document,
                                          readback=readback, save_as=save_as)
    return session, image
