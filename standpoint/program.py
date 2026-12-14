"""Open a dynamic Program through the resident's executable identity check."""

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from types import SimpleNamespace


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
    "stale_frame": "STALE_FRAME",
    "stale_focus": "STALE_FRAME",
    "stale_geometry": "STALE_FRAME",
    "invalid_grant": "STALE_FRAME",
    "stale_target": "STALE_FRAME",
    "target_mismatch": "STALE_FRAME",
    "window_not_viewable": "STALE_FRAME",
    "foreign_focus": "UNSUPPORTED_CAPABILITY",
    "modal_blocks_window": "UNSUPPORTED_CAPABILITY",
    "occluded": "UNSUPPORTED_CAPABILITY",
    "drawable_obscured": "UNSUPPORTED_CAPABILITY",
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

    def matches(self, window):
        return (window is not None and not window.dialog
                and window.title in (self.title, "*" + self.title))

    def read(self):
        from standpoint.computer_use import _exchange_file_info, _exchange_file_read

        parent = self.path.parent
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if (info.st_dev, info.st_ino) != self.parent_identity:
                raise OSError("Program document directory changed")
            identity = _exchange_file_info(directory, self.path.name)
            data = _exchange_file_read(directory, self.path.name, identity)
            if not os.path.samestat(info, parent.lstat()):
                raise OSError("Program document directory changed")
            return data
        finally:
            os.close(directory)


_ACCESSIBLE = "org.a11y.atspi.Accessible"
_COMPONENT = "org.a11y.atspi.Component"
_TEXT = "org.a11y.atspi.Text"
_ROOT = "/org/a11y/atspi/accessible/root"
_BUS = "org.freedesktop.DBus"
_BUS_PATH = "/org/freedesktop/DBus"
# AtspiStateType bit indices in GetState's pair of uint32 words.
_ACTIVE, _DEFUNCT, _EDITABLE, _FOCUSED, _SENSITIVE, _SHOWING, _VISIBLE = (1, 6, 7, 12, 24, 25, 30)
_CONTROL_STATE = (1 << 4) | (1 << 10) | (1 << 23)  # CHECKED, EXPANDED, SELECTED
_KEYS = {"tab", "return", "escape"}
_CALCULATOR_BUTTONS = frozenset("0 1 2 3 4 5 6 7 8 9 + − × ÷ = . ( )".split())


@dataclass(frozen=True)
class ProgramControls:
    application: str
    window: str
    focus: tuple[str, str] | None
    values: tuple[tuple[str, str], ...]
    controls: tuple[tuple[str, str, tuple[int, ...], int], ...] = ()
    dialog: bool = False

    def control(self, target):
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
        self.calculator = Path(self.binding["binding"]["executable"]).name == "gnome-calculator"
        self.question = (Path(self.binding["binding"]["executable"]).name == "zenity"
                         and argv[1:] == ["--question"])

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
            return self._read(window, deadline=deadline)
        except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
            return None

    def _read(self, window, *, deadline):
        bus = self.binding["bus"]
        self._pinned_path("bus_socket")
        _process_stat(bus["pid"], bus["start_time"])
        _, pid, birth = window.drawable
        _process_stat(pid, birth)
        if deadline is None:
            deadline = time.monotonic() + 3

        def call(destination, path, interface, method, *args):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("Program readback expired")
            output = subprocess.run(
                ["/usr/bin/busctl", "--address=" + bus["address"], "--json=short", "--auto-start=no",
                 "call", destination, path, interface, method, *args],
                env={"LC_ALL": "C"}, capture_output=True, check=True, timeout=min(remaining, 0.5),
            ).stdout
            if len(output) > 65536:
                raise ValueError("Program readback exceeded its extent")
            return json.loads(output)["data"][0]

        registry = call(_BUS, _BUS_PATH, _BUS, "GetNameOwner", "s", "org.a11y.atspi.Registry")
        access = self.binding["accessibility"]
        if (access["status"] != "witnessed"
                or call(_BUS, _BUS_PATH, _BUS, "GetConnectionUnixProcessID", "s", registry) != access["pid"]):
            return None
        _process_stat(access["pid"], access["start_time"])
        apps = call(registry, _ROOT, _ACCESSIBLE, "GetChildren")
        accepted = [(name, path) for name, path in apps if name.startswith(":")
                    and call(_BUS, _BUS_PATH, _BUS, "GetConnectionUnixProcessID", "s", name) == pid]
        if len(accepted) != 1:
            return None
        app, root = accepted[0]

        def children(path):
            rows = call(app, path, _ACCESSIBLE, "GetChildren")
            if any(name != app for name, _ in rows):
                raise ValueError("foreign Program control")
            return [child for _, child in rows]

        def state(path):
            return call(app, path, _ACCESSIBLE, "GetState")[0]

        def has(bits, *flags):
            return all(bits & (1 << flag) for flag in flags)

        def name(path):
            return call(app, path, "org.freedesktop.DBus.Properties", "Get",
                        "ss", _ACCESSIBLE, "Name")["data"]

        candidates = []
        surface = [0, 0, *window.size]
        for path in children(root):
            bits = state(path)
            if not has(bits, _SHOWING, _VISIBLE) or name(path) != window.title:
                continue
            screen = call(app, path, _COMPONENT, "GetExtents", "u", "0")
            if screen == [*window.root_origin, *window.size] or (
                    screen == surface and has(bits, _ACTIVE)
                    and call(app, path, _COMPONENT, "GetExtents", "u", "1") == surface):
                candidates.append(path)
        if len(candidates) != 1:
            return None
        path, = candidates
        stack, seen, focus, values, controls = children(path), set(), [], [], []
        while stack:
            node = stack.pop()
            if node in seen or len(seen) + len(stack) >= 384:
                return None
            seen.add(node)
            bits = state(node)
            if has(bits, _DEFUNCT) or not has(bits, _SHOWING, _VISIBLE):
                continue
            if has(bits, _FOCUSED, _SENSITIVE):
                focus.append((app, node))
            if self.calculator and has(bits, _EDITABLE):
                interfaces = call(app, node, _ACCESSIBLE, "GetInterfaces")
                if _TEXT in interfaces:
                    value = call(app, node, _TEXT, "GetText", "ii", "0", "4097")
                    if not isinstance(value, str) or len(value) > 4096:
                        return None
                    values.append((node, value))
            if not self.calculator and not self.question and has(bits, _SENSITIVE):
                role = call(app, node, _ACCESSIBLE, "GetRoleName")
                if role in {"menu item", "check menu item", "radio menu item", "list item",
                            "tree item", "table row", "toggle button"}:
                    bounds = call(app, node, _COMPONENT, "GetExtents", "u", "1")
                    controls.append((node, name(node), tuple(bounds), bits & _CONTROL_STATE))
            stack.extend(children(node))
        question = self.question and call(app, path, _ACCESSIBLE, "GetRoleName") == "dialog"
        self._pinned_path("bus_socket")
        _process_stat(pid, birth)
        return ProgramControls(app, path, focus[0] if len(focus) == 1 else None,
                               tuple(values), tuple(controls), question)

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
    if (action["kind"] in RASTER_ACTIONS and terminal["status"] == "unproved"
            and terminal.get("reason") == "region_change_unproved"):
        return dict(reply, terminal=dict(terminal, status="settled"))
    return reply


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


def _execute_edit(client, run, observed, decision, identity, cancellation, *, document=None, readback=None):
    from standpoint import computer_use as cu
    from standpoint.coordinator import Settlement
    from standpoint.observation import RASTER_ACTIONS, program_editable
    from standpoint.session import json_bytes, require

    meta = observed.metadata
    frame_id = meta["frame_id"]
    action = decision["action"]
    if cancellation.is_set():
        raise ProgramActionRefused("CANCELLED")
    require(decision["observation"] == observed.identity, "foreign Program decision")
    interaction = program_interaction(action)
    raster = action["kind"] in RASTER_ACTIONS
    save = action["kind"] == "key" and (action["keysym"] or "").lower() == "ctrl+s"
    controls = target = edit = None
    if interaction:
        controls, target = _interaction_witness(observed, action, readback)
    elif not raster:
        edit, _ = program_editable(observed.frame, meta)
        if (action["kind"] != "type" and not save or edit is None or not edit["focused"]
                or not save and edit["selection"] is not None
                or action["element_id"] not in (None, edit["element_id"])):
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "editable_unavailable")
    expected_save = ()
    if save:
        if document is None or not document.matches(observed.window):
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
        try:
            before = document.read()
            before.decode("utf-8")
            buffer = edit["text"].encode("utf-8")
        except (OSError, ValueError) as error:
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "save_parent_unproved") from error
        if b"\r" in before or before.startswith(b"\xef\xbb\xbf"):
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
        expected_save = (buffer,) if buffer.endswith(b"\n") else (buffer, buffer + b"\n")
        if before in expected_save:
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
    native_action = action if interaction or raster else dict(action, element_id=edit["element_id"])
    body = {"run": run, "proposal_id": identity, "host": meta["host"], "session": meta["session"],
            "frame": frame_id, "target": frame_id,
            "decision": dict(decision, observation=frame_id, action=native_action)}
    expected = cu._proposal_digest(json_bytes(body).decode(), "visual")
    trace = {}

    def persist(submitted):
        if cancellation.is_set():
            raise ProgramActionRefused("CANCELLED")
        if observed.persist_native is not None:
            observed.persist_native(submitted, expected)
        if interaction:
            _recheck_interaction(observed, readback, controls)
        if save:
            try:
                if document.read() != before:
                    raise ValueError("Program document changed")
            except (OSError, ValueError) as error:
                raise ProgramActionRefused("UNSUPPORTED_CAPABILITY", "save_parent_unproved") from error
        if cancellation.is_set():
            raise ProgramActionRefused("CANCELLED")

    original_reply = None

    def program_proposal(raw, rejoin):
        nonlocal original_reply
        original_reply = json.loads(client.proposal(raw, rejoin), object_pairs_hook=cu.check_pins.unique_object)
        return json.dumps(program_reply(original_reply, action))

    try:
        port = SimpleNamespace(proposal=program_proposal) if action["kind"] == "click" or raster else client
        terminal = cu.exchange_proposal(port, body, trace, persist, expected_digest=expected,
                                        compare_journal=False)
    except cu.UnsettledAction as error:
        error.trace = trace
        raise
    epoch = meta["control_epoch"] + int(terminal["status"] == "settled" or interaction and terminal["dispatch_count"] == 1)
    return Settlement(epoch, native_reply=original_reply or trace["reply"], native_body=body,
                      issued_editable=edit, expected_save=expected_save, program_controls=controls,
                      program_target=target)


def _editor_startup_limitation(session, binding):
    from standpoint.computer_use import cancel_native_frame
    from standpoint.observation import program_editable

    if binding.get("accessibility", {}).get("status") != "witnessed":
        return "ax_bridge_unavailable"
    frame = meta = None
    try:
        # The resident gives its first ordinary Program capture the AX registration budget.
        frame = session.capture()
        meta = json.loads(frame.metadata)
        if (meta["host"] == binding["host"] and meta["session"] == session.id
                and all(meta[key] == binding["binding"][key] for key in ("xid", "pid", "start_time"))):
            edit, reason = program_editable(frame, meta)
            if edit is not None and edit["focused"] and edit["selection"] is None:
                return None
            return reason or "editable_unavailable"
    except (OSError, ValueError, KeyError, TypeError):
        pass
    finally:
        if frame is not None:
            cancel_native_frame(session, frame, meta)
    return "ax_witness_unavailable"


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
        cli._owned_host(allocation.run, runtime=runtime, display_reservation=(display, reservation), evidence=host))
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
    allocation._record("allocation.json", status="open")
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
    allocation.execute_decision = partial(_execute_edit, client, allocation.run_id, document=document,
                                          readback=readback)
    if editor:
        allocation.program_startup_limitation = _editor_startup_limitation(session, binding)
    return session, image
