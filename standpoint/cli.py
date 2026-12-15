"""Run a Standpoint task in an owned Linux session."""

import argparse
import ctypes
from base64 import b64encode
from collections import Counter
from contextlib import ExitStack, closing, contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
import fcntl
from functools import partial
import json
import math
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
from urllib.parse import unquote_to_bytes, urlsplit
from uuid import uuid4

from contracts.standpoint_l1 import WireError, positive, sha256
from standpoint.computer_use import (
    BROWSER_READBACK_TIMEOUT_S, ComputerUse, ComputerUseError, LinuxPerception, PlannerRefused,
    UnsettledAction, _bound, _program_open_name, _proposal_digest, describe_native_frame, native_status,
    validate_proposal_reply,
    read_browser_store, read_program_exchange,
)
from standpoint.control import LAUNCH_LIST, Outcome, PROPOSE, SESSION_OPEN, _request_scale
from standpoint.coordinator import Observation, SerialVmActor, SessionActor, Settlement, _context
from standpoint.effects import box_in_bounds, delivery_evidence
from standpoint.goal_readback import ReadbackUnavailable, SnapshotPending, network_enforcement
from standpoint.observation import public_target
from standpoint.prepared_vm import PreparedVmError, PreparedVmRegistry, serial_action_allowed
from standpoint.program import LaunchUnavailable, ProgramActionRefused, _execute_edit
from standpoint.runtime_identity import admit_native_runtime, check_native_runtime, checkout_revision
from standpoint.session import (
    ENV, TIMEOUT, LaunchPrerequisiteError, LinuxProfiles, ROOT, _display_address, _display_paths,
    _host_socket, _private_directory_unavailable, _require_private_mode, _reserve_display,
    digest, fixture_manifest, json_bytes,
    private_directory, program_screen, program_seed_name, require, serve_fixture, stage_program,
)
from tools import check_pins


OK, FAILED, REFUSED, CLEANUP_FAILED = 0, 1, 2, 3
SIGNAL_EXIT = {signal.SIGINT: 130, signal.SIGTERM: 143}
OPERATION_ERRORS = (WireError, OSError, ValueError, TimeoutError, subprocess.SubprocessError)
VIEWER_TOOLS = ("Xvfb", "openbox", "xmessage", "xdotool")
VIEWER_ENV = {"LANG": "C.UTF-8", "PATH": os.defpath}
CALLER_DISPLAY = re.compile(r"(?:unix)?:([0-9]+)(?:\.0)?")
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
DEFAULT_MAX_RETAINED_RUNS = 16


READBACK_TIMEOUT_S = {"browser": BROWSER_READBACK_TIMEOUT_S, "program": 5}


def __getattr__(name):
    # Keep the existing module attributes available to provisioned callers on demand.
    if name == "measurement":
        from standpoint import measurement
        return measurement
    if name == "readback_evidence":
        from standpoint import outcome
        return outcome
    if name == "PlannerAdapter":
        from standpoint.planner_adapter import PlannerAdapter
        return PlannerAdapter
    raise AttributeError(name)


def outcome(error):
    detail = str(error)
    if isinstance(error, ReadbackUnavailable):
        return "infrastructure"
    if isinstance(error, UnsettledAction):
        return "effect_unverified"
    if isinstance(error, PlannerRefused):
        return "provider_refused"
    if isinstance(error, TimeoutError) or "timed out" in detail:
        return "infrastructure" if "core" in detail.lower() else "timeout"
    if "done without" in detail:
        return "done_without_goal"
    if "GENERATION_WIRE_BOUND" in detail:
        return "publication_mismatch"
    if isinstance(error, ComputerUseError):
        return "planner_refusal" if "planner" in detail.lower() else "admission_refusal"
    return "infrastructure"


class _HostParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, json.dumps({"rc": 2, "code": "invalid_arguments", "detail": message}) + "\n")


def _window_id(value):
    try:
        xid = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a positive 32-bit window ID") from exc
    if not 0 < xid <= 0xffffffff:
        raise argparse.ArgumentTypeError("expected a positive 32-bit window ID")
    return xid


def _parser(*, host_errors=False):
    parser_class = _HostParser if host_errors else argparse.ArgumentParser
    parser = parser_class(
        prog="standpoint", description=__doc__,
        epilog="Exit codes: 0 completed, 1 run failed, 2 refused/preflight, "
               "3 teardown or receipt failed, 130 interrupted, 143 terminated.",
    )
    parser.add_argument("--config", type=Path, help="absolute path to an autonomous planner configuration")
    commands = parser.add_subparsers(dest="command", required=True)
    host = commands.add_parser("host", help="use a resident Standpoint host on a private socket")
    host.add_argument("--socket", type=Path, required=True)
    ops = host.add_subparsers(dest="op", required=True)
    saved = ops.add_parser("endpoint-add", help="save a VNC or SPICE endpoint")
    saved.add_argument("label")
    saved.add_argument("target")
    saved.add_argument("--key", required=True, help="48 lowercase hex digits, reused only when retrying this add")
    ops.add_parser("endpoint-list", help="list saved active endpoints")
    for verb in ("status", "open", "detach", "retire", "mcp"):
        owner_op = ops.add_parser(f"endpoint-{verb}", help=f"{verb} a saved endpoint on this resident")
        owner_op.add_argument("handle")
        owner_op.add_argument("revision", type=int)
    profiles = ops.add_parser("profiles", help="list existing Google Chrome profiles or discover gedit")
    profiles.add_argument("--app")
    selected = ops.add_parser(
        "profile-open", help="observe an existing Google Chrome profile",
        description="Observe a Chrome profile. Launch defaults to a disposable private copy of the selected profile.",
    )
    selected.add_argument("--app", default="chrome")
    for profile_parser in (profiles, selected):
        profile_parser.add_argument("--user-data-dir", help="existing Google Chrome user data directory")
    selected.add_argument("--profile-id")
    selected.add_argument("--mode", choices=("launch", "attach"), required=True)
    selected.add_argument("--placement", choices=("private", "desktop"), default=argparse.SUPPRESS,
                          help="required for attach, defaults to private for launch")
    selected.add_argument("--viewer", choices=("none",), required=True)
    selected.add_argument("--route", choices=("observe", "cdp"), required=True)
    selected.add_argument("--display", required=True)
    selected.add_argument("--xauthority")
    selected.add_argument("--xid", type=_window_id)
    selected.add_argument("--pid", type=int)
    selected.add_argument("--start-time", type=int)
    opening = ops.add_parser("open", help="start an owned editor")
    opening.add_argument("--display", required=True)
    opening.add_argument("--seed-file", type=Path, required=True)
    attachment = ops.add_parser("attach", help="observe a borrowed X11 client")
    attachment.add_argument("--display")
    attachment.add_argument("--xauthority")
    attachment.add_argument("--xid", type=lambda s: int(s, 0), required=True)
    attachment.add_argument("--pid", type=int, required=True)
    attachment.add_argument("--start-time", type=int, required=True)
    for name, help_text in (
        ("observe-profile", "read the bound Chrome document"),
        ("capture", "capture the bound drawable"), ("type", "type text using a frame grant"),
        ("key", "send a key chord using a frame grant"), ("cancel", "retire a frame grant"),
        ("close", "close an owned session"), ("detach", "detach a borrowed session"),
    ):
        op = ops.add_parser(name, help=help_text)
        op.add_argument("--session", required=True)
        if name == "capture":
            op.add_argument("--rgb-out", type=Path)
        if name in {"type", "key", "cancel"}:
            op.add_argument("--frame", required=True)
        if name == "type":
            op.add_argument("--text", required=True)
        if name == "key":
            op.add_argument("--chord", required=True)
    commands.add_parser("tasks", help="list the frozen task texts")
    run = commands.add_parser(
        "run", help="run a task on a public or explicitly supplied surface",
        epilog="External form: standpoint run --task-file TASK_FILE --fixture-dir FIXTURE_DIR "
               "--profile {Browser,Program,GTK} [existing flags]. See ADR 0015 for the fixture contract.",
    )
    run.add_argument("task", nargs="?", help="frozen task text or a task for --surface")
    run.add_argument("--task-file", type=Path, help="external UTF-8 task file (requires --fixture-dir)")
    run.add_argument("--fixture-dir", type=Path, help="external fixture directory (requires --task-file)")
    run.add_argument("--brain", metavar="ADAPTER", help="select an enabled planner adapter by ID")
    run.add_argument("--profile", help="Browser, Program or borrowed GTK for --task-file, otherwise a surface profile ID")
    run.add_argument("--workspace", type=Path, help="reserve a fresh RUN_ID/exchange under the private run directory")
    run.add_argument("--entry-url", help="confirm the public browser URL when no explicit payload is supplied")
    run.add_argument("--receipt-out", type=Path, help="export the receipt to a new file in a private directory")
    viewer = run.add_mutually_exclusive_group()
    viewer.add_argument("--viewer", choices=("private", "desktop", "none"), default="private",
                        help="place the passive viewer on private Xvfb (default), the caller desktop, or neither")
    viewer.add_argument("--no-viewer", dest="viewer", action="store_const", const="none",
                        help="alias for --viewer none")
    run.add_argument("--viewer-geometry", metavar="WxH+X+Y", help="desktop viewer content size and position")
    run.add_argument("--action-timeout", type=float, metavar="SECONDS",
                     help="deadline for one ordinary headless action (defaults to the configured planner timeout)")
    run.add_argument("--reset-stratum", choices=("cold", "warm"), default="cold", help="record the episode reset stratum in its evidence")
    mcp = commands.add_parser("mcp", help="serve Standpoint tools over stdio")
    mcp.add_argument("task", nargs="?", help="provision a task on a public or explicitly supplied surface")
    control = commands.add_parser("control", help="dispatch Standpoint control requests as JSON lines")
    control.add_argument("task", nargs="?", help="provision a task on a public or explicitly supplied surface")
    for command in (mcp, control):
        command.add_argument("--brain", help=argparse.SUPPRESS)
        command.add_argument("--viewer", choices=("private", "none"), default="private",
                             help="place the passive viewer on private Xvfb (default), or omit it")
        command.epilog = (
            "Task-free sessions retain the newest proved-closed runs. Set STANDPOINT_MAX_RETAINED_RUNS "
            "to a nonnegative decimal integer (0 prunes every proved-closed run). "
            f"An unset, empty or invalid value uses {DEFAULT_MAX_RETAINED_RUNS}."
        )
    doctor = commands.add_parser("doctor", help="check native capabilities and optional planner configuration")
    for command in (doctor, mcp, control):
        command.add_argument("--resident-lane", type=Path,
                             help="private Program registration directory containing lane.json")
    for command in (run, doctor, mcp, control):
        if command is not doctor:
            if command is not run:
                command.add_argument("--profile", help="surface profile ID for an explicit payload")
            command.add_argument("--surface", type=Path, help="directory containing only the surface payload")
            command.add_argument("--entry", help="browser document in the explicit surface payload")
            command.add_argument("--storage-key", help="committed browser storage key for the explicit surface")
            command.add_argument("--open-file", help="program file to open during setup")
        command.add_argument("--runs", type=Path, help="private run directory (STANDPOINT_RUNS)")
    return parser


def _binary(path):
    resolved = path.resolve(strict=True)
    require(resolved.is_file() and os.access(resolved, os.X_OK), f"executable unavailable: {path.name}")
    return resolved


def _viewer_inputs(args, _root):
    tools = {"viewer": _viewer_binary()}
    for name in VIEWER_TOOLS if getattr(args, "viewer", "private") == "private" else ("xdotool",):
        path = shutil.which(name, path=os.defpath)
        require(path is not None, f"viewer requires {name}")
        tools[name] = _binary(Path(path))
    return tools


def _revision(root):
    try:
        root = root.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        raise WireError("Standpoint origin unavailable") from error
    if (root / ".git").exists():
        return checkout_revision(root)
    origin_error = "foreign installed Standpoint origin"
    try:
        from standpoint import _native
        origin = Path(_native.__file__)
        resolved = origin.resolve(strict=True)
    except (AttributeError, ImportError, OSError, RuntimeError, TypeError, ValueError) as error:
        raise WireError(origin_error) from error
    require(origin.is_absolute() and resolved.is_file() and resolved.parent == root / "standpoint", origin_error)
    revision = getattr(_native, "BUILD_REVISION", None)
    require(isinstance(revision, str) and re.fullmatch(r"[a-f0-9]{40}", revision),
            "installed Standpoint build revision unavailable or invalid")
    return revision


@contextmanager
def _planner_environment(values):
    original = {key: os.environ.get(key) for key in values}
    for key, value in values.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    try:
        yield
    finally:
        for key, value in original.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _runtime_home():
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    parent = Path(runtime) if runtime else Path("/run/user") / str(os.getuid())
    private_directory(parent)
    path = parent / "standpoint"
    path.mkdir(mode=0o700, exist_ok=True)
    private_directory(path)
    return path


def _control_paths(args):
    runs_arg = args.runs or os.environ.get("STANDPOINT_RUNS")
    # An explicit doctor scratch directory needs no custody directory.
    home = None if args.command == "doctor" and runs_arg is not None else _runtime_home()
    runs = Path(runs_arg).absolute() if runs_arg is not None else home / "runs"
    if runs_arg is None:
        runs.mkdir(mode=0o700, exist_ok=True)
    private_directory(runs)
    return home, runs


@contextmanager
def _directory_fd(path):
    private_directory(path)
    fd = os.open("/", DIRECTORY_FLAGS)
    try:
        # Walk every component without following links. L3 uses absolute paths,
        # so each parent must also prevent another UID from renaming its child.
        ancestor = Path("/")
        for component in path.parts[1:]:
            parent = os.fstat(fd)
            if parent.st_mode & 0o022 and not parent.st_mode & stat.S_ISVTX:
                mode = f"{stat.S_IMODE(parent.st_mode):04o}"
                raise LaunchPrerequisiteError(
                    f"unsafe directory ancestor {ancestor} has mode={mode}",
                    "private_prefix_required", "Choose a run directory with trusted ancestors.", mode=mode)
            ancestor /= component
            try:
                child = os.open(component, DIRECTORY_FLAGS, dir_fd=fd)
            except OSError as exc:
                raise _private_directory_unavailable(ancestor, exc) from exc
            os.close(fd)
            fd = child
            require(os.fstat(fd).st_uid in (0, os.getuid()), f"foreign directory ancestry: {path}")
        _require_private_mode(path, os.fstat(fd))
        yield fd
    finally:
        os.close(fd)


def _require_same_directory(path, fd):
    with _directory_fd(path) as current:
        require(os.path.samestat(os.fstat(fd), os.fstat(current)), f"directory changed: {path}")


def _require_fresh(directory, name, message):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise WireError(message)


@contextmanager
def _exclusive(home, *, desktop=False):
    with _directory_fd(home) as fd:
        pending = home / "custody.json"
        if not desktop:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise WireError("another Standpoint CLI run holds custody") from exc
            _require_fresh(fd, pending.name, f"prior Standpoint run retains custody; inspect {pending}")
        yield pending, fd


def _publish(path, value, *, directory_fd=None):
    _publish_bytes(path, json_bytes(value) + b"\n", directory_fd=directory_fd)


def _publish_bytes(path, data, *, directory_fd=None):
    with _directory_fd(path.parent) as fd:
        if directory_fd is not None:
            require(os.path.samestat(os.fstat(directory_fd), os.fstat(fd)),
                    f"directory changed: {path.parent}")
        temporary = f".standpoint-{uuid4().hex}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        stream_fd = os.open(temporary, flags, 0o600, dir_fd=fd)
        try:
            with os.fdopen(stream_fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            _require_same_directory(path.parent, fd)
            os.link(temporary, path.name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=fd)
        os.fsync(fd)
        _require_same_directory(path.parent, fd)


def _publish_output(path, value, fd, errors, name):
    try:
        _publish(path, value, directory_fd=fd)
    except OPERATION_ERRORS as exc:
        errors[name] = str(exc)
        return None
    return str(path)


def _run_outputs(receipt, errors, destination, runs_fd, export, export_fd):
    if errors:
        receipt["output_errors"] = errors
    result = {"receipt": _publish_output(destination, receipt, runs_fd, errors, "local_receipt")}
    if export is not None:
        if errors:
            receipt["output_errors"] = errors
        result["receipt_out"] = _publish_output(export, receipt, export_fd, errors, "receipt_export")
    if errors:
        result["output_errors"] = errors
    return result


def _release_custody(pending, fd):
    _require_same_directory(pending.parent, fd)
    os.unlink(pending.name, dir_fd=fd)
    os.fsync(fd)


@contextmanager
def _exchange_fd(exchange, run_fd):
    # The private run directory pins the staging name.
    fd = os.open(exchange.name, DIRECTORY_FLAGS, dir_fd=run_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def _require_same_exchange(exchange, run_fd, fd):
    current = os.stat(exchange.name, dir_fd=run_fd, follow_symlinks=False)
    require(os.path.samestat(os.fstat(fd), current), f"exchange directory changed: {exchange}")


def _require_run_paths(exchange, runs_fd, run_fd, exchange_fd):
    _require_same_directory(exchange.parent.parent, runs_fd)
    if run_fd is not None:
        _require_same_directory(exchange.parent, run_fd)
    if exchange_fd is not None:
        _require_same_exchange(exchange, run_fd, exchange_fd)


def _process_start(pid, *, include_zombie=False):
    try:
        _, separator, tail = Path(f"/proc/{pid}/stat").read_text().rpartition(")")
    except FileNotFoundError:
        return None
    fields = tail.split()
    require(separator and len(fields) > 19 and fields[19].isdigit(), "process identity is unreadable")
    birth = int(fields[19])
    require(not include_zombie or birth > 0, "process identity is unreadable")
    return None if not include_zombie and fields[0] == "Z" else birth


def _publish_custody(pending, fd, record):
    pid = os.getpid()
    birth = _process_start(pid)
    require(birth is not None, "custody owner identity is absent")
    _publish(pending, {**record, "pid": pid, "pid_starttime": birth}, directory_fd=fd)


def _reserve_desktop(pending, fd, runs_fd, destination, record):
    # Serialize reclamation and publication with other CLI admissions. Desktop
    # runs release this lock before opening a native surface or viewer.
    deadline = time.monotonic() + 0.25
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError as exc:
            if time.monotonic() >= deadline:
                raise WireError("another Standpoint CLI run holds custody") from exc
            time.sleep(0.01)
    try:
        _require_same_directory(pending.parent, fd)
        run_id = record["run_id"]
        conflict = "run ID already exists; choose a fresh exchange"
        _require_fresh(runs_fd, run_id, conflict)
        _require_fresh(runs_fd, destination.name, conflict)
        try:
            existing_fd = os.open(pending.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError:
            pass
        else:
            message = f"prior Standpoint run retains custody; inspect {pending}"
            with os.fdopen(existing_fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
                        stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 16384, message)
                marker = json.load(stream)
            require(isinstance(marker, dict) and marker.get("run_id") == run_id and
                    type(marker.get("pid")) is int and marker["pid"] > 0 and
                    type(marker.get("pid_starttime")) is int and marker["pid_starttime"] > 0, message)
            require(_process_start(marker["pid"]) != marker["pid_starttime"], message)
            # A different --runs root can still own the same home-wide ID.
            old_runs = marker.get("runs")
            require(isinstance(old_runs, str), message)
            with _directory_fd(Path(old_runs)) as old_fd:
                _require_fresh(old_fd, run_id, message)
                _require_fresh(old_fd, destination.name, message)
            os.unlink(pending.name, dir_fd=fd)
        _publish_custody(pending, fd, record)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


class _ActionInterrupted(UnsettledAction):
    """The launcher vanished or the owned action exceeded its deadline."""


def _supervised_run(cancel, execute):
    # The child retains the manager, custody lock and cleanup path if the public launcher dies.
    parent = os.getpid()
    watched = {*SIGNAL_EXIT, signal.SIGUSR1}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, watched)
    try:
        child = os.fork()
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        raise
    if child:
        try:
            with os.fdopen(os.pidfd_open(child), "rb", buffering=0) as owner:
                def forward(signum, _frame):
                    try:
                        signal.pidfd_send_signal(owner.fileno(), signum)
                    except ProcessLookupError:
                        pass
                handlers = {sig: signal.signal(sig, forward) for sig in SIGNAL_EXIT}
                try:
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
                    status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
                    return status if status >= 0 else 128 - status
                finally:
                    for sig, handler in handlers.items():
                        signal.signal(sig, handler)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    status = FAILED
    try:
        cancel.launcher_pid = parent
        with cancel.signals():
            signal.signal(signal.SIGUSR1, cancel.guard_signal)
            signal.signal(signal.SIGALRM, cancel.guard_signal)
            # Linux PR_SET_PDEATHSIG. Check parent identity after arming to cover early death.
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.prctl(1, signal.SIGUSR1, 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "cannot monitor launcher lifetime")
            if os.getppid() != parent:
                cancel.guard_signal(signal.SIGUSR1, None)
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            status = execute()
    except OPERATION_ERRORS as exc:
        print(f"standpoint: {exc}", file=sys.stderr)
        status = REFUSED
    except Exception as exc:
        print(f"standpoint: supervisor failed: {exc}", file=sys.stderr)
    finally:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            os._exit(status)


class _Cancellation:
    def __init__(self):
        self.received = []
        self._native_attempt = None
        self.launcher_pid = None
        self.deadline = None
        self.action_timeout = None
        self.guard_reason = None

    def guard_signal(self, signum, _frame):
        if signum == signal.SIGUSR1 and os.getppid() == self.launcher_pid:
            return
        if signum == signal.SIGALRM and (self.deadline is None or time.monotonic() < self.deadline):
            return
        self.guard_reason = self.guard_reason or ("launcher_died" if signum == signal.SIGUSR1 else "deadline_expired")
        self.cancel_native_attempt()
        if self.deadline is not None:
            raise _ActionInterrupted(self.guard_reason)

    @contextmanager
    def action(self):
        if self.launcher_pid is None:
            yield
            return
        self.check()
        self.deadline = time.monotonic() + self.action_timeout
        try:
            signal.setitimer(signal.ITIMER_REAL, self.action_timeout)
            self.check()
            yield
            if time.monotonic() >= self.deadline:
                self.guard_signal(signal.SIGALRM, None)
            self.check()
        finally:
            self.deadline = None
            signal.setitimer(signal.ITIMER_REAL, 0)

    def request(self, signum, _frame):
        # The handler may run during acquisition, a cleanup call or another
        # handler. Record the request without locks, I/O or exceptions.
        self.received.append(signum)
        self.cancel_native_attempt()

    def cancel_native_attempt(self):
        token = self._native_attempt
        if token is not None:
            token.cancel()

    @contextmanager
    def native_attempt(self, token):
        require(self._native_attempt is None, "a native attempt is already active")
        self._native_attempt = token
        try:
            if self.is_set():
                token.cancel()
            yield
        finally:
            self._native_attempt = None

    @property
    def signum(self):
        return self.received[0] if self.received else None

    def is_set(self):
        return bool(self.received) or self.guard_reason is not None

    def check(self):
        if self.guard_reason:
            raise _ActionInterrupted(self.guard_reason)
        if self.is_set():
            raise InterruptedError("run cancelled")

    @contextmanager
    def signals(self):
        handlers = {sig: signal.signal(sig, self.request) for sig in SIGNAL_EXIT}
        try:
            yield
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
            for sig in self.received[1:]:
                print(f"standpoint: additional {signal.Signals(sig).name} recorded. "
                      "Cancellation and teardown continued.", file=sys.stderr)


def _wait_process_exit(process, pidfd, timeout):
    if pidfd is None:
        process.wait(timeout=timeout)
        return
    ready = select.poll()
    mask = select.POLLIN | select.POLLHUP
    ready.register(pidfd, mask)
    end = time.monotonic() + timeout
    while (remaining := end - time.monotonic()) > 0:
        try:
            events = ready.poll(math.ceil(remaining * 1000))
        except InterruptedError:
            continue
        if any(event & mask for _, event in events):
            process.wait()
            return
        if events:
            raise OSError("viewer pidfd readiness unproved")
        break
    raise subprocess.TimeoutExpired(process.args, timeout)


def _stop_process(process, *, owned_viewer=False):
    if process.poll() is not None:
        return
    pidfd = None
    if owned_viewer:
        try:
            pidfd = os.pidfd_open(process.pid)
        except ProcessLookupError:
            if process.poll() is not None:
                return
            raise
        except (AttributeError, OSError):
            pass
    try:
        process.terminate()
        try:
            _wait_process_exit(process, pidfd, 3)
        except subprocess.TimeoutExpired:
            process.kill()
            _wait_process_exit(process, pidfd, 3)
    except ProcessLookupError:
        if process.poll() is None:
            raise
    finally:
        if pidfd is not None:
            os.close(pidfd)


class _Display:
    """Start an authenticated Xvfb with a run-owned foreground sentinel."""

    def __init__(self, binaries, scratch, cancel, stack, *, check=None, name=None, managed=True):
        check = cancel.check if check is None else check
        check()
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="standpoint-display-", dir=scratch)))
        auth = work / "Xauthority"
        name = _private_display() if name is None else name
        self.processes = []
        # Native X11 reads the display number from the cookie. Verify the same
        # number on Xvfb's readiness pipe before using the authenticated seat.
        number_requested = name[1:].encode("ascii")
        fields = (b"", number_requested, b"MIT-MAGIC-COOKIE-1", os.urandom(16))
        fd = os.open(auth, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(struct.pack("!H", 65535))
            for field in fields:
                stream.write(struct.pack("!H", len(field)) + field)

        def start(argv, env, **options):
            check()
            process = subprocess.Popen(
                argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True, **options,
            )
            stack.callback(_stop_process, process)
            if not managed:
                self.processes.append((process, _process_start(process.pid, include_zombie=True)))
            return process

        read_fd, write_fd = os.pipe()
        try:
            try:
                server = start([binaries["Xvfb"], name, "-displayfd", str(write_fd),
                                "-screen", "0", "1700x1050x24",
                                "-nolisten", "tcp", "-noreset", "-auth", auth], VIEWER_ENV, pass_fds=(write_fd,))
            finally:
                os.close(write_fd)
            # Xvfb writes the number and its newline separately; closing before the newline fails it with EPIPE.
            deadline, number = time.monotonic() + 5, b""
            while not number.endswith(b"\n"):
                check()
                remaining = deadline - time.monotonic()
                require(remaining > 0, "private Xvfb did not become ready")
                if select.select([read_fd], [], [], min(.05, remaining))[0]:
                    chunk = os.read(read_fd, 32)
                    number += chunk
                    require(chunk and len(number) <= 32, "private Xvfb did not provide an admitted display")
            number = number.strip()
            require(number == number_requested and server.poll() is None,
                    "private Xvfb did not provide an admitted display")
        finally:
            os.close(read_fd)
        self.name = name
        self.auth = auth
        if not managed:
            return
        env = {**VIEWER_ENV, "DISPLAY": self.name, "XAUTHORITY": str(auth), "HOME": str(work)}
        wm = start([binaries["openbox"], "--sm-disable", "--config-file", "/dev/null"], env)
        title = f"standpoint-sentinel-{uuid4().hex}"
        sentinel = start([binaries["xmessage"], "-title", title, "-geometry", "180x80+10+10",
                          "Standpoint focus sentinel"], env)

        deadline = time.monotonic() + 8

        def xdotool(*args):
            check()
            argv = [binaries["xdotool"], *args]
            end = min(deadline, time.monotonic() + 2)
            with ExitStack() as probe:
                process = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                probe.enter_context(process.stdout)
                probe.callback(_stop_process, process)
                while True:
                    check()
                    remaining = end - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(argv, 2)
                    try:
                        stdout, _ = process.communicate(timeout=min(.05, remaining))
                        return process.returncode, stdout.strip()
                    except subprocess.TimeoutExpired:
                        continue

        while time.monotonic() < deadline:
            check()
            exited = [f"{name} rc={rc}" for name, child in (("Xvfb", server), ("openbox", wm), ("xmessage", sentinel))
                      if (rc := child.poll()) is not None]
            require(not exited, "private display startup failed: " + ", ".join(exited))
            try:
                rc, xid = xdotool("search", "--onlyvisible", "--name", f"^{title}$")
                if (rc == 0 and xid.isdigit()
                        and xdotool("windowactivate", "--sync", xid)[0] == 0
                        and xdotool("getactivewindow")[1] == xid):
                    self.sentinel = int(xid)
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(.05)
        raise WireError("private foreground sentinel could not be verified")


class _ViewerStartupAborted(Exception):
    pass


class _RunViewer:
    """Own a native viewer and collect its independent X11 observations."""

    def __init__(self, binaries, scratch, socket, binding, cancel, stack, receipt, desktop, geometry, *, background=False):
        require(not (background and desktop is not None), "background viewer requires a private seat")
        self.receipt, self.cancel, self.binding = receipt, cancel, binding
        self._timing = {"required": []}
        receipt.setdefault("viewer_timing", []).append(self._timing)
        self.desktop = desktop is not None
        self.sentinel = None
        self._changed = threading.Condition()
        self.xid = self._exit = self._worker = None
        self._eof = self._gap = self._closed = False
        self._steals = self._event_ns = self._ready_ns = 0
        self._paints, self._paint_ids, self._required = [], set(), {}
        self._initial_key = None
        # Non-exact evidence that ended a frame's wait, kept so later surface changes cannot rewrite it.
        self._settled = {}
        self.qualified, self.last_paint = [], None
        self._first_visible = not any(paint["witness"]["visible"] for paint in receipt["paints"])
        self._missing = receipt.setdefault("unwitnessed_frames", [])
        self._missing_start = len(self._missing)
        self._driver = self._startup_error = self._cleanup_error = None
        self._startup_done = self._draining = False
        self._stop = threading.Event() if background else None
        if background:
            self._driver = threading.Thread(target=self._drive, args=(binaries, scratch, socket),
                                            name="standpoint-private-viewer")
            stack.callback(self.close)
            self._driver.start()
        else:
            self._start(binaries, scratch, socket, stack, desktop, geometry)

    def _drive(self, binaries, scratch, socket):
        # This thread owns the seat and the viewer from acquisition through removal proof.
        try:
            with ExitStack() as owned:
                try:
                    self._start(binaries, scratch, socket, owned, None, None)
                except _ViewerStartupAborted:
                    return
                except BaseException as exc:
                    with self._changed:
                        self._startup_error = exc
                        self._gap = True
                        self._qualify()
                    return
                finally:
                    with self._changed:
                        self._startup_done = True
                        self._changed.notify_all()
                with self._changed:
                    while not self._stop.is_set() and not self.cancel.is_set():
                        delay = .05
                        if self._draining:
                            end = self._qualify()
                            if end is None:
                                return
                            delay = min(delay, max(0, (end - time.monotonic_ns()) / 1e9))
                        self._changed.wait(delay)
        except BaseException as exc:
            with self._changed:
                self._cleanup_error = exc

    def _check_start(self):
        self.cancel.check()
        if self._stop is not None and self._stop.is_set():
            raise _ViewerStartupAborted()

    def attach(self, binding, initial):
        """Admit a primed viewer with the session's initial capture."""
        with self._changed:
            assert self.binding is None
            self.binding = binding
            self._initial_key = initial.frame, initial.publication
            self.paint(initial, required=True)

    def wait_started(self):
        if self._driver is not None:
            with self._changed:
                while not self._startup_done:
                    self._check_start()
                    self._changed.wait(.05)
                if self._startup_error is not None:
                    raise self._startup_error
                self._check_start()

    def _start(self, binaries, scratch, socket, stack, desktop, geometry):
        self._check_start()
        receipt = self.receipt
        if not self.desktop:
            with self._changed:
                self._timing["seat_start_ns"] = time.monotonic_ns()
            seat = ExitStack()

            def close_seat():
                seat.close()
                with self._changed:
                    self._timing["seat_closed_ns"] = time.monotonic_ns()

            stack.callback(close_seat)
            display = _Display(binaries, scratch, self.cancel, seat, check=self._check_start)
            with self._changed:
                self._timing["seat_ready_ns"] = time.monotonic_ns()
            name, authority, self.sentinel = display.name, display.auth, display.sentinel
            origin = (245, 20)
        else:
            name, authority = desktop
            name = ":" + str(int(name.removeprefix("unix:").removeprefix(":").removesuffix(".0")))
            origin = geometry[2:] if geometry else (0, 0)
            with self._changed:
                receipt["viewer_geometry"] = {"requested": list(geometry) if geometry else None,
                                              "origin": list(origin), "size": "native_1_to_1"}
        self.placement = name, authority
        self.xdotool = binaries["xdotool"]
        self.env = {**VIEWER_ENV, "DISPLAY": name, "XAUTHORITY": str(authority)}
        grants = {key: os.environ[key] for key in ("STANDPOINT_MEAS_GRANTS", "VP_MEAS_RUN") if key in os.environ}
        log = scratch / "viewer.log"
        if os.path.lexists(log):
            log = scratch / f"viewer-{uuid4().hex}.log"
        with self._changed:
            while self.binding is None:
                self._check_start()
                self._changed.wait(.05)
            self._check_start()
            argv = [binaries["viewer"], "--socket", socket, "--session", self.binding.surface_id,
                    "--display", name, "--xauthority", authority, "--origin", f"{origin[0]},{origin[1]}"]
            self.started_ns = self._timing["spawn_ns"] = time.monotonic_ns()
            with log.open("xb") as stderr:
                self.process = subprocess.Popen(argv, env={**self.env, **grants}, stdin=subprocess.DEVNULL,
                                                stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
                stack.callback(self._finish)
                receipt["viewer_removed"] = False
                receipt.pop("viewer_window_id", None)
                receipt.pop("viewer_display", None)
        self._worker = threading.Thread(target=self._read, name="standpoint-viewer-receipts", daemon=True)
        self._worker.start()
        end = self.started_ns + 10_000_000_000
        with self._changed:
            self._wait(end, lambda: self.xid is not None or self.process.poll() is not None
                       or (self._stop is not None and self._stop.is_set()))
            self._check_start()
            require(self.xid is not None and self._ready_ns <= end and self.process.poll() is None,
                    "native viewer ready unproved")

    def _wait(self, end, done):
        while not done() and not self._eof:
            self.cancel.check()
            remaining = end - time.monotonic_ns()
            if remaining <= 0:
                break
            self._changed.wait(min(.05, remaining / 1e9))
        self.cancel.check()

    def _read(self):
        try:
            with self.process.stdout as stream:
                truncated = False
                while line := stream.readline(4097):
                    whole = len(line) <= 4096 and line.endswith(b"\n")
                    with self._changed:
                        if self._closed:
                            return
                        try:
                            require(whole and not truncated, "invalid viewer receipt line")
                            row = json.loads(line.decode("utf-8"), object_pairs_hook=check_pins.unique_object)
                            self._record_event(row)
                        except (ValueError, RecursionError):
                            self._gap = True
                            self._qualify()
                        self._changed.notify_all()
                    truncated = not line.endswith(b"\n")
        except OSError:
            with self._changed:
                self._gap = True
        finally:
            with self._changed:
                self._eof = True
                self._timing["reader_finished_ns"] = time.monotonic_ns()
                if not self._closed:
                    self._qualify()
                self._changed.notify_all()

    def _record_event(self, row):
        require(type(row) is dict and self._exit is None, "invalid viewer receipt")
        kind = row.get("event")
        if kind == "ready":
            require(row.keys() == {"event", "pid", "xid"} and self.xid is None
                    and positive(row["pid"]) and row["pid"] == self.process.pid
                    and positive(row["xid"]) and row["xid"] <= 0xffffffff, "invalid viewer ready")
            self.xid = self.receipt["viewer_window_id"] = row["xid"]
            self.receipt["viewer_display"] = self.placement[0]
            self._ready_ns = self._timing["ready_ns"] = time.monotonic_ns()
            return
        require(self.xid is not None, "viewer receipt before ready")
        if kind == "exit":
            require(row.keys() == {"event", "paints", "coalesced", "steals"}
                    and all(type(row[key]) is int and 0 <= row[key] < 2**64
                            for key in ("paints", "coalesced", "steals"))
                    and row["paints"] >= len(self._paints) and row["steals"] >= self._steals,
                    "invalid viewer exit")
            self._exit = row
            return
        if kind == "steal":
            require(row.keys() == {"event", "ns"} and positive(row["ns"])
                    and max(self._event_ns, self.started_ns) <= row["ns"] <= time.monotonic_ns(),
                    "invalid viewer steal")
            self._event_ns = row["ns"]
            self._steals += 1
            return

        counters = ("geometry_epoch", "control_epoch", "sequence", "sampled_ns", "submitted_ns", "observed_ns",
                    "width", "height")
        require(kind == "paint" and row.keys() == {"event", "session", "host", "frame_id", "sha256",
                                                   "visible", "reason", *counters}, "invalid viewer event")
        last = self._paints[-1][1] if self._paints else None
        require(all(positive(row[key]) and row[key] < 2**64 for key in counters)
                and (row["session"], row["host"]) == (self.binding.surface_id, self.binding.capsule_generation)
                and check_pins.digest(row["frame_id"], 48) and row["frame_id"] not in self._paint_ids
                and sha256(row["sha256"]) and max(row["width"], row["height"]) < 2**16
                and row["width"] * row["height"] * 3 <= 32 * 1024 * 1024
                and self.started_ns <= row["sampled_ns"] <= row["submitted_ns"] <= row["observed_ns"]
                <= time.monotonic_ns()
                and self._event_ns <= row["observed_ns"]
                and (last is None or (last["observed_ns"] <= row["submitted_ns"]
                                      and last["witness"]["frame"]["seq"] < row["sequence"]))
                and type(row["visible"]) is bool
                and (row["reason"] is None if row["visible"] else
                     isinstance(row["reason"], str) and re.fullmatch(r"[a-z0-9_]{1,80}", row["reason"])),
                "invalid viewer paint")
        seq, sha, observed = row["sequence"], row["sha256"], row["observed_ns"]
        visible, frame_id = row["visible"], row["frame_id"]
        frame = {"binding": asdict(self.binding), "frame_id": frame_id, "seq": seq, "sha256_rgb24": sha}
        ttff = observed - self.receipt["intake_ns"] if visible and self._first_visible else None
        if visible:
            self._timing.setdefault("first_visible_ns", observed)
        self._first_visible &= not visible
        paint = {"witness": {"witness_id": frame_id, "viewer_window_id": self.xid, "frame": frame, "visible": visible},
                 "sampled_ns": row["sampled_ns"], "submitted_ns": row["submitted_ns"], "observed_ns": observed,
                 "native_window": self.xid, "ttff_ns": ttff, "reason": row["reason"]}
        signature = tuple(row[key] for key in ("session", "host", "geometry_epoch", "control_epoch", "width", "height", "sha256"))
        self._event_ns = observed
        self._paint_ids.add(frame_id)
        self._paints.append((signature, paint))
        self.receipt["paints"].append(paint)
        if self._driver is not None and any(row["submitted_ns"] <= end for _, end, _, _ in self._required.values()):
            self._qualify()

    def _capture_interval(self, capture, end):
        publication = capture.publication
        signature = None
        if (capture.frame.binding == self.binding and publication.generation == capture.frame.seq
                and all(positive(value) for value in
                        (capture.received_ns, capture.geometry_epoch, capture.width, capture.height))
                and replace(publication, generation=self.binding.generation,
                            control_epoch=self.binding.control_epoch) == self.binding):
            signature = (publication.surface_id, publication.capsule_generation, capture.geometry_epoch,
                         publication.control_epoch, capture.width, capture.height, capture.frame.sha256_rgb24)
        return capture.received_ns, end, signature

    def _qualify(self, waiting=None):
        # The agent and the observer own separate sequence numbers. Each native paint can
        # witness at most one exact agent publication in the closed interval. A frame settles
        # on the evidence that decides it; only one without evidence waits for its deadline.
        matches = [[paint for key, paint in self._paints
                    if key == signature and start <= paint["submitted_ns"] <= paint["observed_ns"] <= end]
                   for start, end, signature, _ in self._required.values()]
        uses = Counter(paint["witness"]["witness_id"] for rows in matches for paint in rows)
        self.qualified, self.last_paint = [], None
        gaps = []
        pending = []
        now = time.monotonic_ns()
        for ((frame, publication), (received, end, signature, timing)), rows in zip(self._required.items(), matches):
            self.last_paint = None
            settled = False
            if self._gap:
                # A gap voids the window's evidence, including evidence that already settled it.
                reason = "viewer_evidence_gap"
                timing.pop("settled_ns", None)
            elif not rows:
                # Settled evidence keeps its reason; only an exact paint by the deadline replaces it.
                reason = self._settled.get((frame, publication), "presentation_timeout")
                settled = reason != "presentation_timeout"
                if not settled and not self.desktop and signature is not None:
                    shown = [paint for key, paint in self._paints
                             if key[:-1] == signature[:-1] and paint["witness"]["visible"]
                             and received <= paint["submitted_ns"] <= paint["observed_ns"] <= end]
                    if ((frame, publication) == self._initial_key
                        and any(key[:3] == signature[:3] and key[3] > signature[3]
                                and key[4:6] == signature[4:6] and paint["witness"]["visible"]
                                and received <= paint["submitted_ns"] <= paint["observed_ns"] <= end
                                for key, paint in self._paints)):
                        reason = "superseded_presentation"
                        settled = True
                    elif shown:
                        reason = "digest_mismatch"
                        # A view sampled after this capture arrived proves the surface had moved on.
                        settled = any(paint["sampled_ns"] >= received for paint in shown)
                    else:
                        # Only the latest observation can explain unchanged pixels.
                        prior = next(
                            ((key, paint) for key, paint in reversed(self._paints)
                             if paint["submitted_ns"] <= end),
                            None,
                        )
                        if (prior is not None and prior[1]["observed_ns"] < received
                                and prior[0] == signature and prior[1]["witness"]["visible"]):
                            # The viewer coalesces unchanged samples, so it already shows these pixels.
                            reason = "repeated_pixels"
                            settled = True
                    if settled and now < end:
                        self._settled[frame, publication] = reason
            elif len(rows) != 1 or uses[rows[0]["witness"]["witness_id"]] != 1:
                reason = "ambiguous_presentation"
                settled = True
            elif rows[0]["witness"]["visible"]:
                self.last_paint = rows[0]
                self.qualified.append((asdict(frame), asdict(publication), rows[0]))
                reason = None
                settled = True
            else:
                reason = rows[0]["reason"]
                settled = not self.desktop
            if settled and now < end:
                timing.setdefault("settled_ns", now)
            if reason is None:
                timing.setdefault("qualified_ns", now)
            else:
                timing.pop("qualified_ns", None)
                gaps.append({"frame": asdict(frame), "publication": asdict(publication),
                             "received_ns": received, "reason": reason})
            if (not (self._gap or settled or self._eof or self._exit is not None) and now < end
                    and (waiting is None or waiting == (frame, publication))):
                pending.append(end)
        self._missing[self._missing_start:] = gaps
        return min(pending, default=None)

    def paint(self, capture, *, required=False, deadline_ns=None):
        if not required:
            return
        key = capture.frame, capture.publication
        with self._changed:
            if key in self._required:
                return
            now = time.monotonic_ns()
            end = now + 1_000_000_000
            if not self.desktop and deadline_ns is not None:
                end = min(end, deadline_ns)
            if self.cancel.deadline is not None:
                end = min(end, int(self.cancel.deadline * 1e9))
            timing = {"frame_id": capture.frame.frame_id, "registered_ns": now,
                      "received_ns": capture.received_ns, "deadline_ns": end}
            self._timing["required"].append(timing)
            self._required[key] = (*self._capture_interval(capture, end), timing)
            if self._driver is None:
                self._wait(end, lambda: self._qualify(key) is None)
            else:
                self._qualify()
                self._changed.notify_all()

    def wait_for_paint(self, capture):
        if self._driver is None:
            return
        key = capture.frame, capture.publication
        with self._changed:
            required = self._required.get(key)
            if required is not None:
                _, end, _, _ = required
                self._wait(end, lambda: self._qualify(key) is None)

    @staticmethod
    def workspace(placement):
        display, authority = placement
        try:
            number = int(subprocess.check_output(
                ["xdotool", "get_desktop"], timeout=5,
                env={**VIEWER_ENV, "DISPLAY": display, "XAUTHORITY": str(authority)},
            ))
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        return number if number >= 0 else None

    def _probe(self, *argv):
        try:
            return subprocess.run([self.xdotool, *argv], env=self.env, capture_output=True, timeout=2)
        except (OSError, subprocess.SubprocessError):
            return None

    def close(self):
        driver = self._driver
        if driver is None:
            self._finish()
            return
        with self._changed:
            if not self._draining:
                self.abort()
        if driver.ident is not None:
            driver.join()
        if self._startup_error is not None and not isinstance(self._startup_error, OPERATION_ERRORS):
            raise self._startup_error
        if self._cleanup_error is not None:
            raise self._cleanup_error
        if self._startup_error is not None:
            raise self._startup_error

    def request_stop(self):
        if self._stop is not None:
            with self._changed:
                self._timing.setdefault("stop_requested_ns", time.monotonic_ns())
                if self.binding is None:
                    self._stop.set()
                else:
                    self._draining = True
                self._changed.notify_all()

    def abort(self):
        if self._stop is not None:
            with self._changed:
                self._timing.setdefault("stop_requested_ns", time.monotonic_ns())
                self._stop.set()
                self._changed.notify_all()

    def _finish(self):
        with self._changed:
            if self._closed:
                return
            self._timing.setdefault("stop_requested_ns", time.monotonic_ns())
            self._timing["stop_attempt_ns"] = time.monotonic_ns()
        try:
            _stop_process(self.process, owned_viewer=True)
        except OPERATION_ERRORS as exc:
            self.receipt["viewer_cleanup_error"] = str(exc)
        reaped = self.process.poll() is not None
        with self._changed:
            if reaped:
                self._timing["reaped_ns"] = time.monotonic_ns()
        worker = self._worker
        if worker is not None and worker.ident is not None:
            worker.join(timeout=3)
        else:
            self.process.stdout.close()
        with self._changed:
            self._closed = True
            drained = worker is not None and self._eof and not worker.is_alive()
            if drained:
                self._timing["reader_drained_ns"] = time.monotonic_ns()
            tally = self._exit
            steals = tally["steals"] if tally else self._steals
            self._gap |= (not drained or self.process.returncode != 0 or tally is None
                          or tally["paints"] != len(self._paints) or steals != self._steals)
            self._qualify()
            self._timing["reconciled_ns"] = time.monotonic_ns()

        # The live seat must answer BadWindow for this exact XID.
        name = self._probe("getwindowname", str(self.xid)) if self.xid is not None else None
        with self._changed:
            if self.xid is not None:
                self._timing["xid_probe_ns"] = time.monotonic_ns()
        missing = (name is not None and name.returncode != 0 and b"BadWindow" in name.stderr
                   and re.search(rb"(?m)^\s*Resource id in failed request:\s*(0x[0-9a-f]+)\s*$", name.stderr))
        removed = self.receipt["viewer_removed"] = (reaped and drained
                                                    and bool(missing and int(missing[1], 16) == self.xid))
        covered = not self._gap
        if self.desktop:
            limits = {paint["reason"] for _, paint in self._paints}
            kind, gap = None, "viewer_evidence_gap"
            if covered:
                if "coverage_xwayland" in limits:
                    kind, gap = "xwayland", "coverage_xwayland"
                elif "coverage_compositor" in limits:
                    kind, gap = "x11", "coverage_compositor"
                elif any(paint["witness"]["visible"] for _, paint in self._paints):
                    kind, gap = "x11", None
                elif limits == {"observation_timeout"}:
                    gap = "observation_timeout"
            self.receipt["desktop_focus"] = {
                "display_kind": kind, "steals": steals, "postmap_passed": gap is None,
                "coverage_gap": gap, "viewer_removed": removed,
            }
        else:
            active = self._probe("getactivewindow")
            retained = (int(active.stdout) == self.sentinel if active is not None
                        and active.returncode == 0 and active.stdout.strip().isdigit() else None)
            self.receipt["focus"] = {
                "sentinel_window": self.sentinel, "started_ns": self.started_ns, "ended_ns": time.monotonic_ns(),
                "focus_losses": steals + (retained is False), "covered": retained is not None and covered,
                "retained": retained, "viewer_removed": removed,
            }
        if not removed:
            self.receipt.setdefault("viewer_cleanup_error", "viewer removal unproven")
            raise WireError("viewer removal unproven")


class _ProgramViewerSession:
    """Keep ProgramWindow on its issued frame while ViewCapture holds the binding."""

    def __init__(self, session, cancel):
        self._session, self._cancel = session, cancel

    def __getattr__(self, name):
        return getattr(self._session, name)

    def program_window(self, frame):
        end = time.monotonic() + 1
        if self._cancel.deadline is not None:
            end = min(end, self._cancel.deadline)
        busy = None
        while True:
            self._cancel.check()
            if time.monotonic() >= end:
                if busy is not None:
                    raise busy
                raise TimeoutError("program window deadline")
            try:
                return self._session.program_window(frame)
            except ValueError as exc:
                if getattr(exc, "code", None) != "session_busy":
                    raise
                busy = exc
            remaining = end - time.monotonic()
            if remaining > 0:
                time.sleep(min(.01, remaining))


class _ObservedPlanner:
    def __init__(self, planner, viewer, cancel, calls):
        self.planner, self.viewer, self.cancel, self.calls = planner, viewer, cancel, calls
        self.backend = planner.backend

    def replan_feedback(self, detail):
        feedback = getattr(self.planner, "replan_feedback", None)
        if feedback is not None:
            feedback(detail)

    def plan(self, task, observation):
        self.cancel.check()
        if self.viewer is not None:
            self.viewer.paint(observation.capture)
        self.cancel.check()
        started = time.monotonic_ns()
        full_frame = _full_frame(observation.capture, started)
        result = None
        try:
            result = self.planner.plan(task, observation)
        finally:
            observation_record = {"observation_id": observation.identity,
                                  "publication": asdict(observation.capture.publication),
                                  "frame": asdict(observation.capture.frame),
                                  "full_frame": full_frame, "latency_ns": time.monotonic_ns() - started,
                                  "adapter": getattr(self.planner, "attestation", None)}
            action = result.get("action") if isinstance(result, dict) else None
            if isinstance(action, dict) and action.get("kind") == "done":
                observation_record["planner_claim"] = "done"
            self.calls.append(observation_record)
        self.cancel.check()
        return result


def _step(use, request, viewer, steps):
    evidence = use.step(request.task)
    if evidence is not None:
        capture = use.latest
        require(capture.frame == evidence.verification.frame, "current capture differs from the settled action")
        steps.append(_action_record(evidence, capture))
        if viewer is not None:
            viewer.paint(capture, required=use.goal_visible)
    elif viewer is not None and use.goal_visible:
        viewer.paint(use.goal_capture, required=True)


def _action_record(evidence, capture):
    record = {"observation_id": evidence.proposal.observation.observation_id,
              "proposal": asdict(evidence.proposal), "dispatch": asdict(evidence.dispatch),
              "verification": asdict(evidence.verification), "native_receipt": evidence.native_receipt,
              "publication": asdict(capture.publication), "effect": evidence.effect, "settled_ns": time.monotonic_ns()}
    if capture.program is not None:
        record["program_window"] = {"before": asdict(evidence.observation.capture.program),
                                    "after": asdict(capture.program)}
    return record


def _initial_program(use, request, viewer, cancel, receipt, row, fixture):
    """Bind every seed and the declared starting view before planning input."""
    perception = use.perception
    filename = row.get("open_on_start")
    deadline = time.monotonic() + READBACK_TIMEOUT_S["program"] * _request_scale()
    unavailable = "Program startup frame was unavailable"
    while True:
        cancel.check()
        try:
            capture = use.capture()
            if capture.program.title not in (None, "gedit"):
                view = perception.read(use.surface, capture)
                _bound(use.surface, capture, view)
                snapshot = view.program_snapshot
                require(snapshot is not None and snapshot.files == tuple(fixture.items()),
                        "owned Program did not start with the declared seeds")
                require(use.current(capture), "Program startup publication lost native custody")
                if filename is None:
                    require(not capture.program.dialog, "Program startup lacks an unopened main-window witness")
                    if len(view.file_rows) == len(fixture) and all(view.file_rows):
                        require(view.file_rows == tuple(fixture), "Program startup file rows differ from seed order")
                if perception.native_start(view, filename, fixture):
                    receipt["pre_start"] = dict(_program_pre_start(snapshot, fixture),
                                                program_window=asdict(capture.program),
                                                file_rows=view.file_rows, open_file=_program_open_name(view, perception.editor))
                    return snapshot.exchange
                unavailable = "declared starting file or unopened seed list is absent from the Program frame"
        except ValueError as exc:
            code = getattr(exc.__cause__ or exc, "code", None)
            if (code not in {"late_frame", "stale_frame"} and str(exc) != "program toolbar not visible"
                    or time.monotonic() >= deadline):
                raise
        require(time.monotonic() < deadline, unavailable)
        time.sleep(.025)


def _explicit_surface_identity(row, fixture_lock):
    descriptor = {key: row.get(key) for key in ("text", "profile_class", "entry",
                                               "readback_storage_key", "open_on_start", "seed_files")}
    descriptor["files"] = fixture_lock["files"]
    return {"definition": descriptor, "sha256": digest(json_bytes(descriptor))}


def _read_goal(use, request, exchange, viewer, cancel):
    kind = request.profile.kind
    deadline = time.monotonic() + READBACK_TIMEOUT_S[kind] * _request_scale()
    goal = use.goal_capture
    while time.monotonic() < deadline:
        cancel.check()
        capture = use.capture()
        require(goal is not None and capture.frame.binding == goal.frame.binding
                and capture.frame.seq > goal.frame.seq
                and capture.publication.generation > goal.publication.generation
                and capture.geometry_epoch == goal.geometry_epoch
                and goal.program == capture.program
                and replace(capture.publication, generation=goal.publication.generation) == goal.publication,
                "committed readback is outside the goal publication")
        if kind == "program":
            snapshot = read_program_exchange(use.owned, use.surface, request, capture, expected_exchange=exchange)
            break
        try:
            snapshot = read_browser_store(use.owned, use.surface, request, use.perception.row, capture,
                                          require_value=True)
        except SnapshotPending:
            time.sleep(min(.1, max(0, deadline - time.monotonic())))
        else:
            break
    else:
        raise TimeoutError("committed readback snapshot was unavailable")
    if capture.frame != snapshot.frame or capture.publication != snapshot.publication:
        raise UnsettledAction("sealed readback differs from the fresh publication")
    if kind == "browser":
        view = use.perception.read(use.surface, capture)
        _bound(use.surface, capture, view)
        verified = use.current(capture) and use.perception.sealed_goal(snapshot, view)
    else:
        verified = use.perception.sealed_goal(snapshot)
    if not verified:
        raise UnsettledAction("sealed readback differs from the verified task effect")
    if viewer is not None:
        if kind == "program":
            viewer.paint(capture, required=True, deadline_ns=int(deadline * 1_000_000_000))
        else:
            viewer.paint(capture, required=True)
    output = snapshot.value if kind == "browser" else {
        name: b64encode(data).decode("ascii") for name, data in snapshot.files
    }
    sealed = {"output": output, "output_encoding": "json" if kind == "browser" else "base64-files",
              "output_sha256": digest(json_bytes(output)),
              "publication": asdict(snapshot.publication), "frame": asdict(snapshot.frame),
              "goal_publication": asdict(use.goal_capture.publication), "goal_frame": asdict(use.goal_capture.frame)}
    if capture.program is not None:
        sealed.update(program_window=asdict(capture.program), goal_program_window=asdict(goal.program))
    return sealed


def _seal_output(request, receipt, output, run_fd, errors):
    readback = {key: receipt[key] for key in ("run_id", "task", "task_sha256", "fixture_sha256")}
    readback.update(output, fixture_manifest_sha256=receipt["fixture_manifest"]["sha256"])
    path = request.exchange.parent / "output.json"
    output_ref = _publish_output(path, readback, run_fd, errors, "output")
    require(output_ref is not None, f"output publication failed: {errors.get('output')}")
    receipt.update(output_sha256=output["output_sha256"], output_path=output_ref)
    return readback


def _perform(use, request, seeds, viewer, cancel, receipt, row, fixture):
    exchange = None
    if request.profile.kind == "program":
        exchange = _initial_program(use, request, viewer, cancel, receipt, row, fixture)
    else:
        receipt["pre_start"] = _initial_browser(use, request, fixture, seeds)
    refusals = 0
    attempts = 24
    for _ in range(attempts):
        cancel.check()
        try:
            with cancel.action():
                _step(use, request, viewer, receipt["steps"])
        except ComputerUseError as exc:
            category = outcome(exc)
            unsettled = isinstance(exc, UnsettledAction)
            receipt["refusals"].append({"category": category, "detail": str(exc), "fenced": unsettled,
                                        "native_receipt": getattr(exc, "trace", None)})
            refusals += 1
            if unsettled:
                receipt["input_unsettled"] = True
            if (unsettled or isinstance(exc, PlannerRefused) or refusals >= 3
                    or category not in {"admission_refusal", "done_without_goal", "planner_refusal"}):
                raise
            if category == "done_without_goal":
                use.planner.replan_feedback("The current surface does not show a verified completion.")
        if use.goal_visible:
            cancel.check()
            require(receipt["steps"], "goal lacks settled action evidence")
            if viewer is not None and use.goal_capture is not None:
                # Settle the goal interval before a fresh capture can compete for the same paint.
                viewer.wait_for_paint(use.goal_capture)
            try:
                return _read_goal(use, request, exchange, viewer, cancel)
            except TimeoutError:
                receipt["readback_timed_out"] = True
                raise
    raise WireError("action attempt budget exhausted")


def _seal_measurement(runs, receipt, argv, evidence):
    from standpoint import measurement, outcome as readback_evidence

    samples = []
    first = next((paint for paint in receipt["paints"] if paint["witness"]["visible"] is True), None)
    if first is not None:
        samples.append(measurement.Sample(first["observed_ns"], "span", "first_visible_paint",
                                          {"dur_ns": first["ttff_ns"]}))
    status = receipt["status"]
    if receipt.get("open_started"):
        samples.append(measurement.Sample(receipt["closed_ns"], "gauge", "all_started",
                                          {"value": 1, "unit": "episodes"}))
    config = check_pins.identity_digest({key: receipt[key] for key in
                                         ("run_id", "task", "task_sha256", "fixture_manifest")})
    if evidence is not None:
        samples.append(readback_evidence.sample(receipt["closed_ns"], evidence))
        config = measurement.digest(evidence)
    else:
        samples.append(measurement.Sample(receipt["closed_ns"], "censored", readback_evidence.OPERATION,
                                          {"reason": "timeout" if receipt.get("readback_timed_out") else "drop"}))
    stream = measurement.Stream(
        "standpoint", receipt["build"], os.getpid(), receipt["intake_ns"], receipt["closed_ns"],
        check_pins.identity_digest(argv), config, tuple(samples),
        "killed" if status == "cancelled" else "ok" if status == "completed" else "error",
    )
    return measurement.seal_run({**os.environ, "VP_MEAS_DIR": str(runs / ".measurement" / receipt["run_id"]),
                                 "VP_MEAS_RUN": receipt["run_id"]}, [stream])


def _pre_start_record(frame, publication, files, source, *, expected, digested=False):
    from standpoint.outcome import frame_identity

    seeds = dict(files) if digested else {name: digest(data) for name, data in files}
    require(seeds == {name: digest(data) for name, data in expected.items()},
            "pre-start seed inventory differs from the admitted fixture")
    return {"storage": None, "seed_sha256": seeds, "leftover_files": [], "source": source,
            "observed_ns": time.monotonic_ns(), "frame": frame_identity(asdict(frame)),
            "publication": asdict(publication)}


def _initial_browser(use, request, fixture, seeds):
    """The host opened the admitted entry; its storage key is absent and the stage holds every seed."""
    capture = use.capture()
    storage = read_browser_store(use.owned, use.surface, request, use.perception.row, capture, require_absent=True)
    return _pre_start_record(storage.frame, storage.publication, seeds.items(),
                             "cdp_dom_storage_and_host_fixture_server", expected=fixture, digested=True)


def _reset_start(stratum, resident=None):
    """Name the host this episode uses: a warm resident's incarnation, or none for an owned child."""
    incarnation = resident.verify_peer() if resident is not None else None
    require(incarnation is None or (isinstance(incarnation, str) and incarnation), "standpoint-host identity unavailable")
    residents = {"standpoint-host": incarnation} if incarnation else {}
    return {"stratum": stratum, "scope": "standpoint_episode", "declared_residents": list(residents),
            "residents_before": residents, "fresh_run_home": True, "observed_ns": time.monotonic_ns()}


def _reset_finish(receipt, processes, resident=None, session=None):
    """A cold episode proves its host child exited; a warm one proves session teardown on the same resident."""
    reset = receipt["reset"]
    exits = [{"pid": proc.pid, "returncode": proc.poll()} for proc in processes]
    if processes:
        stopped = all(row["returncode"] is not None for row in exits)
        teardown = None
    else:
        stopped = None
        teardown = _session_retired(session) if session is not None and resident is not None else None
    reset.update(processes=exits, processes_stopped=stopped, session_teardown=teardown,
                 owned_objects_absent=receipt["owned_objects_absent"],
                 viewer_removed=receipt.get("viewer_removed"))
    require((stopped is True or teardown == "retired_session")
            and receipt["owned_objects_absent"] is True
            and (not receipt["viewer_requested"] or reset["viewer_removed"] is True),
            "episode reset did not prove owned process and surface removal")
    after = _reset_start(reset["stratum"], resident if reset["residents_before"] else None)["residents_before"]
    require(after == reset["residents_before"], "standpoint-host resident changed during episode")
    reset.update(residents_after=after, verified=True, completed_ns=time.monotonic_ns())


def _full_frame(capture, observed_ns):
    require(len(capture.rgb24) == capture.width * capture.height * 3
            and digest(capture.rgb24) == capture.frame.sha256_rgb24,
            "planner observation does not bind full-frame RGB")
    return {"width": capture.width, "height": capture.height,
            "rgb_sha256": capture.frame.sha256_rgb24, "observed_ns": observed_ns}


def _program_pre_start(snapshot, fixture):
    return _pre_start_record(snapshot.frame, snapshot.publication, snapshot.files,
                             "host_program_exchange", expected=fixture)


def _dispatch_grounding(receipt):
    from standpoint.outcome import frame_identity

    result = []
    for step in [*receipt["setup"], *receipt["steps"]]:
        entry = {"observation_id": step["observation_id"], "dispatch_id": step["dispatch"]["dispatch_id"],
                 **frame_identity(step["dispatch"]["frame"])}
        step["dispatch_grounding"] = entry
        result.append(entry)
    return result


def _attached_registration(receipt, kind, browser_storage_key=None):
    from standpoint.control import decode_message

    env_key = "STANDPOINT_ACT_BROWSER" if kind == "browser" else "STANDPOINT_ACT_AX"
    raw = os.environ.get(env_key, "")
    require(0 < len(raw.encode("utf-8", "surrogatepass")) <= 16384, f"explicit {kind} registration required")
    try:
        reg = decode_message(raw)
    except (ValueError, RecursionError) as exc:
        raise WireError(f"invalid {kind} registration JSON") from exc

    def fields(row, text, unsigned=(), nested=(), optional=()):
        return (isinstance(row, dict) and row.keys() - set(optional) == set(text) | dict(unsigned).keys() | set(nested)
                and all(isinstance(row[k], str) and not re.search(r"[\x00\ud800-\udfff]", row[k]) for k in text)
                and all(type(row[k]) is int and 0 <= row[k] < 1 << bits for k, bits in unsigned))

    require(fields(reg, ("display", "xauthority", "task_sha256"),
                   (("xid", 32), ("pid", 32), ("start_time", 64)), (kind, "fixture_manifest")),
            f"invalid {kind} registration fields")
    try:
        manifest = json_bytes(reg.pop("fixture_manifest"), allow_nan=False)
    except (ValueError, RecursionError) as exc:
        raise WireError(f"invalid {kind} registration JSON") from exc
    require(reg.pop("task_sha256") == receipt["task_sha256"] and manifest == json_bytes(receipt["fixture_manifest"]),
            f"foreign {kind} registration")
    task = receipt["task"].strip().rstrip(".!").rstrip()
    if kind == "ax":
        ax = reg["ax"]
        target = re.fullmatch(r"check ([\w .-]{1,128}?) in ([\w .-]{1,128}?) and leave that application open",
                              task, re.IGNORECASE)
        require(fields(ax, ("socket", "bus_id", "app", "title", "name"), (("sentinel", 32),),
                       ("actionable",))
                and ax["actionable"] is True and target is not None
                and (ax["name"], ax["title"]) == target.groups(),
                "invalid ax registration fields")
        ax["run"] = receipt["run_id"]
        return reg
    browser = reg["browser"]
    require(fields(browser, ("exe",), (("sentinel", 32), ("sentinel_pid", 32), ("sentinel_start", 64)),
                   ("criteria",), ("endpoint",))
            and fields(browser["criteria"], ("initial", "heading", "link", "destination", "effect_heading"),
                       optional=("preference",))
            and (browser.get("endpoint") is None
                 or fields(browser["endpoint"], ("browser_id", "target"), (("port", 16),))),
            "invalid browser registration fields")
    target = re.fullmatch(r"set the (?:catalogue )?([\w -]{1,128}?) preference to ([\w -]{1,128}?)"
                          r" and reload the page", task, re.IGNORECASE)
    if target or "preference" in browser["criteria"]:
        preference = browser["criteria"].get("preference")
        require(fields(preference, ("label", "value", "storage_key")) and target is not None
                and (preference["label"], preference["value"]) == target.groups()
                and preference["storage_key"] == browser_storage_key,
                "foreign browser preference")
    browser["run"] = receipt["run_id"]
    return reg


def _native_reply(raw, reason):
    try:
        reply = json.loads(raw)
        json_bytes(reply, allow_nan=False)
    except (ValueError, TypeError, RecursionError) as exc:
        raise WireError(reason) from exc
    return reply


def _process_identity(pid, birth):
    return type(pid) is int and 1 < pid < 1 << 32 and type(birth) is int and 0 < birth < 1 << 64


def _window_identity(row):
    return (isinstance(row, dict) and type(row.get("xid")) is int and 0 < row["xid"] < 1 << 32
            and _process_identity(row.get("pid"), row.get("start_time")))


def _browser_binding(binding, reg):
    return _window_identity(binding) and all(binding[k] == reg[k] for k in ("xid", "pid", "start_time"))


def _host_binary():
    return Path(sysconfig.get_path("scripts")) / "standpoint-host"


def _viewer_binary():
    try:
        return _binary(_host_binary().with_name("standpoint-viewer"))
    except (OSError, RuntimeError, ValueError) as exc:
        raise WireError("viewer requires standpoint-viewer") from exc


@contextmanager
def _private_socket_path(path, *, retain_directory=None):
    if len(os.fsencode(path)) <= 107:
        yield path
        return
    directory = Path("/tmp") / f"sp-{uuid4().hex[:8]}"
    socket = directory / path.name
    length = len(os.fsencode(socket))
    if length > 107:
        raise LaunchPrerequisiteError(
            f"private socket path is {length} bytes (limit 107 bytes)",
            "socket_path_too_long", "Choose a shorter socket name.", length_bytes=length, limit_bytes=107)
    directory.mkdir(mode=0o700)
    with _directory_fd(directory) as fd:
        try:
            if retain_directory is not None:
                retain_directory(directory, fd)
            yield socket
        finally:
            _require_same_directory(directory, fd)
            directory.rmdir()


def _socket_at(socket, local):
    return (socket == local or (socket.name == local.name and socket.parent.parent == Path("/tmp")
                                and re.fullmatch(r"sp-[0-9a-f]{8}", socket.parent.name)))


def _claimed_host_socket(run_dir):
    # The owned-Browser launcher uses the socket already published by the allocation.
    name = "custody.json"
    with _directory_fd(run_dir) as fd:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1,
                    "invalid resident custody marker")
            marker = json.load(stream)
            require(_retention_stamp(info) == _retention_stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)),
                    "resident custody marker changed")
    require(isinstance(marker, dict) and marker.get("run_id") == run_dir.name
            and marker.get("pid") == os.getpid() and marker.get("pid_starttime") == _process_start(os.getpid()),
            "foreign resident custody marker")
    local = run_dir / "host/h.sock"
    raw = marker.get("socket")
    require(isinstance(raw, str), "invalid resident socket placement")
    socket = Path(raw)
    require(raw == str(socket) and _socket_at(socket, local), "invalid resident socket placement")
    if socket != local:
        with _directory_fd(socket.parent) as fd:
            require(_resource_path(socket.parent, os.fstat(fd)) == marker.get("socket_directory"),
                    "resident socket directory changed")
    return socket


@contextmanager
def _owned_host(run_dir, *, runtime=None, display_reservation=None, evidence=None, vm_viewer=None, sock=None):
    """Run this run's private standpoint-host; yield a client pinned to its socket and process."""
    if sock is None and evidence is not None and display_reservation is not None:
        sock = _claimed_host_socket(run_dir)
    if sock is None:
        with _private_socket_path(run_dir / "host/h.sock") as sock, _owned_host(
                run_dir, runtime=runtime, display_reservation=display_reservation, evidence=evidence,
                vm_viewer=vm_viewer, sock=sock) as host:
            yield host
        return
    if runtime is None:
        from standpoint._native import Client
        binary = _host_binary()
    else:
        Client = runtime.module.Client
        runtime.host.check_current()
        binary = runtime.host.path

    work = run_dir / "host"
    os.mkdir(work, 0o700)
    if evidence is not None:
        evidence.update(work=_resource_path(work), socket_path=str(sock))
    # An assigned measurement run enrolls the host through its existing grants input.
    env = {**ENV, **{key: os.environ[key] for key in ("STANDPOINT_MEAS_GRANTS",) if key in os.environ}}
    if vm_viewer is not None:
        prepared, seat, bus, vm_env = vm_viewer
        pins = prepared.viewer
        env.update(vm_env)
        if pins.runtime is not None:
            # The resident reads this only when starting the matching guest's viewer.
            with (work / "viewer-runtime.json").open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(json_bytes(dict(registration_digest=prepared.record_digest,
                                             library_dirs=list(map(str, pins.runtime.library_dirs)),
                                             data_dirs=list(map(str, pins.runtime.data_dirs)))))

    with (run_dir / "standpoint-host.log").open("xb") as log:
        command = [binary, "--socket", sock, "--work-dir", work, "--owner-pid", str(os.getpid())]
        stdin = subprocess.DEVNULL
        if display_reservation is not None:
            display, stdin = display_reservation
            command.extend(("--reserved-display", display))
        if vm_viewer is not None:
            command.extend(("--viewer", pins.path, "--viewer-sha256", pins.sha256,
                            "--viewer-origin", pins.origin_record, "--viewer-origin-sha256", pins.origin_sha256,
                            "--viewer-display", seat.name, "--viewer-xauthority", seat.auth, "--viewer-bus", bus))
        proc = subprocess.Popen(command, env=env, stdin=stdin, stdout=log, stderr=subprocess.STDOUT)
    try:
        if evidence is not None:
            evidence["pid"] = proc.pid
            evidence["start_time"] = _process_start(proc.pid)
        deadline = time.monotonic() + TIMEOUT
        while True:
            require(proc.poll() is None, f"standpoint-host exited {proc.returncode}")
            # The host makes the socket 0600 after it listens.
            if os.path.lexists(sock) and stat.S_IMODE((st := sock.lstat()).st_mode) == 0o600:
                break
            require(time.monotonic() < deadline, "timed out waiting for standpoint-host")
            time.sleep(0.02)
        require(stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid(), "foreign standpoint-host socket")
        start = _process_start(proc.pid)
        require(_process_identity(proc.pid, start), "standpoint-host process identity unavailable")
        if runtime is not None:
            runtime.host.check_running(proc.pid)
        client = Client(sock, peer=(st.st_dev, st.st_ino, proc.pid, start))
        incarnation = client.verify_peer()
        require(isinstance(incarnation, str) and incarnation and _process_start(proc.pid) == start,
                "standpoint-host incarnation or process identity unavailable")
        if runtime is not None:
            runtime.host.check_running(proc.pid)
        if evidence is not None:
            evidence.update(start_time=start, incarnation=incarnation, socket=_resource_path(sock, st))
        yield client, proc, incarnation
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if evidence is not None:
            evidence["returncode"] = proc.returncode


def _program_group(group):
    return (isinstance(group, dict) and _process_identity(group.get("pid"), group.get("start_time"))
            and type(group.get("pgid")) is int and group["pgid"] == group["pid"])


def _visual_session(session, host, display, browser, *, program=None, seeds=None):
    metadata = _native_reply(session.metadata, "invalid native binding")
    require(isinstance(metadata, dict) and isinstance(metadata.get("host"), str) and metadata["host"]
            and host in (None, metadata["host"]) and metadata.get("session") == session.id
            and metadata.get("mode") == "owned" and _window_identity(metadata.get("binding")),
            "invalid native binding")
    _display_surface(metadata, display)
    if browser:
        require(isinstance(metadata.get("cdp"), dict), "invalid native fixture binding")
        return metadata

    require(program is not None, "missing native Program request")
    app, bus = metadata.get("app"), metadata.get("bus")
    screen = program["placement"].get("screen")
    require(host == metadata["host"] and metadata.get("instance") == session.id
            and program_screen(metadata.get("screen")) and screen in (None, metadata["screen"])
            and _process_identity(metadata.get("xvfb_pid"), metadata.get("xvfb_start"))
            and _program_group(app) and metadata["xvfb_pid"] not in (app["pid"], metadata["binding"]["pid"])
            and "title" in metadata and (metadata["title"] is None or isinstance(metadata["title"], str))
            and "output_path" not in metadata and "cdp" not in metadata, "invalid native Program binding")
    if program["launch"]["kind"] == "argv":
        require(_program_group(bus) and bus["pid"] not in (app["pid"], metadata["xvfb_pid"], metadata["binding"]["pid"])
                and isinstance(bus.get("address"), str)
                and re.fullmatch(r"unix:path=/[^,\x00]+,guid=[0-9a-f]{32}", bus["address"]), "invalid native Program bus")
    else:
        require("bus" not in metadata, "unexpected native Program bus")
    fields = {"exchange", "exchange_dev", "exchange_ino", "seeds"}
    if "seeds" in program:
        names = metadata.get("seeds")
        source = program["seeds"]
        require(fields <= metadata.keys() and isinstance(metadata["exchange"], str)
                and Path(metadata["exchange"]).is_absolute() and "\0" not in metadata["exchange"]
                and all(type(metadata[key]) is int and metadata[key] > 0 for key in ("exchange_dev", "exchange_ino"))
                and (metadata["exchange_dev"], metadata["exchange_ino"]) != (source["dev"], source["ino"])
                and isinstance(names, list) and names and all(program_seed_name(name) for name in names)
                and len(set(names)) == len(names) <= 64
                and program["launch"].get("open") in (*names, None)
                and (seeds is None or tuple(names) == tuple(seeds)), "invalid native Program exchange")
    else:
        require(not fields.intersection(metadata), "unexpected native Program exchange")
    return metadata


@contextmanager
def _host_exchange_fd(binding):
    with _directory_fd(Path(binding["exchange"])) as fd:
        info = os.fstat(fd)
        require((info.st_dev, info.st_ino) == (binding["exchange_dev"], binding["exchange_ino"]),
                "foreign native Program exchange")
        yield fd


def _private_display():
    """Choose a candidate for legacy fixtures and viewers with native startup checks."""
    for _ in range(64):
        number = 121 + int.from_bytes(os.urandom(2), "big") % (32768 - 121)
        if not any(os.path.lexists(path) for path in _display_paths(number)):
            return f":{number}"
    raise WireError("no unused private display")


def _visual_launch(request, row, fixture, display, exchange_fd):
    name = row.get("open_on_start")
    require(request.profile.kind == "program" and tuple(fixture) == tuple(row["seed_files"])
            and name in (*fixture, None), "Program launch differs from the declared fixture")
    return {"run": request.run_id, "placement": {"kind": "new", "display": display, "screen": "1280x900x24"},
            "launch": {"kind": "gedit", "open": name}, "seeds": stage_program(request.exchange, exchange_fd, fixture)}


def _open_refused(exc, *, program=None):
    """Recognize refusals issued before creation or after verified rollback.

    >>> from types import SimpleNamespace
    >>> def refused(code):
    ...     return _open_refused(SimpleNamespace(rc=REFUSED, code=code))
    >>> [refused(code) for code in ("display_busy", "truncated_message", "deadline", "invalid_session")]
    [True, False, False, False]
    """
    code = getattr(exc, "code", None)
    if getattr(exc, "rc", None) != REFUSED or not isinstance(code, str):
        return False
    if code in {"display_busy", "invalid_display", "invalid_run", "invalid_arguments", "session_limit"}:
        return True
    if program is None:
        return code in {"display_occupied", "invalid_seed"}
    if code in {"cleanup_pending", "invalid_seed", "seed_mismatch", "exchange_busy"}:
        return True
    placement = program["placement"]["kind"]
    if placement == "new":
        return code in {"display_occupied", "invalid_screen", "launcher_exited",
                        "window_unproved", "geometry_unproved"}
    return placement == "join" and code in {"foreign_host", "not_program", "session_busy"}


def _open_diagnostic(exc):
    return {"code": getattr(exc, "code", None), "rc": getattr(exc, "rc", None),
            "detail": getattr(exc, "detail", str(exc))}


def _attempt_open(receipt, open_session, *args, program=None):
    receipt["open_started"] = True
    try:
        return open_session(*args)
    except OPERATION_ERRORS as exc:
        receipt["open_attempt"] = {**_open_diagnostic(exc),
                                   "outcome": "refused" if _open_refused(exc, program=program) else "UNCERTAIN_OUTCOME"}
        raise


def _verified_stop(binding, session, reply, display):
    """Join verified close evidence to the session it removed. Keep the native reply as received."""
    require(isinstance(binding, dict) and binding.get("session") == session.id, "foreign close binding")
    if "cdp" in binding:
        _fixture_cleanup(binding, reply, display)
    elif "instance" in binding:
        _program_cleanup(binding, reply, display)
    else:
        _editor_cleanup(binding, reply, display)
    return {"native": reply, "session": session.id, "host": binding["host"],
            "binding": binding["binding"], "removed_verified": True}


def _close_visual(binding, session, display, receipt):
    proof = receipt["stop"] = {"session": session.id}
    try:
        proof["native"] = session.close()
    except ValueError as exc:
        proof["native"] = {"rc": getattr(exc, "rc", None), "code": getattr(exc, "code", None),
                           "detail": getattr(exc, "detail", str(exc))}
        raise
    proof["native"] = _native_reply(proof["native"], "native teardown unproved")
    receipt["stop"] = _verified_stop(binding, session, proof["native"], display)


def _session_retired(session):
    try:
        session.status()
    except ValueError as exc:
        if getattr(exc, "code", None) == "retired_session":
            return "retired_session"
        raise
    raise WireError("native session still answers after close")


def _program_persist(exchange, run_fd, exchange_fd):
    def persist(proposal):
        _require_same_exchange(exchange, run_fd, exchange_fd)
        _publish(exchange.parent / (proposal["proposal_id"] + ".json"), proposal, directory_fd=run_fd)
    return persist


def _execute_native(args, request, seed, receipt, cancel, custody_fd, runs_fd, export_fd,
                    pending, destination, export, paths):
    from standpoint._native import Client
    from standpoint.computer_use import EditorRecording, run_native_editor, run_native_target

    browser = request.profile.kind == "browser"
    checkbox = getattr(args, "borrowed_gtk", False)
    borrowed = browser or checkbox
    if borrowed:
        reg = _attached_registration(receipt, "browser" if browser else "ax",
                                     getattr(args, "browser_storage_key", None))
    else:
        display = os.environ.get("STANDPOINT_ACT_DISPLAY")
        require(display and re.fullmatch(r":[1-9][0-9]*", display), "explicit private editor display required")
    source = EditorRecording()
    source.measurement = None
    if "VP_MEAS_DIR" in os.environ or "VP_MEAS_PIN" in os.environ or "VP_MEAS_RUN" in os.environ:
        from standpoint import measurement

        try:
            source.measurement = measurement.NativeRun(os.environ, receipt, source, args.reset_stratum,
                                                       "Browser" if browser else "Program")
        except measurement.HOOK_ERRORS:
            receipt["measurement"] = {"status": "REFUSED", "reason": "invalid_assignment"}
    client = Client(Path(os.environ["STANDPOINT_ACT_SOCKET"]))
    run_id = receipt["run_id"]
    _require_same_directory(destination.parent, runs_fd)
    os.mkdir(run_id, mode=0o700, dir_fd=runs_fd)
    _publish(pending, {"run_id": run_id, "receipt": str(destination), "socket": os.environ["STANDPOINT_ACT_SOCKET"]},
             directory_fd=custody_fd)
    session = None
    binding = None
    opened = False
    attach_refused = False
    rc = FAILED
    run_fd = exchange_fd = None
    errors = {}
    receipt.update(steps=[], mode=source.mode, provenance="offline_fixture", transcript_sha256=source.sha,
                   provider_inference_ns=None, reset_stratum=args.reset_stratum, owned_objects_absent=None)
    try:
        cancel.check()
        run_fd = paths.enter_context(_directory_fd(request.exchange.parent))
        os.mkdir(request.exchange.name, mode=0o700, dir_fd=run_fd)
        exchange_fd = paths.enter_context(_exchange_fd(request.exchange, run_fd))
        seed_text = None if borrowed else seed.decode()
        opened = True
        if source.measurement is not None:
            open_start = time.monotonic_ns()
        session = client.attach(**reg) if borrowed else client.open_act(run_id, display, seed_text)
        if source.measurement is not None:
            ready = time.monotonic_ns()
            source.measurement.edges.append(measurement.Sample(ready, "span", "stage.ready", {"dur_ns": ready-open_start}))
        metadata = _native_reply(session.metadata, "invalid native binding")
        require(isinstance(metadata, dict) and isinstance(metadata.get("host"), str) and metadata["host"]
                and metadata.get("session") == session.id
                 and metadata.get("mode") == ("borrowed" if borrowed else "owned")
                and _window_identity(metadata.get("binding")), "invalid native binding")
        binding = metadata
        if borrowed:
            require(_browser_binding(binding["binding"], reg), "invalid native binding")
        else:
            _editor_surface(binding, display)
        receipt["session"] = binding
        if source.measurement is not None and binding.get("measurement") == "invalid_assignment":
            source.measurement = None
            receipt["measurement"] = {"status": "REFUSED", "reason": "invalid_assignment"}

        def persist(proposal):
            _require_same_exchange(request.exchange, run_fd, exchange_fd)
            path = request.exchange.parent / (proposal["proposal_id"] + ".json")
            _publish(path, proposal, directory_fd=run_fd)

        if borrowed:
            effect = run_native_target(session, client, args.task, receipt, source, cancel, persist,
                                       checkbox=checkbox)
        else:
            run_native_editor(session, client, args.task, seed, receipt, source, cancel, persist)
        rc = OK
    except UnsettledAction as exc:
        receipt.update(error=str(exc), reason=str(exc), input_unsettled=True)
    except (*OPERATION_ERRORS, KeyError, TypeError, RecursionError) as exc:
        receipt["error"] = str(exc)
        receipt["reason"] = getattr(exc, "code", str(exc))
        native_rc = getattr(exc, "rc", None)
        terminals = (step["reply"]["terminal"] for step in receipt["steps"] if "reply" in step)
        late = any(t["status"] == "settled" or t["dispatch_count"] == 1 for t in terminals)
        if opened and session is None and getattr(exc, "code", None) == "invalid_binding":
            # The binding can be lost when decoding a successful Open/Attach reply.
            rc = FAILED
        elif native_rc in (None, REFUSED):
            rc = FAILED if late or (native_rc is None and opened and session is None) else REFUSED
        else:
            rc = native_rc
        if opened and session is None and rc == REFUSED:
            if borrowed:
                attach_refused = True
            else:
                receipt["owned_objects_absent"] = True
    finally:
        if session is not None:
            if source.measurement is not None:
                cleanup_start = time.monotonic_ns()
            try:
                if borrowed:
                    reason = "browser detach unproved" if browser else "borrowed detach unproved"
                    stop = _native_reply(session.detach(), reason)
                    bound = receipt.get("session", {}).get("binding")
                    detached = stop.get("detached") if isinstance(stop, dict) else None
                    require(bound is not None and _browser_binding(detached, reg)
                            and json_bytes(detached) == json_bytes(bound), reason)
                    receipt["stop"] = stop
                else:
                    stop = _native_reply(session.close(), "editor teardown unproved")
                    _editor_cleanup(binding, stop, display)
                    receipt.update(stop=stop, owned_objects_absent=True)
            except (*OPERATION_ERRORS, KeyError, TypeError, RecursionError) as exc:
                receipt["cleanup_error"] = str(exc)
                rc = CLEANUP_FAILED
            if source.measurement is not None:
                stopped = time.monotonic_ns()
                source.measurement.edges.append(measurement.Sample(stopped, "span", "stage.cleanup", {"dur_ns": stopped-cleanup_start}))
        if rc == OK and not borrowed:
            from standpoint.outcome import editor_evidence

            try:
                effect = editor_evidence(receipt)
            except OPERATION_ERRORS as exc:
                receipt["error"] = str(exc)
                rc = FAILED
        try:
            _require_run_paths(request.exchange, runs_fd, run_fd, exchange_fd)
            _require_same_directory(pending.parent, custody_fd)
            if (rc != CLEANUP_FAILED and not receipt.get("input_unsettled")
                    and (not opened or receipt["owned_objects_absent"]
                         or (borrowed and (receipt.get("stop") or attach_refused)))):
                _release_custody(pending, custody_fd)
                released = True
            else:
                released = False
        except OPERATION_ERRORS as exc:
            receipt["cleanup_error"] = str(exc)
            rc = CLEANUP_FAILED
            released = False
        if rc != CLEANUP_FAILED:
            rc = SIGNAL_EXIT.get(cancel.signum, rc)
        if rc == OK and released:
            receipt["evidence"] = effect
        receipt.update(status={OK: "completed", FAILED: "unknown", REFUSED: "refused",
                               CLEANUP_FAILED: "cleanup_failed"}.get(rc, "cancelled"),
                       closed_ns=time.monotonic_ns())
        if source.measurement is not None:
            try:
                pin = source.measurement.finish(receipt)
                receipt["measurement"] = {"status": "CLOSED", "hook_sha256": pin}
            except measurement.HOOK_ERRORS as exc:
                receipt["measurement"] = {"status": "PARTIAL", "reason": "measurement_close_unproved"}
                errors["measurement"] = str(exc)
        outputs = _run_outputs(receipt, errors, destination, runs_fd, export, export_fd)
        if not released:
            print(f"{receipt.get('cleanup_error', receipt.get('error', 'removal unproved'))}; "
                  f"run retains custody at {pending}", file=sys.stderr)
    print(json.dumps({"run_id": run_id, "status": receipt["status"], "custody_released": released, **outputs}))
    return rc


# Keep the existing Program intake boundary for callers that wrap editor admission.
_execute_editor = _execute_native


def _execute(args, root, profiles, runs, pending, custody_fd, paths, intake, cancel, argv):
    from standpoint import measurement, outcome as readback_evidence
    from standpoint.planner_adapter import PlannerAdapter

    runs_fd = paths.enter_context(_directory_fd(runs))
    run_id = f"sp-{uuid4().hex}"
    if args.workspace is not None:
        require(args.workspace.name == "exchange" and args.workspace.parent.parent == runs
                and args.workspace.resolve() == args.workspace,
                "foreign exchange; use a fresh RUN_ID/exchange under the private run directory")
        run_id = args.workspace.parent.name
    request = profiles.request(runs, run_id, args.task, profile_id=args.profile,
                               workspace=args.workspace, entry_url=args.entry_url)
    desktop = args.desktop is not None
    desktop_marker = pending.with_name(f"custody.{run_id}.json")
    if desktop:
        pending = desktop_marker
    elif args.workspace is not None:
        _require_fresh(custody_fd, desktop_marker.name, f"prior Standpoint run retains custody; inspect {desktop_marker}")
    row = profiles.stimulus(args.task)
    destination = runs / f"{run_id}.receipt.json"
    conflict = "run ID already exists; choose a fresh exchange"
    _require_fresh(runs_fd, run_id, conflict)
    _require_fresh(runs_fd, destination.name, conflict)
    export = args.receipt_out.absolute() if args.receipt_out is not None else None
    export_fd = None
    if export is not None:
        export_fd = paths.enter_context(_directory_fd(export.parent))
        _require_fresh(export_fd, export.name, "receipt output already exists")
    fixture = profiles.fixture_files(args.task)
    fixture_lock = readback_evidence.fixture_identity(profiles, args.task, fixture)
    task_sha256 = (profiles.external_input["task_sha256"] if profiles.external_input is not None
                   else measurement.digest(args.task.encode("utf-8")))
    recorded = bool(os.environ.get("STANDPOINT_ACT_RECORDING") or os.environ.get("WENDER_REPLAY_FILE"))
    require(not (recorded and args.brain is not None), "mixed_replay_configuration")
    planner = PlannerAdapter.from_config(getattr(args, "config", None), adapter_id=args.brain, root=root,
                                         task=request.task, cancellation=cancel)
    require(not (recorded and planner is not None), "mixed_replay_configuration")
    warm = "STANDPOINT_ACT_SOCKET" in os.environ
    if warm:
        browser = request.profile.kind == "browser"
        gtk = getattr(args, "borrowed_gtk", False)
        if browser:
            args.browser_storage_key = row.get("readback_storage_key")
        open_on_start = row.get("open_on_start")
        # The attachment and recording inputs still select their existing operations.
        require(profiles.external_input is not None and (not (browser or gtk or recorded) or args.viewer == "none")
                and (browser or (request.profile.kind == "program" and (not (gtk or recorded) or len(fixture) == 1)
                                 and (open_on_start is None or open_on_start in fixture))),
                "unsupported native editor intake")
    if warm and (browser or gtk or recorded):
        seed = None if browser or gtk else next(iter(fixture.values()))
        kind = "browser" if browser else "ax" if gtk else "editor"
        receipt = {"schema": f"standpoint.{kind}-run/v1",
                   "run_id": run_id, "task": args.task, "fixture_lock": fixture_lock,
                   "fixture_manifest": fixture_manifest(fixture), "argv": argv, "intake_ns": intake,
                   "clock": "monotonic", **profiles.external_input}
        execute = _execute_editor if kind == "editor" else _execute_native
        return execute(args, request, seed, receipt, cancel, custody_fd,
                       runs_fd, export_fd, pending, destination, export, paths)
    require(planner is not None, "PLANNER_DISABLED")
    paths.enter_context(closing(planner))
    if warm:
        display = os.environ.get("STANDPOINT_ACT_DISPLAY")
        require(display and re.fullmatch(r":[1-9][0-9]*", display), "explicit private editor display required")
    _, extension = planner.admit_runtime()
    revision = _revision(root)
    require(extension["revision"] == revision, "native planner build revision differs")
    capabilities = planner.describe()
    brain = capabilities.id
    identity = {"profile": brain, "mode": "image" if capabilities.allow_images else "text",
                "timeout_s": capabilities.timeout_ms / 1000, "extension": extension,
                "transport": planner.backend}
    viewer_tools = None if args.viewer == "none" else _viewer_inputs(args, root)
    background_viewer = viewer_tools is not None and not desktop and request.profile.kind == "program"
    receipt = {"schema": "standpoint.cli-receipt/v1", "run_id": run_id, "task": row["id"],
               "profile": asdict(request.profile), "build": revision, "brain": brain, "identity": identity,
               "intake_ns": intake, "clock": "monotonic",
               "fixture_sha256": fixture_lock["task_fixture_sha256"], "fixture_lock": fixture_lock,
               "evidence_format": readback_evidence.EVIDENCE_FORMAT, "read_denial": readback_evidence.READ_DENIAL,
               "viewer_requested": args.viewer != "none", "viewer": None, "paints": [], "focus": None,
               "steps": [], "setup": [], "setup_calls": [], "planner_calls": [], "refusals": [],
               "stop_errors": [], "owned_objects_absent": None, "output_sha256": None}
    receipt.update(task_sha256=task_sha256,
                   task_source="frozen_text" if profiles.surface is None else "explicit_surface",
                   fixture_manifest=fixture_manifest(fixture),
                   fixture_definition={key: row.get(key) for key in (
                       "profile_class", "entry", "readback_storage_key", "open_on_start")})
    if profiles.external_input is not None:
        receipt.update(profiles.external_input, task_source="task_file")
    elif profiles.surface is not None:
        receipt["surface"] = _explicit_surface_identity(row, fixture_lock)
    custody_record = {"run_id": run_id, "runs": str(runs), "receipt": str(destination),
                      "export": str(export) if export is not None else None}
    if desktop:
        receipt.update(viewer_mode="desktop", desktop_focus=None, unwitnessed_frames=[])
        _reserve_desktop(pending, custody_fd, runs_fd, destination, custody_record)
    session = binding = None
    client = viewer = None
    processes = ()
    viewer_stack, host_stack = ExitStack(), ExitStack()
    readback = None
    run_home_fd = exchange_fd = None
    errors = {}
    exit_code = FAILED
    custody_reserved = desktop
    custody_hint = f"run retains custody at {pending}. Inspect the receipt and follow docs/runbooks/recover-stuck-session.md"
    receipt["stage"] = "planner.start"
    try:
        cancel.check()
        receipt["stage"] = "surface.open"
        if not desktop:
            try:
                _publish_custody(pending, custody_fd, custody_record)
            except OPERATION_ERRORS as exc:
                receipt["custody_error"] = str(exc)
                exit_code = CLEANUP_FAILED
                raise
            custody_reserved = True
        _require_same_directory(runs, runs_fd)
        _require_fresh(runs_fd, run_id, conflict)
        cancel.check()
        browser = request.profile.kind == "browser"
        socket = Path(os.environ["STANDPOINT_ACT_SOCKET"]) if warm else _host_socket(request.exchange.parent)
        if warm:
            from standpoint._native import Client

            client = Client.connect_endpoint(socket)
        receipt["reset"] = _reset_start(args.reset_stratum, client)
        # A warm session must come from the resident incarnation verified above.
        host = receipt["reset"]["residents_before"].get("standpoint-host")
        os.mkdir(run_id, mode=0o700, dir_fd=runs_fd)
        run_home_fd = paths.enter_context(_directory_fd(request.exchange.parent))
        os.mkdir(request.exchange.name, mode=0o700, dir_fd=run_home_fd)
        exchange_fd = paths.enter_context(_exchange_fd(request.exchange, run_home_fd))
        if not warm:
            client, process, host = host_stack.enter_context(_owned_host(request.exchange.parent))
            processes = (process,)
            display = _private_display()
        if background_viewer:
            viewer = _RunViewer(viewer_tools, request.exchange.parent, socket, None,
                                cancel, viewer_stack, receipt, None, None, background=True)
        seeds = program = host_exchange = None
        if browser:
            server, seeds, title = serve_fixture(request, row["entry"], fixture)
            # The origin serves the fixture until the session that loaded it is closed.
            host_stack.callback(server.close)
            cancel.check()
            session = _attempt_open(receipt, client.open_fixture, run_id, display,
                                    f'{request.fixture_origin}/{row["entry"]}', title)
        else:
            program = _visual_launch(request, row, fixture, display, exchange_fd)
            _require_run_paths(request.exchange, runs_fd, run_home_fd, exchange_fd)
            cancel.check()
            session = _attempt_open(receipt, client.open_program, program, program=program)
        receipt["session"] = binding = _visual_session(session, host, display, browser, program=program,
                                                        seeds=fixture)
        if not browser:
            host_exchange = paths.enter_context(_host_exchange_fd(binding))
        receipt["network_enforcement"] = network_enforcement()
        cancel.check()
        receipt["stage"] = "viewer.start"
        observed = _ObservedPlanner(planner, None, cancel, receipt["planner_calls"])
        agent = _ProgramViewerSession(session, cancel) if not browser and viewer_tools is not None else session
        use = ComputerUse(client, agent, observed, LinuxPerception(
            profiles, request), binding,
            _program_persist(request.exchange, run_home_fd, exchange_fd), exchange_fd=host_exchange)
        if viewer_tools is not None:
            initial = use.capture()
            if background_viewer:
                viewer.attach(use.binding, initial)
            else:
                viewer = _RunViewer(viewer_tools, request.exchange.parent, socket, use.binding,
                                    cancel, viewer_stack, receipt, args.desktop,
                                    args.viewer_geometry if desktop else None)
                viewer.paint(initial, required=True)
        observed.viewer = viewer
        receipt["stage"] = "task"
        cancel.action_timeout = getattr(args, "action_timeout", None) or identity["timeout_s"]
        output = _perform(use, request, seeds, viewer, cancel, receipt, row, fixture)
        if viewer is not None:
            viewer.request_stop()
        if background_viewer:
            receipt["stage"] = "viewer.start"
            viewer.wait_started()
        receipt["stage"] = "output.seal"
        _require_run_paths(request.exchange, runs_fd, run_home_fd, exchange_fd)
        readback = _seal_output(request, receipt, output, run_home_fd, errors)
        cancel.check()
        exit_code = OK
    except OPERATION_ERRORS as exc:
        receipt["error"] = str(exc)
        if isinstance(exc, _ActionInterrupted):
            receipt["refusal_code"] = str(exc)
        if isinstance(exc, UnsettledAction):
            receipt["input_unsettled"] = True
        if receipt.get("cleanup_error") or receipt.get("viewer_cleanup_error"):
            exit_code = CLEANUP_FAILED
    except KeyboardInterrupt:
        cancel.request(signal.SIGINT, None)
    finally:
        try:
            try:
                if viewer is not None and exit_code != OK:
                    viewer.abort()
                viewer_stack.close()
            except OPERATION_ERRORS as exc:
                if viewer is not None and exc is viewer._startup_error:
                    receipt.setdefault("error", str(exc))
                else:
                    receipt.setdefault("viewer_cleanup_error", str(exc))
                    exit_code = CLEANUP_FAILED
        finally:
            try:
                if session is not None:
                    _close_visual(binding, session, display, receipt)
                    _require_run_paths(request.exchange, runs_fd, run_home_fd, exchange_fd)
            except (*OPERATION_ERRORS, KeyError, TypeError, RecursionError) as exc:
                receipt.setdefault("cleanup_error", str(exc))
                exit_code = CLEANUP_FAILED
            finally:
                # Reap this run's own host before removal is published.
                try:
                    host_stack.close()
                except OPERATION_ERRORS as exc:
                    receipt.setdefault("cleanup_error", str(exc))
                    exit_code = CLEANUP_FAILED
        receipt["host_exit"] = [{"pid": proc.pid, "returncode": proc.poll()} for proc in processes]
        refused = (receipt.get("open_attempt") or {}).get("outcome") == "refused"
        if (((receipt.get("stop") or {}).get("removed_verified") is True or refused)
                and receipt.get("viewer_removed", True) is True
                and not receipt.get("viewer_cleanup_error")
                and all(row["returncode"] is not None for row in receipt["host_exit"])):
            receipt["owned_objects_absent"] = True
        focus = receipt.get("desktop_focus")
        if focus is not None:
            receipt["focus"] = readback_evidence.focus_evidence(focus, desktop=True)
        if cancel.guard_reason:
            receipt.update(error=cancel.guard_reason, refusal_code=cancel.guard_reason)
            if exit_code != CLEANUP_FAILED:
                exit_code = FAILED
        if cancel.signum is not None:
            receipt["signal"] = signal.Signals(cancel.signum).name
            if exit_code != CLEANUP_FAILED:
                exit_code = SIGNAL_EXIT[cancel.signum]
        if not desktop and receipt["focus"] is not None:
            receipt["focus"].update(readback_evidence.focus_evidence(receipt["focus"]))
        if exit_code == OK:
            try:
                _reset_finish(receipt, processes, client if warm else None, session)
            except OPERATION_ERRORS as exc:
                receipt["cleanup_error"] = str(exc)
                exit_code = CLEANUP_FAILED
        if exit_code == OK:
            try:
                receipt["dispatch_grounding"] = _dispatch_grounding(receipt)
                if receipt["viewer_requested"]:
                    receipt["viewer"] = readback_evidence.viewer_join(
                        receipt["paints"], readback, qualified=viewer.qualified,
                        unwitnessed_frames=receipt["unwitnessed_frames"])
                receipt["limitations"] = readback_evidence.limitations(receipt)
            except OPERATION_ERRORS as exc:
                receipt["evidence_error"] = str(exc)
                exit_code = FAILED
        if custody_reserved:
            try:
                _require_run_paths(request.exchange, runs_fd, run_home_fd, exchange_fd)
                _require_same_directory(pending.parent, custody_fd)
            except OPERATION_ERRORS as exc:
                receipt.setdefault("cleanup_error", str(exc))
                exit_code = CLEANUP_FAILED
        receipt["status"] = {OK: "completed", FAILED: "failed", CLEANUP_FAILED: "cleanup_failed",
                             130: "cancelled", 143: "cancelled"}[exit_code]
        stop = receipt.get("stop")
        if stop is not None:
            stop["terminal_reason"] = receipt["status"]
        receipt["closed_ns"] = time.monotonic_ns()
        readback_record = None
        if exit_code == OK:
            try:
                readback_record = readback_evidence.evidence(receipt, readback)
            except (*OPERATION_ERRORS, KeyError, TypeError) as exc:
                receipt.update(status="failed", evidence_error=str(exc))
                if stop is not None:
                    stop["terminal_reason"] = receipt["status"]
                exit_code = FAILED
            else:
                _publish_output(request.exchange.parent / "readback.json", readback_record,
                                run_home_fd, errors, "readback")
        try:
            evidence = measurement.encode_line(readback_record) if readback_record is not None else None
            seal = _seal_measurement(runs, receipt, argv, evidence)
            digest = check_pins.file_digest(seal)
            receipt["measurement_manifest"] = str(seal)
            receipt["measurement_manifest_sha256"] = digest
        except OPERATION_ERRORS as exc:
            receipt["measurement_error"] = errors["measurement"] = str(exc)
        outputs = _run_outputs(receipt, errors, destination, runs_fd, export, export_fd)
        released = False
        if custody_reserved:
            if (not any(receipt.get(key) for key in ("cleanup_error", "viewer_cleanup_error", "input_unsettled"))
                    and (not receipt.get("open_started") or receipt["owned_objects_absent"] is True)):
                try:
                    _require_run_paths(request.exchange, runs_fd, run_home_fd, exchange_fd)
                    _release_custody(pending, custody_fd)
                except OPERATION_ERRORS as exc:
                    receipt.update(status="cleanup_failed", cleanup_error=str(exc))
                    exit_code = CLEANUP_FAILED
                else:
                    released = True
            if not released:
                print(f"standpoint: {custody_hint}", file=sys.stderr)
        elif receipt.get("custody_error") and os.path.lexists(pending):
            print(f"standpoint: {custody_hint}", file=sys.stderr)
    print(json.dumps({"run_id": run_id, "task": row["id"], "status": receipt["status"],
                       "custody_released": released,
                       "error": receipt.get("cleanup_error", receipt.get("error", receipt.get("evidence_error"))),
                      **outputs}))
    return exit_code


def _display_surface(binding, expected_display=None):
    display, auth = binding.get("display"), binding.get("xauthority")
    require(isinstance(display, str) and re.fullmatch(r":[1-9][0-9]*", display)
            and (expected_display is None or display == expected_display)
            and isinstance(auth, str) and "\0" not in auth and Path(auth).is_absolute(),
            "display teardown unproved")
    return display, auth


def _display_removed(display, auth):
    n = display[1:]
    require(all(not os.path.lexists(path) for path in
                (auth, f"/tmp/.X{n}-lock", f"/tmp/.X11-unix/X{n}")), "display teardown unproved")


def _editor_surface(binding, expected_display=None):
    require(isinstance(binding, dict) and _window_identity(binding.get("binding"))
            and _process_identity(binding.get("xvfb_pid"), binding.get("xvfb_start"))
            and binding["binding"]["pid"] != binding["xvfb_pid"], "editor teardown unproved")
    owned = {(binding["binding"]["pid"], binding["binding"]["start_time"]),
             (binding["xvfb_pid"], binding["xvfb_start"])}
    return (owned, *_display_surface(binding, expected_display))


def _editor_cleanup(binding, stop, expected_display=None):
    owned, display, auth = _editor_surface(binding, expected_display)
    children = stop.get("reaped") if isinstance(stop, dict) else None
    require(isinstance(children, list) and len(children) == len(owned) and stop.get("display_clean") is True
            and all(isinstance(row, dict) and _process_identity(row.get("pid"), row.get("start_time"))
                    for row in children)
            and {(row["pid"], row["start_time"]) for row in children} == owned
            and all(_process_start(pid) != birth for pid, birth in owned), "editor teardown unproved")
    _display_removed(display, auth)


def _fixture_cleanup(binding, stop, expected_display):
    """The fixture publishes no display-server identity: every reaped child and the window owner are gone."""
    display, auth = _display_surface(binding, expected_display)
    owner = (binding["binding"]["pid"], binding["binding"]["start_time"])
    children = stop.get("reaped") if isinstance(stop, dict) else None
    require(isinstance(children, list) and children and stop.get("display_clean") is True
            and all(isinstance(row, dict) and _process_identity(row.get("pid"), row.get("start_time"))
                    for row in children)
            and all(_process_start(pid) != birth
                    for pid, birth in [owner, *((row["pid"], row["start_time"]) for row in children)]),
            "fixture teardown unproved")
    _display_removed(display, auth)
    _secrets_removed(binding, stop, children)


def _secrets_removed(binding, stop, children):
    """The proxy of the keyring route is gone and its socket left, checked here and not only reported."""
    secrets = binding.get("secrets")
    if not (isinstance(secrets, dict) and secrets.get("secrets_grant") == "scoped_proxy"):
        return
    # A binding that says a route stood must say which proxy held it.
    proxy = secrets.get("proxy_identity")
    require(isinstance(proxy, dict) and _process_identity(proxy.get("pid"), proxy.get("start_time")),
            "secrets route proxy identity unproved")
    removal = stop.get("secrets")
    require(isinstance(removal, dict) and removal.get("proxy_lifecycle") == "reaped"
            and removal.get("socket_absent") is True and removal.get("removal_proved") is True,
            "secrets route removal unproved")
    recorded = removal.get("proxy")
    require(isinstance(recorded, dict) and (recorded.get("pid"), recorded.get("start_time")) == (
        proxy["pid"], proxy["start_time"]), "secrets route proxy replaced")
    # The route's proxy is a reaped child of the instance by identity, and is no longer running.
    require(any((row.get("pid"), row.get("start_time")) == (proxy["pid"], proxy["start_time"]) for row in children)
            and _process_start(proxy["pid"], include_zombie=True) != proxy["start_time"],
            "secrets route proxy removal unproved")
    root = binding.get("clone", {}).get("root")
    reason = "secrets route socket placement unproved"
    require(isinstance(root, str) and Path(root).is_absolute() and "\0" not in root
            and ".." not in Path(root).parts, reason)
    local = Path(root) / "bus"
    raw = secrets.get("socket_path", str(local))
    require(isinstance(raw, str) and "\0" not in raw and len(os.fsencode(raw)) <= 107, reason)
    socket = Path(raw)
    require(raw == str(socket) and _socket_at(socket, local), reason)
    require(not os.path.lexists(socket) and (socket == local or not os.path.lexists(socket.parent)),
            "secrets route socket removal unproved")


def _program_cleanup(binding, stop, expected_display):
    display, auth = _display_surface(binding, expected_display)
    reason = "Program teardown unproved"
    methods = ("graceful", "group_drain")

    def reaped(proof, expected):
        children = proof.get("reaped")
        require(proof.get("close_method") in methods and isinstance(children, list)
                and len(children) == len(expected) and all(isinstance(row, dict)
                    and _process_identity(row.get("pid"), row.get("start_time")) for row in children)
                and {(row["pid"], row["start_time"]) for row in children} == expected
                and all(_process_start(pid, include_zombie=True) != birth for pid, birth in expected), reason)

    require(isinstance(stop, dict) and isinstance(stop.get("server"), dict), reason)
    groups = [binding["app"]] + ([binding["bus"]] if "bus" in binding else [])
    reaped(stop, {(group["pid"], group["start_time"]) for group in groups})
    owner = binding["binding"]
    require(_process_start(owner["pid"], include_zombie=True) != owner["start_time"], reason)
    server, birth = stop["server"], (binding["xvfb_pid"], binding["xvfb_start"])
    if stop.get("outcome") == "retained":
        members = stop.get("members")
        require(stop.get("display_clean") is False and isinstance(members, list) and members
                and all(isinstance(path, str) and "\0" not in path and Path(path).is_absolute()
                        and ".." not in Path(path).parts and str(Path(path)) == path for path in members)
                and len(members) == len(set(members))
                and ("exchange" not in binding or str(Path(binding["exchange"]).parent) not in members)
                and _process_identity(server.get("pid"), server.get("start_time"))
                and (server["pid"], server["start_time"]) == birth and server.get("live") is True, reason)
    else:
        require(stop.get("outcome") == "closed" and stop.get("display_clean") is True
                and server.get("display_clean") is True and "members" not in stop, reason)
        reaped(server, {birth})
        _display_removed(display, auth)


def _resident_doctor(directory):
    from standpoint.control import provisioned_peer

    stage = "display"
    report = {"stages": {}, "start_ns": time.monotonic_ns()}
    session = None
    binding = None
    status = FAILED
    try:
        client, config = provisioned_peer(directory)
        seed = "Doctor started.\n"
        marker = "owned " + uuid4().hex + "\n"
        session = client.open(config["display"], seed)
        metadata = _native_reply(session.metadata, "foreign doctor binding")
        require(isinstance(metadata, dict) and metadata.get("host") == config["host"]
                and metadata.get("mode") == "owned" and metadata.get("display") == config["display"]
                and metadata.get("session") == session.id, "foreign doctor binding")
        _editor_surface(metadata, config["display"])
        report["binding"] = binding = metadata
        report["stages"][stage] = time.monotonic_ns()
        stage = "frame"
        frame = session.capture()
        try:
            meta = json.loads(frame.metadata)
            require(all(meta[k] == binding["binding"][k] for k in ("xid", "pid", "start_time"))
                    and meta["host"] == binding["host"] and meta["session"] == session.id
                    and frame.describe()["frame_sha256"] == meta["sha256"], "foreign doctor frame")
        finally:
            del frame
        report.update(frame=meta)
        report["stages"][stage] = time.monotonic_ns()
        stage = "input"
        path = Path(binding["output_path"])
        require(path.read_bytes() == seed.encode(), "foreign doctor seed")
        session.type_text(meta["frame_id"], marker)
        save = session.capture()
        try:
            save_id = json.loads(save.metadata)["frame_id"]
        finally:
            del save
        session.key(save_id, "ctrl+s")
        expected = (seed + marker).encode()
        deadline = time.monotonic() + 3
        while path.read_bytes() != expected and time.monotonic() < deadline:
            time.sleep(.02)
        require(path.read_bytes() == expected, "owned input effect missing")
        report["effect_sha256"] = digest(expected)
        report["stages"][stage] = time.monotonic_ns()
        stage = "refusal"
        try:
            session.type_text(save_id, "stale")
        except ValueError as exc:
            require(getattr(exc, "code", None) == "invalid_grant", "unexpected input refusal")
            report["refusal"] = exc.code
        else:
            raise WireError("consumed input grant accepted")
        require(path.read_bytes() == expected, "refused input changed document")
        report["stages"][stage] = time.monotonic_ns()
        status = OK
    except (*OPERATION_ERRORS, KeyError, TypeError, RecursionError) as exc:
        report.update(failed_stage=stage, error=str(exc))
    finally:
        if session is not None:
            try:
                raw = session.close()
                report["stop"] = raw if isinstance(raw, str) else None
                stop = report["stop"] = _native_reply(raw, "editor teardown unproved")
                require(binding is not None, "doctor binding unproved")
                _editor_cleanup(binding, stop, config["display"])
                report["cleanup"] = report.pop("stop")
                report["stages"]["cleanup"] = time.monotonic_ns()
            except (*OPERATION_ERRORS, KeyError, TypeError, RecursionError) as exc:
                report["cleanup_error"] = str(exc)
                status = CLEANUP_FAILED
    report.update(rc=status, end_ns=time.monotonic_ns())
    print(json.dumps(report))
    return status


def _doctor_planner(args, root, native):
    from standpoint.planner_adapter import PlannerAdapter

    try:
        planner = PlannerAdapter.from_config(args.config, root=root)
    except PlannerRefused as exc:
        return {"status": "invalid", "reason": str(exc)}
    if planner is None:
        return {"status": "disabled"}
    with closing(planner):
        capabilities = planner.describe()
        selected = {"id": capabilities.id, "transport": planner.backend,
                    "modalities": capabilities.modalities}
        if not (callable(getattr(native, "_planner_run", None))
                and callable(getattr(native, "_PlannerCancellation", None))):
            return {**selected, "status": "unavailable", "reason": "native_planner_abi"}
        try:
            executable = _binary(Path(planner._argv[0]))
            matches = check_pins.file_digest(executable) == planner._digest
        except (WireError, OSError, RuntimeError, ValueError):
            return {**selected, "status": "unavailable", "reason": "command_executable_unavailable"}
        if not matches:
            return {**selected, "status": "invalid", "reason": "command_executable_identity"}
        return {**selected, "status": "configured"}


def _doctor(args, root, runs):
    from standpoint.control import _host_calibration

    check_pins.planner_output_schema(root)
    native, extension = check_native_runtime(root)
    with tempfile.TemporaryDirectory(prefix="doctor-", dir=runs) as scratch, _owned_host(Path(scratch)):
        pass
    capabilities = {tool: shutil.which(tool, path=os.defpath) is not None
                    for tool in ("git", "tesseract", *VIEWER_TOOLS)}
    try:
        _viewer_binary()
    except WireError:
        capabilities["standpoint-viewer"] = False
    else:
        capabilities["standpoint-viewer"] = True
    print(json.dumps({"pins_checked": ["planner_output_schema", "native_extension", "resident_peer"],
                      "runtime": "available", "extension": extension, "capabilities": capabilities,
                      "host_calibration": _host_calibration(),
                      "planner": _doctor_planner(args, root, native)}))
    return OK


class _ControlHost:
    """Provision lifecycle callbacks for the raw and stdio control lanes."""

    def __init__(self, args, profiles, runs, pending, custody_fd, cancel, paths):
        self.args, self.profiles, self.runs, self.paths = args, profiles, runs, paths
        self.pending, self.custody_fd, self.cancel = pending, custody_fd, cancel
        self.runs_fd = paths.enter_context(_directory_fd(runs))
        self.run_fd = self.exchange_fd = None
        # Preserve UUID entropy while leaving room for the owned AF_UNIX socket.
        suffix = b64encode(uuid4().bytes, altchars=b"-_").decode("ascii").rstrip("=")
        self.request = profiles.request(runs, f"s{suffix}", args.task)
        self.receipt_path = runs / f"{self.request.run_id}.control-receipt.json"
        self.records = runs / self.request.run_id / "control-evidence"
        self.receipt = {"run_id": self.request.run_id, "intake_ns": time.monotonic_ns(),
                        "stop_errors": [], "setup": [], "setup_calls": [], "planner_calls": [],
                        "paints": [], "unwitnessed_frames": [], "focus_history": [], "steps": [],
                        "viewer_removed": True}
        self.viewer = self.session = self.binding = None
        self.viewer_tools = self.workspace = self.completed_step = None
        self.use = None
        self.viewer_stack = ExitStack()
        # This run's private host lives exactly as long as the run, not the control server.
        self.host_stack = ExitStack()
        self.processes = ()
        self.custody = self.opened = self.finalized = False

    def open(self, *, decision_source=None, selected_release=None):
        require(not self.opened, "run already provisioned")
        self.opened = True
        require(self.args.desktop is None, "bound lanes require private viewer placement")
        root = self.profiles.root
        self.row = self.profiles.stimulus(self.request.task)
        self.receipt["task"] = self.row["id"]
        if decision_source is None:
            require(selected_release is None, "selected release requires an external decision source")
            runtime = None
            _, extension = check_native_runtime(root)
            require(extension["revision"] == _revision(root), "native build revision differs")
            self.receipt.update(build=extension["revision"], identity={"extension": extension})
        else:
            require(callable(getattr(decision_source, "plan", None))
                    and isinstance(getattr(decision_source, "backend", None), str),
                    "invalid external decision source")
            runtime = admit_native_runtime(root, _host_binary(), selected_release=selected_release)
            host = runtime.host
            host_path = host.path.relative_to(host.path.parent.parent).as_posix()
            self.receipt.update(build=runtime.extension["revision"], decision_source=decision_source.backend,
                                identity={"extension": runtime.extension,
                                          "host": {"path": host_path, "sha256": host.sha256}})
        return self._open_surface(decision_source, runtime)

    def _open_surface(self, decision_source, runtime):
        request, args, root = self.request, self.args, self.profiles.root
        self.viewer_tools = _viewer_inputs(args, root) if args.viewer != "none" else None
        self.fixture = self.profiles.fixture_files(request.task)
        _require_same_directory(self.runs, self.runs_fd)
        _publish_custody(self.pending, self.custody_fd, {"run_id": request.run_id, "runs": str(self.runs),
                                                         "receipt": str(self.receipt_path), "export": None})
        self.custody = True
        os.mkdir(request.run_id, mode=0o700, dir_fd=self.runs_fd)
        self.run_fd = self.paths.enter_context(_directory_fd(request.exchange.parent))
        os.mkdir(request.exchange.name, mode=0o700, dir_fd=self.run_fd)
        self.exchange_fd = self.paths.enter_context(_exchange_fd(request.exchange, self.run_fd))
        browser = request.profile.kind == "browser"
        owned_host = (_owned_host(request.exchange.parent) if runtime is None
                      else _owned_host(request.exchange.parent, runtime=runtime))
        client, process, host = self.host_stack.enter_context(owned_host)
        self.processes = (process,)
        self.display = display = _private_display()
        seeds = program = host_exchange = None
        if browser:
            entry = self.row["entry"]
            server, seeds, title = serve_fixture(request, entry, self.fixture)
            self.host_stack.callback(server.close)
            if self.cancel is not None:
                self.cancel.check()
            self.session = _attempt_open(self.receipt, client.open_fixture, request.run_id, display,
                                         f"{request.fixture_origin}/{entry}", title)
        else:
            program = _visual_launch(request, self.row, self.fixture, display, self.exchange_fd)
            _require_run_paths(request.exchange, self.runs_fd, self.run_fd, self.exchange_fd)
            self.cancel.check()
            self.session = _attempt_open(self.receipt, client.open_program, program, program=program)
        self.receipt["session"] = self.binding = _visual_session(self.session, host, display, browser,
                                                                 program=program, seeds=self.fixture)
        if not browser:
            host_exchange = self.paths.enter_context(_host_exchange_fd(self.binding))
        self.receipt["network_enforcement"] = network_enforcement()
        if self.profiles.surface is not None:
            from standpoint.outcome import fixture_identity

            fixture_lock = fixture_identity(self.profiles, request.task, self.fixture)
            self.receipt["surface"] = _explicit_surface_identity(self.row, fixture_lock)
        observed = (_ObservedPlanner(decision_source, self, self.cancel, self.receipt["planner_calls"])
                    if decision_source is not None else None)
        agent = (_ProgramViewerSession(self.session, self.cancel)
                 if not browser and self.viewer_tools is not None else self.session)
        self.use = ComputerUse(client, agent, observed, LinuxPerception(
            self.profiles, request),
            self.binding, _program_persist(request.exchange, self.run_fd, self.exchange_fd),
            exchange_fd=host_exchange)
        if self.viewer_tools is not None:
            self._place_viewer(True)
        if browser:
            self.exchange = None
            self.receipt["pre_start"] = _initial_browser(self.use, request, self.fixture, seeds)
        else:
            self.exchange = _initial_program(self.use, request, self, self.cancel, self.receipt, self.row,
                                             self.fixture)
        return self.use

    def paint(self, capture, *, required=False, deadline_ns=None):
        if self.viewer is None:
            return
        if deadline_ns is None:
            self.viewer.paint(capture, required=required)
        else:
            self.viewer.paint(capture, required=required, deadline_ns=deadline_ns)

    def _invalidate_completion(self, error):
        if isinstance(error, UnsettledAction):
            self.receipt["input_unsettled"] = True
        self.receipt.pop("readback", None)
        self.receipt.pop("output_sha256", None)
        self.receipt.pop("output_path", None)
        self.completed_step = None
        self.use.goal_visible = False
        self.use.goal_capture = self.use.goal_snapshot = None

    def perform_step(self):
        require(not self.receipt.get("input_unsettled"), "previous action must be reconciled")
        try:
            evidence = self.use.step(self.request.task)
        except OPERATION_ERRORS as exc:
            self._invalidate_completion(exc)
            raise
        self.completed_step = (evidence,)
        return evidence

    def settled(self):
        require(self.completed_step is not None, "no completed step to settle")
        evidence, = self.completed_step
        self.completed_step = None
        if evidence is not None:
            capture = self.use.latest
            require(capture.frame == evidence.verification.frame, "current capture differs from the settled action")
            self.receipt["steps"].append(_action_record(evidence, capture))
            self.paint(capture, required=self.use.goal_visible)
        elif self.use.goal_visible:
            self.paint(self.use.goal_capture, required=True)
        if self.use.goal_visible:
            require(self.receipt["steps"], "goal lacks settled action evidence")
            try:
                output = _read_goal(self.use, self.request, self.exchange, self, self.cancel)
                if self.request.profile.kind == "program":
                    from standpoint.outcome import fixture_identity

                    _require_run_paths(self.request.exchange, self.runs_fd, self.run_fd, self.exchange_fd)
                    fixture = fixture_identity(self.profiles, self.request.task, self.fixture)
                    self.receipt.update(fixture_manifest=fixture_manifest(self.fixture),
                                        fixture_sha256=fixture["task_fixture_sha256"],
                                        task_sha256=digest(self.request.task.encode("utf-8")))
                    output = _seal_output(self.request, self.receipt, output, self.run_fd,
                                          self.receipt.setdefault("output_errors", {}))
                self.receipt["readback"] = output
            except Exception as exc:
                self._invalidate_completion(exc)
                raise

    def window(self, summon):
        evidence = self._place_viewer(summon)
        require(evidence is not None and evidence["moved"] is not None, "viewer workspace readback unavailable")
        return evidence

    def _place_viewer(self, summon):
        require(self.viewer_tools is not None and self.args.desktop is None, "viewer placement was not granted")
        require(not self.finalized and self.use is not None
                and native_status(self.session).get("holder") == "ai", "viewer session is not active")
        require(not self.receipt.get("viewer_cleanup_error"), "previous viewer removal is unproven")
        if summon and self.viewer is None:
            # A cached image can predate a HUMAN take and return; paint the current epoch.
            initial = self.use.capture()
            try:
                run = self.request.exchange.parent
                self.viewer = _RunViewer(self.viewer_tools, run, _host_socket(run), self.use.binding,
                                         self.cancel, self.viewer_stack, self.receipt, None, None)
                self.workspace = _RunViewer.workspace(self.viewer.placement)
                self.viewer.paint(initial, required=True)
            except BaseException:
                try:
                    self.dismiss()
                except OPERATION_ERRORS:
                    pass  # The removal fault is already in the receipt.
                raise
        require(self.viewer is not None, "no placed viewer")
        if not summon:
            return self.dismiss()
        after = _RunViewer.workspace(self.viewer.placement)
        movement = self._workspace_movement(self.workspace, after)
        if movement["moved"] is None:
            self.receipt["focus_history"].append({**movement, "focus": None})
        return {"backend": "private-x11", **movement, "witness_ok": self.viewer.last_paint is not None}

    @staticmethod
    def _workspace_movement(before, after):
        return {"from_ws": before, "to_ws": after,
                "moved": before != after if before is not None and after is not None else None}

    def dismiss(self):
        viewer, self.viewer = self.viewer, None
        before, self.workspace = self.workspace, None
        after = None
        try:
            try:
                if viewer is not None:
                    after = _RunViewer.workspace(viewer.placement)
            finally:
                self.viewer_stack.close()
            focus = self.receipt.get("focus")
            require(self.receipt["viewer_removed"] is True
                    and (viewer is None or (focus or {}).get("viewer_removed") is True), "viewer removal unproven")
        except OPERATION_ERRORS as error:
            self.receipt.setdefault("viewer_cleanup_error", str(error))
            raise
        finally:
            if viewer is not None:
                movement = self._workspace_movement(before, after)
                self.receipt["focus_history"].append({**movement, "focus": self.receipt.get("focus")})
        if viewer is not None:
            return {"backend": "private-x11", **movement, "witness_ok": viewer.last_paint is not None}

    def close(self):
        if self.finalized:
            return self.receipt
        try:
            self.dismiss()
        except Exception as error:
            self.receipt.setdefault("viewer_cleanup_error", str(error))
        if self.custody:
            try:
                if self.session is not None:
                    require(isinstance(self.binding, dict) and self.binding.get("session") == self.session.id,
                            "foreign session lease")
                    _close_visual(self.binding, self.session, self.display, self.receipt)
                _require_run_paths(self.request.exchange, self.runs_fd, self.run_fd, self.exchange_fd)
                _require_same_directory(self.pending.parent, self.custody_fd)
            except Exception as error:
                self.receipt.setdefault("cleanup_error", str(error))
            try:
                self.host_stack.close()
            except Exception as error:
                self.receipt.setdefault("cleanup_error", str(error))
            exits = self.receipt["host_exit"] = [{"pid": proc.pid, "returncode": proc.poll()}
                                                 for proc in self.processes]
            refused = (self.receipt.get("open_attempt") or {}).get("outcome") == "refused"
            if (self.receipt["viewer_removed"] and not self.receipt.get("viewer_cleanup_error")
                    and all(row["returncode"] is not None for row in exits)
                    and (not self.receipt.get("open_started") or refused
                         or (self.receipt.get("stop") or {}).get("removed_verified") is True)):
                self.receipt["owned_objects_absent"] = True
            self.receipt["status"] = "closed" if self.removal_proven else "cleanup_failed"
            self.receipt["cycle_evidence"] = "control-evidence" if self.records.is_dir() else None
        self.finalized = True
        if self.custody:
            _publish_output(self.receipt_path, self.receipt, self.runs_fd, self.receipt, "receipt_output_error")
        return self.receipt

    @property
    def removal_proven(self):
        from standpoint.control import _removal_proven

        return _removal_proven(self.receipt)

    def release(self):
        require(self.finalized and self.removal_proven, "run removal unproven")
        require(not self.receipt.get("input_unsettled"), "previous action must be reconciled")
        if self.custody:
            _require_run_paths(self.request.exchange, self.runs_fd, self.run_fd, self.exchange_fd)
            _release_custody(self.pending, self.custody_fd)
            self.custody = False

    def finish(self, *, reusable=True):
        self.close()
        if self.custody and self.removal_proven and reusable and not self.receipt.get("input_unsettled"):
            self.release()
        return not self.custody


def _resource_path(path, info=None):
    info = path.lstat() if info is None else info
    return {"path": str(path), "dev": info.st_dev, "ino": info.st_ino}


def _max_retained_runs():
    raw = os.environ.get("STANDPOINT_MAX_RETAINED_RUNS", "")
    if re.fullmatch(r"[0-9]+", raw):
        try:
            return int(raw)
        except ValueError:
            pass
    return DEFAULT_MAX_RETAINED_RUNS


def _retention_stamp(info):
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns


def _closed_run_proof(run, run_fd):
    directory = os.fstat(run_fd)
    _require_private_mode(run, directory)
    _require_fresh(run_fd, "custody.json", "run retains custody")
    receipt_name = "control-receipt.json"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(receipt_name, flags, dir_fd=run_fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1,
                "run receipt is not a private regular file")
        receipt = json.load(stream)
        current = os.stat(receipt_name, dir_fd=run_fd, follow_symlinks=False)
        require(_retention_stamp(current) == _retention_stamp(info), "run receipt changed")
    require(isinstance(receipt, dict) and receipt.get("run_id") == run.name
            and receipt.get("status") == "closed" and receipt.get("owned_objects_absent") is True,
            "run closure unproved")
    resources = receipt.get("resources")
    require(isinstance(resources, dict) and resources.get("run") == _resource_path(run, directory),
            "run receipt belongs to a different directory")
    _require_fresh(run_fd, "custody.json", "run retains custody")
    stamp = _retention_stamp(directory)
    require(_retention_stamp(os.fstat(run_fd)) == stamp, "run directory changed")
    return stamp, _retention_stamp(info)


def _rename_run_noreplace(runs_fd, source, destination):
    # Linux renameat2 with RENAME_NOREPLACE prevents overwriting a concurrently created entry.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise OSError("renameat2 unavailable")
    if rename(runs_fd, os.fsencode(source), runs_fd, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), source)


def _prune_closed_runs(runs, runs_identity):
    if not shutil.rmtree.avoids_symlink_attacks:
        return
    keep = _max_retained_runs()
    try:
        with _directory_fd(runs) as runs_fd:
            require(os.path.samestat(os.fstat(runs_fd), runs_identity), "run inventory changed")
            closed = []
            with os.scandir(runs_fd) as entries:
                for entry in entries:
                    if not entry.name.startswith("s"):
                        continue
                    run = runs / entry.name
                    try:
                        info = entry.stat(follow_symlinks=False)
                        _require_private_mode(run, info)
                        with _exchange_fd(run, runs_fd) as run_fd:
                            proof = _closed_run_proof(run, run_fd)
                            require(proof[0] == _retention_stamp(info), "run changed during inventory")
                    except (*OPERATION_ERRORS, RecursionError):
                        continue
                    closed.append((info.st_mtime_ns, entry.name, proof))

            closed.sort(reverse=True)
            for _, name, proof in reversed(closed[keep:]):
                run = runs / name
                try:
                    with _exchange_fd(run, runs_fd) as run_fd:
                        require(_closed_run_proof(run, run_fd) == proof, "run changed before pruning")
                        _require_same_directory(runs, runs_fd)
                        _require_same_exchange(run, runs_fd, run_fd)
                        # Isolate the name before recursive deletion and verify what actually moved.
                        staged = f".standpoint-prune-{uuid4().hex}"
                        _rename_run_noreplace(runs_fd, name, staged)
                        try:
                            _require_same_exchange(runs / staged, runs_fd, run_fd)
                            directory, receipt = _closed_run_proof(run, run_fd)
                            # Rename changes directory ctime, but not identity, mtime or receipt.
                            require(directory[:-1] == proof[0][:-1] and receipt == proof[1],
                                    "run changed during pruning")
                            shutil.rmtree(staged, dir_fd=runs_fd)
                        except (*OPERATION_ERRORS, RecursionError):
                            _rename_run_noreplace(runs_fd, staged, name)
                except (*OPERATION_ERRORS, RecursionError):
                    continue
    except OPERATION_ERRORS:
        # Retention is opportunistic and cannot change an already successful close.
        return


class _DynamicAllocation:
    """One coordinator actor's private resident, display and application custody."""

    def __init__(self, runs, launch, *, selected_release=None):
        self.runs, self.launch = runs, launch
        self.selected_release = selected_release
        suffix = b64encode(uuid4().bytes, altchars=b"-_").decode("ascii").rstrip("=")
        self.run_id = f"s{suffix}"
        self.run = runs / self.run_id
        self.pending = self.run / "custody.json"
        self.paths, self.host = ExitStack(), ExitStack()
        self.resources = {}
        self.socket_directories = {}
        self.receipt = {"run_id": self.run_id, "resources": self.resources}
        self.session = self.binding = None
        self.custody = self.removed = self.disposed = False
        self.close_recorded = False
        self.cleanup_attempts = 0

    def argv(self):
        from standpoint.coordinator import LaunchUnavailable

        kind = self.launch["kind"]
        if kind == "program":
            executable, *arguments = self.launch["argv"]
        elif kind == "browser" and self.launch["profile"]["mode"] == "fresh":
            executable = self.launch["executable"]
            if Path(executable).name not in {"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"}:
                raise LaunchUnavailable("UNSUPPORTED_CAPABILITY")
            url = self.launch["url"]
            try:
                parsed = urlsplit(url)
            except ValueError:
                raise LaunchUnavailable("LAUNCH_FAILED") from None
            if not (url == "about:blank" or parsed.scheme == "data" or
                    (parsed.scheme in {"http", "https"} and parsed.hostname)):
                raise LaunchUnavailable("UNSUPPORTED_CAPABILITY")
            # Native Program sets the cwd, HOME and all XDG roots to this instance's staging.
            arguments = ["--user-data-dir=profile", "--no-first-run", "--no-default-browser-check",
                         "--disable-crashpad-for-testing", "--ozone-platform=x11",
                         "--window-position=0,0", "--window-size=1200,820", "--", url]
        else:
            raise LaunchUnavailable("UNSUPPORTED_CAPABILITY")
        installed = shutil.which(executable, path=os.defpath)
        if not installed:
            raise LaunchUnavailable("LAUNCH_NOT_FOUND")
        # Preserve argv[0]'s basename for programs whose wrappers use it to choose a mode.
        return [installed, *arguments]

    def _claim(self):
        self.runs_fd = self.paths.enter_context(_directory_fd(self.runs))
        self.socket = self._claim_socket(self.run / "host/h.sock", "host_socket_directory")
        os.mkdir(self.run_id, mode=0o700, dir_fd=self.runs_fd)
        self.run_fd = self.paths.enter_context(_directory_fd(self.run))
        _require_same_directory(self.runs, self.runs_fd)
        self.runs_identity = os.fstat(self.runs_fd)
        self.resources["run"] = _resource_path(self.run, os.fstat(self.run_fd))
        marker = {"run_id": self.run_id, "receipt": str(self.run / "control-receipt.json"),
                  "socket": str(self.socket)}
        if "host_socket_directory" in self.resources:
            marker["socket_directory"] = self.resources["host_socket_directory"]
        _publish_custody(self.pending, self.run_fd, marker)
        self.custody = True
        self.marker = _resource_path(self.pending, os.stat(self.pending.name, dir_fd=self.run_fd,
                                                          follow_symlinks=False))

    def _claim_socket(self, path, key):
        def retain(directory, fd):
            pinned = os.dup(fd)
            self.paths.callback(os.close, pinned)
            self.socket_directories[directory] = pinned
            self.resources[key] = _resource_path(directory, os.fstat(pinned))

        return self.host.enter_context(_private_socket_path(path, retain_directory=retain))

    def _close_host(self):
        self.host.close()
        # ExitStack consumes a failed removal callback. The pinned fd lets a later close retry.
        for directory, fd in self.socket_directories.items():
            if os.path.lexists(directory):
                _require_same_directory(directory, fd)
                directory.rmdir()

    def _check_paths(self):
        _require_same_directory(self.runs, self.runs_fd)
        _require_same_directory(self.run, self.run_fd)
        marker = os.stat(self.pending.name, dir_fd=self.run_fd, follow_symlinks=False)
        require(_resource_path(self.pending, marker) == self.marker, "instance custody marker changed")

    def _check_reservation(self, reservation):
        require(reservation.fileno() >= 0 and reservation.getsockname() == _display_address(self.display[1:]),
                "private display reservation lost")
        info, recorded = os.fstat(reservation.fileno()), self.resources["reservation"]
        require((info.st_dev, info.st_ino) == (recorded["dev"], recorded["ino"]),
                "private display reservation changed")

    def _surface_resources(self, binding):
        work = self.run / "host"
        require(_resource_path(work) == self.resources["host"]["work"], "host work directory changed")
        auth = Path(binding["xauthority"])
        address = binding["bus"]["address"].split(",guid=", 1)[0].removeprefix("unix:path=")
        bus = Path(os.fsdecode(unquote_to_bytes(address)))
        home = Path(binding["bus"].get("home", bus.parent))
        require(auth.name == "Xauthority" and auth.parent.parent == work
                and home.parent == work and auth.parent != home and bus.name == "bus"
                and (bus.parent == home or (bus.parent.parent == Path("/tmp")
                     and re.fullmatch(r"sp-[0-9a-f]{8}", bus.parent.name))),
                "native resources outside the instance")
        directories = [(auth.parent, "display_home"), (home, "home")]
        if bus.parent != home:
            directories.append((bus.parent, "bus_directory"))
        for path, key in directories:
            with _directory_fd(path) as fd:
                self.resources[key] = _resource_path(path, os.fstat(fd))
        lock, socket_path = _display_paths(self.display[1:])
        for path, key, kind in ((auth, "xauthority", stat.S_ISREG), (bus, "bus_socket", stat.S_ISSOCK),
                                (socket_path, "display_socket", stat.S_ISSOCK), (lock, "display_lock", stat.S_ISREG)):
            if key == "display_lock" and not os.path.lexists(path):
                continue
            info = path.lstat()
            require(info.st_uid == os.getuid() and kind(info.st_mode), f"invalid owned {key}")
            self.resources[key] = _resource_path(path, info)

    def _record(self, filename, **fields):
        return _publish_output(self.run / filename, {**self.receipt, **fields}, self.run_fd,
                               self.receipt, "receipt_output_error")

    def rejoin_proposal(self, body):
        from standpoint._native import Client

        host = self.resources["host"]
        socket = host["socket"]
        require((body["run"], body["host"], body["session"]) ==
                (self.run_id, host["incarnation"], self.session.id), "foreign native recovery")
        self._check_paths()
        client = Client(socket["path"], peer=(socket["dev"], socket["ino"], host["pid"], host["start_time"]))
        require(client.verify_peer() == body["host"], "foreign native recovery peer")
        return _native_reply(client.proposal(json_bytes(body).decode(), True), "native recovery unproved")

    def open(self):
        browser = self.launch["kind"] == "browser"
        if browser:
            self.open_stage = "allocation"
            self._claim()
            self.open_stage = "browser_identity"
        argv = self.argv()
        runtime = admit_native_runtime(ROOT, _host_binary(), selected_release=self.selected_release)
        if browser:
            self.open_stage = "display_reservation"
        else:
            self._claim()
        self.display, reservation = self.paths.enter_context(_reserve_display())
        self.display_endpoint = f"display:{self.display[1:]}"
        info = os.fstat(reservation.fileno())
        self.resources["reservation"] = {"display": self.display, "dev": info.st_dev, "ino": info.st_ino}
        self._record("reservation.json", status="starting")
        self._check_paths()
        if browser:
            self.open_stage = "resident_start"
        self.resources["host"] = host = {}
        client, _, self.incarnation = self.host.enter_context(
            _owned_host(self.run, runtime=runtime, display_reservation=(self.display, reservation),
                        evidence=host, sock=self.socket))
        self._record("resident.json", status="starting")
        self._check_paths()
        self._check_reservation(reservation)
        program = {"run": self.run_id, "placement": {"kind": "new", "display": self.display,
                                                      "screen": "1280x900x24"},
                   "launch": {"kind": "argv", "argv": argv}}
        if browser:
            self.open_stage = "browser_launch"
        self.session = _attempt_open(self.receipt, client.open_program, program, program=program)
        if browser:
            self.open_stage = "browser_binding"
        binding = _visual_session(self.session, self.incarnation, self.display, False, program=program)
        self.receipt["session"] = binding
        self._check_reservation(reservation)
        self._surface_resources(binding)
        self._check_paths()
        self.binding = binding
        self._record("allocation.json", status="open")
        if browser:
            self.execute_raster = partial(_execute_edit, client, self.run_id)
        return self.session

    def _check_removed(self):
        host = self.resources.get("host", {})
        if "work" in host:
            require(_resource_path(self.run / "host") == host["work"], "host work directory changed")
            require(not os.path.lexists(host["socket_path"]), "resident socket removal unproved")
        if self.custody:
            require(not os.path.lexists(self.socket), "resident socket removal unproved")
        if "pid" in host:
            require(host.get("returncode") == OK, "resident exit unproved")
        for key in ("home", "display_home", "bus_socket", "bus_directory", "display_socket", "display_lock",
                    "host_socket_directory", "viewer_bus_directory"):
            if key in self.resources:
                require(not os.path.lexists(self.resources[key]["path"]), f"instance {key} removal unproved")

    def close(self):
        if self.removed:
            return True
        if not self.custody:
            self.dispose()
            return True
        if self.disposed:
            return False
        self.cleanup_attempts += 1
        try:
            self._check_paths()
            if self.binding is None:
                attempted = self.receipt.get("open_attempt", {})
                require(not self.receipt.get("open_started") or attempted.get("outcome") == "refused",
                        "instance startup or rollback unproved")
            else:
                stop = self.receipt.get("stop", {})
                if stop.get("removed_verified") is not True or stop["native"].get("outcome") != "closed":
                    _close_visual(self.binding, self.session, self.display, self.receipt)
                require(self.receipt["stop"]["native"].get("outcome") == "closed", "owned display removal unproved")
            self._close_host()
            host = self.resources.get("host", {})
            self.receipt["host_exit"] = ([{"pid": host["pid"], "returncode": host.get("returncode")}]
                                         if "pid" in host else [])
            self._check_removed()
            self._check_paths()
            self.receipt.pop("cleanup_error", None)
            if not self.close_recorded:
                self.close_recorded = self._record("control-receipt.json", owned_objects_absent=True,
                                                   status="closed") is not None
            _release_custody(self.pending, self.run_fd)
        except OPERATION_ERRORS as error:
            self.receipt["cleanup_error"] = str(error)
            self._record(f"cleanup-{self.cleanup_attempts}.json", status="cleanup_failed")
            return False
        self.receipt.pop("cleanup_error", None)
        self.custody = False
        self.removed = True
        self.dispose()
        _prune_closed_runs(self.runs, self.runs_identity)
        return True

    def dispose(self):
        if self.disposed:
            return
        self.disposed = True
        try:
            try:
                self._close_host()
            except OPERATION_ERRORS as error:
                self.receipt.setdefault("cleanup_error", str(error))
            if (self.custody or self.removed) and not self.close_recorded:
                self._record("control-receipt.json", owned_objects_absent=self.removed,
                             status="closed" if self.removed else "cleanup_failed")
        finally:
            self.paths.close()


class _PreparedVmOpenError(LaunchUnavailable):
    def __init__(self, code, stage, reason):
        super().__init__(code)
        self.error_detail = {"stage": stage, "reason": reason,
                             "executable": None if stage == "vm_registration" else "remote-viewer",
                             "argv_class": "prepared_vm", "exit_status": None}


def _guest_region_sha(frame, width, region):
    x, y, w, h = region
    with memoryview(frame) as rgb:
        return digest(b"".join(rgb[(row * width + x) * 3:(row * width + x + w) * 3]
                               for row in range(y, y + h)))


class _PreparedVmAllocation(_DynamicAllocation):
    """Own a registration and its serial channel or private viewer endpoint."""

    def __init__(self, runs, launch, *, selected_release=None):
        super().__init__(runs, launch, selected_release=selected_release)
        self.registry = None
        self.handle = self.client = self.selector = self.seat = self.bus = None
        self.bus_path = None
        self.serial = None
        self.id = self.vm_binding = None
        self.vm_cleanup = {}
        self.rollback_unproved = False

    def _endpoint(self, op, **args):
        return _native_reply(self.client.endpoint(self.incarnation, dict(op=op, **args)), "invalid VM endpoint reply")

    def open(self):
        raw = self.launch["revision"]
        revision = int(raw) if isinstance(raw, str) and re.fullmatch(r"[1-9][0-9]{0,255}", raw) else raw
        try:
            self.registry = PreparedVmRegistry()
            handle = self.handle = self.registry.reserve(self.launch["preparation_id"], revision)
        except PreparedVmError as error:
            self.rollback_unproved = error.code == "CLEANUP_UNPROVED"
            raise _PreparedVmOpenError(error.code, "vm_registration", error.code) from error
        if handle.serial is not None:
            self.serial = handle.serial
            self._claim()
            self.id = self.incarnation = self.serial.generation
            # The existing context field identifies the endpoint for lease
            # matching. This selector has no X11 display behind it.
            self.display_endpoint = f"display:serial-{self.id}"
            self.vm_binding = {
                "preparation_id": handle.preparation_id, "preparation_revision": handle.revision,
                "registration_digest": handle.record_digest, "session": self.id,
                "guest": {"pid": handle.launcher.pid, "birth": handle.launcher.birth},
                "console": {"kind": "serial", "generation": self.id},
            }
            self.receipt["vm_binding"] = self.vm_binding
            self._record("allocation.json", status="open")
            return self
        try:
            runtime = admit_native_runtime(ROOT, _host_binary(), selected_release=self.selected_release)
            self._claim()
            display, reservation = self.paths.enter_context(_reserve_display())
            self.display_endpoint = f"display:{display[1:]}"
            binaries = {name: _binary(Path(found)) for name in ("Xvfb", "dbus-daemon")
                        if (found := shutil.which(name, path=os.defpath))}
            require(len(binaries) == 2, "private viewer dependencies unavailable")
            # The endpoint qualification witnesses the viewer as an X11 root child.
            self.seat = _Display(binaries, self.run, None, self.host, check=self._check_paths, name=display,
                                  managed=False)
            home = self.run / "viewer"
            home.mkdir(mode=0o700)
            bus_path = self.bus_path = self._claim_socket(home / "bus", "viewer_bus_directory")
            env = dict(HOME=str(home), XDG_RUNTIME_DIR=str(home), XDG_CONFIG_HOME=str(home / "config"),
                       XDG_CACHE_HOME=str(home / "cache"), XDG_DATA_HOME=str(home / "data"),
                       DISPLAY=display, XAUTHORITY=str(self.seat.auth))
            self.bus = subprocess.Popen([binaries["dbus-daemon"], "--session", "--nofork",
                                         f"--address=unix:path={bus_path}"],
                                        env=ENV | env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, start_new_session=True)
            self.host.callback(_stop_process, self.bus)
            self.bus_birth = _process_start(self.bus.pid, include_zombie=True)
            deadline = time.monotonic() + 5
            while not bus_path.is_socket():
                require(self.bus.poll() is None and time.monotonic() < deadline, "private viewer bus unavailable")
                time.sleep(.02)
            self.resources["host"] = host = {}
            self.client, _, self.incarnation = self.host.enter_context(_owned_host(
                self.run, runtime=runtime, display_reservation=(display, reservation), evidence=host,
                vm_viewer=(handle, self.seat, bus_path, env), sock=self.socket,
            ))
            guest = {"preparation_id": handle.preparation_id, "digest": handle.record_digest,
                     "console": str(handle.console_path), "protocol": handle.console_kind,
                     "pid": handle.launcher.pid, "birth": handle.launcher.birth, "inode": handle.socket_inode}
            record = self._endpoint("add_prepared", key=os.urandom(24).hex(), guest=guest)["record"]
            require(record["guest"] == guest and not record["retired"], "foreign VM endpoint record")
            self.selector = {key: record[key] for key in ("handle", "revision")}
            try:
                self._open_endpoint(record, display)
            except ValueError as error:
                # The guest can resize between the native readiness witness and
                # attachment. Discard that viewer before retrying the same guest.
                if getattr(error, "code", None) not in {"viewer_geometry_changed", "viewer_generation_changed",
                                                        "viewer_widget_bounds", "stale_geometry"}:
                    raise
                require(self._detach_endpoint(), "VM viewer rollback unproved")
                self._open_endpoint(record, display)
            self.receipt["vm_binding"] = self.vm_binding
            self._check_paths()
            self._record("allocation.json", status="open")
            return self
        except (ImportError, KeyError, TypeError, RuntimeError, *OPERATION_ERRORS) as error:
            reason = getattr(error, "code", "viewer_startup_unproved")
            code = "VM_IDENTITY_UNPROVED" if reason == "vm_identity_unproved" else "VIEWER_NOT_READY"
            raise _PreparedVmOpenError(code, "vm_viewer", reason) from error

    def _open_endpoint(self, record, display):
        opened = self._endpoint("open", selector=self.selector)
        require(opened["host"] == self.incarnation and opened["record"] == record
                and opened["receiver"] == "remote_viewer" and opened["display"] == display
                and _window_identity(opened["binding"]), "foreign VM endpoint binding")
        self.id, self.run_id_native = opened["session"], opened["run"]
        window, handle = opened["binding"], self.handle
        self.vm_binding = {
            "preparation_id": handle.preparation_id, "preparation_revision": handle.revision,
            "registration_digest": handle.record_digest, "endpoint": self.selector,
            "host": self.incarnation, "session": self.id, "run": self.run_id_native,
            "viewer": {"sha256": handle.viewer.sha256, **{key: window[key] for key in ("pid", "start_time", "xid")}},
            "guest": {"pid": handle.launcher.pid, "birth": handle.launcher.birth},
        }
        # Release the private readiness credit before exposing an input lease.
        frame = self.capture()
        try:
            metadata = json.loads(frame.metadata)
            require(metadata["session"] == self.id and metadata["host"] == self.incarnation
                    and metadata["guest"]["target"] and
                    all(metadata[key] == window[key] for key in ("pid", "start_time", "xid")),
                    "foreign VM readiness frame")
        finally:
            del frame

    def _detach_endpoint(self):
        result = self._endpoint("detach", selector=self.selector)
        return (result.get("detached") is True
                and self._endpoint("status", selector=self.selector)["live"] is None)

    def status(self):
        if self.serial is not None:
            require(self.serial.owns_channel(), "VM serial identity is unproved")
            return json_bytes(dict(session=self.id, host=self.incarnation, control_epoch=1, holder="ai"))
        reply = self._endpoint("status", selector=self.selector)
        record, live = reply["record"], reply["live"]
        require(reply["host"] == self.incarnation and not record["retired"]
                and {key: record[key] for key in self.selector} == self.selector
                and record["guest"]["digest"] == self.handle.record_digest
                and isinstance(live, dict)
                and (live["session"], live["run"], live["host"]) == (self.id, self.run_id_native, self.incarnation)
                and live.get("registration_digest") == self.handle.record_digest
                and live.get("console_live") is True, "VM endpoint identity is unproved")
        return json_bytes(live)

    def capture(self):
        return self.client.endpoint_frame(self.incarnation, self.selector, self.id)

    def _submit(self, body, rejoin):
        return _native_reply(self.client.endpoint_proposal(
            self.incarnation, self.selector, self.id, json_bytes(body).decode(), rejoin), "invalid VM terminal")

    def rejoin_proposal(self, body):
        return self._submit(body, True)

    def execute_decision(self, observed, decision, identity, cancellation):
        if getattr(self, "serial", None) is not None:
            action, original = decision["action"], observed.metadata
            if not serial_action_allowed(action):
                raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
            nonce = uuid4().hex
            body = {key: original[key] for key in ("generation", "sequence", "control_epoch")}
            body.update(proposal_id=identity, nonce=nonce, action_sha256=digest(json_bytes(action)))
            observed.persist_native(body, digest(json_bytes(body)))
            status, proof = self.serial.perform(action, body["generation"], body["sequence"], nonce, cancellation)
            code = {"stale": "STALE_FRAME", "unavailable": "UNSUPPORTED_CAPABILITY",
                    "cancelled": "CANCELLED", "fenced": "INPUT_UNCERTAIN"}.get(status)
            if code is not None:
                raise ProgramActionRefused(code)
            return Settlement(body["control_epoch"], serial_delivery=status, serial_proof=proof)
        if decision["action"]["kind"] != "guest_click":
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
        original = observed.metadata
        action, expected = decision["action"], decision["expectation"]
        region = expected["region"]
        box = tuple(region[key] for key in ("x", "y", "w", "h")) if region else ()
        width, height = original["width"], original["height"]
        if (expected["kind"] != "changed_region" or not box_in_bounds(box, width, height)
                or not box_in_bounds((action["x"], action["y"], 1, 1), width, height)):
            raise ProgramActionRefused("INVALID_GUEST_GESTURE")
        original["guest_prior_sha256"] = _guest_region_sha(observed.frame, width, box)
        frame_id = original["frame_id"]
        body = {"run": self.run_id_native, "proposal_id": identity, "host": self.incarnation, "session": self.id,
                "frame": frame_id, "target": original["guest"]["target"],
                "decision": dict(decision, observation=frame_id)}
        sha = _proposal_digest(json_bytes(body).decode(), "editor")
        observed.persist_native(body, sha)
        if cancellation.is_set():
            raise ProgramActionRefused("CANCELLED")
        try:
            reply = self._submit(body, False)
        except ValueError as error:
            reason = getattr(error, "code", None)
            if reason == "vm_identity_unproved":
                raise ProgramActionRefused("VM_IDENTITY_UNPROVED") from error
            if reason in {"target_not_issued", "invalid_target", "foreign_endpoint_binding", "guest_region_changed"}:
                raise ProgramActionRefused("STALE_FRAME") from error
            raise
        return Settlement(original["control_epoch"], native_reply=reply, native_body=body)

    def close(self):
        if self.removed:
            return True
        if self.selector is not None and not self.vm_cleanup.get("endpoint_detached") and not self.disposed:
            try:
                if self._detach_endpoint():
                    self.vm_cleanup["endpoint_detached"] = True
            except OPERATION_ERRORS:
                pass
        host_error = None
        try:
            self._close_host()
        except OPERATION_ERRORS as error:
            host_error = error
        if self.handle is not None:
            try:
                self.vm_cleanup.update(self.registry.release(self.handle))
                self.handle = None
            except PreparedVmError as error:
                self.receipt["cleanup_error"] = error.code
        try:
            if host_error is not None:
                raise host_error
            require(self.handle is None and not self.rollback_unproved, "guest removal unproved")
            self._check_removed()
            host = self.resources.get("host", {})
            if "pid" in host:
                require(_process_start(host["pid"], include_zombie=True) != host["start_time"],
                        "resident process removal unproved")
                require(not any((self.run / "host").glob("e-*")), "viewer bridge removal unproved")
            if self.vm_binding is not None and "viewer" in self.vm_binding:
                viewer = self.vm_binding["viewer"]
                require(_process_start(viewer["pid"], include_zombie=True) != viewer["start_time"],
                        "viewer process removal unproved")
            if self.bus is not None:
                require(_process_start(self.bus.pid, include_zombie=True) != self.bus_birth,
                        "viewer bus removal unproved")
            if self.bus_path is not None:
                require(not os.path.lexists(self.bus_path), "viewer bus removal unproved")
            if self.seat is not None:
                _display_removed(self.seat.name, self.seat.auth)
                for child, birth in self.seat.processes:
                    require(_process_start(child.pid, include_zombie=True) != birth, "private display process survives")
            self.vm_cleanup["owned_objects_absent"] = True
            self.receipt["vm_cleanup"] = self.vm_cleanup
            self.receipt.pop("cleanup_error", None)
            had_custody = self.custody
            if had_custody:
                self._check_paths()
                self.close_recorded = self._record("control-receipt.json", owned_objects_absent=True,
                                                   status="closed") is not None
                _release_custody(self.pending, self.run_fd)
                self.custody = False
            self.dispose()
            self.removed = True
            if had_custody:
                _prune_closed_runs(self.runs, self.runs_identity)
            return True
        except OPERATION_ERRORS as error:
            self.receipt["cleanup_error"] = str(error)
            return False


class _PreparedVmActor(SerialVmActor):
    def _observe(self, request):
        if self._serial() is not None:
            return super()._observe(request)
        try:
            result = super()._observe(request)
        except OPERATION_ERRORS as error:
            reason = getattr(error, "code", "guest_frame_unproved")
            code = "VM_IDENTITY_UNPROVED" if reason == "vm_identity_unproved" else "VIEWER_NOT_READY"
            refused = _PreparedVmOpenError(code, "vm_observe", reason)
            return Outcome(False, code, error_detail=refused.error_detail)
        if not result.ok:
            return result
        observation = self.observation
        metadata = observation.metadata
        guest = metadata.get("guest") or {}
        target = guest.get("target")
        viewer = self.allocation.vm_binding["viewer"]
        if (not isinstance(target, str) or re.fullmatch(r"[a-f0-9]{48}", target) is None
                or any(metadata[key] != viewer[key] for key in ("pid", "start_time", "xid"))):
            self._retire_observation()
            refused = _PreparedVmOpenError("VM_IDENTITY_UNPROVED", "vm_observe", "guest_identity_mismatch")
            return Outcome(False, refused.code, error_detail=refused.error_detail)
        include = request["args"].get("include")
        if not self.input_fenced and (include is None or "targets" in include):
            targets = [public_target(target, "guest", "Guest viewport", (0, 0, metadata["width"], metadata["height"]),
                                     enabled=True, focused=False, editable=False, source="guest_viewer",
                                     actions=["guest_click"])]
            public = result.result
            public["targets"] = targets
            public["inventory_sha256"] = digest(json_bytes(targets))
            public["capabilities"]["actions"] = ["guest_click"]
            public["limitations"].remove("targets_unavailable")
        return result

    def _settlement(self, proposal, settled):
        if self._serial() is not None:
            return self._settle_serial(proposal, settled)
        original = proposal.metadata
        decision = proposal.supplied.decision
        frame = original["frame_id"]
        expected = {"run": self.allocation.run_id_native, "proposal_id": proposal.identity,
                    "host": original["host"], "session": original["session"], "frame": frame,
                    "target": original["guest"]["target"], "decision": dict(decision, observation=frame)}
        require(settled.native_body == expected, "foreign native VM proposal")
        terminal = validate_proposal_reply(settled.native_reply, expected,
                                           expected_digest=_proposal_digest(json_bytes(expected).decode(), "editor"))
        delivered = terminal["status"] == "settled" and terminal["dispatch_count"] == 1
        delivery = delivery_evidence(terminal, joined=delivered)
        if not delivered:
            return self._verification(proposal, delivery)
        box = [decision["expectation"]["region"][key] for key in ("x", "y", "w", "h")]
        before, effect = terminal["before"], terminal["effect"]
        generation = original["guest"]["layout"]["generation"]
        changed = (before["region"] == effect["region"] == box
                   and before["generation"] == effect["generation"] == generation
                   and before["sha256"] == original["guest_prior_sha256"]
                   and sha256(effect["sha256"]) and effect["sha256"] != before["sha256"])
        result = self._verification(proposal, delivery, region_changed=changed)
        try:
            if not changed or not self._current_authority(original["control_epoch"]):
                return result
            frame_after = self.session.capture()
            after, _, _ = describe_native_frame(frame_after)
            if (self._follows(after, original, original, original["control_epoch"])
                    and after["guest"]["layout"] == original["guest"]["layout"]
                    and _guest_region_sha(frame_after, after["width"], box) == effect["sha256"]
                    and self._current_authority(original["control_epoch"])):
                result.update(status="settled", effect={"status": "verified", "kind": "guest-region-readback",
                              "before_frame": frame, "after_frame": after["frame_id"], "sha256": effect["sha256"]})
                result["evidence_levels"].append("state_changed")
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return result

    def close(self):
        allocation = self.allocation
        closed = super().close()
        if closed.ok and allocation is not None and allocation.vm_cleanup:
            return replace(closed, result=closed.result | {"vm_cleanup": allocation.vm_cleanup})
        return closed


def _vm_control_contract(coordinator):
    # Extend the task-free registry shared by MCP and raw control.
    operations = coordinator.registry._operations
    listing = operations[LAUNCH_LIST]
    fields = listing.args["properties"]
    browser = fields | {"kind": {"const": "browser"}, "include_profiles": {
        "type": "boolean",
        "description": "Include account Chrome profile labels and IDs. An explicit absolute root scopes discovery to that root.",
    }}
    other = fields | {"kind": {"enum": [kind for kind in fields["kind"]["enum"] if kind != "browser"]}}
    listing = replace(listing, args=listing.args | {
        "properties": fields | {"include_profiles": browser["include_profiles"]},
        "oneOf": [listing.args | {"properties": properties} for properties in (browser, other)],
    })
    # Project each raw alternative with the same MCP envelope as the listing.
    listing.legacy_schema["oneOf"] = [
        replace(listing, args=branch).legacy_schema for branch in listing.args["oneOf"]
    ]
    operations[LAUNCH_LIST] = listing
    opening = operations[SESSION_OPEN]
    args = deepcopy(opening.args)
    vm = next(row for row in args["properties"]["launch"]["oneOf"] if row["properties"]["kind"] == {"const": "vm"})
    vm["properties"]["revision"] = {"oneOf": [vm["properties"]["revision"], {"type": "integer", "minimum": 1}]}
    operations[SESSION_OPEN] = replace(opening, args=args)
    proposal = operations[PROPOSE]
    args = deepcopy(proposal.args)
    actions = args["properties"]["decision"]["properties"]["action"]["oneOf"]
    guest = deepcopy(actions[0])
    guest["properties"].update(kind={"const": "guest_click"}, x={"type": "integer", "minimum": 0, "maximum": 65535},
                               y={"type": "integer", "minimum": 0, "maximum": 65535}, element_id={"type": "null"})
    actions.append(guest)
    minimal = deepcopy(proposal.minimal)
    for alternatives in (actions, minimal["properties"]["action"]["oneOf"]):
        key = next(branch for branch in alternatives if branch["properties"]["kind"] == {"const": "key"})
        keysym = key["properties"]["keysym"]
        keysym["pattern"] = keysym["pattern"].replace(
            ")(?!", "|[cC][tT][rR][lL]\\+[cCdD])(?!")
    operations[PROPOSE] = replace(proposal, args=args, minimal=minimal)


def _serve_control(args, profiles, home, runs, *, decision_source=None, selected_release=None):
    from standpoint.control import serve_cli
    from standpoint.mcp import serve as serve_mcp

    serve = serve_mcp if args.command == "mcp" else serve_cli
    if args.task is None:
        from standpoint.coordinator import TransportCoordinator

        cancel = _Cancellation()
        def allocate(launch):
            if launch["kind"] == "vm":
                return _PreparedVmAllocation(runs, launch, selected_release=selected_release)
            return _DynamicAllocation(runs, launch, selected_release=selected_release)

        with cancel.signals():
            coordinator = TransportCoordinator(
                runs, allocate=allocate, vm_actor=_PreparedVmActor, vm_registry=PreparedVmRegistry)
            _vm_control_contract(coordinator)
            status = OK
            try:
                serve(coordinator, sys.stdin.buffer, sys.stdout.buffer, cancelled=cancel.is_set)
            except Exception:
                print("standpoint: control transport failed", file=sys.stderr)
                status = REFUSED
            finally:
                if not coordinator.shutdown():
                    print("standpoint: control teardown failed", file=sys.stderr)
                    status = REFUSED
        if status == OK and cancel.signum is not None:
            return SIGNAL_EXIT[cancel.signum]
        return status

    from standpoint.control import BoundControl

    with (tempfile.TemporaryDirectory(prefix="vp-control-", dir=runs) as state,
          ExitStack() as stack):
        pending, fd = stack.enter_context(_exclusive(home))
        cancel = _Cancellation()
        stack.enter_context(cancel.signals())
        host = _ControlHost(args, profiles, runs, pending, fd, cancel, stack)

        def open_run():
            return host.open(decision_source=decision_source, selected_release=selected_release)

        control = BoundControl(Path(state), request=host.request, open_run=open_run, close_run=host.close,
                               release_run=host.release, view=host.window if args.viewer != "none" else None,
                               private_view=True, perform_step=host.perform_step, settled=host.settled,
                               records=host.records)
        status = OK
        try:
            serve(control, sys.stdin.buffer, sys.stdout.buffer, cancelled=cancel.is_set)
        except Exception:
            print("standpoint: control transport failed", file=sys.stderr)
            status = REFUSED
        finally:
            control.shutdown()
            try:
                if not host.finish(reusable=control.reusable):
                    status = REFUSED
            except Exception:
                print("standpoint: control teardown failed", file=sys.stderr)
                status = REFUSED
        if status == OK and cancel.signum is not None:
            status = SIGNAL_EXIT[cancel.signum]
        return status


def _host_request_error(rc, code, detail):
    print(json.dumps({"rc": rc, "code": code, "detail": detail}), file=sys.stderr)
    return rc


def _wayland_only(display):
    return os.environ.get("WAYLAND_DISPLAY") and not CALLER_DISPLAY.fullmatch(display or "")


def _wayland_refusal():
    return _host_request_error(REFUSED, "wayland_unsupported", "native Wayland capture and input are unsupported")


def _endpoint_request(args):
    try:
        from standpoint._native import Client, HostError
    except ImportError as exc:
        return _host_request_error(1, "runtime", str(exc))

    verb = args.op.removeprefix("endpoint-")
    command = {"op": verb}
    if verb == "add":
        command.update(key=args.key, label=args.label, target=args.target)
    elif verb != "list":
        command["selector"] = {"handle": args.handle, "revision": args.revision}
    try:
        client = Client.connect_endpoint(args.socket)
        host = client.verify_peer()
        if verb == "mcp":
            from standpoint.mcp import EndpointControl, serve

            control = EndpointControl(client, host, command["selector"])
            try:
                serve(control, sys.stdin.buffer, sys.stdout.buffer)
            except OSError as exc:
                # A closed stdio channel ends serving; stderr still carries the structured refusal.
                return _host_request_error(1, "runtime", str(exc))
            finally:
                # End native frame credit on both EOF and a broken stdio pipe.
                control.frame = None
        else:
            print(client.endpoint(host, command))
        return 0
    except HostError as exc:
        return _host_request_error(exc.rc, exc.code, exc.detail)
    except (TypeError, ValueError, OverflowError) as exc:
        return _host_request_error(2, "invalid_endpoint_request", str(exc))


def _profile_request(args):
    try:
        from standpoint._native import Client, HostError
    except ImportError as exc:
        return _host_request_error(1, "runtime", str(exc))
    try:
        client = Client(args.socket)
        if args.op == "profiles":
            print(client.profiles(args.app, args.user_data_dir))
        else:
            request = {k: v for k, v in vars(args).items() if k not in {"command", "op", "socket", "config"}}
            print(client.profile_open(request).metadata)
        return 0
    except HostError as exc:
        return _host_request_error(exc.rc, exc.code, exc.detail)
    except (TypeError, ValueError, OverflowError) as exc:
        return _host_request_error(2, "invalid_arguments", str(exc))


def main(argv=None):
    intake = time.monotonic_ns()
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = _parser(host_errors=arguments[:1] == ["host"])
    args = parser.parse_args(arguments)
    if args.command == "host":
        if args.config is not None:
            return _host_request_error(REFUSED, "invalid_arguments", "--config is unsupported for host commands")
        if args.op.startswith("endpoint-"):
            return _endpoint_request(args)
        if args.op in {"profiles", "profile-open"}:
            return _profile_request(args)
        if args.op == "attach":
            if _wayland_only(args.display if args.xauthority else None):
                return _wayland_refusal()
            missing = [flag for flag in ("display", "xauthority") if getattr(args, flag) is None]
            if missing:
                parser.error("the following arguments are required: " + ", ".join("--" + flag for flag in missing))
        from standpoint.session import host_request
        return host_request(args)
    try:
        if getattr(args, "resident_lane", None) is not None:
            require(all(value is None for key, value in vars(args).items()
                        if key not in {"command", "resident_lane", "viewer"}) and
                    "--viewer" not in [arg.split("=")[0] for arg in arguments],
                    "--resident-lane provisions its own surface and runtime")
            if not sys.flags.isolated:
                os.execv(sys.executable, [sys.executable, "-IB", "-m", "standpoint", *arguments])
            if args.command == "doctor":
                return _resident_doctor(args.resident_lane)
            from standpoint.control import ResidentControl, serve_cli
            from standpoint.mcp import serve as serve_mcp
            serve = serve_mcp if args.command == "mcp" else serve_cli
            with closing(ResidentControl(args.resident_lane)) as control:
                if "VP_MEAS_DIR" in os.environ or "VP_MEAS_PIN" in os.environ or "VP_MEAS_RUN" in os.environ:
                    from standpoint import measurement

                    try:
                        measurement.enroll_transport(os.environ, control, args.command, arguments)
                    except measurement.HOOK_ERRORS:
                        print("measurement refused: invalid transport assignment", file=sys.stderr)
                serve(control, sys.stdin.buffer, sys.stdout.buffer)
            return OK
        display = os.environ.get("DISPLAY", "")
        if args.command == "doctor" and _wayland_only(display):
            return _wayland_refusal()
        if args.command in {"run", "mcp", "control"}:
            args.desktop = None
            if args.viewer == "desktop":
                if _wayland_only(display):
                    return _wayland_refusal()
                local = CALLER_DISPLAY.fullmatch(display)
                number = (local[1].lstrip("0") or "0") if local else ""
                require(0 < len(number) <= 5 and int(number) < 2**16,
                        "--viewer desktop requires a local X11 or XWayland DISPLAY")
                auth = os.environ.get("XAUTHORITY")
                args.desktop = (f":{number}", Path(auth).absolute() if auth else Path.home() / ".Xauthority")
            if getattr(args, "viewer_geometry", None) is not None:
                match = re.fullmatch(r"([0-9]{1,4})x([0-9]{1,4})\+([0-9]{1,5})\+([0-9]{1,5})",
                                     args.viewer_geometry)
                require(args.desktop is not None and match, "--viewer-geometry requires desktop mode and WxH+X+Y")
                args.viewer_geometry = tuple(map(int, match.groups()))
                width, height, x, y = args.viewer_geometry
                require(16 <= width <= 4096 and 2 <= height <= 4096 and max(x, y) <= 32767,
                        "desktop viewer geometry is out of range")
        if args.command in {"mcp", "control"} and args.task is None:
            task_kind = "an MCP task" if args.command == "mcp" else "a control task"
            require(all(value is None for value in (args.profile, args.surface, args.entry, args.storage_key,
                                                    args.open_file)), f"explicit surface options require {task_kind}")
            require(args.brain is None, f"--brain requires {task_kind}")
            home, runs = _control_paths(args)
            return _serve_control(args, None, home, runs)
        profiles = LinuxProfiles(ROOT)
        indices = [row[1] for row in profiles.tasks.values()]
        require(len(indices) == len(set(indices)) and set(indices) == set(profiles.stimuli),
                "ambiguous frozen task IDs")
        require(all(profiles.stimuli[row[1]].get("text") == task for task, row in profiles.tasks.items()),
                "frozen task texts do not match their IDs")
        if args.command == "tasks":
            for task, (name, task_id, _) in profiles.tasks.items():
                print(f"{task_id}\t{profiles.profiles[name].profile_id}\t{task}")
            return OK
        external = args.command == "run" and (args.task_file is not None or args.fixture_dir is not None)
        if external:
            require(args.task_file is not None and args.fixture_dir is not None,
                    "--task-file and --fixture-dir must be supplied together")
            require(args.task is None and all(value is None for value in (args.surface, args.entry, args.storage_key,
                                                                         args.open_file, args.entry_url)),
                    "task-file form conflicts with positional task, --surface or legacy surface options")
            args.borrowed_gtk = args.profile == "GTK"
            if args.borrowed_gtk:
                require(args.viewer == "none" and "STANDPOINT_ACT_SOCKET" in os.environ
                        and "STANDPOINT_ACT_AX" in os.environ, "GTK task requires an explicit borrowed attachment")
            profile = "Program" if args.borrowed_gtk else args.profile
            args.task = profiles.with_task_file(args.task_file, args.fixture_dir, profile)
            args.profile = profiles.profiles[profile].profile_id
        elif args.command == "run" or (args.command in {"mcp", "control"} and args.task is not None):
            require(args.task is not None, "supply a task or --task-file with --fixture-dir")
            if args.surface is not None:
                require(getattr(args, "entry_url", None) is None, "--entry-url conflicts with --surface")
                profiles = profiles.with_surface(args.task, args.profile, args.surface, entry=args.entry,
                                                 storage_key=args.storage_key, open_file=args.open_file)
            else:
                require(args.entry is None and args.storage_key is None and args.open_file is None,
                        "explicit surface options require --surface")
                require(args.task in profiles.tasks, 'unknown frozen task text; use "standpoint tasks" or --surface')
        home, runs = _control_paths(args)
        if args.command in {"mcp", "control"}:
            return _serve_control(args, profiles, home, runs)
        if args.command == "doctor":
            return _doctor(args, ROOT, runs)
        cancel = _Cancellation()
        display_env = (dict.fromkeys(("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY"))
                       if args.desktop is not None else {})
        def execute():
            with (_exclusive(home, desktop=args.desktop is not None) as (pending, custody_fd),
                  _planner_environment(display_env), ExitStack() as paths):
                return _execute(args, ROOT, profiles, runs, pending, custody_fd, paths, intake, cancel, arguments)

        ordinary = args.viewer == "none" and "STANDPOINT_ACT_SOCKET" not in os.environ
        if args.action_timeout is not None:
            require(ordinary and math.isfinite(args.action_timeout) and 0 < args.action_timeout <= threading.TIMEOUT_MAX,
                    "action timeout requires a finite positive deadline on an ordinary headless run")
        if ordinary and (argv is None or args.action_timeout is not None):
            return _supervised_run(cancel, execute)
        with cancel.signals():
            return execute()
    except (WireError, ValueError, KeyError) as exc:
        print(f"standpoint: {exc}", file=sys.stderr)
        return REFUSED
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"standpoint: {exc}", file=sys.stderr)
        return REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
