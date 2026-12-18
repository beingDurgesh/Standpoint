"""Plan on an admitted publication and settle UI actions through its private core."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
from typing import TYPE_CHECKING
from uuid import uuid4

from contracts import wire
from standpoint.decision_source import ExternalDecisionSource
from standpoint.effects import TextSample
from standpoint.goal_readback import browser_readback
from standpoint.observation import public_target
from standpoint.runtime_identity import NativeRuntimeError, check_native_runtime
from standpoint.session import (
    Capture, FIXTURE_MEMBER_LIMIT, FIXTURE_TOTAL_LIMIT, ProgramWindow, digest, json_bytes, program_seed_name,
)
from tools import check_pins

if TYPE_CHECKING:
    from standpoint.task_profiles import ProgramSnapshot


def __getattr__(name):
    if name == "ProgramSnapshot":
        from standpoint.task_profiles import ProgramSnapshot
        return ProgramSnapshot
    raise AttributeError(name)


_EDIT_ROLES = frozenset({"textbox", "searchbox", "combobox", "spinbutton"})
_CALCULATOR_KEYS = frozenset((*"0123456789", "plus", "minus", "asterisk", "slash", "equal", "period"))
_HISTORY_KEYS = frozenset({"ctrl+y", "ctrl+z"})
_NATIVE_KEYSYMS = {name.lower(): name for name in (
    "Ctrl", "Shift", "Home", "End", "Left", "Right", "Up", "Down",
    "BackSpace", "Delete", "Return", "Tab", "Escape", "a", "o", "s", "y", "z", *_CALCULATOR_KEYS,
)} | {"enter": "Return"}
# A launched Program can still restack its main window while it starts. Its first
# publication is resampled on these native codes until this bound.
PROGRAM_STARTUP_TIMEOUT_S = 5
_STARTUP_RACES = frozenset({"late_frame", "stale_frame"})


class ComputerUseError(wire.WireError):
    """The action or its evidence cannot be admitted."""


class PlannerRefused(ComputerUseError):
    """The selected planner refused the request."""


class UnsettledAction(ComputerUseError):
    """The native input outcome needs reconciliation before another proposal."""


def _check(condition, reason):
    if not condition:
        raise ComputerUseError(reason)


def _planner_extension(root):
    """Compatibility entry for the lab's paired Python source view."""
    try:
        return check_native_runtime(root)
    except NativeRuntimeError as exc:
        raise ComputerUseError(str(exc)) from exc


def _native_environment():
    _check(os.environ.get("WENDER_BACKEND", "command") == "command"
           and not os.environ.get("WENDER_REPLAY_FILE")
           and not os.environ.get("STANDPOINT_ACT_RECORDING"), "mixed_replay_configuration")


@dataclass(frozen=True)
class Target:
    identity: str
    role: str
    name: str
    box: tuple[int, int, int, int]
    actionable: bool = True
    focused: bool = False
    enabled: bool = True
    purpose: str | None = None
    checked: bool | None = None
    selected: bool | None = None
    expanded: bool | None = None
    container: str | None = None

    def for_wender(self, choice=None):
        states = {"focused": self.focused, "enabled": self.enabled}
        states.update({name: value for name in ("checked", "selected", "expanded")
                       if (value := getattr(self, name)) is not None})
        if self.purpose == "form-choice" and self.role == "combobox":
            states["choice_label"] = choice[1] if choice is not None and choice[0] == self.identity else "unverified"
        return {"id": self.identity, "role": self.role, "name": self.name,
                "bbox": _box(self.box), "actionable": self.actionable, "states": states}


@dataclass(frozen=True)
class BrowserEvidence:
    publication: wire.Binding
    frame: wire.Frame
    fields: tuple[tuple[str, str | None], ...]
    results: tuple[str, str] | None = None
    choice: tuple[str, str] | None = None
    detail: tuple[str, str] | None = None
    choices: tuple[tuple[str, str], ...] = ()
    lanes: tuple[tuple[str, str], ...] = ()
    selected_field: str | None = None
    containers: tuple[tuple[str, str, str], ...] = ()
    forms: tuple[tuple[str, tuple[int, int, int, int]], ...] = ()
    choice_groups: tuple[tuple[str, str, tuple[int, int, int, int]], ...] = ()


@dataclass(frozen=True)
class BrowserStore:
    publication: wire.Binding
    frame: wire.Frame
    value: object


def read_browser_store(owned, session, request, row, capture, **required):
    _bound_capture(session, capture)
    _check(isinstance(owned, OwnedFixture) and isinstance(request, wire.OpenRequest)
           and session.profile.kind == "browser" and request.run_id == session.binding.run_id
           and request.profile == session.profile and owned.session.id == session.binding.surface_id
           and request.fixture_origin and owned.frame() == capture,
           "browser store read requires the current owned publication")
    key = row.get("readback_storage_key")
    _check(isinstance(key, str) and key, "browser storage binding is absent")
    value = browser_readback(owned.session, request, row, capture.frame.seq, **required)
    return BrowserStore(capture.publication, capture.frame, value)


@dataclass(frozen=True)
class SurfaceView:
    publication: wire.Binding
    geometry: tuple[int, int, int, int]
    rung: str
    targets: tuple[Target, ...]
    focus: str | None = None
    content: str | None = None
    field: str | None = None
    caret: tuple[int, int] | None = None
    status: str | None = None
    selection: str | None = None
    persisted_sha256: str | None = None
    persisted_matches_buffer: bool = False
    persisted_ends_with_newline: bool | None = None
    persisted_text: str | None = None
    title: str | None = None
    highlight: tuple[tuple[int, bool, bool, str, str, str], ...] = ()
    path_selected: bool = False
    program_files: tuple[tuple[str, str], ...] = ()
    program_snapshot: ProgramSnapshot | None = None
    caret_text: tuple[str, str] | None = None
    body_sha256: str | None = None
    browser_evidence: BrowserEvidence | None = None
    program_window: ProgramWindow | None = None
    modified: bool = False
    file_rows: tuple[str, ...] = ()
    text_sample: TextSample | None = None


@dataclass(frozen=True)
class PlanningObservation:
    identity: str
    capture: Capture
    view: SurfaceView
    description: dict
    credit: FrameCredit | None = field(default=None, compare=False, repr=False)
    prepared: object = field(default=None, compare=False, repr=False)


@dataclass
class FrameCredit:
    """Keep the native exporter alive until its prepared observation is consumed."""

    frame: object | None

    def release(self):
        self.frame = None


def observation_targets(view, *, published_clicks=None):
    source = "cdp" if view.rung == "CDP" else "editor" if view.program_window else "visual"
    targets = []
    for target in view.targets:
        editable = target.role in _EDIT_ROLES
        actions = []
        if target.actionable and target.enabled:
            if published_clicks is None or target.identity in published_clicks:
                actions.append("click")
            if target.focused and target.identity == view.focus:
                actions.append("key")
                if editable:
                    actions.append("type")
        targets.append(public_target(target.identity, target.role, target.name, target.box,
                                     enabled=target.enabled, focused=target.focused, editable=editable,
                                     source=source, actions=actions))
    return targets, "visual" if source == "editor" else source


@dataclass(frozen=True)
class ActionEvidence:
    observation: PlanningObservation
    proposal: wire.Proposal
    dispatch: wire.Dispatch
    verification: wire.Verification
    native_receipt: dict
    effect: str
    planner_backend: str
    goal_status: str = "not_evaluated"


@dataclass(frozen=True)
class AlreadySatisfied:
    observation: PlanningObservation


@dataclass(frozen=True)
class StepTiming:
    rung: str | None
    observation_ns: int | None
    plan_ns: int | None
    dispatch_ns: int | None
    verify_ns: int | None
    verification_reads: int


def native_status(session):
    """Read live native control. A concurrent request on the binding briefly reports session_busy."""
    for _ in range(100):
        try:
            return json.loads(session.status())
        except ValueError as exc:
            if getattr(exc, "code", None) != "session_busy":
                raise
        time.sleep(0.01)
    raise ComputerUseError("native control status stayed busy")


def _native_current(session, capture):
    """Join a publication to live native control without taking a new frame grant."""
    try:
        status = native_status(session)
    except (OSError, ValueError) as exc:
        raise ComputerUseError("native control status unavailable") from exc
    _check(isinstance(status, dict) and status.get("session") == session.id
           and status.get("host") == capture.publication.capsule_generation
           and status.get("holder") == "ai"
           and wire.positive(status.get("control_epoch"))
           and status.get("control_epoch") == capture.publication.control_epoch,
           "GENERATION_WIRE_BOUND: native control moved after the publication")
    return status


@dataclass(frozen=True)
class OwnedProgram:
    """The host's main window identity and its separately pinned exchange."""
    session: object
    metadata: dict
    exchange_fd: int

    def current(self, capture):
        target = capture.program
        _check(target is not None, "no active Program drawable")
        xid, pid, start = target.drawable
        meta = {"xid": xid, "pid": pid, "start_time": start, "frame_id": capture.frame.frame_id,
                "width": capture.width, "height": capture.height}
        _check(_program_window(self.session, self.metadata["binding"], meta) == target,
               "Program window changed after the publication")
        return _native_current(self.session, capture)


def _drawable(meta):
    return tuple(meta[k] for k in ("xid", "pid", "start_time"))


def _program_window(session, main, meta):
    """Resolve a current native publication to its main or owned transient."""
    try:
        window = json.loads(session.program_window(meta["frame_id"]))
    except (OSError, ValueError) as exc:
        raise ComputerUseError("Program publication is no longer current") from exc
    _check(isinstance(window, dict) and window.keys() == {
        "frame_id", "active", "main", "title", "root_origin", "size", "dialog", "parent",
    }, "invalid Program window proof")
    drawable = _drawable(meta)
    active, main_xid, origin, size, parent = (window[k] for k in ("active", "main", "root_origin", "size", "parent"))
    _check(all(wire.positive(v) for v in (*drawable, active, main_xid, meta["width"], meta["height"]))
           and drawable[0] < 1 << 32 and 1 < drawable[1] < 1 << 32 and drawable[2] < 1 << 64
           and active == drawable[0] and main_xid == main["xid"] and window["frame_id"] == meta["frame_id"]
           and (window["title"] is None or isinstance(window["title"], str))
           and isinstance(origin, list) and len(origin) == 2
           and all(type(v) is int and -32768 <= v <= 32767 for v in origin)
           and isinstance(size, list) and all(wire.positive(v) for v in size)
           and size == [meta["width"], meta["height"]]
           and window["dialog"] is (active != main_xid)
           and ((wire.positive(parent) and parent < 1 << 32 and parent != active) if window["dialog"]
                else (parent is None and drawable == _drawable(main))), "foreign Program drawable")
    return ProgramWindow(drawable, main_xid, window["title"], tuple(origin), tuple(size), parent)


def _same_drawable(first, second):
    return first is second or (first is not None and second is not None
                               and replace(first, title=second.title) == second)


def _program_endpoint(window):
    return {"xid": window.drawable[0], "rect": [*window.root_origin, *window.size], "parent": window.parent}


def _visual_strokes(action):
    kind = action["kind"]
    if kind == "type":
        text = action["text"]
        if isinstance(text, str) and text.isascii() and 0 < len(text) <= 1024:
            return len(text)
        return None
    return {"key": 1, "click": 0}.get(kind)


def _program_terminal(capture, terminal, proposal, opened):
    """Bind a native dispatch and its focus witness to the issued Program drawable."""
    before, ack, effect = (terminal[key] for key in ("before", "ack", "effect"))
    _check(isinstance(before, dict) and isinstance(ack, dict) and isinstance(effect, dict)
           and isinstance(effect.get("after"), dict), "invalid Program terminal frames")
    joined = effect["after"]
    program, publication, issued = capture.program, capture.publication, capture.frame
    epoch = publication.control_epoch
    decision = proposal["decision"]
    action = decision["action"]
    kind, focus = action["kind"], proposal.get("focus_program")
    _check((proposal["run"], proposal["host"], proposal["session"], proposal["frame"], proposal["target"]) ==
           (publication.run_id, publication.capsule_generation, publication.surface_id, issued.frame_id, issued.frame_id)
           and decision["schema"] == "cu.action/v1" and kind in ("key", "click", "type")
           and ("focus_program" not in proposal or focus in ("dialog", "main") and kind != "type"
                and (kind == "click" or action.get("keysym") in (
                    ("return",) if focus == "main" else ("ctrl+o", "ctrl+shift+s")))
                and decision["expectation"] == {"kind": "state_change", "region": None}),
           "foreign Program proposal")
    strokes = _visual_strokes(action)
    _check(strokes is not None, "invalid Program text")
    integers = {"width": 16, "height": 16, "xid": 32, "pid": 32, "start_time": 64,
                "geometry_epoch": 64, "control_epoch": 64, "sequence": 64}
    # A verified dialog opening can include layout of the owned dialog before it maps.
    _check(terminal["status"] == "settled" and type(terminal["dispatch_count"]) is int
           and terminal["dispatch_count"] == 1
           and all(wire.positive(frame.get(key)) and frame[key] < 1 << bits
                   for frame in (before, joined) for key, bits in integers.items())
           and all(frame["pid"] > 1 and frame["width"] * frame["height"] * 3 <= 32 * 1024 * 1024
                   and wire.sha256(frame.get("sha256")) for frame in (before, joined))
           and program.main == opened["xid"] and program.parent == (program.main if program.dialog else None)
           and all(_drawable(frame) == _drawable(opened) for frame in (before, joined) if frame["xid"] == program.main)
           and _drawable(before) == program.drawable and (before["width"], before["height"]) == program.size
           and (before["frame_id"], before["sequence"], before["sha256"], before["control_epoch"],
                before["geometry_epoch"]) ==
               (issued.frame_id, issued.seq, issued.sha256_rgb24, epoch, capture.geometry_epoch)
           and all((frame["host"], frame["session"]) == (publication.capsule_generation, publication.surface_id)
                   for frame in (before, joined))
           and joined["sequence"] > issued.seq
           and (joined["geometry_epoch"] == capture.geometry_epoch
                or focus == "dialog" and joined["geometry_epoch"] > capture.geometry_epoch)
           and isinstance(joined["frame_id"], str) and joined["frame_id"] not in ("", issued.frame_id)
           and ack.keys() == {"frame_id", "control_epoch", "native", "strokes"}
           and ack["frame_id"] == issued.frame_id and ack["native"] == "checked_xtest"
           and wire.positive(ack["control_epoch"]) and ack["control_epoch"] == epoch + 1
           and type(ack["strokes"]) is int and ack["strokes"] == strokes,
           "native Program terminal lost its issued publication")
    endpoint = _program_endpoint(program)
    activation = focus is not None
    if activation or "activation" in effect:
        _check(activation and effect.keys() == {"after", "activation"}, "unexpected Program activation")
        witness = effect["activation"]
        _check(isinstance(witness, dict) and witness.keys() == {
            "operation", "trigger", "root", "main", "from_focus", "to_focus", "before", "after",
            "revision_before", "revision_after", "control_epoch",
        }, "invalid Program activation")
    elif "transition" in effect:
        _check(decision["expectation"] == {"kind": "state_change", "region": None},
               "unexpected Program modal transition")
        witness = effect["transition"]
        _check(isinstance(witness, dict) and witness.keys() == {"before", "after"}, "invalid Program modal witness")
    else:
        _check(_drawable(joined) == program.drawable and (joined["width"], joined["height"]) == program.size
               and ack["control_epoch"] == joined["control_epoch"] == epoch + 1,
               "native Program terminal changed without a modal witness")
        return joined, endpoint

    first, last = witness["before"], witness["after"]
    for target in (first, last):
        _check(isinstance(target, dict) and target.keys() == endpoint.keys()
               and wire.positive(target["xid"]) and target["xid"] < 1 << 32
               and isinstance(target["rect"], list) and len(target["rect"]) == 4
               and all(type(v) is int and -32768 <= v <= 32767 for v in target["rect"][:2])
               and all(wire.positive(v) and v < 1 << 16 for v in target["rect"][2:])
               and (target["parent"] is None or wire.positive(target["parent"]) and target["parent"] < 1 << 32),
               "invalid Program modal endpoint")
    xid, main = joined["xid"], program.main
    destination_parent = None if program.dialog else main
    _check(last["xid"] == xid and last["rect"][2:] == [joined["width"], joined["height"]]
           and (xid == main) is program.dialog, "foreign Program modal destination")
    if activation:
        root = opened["parent"]
        revision = witness["revision_before"]
        _check(all(wire.positive(witness[key]) for key in ("root", "main", "from_focus", "to_focus",
                                                          "control_epoch", "revision_after"))
               and wire.positive(root) and root < 1 << 32 and root not in (main, first["xid"], xid)
               and focus == ("main" if program.dialog else "dialog")
               and witness["operation"] == "FocusProgram" and witness["trigger"] == ("unmap" if program.dialog else "map")
               and (witness["root"], witness["main"], witness["from_focus"], witness["to_focus"]) ==
                   (root, main, root if program.dialog else main, xid)
               and first == (endpoint | {"parent": root}) and last["parent"] == root
               and type(revision) is int and 0 <= revision < (1 << 64) - 1
               and witness["revision_after"] == revision + 1
               and witness["control_epoch"] == joined["control_epoch"] > ack["control_epoch"],
               "unjoined Program activation")
    else:
        _check(first == endpoint and last["parent"] == destination_parent
               and ack["control_epoch"] <= joined["control_epoch"], "unjoined Program modal transition")
    return joined, last | {"parent": destination_parent}


def describe_native_frame(frame):
    try:
        meta, rgb, projection = json.loads(frame.metadata), bytes(frame), frame.describe()
    finally:
        # A retained traceback must not hold the native exporter.
        del frame
    _check(isinstance(meta, dict) and isinstance(projection, dict)
           and all(isinstance(meta.get(key), str) and meta[key] for key in ("host", "session", "frame_id"))
           and all(wire.positive(meta.get(key)) for key in ("width", "height", "sequence", "geometry_epoch",
                                                          "control_epoch", "xid", "pid", "start_time"))
           and type(meta.get("capture_ns")) is int and meta["capture_ns"] >= 0
           and len(rgb) == meta["width"] * meta["height"] * 3
           and wire.sha256(meta.get("sha256")) and projection.get("frame_sha256") == meta["sha256"] == digest(rgb),
           "invalid native frame publication")
    return meta, rgb, projection


def cancel_frame(session, identity):
    """Revoke this grant if native execution, takeover or replacement left it current."""
    cancel = getattr(session, "cancel", None)
    if callable(cancel):
        try:
            cancel(identity)
        except (OSError, ValueError):
            # A failed cancellation cannot restore the retired control observation.
            pass


def cancel_native_frame(session, frame, meta=None):
    """Revoke a captured grant even if its description failed."""
    try:
        if meta is None:
            meta = json.loads(frame.metadata)
    except (OSError, ValueError, TypeError):
        return
    finally:
        del frame
    identity = meta.get("frame_id") if isinstance(meta, dict) else None
    if isinstance(identity, str) and identity:
        cancel_frame(session, identity)


def _native_frame(session):
    frame = session.capture()
    try:
        return describe_native_frame(frame)
    except BaseException:
        cancel_native_frame(session, frame)
        raise
    finally:
        del frame


@dataclass(frozen=True)
class OwnedFixture:
    """The host session showing the admitted fixture document, read at the run's own publications."""
    session: object
    use: object

    def frame(self, *, fresh=False):
        return self.use.capture() if fresh else self.use.latest


def _box(box):
    return dict(zip(("x", "y", "w", "h"), box, strict=True))


def _contains(box, x, y):
    left, top, width, height = box
    return left <= x < left + width and top <= y < top + height


def _target(view, identity):
    matches = [target for target in view.targets if target.identity == identity]
    _check(len(matches) == 1 and matches[0].actionable and matches[0].enabled,
           "moved, disabled, or ambiguous target")
    return matches[0]


def _bound_capture(session, capture):
    binding, publication = session.binding, capture.publication
    # The host advances the control epoch once per dispatched proposal.
    _check(capture.frame.binding == binding and publication.generation == capture.frame.seq
           and replace(publication, generation=binding.generation, control_epoch=binding.control_epoch) == binding
           and publication.control_epoch >= binding.control_epoch,
           "GENERATION_WIRE_BOUND: observation or source differs")
    _check(len(capture.rgb24) == capture.width * capture.height * 3
           and digest(capture.rgb24) == capture.frame.sha256_rgb24, "unbound frame bytes")


def _bound(session, capture, view):
    _bound_capture(session, capture)
    _check(view.publication == capture.publication, "GENERATION_WIRE_BOUND: perception source differs")
    _check(view.geometry[2:] == (capture.width, capture.height), "unbound frame geometry")
    _check(view.program_window == capture.program, "unbound Program drawable")
    if view.program_snapshot is not None:
        _check(view.program_snapshot.publication == view.publication
               and view.program_snapshot.frame == capture.frame
               and view.program_snapshot.files == tuple((name, data.encode("utf-8"))
                                                        for name, data in view.program_files),
               "unbound program snapshot frame or files")
    if view.browser_evidence is not None:
        _check(view.browser_evidence.publication == view.publication
               and view.browser_evidence.frame == capture.frame, "unbound browser AX evidence")
    if sample := view.text_sample:
        _check(sample.publication == view.publication and sample.frame == capture.frame
               and sample.control == view.focus and sample.focused is True
               and any(t.identity == sample.control and t.focused and t.box == sample.geometry
                       for t in view.targets), "unbound editable text sample")
    for target in view.targets:
        x, y, w, h = target.box
        _check(all(type(v) is int for v in target.box) and x >= 0 and y >= 0 and w > 0 and h > 0
               and x + w <= capture.width and y + h <= capture.height, "target outside capture")


def _action(kind, **fields):
    return {"kind": kind, "x": None, "y": None, "keysym": None, "text": None, "ms": None,
            "element_id": None, "mark_id": None, **fields}


def _wire_action(action):
    kind = action["kind"]
    if kind == "click":
        return wire.Click(action["x"], action["y"], "left")
    if kind == "key":
        return wire.Key(tuple(_NATIVE_KEYSYMS[name] for name in action["keysym"].split("+")))
    return wire.TypeText(action["text"])


def _prepare(action, before, fresh, capability):
    _check(before.geometry == fresh.geometry and before.rung == fresh.rung, "dispatch geometry or rung changed")
    _check(isinstance(action, dict) and action.get("kind") in capability, "action verb outside L5 admission")
    kind = action["kind"]
    if kind == "click":
        x, y = action.get("x"), action.get("y")
        _check(type(x) is int and type(y) is int and _contains((0, 0, *before.geometry[2:]), x, y),
               "click outside frame")
        target = _target(before, action.get("element_id"))
        refreshed = _target(fresh, target.identity)
        _check((target.role, target.name, target.box, target.purpose)
               == (refreshed.role, refreshed.name, refreshed.box, refreshed.purpose)
               and [item.identity for item in fresh.targets if item.actionable
                     and item.enabled and _contains(item.box, x, y)] == [target.identity],
               "moved or ambiguous click target")
        native = _action("click", x=x, y=y, element_id=action["element_id"])
        return _wire_action(native), native, refreshed
    _check(before.focus and before.focus == fresh.focus, "focus target changed or is absent")
    if before.text_sample is not None or fresh.text_sample is not None:
        old, new = before.text_sample, fresh.text_sample
        _check(old is not None and new is not None
               and replace(new, publication=old.publication, frame=old.frame) == old,
               "editable value or selection changed before dispatch")
    target = _target(before, before.focus)
    _check(target == _target(fresh, before.focus), "focused control changed")
    _check(action.get("element_id") in (None, target.identity), "proposal differs from focused control")
    if kind == "key":
        keysym = action.get("keysym")
        _check(isinstance(keysym, str) and len(keysym) <= 32
               and re.fullmatch(r"[a-zA-Z0-9_]+(?:\+[a-zA-Z0-9_]+){0,7}", keysym), "invalid key chord")
        names = keysym.lower().split("+")
        _check(all(name in _NATIVE_KEYSYMS for name in names)
               and (len(names) == 1 or _CALCULATOR_KEYS.isdisjoint(names))
               and ({"y", "z"}.isdisjoint(names) or "+".join(names) in _HISTORY_KEYS),
               "unsupported key in chord")
        native = _action("key", keysym="+".join(names), element_id=action.get("element_id"))
        return _wire_action(native), native, target
    text = action.get("text")
    data = text.encode() if isinstance(text, str) else b""
    _check(target.role in _EDIT_ROLES and 0 < len(data) <= 1024 and all(b == 10 or 32 <= b < 127 for b in data),
           "type needs a focused editable target and ASCII text")
    native = _action("type", text=text, element_id=action.get("element_id"))
    return _wire_action(native), native, target


_PROBED = frozenset({"text-buffer", "file-path", "open-file", "save-file", "form-field", "form-choice",
                     "form-commit", "list-toggle", "list-item", "browser-control", "file-row", "open-seed", "save-copy"})


def _prepare_external(session, frame, task):
    from standpoint._native import _ground_prepare

    return _ground_prepare(session, frame, task)


def _proposal_digest(body, mode):
    from standpoint._native import _proposal_digest as normalize

    return normalize(body, mode)


class ComputerUse:
    """One serialized native proposal per observation; the host admits, dispatches and joins it."""

    def __init__(self, client, session, planner, perception, opened, persist, *, exchange_fd=None):
        # `opened` is the session metadata the caller already decoded and validated.
        self.client, self.session = client, session
        self.planner, self.perception = planner, perception
        self.persist = persist
        self.on_terminal = None
        request = perception.request
        self.window = {key: opened["binding"][key] for key in ("xid", "pid", "start_time")}
        self.binding = wire.Binding(request.run_id, session.id, hex(self.window["xid"]), 1, 1, opened["host"])
        self.surface = wire.Session(self.binding, request.profile)
        if request.profile.kind == "program":
            self.owned = OwnedProgram(session, opened, exchange_fd)
        else:
            self.owned = OwnedFixture(session, self) if request.profile.kind == "browser" else None
        perception.attach(self.owned)
        self.timings = []
        self.evidence = []
        # BoundControl still reads these fields in its observation and completion records.
        self.goal_visible = False
        self.goal_capture = None
        self.latest = None
        self._step_lock = threading.Lock()
        self._decision_scope = ContextVar("decision_source", default=None)

    @contextmanager
    def decision_scope(self, source, cancellation):
        """Carry the decision through a provisioned host's step callback."""
        token = self._decision_scope.set((source, cancellation))
        try:
            yield
        finally:
            self._decision_scope.reset(token)

    def capture(self, *, retain=False):
        """Copy one native publication, optionally retaining its credit for the planner.

        Before a Program's first publication is admitted, a startup restack can land during
        or right after the sample; that late or stale sample is retaken until the startup bound.
        """
        deadline = time.monotonic() + PROGRAM_STARTUP_TIMEOUT_S
        while True:
            try:
                return self._sample(retain=True) if retain else self._sample()
            except ValueError as exc:
                code = getattr(exc.__cause__ or exc, "code", None)
                if (self.latest is not None or not isinstance(self.owned, OwnedProgram)
                        or code not in _STARTUP_RACES or time.monotonic() >= deadline):
                    raise
            time.sleep(.025)

    def _sample(self, *, retain=False):
        frame = self.session.capture() if retain else None
        meta = None
        try:
            meta, rgb, description = describe_native_frame(frame) if retain else _native_frame(self.session)
            received = time.monotonic_ns()
            b = self.binding
            _check(meta["session"] == b.surface_id and meta["host"] == b.capsule_generation
                   and (self.latest is None or meta["sequence"] > self.latest.frame.seq), "foreign native publication")
            program = None
            if isinstance(self.owned, OwnedProgram):
                program = _program_window(self.session, self.window, meta)
            else:
                _check(_drawable(meta) == _drawable(self.window), "foreign native publication")
            # capture_ns is the host's capture duration; received is local arrival, not a source clock.
            capture = Capture(wire.Frame(b, meta["frame_id"], meta["sequence"], meta["sha256"]),
                              replace(b, generation=meta["sequence"], control_epoch=meta["control_epoch"]),
                              meta["width"], meta["height"], rgb, meta["capture_ns"] // 1000, received,
                              meta["geometry_epoch"], time.monotonic_ns(), description, program)
            _bound_capture(self.surface, capture)
            self.latest = capture
            return (capture, FrameCredit(frame)) if retain else capture
        except BaseException:
            if frame is not None:
                cancel_native_frame(self.session, frame, meta)
            raise
        finally:
            del frame

    def current(self, capture):
        """Witness that native control has not moved since this publication."""
        if isinstance(self.owned, OwnedProgram):
            return self.owned.current(capture) is not None
        return _native_current(self.session, capture) is not None

    def _read(self, capture, *, refresh=False):
        view = self.perception.read(self.surface, capture, refresh=refresh)
        _bound(self.surface, capture, view)
        return view

    def _settle(self, proposal_id, capture, observation, plan, action, expectation, *, supplied, cancellation,
                focus=None):
        """Persist, send once and join the host terminal; a lost reply rejoins without resending input."""
        trace = {}
        decision = {"schema": "cu.action/v1", "observation": observation.identity, "action": action,
                    "expectation": expectation, "confidence": plan.get("confidence", 1.0), "need_reasoning": None}
        frame = capture.frame.frame_id
        proposal = {"run": self.binding.run_id, "proposal_id": proposal_id, "host": self.binding.capsule_generation,
                    "session": self.session.id, "frame": frame, "target": frame, "decision": decision}
        if focus is not None:
            proposal["focus_program"] = focus
            decision["expectation"] = {"kind": "state_change", "region": None}
        expected_digest = _proposal_digest(json_bytes(proposal).decode(), "visual")
        trace.update(effective_request_sha256=supplied.request_sha256, decision_sha256=supplied.sha256,
                     native_proposal_sha256=expected_digest, planner_calls=[])

        def persist(body):
            _check(not cancellation.is_set(), "control observation was retired")
            self.persist(body)
            if supplied.persist is not None:
                supplied.persist(body, expected_digest)
            _check(not cancellation.is_set(), "control observation was retired")

        try:
            return settle_proposal(self.client, proposal, trace, persist, expected_digest=expected_digest), trace
        except UnsettledAction as exc:
            # A lost acknowledgement or unknown terminal keeps its proposal and native reply.
            exc.trace = trace
            raise
        finally:
            if self.on_terminal is not None and "reply" in trace:
                self.on_terminal(trace, capture)

    def _settled_capture(self, previous, control_epoch, geometry_epoch, *, fresh=None):
        after = self.capture() if fresh is None else fresh
        _check(after.frame.seq > previous and after.publication.control_epoch == control_epoch
               and after.geometry_epoch == geometry_epoch,
               "settlement probe did not follow the joined publication")
        return after

    def _join_terminal(self, capture, terminal, proposal, *, fresh=None, trace=None):
        if program := capture.program:
            joined, endpoint = _program_terminal(capture, terminal, proposal, self.owned.metadata["binding"])
            if trace is not None:
                trace["delivery_joined"] = True
            after = self._settled_capture(joined["sequence"], joined["control_epoch"], joined["geometry_epoch"],
                                          fresh=fresh)
            _check(capture.frame.binding == after.frame.binding == self.binding
                   and after.publication.generation == after.frame.seq
                   and (after.publication.run_id, after.publication.capsule_generation, after.publication.surface_id) ==
                       (self.binding.run_id, self.binding.capsule_generation, self.session.id)
                   and after.frame.frame_id not in (capture.frame.frame_id, joined["frame_id"])
                   and after.program is not None and after.program.main == program.main
                   and after.program.drawable == _drawable(joined) and _program_endpoint(after.program) == endpoint,
                   "native Program terminal target changed before settlement")
            return after
        joined = terminal["effect"]["after"]
        epoch = capture.publication.control_epoch
        _check(joined["session"] == self.session.id and joined["host"] == self.binding.capsule_generation
               and wire.positive(joined["sequence"]) and joined["sequence"] > capture.frame.seq
               and wire.positive(joined["control_epoch"]) and wire.positive(joined["geometry_epoch"])
               and joined["geometry_epoch"] == capture.geometry_epoch
               and joined["control_epoch"] == epoch + 1 and _drawable(joined) == _drawable(self.window)
               and terminal["ack"]["control_epoch"] == joined["control_epoch"]
               and (joined["width"], joined["height"]) == (capture.width, capture.height),
               "GENERATION_WIRE_BOUND: native terminal does not join the dispatched publication")
        if trace is not None:
            trace["delivery_joined"] = True
        after = self._settled_capture(joined["sequence"], joined["control_epoch"], capture.geometry_epoch, fresh=fresh)
        _check(after.frame.frame_id not in (capture.frame.frame_id, joined["frame_id"]),
               "settlement probe reused a frame identity")
        return after

    def step(self, task, *, source=None, cancellation=None):
        _check(self._step_lock.acquire(blocking=False), "a step already holds the coordinator")
        observe_ns = dispatch_ns = verify_ns = rung = None
        reads = 0
        proposed = False
        credit = prepared = None
        start = time.monotonic_ns()
        try:
            if source is None and (scope := self._decision_scope.get()) is not None:
                source, cancellation = scope
            _check(isinstance(source, ExternalDecisionSource), "an external decision source is required")
            _check(self.perception.request.task == task, "task differs from the admitted request")
            capture, credit = self.capture(retain=True)
            before = self._read(capture)
            description = self.perception.describe(capture, before)
            # The viewer adapter delegates custody to this pinned native session.
            session = getattr(self.session, "_session", self.session) if capture.program else self.session
            prepared = _prepare_external(session, credit.frame, task)
            observation = PlanningObservation(prepared.observation_id, capture, before, description, credit, prepared)
            rung = before.rung
            observe_ns = time.monotonic_ns() - start
            supplied = source.decide(task, observation, cancellation)
            plan = supplied.decision
            _check(isinstance(plan.get("action"), dict), "action is not an object")
            start = time.monotonic_ns()
            reads += 1
            grounded = prepared.decode_live(json_bytes(plan, allow_nan=False))
            action = grounded["action"]
            if capture.program is not None:
                # The retained pixels cannot reveal a change of focus. Sample the live drawable again.
                issued = capture
                cancel_frame(self.session, issued.frame.frame_id)
                credit.release()
                prepared.close()
                prepared = None
                capture, credit = self.capture(retain=True)
                _check((capture.program, capture.geometry_epoch, capture.publication.control_epoch) ==
                       (issued.program, issued.geometry_epoch, issued.publication.control_epoch),
                       "Program drawable, geometry or control moved")
                prepared = _prepare_external(session, credit.frame, task)
                refreshed = prepared.decode_live(json_bytes(plan | {"observation": prepared.observation_id},
                                                            allow_nan=False))
                _check(refreshed["action"] == action, "grounded action changed")
            fresh = self._read(capture, refresh=True)
            _check(before.focus == fresh.focus, "focus target changed")
            if capture.program is not None and before.text_sample is None:
                previous, current = before.program_snapshot, fresh.program_snapshot
                _check(previous is not None and current is not None
                       and (previous.exchange, previous.files, before.content, before.highlight)
                           == (current.exchange, current.files, fresh.content, fresh.highlight),
                       "Program document changed")
            verb, native, target = _prepare(action, before, fresh, ("click", "key", "type"))
            self.perception.admit(self.surface, fresh, verb, target)
            already = getattr(self.perception, "navigation_satisfied", None)
            if already is not None and already(before, verb, target) and already(fresh, verb, target):
                return AlreadySatisfied(observation)
            proposal = wire.Proposal(supplied.proposal_id, wire.Observation(observation.identity, capture.frame), verb)
            focus = None
            open_exchange = False
            if window := fresh.program_window:
                key, click = _key(verb), isinstance(verb, wire.Click)
                open_exchange = window.dialog and fresh.title == "Open Files" and click and target.identity == "exchange"
                if not window.dialog and (key in {"ctrl+shift+s", "ctrl+o"} or click and target.purpose == "open-file"):
                    focus = "dialog"
                elif window.dialog and (
                    (fresh.title == "Save As" and (key == "return" or click and target.purpose == "save-copy"))
                    or (fresh.title == "Open Files" and (key == "return" or click and target.purpose == "open-seed"))
                ):
                    focus = "main"
            expectation = plan["expectation"]
            _check(focus is None or expectation == {"kind": "state_change", "region": None},
                   "modal focus transition requires state_change")
            _check(not cancellation.is_set() and self.current(capture), "native custody changed before dispatch")
            proposed = True
            terminal, trace = self._settle(proposal.proposal_id, capture, observation, plan, native,
                                           expectation, focus=focus, supplied=supplied, cancellation=cancellation)
            credit.release()
            dispatch_ns = time.monotonic_ns() - start
            start = time.monotonic_ns()
            try:
                after = self._join_terminal(capture, terminal, trace["proposal"], trace=trace)
                reads += 1
                resulting_view = self._read(after)
                ready = getattr(self.perception, "effect_ready", None)
                effect = (self.perception.effect(fresh, resulting_view, verb, target)
                          if ready is None or ready(None, resulting_view, verb, target) else None)
                canvas_click = (isinstance(self.owned, OwnedFixture)
                                and fresh.rung == "VE" and isinstance(verb, wire.Click))
                if not effect and (canvas_click or target.purpose in _PROBED):
                    for _ in range(6):
                        prior = resulting_view
                        time.sleep(.15)
                        fresh_after = self._settled_capture(after.frame.seq, after.publication.control_epoch,
                                                            after.geometry_epoch)
                        _check(_same_drawable(after.program, fresh_after.program), "settlement drawable changed")
                        after = fresh_after
                        resulting_view = self._read(after)
                        reads += 1
                        if ready is None or ready(prior, resulting_view, verb, target):
                            if open_exchange:
                                source, shown = fresh.program_snapshot, resulting_view.program_snapshot
                                if (shown.exchange == source.exchange and shown.files == source.files
                                        and resulting_view.file_rows == tuple(name for name, _ in source.files)):
                                    effect = "file-chooser-exchange"
                            else:
                                effect = self.perception.effect(fresh, resulting_view, verb, target)
                            if effect:
                                break
                if not effect:
                    raise UnsettledAction("independent UI effect absent")
                commit = getattr(self.perception, "commit_browser_goal", None)
                if effect == "structured-form-store-check" and commit is None:
                    raise UnsettledAction("form submission requires independent browser readback")
                if commit is not None:
                    after, resulting_view, effect, extra_reads = commit(
                        self.surface, after, fresh, resulting_view, target, effect)
                    reads += extra_reads
                dispatch = wire.Dispatch(uuid4().hex, proposal.proposal_id, capture.frame)
                verification = wire.Verification(uuid4().hex, dispatch.dispatch_id, after.frame, True)
                wire.verify_settlement(self.binding, proposal, dispatch, verification)
            except UnsettledAction as exc:
                exc.trace = trace
                raise
            except Exception as exc:
                # The host dispatched this input; without a verified effect the outcome stays unsettled.
                error = UnsettledAction(str(exc))
                error.trace = trace
                raise error from exc
            evidence = ActionEvidence(observation, proposal, dispatch, verification, trace, effect, "external")
            self.evidence.append(evidence)
            return evidence
        finally:
            if prepared is not None:
                prepared.close()
            if credit is not None and credit.frame is not None:
                cancel_frame(self.session, capture.frame.frame_id)
                credit.release()
            if verify_ns is None and dispatch_ns is not None:
                verify_ns = time.monotonic_ns() - start
            if proposed and dispatch_ns is None:
                dispatch_ns = time.monotonic_ns() - start
            self.timings.append(StepTiming(rung, observe_ns, None, dispatch_ns, verify_ns, reads))
            self._step_lock.release()


def _program_filename(filename):
    return bool(filename and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}", filename)
                and ".." not in filename)


_PROGRAM_READ_LIMIT = 1024 * 1024
_PROGRAM_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

def _program_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _exchange_file_info(directory, name):
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= _PROGRAM_READ_LIMIT):
        raise OSError("unbound program exchange file")
    return _program_identity(info)


def _exchange_file_read(directory, name, identity):
    with os.fdopen(os.open(name, _PROGRAM_FILE_FLAGS, dir_fd=directory), "rb") as stream:
        if _program_identity(os.fstat(stream.fileno())) != identity:
            raise OSError("unbound program exchange file")
        size = identity[4]
        data = stream.read(size + 1)
        stream.seek(0)
        if (len(data) != size or stream.read(size + 1) != data
                or _program_identity(os.fstat(stream.fileno())) != identity
                or _exchange_file_info(directory, name) != identity):
            raise OSError("program readback changed during check")
        return data


def _exchange_sample(directory, seeds):
    inventory = set(os.listdir(directory))
    _check(set(seeds) <= inventory and 0 < len(inventory) <= FIXTURE_MEMBER_LIMIT + 1
           and all(program_seed_name(name) or _program_filename(name) for name in inventory),
           "invalid program exchange inventory")
    names = [*seeds, *sorted(inventory.difference(seeds))]
    identities = {name: _exchange_file_info(directory, name) for name in names}
    _check(sum(info[4] for info in identities.values()) <= FIXTURE_TOTAL_LIMIT + _PROGRAM_READ_LIMIT,
           "program exchange exceeds the read limit")
    files = tuple((name, _exchange_file_read(directory, name, identities[name])) for name in names)
    _check(set(os.listdir(directory)) == inventory
           and all(_exchange_file_info(directory, name) == identities[name] for name in names),
           "program exchange changed during a sample")
    return files


def _exchange_current(owned):
    binding = owned.metadata
    fd = owned.exchange_fd
    pin = os.fstat(fd)
    directory = (pin.st_dev, pin.st_ino)
    _check(directory == (binding["exchange_dev"], binding["exchange_ino"])
           and os.path.samestat(pin, Path(binding["exchange"]).lstat()), "foreign program exchange directory")
    return directory


def read_program_exchange(owned, session, request, capture, *, expected_exchange=None):
    """Bind independent directory samples to this publication and the host's SeedRef destination."""
    from standpoint.task_profiles import ProgramSnapshot

    _check(session.profile == request.profile and session.profile.kind == "program"
           and request.run_id == session.binding.run_id and owned.session.id == session.binding.surface_id
           and owned.metadata["host"] == session.binding.capsule_generation
           and owned.metadata["instance"] == session.binding.surface_id,
           "foreign program exchange request")
    _bound_capture(session, capture)
    owned.current(capture)
    directory = _exchange_current(owned)
    _check(expected_exchange is None or directory == expected_exchange, "foreign program exchange directory")
    fd, names = owned.exchange_fd, owned.metadata["seeds"]
    files = _exchange_sample(fd, names)
    # A save-by-rename can replace an inode between complete samples.
    _exchange_current(owned)
    _check(_exchange_sample(fd, names) == files, "program bytes changed between samples")
    _exchange_current(owned)
    owned.current(capture)
    return ProgramSnapshot(capture.publication, capture.frame, directory, files)


def _same_program_lease(before, after, *, dispatched=0):
    """The same leased window after `dispatched` own proposals; None admits any number.

    The host advances control_epoch once per dispatched proposal, so a same-state
    comparison keeps it and a HUMAN epoch move never passes as no dispatch."""
    old, new = before.publication, after.publication
    moved = new.control_epoch - old.control_epoch
    return (new.generation >= old.generation and (moved >= 0 if dispatched is None else moved == dispatched)
            and replace(new, generation=old.generation, control_epoch=old.control_epoch) == old)


def _key(action):
    return "+".join(action.keys).lower() if isinstance(action, wire.Key) else ""

class EditorRecording:
    """Ordered offline transport. Both modes feed the same native decision decoder."""

    def __init__(self):
        from standpoint.session import _unique_fields
        self.loads = lambda s: json.loads(s, object_pairs_hook=_unique_fields)
        self.mode = os.environ.get("WENDER_BACKEND")
        replay = os.environ.get("WENDER_REPLAY_FILE")
        recording = os.environ.get("STANDPOINT_ACT_RECORDING")
        _check(self.mode in {"replay", "command"} and
               ((bool(replay), bool(recording)) == (self.mode == "replay", self.mode == "command"))
               and not os.environ.get("WENDER_MODEL_COMMAND"),
               "select exactly one offline editor decision source")
        path = Path(replay or recording)
        with path.open("rb") as stream:
            data = stream.read(1024 * 1024 + 1)
        _check(0 < len(data) <= 1024 * 1024, "recording size")
        self.sha = digest(data)
        self.rows = self.loads(data)
        if self.mode == "command":
            _check(isinstance(self.rows, dict) and self.rows.keys() == {"schema", "provenance", "responses"}
                   and self.rows["schema"] == "standpoint.recorded-command/v1"
                   and self.rows["provenance"] == "synthetic", "unsupported recording metadata")
            self.rows = self.rows["responses"]
        _check(isinstance(self.rows, list) and 0 < len(self.rows) <= 32, "invalid decision sequence")
        self.index = 0

    def next(self, request, trace):
        started = time.monotonic_ns()
        _check(self.index < len(self.rows), "replay exhausted")
        row = self.rows[self.index]
        self.index += 1
        trace["request_sha256"] = digest(json_bytes(request))
        if self.mode == "command":
            _check(isinstance(row, dict) and row.keys() == {"request_sha256", "stdout", "stdout_sha256"}
                   and row["request_sha256"] == trace["request_sha256"] and isinstance(row["stdout"], str)
                   and digest(row["stdout"].encode()) == row["stdout_sha256"], "recorded command mismatch")
            raw = row["stdout"].encode()
        else:
            raw = json_bytes(row)
        received = time.monotonic_ns()
        trace.update(response_sha256=digest(raw), provider_read_ns=received-started)
        decision = self.loads(raw)
        _check(isinstance(decision, dict) and isinstance(decision.get("action"), dict), "invalid decision")
        parsed = time.monotonic_ns()
        trace.update(parse_ns=parsed-received, planner_total_ns=parsed-started, planner_self_ns=parsed-received,
                     planner_end_mono_ns=parsed)
        return decision


def validate_proposal_reply(result, proposal, *, expected_digest=None):
    """Join a native terminal to the exact submitted proposal before using its status."""
    from standpoint.protocol import clipboard_action

    terminal = result["terminal"]
    status, dispatches = terminal["status"], terminal["dispatch_count"]
    kind = proposal["decision"]["action"]["kind"]
    _check(result["run"] == proposal["run"] and result["proposal_id"] == proposal["proposal_id"]
           and result["original_host"] == result["reply_host"] == proposal["host"]
           and wire.sha256(result["body_sha256"])
           and (expected_digest is None or result["body_sha256"] == expected_digest)
           and (dispatches is None or type(dispatches) is int)
           and (terminal.get("reason") != "intent_without_terminal" or status == "unknown" and dispatches is None)
           and ((status == "settled" and dispatches == int(kind not in ("wait", "done"))
                 and (kind == "wait" or isinstance(terminal.get("effect"), dict)))
                or (status == "refused" and dispatches == 0 and isinstance(terminal.get("reason"), str))
                or (status == "unproved" and dispatches == 1
                    and clipboard_action(proposal["decision"]["action"]) == "paste"
                    and isinstance(terminal.get("reason"), str))
                or (status == "unknown" and dispatches in (None, 1) and isinstance(terminal.get("reason"), str))),
           "invalid proposal terminal")
    return terminal


def exchange_proposal(client, proposal, trace, persist, *, expected_digest=None, compare_journal=True):
    """Dispatch once and use rejoin only to recover or compare that same body's terminal."""
    trace["proposal"] = proposal
    persist(proposal)
    body = json_bytes(proposal).decode()
    sent = time.monotonic_ns()
    rejoined = False
    try:
        reply = client.proposal(body, False)
    except (OSError, ValueError) as exc:
        # A transport failure can follow admission. Rejoin never dispatches.
        if isinstance(exc, OSError) or getattr(exc, "rc", None) in (None, 1) or getattr(exc, "code", "") in {
                "deadline", "truncated_message", "invalid_reply", "short_write"}:
            trace["lost_reply"] = str(exc)
            try:
                reply = client.proposal(body, True)
                rejoined = True
            except (OSError, ValueError) as rejoin_error:
                raise UnsettledAction("proposal has no verified terminal") from rejoin_error
        else:
            raise
    try:
        result = json.loads(reply, object_pairs_hook=check_pins.unique_object)
        terminal = validate_proposal_reply(result, proposal, expected_digest=expected_digest)
        dispatch_settle_ns = time.monotonic_ns() - sent
        if "focus_program" in proposal:
            _check(client.verify_peer() == proposal["host"], "foreign Program proposal peer")
        if rejoined and expected_digest is not None:
            trace["native_rejoin"] = result
        elif not rejoined and compare_journal and (expected_digest is not None or "focus_program" in proposal):
            # Compare the terminal with the journal without entering the dispatch path again.
            key = "native_rejoin" if expected_digest is not None else "focus_rejoin"
            replay = trace[key] = json.loads(client.proposal(body, True), object_pairs_hook=check_pins.unique_object)
            _check(json_bytes(replay) == json_bytes(result), "proposal differs from its journal")
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        trace["unverified_reply"] = reply if isinstance(reply, str) else repr(reply)
        raise UnsettledAction("proposal has no verified terminal") from exc
    trace["reply"] = result
    trace["dispatch_settle_ns"] = dispatch_settle_ns
    return terminal


def settle_proposal(client, proposal, trace, persist, *, expected_digest=None):
    terminal = exchange_proposal(client, proposal, trace, persist, expected_digest=expected_digest)
    status = terminal["status"]
    if status == "unknown":
        raise UnsettledAction(terminal["reason"])
    _check(status == "settled", terminal.get("reason", "proposal refused"))
    return terminal


def run_native_target(session, client, task, receipt, source, cancel, persist, *, checkbox=False):
    _check(len(source.rows) == 1, "one checkbox or link decision required")
    cancel.check()
    observed = json.loads(session.observe_checkbox() if checkbox else session.observe_link())
    trace = {"observation": observed}
    receipt["steps"].append(trace)
    if checkbox:
        _check(observed["node"]["checked"] is False, "wrong_initial_state")
        _check(isinstance(observed["target"], str), "checkbox_not_actionable")
        subject = {"checkbox": observed["node"]}
    else:
        control = {key: observed[key] for key in ("heading", "url", "name", "role", "element_id")}
        subject = {"preference": {**control, "state": observed["preference"]}} if "preference" in observed else {
            "link": control}
    decision = source.next({"task": task, **subject}, trace)
    proposal = {"run": receipt["run_id"], "proposal_id": "step-1", "host": receipt["session"]["host"],
                "session": session.id, "frame": observed["frame"], "target": observed["target"],
                "decision": decision}
    cancel.check()
    terminal = settle_proposal(client, proposal, trace, persist)
    if terminal.get("ack") is not True:
        raise UnsettledAction("missing native settlement" if checkbox or "preference" in observed
                              else "missing link settlement")
    effect = terminal["effect"]
    if checkbox:
        node = effect.get("node")
        if not (isinstance(node, dict) and node.get("checked") is True
                and node.get("path") == observed["node"]["path"]):
            raise UnsettledAction("ax_effect_missing")
    return effect


def run_native_editor(session, client, task, seed, receipt, source, cancel, persist):
    """Project the retained publication and submit each decision exactly once."""
    binding = receipt["session"]
    while True:
        cancel.check()
        t = time.monotonic_ns()
        frame = session.capture()
        try:
            meta = json.loads(frame.metadata)
            frame_id = meta["frame_id"]
            _check(isinstance(frame_id, str) and frame_id, "missing editor publication identity")
            trace = {"publication": meta, "offer_key": f"step-{source.index + 1}"}
            receipt["steps"].append(trace)
            if source.measurement is not None:
                source.measurement.read_frame(frame, meta)
            vision = source.measurement is not None and source.measurement.vision is not None
            if vision:
                describe_start = time.monotonic_ns()
            description = frame.describe()
            if vision:
                source.measurement.described(describe_start, time.monotonic_ns(), description)
            issued = json.loads(session.issue(frame_id))
            table, observed = issued["targets"], issued["observation"]
            _check(observed["frame_id"] == frame_id and observed["sha256"] == description["frame_sha256"],
                   "foreign editor projection")
            request = {"task": task, "seed_sha256": digest(seed), "step": source.index,
                       "width": description["width"], "height": description["height"],
                       "observation": {k: observed[k] for k in ("source", "text", "crop")},
                       "elements": {k: v["element_id"] for k, v in table.items()}}
            trace.update(description=description, targets=table, project_ns=time.monotonic_ns()-t, request=request,
                         publication_request_sha256=digest(json_bytes([request, meta, table])))
            decision = source.next(request, trace)
            kind = decision["action"].get("kind")
            _check(isinstance(kind, str) and kind in table, "unsupported editor decision")
            proposal = {"run": receipt["run_id"], "proposal_id": trace["offer_key"],
                        "host": binding["host"], "session": session.id, "frame": frame_id,
                        "target": table[kind]["target"], "decision": decision}
            settle_proposal(client, proposal, trace, persist)
            if kind == "done":
                _check(source.index == len(source.rows), "extra decisions after done")
                return
        finally:
            del frame
