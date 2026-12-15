"""Plan on an admitted publication and settle UI actions through its private core."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, replace
import io
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import threading
import time
from typing import TYPE_CHECKING
from uuid import uuid4

from contracts import standpoint_l1 as wire
from standpoint.decision_source import ExternalDecisionSource
from standpoint.effects import TextSample, edited_value, exact_edit, text_effect
from standpoint.goal_readback import browser_readback, same_readback
from standpoint.observation import public_target
from standpoint.runtime_identity import NativeRuntimeError, check_native_runtime
from standpoint.session import (
    Capture, ENV, FIXTURE_MEMBER_LIMIT, FIXTURE_TOTAL_LIMIT, ProgramWindow, ROOT, digest, json_bytes,
    program_seed_name,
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
_CARET_KEYS = frozenset({"home", "end", "ctrl+end", "ctrl+home", "left", "right", "up", "down"})
_SELECT_KEYS = frozenset({"ctrl+a", "shift+home", "shift+end", "shift+left", "shift+right",
                          "shift+up", "shift+down", "ctrl+shift+home", "ctrl+shift+end",
                          "ctrl+shift+left", "ctrl+shift+right"})
_DELETE_KEYS = frozenset({"backspace", "delete"})
_FOCUS_KEYS = frozenset({"tab", "shift+tab"})
_CHOICE_KEYS = frozenset({"up", "down", "left", "right", "home", "end", "return", "escape"})
_CALCULATOR_KEYS = frozenset((*"0123456789", "plus", "minus", "asterisk", "slash", "equal", "period"))
_HISTORY_KEYS = frozenset({"ctrl+y", "ctrl+z"})
_NATIVE_KEYSYMS = {name.lower(): name for name in (
    "Ctrl", "Shift", "Home", "End", "Left", "Right", "Up", "Down",
    "BackSpace", "Delete", "Return", "Tab", "Escape", "a", "o", "s", "y", "z", *_CALCULATOR_KEYS,
)} | {"enter": "Return"}
BROWSER_READBACK_TIMEOUT_S = 75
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


def _radio_owner(target, groups):
    x, y, w, h = target.box
    owners = [identity for identity, _, box in groups if _contains(box, x + w // 2, y + h // 2)]
    return owners[0] if len(owners) == 1 else None


class BrowserChoiceUnavailable(ComputerUseError):
    """The named choice has no verified state for the requested action."""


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
        self.goal_visible = False
        self.goal_snapshot = None
        self.goal_capture = None
        self.latest = None
        self.navigation_feedback = []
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

    def _settle(self, proposal_id, capture, observation, plan, action, expectation, *, focus=None, supplied=None,
                cancellation=None):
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
        persist = self.persist
        expected_digest = None
        if supplied is not None:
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
        observe_ns = plan_ns = dispatch_ns = verify_ns = rung = None
        reads = 0
        proposed = False
        credit = prepared = None
        start = time.monotonic_ns()
        try:
            if self.goal_visible:
                return None
            if source is None and (scope := self._decision_scope.get()) is not None:
                source, cancellation = scope
            if source is None:
                from standpoint.decision_source import ConfiguredPlannerSource

                _check(self.planner is not None, "PLANNER_DISABLED")
                source = ConfiguredPlannerSource(self.planner)
            external = isinstance(source, ExternalDecisionSource)
            _check(self.perception.request.task == task, "task differs from the admitted request")
            if external or source.retain_native_frame:
                capture, credit = self.capture(retain=True)
            else:
                capture = self.capture()
            before = self._read(capture)
            description = self.perception.describe(capture, before)
            if external:
                # The viewer adapter delegates custody to this pinned native session.
                session = getattr(self.session, "_session", self.session) if capture.program else self.session
                prepared = _prepare_external(session, credit.frame, task)
            observation = PlanningObservation(prepared.observation_id if prepared is not None else uuid4().hex,
                                              capture, before, description, credit, prepared)
            rung = before.rung
            observe_ns = time.monotonic_ns() - start
            start = time.monotonic_ns()
            try:
                supplied = None
                selected = source.decide(task, observation, cancellation)
                if external:
                    supplied = selected
                    plan = supplied.decision
                else:
                    plan = selected
                action = plan["action"]
                _check(isinstance(action, dict), "action is not an object")
            except wire.WireError:
                raise
            except (ValueError, TypeError, KeyError) as exc:
                raise ComputerUseError("invalid planner action") from exc
            finally:
                if not external:
                    plan_ns = time.monotonic_ns() - start
            if action.get("kind") == "done":
                _check(not external and self.evidence and self.perception.goal_met(before),
                       "done without verified goal")
                # Done consumes the grant on this publication, so a stale frame is refused.
                self._settle(uuid4().hex, capture, observation, plan, _action("done"), {"kind": "none", "region": None})
                self.goal_visible = True
                self.goal_snapshot = before.program_snapshot
                self.goal_capture = capture
                return None
            start = time.monotonic_ns()
            reads += 1
            try:
                if external:
                    grounded = prepared.decode_live(json_bytes(plan, allow_nan=False))
                    action = grounded["action"]
                    if capture.program is not None:
                        # Program controls come from pixels. Sample the live drawable again instead of
                        # rereading the retained pixels, which cannot reveal a change of focus.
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
                if external:
                    _check(before.focus == fresh.focus, "focus target changed")
                    if capture.program is not None and before.text_sample is None:
                        previous, current = before.program_snapshot, fresh.program_snapshot
                        _check(previous is not None and current is not None
                               and (previous.exchange, previous.files, before.content, before.highlight)
                                   == (current.exchange, current.files, fresh.content, fresh.highlight),
                               "Program document changed")
                verb, native, target = _prepare(action, before, fresh, ("click", "key", "type"))
                self.perception.admit(self.surface, fresh, verb, target)
            except ComputerUseError as exc:
                if not external:
                    source.feedback(str(exc))
                raise
            already = getattr(self.perception, "navigation_satisfied", None)
            if already is not None and already(before, verb, target) and already(fresh, verb, target):
                if external:
                    return AlreadySatisfied(observation)
                message = ("The caret is already at the document start." if _key(verb) == "ctrl+home"
                           else "The caret is already at that navigation destination.")
                source.feedback(message + " Choose the next action.")
                self.navigation_feedback.append({"key": _key(verb), "tick": capture.frame.seq,
                                                 "generation": capture.publication.generation,
                                                 "frame_sha256": capture.frame.sha256_rgb24})
                return None
            proposal = wire.Proposal(supplied.proposal_id if external else uuid4().hex,
                                     wire.Observation(observation.identity, capture.frame), verb)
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
            region = {"x": 0, "y": 0, "w": capture.width, "h": capture.height}
            expectation = {"kind": "changed_region", "region": region}
            if external:
                expectation = plan["expectation"]
                _check(focus is None or expectation == {"kind": "state_change", "region": None},
                       "modal focus transition requires state_change")
                _check(not cancellation.is_set() and self.current(capture), "native custody changed before dispatch")
            proposed = True
            terminal, trace = self._settle(proposal.proposal_id, capture, observation, plan, native,
                                           expectation, focus=focus, supplied=supplied, cancellation=cancellation)
            if credit is not None:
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
            goal = "not_evaluated"
            effect_goal = getattr(self.perception, "effect_goal", None)
            if external and effect_goal is not None:
                # Goal readback has its own outcome after the effect has been established.
                try:
                    goal = effect_goal(resulting_view)
                except (OSError, ValueError, KeyError, TypeError):
                    goal = "unverified"
            evidence = ActionEvidence(observation, proposal, dispatch, verification, trace, effect,
                                      "external" if external else source.backend, goal)
            self.evidence.append(evidence)
            if external:
                return evidence
            browser_sample = getattr(self.perception, "_commit", None)
            self.goal_visible = (self.perception.goal_met(resulting_view, browser_sample) if browser_sample is not None
                                 else self.perception.goal_met(resulting_view))
            if self.goal_visible:
                self.goal_snapshot = browser_sample if browser_sample is not None else resulting_view.program_snapshot
                self.goal_capture = after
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
            self.timings.append(StepTiming(rung, observe_ns, plan_ns, dispatch_ns, verify_ns, reads))
            self._step_lock.release()


def _rgb(capture):
    import numpy as np
    return np.frombuffer(capture.rgb24, dtype=np.uint8).reshape((capture.height, capture.width, 3))


def _ocr(rgb, box, *, scale=2, psm="6"):
    """Read visible text in a bounded crop. No app API or clipboard is used."""
    from PIL import Image
    x, y, w, h = box
    crop = Image.fromarray(rgb[y:y+h, x:x+w])
    with io.BytesIO() as data:
        crop.resize((w * scale, h * scale)).save(data, format="PNG")
        try:
            result = subprocess.run(["tesseract", "stdin", "stdout", "--psm", psm,
                                     "-c", "preserve_interword_spaces=1"],
                                    input=data.getvalue(), env=dict(ENV, PATH=os.environ["PATH"],
                                                                   OMP_THREAD_LIMIT="1"),
                                    capture_output=True, timeout=5, check=True)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ComputerUseError("visible text reader unavailable") from exc
    return result.stdout.decode("utf-8").rstrip("\n\f")


def _tile_view(rgb, publication, geometry):
    """Infer a grid and a selection from the borders drawn in this frame."""
    import numpy as np

    pixels = rgb.astype(np.int32)
    pixels = (pixels[:, :, 0] << 16) | (pixels[:, :, 1] << 8) | pixels[:, :, 2]
    runs = {}
    for y, row in enumerate(pixels):
        edges = np.r_[0, np.flatnonzero(row[1:] != row[:-1]) + 1, len(row)]
        for left, right in zip(edges[:-1], edges[1:], strict=True):
            if right - left >= 24:
                runs.setdefault((int(left), int(right), int(row[left])), []).append(y)
    rectangles = []
    for (left, right, color), rows in runs.items():
        width = right - left
        edges = np.r_[0, np.flatnonzero(np.diff(rows) > 1) + 1, len(rows)]
        bands = [(rows[start], rows[end - 1]) for start, end in zip(edges[:-1], edges[1:], strict=True)]
        used = -1
        for index, (top, bottom) in enumerate(bands):
            if top <= used:
                continue
            if bottom - top < width - 4 and index + 1 < len(bands):
                bottom = bands[index + 1][1]
            if abs(bottom - top - width) > 4:
                continue
            if (pixels[top:bottom + 1, [left, right - 1]] == color).mean() > .85:
                rectangles.append((left, top, right, bottom + 1, color))
                used = bottom

    grids = []
    for color, width in {(color, right - left) for left, _, right, _, color in rectangles}:
        cells = [(x, y, right, bottom) for x, y, right, bottom, shade in rectangles
                 if shade == color and right - x == width]
        columns = sorted({x for x, _, _, _ in cells})
        rows = sorted({y for _, y, _, _ in cells})
        if (len(cells) >= 2 and len(cells) == len(columns) * len(rows)
                and all(b - a > width for axis in (rows, columns) for a, b in zip(axis, axis[1:]))):
            grids.append((len(cells), color, cells, rows, columns))
    grids.sort(key=lambda grid: grid[0], reverse=True)
    _check(grids and (len(grids) == 1 or grids[0][0] > grids[1][0]), "pixel tile layout absent or ambiguous")
    _, ink, cells, rows, columns = grids[0]
    targets, selections = [], []
    for x, y, right, bottom in sorted(cells, key=lambda cell: (cell[1], cell[0])):
        margin = max(3, (right - x) // 25)
        glyph = pixels[y + margin:bottom - margin, x + margin:right - margin] == ink
        coverage = glyph.mean()
        if coverage > .95:
            pattern = "Solid"
        elif coverage < .01:
            pattern = "Outlined blank"
        else:
            yy, xx = np.nonzero(glyph)
            h, w = glyph.shape
            radii = np.hypot(yy - (h - 1) / 2, xx - (w - 1) / 2)
            span = min(h, w)
            diagonal = (glyph[2:, 2:] == glyph[:-2, :-2]).mean()
            slanted = (glyph[2:, :-2] == glyph[:-2, 2:]).mean()
            if radii.std() < .075 * span and .20 * span < radii.mean() < .49 * span:
                pattern = "Ringed"
            elif coverage > .12 and max(diagonal, slanted) > .96:
                pattern = "Striped"
            elif (coverage < .35 and np.count_nonzero(glyph.any(axis=0)[1:] != glyph.any(axis=0)[:-1]) >= 4
                  and np.count_nonzero(glyph.any(axis=1)[1:] != glyph.any(axis=1)[:-1]) >= 4):
                pattern = "Dotted"
            else:
                pattern = "Unknown"
        row, column = rows.index(y) + 1, columns.index(x) + 1
        identity = f"tile-r{row}-c{column}"
        targets.append(Target(identity, "button", f"{pattern} tile, row {row}, column {column}",
                              (x + 3, y + 3, right - x - 6, bottom - y - 6)))
        for left, top, outer_right, outer_bottom, _ in rectangles:
            if (left < x < right < outer_right and top < y < bottom < outer_bottom
                    and abs(left + outer_right - x - right) <= 4 and abs(top + outer_bottom - y - bottom) <= 4
                    and outer_right - left < 1.5 * (right - x)):
                selections.append(identity)
                break
    _check(len(selections) <= 1, "ambiguous visual selection")
    return SurfaceView(publication, geometry, "VE", tuple(targets),
                       selection=selections[0] if selections else None)


def _caret(rgb, box, shape):
    """A visible caret is a thin vertical column, independent of changed pixels."""
    import numpy as np
    x, y, w, h = box
    mask = np.all(rgb[y:y+h, x:x+w] == shape["color"], axis=2)
    _, origin_y = shape["origin"]
    height, pitch = shape["height"], shape["pitch"]
    hits = []
    for yy in range(origin_y-y, h-height+1, pitch):
        region = mask[yy:yy+height]
        full = region.all(axis=0)
        clear = ~region.any(axis=0)
        neighbors = np.pad(clear, (1, 1), constant_values=True)
        for xx in np.where(full & neighbors[:-2] & neighbors[2:])[0]:
            if (yy == 0 or not mask[yy-1, xx]):
                hits.append((x + int(xx), y + yy))
    return hits[0] if len(hits) == 1 else None


def _selection_span(pixels, color):
    import numpy as np
    mask = np.all(pixels == color, axis=2)
    if not mask.any():
        return None
    row = mask[mask.sum(axis=1).argmax()]
    columns = np.flatnonzero(row)
    if len(columns) != columns[-1] - columns[0] + 1:
        return None
    return int(columns[0]), int(columns[-1] + 1)


def _unhighlight(pixels, red):
    # GTK paints white glyphs over the theme color. Recover dark-on-light
    # glyphs, including antialiasing, before reading the highlighted text.
    _check(0 <= red < 255, "invalid declared selection color")
    gray = 255 - ((pixels[:, :, 0].astype("int16") - red).clip(0, 255 - red)
                  .astype("int32") * 255 // (255 - red))
    pixels[:] = gray[:, :, None]


def _crop_text(rgb, x, y, width, height, *, scale=2):
    if width <= 0 or not (rgb[y:y+height, x:x+width, 0] < 128).any():
        return ""
    # Pad the crop so an edge-aligned glyph still has an OCR border.
    import numpy as np
    crop = np.pad(rgb[y:y+height, x:x+width], ((3, 3), (6, 6), (0, 0)), constant_values=255)
    return _ocr(crop, (0, 0, width + 12, height + 6), scale=scale, psm="7").strip()


def _program_rows(rgb, box, origin_y, pitch):
    """Read each calibrated visual row where its own glyphs are painted."""
    x, y, width, height = box
    rows = []
    for top in range(origin_y, y + height - pitch + 1, pitch):
        row = _crop_text(rgb, x, top, width - 1, pitch)
        if "\n" in row:
            return None
        rows.append(row)
    # This projection omits unpainted trailing rows. It is never committed as
    # buffer bytes; insertions and replacements are derived from proven offsets.
    return "\n".join(rows).rstrip("\n")


def _program_targets(controls, focus):
    return tuple(Target(control["id"], control["role"], control["name"], tuple(control["box"]),
                        focused=focus == control["id"], purpose=control.get("purpose")) for control in controls)


def _program_crop(box, size):
    x, y, w, h = box
    _check(all(type(v) is int for v in box) and x >= 0 and y >= 0 and w > 0 and h > 0
           and x + w <= size[0] and y + h <= size[1], "Program crop outside drawable")


def _program_file_rows(rgb, size, layout, count, color):
    x, y, width, pitch = layout
    _program_crop((x, y, width, count * pitch), size)
    _check(pitch > 0, "invalid Program row pitch")
    import numpy as np

    for top in range(y, y + count * pitch, pitch):
        pixels = rgb[top:top+pitch, x:x+width].copy()
        highlighted = np.all(pixels == color, axis=2).sum() > width
        if highlighted:
            _unhighlight(pixels, color[0])
        yield _crop_text(pixels, 0, 0, width, pitch, scale=3), [x, top, width, pitch], highlighted


def _program_untitled(title, editor):
    return re.fullmatch(re.escape(editor["untitled"]) + r" [1-9][0-9]* - gedit", title or "") is not None


def _program_dialog(rgb, publication, window, files, editor):
    layout = editor["dialogs"].get(window.title)
    _check(layout is not None and list(window.size) == layout["size"], "unknown Program dialog geometry")
    color = editor["selection_color"]
    field = focus = selected = None
    all_selected = False
    rows = []
    controls = list(layout["controls"])
    if "name_box" in layout:
        _program_crop(layout["name_box"], window.size)
        x, y, w, h = layout["name_box"]
        pixels = rgb[y:y+h, x:x+w].copy()
        span = _selection_span(pixels, color)
        if span is not None:
            left, right = span
            _unhighlight(pixels[:, left:right], color[0])
            all_selected = not (pixels[:, :left, 0] < 128).any() and not (pixels[:, right:, 0] < 128).any()
        else:
            shape = layout["name_caret"]
            point = _caret(pixels, (0, 0, w, h), shape)
            if point is not None:
                col, row = point
                pixels[row:row+shape["height"], col] = 255
        field = _crop_text(pixels, 0, 0, w, h, scale=3)
        px, py = layout["name_focus"]["point"]
        _program_crop((px, py, 1, 1), window.size)
        if span is not None or tuple(rgb[py, px]) == tuple(layout["name_focus"]["color"]):
            focus = "name"
    if "rows" in layout:
        samples = tuple(_program_file_rows(rgb, window.size, layout["rows"], len(files), color))
        if tuple(name for name, _, _ in samples) == tuple(name for name, _ in files):
            for name, box, highlighted in samples:
                rows.append(name)
                identity = "file:" + name
                controls.append({"id": identity, "role": "button", "name": name, "purpose": "file-row",
                                 "box": box})
                if highlighted:
                    selected, focus = name, identity
        elif "exchange" in layout and not any(name for name, _, _ in samples):
            shortcut = layout["exchange"]
            box = shortcut["label_box"]
            _program_crop(box, window.size)
            sidebar = (0, 0, layout["rows"][0], window.size[1])
            if (_crop_text(rgb, *box, scale=3) == "exchange"
                    and len(re.findall(r"\bexchange\b", _ocr(rgb, sidebar, psm="11"))) == 1):
                controls.append({"id": "exchange", "role": "button", "name": "exchange",
                                 "purpose": "file-row", "box": shortcut["box"]})
    return SurfaceView(publication, (*window.root_origin, *window.size), "VE",
                       _program_targets(controls, focus), focus=focus, field=field, selection=selected,
                       title=window.title, path_selected=all_selected, program_files=files,
                       program_window=window, file_rows=tuple(rows))


def _program_view(rgb, publication, window, files, editor):
    """Project controls and pixels in the current drawable's coordinate space."""
    import numpy as np

    if window.dialog:
        return _program_dialog(rgb, publication, window, files, editor)
    _check(list(window.size) == editor["size"], "program profile geometry differs")
    controls = editor["controls"]
    _program_crop(editor["body_box"], window.size)
    for control in controls:
        if "label_box" in control:
            _program_crop(control["label_box"], window.size)
    _check(all(control["name"] == _ocr(rgb, control["label_box"], scale=3, psm="7").strip()
               for control in controls if "label_box" in control), "program toolbar not visible")
    buffer_control = next(control for control in controls if control.get("purpose") == "text-buffer")
    color = editor["selection_color"]
    shape = editor["caret"]
    caret = _caret(rgb, editor["body_box"], shape)
    body = rgb.copy()
    if caret is not None:
        x, y = caret
        col = body[y:y+shape["height"], x]
        col[np.all(col == shape["color"], axis=1)] = body[y, x+1]
    x, y, width, height = editor["body_box"]
    origin_x, origin_y = shape["origin"]
    highlights = []
    for row, top in enumerate(range(origin_y, y + height - shape["pitch"] + 1, shape["pitch"])):
        pixels = body[top:top+shape["pitch"], x:x+width]
        span = _selection_span(pixels, color)
        if span is None:
            continue
        left, right = span
        _unhighlight(pixels[:, left:right], color[0])
        highlights.append((row, x + left == origin_x, right >= width - 1,
                           _crop_text(body, x, top, left, shape["pitch"]),
                           _crop_text(body, x + left, top, right - left, shape["pitch"]),
                           _crop_text(body, x + right, top, width - right, shape["pitch"])))
    content = _program_rows(body, editor["body_box"], origin_y, shape["pitch"])
    caret_text = None
    if caret is not None:
        cx, cy = caret
        caret_text = (_crop_text(body, x, cy, cx-x, shape["pitch"]),
                      _crop_text(body, cx, cy, x+width-cx, shape["pitch"]))
    focus = buffer_control["id"] if caret or highlights else None
    modified = bool(window.title and window.title.startswith(editor["modified_prefix"]))
    file_rows = ()
    if "rows" in editor and _program_untitled(window.title, editor):
        file_rows = tuple(name for name, _, _ in _program_file_rows(rgb, window.size, editor["rows"], len(files), color))
    view = SurfaceView(publication, (*window.root_origin, *window.size), "VE", _program_targets(controls, focus),
                       focus=focus, content=content, caret=caret, title=window.title, highlight=tuple(highlights),
                       modified=modified, program_files=files, program_window=window, caret_text=caret_text,
                       body_sha256=digest(body[y:y+height, x:x+width].tobytes()), file_rows=file_rows)
    persisted = dict(files).get(_program_open_name(view, editor))
    return replace(view, persisted_text=persisted,
                   persisted_sha256=digest(persisted.encode("utf-8")) if persisted is not None else None,
                   persisted_matches_buffer=persisted is not None and persisted.rstrip("\n") == content,
                   persisted_ends_with_newline=persisted.endswith("\n") if persisted is not None else None)


def _program_open_name(view, editor):
    suffix = editor["title_suffix"]
    if view.title and view.title.endswith(suffix):
        name = view.title.removeprefix(editor["modified_prefix"]).removesuffix(suffix)
        if program_seed_name(name) or _program_filename(name):
            return name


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


class LinuxPerception:
    """Read the admitted guest only, using private CDP or scoped full-frame VE."""

    def __init__(self, profiles, request):
        from standpoint.task_profiles import load_profile

        self.request = request
        self.row = profiles.stimulus(request.task)
        self.profile = load_profile(profiles, request)
        self.entry_url = f"{request.fixture_origin}/{self.profile.entry}" if request.fixture_origin else None
        self.editor = self.profile.settings.get("editor")
        if self.editor is not None and self.profile.filename is None:
            panel = self.editor["filebrowser"]
            controls = [control | panel["controls"].get(control["id"], {}) for control in self.editor["controls"]]
            self.editor = self.editor | {"controls": controls, "body_box": panel["body_box"],
                                         "caret": self.editor["caret"] | {"origin": panel["caret_origin"]}}
        self.intent = self.profile.intent
        self._commit = None
        self._commit_context = None
        self._before_store = None
        self._submitted_form = None
        self._baseline = None
        self._source_file = None
        self._filter = None
        self._submitted = False
        self._buffer = None
        self._placement = None
        self._typed_path = None
        self._exchange = None
        self._saved = None
        self.owned = None

    def attach(self, owned):
        """Read the host's window publications, and its seeded output file or fixture document."""
        self.owned = owned

    def _cdp_snapshot(self, capture, geometry, *, allow_unavailable=False, text_of=None, text_container=None):
        try:
            output = self.owned.session.elements(capture.frame.seq, text_of, text_container)
        except ValueError as exc:
            # The host refuses (rc 2) a stale publication, a rotated document or a sensitive selection.
            if allow_unavailable and getattr(exc, "rc", None) == 2:
                return None
            raise ComputerUseError(f"private CDP snapshot unavailable: {getattr(exc, 'code', exc)}") from exc
        result = json.loads(output, object_pairs_hook=check_pins.unique_object)
        window = result.get("window", {})
        # The host names the window by its decimal XID; the publication carries it in hex.
        _check(type(result.get("frame_seq")) is int and result["frame_seq"] == capture.frame.seq
               and window.get("id") == str(int(capture.publication.window_id, 16))
               and window.get("url") == self.entry_url
               and tuple(window.get(k) for k in ("x", "y", "w", "h")) == geometry
               and result.get("truncated") is False
               and type(result.get("skipped_frames")) is int and result["skipped_frames"] == 0,
               "foreign, ambiguous, or incomplete private CDP snapshot")
        ids = [item["id"] for item in result["elements"]]
        _check(len(set(ids)) == len(ids), "ambiguous CDP element identity")
        return result

    def _cdp_view(self, capture, geometry):
        result = self._cdp_snapshot(capture, geometry)
        def purpose(role):
            if role in {"textbox", "searchbox", "spinbutton"}:
                return "form-field"
            if role in {"combobox", "radio", "option"}:
                return "form-choice"
            if role in {"checkbox", "switch"}:
                return "list-toggle"
            return "browser-control"

        targets = tuple(Target(item["id"], item["role"], item["name"].strip(), tuple(item["box"]),
                               focused=item["focused"] is True,
                               enabled=item["states"].get("enabled") is not False,
                               purpose=purpose(item["role"]),
                               checked=item["states"].get("checked"),
                               selected=item["states"].get("selected"),
                               expanded=item["states"].get("expanded"),
                               container=(item.get("container") or {}).get("id"))
                        for item in result["elements"]
                        if item.get("actionable") is True or item["role"] == "switch")
        evidence = self._browser_projection(capture, geometry, result, targets) if targets else None
        focus = [target for target in targets if target.focused]
        _check(len(focus) <= 1, "ambiguous CDP focus")
        fields = dict(evidence.fields) if evidence else {}
        field = fields.get(focus[0].identity) if focus else None
        if field is None and len(fields) == 1:
            field = next(iter(fields.values()))
        status = " ".join(item["name"] for item in result["elements"] if item["role"] == "StaticText")
        return SurfaceView(capture.publication, geometry, "CDP" if targets else "VE", targets,
                           focus=focus[0].identity if focus else None, field=field, status=status,
                           browser_evidence=evidence)

    def _browser_projection(self, capture, geometry, result, targets):
        def read(**projection):
            observed = self._cdp_snapshot(capture, geometry, **projection)
            if observed is not None:
                _check(observed["elements"] == result["elements"], "browser AX projection changed during read")
            return observed

        elements = {item["id"]: item for item in result["elements"]}

        def value_of(target, *, optional=False):
            length = elements[target.identity]["value_len"]
            if length is None:
                return None
            observed = read(text_of=target.identity, **({"allow_unavailable": True} if optional else {}))
            if observed is None:
                read()
                return None
            row = observed.get("editable_text", {})
            text = row.get("text")
            _check(isinstance(text, str) and row.get("id") == target.identity and row.get("truncated") is False
                   and row.get("length_unit") == "unicode_code_points"
                   and type(length) is int and type(row.get("value_len")) is int
                   and row["value_len"] == length == len(text)
                   and type(row.get("bytes")) is int and row["bytes"] == len(text.encode("utf-8")),
                   "unbound CDP editable value")
            return text

        def container_text(identity):
            row = read(text_container=identity)["text"]
            text = row.get("text")
            _check(row.get("container_id") == identity and isinstance(text, str)
                   and row.get("truncated") is False and type(row.get("bytes")) is int
                   and row["bytes"] == len(text.encode("utf-8")),
                   "unbound or incomplete AX text container")
            return identity, text

        fields = []
        choices = []
        choice_groups = tuple((item["id"], item["name"], tuple(item["box"]))
                              for item in elements.values() if item["role"] == "radiogroup")
        radio_choices = {}
        selected = None
        for target in targets:
            if target.purpose == "form-field":
                text = value_of(target, optional=True)
                if text is None and target.role == "textbox":
                    x, y, w, h = target.box
                    if 0 <= x < x + w <= capture.width and 0 <= y < y + h <= capture.height and w > 10 and h > 10:
                        interior = _rgb(capture)[y + 4:y + h - 4, x + 4:x + w - 4]
                        flat_columns = (interior == interior[0, -1]).all(axis=(0, 2))
                        # A caret can occupy a couple of columns in a blank input.
                        if (~flat_columns).sum() <= 2:
                            text = ""
                if text is None and target.role in {"searchbox", "spinbutton"}:
                    x, y, w, h = target.box
                    if 0 <= x < x + w <= capture.width and 0 <= y < y + h <= capture.height and w > 36 and h > 10:
                        import numpy as np

                        rgb = _rgb(capture)
                        content = rgb[y+5:y+h-5, x+4:x+w-28]
                        text = (_ocr(rgb, (x+4, y+5, w-32, h-10), psm="7").strip("| ")
                                if (np.max(content, axis=2) < 105).sum() > 25 else "")
                fields.append((target.identity, text))
                if target.focused and self._painted_text_selection(capture, target):
                    selected = target.identity
            elif target.role == "radio" and target.checked is True:
                if owner := _radio_owner(target, choice_groups):
                    radio_choices.setdefault(owner, []).append(target.name)
            elif target.purpose == "form-choice" and target.role == "combobox":
                label = value_of(target, optional=True)
                if label is None and target.expanded is False:
                    x, y, w, h = target.box
                    if 0 <= x < x + w <= capture.width and 0 <= y < y + h <= capture.height and w > 26:
                        # The trailing arrow is inside the native control, outside its text.
                        label = _ocr(_rgb(capture), (x + 2, y, w - 24, h), scale=3, psm="7").strip()
                        length = elements[target.identity]["value_len"]
                        if length is not None and (type(length) is not int or len(label) != length):
                            label = None
                if isinstance(label, str) and label.strip() and target.expanded is not True:
                    choices.append((target.identity, label))
        choices.extend((identity, labels[0]) for identity, labels in radio_choices.items() if len(labels) == 1)
        container_roles = {"list", "table", "grid", "feed", "status", "alert", "article", "region",
                           "group", "dialog", "heading", "tabpanel"}
        card_containers = {target.container for target in targets if target.container is not None}
        candidates = [item for item in elements.values() if item["role"] in container_roles
                      or (item["id"] in card_containers and item["role"] in {"listitem", "row"})]
        _check(len(candidates) <= 48, "too many browser evidence containers")
        containers = tuple((item["id"], item["role"],
                            item["name"] if item["role"] == "heading" else container_text(item["id"])[1])
                           for item in candidates)
        lists = [(identity, text) for identity, role, text in containers if role in {"list", "table", "grid", "feed"}]
        statuses = [(identity, text) for identity, role, text in containers if role in {"status", "alert"}]
        lanes = []
        heading = None
        for identity, role, text in containers:
            if role == "heading":
                heading = text
            elif role in {"list", "table", "grid", "feed"} and heading:
                lanes.append((heading, text))
                heading = None
        forms = tuple((item["id"], tuple(item["box"])) for item in elements.values() if item["role"] == "form")
        return BrowserEvidence(capture.publication, capture.frame, tuple(fields),
                               lists[0] if len(lists) == 1 else None,
                               choices[0] if len(choices) == 1 else None,
                               statuses[0] if len(statuses) == 1 else None, tuple(choices),
                               tuple(lanes), selected, containers, forms, choice_groups)

    @staticmethod
    def _painted_text_selection(capture, target):
        import numpy as np

        x, y, w, h = target.box
        if w <= 10 or h <= 8 or x + w > capture.width or y + h > capture.height:
            return False
        pixels = _rgb(capture)[y+4:y+h-4, x+4:x+w-4].astype("int16")
        red, green, blue = np.moveaxis(pixels, 2, 0)
        highlight = (blue - red > 55) & (blue - green > 25) & (red < 160)
        return bool((highlight.sum(axis=0) >= max(4, (h - 8) // 2)).sum() >= 4)

    def read(self, session, capture, *, refresh=False):
        _check(session.profile == self.request.profile and session.binding.run_id == self.request.run_id,
               "foreign surface request")
        owned = self.owned
        # The publication is the leased window itself. The host refuses dispatch when its
        # (geometry, control) grant moved, so a refresh rereads live control, not pixels.
        geometry = (0, 0, capture.width, capture.height)
        if isinstance(owned, OwnedFixture):
            view = self._cdp_view(capture, geometry)
            if view.rung == "CDP":
                return view
            _check(self.intent.kind == "tile", "no applicable pixel observation for browser surface")
            return _tile_view(_rgb(capture), capture.publication, geometry)
        _check(self.editor is not None and owned is not None, "no native reader for this surface")
        snapshot = read_program_exchange(owned, session, self.request, capture, expected_exchange=self._exchange)
        files = tuple((name, data.decode("utf-8")) for name, data in snapshot.files)
        view = _program_view(_rgb(capture), capture.publication, capture.program, files, self.editor)
        self._exchange = snapshot.exchange
        return self._editor_controls(replace(view, program_snapshot=snapshot))

    def _editor_controls(self, view):
        window = view.program_window
        if window is None:
            return replace(view, targets=(), focus=None, caret=None)
        if not window.dialog and view.focus is None and self._settled_caret(view) is not None:
            target = next(item for item in view.targets if item.purpose == "text-buffer")
            targets = tuple(replace(item, focused=True) if item == target else item for item in view.targets)
            view = replace(view, focus=target.identity, targets=targets)
        if window.dialog:
            enabled = {"file-path", "file-row"}
            if view.selection in self.profile.seeds:
                enabled.add("open-seed")
            if self._can_save(view):
                enabled.add("save-copy")
        else:
            enabled = {"open-file", "text-buffer"}
            if self._can_save(view):
                enabled.add("save-file")
        return replace(view, targets=tuple(replace(target, actionable=target.purpose in enabled,
                                                    enabled=target.purpose in enabled)
                                            for target in view.targets))

    def _file_open(self, view):
        name = _program_open_name(view, self.editor)
        return name is not None and view.persisted_text is not None and view.content is not None

    def _visible_matches(self, view, text):
        if text is None or view.content is None or "\r" in text:
            return False
        shape = self.editor["caret"]
        _, y, width, height = self.editor["body_box"]
        rows = text.split("\n")
        return (len(rows) * shape["pitch"] <= y + height - shape["origin"][1]
                and all(len(line) < width for line in rows)
                and "\n".join(line.strip() for line in rows).rstrip("\n") == view.content)

    def _buffer_matches(self, view):
        return self._visible_matches(view, self._buffer)

    def native_start(self, view, filename, files):
        """Admit the complete seed inventory and the visible starting document or list."""
        snapshot = view.program_snapshot
        window = view.program_window
        if (snapshot is None or snapshot.publication != view.publication
                or snapshot.frame.seq != view.publication.generation or snapshot.files != tuple(files.items()) or view.modified
                or window is None or window.dialog or window.title != view.title):
            return False
        if filename is None:
            if (not _program_untitled(view.title, self.editor) or view.content != "" or view.persisted_text is not None
                    or view.file_rows != tuple(files)):
                return False
            self._buffer = self._source_file = self._placement = None
        else:
            seed = files.get(filename)
            text = seed.decode("utf-8") if seed is not None else None
            if not self.loaded_seed(view, filename, text):
                return False
            self._buffer, self._source_file = text, filename
            if view.caret is not None:
                self._placement = view
        self._baseline = dict(files)
        return True

    def loaded_seed(self, view, filename, data):
        return (data is not None and filename in self.profile.seeds and not view.modified
                and _program_open_name(view, self.editor) == filename and view.persisted_text == data
                and self._visible_matches(view, data))

    @staticmethod
    def _same_editor_frame(first, second):
        return (first.program_window is not None and _same_drawable(first.program_window, second.program_window)
                and (first.geometry, first.title, first.field, first.content, first.highlight, first.selection,
                     first.path_selected, first.file_rows, first.program_files, first.body_sha256)
                == (second.geometry, second.title, second.field, second.content, second.highlight, second.selection,
                    second.path_selected, second.file_rows, second.program_files, second.body_sha256)
                and (first.focus == second.focus or None in (first.focus, second.focus))
                and (first.caret == second.caret or None in (first.caret, second.caret))
                and (first.program_snapshot is None or second.program_snapshot is None
                     or first.program_snapshot.exchange == second.program_snapshot.exchange))

    def effect_ready(self, prior, current, action, target):
        if current.text_sample is not None or self.editor is None:
            return True
        if prior is None or not _same_program_lease(prior, current) or not self._same_editor_frame(prior, current):
            return False
        if target.purpose == "text-buffer" and _key(action) not in {"ctrl+s", "ctrl+o", "ctrl+shift+s"}:
            if _key(action) not in _SELECT_KEYS and current.caret is None:
                return False
        return True

    def _save_blocker(self, view):
        if view.program_window is not None and view.program_window.dialog:
            if (view.title == "Save As" and self.intent.kind == "copy" and self._typed_path is not None
                    and view.field == self._typed_path.field == self.intent.values[0]
                    and view.field not in dict(view.program_files) and not view.path_selected
                    and _same_program_lease(self._typed_path, view)
                    and _same_drawable(self._typed_path.program_window, view.program_window)
                    and view.program_snapshot is not None and dict(view.program_snapshot.files) == self._baseline):
                return None
            return "target_unverified_or_exists"
        if not self._file_open(view):
            return "file_not_open"
        if self._buffer is None:
            return "buffer_unverified"
        if not self._buffer_matches(view):
            return "visible_buffer_mismatch"
        source = _program_open_name(view, self.editor)
        if source != self._source_file:
            return "source_unverified"
        expected = self.intent.program_files(self._baseline or {}, self.profile.seeds, source)
        if expected is None or self.intent.kind == "copy":
            return "source_unverified"
        if self.intent.kind == "append" and expected[source].endswith(b"\n") and not self._buffer.endswith("\n"):
            return "required_final_newline_missing"
        if not view.modified or self._buffer == view.persisted_text:
            return "buffer_unchanged"
        return None

    def _can_copy(self, view):
        return (self.intent.kind == "copy" and self._file_open(view) and not view.modified
                and self._source_file == _program_open_name(view, self.editor)
                and self._buffer_matches(view) and self._buffer == view.persisted_text
                and view.program_snapshot is not None and dict(view.program_snapshot.files) == self._baseline
                and self.intent.program_files(self._baseline, self.profile.seeds, self._source_file) is not None)

    def _can_save(self, view):
        return self._save_blocker(view) is None

    def _program_goal(self, snapshot):
        if self._baseline is None or self._source_file is None:
            return False
        if self.intent.ordinal is None and self.intent.source is None:
            source = self.profile.filename or (self.profile.seeds[0] if len(self.profile.seeds) == 1 else None)
            if self._source_file != source:
                return False
        expected = self.intent.program_files(self._baseline, self.profile.seeds, self._source_file)
        return expected is not None and dict(snapshot.files) == expected

    def goal_met(self, view, sample=None):
        if self.editor is None:
            return self._browser_goal_sample(view, sample, sealed=False)
        saved = self._saved
        snapshot = view.program_snapshot
        return (saved is not None and snapshot is not None and _same_program_lease(saved, view)
                and self._same_editor_frame(saved, view) and snapshot.publication == view.publication
                and snapshot.exchange == self._exchange
                and self._buffer_matches(view) and self._buffer == view.persisted_text
                and self._program_goal(snapshot))

    def effect_goal(self, view):
        if view.text_sample is not None or getattr(self, "intent", None) is None:
            return "not_evaluated"
        return "verified" if self.goal_met(view, self._commit) else "unmet"

    def _browser_goal_sample(self, view, sample, *, sealed):
        commit = self._commit
        if (not isinstance(sample, BrowserStore) or view is None or commit is None or self._commit_context is None
                or sample.publication != view.publication or not _same_program_lease(commit, sample)
                or sample.frame.binding != commit.frame.binding or not same_readback(sample.value, commit.value)
                or (view.browser_evidence is not None and view.browser_evidence.frame != sample.frame)):
            return False
        if sealed:
            if sample.frame.seq <= commit.frame.seq or sample.publication.generation <= commit.publication.generation:
                return False
        elif sample != commit:
            return False
        before, target, effect, previous = self._commit_context
        return self._browser_expected(before, view, target, effect, sample.value, previous)

    def sealed_goal(self, snapshot, view=None):
        """Recheck a later, independently acquired sample from the same lease."""
        if self.editor is None:
            return self._browser_goal_sample(view, snapshot, sealed=True)
        return (snapshot is not None and self._saved is not None and self._saved.program_snapshot is not None
                and _same_program_lease(self._saved, snapshot)
                and snapshot.frame.binding == self._saved.program_snapshot.frame.binding
                and snapshot.frame.seq > self._saved.program_snapshot.frame.seq
                and snapshot.publication.generation > self._saved.publication.generation
                and snapshot.exchange == self._exchange and self._program_goal(snapshot))

    def describe(self, capture, view):
        # The host described the same publication whose RGB bytes this observation hashed.
        desc = dict(capture.description)
        _check(desc.get("schema") == "ve.cu_describe/v1" and desc.get("frame_sha256") == capture.frame.sha256_rgb24,
               "native describe did not join the published frame")
        desc.update(rung=view.rung, focused_target=view.focus, visible_text=view.content, field_text=view.field,
                    visible_status=view.status, selected_target=view.selection, visible_caret=view.caret)
        if self.editor is not None:
            # A confirmed observation can contradict the last settled position.
            if (self._placement is not None and _same_program_lease(self._placement, view, dispatched=None)
                    and not self._same_editor_frame(self._placement, view)):
                self._placement = None
            if view.program_window is None:
                return desc
            painted = self._painted_caret(view)
            caret = painted if painted is not None else self._settled_caret(view)
            file_open = self._file_open(view)
            save_blocker = self._save_blocker(view)
            desc["seeded_file"] = self.profile.filename
            desc["file_chooser_entries"] = view.file_rows
            desc["open_file"] = _program_open_name(view, self.editor) if file_open else None
            desc["filename_selected"] = view.path_selected
            spans = self._buffer_selections(view)
            desc["selected_buffer_text"] = ("\n".join(row[4] for row in view.highlight)
                                            if spans else None)
            keys = _CARET_KEYS | _SELECT_KEYS | _DELETE_KEYS | {"return", "ctrl+o", "ctrl+s"}
            desc["buffer_keys"] = sorted(keys | {"ctrl+shift+s"} if self._can_copy(view) else keys)
            desc["file_name_keys"] = ["ctrl+a", "backspace", "delete", "return"]
            desc["file_open"] = file_open
            desc["buffer_dirty"] = view.modified
            desc["persisted_file_ends_with_newline"] = view.persisted_ends_with_newline
            desc["buffer_ends_with_newline"] = None
            desc["insertion_position"] = None
            if caret is not None:
                x, y = caret
                left, top = self.editor["caret"]["origin"]
                desc["insertion_position"] = {
                    "position_px": caret,
                    "visible_row": (y - top) // self.editor["caret"]["pitch"] + 1,
                    "at_viewport_left": x == left,
                    "source": "painted_caret" if painted is not None else "settled_placement",
                }
            desc["save_ready"] = save_blocker is None
            desc["save_blocked_by"] = save_blocker
            if file_open and self._buffer_matches(view):
                desc["buffer_ends_with_newline"] = self._buffer.endswith("\n")
                if self.navigation_satisfied(view, wire.Key(("Ctrl", "Home")),
                                             next(t for t in view.targets if t.purpose == "text-buffer")):
                    desc["caret_at_document_start"] = True
        if self.editor is None and self.intent.kind in {"submit", "search"}:
            desc["form_submitted"] = self._submitted
        if view.browser_evidence and view.browser_evidence.fields:
            desc["field_values"] = dict(view.browser_evidence.fields)
            desc["selected_field"] = view.browser_evidence.selected_field
        if view.browser_evidence is not None and any(target.role == "combobox" for target in view.targets):
            desc["choice_values"] = dict(view.browser_evidence.choices)
            desc["choice_key_help"] = (
                "Use Tab from the preceding field to focus the closed combobox. "
                "With focus on the closed combobox, use Down or Up to change its value. "
                "The combobox choice_label reports the verified value. Submit requires a closed combobox "
                "with a verified value."
            )
        return desc

    def _settled_caret(self, view):
        settled = self._placement
        if (settled is not None and _same_program_lease(settled, view)
                and self._file_open(view) and self._same_editor_frame(settled, view)):
            return settled.caret
        return None

    def _painted_caret(self, view):
        if (view.caret is not None and self._file_open(view)
                and any(target.purpose == "text-buffer" and target.identity == view.focus and target.focused
                        for target in view.targets)):
            return view.caret
        return None

    def _buffer_caret(self, view):
        return self._painted_caret(view) or self._settled_caret(view)

    def _caret_offset(self, view, text, *, settled=False):
        if not self._visible_matches(view, text):
            return None
        point = self._painted_caret(view)
        crop = view.caret_text
        if point is None and settled and self._settled_caret(view) is not None:
            point, crop = self._placement.caret, self._placement.caret_text
        if point is None:
            return None
        x, y = point
        left, top = self.editor["caret"]["origin"]
        lines = text.split("\n")
        row, remainder = divmod(y - top, self.editor["caret"]["pitch"])
        if remainder or not 0 <= row < len(lines):
            return None
        preceding = sum(len(line) + 1 for line in lines[:row])
        if x == left:
            return preceding
        if crop is None:
            return None
        line = lines[row]
        columns = [i for i in range(1, len(line) + 1)
                   if (line[:i].strip(), line[i:].strip()) == crop]
        return preceding + columns[0] if len(columns) == 1 else None

    def _buffer_selections(self, view):
        if not (view.highlight and self._file_open(view) and self._buffer_matches(view)):
            return ()
        lines = self._buffer.split("\n")
        spans = []
        previous_row = None
        for row, at_left, clipped, prefix, selected, suffix in view.highlight:
            if not 0 <= row < len(lines) or (previous_row is not None and row != previous_row + 1):
                return ()
            line = lines[row]
            base = sum(len(item) + 1 for item in lines[:row])
            # A clipped final boundary cannot distinguish a glyph edge from a
            # newline. Only a highlight continuing on the next row proves one.
            continues = row != view.highlight[-1][0]
            if clipped and not continues:
                return ()
            starts = [i for i in range(len(line) + 1) if (i == 0) == at_left and line[:i].strip() == prefix]
            ends = [j for j in range(len(line) + 1)
                    if (not continues or j == len(line)) and line[j:].strip() == suffix]
            candidates = [(base + i, base + j + int(continues)) for i in starts for j in ends
                          if (i < j or (continues and i == j)) and line[i:j].strip() == selected]
            spans = ([(start, right) for start, end in spans for left, right in candidates if end == left]
                     if previous_row is not None else candidates)
            if len(spans) != 1:
                return ()
            previous_row = row
        return tuple(spans)

    def _destination(self, key, offset, span=()):
        if offset is None:
            return None
        text = self._buffer
        start = text.rfind("\n", 0, offset) + 1
        end = text.find("\n", offset)
        if end < 0:
            end = len(text)
        if key == "ctrl+home":
            return 0
        if key == "ctrl+end":
            return len(text)
        if key == "home":
            return start
        if key == "end":
            return end
        if key == "left":
            return span[0] if span else max(0, offset - 1)
        if key == "right":
            return span[1] if span else min(len(text), offset + 1)
        if key == "up" and start:
            previous_start = text.rfind("\n", 0, start - 1) + 1
            if offset == start or previous_start == start - 1:
                return previous_start
        if key == "down" and text[end:end+1] == "\n":
            if offset == start or text[end+1:end+2] in ("", "\n"):
                return end + 1
        return None

    def _selection_destination(self, view, key):
        if key == "ctrl+a":
            return (0, len(self._buffer)) if self._buffer else None
        offset = self._caret_offset(view, self._buffer, settled=True)
        if offset is None:
            return None
        spans = self._buffer_selections(view)
        anchor = offset
        if view.highlight:
            if not spans or offset not in spans[0]:
                return None
            left, right = spans[0]
            anchor = right if offset == left else left
        destination = self._destination(key.replace("shift+", ""), offset)
        if destination is None or destination == anchor:
            return None
        return tuple(sorted((anchor, destination)))

    def navigation_satisfied(self, view, action, target):
        key = _key(action)
        if (self.editor is None or key not in _CARET_KEYS or target.purpose != "text-buffer"
                or view.focus != target.identity or not target.focused or view.highlight):
            return False
        offset = self._caret_offset(view, self._buffer, settled=True)
        return offset is not None and offset == self._destination(key, offset)

    def admit(self, session, view, action, target):
        _check(target.actionable and target.enabled, "target is disabled or not actionable")
        if isinstance(action, wire.TypeText) and (sample := view.text_sample):
            _check(target.identity == sample.control
                   and target.role in _EDIT_ROLES and target.focused
                   and (edited := edited_value(sample.value, sample.selection, action.text)) is not None
                   and edited != sample.value,
                   "editing needs bounded focused text and selection")
            return
        key = _key(action)
        if self.editor is None:
            self._admit_browser(session, view, action, target)
            return
        window = view.program_window
        _check(window is not None, "no active Program drawable")
        dialog = window.dialog
        if key == "ctrl+shift+s":
            _check(not dialog and self._can_copy(view), "Save As needs the unchanged source file")
        if key == "ctrl+s" or target.purpose in {"save-file", "save-copy"} or (key == "return" and dialog and view.title == "Save As"):
            blocker = self._save_blocker(view)
            _check(blocker is None, f"save blocked by {blocker}")
        if key == "return" and dialog and view.title == "Open Files":
            _check(view.selection in self.profile.seeds, "open needs a selected seed row")
        if isinstance(action, wire.Click):
            return
        _check(view.focus == target.identity and target.focused, "action needs current target focus")
        if isinstance(action, wire.TypeText):
            _check(target.role in _EDIT_ROLES, "text needs an editable control")
            if target.purpose == "text-buffer":
                _check(self._buffer_matches(view) and
                       (self._buffer_selections(view) if view.highlight else
                        self._caret_offset(view, self._buffer, settled=True) is not None),
                       "text buffer needs a verified caret or selection")
            if target.purpose == "file-path":
                name = (view.field or "") + action.text if not view.path_selected else action.text
                _check(_program_filename(name), "invalid proposed filename")
            return
        allowed = not dialog and key in {"ctrl+o", "ctrl+s", "ctrl+shift+s"}
        if target.purpose == "file-path":
            allowed = (key == "return" or (key == "ctrl+a" and bool(view.field))
                       or (key in _DELETE_KEYS and view.path_selected))
        if target.purpose == "file-row":
            allowed = key == "return"
        if target.purpose == "text-buffer":
            span = self._buffer_selections(view)
            offset = self._caret_offset(view, self._buffer, settled=True)
            allowed |= (self._buffer_matches(view) and
                        ((key in _SELECT_KEYS and self._selection_destination(view, key) is not None) or
                         (key in _CARET_KEYS and (not view.highlight or span)
                          and self._destination(key, offset, span[0] if span else ()) is not None) or
                         (key in _DELETE_KEYS and bool(span)) or
                         (key == "return" and (bool(span) if view.highlight else offset is not None))))
        _check(allowed, "key chord has no verified effect for the focused control")

    def effect(self, before, after, action, target):
        if isinstance(action, wire.TypeText) and (before.text_sample is not None or after.text_sample is not None):
            if (before.text_sample is not None and after.text_sample is not None
                    and before.text_sample.control == target.identity and before.rung == after.rung
                    and before.geometry == after.geometry
                    and _same_drawable(before.program_window, after.program_window)):
                return text_effect(before.text_sample, after.text_sample, action.text, field=before.rung == "CDP")
            return None
        if self.editor is not None:
            return self._editor_effect(before, after, action, target)
        if before.rung == "VE":
            if isinstance(action, wire.Click) and after.selection == target.identity != before.selection:
                return "painted-target-selection"
            return None
        return self._browser_effect(before, after, action, target)

    def _filter_control(self, view):
        names = {normalise_label(label) for label in self.intent.values[:1]}
        toggles = [target for target in view.targets if target.purpose == "list-toggle" and target.enabled]
        exact = [target for target in toggles if normalise_label(target.name) in names]
        related = [target for target in toggles if any(mentions(target.name, label) for label in names)]
        matches = exact or related
        return matches[0] if len(matches) == 1 else None

    def _form_values(self, view, trigger=None):
        evidence = view.browser_evidence
        if evidence is None:
            return None
        values = {**dict(evidence.fields), **dict(evidence.choices)}
        controls = [target for target in view.targets
                    if target.enabled and target.purpose in {"form-field", "form-choice"}
                    and target.role not in {"option", "radio"}]
        controls.extend(Target(identity, "radiogroup", label, box, actionable=False)
                        for identity, label, box in evidence.choice_groups)
        if trigger is not None and evidence.forms:
            x, y, w, h = trigger.box
            forms = [box for _, box in evidence.forms if _contains(box, x + w // 2, y + h // 2)]
            if len(forms) != 1:
                return None
            controls = [target for target in controls if _contains(
                forms[0], target.box[0] + target.box[2] // 2, target.box[1] + target.box[3] // 2)]
        if self.intent.labels:
            wanted = dict(zip(map(normalise_label, self.intent.labels), self.intent.values))
            if len(wanted) != len(self.intent.values):
                return None
            names = [normalise_label(target.name) for target in controls]
            if any(names.count(label) != 1 for label in wanted):
                return None
            controls = [target for target in controls if normalise_label(target.name) in wanted]
            expected = [wanted[normalise_label(target.name)] for target in controls]
        else:
            expected = self.intent.values
        if len(controls) != len(expected):
            return None
        observed = tuple(values.get(target.identity) for target in controls)
        if any(not isinstance(value, str) or not value.strip() or target.expanded is True
               or (normalise_label(value) != normalise_label(wanted) if target.role in {"combobox", "radiogroup"}
                   else value != wanted)
               for target, value, wanted in zip(controls, observed, expected, strict=True)):
            return None
        return tuple((target.role, value) for target, value in zip(controls, observed, strict=True))

    def _admit_browser(self, session, view, action, target):
        click = isinstance(action, wire.Click)
        if view.rung == "VE":
            _check(click and self.intent.kind == "tile", "pixel input requires a grounded tile click")
        else:
            _check(view.rung == "CDP" and view.browser_evidence is not None, "browser AX evidence unavailable")
            if not click:
                _check(view.focus == target.identity and target.focused, "action needs current target focus")
                if isinstance(action, wire.TypeText):
                    _check(target.purpose == "form-field", "typing needs a focused editable browser field")
                else:
                    key = _key(action)
                    _check(key in _FOCUS_KEYS
                           or target.role == "combobox" and key in _CHOICE_KEYS
                           or target.purpose == "form-field" and key in {"return", "backspace", "delete", "ctrl+a"},
                           "key chord has no verified effect for the focused browser control")
        key = _key(action)
        if self.intent.kind == "submit" and (target.purpose == "browser-control" and click or key == "return"
                                               and target.purpose == "form-field"):
            form = self._form_values(view, target)
            _check(form is not None, "form fields or selected choices do not match the request")
            _check(form != self._submitted_form, "requested form values were already submitted")
        baseline = None
        if (click and target.purpose not in {"form-field", "form-choice"}
                or key == "return" and target.purpose == "form-field"):
            capture = self.owned.frame()
            _bound(session, capture, view)
            baseline = read_browser_store(self.owned, session, self.request, self.row, capture)
        self._before_store = baseline
        self._commit = self._commit_context = None

    @staticmethod
    def _containers(evidence, roles):
        rows = {identity: text for identity, role, text in evidence.containers if role in roles}
        if evidence.results and roles & {"list", "table", "grid", "feed"}:
            rows.setdefault(*evidence.results)
        if evidence.detail and roles & {"status", "alert", "heading", "dialog", "region", "article", "tabpanel"}:
            rows.setdefault(*evidence.detail)
        return rows

    def _result_rows(self, evidence):
        return self._containers(evidence, {"list", "table", "grid", "feed", "article", "region", "group"})

    def _feedback(self, evidence):
        return self._containers(evidence, {"status", "alert", "heading", "dialog", "region", "article", "tabpanel"})

    @staticmethod
    def _changed_containers(old, new):
        return [text for identity, text in new.items() if normalise_label(text)
                and normalise_label(old.get(identity, "")) != normalise_label(text)]

    def _opened_item(self, old, new, name):
        return any(mentions(text, name) and not mentions(old.get(identity, ""), name)
                   for identity, text in new.items() if old.get(identity) != text)

    def _results_changed(self, before, after, *, require_existing=True):
        old = self._result_rows(before)
        name = self.intent.values[1]
        return any((not require_existing or identity in old) and mentions(text, name)
                   and normalise_label(old.get(identity, "")) != normalise_label(text)
                   for identity, text in self._result_rows(after).items())

    def _browser_effect(self, before, after, action, target):
        old, new = before.browser_evidence, after.browser_evidence
        if (before.rung != "CDP" or after.rung != "CDP" or old is None or new is None
                or old.publication != before.publication
                or new.publication != after.publication or not _same_program_lease(before, after, dispatched=1)
                or before.geometry != after.geometry or old.frame.binding != new.frame.binding
                or old.frame.seq >= new.frame.seq or before.publication.generation >= after.publication.generation):
            return None
        current = next((item for item in after.targets if item.identity == target.identity
                        and (item.role, item.name, item.purpose) == (target.role, target.name, target.purpose)), None)
        click, key = isinstance(action, wire.Click), _key(action)
        focused = current is not None and after.focus == current.identity and current.focused
        fields = dict(old.fields)
        if key == "ctrl+a" and target.purpose == "form-field":
            other_fields = {identity: value for identity, value in old.fields if identity != target.identity}
            current_fields = {identity: value for identity, value in new.fields if identity != target.identity}
            if (focused and target.focused and other_fields == current_fields
                    and new.selected_field == target.identity and old.selected_field != new.selected_field):
                return "visible-buffer-selection"
        elif isinstance(action, wire.TypeText) or key in {"backspace", "delete"}:
            if not (focused and target.focused and target.identity in fields):
                return None
            original = fields[target.identity]
            if original is None:
                return None
            changed = dict(new.fields).get(target.identity)
            if isinstance(action, wire.TypeText):
                end = len(original)
                span = (0 if old.selected_field == target.identity else end, end)
                valid = exact_edit(original, changed, span, action.text)
            elif old.selected_field == target.identity:
                valid = changed == ""
            else:
                valid = isinstance(changed, str) and len(changed) == len(original) - 1 and any(
                    original[:i] + original[i+1:] == changed for i in range(len(original)))
            if valid and changed != original and {**fields, target.identity: changed} == dict(new.fields):
                return "structured-field-value"
        elif current is not None and target.purpose == "list-toggle" and click:
            if (type(target.checked) is bool and current.checked is not target.checked
                    and type(current.checked) is bool and self._results_changed(old, new)):
                if self.intent.kind == "filter" and target == self._filter_control(before):
                    self._filter = (after, current.identity) if current.checked else None
                return "structured-filter-list-change"
        elif (click or key in _CHOICE_KEYS) and target.purpose == "form-choice" and current is not None:
            if old.fields == new.fields and (focused and (click or target.focused) or click and target.role in {"option", "radio"}):
                old_choices, new_choices = dict(old.choices), dict(new.choices)
                previous, selected = old_choices.get(target.identity), new_choices.get(target.identity)
                if previous is not None and selected is not None and previous != selected:
                    return "structured-choice-selection"
                if any(type(was) is bool and type(now) is bool and was != now
                       for was, now in ((target.checked, current.checked), (target.selected, current.selected))):
                    return "structured-choice-selection"
                if target.role == "radio":
                    owner = _radio_owner(target, old.choice_groups)
                    previous = old_choices.get(owner)
                    if (owner and owner == _radio_owner(current, new.choice_groups)
                            and previous is not None and previous != target.name and new_choices.get(owner) == target.name):
                        return "structured-choice-selection"
                if type(target.expanded) is bool and type(current.expanded) is bool and target.expanded != current.expanded:
                    return "structured-choice-expanded"
                if focused and after.focus != before.focus:
                    return "structured-field-focus"
        elif click and target.purpose == "form-field":
            if focused and before.focus != after.focus:
                return "structured-field-focus"
        elif key in _FOCUS_KEYS:
            if after.focus and before.focus != after.focus:
                return "structured-focus"
        elif click or key == "return":
            kind = self.intent.kind
            if kind == "submit":
                form = self._form_values(before, target)
                if (form is not None and form == self._form_values(after, target)
                        and self._changed_containers(self._feedback(old), self._feedback(new))):
                    return "structured-form-store-check"
            if kind in {"search", "filter"}:
                if click and mentions(target.name, self.intent.values[1]) and self._opened_item(
                        self._feedback(old), self._feedback(new), self.intent.values[1]):
                    return "structured-list-detail"
                if kind == "search" and self._query_matches(new) and self._results_changed(old, new, require_existing=False):
                    self._submitted = True
                    return "form-submitted"
            if click and kind == "move" and old.lanes != new.lanes:
                return "structured-document-change"
        return None

    def _query_matches(self, evidence):
        value = normalise_label(self.intent.values[0])
        return sum(isinstance(text, str) and normalise_label(text) == value
                   for _, text in evidence.fields) == 1

    def _browser_expected(self, before, view, target, effect, value, previous):
        if effect == "structured-list-detail" and self.intent.kind == "search":
            had_record = isinstance(previous, dict) and "openRecord" in previous
            if had_record or isinstance(value, dict) and "openRecord" in value:
                # A delayed query write can change the store before the record commits.
                record = value.get("openRecord") if isinstance(value, dict) else None
                if (not isinstance(record, str) or not record.strip()
                        or had_record and record == previous["openRecord"]):
                    return False
        return (value is not None and not same_readback(value, previous)
                and self._browser_ui_expected(before, view, target, effect))

    def _browser_ui_expected(self, before, view, target, effect):
        if not _same_program_lease(before, view, dispatched=1):
            return False
        kind, values = self.intent.kind, self.intent.values
        if kind == "tile":
            tile = self._tile_goal(view)
            return (before.rung == view.rung == "VE" and effect == "painted-target-selection"
                    and tile == target.identity == view.selection and before.selection != tile)
        old, new = before.browser_evidence, view.browser_evidence
        if before.rung != "CDP" or view.rung != "CDP" or old is None or new is None:
            return False
        if kind == "submit" and effect in {"structured-form-store-check", "committed-form-submit"}:
            expected = self._form_values(before, target)
            return (expected is not None and expected == self._form_values(view, target)
                    and bool(self._changed_containers(self._feedback(old), self._feedback(new))))
        if kind == "move" and effect == "structured-document-change":
            subject, source, destination = map(normalise_label, values)

            def stages(evidence):
                return [normalise_label(stage) for stage, contents in evidence.lanes if mentions(contents, subject)]

            current = stages(new)
            container = self._containers(old, {"listitem", "row", "article"}).get(target.container, "")
            if stages(old) != [source] or not (mentions(target.name, subject) or mentions(container, subject)):
                return False
            if current == [destination]:
                return True
            # A clipped lane can be corroborated by newly visible feedback
            # identifying both the subject and destination of the departed card.
            return (not current and not any(item.identity == target.identity for item in view.targets)
                    and any(mentions(text, subject) and mentions(text, destination)
                            for text in self._changed_containers(self._feedback(old), self._feedback(new))))
        if kind not in {"search", "filter"} or effect != "structured-list-detail":
            return False
        name = values[1]
        matches = [item for item in before.targets if item.enabled and mentions(item.name, name)
                   and item.purpose not in {"form-field", "form-choice", "list-toggle"}]
        if (matches != [target] or not any(mentions(text, name) for text in self._result_rows(old).values())
                or not self._opened_item(self._feedback(old), self._feedback(new), name)):
            return False
        if kind == "search":
            return self._query_matches(old) and self._query_matches(new)
        toggle = self._filter_control(view)
        return (self._filter is not None and toggle is not None and toggle.checked is True
                and self._filter[1] == toggle.identity
                and _same_program_lease(self._filter[0], view, dispatched=None))

    @staticmethod
    def _tile_position(identity):
        match = re.fullmatch(r"tile-r(\d+)-c(\d+)", identity or "")
        return (int(match[1]), int(match[2])) if match else None

    def _tile_goal(self, view):
        if len(self.intent.values) != 3:
            return None
        wanted, direction, reference = self.intent.values
        offsets = {"left of": ((0, -1),), "right of": ((0, 1),), "above": ((-1, 0),),
                   "below": ((1, 0),), "beside": ((0, -1), (0, 1))}
        tiles = {self._tile_position(item.identity): item for item in view.targets
                 if self._tile_position(item.identity) is not None}
        candidates = set()
        for (row, column), item in tiles.items():
            if not _pattern_matches(item.name, reference):
                continue
            for dy, dx in offsets.get(direction, ()):
                neighbor = tiles.get((row + dy, column + dx))
                if neighbor is not None and _pattern_matches(neighbor.name, wanted):
                    candidates.add(neighbor.identity)
        return next(iter(candidates)) if len(candidates) == 1 else None

    def commit_browser_goal(self, session, capture, before, settled, target, effect):
        if self.editor is not None or effect not in {
                "painted-target-selection", "structured-form-store-check", "structured-list-detail",
                "structured-document-change"}:
            return capture, settled, effect, 0
        baseline = self._before_store
        if (baseline is None or baseline.publication != before.publication
                or baseline.frame.binding != capture.frame.binding or baseline.frame.seq >= capture.frame.seq):
            raise UnsettledAction("browser completion lacks a bound pre-action sample")
        if before.geometry != settled.geometry or not self._browser_ui_expected(before, settled, target, effect):
            raise UnsettledAction("browser UI does not show the requested effect")
        reads = 0
        observed_record = False
        for capture, sample in self._browser_store_frames(session, capture, timeout=BROWSER_READBACK_TIMEOUT_S):
            reads += 1
            if sample.publication != capture.publication or sample.frame != capture.frame:
                raise UnsettledAction("browser readback sample is foreign or stale")
            observed_record |= sample.value is not None
            if not self._browser_expected(before, settled, target, effect, sample.value, baseline.value):
                continue
            current = self.read(session, capture)
            _bound(session, capture, current)
            confirmed = read_browser_store(self.owned, session, self.request, self.row, capture)
            if confirmed.publication != capture.publication or confirmed.frame != capture.frame:
                raise UnsettledAction("browser readback sample is foreign or stale")
            if confirmed.value is None:
                raise UnsettledAction("browser confirmation snapshot unavailable")
            if (not _same_program_lease(settled, current) or settled.geometry != current.geometry
                    or not same_readback(confirmed.value, sample.value)
                    or not self._browser_expected(before, current, target, effect, confirmed.value, baseline.value)
                    or self.owned.frame() != capture):
                raise UnsettledAction("committed browser readback no longer joins the observed effect")
            self._commit = confirmed
            self._commit_context = (before, target, effect, baseline.value)
            self._submitted = True
            if effect == "structured-form-store-check":
                self._submitted_form = self._form_values(before, target)
                effect = "committed-form-submit"
            return capture, current, effect, reads + 2
        if not observed_record:
            raise UnsettledAction("browser readback snapshot unavailable")
        raise UnsettledAction("committed browser readback does not verify the requested effect")

    def _browser_store_frames(self, session, capture, *, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            previous = capture
            capture = self.owned.frame(fresh=True)
            _check(capture.frame.seq > previous.frame.seq
                   and capture.publication.generation > previous.publication.generation
                   and capture.frame.binding == previous.frame.binding,
                    "browser readback did not follow the settled publication")
            yield capture, read_browser_store(self.owned, session, self.request, self.row, capture)
            time.sleep(min(.25, max(0, deadline - time.monotonic())))

    def _editor_saved(self, before, after, name, effect):
        if (after.modified or _program_open_name(after, self.editor) != name
                or after.persisted_text != self._buffer or not self._buffer_matches(after)):
            return None
        expected = dict(before.program_files)
        expected[name] = self._buffer
        if dict(after.program_files) != expected or after.program_files == before.program_files:
            return None
        self._saved = after
        self._placement = self._typed_path = None
        return effect

    def _editor_transition(self, before, after, key, click, target):
        if (not _same_program_lease(before, after, dispatched=None)
                or after.publication.control_epoch <= before.publication.control_epoch):
            return None
        if after.program_window.dialog and not before.program_window.dialog:
            if after.program_files != before.program_files:
                return None
            if key == "ctrl+shift+s" and after.title == "Save As" and self._can_copy(before):
                return "save-as-dialog-open"
            if (key == "ctrl+o" or (click and target.purpose == "open-file")) and after.title == "Open Files":
                return "file-chooser-open"
        if before.program_window.dialog and not after.program_window.dialog:
            if (before.title == "Save As" and (key == "return" or (click and target.purpose == "save-copy"))
                    and self._can_save(before)):
                return self._editor_saved(before, after, before.field, "persisted-program-copy")
            if before.title == "Open Files" and (key == "return" or (click and target.purpose == "open-seed")):
                name = before.selection
                text = dict(after.program_files).get(name)
                if (name in before.file_rows and after.program_files == before.program_files
                        and self.loaded_seed(after, name, text)):
                    self._buffer, self._source_file = text, name
                    self._saved = self._placement = self._typed_path = None
                    return "file-visible-in-buffer"
        return None

    def _editor_effect(self, before, after, action, target):
        if before.program_window is None or after.program_window is None:
            return None
        key = _key(action)
        click = isinstance(action, wire.Click)
        if not _same_drawable(before.program_window, after.program_window):
            return self._editor_transition(before, after, key, click, target)
        if not _same_program_lease(before, after, dispatched=1):
            return None
        old_file = _program_open_name(before, self.editor)
        if key == "ctrl+s" or (click and target.purpose == "save-file"):
            if self._can_save(before) and old_file is not None:
                return self._editor_saved(before, after, old_file, "persisted-program-bytes")
            return None
        if click and target.purpose == "file-row":
            if (after.selection == target.name != before.selection and after.file_rows == before.file_rows
                    and after.program_files == before.program_files):
                return "visible-file-selection"
            return None
        if target.purpose == "file-path" and after.focus == target.identity:
            if (before.title, before.program_files) != (after.title, after.program_files):
                return None
            if isinstance(action, wire.TypeText):
                name = action.text if before.path_selected else (before.field or "") + action.text
                if _program_filename(name) and after.field == name != before.field and not after.path_selected:
                    self._typed_path = after
                    return "visible-filename-replacement" if before.path_selected else "visible-filename-insert"
            if key == "ctrl+a" and after.path_selected and not before.path_selected and after.field == before.field:
                return "visible-filename-selection"
            if key in _DELETE_KEYS and before.path_selected and before.field and after.field == "":
                self._typed_path = None
                return "visible-filename-delete"
            if click and after.field == before.field and (after.focus != before.focus or after.path_selected):
                return "visible-control-focus"
            return None
        if (target.purpose != "text-buffer" or after.focus != target.identity or not self._file_open(before)
                or not self._file_open(after) or old_file != _program_open_name(after, self.editor)
                or after.program_files != before.program_files or not self._buffer_matches(before)):
            return None
        old_offset = self._caret_offset(before, self._buffer, settled=True)
        old_span = self._buffer_selections(before)
        if after.content == before.content and key in _SELECT_KEYS:
            expected = self._selection_destination(before, key)
            if (expected is not None and after.highlight != before.highlight
                    and self._buffer_selections(after) == (expected,)):
                self._placement = after
                return "visible-buffer-selection"
            return None
        if click or key in _CARET_KEYS:
            moved = after.caret is not None and after.caret != self._buffer_caret(before)
            if after.content != before.content or after.highlight or not after.caret:
                return None
            if click:
                if not (moved or after.focus != before.focus):
                    return None
            elif (not moved or (before.highlight and not old_span) or
                  (destination := self._destination(key, old_offset, old_span[0] if old_span else ())) is None
                  or self._caret_offset(after, self._buffer) != destination):
                return None
            self._placement = after
            return "caret-position"
        if after.highlight or after.caret is None or (before.highlight and not old_span):
            return None
        text = action.text if isinstance(action, wire.TypeText) else "\n" if key == "return" else ""
        if not (text or (key in _DELETE_KEYS and old_span)):
            return None
        if old_span:
            start, end = old_span[0]
        elif old_offset is not None:
            start = end = old_offset
        else:
            return None
        edited = self._buffer[:start] + text + self._buffer[end:]
        if (not after.modified or edited == self._buffer or self._caret_offset(after, edited) != start + len(text)
                or (after.content == before.content and text != "\n")):
            return None
        self._buffer = edited
        self._placement = after
        if old_span:
            return "visible-buffer-replacement" if text else "visible-buffer-delete"
        return "visible-buffer-insert" if text != "\n" else "visible-line-break"


def _pattern_matches(name, requested):
    pattern = normalise_label(name).partition(" tile")[0]
    # Match the adjective and its regular past-participle form.
    return mentions(pattern, requested) or mentions(pattern, requested + ("d" if requested.endswith("e") else "ed"))


def normalise_label(text):
    return " ".join(text.casefold().split())


def mentions(text, label):
    label = normalise_label(label)
    return bool(label and re.search(r"(?<!\w)" + re.escape(label) + r"(?!\w)", normalise_label(text)))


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
