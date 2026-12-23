"""Private stdio transport authority and serialized native session lifecycles."""

from collections import Counter, deque
from collections.abc import Mapping
from concurrent.futures import FIRST_COMPLETED, Future, TimeoutError, wait
from contextlib import ExitStack, closing, contextmanager, nullcontext
from contextvars import copy_context
from copy import deepcopy
from dataclasses import dataclass, replace
from functools import partial
from hashlib import sha256
import json
import math
import os
from pathlib import Path
from queue import SimpleQueue
import re
from select import POLLIN, poll
import shutil
import sqlite3
import stat
import sys
from threading import Event, Lock, RLock, Thread, Timer, get_ident
import time
from types import SimpleNamespace
from tempfile import mkdtemp
from uuid import uuid4
import weakref

from contracts import wire
from standpoint.computer_use import (
    SurfaceView, _prepare, _program_window, _proposal_digest, _same_drawable, _visual_strokes,
    cancel_frame, cancel_native_frame, describe_native_frame, native_status, validate_proposal_reply,
)
from standpoint.control import (
    BOUND, CAPABILITIES, LAUNCH_LIST, OBSERVE, OBSERVATION_SCHEMAS, PROPOSE, RECEIVER_OBSERVATION, SESSION, SESSION_CLOSE,
    SESSION_LIST, SESSION_OPEN, SESSION_RESUME, WAIT_VERIFY, ControlLease, Dispatcher, LaneIdentity, Outcome,
    RequestStore, _OBSERVATION_EXPIRY, _hold, _opaque_proposal_refusal, _past_result, _reply as _control_reply,
    _request_scale, _transient_context_read, _unbound, _unsent_refusal, _without_view, canonical,
)
from standpoint.decision_source import SuppliedDecision
from standpoint.effects import (
    _EffectProof, TextSample, box_in_bounds, crop_sha256, delivery_evidence, exact_edit, text_effect, verification_result,
)
from standpoint.protocol import (
    REQUEST, RUN, RUN_INPUT, RUN_TOOL, InvalidRequest, OperationRegistry, RunOperation, _CONTRACTS, _ENVELOPE,
    _canonical_op, _schema_key, chord, clipboard_action, negotiated_run, program_ax_state, remedy,
    validate, validate_run, visual_text,
)
from standpoint.observation import (
    BROWSER_FIRST_PAINT_PENDING, BROWSER_VISUAL_PENDING, CLICK_AT_FALLBACK, CLIPBOARD_EFFECTS, DESCRIPTION_LIMIT,
    POINTER_ACTIONS, RASTER_ACTIONS,
    SCHEMA as OBSERVATION_SCHEMA, TARGET_PAGE_SCHEMA, TEXT_PAGE_SCHEMA, TEXT_RECEIVER_EFFECTS, TEXT_RECEIVER_LIMITS,
    ObservationEvidence,
    compact_browser_tabs, observation_expiry, observation_remaining_ns, public_observation,
    public_target, _edit_witness, _program_witness, _read_program_witness,
)
from standpoint.discovery import BrowserInventory, InvalidCursor, PreparedVmInventory, ProgramInventory, _account_root
from standpoint.prepared_vm import (
    PreparedVmError, PreparedVmHandle, _NativeSerial, _SerialConsole, _registration, serial_action_allowed, serial_provider,
)
from standpoint.program import (
    LaunchUnavailable, ParentDeadline, ProgramActionRefused, ProgramControls, _EDITOR_STARTUP_SECONDS,
    _PROGRAM_REFUSALS, _RESIDENT_PROGRAM_REFUSALS,
    WINDOW_CHANGED, _editor_startup_limitation, _dispatch_span, _dispatch_trace, _editor_startup_unready,
    _focused_filename, _process_stat, _save_as_enter_focus, _save_as_window, _save_delta,
    _execute_edit, bounded_child, open_program, program_interaction,
    program_reply, program_window, program_window_key, select_program_window, startup_successor,
)
from standpoint.runtime_identity import NativeRuntimeError
from standpoint.session import DisplayRangeExhausted, LaunchPrerequisiteError, digest, json_bytes, require


FACADE_SECONDS = 15
_SHUTDOWN_SECONDS = 30
MAX_OPEN_SESSIONS = 16
# A connection can replay its last 256 admitted request IDs. A trim batch may retain
# older replies briefly. In-flight work and the live open/current proposal stay pinned.
_REPLAY_REQUESTS = 256
_JOURNAL_BATCH = 32
_EVIDENCE_NAME = re.compile(r"[a-f0-9]{64}\.(?:json|png)")
_TRANSPORT_NAME = re.compile(r"transport-[a-f0-9]{32}")
_TRANSPORT_OWNER = "transport-owner.json"
_TRANSPORT_SHUTDOWN = "transport-shutdown.json"
_TRANSPORT_DATABASE = "requests.sqlite"
_TRANSPORT_DB_FILES = frozenset({_TRANSPORT_DATABASE, _TRANSPORT_DATABASE + "-wal", _TRANSPORT_DATABASE + "-shm"})
_REVALIDATION_RESERVE = 1.0
_ORIGINAL_OPERATIONS = {SESSION_OPEN, OBSERVE, PROPOSE, SESSION_RESUME, SESSION_CLOSE}
_TIMEOUT = {"type": "integer", "minimum": 0, "maximum": 30000}
_OCR_LANGUAGES = {
    "type": "array", "minItems": 1, "maxItems": 4, "uniqueItems": True,
    "description": "Ordered Tesseract language IDs. Omit to use the installed defaults.",
    "items": {"type": "string", "pattern": r"^(?!(?:osd|equ)(?![\s\S]))[a-z]{3}(?:_[a-z]{2,5}){0,2}(?![\s\S])"},
}
_REGION_KEYS = ("x", "y", "w", "h")
# Click roles the native Program inventory publishes (atspi.rs click_role).
_SUCCESSOR_CLICK_ROLES = frozenset({"button", "togglebutton", "menuitem", "row"})
_REGION = _CONTRACTS.resolve({"$ref": "decision-v1.schema.json#/$defs/Region"})
_POINT = _CONTRACTS.resolve({"$ref": "decision-v1.schema.json#/$defs/Point"})
_SCROLL_DELTA = _CONTRACTS.resolve({"$ref": "decision-v1.schema.json#/$defs/ScrollDelta"})
_VISUAL_TEXT = _CONTRACTS.resolve({"$ref": "decision-v1.schema.json#/$defs/VisualText"})
_HOLD = _CONTRACTS.resolve({"$ref": "decision-v1.schema.json#/$defs/Hold"})
_KEYSYM = _CONTRACTS.resolve({"$ref": "decision-v1.schema.json#/$defs/OwnedKeysym"})
_ID = _CONTRACTS.resolve({"$ref": "#/$defs/Id"})
# A dynamic observe reads Browser text against the current view instead of taking a new one.
_TEXT_FIELDS = {
    "container": _ID | {
        "description": 'With include ["text"], the ID of a target of the current view inside the pane to read. '
                       "The pane is the container of the Run page waits. Omit it for the whole page."},
    "page": {"type": "integer", "minimum": 1, "maximum": 4096, "description":
             'With include ["text"], the page of the text, from 1. Page 1 starts a reading. Any later page ends it '
             "with text_changed if the text is no longer the one that page 1 had."},
}
_TEXT_ROOM_SECONDS = .5
_VIEW_FIELDS = ("include", "ocr_languages", *_TEXT_FIELDS)
_DRAWABLE_KEYS = ("host", "session", "xid", "pid", "start_time")
_WINDOW_KEYS = (*_DRAWABLE_KEYS, "geometry_epoch", "width", "height")
_FRAME_KEYS = (*_WINDOW_KEYS, "frame_id", "sequence", "sha256", "control_epoch")
_WINDOW_SHORTCUTS = ("ctrl+n", "ctrl+shift+n")
_CONTROL_WAKE_SPANS = {"ax_control_probe", "ax_control_event", "ax_control_fallback"}
_SUCCESSOR_RECAPTURE_S = 2.0
_PROGRAM_BUSY_RETRY_SECONDS = 1.5
_PROGRAM_BUSY_PAUSE = 0.02
# The private V1 shadow of legacy semantic clicks. The profile is off: an
# observation never reaches a reply, the request journal or published evidence.
_SHADOW_SCHEMA = "standpoint.legacy.shadow/v1"
_SHADOW_FACTS = frozenset({"region", "cold_sha256", "pressed_sha256", "hover", "cold_ns", "pressed_ns", "ack_ns"})
_SHADOW_PIXELS = 1 << 18
_SHADOW_RUNS = 1024
_SHADOW_LEDGER = 64
_SHADOW_FOCUS_PAD = 8
_SHADOW_EXTRA_SAMPLES = 8
# AT-SPI CHECKED, EXPANDED and SELECTED. Pointer motion alone can set SELECTED on a menu item.
_AX_CHECKED, _AX_EXPANDED, _AX_SELECTED = 1 << 4, 1 << 10, 1 << 23
# A Lab observer may supply extra raw samples of the same action here as
# (metadata, rgb, begin_ns) rows. A release has none and takes no extra capture.
_LEGACY_SHADOW_SAMPLER = None
# The observer's sample clock is CLOCK_MONOTONIC, as the native ACK clock is.
_shadow_clock, _shadow_cost_clock = time.monotonic_ns, time.perf_counter_ns
_NEXT_ACTION = {
    "ACCEPTED": "wait_original", "HOLD": "wait_original", "REQUEST_ID_CONFLICT": "reconcile_request",
    "STALE_FRAME": "observe", "STALE_WINDOW": "observe",
    "UNSUPPORTED_CAPABILITY": "inspect_actions", "NO_LEASE": "inspect_session",
    "UNPROVED": "inspect_session", "INPUT_UNCERTAIN": "inspect_session", "UNCERTAIN_OUTCOME": "inspect_session",
}


def _caret_content_sha256(rgb, width, box, caret):
    x, y, w, h = box
    cx, cy, cw, ch = caret
    hashed = sha256()
    view = memoryview(rgb)
    zeros = bytes(cw * 3)
    for row in range(h):
        offset = ((y + row) * width + x) * 3
        pixels = view[offset:offset + w * 3]
        if cy <= row < cy + ch:
            hashed.update(pixels[:cx * 3])
            hashed.update(zeros)
            hashed.update(pixels[(cx + cw) * 3:])
        else:
            hashed.update(pixels)
    return hashed.hexdigest()


def _held(action):
    """The members of a hold. A minimal action has them beside its kind."""
    return action.get("hold", action) if action["kind"] == "hold" else {}


def _reason(value, fallback):
    return value if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*", value) else fallback


@contextmanager
def _program_exit_wake(window):
    """Keep the original modal process pinned across delivery and exit."""
    fd = None
    try:
        _, pid, birth = window.drawable
        _process_stat(pid, birth)
        fd = os.pidfd_open(pid)
        _process_stat(pid, birth)
        ready = poll()
        ready.register(fd, POLLIN)
    except (AttributeError, OSError, ValueError):
        ready = None
    try:
        yield ready
    finally:
        if fd is not None:
            os.close(fd)


def _with_error_detail(reply, supplied=None):
    code = reply["code"]
    if reply["ok"] and code in {"OK", "SETTLED", "ACCEPTED"}:
        return reply
    detail = dict(supplied or reply.get("error_detail") or {})
    delivery = reply["result"].get("delivery") or {}
    detail.setdefault("stage", reply["op"])
    fallback = _reason(delivery.get("reason"), code.lower())
    reason = detail.get("reason")
    named_option = (code == "REFUSED" and detail["stage"] == "browser_input"
                    and fallback in _BROWSER_OPTION_REFUSALS and isinstance(reason, str)
                    and re.fullmatch(rf'{fallback} "(?:[^"\\\x00-\x1f]|\\[a-z"\\0-9])*"', reason))
    detail["reason"] = reason if named_option else _reason(reason, fallback)
    action = _NEXT_ACTION.get(code) or (remedy(code) or {}).get("next_action", "inspect_session")
    if code == "UNPROVED" and "next_context" in reply["result"]:
        action = "observe"
    if detail["stage"] in {"browser_input", "browser_observe"}:
        action = detail.pop("next_action", reply.get("next_action", reply["result"].get("next_action", action)))
        return reply | {"error_detail": detail, "next_action": action}
    detail.setdefault("next_action", reply["result"].get("next_action", action))
    if (reply["op"] == SESSION_OPEN and code not in {"CANCELLED", "CLEANUP_UNPROVED", "HOLD"}
            and detail["next_action"] == _launch_recovery(detail["reason"])):
        return reply | {"error_detail": detail, "next_action": detail["next_action"]}
    return reply | {"error_detail": detail}


def _no_lease(reason, next_action="inspect_session", *, next_context=None):
    result = {"next_context": next_context} if next_context is not None else {}
    return Outcome(False, "NO_LEASE", result, error_detail={"reason": reason, "next_action": next_action})


def _capacity_hold(stage, reason):
    return _hold(stage, reason, remedy(reason)["next_action"])


def _reply(request, sha, outcome):
    reply = _control_reply(request, sha, outcome)
    if not outcome.ok:
        reply["result"].update({key: deepcopy(value) for key, value in outcome.result.items()
                           if key in {"proposal_id", "observation_id", "status", "delivery", "effect", "goal",
                                      "evidence_levels", "decision_sha256", "planner_calls", "original_request_id",
                                      "next_action", "next_context", "windows", "changed"}})
        if "next_context" in reply["result"] and "observation" in outcome.result:
            reply["result"]["observation"] = deepcopy(outcome.result["observation"])
    action = (reply["error_detail"]["next_action"] if outcome.code == "HOLD"
              else _NEXT_ACTION.get(outcome.code))
    if action is not None and (isinstance(request, _FacadeRequest) or "original_request_id" in request["args"]
                               or outcome.code in {"ACCEPTED", "UNPROVED", "UNSUPPORTED_CAPABILITY"}):
        detail = outcome.error_detail or {}
        reply["result"].setdefault("next_action", detail.get("next_action", action))
    return _with_error_detail(reply, outcome.error_detail if outcome.code != "HOLD" else None)


class _TimedRequest(dict):
    """Carry the response deadline and claim ownership outside the journaled request body."""

    owns_claim = False


class _FacadeRequest(_TimedRequest):
    """The rendering preference does not change the digest of a normalized action."""


class _FacadeRegistry(OperationRegistry):
    """Extend the task-free registry while the provisioned lanes keep their own contracts."""

    def __init__(self, handlers):
        super().__init__(handlers)
        include = deepcopy(self._operations[OBSERVE].args["properties"]["include"])
        # The words for a view. Every operation that returns one takes this list.
        words = include | {"items": {"enum": [*include["items"]["enum"], "text"]}, "maxItems": include["maxItems"] + 1}
        optional_include = words | {"minItems": 0}
        for op, extra in {
            SESSION_OPEN: {"ready_include": optional_include, "ocr_languages": _OCR_LANGUAGES},
            OBSERVE: {"ocr_languages": _OCR_LANGUAGES, "include": words | {
                "description": include["description"]
                + ' Use ["text"] alone for the exact visible text of the current Browser view, in pages. Next to other'
                  ' sections, text adds page 1 of the whole page to the new view.'}} | _TEXT_FIELDS,
            PROPOSE: {"successor_include": optional_include},
            SESSION_CLOSE: {},
            SESSION_RESUME: {},
        }.items():
            spec = self._operations[op]
            args = deepcopy(spec.args)
            args["properties"].update(timeout_ms=_TIMEOUT, **extra)
            self._operations[op] = replace(spec, args=args)
        self._operations[OBSERVE].legacy_schema["not"] = {
            "required": ["cursor"], "anyOf": [{"required": [field]} for field in _VIEW_FIELDS],
        }
        spec = self._operations[PROPOSE]
        minimal = deepcopy(spec.minimal)
        minimal["properties"].update(timeout_ms=_TIMEOUT, successor_include=optional_include)
        actions = minimal["properties"]["action"]["oneOf"]
        native_actions = spec.args["properties"]["decision"]["properties"]["action"]["oneOf"]
        by_kind = {item["properties"]["kind"].get("const"): item for item in actions}
        slots = next(item for item in native_actions if item["properties"]["kind"].get("const") == "type")
        null_slots = {key: {"type": "null"} for key in slots["properties"]}
        select = {"kind": {"const": "select_window"},
                  "index": {"type": "integer", "minimum": 0, "maximum": (1 << 32) - 1}}
        actions.append(self._object(select))
        native_actions.append(self._object(null_slots | select))
        coordinate = _REGION["properties"]["x"]
        click_fields = {"kind": {"const": "click_at"}, "region": _REGION}
        actions.append({"properties": {"kind": {"const": "click_at"}}, "oneOf": [
            self._object(click_fields | {"x": coordinate, "y": coordinate}),
            self._object(click_fields | {"mark_id": by_kind["click"]["properties"]["target"]}),
        ]})
        for kind, field, underlying in (("type_visible", "text", _VISUAL_TEXT),
                                        ("key_visible", "keysym", _KEYSYM)):
            actions.append(self._object({"kind": {"const": kind}, field: underlying, "region": _REGION}))
            native_actions.append(self._object(null_slots
                                               | {"kind": {"const": kind}, field: underlying}))
        point_slots = null_slots | {"kind": {"const": "click_at"}}
        native_actions.append({
            "properties": {"kind": {"const": "click_at"}},
            "oneOf": [self._object(point_slots | {"x": coordinate, "y": coordinate}),
                      self._object(point_slots | {"element_id": by_kind["click"]["properties"]["target"]})],
        })
        for kind in POINTER_ACTIONS:
            fields = _POINT["properties"]
            if kind == "scroll":
                fields = fields | {"dx": _SCROLL_DELTA, "dy": _SCROLL_DELTA}
            elif kind == "drag":
                fields = {"from": _POINT, "to": _POINT}
            fields = fields | {"kind": {"const": kind}}
            actions.append(self._object(fields | {"region": _REGION}))
            native_actions.append(self._object(null_slots | fields))
        held = {"kind": {"const": "hold"}}
        actions.append(self._object(held | _POINT["properties"] | _HOLD["properties"] | {"region": _REGION},
                                    ("kind", "ms", "region")))
        place = {axis: {"oneOf": [{"type": "null"}, spec]} for axis, spec in _POINT["properties"].items()}
        native_actions.append(self._object(null_slots | held | place | {"hold": _HOLD}))
        self._operations[PROPOSE] = replace(spec, minimal=minimal)
        wait = self._operations[WAIT_VERIFY]
        self.original = self._object({"original_request_id": _ID, "timeout_ms": _TIMEOUT}, ("original_request_id",))
        modern = self._object({"request_id": wait.request_id, "dry_run": {"type": "boolean"}}
                              | self.original["properties"], ("request_id", "dry_run", "original_request_id"))
        self.wait_schema = {"type": "object", "oneOf": [wait.legacy_schema, modern]}

    def manifest(self):
        manifest = super().manifest()
        for tool in manifest["tools"]:
            if self._tools[tool["name"]] == WAIT_VERIFY:
                tool["inputSchema"] = deepcopy(self.wait_schema)
        return manifest

    def set_run(self, operation):
        if operation is None:
            self._tools.pop(RUN_TOOL, None)
            self._operations.pop(RUN, None)
        else:
            self._operations[RUN] = operation
            self._tools[RUN_TOOL] = RUN

    @property
    def run_capabilities(self):
        operation = self._operations.get(RUN)
        return operation.capabilities if operation is not None else None

    @staticmethod
    def _object(properties, required=None):
        return {"type": "object", "additionalProperties": False, "properties": properties,
                "required": list(properties if required is None else required)}

    @staticmethod
    def _validate_gesture(action, path):
        if action["kind"] == "drag":
            start, end = action["from"], action["to"]
            if not 1 <= max(abs(start[axis] - end[axis]) for axis in ("x", "y")) <= 1024:
                raise InvalidRequest(-32602, path + "/to", "out_of_bounds", "drag distance of 1 to 1024 pixels")
        elif action["kind"] == "scroll" and not 1 <= abs(action["dx"]) + abs(action["dy"]) <= 16:
            raise InvalidRequest(-32602, path + "/dy", "out_of_bounds", "sum of absolute deltas from 1 to 16")
        elif action["kind"] == "hold":
            hold = action["hold"]
            keys, taps, length = hold.get("keys", ()), hold.get("taps", ()), hold["ms"]
            end = max((tap["at"] + tap.get("ms", 40) for tap in taps), default=0)
            if (action["x"] is None) != (action["y"] is None):
                raise InvalidRequest(-32602, path + ("/x" if action["x"] is None else "/y"), "required",
                                     "both x and y, or neither", "complete_point")
            if "by" in hold and "path" in hold:
                raise InvalidRequest(-32602, path + "/path", "invalid", "by or path, not both")
            if "by" in hold and not (any(hold["by"][axis] for axis in ("dx", "dy")) and hold["by"].get("ms", 1) <= length):
                raise InvalidRequest(-32602, path + "/by", "out_of_bounds", "a motion that ends within ms")
            if any(("key" in tap) == ("button" in tap) for tap in taps) or end > length:
                raise InvalidRequest(-32602, path + "/taps", "invalid", "taps of one key or one button that end within ms")
            if len(set(map(str.lower, keys))) != len(keys) or not hold.keys() & {"button", "by", "path"} and not (
                    keys or taps):
                raise InvalidRequest(-32602, path + "/keys", "invalid", "different keys, a button or a motion")

    def from_raw(self, verb, envelope, identity):
        if verb == RUN:
            raise InvalidRequest(-32601)
        started = time.monotonic()
        if (isinstance(envelope, dict) and isinstance(envelope.get("args"), dict)
                and "original_request_id" in envelope["args"]):
            validate(envelope, _ENVELOPE)
            if (not isinstance(verb, str) or _canonical_op(verb) != WAIT_VERIFY
                    or _canonical_op(envelope["op"]) != WAIT_VERIFY):
                raise InvalidRequest(-32601)
            validate(envelope["request_id"], self._operations[WAIT_VERIFY].request_id, "/request_id")
            validate(envelope["context"], self._object({}), "/context")
            validate(envelope["args"], self.original, "/args")
            normalized = self._normalize(WAIT_VERIFY, envelope, identity, mcp=True)
        else:
            normalized = super().from_raw(verb, envelope, identity)
        if normalized["op"] == PROPOSE:
            self._validate_gesture(normalized["args"]["decision"]["action"], "/args/decision/action")
        request_type = (_FacadeRequest if normalized["op"] == OBSERVE and "labels" in normalized["args"].get("include", ())
                        else _TimedRequest)
        request = request_type(normalized)
        request.started = started
        return request

    def from_mcp(self, tool, params, identity, *, resolve_context=None):
        started = time.monotonic()
        op = self.mcp_operation(tool)
        if op == RUN:
            if isinstance(params, dict):
                # Every other tool needs these two fields. In a run they change nothing.
                params = {key: value for key, value in params.items()
                          if not (key == "request_id" and isinstance(value, str) or key == "dry_run" and value is False)}
            validate_run(params)
            return params
        if isinstance(params, dict) and op == WAIT_VERIFY and "original_request_id" in params:
            validate(params, self.wait_schema["oneOf"][1])
            request = self.from_raw(op, {"schema": REQUEST, "op": op, "context": {},
                                      "request_id": params["request_id"], "dry_run": params["dry_run"],
                                      "args": {key: params[key] for key in self.original["properties"]
                                               if key in params}}, identity)
            request.started = started
            return request
        compact = self._operations[op].compact(params)
        action = params.get("action") if compact else None
        if (isinstance(action, dict) and action.get("kind") == "type"
                and isinstance(action.get("text"), str) and "\t" in action["text"]):
            raise InvalidRequest(-32602, "/action/text", "tab_in_text",
                                 "Use type_visible with an observed exact-text-multiline receiver for literal tabs")
        normalized = super().from_mcp(tool, params, identity, resolve_context=resolve_context)
        if op == PROPOSE:
            decision = normalized["args"]["decision"]
            self._validate_gesture(decision["action"], "/action")
            if decision["action"]["kind"] in RASTER_ACTIONS and decision["expectation"]["region"] is None:
                raise InvalidRequest(-32602, "/action/region", "required", "region where the change is expected")
        labels = op == OBSERVE and "labels" in normalized["args"].get("include", ("labels",))
        request = (_FacadeRequest if compact or labels else _TimedRequest)(normalized)
        request.started = started
        return request

    def _normalize(self, op, envelope, identity, *, mcp=False):
        request = super()._normalize(op, envelope, identity, mcp=mcp)
        if op == OBSERVE:
            args = request["args"]
            include = args.get("include", ())
            if "cursor" in args:
                fields, expected = _VIEW_FIELDS, "projection from the issuing view"
            elif list(include) == ["text"]:
                fields, expected = ("ocr_languages",), 'include ["text"] alone'
            else:
                fields, expected = () if "text" in include else _TEXT_FIELDS, 'include ["text"]'
            for field in fields:
                if field in args:
                    path = "" if mcp else "/args"
                    raise InvalidRequest(-32602, f"{path}/{field}", "mixed_forms", expected)
        return request


def _target_noun(row):
    return "mark" if row["source"] == "visual" else "target"


def _context(lease):
    return {key: getattr(lease, key) for key in (*BOUND, "session_id")}


# A nested view carries no binding. The reply context and result.context or result.next_context bind it.
_VIEW_BINDINGS = frozenset({"context", "next_context"})


def _nested_view(reply):
    result = reply.get("result")
    view = result.get("observation") if isinstance(result, Mapping) else None
    if not isinstance(view, Mapping) or view.get("schema") not in OBSERVATION_SCHEMAS or _VIEW_BINDINGS.isdisjoint(view):
        return reply
    view = {key: value for key, value in view.items() if key not in _VIEW_BINDINGS}
    return reply | {"result": result | {"observation": view}}


def _original_next_action(reply, action, replace_actions):
    current = dict(reply)
    if "next_action" in reply and reply["next_action"] in replace_actions:
        current["next_action"] = action
    for key in ("result", "error_detail"):
        fields = reply.get(key)
        if fields is not None and fields.get("next_action") in replace_actions:
            current[key] = fields | {"next_action": action}
    return current


@dataclass(frozen=True)
class _ClickFeedback:
    """Bounded local facts of one legacy semantic click, held until its private verdict."""

    region: tuple[int, int, int, int]
    cold: bytes
    # Rows of (left, right) pixel runs that changed between the cold crop and the button guard.
    hover: dict[int, tuple[tuple[int, int], ...]]
    cold_sha256: str
    pressed_sha256: str
    ack_ns: int


@dataclass(frozen=True)
class _ShadowSample:
    """The same crop of one raw successor, copied while its capture was joined."""

    metadata: dict
    crop: bytes
    begin_ns: int
    cutoff: float
    timely: bool


def _crop(rgb, width, box):
    x, y, w, h = box
    with memoryview(rgb) as view:
        return b"".join(view[(row * width + x) * 3:(row * width + x + w) * 3] for row in range(y, y + h))


def _focus_region(box, meta):
    """The native focus crop of a Browser field: its box and the clipped outline margin."""
    x, y, w, h = (box[key] for key in _REGION_KEYS)
    left, top = max(x - _SHADOW_FOCUS_PAD, 0), max(y - _SHADOW_FOCUS_PAD, 0)
    return (left, top, min(x + w + _SHADOW_FOCUS_PAD, meta["width"]) - left,
            min(y + h + _SHADOW_FOCUS_PAD, meta["height"]) - top)


def _shadow_sample(proposal, meta, rgb, begin_ns, *, cutoff):
    """Copy the private observer's crop from one joined raw successor. This never raises."""
    feedback = getattr(proposal, "feedback", None)
    if not isinstance(feedback, _ClickFeedback):
        return
    try:
        deadline = getattr(proposal, "deadline", None)
        cutoff = cutoff if deadline is None else min(cutoff, deadline)
        proposal.sample = None
        if box_in_bounds(feedback.region, meta["width"], meta["height"]):
            crop = _crop(rgb, meta["width"], feedback.region)
            proposal.sample = _ShadowSample(meta, crop, begin_ns, cutoff, time.monotonic() < cutoff)
    except Exception:
        proposal.sample = None


def _latched_transition(target, before, after):
    """Whether a Program control state changed in a way pointer motion alone cannot cause."""
    mask = _AX_CHECKED if target.get("role") == "menuitem" else _AX_CHECKED | _AX_EXPANDED | _AX_SELECTED
    return type(before) is int and type(after) is int and bool((before ^ after) & mask)


def _join_click_facts(facts, meta, frame, box):
    """Join native click facts to the observation they were issued on.

    Return the retained facts, or the reason this action has no usable baseline.
    """
    if facts is None:
        return "native_facts_absent"
    if not (isinstance(facts, dict) and set(facts) == _SHADOW_FACTS):
        return "native_facts_invalid"
    region, hover = facts["region"], facts["hover"]
    cold_ns, pressed_ns, ack_ns = (facts[key] for key in ("cold_ns", "pressed_ns", "ack_ns"))
    if not (box_in_bounds(region, meta["width"], meta["height"]) and region[2] * region[3] <= _SHADOW_PIXELS
            and wire.sha256(facts["cold_sha256"]) and wire.sha256(facts["pressed_sha256"])
            and (cold_ns is None or wire.positive(cold_ns)) and wire.positive(pressed_ns) and wire.positive(ack_ns)
            and (cold_ns is None or cold_ns <= pressed_ns) and pressed_ns <= ack_ns
            and (hover is None) == (facts["cold_sha256"] == facts["pressed_sha256"])):
        return "native_facts_invalid"
    runs, last = {}, (-1, 0)
    if hover is not None:
        if not (isinstance(hover, list) and 0 < len(hover) <= _SHADOW_RUNS):
            return "native_facts_invalid"
        for run in hover:
            # Each run is [row, left, right) inside the crop, in row order and disjoint.
            if not (isinstance(run, list) and len(run) == 3 and all(type(edge) is int for edge in run)
                    and 0 <= run[0] < region[3] and 0 <= run[1] < run[2] <= region[2]
                    and (run[0], run[1]) >= last):
                return "native_facts_invalid"
            runs.setdefault(run[0], []).append((run[1], run[2]))
            last = (run[0], run[2])
    if tuple(region) != tuple(box):
        return "foreign_extent"
    cold = _crop(frame, meta["width"], region)
    if digest(cold) != facts["cold_sha256"]:
        # The surface changed between the observation and this click's first sample.
        return "cold_baseline_changed"
    return _ClickFeedback(tuple(region), cold, {row: tuple(spans) for row, spans in runs.items()},
                          facts["cold_sha256"], facts["pressed_sha256"], ack_ns)


def _local_delta(cold, after, width, hover):
    """Whether a later crop shows new local pixels against both click baselines.

    This is the run's crop comparison: at least 6 changed pixels spanning 3 by 3.
    A pixel that already changed before the button earns no credit, so a hover
    highlight and its later fade stay out. A caret is too narrow to qualify.
    `hover` maps a crop row to its (left, right) runs of such pixels.
    """
    if len(after) != len(cold) or after == cold:
        return False
    stride = width * 3
    left, right, top, bottom, count = width, -1, None, -1, 0
    for y in range(len(cold) // stride):
        before, row = cold[y * stride:(y + 1) * stride], after[y * stride:(y + 1) * stride]
        if before == row:
            continue
        changed = int.from_bytes(before, "big") ^ int.from_bytes(row, "big")
        first = (stride * 8 - changed.bit_length()) // 24
        last = (stride * 8 - (changed & -changed).bit_length()) // 24
        spans, begin = [], first
        for hover_left, hover_right in hover.get(y, ()):
            spans.append((begin, min(hover_left, last + 1)))
            begin = max(begin, hover_right)
        spans.append((begin, last + 1))
        for begin, end in spans:
            for x in range(begin, end):
                if before[3 * x:3 * x + 3] != row[3 * x:3 * x + 3]:
                    count += 1
                    left, right = min(left, x), max(right, x)
                    top = y if top is None else top
                    bottom = y
        if top is not None and count >= 6 and right >= left + 2 and bottom >= top + 2:
            return True
    return False


class Observation:
    def __init__(self, identity, session, frame, metadata, window, targets=(), document_id=None, *,
                 scale=1.0, request_id=None, expires_ns=None):
        self.identity, self.frame, self.metadata = identity, frame, metadata
        self.request_id = request_id
        self.view_grant = None
        self.session, self.window = session, window
        self.persist_native = None
        self.targets = targets
        self.target_pages = None
        self.document_id = document_id
        self.browser_tabs = None
        self.browser_modal = False
        self.text_receiver = None
        self.clipboard_actions = frozenset()
        self.program_controls = None
        self.windows = None
        self.raster = False
        self.program_raster_actions = frozenset()
        default_expiry = observation_expiry(scale)
        self.expires_ns = default_expiry if expires_ns is None else min(default_expiry, expires_ns)
        self.lock = Lock()
        self.timer = Timer(max(0, observation_remaining_ns(self.expires_ns)) / 1e9, self.release)
        self.timer.daemon = True
        try:
            self.timer.start()
        except RuntimeError:
            self.timer = None
            raise

    def claim(self):
        with self.lock:
            if self.frame is None or observation_remaining_ns(self.expires_ns) <= 0 or self.timer is None:
                return False
            self.timer.cancel()
            self.timer = None
            return True

    def release(self):
        with self.lock:
            # A timer that began before cancellation must leave a claimed frame alone.
            if self.timer is not None:
                self.timer.cancel()
                self.timer = None
                self.finish()

    def finish(self):
        # Revoke the grant before dropping the ordinary frame credit.
        try:
            cancel_frame(self.session, self.metadata["frame_id"])
        finally:
            self.target_pages = None
            self.frame = None


@dataclass
class BrowserSettlementFrame:
    session: object
    frame: object | None
    metadata: dict
    description: dict
    document_id: str
    expires_ns: int

    def take(self):
        frame, self.frame = self.frame, None
        return frame

    def release(self):
        if (frame := self.take()) is not None:
            cancel_native_frame(self.session, frame, self.metadata)


class _ProposalReady(Event):
    """Keep the original response deadline across duplicate calls."""

    def __init__(self, deadline):
        super().__init__()
        self.deadline = deadline


@dataclass
class _SuccessorView:
    request_id: str
    deadline: float
    fallback: Outcome
    abandoned: bool = False


@dataclass(frozen=True)
class _ScopedProgramProjection:
    frame: object
    witness: str

    def program_editable(self):
        return self.witness

    def __getattr__(self, name):
        return getattr(self.frame, name)


@dataclass(frozen=True)
class _BoundedProgramProjection:
    """Route a Program frame's AX reads through the parent allowance."""

    frame: object
    deadline: float | None = None
    retry: object = None

    def program_editable(self):
        call = partial(bounded_child, self.frame.program_editable, self.deadline)
        if self.retry is None:
            return call()
        return self.retry(call, deadline=self.deadline)

    def __getattr__(self, name):
        return getattr(self.frame, name)


@dataclass
class Proposal:
    identity: str
    context: dict
    observation_id: str
    request_id: str
    supplied: SuppliedDecision
    metadata: dict
    outcome: Outcome | None = None
    window: object = None
    document_id: str | None = None
    native_decision: dict | None = None
    crop_sha256: str | None = None
    recovery: tuple | None = None
    scale: float | None = None
    deadline: float | None = None
    rejoined_dispatch_count: int | None = None
    # Private V1 shadow state. None of it reaches a reply or a closed proposal.
    feedback: object = None
    sample: _ShadowSample | None = None
    latched: bool | None = None
    shadow: dict | None = None


@dataclass(frozen=True)
class ClosedProposal:
    """Keep verification and replay data without retaining the native input claim."""

    context: dict
    observation_id: str
    request_id: str
    identity: str
    outcome: Outcome | None
    recovery: tuple | None = None


def _pending_verification(proposal):
    if proposal is None:
        return _hold("verification", "proposal_unavailable", "inspect_session")
    return _hold("verification", "proposal_pending", "wait_verify", retry_after_ms=50,
                 result=verification_result(proposal.identity, proposal.observation_id,
                                            delivery_evidence(None), pending=True))


@dataclass
class _ClosedSession:
    """Lease-free close and verification receipts retained for journal replay."""

    identity: str
    close_context: dict
    close_request_id: str
    proposals: dict

    state = "CLOSED"
    session = browser = None

    def admits(self, request):
        context = request["context"]
        if request["op"] == WAIT_VERIFY:
            proposal = self.proposals.get(request["args"]["proposal_id"])
            return proposal is not None and context == proposal.context
        return (request["op"] == SESSION_CLOSE
                and all(context[key] == value for key, value in self.close_context.items()))

    def matches_replay(self, request, saved):
        return request["op"] == SESSION_CLOSE and self.admits(request)

    def close(self):
        return Outcome(True, "OK", {"session_id": self.identity, "state": self.state})

    def verify(self, request):
        proposal = self.proposals[request["args"]["proposal_id"]]
        outcome = proposal.outcome
        return (replace(outcome, result=_past_result(outcome.result)) if outcome is not None
                else _pending_verification(proposal))


class _TransportJournal(RequestStore):
    def __init__(self, path, *, namespace):
        self.admissions = 0
        super().__init__(path, namespace=namespace)
        with self._transaction() as db:
            db.execute("CREATE TABLE transport_sessions (id TEXT PRIMARY KEY, input_uncertain INTEGER NOT NULL)")

    def _enable_wal(self, db):
        # This store is created in a new private directory. Release freed pages
        # on commit, including pages that held a large reply or native body.
        db.execute("PRAGMA auto_vacuum=FULL")
        super()._enable_wal(db)

    def claim(self, request_id, sha, *, opaque=None, opening=False):
        with self._transaction() as db:
            saved = self._claim(db, request_id, sha, opaque)
            if saved is None and opening:
                # The durable open claim precedes allocation, including opens whose reply is lost.
                db.execute("INSERT INTO transport_sessions VALUES (?, 0)", (request_id,))
        if saved is None:
            self.admissions += 1
        return saved

    def retire_session(self, request_id, input_uncertain):
        if request_id is None:
            return
        try:
            with self._transaction() as db:
                if input_uncertain:
                    db.execute("UPDATE transport_sessions SET input_uncertain=1 WHERE id=?", (request_id,))
                else:
                    db.execute("DELETE FROM transport_sessions WHERE id=?", (request_id,))
        except sqlite3.Error:
            # The original claim still prevents reclamation if the teardown write fails.
            pass

    def release_observations(self, session_id):
        with self._transaction() as db:
            rows = db.execute(
                "SELECT c.request_id, r.reply FROM observation_claims c LEFT JOIN requests r "
                "ON r.namespace=c.namespace AND r.id=c.request_id WHERE c.namespace=? AND c.session=?",
                (self.namespace, session_id))
            retired = [(self.namespace, key) for key, body in rows
                       if body is not None and not self._uncertain(json.loads(body), claimed=True)]
            db.executemany("DELETE FROM observation_claims WHERE namespace=? AND request_id=?", retired)

    @staticmethod
    def _uncertain(reply, *, claimed=False):
        code, result, op = reply["code"], reply["result"], reply["op"]
        if code == "UNCERTAIN_OUTCOME":
            return op in {PROPOSE, SESSION_OPEN, SESSION_CLOSE, SESSION_RESUME}
        if result.get("status") == "pending":
            return claimed
        return (op in {PROPOSE, WAIT_VERIFY, RUN} and (code in {"INPUT_UNCERTAIN", "RUN_REPLY_UNCERTAIN"}
                or result.get("delivery", {}).get("status") == "unknown"))

    @classmethod
    def retention(cls, directory_fd, *, wal_present):
        path = Path(f"/proc/self/fd/{directory_fd}/{_TRANSPORT_DATABASE}")
        # Without a WAL, an immutable read avoids creating SQLite sidecars.
        options = "?mode=ro" if wal_present else "?mode=ro&immutable=1"
        with closing(sqlite3.connect(path.as_uri() + options, uri=True, timeout=0)) as db:
            db.execute("BEGIN")
            sessions = {uncertain for (uncertain,) in db.execute("SELECT DISTINCT input_uncertain FROM transport_sessions")}
            if sessions - {1}:
                return "teardown_unproved"
            if sessions:
                return "input_uncertain"
            for (body,) in db.execute("SELECT reply FROM requests"):
                if body is None or cls._uncertain(json.loads(body)):
                    return "input_uncertain"
            if db.execute("SELECT 1 FROM observation_claims LIMIT 1").fetchone() is not None:
                return "input_uncertain"
        return None

    def trim(self, pinned):
        with self._transaction() as db:
            expired, replies = set(), []
            claimed = {key for (key,) in db.execute(
                "SELECT request_id FROM observation_claims WHERE namespace=?", (self.namespace,))}
            rows = db.execute("SELECT id, reply FROM requests WHERE namespace=? ORDER BY rowid DESC", (self.namespace,))
            for ordinal, (key, body) in enumerate(rows):
                if body is None:
                    continue
                reply = json.loads(body)
                if ordinal >= _REPLAY_REQUESTS and key not in pinned and not self._uncertain(reply, claimed=key in claimed):
                    expired.add(key)
                else:
                    replies.append(reply)
            keys = [(self.namespace, key) for key in expired]
            db.executemany("DELETE FROM action_contexts WHERE namespace=? AND request_id=?", keys)
            db.executemany("DELETE FROM observation_claims WHERE namespace=? AND request_id=?", keys)
            db.executemany("DELETE FROM requests WHERE namespace=? AND id=?", keys)
        self.admissions = 0
        return expired, replies


class _TransportEvidence(ObservationEvidence):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.lock = Lock()
        self.active = {}

    @contextmanager
    def track(self):
        worker = get_ident()
        with self.lock:
            self.active[worker] = set()
        try:
            yield
        finally:
            with self.lock:
                del self.active[worker]

    def publish(self, data, extension, limit):
        with self.lock:
            ref = super().publish(data, extension, limit)
            if (refs := self.active.get(get_ident())) is not None:
                refs.add(Path(ref["path"]).name)
            return ref

    def sweep(self, retained, *, shutdown=False):
        from standpoint.cli import _directory_fd, _reclaim_transport, _require_same_directory

        with self.lock, _directory_fd(self.directory) as fd:
            self._check_directory(fd)
            for refs in self.active.values():
                retained.update(refs)
            if shutdown:
                require(not self.active and not retained, "transport evidence still in use")
                reason = _reclaim_transport(self.directory, owner=self.directory_identity)
                require(reason in {None, "input_uncertain", "evidence_in_use", "owner_unproved",
                                   "reclamation_unavailable"}, reason)
                return reason
            names = set(os.listdir(fd))
            artifacts = {name for name in names if _EVIDENCE_NAME.fullmatch(name)}
            for name in artifacts - retained:
                os.unlink(name, dir_fd=fd)
            _require_same_directory(self.directory, fd)


def _evidence_names(result, evidence):
    for ref in evidence:
        yield Path(ref["path"]).name
    for observed in (result, result.get("observation", {})):
        if ref := observed.get("image", {}).get("evidence"):
            yield Path(ref["path"]).name


class DispatchCancellation:
    """Recheck custody and any request interrupt before dispatch."""

    def __init__(self, admitted, call=None, *, request_scoped=False):
        self.admitted = admitted
        self.request_scoped = request_scoped
        self.interrupted = Event()
        self.input_gate = call.bind_input() if call is not None and not request_scoped else None
        self.cancelled = False
        self._lock = Lock()
        self._reason = None
        self._native = None

    def attach_native(self, control):
        with self._lock:
            self._native = control
            reason = self._reason
        if reason is not None:
            getattr(control, reason)()

    def _interrupt(self, reason):
        with self._lock:
            if self._reason is not None:
                return
            self._reason = reason
            self.interrupted.set()
            control = self._native
        if control is not None:
            getattr(control, reason)()

    def cancel(self):
        self._interrupt("cancel")

    def disconnect(self):
        self._interrupt("disconnect")

    def is_set(self):
        self.cancelled = (self.cancelled or self.interrupted.is_set() or not self.admitted()
                          or (self.input_gate is not None and self.input_gate.refusal() is not None))
        return self.cancelled

    def serial_gate(self):
        # The console checks once before writing, then polls for proof. Only
        # custody can stop that proof collection after the packet is sent.
        before_input = True

        def is_set():
            nonlocal before_input
            if before_input:
                before_input = False
                return self.is_set()
            return not self.admitted()

        return SimpleNamespace(is_set=is_set)


@dataclass(frozen=True)
class Settlement:
    """Native receipt and independent effect supplied by a trusted surface adapter."""

    control_epoch: int
    evidence: tuple = ()
    native_reply: dict | None = None
    effect: str | None = None
    after: dict | None = None
    goal: str = "not_evaluated"
    text_before: TextSample | None = None
    text_after: TextSample | None = None
    native_body: dict | None = None
    issued_editable: dict | None = None
    view_before: tuple[wire.Frame, SurfaceView] | None = None
    view_after: tuple[wire.Frame, SurfaceView] | None = None
    browser_effect: tuple[str, str] | None = None
    browser_value_sha256: str | None = None
    browser_documents: tuple[str, str] | None = None
    browser_tab_effect: dict | None = None
    browser_dialog: str | None = None
    browser_download: dict | None = None
    browser_input_diagnostic: str | None = None
    expected_save: tuple[bytes, ...] = ()
    program_controls: ProgramControls | None = None
    program_target: dict | None = None
    serial_delivery: str | None = None
    serial_proof: dict | None = None
    # Private local facts of a legacy click, kept out of the published proof.
    click_facts: dict | None = None


_OPEN_REFUSALS = {
    "unsupported_capability": "UNSUPPORTED_CAPABILITY",
    "unsupported_browser_family": "UNSUPPORTED_CAPABILITY",
    "unsupported_browser_url": "UNSUPPORTED_CAPABILITY",
    "executable_replaced": "EXECUTABLE_REPLACED",
    "launcher_unqualified": "LAUNCH_NOT_FOUND",
    "profile_replaced": "LAUNCH_FAILED",
    "profile_source_changed": "LAUNCH_FAILED",
    "profile_unavailable": "LAUNCH_FAILED",
    "profile_path_unproved": "LAUNCH_FAILED",
    "profile_clone_overlap": "LAUNCH_FAILED",
    "profile_clone_entry": "LAUNCH_FAILED",
    "profile_busy": "LAUNCH_FAILED",
    "persistent_profile_in_use": "LAUNCH_FAILED",
    "persistent_profile_locked": "LAUNCH_FAILED",
    "persistent_profile_name": "LAUNCH_FAILED",
    "persistent_profile_outside": "LAUNCH_FAILED",
    "persistent_profile_unavailable": "LAUNCH_FAILED",
    "persistent_profile_unsafe": "LAUNCH_FAILED",
    "placement_unavailable": "UNSUPPORTED_CAPABILITY",
    "ambiguous_window": "AMBIGUOUS_WINDOW",
    "launcher_exited": "LAUNCHER_EXITED",
    "wrong_document": "LAUNCH_FAILED",
    "window_profile_unproved": "WINDOW_UNPROVED",
    "window_unproved": "WINDOW_UNPROVED",
    "browser_window_timeout": "WINDOW_UNPROVED",
}
_BROWSER_OPEN_STAGES = ("profile_source", "profile_clone", "profile_prepare", "browser_launch", "cdp_attach")

# The resident reports these before creation or after verified rollback. IPC
# framing and delivery errors can also carry REFUSED, so the status alone is insufficient.
_RESIDENT_OPEN_REFUSALS = {
    "attachment_lost",
    "cdp_event_limit",
    "cdp_read_failed",
    "cdp_send_failed",
    "command_line_unavailable",
    "display_not_ready",
    "display_peer_mismatch",
    "display_unproved",
    "epoch_exhausted",
    "foreign_frame",
    "foreign_or_failed_reply",
    "foreign_target",
    "host_stopping",
    "invalid_cdp_frame",
    "invalid_cdp_reply",
    "invalid_child_group",
    "invalid_client_list",
    "invalid_display_lock",
    "invalid_target_list",
    "metadata_limit",
    "missing_window",
    "profile_clone_depth",
    "profile_clone_timeout",
    "profile_uninitialized",
    "rotated_document",
    "singleton_forward",
    "staging_exists",
    "stale_process",
    "stale_target",
    "target_limit",
    "target_mismatch",
    "unexpected_cdp_frame",
    "window_limit",
    "window_not_viewable",
    "xres_unavailable",
    "xvfb_unavailable",
}

_LAUNCH_RECOVERY = {
    "cleanup_pending": "Finish cleanup of the prior session before submitting a new request.",
    "display_busy": "Release the conflicting private display before submitting a new request.",
    "display_occupied": "Release the conflicting private display before submitting a new request.",
    "display_not_ready": "Check the private display startup and submit a new request.",
    "display_peer_mismatch": "Check the private display ownership and submit a new request.",
    "display_reservation_unavailable": (
        "Check access to the private X11 sockets and reservation namespace before submitting a new request."
    ),
    "display_unproved": "Check the private display ownership and submit a new request.",
    "endpoint_unavailable": "Restore the local endpoint and submit a new request.",
    "profile_source_changed": "Repeat discovery for the authorized profile and submit a new clone request.",
    "profile_clone_entry": "Verify the authorized source entries and submit a new clone request.",
    "profile_clone_timeout": "Check access to the authorized source and submit a new clone request.",
    "persistent_profile_in_use": (
        "Another live session holds this persistent profile. Close that session or name another profile, "
        "then submit a new request."
    ),
    "persistent_profile_locked": (
        "Chrome's own lock names a browser that Standpoint cannot prove ended. Close that browser, or remove "
        "SingletonLock from the profile directory once none runs on it, then submit a new request."
    ),
    "persistent_profile_name": (
        "Name the profile with 1 to 64 ASCII letters, digits, dots, underscores or hyphens, starting with a "
        "letter or digit."
    ),
    "persistent_profile_outside": "Name a persistent profile. A user data directory cannot be selected for this mode.",
    "persistent_profile_unavailable": (
        "Check that the account's configuration directory is writable and has free space, then submit a new request."
    ),
    "persistent_profile_unsafe": (
        "Standpoint did not make this profile directory, or it is a link, belongs to another account or is not "
        "mode 0700. Restore it or name another profile."
    ),
    "socket_path_too_long": "Choose a shorter private socket directory using TMPDIR or XDG_RUNTIME_DIR, then submit a new request.",
    "tmpdir_unusable": "Choose an existing, writable and trusted TMPDIR, then submit a new request.",
    "vm_launch_exited": "Check the prepared guest launcher and submit a new request once it stays running.",
    "vm_launch_unavailable": "Check the prepared guest launcher and submit a new request.",
    "vm_pin_mismatch": "Restore the registered VM pins or register a verified revision, then submit a new request.",
    "vm_reserved": "Release the prepared guest reservation before submitting a new request.",
    "kvm_unavailable": "Restore KVM access or select a prepared revision with a supported accelerator, then submit a new request.",
}
# The resident names the stage and the rule that refused a Program's last window candidate.
_PROGRAM_CANDIDATES = {
    "discovery": {"no_candidate", "window_not_viewable", "outside_group_or_no_owner", "invalid_transient",
                  "foreign_transient"},
    "selection": {"ambiguous_window"},
    "readiness": {"candidate_lost", "focus_unproved"},
}
_LAUNCH_NATIVE_REASONS = (
    _OPEN_REFUSALS.keys() | _RESIDENT_OPEN_REFUSALS | _PROGRAM_REFUSALS.keys() | _RESIDENT_PROGRAM_REFUSALS
    | _LAUNCH_RECOVERY.keys() | {
        "cleanup_unproved", "clone_owner_unproved", "deadline", "endpoint_handshake_failed",
        "endpoint_owner_mismatch", "exchange_busy", "foreign_host", "geometry_unproved",
        "invalid_bus_message", "invalid_display", "invalid_endpoint", "invalid_message", "invalid_metadata",
        "invalid_registration", "invalid_run", "invalid_screen", "invalid_secrets_socket", "invalid_seed",
        "launch_failed", "launcher_unavailable", "missing_endpoint", "missing_home", "not_program",
        "profile_account_unavailable", "runtime", "secrets_bus_refused", "secrets_peer_mismatch",
        "seed_mismatch", "session_busy", "session_limit", "staging_cleanup_unproved", "staging_parent_unproved",
        "staging_replaced", "unknown_application",
    }
)
_VM_OPEN_REASONS = {
    "foreign_endpoint_binding", "invalid_ax_socket", "invalid_viewer_directory_mode", "invalid_viewer_runtime",
    "stale_endpoint_revision", "unknown_endpoint", "viewer_bridge_required", "viewer_exited",
    "viewer_generation_changed", "viewer_geometry_changed", "viewer_identity_mismatch", "viewer_missing",
    "viewer_not_ready", "viewer_origin_pin_mismatch", "viewer_peer_mismatch", "viewer_pin_mismatch",
    "viewer_protocol_mismatch", "viewer_unavailable", "viewer_unqualified", "viewer_widget_ambiguous",
    "viewer_widget_bounds", "viewer_widget_missing", "viewer_widget_replaced", "viewer_window_ambiguous",
    "viewer_window_mismatch",
    "vm_console_in_use", "vm_console_unsafe", "vm_identity_unproved", "vm_launch_exited", "vm_launch_unavailable",
    "vm_lock_unsafe", "vm_not_registered", "vm_path_invalid", "vm_pin_mismatch", "vm_pin_unavailable",
    "vm_pin_unsafe", "vm_preparation_id_invalid", "vm_readiness_timeout", "vm_record_digest_mismatch",
    "vm_record_invalid", "vm_record_unsafe", "vm_registry_unsafe", "vm_reserved", "vm_revision_mismatch",
    "vm_viewer_origin_mismatch", "vm_viewer_runtime_unsafe", "kvm_unavailable", "serial_owner_watch_unavailable",
    "viewer_startup_unproved",
}
# The legacy allocator used this cause for exhaustion before a typed exception
# distinguished exhaustion from an unproved probe.
_DISPLAY_OPEN_REASONS = {"display_unavailable": "display_range_exhausted"}

_STALE = {"stale_frame", "rotated_document", "foreign_target", "foreign_frame", "stale_browser_target",
          "stale_focus", "focus_mismatch", "target_mismatch", "unsupported_browser_url"}
_BROWSER_INPUT_STALE = _STALE | {"stale_target", "drawable_obscured", "drawable_clipped", "foreign_drawable",
                                 "stale_geometry", "stale_process"}
_BROWSER_SELECT_KEYS = {"down", "up", "home", "end"}
_BROWSER_VALUE_KEYS = {"backspace", "delete", "ctrl+z", "ctrl+y"}
_BROWSER_EDIT_KEYS = _BROWSER_VALUE_KEYS | {"ctrl+a", "ctrl+shift+home", "left", "right", "home", "end"}
_BROWSER_OPTION_REFUSALS = {"browser_option_absent", "browser_option_ambiguous", "browser_option_disabled"}
_UNSUPPORTED = {"unsupported_capability", "invalid_browser_text", "unproved_browser_field", "browser_edit_history_unproved",
                "browser_effect_already_present", "invalid_field_selection"}
# Refusals that keep their plain code as the reason, with the next action where one helps.
_BROWSER_REFUSED_ACTION = {"deadline": "observe", "retired_session": "inspect_session",
                           "browser_tooltip_overlap": "observe_then_retry_action", "unproved_browser_popup": None,
                           "js_dialog_open": None}
_BROWSER_RECAPTURE = {"rotated_document", "late_frame"}
# A Browser document proved unpainted is recaptured inside the request deadline
# and this scaled readiness window. Late paints were measured near 1.5 s.
_VISUAL_READY_SECONDS = 3
_VISUAL_READY_PAUSE = 0.1
# A pending capture skips OCR and mark labels. A painted successor pays for
# them before publication, so a recapture keeps this scaled headroom too. Its
# OCR is also bounded to end before the deadline.
_VISUAL_PAINTED_RESERVE = 0.5
# A successor's OCR stops this scaled interval before the request deadline,
# leaving room for projection, publication and the transport reply.
_VISUAL_PUBLISH_ROOM = 0.25
_VISUAL_PENDING = (BROWSER_FIRST_PAINT_PENDING, BROWSER_VISUAL_PENDING)
_OBSERVE_REFUSALS = {"drawable_clipped", "drawable_obscured", "window_not_viewable", "stale_geometry",
                     "ocr_invalid_lang"}
_PROGRAM_OBSERVE_REFUSALS = _OBSERVE_REFUSALS | {"unjoined_effect", "foreign_focus", "foreign_drawable"}
_BROWSER_OBSERVE_RETRY = {"cdp_read_failed", "child_deadline", "deadline"}
_BROWSER_ATTACHMENT_LOST = {"attachment_lost", "retired_session", "stale_target"}
_BROWSER_OBSERVE_STALE = _STALE | _BROWSER_RECAPTURE
_NATIVE_CANCEL_REASONS = {"cancelled", "disconnected"}
# Faults of the client's own exchange. The resident may have answered, and its word is lost.
_ANSWER_LOST = {"invalid_message", "invalid_reply", "invalid_header_length", "truncated_message", "unexpected_body"}
_TAB_KEYS = {"ctrl+t": "open", "ctrl+w": "close", "ctrl+tab": "switch",
             "alt+left": "back", "alt+right": "forward"}
_DIALOG_KINDS = {"alert", "confirm", "prompt", "beforeunload"}


class BrowserActionRefused(Exception):
    def __init__(self, code, *, reason=None, delivery_reason=None, next_action=None):
        super().__init__(code)
        self.code = code
        self.error_detail = {"stage": "browser_input", "reason": reason} if reason else None
        if self.error_detail and next_action:
            self.error_detail["next_action"] = next_action
        self.delivery_reason = delivery_reason


def _is_native_refusal(error):
    if getattr(error, "rc", None) != 2:
        return False
    try:
        from standpoint._native import HostError
    except ImportError:
        return False
    return isinstance(error, HostError)


def _native_click_detail(error):
    detail = getattr(error, "detail", None)
    code = getattr(error, "code", None)
    if (not isinstance(detail, str) or not isinstance(code, str)
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code)
            or (code != "delivery_uncertain" and not detail.startswith(f"{code}_"))
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", detail)):
        return None
    return detail if _is_native_refusal(error) else None


def _refused_unsent(error):
    """Whether the resident refused before the first byte. Once one is out it answers `delivery_uncertain`."""
    code, detail = getattr(error, "code", None), getattr(error, "detail", None)
    if not isinstance(code, str) or not _is_native_refusal(error) or code in _ANSWER_LOST | {"delivery_uncertain", "input_uncertain"}:
        return False
    if code == "deadline":
        # The report names the phase whose budget expired. In the others the request can be out.
        try:
            report = json.loads(detail)
        except (TypeError, ValueError):
            return False
        return (isinstance(report, dict) and type(report.get("version")) is int and report["version"] == 1
                and report.get("exhausted_phase") in ("connect", "queue", "operation"))
    # A button in the diagnostic contradicts the code.
    return not (isinstance(detail, str) and re.search(r"_(?:press|release)_", detail))


def _observe_failure(error):
    reason = getattr(error, "code", None)
    if getattr(error, "rc", None) == 2 and isinstance(reason, str):
        detail = {"stage": "browser_observe", "reason": reason, "next_action": "observe"}
        if reason in _BROWSER_OBSERVE_STALE:
            return Outcome(False, "STALE_FRAME", error_detail=detail)
        if reason in _BROWSER_OBSERVE_RETRY:
            return Outcome(False, "REFUSED", error_detail=detail)
        if reason in _BROWSER_ATTACHMENT_LOST:
            return Outcome(False, "REFUSED", error_detail=detail | {"next_action": "inspect_session"})
    if not isinstance(reason, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason) is None:
        reason = type(error).__name__
    return Outcome(False, "UNCERTAIN_OUTCOME", error_detail={"stage": "browser_observe", "reason": reason})


def _observe_refusal(error):
    code = getattr(error, "code", None)
    if getattr(error, "rc", None) == 2 and code in _OBSERVE_REFUSALS:
        return Outcome(False, "REFUSED", error_detail={"stage": "observe", "reason": code})
    return None


def _program_observe_failure(error):
    reason = None
    for fault in (error, error.__cause__):
        code = _reason(getattr(fault, "code", None), None)
        reason = reason or code
        if getattr(fault, "rc", None) != 2:
            continue
        if code in {"session_busy", "deadline", "child_deadline", "late_frame"}:
            return _hold("observe", code, "observe", retry_after_ms=50)
        if code in _PROGRAM_OBSERVE_REFUSALS:
            return Outcome(False, "REFUSED", error_detail={"stage": "observe", "reason": code})
    return Outcome(False, "UNCERTAIN_OUTCOME",
                   error_detail={"stage": "observe", "reason": reason or "program_observe_failed"})


_SECRETS = ("secrets_grant", "session_bus", "scope", "route", "proxy_identity", "reason", "password_store_requested",
             "service_owner", "scope_proved", "browser_calls", "keyring_reachability", "diagnosis", "site_decision")
_SECRETS_REMOVAL = ("proxy", "proxy_lifecycle", "socket_absent", "removal_proved")


_BROWSER_CLOSE_PHASES = (
    ("window_notify", ("sent", "not_sent")),
    ("cdp_release", ("released",)),
    ("profile_idle_after_notify", ("idle", "expired")),
    ("profile_idle_after_owner_term", ("idle", "expired")),
    ("group_term", ("sent", "absent")),
    ("group_term_grace", ("exited", "expired")),
    ("group_reap", ("reaped",)),
    ("profile_cleanup", ("removed", "kept")),
)
_PROGRAM_CLOSE_PHASES = (
    ("program_exit_after_notify", ("exited", "expired")),
    ("group_term_grace", ("exited", "expired")),
    ("escapee_term_grace", ("exited", "expired")),
)
# A process name is the kernel comm the native route already reduced to simple characters.
_PROCESS_NAME = re.compile(r"[A-Za-z0-9 ._-]{1,15}")
_SURVIVOR_CLASSES = ("leader", "member", "escapee")


def _process_named(pid, name):
    return (type(pid) is int and 1 < pid < 2**31
            and (name is None or (isinstance(name, str) and _PROCESS_NAME.fullmatch(name) is not None)))


def _close_survivors(rows):
    """Keep only well-formed killed or surviving processes, named by pid, class and comm."""
    if not isinstance(rows, list) or not rows:
        return None
    kept = [{"pid": row["pid"], "class": row["class"], "name": row.get("name")} for row in rows
            if isinstance(row, dict) and row.get("class") in _SURVIVOR_CLASSES
            and _process_named(row.get("pid"), row.get("name"))]
    return kept if len(kept) == len(rows) else None


def _browser_close_summary(native, host, names=_BROWSER_CLOSE_PHASES, survivors=False):
    method = native.get("close_method")
    if method not in ("graceful", "group_drain"):
        return {}
    summary = {"close_method": method}
    phases = {}
    reported = native.get("close_phases")
    if not isinstance(reported, dict):
        reported = {}
    for name, phase, outcomes in (
        *((name, reported.get(name), outcomes) for name, outcomes in names),
        ("resident_exit", host.get("exit_wait"), ("exited", "expired")),
    ):
        if isinstance(phase, dict):
            elapsed, outcome = phase.get("elapsed_ns"), phase.get("outcome")
            if type(elapsed) is int and 0 <= elapsed < 2**64 and outcome in outcomes:
                phases[name] = {"elapsed_ns": elapsed, "outcome": outcome}
                if survivors and (killed := _close_survivors(phase.get("survivors"))) is not None:
                    phases[name]["survivors"] = killed
    if phases:
        summary["close_phases"] = phases
    return summary


def _program_close_summary(native, host):
    """Program close method and phases, naming each process that needed KILL."""
    return _browser_close_summary(native, host, _PROGRAM_CLOSE_PHASES, survivors=True)


_RESIDUAL_LABELS = {"process_group": "process group", "escaped_child": "escaped child"}


def _program_close_residual(native):
    """Name what a failed native Program close left, from its typed residual only."""
    detail = native.get("detail") if isinstance(native, dict) else None
    start = detail.find('{"cause":') if isinstance(detail, str) else -1
    if start < 0:
        return None
    try:
        report, _ = json.JSONDecoder().raw_decode(detail, start)
    except ValueError:
        return None
    rows = report.get("residual")
    if not isinstance(rows, list) or not rows:
        return None
    named = []
    for row in rows:
        kind = row.get("kind") if isinstance(row, dict) else None
        if kind in _RESIDUAL_LABELS and _process_named(row.get("pid"), row.get("name")):
            named.append(f"{_RESIDUAL_LABELS[kind]} {row.get('name') or 'unnamed'} (pid {row['pid']})")
        elif kind == "private_display" and type(row.get("display")) is int:
            named.append(f"private display :{row['display']}")
        elif kind == "staging":
            named.append("instance staging")
        else:
            return None
    display = {"closed": "The private display is closed.",
               "retained": "The shared private display stays with its other sessions."}.get(
        report.get("display"), "The private display is still held.")
    return {"stage": SESSION_CLOSE, "reason": "program_residual",
            "next_action": ("Retry standpoint_session_close with a fresh request_id on the owning connection. "
                            f"Still present: {', '.join(named)}. {display}")}


def session_bus():
    """The address of the caller's session bus, where the account's keyring service listens.

    The environment names it for a process started inside the desktop session. Otherwise the
    bus the account's session runs on its runtime directory stands in, when it is there.
    """
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    if not address:
        runtime = os.environ.get("XDG_RUNTIME_DIR")
        socket = Path(runtime) / "bus" if runtime and Path(runtime).is_absolute() else None
        if socket is not None and socket.is_socket():
            address = "unix:path=" + str(socket)
    # Only the one form the native route accepts is worth naming to it.
    usable = isinstance(address, str) and address.startswith("unix:path=/") and "\0" not in address
    return address if usable else None


def persistent_store(*, create=False):
    """Where Standpoint keeps the browser profiles of its own. A caller names a profile, never a path."""
    config = os.environ.get("XDG_CONFIG_HOME")
    base = Path(config) if config and Path(config).is_absolute() else Path.home() / ".config"
    if create:
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
    return base.resolve() / "standpoint" / "browser-profiles"


def persistent_inventory():
    """Name the persistent profiles and their state. No profile content is read."""
    from standpoint._native import HostError, persistent_profiles

    try:
        return {"profiles": [{"name": name, "state": state}
                             for name, state in persistent_profiles(persistent_store())]}
    except HostError as error:
        return {"profiles": [], "reason": error.code}
    except (OSError, RuntimeError):
        return {"profiles": [], "reason": "persistent_profile_unavailable"}


def open_browser(allocation, launch):
    from standpoint import cli

    profile, executable, url = launch["profile"], launch["executable"], launch["url"]
    if not isinstance(allocation, cli._DynamicAllocation):
        return allocation.open(), None
    if profile["mode"] == "fresh":
        name = Path(executable).name
        owned_url = url == "about:blank" or url.partition(":")[0].lower() in {"http", "https", "file"}
        packaged = name in {"google-chrome", "google-chrome-stable"} or (
            Path(executable).is_absolute() and name not in {"chromium", "chromium-browser"})
        if not (owned_url and packaged):
            return allocation.open(), None

    allocation.open_stage = "allocation"
    root = profile.get("user_data_dir")
    if profile["mode"] == "persistent":
        try:
            root = os.fspath(persistent_store(create=True) / profile["name"])
        except (OSError, RuntimeError):
            raise LaunchUnavailable("LAUNCH_FAILED") from LaunchUnavailable("persistent_profile_unavailable")
    allocation._claim()
    allocation.open_stage = "browser_identity"
    runtime = cli.admit_native_runtime(cli.ROOT, cli._host_binary(), selected_release=allocation.selected_release)
    try:
        image = json.loads(runtime.module.browser_identity(executable))
    except runtime.module.HostError as exc:
        raise LaunchUnavailable(_OPEN_REFUSALS.get(exc.code, "LAUNCH_FAILED")) from exc

    allocation.open_stage = "display_reservation"
    display, reservation = allocation.paths.enter_context(cli._reserve_display())
    allocation.display = display
    allocation.display_endpoint = f"display:{display[1:]}"
    info = os.fstat(reservation.fileno())
    allocation.resources["reservation"] = {"display": display, "dev": info.st_dev, "ino": info.st_ino}
    allocation._record("reservation.json", status="starting")
    allocation._check_paths()
    allocation.open_stage = "resident_start"
    allocation.resources["host"] = host = {}
    client, _, allocation.incarnation = allocation.host.enter_context(
        cli._owned_host(allocation.run, runtime=runtime, display_reservation=(display, reservation),
                        evidence=host, temp_root=allocation.temp_root))
    allocation._record("resident.json", status="starting")
    allocation._check_paths()
    allocation._check_reservation(reservation)

    allocation.open_stage = "browser_open"
    if root is None and ":" not in profile.get("profile_id", ":"):
        # A listed identity without a root names a profile of the account's own root.
        root = os.fspath(_account_root())
    request = {
        "run": allocation.run_id,
        "placement": {"kind": "new", "display": display, "screen": "1280x900x24"},
        "executable_identity": image,
        "browser_family": "chrome",
        "profile_mode": profile["mode"],
        "source_profile_identity": profile.get("profile_id"),
        "user_data_dir": root,
        "profile_label": profile.get("profile_label"),
        "initial_url": url,
        "requested_capabilities": ["observe", "click", "type", "key"],
    }
    # Only a clone of one of the account's own profiles may reach the session keyring, and only
    # unless the caller opted out. A profile a handle seeded is not one of those, so no bus is
    # named for it. The browser receives that bus through the native route, never from here.
    if profile["mode"] == "private_clone":
        request["secrets_access"] = profile.get("secrets_access", True)
        if request["secrets_access"] and root is not None:
            request["secrets_bus"] = session_bus()
    try:
        session = cli._attempt_open(allocation.receipt, client.open_owned_browser, request, program=request)
    except runtime.module.HostError as exc:
        native = _native_open_attempt(exc, *_BROWSER_OPEN_STAGES)
        rolled_back = native.get("rollback_proved") is True
        if rolled_back or (exc.rc == cli.REFUSED and (
                cli._open_refused(exc, program=request)
                or exc.code in _OPEN_REFUSALS
                or exc.code in _RESIDENT_OPEN_REFUSALS)):
            allocation.receipt["open_attempt"]["outcome"] = "refused"
            code = _OPEN_REFUSALS.get(exc.code, "LAUNCH_FAILED")
            status = native.get("exit_status")
            if code == "LAUNCHER_EXITED" and type(status) is int and status != 0:
                code = "LAUNCH_FAILED"
            raise LaunchUnavailable(code) from exc
        raise
    allocation.session = session
    allocation.open_stage = "browser_binding"
    binding = cli._visual_session(session, allocation.incarnation, display, True)
    allocation.binding = allocation.receipt["session"] = binding
    require(binding["profile_mode"] == profile["mode"] and binding.get("profile_name") == profile.get("name") and
            binding["effective_dependencies"]["chrome"]["image"] == image, "unproved Chrome executable or profile")
    work = Path(host["work"]["path"])
    auth = Path(binding["xauthority"])
    require(auth.name == "Xauthority" and auth.parent.parent == work, "foreign Chrome display")
    with cli._directory_fd(auth.parent) as fd:
        allocation.resources["display_home"] = cli._resource_path(auth.parent, os.fstat(fd))
    allocation._check_reservation(reservation)
    allocation._check_paths()
    allocation._record("allocation.json", status="open")
    allocation.execute_raster = partial(_execute_edit, client, allocation.run_id)
    return session, OwnedBrowser(session, binding)


def _native_open_attempt(error, *stages):
    detail = getattr(error, "detail", None)
    if isinstance(detail, str):
        try:
            row = json.loads(detail)
        except ValueError:
            return {}
        if isinstance(row, dict) and row.get("stage") in stages:
            return row
    return {}


# Keep credential components and scalar exclusions in sync with the resident.
_LAUNCH_SECRET_KEY = re.compile(
    r"(?:^|[_-])(?:TOKENS?|SECRETS?|KEY|APIKEY|ACCESSTOKEN|AUTHTOKEN|REFRESHTOKEN|IDTOKEN|SESSIONTOKEN|"
    r"CLIENTSECRET|PRIVATEKEY|PASS|PASSWD|PASSWORD|PASSPHRASE|AUTH|AUTHORIZATION|COOKIES?|"
    r"CREDENTIALS?|BEARER|JWT)(?:$|[_-])",
    re.ASCII | re.IGNORECASE,
)
_LAUNCH_SECRET_SCALAR = re.compile(
    r"[0-9]|true|false|yes|no|on|off|none|null|auto|always|never|x11|wayland|tty|user|root",
    re.ASCII | re.IGNORECASE,
)
_LAUNCH_STDERR_PLACEHOLDER = re.compile(
    r"(?:--(?:user-data-dir|profile-directory)(?:=|[ \t]+))?\[(?:profile|home|runtime path|path|redacted|truncated)\]"
)


_LAUNCH_LOG_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
_LAUNCH_LOG_WORD = re.compile(r"\s*(\S+)")
_LAUNCH_LOG_HEADER = re.compile(
    r"(?:authorization|proxy-authorization|api-key|x-api-key|x-auth-token|token|secret|pass|"
    r"password|passwd|passphrase|cookie|set-cookie|credential|credentials|jwt):",
    re.ASCII | re.IGNORECASE,
)
_SOCKET_LENGTH_DIAGNOSTIC = r"private socket path is [0-9]+ bytes \(limit [0-9]+ bytes\)"
_CHROME_SOCKET_DIAGNOSTIC = re.compile(
    rf"{_SOCKET_LENGTH_DIAGNOSTIC}|"
    rf"Chrome TMPDIR /[^;]+: {_SOCKET_LENGTH_DIAGNOSTIC}; "
    rf"no short private directory under XDG_RUNTIME_DIR (?:<unset>|/[^;]+) or /[^;]+"
    rf"(?:; /[^;]+: {_SOCKET_LENGTH_DIAGNOSTIC})*"
)


def _strip_launch_log_escapes(line):
    # Match environment.rs::StderrEscape. Each line starts in the text state.
    if b"\x1b" not in line:
        return line
    clean = bytearray()
    state = "text"
    for byte in line:
        match state, byte:
            case "text", 0x1B:
                state = "escape"
            case "text", _:
                clean.append(byte)
            case "escape", 0x5B:  # [
                state = "sequence"
            case "escape", 0x5D | 0x50 | 0x58 | 0x5E | 0x5F:  # ] P X ^ _
                state = "control"
            case "escape", _ if 0x20 <= byte <= 0x2F:
                state = "sequence"
            case "sequence", _ if 0x20 <= byte <= 0x3F:
                continue
            case ("control" | "control_escape"), 0x07:
                state = "text"
            case "control_escape", 0x5C:  # Backslash ends an ESC-prefixed string terminator.
                state = "text"
            case ("control" | "control_escape"), 0x1B:
                state = "control_escape"
            case ("control" | "control_escape"), _:
                state = "control"
            case _, 0x1B:
                state = "escape"
            case _:
                state = "text"
    return clean


def _launch_log_spans(line, roots):
    # Resident startup output has not passed through the native launch stderr redactor.
    # Apply its profile, credential and path rules before publishing the diagnostic.
    home_roots = ["/home", *(root for root, label in roots.items() if label == "[home]")]
    runtime_roots = ["/tmp", "/var/tmp", "/run", *(root for root, label in roots.items() if label == "[runtime path]")]

    def path_root(value, root):
        return value.startswith(root) and (
            len(value) == len(root) or value[len(root)].isspace() or value[len(root)] in "/:,)]}'\"")

    offset = 0
    profile_value = secret_value = False
    while match := _LAUNCH_LOG_WORD.match(line, offset):
        end = offset = match.end()
        word = match[1].lstrip("([{")
        leading = end - len(word)
        key, equals, value = word.partition("=")
        if not equals or not re.fullmatch(r"[a-zA-Z0-9_-]+", key):
            key, value = "", word
        start = end - len(value)
        content = line[start:]
        quoted = content.startswith(("'", '"'))
        if quoted:
            close = re.search(r"(?<!\\)" + content[0], content[1:])
            stop = start + (close.end() + 1 if close else len(content))
            raw = line[start + 1:stop - bool(close)]
        else:
            root_size = max((len(root) for root in roots if path_root(content, root)), default=0)
            stop = start + root_size + len(re.match(r"\S*", content[root_size:])[0])
            raw = line[start:stop]
        value = raw.rstrip(".,:)]};")
        path = None
        if any(path_root(value, root) for root in home_roots):
            path = "[home]"
        elif any(path_root(value, root) for root in runtime_roots):
            path = "[runtime path]"
        if path is None and (re.search(r"\\|%2[fF]|%5[cC]", value) or (
                "/" in value and not re.fullmatch(r"[^/]*:[0-9]{4}/[0-9]{6}\.[0-9]{6}:.*", value))):
            path = "[path]"
        token = (not value.startswith("--") and re.fullmatch(r"[a-zA-Z0-9_-]{24,}", value)
                 and (re.search(r"[0-9]", value) or re.search(r"[a-z]", value) and re.search(r"[A-Z]", value)))
        scheme = word.lower() in {"basic", "bearer"}
        assignment = re.fullmatch(r"[A-Z_][A-Z_0-9]*", key) or (
            key != "--password-store" and _LAUNCH_SECRET_KEY.search(key))
        redact = assignment or secret_value and not scheme or token
        secret_value = secret_value and scheme or word.lower() == "bearer" or (
            path is None and _LAUNCH_LOG_HEADER.fullmatch(word))
        profile = profile_value
        profile_value = word in {"--user-data-dir", "--profile-directory"}
        if profile_value:
            yield leading, end, word
        if key in {"--user-data-dir", "--profile-directory"}:
            first, label = leading, f"{key}=[profile]"
        elif profile:
            first, label = start, "[profile]"
        elif redact:
            first, label = leading, "[redacted]"
        else:
            first, label = start, path
        if label:
            yield first, stop - (0 if quoted else len(raw) - len(value)), label
            offset = stop


def _redact_launch_environment(tail, *, raw_log=False):
    # The resident receives a restricted environment. Check the MCP process's values here.
    env = os.environ.copy()
    # Keep resident placeholders intact while finding paths and secrets in the original text.
    spans = [(match.start(), match.end(), match[0]) for match in _LAUNCH_STDERR_PLACEHOLDER.finditer(tail)]
    roots = {env.get(key, "").rstrip("/"): label for key, label in (
        ("XDG_RUNTIME_DIR", "[runtime path]"), ("TMPDIR", "[runtime path]"), ("HOME", "[home]"),
    )}
    roots.pop("", None)
    if raw_log:
        spans.extend(_launch_log_spans(tail, roots))
    for path in sorted(roots, key=len, reverse=True):
        root = re.escape(path)
        quoted = rf"""(?P<quote>["']){root}(?:/(?:(?!(?P=quote))[^\n])*)?(?P=quote)"""
        bare = rf"""(?<![\w./-]){root}(?:/[^\s"'<>;,]*)?(?=$|[\s"'<>;,.\]:)])"""

        for match in re.finditer(f"{quoted}|{bare}", tail):
            end = match.end() if match["quote"] is not None else match.start() + len(match[0].rstrip(".,:)]}"))
            spans.append((match.start(), end, roots[path]))

    secrets = {part for key, value in env.items() if _LAUNCH_SECRET_KEY.search(key)
               for part in map(str.strip, value.splitlines()) if part and not _LAUNCH_SECRET_SCALAR.fullmatch(part)}
    if secrets:
        parts = (re.escape(part) if len(part) >= 4 else rf"(?<![^\W_]){re.escape(part)}(?![^\W_])"
                 for part in sorted(secrets, key=len, reverse=True))
        spans.extend((match.start(1), match.end(1), "[redacted]")
                     for match in re.finditer(r"(?=(" + "|".join(parts) + r"))", tail))

    merged = []
    for start, end, label in sorted(spans, key=lambda span: (span[0], -span[1])):
        if not merged or start >= merged[-1][1]:
            merged.append((start, end, label))
        elif end > merged[-1][1]:
            merged[-1] = (merged[-1][0], end, "[redacted]")
    clean = []
    copied = 0
    for start, end, label in merged:
        clean.extend((tail[copied:start], label))
        copied = end
    clean.append(tail[copied:])
    return "".join(clean).encode("utf-8", "replace")[:512].decode("utf-8", "ignore").rstrip()


def _launch_stderr_fields(native, reason):
    if "child_stderr_tail" not in native:
        return {}
    tail = native["child_stderr_tail"]
    if isinstance(tail, str) and tail.count("\n") < 3 and len(tail.encode("utf-8", "surrogatepass")) <= 512:
        return {"child_stderr_tail": _redact_launch_environment(tail)}
    return {"child_stderr_tail": None, "launch_reason": reason}


def _launch_reason(native, fallback):
    reason = native.get("reason")
    if reason == "not_captured":
        reason = native.get("launch_reason")
    if isinstance(reason, str) and reason in _LAUNCH_NATIVE_REASONS:
        return reason
    return fallback


def _program_candidate(native):
    stage, reason = native.get("candidate_stage"), native.get("candidate_reason")
    if isinstance(stage, str) and isinstance(reason, str) and reason in _PROGRAM_CANDIDATES.get(stage, ()):
        return {"candidate_stage": stage, "candidate_reason": reason}
    return {}


def _launch_recovery(reason):
    return _LAUNCH_RECOVERY.get(reason) or (remedy(reason) or {}).get("next_action")


def _record_open_attempt(allocation, cause, public, native):
    receipt = getattr(allocation, "receipt", None)
    if not isinstance(receipt, dict):
        return
    previous = receipt.get("open_attempt", {})
    pending = receipt.get("open_started") or getattr(allocation, "rollback_unproved", False)
    outcome = previous.get("outcome", "UNCERTAIN_OUTCOME" if pending else "refused")
    attempt = {**public, "code": public["reason"], "rc": getattr(cause, "rc", None), "outcome": outcome}
    if os_cause := wire.os_cause(native.get("cause")):
        attempt["cause"] = os_cause
    receipt["open_attempt"] = attempt


def _resident_log_fields(allocation):
    missing = {"host_log_tail": None, "host_log_tail_reason": "not_captured"}
    run_fd = getattr(allocation, "run_fd", None)
    if run_fd is None:
        return missing
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open("standpoint-host.log", flags, dir_fd=run_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                return missing
            # Keep one extra byte to identify a clipped path or secret at the boundary.
            offset = max(0, info.st_size - 8193)
            raw = os.pread(fd, 8193, offset)
        finally:
            os.close(fd)
    except OSError:
        return missing
    if offset or len(raw) > 8192:
        raw = raw[1:] if raw.startswith(b"\n") else b"[truncated]\n" + raw.partition(b"\n")[2]
    lines = []
    remaining = 512
    for line in reversed(raw.split(b"\n")):
        line = _LAUNCH_LOG_CONTROL.sub("", _strip_launch_log_escapes(line).decode("utf-8", "replace")).strip()
        if not line:
            continue
        tail = _redact_launch_environment(line, raw_log=True)
        tail = tail.encode()[:remaining].decode("utf-8", "ignore")
        if not tail:
            break
        lines.append(tail)
        remaining -= len(tail.encode()) + 1
        if remaining <= 0 or len(lines) == 3:
            break
    return {"host_log_tail": "\n".join(reversed(lines))} if lines else missing


def _browser_open_failure(allocation, launch, error):
    cause = error.__cause__ if isinstance(error, LaunchUnavailable) and error.__cause__ else error
    stage = getattr(allocation, "open_stage", "allocation")
    raw = getattr(cause, "code", None)
    fallback = "launch_failed"
    if isinstance(cause, (NativeRuntimeError, LaunchUnavailable)):
        fallback = _reason(raw.lower() if isinstance(raw, str) else None, fallback)
    reason = _launch_reason({"reason": raw}, fallback)
    exit_status = None
    if stage == "display_reservation":
        if type(cause) is wire.WireError and str(cause) == "no unused private display":
            raw = "display_unavailable"
        if isinstance(raw, str):
            reason = _DISPLAY_OPEN_REASONS.get(raw, reason)
    if stage == "resident_start":
        exit_status = getattr(allocation, "resources", {}).get("host", {}).get("returncode")
    native = _native_open_attempt(cause, *_BROWSER_OPEN_STAGES, "program_open")
    if native:
        stage = "browser_launch" if native["stage"] == "program_open" else native["stage"]
        reason = _launch_reason(native, reason)
        if type(native.get("exit_status")) is int:
            exit_status = native["exit_status"]
    public = {"executable": Path(launch["executable"]).name, "argv_class": launch["profile"]["mode"],
              "stage": stage, "reason": reason, "exit_status": exit_status}
    if stage == "resident_start":
        public.update(_resident_log_fields(allocation))
    public.update(_launch_stderr_fields(native, reason))
    diagnostic = native.get("detail")
    if stage == "browser_launch" and isinstance(diagnostic, str) and diagnostic:
        if (reason == "socket_path_too_long" and not _LAUNCH_LOG_CONTROL.search(diagnostic)
                and _CHROME_SOCKET_DIAGNOSTIC.fullmatch(diagnostic)):
            # The native socket-length diagnostic names the roots the caller can shorten.
            public["next_action"] = diagnostic
        elif reason in {"runtime", "staging_replaced", "staging_parent_unproved", "staging_cleanup_unproved"}:
            clean = _LAUNCH_LOG_CONTROL.sub("", _strip_launch_log_escapes(diagnostic.encode("utf-8", "replace"))
                                            .decode("utf-8", "replace"))
            if redacted := _redact_launch_environment(clean, raw_log=True):
                public["next_action"] = redacted
    category = error.code if isinstance(error, LaunchUnavailable) else "LAUNCH_FAILED"
    public.setdefault("next_action", _launch_recovery(reason) or _launch_recovery(category) or "inspect_session")
    if (stage in {"browser_launch", "cdp_attach", "profile_source", "profile_clone", "profile_prepare"}
            and (exit_status is None or "child_stderr_tail" in public) and (os_cause := wire.os_cause(native.get("cause")))):
        public["cause"] = os_cause
    _record_open_attempt(allocation, cause, public, native)
    return public


def _vm_open_failure(allocation, cause, detail, code):
    detail = dict(detail) if detail is not None else {
        "stage": "vm_binding", "executable": "remote-viewer", "argv_class": "prepared_vm", "exit_status": None,
    }
    raw = detail.get("reason", getattr(cause, "code", None))
    reason = raw.lower() if isinstance(raw, str) else None
    if reason not in _VM_OPEN_REASONS:
        fallback = {"vm_registration": "vm_launch_unavailable", "vm_viewer": "viewer_startup_unproved"}
        fallback = fallback.get(detail["stage"], "vm_identity_unproved")
        if isinstance(cause, NativeRuntimeError) or reason in _LAUNCH_NATIVE_REASONS:
            reason = _reason(reason, fallback)
        else:
            reason = fallback
    detail["reason"] = reason
    if action := _launch_recovery(reason):
        detail["next_action"] = action
    elif not detail.get("next_action"):
        detail["next_action"] = _launch_recovery(code) or "inspect_session"
    _record_open_attempt(allocation, cause, detail, {})
    return detail


class OwnedBrowser:
    def __init__(self, session, binding):
        self.session = session
        # Names the session in `standpoint view`. No file and no receipt holds it.
        self.title = os.memfd_create(f"standpoint-{session.id}")
        weakref.finalize(self, os.close, self.title)
        self.tabs = None
        self.text_receiver = None
        self.clipboard_receiver = False
        self.modal = False
        self.handoff = False
        self.first_paint_pending = False
        self.paint_pending = False
        self.untold = None
        self.popups = ()
        self.targets_truncated = False
        self.downloads = []
        self.profile = {"profile_id": binding["profile_id"], "profile_mode": binding["profile_mode"]}
        if "profile_name" in binding:
            self.profile["profile_name"] = binding["profile_name"]
        # The native receipt field of the keyring route's end, when the browser has a route receipt.
        self.removal = None
        if "clone" in binding:
            clone = binding["clone"]
            self.profile["clone"] = {key: clone[key] for key in (
                "source_profile_id", "source_inventory_profile_id", "source_label", "method", "files",
                "logical_bytes", "reflink_files", "copied_files", "excluded_entries", "skipped_files",
                "unstable_files", "elapsed_ns",
            )}
            access = clone["source_access"]
            self.profile["clone"]["source_access"] = {key: access[key] for key in (
                "entries_read", "read_only", "no_follow", "write_attempts", "create_attempts",
                "credential_entries_copied", "credential_entries_skipped",
                "user_data_dir_is_clone", "samples", "source_fd_count", "scan_complete",
            )}
        # The keyring route as the native receipt describes it: its grant, its scope and what
        # says whether a refused sign-in is a keyring matter. No bus address and no message.
        if isinstance(binding.get("secrets"), dict):
            secrets = binding["secrets"]
            self.profile["secrets"] = {key: deepcopy(secrets[key]) for key in _SECRETS if key in secrets}
            self.removal = ("secrets", _SECRETS_REMOVAL)

    def observe(self, frame):
        self.tabs = None
        self.text_receiver = None
        self.clipboard_receiver = False
        self.modal = False
        self.handoff = False
        self.first_paint_pending = False
        self.paint_pending = False
        self.untold = None
        self.popups = ()
        self.targets_truncated = False
        self.downloads = []
        projection = json.loads(self.session.browser_observe(frame["frame_id"]))
        require(projection["publication"] == frame["frame_id"] and
                projection["sequence"] == frame["sequence"] and
                wire.sha256(projection["document_id"]), "foreign Chrome publication")
        rows = projection["targets"]
        self.targets_truncated = projection.get("targets_truncated") is True
        self.downloads = projection.get("downloads", [])
        self.text_receiver = projection.get("text_receiver")
        self.clipboard_receiver = projection.get("clipboard_receiver") is True
        targets = tuple(public_target(row["id"], row["role"], row["name"], row["box"], enabled=row["enabled"],
                                      focused=row["focused"], editable=row["editable"], source="cdp",
                                      actions=row["actions"] if row["enabled"] else [], select=row.get("select"))
                        for row in rows)
        if projection.get("modal") is True:
            require(len(targets) == 1 and targets[0]["role"] == "dialog" and targets[0]["focused"]
                    and targets[0]["name"] in _DIALOG_KINDS
                    and set(targets[0]["actions"]) <= {"key"}, "invalid Chrome dialog publication")
            self.modal = True
        elif "tabs" in projection:
            self.tabs = projection
            title = next((row["title"] for row in projection["tabs"] if row["active"]), "").encode()
            os.pwrite(self.title, title, 0)
            os.ftruncate(self.title, len(title))
        self.handoff = not self.modal and projection.get("handoff") is True
        self.first_paint_pending = not self.modal and projection.get("first_paint_pending") is True
        self.paint_pending = not self.modal and projection.get("paint_pending") is True
        self.popups = projection.get("popups", ())
        if "untold" in projection:
            self.untold = [dict(zip("xywh", place, strict=True)) for place in projection["untold"]]
        return projection["document_id"], targets

    @staticmethod
    def tab_command(observation, action):
        tabs = getattr(observation, "browser_tabs", None)
        kind = action["kind"]
        if kind == "key_visible":
            keysym = chord(action)
            operation = _TAB_KEYS.get(keysym)
            # Without another tab, Ctrl+W closes the window. The resident refuses that with its reason.
            if operation is not None and (operation != "close" or keysym in (tabs or {}).get("tab_shortcuts", ())):
                return operation, dict(kind="tab_key", target=observation.document_id, keysym=keysym)
        if (kind == "type_visible" and tabs is not None and tabs["tab_url"]
                and "\t" not in action["text"]
                and re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", action["text"])):
            return "navigate", dict(kind="tab_url", target=observation.document_id, url=action["text"])
        return None

    @staticmethod
    def select_key(observation, keysym):
        return keysym in _BROWSER_SELECT_KEYS and any(
            row["focused"] and "select" in row and "key" in row["actions"] for row in observation.targets)

    @staticmethod
    def edit_target(observation, kind, region=None):
        if getattr(observation, "browser_modal", False):
            return False
        fields = [row for row in observation.targets if row["focused"] and row["enabled"]
                  and row["editable"] and "select" not in row and kind in row["actions"]]
        if len(fields) != 1:
            return False
        if kind == "type" and not fields[0]["id"].startswith("datalist-"):
            return False
        if region is None:
            return True
        left, top, width, height = (fields[0]["box"][key] for key in _REGION_KEYS)
        x, y, w, h = (region[key] for key in _REGION_KEYS)
        return x <= left and y <= top and left + width <= x + w and top + height <= y + h

    @classmethod
    def visual_edit(cls, observation, action, region):
        return region is not None and (
            action["kind"] == "key_visible" and chord(action) in _BROWSER_EDIT_KEYS
            and cls.edit_target(observation, "key", region)
            or action["kind"] == "type_visible" and cls.edit_target(observation, "type", region))

    def execute(self, observation, decision, images, cancellation, tab_command=None):
        action = decision["action"]
        clipboard = clipboard_action(action)
        kind = clipboard or action["kind"]
        modal = getattr(observation, "browser_modal", False)
        keysym = chord(action)
        select_key = False
        native_select = False
        if tab_command is not None:
            operation, native_action = tab_command
            tabs = getattr(observation, "browser_tabs", None) or {}
            if native_action["kind"] == "tab_key" and native_action["keysym"] not in tabs.get("tab_shortcuts", ()):
                raise BrowserActionRefused("UNSUPPORTED_CAPABILITY", reason="unsupported_capability")
        else:
            visual_edit = self.visual_edit(observation, action, decision["expectation"].get("region"))
            if visual_edit:
                kind = kind.removesuffix("_visible")
            edit_key = kind == "key" and keysym in _BROWSER_EDIT_KEYS and self.edit_target(observation, "key")
            if (decision["expectation"]["kind"] != ("changed_region" if visual_edit else "state_change")
                    or kind not in {"click", "type", "key", *CLIPBOARD_EFFECTS}):
                raise BrowserActionRefused("UNSUPPORTED_CAPABILITY", reason="unsupported_capability")
            allowed_keys = {"return", "enter", "escape"} if modal else {"return", "enter"}
            select_key = not modal and kind == "key" and self.select_key(observation, keysym)
            if (modal and kind != "key") or (kind == "key" and keysym not in allowed_keys and not (select_key or edit_key)):
                raise BrowserActionRefused("UNSUPPORTED_CAPABILITY", reason="unsupported_capability")
            if clipboard:
                targets = [row for row in observation.targets if row["focused"] and row["enabled"]
                           and row["editable"] and "select" not in row]
            else:
                targets = [row for row in observation.targets if kind in row["actions"] and
                           (row["id"] == action["element_id"] if kind == "click" else row["focused"])
                           and (kind != "key" or ("select" in row) == select_key)
                           and (not edit_key or row["enabled"] and row["editable"])
                           and (not modal or row["role"] == "dialog"
                                and action.get("element_id") in (None, row["id"]))]
            if len(targets) != 1:
                raise BrowserActionRefused("STALE_FRAME")
            native_select = "select" in targets[0]
            native_action = {"kind": kind, "target": targets[0]["id"]}
            if kind == "type":
                native_action["text"] = action["text"]
            elif kind == "key":
                native_action["keysym"] = keysym if select_key or edit_key else "Escape" if keysym == "escape" else "Enter"
        frame_id = observation.metadata["frame_id"]
        if cancellation.is_set():
            raise BrowserActionRefused("CANCELLED")
        from standpoint.cli import _retry_busy

        try:
            # A window that samples the session makes the resident refuse this before it runs.
            proof = json.loads(_retry_busy(self.session.browser_input, frame_id, native_action))
        except ValueError as exc:
            if not _refused_unsent(exc):
                raise
            code = exc.code
            if code == "custody_unavailable":
                raise BrowserActionRefused("CANCELLED") from exc
            # Nothing was sent. From here the code only words the refusal. The resident parks the pointer
            # on an inert margin when it proves one, so a fresh view can retry after a tooltip.
            detail = _native_click_detail(exc) if kind == "click" else None
            status, reason, unsent = "REFUSED", code, code
            if code in _BROWSER_INPUT_STALE:
                status, reason = "STALE_FRAME", "stale_target" if code == "stale_browser_target" else detail or code
                unsent = detail or reason
            elif native_select and (code in _BROWSER_OPTION_REFUSALS or code == "browser_effect_already_present"):
                if option := action.get("text"):
                    reason = f"{code} {json.dumps(option[:120])}"
            elif code in _UNSUPPORTED and not clipboard:
                status, unsent = "UNSUPPORTED_CAPABILITY", None
            elif code not in _BROWSER_REFUSED_ACTION:
                reason = unsent = detail or code
            raise BrowserActionRefused(status, reason=reason, delivery_reason=unsent,
                                       next_action=_BROWSER_REFUSED_ACTION.get(code)) from exc
        require(proof["frame_id"] == frame_id and wire.positive(proof["sequence"])
                and proof["sequence"] == observation.metadata["sequence"]
                and proof["target"] == native_action["target"],
                "foreign Chrome settlement")
        # The passive V1 facts are private. They leave the proof before it is published.
        click_facts = proof.pop("feedback", None)
        # The resident samples the same CDP field before and after input. For
        # typing it checks the exact bounded edit before returning the value hash.
        effect = proof.get("effect")
        browser_effect = None
        value_sha256 = None
        browser_documents = None
        tab_effect = None
        browser_dialog = None
        browser_download = None
        diagnostic = None
        if isinstance(effect, dict):
            browser_download = effect.get("download")
            if effect.get("kind") == "unproved":
                reason = effect.get("diagnostic" if kind == "click" else "reason")
                if isinstance(reason, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason):
                    diagnostic = reason
            elif clipboard:
                copy = (effect.get("kind") == "private-clipboard-copy" and clipboard == "copy"
                        and effect.get("generation") == proof["control_epoch"])
                paste = (effect.get("kind") == "field_value" and clipboard == "paste"
                         and wire.sha256(effect.get("clipboard_sha256")))
                if ((copy or paste) and wire.sha256(effect.get("sha256"))
                        and wire.sha256(observation.document_id) and effect.get("document_id") == observation.document_id):
                    value_sha256 = effect["sha256"]
                    browser_effect = (CLIPBOARD_EFFECTS[clipboard], native_action["target"])
            elif tab_command is not None and (effect.get("kind"), effect.get("operation")) == ("tab_changed", operation):
                before, after = effect.get("before_document_id"), effect.get("after_document_id")
                count, successor_count = effect.get("before_count"), effect.get("after_count")
                delta = {"open": 1, "close": -1, "switch": 0, "navigate": 0, "back": 0, "forward": 0}[operation]
                url_digest = effect.get("url_sha256")
                local_url = native_action["url"] if operation == "navigate" else None
                local_proved = (local_url is None or not local_url.startswith("file:") or
                                url_digest == sha256(local_url.encode()).hexdigest())
                if (wire.sha256(before) and wire.sha256(after) and before == observation.document_id and before != after
                        and wire.positive(count) and wire.positive(successor_count) and successor_count == count + delta
                        and (operation not in {"navigate", "back", "forward"} or wire.sha256(url_digest))
                        and local_proved):
                    browser_documents = (before, after)
                    browser_effect = ("structured-document-change", after)
                    tab_effect = {key: effect[key] for key in ("operation", "before_count", "after_count", "url_sha256")
                                  if key in effect}
            elif (modal and kind == "key" and effect.get("kind") == "modal_closed"
                  and effect.get("dialog") == targets[0]["name"]
                  and effect.get("accepted") is (keysym != "escape")):
                browser_effect = ("structured-modal-closed", native_action["target"])
            elif (not modal and tab_command is None and kind in {"click", "type", "key"}
                  and effect.get("kind") == "modal_opened" and isinstance(effect.get("dialog"), str)
                  and effect["dialog"] in _DIALOG_KINDS):
                browser_dialog = effect["dialog"]
                browser_effect = ("structured-modal-opened", native_action["target"])
            elif (not modal and not native_select and kind == "type" and effect.get("kind") == "field_value"
                  and wire.sha256(effect.get("sha256"))):
                if action["kind"] == "type_visible":
                    value_sha256 = effect["sha256"]
                browser_effect = ("structured-field-value", native_action["target"])
            elif (kind == "key" and not modal and not native_select and effect.get("kind") == "field_key"
                  and effect.get("focused") is True and wire.sha256(effect.get("sha256"))
                  and effect.get("document_id") == observation.document_id
                  and isinstance(selection := effect.get("selection"), list) and len(selection) == 2
                  and all(type(offset) is int and 0 <= offset <= 8192 for offset in selection)
                  and selection[0] <= selection[1]):
                value_sha256 = effect["sha256"]
                proof_kind = ("structured-field-value" if keysym in _BROWSER_VALUE_KEYS | {"enter", "return"}
                              else "caret-position")
                browser_effect = (proof_kind, native_action["target"])
            elif (native_select and (kind == "type" or select_key)
                  and effect.get("kind") == "select_value" and isinstance(selected := effect.get("selected"), dict)
                  and selected.get("events") == ["input", "change"]
                  and isinstance(selected.get("value"), str) and isinstance(selected.get("label"), str)):
                browser_effect = ("structured-field-value", native_action["target"])
            elif kind == "click" and effect.get("kind") == "focused_control":
                browser_effect = ("structured-field-focus", native_action["target"])
            elif not modal and kind == "click" and effect.get("kind") == "dom_changed":
                browser_effect = ("structured-dom-change", native_action["target"])
            elif not modal and kind in {"click", "key"} and effect.get("kind") == "download" and browser_download:
                browser_effect = ("download-started", native_action["target"])
            elif (kind == "click" and effect.get("kind") == "form_submitted"
                  and effect.get("trusted") is True and effect.get("default_prevented") is True):
                browser_effect = ("form-submitted", native_action["target"])
            elif not modal and kind in {"click", "key"} and effect.get("kind") == "document_changed":
                before, after = effect.get("before_document_id"), effect.get("after_document_id")
                if wire.sha256(before) and wire.sha256(after) and before == observation.document_id and before != after:
                    browser_documents = (before, after)
                    browser_effect = ("structured-document-change", native_action["target"])
        try:
            evidence = (images.publish(json_bytes(proof), "json", DESCRIPTION_LIMIT),)
        except (OSError, ValueError):
            evidence = ()
        return Settlement(proof["control_epoch"], evidence, browser_effect=browser_effect,
                          browser_value_sha256=value_sha256,
                          browser_documents=browser_documents, browser_tab_effect=tab_effect,
                          browser_dialog=browser_dialog, browser_download=browser_download,
                          browser_input_diagnostic=diagnostic,
                          click_facts=click_facts)


class _SessionExecutor:
    """Serialize session work without making a stalled adapter an interpreter exit dependency."""

    def __init__(self, name):
        self._jobs = SimpleQueue()
        self._lock = Lock()
        self._closed = False
        self._started = False
        self._thread = Thread(target=self._run, name=name, daemon=True)

    def submit(self, fn, /, *args, **kwargs):
        with self._lock:
            if self._closed:
                raise RuntimeError("session executor is shut down")
            if not self._started:
                self._thread.start()
                self._started = True
            future = Future()
            self._jobs.put((future, partial(fn, *args, **kwargs)))
            return future

    def _run(self):
        while (job := self._jobs.get()) is not None:
            future, call = job
            if future.set_running_or_notify_cancel():
                try:
                    result = call()
                except BaseException as error:
                    future.set_exception(error)
                else:
                    future.set_result(result)
                    del result
            del job, future, call

    def shutdown(self, wait=True):
        with self._lock:
            if not self._closed:
                self._closed = True
                self._jobs.put(None)
        if wait and self._started:
            self._thread.join(timeout=_SHUTDOWN_SECONDS)


def _pressed(actor, observed, action, region):
    """The action and region that carry a key: `key` when something reads its effect back, else the whole frame."""
    if action["kind"] != "key" or region is not None:
        return action, region
    extent = observed.metadata.get("width"), observed.metadata.get("height")
    if None in extent:
        return action, region
    keysym = chord(action)
    if actor.kind == "browser":
        tabs = getattr(observed, "browser_tabs", None) or {}
        read_back = (getattr(observed, "browser_modal", False)
                     or actor.browser is not None and (
                         keysym in {"return", "enter"} and any(
                             row["focused"] and "key" in row["actions"] for row in observed.targets)
                         or OwnedBrowser.select_key(observed, keysym)
                         or keysym in _BROWSER_EDIT_KEYS and OwnedBrowser.edit_target(observed, "key")))
        offered = observed.raster or keysym in tabs.get("tab_shortcuts", ())
    else:
        controls = observed.program_controls
        dialog = (observed.window is not None and observed.window.dialog
                  or controls is not None and controls.dialog)
        read_back = (dialog and keysym in {"return", "enter", "escape", "tab"}
                     or keysym == "tab" and controls is not None and controls.focus is not None
                     or keysym in {"ctrl+s", "ctrl+shift+s"} and (
                         getattr(actor.allocation, "program_documents", None) is not None
                         or getattr(actor.allocation, "program_document", None) is not None))
        offered = not read_back and actor.kind == "program" and "key_visible" in observed.program_raster_actions
    if read_back or not offered or clipboard_action(action) in getattr(observed, "clipboard_actions", ()):
        return action, region
    return action | {"kind": "key_visible"}, dict(zip(_REGION_KEYS, (0, 0, *extent), strict=True))


def _window_shortcut(actor, observed, action):
    return (actor.kind == "program" and getattr(observed, "windows", None) is not None
            and action["kind"] == "key_visible" and chord(action) in _WINDOW_SHORTCUTS)


class SessionActor:
    def __init__(self, principal, allocate, stopping, images, requests):
        self.identity = uuid4().hex
        self.principal, self.allocate, self.stopping = principal, allocate, stopping
        self.images, self.requests = images, requests
        self.pool = _SessionExecutor("standpoint-session")
        self.capture_pool = None
        self.capture_flight = None
        self.startup_capture = None
        # The actor registers the view. The coordinator decides abandonment and completion.
        self.view_lock = Lock()
        self.successor_view = None
        self.pending_jobs = 0
        self.replay_check = None
        self.allocation = self.session = self.lease = self.observation = self.proposal = None
        self.published_lease = None
        self.prior_close_lease = None
        self.proposals = {}
        self.expired_proposals = set()
        self.open_request_id = None
        self.open_deadline = None
        self.program_image = None
        self.browser = None
        self.text_sha256 = None
        self.ready_views = False
        # A bounded visual successor's OCR cutoff, scoped to that capture.
        self._visual_ocr_by = None
        self.closing = Event()
        self.close_context = None
        self.cleanup_grant = None
        self.state = "OPENING"
        self.cleanup_timed_out = False
        self._defer_disposal = False
        self.input_fenced = False
        self.input_uncertain = False
        self.authority_revoked = False
        # The human took control and gave it back. The AI has not resumed yet.
        self.human_returned = False

    def _retire_observation(self):
        observed, self.observation = self.observation, None
        if observed is not None:
            observed.release()

    def snapshot(self):
        # Session lists are status snapshots. Only a joined operation publishes a lease.
        state = self.state
        if self.cleanup_timed_out and state != "CLOSED":
            state = "CLEANUP_UNPROVED"
        elif self.closing.is_set() and state in {"AGENT", "HUMAN", "HOLD", "INPUT_UNCERTAIN"}:
            state = "CLOSING"
        elif state == "AGENT" and self.busy:
            state = "BUSY"
        return {"session_id": self.identity, "state": state}

    @property
    def busy(self):
        return self.pending_jobs != 0

    def admits(self, request):
        lease = self.lease
        op, context = request["op"], request["context"]
        if op == WAIT_VERIFY:
            proposal = self.proposals.get(request["args"]["proposal_id"])
            return proposal is not None and context == proposal.context
        if op == SESSION_CLOSE and self.close_context is not None:
            return all(context[key] == value for key, value in self.close_context.items())
        if op != SESSION_CLOSE and (self.closing.is_set() or self.state in {"CLOSED", "CLEANUP_UNPROVED"}):
            return False
        if lease is None:
            return False
        if lease.admits(request, self.principal):
            return True
        # A look that followed the window and then failed left the caller its published context.
        if op in {OBSERVE, SESSION_RESUME, SESSION_CLOSE} and self._published_admits(request, lease):
            return True
        return op == SESSION_CLOSE and self._prior_close_admits(request, lease)

    def lease_refusal(self, request, *, check_guest=False):
        if self.state == "CLOSED":
            return _no_lease("session_closed")
        if self.closing.is_set() or self.stopping.is_set() or self.state == "CLEANUP_UNPROVED":
            return _no_lease("session_closing")
        if self.state == "HUMAN":
            return _no_lease("human_return_pending", "await_return")
        if self.state == "HOLD" and self.human_returned:
            return _no_lease("human_returned", "session_resume")
        if check_guest:
            handle = getattr(self.allocation, "handle", None)
            if isinstance(handle, PreparedVmHandle):
                guest = handle.launcher
                try:
                    exited = _process_stat(guest.pid, guest.birth)[0] in {"Z", "X", "x"}
                except (FileNotFoundError, ProcessLookupError, ValueError):
                    exited = True
                except OSError:
                    exited = False
                if exited:
                    return _no_lease("guest_vmm_exited")
        lease = self.lease
        epoch = request["context"].get("control_epoch")
        if (lease is not None and lease == self.published_lease and self.state == "AGENT"
                and not (self.authority_revoked or self.input_fenced) and request["op"] != WAIT_VERIFY
                and wire.positive(epoch) and epoch < lease.control_epoch
                and replace(lease, control_epoch=epoch).admits(request, self.principal)):
            return _no_lease("superseded_context", "observe", next_context=_context(lease))
        return _no_lease("lease_unavailable")

    def _published_admits(self, request, lease):
        # A settled async proposal can advance native custody before its new context is returned.
        published = self.published_lease
        return (published is not None and published.authority_epoch == lease.authority_epoch
                and published.admits(request, self.principal))

    def _prior_close_admits(self, request, lease):
        prior = self.prior_close_lease
        return (not self.authority_revoked and prior is not None and prior.control_epoch + 1 == lease.control_epoch
                and replace(prior, control_epoch=lease.control_epoch) == lease
                and prior.admits(request, self.principal))

    def _advance_control_lease(self, epoch):
        if epoch != self.lease.control_epoch:
            self.prior_close_lease = self.lease
            self.lease = replace(self.lease, control_epoch=epoch)

    def request_close(self, request):
        context = request["context"]
        self.close_context = {key: context[key] for key in (*BOUND, "session_id")}
        opaque = getattr(request, "opaque_claim", None)
        if opaque is not None:
            self.cleanup_grant = (opaque.scope, replace(opaque.context, targets=frozenset(), guest_extent=None,
                                                        expires_ns=None, spent=True))
        self.closing.set()

    def _status(self):
        status = native_status(self.session)
        require(isinstance(status, dict) and status.get("session") == self.session.id
                and status.get("host") == self.allocation.incarnation
                and wire.positive(status.get("control_epoch")), "foreign native status")
        return status

    def _native_input_fence(self, status):
        # ViewStatus supplies this witness only for an underlying AI holder.
        # A bare "fenced" can instead mean takeover or lost custody.
        return (self.input_fenced and (self.browser is not None or self.kind == "program")
                and status.get("holder") == "fenced" and status.get("input_fenced") is True)

    def _native_custody(self):
        try:
            status = self._status()
        except (ValueError, OSError):
            status = {}
        holder = status.get("holder")
        input_fence = self._native_input_fence(status)
        transition = status.get("human_return")
        returned = (isinstance(transition, dict) and wire.positive(transition.get("take_epoch"))
                    and transition["take_epoch"] > self.lease.control_epoch)
        self.human_returned = returned and holder == "ai"
        if holder in {"human", "fenced"} and not input_fence or returned:
            self.authority_revoked = True
        if self.authority_revoked or (holder != "ai" and not input_fence):
            self._retire_observation()
            self.state = "HUMAN" if holder == "human" else "HOLD"
        return status

    def _live(self, *, read_only=False, follow_windows=False):
        if self.closing.is_set() or self.stopping.is_set() or self.lease is None:
            return False
        status = self._native_custody()
        holder_is_ai = status.get("holder") == "ai" and status.get("input_fenced", False) is False
        if (follow_windows and (self.browser is not None or self.kind == "program" and "program_windows" in status)
                and holder_is_ai and not self.authority_revoked and not self.input_fenced
                and status["control_epoch"] > self.lease.control_epoch):
            self._advance_control_lease(status["control_epoch"])
        current_lease = holder_is_ai and status["control_epoch"] == self.lease.control_epoch
        fenced_read = read_only and self.input_fenced and (holder_is_ai or self._native_input_fence(status))
        if not self.authority_revoked and (current_lease or fenced_read):
            if not self.input_fenced:
                self.state = "AGENT"
            elif self.input_uncertain:
                self.state = "INPUT_UNCERTAIN"
            return True
        self._retire_observation()
        if holder_is_ai:
            self.state = "HOLD"
        return False

    def _owns_fence(self, proposal):
        return (self.input_fenced and self.lease is not None and proposal is not None and self.proposal is proposal
                and self.proposals.get(proposal.identity) is proposal and proposal.outcome is not None
                and self.lease.admits({"context": proposal.context}, self.principal)
                and proposal.metadata["control_epoch"] == self.lease.control_epoch
                and proposal.outcome.result.get("proposal_id") == proposal.identity
                and proposal.outcome.result.get("observation_id") == proposal.observation_id
                and proposal.outcome.result.get("decision_sha256") == proposal.supplied.sha256)

    def resume(self):
        status = self._native_custody()
        returned = status.get("human_return")
        if (self.closing.is_set() or self.stopping.is_set() or status.get("holder") != "ai"
                or status.get("input_fenced", False) is not False or not isinstance(returned, dict)
                or not wire.positive(returned.get("take_epoch")) or not wire.positive(returned.get("control_epoch"))
                or returned["take_epoch"] <= self.lease.control_epoch
                or returned["take_epoch"] + 1 != returned["control_epoch"]
                or returned["control_epoch"] != status["control_epoch"]):
            return _no_lease("human_return_unproved", "await_return")
        if self.input_fenced:
            if not self._owns_fence(self.proposal):
                return Outcome(False, "INPUT_UNCERTAIN")
            delivery = self.proposal.outcome.result.get("delivery", {})
            count = delivery.get("dispatch_count")
            if type(count) is not int or (delivery.get("status"), count) not in (("delivered", 1), ("not_sent", 0)):
                return Outcome(False, "INPUT_UNCERTAIN")
            # A take cannot occupy the epoch consumed by the original dispatch.
            if (delivery["status"] == "delivered" and self.kind != "vm"
                    and returned["take_epoch"] <= self.lease.control_epoch + 1):
                return _no_lease("human_return_unproved", "await_return")
        verify_receiver = getattr(self.allocation, "verify_human_return", None)
        if self.kind in {"program", "browser"} and verify_receiver is not None:
            try:
                verify_receiver(status)
            except (OSError, ValueError, KeyError, TypeError):
                return _no_lease("human_return_unproved", "await_return")
            current = self._native_custody()
            if (self.closing.is_set() or self.stopping.is_set() or current.get("holder") != "ai"
                    or current.get("input_fenced", False) is not False or current.get("human_return") != returned
                    or current.get("control_epoch") != returned["control_epoch"]):
                return _no_lease("human_return_unproved", "await_return")
        self._retire_observation()
        self.prior_close_lease = None
        self.lease = replace(self.lease, control_epoch=status["control_epoch"],
                             authority_epoch=self.lease.authority_epoch + 1)
        self.authority_revoked = self.input_fenced = self.input_uncertain = self.human_returned = False
        self.state = "AGENT"
        return Outcome(True, "OK", {**self.snapshot(), "state": self.state, "context": _context(self.lease)})

    def _verification(self, proposal, delivery, *, pending=False, **effect):
        return verification_result(proposal.identity, proposal.observation_id, delivery, pending=pending, **effect)

    def _native_evidence(self, reply):
        if reply is not None:
            try:
                terminal = reply.get("terminal") if isinstance(reply, dict) else None
                if isinstance(terminal, dict) and "feedback" in terminal:
                    # The passive V1 facts are private. Publish the receipt without them.
                    reply = dict(reply, terminal={key: value for key, value in terminal.items()
                                                  if key != "feedback"})
                return (self.images.publish(json_bytes(reply), "json", DESCRIPTION_LIMIT),)
            except (OSError, ValueError):
                pass
        return ()

    pending_verification = staticmethod(_pending_verification)

    def _native_digest(self, proposal, body):
        original = proposal.metadata
        frame = original["frame_id"]
        if self.kind == "vm":
            run = getattr(self.allocation, "run_id_native", None)
            require(isinstance(run, str) and bool(run.strip()), "missing native VM run")
            decision = proposal.supplied.decision
            expected = {"run": run, "proposal_id": proposal.identity,
                        "host": original["host"], "session": original["session"], "frame": frame,
                        "target": original["guest"]["target"],
                        "decision": dict(decision, observation=frame)}
            require(body == expected, "foreign native VM proposal")
            proposal_digest = getattr(sys.modules.get("standpoint.cli"), "_proposal_digest", _proposal_digest)
            return proposal_digest(json_bytes(expected).decode(), "editor")
        run = getattr(self.allocation, "run_id", None)
        require(isinstance(run, str) and bool(run.strip()), "missing native run")
        decision = proposal.native_decision or proposal.supplied.decision
        action = decision["action"]
        bound_save = (action["kind"] == "key" and chord(action) == "ctrl+s"
                      and getattr(self.allocation, "program_document", None) is not None)
        if self.kind == "program" and (action["kind"] == "type" or bound_save):
            target = "edit-" + original["frame_id"]
            require(action["element_id"] in (None, target), "foreign issued editable")
            action = dict(action, element_id=target)
        expected = {"run": run, "proposal_id": proposal.identity,
                    "host": original["host"], "session": original["session"], "frame": frame, "target": frame,
                    "decision": dict(decision, observation=frame, action=action)}
        if (self.kind == "program" and getattr(self.allocation, "program_documents", None) is not None
                and _save_as_enter_focus(proposal.window, decision)):
            expected["focus_program"] = "main"
        require(body == expected, "foreign native proposal")
        return _proposal_digest(json_bytes(expected).decode(), "visual")

    @staticmethod
    def _issued_frame(before, original):
        return (isinstance(before, dict)
                and all(type(before.get(key)) is type(original[key]) and before[key] == original[key]
                        for key in _FRAME_KEYS))

    def _issued_before(self, before, proposal):
        original = proposal.metadata
        if self.kind != "vm":
            return self._issued_frame(before, original)
        if not isinstance(before, dict):
            return False
        region = proposal.supplied.decision["expectation"]["region"]
        box = [region[key] for key in ("x", "y", "w", "h")]
        generation = original["guest"]["layout"]["generation"]
        got_region = before.get("region")
        return (isinstance(got_region, list) and len(got_region) == 4
                and all(type(a) is int and a == b for a, b in zip(got_region, box, strict=True))
                and type(before.get("generation")) is type(generation) and before["generation"] == generation
                and isinstance(before.get("sha256"), str) and wire.sha256(before["sha256"])
                and before["sha256"] == original.get("guest_prior_sha256"))

    def _validate_native_terminal(self, proposal, body, sha, reply):
        require(isinstance(reply, dict) and isinstance(reply.get("terminal"), dict), "invalid proposal terminal")
        action = body["decision"]["action"]
        visual = self.kind == "program" or action["kind"] in RASTER_ACTIONS
        checked = program_reply(reply, action) if visual else reply
        validate_proposal_reply(checked, body, expected_digest=sha)
        terminal = reply["terminal"]
        if terminal["status"] == "refused":
            require(type(terminal["dispatch_count"]) is int and terminal["dispatch_count"] == 0
                    and isinstance(terminal.get("reason"), str) and bool(terminal["reason"].strip())
                    and terminal.get("ack") is None and terminal.get("effect") is None
                    and ("before" not in terminal or self._issued_before(terminal["before"], proposal)),
                    "contradictory refusal")
        elif terminal["status"] == "unknown":
            require("before" not in terminal or self._issued_before(terminal["before"], proposal),
                    "foreign attempt before")
        return terminal

    def _terminal(self, proposal, settled):
        body = settled.native_body
        sha = self._native_digest(proposal, body)
        return self._validate_native_terminal(proposal, body, sha, settled.native_reply)

    @staticmethod
    def _follows(frame, original, previous, epoch):
        return (isinstance(frame, dict)
                and all(type(frame.get(key)) is type(original[key]) and frame[key] == original[key]
                        for key in _WINDOW_KEYS)
                and isinstance(frame.get("frame_id"), str) and frame["frame_id"].strip()
                and frame["frame_id"] not in (original["frame_id"], previous["frame_id"])
                and wire.sha256(frame.get("sha256"))
                and wire.positive(frame.get("control_epoch")) and frame["control_epoch"] == epoch
                and wire.positive(frame.get("sequence")) and frame["sequence"] > previous["sequence"])

    def _frame_matches(self, frame, publication, meta):
        binding = wire.Binding(self.allocation.run_id, self.session.id, hex(meta["xid"]), 1, 1,
                               self.allocation.incarnation)
        return (frame == wire.Frame(binding, meta["frame_id"], meta["sequence"], meta["sha256"])
                and publication == replace(binding, generation=meta["sequence"], control_epoch=meta["control_epoch"]))

    def _retry_program_read(self, call, *, deadline=None):
        """Retry a read-only Program frame check across transient viewer contention."""
        closing = getattr(self, "closing", None)
        stopping = getattr(self, "stopping", None)

        def halted():
            return (closing is not None and closing.is_set()) or (stopping is not None and stopping.is_set())

        if halted():
            raise ParentDeadline("session_closing")
        start = time.monotonic()
        has_deadline = deadline is not None and deadline != math.inf
        if has_deadline and not start < deadline:
            raise ParentDeadline("deadline")
        cutoff = start + _PROGRAM_BUSY_RETRY_SECONDS
        if has_deadline:
            cutoff = min(deadline, cutoff)
        while True:
            if halted():
                raise ParentDeadline("session_closing")
            try:
                result = call()
            except (OSError, ValueError) as error:
                if isinstance(error, BlockingIOError) or isinstance(error.__cause__, BlockingIOError):
                    raise
                if "session_busy" not in (getattr(error, "code", None), getattr(error.__cause__, "code", None)):
                    raise
                if halted():
                    raise ParentDeadline("session_closing") from error
                now = time.monotonic()
                if has_deadline and not now < deadline:
                    raise ParentDeadline("deadline") from error
                if now >= cutoff:
                    raise
                pause = min(_PROGRAM_BUSY_PAUSE, cutoff - now)
                if closing is not None:
                    woke = closing.wait(pause)
                else:
                    time.sleep(pause)
                    woke = False
                if woke or halted():
                    raise ParentDeadline("session_closing") from error
                now = time.monotonic()
                if has_deadline and not now < deadline:
                    raise ParentDeadline("deadline") from error
                if now >= cutoff:
                    raise
            else:
                if halted():
                    raise ParentDeadline("session_closing")
                return result

    def _probe_program(self, proposal, *, document=None, readback=None, deadline=None,
                       control=False, retain=None, sample=None):
        begin_ns = _shadow_clock()
        with _dispatch_span("discarded_capture"):
            frame = self.session.capture()
        meta = None
        try:
            meta, rgb, _ = describe_native_frame(frame)
            current = self._retry_program_read(
                lambda: program_window(self.session, self.allocation.binding["binding"], meta,
                                       project=_program_window),
                deadline=deadline,
            )
            require(proposal.window is not None and _same_drawable(proposal.window, current),
                    "Program settlement drawable changed")
            require(document is None or document.matches(current), "Program document changed")
            projection_frame = (
                _BoundedProgramProjection(frame, deadline, retry=self._retry_program_read)
                if callable(getattr(frame, "program_editable", None))
                else frame
            )
            if readback is not None:
                if control:
                    witness, _, ax = _program_witness(projection_frame, meta)
                    if ax.get("ax_readiness") == "pending":
                        return meta, None
                    require(witness is not None, "Program AX receiver changed")
                read_deadline = deadline
                if (scale := getattr(proposal, "scale", None)) is not None:
                    child = time.monotonic() + 1.5 * scale
                    read_deadline = child if deadline is None else min(deadline, child)
                controls = (readback.read(current) if read_deadline is None
                            else readback.read(current, deadline=read_deadline))
                rechecked = self._retry_program_read(lambda: readback.window(meta), deadline=deadline)
                require(rechecked == current, "Program control readback is stale")
                if sample is not None:
                    # Copy the private observer's crop while this frame and readback are joined.
                    sample(meta, rgb, begin_ns)
                if retain is not None:
                    retain(meta["frame_id"])
                    frame = None
                return meta, controls
            raw, witness, reason, _ = _read_program_witness(projection_frame, meta)
            edit, _ = _edit_witness(witness, reason, meta)
            if document is None and raw is not None and "insert_readback" in raw:
                edit = dict(edit or {}, insert_readback=raw["insert_readback"])
            return meta, edit
        finally:
            if frame is not None:
                cancel_native_frame(self.session, frame, meta)

    @staticmethod
    def _bound_program_edit(edit, meta):
        return (isinstance(edit, dict) and edit.get("status") == "available" and edit.get("frame_id") == meta["frame_id"]
                and edit.get("element_id") == "edit-" + meta["frame_id"]
                and edit.get("enabled") is True and edit.get("visible") is True and edit.get("focused") is True
                and "selection" in edit and edit["selection"] is None
                and box_in_bounds(edit.get("bounds"), meta["width"], meta["height"])
                and type(edit.get("caret")) is int
                and isinstance(edit.get("text"), str) and len(edit["text"]) <= 4096
                and 0 <= edit["caret"] <= len(edit["text"]))

    @staticmethod
    def _proves_program_insert(action, original, native_effect, first, after, last):
        native = native_effect.get("editable")
        if native_effect.get("kind") != "visible-buffer-insert" or not all(
                SessionActor._bound_program_edit(edit, meta)
                for edit, meta in ((first, original), (native, native_effect["after"]), (last, after))):
            return False
        # Native proof binds the same editable across the insert. A scrollbar can
        # resize it, so compare bounds between the two successor reads.
        if last["bounds"] != native["bounds"]:
            return False
        caret = first["caret"]
        return (exact_edit(first["text"], native["text"], (caret, caret), action["text"])
                and last["text"] == native["text"] and last["caret"] == native["caret"] == caret + len(action["text"]))

    @staticmethod
    def _program_insert_sample_reason(sample, frame, expected, caret, receiver=None):
        if not isinstance(sample, dict) or sample.get("frame_id") != frame:
            return "ax_edit_readback_unavailable"
        if sample.get("reason") == "ax_edit_receiver_changed":
            return "ax_edit_receiver_changed"
        if "reason" in sample or not wire.sha256(sample.get("receiver_sha256")):
            return "ax_edit_readback_unavailable"
        if receiver is not None and sample["receiver_sha256"] != receiver:
            return "ax_edit_receiver_changed"
        if sample.get("value_sha256") != expected:
            return "ax_edit_value_mismatch"
        if type(sample.get("caret")) is not int or sample["caret"] != caret:
            return "ax_edit_caret_mismatch"
        return None

    def _program_insert_effect(self, proposal, settled, native_effect, epoch):
        native_after = native_effect["after"]
        native_frame = native_after["frame_id"]
        scoped = "insert_readback" in native_effect
        kind = native_effect.get("kind")
        if scoped:
            native = native_effect["insert_readback"]
            if not (kind in {"visible-buffer-insert", "program-insert-readback"}
                    and isinstance(native, dict) and native.get("frame_id") == native_frame):
                return None, None
        else:
            native_edit = native_effect.get("editable")
            if not (kind == "visible-buffer-insert" and isinstance(native_edit, dict)
                    and native_edit.get("status") == "available" and native_edit.get("frame_id") == native_frame
                    and native_edit.get("element_id") == "edit-" + native_frame):
                return None, None

        after, edit = self._probe_program(proposal)
        # A successor from another drawable or control epoch invalidates recovery.
        if not all(type(after.get(key)) is type(native_after[key]) and after[key] == native_after[key]
                   for key in (*_DRAWABLE_KEYS, "control_epoch")):
            return None, None

        original, issued = proposal.metadata, settled.issued_editable
        action = proposal.supplied.decision["action"]
        follows = self._follows(after, original, native_after, epoch)
        if scoped:
            if not follows or not self._bound_program_edit(issued, original):
                return None, "ax_edit_readback_unavailable"
            text, caret = issued["text"], issued["caret"]
            value = text[:caret] + action["text"] + text[caret:]
            expected = sha256(value.encode()).hexdigest()
            caret += len(action["text"])
            reason = self._program_insert_sample_reason(native, native_frame, expected, caret)
            if reason is not None or kind != "visible-buffer-insert":
                return None, reason or "ax_edit_readback_unavailable"
            independent = edit.get("insert_readback") if isinstance(edit, dict) else None
            reason = self._program_insert_sample_reason(independent, after["frame_id"], expected, caret,
                                                        native["receiver_sha256"])
            if reason is not None:
                return None, reason
        elif not (follows and self._proves_program_insert(action, original, native_effect, issued, after, edit)):
            return None, "independent_effect_unproved"
        return _EffectProof("visible-buffer-insert", "type", issued["element_id"],
                            original["frame_id"], after["frame_id"]), None

    def _save_as_insert_effect(self, proposal, settled, epoch):
        original = proposal.metadata
        issued = settled.program_controls
        meta, current = self._probe_program(proposal, readback=self.allocation.program_readback)
        if (not self._follows(meta, original, original, epoch) or current is None
                or (current.application, current.window, current.focus) !=
                (issued.application, issued.window, issued.focus)):
            return None
        before, after = _focused_filename(issued), _focused_filename(current)
        text = settled.native_body["decision"]["action"]["text"]
        if before is None or after is None or after == before or len(after) > len(before) + len(text):
            return None
        # The chooser reports the same focused entry and its value, without a caret offset.
        prefix = len(os.path.commonprefix((before, after)))
        suffix = len(os.path.commonprefix((before[::-1], after[::-1])))
        if after.find(text, max(0, len(after) - len(text) - suffix), prefix + len(text)) >= 0:
            return _EffectProof("visible-buffer-insert", "type", "edit-" + original["frame_id"],
                                original["frame_id"], meta["frame_id"])

    def _program_click_effect(self, proposal, settled, previous, epoch):
        original = proposal.metadata
        readback = self.allocation.program_readback
        before, target = settled.program_controls, settled.program_target
        # Share the AT-SPI readback budget across all successor probes.
        scale = getattr(proposal, "scale", None)
        deadline = time.monotonic() + (3 if scale is None else 5 * scale)
        frame_id = None

        def retain(identity):
            nonlocal frame_id
            frame_id = identity

        sample = partial(_shadow_sample, proposal, cutoff=deadline)
        # Keep the watch on the current successor grant until the next capture or settlement exit.
        try:
            while True:
                after, current = self._probe_program(
                    proposal, readback=readback, deadline=deadline, control=True, retain=retain,
                    sample=sample)
                if not self._follows(after, original, previous, epoch) or time.monotonic() >= deadline:
                    return None
                if current is not None:
                    if (before.application, before.window) != (current.application, current.window):
                        return None
                    if readback.calculator:
                        if len(before.values) == len(current.values) == 1:
                            (node, value), = before.values
                            (current_node, current_value), = current.values
                            if current_node == node and current_value != value:
                                return _EffectProof("program-control-value", "click", target["id"],
                                                    original["frame_id"], after["frame_id"],
                                                    value_sha256=digest(current_value.encode("utf-8")))
                    else:
                        issued, successor = before.control(target), current.control(target)
                        if issued and successor and issued[0] == successor[0] and issued[1] != successor[1]:
                            # The private observer needs a transition the pointer motion cannot cause.
                            proposal.latched = _latched_transition(target, issued[1], successor[1])
                            return _EffectProof("program-control-state", "click", target["id"],
                                                original["frame_id"], after["frame_id"])
                if not self._current_authority(epoch):
                    return None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                # The resident paces successor captures on the issued control's AT-SPI watch.
                timing = after.get("_native_timing", {})
                stages = timing.get("stages", ()) if isinstance(timing, dict) else ()
                if not any(isinstance(stage, list) and stage and stage[0] in _CONTROL_WAKE_SPANS
                           for stage in stages):
                    time.sleep(min(0.025, remaining))
                    if time.monotonic() >= deadline or not self._current_authority(epoch):
                        return None
                previous = after
        finally:
            if frame_id is not None:
                cancel_frame(self.session, frame_id)

    def _independent_effect(self, proposal, settled, native_effect, epoch):
        original = proposal.metadata
        native = native_effect.get("after", original)
        action = proposal.supplied.decision["action"]
        kind, target, goal = None, None, "not_evaluated"
        after = settled.after
        if self.kind == "program" and settled.expected_save:
            if (proposal.supplied.decision["expectation"]["kind"] == "changed_region"
                    and native_effect.get("region_changed") is not True):
                return None, goal
            document = self.allocation.program_document
            deadline = time.monotonic() + 1.5 * (getattr(proposal, "scale", None) or 1)
            while document.read() not in settled.expected_save and time.monotonic() < deadline:
                time.sleep(0.025)
            after, edit = self._probe_program(proposal, document=document)
            issued = settled.issued_editable
            if (self._follows(after, original, native, epoch) and edit is not None and edit["focused"]
                    and all(edit[key] == issued[key] for key in ("text", "bounds"))
                    and document.read() in settled.expected_save):
                kind, target = "persisted-program-bytes", issued["element_id"]
        elif self.kind == "program" and settled.program_controls is not None:
            if action["kind"] == "click":
                # The native ACK can precede both repaint and AT-SPI readback convergence.
                return self._program_click_effect(proposal, settled, native, epoch), goal
            readback = self.allocation.program_readback
            before = settled.program_controls
            after, current = self._probe_program(proposal, readback=readback)
            if (self._follows(after, original, native, epoch) and current is not None
                    and (before.application, before.window) == (current.application, current.window)
                    and action["kind"] == "key" and current.focus is not None and current.focus != before.focus):
                kind, target = "structured-focus", before.focus[1]
        elif not self._follows(after, original, native, epoch):
            return None, goal
        elif action["kind"] == "type":
            first, last = settled.text_before, settled.text_after
            if (isinstance(first, TextSample) and isinstance(last, TextSample)
                    and action.get("element_id") in (None, first.control)
                    and all(self._frame_matches(sample.frame, sample.publication, meta)
                            and box_in_bounds(sample.geometry, meta["width"], meta["height"])
                            for sample, meta in ((first, original), (last, after)))):
                kind, target = text_effect(first, last, action["text"], field=self.kind == "browser"), first.control
        elif settled.view_before is not None and settled.view_after is not None:
            (old_frame, before), (new_frame, current) = settled.view_before, settled.view_after
            require(all(self._frame_matches(frame, view.publication, meta)
                        and view.geometry[2:] == (meta["width"], meta["height"])
                        and (view.browser_evidence is None or view.browser_evidence.frame == frame)
                        for frame, view, meta in ((old_frame, before, original), (new_frame, current, after))),
                    "foreign verification view")
            verb, _, issued = _prepare(action, before, before, {"click", "key"})
            perception = self.allocation.perception
            kind, target = perception.effect(before, current, verb, issued), issued.identity
            if kind == "structured-form-store-check":
                return None, goal
            if kind and callable(getattr(perception, "effect_goal", None)):
                try:
                    goal = perception.effect_goal(current)
                except (OSError, ValueError, KeyError, TypeError):
                    goal = "unverified"
        proof = _EffectProof(kind, action["kind"], target, original["frame_id"], after["frame_id"]) if kind else None
        return proof, goal

    def _click_feedback(self, observed, settled, action):
        """Join a legacy semantic click's native facts to the frame it was issued on.

        Return the retained facts, the reason they are absent, or None for an
        action the private V1 observer does not cover. This never raises.
        """
        try:
            if not isinstance(settled, Settlement) or action["kind"] != "click":
                return None
            meta = observed.metadata
            if self.browser is not None:
                effect = settled.browser_effect
                if effect is None or effect[0] != "structured-field-focus":
                    return None
                facts = settled.click_facts
                row, = (row for row in observed.targets if row["id"] == effect[1])
                box = _focus_region(row["box"], meta)
            elif self.kind == "program" and settled.program_target is not None:
                terminal = settled.native_reply["terminal"]
                if terminal.get("status") != "settled" or terminal.get("dispatch_count") != 1:
                    return None
                facts = terminal.get("feedback")
                box = tuple(settled.program_target["box"][key] for key in _REGION_KEYS)
            else:
                return None
            return _join_click_facts(facts, meta, observed.frame, box)
        except Exception:
            return "native_facts_invalid"

    def _shadow_vote(self, proposal, result, feedback, sample, epoch):
        """Evaluate one joined action. Return the vote, the reason for none, and the sample used."""
        original, delivery = proposal.metadata, result["delivery"]
        if isinstance(feedback, str):
            return None, feedback, None, 0
        if result["status"] != "settled" or delivery["status"] != "delivered" or delivery["dispatch_count"] != 1:
            return None, "native_effect_unjoined", None, 0
        if self.kind == "program":
            if self.allocation.program_readback.calculator:
                # The value changes on the display, whose extent this readback does not witness.
                return None, "extent_unwitnessed", None, 0
            if proposal.latched is not True:
                return None, "hover_only_transition", None, 0
        if (sample is None or sample.metadata["frame_id"] != result["effect"].get("after_frame")
                or not self._follows(sample.metadata, original, original, epoch)):
            return None, "successor_sample_absent", None, 0
        if sample.begin_ns <= feedback.ack_ns:
            return None, "sample_before_ack", sample, 0
        if not sample.timely:
            return None, "sample_past_cutoff", sample, 0
        width = feedback.region[2]
        if _local_delta(feedback.cold, sample.crop, width, feedback.hover):
            return True, None, sample, 0
        extra, previous = 0, sample.metadata
        sampler = _LEGACY_SHADOW_SAMPLER
        if callable(sampler):
            # Lab only: later raw samples of this same action, inside the same cutoff.
            for meta, rgb, begin_ns in sampler(self, proposal, sample.cutoff):
                if extra == _SHADOW_EXTRA_SAMPLES or time.monotonic() >= sample.cutoff:
                    break
                if not (self._follows(meta, original, previous, epoch) and begin_ns > feedback.ack_ns
                        and box_in_bounds(feedback.region, meta["width"], meta["height"])
                        and self._current_authority(epoch)):
                    break
                extra, previous = extra + 1, meta
                later = _ShadowSample(meta, _crop(rgb, meta["width"], feedback.region), begin_ns,
                                      sample.cutoff, True)
                if _local_delta(feedback.cold, later.crop, width, feedback.hover):
                    return True, None, later, extra
        return False, None, sample, extra

    def _legacy_shadow(self, proposal, result, settled):
        """Record the private V1 observation of one legacy semantic click.

        The profile is off. The default verifier already decided the reply. A
        complete joined sample without new local pixels is an evaluated false.
        A missing baseline, ACK, timely crop or identity leaves the vote absent.
        One original action votes once. A failure here never changes the proposal.
        """
        feedback, sample = getattr(proposal, "feedback", None), getattr(proposal, "sample", None)
        if feedback is None:
            return
        proposal.feedback = proposal.sample = None
        begin = _shadow_cost_clock()
        try:
            original = proposal.metadata
            key = (original["host"], original["session"], original["xid"], original["pid"],
                   original["start_time"], proposal.identity, proposal.supplied.sha256)
            seen = self.__dict__.setdefault("_shadow_keys", set())
            if key in seen or proposal.shadow is not None:
                return
            epoch = original["control_epoch"] + 1
            vote, reason, used, extra = self._shadow_vote(proposal, result, feedback, sample, epoch)
            joined = isinstance(feedback, _ClickFeedback)
            record = {
                "schema": _SHADOW_SCHEMA, "profile": "V1", "surface": self.kind,
                "session_id": self.identity, "proposal_id": proposal.identity,
                "observation_id": proposal.observation_id, "decision_sha256": proposal.supplied.sha256,
                "target": settled.browser_effect[1] if self.browser is not None else settled.program_target["id"],
                "before_frame": original["frame_id"],
                "after_frame": used.metadata["frame_id"] if used is not None else None,
                "control_epoch": epoch, "would_settle": vote, "reason": reason,
                "default_status": result["status"], "dispatch_count": result["delivery"]["dispatch_count"],
                "region": list(feedback.region) if joined else None,
                "cold_sha256": feedback.cold_sha256 if joined else None,
                "pressed_sha256": feedback.pressed_sha256 if joined else None,
                "after_sha256": digest(used.crop) if used is not None else None,
                "ack_ns": feedback.ack_ns if joined else None,
                "sample_ns": used.begin_ns if used is not None else None,
                "lag_ns": used.begin_ns - feedback.ack_ns if used is not None else None,
                "extra_samples": extra,
            }
            record["cost_ns"] = _shadow_cost_clock() - begin
            if len(seen) >= 4 * _SHADOW_LEDGER:
                seen.clear()
            seen.add(key)
            proposal.shadow = record
            self.__dict__.setdefault("legacy_shadow", deque(maxlen=_SHADOW_LEDGER)).append(record)
        except Exception:
            # The passive observer has no say in the proposal.
            pass

    def _current_authority(self, epoch):
        status = self._native_custody()
        return (not self.closing.is_set() and not self.stopping.is_set()
                and not self.authority_revoked and status.get("holder") == "ai"
                and status.get("input_fenced", False) is False and status["control_epoch"] == epoch)

    def _receiver_successor(self, action, region, original, joined):
        """Check a native join of a disappearing named receiver against the click.

        The resident read both controls at the dispatched point. Both are click
        controls, the issued receiver is named, the successor is a different
        (role, name) control, and both hold the point inside the caller's
        region and the issued frame.
        """
        if not (self.kind == "program" and action["kind"] == "click_at" and isinstance(joined, dict)
                and set(joined) == {"issued", "successor"}):
            return False
        x, y = action.get("x"), action.get("y")
        if not (type(x) is int and type(y) is int):
            return False
        views = []
        for key in ("issued", "successor"):
            view = joined[key]
            if not (isinstance(view, dict) and set(view) == {"role", "name", "bounds"}
                    and view["role"] in _SUCCESSOR_CLICK_ROLES and isinstance(view["name"], str)
                    and box_in_bounds(view["bounds"], original["width"], original["height"])):
                return False
            left, top, width, height = view["bounds"]
            if not (left <= x < left + width and top <= y < top + height):
                return False
            views.append((view["role"], view["name"], tuple(view["bounds"])))
        left, top, width, height = region
        # A moved or restyled receiver keeps its (role, name): it did not disappear.
        return (bool(views[0][1]) and views[0][:2] != views[1][:2]
                and left <= x < left + width and top <= y < top + height)

    def _raster_effect(self, proposal, effect, epoch):
        original = proposal.metadata
        native_after = effect["after"]
        if self.browser is not None and effect.get("kind") == "browser-download" and effect.get("download"):
            # The resident joined the file to this input. The checked frame after it is the successor.
            return _EffectProof("download-started", proposal.supplied.decision["action"]["kind"], str(original["xid"]),
                                original["frame_id"], native_after["frame_id"])
        region = proposal.supplied.decision["expectation"]["region"]
        before, after = effect.get("before_region_sha256"), effect.get("after_region_sha256")
        recapture = effect.get("recapture_region_sha256")
        first = effect.get("after_region_frame_id")
        kind = "browser-region-change" if self.browser is not None else "program-region-change"
        action = proposal.supplied.decision["action"]
        program_key = self.kind == "program" and action["kind"] == "key_visible"
        browser_bound = (self.browser is not None and effect.get("semantic_readback") == "cdp"
                         and proposal.document_id is not None
                         and effect.get("before_document_id") == effect.get("after_document_id") == proposal.document_id)
        browser_focus = browser_bound and action["kind"] == "click_at"
        browser_text = (browser_bound and action["kind"] == "type_visible"
                        and wire.sha256(effect.get("field_value_sha256")))
        caret = effect.get("caret")
        box = tuple(region[key] for key in _REGION_KEYS)
        if not (effect.get("kind") == kind and effect.get("region_changed") is True
                and effect.get("region") == region and wire.sha256(before) and wire.sha256(after)
                and before == proposal.crop_sha256 and before != after and before != recapture
                and (after == recapture or caret is not None and wire.sha256(recapture))
                and isinstance(first, str) and first and first not in {original["frame_id"], native_after["frame_id"]}):
            return None
        joined = effect.get("receiver_successor")
        if joined is not None:
            # The native join reads the point actually dispatched (a mark_id resolves
            # into native_decision) and exists only on the AT-SPI readback route.
            dispatched = (getattr(proposal, "native_decision", None) or proposal.supplied.decision)["action"]
            if not (effect.get("semantic_readback") == "atspi" and effect.get("ax_fallback") is None
                    and self._receiver_successor(dispatched, box, original, joined)):
                return None
        if caret is not None:
            if not isinstance(caret, dict):
                return None
            mask = caret.get("box")
            if not ((program_key or browser_focus or browser_text) and box_in_bounds(mask, box[2], box[3])
                    and mask[2] <= min(16, mask[3]) and mask[3] <= 40
                    and wire.sha256(caret.get("content_sha256"))):
                return None

        # A caret may change phase after native settlement in a single phase.
        retry_until = time.monotonic() + 0.9 if (program_key or browser_focus or browser_text) and caret is None else None
        previous = native_after
        while True:
            with _dispatch_span("discarded_capture", enabled=self.kind == "program"):
                frame = self.session.capture()
            meta = None
            try:
                meta, rgb, _ = describe_native_frame(frame)
                if not self._follows(meta, original, previous, epoch):
                    return None
                actual = crop_sha256(rgb, meta["width"], box)
                matches = actual != before and (actual == recapture or caret is not None
                          and _caret_content_sha256(rgb, meta["width"], box, mask) == caret["content_sha256"])
                if self.browser is not None and (matches or retry_until is not None):
                    document, _ = self.browser.observe(meta)
                    if (effect.get("before_document_id"), effect.get("after_document_id")) != (
                            proposal.document_id, document):
                        return None
                if matches:
                    if self.browser is None:
                        read = (partial(program_window, project=_program_window)
                                if self.kind == "program" else _program_window)
                        current = self._retry_program_read(
                            partial(read, self.session, self.allocation.binding["binding"], meta))
                        if proposal.window is None or not _same_drawable(proposal.window, current):
                            return None
                    return _EffectProof("program-region-change", action["kind"], str(original["xid"]),
                                        original["frame_id"], meta["frame_id"], region=box,
                                        value_sha256=effect["field_value_sha256"] if browser_text else None,
                                        region_before_sha256=before, region_after_sha256=actual)
                previous = meta
            finally:
                cancel_native_frame(self.session, frame, meta)
                del frame
            if retry_until is None or time.monotonic() >= retry_until or not self._current_authority(epoch):
                return None
            time.sleep(0.05)

    def _startup_dialog_effect(self, proposal, effect):
        """Follow the resident's join of a closed startup dialog to the primary behind it."""
        original, window, after = proposal.metadata, proposal.window, effect["after"]
        keys = ("xid", "pid", "start_time")
        dialog, root, successor = (tuple(effect[name][key] for key in keys)
                                   for name in ("dialog", "root", "successor"))
        epoch = after["control_epoch"]
        if not (window is not None and dialog == window.drawable == tuple(original[key] for key in keys)
                and root[0] == window.main and successor[1:] == root[1:] and successor[0] != dialog[0]
                and successor == tuple(after[key] for key in keys)
                and all(after[key] == original[key] for key in ("host", "session"))
                and after["frame_id"] != original["frame_id"] and after["sequence"] > original["sequence"]
                # The input and the lost dialog each advance the native epoch.
                and wire.positive(epoch) and epoch > original["control_epoch"] + 1
                and self._current_authority(epoch)):
            return None
        with _dispatch_span("discarded_capture"):
            frame = self.session.capture()
        meta = None
        try:
            meta, _, _ = describe_native_frame(frame)
            current = self._retry_program_read(
                partial(program_window, self.session, self.allocation.binding["binding"], meta, project=_program_window))
            # The primary may still lay itself out. Its identity, order and epoch may not change.
            layout = {key: meta[key] for key in ("geometry_epoch", "width", "height")}
            if (self._follows(meta, after | layout, after, epoch)
                    and current is not None and not current.dialog and current.drawable == successor
                    and self._current_authority(epoch)):
                return _EffectProof("program-startup-dialog-closed", proposal.supplied.decision["action"]["kind"],
                                    str(original["xid"]), original["frame_id"], meta["frame_id"])
            return None
        finally:
            cancel_native_frame(self.session, frame, meta)
            del frame

    def _browser_settlement(self, proposal, settled, wants_view):
        original = proposal.metadata
        epoch = original["control_epoch"] + 1
        # The events of the window add to the epoch that the input spent.
        if not wire.positive(settled.control_epoch) or settled.control_epoch < epoch:
            return self._verification(proposal, delivery_evidence(None)), None
        delivery = {"status": "delivered", "dispatch_count": 1}
        if settled.browser_input_diagnostic is not None:
            delivery["reason"] = settled.browser_input_diagnostic
        frame = after = retained = None
        proof = None
        try:
            try:
                if settled.browser_effect is not None and self._current_authority(epoch):
                    expires_ns = observation_expiry(proposal.scale or _request_scale())
                    cutoff = time.monotonic() + observation_remaining_ns(expires_ns) / 1e9
                    documents = settled.browser_documents
                    # A live successor page can still be loading when the
                    # resident proves the navigation. Recapture it within a
                    # bounded window instead of losing the proved outcome.
                    until = time.monotonic() + (_SUCCESSOR_RECAPTURE_S if documents is not None else 0)
                    while True:
                        try:
                            begin_ns = _shadow_clock()
                            frame = self.session.capture()
                            after, rgb, description = describe_native_frame(frame)
                            # Copy the private observer's crop from this same raw successor.
                            _shadow_sample(proposal, after, rgb, begin_ns, cutoff=cutoff)
                            del rgb
                            if (documents is not None or settled.browser_dialog is not None
                                    or settled.browser_value_sha256 is not None):
                                after_id, targets = self.browser.observe(after)
                            break
                        except ValueError as error:
                            # A revoked, closing or stopping session ends the
                            # window at once. The finally block retires the frame.
                            if (getattr(error, "code", None) != "rotated_document" or time.monotonic() >= until
                                    or not self._current_authority(epoch)):
                                raise
                            if frame is not None:
                                cancel_native_frame(self.session, frame, after)
                            frame = after = None
                            time.sleep(0.05)
                            if not self._current_authority(epoch):
                                raise
                    if documents is not None:
                        # The resident proved the navigation away from the
                        # observed document. A live page can keep changing its
                        # successor after load (a redirect rewriting its URL),
                        # so a click or key reports the current successor page.
                        later = settled.browser_tab_effect is None and after_id != documents[0]
                        require(documents[0] == proposal.document_id and documents[0] != documents[1]
                                and (after_id == documents[1] or later), "foreign Chrome successor")
                    if settled.browser_dialog is not None:
                        require(after_id == proposal.document_id and self.browser.modal and len(targets) == 1
                                and targets[0]["name"] == settled.browser_dialog, "foreign Chrome dialog")
                    if settled.browser_value_sha256 is not None:
                        require(after_id == proposal.document_id, "foreign Chrome field document")
                    if self._follows(after, original, original, epoch) and self._current_authority(epoch):
                        kind, target = settled.browser_effect
                        action = proposal.supplied.decision["action"]
                        performed = ("key" if settled.browser_tab_effect else clipboard_action(action)
                                     or action["kind"].removesuffix("_visible"))
                        proof = _EffectProof(kind, performed, target, original["frame_id"], after["frame_id"],
                                             value_sha256=settled.browser_value_sha256)
            except (OSError, ValueError, KeyError, TypeError) as error:
                failure = _observe_failure(error)
                if failure.code in {"REFUSED", "STALE_FRAME"}:
                    delivery.setdefault("reason", failure.error_detail["reason"])
            result = self._verification(proposal, delivery, proof=proof)
            if result["status"] == "settled":
                if settled.browser_tab_effect:
                    result["effect"]["tab_change"] = settled.browser_tab_effect
                if settled.browser_download:
                    result["effect"]["download"] = settled.browser_download
                if wants_view and result["effect"]["kind"] in {"structured-field-focus", "structured-field-value"}:
                    retained = BrowserSettlementFrame(self.session, frame, after, description,
                                                      proposal.document_id, expires_ns)
            return result, retained
        finally:
            if frame is not None and retained is None:
                cancel_native_frame(self.session, frame, after)

    def _raster_ack(self, action, ack):
        kind = action["kind"]
        native, strokes, events = (ack.get(key) for key in ("native", "strokes", "events"))
        if type(strokes) is not int or type(events) is not int:
            return False
        if native == "checked_cdp":
            inserted = (kind == "type_visible" and (not action["text"].isascii() or "\t" in action["text"])
                        or kind == "key_visible" and chord(action) == "ctrl+v")
            return self.browser is not None and inserted and strokes == 0 and events == 1
        if native != "checked_xtest":
            return False
        if kind in POINTER_ACTIONS:
            # Native XTEST moves once, emits press/release pairs and walks drag in 8 px steps.
            expected = 3
            if kind == "drag":
                start, end = action["from"], action["to"]
                distance = max(abs(start[axis] - end[axis]) for axis in ("x", "y"))
                expected += (distance + 7) // 8
            elif kind == "scroll":
                expected = 1 + 2 * (abs(action["dx"]) + abs(action["dy"]))
            elif kind == "double_click":
                expected = 5
            return strokes == 0 and events == expected and ack.get("buttons_released") is True
        if kind == "click_at":
            return strokes == 0 and events == 3
        if kind == "hold":
            sent, by = ack.get("hold"), action["hold"].get("by")
            return (strokes == 0 and ack.get("buttons_released") is True and isinstance(sent, dict)
                    and type(sent.get("ms")) is int and (isinstance(sent.get("stopped"), str) or (
                        events > 0 and sent["ms"] >= action["hold"]["ms"]
                        and (by is None or sent.get("moved") == [by["dx"], by["dy"]]))))
        if kind == "key_visible":
            # The layout can add Shift and the third level key.
            return strokes == 1 and events - 2 * len(chord(action).split("+")) in (0, 2, 4)
        text = action["text"]
        if (not text.isascii() or "\t" in text) and ack.get("selection_cleared") is True:
            return strokes == 1 and events == 4
        return strokes == len(text) and 2 * strokes <= events <= 4 * strokes and events % 2 == 0

    @staticmethod
    def _sent_hold(hold, ack):
        """What a hold sent before releasing its input."""
        sent = {key: hold[key] for key in ("keys", "button") if hold.get(key)}
        sent.update((key, ack[key]) for key in ("ms", "moved", "taps", "stopped") if key in ack)
        if ack.get("grabbed"):
            sent["pointer"] = "taken_by_program"
        if "stopped" in ack:
            # All that went out is up again. Nobody can say what the program made of the part that is missing.
            sent["rest"] = "unknown"
        return sent

    def _program_clipboard_settlement(self, proposal, settled, terminal, kind):
        original = proposal.metadata
        epoch = original["control_epoch"] + 1
        before, ack = terminal.get("before"), terminal.get("ack")
        joined = (terminal["dispatch_count"] == 1 and self._issued_frame(before, original)
                  and isinstance(ack, dict) and ack.get("frame_id") == original["frame_id"]
                  and wire.positive(ack.get("control_epoch")) and ack["control_epoch"] == epoch
                  and type(ack.get("strokes")) is int and wire.sha256(ack.get("clipboard_sha256"))
                  and wire.positive(ack.get("clipboard_generation")))
        if joined and kind == "copy":
            joined = (ack.get("native") == "checked_private_clipboard" and ack.get("strokes") == 0
                      and ack["clipboard_generation"] == epoch)
        if joined and kind == "paste":
            joined = (ack.get("native") == "checked_xtest" and ack.get("strokes") == 1
                      and ack.get("selection_cleared") is True and ack["clipboard_generation"] < epoch)
        delivery = delivery_evidence(terminal, joined=joined)
        proof = frame = after = value = None
        effect = terminal.get("effect") or {}
        effect_kind = CLIPBOARD_EFFECTS[kind]
        try:
            if (joined and terminal["status"] == "settled" and settled.control_epoch == epoch
                    and effect.get("kind") == effect_kind and effect.get("sha256") == ack["clipboard_sha256"]
                    and self._current_authority(epoch)):
                if kind == "copy":
                    edit = settled.issued_editable or {}
                    selection = edit.get("selection")
                    if (edit.get("focused") is True and selection and effect.get("generation") == epoch
                            and sha256(edit["text"][slice(*selection)].encode()).hexdigest() == effect["sha256"]):
                        frame = self.session.capture()
                        after, _, _ = describe_native_frame(frame)
                        value = effect["sha256"]
                else:
                    after = effect.get("after")
                    value = effect.get("value_sha256")
                if (self._follows(after, original, original, epoch) and wire.sha256(value)
                        and self._current_authority(epoch)):
                    proof = _EffectProof(effect_kind, kind, str(original["xid"]), original["frame_id"],
                                         after["frame_id"], value_sha256=value)
        except (OSError, ValueError, KeyError, TypeError):
            proof = None
        finally:
            if frame is not None:
                cancel_native_frame(self.session, frame, after)
        result = self._verification(proposal, delivery, proof=proof)
        if delivery["status"] == "delivered" and result["status"] != "settled":
            result["status"] = "unproved"
        return result

    def _settlement(self, proposal, settled, exit_wake=None):
        require(isinstance(settled, Settlement), "invalid surface settlement")
        original = proposal.metadata
        terminal = self._terminal(proposal, settled)
        epoch = original["control_epoch"]
        action = proposal.supplied.decision["action"]
        if self.kind == "program" and (clipboard := clipboard_action(action)):
            return self._program_clipboard_settlement(proposal, settled, terminal, clipboard)
        native_action = settled.native_body["decision"]["action"]
        controls = settled.program_controls
        filename_edit = (self.kind == "program" and action["kind"] == "type"
                         and native_action["kind"] == "type_visible")
        raster = native_action["kind"] in RASTER_ACTIONS and not filename_edit
        keysym = chord(action)
        modal = self.kind == "program" and controls is not None and controls.dialog and keysym in {"return", "escape"}
        before, ack = terminal.get("before"), terminal.get("ack")
        joined = (terminal["dispatch_count"] == 1 and isinstance(ack, dict) and self._issued_frame(before, original)
                  and ack.get("frame_id") == original["frame_id"]
                  and wire.positive(ack.get("control_epoch")) and ack["control_epoch"] == epoch + 1
                  and (self._raster_ack(native_action, ack) if raster or filename_edit else
                       ack.get("native") == "checked_xtest" and type(ack.get("strokes")) is int
                       and ack["strokes"] == _visual_strokes(native_action)))
        delivery = delivery_evidence(terminal, joined=joined)
        if joined and native_action["kind"] == "hold":
            delivery["sent"] = self._sent_hold(native_action["hold"], ack["hold"])
        if not joined or terminal["status"] != "settled" and not (modal or filename_edit):
            return self._verification(proposal, delivery)
        if modal:
            if settled.control_epoch == epoch + 1:
                # The native epoch advances at delivery and again when the main drawable vanishes.
                closed_epoch = epoch + 2
                expected_exit = int(keysym == "escape")
                readback = self.allocation.program_readback
                deadline = time.monotonic() + 1
                while not (self.closing.is_set() or self.stopping.is_set() or self.authority_revoked):
                    status = self._status()
                    if status["control_epoch"] == closed_epoch:
                        if status["holder"] != "ai" and status.get("input_fenced") is not True:
                            break
                        exit_code = readback.exit_status(proposal.window)
                        if exit_code is not None:
                            if (exit_code == expected_exit and self._status() == status and not (
                                    self.closing.is_set() or self.stopping.is_set() or self.authority_revoked)):
                                proof = _EffectProof("program-modal-closed", "key", controls.window,
                                                     original["frame_id"], None, closed_epoch, expected_exit)
                                delivery.pop("reason", None)
                                return self._verification(proposal, delivery, proof=proof)
                            break
                    elif status["control_epoch"] != epoch + 1 or status["holder"] not in {"ai", "fenced"}:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    delay = min(0.025, remaining)
                    if exit_wake is None:
                        time.sleep(delay)
                    elif exit_wake.poll(max(1, int(delay * 1000))):
                        # A pidfd stays readable after exit. Probe once and resume the fallback cadence.
                        exit_wake = None
                    if time.monotonic() >= deadline:
                        break
            return self._verification(proposal, delivery)
        native_effect = terminal.get("effect") or {}
        native_after = native_effect.get("after")
        if raster and self.kind == "program" and (successor := startup_successor(terminal)) is not None:
            proof = None
            if settled.control_epoch == successor.get("control_epoch"):
                try:
                    proof = self._startup_dialog_effect(proposal, native_effect)
                except (OSError, ValueError, KeyError, TypeError, ParentDeadline):
                    proof = None
            return self._verification(proposal, delivery, proof=proof)
        bound_click = self.kind == "program" and settled.program_target is not None
        if not (filename_edit or bound_click and native_after is None
                or self._follows(native_after, original, original, epoch + 1)):
            return self._verification(proposal, delivery)
        region_changed = (native_after is not None and native_effect.get("region_changed") is True
                          and native_after["sha256"] != original["sha256"])
        proof, goal, readback_reason = None, "not_evaluated", None
        try:
            if settled.control_epoch == epoch + 1 and self._current_authority(epoch + 1):
                if filename_edit:
                    readback_reason = "independent_effect_unproved"
                    if controls is not None:
                        proof = self._save_as_insert_effect(proposal, settled, epoch + 1)
                        if proof is not None:
                            readback_reason = None
                elif raster:
                    proof = self._raster_effect(proposal, native_effect, epoch + 1)
                elif self.kind == "program" and action["kind"] == "type":
                    proof, readback_reason = self._program_insert_effect(proposal, settled, native_effect, epoch + 1)
                else:
                    proof, goal = self._independent_effect(proposal, settled, native_effect, epoch + 1)
                if proof is not None and not self._current_authority(epoch + 1):
                    proof, goal = None, "not_evaluated"
        except (OSError, ValueError, KeyError, TypeError, AttributeError, ParentDeadline):
            proof, goal = None, "not_evaluated"
        result = self._verification(proposal, delivery, proof=proof, goal=goal,
                                    region_changed=region_changed and not (raster or filename_edit))
        if readback_reason is not None:
            result["status"] = "unproved"
            if readback_reason != "independent_effect_unproved":
                result["delivery"]["reason"] = readback_reason
        if proof is not None and raster and self.browser is not None and "download" in native_effect:
            result["effect"]["download"] = native_effect["download"]
        if proof is not None and raster and self.kind == "program":
            fallback = native_effect.get("ax_fallback")
            if fallback in ("ax_deadline", "ax_tree_incomplete", "ax_spreadsheet_editor_unavailable",
                            "ax_spreadsheet_focus_transition"):
                result["effect"]["ax_fallback"] = fallback
        return result

    def _open_vm(self, request):
        return self.allocation.open()

    def open(self, request):
        args = request["args"]
        self.kind = args["launch"]["kind"]
        self.ready_views = "ready_include" in args
        if self.stopping.is_set():
            self.state = "CLOSED"
            if isinstance(self.requests, _TransportJournal):
                self.requests.retire_session(self.open_request_id, input_uncertain=False)
            return Outcome(False, "CANCELLED")
        try:
            self.allocation = self.allocate(args["launch"])
            if self.kind == "receiver":
                self.session = self.allocation.open()
            elif self.kind == "program":
                self.session, self.program_image = open_program(self.allocation, args["launch"]["argv"])
            elif self.kind == "browser":
                self.session, self.browser = open_browser(self.allocation, args["launch"])
            else:
                self.session = self._open_vm(request)
            status = self._status()
            require(status["holder"] == "ai", "native custody is not held by the agent")
            require(not self.stopping.is_set(), "transport closed during open")
            self.lease = ControlLease(self.identity, status["host"], self.allocation.display_endpoint,
                                      status["control_epoch"], self.principal.agent_instance, self.principal.caller,
                                      1, status["host"])
            with _dispatch_span("open_readiness", enabled=self.kind == "program"):
                ax, limitation = self._program_open_readiness(request)
            start_viewer = getattr(self.allocation, "start_viewer", None)
            if self.kind in {"program", "browser"} and start_viewer is not None:
                start_viewer()
            require(not self.stopping.is_set(), "transport closed during open")
        except Exception as error:
            code = error.code if isinstance(error, LaunchUnavailable) else "LAUNCH_FAILED"
            prerequisite = error.__cause__ if isinstance(error, LaunchUnavailable) and error.__cause__ else error
            exhausted = isinstance(prerequisite, DisplayRangeExhausted)
            native_program = _native_open_attempt(prerequisite, "program_open")
            if "child_stderr_tail" in native_program and self.kind in {"browser", "program"}:
                # The resident returns this structured fault after Program rollback.
                # A rollback failure replaces it with a cleanup fault.
                attempt = getattr(self.allocation, "receipt", {}).get("open_attempt")
                if attempt:
                    attempt["outcome"] = "refused"
            if self.kind == "receiver":
                code, detail = "REFUSED", None
            elif isinstance(prerequisite, LaunchPrerequisiteError):
                code = prerequisite.code or code
                detail = dict(prerequisite.error_detail)
                if not detail.get("next_action"):
                    detail["next_action"] = _launch_recovery(detail["reason"]) or _launch_recovery(code) or "inspect_session"
                _record_open_attempt(self.allocation, prerequisite, detail, {})
            elif exhausted:
                reason = _DISPLAY_OPEN_REASONS[prerequisite.code]
                detail = {"stage": "display_reservation", "reason": reason, "next_action": _launch_recovery(reason)}
                _record_open_attempt(self.allocation, prerequisite, detail, {})
            elif self.kind == "browser":
                detail = _browser_open_failure(self.allocation, args["launch"], error)
            elif self.kind == "program":
                raw = getattr(prerequisite, "code", None)
                fallback = code.lower()
                if isinstance(prerequisite, NativeRuntimeError) and isinstance(raw, str):
                    raw = raw.lower()
                    fallback = _reason(raw, fallback)
                reason = _launch_reason(native_program, _launch_reason({"reason": raw}, fallback))
                stage = "program_open"
                if not native_program and isinstance(raw, str) and raw in _DISPLAY_OPEN_REASONS:
                    stage, reason = "display_reservation", _DISPLAY_OPEN_REASONS[raw]
                detail = {"stage": stage, "reason": reason,
                          "next_action": _launch_recovery(reason) or _launch_recovery(code) or "inspect_session"}
                host = getattr(self.allocation, "resources", {}).get("host")
                if host is not None and "incarnation" not in host:
                    detail.update(stage="resident_start", exit_status=host.get("returncode"))
                    detail.update(_resident_log_fields(self.allocation))
                if native_program:
                    exit_status = native_program.get("exit_status")
                    detail["exit_status"] = exit_status if type(exit_status) is int else None
                    detail.update(_launch_stderr_fields(native_program, reason))
                    detail.update(_program_candidate(native_program))
                _record_open_attempt(self.allocation, prerequisite, detail, native_program)
            else:
                detail = getattr(error, "error_detail", None)
                if detail is None:
                    code = "VM_IDENTITY_UNPROVED"
                detail = _vm_open_failure(self.allocation, prerequisite, detail, code)
            cleaned = self.close()
            if not cleaned.ok:
                return replace(cleaned, error_detail=detail)
            if self.stopping.is_set():
                return Outcome(False, "CANCELLED", error_detail=detail)
            if exhausted:
                return _capacity_hold(detail["stage"], detail["reason"])
            return Outcome(False, code, error_detail=detail)
        self.state = "AGENT"
        context = _context(self.lease)
        profile = self.browser.profile if self.browser else {}
        if self.kind == "receiver":
            profile = {"receiver": self.public_receiver(status)}
        if self.kind == "program":
            native_windows = status.get("program_windows")
            profile = ax if native_windows is None else ax | {"windows": native_windows["windows"]}
        if limitation is not None:
            self.ready_views = True
            profile = profile | {"limitations": [limitation]}
        if self.kind == "vm":
            profile = {"vm_binding": self.allocation.vm_binding}
        opened = Outcome(True, "OK", {"schema": SESSION, **context, "context": context,
                                      "state": "VISUAL_ONLY" if limitation else self.state, "kind": self.kind,
                                      "pace": args["pace"], "risk_ceiling": args["risk_ceiling"], **profile})
        if "ready_include" not in args:
            return opened
        viewed = self._with_view(opened, args["ready_include"], request)
        observation = viewed.result.get("observation")
        if self.kind != "program" or observation is None:
            return viewed
        result = {key: value for key, value in viewed.result.items() if key not in ax}
        result.update(program_ax_state(observation))
        if "windows" in observation:
            result["windows"] = observation["windows"]
        if limitation and "type" in observation["capabilities"]["actions"]:
            result["state"] = self.state
            result.pop("limitations")
        return replace(viewed, result=result)

    def _program_open_readiness(self, request):
        if self.kind != "program" or self.program_image is None:
            return {}, None
        binding = self.allocation.binding
        ax = program_ax_state(binding)
        if Path(self.program_image["path"]).name != "gedit":
            return ax, None
        if ax.get("ax_readiness") == "unavailable":
            return ax, ax["reason"]
        scale = getattr(request, "scale", None) or 1
        deadline = time.monotonic() + _EDITOR_STARTUP_SECONDS * scale
        # The open request's response deadline is the parent allowance. Readiness
        # fan-in, capture and AX reads all inherit the earlier of the two.
        if (parent := getattr(request, "deadline", None)) is not None:
            deadline = min(deadline, parent)
        if time.monotonic() >= deadline:
            return _editor_startup_unready(None)
        # A known failure survives a timeout while capture or frame retirement drains.
        trace = _dispatch_trace.get()
        progress = SimpleNamespace(failure=None, ready=None, captures=[] if trace is not None else None)
        future = self._capture_worker().submit(
            copy_context().run, _editor_startup_limitation, self.session, binding, deadline,
            lambda: self.stopping.is_set() or self.closing.is_set(), progress)
        timeout_ns = None
        try:
            return future.result(timeout=max(0, deadline - time.monotonic()))
        except TimeoutError:
            timeout_ns = time.monotonic_ns()
            if future.done() and not future.cancelled() and future.exception() is None:
                # Focus proved inside the budget can complete as the waiter times out.
                timeout_ns = None
                return future.result()
            if not future.cancel():
                # The worker owns its frame until it drains. Observe holds the slot.
                self.startup_capture = future
            if progress.ready is not None:
                # Focus proved inside the budget while the worker still disposes of its frame.
                return progress.ready
            return _editor_startup_unready(progress.failure)
        finally:
            if trace is not None:
                cutoff = time.monotonic_ns() if timeout_ns is None else timeout_ns
                trace.extend(("discarded_capture", begin, cutoff if end is None else min(end, cutoff))
                             for begin, end in tuple(progress.captures) if begin < cutoff)

    def _wants_successor(self, request):
        include = request["args"].get("successor_include")
        return include != [] and (include is not None or isinstance(request, _FacadeRequest) or self.ready_views)

    def _with_view(self, outcome, include, request, settlement_frame=None):
        refused = _unsent_refusal(outcome.code, outcome.result)
        fallback = replace(outcome, result=_past_result(outcome.result) if refused
                           else outcome.result | {"next_action": "observe"})
        with self.view_lock:
            self.successor_view = _SuccessorView(request["request_id"], request.deadline, fallback)
        if self.kind == "vm":
            include = list(dict.fromkeys((*include, "image", "targets")))
        view_args = {"include": [word for word in include if word != "text"]}
        if "ocr_languages" in request["args"]:
            view_args["ocr_languages"] = request["args"]["ocr_languages"]
        view = _FacadeRequest(args=view_args, request_id=request["request_id"])
        view.view_deadline = request.deadline
        view.scale = getattr(request, "scale", None)
        view.settlement_frame = settlement_frame
        timed = self.kind == "program" or (self.kind == "browser" and request.get("op") == PROPOSE)
        with _dispatch_span("successor_projection", enabled=timed):
            try:
                observed = self.observe(view)
                if "text" in include and observed.ok:
                    observed = self._with_text(view, observed)
            except Exception as error:
                if self.browser is None:
                    return fallback
                observed = _observe_failure(error)
            if not observed.ok:
                if "next_context" in fallback.result:
                    fallback = replace(fallback, result=fallback.result | {"next_context": _context(self.lease)})
                detail = observed.error_detail or {}
                lost = (observed.code == "REFUSED" and detail.get("stage") == "browser_observe"
                        and detail.get("reason") in _BROWSER_ATTACHMENT_LOST)
                if refused or observed.code != "UNCERTAIN_OUTCOME" and not lost:
                    return fallback
                result = fallback.result | {"next_action": "inspect_session"}
                if lost and outcome.code == "UNPROVED":
                    fallback = replace(fallback, result=result, error_detail=detail)
                else:
                    fallback = replace(fallback, result=result)
                with self.view_lock:
                    view = self.successor_view
                    if view is not None and view.request_id == request["request_id"] and not view.abandoned:
                        view.fallback = fallback
                return fallback
            result, observation = outcome.result, observed.result
            binding = observation.get("next_context")
            if binding is not None and "next_context" in result:
                result = result | {"next_context": binding}
            if binding is not None and binding == result.get("next_context", result.get("context")):
                observation = {key: value for key, value in observation.items() if key != "next_context"}
            return replace(outcome, result=result | {"observation": observation},
                           evidence=(*outcome.evidence, *observed.evidence), expires_ns=observed.expires_ns)

    @staticmethod
    def _discard_capture(session, capture):
        try:
            frame = capture.result()
        except Exception:
            return
        cancel_native_frame(session, frame)

    def _capture_worker(self):
        if self.capture_pool is None:
            self.capture_pool = _SessionExecutor("standpoint-capture")
        return self.capture_pool

    def _stop_capture_worker(self):
        if self.capture_pool is not None:
            self.capture_pool.shutdown(wait=False)
            self.capture_pool = self.capture_flight = self.startup_capture = None

    def _view_deadline(self, request):
        deadline = getattr(request, "view_deadline", None)
        if deadline is None and self.browser is not None:
            return getattr(request, "deadline", None)
        return deadline

    def _capture_view(self, request, capture_frame=None, *, capture_spans=()):
        # A native capture can outlive the response. Only the actor can adopt
        # its frame. Expired captures are drained by frame ID off the actor.
        deadline = self._view_deadline(request)
        if (deadline is None or time.monotonic() >= deadline or self.closing.is_set() or self.stopping.is_set()
                or (self.capture_flight is not None and not self.capture_flight.done())):
            return None
        session = self.session
        worker = self._capture_worker()
        trace = _dispatch_trace.get() if self.kind == "program" else None
        submitted_ns = time.monotonic_ns() if trace is not None else None
        if capture_frame is None:
            capture_frame = session.capture
            if self.kind == "program":
                capture_frame = partial(bounded_child, session.capture, deadline)
        capture = worker.submit(capture_frame)
        discarded = True
        try:
            try:
                frame = capture.result(timeout=max(0, deadline - time.monotonic()))
            except TimeoutError:
                if trace is not None:
                    capture_spans = (("discarded_capture", submitted_ns, time.monotonic_ns()),)
            except ParentDeadline:
                # The child stopped at the view deadline. It left no frame to retire.
                if trace is not None and not capture_spans:
                    capture_spans = (("discarded_capture", submitted_ns, time.monotonic_ns()),)
                return None
            else:
                if time.monotonic() < deadline:
                    discarded = frame is None
                    return frame
            if not capture.cancel():
                self.capture_flight = self.capture_pool.submit(self._discard_capture, session, capture)
            return None
        finally:
            if discarded and trace is not None:
                trace.extend(capture_spans)

    def close(self):
        if self.state == "CLOSED":
            return Outcome(True, "OK", self.snapshot())
        input_uncertain = self.input_uncertain or self.state == "INPUT_UNCERTAIN"
        self.input_uncertain = input_uncertain
        self.closing.set()
        self.state = "CLOSING"
        self._retire_observation()
        try:
            if input_uncertain and isinstance(receipt := getattr(self.allocation, "receipt", None), dict):
                receipt["input_uncertain"] = True
            removed = self.allocation is None or self.allocation.close() is True
            if removed and self.lease is not None and not input_uncertain:
                self.requests.release_observations(self.identity)
        except Exception:
            removed = False
        if not removed:
            self.state = "CLEANUP_UNPROVED"
            stop = getattr(self.allocation, "receipt", {}).get("stop")
            detail = (_program_close_residual(stop.get("native"))
                      if getattr(self, "kind", None) == "program" and isinstance(stop, dict) else None)
            return Outcome(False, "CLEANUP_UNPROVED", error_detail=detail)
        allocation, browser, self.browser = self.allocation, self.browser, None
        self.state = "CLOSED"
        self.session = self.allocation = None
        self._stop_capture_worker()
        self.proposals = {
            key: ClosedProposal(proposal.context, proposal.observation_id, proposal.request_id,
                                proposal.identity, proposal.outcome)
            for key, proposal in self.proposals.items()
        }
        self.proposal = self.replay_check = self.program_image = None
        closed = self.snapshot()
        if browser is not None:
            receipt = getattr(allocation, "receipt", {})
            stop = receipt.get("stop", {})
            native = stop.get("native") if isinstance(stop, dict) else None
            if isinstance(native, dict):
                if stop.get("removed_verified") is True and native.get("outcome") == "closed":
                    closed.update(_browser_close_summary(native, receipt.get("resources", {}).get("host", {})))
                if browser.removal is not None:
                    name, keys = browser.removal
                    if isinstance(native.get(name), dict):
                        closed[name] = {key: deepcopy(native[name][key]) for key in keys if key in native[name]}
        elif getattr(self, "kind", None) == "program":
            receipt = getattr(allocation, "receipt", {})
            stop = receipt.get("stop", {})
            native = stop.get("native") if isinstance(stop, dict) else None
            if (isinstance(native, dict) and stop.get("removed_verified") is True
                    and native.get("outcome") == "closed"):
                closed.update(_program_close_summary(native, receipt.get("resources", {}).get("host", {})))
        if isinstance(self.requests, _TransportJournal):
            self.requests.retire_session(self.open_request_id, input_uncertain)
        return Outcome(True, "OK", closed)

    def _target_pages_current(self, observed):
        return self._view_current(observed) and observed.target_pages is not None

    def _view_current(self, observed):
        return (observed is not None and observed is self.observation
                and observed.session is self.session and observed.timer is not None and observed.frame is not None
                and self.state == "AGENT" and not self.authority_revoked and not self.input_fenced
                and not self.closing.is_set() and not self.stopping.is_set() and self.lease is not None
                and observed.metadata["control_epoch"] == self.lease.control_epoch
                and observation_remaining_ns(observed.expires_ns) > 0)

    def _observe_target_page(self, request):
        observed = self.observation
        pages = observed.target_pages if observed is not None else None
        stale = Outcome(False, "STALE_FRAME")
        if not self._target_pages_current(observed) or pages is None:
            return stale
        index = pages.index(request["args"]["cursor"])
        epoch = observed.metadata["control_epoch"]
        if index is None or not self._current_authority(epoch) or not self._current_observation(observed):
            return stale
        page = pages.rendered.get(index)
        if page is None:
            frame = observed.frame
            if frame is None:
                return stale
            deadline_ns = min(observed.expires_ns, int(request.deadline * 1e9))
            try:
                page = pages.read(index, frame, deadline_ns)
            except ValueError as error:
                if (refused := _observe_refusal(error)) is not None:
                    return refused
                raise
            if (page is None or not self._current_authority(epoch) or not self._current_observation(observed)
                    or not self._target_pages_current(observed)):
                return stale
            pages.rendered[index] = page
        _, result = page
        return Outcome(True, "OK", result | {
            "schema": TARGET_PAGE_SCHEMA, "observation_id": observed.identity, "frame_id": observed.metadata["frame_id"],
        }, expires_ns=observed.expires_ns)

    def _observe_text(self, request):
        """Read one page of Browser text against the current view, which keeps its grant."""
        observed, args = self.observation, request["args"]
        detail = {"stage": "browser_observe", "next_action": "observe"}
        if self.browser is None:
            return Outcome(False, "UNSUPPORTED_CAPABILITY",
                           error_detail=detail | {"reason": "browser_required", "next_action": "inspect_session"})
        if not self._view_current(observed):
            return Outcome(False, "STALE_FRAME")
        page, frame_id = args.get("page", 1), observed.metadata["frame_id"]
        try:
            read = json.loads(self.browser.session.browser_text(frame_id, args.get("container"), page))
        except ValueError as error:
            failed = _observe_failure(error)
            # A read sends nothing, so its native refusal leaves nothing uncertain.
            if failed.code == "UNCERTAIN_OUTCOME" and getattr(error, "rc", None) == 2:
                return replace(failed, code="REFUSED", error_detail=failed.error_detail | detail)
            return failed
        if not self._view_current(observed):
            return Outcome(False, "STALE_FRAME")
        if page == 1:
            self.text_sha256 = read["sha256"]
        if read["sha256"] != self.text_sha256:
            self.text_sha256 = None
            return Outcome(False, "REFUSED", error_detail=detail | {"reason": "text_changed"})
        if page > read["pages"]:
            return Outcome(False, "REFUSED", error_detail=detail | {"reason": "text_page_absent"})
        return Outcome(True, "OK", read | {"schema": TEXT_PAGE_SCHEMA, "observation_id": observed.identity,
                                           "frame_id": frame_id}, expires_ns=observed.expires_ns)

    def _with_text(self, request, observed):
        """Add the page text to a new view, which is worth its reply without the text."""
        deadline = self._view_deadline(request)
        ask = ('To read it, send standpoint_observe with include ["text"] alone and page 1. For one pane, add a target '
               'ID of this view as container.')
        if self.browser is None:
            reason, ask = "browser_required", "Only a Browser page has it. A Program has ocr and a serial VM text_screen."
        elif "container" in request["args"]:
            # The new view retired the one that issued this ID.
            reason = "container_of_earlier_view"
        elif deadline is not None and deadline - time.monotonic() < _TEXT_ROOM_SECONDS:
            reason = "deadline"
        else:
            try:
                read = self._observe_text(request)
            except Exception as error:
                read = _observe_failure(error)
            if read.ok:
                return replace(observed, result=observed.result | {"text": read.result})
            reason = _reason((read.error_detail or {}).get("reason"), read.code.lower())
        return replace(observed, result=observed.result | {
            "text": {"status": "unavailable", "reason": reason, "how_to_ask": ask}})

    def observe(self, request):
        if "cursor" in request["args"]:
            return self._observe_target_page(request)
        include = request["args"].get("include") or ()
        if list(include) == ["text"]:
            return self._observe_text(request)
        observed = self._observe_view(request)
        return self._with_text(request, observed) if "text" in include and observed.ok else observed

    def _observe_view(self, request):
        deadline = self._view_deadline(request)
        retained = getattr(request, "settlement_frame", None)
        if retained is not None:
            try:
                if (deadline is not None and time.monotonic() < deadline
                        and observation_remaining_ns(retained.expires_ns) > 0
                        and not self.input_fenced and self._current_authority(retained.metadata["control_epoch"])):
                    observed = self._observe(request, retained)
                    if observed.ok:
                        return observed
            except (OSError, ValueError, KeyError, TypeError):
                pass
            finally:
                retained.release()
        try:
            started = time.monotonic()
            observed = self._observe(request)
        except ValueError as error:
            if (refused := _observe_refusal(error)) is not None:
                if self.kind == "program" and refused.error_detail["reason"] == "drawable_obscured":
                    try:
                        program_windows = self._status().get("program_windows")
                    except Exception:
                        return refused
                    if isinstance(program_windows, dict) and isinstance(windows := program_windows.get("windows"), list):
                        return replace(refused, result={"windows": windows})
                return refused
            if self.browser is None:
                if self.kind == "program":
                    return _program_observe_failure(error)
                raise
            if getattr(error, "code", None) not in _BROWSER_RECAPTURE:
                return _observe_failure(error)
        else:
            return self._await_visual(request, deadline, started, observed)
        # A rotated document can justify one fresh capture. The successor must
        # pass the complete native join.
        try:
            started = time.monotonic()
            observed = self._observe(request)
        except ValueError as error:
            return _observe_refusal(error) or _observe_failure(error)
        return self._await_visual(request, deadline, started, observed)

    def _await_visual(self, request, deadline, started, observed):
        """Replace a view proved before first paint while the bounded window allows.

        Each successor is a complete capture and native join. The last view is
        returned whether pending or painted, so a page that never paints still
        replies inside the request deadline.
        """
        def settled(observed):
            return (self.browser is None or not observed.ok or deadline is None
                    or not any(code in observed.result.get("limitations", ()) for code in _VISUAL_PENDING)
                    or self.closing.is_set() or self.stopping.is_set())

        if settled(observed):
            return observed
        scale = getattr(request, "scale", None) or _request_scale()
        ready_by = started + _VISUAL_READY_SECONDS * scale
        include = request["args"].get("include")
        paid = (include is None or isinstance(request, _FacadeRequest) or self.ready_views
                or bool({"labels", "ocr"} & set(include)))
        while not settled(observed):
            now = time.monotonic()
            # Recapture retires the previous grant. Reserve time for a second
            # capture and projection, plus the labels or OCR a painted
            # successor pays for before publication.
            reserve = max(0.5, 2 * (now - started)) + (_VISUAL_PAINTED_RESERVE * scale if paid else 0)
            resume = now + _VISUAL_READY_PAUSE
            if self.closing.is_set() or self.stopping.is_set() or deadline - resume <= reserve:
                return observed
            if resume >= ready_by:
                break
            if self.closing.wait(_VISUAL_READY_PAUSE):
                return observed
            # The pending view stays valid until a successor is admitted.
            now = time.monotonic()
            if (self.closing.is_set() or self.stopping.is_set()
                    or deadline - now <= reserve):
                return observed
            if now >= ready_by:
                break
            prior = getattr(self, "_visual_ocr_by", None)
            self._visual_ocr_by = deadline - _VISUAL_PUBLISH_ROOM * scale
            try:
                started = time.monotonic()
                observed = self._observe(request)
            except ValueError as error:
                return _observe_refusal(error) or _observe_failure(error)
            finally:
                self._visual_ocr_by = prior
        else:
            return observed
        limitations = observed.result.get("limitations", ())
        if "visual_settle_timeout" in limitations:
            return observed
        return replace(observed, result={**observed.result, "limitations": [*limitations, "visual_settle_timeout"]})

    @staticmethod
    def _program_allowance(request, view_deadline):
        """Return the absolute deadline that bounds a Program observe's children.

        A view is discarded at its own deadline. An ordinary observe is not
        discarded at its response deadline: the transport replies ACCEPTED and the
        original request ID resolves it later. Its children inherit the longer of
        that deadline and the default response budget from admission.
        """
        if view_deadline is not None:
            return view_deadline
        deadline = getattr(request, "deadline", None)
        started = getattr(request, "started", None)
        if deadline is None or started is None:
            return deadline
        return max(deadline, started + FACADE_SECONDS * (getattr(request, "scale", None) or _request_scale()))

    def _observe(self, request, retained=None):
        # Release the previous ordinary credit before capture, leaving room for native readers.
        self._retire_observation()
        if self.startup_capture is not None and not self.startup_capture.done():
            return _hold("observe", "capture_unavailable", "observe", retry_after_ms=50)
        deadline = getattr(request, "view_deadline", None)
        if deadline is None and self.browser is not None:
            deadline = getattr(request, "deadline", None)
        # The view deadline selects the capture route. A Program's children inherit
        # the parent allowance on either route.
        program_deadline = self._program_allowance(request, deadline) if self.kind == "program" else None
        publish_deadline = deadline if program_deadline is None else program_deadline
        trace = _dispatch_trace.get() if self.kind == "program" and retained is None else None
        capture_spans = []
        if retained is not None:
            frame = retained.take()
        else:
            native_capture = self.session.capture
            if self.kind == "program":
                native_capture = partial(bounded_child, native_capture, program_deadline)

            def capture():
                if trace is None:
                    return native_capture()
                with _dispatch_span("discarded_capture", spans=capture_spans):
                    return native_capture()

            if deadline is not None:
                frame = self._capture_view(request, capture, capture_spans=capture_spans)
            else:
                frame = None
                try:
                    frame = capture()
                except ParentDeadline:
                    # The child refused or stopped at the parent allowance. It left no
                    # frame, and the traced span is attributed as a discarded capture.
                    pass
                finally:
                    if frame is None and trace is not None:
                        trace.extend(capture_spans)
        if frame is None:
            return _hold("observe", "capture_unavailable", "observe", retry_after_ms=50)
        metadata = None
        try:
            if retained is None:
                metadata, _, description = describe_native_frame(frame)
            else:
                metadata, description = retained.metadata, retained.description
            require((metadata["host"], metadata["session"]) == (self.lease.incarnation, self.session.id),
                    "foreign native frame")
            if not self.input_fenced and metadata["control_epoch"] != self.lease.control_epoch:
                # The capture has seen a window event that the lease has not.
                if not self._live(read_only=True, follow_windows=True):
                    return self.lease_refusal(request, check_guest=True)
                if metadata["control_epoch"] < self.lease.control_epoch:
                    return Outcome(False, "STALE_FRAME")  # The window moved again after the capture.
                require(metadata["control_epoch"] == self.lease.control_epoch, "foreign native frame")
            window = None
            binding = getattr(self.allocation, "binding", None)
            include = request["args"].get("include")
            compact = isinstance(request, _FacadeRequest) or self.ready_views
            if compact and include is None:
                include = ()
            browser_input = not self.input_fenced and (compact or include is None or "targets" in include)
            identity = uuid4().hex
            can_execute = callable(getattr(self.allocation, "execute_decision", None)) and not self.input_fenced
            browser_raster = (browser_input and self.kind == "browser"
                              and binding is not None and callable(getattr(self.allocation, "execute_raster", None)))
            windows = None
            if binding is not None and self.kind == "program":
                status = self._status()
                window = self._retry_program_read(
                    lambda: program_window(self.session, binding["binding"], metadata, status,
                                           project=_program_window),
                    deadline=publish_deadline,
                )
                if "program_windows" in status:
                    windows = status["program_windows"]["windows"]
            elif binding is not None and browser_raster and self.browser is None:
                window = self._retry_program_read(
                    lambda: _program_window(self.session, binding["binding"], metadata),
                    deadline=publish_deadline,
                )
            # A Program's raster grant follows its frame witness on every target-bearing include.
            program_input = compact or include is None or "targets" in include
            raster = ((compact or self.kind == "program" and program_input) and window is not None
                      and (can_execute or browser_raster))
            targets = ()
            document_id = None
            source = "none"
            limitations = []
            browser_tabs = None
            browser_modal = False
            first_paint_pending = False
            paint_pending = False
            document = getattr(self.allocation, "program_document", None)
            readback = getattr(self.allocation, "program_readback", None)

            def can_save(text):
                try:
                    _save_delta(document, text)
                except ProgramActionRefused:
                    return False
                return True

            save_offer = can_save if can_execute and document is not None and document.matches(window) else None
            if self.browser is not None:
                try:
                    document_id, targets = self.browser.observe(metadata)
                    if retained is not None:
                        require(self.browser.handoff and document_id == retained.document_id,
                                "Chrome settlement frame cannot be reused")
                    browser_tabs = getattr(self.browser, "tabs", None)
                    browser_modal = getattr(self.browser, "modal", False)
                    first_paint_pending = getattr(self.browser, "first_paint_pending", False)
                    paint_pending = getattr(self.browser, "paint_pending", False)
                    if browser_modal:
                        limitations.append("js_dialog_open")
                    if getattr(self.browser, "targets_truncated", False):
                        limitations.append("browser_targets_truncated")
                    source = "cdp"
                except ValueError as error:
                    if retained is not None:
                        raise
                    code = getattr(error, "code", None)
                    if code in {"snapshot_limit", "invalid_snapshot"}:
                        limitations.append(code)
                    elif not self.input_fenced or code != "delivery_uncertain":
                        raise
                can_execute = browser_input and any(target["actions"] for target in targets)
                if browser_raster:
                    raster = (not browser_modal and document_id is not None and all(
                        binding["binding"][key] == metadata[key] for key in ("xid", "pid", "start_time")))
                    raster = raster and (browser_tabs is None or browser_tabs["tab_selected"])
            controls = None
            projection_frame = frame
            if self.kind == "program" and callable(getattr(frame, "program_editable", None)):
                # Projection reads AX through the parent allowance and retries transient viewer contention.
                projection_frame = _BoundedProgramProjection(frame, program_deadline, retry=self._retry_program_read)
            if readback is not None and window is not None and can_execute:
                read_ax = getattr(projection_frame, "program_editable", None)
                try:
                    witness = read_ax() if callable(read_ax) else None
                    native_ax = json.loads(witness) if witness is not None else {}
                except (OSError, ValueError, TypeError):
                    native_ax = {}
                # The native frame has already scoped this read. A second tree walk can
                # make Calc enumerate the virtual sheet and block the following proposal.
                scoped_ax = (isinstance(native_ax, dict) and native_ax.get("frame_id") == metadata["frame_id"]
                             and native_ax.get("ax_scope") in ("spreadsheet", "window"))
                documents = getattr(self.allocation, "program_documents", None)
                chooser = documents is not None and _save_as_window(window)
                if scoped_ax:
                    # Projection immediately follows the scoped read on this publication.
                    projection_frame = _ScopedProgramProjection(frame, witness)
                if not scoped_ax or chooser:
                    scale = getattr(request, "scale", None)
                    if scale is None and program_deadline is None:
                        controls = readback.read(window)
                    else:
                        read_deadline = time.monotonic() + (3 if scale is None else 5 * scale)
                        if program_deadline is not None:
                            read_deadline = min(program_deadline, read_deadline)
                        controls = readback.read(window, deadline=read_deadline)
                if chooser and controls is not None and program_input:
                    width, height, frame_id = (metadata[k] for k in ("width", "height", "frame_id"))
                    if controls.entry is not None and box_in_bounds(controls.entry_box, width, height):
                        focused = _focused_filename(controls) is not None
                        raster_input = native_ax.get("raster_input") if isinstance(native_ax, dict) else None
                        can_type = (focused and isinstance(native_ax, dict) and native_ax.get("frame_id") == frame_id
                                    and program_ax_state(native_ax).get("ax_readiness") == "ready"
                                    and isinstance(raster_input, dict) and raster_input.get("text") is True)
                        targets = (public_target("edit-" + frame_id, "textbox", controls.entry[1], controls.entry_box,
                                                 enabled=True, focused=focused, editable=True, source="atspi",
                                                 actions=["type"] if can_type else []),)
                    if controls.folder == documents.path.parent and box_in_bounds(controls.documents_box, width, height):
                        targets += (public_target("documents-" + frame_id, "row", documents.path.name,
                                                  controls.documents_box, enabled=True, focused=False,
                                                  editable=False, source="atspi", actions=[]),)

            def click_filter(target):
                if controls is None:
                    return "control_readback_unavailable"
                return controls.click_refusal(target, calculator=readback.calculator) or True

            retained_targets = []
            click_refusals = {}
            target_pages = [] if self.kind in {"browser", "program"} and not self.input_fenced else None
            raster_actions = set()
            ocr_deadline = getattr(request, "deadline", deadline)
            if (ocr_deadline is not None and include is not None and not {"labels", "ocr"} & set(include)
                    and ("targets" in include or compact and not include)):
                # Labels that the caller did not name never cost the view its deadline.
                ocr_deadline -= _VISUAL_PUBLISH_ROOM * (getattr(request, "scale", None) or _request_scale())
            ocr_by = getattr(self, "_visual_ocr_by", None)
            if ocr_by is not None:
                ocr_deadline = ocr_by if ocr_deadline is None else min(ocr_deadline, ocr_by)
            program_image = getattr(self, "program_image", None)
            program_editor = (
                self.kind == "program" and window is not None and not window.dialog
                and program_image is not None and Path(program_image["path"]).name == "gedit"
            )
            clipboard = ((self.kind == "program" and can_execute and program_input)
                         or (browser_input and getattr(self.browser, "clipboard_receiver", False)
                             and (compact or include is None or "targets" in include)))
            result = public_observation(_context(self.lease), identity, metadata, projection_frame, self.images,
                                        kind=self.kind, modal=browser_modal or (window is not None and window.dialog),
                                        include=include, input_available=can_execute,
                                        targets=targets, source=source, limitations=limitations,
                                        first_paint_pending=first_paint_pending, visual_pending=paint_pending,
                                        untold=getattr(self.browser, "untold", None),
                                        popups=getattr(self.browser, "popups", ()),
                                        program_editor=program_editor,
                                        program_save=save_offer, compact=compact,
                                        calculator=readback is not None and readback.calculator,
                                        raster=raster and callable(getattr(frame, "resolve_mark", None)),
                                        retained_targets=retained_targets, retained_raster_actions=raster_actions,
                                        click_filter=click_filter, windows=windows,
                                        window_input=can_execute and window is not None,
                                        ocr_languages=request["args"].get("ocr_languages"),
                                        ocr_expires_ns=None if ocr_deadline is None else int(ocr_deadline * 1e9),
                                        visual_lane=True,
                                        text_receiver=getattr(self.browser, "text_receiver", None),
                                        clipboard=clipboard, target_pages=target_pages,
                                        retained_click_refusals=click_refusals)
            if browser_modal and "key" in result["capabilities"]["actions"]:
                result["capabilities"]["effects"] = ["structured-modal-closed"]
            if downloads := getattr(self.browser, "downloads", None):
                result["downloads"] = downloads
            if browser_tabs is not None:
                result["tabs"] = compact_browser_tabs(browser_tabs["tabs"])
                if browser_input:
                    caps = result["capabilities"]
                    shortcuts = browser_tabs["tab_shortcuts"]
                    caps["tab_shortcuts"] = shortcuts
                    caps["tab_url"] = browser_tabs["tab_url"]
                    actions = set(caps["actions"])
                    if shortcuts:
                        actions.add("key_visible")
                    if caps["tab_url"]:
                        actions.add("type_visible")
                    if shortcuts or caps["tab_url"]:
                        caps["input"] = True
                        caps["actions"] = sorted(actions)
                        if "structured-document-change" not in caps["effects"]:
                            caps["effects"].append("structured-document-change")
                        if "input_unavailable" in result["limitations"]:
                            result["limitations"].remove("input_unavailable")
            if (self.kind == "program" and window is not None and raster_actions & {"click_at", "key_visible"}
                    and (startup := status.get("program_windows", {}).get("startup_dialog"))
                    and startup == dict(zip(("xid", "pid", "start_time"), window.drawable, strict=True))):
                result["capabilities"]["effects"].append("program-startup-dialog-closed")
            if controls is not None:
                caps = result["capabilities"]
                if chooser and targets:
                    # The native AX projection has already included its click targets.
                    caps["atspi"] = True
                    if "type" in caps["actions"] and "visible-buffer-insert" not in caps["effects"]:
                        caps["effects"].insert(0, "visible-buffer-insert")
                    if "structure_unavailable" in result["limitations"]:
                        structure = {"source": "atspi"}
                        structure.update({"inventory_sha256": result["inventory_sha256"]}
                                         if compact or "visual_marks" in result
                                         else {"nodes": list(targets)})
                        result["structure"] = structure
                        result["limitations"].remove("structure_unavailable")
                if controls.focus is not None and result.get("ax_readiness", "ready") == "ready":
                    caps["input"] = True
                    caps["actions"] = sorted(set(caps["actions"]) | {"key"})
                    caps["effects"].append("structured-focus")
                    if controls.dialog:
                        caps["effects"].append("program-modal-closed")
                    if "input_unavailable" in result["limitations"]:
                        result["limitations"].remove("input_unavailable")
                if "click" in caps["actions"]:
                    if readback.calculator and len(controls.values) == 1:
                        caps["effects"].append("program-control-value")
                    elif controls.controls:
                        caps["effects"].append("program-control-state")
            evidence = ()
            if include is None or "description" in include:
                try:
                    evidence = (self.images.publish(json_bytes(description), "json", DESCRIPTION_LIMIT),)
                except (OSError, ValueError):
                    result["limitations"].append("description_unavailable")
            if not self._live(read_only=True, follow_windows=True) or (self.input_fenced and
                    metadata["control_epoch"] != self._status()["control_epoch"]):
                return self.lease_refusal(request, check_guest=True)
            if not self.input_fenced and metadata["control_epoch"] != self.lease.control_epoch:
                return Outcome(False, "STALE_FRAME")  # The window moved during this look.
            if window is not None:
                if windows is not None:
                    current = self._retry_program_read(
                        lambda: program_window(self.session, binding["binding"], metadata, project=_program_window),
                        deadline=publish_deadline,
                    )
                else:
                    current = self._retry_program_read(
                        lambda: _program_window(self.session, binding["binding"], metadata),
                        deadline=publish_deadline,
                    )
                if current != window:
                    return Outcome(False, "STALE_FRAME")
            if publish_deadline is not None and time.monotonic() >= publish_deadline:
                return _hold("observe", "capture_deadline_exceeded", "observe")
            if retained is not None and (observation_remaining_ns(retained.expires_ns) <= 0
                                         or not self._current_authority(metadata["control_epoch"])):
                return Outcome(False, "STALE_FRAME")
            self.observation = Observation(identity, self.session, frame, metadata, window, tuple(retained_targets),
                                           document_id=document_id,
                                           scale=getattr(request, "scale", None) or _request_scale(),
                                           request_id=request.get("request_id"))
            self.observation.program_controls = controls
            self.observation.program_click_refusals = click_refusals
            if target_pages:
                self.observation.target_pages = target_pages[0]
            self.observation.windows = windows
            self.observation.raster = bool(raster_actions)
            if self.kind == "program":
                self.observation.program_raster_actions = frozenset(raster_actions)
            self.observation.browser_tabs = browser_tabs if browser_input else None
            self.observation.browser_modal = browser_modal
            self.observation.clipboard_actions = frozenset(
                kind for kind, effect in CLIPBOARD_EFFECTS.items() if effect in result["capabilities"]["effects"])
            self.observation.text_receiver = next(
                (receiver for receiver, effect in TEXT_RECEIVER_EFFECTS.items()
                 if effect in result["capabilities"]["effects"]), None)
            if ((windows is not None or self.browser is not None and self.published_lease is not None)
                    and self.lease != self.published_lease):
                result["next_context"] = _context(self.lease)
            return Outcome(True, "OK", result, evidence, expires_ns=self.observation.expires_ns)
        except ParentDeadline:
            if self.closing.is_set() or self.stopping.is_set():
                return self.lease_refusal(request)
            # A Program read stopped at the parent allowance. The frame is disposed below.
            return _hold("observe", "capture_deadline_exceeded", "observe")
        finally:
            try:
                if self.observation is None:
                    if trace is not None:
                        trace.extend(capture_spans)
                    cancel_native_frame(self.session, frame, metadata)
            finally:
                del frame

    def _current_observation(self, observation, *, retry_busy=False):
        if observation.frame is None or observation_remaining_ns(observation.expires_ns) <= 0:
            return False
        if observation.window is None:
            return True
        try:
            args = self.session, self.allocation.binding["binding"], observation.metadata
            read = (partial(program_window, project=_program_window)
                    if getattr(observation, "windows", None) is not None else _program_window)
            deadline = time.monotonic() + observation_remaining_ns(observation.expires_ns) / 1e9
            return self._retry_program_read(partial(read, *args), deadline=deadline) == observation.window
        except ParentDeadline:
            return False
        except (OSError, ValueError) as error:
            if retry_busy and _transient_context_read(error):
                raise
            return False

    def _program_detail(self, action, reason, *, stage="program_input"):
        image = self.program_image or {}
        return {"stage": stage, "reason": reason, "executable": Path(image.get("path", "program")).name,
                "argv_class": action["kind"], "exit_status": None}

    @staticmethod
    def _browser_input_failure(code, result, evidence):
        reason = result["delivery"].get("reason", code.lower())
        detail = {"stage": "browser_input", "reason": reason}
        return Outcome(code in {"CANCELLED", "INPUT_UNCERTAIN"}, code, result, evidence, detail)

    def _delivered_unproved(self, proposal, result):
        # A viewer or a borrowed window keeps its own fence.
        if result["delivery"]["status"] != "delivered" or not (
                self.kind == "program" or self.browser is not None or proposal.native_decision is not None):
            return False
        if self.kind == "browser" or proposal.supplied.decision["action"]["kind"] == "type":
            result["status"] = "unproved"
        return True

    def _input_window(self, proposal):
        """Join the Program window that a delivered input left active to its checked ACK. Nothing is sent.

        The resident proves the custody since that ACK and captures the window. Return its frame
        only while it is the current publication of this Program.
        """
        original, binding = proposal.metadata, self.allocation.binding["binding"]
        query = "readback:" + json.dumps({"input": original["frame_id"]})
        for _ in range(3):
            with _dispatch_span("discarded_capture"):
                reply = json.loads(self.session.program_window(query))
            after = reply["after"]
            # Leaving the window and a keyboard grab inside it both add to the epoch of the ACK.
            require(reply["frame_id"] == original["frame_id"] != after["frame_id"]
                    and all(after[key] == original[key] for key in ("host", "session"))
                    and wire.positive(after["sequence"]) and after["sequence"] > original["sequence"]
                    and wire.positive(after["control_epoch"])
                    and after["control_epoch"] > original["control_epoch"] + 1
                    and wire.sha256(after["sha256"]), "foreign Program input window")
            try:
                self._retry_program_read(partial(program_window, self.session, binding, after, project=_program_window))
            except ValueError:
                continue  # The Program moved again. Only another join can follow it.
            return after
        raise ValueError("unsettled Program window")

    def _advance_unproved(self, proposal, result):
        """Go on after an arrived input: follow the native epoch while the agent holds control."""
        original = proposal.metadata
        if self.lease.control_epoch != original["control_epoch"]:
            return False
        changed = False
        # A semantic click returns at its ACK, before the window that it opens can take the focus.
        if self.kind == "program" and (proposal.supplied.decision["action"]["kind"] == "click"
                                       or not self._current_authority(original["control_epoch"] + 1)):
            try:
                changed = self._input_window(proposal)["xid"] != original["xid"]
            except (OSError, ValueError, KeyError, TypeError, AttributeError, ParentDeadline):
                pass
        for _ in range(3):  # The window may move between the two reads.
            epoch = self._native_custody().get("control_epoch")
            if wire.positive(epoch) and epoch > original["control_epoch"] and self._current_authority(epoch):
                break
        else:
            return False
        if changed:
            result["delivery"]["reason"] = WINDOW_CHANGED
        self._retire_observation()
        self._advance_control_lease(epoch)
        self.input_fenced = self.input_uncertain = False
        self.state = "AGENT"
        result.update(next_context=_context(self.lease), next_action="observe")
        return True

    def _uncertain_input(self, result, evidence):
        reason = result["delivery"].get("reason")
        detail = {"stage": f"{self.kind}_input", "reason": reason} if reason else None
        return Outcome(True, "INPUT_UNCERTAIN", result, evidence, detail)

    def _unproved(self, proposal, result, evidence):
        action = proposal.supplied.decision["action"]
        if self.kind == "browser":
            reason = result["delivery"].get("reason") or "independent_effect_unproved"
            observe = reason in _BROWSER_OBSERVE_RETRY | _BROWSER_ATTACHMENT_LOST | _BROWSER_OBSERVE_STALE
            stage = "browser_observe" if observe and proposal.native_decision is None else "browser_input"
            return Outcome(False, "UNPROVED", result, evidence, dict(stage=stage, reason=reason))
        native = result["delivery"].get("native_terminal") == "unproved"
        reason = result["delivery"].get("reason")
        if not (native or reason == WINDOW_CHANGED or action["kind"] == "type" or clipboard_action(action)):
            reason = None
        detail = (self._program_detail(action, _reason(reason, "independent_effect_unproved"), stage="program_effect")
                  if self.kind == "program" else None)
        return Outcome(False, "UNPROVED", result, evidence, detail)

    @staticmethod
    def _raster_point(observed, x, y, mark, region, *, action):
        if not observed.raster:
            raise InvalidRequest(-32602, "/action/kind", "unavailable", "action offered by this observation")
        width, height = observed.metadata["width"], observed.metadata["height"]
        if region is None or not box_in_bounds(tuple(region[key] for key in _REGION_KEYS), width, height):
            raise InvalidRequest(-32602, "/action/region", "out_of_bounds", "region inside the frame")
        if mark is not None:
            if not any(row["id"] == mark and row["source"] == "visual" for row in observed.targets):
                raise InvalidRequest(-32602, "/action/mark_id", "unknown_target", "mark from this observation",
                                     "observe_again")
            try:
                x, y = observed.frame.resolve_mark(mark)
            except (OSError, ValueError, AttributeError):
                raise InvalidRequest(-32602, "/action/mark_id", "invalid_context", "live visual mark",
                                     "observe_again") from None
        def check_point(px, py, path):
            for axis, value, limit in (("x", px, width), ("y", py, height)):
                if value is not None and not 0 <= value < limit:
                    raise InvalidRequest(-32602, f"{path}/{axis}", "out_of_bounds", "coordinate inside the frame")

        check_point(x, y, "/action")
        for index, point in enumerate(_held(action).get("path", ())):
            check_point(point["x"], point["y"], f"/action/path/{index}")
        if action["kind"] == "drag":
            start, end = action["from"], action["to"]
            check_point(start["x"], start["y"], "/action/from")
            check_point(end["x"], end["y"], "/action/to")
        return x, y

    def _observation_allows(self, observed, action, region, *, expectation_kind=None):
        action, region = _pressed(self, observed, action, region)
        kind = action["kind"]
        modal = getattr(observed, "browser_modal", False)
        if clipboard := clipboard_action(action):
            return (region is None and expectation_kind in (None, "state_change")
                    and clipboard in getattr(observed, "clipboard_actions", ()))
        if modal and kind != "key":
            return False
        if self.browser is not None and kind == "key":
            allowed = {"return", "enter", "escape"} if modal else {"return", "enter"}
            keysym = chord(action)
            return (keysym in allowed or not modal and OwnedBrowser.select_key(observed, keysym)
                    or keysym in _BROWSER_EDIT_KEYS and OwnedBrowser.edit_target(observed, "key"))
        if kind == "select_window":
            return self.kind == "program" and observed.windows is not None
        if kind not in RASTER_ACTIONS:
            return True
        width, height = observed.metadata.get("width"), observed.metadata.get("height")
        if width is None or height is None or not region:
            return False
        if not box_in_bounds(tuple(region[key] for key in _REGION_KEYS), width, height):
            return False
        points = ((action["from"], action["to"]) if kind == "drag" else (action, *_held(action).get("path", ())))
        if any(not 0 <= value < limit
               for point in points for axis, limit in (("x", width), ("y", height))
               if (value := point.get(axis)) is not None):
            return False
        if _window_shortcut(self, observed, action):
            return True
        if self.browser is not None and (tab := OwnedBrowser.tab_command(observed, action)) is not None:
            _, native_action = tab
            tabs = observed.browser_tabs or {}
            return native_action["kind"] != "tab_key" or native_action["keysym"] in tabs.get("tab_shortcuts", ())
        if self.browser is not None and OwnedBrowser.visual_edit(observed, action, region):
            return True
        if self.kind == "program" and kind not in observed.program_raster_actions:
            return False
        execute = "execute_raster" if self.kind == "browser" else "execute_decision"
        return observed.raster and callable(getattr(self.allocation, execute, None))

    def _observation_refusal(self, observed, action, region):
        action, region = _pressed(self, observed, action, region)
        kind = action["kind"]
        if (kind in RASTER_ACTIONS and self.browser is not None and not observed.raster
                and not getattr(observed, "browser_modal", False)
                and OwnedBrowser.tab_command(observed, action) is None
                and not OwnedBrowser.visual_edit(observed, action, region)):
            reason = "browser_raster_not_offered"
            detail = {"stage": "browser_input", "reason": reason, "next_action": "observe_then_retry_action"}
        elif kind == "click" and getattr(observed, "program_click_refusals", None):
            target = action.get("target", action.get("element_id"))
            reason = observed.program_click_refusals.get(target)
            if reason is None or not any(row["id"] == target for row in observed.targets):
                return None
            detail = self._program_detail(action, reason)
        else:
            return None
        return Outcome(False, "UNSUPPORTED_CAPABILITY",
                       {"delivery": delivery_evidence({"reason": reason}, attempted=False)}, error_detail=detail)

    def propose(self, request):
        outcome = self._propose(request)
        # A refusal before the frame claim leaves the frame usable unless admission spent its token.
        spent = self.observation is None or getattr(request, "opaque_claim", None) is not None
        if (not _unsent_refusal(outcome.code, outcome.result) or not spent or not self._wants_successor(request)
                or self.input_fenced or not self._live(follow_windows=True)):
            return outcome
        return self._with_view(replace(outcome, result=outcome.result | {"next_context": _context(self.lease)}),
                               request["args"].get("successor_include") or (), request)

    def _propose(self, request):
        if self.input_fenced:
            return Outcome(False, "INPUT_UNCERTAIN")
        observed = self.observation
        if observed is None or observed.identity != request["context"]["observation_id"]:
            return Outcome(False, "STALE_FRAME")
        if observation_remaining_ns(observed.expires_ns) <= 0:
            self._retire_observation()
            return Outcome(False, "STALE_FRAME")
        decision = request["args"]["decision"]
        expectation = decision.get("expectation", {})
        action, region = _pressed(self, observed, decision["action"], expectation.get("region"))
        if action is not decision["action"]:
            expectation = {"kind": "changed_region", "region": region}
            decision = decision | {"action": action, "expectation": expectation}
        if (refused := self._observation_refusal(observed, action, region)) is not None:
            return refused
        if not self._observation_allows(observed, action, region, expectation_kind=expectation.get("kind")):
            return Outcome(False, "UNSUPPORTED_CAPABILITY")
        if action["kind"] == "type_visible" and self.kind in ("program", "browser"):
            receiver = getattr(observed, "text_receiver", None)
            text = action["text"]
            reason = None
            if "\t" in text and receiver != "multiline":
                reason = "literal_tab_unsupported"
            elif "\n" in text and receiver == "single_line":
                reason = "multiline_text_unsupported"
            if reason:
                delivery = delivery_evidence({"reason": reason}, attempted=False)
                return Outcome(False, "REFUSED", {"status": "refused", "delivery": delivery},
                               error_detail={"stage": f"{self.kind}_input", "reason": reason})
        select = action["kind"] == "select_window"
        shortcut = _window_shortcut(self, observed, action)
        windows = getattr(observed, "windows", None)
        tab_command = OwnedBrowser.tab_command(observed, action) if self.browser is not None else None
        visual_edit = self.browser is not None and OwnedBrowser.visual_edit(observed, action, region)
        raster = action["kind"] in RASTER_ACTIONS and tab_command is None and not shortcut and not visual_edit
        browser_raster = self.kind == "browser" and raster
        if not self._current_observation(observed):
            self._retire_observation()
            detail = None
            if browser_raster:
                detail = {"stage": "browser_input", "reason": "stale_frame"}
            elif self.kind == "program" and program_interaction(action):
                detail = self._program_detail(action, "program_window_changed")
            return Outcome(False, "STALE_FRAME", error_detail=detail)
        cdp = self.browser is not None and not raster
        execute = getattr(self.allocation, "execute_raster" if browser_raster else "execute_decision", None)
        serial_run = isinstance(self.session, _NativeSerial)
        if isinstance(self, SerialVmActor) and self._serial() is not None:
            execute = partial(self._execute_serial, request)
        if not cdp and not callable(execute):
            return Outcome(False, "UNSUPPORTED_CAPABILITY")
        native_decision = filename = None
        if raster:
            try:
                x, y = self._raster_point(observed, action["x"], action["y"], action["element_id"], region,
                                          action=action)
            except InvalidRequest:
                return Outcome(False, "UNSUPPORTED_CAPABILITY")
            native_decision = dict(decision, action=dict(action, x=x, y=y, element_id=None))
            if (self.kind == "program" and action["kind"] == "key_visible"
                    and getattr(self.allocation, "program_documents", None) is not None
                    and observed.window is not None and not observed.window.dialog):
                keysym = chord(action)
                if keysym == "ctrl+shift+s" or (
                        keysym == "ctrl+s" and getattr(self.allocation, "program_document", None) is None
                        and observed.window.title
                        and observed.window.title.lstrip("*").startswith("Untitled Document ")):
                    native_decision["action"]["kind"] = "key"
                    native_decision["expectation"] = {"kind": "state_change", "region": None}
        elif (action["kind"] == "type" and self.kind == "program" and _save_as_window(observed.window)
              and getattr(self.allocation, "program_documents", None) is not None):
            filename = next((row for row in observed.targets if row["editable"] and "type" in row["actions"]), None)
            if filename is not None:
                try:
                    text = visual_text(action["text"], "/action/text")
                except InvalidRequest:
                    return Outcome(False, "UNSUPPORTED_CAPABILITY")
                native_decision = dict(decision, action=dict(action, kind="type_visible", text=text),
                                       expectation={"kind": "changed_region", "region": filename["box"]})
        call = getattr(request, "mcp_call", None)
        cancellation = DispatchCancellation(lambda: self._current_authority(observed.metadata["control_epoch"]),
                                            call, request_scoped=call is not None and (
                                                browser_raster or serial_run or action["kind"] == "hold"))
        if not observed.claim():
            self._retire_observation()
            return Outcome(False, "STALE_FRAME")
        proposal = settled = settlement_frame = None
        modal_exit = (self.kind == "program" and observed.program_controls is not None
                      and observed.program_controls.dialog and observed.window is not None
                      and action["kind"] == "key" and chord(action) in {"return", "escape"})
        watches = ExitStack()
        try:
            exit_wake = watches.enter_context(_program_exit_wake(observed.window)) if modal_exit else None
            try:
                if cancellation.request_scoped:
                    call.bind_control(cancellation)
                self.observation = None
                crop_before = None
                if raster:
                    crop_before = crop_sha256(bytes(observed.frame), observed.metadata["width"],
                                              tuple(region[key] for key in _REGION_KEYS))
                identity = uuid4().hex
                supplied = self.requests.claim_observation(request, identity, observed.expires_ns)
                if supplied is None:
                    return Outcome(False, "STALE_FRAME")
                if decision is not request["args"]["decision"]:
                    supplied = replace(supplied, decision=deepcopy(decision))
                proposal = self.proposal = Proposal(identity, dict(request["context"]), observed.identity,
                                                    request["request_id"], supplied, observed.metadata,
                                                    window=observed.window, document_id=observed.document_id,
                                                    native_decision=native_decision, crop_sha256=crop_before,
                                                    scale=getattr(request, "scale", None),
                                                    deadline=getattr(request, "deadline", None))
                self.proposals[identity] = proposal
                observed.persist_native = supplied.persist
                if cancellation.is_set():
                    raise ProgramActionRefused("CANCELLED")
                if select:
                    index = action["index"]
                    if not any(row["index"] == index for row in windows):
                        raise ProgramActionRefused("STALE_WINDOW", "stale_window")
                    receipt = select_program_window(self.session, observed.metadata["frame_id"], index)
                elif shortcut:
                    prior = {row["index"] for row in self._status()["program_windows"]["windows"]}
                    if cancellation.is_set():
                        raise ProgramActionRefused("CANCELLED")
                    receipt = program_window_key(self.session, observed.metadata["frame_id"],
                                                 chord(action))
                elif tab_command is not None:
                    settled = self.browser.execute(observed, supplied.decision, self.images, cancellation, tab_command)
                elif cdp:
                    settled = self.browser.execute(observed, supplied.decision, self.images, cancellation)
                else:
                    raw_frame = observed.frame
                    try:
                        if self.kind == "program" and callable(getattr(raw_frame, "program_editable", None)):
                            observed.frame = _BoundedProgramProjection(raw_frame, retry=self._retry_program_read)
                        settled = execute(observed, deepcopy(native_decision or supplied.decision),
                                          proposal.identity, cancellation)
                    except ParentDeadline as error:
                        if error.args != ("session_closing",):
                            raise
                        raise ProgramActionRefused("CANCELLED") from error
                    finally:
                        observed.frame = raw_frame
                        # The traceback of a failed next look would keep this frame and its credit.
                        del raw_frame
                    if filename is not None:
                        settled = replace(settled, program_controls=observed.program_controls)
                # Copy the private observer's cold crop while the original frame is held.
                proposal.feedback = self._click_feedback(observed, settled, action)
            finally:
                observed.finish()
            if select:
                return self._settle_program_window(request, proposal, receipt)
            if shortcut:
                return self._settle_window_shortcut(request, proposal, receipt, prior)
            successor = request["args"].get("successor_include")
            wants_view = self._wants_successor(request)
            if cdp:
                result, settlement_frame = self._browser_settlement(proposal, settled, wants_view)
            else:
                result = self._settlement(proposal, settled, exit_wake)
            # The default verification is terminal. Record the private V1 observation.
            self._legacy_shadow(proposal, result, settled)
            evidence = settled.evidence or self._native_evidence(settled.native_reply)
            result.update(decision_sha256=supplied.sha256, planner_calls=[])
            native = (settled.native_reply or {}).get("terminal") or {}
            if changed := (native.get("effect") or {}).get("changed"):
                result["changed"] = changed
            if result["status"] == "settled":
                if result["effect"].get("kind") in {"program-modal-closed", "guest-serial-poweroff"}:
                    self.input_fenced = True
                    self.state = "HOLD"
                elif self._current_authority(settled.control_epoch):
                    self._advance_control_lease(settled.control_epoch)
                    result["next_context"] = _context(self.lease)
                proposal.outcome = Outcome(True, "SETTLED", result, evidence)
                if "next_context" in result and wants_view:
                    viewed = self._with_view(proposal.outcome, successor or (), request, settlement_frame)
                    if "observation" not in viewed.result:
                        proposal.outcome = viewed
                    return viewed
                return proposal.outcome
            if result["status"] == "refused":
                if browser_raster:
                    cancelled = call is not None and result["delivery"].get("reason") in _NATIVE_CANCEL_REASONS
                    code = "CANCELLED" if cancelled else "REFUSED"
                    proposal.outcome = self._browser_input_failure(code, result, evidence)
                elif self.kind == "program" and settled.program_controls is not None and filename is None:
                    detail = self._program_detail(supplied.decision["action"], result["delivery"]["reason"])
                    proposal.outcome = Outcome(False, "UNSUPPORTED_CAPABILITY", result, evidence, detail)
                else:
                    proposal.outcome = Outcome(True, "REFUSED", result, evidence)
                return proposal.outcome
        except Exception as error:
            adapter_refusal = isinstance(error, (BrowserActionRefused, ProgramActionRefused))
            # Window selection can report a focus mismatch after setting focus.
            if (select and isinstance(error, ProgramActionRefused)
                    and (error.error_detail or {}).get("reason") == "focus_mismatch"):
                adapter_refusal = False
            # Before the claim nothing went to the resident. It answers a proposal that it did not admit
            # with an error, and an admitted one with its terminal. If it lost the terminal itself, it
            # fenced the input. A resident that no longer answers cannot say so. It checks the custody
            # before any input, so `custody_unavailable` is its whole word.
            unsent = getattr(error, "rc", None) == 2 if proposal is None else _refused_unsent(error)
            native_reason = getattr(error, "code", None) if settled is None and not cdp and unsent else None
            custody_refusal = native_reason == "custody_unavailable"
            status = self._native_custody() if native_reason is not None else {}
            native_refusal = custody_refusal or (status.get("holder", "fenced") != "fenced"
                                                 and status.get("input_fenced", False) is False)
            if adapter_refusal or native_refusal:
                code = error.code if adapter_refusal else "CANCELLED" if custody_refusal else "REFUSED"
                detail = None
                if isinstance(error, BrowserActionRefused):
                    detail = error.error_detail
                elif isinstance(error, ProgramActionRefused) and error.error_detail and proposal is not None:
                    detail = self._program_detail(proposal.supplied.decision["action"], error.error_detail["reason"])
                elif native_refusal and not custody_refusal:
                    detail = {"stage": f"{self.kind}_input", "reason": native_reason}
                    fields = wire.native_fault_fields(native_reason, error.rc, getattr(error, "detail", None))
                    if "expected" in fields:
                        detail["expected"] = fields["expected"]
                if code == "CANCELLED":
                    self._native_custody()
                delivery = delivery_evidence(None, attempted=False)
                if proposal is None:
                    result = {} if code == "CANCELLED" else {"status": "refused", "delivery": delivery}
                    return Outcome(False, code, result, error_detail=detail)
                if isinstance(error, BrowserActionRefused) and error.delivery_reason:
                    delivery["reason"] = error.delivery_reason
                result = self._verification(proposal, delivery)
                result.update(decision_sha256=proposal.supplied.sha256, planner_calls=[])
                proposal.outcome = Outcome(code == "CANCELLED", code, result, error_detail=detail)
                return proposal.outcome
            result = {}
            evidence = ()
            if proposal is not None:
                trace = getattr(error, "trace", None) or {}
                try:
                    result = self._settlement(proposal, Settlement(
                        proposal.metadata["control_epoch"], native_reply=trace.get("reply"),
                        native_body=trace.get("proposal")))
                    evidence = self._native_evidence(trace.get("reply"))
                except (OSError, ValueError, KeyError, TypeError):
                    delivery = delivery_evidence(None, attempted=not cancellation.cancelled)
                    if cdp and settled is None and delivery["status"] == "unknown":
                        click = action["kind"] == "click"
                        reason = getattr(error, "code", None)
                        if reason == "delivery_uncertain":
                            detail = getattr(error, "detail", None)
                            if isinstance(detail, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", detail):
                                reason = detail if click or detail != reason else None
                            elif not click:
                                reason = None
                        elif click:
                            reason = _native_click_detail(error) or reason
                        if isinstance(reason, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason):
                            delivery["reason"] = reason
                    result = self._verification(proposal, delivery)
                result.update(decision_sha256=proposal.supplied.sha256, planner_calls=[])
                if result["status"] == "refused":
                    cancelled = cancellation.cancelled or (
                        browser_raster and call is not None
                        and result["delivery"].get("reason") in _NATIVE_CANCEL_REASONS)
                    code = "CANCELLED" if cancelled else "REFUSED"
                    proposal.outcome = (self._browser_input_failure(code, result, evidence) if browser_raster
                                        else Outcome(True, code, result, evidence))
                    return proposal.outcome
        finally:
            watches.close()
            if settlement_frame is not None:
                settlement_frame.release()
            if proposal is not None:
                # No path retains the private observer's crops.
                proposal.feedback = proposal.sample = None
        if proposal is not None:
            unproved = self._delivered_unproved(proposal, result)
            browser_ack = unproved and self.kind == "browser"
            advanced = unproved and self._advance_unproved(proposal, result)
            if not advanced:
                self.input_fenced = True
                if not self.authority_revoked:
                    self.state = "HOLD" if browser_ack else "INPUT_UNCERTAIN"
                if not browser_ack:
                    self.input_uncertain = True
                    if result["status"] == "unproved":
                        result["status"] = "unknown"
                        unproved = False
            if browser_ack:
                # The resident names the phase after the code. A page that is gone has no next look.
                reason = (result["delivery"].get("reason") or "").partition("_post_effect")[0]
                if not advanced or reason in _BROWSER_ATTACHMENT_LOST:
                    result["next_action"] = "inspect_session"
            if unproved:
                proposal.outcome = self._unproved(proposal, result, evidence)
                successor = request["args"].get("successor_include")
                if result.get("next_action") == "observe" and "next_context" in result and self._wants_successor(request):
                    viewed = self._with_view(proposal.outcome, successor or (), request)
                    if "observation" not in viewed.result:
                        proposal.outcome = viewed
                    return viewed
            elif browser_raster or cdp:
                proposal.outcome = self._browser_input_failure("INPUT_UNCERTAIN", result, evidence)
            else:
                proposal.outcome = self._uncertain_input(result, evidence)
            return proposal.outcome
        return Outcome(False, "UNCERTAIN_OUTCOME")

    def _settle_program_window(self, request, proposal, receipt):
        index = proposal.supplied.decision["action"]["index"]
        frame_id = proposal.metadata["frame_id"]
        status = self._native_custody()
        epoch = receipt["control_epoch"]
        require(receipt["frame_id"] == frame_id and receipt["index"] == index
                and wire.positive(receipt["focus"]) and status.get("holder") == "ai"
                and not self.authority_revoked and status["control_epoch"] >= epoch, "Program focus is unproved")
        focused = status["control_epoch"] == epoch and any(
            row["index"] == index and row["focused"] for row in status["program_windows"]["windows"])
        return self._publish_program_window(request, proposal, receipt, status["control_epoch"],
                                            {"kind": "program-window-focus", "index": index,
                                             "window_id": str(receipt["focus"])} if focused else None)

    def _settle_window_shortcut(self, request, proposal, receipt, prior):
        meta = proposal.metadata
        require(receipt["frame_id"] == meta["frame_id"] and receipt["xid"] == meta["xid"]
                and receipt["control_epoch"] == meta["control_epoch"] + 1
                and receipt["native"] == "checked_xtest" and receipt["strokes"] == 1,
                "Program window shortcut delivery is unproved")
        deadline = min(request.deadline, time.monotonic() + 2)
        while True:
            status = self._native_custody()
            epoch = status.get("control_epoch")
            require(status.get("holder") == "ai" and not self.authority_revoked
                    and epoch >= receipt["control_epoch"], "Program window shortcut custody changed")
            new = [row for row in status["program_windows"]["windows"] if row["index"] not in prior]
            if len(new) == 1:
                # On bare Xvfb a newly raised window can obscure the original while focus
                # stays there. Requalify the owned focus before publishing another frame.
                if not new[0]["focused"] and not (self.closing.is_set() or self.stopping.is_set()):
                    try:
                        focus = json.loads(self.session.focus_program(meta["host"], epoch))
                        if self._current_authority(focus["control_epoch"]):
                            epoch = focus["control_epoch"]
                    except (OSError, ValueError):
                        pass
                return self._publish_program_window(request, proposal, receipt, epoch,
                                                    {"kind": "program-window-opened", "index": new[0]["index"]})
            if new or time.monotonic() >= deadline or self.closing.is_set() or self.stopping.is_set():
                return self._publish_program_window(request, proposal, receipt, epoch, None)
            time.sleep(0.02)

    def _publish_program_window(self, request, proposal, receipt, epoch, effect):
        delivery = delivery_evidence({"status": "settled", "dispatch_count": 1}, joined=True)
        result = self._verification(proposal, delivery)
        self._advance_control_lease(epoch)
        result.update(next_context=_context(self.lease),
                      decision_sha256=proposal.supplied.sha256, planner_calls=[])
        evidence = self._native_evidence(receipt)
        if effect is None:
            result.update(status="unproved", next_action="observe")
            proposal.outcome = Outcome(False, "UNPROVED", result, evidence)
        else:
            result.update(status="settled", effect=dict(effect, status="verified",
                                                       before_frame=proposal.metadata["frame_id"], control_epoch=epoch),
                          evidence_levels=["delivered", "state_changed"])
            proposal.outcome = Outcome(True, "SETTLED", result, evidence)
        successor = request["args"].get("successor_include")
        if self._wants_successor(request):
            return self._with_view(proposal.outcome, successor or (), request)
        return proposal.outcome

    def _rejoin_lease_admits(self, proposal):
        if not self.input_fenced or self.lease is None or proposal is None:
            return False
        if self.kind != "vm" or self.principal is not None:
            return self._owns_fence(proposal)
        outcome = getattr(proposal, "outcome", None)
        context = getattr(proposal, "context", None)
        if ((self.proposal is not None and self.proposal is not proposal)
                or self.proposals.get(proposal.identity) is not proposal
                or outcome is None or not isinstance(outcome.result, Mapping)
                or not isinstance(context, Mapping) or not all(key in context for key in BOUND)
                or not self.lease.admits({"context": context},
                                         LaneIdentity(self.lease.holder_kind, self.lease.holder))
                or ("observation_id" in context and context["observation_id"] != proposal.observation_id)
                or not isinstance(proposal.metadata, Mapping)
                or proposal.metadata.get("control_epoch") != self.lease.control_epoch):
            return False
        return all(key not in outcome.result or outcome.result[key] == expected for key, expected in (
            ("proposal_id", proposal.identity),
            ("observation_id", proposal.observation_id),
            ("decision_sha256", proposal.supplied.sha256),
        ))

    def _rejoin(self, proposal):
        if proposal is None:
            return
        outcome = getattr(proposal, "outcome", None)
        detached = (self.kind == "vm" and self.principal is None and self.lease is None
                    and outcome is None and (self.proposal is None or self.proposal is proposal)
                    and (not self.proposals or self.proposals.get(proposal.identity) is proposal))
        if not detached:
            if not self._rejoin_lease_admits(proposal):
                return
            original = outcome.result.get("delivery")
            if not isinstance(original, Mapping) or original.get("status") != "unknown":
                return
        else:
            original = None
        initial_lease = self.lease
        recover = getattr(self.allocation, "rejoin_proposal", None)
        if recover is None:
            return
        try:
            claim = self.requests.native_claim(proposal.request_id, proposal.identity)
            if claim is None:
                return
            body, sha = claim
            # Only query the native journal for the exact body admitted on this lease.
            if not wire.sha256(sha) or sha != self._native_digest(proposal, body):
                return
            reply = recover(body)
            terminal = self._validate_native_terminal(proposal, body, sha, reply)
            raster = body["decision"]["action"]["kind"] in RASTER_ACTIONS
            # Recovery may fill a missing count, never erase a known attempt.
            known_counts = [count for count in (
                original.get("dispatch_count") if original is not None else None,
                getattr(proposal, "rejoined_dispatch_count", None),
            ) if count is not None]
            if any(type(count) is not int or terminal["dispatch_count"] != count for count in known_counts):
                return
            original_epoch = proposal.metadata["control_epoch"]
            # Graphical guest proposals keep the endpoint's control epoch.
            epoch = original_epoch if self.kind == "vm" else original_epoch + 1
            if self.kind == "program" and (successor := startup_successor(terminal)) is not None:
                epoch = successor["control_epoch"]
            if detached:
                joined = (terminal["status"] == "settled" and terminal["dispatch_count"] == 1
                          and self._issued_before(terminal.get("before"), proposal))
                result = self._verification(proposal, delivery_evidence(terminal, joined=joined))
            else:
                result = self._settlement(proposal, Settlement(epoch, native_body=body, native_reply=reply))
            if result["delivery"]["status"] == "unknown":
                count = result["delivery"].get("dispatch_count")
                if (type(count) is int and count == 1
                        and ("before" not in terminal or self._issued_before(terminal["before"], proposal))):
                    proposal.rejoined_dispatch_count = count
                return
        except (OSError, ValueError, KeyError, TypeError):
            return
        result.update(decision_sha256=proposal.supplied.sha256, planner_calls=[])
        code = {"refused": "REFUSED", "settled": "SETTLED"}.get(result["status"], "INPUT_UNCERTAIN")
        evidence = self._native_evidence(reply)
        browser_raster = self.kind == "browser" and raster
        lease_live = (not detached and self.lease is initial_lease
                      and self._rejoin_lease_admits(proposal)
                      and self.lease.control_epoch == original_epoch)
        if not detached and code != "SETTLED" and self._delivered_unproved(proposal, result):
            advanced = lease_live and self._advance_unproved(proposal, result)
            if browser_raster and not advanced:
                result["next_action"] = "inspect_session"
            if browser_raster or advanced or result["status"] != "unproved":
                proposal.outcome = self._unproved(proposal, result, evidence)
                return
            result["status"] = "unknown"
        if code == "REFUSED" and result["delivery"]["status"] == "not_sent":
            if browser_raster and result["delivery"].get("reason") in _NATIVE_CANCEL_REASONS:
                code = "CANCELLED"
            if lease_live and self._current_authority(original_epoch):
                self._retire_observation()
                self.input_fenced = self.input_uncertain = False
                self.state = "AGENT"
        if code == "SETTLED" and lease_live and self._current_authority(epoch):
            self._retire_observation()
            self.input_fenced = self.input_uncertain = False
            self.state = "AGENT"
            self._advance_control_lease(epoch)
            result["next_context"] = _context(self.lease)
        if browser_raster and code != "SETTLED":
            proposal.outcome = self._browser_input_failure(code, result, evidence)
        elif code == "INPUT_UNCERTAIN":
            proposal.outcome = self._uncertain_input(result, evidence)
        else:
            proposal.outcome = Outcome(True, code, result, evidence)

    def verify(self, request):
        proposal = self.proposals[request["args"]["proposal_id"]]
        if proposal.outcome is None:
            return self.pending_verification(proposal)
        if (self.session is not None
                and proposal.outcome.result.get("delivery", {}).get("status") == "unknown"):
            self._rejoin(proposal)
        outcome = proposal.outcome
        if ("next_context" in outcome.result
                and (outcome.result["next_context"] != _context(self.lease) or not self._live())):
            return replace(outcome, result=_past_result(outcome.result))
        return outcome

    def dispatch(self, request):
        op = request["op"]
        if self.stopping.is_set() or not self.admits(request):
            return self.lease_refusal(request)
        if op == WAIT_VERIFY:
            return self.verify(request)
        if op == SESSION_RESUME:
            return self.resume()
        if op == PROPOSE and self.input_fenced:
            return Outcome(False, "INPUT_UNCERTAIN")
        if op == OBSERVE and "cursor" in request["args"]:
            return self.observe(request)
        if not self._live(read_only=op == OBSERVE, follow_windows=op == OBSERVE):
            return self.lease_refusal(request, check_guest=True)
        return self.observe(request) if op == OBSERVE else self.propose(request)

    def matches_replay(self, request, saved):
        op, result = request["op"], saved["result"]
        if op == SESSION_CLOSE:
            return self.state == "CLOSED" and self.admits(request)
        lease, observation, proposal = self.lease, self.observation, self.proposal
        if self.closing.is_set() or lease is None:
            return False
        if op in {PROPOSE, WAIT_VERIFY}:
            return (proposal is not None and result.get("proposal_id") == proposal.identity
                    and request["context"] == proposal.context and result.get("next_context") == _context(lease))
        if self.input_fenced:
            if (self.state not in {"HOLD", "INPUT_UNCERTAIN"} or op != OBSERVE
                    or result.get("capabilities", {}).get("input") is not False):
                return False
        elif self.state != "AGENT":
            return False
        if op in {SESSION_OPEN, SESSION_RESUME}:
            return result["context"] == _context(lease)
        return (lease.admits(request, self.principal) and observation is not None
                and observation.identity == result.get("observation_id")
                and observation.expires_ns == saved.get(_OBSERVATION_EXPIRY)
                and observation_remaining_ns(observation.expires_ns) > 0
                and observation.frame is not None)

    def replay_status(self, state, *, observation=False, view_request=None):
        if state == "HOLD":
            self._live(read_only=True)
            return self.state == "HOLD"
        if state in {"AGENT", "INPUT_UNCERTAIN"}:
            fenced = state == "INPUT_UNCERTAIN"
            if self.input_fenced != fenced or not self._live(read_only=fenced):
                return False
            # A stale optional view does not invalidate the original effect or
            # its live session lease. Never retire a newer request's frame.
            current = self.observation
            if (view_request is not None and current is not None and current.request_id == view_request
                    and not self._current_observation(current)):
                self._retire_observation()
            if observation:
                if current is None or not self._current_observation(current):
                    self._retire_observation()
                    return False
                if fenced:
                    try:
                        status = self._status()
                    except (ValueError, OSError):
                        self._retire_observation()
                        return False
                    holder_is_ai = status.get("holder") == "ai" and status.get("input_fenced", False) is False
                    if ((not holder_is_ai and not self._native_input_fence(status))
                            or status["control_epoch"] != current.metadata["control_epoch"]):
                        self._retire_observation()
                        return False
            return True
        try:
            return self._native_custody().get("holder") == "human"
        except (ValueError, OSError):
            return False

    def shutdown(self):
        try:
            return self.close().ok
        finally:
            self._stop_capture_worker()
            # Transport shutdown can retry with the allocator's pinned custody still held.
            if not self._defer_disposal:
                dispose = getattr(self.allocation, "dispose", None)
                if dispose is not None:
                    dispose()


class _ReceiverActor(SessionActor):
    """Only selection indices cross the owner boundary. Never offer raster or Run."""

    @staticmethod
    def public_receiver(status):
        return {k: status["receiver"][k] for k in ("id", "kind", "xid", "index", "expires_ns")}

    def _status(self):
        status = super()._status()
        receiver = status.get("receiver")
        require(isinstance(receiver, dict) and receiver.get("id") == self.allocation.launch["id"]
                and receiver.get("expires_ns", 0) > time.monotonic_ns(), "receiver unavailable")
        return status

    def _observe(self, request, retained=None):
        self._retire_observation()
        status = self._native_custody()
        if self.authority_revoked or status.get("control_epoch") != self.lease.control_epoch:
            return self.lease_refusal(request)
        receiver = self.public_receiver(status)
        identity = status["receiver"]["frame_id"]
        context = _context(self.lease)
        meta = dict(status["receiver"], control_epoch=context["control_epoch"])
        self.observation = Observation(identity, self.session, receiver, meta, None,
                                       request_id=request.get("request_id"), expires_ns=meta["expires_ns"])
        return Outcome(True, "OK", {
            "schema": RECEIVER_OBSERVATION, "session_id": self.identity, "context": context,
            "observation_id": identity, "receiver": receiver,
            "surface": {"kind": receiver["kind"], "mode": "linked", "window_id": str(receiver["xid"])},
            "capabilities": {"image": False, "ocr": False, "cdp": receiver["kind"] == "browser",
                             "atspi": False, "input": True, "actions": ["key"], "effects": ["selection_changed"]},
            "image": {"status": "unavailable"}, "ocr": {"status": "unavailable"},
            "structure": {"source": "none"}, "targets": [], "inventory_sha256": digest(b"[]"),
            "limitations": ["selection_only:Up,Down"],
        }, expires_ns=self.observation.expires_ns)

    def _current_observation(self, observation, *, retry_busy=False):
        if not super()._current_observation(observation, retry_busy=retry_busy):
            return False
        status = self._native_custody()
        return (not self.authority_revoked and status.get("control_epoch") == observation.metadata["control_epoch"]
                and status.get("receiver", {}).get("frame_id") == observation.metadata["frame_id"])

    def _observation_allows(self, observed, action, region, *, expectation_kind=None):
        return (region is None and action["kind"] == "key"
                and chord(action) in {"up", "down"})

    def _settlement(self, proposal, settled, exit_wake=None):
        receipt = settled.native_reply
        if not receipt:
            return self._verification(proposal, delivery_evidence(None))
        result = self._verification(proposal, delivery_evidence({"status": "settled", "dispatch_count": 1},
                                                               joined=True))
        result.update(status="settled", effect={"status": "verified", "kind": "selection_changed", **receipt})
        result["evidence_levels"].append("state_changed")
        return result

    def _uncertain_input(self, result, evidence):
        return Outcome(True, "INPUT_UNCERTAIN", result, evidence)

    def _rejoin(self, proposal):
        # Lost delivery stays fenced. Never replay a key on a new link.
        return None


class SerialVmActor(SessionActor):
    """Prepared VM text projection using the shared lease and claim lifecycle."""

    serial_factory = None

    @staticmethod
    def _serial_ingress_ns(request):
        call = getattr(request, "mcp_call", None)
        if call is not None:
            return call.ingress_ns
        # A long-running host can round float seconds past the current tick.
        return min(int(request.started * 1_000_000_000), time.monotonic_ns())

    def _open_vm(self, request):
        if self.serial_factory is None:
            return super()._open_vm(request)
        with serial_provider(self.serial_factory, self._serial_ingress_ns(request)):
            session = self.allocation.open()
        serial = self._serial()
        if isinstance(serial, _NativeSerial):
            self.allocation._check_paths()
            serial.bind(self.allocation.run)
            self.allocation._check_paths()
            return serial
        return session

    def request_close(self, request):
        super().request_close(request)
        # A concurrent close clears the session attribute on its pool.
        session = self.session
        if isinstance(session, _NativeSerial):
            session.native.stop()

    def close(self):
        allocation = self.allocation
        if getattr(allocation, "rollback_unproved", False) is True:
            try:
                if allocation.registry.retry_native_cleanup(allocation.launch["preparation_id"]):
                    allocation.rollback_unproved = False
            except PreparedVmError:
                pass
        return super().close()

    def _serial(self):
        serial = getattr(self.allocation, "serial", None)
        return serial if isinstance(serial, (_SerialConsole, _NativeSerial)) else None

    def _observe(self, request, retained=None):
        serial = self._serial()
        if serial is None:
            return super()._observe(request, retained)
        self._retire_observation()
        sequence, text, ready = serial.snapshot()
        if serial.fenced:
            self.input_fenced = self.input_uncertain = True
            self.state = "INPUT_UNCERTAIN"
        if not self._live(read_only=True):
            return self.lease_refusal(request, check_guest=True)
        ready = ready and not self.input_fenced
        deadline = getattr(request, "view_deadline", None)
        if deadline is not None and time.monotonic() >= deadline:
            return _hold("observe", "capture_deadline_exceeded", "observe")
        identity = uuid4().hex
        generation = serial.generation
        context = _context(self.lease)
        frame_id = serial.context if isinstance(serial, _NativeSerial) else identity
        metadata = dict(frame_id=frame_id, sequence=sequence, generation=generation,
                        control_epoch=context["control_epoch"])
        request_id = request.get("request_id") if isinstance(request, Mapping) else getattr(request, "request_id", None)
        self.observation = Observation(identity, self.session, text, metadata, None,
                                       scale=getattr(request, "scale", None) or _request_scale(),
                                       request_id=request_id)
        if isinstance(serial, _NativeSerial):
            self.observation.expires_ns = min(self.observation.expires_ns, serial.expires_ns)
        return Outcome(True, "OK", {
            "schema": OBSERVATION_SCHEMA, "session_id": self.identity, "context": context,
            "observation_id": identity,
            "surface": {"kind": "vm", "mode": "guest_serial"},
            "text_screen": {"text": text, "generation": generation, "sequence": sequence},
            "capabilities": {"image": False, "ocr": False, "cdp": False, "atspi": False, "input": ready,
                             "actions": ["type", "key"] if ready else [],
                             "effects": ["guest-serial-echo", "guest-serial-exit", "guest-serial-clear",
                                         "guest-serial-poweroff"] if ready else []},
            "image": {"status": "unavailable"}, "ocr": {"status": "unavailable"},
            "structure": {"source": "none"}, "targets": [], "inventory_sha256": digest(b"[]"),
            "limitations": ["fixture_text_projection", "serial_grammar:echo_<16-64hex>|count|true|false"],
        }, expires_ns=self.observation.expires_ns)

    def _current_observation(self, observation, *, retry_busy=False):
        if not super()._current_observation(observation, retry_busy=retry_busy):
            return False
        serial = self._serial()
        if serial is None:
            return True
        if isinstance(serial, _NativeSerial):
            # Only the executor drains again, under its original step cutoff.
            # A second snapshot here would silently replace the live grant.
            return (serial is self.session and serial.generation == observation.metadata["generation"]
                    and serial.sequence == observation.metadata["sequence"]
                    and serial.context == observation.metadata["frame_id"])
        sequence, _, _ = serial.snapshot()
        return (sequence == observation.metadata["sequence"]
                and serial.generation == observation.metadata["generation"])

    def _observation_allows(self, observed, action, region, *, expectation_kind=None):
        # The store persists full observation claims. Reject input outside
        # the fixture grammar before that store ever sees a decision body.
        if self._serial() is not None:
            return region is None and expectation_kind != "changed_region" and serial_action_allowed(action)
        return super()._observation_allows(observed, action, region, expectation_kind=expectation_kind)

    def _settlement(self, proposal, settled, exit_wake=None):
        if self._serial() is not None:
            return self._settle_serial(proposal, settled)
        return super()._settlement(proposal, settled, exit_wake)

    def _execute_serial(self, request, observed, decision, identity, cancellation):
        """A single proposal uses the same owner selected at open."""
        serial = self.session
        if not isinstance(serial, _NativeSerial):
            return self.allocation.execute_decision(observed, decision, identity, cancellation)
        meta = observed.metadata
        action = decision["action"]
        typing = action["kind"] == "type"
        field = "text" if typing else "keysym"
        step = dict(action={"kind": action["kind"], field: action[field]},
                    target={"kind": "session"}, expect={"kind": "value" if typing else "state"},
                    timeout_ms=3000)
        plan = dict(schema="standpoint.run.req/v1", mode="execute", run_id=identity,
                    context=meta["frame_id"], evidence_policy="v1", timeout_ms=5000, steps=[step])
        body = dict(proposal_id=identity, generation=meta["generation"], sequence=meta["sequence"],
                    control_epoch=meta["control_epoch"], action_sha256=digest(json_bytes(action)))
        observed.persist_native(body, digest(json_bytes(body)))
        try:
            call = serial.negotiate_run(meta["generation"], json_bytes(plan).decode(),
                                        ingress_ns=self._serial_ingress_ns(request))
            cancellation.attach_native(call)
            if cancellation.is_set():
                call.cancel()
                raise ProgramActionRefused("CANCELLED")
            reply = call.execute()
        except ValueError as exc:
            # Only typed, definite pre-input refusals can leave the actor live.
            if getattr(exc, "rc", None) != 2:
                raise
            code = getattr(exc, "code", None)
            if code in {"cancelled", "disconnected", "deadline", "host_stopping", "closed"}:
                raise ProgramActionRefused("CANCELLED") from exc
            if code in {"stale_frame", "invalid_context"}:
                raise ProgramActionRefused("STALE_FRAME") from exc
            if code in {"session_busy", "queue_overflow"}:
                raise ProgramActionRefused("REFUSED") from exc
            raise
        receipt, = json.loads(reply)["receipts"]
        if receipt["dispatch_count"] == 0:
            # Known non-delivery does not restore a lost guest or asset pin.
            if receipt.get("custody") == "fenced":
                self.input_fenced = self.input_uncertain = serial.fenced = True
                self.state = "INPUT_UNCERTAIN"
            reason = {"stale_probe": "STALE_FRAME", "serial_line": "UNSUPPORTED_CAPABILITY",
                      "cancelled": "CANCELLED", "disconnected": "CANCELLED"}.get(receipt["reason"], "REFUSED")
            raise ProgramActionRefused(reason)
        proof = None
        if receipt["status"] == "SETTLED":
            proof = json.loads(serial.native.effect())
            require(proof["generation"] == meta["generation"] and proof["before_sequence"] == meta["sequence"]
                    and proof["sequence"] == receipt["sequence"][1] and proof["kind"] == receipt["reason"]
                    and digest(proof["nonce"].encode()) == receipt["proposal_id"], "foreign serial proof")
            proof = {key: proof[key] for key in ("nonce", "kind", "sequence", "value_sha256", "exit_status")
                     if proof[key] is not None}
        return Settlement(receipt["epoch"][1], serial_proof=proof,
                          serial_delivery="delivered" if receipt["dispatch_count"] == 1 else "uncertain")

    def _settle_serial(self, proposal, settled):
        status = settled.serial_delivery
        if status == "delivered":
            delivery = delivery_evidence({"status": "unproved", "dispatch_count": 1}, joined=True)
        elif status == "uncertain":
            delivery = delivery_evidence({"status": "unknown", "reason": "serial_write_unproved"})
        else:
            # The serial adapter reports proved pre-dispatch refusals separately.
            delivery = delivery_evidence(None)
        result = self._verification(proposal, delivery)
        proof = settled.serial_proof
        if status == "delivered" and proof and proof["sequence"] > proposal.metadata["sequence"]:
            result.update(status="settled", effect={"status": "verified", **proof,
                          "generation": proposal.metadata["generation"],
                          "before_sequence": proposal.metadata["sequence"],
                          "control_epoch": settled.control_epoch})
            result["evidence_levels"].append("edit_verified" if proof["kind"] == "guest-serial-echo"
                                             else "state_changed")
        return result

    def _rejoin(self, proposal):
        if self._serial() is None:
            super()._rejoin(proposal)


@dataclass
class _RunBinding:
    actor_id: str
    host: str
    session: str
    token: str
    frame_id: str
    initial_epoch: int
    confirmed: bool = False
    uncertain: bool = False

    def matches(self, actor):
        return (actor is not None and actor.identity == self.actor_id and not actor.closing.is_set()
                and actor.session is not None and actor.allocation is not None
                and actor.lease is not None and actor.lease.incarnation == self.host
                and (actor.allocation.incarnation, actor.session.id) == (self.host, self.session))


_RUN_UNAVAILABLE_REMEDIES = {
    "run_socket_path_too_long": "Set TMPDIR or XDG_RUNTIME_DIR to a shorter private directory, or choose a "
                                "shorter --runs directory, then restart standpoint mcp.",
    "run_socket_unavailable": "Make TMPDIR, XDG_RUNTIME_DIR or /tmp an existing, writable and trusted directory, "
                              "then restart standpoint mcp.",
    "run_host_unavailable": "Run standpoint doctor with the same --runs directory, resolve the reported "
                            "prerequisite, then restart standpoint mcp.",
}


_CORRECT_RUN_STEP = ("No input was sent. Correct the step at result.path and execute with a new run_id on the same "
                     "context while it stays live, without observing again.")


@dataclass(frozen=True)
class _RunUnavailable:
    """A matching installed run branch whose probe resident could not start."""

    reason: str
    build_revision: str
    tool_map_sha256: str

    @classmethod
    def from_error(cls, error, build_revision, tool_map_sha256):
        detail = getattr(error, "error_detail", None)
        cause = detail.get("reason") if isinstance(detail, dict) else None
        if cause == "socket_path_too_long":
            reason = "run_socket_path_too_long"
        elif cause == "tmpdir_unusable" or (isinstance(error, OSError) and cause is None):
            reason = "run_socket_unavailable"
        else:
            reason = "run_host_unavailable"
        return cls(reason, build_revision, tool_map_sha256)


def _unavailable_run(unavailable, revision):
    """Keep the listed D tool for the installed build and map, with no native capabilities."""
    from tools.check_pins import digest

    # The same build identity predicate as negotiated_run; anything else withdraws the tool.
    if (not isinstance(unavailable, _RunUnavailable) or not digest(revision, 40)
            or unavailable.build_revision != revision or unavailable.tool_map_sha256 != _CONTRACTS.tool_map_sha256
            or unavailable.reason not in _RUN_UNAVAILABLE_REMEDIES):
        return None
    row = _CONTRACTS.tool_map["operations"].get(RUN)
    variants = row.get("variants") if isinstance(row, dict) else None
    if (not isinstance(row, dict) or row.get("mcp_name") != RUN_TOOL or row.get("lane_profiles") != ["D"]
            or not isinstance(variants, list) or len(variants) != 1 or not isinstance(variants[0], dict)):
        return None
    variant = variants[0]
    if (variant.get("profiles") != ["D"] or not isinstance(variant.get("description"), str)
            or not variant["description"]
            or sha256(_schema_key(RUN_INPUT).encode()).hexdigest() != variant.get("input_sha256")):
        return None
    return RunOperation(variant["description"], RUN_INPUT, {
        "available": False, "reason": unavailable.reason, "remedy": _RUN_UNAVAILABLE_REMEDIES[unavailable.reason]})


def _refuse_unavailable_run(capabilities, _params, _identity, _call):
    # Nothing is admitted or dispatched while the run route is unavailable.
    return {"op": RUN, "ok": False, "code": "REFUSED",
            "result": {"reason": capabilities["reason"], "remedy": capabilities["remedy"]}, "evidence": []}


class TransportCoordinator(Dispatcher):
    """One random principal, private actor table and durable journal per transport."""

    def __init__(self, state, *, allocate, vm_actor=None, vm_registry=None):
        from standpoint.cli import _record_transport_owner

        self.identity = LaneIdentity("agent", f"transport-{uuid4().hex}")
        self.state = Path(state) / self.identity.agent_instance
        self.state.mkdir(mode=0o700)
        self.images = _TransportEvidence(self.state, self.identity, directory_identity=self.state.stat(),
                                         prefix=self.state.name + "/")
        self.allocate = allocate
        self.programs = ProgramInventory()
        self.browsers = BrowserInventory(state)
        self.vm_actor = vm_actor
        self.vm_registry = vm_registry
        self.vm_cursor = uuid4().hex
        self.lock = Lock()
        self.calls_finished = Event()
        self.calls_finished.set()
        self.active_requests = Counter()
        try:
            configured_limit = int(os.environ.get("STANDPOINT_MAX_SESSIONS", ""))
        except ValueError:
            configured_limit = MAX_OPEN_SESSIONS
        self.max_open_sessions = configured_limit if configured_limit > 0 else MAX_OPEN_SESSIONS
        self.shutdown_lock = Lock()
        self._shutdown_jobs = {}
        self._shutdown_disposals = {}
        self.stopping = Event()
        # An opening actor becomes listable after publication or a cleanup failure.
        self.sessions, self.closed_sessions, self.flights = {}, {}, {}
        self.responses = {}
        # A proposal can have a durable reply while its actor still owns a provisional frame.
        self.proposal_ready = {}
        self.listing = set()
        self.closed = None
        self.retained_state = None
        # Recently published target IDs, by session and kind. Refusals cite them. Admission never reads them.
        self.issued = {}
        # Dispatcher provides the common raw/MCP registry and normalization. The coordinator
        # handles journal replay and asynchronous completion across its actor boundaries.
        handlers = {CAPABILITIES: self._capabilities, LAUNCH_LIST: self._launch_list,
                    SESSION_LIST: self._list, SESSION_OPEN: SessionActor.open,
                    SESSION_CLOSE: SessionActor.close, SESSION_RESUME: SessionActor.resume, OBSERVE: SessionActor.observe,
                    PROPOSE: SessionActor.propose, WAIT_VERIFY: SessionActor.verify}
        requests = _TransportJournal(self.state / _TRANSPORT_DATABASE, namespace=self.identity.agent_instance)
        _record_transport_owner(self.state, self.images.directory_identity)
        super().__init__(requests, authority=None, handlers=handlers, observation_image=self.images.read_image)
        # Publish the context and check raster revocation in the same critical section.
        self._contexts_lock = RLock()
        self.registry = _FacadeRegistry(handlers)
        self.run_bindings = {}
        self.serial_factory = None
        self.dispatcher = self

    def enable_mcp_run(self):
        from standpoint.mcp import build_identity

        witness = self._probe_mcp_run()
        revision = build_identity()["build_revision"]
        self.serial_factory = None
        if isinstance(witness, _RunUnavailable):
            # A matching build whose run probe could not start keeps the tool and names the cause.
            operation = _unavailable_run(witness, revision)
            if operation is None:
                self.handlers.pop(RUN, None)
                self.registry.set_run(None)
            else:
                self.handlers[RUN] = partial(_refuse_unavailable_run, operation.capabilities)
                self.registry.set_run(operation)
            return
        operation = negotiated_run(witness, revision)
        if operation is None or not callable(self._dispatch_run):
            self.handlers.pop(RUN, None)
            self.registry.set_run(None)
        else:
            self.handlers[RUN] = self._dispatch_run
            self.registry.set_run(operation)
            serial = witness.get("serial")
            methods = ("start", "bind", "status", "snapshot", "cancel", "negotiate_run", "effect", "stop", "close")
            if (isinstance(serial, type) and operation.capabilities["evidence_policy"] == "v1"
                    and all(callable(getattr(serial, method, None)) for method in methods)):
                self.serial_factory = serial

    def _probe_mcp_run(self):
        from standpoint.cli import ROOT, _host_binary, _owned_host, _process_identity, _process_start
        from standpoint.runtime_identity import NativeRuntimeError, _readable_field, _release_row, admit_native_runtime
        from tools.check_pins import contained_file, file_digest, read_json

        try:
            host = _host_binary()
            app = host.parent.parent.resolve()
            release = read_json(contained_file(app.parent, "runtime/runtime-manifest.json"))
            runtime = admit_native_runtime(ROOT, host, selected_release=release)
            module = runtime.module
            handle = getattr(module, "RunCall", None)
            if (not callable(getattr(module.Client, "run_capabilities", None))
                    or not callable(getattr(module.Session, "negotiate_run", None))
                    or not isinstance(handle, type) or not _readable_field(handle, "measurements")
                    or not all(callable(getattr(handle, name, None)) for name in ("execute", "cancel", "disconnect"))):
                return None
            path = contained_file(ROOT, "contracts/tool-map.v1.json")
            selected_map = _release_row(release, path.relative_to(app).as_posix())
            if selected_map["sha256"] != _CONTRACTS.tool_map_sha256 or file_digest(path) != selected_map["sha256"]:
                return None
            with ExitStack() as stack:
                try:
                    probe = Path(mkdtemp(prefix="run-probe-", dir=self.state))
                    host_exit = {}

                    def retire_probe():
                        pid, birth = host_exit.get("pid"), host_exit.get("start_time")
                        returncode = host_exit.get("returncode")
                        if ("pid" not in host_exit or returncode == 0
                                or (type(returncode) is int and "incarnation" not in host_exit
                                    and host_exit.get("exit_wait", {}).get("outcome") != "expired"
                                    and _process_identity(pid, birth) and _process_start(pid, include_zombie=True) != birth
                                    and not os.path.lexists(host_exit["socket_path"]))):
                            shutil.rmtree(probe)

                    stack.callback(retire_probe)
                    client, _, incarnation = stack.enter_context(_owned_host(probe, runtime=runtime, evidence=host_exit))
                except NativeRuntimeError:
                    # A replaced or foreign host is an identity mismatch, never a named unavailability.
                    return None
                except (OSError, ValueError, RuntimeError) as error:
                    return _RunUnavailable.from_error(error, runtime.extension["revision"], selected_map["sha256"])
                capabilities = json.loads(client.run_capabilities(incarnation))
            return dict(build_revision=runtime.extension["revision"], tool_map_sha256=selected_map["sha256"],
                        capabilities=capabilities, serial=getattr(module, "SerialSession", None))
        except (OSError, ValueError, ImportError, RuntimeError, KeyError, TypeError):
            return None

    @staticmethod
    def _run_refusal(reason, *, uncertain=False, detail=None):
        return {"op": RUN, "ok": False, "code": "RUN_REPLY_UNCERTAIN" if uncertain else "REFUSED",
                "result": {"reason": reason, **(detail or {})}, "evidence": []}

    def _dispatch_run(self, params, identity, call):
        run_id = params["run_id"]
        execute = params["mode"] == "execute"
        token = params.get("context")
        if identity != self.identity:
            if execute:
                raise self._invalid_context()
            return self._run_refusal("unknown_run")
        context = reserved = None
        with self._contexts_lock, self.lock:
            binding = self.run_bindings.get(run_id)
            if binding is None:
                if not execute:
                    return self._run_refusal("unknown_run")
                context = self._contexts.get(token)
                if (context is None or context.token != token or context.spent or context.identity != identity
                        or self._session_tokens.get(context.binding["session_id"]) != token):
                    raise self._invalid_context()
                actor = self.sessions.get(context.binding["session_id"])
                if (actor is None or actor.busy
                        or (actor.kind not in {"program", "browser"} and not self._serial_route(actor))
                        or actor.session is None or actor.allocation is None or actor.observation is None
                        or not actor.admits({"op": RUN, "context": context.binding})):
                    raise self._invalid_context()
                reserved = actor, actor.observation, actor.lease
                binding = _RunBinding(actor.identity, actor.lease.incarnation, actor.session.id,
                                      token, actor.observation.metadata["frame_id"], actor.lease.control_epoch)
            else:
                actor = self.sessions.get(binding.actor_id)
                if not binding.matches(actor):
                    return self._run_refusal("unknown_run")
                if execute and token != binding.token:
                    return self._run_refusal("run_body_changed")
                if actor.busy:
                    return self._run_refusal("session_busy")
                if execute and not binding.confirmed:
                    return self._run_refusal("run_reply_uncertain", uncertain=True)
            reason = "disconnected" if self.stopping.is_set() else call.admit()
            if reason is not None:
                return self._run_refusal(reason)
            try:
                public_body = json_bytes(params, allow_nan=False)
                body = json_bytes(params | {"context": binding.frame_id}, allow_nan=False) if execute else public_body
            except (UnicodeError, ValueError, RecursionError):
                raise InvalidRequest(-32602, "/", "invalid_json", "UTF-8 plan") from None
            if max(len(body), len(public_body)) > self.registry.run_capabilities["max_request_bytes"]:
                raise InvalidRequest(-32602, "/", "request_too_large", "bounded UTF-8 plan", accepts=
                                     f"at most {self.registry.run_capabilities['max_request_bytes']} bytes of JSON")
            if context is not None:
                self.run_bindings[run_id] = binding
            actor.pending_jobs += 1
            try:
                future = actor.pool.submit(copy_context().run, self._run_native, actor, binding, run_id, body.decode(),
                                           call, context, reserved)
            except RuntimeError:
                actor.pending_jobs -= 1
                if context is not None:
                    self.run_bindings.pop(run_id, None)
                return self._run_refusal("disconnected")
        return future.result()

    def _run_grant_live(self, binding, context, reserved):
        # Neither the token index nor the actor table may be locked during native I/O.
        if self._dynamic_context_live(context, True, reserved=reserved) is not True:
            return False
        actor, observed, lease = reserved
        with self._contexts_lock, self.lock:
            return (self._contexts.get(binding.token) is context and not context.spent
                    and self._session_tokens.get(binding.actor_id) == binding.token
                    and self.sessions.get(binding.actor_id) is actor and binding.matches(actor)
                    and actor.lease is lease and actor.observation is observed
                    and (actor.kind != "vm" or self._serial_route(actor))
                    and not actor.input_fenced and not actor.authority_revoked
                    and observed.metadata["frame_id"] == binding.frame_id
                    and observed.frame is not None and observation_remaining_ns(observed.expires_ns) > 0)

    def _run_native(self, actor, binding, run_id, body, call, context, reserved):
        started = False
        retained = False
        try:
            if (reason := call.admit()) is not None:
                return self._run_refusal(reason)
            if context is not None and not self._run_grant_live(binding, context, reserved):
                raise self._invalid_context()
            native = actor.session.negotiate_run(binding.host, body, ingress_ns=call.ingress_ns)
            call.bind_control(native)
            reason = call.admit()
            if reason is None:
                if self.stopping.is_set() or not binding.matches(actor):
                    native.disconnect()
                    return self._run_refusal("disconnected")
                if context is not None and not self._run_grant_live(binding, context, reserved):
                    native.disconnect()
                    raise self._invalid_context()
                reason = call.admit()
            if reason is not None:
                # Only clock expiry lacks a transport interrupt to wake the negotiated owner.
                if reason == "deadline":
                    native.disconnect()
                return self._run_refusal(reason)
            started = True
            result = json.loads(native.execute())
        except InvalidRequest:
            raise
        except (OSError, ValueError) as error:
            from standpoint.outcome import native_fault

            fresh = context is not None and not started
            reason, detail = native_fault(error, json.loads(body)["steps"] if fresh else None)
            uncertain = started and (reason is None or reason == "run_reply_uncertain")
            if uncertain and context is not None:
                retained = True
                self._retain_run(actor, binding, context, reserved[1])
            reply = self._run_refusal("run_reply_uncertain" if uncertain else reason or "run_negotiation_failed",
                                      uncertain=uncertain, detail=detail if not started else None)
            # Only a named step of an unstarted plan can be corrected on its grant. Recheck
            # the grant while this call still reserves it: a revoked one gets no such advice.
            if (fresh and detail.get("path", "/") != "/" and call.admit() is None
                    and self._run_grant_live(binding, context, reserved)):
                reply["next_action"] = _CORRECT_RUN_STEP
            return reply
        else:
            pending = result["status"] == "PENDING"
            fenced = pending or any(row["status"] == "INPUT_UNCERTAIN" or row.get("custody") == "fenced"
                                    for row in result["receipts"])
            if context is not None:
                retained = True
                self._retain_run(actor, binding, context, reserved[1])
            reply = {"op": RUN, "ok": True, "code": result["status"], "result": result, "evidence": []}
            with self.lock:
                binding.confirmed = True
                if binding.uncertain:
                    binding.uncertain = actor.input_fenced = actor.input_uncertain = fenced
                    if not fenced and actor.state == "INPUT_UNCERTAIN":
                        actor.state = "AGENT"
                    if (not fenced and isinstance(actor.session, _NativeSerial) and result["receipts"]
                            and result["receipts"][-1]["status"] == "SETTLED"
                            and result["receipts"][-1]["reason"] == "guest-serial-poweroff"):
                        actor.input_fenced = True
                        actor.state = "HOLD"
            if not fenced and (lease := self._run_successor(actor, binding, result)) is not None:
                reply["context"] = _context(lease)
            if native.measurements is not None:
                reply["_run_measurements"] = json.loads(native.measurements).get("_native_timing")
            return reply
        finally:
            with self.lock:
                if context is not None and not retained:
                    self.run_bindings.pop(run_id, None)
                actor.pending_jobs -= 1

    def _retain_run(self, actor, binding, context, observed):
        # A native claim or possible Start retires the old grant. Keep only the
        # coordinates needed for an authenticated read of the original journal.
        with self._contexts_lock, self.lock:
            context.spent = True
            binding.uncertain = actor.input_fenced = actor.input_uncertain = True
            actor.state = "INPUT_UNCERTAIN"
            # A prior proposal's delivery says nothing about this run. Keep its
            # journal and wait_verify entry, but retire it as the latest input.
            actor.proposal = None
            if actor.observation is observed:
                actor.observation = None
        observed.release()

    def _run_successor(self, actor, binding, result):
        receipts = [row for row in result["receipts"] if row["status"] != "NOT_ATTEMPTED"]
        epoch = receipts[-1]["epoch"][1] if receipts else binding.initial_epoch
        lease = actor.lease
        if actor.input_fenced or actor.closing.is_set() or actor.stopping.is_set() or actor.authority_revoked:
            return None
        try:
            status = actor._status()
        except (OSError, ValueError):
            return None
        returned = status.get("human_return") or {}
        with self.lock:
            if (self.sessions.get(binding.actor_id) is actor and binding.matches(actor) and actor.lease is lease
                    and not self.stopping.is_set() and not actor.authority_revoked and not actor.input_fenced
                    and status.get("holder") == "ai" and not status.get("input_fenced")
                    and status["control_epoch"] >= epoch >= lease.control_epoch
                    and returned.get("take_epoch", 0) <= binding.initial_epoch):
                actor._advance_control_lease(status["control_epoch"])
                actor.published_lease = actor.lease
                return actor.lease

    def _check_action(self, context, action):
        # The coordinator holds the actor table stable through fresh admission.
        if context.binding["display_endpoint"].startswith("display:serial-"):
            if not serial_action_allowed(action):
                return False
        actor = self.sessions.get(context.binding["session_id"])
        observed = actor.observation if actor is not None else None
        kind = action["kind"]
        if observed is None or observed.identity != context.binding["observation_id"]:
            if kind not in RASTER_ACTIONS and kind != "select_window" and clipboard_action(action) is None:
                return super()._check_action(context, action)
            raise self._invalid_context()
        region = action.get("region")
        if (refused := actor._observation_refusal(observed, action, region)) is not None:
            return refused
        if not actor._observation_allows(observed, action, region):
            return False
        if (kind == "click" and observed.target_pages is not None
                and any(row["id"] == action["target"] and "click" in row["actions"] for row in observed.targets)):
            return
        if kind not in RASTER_ACTIONS:
            return super()._check_action(context, action)
        if _window_shortcut(actor, observed, action):
            return
        if actor.browser is not None and OwnedBrowser.tab_command(observed, action) is not None:
            return
        if actor.browser is not None and OwnedBrowser.visual_edit(observed, action, region):
            return
        try:
            actor._raster_point(observed, action.get("x"), action.get("y"), action.get("mark_id"),
                                region, action=action)
        except InvalidRequest as error:
            if error.data["reason"] in {"unavailable", "out_of_bounds"}:
                return False
            raise

    def correct(self, tool, data, arguments, identity, *, tried=None):
        with self._contexts_lock, self.lock:
            return super().correct(tool, data, arguments, identity, tried=tried)

    def _follow_unsupported(self, tool, reply, arguments, identity):
        """Follow an unoffered action with another spelling in the reply's view, or with an observe."""
        action = self.registry.compact_action(arguments)
        if token := reply.get("context"):
            arguments = {key: arguments[key] for key in ("dry_run", "successor_include", "timeout_ms")
                         if key in arguments} | {"context": token, "action": action}
        data = {"path": "/action/kind", "reason": "unsupported", "next_action": "observe_again"}
        data = self.correct(tool, data, arguments | {"request_id": uuid4().hex}, identity, tried=action)
        return reply | {"send_instead": data["send_instead"]}

    def _view_live(self, context):
        return isinstance(self._dynamic_context_snapshot(context), tuple)

    def _corrections(self, context, data, action):
        """Name a refused ID, then spell the action in each way that this view may offer."""
        actor = self.sessions[context.binding["session_id"]]
        observed, kind = actor.observation, action.get("kind")
        identifier = action.get("target", action.get("mark_id"))
        x, y = action.get("x"), action.get("y")
        row = next((row for row in observed.targets if row["id"] == identifier), None)
        facts = {}
        if data["reason"] == "unknown_target":
            issuer, noun = self.issued.get(identifier, (None, None))
            if row is not None:
                facts["received"] = f"{_target_noun(row)} ID of this view"
            elif issuer:
                origin = "an earlier view of this session" if issuer == actor.identity else "another session"
                facts["received"] = f"{noun} ID from {origin}"
        if not isinstance(kind, str):
            return facts, ()
        frame = dict(x=0, y=0, w=observed.metadata.get("width"), h=observed.metadata.get("height"))
        # A caret elsewhere would make a whole-frame region stale.
        around = [box for target in observed.targets if type(x) is type(y) is int
                  and 0 <= x - (box := target["box"])["x"] < box["w"] and 0 <= y - box["y"] < box["h"]]
        region = row["box"] if row else min(around, key=lambda box: box["w"] * box["h"], default=frame)
        raster = {"region": region} | action | {
            "kind": {"click": "click_at", "key": "key_visible", "type": "type_visible"}.get(kind, kind)}
        if "target" in raster:
            raster["mark_id"] = raster.pop("target")
        actions = [action, raster]
        if kind == "click_at" and row:
            actions.append({"kind": "click", "target": identifier})
        actions.append({key: value for key, value in action.items() if key != "region"})
        # Only the refusal of type says which receiver a tab needs.
        actions = [each for each in actions if "\t" not in str(each.get("text"))]
        return facts, sorted(actions, key=lambda each: each["kind"] not in context.offers)

    def _renewal(self, arguments, named, identity):
        """Observe the live session that the request names, or list the sessions."""
        live = {key: actor for key, actor in self.sessions.items()
                if identity == self.identity and actor.lease is not None and not actor.closing.is_set()}
        session = named.get("session_id") or next(
            (key for key, actor in live.items() if len(live) == 1 or actor.observation is not None
             and actor.observation.identity == arguments.get("context")), None)
        actor = live.get(session) if isinstance(session, str) else None
        return (OBSERVE, _context(actor.lease)) if actor is not None else (SESSION_LIST, {})

    def _finish_context(self, request, reply, identity, *, publish):
        result = reply["result"]
        observed = result.get("observation", result)
        surface = observed.get("surface") if isinstance(observed, dict) else None
        program = result.get("kind") == "program" or isinstance(surface, dict) and surface.get("kind") == "program"
        with _dispatch_span("request_bookkeeping", enabled=program and request["op"] in {SESSION_OPEN, OBSERVE, PROPOSE}):
            expires_ns = reply.get(_OBSERVATION_EXPIRY)
            reply = self._publish_view(request, reply, identity, publish=publish)
            reply = _nested_view(self._publish_target_cursor(request, reply, expires_ns))
            view = reply["result"].get("observation", reply["result"])
            if isinstance(view, dict) and view.get("targets") and request["op"] in {SESSION_OPEN, OBSERVE, PROPOSE}:
                self._note_targets(view["targets"], view.get("session_id") or request["context"]["session_id"])
            return reply

    def _note_targets(self, targets, session_id):
        with self.lock:
            for row in targets:
                self.issued.pop(row["id"], None)
                self.issued[row["id"]] = session_id, _target_noun(row)
            while len(self.issued) > 4096:
                del self.issued[next(iter(self.issued))]

    def _publish_target_cursor(self, request, reply, expires_ns):
        if not reply["ok"]:
            return reply
        result = reply["result"]
        view = result.get("observation", result)
        cursor = request["args"].get("cursor") if request["op"] == OBSERVE else None
        if cursor is None and (not isinstance(view, dict) or view.get("schema") != OBSERVATION_SCHEMA
                               or not view.get("targets_omitted")):
            return reply
        with self.lock:
            actor = self.sessions.get(request["context"].get("session_id") if cursor else view.get("session_id"))
            observed = actor.observation if actor is not None else None
            pages = observed.target_pages if observed is not None else None
            live = (pages is not None and actor._target_pages_current(observed)
                    and observed.identity == view.get("observation_id") and observed.expires_ns == expires_ns)
            if cursor is None:
                if live and self._view_matches(actor, request, view, expires_ns):
                    return reply | {"next_cursor": pages.cursors[0]}
                return reply
            index = pages.index(cursor) if live else None
            page = pages.rendered.get(index) if index is not None else None
            if (page is None or view.get("frame_id") != observed.metadata["frame_id"]
                    or not actor.admits(request)):
                return _reply(request, reply["effective_request_sha256"], Outcome(False, "STALE_FRAME"))
            rows, _ = page
            known = {row["id"] for row in observed.targets}
            observed.targets += tuple(row for row in rows if row["id"] not in known)
            if index + 1 < len(pages.cursors):
                return reply | {"next_cursor": pages.cursors[index + 1]}
            return reply

    def _publish_view(self, request, reply, identity, *, publish):
        if not (reply["ok"] or reply["code"] == "UNPROVED" or "observation" in reply["result"]):
            return super()._finish_context(request, reply, identity, publish=publish)
        result = reply["result"]
        nested = result.get("observation")
        observed = nested if nested is not None else result
        if (not publish and nested is None) or observed.get("schema") not in OBSERVATION_SCHEMAS:
            return super()._finish_context(request, reply, identity, publish=publish)
        if nested is None and not isinstance(request, _FacadeRequest):
            with self.lock:
                actor = self.sessions.get(observed["session_id"])
                compact = actor is not None and actor.ready_views
            # A full-form view with raster offers keeps the image revocation below.
            # The effect survives in the journaled reply after the live grant is revoked.
            raster = "program-region-change" in observed["capabilities"]["effects"]
            if not compact and not raster:
                return super()._finish_context(request, reply, identity, publish=publish)
        image = None
        if publish and observed.get("image", {}).get("evidence") is not None:
            from standpoint.mcp import _observation_content

            projected, image = _observation_content({"result": observed}, self, identity)
            observed = projected["result"]
        with self._contexts_lock:
            if nested is not None:
                # The frame or its one-shot token can be spent during image projection.
                # A cancelled RPC may also have left a live frame with no token issued yet.
                expires_ns = reply.get(_OBSERVATION_EXPIRY)
                reply = super()._finish_context(request, reply, identity, publish=publish)
                with self.lock:
                    actor = self.sessions.get(observed["session_id"])
                    if actor is None or actor.busy or not self._view_matches(actor, request, observed, expires_ns):
                        return _without_view(reply)
                    retained = actor.observation
                grant = retained.view_grant
                if grant is not None and (
                        self._session_tokens.get(actor.identity) != grant.token or self._contexts.get(grant.token) is not grant
                        or grant.spent or grant.identity != identity or grant.expires_ns != expires_ns
                        or grant.binding != dict(observed["context"], observation_id=retained.identity)):
                    return _without_view(reply)
                if not publish:
                    return reply
            if any(action in RASTER_ACTIONS for action in observed["capabilities"]["actions"]):
                with self.lock:
                    actor = self.sessions.get(observed["session_id"])
                    current = actor.observation if actor is not None else None
                    revoked = (current is not None and current.identity == observed["observation_id"]
                               and not current.raster)
                if revoked or (image is None and observed.get("image", {}).get("status") == "failed"):
                    observed = self._revoke_raster_view(observed)
                    if nested is None and not observed["capabilities"]["input"]:
                        reply = super()._finish_context(request, reply | {"result": observed}, identity, publish=False)
                        return reply | {"_endpoint_image": image}
            if nested is not None:
                delivery = super()._finish_context(
                    {"op": OBSERVE, "context": observed["context"], "args": {}, "request_id": request["request_id"]},
                    {"ok": True, "result": observed, _OBSERVATION_EXPIRY: expires_ns}, identity, publish=True)
                if "context" in delivery:
                    if reply["code"] == "UNPROVED" and getattr(request, "owns_claim", False):
                        # Replays and joined duplicates keep the journaled observe.
                        reply = _original_next_action(reply, "read_result_observation", {"observe"})
                        result = reply["result"]
                    retained.view_grant = self._contexts[delivery["context"]]
                elif observed["capabilities"]["input"]:
                    return _without_view(reply)
                reply |= {key: delivery[key] for key in ("context", "context_ttl_ms") if key in delivery}
                result = result | {"observation": observed}
            else:
                reply = super()._finish_context(request, reply | {"result": observed}, identity, publish=True)
                result = reply["result"]
        # MCP already accepts an out-of-band image block from its dispatcher.
        return reply | {"result": result, "_endpoint_image": image}

    def _revoke_raster_view(self, observed):
        session_id, observation_id = observed["session_id"], observed["observation_id"]
        with self.lock:
            actor = self.sessions.get(session_id)
            current = actor.observation if actor is not None else None
            matches = current is not None and current.identity == observation_id
            if matches:
                current.raster = False
                current.target_pages = None
                current.text_receiver = None
                if actor.kind == "program":
                    current.program_raster_actions = frozenset()
                    current.targets = tuple(row for row in current.targets if row["source"] != "visual")
        caps = observed["capabilities"].copy()
        independent_actions = ({"key_visible"} if caps.get("tab_shortcuts") or "select_window" in caps["actions"] else set()) | (
            {"type_visible"} if caps.get("tab_url") else set())
        caps["actions"] = [
            action for action in caps["actions"] if action not in RASTER_ACTIONS or action in independent_actions
        ]
        caps["effects"] = [effect for effect in caps["effects"]
                           if effect not in {"program-region-change", "program-startup-dialog-closed",
                                             *TEXT_RECEIVER_EFFECTS.values()}]
        caps["input"] = bool(caps["actions"])
        if not caps["input"]:
            prior = self._contexts.get(self._session_tokens.get(session_id))
            if prior is not None and (matches or prior.binding["observation_id"] == observation_id):
                self._forget_context(session_id)
        targets = [row for row in observed["targets"] if row["source"] != "visual"]
        inventory_sha = digest(json_bytes(targets))
        observed = observed | {"capabilities": caps, "targets": targets, "inventory_sha256": inventory_sha}
        observed["limitations"] = [reason for reason in observed["limitations"]
                                   if reason not in TEXT_RECEIVER_LIMITS and not reason.startswith(CLICK_AT_FALLBACK)]
        if (observed.pop("visual_marks", None) or {}).get("labels") == "on_request":
            observed["limitations"] = [reason for reason in observed["limitations"] if reason != "mark_labels_on_request"]
        if "inventory_sha256" in observed.get("structure", {}):
            observed["structure"] = observed["structure"] | {"inventory_sha256": inventory_sha}
        return observed

    def _serial_route(self, actor):
        if not isinstance(actor, SerialVmActor) or actor.kind != "vm" or actor.state != "AGENT":
            return False
        serial, allocation = actor.session, actor.allocation
        if (not isinstance(serial, _NativeSerial) or type(serial.native) is not self.serial_factory
                or actor._serial() is not serial or actor.closing.is_set()
                or actor.authority_revoked or actor.input_fenced):
            return False
        handle, binding, lease = serial.handle, allocation.vm_binding, actor.lease
        return (handle is not None and handle.serial is serial and allocation.handle is handle
                and actor.principal == self.identity and lease is not None and lease.session_id == actor.identity
                and (lease.holder_kind, lease.holder) == (self.identity.caller, self.identity.agent_instance)
                and lease.incarnation == allocation.incarnation == serial.generation == serial.id
                and isinstance(binding, dict) and binding.get("session") == serial.id
                and binding.get("preparation_id") == handle.preparation_id
                and binding.get("preparation_revision") == handle.revision
                and binding.get("registration_digest") == handle.record_digest
                and binding.get("guest") == {"pid": handle.launcher.pid, "birth": handle.launcher.birth}
                and binding.get("console") == {"kind": "serial", "generation": serial.generation})

    def _project_run_routes(self, result):
        # Refresh even on request-id replay. Never hold the actor table lock
        # during the native checks or replace an outstanding observation.
        with self.lock:
            candidates = [(a, a.session, a.lease) for a in self.sessions.values()
                          if self._serial_route(a) and not a.busy]
        verified = []
        for actor, serial, lease in candidates:
            try:
                if serial.native.status(serial.generation) == lease.control_epoch:
                    verified.append((actor, serial, lease))
            except (OSError, ValueError):
                continue
        with self.lock:
            result = dict(result)
            result.pop("run", None)
            if self.registry.run_capabilities is not None and self.registry.run_capabilities.get("available") is False:
                result["run"] = deepcopy(self.registry.run_capabilities)
            elif self.registry.run_capabilities is not None:
                run = result["run"] = deepcopy(self.registry.run_capabilities)
                run.pop("serial_sessions", None)
                sessions = {a.identity: serial.room for a, serial, lease in verified
                            if self.sessions.get(a.identity) is a and not a.busy and a.session is serial
                            and a.lease is lease and self._serial_route(a)}
                if sessions and not self.stopping.is_set():
                    run["min_room_ms"]["serial"] = max(sessions.values())
                    run["serial_sessions"] = sorted(sessions)
                    return result
            result["blockers"] = [*result["blockers"], "serial_run_unavailable"]
            return result

    def _capabilities(self, request):
        from standpoint.control import _host_calibration
        from standpoint.mcp import build_identity

        tool_map = _CONTRACTS.tool_map
        prepared_vm = self.vm_actor is not None and self.vm_registry is not None
        lanes = {}
        for op in self.registry._operations:
            for action in tool_map["operations"][op].get("actions", ()):
                if action["status"] != "active" or "D" not in action["profiles"]:
                    continue
                for surface in action["surfaces"]:
                    if surface != "VM" or prepared_vm:
                        lanes.setdefault(surface, set()).add(action["lane"])
        blockers = ["adapter_unsupported"]
        if not prepared_vm:
            blockers.append("prepared_vm_unavailable")
        result = build_identity() | {
            "active_lanes": {surface: sorted(names) for surface, names in lanes.items()},
            "blockers": blockers,
            "limitations": ["native_input_executor_required", "browser_semantic_input_requires_owned_chrome",
                            "prepared_vm_requires_verified_assets"],
            "async_sessions": True,
            "host_calibration": _host_calibration(),
            "tool_map_version": tool_map["version"],
            "tool_map_sha256": _CONTRACTS.tool_map_sha256,
        }
        if request["args"].get("detail", False):
            result["tool_map"] = tool_map
        return Outcome(True, "OK", result)

    def _launch_list(self, request):
        args = request["args"]
        if args["kind"] == "vm" and self.vm_registry is not None:
            return self._list_prepared_vms(args)
        if args["kind"] == "browser":
            inventory = self.browsers
        elif args["kind"] == "program":
            inventory = self.programs
        else:
            return Outcome(False, "UNSUPPORTED_CAPABILITY")
        try:
            from standpoint._native import HostError
        except ImportError:
            return Outcome(False, "LAUNCH_INVENTORY_UNAVAILABLE")
        try:
            result = inventory.list(**{key: value for key, value in args.items() if key != "kind"})
            if args.get("include_profiles") is True:
                result["persistent"] = persistent_inventory()
        except InvalidCursor:
            return Outcome(False, "INVALID_CURSOR")
        except LaunchUnavailable as error:
            return Outcome(False, error.code)
        except (HostError, ImportError, OSError, ValueError, TypeError, KeyError):
            return Outcome(False, "LAUNCH_INVENTORY_UNAVAILABLE")
        return Outcome(True, "OK", result)

    def _list_prepared_vms(self, args):
        query = args.get("query", "").casefold()
        try:
            registry = self.vm_registry()
        except PreparedVmError as error:
            return Outcome(True, "OK", {"candidates": [], "next_cursor": None,
                                       "invalid": [{"preparation_id": None, "code": error.code}]})
        result = PreparedVmInventory(registry).list(query=query)
        candidates = []
        if result["candidates"]:
            try:
                with registry._registry() as directory:
                    for listed in result["candidates"]:
                        preparation = listed["preparation_id"]
                        try:
                            row, _ = _registration(directory, preparation)
                            if row["digest"] != listed["digest"]:
                                raise PreparedVmError("VM_RECORD_DIGEST_MISMATCH")
                        except PreparedVmError as error:
                            result["invalid"].append({"preparation_id": preparation, "code": error.code})
                            continue
                        candidate = dict(listed, console_kind=row["console"]["kind"])
                        if candidate["console_kind"] == "serial":
                            candidate["protocol"] = row["console"]["protocol"]
                        else:
                            candidate["viewer"] = {name: row["viewer"][name]
                                                   for name in ("kind", "path", "sha256", "origin_sha256")}
                        candidates.append(candidate)
            except PreparedVmError as error:
                result["invalid"].append({"preparation_id": None, "code": error.code})
        inventory = digest(json_bytes(candidates))

        def cursor(row):
            return digest(json_bytes([self.vm_cursor, query, inventory, row["preparation_id"]]))

        if "cursor" in args:
            for index, row in enumerate(candidates):
                if cursor(row) == args["cursor"]:
                    candidates = candidates[index + 1:]
                    break
            else:
                return Outcome(False, "INVALID_CURSOR")
        limit = args.get("limit", 25)
        return Outcome(True, "OK", dict(result, candidates=candidates[:limit],
                                       next_cursor=cursor(candidates[limit - 1]) if len(candidates) > limit else None))

    def _list(self, request):
        with self.lock:
            checks = []
            if not self.stopping.is_set():
                for actor in self.sessions.values():
                    if actor.lease is None or actor.busy or actor.closing.is_set():
                        continue
                    if actor.replay_check is None or actor.replay_check.done():
                        actor.replay_check = actor.pool.submit(actor._live, read_only=True)
                    checks.append(actor.replay_check)
        if checks:
            done, pending = wait(checks, timeout=max(0, request.deadline - time.monotonic()))
            if any(check.exception() is not None for check in done):
                return _hold("session_list", "session_status_unavailable", "retry_session_list", retry_after_ms=50)
            if pending:
                return _hold("session_list", "session_status_pending", "retry_session_list", retry_after_ms=50)
        with self.lock:
            return Outcome(True, "OK", {"sessions": [actor.snapshot() for actor in self.sessions.values()
                                                      if actor.state != "CLOSED"]})

    def _trim_journal(self):
        pinned = set(self.active_requests) | self.flights.keys()
        for actor in self.sessions.values():
            pinned.add(actor.open_request_id)
            if (proposal := actor.proposal) is not None:
                pinned.add(proposal.request_id)
            observed = actor.observation
            if (getattr(observed, "request_id", None) is not None and observed.frame is not None
                    and observation_remaining_ns(observed.expires_ns) > 0):
                pinned.add(observed.request_id)
        _, replies = self.requests.trim(pinned)
        # A claim can still be replayable after a failed terminal write.
        with self.requests._transaction() as db:
            incomplete = {key for (key,) in db.execute(
                "SELECT id FROM requests WHERE namespace=? AND reply IS NULL", (self.requests.namespace,))}
        retained_requests = pinned | incomplete | {reply["request_id"] for reply in replies}
        retained_proposals = {reply["result"].get("proposal_id") for reply in replies
                              if reply["op"] in {PROPOSE, WAIT_VERIFY}}
        retained_closes = {reply["result"].get("session_id") for reply in replies if reply["op"] == SESSION_CLOSE}

        def replayable(proposal):
            return proposal.request_id in retained_requests or proposal.identity in retained_proposals

        for key, closed in tuple(self.closed_sessions.items()):
            closed.proposals = {key: proposal for key, proposal in closed.proposals.items() if replayable(proposal)}
            if closed.close_request_id not in retained_requests and key not in retained_closes and not closed.proposals:
                del self.closed_sessions[key]
        retained = {name for reply in replies for name in _evidence_names(reply["result"], reply["evidence"])}
        for actor in self.sessions.values():
            proposals = actor.proposals.copy()
            actor.expired_proposals = {key for key, proposal in proposals.items() if not replayable(proposal)}
            self._prune_proposals(actor)
        for actor in (*self.sessions.values(), *self.closed_sessions.values()):
            for proposal in actor.proposals.copy().values():
                outcome = proposal.outcome
                if outcome is not None:
                    retained.update(_evidence_names(outcome.result, outcome.evidence))
        if not incomplete and not any(self.requests._uncertain(reply) for reply in replies):
            self.images.sweep(retained)

    @staticmethod
    def _prune_proposals(actor):
        # A queued verifier may still hold a proposal from before the trim.
        if not actor.busy and (expired := getattr(actor, "expired_proposals", None)):
            for key in expired:
                actor.proposals.pop(key, None)
            expired.clear()

    def _record(self, request, sha, outcome):
        reply = _reply(request, sha, outcome)
        proposal_id = request["args"].get("proposal_id") if request["op"] == WAIT_VERIFY else None
        if proposal_id is not None:
            reply["result"].setdefault("proposal_id", proposal_id)
        self.requests.complete(request["request_id"], sha, reply)
        if proposal_id is not None and (actor := self.sessions.get(request["context"]["session_id"])) is not None:
            # A busy actor may already have deferred reclamation for this proposal.
            actor.expired_proposals.discard(proposal_id)
        return reply

    def _recorded_reply(self, request, sha):
        # A timeout can publish before the owner finishes retiring a provisional view.
        # Use the same binding check on every read of that terminal.
        saved = self.requests.lookup(request["request_id"], sha, opaque=getattr(request, "opaque_claim", None))
        if isinstance(saved, dict):
            return saved
        return _reply(request, sha, Outcome(False, "UNCERTAIN_OUTCOME"))

    def _publish_context(self, actor, request, sha, reply):
        op, result = request["op"], reply["result"]
        context = result.get("context" if op in {SESSION_OPEN, SESSION_RESUME} else "next_context")
        if context is None:
            return reply
        lease = actor.lease
        if (actor.closing.is_set() or self.stopping.is_set() or actor.authority_revoked or actor.input_fenced
                or actor.state != "AGENT" or lease is None or context != _context(lease)):
            if op in {PROPOSE, WAIT_VERIFY}:
                return dict(reply, result=_past_result(result))
            refusal = _no_lease("connection_closing") if self.stopping.is_set() else actor.lease_refusal(request)
            return _reply(request, sha, refusal)
        actor.published_lease = lease
        view = result.get("observation")
        if view is not None and not self._view_matches(actor, request, view, reply.get(_OBSERVATION_EXPIRY)):
            return _without_view(reply)
        return reply

    @staticmethod
    def _view_matches(actor, request, view, expires_ns):
        observed, lease = actor.observation, actor.lease
        if (actor.state != "AGENT" or actor.input_fenced or actor.authority_revoked
                or actor.closing.is_set() or actor.stopping.is_set()
                or observed is None or lease is None or observed.frame is None or observed.timer is None
                or observed.session is not actor.session or observed.request_id != request["request_id"]
                or view.get("session_id") != actor.identity or view.get("observation_id") != observed.identity
                or view.get("context") != _context(lease) or not lease.admits(view, actor.principal)
                or observed.metadata["control_epoch"] != lease.control_epoch
                or observed.expires_ns != expires_ns or observation_remaining_ns(expires_ns) <= 0):
            return False
        meta, frame = observed.metadata, view.get("frame")
        if frame is None:
            return observed.identity == meta["frame_id"]
        return (meta.get("host") == lease.incarnation and meta.get("session") == actor.session.id
                and frame.get("id") == meta["frame_id"] and frame.get("generation") == meta["sequence"]
                and all(frame.get(key) == meta[key] for key in ("sequence", "geometry_epoch", "width", "height", "sha256")))

    def _run(self, actor, request, sha, *, pending=None):
        with self.images.track():
            return self._run_tracked(actor, request, sha, pending=pending)

    def _close_actor(self, actor, request):
        with self.lock:
            if not actor.admits(request):
                return actor.lease_refusal(request)
            lease = actor.lease
            current = (actor.state in {"CLOSED", "CLEANUP_UNPROVED"} or lease.admits(request, actor.principal)
                       or actor._published_admits(request, lease))
            if not current:
                if self.stopping.is_set() or (actor.closing.is_set() and actor.close_context is None):
                    return actor.lease_refusal(request)
                if actor.closing.is_set():
                    actor.close_context = None
                    actor.cleanup_grant = None
                    actor.closing.clear()
                if not actor._prior_close_admits(request, lease):
                    return actor.lease_refusal(request)
            if current and actor.close_context is None and not self.stopping.is_set():
                actor.request_close(request)
        if current:
            return actor.close()

        try:
            status = actor._status()
        except (OSError, ValueError):
            status = {}
        holder = status.get("holder")
        returned = status.get("human_return")
        take_epoch = returned.get("take_epoch") if isinstance(returned, dict) else None
        retired = None
        with self.lock:
            if actor.closing.is_set() or self.stopping.is_set():
                return actor.lease_refusal(request)
            live_lease = actor.lease
            if (holder in {"human", "fenced"} and not actor._native_input_fence(status)
                    or wire.positive(take_epoch) and take_epoch > live_lease.control_epoch):
                actor.authority_revoked = True
                actor.state = "HUMAN" if holder == "human" else "HOLD"
                actor.human_returned = holder == "ai"
                retired, actor.observation = actor.observation, None
                refusal = actor.lease_refusal(request)
            elif holder != "ai" or status.get("control_epoch") != live_lease.control_epoch:
                return _no_lease("lease_unavailable")
            elif (live_lease is not lease or not actor._prior_close_admits(request, lease)
                  or wire.positive(take_epoch) and take_epoch > lease.control_epoch - 1):
                return actor.lease_refusal(request)
            else:
                actor.request_close(request)
                refusal = None
        if retired is not None:
            retired.release()
        if refusal is not None:
            return refusal
        return actor.close()

    def _run_tracked(self, actor, request, sha, *, pending):
        op = request["op"]
        kind = request["args"]["launch"]["kind"] if op == SESSION_OPEN else getattr(actor, "kind", None)
        program = op in {SESSION_OPEN, OBSERVE, PROPOSE} and kind == "program"
        try:
            if op in {SESSION_OPEN, OBSERVE, PROPOSE} and getattr(request, "scale", None) is None:
                with _dispatch_span("request_bookkeeping", enabled=program):
                    request.scale = _request_scale()
            if op == SESSION_OPEN:
                with _dispatch_span("program_open", enabled=program):
                    outcome = actor.open(request)
            elif op == SESSION_CLOSE:
                outcome = self._close_actor(actor, request)
            else:
                with _dispatch_span("program_observe", enabled=program and op == OBSERVE):
                    outcome = actor.dispatch(request)
        except Exception as error:
            if op == OBSERVE and actor.browser is not None:
                outcome = _observe_failure(error)
            elif op == OBSERVE and kind == "program":
                outcome = _program_observe_failure(error)
            else:
                outcome = Outcome(False, "UNCERTAIN_OUTCOME")
        retired = None
        closed = False
        try:
            with self.lock, actor.view_lock:
                view = actor.successor_view
                owns_view = view is not None and view.request_id == request["request_id"]
                try:
                    proposal_published = op == PROPOSE and self.proposal_ready[request["request_id"]].is_set()
                    if owns_view:
                        observation = outcome.result.get("observation")
                        lease = actor.lease
                        context = outcome.result.get("context" if op == SESSION_OPEN else "next_context")
                        # Commit the reply under the same lock as the timeout/duplicate decision.
                        # A frame adopted inside the actor is still provisional here.
                        if (proposal_published or view.abandoned or time.monotonic() >= view.deadline
                                or observation is None or lease is None or context != _context(lease)
                                or not self._view_matches(actor, request, observation, outcome.expires_ns)):
                            current = actor.observation
                            if current is not None and current.request_id == view.request_id:
                                retired, actor.observation = current, None
                            outcome = view.fallback
                            proposal = actor.proposal
                            if proposal is not None and proposal.request_id == view.request_id:
                                proposal.outcome = outcome
                    if actor.closing.is_set() or self.stopping.is_set():
                        if op == OBSERVE:
                            retired, actor.observation = actor.observation, None
                        if op in {OBSERVE, SESSION_RESUME}:
                            outcome = (_no_lease("connection_closing") if self.stopping.is_set()
                                       else actor.lease_refusal(request))
                        elif "next_context" in outcome.result:
                            outcome = replace(outcome, result=_past_result(outcome.result))
                    if op == SESSION_OPEN and actor.state != "CLOSED":
                        self.sessions[actor.identity] = actor
                        if outcome.ok and actor.program_image is not None:
                            self.programs.witness(actor.program_image)
                    if pending is not None:
                        reply = _reply(request, sha, outcome)
                        proposal_id = request["args"]["proposal_id"]
                        reply["result"].setdefault("proposal_id", proposal_id)
                        self.requests.finish_wait(request["request_id"], sha, pending, reply)
                        actor.expired_proposals.discard(proposal_id)
                        return reply
                    if proposal_published:
                        # The timeout won publication. Only the actor retires the late frame.
                        return self._recorded_reply(request, sha)
                    with _dispatch_span("request_bookkeeping", enabled=program):
                        return self._record(request, sha, outcome)
                except Exception:
                    current = actor.observation
                    if retired is None and (op == OBSERVE or (owns_view and current is not None
                                                             and current.request_id == view.request_id)):
                        retired, actor.observation = current, None
                    if op == SESSION_CLOSE:
                        return _reply(request, sha, Outcome(False, "UNCERTAIN_OUTCOME"))
                    raise
                finally:
                    if owns_view:
                        actor.successor_view = None
                    self.flights.pop(request["request_id"], None)
                    self.responses.pop(request["request_id"], None)
                    if op == PROPOSE:
                        self.proposal_ready.pop(request["request_id"]).set()
                    actor.pending_jobs -= 1
                    self._prune_proposals(actor)
                    if actor.state == "CLOSED":
                        closed = True
                        self.sessions.pop(actor.identity, None)
                        self.run_bindings = {key: route for key, route in self.run_bindings.items()
                                             if route.actor_id != actor.identity}
                        if op == SESSION_CLOSE and actor.close_context is not None:
                            self.closed_sessions[actor.identity] = _ClosedSession(
                                actor.identity, actor.close_context, request["request_id"], actor.proposals)
                        if not actor.busy:
                            actor.pool.shutdown(wait=False)
        finally:
            if closed:
                with self._contexts_lock:
                    self._forget_context(actor.identity)
            if retired is not None:
                retired.release()

    def _draining_outcome(self, proposal):
        # A bound wait already passed the proposal-context check. It can read
        # proof while the actor drains, but cannot revalidate a lease there.
        ready = self.proposal_ready.get(proposal.request_id)
        if ready is None or not ready.is_set():
            return None
        saved = self.requests.lookup(proposal.request_id, proposal.supplied.request_sha256)
        if not isinstance(saved, dict) or saved["result"].get("proposal_id") != proposal.identity:
            return None
        historical = _original_next_action(saved, "inspect_session", {"observe"})
        return Outcome(saved["ok"], saved["code"], _past_result(historical["result"]),
                       saved["evidence"], historical.get("error_detail"))

    def _accepted(self, request, sha, actor):
        if request["op"] == WAIT_VERIFY:
            proposal = actor.proposals[request["args"]["proposal_id"]]
            if proposal.outcome is None:
                return _reply(request, sha, actor.pending_verification(proposal))
            return _reply(request, sha, _hold("verification", "verification_pending", "wait_verify",
                                              retry_after_ms=50, result={"status": "pending"}))
        if request["op"] == SESSION_OPEN:
            self.sessions[actor.identity] = actor
        with actor.view_lock:
            view = actor.successor_view
            owns_view = view is not None and view.request_id == request["request_id"]
            proposal = actor.proposal
            owns_proposal = proposal is not None and proposal.request_id == request["request_id"]
            if request["op"] == PROPOSE and (owns_view or owns_proposal):
                ready = self.proposal_ready[request["request_id"]]
                if ready.is_set():
                    return self._publish_context(actor, request, sha, self._recorded_reply(request, sha))
                # Settlement precedes optional view registration. Never turn its known
                # delivery back into a pending proposal when the response expires.
                # An unsent refusal can own a view without ever owning a proposal.
                outcome = proposal.outcome if owns_proposal else view.fallback
                if (outcome is not None and (
                        outcome.code in {"SETTLED", "UNPROVED"}
                        and outcome.result.get("delivery", {}).get("status") == "delivered"
                        or owns_view and _unsent_refusal(outcome.code, outcome.result))
                        and time.monotonic() >= (view.deadline if owns_view else ready.deadline)):
                    if owns_view:
                        view.abandoned = True
                        outcome = view.fallback
                    elif "next_context" in outcome.result:
                        outcome = replace(outcome, result=outcome.result | {"next_action": "observe"})
                    if (actor.closing.is_set() or self.stopping.is_set()) and "next_context" in outcome.result:
                        outcome = replace(outcome, result=_past_result(outcome.result))
                    reply = self._record(request, sha, outcome)
                    ready.set()
                    return self._publish_context(actor, request, sha, reply)
            if owns_view and request["op"] == SESSION_OPEN and time.monotonic() >= view.deadline:
                view.abandoned = True
                return self._publish_context(actor, request, sha, _reply(request, sha, view.fallback))
        result = actor.snapshot()
        result.update(status="pending", retry_after_ms=50, original_request_id=request["request_id"])
        proposal = actor.proposal
        if proposal is not None and request["request_id"] == proposal.request_id:
            result.update(actor.pending_verification(proposal).result)
        return _reply(request, sha, Outcome(True, "ACCEPTED", result))

    @staticmethod
    def _response_deadline(request):
        started = getattr(request, "started", time.monotonic())
        budget = request["args"].get("timeout_ms")
        scale = getattr(request, "scale", None)
        return started + (FACADE_SECONDS * (scale or _request_scale()) if budget is None else budget / 1000)

    def _recover_proposal(self, actor, proposal):
        try:
            with self.images.track() if hasattr(self, "images") else nullcontext():
                actor._rejoin(proposal)
        finally:
            with self.lock:
                actor.pending_jobs -= 1
                self._prune_proposals(actor)

    def _wait_original(self, request, identity, sha, deadline):
        key, original = request["request_id"], request["args"]["original_request_id"]
        pending = _reply(request, sha, _hold("verification", "original_request_pending", "wait_original",
                                            retry_after_ms=50, result={
                                                "status": "pending", "original_request_id": original,
                                                "retry_after_ms": 50}))
        with self.lock:
            if identity != self.identity:
                return _reply(request, sha, _no_lease("session_not_on_connection"))
            if self.stopping.is_set():
                return _reply(request, sha, _no_lease("connection_closing"))
            if key == original:
                return _reply(request, sha, Outcome(False, "REQUEST_ID_CONFLICT"))
            saved = self.requests.claim(key, sha)
            if saved is None:
                self.requests.complete(key, sha, pending)
            elif isinstance(saved, str):
                return _reply(request, sha, Outcome(False, saved))
            response = self.responses.get(original)
            proposal_ready = self.proposal_ready.get(original)
        if isinstance(saved, dict):
            if saved["result"].get("status") != "pending":
                return self._revalidate_original(saved, original, deadline)
            # Replace the actual stored pending reply, including replies recorded before HOLD details.
            pending = saved
        if request["dry_run"]:
            reply = _reply(request, sha, _hold("verification", "dry_run", "submit_new_request"))
        else:
            # Leave room to recheck a returned lease within the original response budget.
            rejoin_deadline = deadline
            if deadline - time.monotonic() > 2 * _REVALIDATION_RESERVE:
                rejoin_deadline -= _REVALIDATION_RESERVE
            if proposal_ready is not None:
                if not proposal_ready.wait(timeout=max(0, rejoin_deadline - time.monotonic())):
                    return pending
            elif response is not None and response[0] in _ORIGINAL_OPERATIONS:
                wait_until = rejoin_deadline if response[0] in {SESSION_OPEN, SESSION_RESUME, PROPOSE} else deadline
                try:
                    response[1].result(timeout=max(0, wait_until - time.monotonic()))
                except TimeoutError:
                    return pending
            with self.requests._transaction() as db:
                row = self.requests._find(db, original)
            terminal = json.loads(row[1]) if row is not None and row[1] is not None else None
            if (terminal is not None and terminal["op"] in _ORIGINAL_OPERATIONS
                    and terminal["request_id"] == original and terminal["effective_request_sha256"] == row[0]):
                reply = self._original_result(request, sha, terminal, rejoin_deadline, pending)
            else:
                reply = _reply(request, sha, Outcome(False, "UNCERTAIN_OUTCOME",
                                                     {"original_request_id": original}))
        self.requests.finish_wait(key, sha, pending, reply)
        return self._revalidate_original(reply, original, deadline)

    def _revalidate_original(self, reply, original, deadline):
        if reply["code"] not in {"OK", "SETTLED", "UNPROVED"}:
            return reply
        with self.requests._transaction() as db:
            row = self.requests._find(db, original)
        if row is None or row[1] is None:
            return reply
        original_reply = json.loads(row[1])
        op = original_reply["op"]
        if op not in {SESSION_OPEN, SESSION_RESUME, PROPOSE}:
            return reply
        # A saved original lookup can predate the contextual remedy check.
        reply = _original_next_action(reply, "inspect_session", {"observe"})
        key = "next_context" if op == PROPOSE else "context"
        binding = original_reply["result"].get(key)
        with self.lock:
            if binding is None and op == PROPOSE:
                # A rejoin may have proved delivery after the original reply was recorded.
                for actor in self.sessions.values():
                    proposal = actor.proposals.get(reply["result"].get("proposal_id"))
                    if proposal is not None and proposal.request_id == original and proposal.outcome is not None:
                        binding = proposal.outcome.result.get(key)
                        break
            if binding is None:
                return reply
            actor = self.sessions.get(binding["session_id"])
            if (actor is None or actor.lease is None or actor.closing.is_set()
                    or actor.authority_revoked or self.stopping.is_set() or binding != _context(actor.lease)):
                return reply
            if (op == PROPOSE and getattr(actor, "kind", None) == "browser"
                    and original_reply["result"].get("next_action") == "inspect_session"):
                return reply
            fallback = reply
            if op == PROPOSE:
                proposal = actor.proposal
                if (proposal is None or proposal.request_id != original
                        or proposal.identity != reply["result"].get("proposal_id")):
                    return reply
                # With no time to prove a fresh lease, the caller can still try
                # closing with its preceding lease. _close_actor checks native custody.
                if (not actor.input_fenced and actor.state == "AGENT"
                        and actor._prior_close_admits({"context": proposal.context}, actor.lease)):
                    fallback = _original_next_action(reply, "session_close", {"inspect_session"})
            if (actor.busy or (actor.replay_check is not None and not actor.replay_check.done())
                    or time.monotonic() >= deadline):
                return fallback
            lease = actor.lease
            check = actor.replay_check = actor.pool.submit(actor.replay_status, "AGENT")
        try:
            checked = check.result(timeout=max(0, deadline - time.monotonic()))
        except TimeoutError:
            return fallback
        except (OSError, ValueError):
            return reply
        with self.lock:
            if (checked and actor.replay_check is check and not actor.busy and actor.lease is lease
                    and (op != PROPOSE or actor.proposal is proposal)
                    and actor.state == "AGENT" and not actor.input_fenced and not actor.closing.is_set()
                    and not actor.authority_revoked and not self.stopping.is_set()):
                if op == PROPOSE and time.monotonic() >= deadline:
                    return fallback
                actor.published_lease = lease
                current = dict(reply, result=reply["result"] | {key: binding})
                return _original_next_action(current, "observe", {None, "inspect_session"})
        return reply

    def _original_result(self, request, sha, terminal, deadline, pending):
        result = _past_result(terminal["result"])
        evidence = terminal["evidence"]
        code, ok = terminal["code"], terminal["ok"]
        detail = terminal.get("error_detail")
        if code == "REFUSED" and not result and (detail or {}).get("reason") == "deadline":
            result.update(status="REFUSED", dispatch_count=0, reason="deadline")
        if terminal["op"] == PROPOSE and result.get("delivery", {}).get("status") == "unknown":
            proposal_id = result.get("proposal_id")
            with self.lock:
                pair = next(((actor, actor.proposals[proposal_id])
                             for actor in (*self.sessions.values(), *getattr(self, "closed_sessions", {}).values())
                             if proposal_id in actor.proposals), None)
                if pair is not None:
                    actor, proposal = pair
                    if proposal.request_id != terminal["request_id"]:
                        return _reply(request, sha, Outcome(False, "UNCERTAIN_OUTCOME"))
                    future = None
                    recovery = proposal.recovery
                    if recovery is not None and (request["request_id"] == recovery[0] or not recovery[1].done()):
                        future = recovery[1]
                    elif (actor.session is not None and actor.state != "CLOSED" and not self.stopping.is_set()
                          and proposal.outcome is not None
                          and proposal.outcome.result.get("delivery", {}).get("status") == "unknown"):
                        if actor.busy:
                            return pending
                        actor.pending_jobs += 1
                        future = actor.pool.submit(copy_context().run, self._recover_proposal, actor, proposal)
                        proposal.recovery = (request["request_id"], future)
            if pair is not None:
                if future is not None:
                    try:
                        future.result(timeout=max(0, deadline - time.monotonic()))
                    except TimeoutError:
                        return pending
                recovered = proposal.outcome
                if recovered is not None:
                    result, evidence = _past_result(recovered.result), recovered.evidence
                    code, ok, detail = recovered.code, recovered.ok, recovered.error_detail
        if terminal["op"] in {SESSION_OPEN, SESSION_RESUME}:
            result = {key: value for key, value in result.items() if key != "context" and key not in BOUND}
        elif terminal["op"] == OBSERVE:
            result = {key: result[key] for key in ("session_id", "observation_id") if key in result}
            evidence = ()
        result.update(original_request_id=terminal["request_id"])
        action = "observe" if code == "OK" and terminal["op"] == OBSERVE else _NEXT_ACTION.get(code, "inspect_session")
        contextual = terminal["op"] in {SESSION_OPEN, SESSION_RESUME, PROPOSE} and code in {"OK", "SETTLED", "UNPROVED"}
        if (contextual or code == "HOLD") and detail:
            action = detail.get("next_action", action)
        result.setdefault("next_action", action)
        reply = _reply(request, sha, Outcome(ok, code, result, evidence, detail))
        return _original_next_action(reply, "inspect_session", {"observe"}) if contextual else reply

    def _replay_targets(self, request, saved, actor):
        op = request["op"]
        if op in {CAPABILITIES, LAUNCH_LIST}:
            return {}
        if op == SESSION_LIST:
            targets = {}
            for entry in saved["result"]["sessions"]:
                listed = self.sessions.get(entry["session_id"])
                state = entry["state"]
                if listed is None or state not in {"AGENT", "BUSY", "HUMAN", "HOLD", "CLOSED", "INPUT_UNCERTAIN"}:
                    return None
                current = listed.snapshot()["state"]
                if current != state and (state, current) != ("AGENT", "BUSY"):
                    return None
                if state in {"AGENT", "BUSY"} and listed.input_fenced:
                    return None
                if state != "CLOSED":
                    targets[listed] = "AGENT" if state == "BUSY" else state
            return targets
        if op == SESSION_OPEN:
            actor = self.sessions.get(saved["result"]["session_id"])
        if actor is None or not actor.matches_replay(request, saved):
            return None
        return {} if op == SESSION_CLOSE else {actor: "INPUT_UNCERTAIN" if actor.input_fenced else "AGENT"}

    def _check_replay(self, request, sha, saved, actor, targets, checks, historical, deadline):
        done, pending = wait(checks, timeout=max(0, deadline - time.monotonic()))
        with self.lock:
            if (self.stopping.is_set() or self._replay_targets(request, saved, actor) != targets
                    or any(not check.result() for check in done)):
                return historical
            if pending or any(target.busy for target in targets):
                if getattr(request, "opaque_claim", None) is not None:
                    return historical
                return _reply(request, sha, _hold("replay", "session_status_pending", "wait_original", retry_after_ms=50))
            if request["op"] == SESSION_OPEN:
                actor = self.sessions.get(saved["result"]["session_id"])
            if "observation" in saved["result"] and time.monotonic() >= deadline:
                saved = _without_view(saved)
            return self._publish_context(actor, request, sha, saved)

    def _dispatch(self, request, identity):
        keys = {request["request_id"]}
        if original := request["args"].get("original_request_id"):
            keys.add(original)
        with self._track_requests(keys, request=request):
            # Durable replies can predate structured error details.
            reply = _with_error_detail(self._dispatch_request(request, identity))
            if request["op"] == CAPABILITIES and reply["code"] == "OK":
                reply = dict(reply, result=self._project_run_routes(reply["result"]))
            return reply

    def dispatch_mcp(self, tool, params, identity):
        if tool == RUN_TOOL:
            from standpoint.mcp import _Call

            call = _Call(time.monotonic_ns(), {"name": tool, "arguments": params})
            try:
                reply = self.dispatch_mcp_call(tool, params, identity, call)
                reply.pop("_run_measurements", None)
                return reply
            finally:
                call.finish()
        return self.dispatch_mcp_call(tool, params, identity, None)

    def dispatch_mcp_call(self, tool, params, identity, call):
        from standpoint.mcp import _dispatch_bound_call

        if tool == RUN_TOOL:
            params = self.registry.from_mcp(tool, params, identity)
            return self.handlers[RUN](params, identity, call)
        with self._mcp_reply_scope(params) as admitted:
            if admitted:
                reply = _dispatch_bound_call(self, tool, params, identity, call)
                return (self._follow_unsupported(tool, reply, params, identity)
                        if (reply["op"], reply["code"]) == (PROPOSE, "UNSUPPORTED_CAPABILITY") else reply)
            # A late call must not resolve an opaque token or look up a replay in SQLite.
            request = self.registry.from_mcp(tool, params, identity)
            return _with_error_detail(self._dispatch_request(request, identity))

    def _mcp_reply_scope(self, params):
        request_id = params.get("request_id") if isinstance(params, dict) else None
        return (self._track_requests({request_id}) if isinstance(request_id, str)
                else nullcontext(not self.stopping.is_set()))

    def _opaque_cleanup_grant(self, scope, token, identity):
        with self.lock:
            for actor in self.sessions.values():
                if actor.cleanup_grant is None or actor.state == "CLOSED":
                    continue
                owner, grant = actor.cleanup_grant
                if owner == scope and grant.token == token and grant.identity == identity:
                    return grant
        return None

    @contextmanager
    def _track_requests(self, keys, *, request=None):
        with self.lock:
            registered = not self.stopping.is_set()
            if registered:
                # A verification can be admitted before it has a reply to retain its proposal.
                if request is not None and request["op"] == WAIT_VERIFY:
                    session = request["context"].get("session_id")
                    actor = self.sessions.get(session) or self.closed_sessions.get(session)
                    if actor is not None:
                        proposal = actor.proposals.get(request["args"].get("proposal_id"))
                        if proposal is not None and proposal.context == request["context"]:
                            keys.add(proposal.request_id)
                self.active_requests.update(keys)
                if self.active_requests:
                    self.calls_finished.clear()
        try:
            yield registered
        finally:
            if registered:
                with self.lock:
                    for key in keys:
                        self.active_requests[key] -= 1
                        if self.active_requests[key] == 0:
                            del self.active_requests[key]
                    if not self.stopping.is_set() and self.requests.admissions >= _JOURNAL_BATCH:
                        try:
                            self._trim_journal()
                        except (OSError, sqlite3.Error, ValueError):
                            # The next sweep can retry a transient storage failure.
                            pass
                    if not self.active_requests:
                        self.calls_finished.set()

    def _dispatch_request(self, request, identity):
        started = getattr(request, "started", time.monotonic())
        # Live admission compares the actual published entry under the context lock.
        opaque = getattr(request, "opaque_claim", None)
        caller = request if isinstance(request, _TimedRequest) else _TimedRequest(request)
        request = deepcopy(caller)
        request.started = started
        request_id, op = request["request_id"], request["op"]
        program = op == SESSION_OPEN and request["args"]["launch"]["kind"] == "program"
        if "timeout_ms" not in request["args"]:
            with _dispatch_span("request_bookkeeping", enabled=program):
                request.scale = _request_scale()
        deadline = self._response_deadline(request)
        request.deadline = deadline
        try:
            sha = digest(canonical(request))
        except ValueError:
            raise InvalidRequest(-32602) from None
        if op == WAIT_VERIFY and "original_request_id" in request["args"]:
            return self._wait_original(request, identity, sha, deadline)
        call = getattr(request, "mcp_call", None)
        with (self._contexts_lock if opaque is not None else nullcontext()), self.lock:
            if identity != self.identity:
                return _reply(request, sha, _no_lease("session_not_on_connection"))
            if self.stopping.is_set():
                return _reply(request, sha, _no_lease("connection_closing"))
            if opaque is not None and opaque.scope != self._context_scope:
                raise self._invalid_context()
            session_id = request["context"].get("session_id")
            actor = self.sessions.get(session_id)
            program = program or (op in {OBSERVE, PROPOSE} and getattr(actor, "kind", None) == "program")
            saved = None
            if opaque is not None:
                with _dispatch_span("request_bookkeeping", enabled=program):
                    saved = self.requests.lookup(request_id, sha, opaque=opaque)
            if saved == "REQUEST_ID_CONFLICT":
                return _reply(request, sha, Outcome(False, saved))
            if actor is None:
                closed = self.closed_sessions.get(session_id)
                if closed is not None:
                    if op not in {SESSION_CLOSE, PROPOSE, WAIT_VERIFY}:
                        return _reply(request, sha, _no_lease("session_closed"))
                    actor = closed
                elif not _unbound(request) and not (opaque is not None and isinstance(saved, dict)):
                    return _reply(request, sha, _no_lease("session_not_on_connection"))
            denial = (actor.lease_refusal(request) if isinstance(actor, SessionActor) else
                      _no_lease("session_closed" if isinstance(actor, _ClosedSession) else "lease_unavailable"))
            denied = _reply(request, sha, denial)
            if opaque is None:
                with _dispatch_span("request_bookkeeping", enabled=program):
                    saved = self.requests.lookup(request_id, sha)
                if saved == "REQUEST_ID_CONFLICT":
                    return _reply(request, sha, Outcome(False, saved))
            polling = (op == WAIT_VERIFY and isinstance(saved, dict) and saved["result"].get("status") == "pending")
            if saved == "UNCERTAIN_OUTCOME" and request_id in self.listing:
                stage = "session_list" if op == SESSION_LIST else op
                return _reply(request, sha, _hold(stage, "original_request_pending", "retry_original",
                                                 retry_after_ms=50))
            if request_id in self.flights:
                running = self.flights[request_id]
                if op == WAIT_VERIFY and (actor is not running or not running.admits(request)):
                    return denied
                # Only a duplicate of the admitted operation can join its work.
                # Neither a retry nor a later view registration extends its budget.
                if op == SESSION_OPEN and "ready_include" in request["args"]:
                    deadline = min(deadline, running.open_deadline)
                elif (op == PROPOSE and running.proposal is not None and running.proposal.request_id == request_id
                      and running._wants_successor(request) and not self.proposal_ready[request_id].is_set()):
                    deadline = min(deadline, self.proposal_ready[request_id].deadline)
                else:
                    return self._accepted(request, sha, running)
                if time.monotonic() >= deadline:
                    return self._accepted(request, sha, running)
                actor, future = running, self.responses[request_id][1]
            elif polling:
                if not actor.admits(request):
                    return denied
                if actor.state == "CLOSED":
                    reply = _reply(request, sha, actor.verify(request))
                    self.requests.finish_wait(request_id, sha, saved, reply)
                    return reply
                if actor.busy:
                    proposal = actor.proposals[request["args"]["proposal_id"]]
                    if (outcome := self._draining_outcome(proposal)) is not None:
                        reply = _reply(request, sha, outcome)
                        self.requests.finish_wait(request_id, sha, saved, reply)
                        actor.expired_proposals.discard(proposal.identity)
                        return reply
                    return saved if proposal.outcome is None else _reply(
                        request, sha, _hold("verification", "session_busy", "wait_verify", retry_after_ms=50))
                actor.pending_jobs += 1
                self.flights[request_id] = actor
                future = actor.pool.submit(copy_context().run, self._run, actor, request, sha, pending=saved)
                self.responses[request_id] = (op, future)
            elif isinstance(saved, dict):
                if op == PROPOSE and _unsent_refusal(saved["code"], saved["result"]):
                    saved = _without_view(saved)
                if opaque is not None:
                    if op == SESSION_CLOSE:
                        return saved
                    historical = dict(saved, result=_past_result(saved["result"]))
                else:
                    historical = (_reply(request, sha, Outcome(False, "STALE_FRAME"))
                                  if op == OBSERVE and "cursor" in request["args"] and saved["ok"] else denied)
                if not saved["ok"] and not (op in {PROPOSE, WAIT_VERIFY} and saved["code"] == "UNPROVED"):
                    if opaque is not None:
                        return historical
                    return saved if actor is None or actor.admits(request) else denied
                if op in {PROPOSE, WAIT_VERIFY}:
                    proposal = actor.proposals.get(saved["result"].get("proposal_id")) if actor is not None else None
                    if proposal is not None and request["context"] == proposal.context:
                        historical = dict(saved, result=_past_result(saved["result"]))
                targets = self._replay_targets(request, saved, actor)
                if targets is None:
                    return historical
                if not targets:
                    return saved
                if any(target.busy or (target.replay_check is not None and not target.replay_check.done())
                       for target in targets):
                    if opaque is not None:
                        return historical
                    return _reply(request, sha, _hold("replay", "session_busy", "wait_original", retry_after_ms=50))
                checks = []
                view_request = request_id if "observation" in saved["result"] else None
                for target, state in targets.items():
                    target.replay_check = target.pool.submit(target.replay_status, state, observation=op == OBSERVE,
                                                             view_request=view_request)
                    checks.append(target.replay_check)
            else:
                if saved is not None:
                    if (saved == "UNCERTAIN_OUTCOME" and op == SESSION_CLOSE and not request["dry_run"]
                            and actor.state == "CLOSED" and actor.admits(request)):
                        return self._record(request, sha, actor.close())
                    return _reply(request, sha, Outcome(False, saved))
                if opaque is not None:
                    current = self._contexts.get(opaque.context.token)
                    if op == SESSION_CLOSE:
                        cleanup = getattr(actor, "cleanup_grant", None)
                        retained = cleanup is not None and (cleanup[0], cleanup[1].token) == (
                            opaque.scope, opaque.context.token)
                        if (isinstance(actor, _ClosedSession)
                                or (current is None and not retained)):
                            return denied
                    else:
                        status = self._dynamic_context_snapshot(current if current is not None else opaque.context)
                        # The unlocked native check belongs only to its original publication.
                        if current is not opaque.context:
                            if isinstance(status, tuple) or status == "HOLD":
                                status = "STALE_FRAME"
                        else:
                            native = getattr(request, "opaque_status", "STALE_FRAME")
                            if isinstance(status, tuple) or (
                                    status in {"STALE_FRAME", "HOLD"} and native in {"NO_LEASE", "INPUT_UNCERTAIN"}):
                                status = native
                        if status == "NO_LEASE":
                            return denied
                        if status is not True:
                            return _reply(request, sha, _opaque_proposal_refusal(status))
                        allowed = self._check_action(current, request.opaque_action)
                        if isinstance(allowed, Outcome):
                            return _reply(request, sha, allowed)
                        if allowed is False:
                            return _reply(request, sha, Outcome(False, "UNSUPPORTED_CAPABILITY"))
                if actor is not None and not actor.admits(request):
                    return denied
                if op == PROPOSE and not (isinstance(actor, SessionActor) and actor.input_fenced):
                    decision = request["args"]["decision"]
                    action = decision["action"]
                    expectation = decision.get("expectation", {})
                    observed = actor.observation if isinstance(actor, SessionActor) else None
                    if getattr(request, "capability_denied", False):
                        return _reply(request, sha, Outcome(False, "UNSUPPORTED_CAPABILITY"))
                    if (observed is not None and observed.identity == request["context"]["observation_id"]
                            and observation_remaining_ns(observed.expires_ns) > 0):
                        region = expectation.get("region")
                        if (refused := actor._observation_refusal(observed, action, region)) is not None:
                            return _reply(request, sha, refused)
                        if not actor._observation_allows(observed, action, region,
                                                         expectation_kind=expectation.get("kind")):
                            return _reply(request, sha, Outcome(False, "UNSUPPORTED_CAPABILITY"))
                opening = (op == SESSION_OPEN and not request["dry_run"]
                           and len(set(self.flights.values()) | set(self.sessions.values())) < self.max_open_sessions)
                with _dispatch_span("request_bookkeeping", enabled=program):
                    claim = self.requests.claim(request_id, sha, opaque=opaque, opening=opening)
                if claim is not None:
                    return _reply(request, sha, Outcome(False, "UNCERTAIN_OUTCOME"))
                caller.owns_claim = True
                if opaque is not None and op == PROPOSE:
                    spend = current if not request["dry_run"] else None
                    if call is not None and (reason := call.admit(spend)) is not None:
                        from standpoint.mcp import _interrupted_reply

                        reply = _interrupted_reply(request, sha, reason)
                        self.requests.complete(request_id, sha, reply)
                        return reply
                    if call is None and spend is not None:
                        spend.spent = True
                if op == SESSION_CLOSE and isinstance(actor, _ClosedSession):
                    # A dry-run reply has no session ID for the journal sweep to read.
                    actor.close_request_id = request_id
                if request["dry_run"]:
                    return self._record(request, sha, _hold(op, "dry_run", "submit_new_request"))
                if op == CAPABILITIES:
                    return self._record(request, sha, self.handlers[op](request))
                if op in {SESSION_LIST, LAUNCH_LIST}:
                    self.listing.add(request_id)
                else:
                    if op == SESSION_OPEN:
                        if not opening:
                            return self._record(request, sha, _capacity_hold("session_open", "active_session_limit"))
                        actor_type = (self.vm_actor if request["args"]["launch"]["kind"] == "vm" and self.vm_actor
                                      else SessionActor)
                        if request["args"]["launch"]["kind"] == "receiver":
                            actor_type = _ReceiverActor
                        actor = actor_type(self.identity, self.allocate, self.stopping, self.images, self.requests)
                        actor.open_deadline = deadline
                        if isinstance(actor, SerialVmActor):
                            actor.serial_factory = self.serial_factory
                        actor.open_request_id = request_id
                    elif actor.state == "CLOSED":
                        outcome = actor.close() if op == SESSION_CLOSE else actor.verify(request)
                        return self._record(request, sha, outcome)
                    elif op == SESSION_CLOSE and not actor.closing.is_set():
                        lease = actor.lease
                        if lease.admits(request, actor.principal) or actor._published_admits(request, lease):
                            actor.request_close(request)
                    elif actor.busy and not (op == OBSERVE and actor.pending_jobs == 1
                                             and (view := actor.successor_view) is not None and view.abandoned):
                        if op == WAIT_VERIFY:
                            proposal = actor.proposals[request["args"]["proposal_id"]]
                            if (outcome := self._draining_outcome(proposal)) is not None:
                                return self._record(request, sha, outcome)
                            if proposal.outcome is None:
                                return self._record(request, sha, actor.pending_verification(proposal))
                        return self._record(request, sha, _hold("dispatch", "session_busy", "submit_new_request",
                                                               retry_after_ms=50))
                    actor.pending_jobs += 1
                    self.flights[request_id] = actor
                    if op == PROPOSE:
                        self.proposal_ready[request_id] = _ProposalReady(deadline)
                    future = actor.pool.submit(copy_context().run, self._run, actor, request, sha)
                    self.responses[request_id] = (op, future)
                    if call is not None:
                        # The durable claim's owner outlives the RPC response budget.
                        call.follow(future)
        if isinstance(saved, dict) and not polling:
            return self._check_replay(request, sha, saved, actor, targets, checks, historical, deadline)
        if op in {SESSION_LIST, LAUNCH_LIST}:
            try:
                outcome = self._list(request) if op == SESSION_LIST else self.handlers[op](request)
                with self.lock:
                    if self.stopping.is_set():
                        outcome = _no_lease("connection_closing")
                    return self._record(request, sha, outcome)
            finally:
                with self.lock:
                    self.listing.remove(request_id)
        try:
            reply = future.result(timeout=max(0, deadline - time.monotonic()))
            with _dispatch_span("request_bookkeeping", enabled=program), self.lock:
                return self._publish_context(actor, request, sha, reply)
        except TimeoutError:
            with self.lock:
                if request_id in self.flights:
                    return self._accepted(request, sha, actor)
                # The terminal is durable before the executor marks its future done.
                return self._publish_context(actor, request, sha, self._recorded_reply(request, sha))

    def shutdown(self):
        deadline = time.monotonic() + _SHUTDOWN_SECONDS
        if not self.shutdown_lock.acquire(timeout=_SHUTDOWN_SECONDS):
            return False
        try:
            if not self.closed:
                self.closed = self._shutdown(deadline)
            return self.closed
        finally:
            self.shutdown_lock.release()

    @staticmethod
    def _shutdown_proved(actor, future):
        try:
            return future.result() is True and actor.state == "CLOSED" and not actor.busy
        except Exception:
            return False

    def _finish_shutdown(self, deadline):
        outstanding = {future: actor for actor, future in self._shutdown_jobs.items()}
        disposals = self._shutdown_disposals
        proved = True
        while outstanding:
            done, _ = wait(outstanding, timeout=max(0, deadline - time.monotonic()), return_when=FIRST_COMPLETED)
            if not done:
                for actor in outstanding.values():
                    actor.cleanup_timed_out = True
                proved = False
                break
            for future in done:
                actor = outstanding.pop(future)
                if self._shutdown_proved(actor, future):
                    continue
                proved = False
                dispose = getattr(actor.allocation, "dispose", None)
                if dispose is not None and actor not in disposals:
                    finalizer = _SessionExecutor("standpoint-dispose")
                    disposals[actor] = finalizer.submit(dispose)
                    finalizer.shutdown(wait=False)
        wait(disposals.values(), timeout=max(0, deadline - time.monotonic()))
        return proved

    def _shutdown(self, deadline):
        from standpoint.cli import _record_transport_shutdown

        self.stopping.set()
        _record_transport_shutdown(self.state, self.images.directory_identity)
        jobs = self._shutdown_jobs
        # Leave time for resident termination and reaping when removal stays unproved.
        retry_deadline = deadline - _SHUTDOWN_SECONDS / 2
        # EOF calls shutdown once. Give completed failures one retry in the same budget.
        for attempt in range(2):
            lock_deadline = retry_deadline if attempt else deadline
            if not self.lock.acquire(timeout=max(0, lock_deadline - time.monotonic())):
                if attempt:
                    self._finish_shutdown(deadline)
                return False
            try:
                actors = set(self.sessions.values()) | set(self.flights.values()) | jobs.keys()
                for actor in actors:
                    actor.closing.set()
                    # An earlier cleanup retry may clear the attribute meanwhile.
                    session = actor.session
                    if isinstance(session, _NativeSerial):
                        session.native.stop()
                    previous = jobs.get(actor)
                    if previous is None:
                        # Serialize the first cleanup behind all admitted operations.
                        if actor.state != "CLOSED" or actor.busy:
                            actor._defer_disposal = True
                            jobs[actor] = actor.pool.submit(actor.shutdown)
                        actor.pool.shutdown(wait=False)
                    elif (previous.done() and actor not in self._shutdown_disposals
                          and not self._shutdown_proved(actor, previous) and time.monotonic() < retry_deadline):
                        # Never reopen the input queue or duplicate a still-running cleanup.
                        retry = _SessionExecutor("standpoint-cleanup")
                        jobs[actor] = retry.submit(actor.shutdown)
                        retry.shutdown(wait=False)
            finally:
                self.lock.release()

            _, pending = wait(jobs.values(), timeout=max(0, retry_deadline - time.monotonic()))
            if pending or all(self._shutdown_proved(actor, future) for actor, future in jobs.items()):
                break
            if time.monotonic() >= retry_deadline:
                break
        if not self._finish_shutdown(deadline):
            return False
        if not self.calls_finished.wait(timeout=max(0, deadline - time.monotonic())):
            return False
        with ExitStack() as locks:
            for lock in (self._contexts_lock, self.lock):
                if not lock.acquire(timeout=max(0, deadline - time.monotonic())):
                    return False
                locks.callback(lock.release)
            if self.active_requests or not all(self._shutdown_proved(actor, future) for actor, future in jobs.items()):
                return False
            if not self.requests.lock.acquire(timeout=max(0, deadline - time.monotonic())):
                return False
            try:
                self.retained_state = self.images.sweep(set(), shutdown=True)
            except (OSError, ValueError):
                return False
            finally:
                self.requests.lock.release()
            self.clear_action_contexts()
            self.sessions.clear()
            self.closed_sessions.clear()
            self.run_bindings.clear()
            jobs.clear()
            RequestStore._locks.pop(self.requests.path.resolve(), None)
            return True
