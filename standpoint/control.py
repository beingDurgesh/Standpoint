"""Dispatch Standpoint control requests on provisioned lanes."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from functools import cached_property
import fcntl
import hashlib
import json
import os
import re
import select
from secrets import token_urlsafe
import sqlite3
import stat
from sys import float_info
import threading
import time
from pathlib import Path
from uuid import uuid4

from contracts import wire
from standpoint.computer_use import (
    ActionEvidence, AlreadySatisfied, UnsettledAction, _program_terminal, _program_window, _wire_action,
    cancel_frame, cancel_native_frame, describe_native_frame, native_status, observation_targets, validate_proposal_reply,
)
from standpoint.decision_source import ExternalDecisionSource, RecordedDecisionSource, SuppliedDecision
from standpoint.effects import _EffectProof, delivery_evidence, verification_result
from standpoint.observation import (
    ObservationEvidence, SCHEMA as OBSERVATION_SCHEMA, observation_expiry, observation_lifetime,
    observation_remaining_ns, public_observation, public_target,
)
from standpoint.protocol import InvalidRequest, OperationRegistry, REPLY, REQUEST, RUN, WAIT_VERIFY, remedy, validate
from standpoint.session import (
    FIXTURE_FILE_LIMIT, FIXTURE_MEMBER_LIMIT, FIXTURE_TOTAL_LIMIT, _input_file, _unique_fields, digest,
    json_bytes, private_directory, program_screen, program_seed_name, require,
)


MAX_LINE = 1024 * 1024
WAIT_SECONDS = 5
# Persist the deadline with the reply and strip it at the transport boundary.
_OBSERVATION_EXPIRY = "_observation_expires_ns"


SESSION = "standpoint.session/v1"
RECEIVER_OBSERVATION = "standpoint.receiver.observation/v1"
OBSERVATION_SCHEMAS = (OBSERVATION_SCHEMA, RECEIVER_OBSERVATION)
CAPABILITIES, LAUNCH_LIST = "standpoint.capabilities", "standpoint.launch.list"
SESSION_OPEN, SESSION_LIST, SESSION_CLOSE = "standpoint.session.open", "standpoint.session.list", "standpoint.session.close"
SESSION_RESUME = "standpoint.session.resume"
OBSERVE, PROPOSE = "standpoint.observe", "standpoint.propose"
WINDOW_SUMMON, WINDOW_DISMISS = "standpoint.window.summon", "standpoint.window.dismiss"
BOUND = ("incarnation", "display_endpoint", "control_epoch", "authority_epoch", "capsule_id")
SESSION_CONTEXT = frozenset((*BOUND, "session_id"))
TARGET_FIELDS = SESSION_CONTEXT | {"observation_id"}
UNBOUND_OPS = {CAPABILITIES, LAUNCH_LIST, SESSION_OPEN, SESSION_LIST}
OBSERVATION_OPS = {PROPOSE, WAIT_VERIFY}


@dataclass(frozen=True)
class LaneIdentity:
    caller: str
    agent_instance: str


@dataclass(frozen=True)
class Outcome:
    ok: bool
    code: str
    result: dict = field(default_factory=dict)
    evidence: tuple = ()
    error_detail: dict | None = None
    expires_ns: int | None = None


def _calibration_probe(round_):
    if not isinstance(round_, dict):
        return None
    fields = ("raster_hash_p50_ns", "wakeup_p50_ns", "wakeup_p90_ns", "rtt_p50_ns")
    values = {field: round_.get(field) for field in fields}
    if (all(type(value) in (int, float) and 0 < value <= float_info.max for value in values.values())
            and values["wakeup_p50_ns"] <= values["wakeup_p90_ns"]):
        return values
    return None


def _host_calibration():
    fallback = dict(status="uncalibrated", reason="incomplete_native_calibration", scale=2.0,
                    probe_ms=None, reference_id=None, raw_max_ratio=None, saturated=None)
    try:
        from standpoint._native import RequestBudget
    except ImportError:
        return fallback | {"reason": "native_binding_unavailable"}
    report = RequestBudget().report()
    if not isinstance(report, dict):
        return fallback
    calibration = report.get("calibration")
    if not isinstance(calibration, dict):
        return fallback
    status, reason = calibration.get("status"), calibration.get("reason")
    probe_ms, reference_id = calibration.get("probe_ms"), calibration.get("reference_id")
    valid_probe = type(probe_ms) in (int, float) and 0 < probe_ms < float("inf")
    valid_reference = isinstance(reference_id, str) and bool(reference_id)
    if status == "uncalibrated" and isinstance(reason, str) and reason:
        return fallback | dict(reason=reason, probe_ms=probe_ms if valid_probe else None,
                               reference_id=reference_id if valid_reference else None)
    scale = calibration.get("scale")
    if (status == "calibrated" and reason is None and type(scale) in (int, float) and 1.0 <= scale <= 2.0
            and valid_probe and valid_reference):
        public = fallback | dict(status=status, reason=reason, scale=scale, probe_ms=probe_ms,
                                 reference_id=reference_id)
        observed = _calibration_probe(calibration.get("observed"))
        reference = _calibration_probe(calibration.get("reference"))
        if observed is not None and reference is not None:
            public.update(observed=observed, reference=reference)
            ratio = max(observed[field] / reference[field] for field in observed)
            raw_max_ratio = ratio if 0 < ratio <= float_info.max else None
            native_ratio, saturated = calibration.get("raw_max_ratio"), calibration.get("saturated")
            if ("raw_max_ratio" in calibration and (native_ratio is None or type(native_ratio) in (int, float))
                    and native_ratio == raw_max_ratio and type(saturated) is bool
                    and saturated == (ratio > 2.0) and scale == min(2.0, max(1.0, ratio))):
                public.update(raw_max_ratio=raw_max_ratio, saturated=saturated)
        return public
    return fallback


def _request_scale():
    return _host_calibration()["scale"]


def _wait_slice(milliseconds):
    if milliseconds is not None and milliseconds <= WAIT_SECONDS * 1000:
        return milliseconds / 1000
    duration = WAIT_SECONDS * _request_scale()
    return duration if milliseconds is None else min(duration, milliseconds / 1000)


def _hold(stage, reason, next_action, *, retry_after_ms=0, result=None, evidence=()):
    return Outcome(result is not None, "HOLD", result if result is not None else {}, evidence,
                   dict(stage=stage, reason=reason, retry_after_ms=retry_after_ms, next_action=next_action))


def _opaque_proposal_refusal(code):
    if code == "HOLD":
        return _hold(PROPOSE, "session_busy", "retry_original", retry_after_ms=50)
    reason, action = {
        "STALE_FRAME": ("stale_frame", "observe"),
        "NO_LEASE": ("lease_unavailable", "inspect_session"),
        "INPUT_UNCERTAIN": ("input_uncertain", "wait_original"),
    }[code]
    return Outcome(False, code, error_detail=dict(stage=PROPOSE, reason=reason, next_action=action))


def _with_hold_detail(reply):
    if reply["code"] != "HOLD":
        return reply
    detail = reply.get("error_detail")
    if not isinstance(detail, dict):
        detail = {}
    # Older durable replies can carry a reason without all of the retry metadata.
    pending = reply["result"].get("status") == "pending"
    fallback = _hold(reply["op"], "request_pending" if pending else "hold_reason_unavailable",
                     "wait_original" if pending else "inspect_session", retry_after_ms=50 if pending else 0)
    complete = fallback.error_detail
    for key in ("stage", "reason", "next_action"):
        if isinstance(value := detail.get(key), str) and value:
            complete[key] = value
    if type(retry := detail.get("retry_after_ms")) is int and retry >= 0:
        complete["retry_after_ms"] = retry
    return reply | {"error_detail": complete}


def _transient_context_read(error):
    return any(isinstance(cause, (BlockingIOError, InterruptedError, TimeoutError))
               or getattr(cause, "code", None) in {"deadline", "session_busy"}
               or str(cause) == "native control status stayed busy"
               for cause in (error, error.__cause__) if cause is not None)


@dataclass(frozen=True)
class ControlLease:
    session_id: str
    incarnation: str
    display_endpoint: str
    control_epoch: int
    holder: str
    holder_kind: str
    authority_epoch: int
    capsule_id: str

    def admits(self, request, identity):
        context = request["context"]
        session_id = request.get("args", {}).get("session_id", context.get("session_id"))
        return (self.session_id == session_id
                and context.get("session_id", session_id) == session_id
                and (self.holder_kind, self.holder) == (identity.caller, identity.agent_instance)
                and all(getattr(self, key) == context[key] for key in BOUND))


def canonical(value):
    return json_bytes(value, allow_nan=False) + b"\n"


def _past_result(result):
    return {key: value for key, value in result.items() if key not in {"next_context", "observation"}}


def _unsent_refusal(code, result):
    return (code not in {"SETTLED", "CANCELLED", "INPUT_UNCERTAIN"}
            and (result.get("delivery") or {}).get("status") == "not_sent")


def _without_view(reply):
    if _unsent_refusal(reply["code"], reply["result"]):
        # The refusal reads as it did before its optional view.
        return reply | {"result": _past_result(reply["result"])}
    result = dict(reply["result"], next_action="observe")
    result.pop("observation", None)
    return reply | {"result": result}


def _unbound(request):
    return (request["op"] in UNBOUND_OPS
            and TARGET_FIELDS.isdisjoint(request["context"].keys() | request["args"].keys()))


def _admitted(grant, request, identity):
    if _unbound(request):
        return grant is True
    return isinstance(grant, ControlLease) and grant.admits(request, identity)


def _reply(request, sha, outcome):
    result = outcome.result if outcome.ok else {}
    if not outcome.ok and outcome.code == "REFUSED" and outcome.result.get("status") == "REFUSED":
        result = {key: outcome.result[key] for key in ("status", "dispatch_count", "reason")}
    reply = dict(
        schema=REPLY, request_id=request["request_id"], op=request["op"], ok=outcome.ok,
        code=outcome.code, result=result, effective_request_sha256=sha,
        evidence=outcome.evidence, not_verified=[],
    )
    if (not outcome.ok or outcome.code == "HOLD") and outcome.error_detail is not None:
        reply["error_detail"] = outcome.error_detail
    if outcome.expires_ns is not None:
        reply[_OBSERVATION_EXPIRY] = outcome.expires_ns
    return json.loads(canonical(_with_hold_detail(reply)))


class RequestStore:
    _locks = {}
    _timeout = 5

    def __init__(self, path, *, namespace=""):
        self.path = Path(path)
        self.namespace = namespace
        self.lock = self._locks.setdefault(self.path.resolve(), threading.Lock())
        try:
            os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        layout = ("CREATE TABLE IF NOT EXISTS requests(namespace TEXT NOT NULL, id TEXT NOT NULL, "
                  "digest TEXT NOT NULL, reply BLOB, PRIMARY KEY(namespace, id))")
        with self._transaction(initialize=True) as db:
            db.execute(layout)
            columns = {row[1] for row in db.execute("PRAGMA table_info(requests)")}
            if "namespace" not in columns:
                # The pre-coordinator journal belongs to this single provisioned registration.
                db.execute("ALTER TABLE requests RENAME TO requests_legacy")
                db.execute(layout)
                db.execute("INSERT INTO requests SELECT ?, id, digest, reply FROM requests_legacy", (namespace,))
                db.execute("DROP TABLE requests_legacy")
            db.execute("CREATE TABLE IF NOT EXISTS observation_claims("
                       "namespace TEXT NOT NULL, session TEXT NOT NULL, observation TEXT NOT NULL,"
                       "request_id TEXT NOT NULL, proposal_id TEXT NOT NULL, request BLOB NOT NULL,"
                       "decision_digest TEXT NOT NULL, native_body BLOB, native_digest TEXT, expires_ns INTEGER,"
                       "PRIMARY KEY(namespace, session, observation), UNIQUE(namespace, request_id))")
            columns = {row[1] for row in db.execute("PRAGMA table_info(observation_claims)")}
            if "expires_ns" not in columns:
                db.execute("ALTER TABLE observation_claims ADD COLUMN expires_ns INTEGER")
            db.execute("CREATE TABLE IF NOT EXISTS action_contexts("
                       "namespace TEXT NOT NULL, scope TEXT NOT NULL, token TEXT NOT NULL,"
                       "request_id TEXT NOT NULL, principal BLOB NOT NULL, binding BLOB NOT NULL,"
                       "proposal_digest TEXT,"
                       "PRIMARY KEY(namespace, scope, token, request_id))")
            columns = {row[1] for row in db.execute("PRAGMA table_info(action_contexts)")}
            if "proposal_digest" not in columns:
                # Previously retained publications cannot attest to the original opaque arguments.
                db.execute("ALTER TABLE action_contexts ADD COLUMN proposal_digest TEXT")
            db.execute("CREATE INDEX IF NOT EXISTS action_context_requests ON action_contexts(namespace, request_id)")

    @contextmanager
    def _transaction(self, *, initialize=False):
        with self.lock, closing(sqlite3.connect(self.path, timeout=self._timeout)) as db, db:
            if initialize:
                self._enable_wal(db)
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db

    def _enable_wal(self, db):
        # Concurrent first opens can make the journal-mode change return BUSY immediately.
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                mode, = db.execute("PRAGMA journal_mode=WAL").fetchone()
                break
            except sqlite3.OperationalError as error:
                if error.sqlite_errorcode != sqlite3.SQLITE_BUSY or time.monotonic() >= deadline:
                    raise
                time.sleep(.01)
        if mode != "wal":
            raise sqlite3.OperationalError("request store requires WAL")

    def claim(self, request_id, sha, *, opaque=None):
        with self._transaction() as db:
            return self._claim(db, request_id, sha, opaque)

    def _claim(self, db, request_id, sha, opaque):
        saved = self._lookup(db, request_id, sha, opaque)
        if saved is not None:
            return saved
        # Commit the request and its original opaque binding together before dispatch.
        db.execute("INSERT INTO requests VALUES (?, ?, ?, NULL)", (self.namespace, request_id, sha))
        if opaque is not None:
            self._remember_context(db, opaque.scope, request_id, opaque.context, sha, opaque.proposal_digest)
        return None

    def _find(self, db, request_id):
        return db.execute("SELECT digest, reply FROM requests WHERE namespace=? AND id=?",
                          (self.namespace, request_id)).fetchone()

    def _lookup(self, db, request_id, sha, opaque):
        saved = self._find(db, request_id)
        if saved is None:
            return None
        if saved[0] != sha:
            return "REQUEST_ID_CONFLICT"
        if opaque is not None and opaque.proposal_digest is not None:
            # The journal row alone cannot tell which token, principal and
            # pre-normalization body were admitted under this request ID.
            # Only the claim retained with that proposal can.
            context = opaque.context
            match = db.execute(
                "SELECT 1 FROM action_contexts WHERE namespace=? AND scope=? AND token=? AND request_id=? "
                "AND principal=? AND binding=? AND proposal_digest=?",
                (self.namespace, opaque.scope, digest(context.token.encode()), request_id,
                 canonical(asdict(context.identity)), canonical(context.binding), opaque.proposal_digest),
            ).fetchone()
            if match is None:
                return "REQUEST_ID_CONFLICT"
        if saved[1] is None:
            return "UNCERTAIN_OUTCOME"
        reply = json.loads(saved[1])
        # A stored receipt that names another request never leaves the journal.
        if (opaque is not None and opaque.proposal_digest is not None
                and (reply.get("op"), reply.get("request_id"), reply.get("effective_request_sha256"))
                != (PROPOSE, request_id, sha)):
            return "UNCERTAIN_OUTCOME"
        # Check the durable spend in the same transaction as the original reply.
        # The receipt stays intact even after another request consumes its view.
        view = reply.get("result", {}).get("observation")
        if (isinstance(view, dict) and reply.get("op") in {SESSION_OPEN, PROPOSE}
                and db.execute("SELECT 1 FROM observation_claims WHERE namespace=? AND session=? AND observation=?",
                               (self.namespace, view["session_id"], view["observation_id"])).fetchone() is not None):
            return _without_view(reply)
        return reply

    def lookup(self, request_id, sha, *, opaque=None):
        with self._transaction() as db:
            return self._lookup(db, request_id, sha, opaque)

    def remember_context(self, scope, request_id, context, *, sha=None):
        with self._transaction() as db:
            self._remember_context(db, scope, request_id, context, sha)

    def _remember_context(self, db, scope, request_id, context, sha, proposal_digest=None):
        db.execute("INSERT OR IGNORE INTO action_contexts "
                   "(namespace, scope, token, request_id, principal, binding, proposal_digest) "
                   "SELECT namespace, ?, ?, id, ?, ?, ? FROM requests "
                   "WHERE namespace=? AND id=? AND digest=coalesce(?, digest)",
                   (scope, digest(context.token.encode()), canonical(asdict(context.identity)),
                    canonical(context.binding), proposal_digest, self.namespace, request_id, sha))

    def context_binding(self, scope, token, identity):
        with self._transaction() as db:
            row = db.execute("SELECT binding FROM action_contexts WHERE namespace=? AND scope=? "
                             "AND token=? AND principal=? LIMIT 1",
                             (self.namespace, scope, digest(token.encode()), canonical(asdict(identity)))).fetchone()
        return json.loads(row[0]) if row else None

    def clear_contexts(self, scope):
        with self._transaction() as db:
            db.execute("DELETE FROM action_contexts WHERE namespace=? AND scope=?", (self.namespace, scope))

    def complete(self, request_id, sha, reply):
        with self._transaction() as db:
            update = db.execute("UPDATE requests SET reply=? WHERE namespace=? AND id=? AND digest=? AND reply IS NULL",
                                (canonical(reply), self.namespace, request_id, sha))
            if update.rowcount != 1:
                raise RuntimeError("request claim changed before completion")

    def finish_wait(self, request_id, sha, pending, reply):
        if reply["result"].get("status") == "pending":
            return
        with self._transaction() as db:
            db.execute("UPDATE requests SET reply=? WHERE namespace=? AND id=? AND digest=? AND reply=?",
                       (canonical(reply), self.namespace, request_id, sha, canonical(pending)))

    def claim_observation(self, request, proposal_id, expires_ns):
        body = canonical(request)
        sha = digest(body)
        request_id = request["request_id"]
        session, observation = (request["context"][key] for key in ("session_id", "observation_id"))
        with self._transaction() as db:
            require(self._find(db, request_id) == (sha, None), "public request claim changed")
            if observation_remaining_ns(expires_ns) <= 0:
                return None
            decision = deepcopy(request["args"]["decision"])
            supplied = SuppliedDecision(decision, proposal_id, sha,
                                         lambda body, expected: self._persist_native(request_id, body, expected))
            inserted = db.execute(
                "INSERT INTO observation_claims "
                "(namespace, session, observation, request_id, proposal_id, request, decision_digest, expires_ns) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(namespace, session, observation) DO NOTHING",
                (self.namespace, session, observation, request_id, proposal_id, body, supplied.sha256, expires_ns),
            )
        return supplied if inserted.rowcount == 1 else None

    def _persist_native(self, request_id, body, expected):
        with self._transaction() as db:
            updated = db.execute(
                "UPDATE observation_claims SET native_body=?, native_digest=? "
                "WHERE namespace=? AND request_id=? AND proposal_id=? AND native_body IS NULL",
                (canonical(body), expected, self.namespace, request_id, body["proposal_id"]),
            )
            require(updated.rowcount == 1, "native body already persisted or foreign proposal")

    def native_claim(self, request_id, proposal_id):
        with self._transaction() as db:
            row = db.execute(
                "SELECT native_body, native_digest FROM observation_claims "
                "WHERE namespace=? AND request_id=? AND proposal_id=? AND native_body IS NOT NULL",
                (self.namespace, request_id, proposal_id),
            ).fetchone()
        return (json.loads(row[0]), row[1]) if row else None

    def release_observations(self, session_id):
        """Drop input claims once the owning session can no longer dispatch or rejoin."""
        with self._transaction() as db:
            db.execute("DELETE FROM observation_claims WHERE namespace=? AND session=?",
                       (self.namespace, session_id))


@dataclass
class ActionContext:
    token: str = field(repr=False)
    identity: LaneIdentity
    binding: dict
    targets: frozenset
    guest_extent: tuple[int, int] | None
    expires_ns: int | None
    spent: bool = False
    offers: tuple = ()


@dataclass(frozen=True)
class OpaqueClaim:
    scope: str
    context: ActionContext
    proposal_digest: str | None


class Dispatcher:
    def __init__(self, requests, *, authority, handlers, serialize=None, replay_unbound=None,
                 replay_observation=None, replay_verification=None, closed=None, observation_image=None,
                 provisioned=False, external_decisions=False, facade_live=None, serialize_request=None):
        self.requests, self.authority, self.handlers, self.serialize = requests, authority, handlers, serialize
        self.replay_unbound = replay_unbound
        self.replay_observation = replay_observation
        self.replay_verification = replay_verification
        self.serialize_request = serialize_request
        self.closed = closed
        self.observation_image = observation_image
        self.registry = OperationRegistry(handlers, provisioned=provisioned, external_decisions=external_decisions,
                                          facade=facade_live is not None)
        self._facade_live = self._dynamic_context_live if authority is None else facade_live
        self._contexts_lock = threading.Lock()
        self._contexts, self._session_tokens = {}, {}
        self._context_scope = uuid4().hex
        self._pending_proposals = set()

    @property
    def manifest(self):
        return self.registry.manifest()

    def dispatch_cli(self, verb, envelope, identity):
        request = self.registry.from_raw(verb, envelope, identity)
        reply = _with_hold_detail(self._dispatch(request, identity))
        return self._finish_context(request, reply, identity, publish=False)

    def dispatch_mcp(self, tool, params, identity):
        from standpoint.mcp import _dispatch_bound_call

        return _dispatch_bound_call(self, tool, params, identity, None)

    @staticmethod
    def _invalid_context(*, retry=False):
        return InvalidRequest(-32602, "/context", "invalid_context", "live observation context", "observe_again",
                              retry_after_ms=100 if retry else None)

    @staticmethod
    def _check_action(context, action):
        if action["kind"] == "click" and action["target"] not in context.targets:
            raise InvalidRequest(-32602, "/action/target", "unknown_target", "click target from this observation",
                                 "observe_again")
        if action["kind"] == "guest_click":
            if context.guest_extent is None:
                raise InvalidRequest(-32602, "/action/kind", "unavailable", "action offered by this observation")
            region = action["region"]
            for axis, side, limit in zip(("x", "y"), ("w", "h"), context.guest_extent, strict=True):
                if action[axis] >= limit:
                    raise InvalidRequest(-32602, f"/action/{axis}", "out_of_bounds", "coordinate inside the frame")
                if region[axis] + region[side] > limit:
                    raise InvalidRequest(-32602, "/action/region", "out_of_bounds", "region inside the frame")

    def correct(self, tool, data, arguments, identity, *, tried=None):
        """Add the complete call that can follow a refused proposal or run. Nothing is claimed, spent or sent."""
        op, call = self.registry._tools.get(tool), None
        if op not in {PROPOSE, RUN} or self._facade_live is None:
            return data
        with self._contexts_lock:
            view = self._refused_view(arguments, identity)
            if op == PROPOSE and view and (action := self.registry.compact_action(arguments)):
                facts, actions = self._corrections(view, data, action)
                data = data | facts
                fields = self.registry._operations[op].minimal_schema["properties"]
                sent = {key: value for key, value in arguments.items() if key in fields} | {"context": view.token}
                call = next((call for action in actions if action != tried
                             and self._offers(tool, view, call := sent | {"action": action}, identity)), None)
            if call:
                # The corrected call says more than the other violations and the key grammar.
                data = {key: value for key, value in data.items() if key not in {"also", "pattern"}} | {
                    "next_action": "correct_field"}
            elif (data["next_action"] == "observe_again" or data["path"] == "/context"
                  or op == PROPOSE and (view is None or {"action", "decision"}.isdisjoint(arguments))):
                op, binding = self._renewal(arguments, self._named_binding(arguments, identity), identity)
                call = binding if binding is None else {"request_id": uuid4().hex, "dry_run": False} | binding
        if call is None:
            return data
        return data | {"send_instead": {"tool": op.replace(".", "_"), "arguments": call}}

    def _refused_view(self, arguments, identity):
        """Find the live view that a refused request binds, by opaque context or else by its flat fields."""
        token, decision = arguments.get("context"), arguments.get("decision")
        opaque = isinstance(token, str)
        # Every binding field that was sent must name the same view. JSON true is not epoch 1.
        context = next((entry for entry in self._contexts.values() if entry.identity == identity
                        and (not opaque or token in (entry.token, entry.binding["observation_id"]))
                        and all(type(arguments.get(key)) is type(value) and arguments.get(key) == value
                                for key, value in entry.binding.items() if not opaque or key in arguments)), None)
        if context is None or (isinstance(decision, dict) and "observation" in decision
                               and decision["observation"] != context.binding["observation_id"]):
            return None
        return context if self._view_live(context) else None

    def _view_live(self, context):
        return self._facade_live(context, False) is True

    def _offers(self, tool, view, call, identity):
        try:
            self.registry.from_mcp(tool, call, identity, resolve_context=lambda *_: view.binding)
            return self._check_action(view, call["action"]) is None
        except InvalidRequest:
            return False

    def _corrections(self, context, data, action):
        return {}, [action]

    def _named_binding(self, arguments, identity):
        """The session binding that a refused request names, by an issued context or by its fields."""
        token = arguments.get("context")
        if isinstance(token, str) and token.isascii() and isinstance(identity, LaneIdentity):
            return self.requests.context_binding(self._context_scope, token, identity) or arguments
        return token if isinstance(token, dict) else arguments

    def _renewal(self, arguments, named, identity):
        fields = {key: named[key] for key in SESSION_CONTEXT & named.keys()}
        try:
            validate(fields, self.registry._operations[OBSERVE].context)
        except InvalidRequest:
            fields = None
        return OBSERVE, fields

    def clear_action_contexts(self):
        with self._contexts_lock:
            self._contexts.clear()
            self._session_tokens.clear()
            if self._facade_live is not None and self.requests.path.exists():
                self.requests.clear_contexts(self._context_scope)
            self._context_scope = uuid4().hex

    def _forget_context(self, session_id):
        token = self._session_tokens.pop(session_id, None)
        if token is not None:
            self._contexts.pop(token, None)

    def _finish_context(self, request, reply, identity, *, publish):
        if _OBSERVATION_EXPIRY in reply:
            reply = reply.copy()
            expires_ns = reply.pop(_OBSERVATION_EXPIRY)
        else:
            expires_ns = None
        if self._facade_live is None or not (reply["ok"] or reply["code"] in {"UNPROVED", "CLEANUP_UNPROVED"}
                                             or "observation" in reply["result"]):
            return reply
        op, result = request["op"], reply["result"]
        session_id = request["context"].get("session_id") or request["args"].get("session_id")
        with self._contexts_lock:
            if op in {SESSION_CLOSE, SESSION_RESUME, PROPOSE}:
                prior = self._contexts.get(self._session_tokens.get(session_id))
                successor = result.get("context", result.get("next_context"))
                opaque = getattr(request, "opaque_claim", None)
                if prior is not None and (
                        (op == SESSION_CLOSE and reply["code"] == "OK" and not request.get("dry_run"))
                        or (op == SESSION_RESUME and successor is not None
                            and any(prior.binding[key] != successor[key] for key in BOUND))
                        or (op == PROPOSE and result.get("status") != "CANCELLED_BEFORE_INPUT"
                            and prior.identity == identity
                            and (opaque is None or prior.token == opaque.context.token)
                            and all(request["context"].get(key) == value for key, value in prior.binding.items()))):
                    self._forget_context(session_id)
            if op != OBSERVE or result.get("schema") not in OBSERVATION_SCHEMAS:
                return reply
            binding = dict(result["context"], observation_id=result["observation_id"])
            prior = self._contexts.get(self._session_tokens.get(session_id))
            if prior is not None and prior.binding == binding and prior.identity == identity:
                if (publish and prior.expires_ns == expires_ns and not prior.spent
                        and self._facade_live(prior, False) is True):
                    remaining = observation_remaining_ns(expires_ns)
                    if remaining > 0:
                        return reply | {"context": prior.token, "context_ttl_ms": remaining // 1_000_000}
                return reply
            # A delayed observe reply can finish after a newer publication.
            if (prior is not None and prior.binding != binding and not prior.spent
                    and self._facade_live(prior, False) in (True, None, "HOLD")):
                return reply
            self._forget_context(session_id)
            if type(expires_ns) is not int or observation_remaining_ns(expires_ns) <= 0:
                return reply
            targets = frozenset(target["id"] for target in result["targets"] if "click" in target["actions"])
            capabilities = result["capabilities"]
            extent = (result["frame"]["width"], result["frame"]["height"]) if "guest_click" in capabilities["actions"] else None
            context = ActionContext(token_urlsafe(32), identity, binding, targets, extent, expires_ns,
                                    offers=capabilities["actions"])
            if publish and (capabilities["input"] or extent is not None) and self._facade_live(context, False) is True:
                remaining = observation_remaining_ns(expires_ns)
                if remaining <= 0:
                    return reply
                if "request_id" in request:
                    self.requests.remember_context(self._context_scope, request["request_id"], context)
                self._contexts[context.token] = context
                self._session_tokens[session_id] = context.token
                return reply | {"context": context.token, "context_ttl_ms": remaining // 1_000_000}
            return reply

    def _dynamic_context_live(self, context, check_native, *, reserved=None):
        status = self._dynamic_context_status(context, check_native, reserved=reserved)
        return None if status == "HOLD" else status is True

    def _dynamic_context_snapshot(self, context, *, reserved=None):
        # Called with the actor table locked.
        binding = context.binding
        actor = self.sessions.get(binding["session_id"])
        if (context.identity != self.identity or actor is None or actor.authority_revoked
                or actor.closing.is_set() or self.stopping.is_set() or actor.state == "HUMAN"):
            return "NO_LEASE"
        observed, lease = actor.observation, actor.lease
        if (lease is None or not replace(lease, control_epoch=binding["control_epoch"]).admits(
                {"context": binding}, context.identity)):
            return "NO_LEASE"
        if actor.input_fenced:
            return "INPUT_UNCERTAIN"
        if actor.state == "HOLD":
            return "NO_LEASE"
        if (context.spent or observed is None or observed.identity != binding["observation_id"]
                or observed.timer is None or observed.frame is None or observed.expires_ns != context.expires_ns
                or observation_remaining_ns(observed.expires_ns) <= 0
                or lease.control_epoch != binding["control_epoch"]):
            return "STALE_FRAME"
        if reserved is not None:
            if actor.pending_jobs != 1 or not self._same_context((actor, observed, lease), reserved):
                return "STALE_FRAME"
        elif actor.busy:
            return "HOLD"
        if actor.replay_check is not None and not actor.replay_check.done():
            return "HOLD"
        return actor, observed, lease

    @staticmethod
    def _same_context(after, before):
        return isinstance(after, tuple) and all(left is right for left, right in zip(after, before, strict=True))

    def _dynamic_context_status(self, context, check_native, *, reserved=None):
        # A retained publication may be temporarily busy. A mismatch is terminal for this token.
        with self.lock:
            current = self._dynamic_context_snapshot(context, reserved=reserved)
        if isinstance(current, str):
            return current
        if not check_native:
            return True
        actor, observed, lease = current
        try:
            status = actor._status()
            if status.get("input_fenced") is True:
                return "INPUT_UNCERTAIN"
            returned = status.get("human_return")
            if (status.get("holder") != "ai" or status["control_epoch"] != lease.control_epoch
                    or (isinstance(returned, dict) and wire.positive(returned.get("take_epoch"))
                        and returned["take_epoch"] > lease.control_epoch)):
                with self.lock:
                    retired = self._same_context(self._dynamic_context_snapshot(context, reserved=reserved), current)
                    if retired:
                        actor.observation = None
                        actor.state = "HOLD"
                if retired:
                    observed.release()
                return "NO_LEASE"
            if not actor._current_observation(observed, retry_busy=True):
                return "STALE_FRAME"
        except (OSError, ValueError) as error:
            # A failed status read is transient only while the same publication is still retained.
            if not _transient_context_read(error):
                return "NO_LEASE"
            with self.lock:
                after = self._dynamic_context_snapshot(context, reserved=reserved)
            return after if isinstance(after, str) else "HOLD" if self._same_context(after, current) else "STALE_FRAME"
        except AttributeError:
            # Close can release the session or allocation during unlocked native I/O.
            if not actor.closing.is_set():
                raise
            return "NO_LEASE"
        with self.lock:
            after = self._dynamic_context_snapshot(context, reserved=reserved)
        return after if isinstance(after, str) else True if self._same_context(after, current) else "STALE_FRAME"

    def _has_lease(self, request, identity, *, saved=None):
        if not isinstance(identity, LaneIdentity) or (request["op"] == SESSION_LIST and not _unbound(request)):
            return False
        if saved is not None and self.replay_unbound is not None and _unbound(request):
            return self.replay_unbound(identity, request, saved)
        with self.authority(identity, deepcopy(request)) as grant:
            if not _admitted(grant, request, identity):
                return False
            return (saved is None or request["op"] != OBSERVE or self.replay_observation is None
                    or self.replay_observation(request, saved))

    def _serialization(self, request, identity):
        if self.serialize_request is not None:
            return self.serialize_request(request, identity)
        return self.serialize() if self.serialize is not None else nullcontext()

    def _dispatch(self, request, identity):
        try:
            sha = digest(canonical(request))
        except ValueError:
            raise InvalidRequest(-32602) from None
        with self._serialization(request, identity) as available:
            if isinstance(available, Outcome):
                return _reply(request, sha, available)
            if not self._has_lease(request, identity):
                return _reply(request, sha, Outcome(False, "NO_LEASE"))
            request_id, op = request["request_id"], request["op"]
            claim = self.requests.claim(request_id, sha)
            polling = (op == WAIT_VERIFY and isinstance(claim, dict)
                       and claim["result"].get("status") == "pending")
            closed_recovery = (claim == "UNCERTAIN_OUTCOME" and op == SESSION_CLOSE and not request["dry_run"]
                               and self.closed is not None and self.closed())
            if isinstance(claim, dict) and not polling:
                if not claim["ok"] or self._has_lease(request, identity, saved=claim):
                    if op == WAIT_VERIFY and self.replay_verification is not None:
                        return self.replay_verification(claim)
                    return claim
                return _reply(request, sha, Outcome(False, "NO_LEASE"))
            if claim is not None and not polling and not closed_recovery:
                return _reply(request, sha, Outcome(False, claim))
            return self._execute_claim(request, identity, sha, pending=claim if polling else None)

    def _execute_claim(self, request, identity, sha, *, pending=None, admitted=None):
        request_id, op = request["request_id"], request["op"]
        if request["dry_run"]:
            outcome = _hold(op, "dry_run", "submit_new_request")
        elif not (self._has_lease(request, identity) if admitted is None else admitted):
            outcome = Outcome(False, "NO_LEASE")
        else:
            try:
                outcome = self.handlers[op](request, identity)
            except Exception:
                outcome = Outcome(False, "UNCERTAIN_OUTCOME")
            else:
                observed = ({"result": outcome.result, _OBSERVATION_EXPIRY: outcome.expires_ns}
                            if op == OBSERVE and outcome.ok else None)
                if op in {OBSERVE, WAIT_VERIFY} and not self._has_lease(request, identity, saved=observed):
                    outcome = Outcome(False, "NO_LEASE")
        reply = _reply(request, sha, outcome)
        if pending is not None:
            self.requests.finish_wait(request_id, sha, pending, reply)
        else:
            self.requests.complete(request_id, sha, reply)
        return reply


def open_args(request):
    return _open_args("browser" if request.profile.kind == "browser" else "app")


def _open_args(kind):
    return {"site_group": "standpoint", "kind": kind,
            "browser": "google-chrome", "pace": {"min_interval_ms": 0}, "risk_ceiling": "prepare"}


def binding_context(result):
    return {"session_id": result["session_id"], "incarnation": result["incarnation"],
            "display_endpoint": result["display"], "capsule_id": result["capsule_id"],
            "authority_epoch": result["lease"]["authority_epoch"],
            "control_epoch": result["control_lease"]["control_epoch"]}


def _session_context(request):
    return {key: request["context"][key] for key in SESSION_CONTEXT}


def _removal_proven(receipt):
    return (receipt.get("owned_objects_absent") is True and receipt.get("viewer_removed") is True
            and receipt.get("stop_errors") == [] and not receipt.get("cleanup_error")
            and not receipt.get("viewer_cleanup_error")
            and all(isinstance(row, dict) and type(row.get("returncode")) is int
                    for row in receipt.get("host_exit", ()))
            and (not receipt.get("open_started") or (receipt.get("open_attempt") or {}).get("outcome") == "refused"
                 or (receipt.get("stop") or {}).get("removed_verified") is True))


@dataclass
class Cycle:
    identity: str = field(default_factory=lambda: uuid4().hex)
    observed: threading.Event = field(default_factory=threading.Event)
    publication_ready: threading.Event = field(default_factory=threading.Event)
    released: threading.Event = field(default_factory=threading.Event)
    cancelled: threading.Event = field(default_factory=threading.Event)
    finished: threading.Event = field(default_factory=threading.Event)
    observation: object = None
    issued_capture: object = None
    supplied: SuppliedDecision | None = None
    grounded_claim: tuple[bytes, str] | None = None
    native_reply: bytes | None = None
    receipt: dict | None = None
    terminal: dict | None = None
    native_evidence: tuple = ()
    evidence: tuple = ()
    code: str = "UNCERTAIN_OUTCOME"
    proposed: bool = False
    retired: bool = False
    observation_scale: float = 1.0
    expires_ns: int | None = None
    publishing: bool = False
    published_request: str | None = None
    target_context: dict | None = None
    verification: dict | None = None
    settled_epoch: int | None = None

    @property
    def program(self):
        return self.observation is not None and self.observation.capture.program is not None


class _ControlRegistry:
    evidence_invalid = False
    records_ready = True
    directory_identity = None

    def _register(self, state, *, provisioned, viewer=False, external_decisions=False):
        handlers = {}
        if provisioned:
            handlers = {
                SESSION_OPEN: self._open, SESSION_LIST: self._list, SESSION_CLOSE: self._close,
                OBSERVE: self._observe, PROPOSE: self._propose, WAIT_VERIFY: self._verify,
            }
            if viewer:
                handlers.update({WINDOW_SUMMON: self._window, WINDOW_DISMISS: self._window})
        requests = RequestStore(state / "requests.sqlite", namespace=self.identity.agent_instance)
        self.images = ObservationEvidence(self.records, self.identity, directory_identity=self.directory_identity)
        self.dispatcher = Dispatcher(requests, authority=self._authority,
                                     handlers=handlers, serialize=getattr(self, "serialized", None),
                                     serialize_request=getattr(self, "_serialize_request", None),
                                     replay_unbound=getattr(self, "_replay_unbound", None),
                                     replay_observation=getattr(self, "_replay_observation", None),
                                     replay_verification=getattr(self, "_replay_verification", None),
                                     closed=self._closed,
                                     observation_image=self.images.read_image, provisioned=provisioned,
                                     external_decisions=external_decisions,
                                     facade_live=getattr(self, "_action_context_live", None))

    @property
    def manifest(self):
        return self.dispatcher.manifest

    def _ok(self, result=None, *, evidence=(), expires_ns=None):
        return Outcome(True, "OK", result or {}, evidence, expires_ns=expires_ns)

    def _closed(self):
        return False

    def _deny(self, code, *, evidence=()):
        return Outcome(False, code, evidence=evidence)

    def _evidence(self, value):
        from standpoint.cli import _directory_fd, _publish_bytes, _require_same_directory

        data = json_bytes(value)
        digest = hashlib.sha256(data).hexdigest()
        name = f"{digest}.json"
        path = self.records / name
        if not self.records_ready:
            self.records.mkdir(mode=0o700, exist_ok=True)
            with _directory_fd(self.records.parent) as parent:
                os.fsync(parent)
            self.records_ready = True
        with _directory_fd(self.records) as fd:
            require(self.directory_identity is None or os.path.samestat(self.directory_identity, os.fstat(fd)),
                    "resident lane directory changed")
            try:
                _publish_bytes(path, data, directory_fd=fd)
            except FileExistsError:
                current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                require(stat.S_ISREG(current.st_mode), "invalid existing evidence file")
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as file:
                    require(os.path.samestat(current, os.fstat(file.fileno()))
                            and file.read(len(data) + 1) == data, "evidence digest collision")
                os.fsync(fd)
                _require_same_directory(self.records, fd)
        return ({"path": name, "sha256": digest},)

    def _invalidate_evidence(self):
        self.evidence_invalid = True

    def _describe(self, value):
        try:
            return self._evidence(value)
        except wire.WireError:
            self._invalidate_evidence()
        except OSError:
            if self.directory_identity is not None:
                try:
                    same = os.path.samestat(self.directory_identity, self.records.stat(follow_symlinks=False))
                except OSError:
                    same = False
                if not same:
                    self._invalidate_evidence()
        return ()


class BoundControl(_ControlRegistry):
    """A private endpoint with one host grant and one input lease."""

    authority_revoked = False

    def __init__(self, state, *, request=None, open_run=None, close_run=None, release_run=None, view=None,
                 private_view=False, perform_step=None, settled=None, records=None, identity=None):
        self.request, self.records = request, records or state
        self.records_ready = records is None
        self.open_run, self.close_run, self.release_run = open_run, close_run, release_run
        self.view, self.private_view = view, private_view
        self.perform_step, self.settled = perform_step, settled
        self.identity = identity or LaneIdentity("agent", f"standpoint-{uuid4().hex}")
        self.lock = threading.RLock()
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="standpoint-input")
        self.use = self.session = self.lease = self.closed_lease = self.cycle = None
        # The native control epoch this lease expects: its own dispatches advance it, a HUMAN take or return does not.
        self.expected_epoch = None
        self.closed_evidence = ()
        self.fenced_cleanup = False
        self.fenced_observation = None
        self.completed = {}
        self.opened = self.stopping = self.closing = False
        self.input_unsettled = False
        self._register(state, provisioned=request is not None, viewer=view is not None, external_decisions=True)

    def _action_context_live(self, context, check_native):
        with self.lock:
            cycle, lease = self.cycle, self.lease
            binding = context.binding
            if self.evidence_invalid:
                # The lane cannot substantiate a runtime state after evidence integrity is lost.
                return False
            if (context.identity != self.identity or self.stopping or self.closing or self.authority_revoked
                    or self.closed_lease is not None or lease is None
                    or not replace(lease, control_epoch=binding["control_epoch"]).admits(
                        {"context": binding}, context.identity)):
                return "NO_LEASE"
            if self.input_unsettled:
                return "INPUT_UNCERTAIN"
            if (context.spent or cycle is None or cycle.retired or cycle.proposed
                    or cycle.observation is None or cycle.published_request is None
                    or cycle.expires_ns != context.expires_ns or context.expires_ns is None
                    or observation_remaining_ns(context.expires_ns) <= 0
                    or cycle.observation.identity != binding["observation_id"]
                    or lease.control_epoch != binding["control_epoch"]):
                return "STALE_FRAME"
            if not check_native:
                return True
            try:
                status = self._status()
                if status.get("input_fenced") is True:
                    return "INPUT_UNCERTAIN"
                self._track_custody(status)
            except (OSError, ValueError, KeyError, TypeError) as error:
                return "HOLD" if _transient_context_read(error) else "NO_LEASE"
            if self.authority_revoked or status["holder"] != "ai" or status["control_epoch"] != self.expected_epoch:
                return "NO_LEASE"
            try:
                if self._publication_current(cycle, status):
                    return True
            except (OSError, ValueError, KeyError, TypeError) as error:
                if _transient_context_read(error):
                    return "HOLD"
            self._retire_unproposed()
            return "STALE_FRAME"

    @property
    def reusable(self):
        return not self.evidence_invalid and not self.input_unsettled

    def _closed(self):
        with self.lock:
            return self.closed_lease is not None

    def _invalidate_evidence(self):
        with self.lock:
            super()._invalidate_evidence()

    def shutdown(self):
        with self.lock:
            self.stopping = True
            if self.cycle is not None:
                self.cycle.cancelled.set()
            self._retire_unproposed()
        self.pool.shutdown(wait=True)

    def _retire_unproposed(self):
        cycle = getattr(self, "cycle", None)
        if cycle is not None and not cycle.proposed:
            cycle.retired = True
            cycle.cancelled.set()
            cycle.released.set()
            cycle.publication_ready.set()

    def _grant(self, identity, request):
        if self.stopping:
            return None
        op = request["op"]
        if _unbound(request):
            allowed = identity == self.identity and (op != SESSION_OPEN or self.closed_lease is None)
            return self.request is not None and allowed
        if identity != self.identity:
            return None
        lease = self._request_lease(request)
        if isinstance(lease, ControlLease) and not lease.admits(request, identity):
            return None
        if op == SESSION_CLOSE:
            # Closing retires this lane's own session: a retired session or a HUMAN take never strands it.
            return lease
        if self.closed_lease is not None or self.lease is None or self.closing or self.evidence_invalid:
            return None
        if self._live(request, track=True):
            return lease
        if op == WAIT_VERIFY and self.authority_revoked:
            cycle = self._verification_cycle(request)
            if cycle is not None and cycle.receipt is not None:
                return lease
        if op != WAIT_VERIFY:
            self._retire_unproposed()
        return None

    def _request_lease(self, request):
        lease = self.lease
        cycle = self._verification_cycle(request) if request["op"] == WAIT_VERIFY else None
        if isinstance(lease, ControlLease) and cycle is not None and cycle.target_context is not None:
            return replace(lease, control_epoch=cycle.target_context["control_epoch"])
        return lease

    def _replay_verification(self, reply):
        with self.lock:
            if self.stopping or self.evidence_invalid:
                return _reply(reply, reply["effective_request_sha256"], self._deny("NO_LEASE"))
            if self.authority_revoked or reply["op"] == PROPOSE:
                return dict(reply, result=_past_result(reply["result"]))
            return reply

    def _verification_cycle(self, request):
        context = request["context"]
        observed = context.get("observation_id")
        cycle = self.cycle
        if cycle is None or cycle.observation is None or cycle.observation.identity != observed:
            cycle = self.completed.get(observed)
        if (cycle is None or not cycle.proposed or cycle.observation is None
                or cycle.observation.identity != observed):
            return None
        if cycle.target_context is None:
            if self.lease is None or not self.lease.admits(request, self.identity):
                return None
        elif cycle.target_context != context:
            return None
        proposal_id = request.get("args", {}).get("proposal_id")
        return cycle if proposal_id is None or (cycle.supplied and proposal_id == cycle.supplied.proposal_id) else None

    def _replay_observation(self, request, saved):
        with self.lock:
            expires_ns = saved.get(_OBSERVATION_EXPIRY)
            if type(expires_ns) is not int or observation_remaining_ns(expires_ns) <= 0:
                return False
            if self.input_unsettled:
                status = self._status()
                self._track_custody(status)
                return (not self.authority_revoked and status["holder"] == "ai"
                        and self.fenced_observation == (request["request_id"], saved["result"].get("observation_id"),
                                                        status["control_epoch"], expires_ns))
            cycle = self.cycle
            return (cycle is not None and cycle.published_request == request["request_id"]
                    and cycle.expires_ns == expires_ns and not cycle.proposed and not cycle.retired
                    and self._current(cycle))

    def _replay_unbound(self, identity, request, saved):
        with self.lock:
            if self._grant(identity, request) is not True:
                return False
            result = saved["result"]
            if request["op"] == SESSION_LIST:
                current = self._list(request, identity)
                return current.ok and current.result == result
            if (self.lease is None or self.closed_lease is not None
                    or result["session_id"] != self.lease.session_id):
                return False
            if result["state"] == "AGENT":
                return self._live(request, track=True)
            if result["state"] != "HUMAN":
                return False
            try:
                status = self._status()
                self._track_custody(status)
                return status["holder"] == "human"
            except (wire.WireError, ValueError, KeyError, TypeError, OSError):
                return False

    def _status(self):
        status = native_status(self.session)
        binding = getattr(getattr(self, "use", None), "binding", None)
        require(isinstance(status, dict) and status.get("session") == self.session.id
                and (binding is None or status.get("host") == binding.capsule_generation)
                and wire.positive(status.get("control_epoch")), "foreign native status")
        return status

    def _track_custody(self, status):
        returned = status.get("human_return")
        if (status["holder"] in {"human", "fenced"} or isinstance(returned, dict)
                and wire.positive(returned.get("take_epoch")) and wire.positive(self.expected_epoch)
                and returned["take_epoch"] > self.expected_epoch):
            self.authority_revoked = True
        if self.authority_revoked or status["holder"] == "draining":
            self.fenced_observation = None
            if self.cycle is not None:
                self.cycle.cancelled.set()
            self._retire_unproposed()

    def _live(self, request, *, track=False):
        """Check native custody for this lease and optionally record the status witness."""
        try:
            status = self._status()
        except (wire.WireError, ValueError, KeyError, TypeError, OSError):
            return False
        if track:
            self._track_custody(status)
        if self.authority_revoked or status.get("holder") != "ai" or not wire.positive(self.expected_epoch):
            return False
        epoch = status["control_epoch"]
        op = request["op"]
        cycle = self._verification_cycle(request) if op == WAIT_VERIFY else None
        if op == PROPOSE:
            previous = self.completed.get(request["context"].get("observation_id"))
            if previous is not None and previous.settled_epoch is not None and previous.settled_epoch != epoch:
                return False
        if cycle is not None and cycle.settled_epoch is not None:
            return cycle.settled_epoch == epoch == self.expected_epoch
        if (cycle is not None and cycle.target_context is not None
                and cycle.target_context["control_epoch"] != self.expected_epoch):
            return False
        if epoch == self.expected_epoch:
            return True
        if self.input_unsettled and op in {OBSERVE, PROPOSE}:
            return True  # Observation remains scoped, and propose reports the input fence.
        if epoch < self.expected_epoch or op != WAIT_VERIFY:
            return False
        if cycle is None:
            return False
        capture = cycle.observation.capture
        if (status.get("host"), self.session.id, self.expected_epoch) != (
                capture.publication.capsule_generation, capture.publication.surface_id, capture.publication.control_epoch):
            return False
        if self.input_unsettled and cycle.finished.is_set():
            return True  # Replay the fenced result under the original context.
        # A pending or unknown report grants no successor authority.
        if cycle.receipt is None:
            return not cycle.finished.is_set()
        terminal = cycle.receipt.get("reply", {}).get("terminal")
        if not isinstance(terminal, dict):
            return terminal is None and self.input_unsettled
        if terminal.get("status") == "unknown":
            return self.input_unsettled
        if not cycle.program:
            ack = terminal.get("ack") or {}
            return epoch == capture.publication.control_epoch + 1 == ack.get("control_epoch")
        try:
            proposal = cycle.receipt["proposal"]
            require(proposal["decision"]["observation"] == cycle.observation.identity, "foreign Program claim")
            joined, _ = _program_terminal(cycle.issued_capture or capture, terminal, proposal,
                                          self.use.owned.metadata["binding"])
        except (ValueError, KeyError, TypeError):
            return False
        return joined["control_epoch"] == epoch

    @contextmanager
    def _authority(self, identity, request):
        with self.lock:
            grant = self._grant(identity, request)
        yield grant

    def _matches(self, identity, request):
        lease = self._grant(identity, request)
        return isinstance(lease, ControlLease) and lease.admits(request, identity)

    def _open(self, request, identity):
        with self.lock:
            if self._grant(identity, request) is not True:
                return self._deny("NO_LEASE")
            if self.opened:
                return self._deny("PROFILE_IN_USE")
            if request["args"] != open_args(self.request):
                return self._deny("DEFAULT_PROFILE_REFUSED")
            self.opened = True
            try:
                self.use = self.open_run()
                self.session = self.use.session
                binding = self.use.binding
                native = {"pid": self.use.window["pid"], "xid": binding.window_id, "witness": self.session.id}
                # Project live custody after setup instead of the initial binding literal.
                status = self._status()
                require(status["holder"] == "ai", "native custody is not held by the agent")
                epoch = self.expected_epoch = status["control_epoch"]
                self.lease = ControlLease(
                    binding.run_id, binding.surface_id, f"display:{binding.surface_id}", epoch,
                    identity.agent_instance, "agent", epoch, binding.capsule_generation)
                result = {
                    "schema": SESSION, "session_id": binding.run_id, "kind": request["args"]["kind"],
                    "site_group": request["args"]["site_group"], "profile_id": self.request.profile.profile_id,
                    "display": self.lease.display_endpoint, "backend": "vision", "cdp_allowed": False,
                    "state": "AGENT", "lease": {"authority_epoch": self.lease.authority_epoch,
                                                 "holder": identity.agent_instance},
                    "control_lease": {key: getattr(self.lease, key)
                                      for key in ("holder", "holder_kind", "control_epoch")},
                    "window": native, "capsule_id": self.lease.capsule_id, "incarnation": self.lease.incarnation,
                    "pace": request["args"]["pace"], "risk_ceiling": request["args"]["risk_ceiling"],
                    **({"browser": request["args"]["browser"]} if self.request.profile.kind == "browser" else {}),
                }
                return self._ok(result)
            except BaseException as error:
                receipt = None
                self.input_unsettled |= isinstance(error, UnsettledAction)
                try:
                    if self.close_run is not None:
                        receipt = self.close_run()
                        self.input_unsettled |= bool(receipt.get("input_unsettled"))
                        if self.release_run is not None and self.reusable and _removal_proven(receipt):
                            self.release_run()
                except Exception as cleanup_error:
                    if receipt is not None:
                        receipt.setdefault("cleanup_error", str(cleanup_error))
                finally:
                    self.use = self.session = self.lease = None
                if isinstance(error, Exception):
                    return self._deny("HUMAN_NEEDED")
                raise

    def _list(self, request, identity):
        with self.lock:
            if self._grant(identity, request) is not True:
                return self._deny("NO_LEASE")
            sessions = []
            if self.lease is not None:
                if self.closed_lease or self.fenced_cleanup:
                    state = "CLOSED"
                else:
                    try:
                        status = self._status()
                    except (wire.WireError, ValueError, KeyError, TypeError, OSError):
                        return _hold("session_list", "session_status_unavailable", "retry_session_list",
                                     retry_after_ms=50)
                    self._track_custody(status)
                    holder = status["holder"]
                    # AGENT means this lease still authorizes input at the current native epoch.
                    state = ("INPUT_UNCERTAIN" if holder == "ai" and self.input_unsettled
                             else "BUSY" if holder == "ai" and not self.authority_revoked
                             and self.cycle is not None and self.cycle.proposed
                             else "AGENT" if holder == "ai" and not self.authority_revoked
                             and status["control_epoch"] == self.expected_epoch
                             else "HUMAN" if holder == "human" else None)
                if not state:
                    return _hold("session_list", "custody_unconfirmed", "retry_session_list", retry_after_ms=50)
                sessions.append({"session_id": self.lease.session_id, "state": state})
            return self._ok({"sessions": sessions})

    def _close(self, request, identity):
        with self.lock:
            if not self._matches(identity, request):
                return self._deny("NO_LEASE")
            if self.closed_lease is not None:
                return self._ok(evidence=self.closed_evidence)
            if self.fenced_cleanup:
                return self._deny("INPUT_UNCERTAIN", evidence=self.closed_evidence)
            self._retire_unproposed()
            if self.cycle is not None and not self.cycle.finished.is_set():
                return _hold("session_close", "proposal_pending", "wait_verify", retry_after_ms=50,
                             evidence=self.cycle.native_evidence)
            self.closing = True
            receipt = self.close_run()
            evidence = self._describe(receipt)
            if not _removal_proven(receipt) or self.evidence_invalid:
                return self._deny("HUMAN_NEEDED", evidence=evidence)
            if not self.reusable or receipt.get("input_unsettled"):
                self.closed_evidence = evidence
                self.fenced_cleanup = True
                return self._deny("INPUT_UNCERTAIN", evidence=evidence)
            if self.release_run is not None:
                try:
                    self.release_run()
                except (wire.WireError, OSError):
                    return self._deny("HUMAN_NEEDED", evidence=evidence)
            self.closed_evidence = evidence
            self.closed_lease = self.lease
            return self._ok(evidence=evidence)

    def _window(self, request, identity):
        with self.lock:
            if not self._matches(identity, request):
                return self._deny("NO_LEASE")
            if self.view is None or (identity.caller != "operator" and not self.private_view):
                return self._deny("host_window_unavailable")
            if self.cycle is not None and not self.cycle.finished.is_set() and identity.caller != "operator":
                return _hold("window", "proposal_pending", "wait_verify", retry_after_ms=50)
            try:
                return self._ok(self.view(request["op"] == WINDOW_SUMMON))
            except (wire.WireError, OSError, ValueError):
                return self._deny("host_window_unavailable")

    @staticmethod
    def _cycle_record(cycle, phase):
        record = {"cycle_id": cycle.identity, "phase": phase, "planner_calls": [],
                  "observation_id": cycle.observation.identity if cycle.observation is not None else None,
                  "native_receipt": cycle.receipt}
        if supplied := cycle.supplied:
            record.update(proposal_id=supplied.proposal_id, decision_sha256=supplied.sha256,
                          effective_request_sha256=supplied.request_sha256)
        return record

    def _native(self, cycle, receipt):
        cycle.receipt = receipt
        cycle.native_evidence = self._describe(self._cycle_record(cycle, "native"))

    def _terminal(self, cycle, trace, *, capture=None):
        """Publish the native terminal of possibly delivered input before its effect is verified."""
        terminal = trace["reply"]["terminal"]
        with self.lock:
            if cycle is not None:
                cycle.issued_capture = capture
                cycle.native_reply = canonical(trace["reply"])
                cycle.receipt = trace
            if terminal.get("status") == "unknown":
                self.input_unsettled = True
            if terminal["dispatch_count"] == 0:
                return
        self._native(cycle, trace)

    def _run_cycle(self, cycle):
        def persist(body, expected_digest):
            submitted = canonical(body)
            cycle.supplied.persist(body, expected_digest)
            with self.lock:
                cycle.grounded_claim = (submitted, expected_digest)

        def receive(observation):
            with self.lock:
                cycle.observation = observation
                cycle.observed.set()
            cycle.publication_ready.wait(observation_lifetime(cycle.observation_scale))
            with self.lock:
                if cycle.expires_ns is None:
                    if self.cycle is cycle:
                        self._retire_unproposed()
                    return None
            remaining = max(0, observation_remaining_ns(cycle.expires_ns)) / 1e9
            cycle.released.wait(remaining)
            with self.lock:
                if cycle.supplied is not None:
                    return replace(cycle.supplied, decision=deepcopy(cycle.supplied.decision), persist=persist)
                if self.cycle is cycle:
                    self._retire_unproposed()
                return None

        self.use.on_terminal = lambda trace, capture: self._terminal(cycle, trace, capture=capture)
        result = error = None
        try:
            source = ExternalDecisionSource(receive)
            if self.perform_step is not None:
                with self.use.decision_scope(source, cycle.cancelled):
                    result = self.perform_step()
            else:
                result = self.use.step(self.request.task, source=source, cancellation=cycle.cancelled)
            require(result is not None, "direct decision did not settle")
            if self.settled is not None and not isinstance(result, AlreadySatisfied):
                self.settled()
        except BaseException as exc:
            error = exc
        finally:
            self.use.on_terminal = None
            self._finish_cycle(cycle, result, error)

    @staticmethod
    def _cycle_terminal(cycle, trace):
        reply = trace.get("reply")
        terminal = reply.get("terminal") if isinstance(reply, dict) else None
        if cycle.supplied is None:
            return terminal
        if terminal is None or cycle.grounded_claim is None:
            return None
        try:
            submitted, expected_digest = cycle.grounded_claim
            proposal = trace["proposal"]
            if canonical(proposal) != submitted or canonical(reply) != cycle.native_reply:
                return None
            decision = proposal["decision"]
            capture = cycle.issued_capture or cycle.observation.capture
            publication, frame = capture.publication, capture.frame.frame_id
            if ((proposal["proposal_id"], decision["observation"], proposal["run"], proposal["host"],
                 proposal["session"], proposal["frame"], proposal["target"]) !=
                    (cycle.supplied.proposal_id, cycle.observation.identity, publication.run_id,
                     publication.capsule_generation, publication.surface_id, frame, frame)):
                return None
            action = decision["action"]
            expected = dict(cycle.supplied.decision["action"])
            if expected["kind"] == "click":
                for axis in ("x", "y"):
                    if type(action[axis]) is not int:
                        return None
                    if expected[axis] is None:
                        expected[axis] = action[axis]
            elif expected["kind"] == "key":
                expected["keysym"] = expected["keysym"].lower()
            if canonical(action) != canonical(expected):
                return None
            return validate_proposal_reply(reply, proposal, expected_digest=expected_digest)
        except (AttributeError, ValueError, KeyError, TypeError):
            return None

    @staticmethod
    def _matches_grounded_action(result, trace):
        if not isinstance(result, ActionEvidence) or result.native_receipt != trace:
            return False
        try:
            grounded = _wire_action(trace["proposal"]["decision"]["action"])
            issued = result.proposal.action
            return type(grounded) is type(issued) and canonical(asdict(grounded)) == canonical(asdict(issued))
        except (ValueError, KeyError, TypeError):
            return False

    def _finish_cycle(self, cycle, result, error):
        joined_epoch = None
        unsettled, verified_result = self.input_unsettled, False
        try:
            already_satisfied = isinstance(result, AlreadySatisfied)
            if already_satisfied:
                require(result.observation == cycle.observation and cycle.receipt is None,
                        "foreign already satisfied observation")
                result = None
            trace = cycle.receipt or getattr(error, "trace", None) or {}
            if trace:
                cycle.receipt = trace
            terminal = self._cycle_terminal(cycle, trace)
            verified_result = result is not None and result.verification.effect_verified is True
            proof = None
            if verified_result and cycle.supplied is not None:
                verified_result = terminal is not None and self._matches_grounded_action(result, trace)
            if verified_result and not unsettled:
                trace = result.native_receipt
                proposal = trace["proposal"]
                fresh = self.use.goal_capture if self.use.goal_visible else self.use.latest
                issued = cycle.issued_capture or cycle.observation.capture
                require(trace == cycle.receipt and result.observation == cycle.observation
                        and proposal["decision"]["observation"] == cycle.observation.identity
                        and (cycle.supplied is None or proposal["proposal_id"] == cycle.supplied.proposal_id)
                        and fresh is not None and fresh.frame == result.verification.frame,
                        "unverified cycle result")
                if cycle.supplied is not None:
                    require(isinstance(result, ActionEvidence) and result.dispatch.frame == issued.frame
                            and result.proposal.proposal_id == cycle.supplied.proposal_id
                            and result.proposal.observation.observation_id == cycle.observation.identity,
                            "foreign action evidence")
                    wire.verify_settlement(issued.frame.binding, result.proposal, result.dispatch, result.verification)
                joined = self.use._join_terminal(issued, trace["reply"]["terminal"], proposal, fresh=fresh)
                joined_epoch = joined.publication.control_epoch
                if cycle.supplied is not None:
                    action = proposal["decision"]["action"]
                    proof = _EffectProof(result.effect, action["kind"], action.get("element_id") or proposal["target"],
                                         issued.frame.frame_id, fresh.frame.frame_id)
            joined_delivery = joined_epoch is not None or (
                cycle.supplied is not None and cycle.issued_capture is not None and trace.get("delivery_joined") is True)
            delivery = delivery_evidence(terminal, joined=joined_delivery,
                                         attempted=bool(trace) or isinstance(error, UnsettledAction))
            if cycle.supplied is not None:
                goal = result.goal_status if proof is not None else "not_evaluated"
                if goal == "verified" and error is not None:
                    goal = "unverified"
                cycle.verification = verification_result(
                    cycle.supplied.proposal_id, cycle.observation.identity, delivery, proof=proof,
                    goal=goal, already_satisfied=already_satisfied,
                    region_changed=((terminal or {}).get("effect") or {}).get("region_changed") is True)
                verified_result = cycle.verification["status"] == "settled"
            unsettled |= not verified_result and (isinstance(error, UnsettledAction)
                                                   or delivery["status"] != "not_sent")
            cycle.code = ("INPUT_UNCERTAIN" if unsettled else
                          "REFUSED" if delivery.get("native_terminal") == "refused" else
                          "HUMAN_NEEDED" if error is not None else "OK")
            capture = self.use.goal_capture
            record = self._cycle_record(cycle, "finished")
            record.update(goal_visible=self.use.goal_visible, proposed=cycle.proposed, retired=cycle.retired,
                          proposal=asdict(result.proposal) if result else None,
                          dispatch=asdict(result.dispatch) if result else None,
                          verification=asdict(result.verification) if result else None,
                          effect=result.effect if result else None,
                          goal_frame=asdict(capture.frame) if capture else None,
                           settled=cycle.code == "OK", verification_result=cycle.verification)
            if error is not None:
                record.update(error_class=type(error).__name__, error=str(error))
            cycle.terminal = record
            cycle.evidence = self._describe(record)
        except Exception:
            if verified_result or cycle.terminal is None:
                cycle.code = "UNCERTAIN_OUTCOME"
                unsettled |= cycle.receipt is not None
        finally:
            with self.lock:
                if verified_result and not unsettled and error is None:
                    try:
                        require(joined_epoch is not None and cycle.evidence and not self.evidence_invalid
                                 and not self.closing and not self.stopping and not cycle.cancelled.is_set(),
                                 "completion authority unavailable")
                        status = self._status()
                        self._track_custody(status)
                        issued = cycle.observation.capture.publication
                        require(not self.authority_revoked and status["holder"] == "ai"
                                and (status.get("host"), self.session.id, self.expected_epoch) ==
                                    (issued.capsule_generation, issued.surface_id, issued.control_epoch)
                                and status["control_epoch"] == joined_epoch, "lease changed before completion")
                        if isinstance(self.lease, ControlLease):
                            self.lease = replace(self.lease, control_epoch=joined_epoch)
                        self.expected_epoch = joined_epoch
                        cycle.settled_epoch = joined_epoch
                    except (wire.WireError, OSError, ValueError, KeyError, TypeError):
                        cycle.code, unsettled = "UNCERTAIN_OUTCOME", True
                self.input_unsettled |= unsettled
                if cycle.proposed and cycle.observation is not None:
                    self.completed[cycle.observation.identity] = cycle
                if self.cycle is cycle:
                    self.cycle = None
                cycle.finished.set()
                cycle.observed.set()

    def _finished_outcome(self, cycle):
        if not cycle.evidence and cycle.terminal is not None:
            cycle.evidence = self._describe(cycle.terminal)
        evidence = cycle.evidence or cycle.native_evidence
        if self.evidence_invalid:
            return self._deny("HUMAN_NEEDED", evidence=evidence)
        result = dict(cycle.verification or {})
        if cycle.code == "OK":
            if cycle.settled_epoch is not None and not self.authority_revoked:
                result["next_context"] = {key: getattr(self.lease, key) for key in SESSION_CONTEXT}
                result["next_context"]["control_epoch"] = cycle.settled_epoch
            return self._ok(result, evidence=evidence)
        if result and cycle.code in {"INPUT_UNCERTAIN", "REFUSED"}:
            return Outcome(True, cycle.code, result, evidence)
        return self._deny(cycle.code, evidence=evidence)

    def _publication_current(self, cycle, status):
        capture = cycle.observation.capture
        return ((cycle.expires_ns is None or observation_remaining_ns(cycle.expires_ns) > 0)
                and status["control_epoch"] == capture.publication.control_epoch
                and (capture.program is None or self.use.current(capture)))

    def _current(self, cycle):
        """Admit only while the host still grants AI custody at the observed control epoch."""
        try:
            status = self._status()
            self._track_custody(status)
            current = (not self.authority_revoked
                       and status["holder"] == "ai"
                       and status["control_epoch"] == self.expected_epoch
                       and self._publication_current(cycle, status))
        except (wire.WireError, ValueError, KeyError, TypeError, OSError):
            current = False
        if not current:
            self._retire_unproposed()
        return current

    def _observe(self, request, identity):
        with self.lock:
            if not self._matches(identity, request) or identity.caller != "agent":
                return self._deny("NO_LEASE")
            if self.input_unsettled:
                return self._observe_fenced(request)
            previous = self.cycle
            if previous is not None and (previous.published_request is not None or previous.retired):
                if previous.proposed:
                    return _hold("observe", "proposal_pending", "wait_verify", retry_after_ms=50)
                self._retire_unproposed()
            else:
                previous = None
        if previous is not None and not previous.finished.wait(WAIT_SECONDS):
            return _hold("observe", "previous_capture_pending", "observe", retry_after_ms=50)
        with self.lock:
            if not self._matches(identity, request) or identity.caller != "agent":
                return self._deny("NO_LEASE")
            if self.input_unsettled:
                return self._observe_fenced(request)
            if self.use.goal_visible:
                return _hold("observe", "goal_already_visible", "inspect_session")
            if self.cycle is None:
                cycle = Cycle(observation_scale=_request_scale())
                self._describe(self._cycle_record(cycle, "observing"))
                if self.evidence_invalid:
                    return self._deny("HUMAN_NEEDED")
                self.cycle = cycle
                self.pool.submit(self._run_cycle, cycle)
            else:
                cycle = self.cycle
                if cycle.proposed or cycle.retired or cycle.publishing or cycle.published_request is not None:
                    return _hold("observe", "capture_unavailable", "observe", retry_after_ms=50)
            cycle.publishing = True
        try:
            return self._publish_observation(cycle, request, identity)
        except Exception:
            with self.lock:
                if self.cycle is cycle:
                    self._retire_unproposed()
            raise
        finally:
            with self.lock:
                cycle.publishing = False

    def _observe_fenced(self, request):
        frame = self.session.capture()
        meta = None
        try:
            meta, _, description = describe_native_frame(frame)
            status = self._status()
            require(status["holder"] == "ai" and (meta["host"], meta["session"], meta["control_epoch"]) ==
                    (status["host"], self.session.id, status["control_epoch"]), "foreign fenced observation")
            kind = "browser" if self.request.profile.kind == "browser" else "program"
            result = public_observation(_session_context(request), uuid4().hex, meta, frame, self.images,
                                        kind=kind, input_available=False)
            evidence = self._describe(description)
            if self.evidence_invalid:
                return self._deny("HUMAN_NEEDED")
            expires_ns = observation_expiry(_request_scale())
            self.fenced_observation = (request["request_id"], result["observation_id"], meta["control_epoch"], expires_ns)
            return self._ok(result, evidence=evidence, expires_ns=expires_ns)
        finally:
            cancel_native_frame(self.session, frame, meta)

    def _publish_observation(self, cycle, request, identity):
        ready = cycle.observed.wait(WAIT_SECONDS)
        with self.lock:
            if not self._matches(identity, request):
                return self._deny("NO_LEASE")
            if not ready:
                return _hold("observe", "capture_pending", "observe", retry_after_ms=50)
            if cycle.finished.is_set():
                return (_hold("observe", "cycle_finished", "inspect_session") if cycle.code == "OK"
                        else self._finished_outcome(cycle))
            if cycle.retired or not self._current(cycle):
                return self._deny("STALE_FRAME")
            observed = cycle.observation
            capture = observed.capture
            record = {**self._cycle_record(cycle, "observed"), "frame": asdict(capture.frame),
                      "publication": asdict(capture.publication), "description": observed.description}
            if capture.program is not None:
                record["program_window"] = asdict(capture.program)
            evidence = self._describe(record)
            if self.evidence_invalid:
                self._retire_unproposed()
                return self._deny("HUMAN_NEEDED")
            if not evidence:
                return _hold("observe", "observation_unavailable", "observe", retry_after_ms=50)
            result = None
            if credit := getattr(observed, "credit", None):
                frame = credit.frame
                if frame is None:
                    self._retire_unproposed()
                    return self._deny("STALE_FRAME")
                try:
                    meta = decode_message(frame.metadata)
                    published = {entry["id"] for entry in observed.prepared.inventory()}
                    targets, source = observation_targets(observed.view, published_clicks=published)
                    kind = "browser" if self.request.profile.kind == "browser" else "program"
                    result = public_observation(_session_context(request), observed.identity, meta, frame, self.images,
                                                kind=kind, modal=bool(capture.program and capture.program.dialog),
                                                targets=targets, source=source,
                                                input_available=any(t["actions"] for t in targets))
                finally:
                    del frame
                if not self._current(cycle):
                    return self._deny("STALE_FRAME")
            cycle.published_request = request["request_id"]
            cycle.expires_ns = observation_expiry(cycle.observation_scale)
            cycle.publication_ready.set()
            return self._ok(result, evidence=evidence, expires_ns=cycle.expires_ns)

    def _propose(self, request, identity):
        observation_id = request["context"]["observation_id"]
        with self.lock:
            if not self._matches(identity, request) or identity.caller != "agent":
                return self._deny("NO_LEASE")
            if self.input_unsettled:
                return self._deny("INPUT_UNCERTAIN")
            if prior := self.completed.get(observation_id):
                code = prior.code if prior.code != "OK" else "STALE_FRAME"
                return self._deny(code, evidence=prior.evidence)
            cycle = self.cycle
            if (cycle is None or cycle.retired or cycle.published_request is None or cycle.observation is None
                    or cycle.observation.identity != observation_id):
                return self._deny("STALE_FRAME")
            if cycle.proposed:
                return _hold("propose", "observation_already_claimed", "wait_verify", retry_after_ms=50,
                             evidence=cycle.native_evidence)
            if not self._current(cycle):
                return self._deny("STALE_FRAME")
            cycle.supplied = self.dispatcher.requests.claim_observation(request, uuid4().hex, cycle.expires_ns)
            if cycle.supplied is None:
                return self._deny("STALE_FRAME")
            cycle.proposed = True
            cycle.target_context = dict(request["context"])
            cycle.released.set()
        cycle.finished.wait(WAIT_SECONDS)
        with self.lock:
            verification = request | {"op": WAIT_VERIFY, "args": {"proposal_id": cycle.supplied.proposal_id}}
            if not self._matches(identity, verification):
                return self._fenced_outcome(cycle)
            if cycle.finished.is_set():
                return self._finished_outcome(cycle)
            return self._pending_outcome(cycle)

    def _fenced_outcome(self, cycle):
        if cycle.program and self.input_unsettled:
            return self._deny("INPUT_UNCERTAIN", evidence=cycle.evidence or cycle.native_evidence)
        if self.evidence_invalid or cycle.receipt is not None:
            return self._deny("HUMAN_NEEDED", evidence=cycle.evidence or cycle.native_evidence)
        return self._deny("NO_LEASE")

    def _pending_code(self, cycle):
        return "INPUT_UNCERTAIN" if self.input_unsettled else "HOLD"

    def _pending_outcome(self, cycle):
        trace = cycle.receipt or {}
        terminal = self._cycle_terminal(cycle, trace)
        joined = cycle.issued_capture is not None and trace.get("delivery_joined") is True
        delivery = delivery_evidence(terminal, joined=joined)
        result = verification_result(cycle.supplied.proposal_id, cycle.observation.identity, delivery, pending=True)
        if self._pending_code(cycle) == "INPUT_UNCERTAIN":
            return Outcome(True, "INPUT_UNCERTAIN", result, cycle.native_evidence)
        return _hold("verification", "proposal_pending", "wait_verify", retry_after_ms=50,
                     result=result, evidence=cycle.native_evidence)

    def _verify(self, request, identity):
        with self.lock:
            if not self._matches(identity, request) or identity.caller != "agent":
                return self._deny("NO_LEASE")
            cycle = self._verification_cycle(request)
            if cycle is None or cycle.retired:
                return self._deny("STALE_FRAME")
        started = time.monotonic()
        deadline = started + _wait_slice(request["args"].get("timeout_ms"))
        timeout = max(0, deadline - time.monotonic())
        finished = cycle.finished.wait(timeout)
        with self.lock:
            if not self._matches(identity, request):
                return self._fenced_outcome(cycle)
            if finished or cycle.finished.is_set():
                return self._finished_outcome(cycle)
            return self._pending_outcome(cycle)


def _stdio_chunks(source, cancelled):
    read = getattr(source, "read1", source.read)
    if cancelled is None:
        while chunk := read(MAX_LINE + 1):
            yield chunk
        return
    while not cancelled():
        if select.select([source], [], [], .25)[0]:
            chunk = read(MAX_LINE + 1)
            if not chunk:
                return
            yield chunk


def stdio_lines(source, cancelled=None):
    """Emit complete bounded lines and drain oversized messages."""
    partial = bytearray()
    oversized = False
    for chunk in _stdio_chunks(source, cancelled):
        start = 0
        while start < len(chunk):
            newline = chunk.find(b"\n", start)
            end = len(chunk) if newline == -1 else newline + 1
            if not oversized:
                if len(partial) + end - start > MAX_LINE:
                    yield None
                    partial.clear()
                    oversized = True
                else:
                    partial.extend(chunk[start:end])
            if newline != -1:
                if not oversized:
                    yield bytes(partial)
                    partial.clear()
                oversized = False
            start = end
    if partial and (cancelled is None or not cancelled()):
        yield bytes(partial)


def decode_message(line):
    # Reject NaN and Infinity before canonicalization or reflection.
    def invalid_constant(_):
        raise ValueError("invalid JSON constant")
    return json.loads(line, parse_constant=invalid_constant, object_pairs_hook=_unique_fields)


def project_reply_remedy(reply):
    """Publish the tool-map remedy alongside the reply's operation-specific hints."""
    code = reply.get("code")
    recovery = remedy(code)
    if recovery is None:
        return reply
    detail = reply.get("error_detail")
    if isinstance(detail, dict):
        reason, action = detail.get("reason"), detail.get("next_action")
        if code == "HOLD" and reason in ("active_session_limit", "display_range_exhausted"):
            return reply | remedy(reason)
        if (isinstance(action, str) and action and
                (code == "NO_LEASE" or (code == "HOLD" and (reason, action) == ("session_busy", "retry_original")))):
            return reply | recovery | {"next_action": action}
    if code == "UNPROVED":
        result = reply["result"]
        reason = detail.get("reason") if isinstance(detail, dict) else None
        named = result.get("changed") and reason in ("changed_at_point", "changed_elsewhere")
        if (readback := remedy(reason if named else result.get("next_action"))) is not None:
            return reply | readback
    if "next_action" in reply:
        recovery = recovery | {"next_action": reply["next_action"]}
    return reply | recovery


def serve_cli(control, source, sink, *, identity=None, cancelled=None):
    """Read one verb and control envelope per line on the provisioned CLI lane."""
    identity = control.identity if identity is None else identity
    for line in stdio_lines(source, cancelled):
        try:
            if line is None:
                raise InvalidRequest(-32600)
            try:
                message = decode_message(line)
            except (ValueError, RecursionError):
                raise InvalidRequest(-32700) from None
            if (not isinstance(message, dict) or set(message) != {"verb", "request"}
                    or not isinstance(message["verb"], str) or not isinstance(message["request"], dict)):
                raise InvalidRequest(-32602)
            reply = control.dispatcher.dispatch_cli(message["verb"], message["request"], identity)
            encoded = json_bytes(project_reply_remedy(reply))
        except InvalidRequest as error:
            code = error.code if type(error.code) is int else -32602
            body = {"error": code}
            if code == -32602:
                data = error.data
                if (path := data["path"]) == "/args/decision/action/keysym":
                    from standpoint.mcp import _argument_error_data

                    data = _argument_error_data(data | {"path": path.removeprefix("/args")},
                                                message["request"]["args"], control.dispatcher) | {"path": path}
                body["data"] = data
            encoded = json_bytes(body)
        except Exception:
            encoded = json_bytes({"error": -32603})
        sink.write(encoded + b"\n")
        sink.flush()


def _registration_file(directory, name):
    from standpoint.cli import _directory_fd
    private_directory(directory)
    with _directory_fd(directory) as fd:
        return decode_message(_input_file(fd, name, 16384, "resident registration"))


def _peer(config):
    from standpoint._native import Client
    for key in ("device", "inode", "pid", "start_time"):
        require(type(config[key]) is int and config[key] > 0, "invalid resident peer")
    for key in ("socket", "display", "task", "host"):
        require(isinstance(config[key], str), "invalid resident registration")
    require(len(config["host"]) == 48 and config["task"], "invalid resident identity")
    pin = tuple(config[key] for key in ("device", "inode", "pid", "start_time"))
    client = Client(config["socket"], peer=pin)
    require(client.verify_peer() == config["host"], "foreign resident incarnation")
    return client


def _configuration(directory):
    config = _registration_file(directory, "lane.json")
    common = {"socket", "device", "inode", "pid", "start_time", "host", "display", "task"}
    require(isinstance(config, dict) and common <= config.keys(), "invalid resident lane")
    options = config.keys() - common
    if options == {"seed", "replay_sha256"}:
        require(all(isinstance(config[key], str) for key in options), "invalid editor recording registration")
    else:
        require(options in ({"placement", "launch"}, {"placement", "launch", "seeds"}), "invalid resident lane")
        _program_registration(config)
    return config


def _program_registration(config):
    placement, launch, display = (config[key] for key in ("placement", "launch", "display"))
    reason = "invalid resident Program launch"
    require(isinstance(placement, dict) and isinstance(launch, dict)
            and isinstance(display, str) and re.fullmatch(r":[1-9][0-9]{0,4}", display)
            and 121 <= int(display[1:]) <= 65535 and placement.get("display") == display, reason)
    if placement.get("kind") == "new":
        require(placement.keys() == {"kind", "display", "screen"} and program_screen(placement["screen"]), reason)
    else:
        require(placement.get("kind") == "join" and placement.keys() - {"screen"} == {"kind", "display", "host", "session"}
                and placement["host"] == config["host"]
                and isinstance(placement["session"], str) and re.fullmatch(r"[0-9a-f]{48}", placement["session"])
                and ("screen" not in placement or program_screen(placement["screen"])), reason)
    if launch.get("kind") == "gedit":
        require(launch.keys() == {"kind", "open"} and (launch["open"] is None
                or "seeds" in config and program_seed_name(launch["open"])), reason)
    else:
        argv = launch.get("argv")
        require(launch.get("kind") == "argv" and launch.keys() == {"kind", "argv"}
                and isinstance(argv, list) and 0 < len(argv) <= 128
                and all(isinstance(arg, str) and "\0" not in arg for arg in argv)
                and argv[0].startswith("/") and sum(len(arg.encode("utf-8")) + 1 for arg in argv) <= 8192, reason)
    if "seeds" in config:
        seeds = config["seeds"]
        require(isinstance(seeds, dict) and seeds.keys() == {"path", "dev", "ino", "manifest_sha256"}
                and isinstance(seeds["path"], str) and seeds["path"].startswith("/") and "\0" not in seeds["path"]
                and all(wire.positive(seeds[key]) and seeds[key] < 1 << 64 for key in ("dev", "ino"))
                and wire.sha256(seeds["manifest_sha256"]), reason)


def _program_open_request(config, run):
    request = {"run": run, **{key: config[key] for key in ("placement", "launch", "seeds") if key in config}}
    header = dict(version=1, request_id="0" * 48, body_len=0, op="open_program", args=request)
    require(len(json_bytes(header)) <= 16 * 1024, "resident Program request exceeds host header")
    return request


def _program_seed_names(request):
    from standpoint.cli import _directory_fd

    if "seeds" not in request:
        return None
    seeds = request["seeds"]
    with _directory_fd(Path(seeds["path"])) as fd:
        info = os.fstat(fd)
        raw = _input_file(fd, "manifest.json", 64 * 1024, "Program seed manifest")
        require((info.st_dev, info.st_ino) == (seeds["dev"], seeds["ino"])
                and digest(raw) == seeds["manifest_sha256"], "foreign Program seed manifest")
    members = decode_message(raw)
    require(isinstance(members, list) and 0 < len(members) <= FIXTURE_MEMBER_LIMIT
            and all(isinstance(row, dict) and row.keys() == {"name", "length", "sha256"}
                    and program_seed_name(row["name"]) and wire.sha256(row["sha256"])
                    and type(row["length"]) is int and 0 <= row["length"] <= FIXTURE_FILE_LIMIT for row in members)
            and sum(row["length"] for row in members) <= FIXTURE_TOTAL_LIMIT, "invalid Program seed manifest")
    names = tuple(row["name"] for row in members)
    require(len(set(names)) == len(names) and request["launch"].get("open") in (*names, None), "invalid Program seed list")
    return names


def provisioned_peer(directory):
    config = _configuration(directory)
    return _peer(config), config


class ResidentControl(_ControlRegistry):
    """One explicitly provisioned Program lane shared by independent stdio processes."""

    def __init__(self, directory):
        from standpoint.cli import _process_start, _publish

        self.directory_identity = directory.stat()
        self.config = _configuration(directory)
        self.program = "placement" in self.config
        self.recovery = None
        if os.path.lexists(directory / "rejoin.json"):
            successor = _registration_file(directory, "rejoin.json")
            require(isinstance(successor, dict) and successor.keys() == {
                "device", "inode", "pid", "start_time", "host"} and successor["host"] != self.config["host"]
                and _process_start(self.config["pid"]) != self.config["start_time"],
                "original resident still live or invalid recovery registration")
            self.recovery = successor["host"]
            self.client = _peer(self.config | successor)
        else:
            self.client = _peer(self.config)
            if not self.program:
                from standpoint.computer_use import EditorRecording

                self.recording = EditorRecording()
                require(self.recording.sha == self.config["replay_sha256"], "foreign editor recording")
                self.source = RecordedDecisionSource(self.recording)
        self.records = directory
        # The winner of the atomic publication names the run and its principal.
        registration = directory / "registration.json"
        seal = digest(json_bytes(self.config))
        if not self.recovery:
            try:
                _publish(registration, {"seal": seal, "run": uuid4().hex})
            except FileExistsError:
                pass
        saved = _registration_file(directory, registration.name)
        require(saved["seal"] == seal, "resident registration changed")
        self.run = saved["run"]
        self.identity = LaneIdentity("agent", self.run)
        self._register(directory, provisioned=True, external_decisions=self.program)
        self.db = sqlite3.connect(self.dispatcher.requests.path)
        self.db.execute("CREATE TABLE IF NOT EXISTS lane (key TEXT PRIMARY KEY, value BLOB NOT NULL)")
        self.verify_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="standpoint-verify")
        self.verify_flight = None

    def close(self):
        self.verify_pool.shutdown(wait=False, cancel_futures=True)
        self.db.close()

    def _read(self, key):
        row = self.db.execute("SELECT value FROM lane WHERE key=?", (key,)).fetchone()
        return decode_message(row[0]) if row else None

    def _save(self, updates):
        with self.db:
            self.db.executemany("INSERT OR REPLACE INTO lane VALUES (?, ?)",
                                [(key, json_bytes(value)) for key, value in updates.items()])

    @cached_property
    def _observation_clock(self):
        try:
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            namespace = Path("/proc/self/ns/time").stat()
            if boot:
                return {"boot": boot, "dev": namespace.st_dev, "ino": namespace.st_ino}
        except OSError:
            pass
        # A local publication still works when the clock cannot be joined across processes.
        return {"local": uuid4().hex}

    def _observation_live(self, observed):
        expires_ns = observed.get("expires_ns")
        return (not observed.get("retired") and observed.get("clock") == self._observation_clock
                and type(expires_ns) is int and observation_remaining_ns(expires_ns) > 0)

    def _invalidate_evidence(self):
        super()._invalidate_evidence()
        self._save({"evidence_invalid": True})

    @property
    def _evidence_fenced(self):
        return self.evidence_invalid or self._read("evidence_invalid") is True

    @contextmanager
    def serialized(self, request=None):
        from standpoint.cli import _directory_fd, _require_same_directory

        started = time.monotonic()
        milliseconds = request["args"].get("timeout_ms") if request and request["op"] == WAIT_VERIFY else None
        deadline = None if milliseconds is None else started + _wait_slice(milliseconds)
        # Serialize claim, effect and result across the two public transports.
        with _directory_fd(self.records) as directory:
            require(os.path.samestat(self.directory_identity, os.fstat(directory)), "resident lane directory changed")
            flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
            with os.fdopen(os.open("dispatch.lock", flags, 0o600, dir_fd=directory), "wb") as lock:
                if deadline is None:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                else:
                    while True:
                        try:
                            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except BlockingIOError:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                yield _hold("verification", "session_busy", "wait_verify", retry_after_ms=50)
                                return
                            time.sleep(min(0.01, remaining))
                _require_same_directory(self.records, directory)
                self.rejoins = {}
                self.verify_deadline = deadline
                self.verify_poll = None
                try:
                    yield True
                finally:
                    self.verify_deadline = self.verify_poll = None

    def _serialize_request(self, request, identity):
        if identity != self.identity:
            return nullcontext(self._deny("NO_LEASE"))
        return self.serialized(request)

    def _status(self, binding):
        status = decode_message(self.client.session(binding["session"]).status())
        require(status["host"] == binding["host"] == self.config["host"]
                and status["session"] == binding["session"]
                and wire.positive(status.get("control_epoch")), "foreign resident binding")
        return status

    def _lease(self, binding, status):
        if status["holder"] == "ai" and wire.positive(status.get("control_epoch")):
            epoch = status["control_epoch"]
            return ControlLease(binding["session"], binding["host"], "display:" + binding["session"],
                                epoch, self.run, "agent", epoch, binding["session"])

    def _pending_epoch_bridge(self, request, binding, status):
        frame = self._read("pending")
        if not frame or status["holder"] != "ai":
            return False
        claim = self._read("claim:" + frame)
        if not claim or not wire.positive(claim.get("epoch")):
            return False
        body = claim["body"]
        epoch = request["context"]["control_epoch"]
        return ((body["frame"], body["host"], body["session"]) == (frame, binding["host"], binding["session"])
                and epoch == claim["epoch"] and status["control_epoch"] == epoch + 1)

    def _replay_observation(self, request, saved):
        if self._read("pending") and saved["result"].get("capabilities", {}).get("input") is False:
            observed = self._read("fenced_observation")
            if (self._read("closing") or not observed or not self._observation_live(observed)
                    or observed["expires_ns"] != saved.get(_OBSERVATION_EXPIRY)):
                return False
            status = self._status(self._read("binding"))
            return (status["holder"] == "ai" and (observed["request_id"], observed["id"], observed["epoch"])
                    == (request["request_id"], saved["result"].get("observation_id"), status["control_epoch"]))
        observed = self._read("observation")
        return (observed is not None and observed["id"] == saved["result"].get("observation_id")
                and observed["epoch"] == request["context"]["control_epoch"]
                and self._observation_live(observed) and observed["expires_ns"] == saved.get(_OBSERVATION_EXPIRY)
                and not self._read("closing") and not self._read("claim:" + observed["id"]))

    def _opening_attempt(self, binding):
        """Earlier successful opens stored a binding beside the boolean marker.

        >>> from types import SimpleNamespace
        >>> old = SimpleNamespace(_read=lambda _: True)
        >>> ResidentControl._opening_attempt(old, {"session": "owned"}) is None
        True
        >>> ResidentControl._opening_attempt(old, None)
        True
        """
        attempt = self._read("opening")
        return None if binding and attempt is True else attempt

    def _program_open_pending(self, binding):
        return self.program and bool(self._opening_attempt(binding) or self._read("activating"))

    @contextmanager
    def _authority(self, identity, request):
        """A saved binding from an unverified Open permits reporting and cleanup.

        >>> from types import SimpleNamespace
        >>> lane = object.__new__(ResidentControl)
        >>> lane.program, lane.identity, lane.recovery = True, "agent", None
        >>> lane._read = {"binding": {"session": "owned"}, "opening": {"run": "run"}}.get
        >>> lane.client = SimpleNamespace(verify_peer=lambda: "host")
        >>> lane.config = {"host": "host"}
        >>> for op in (SESSION_LIST, OBSERVE, PROPOSE, WAIT_VERIFY):
        ...     with lane._authority("agent", {"op": op}) as grant:
        ...         assert grant is None
        >>> with lane._authority("agent", {"op": SESSION_OPEN, "context": {}, "args": {}}) as grant:
        ...     assert grant is True
        """
        op = request["op"]
        if identity != self.identity or (op != SESSION_CLOSE and self._evidence_fenced):
            yield None
            return
        binding = self._read("binding")
        pending = self._program_open_pending(binding)
        if pending and (self.recovery or op not in {SESSION_OPEN, SESSION_CLOSE}
                        or (op == SESSION_CLOSE and not binding)):
            yield None
            return
        if op == WAIT_VERIFY and getattr(self, "verify_deadline", None) is not None:
            yield self._poll_grant(request, binding)
            return
        grant = None
        if self.recovery:
            if op == WAIT_VERIFY:
                saved = self._read("claim:" + request["context"].get("observation_id", ""))
                if saved and self._matches_resident_claim(request, saved) and self._recover(saved["body"]):
                    grant = self._lease(binding, {"holder": "ai", "control_epoch": saved["epoch"]})
            yield grant
            return
        try:
            closed = self._read("closed")
            if pending and op == SESSION_OPEN:
                # Reconciliation can report uncertainty without conferring a control lease.
                grant = not closed and self.client.verify_peer() == self.config["host"]
            else:
                status = self._status(binding) if binding and not closed else None
                if status and (observed := self._read("observation")) and not observed.get("retired"):
                    if (not self._observation_live(observed) or status["holder"] != "ai"
                            or observed["epoch"] != status["control_epoch"]):
                        if not self._read("pending"):
                            cancel_frame(self.client.session(binding["session"]), observed["id"])
                        self._save({"observation": observed | {"retired": True}})
                if status is None:
                    self.client.verify_peer()
                if op in UNBOUND_OPS:
                    grant = op == SESSION_LIST or (not closed and (not status or status["holder"] == "ai"))
                elif closed and op == SESSION_CLOSE:
                    status = closed["status"]
                    if self._pending_epoch_bridge(request, binding, status):
                        status = status | {"control_epoch": request["context"]["control_epoch"]}
                    grant = self._lease(binding, status)
                elif status:
                    grant = self._lease(binding, status)
                    if op in {OBSERVE, SESSION_CLOSE} and self._pending_epoch_bridge(request, binding, status):
                        grant = self._lease(binding, status | {"control_epoch": request["context"]["control_epoch"]})
                    elif op == WAIT_VERIFY and grant is not None:
                        claim = self._read("claim:" + request["context"]["observation_id"])
                        if claim and self._matches_resident_claim(request, claim):
                            epoch = claim["epoch"]
                            if status["control_epoch"] == epoch + 1 and request["context"]["control_epoch"] == epoch:
                                reply = self._recover(claim["body"])
                                if reply and self._resident_result(claim["body"], reply)["delivery"]["status"] != "not_sent":
                                    grant = self._lease(binding, status | {"control_epoch": epoch})
        except ValueError as exc:
            if getattr(exc, "code", None) == "retired_session" and (closing := self._read("closing")):
                if op == SESSION_CLOSE:
                    if self._pending_epoch_bridge(request, binding, closing):
                        closing = closing | {"control_epoch": request["context"]["control_epoch"]}
                    grant = self._lease(binding, closing)
                elif op == SESSION_LIST:
                    grant = True
        yield grant

    def _open(self, request, identity):
        from standpoint.cli import _host_exchange_fd, _open_diagnostic, _open_refused, _visual_session

        args = request["args"]
        if args != _open_args("app"):
            return self._deny("DEFAULT_PROFILE_REFUSED")
        binding = self._read("binding")
        if attempt := self._opening_attempt(binding):
            return self._deny("UNCERTAIN_OUTCOME", evidence=self._describe(attempt))
        opening = not binding
        if opening:
            try:
                program = _program_open_request(self.config, self.run) if self.program else None
                names = _program_seed_names(program) if self.program else None
            except (OSError, ValueError) as exc:
                return self._deny("HUMAN_NEEDED", evidence=self._describe({"detail": str(exc)}))
            attempt = {"run": self.run}
            self._save({"opening": attempt})
            try:
                session = (self.client.open_program(program) if self.program else
                           self.client.open_act(self.run, self.config["display"], self.config["seed"]))
            except (OSError, ValueError, TypeError) as exc:
                refused = _open_refused(exc, program=program)
                attempt.update(_open_diagnostic(exc))
                self._save({"opening": None if refused else attempt})
                return self._deny("HUMAN_NEEDED" if refused else "UNCERTAIN_OUTCOME",
                                  evidence=self._describe(attempt))
            try:
                if self.program:
                    binding = _visual_session(session, self.config["host"], self.config["display"], False,
                                              program=program, seeds=names)
                    if names is not None:
                        with _host_exchange_fd(binding):
                            pass
                else:
                    binding = decode_message(session.metadata)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                attempt.update(session=getattr(session, "id", None), native=getattr(session, "metadata", None),
                               **_open_diagnostic(exc))
                self._save({"opening": attempt, "binding": binding})
                return self._deny("UNCERTAIN_OUTCOME", evidence=self._describe(attempt))
            self._save({"binding": binding, "opening": None})
        if self.program and (activating := self._read("activating")):
            status = self._reconcile_activation(binding, activating)
            if status is None:
                return self._deny("UNCERTAIN_OUTCOME")
        else:
            status = self._status(binding)
        if self.program and self.config["placement"]["kind"] == "join" and not self._read("focus"):
            if not self._lease(binding, status):
                return self._deny("NO_LEASE")
            status = self._activate_program(binding, status)
            if status is None:
                return self._deny("UNCERTAIN_OUTCOME" if self._read("activating") else "HUMAN_NEEDED")
        lease = self._lease(binding, status)
        if not lease:
            return self._deny("NO_LEASE")
        w = binding["binding"]
        result = dict(schema=SESSION, session_id=lease.session_id, incarnation=lease.incarnation,
                      capsule_id=lease.capsule_id, display=lease.display_endpoint, state="AGENT",
                      profile_id="standpoint-program", kind="app", site_group=args["site_group"],
                      backend="vision", cdp_allowed=False, pace=args["pace"], risk_ceiling=args["risk_ceiling"],
                      window=dict(pid=w["pid"], xid=hex(w["xid"]), witness=digest(json_bytes(w))),
                      lease=dict(holder=self.run, authority_epoch=lease.authority_epoch),
                      control_lease=dict(holder=self.run, holder_kind="agent", control_epoch=lease.control_epoch))
        evidence = self._describe({"binding": binding, "status": status})
        if self._evidence_fenced:
            if opening:
                self._close_owned(binding, lease.control_epoch)
            return self._deny("HUMAN_NEEDED")
        return self._ok(result, evidence=evidence)

    def _activate_program(self, binding, status):
        epoch = status["control_epoch"]
        attempt = {"epoch": epoch}
        self._save({"activating": attempt})
        try:
            session = self.client.session(binding["session"])
            raw = session.focus_program(binding["host"], epoch)
            focus = decode_message(raw)
            require(isinstance(focus, dict) and focus.keys() == {"focus", "control_epoch"}
                    and wire.positive(focus["focus"]) and focus["focus"] < 1 << 32
                    and wire.positive(focus["control_epoch"]) and focus["control_epoch"] > epoch,
                    "invalid Program activation")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            code = getattr(exc, "code", None)
            refused = getattr(exc, "rc", None) == 2 and code in {"stale_focus", "session_busy", "foreign_host", "not_program"}
            attempt.update(native_code=code, detail=str(exc))
            self._save({"activating": None if refused else attempt})
            self._describe({**attempt, "binding": binding})
            return None
        attempt["ack"] = focus
        self._save({"activating": attempt})
        return self._reconcile_activation(binding, attempt)

    def _reconcile_activation(self, binding, attempt):
        focus = attempt.get("ack") if isinstance(attempt, dict) else None
        if focus is None:
            return None
        try:
            current = self._status(binding)
            require(current["holder"] == "ai" and current["control_epoch"] == focus["control_epoch"],
                    "Program activation changed before lease")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            detail = {"native_code": getattr(exc, "code", None), "detail": str(exc)}
            self._save({"activating": {**attempt, "status_error": detail}})
            self._describe({**detail, "binding": binding, "focus": focus})
            return None
        self._save({"focus": focus, "activating": None})
        return current

    def _list(self, request, identity):
        binding = self._read("binding")
        if self._program_open_pending(binding):
            return _hold("session_list", "session_open_pending", "retry_session_list", retry_after_ms=50)
        rows = []
        if binding:
            try:
                state = ("CLOSED" if self._read("closed") else
                         {"ai": "INPUT_UNCERTAIN" if self._read("pending") else "AGENT",
                          "human": "HUMAN"}.get(self._status(binding)["holder"]))
            except ValueError as exc:
                if getattr(exc, "code", None) != "retired_session" or not self._read("closing"):
                    raise
                state = None
            if not state:
                return _hold("session_list", "custody_unconfirmed", "retry_session_list", retry_after_ms=50)
            rows.append(dict(session_id=binding["session"], state=state))
        return self._ok({"sessions": rows})

    def _close(self, request, identity):
        if prior := self._read("closed"):
            evidence = tuple(prior["evidence"])
            code = "HUMAN_NEEDED" if self._evidence_fenced else prior.get("code")
            return self._deny(code, evidence=evidence) if code else self._ok(evidence=evidence)
        binding = self._read("binding")
        epoch = request["context"]["control_epoch"]
        if self._read("pending"):
            try:
                status = self._status(binding)
            except ValueError as exc:
                status = self._read("closing")
                if getattr(exc, "code", None) != "retired_session" or not status:
                    raise
            if self._pending_epoch_bridge(request, binding, status):
                epoch = status["control_epoch"]
        return self._close_owned(binding, epoch)

    def _closed(self):
        return self._read("closed") is not None

    def _close_owned(self, binding, epoch):
        from standpoint._native import HostError
        from standpoint.cli import _editor_cleanup, _verified_stop

        status = {"holder": "ai", "control_epoch": epoch}
        prior = self._read("closing")
        if prior is not None and prior != status:
            return self._deny("NO_LEASE")
        updates = {"closing": status}
        pending = self._read("pending")
        raw = None
        try:
            session = self.client.session(binding["session"])
            if not pending:
                if last := self._read("observation"):
                    cancel_frame(session, last["id"])
                updates["observation"] = None
            self._save(updates)
            try:
                raw = session.close_owned(binding["host"], epoch)
            except HostError as exc:
                # Only a native refusal here proves teardown did not start.
                if exc.rc == 2 and exc.code in {
                    "session_busy", "stale_lease", "foreign_host", "wrong_custody",
                    "retired_session", "host_stopping",
                }:
                    self._save({"closing": prior})
                raise
            stop = decode_message(raw)
            if self.program:
                _verified_stop(binding, session, stop, self.config["display"])
            else:
                _editor_cleanup(binding, stop)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            code = getattr(exc, "code", "cleanup_unproved")
            detail = {"native_code": code, "rc": getattr(exc, "rc", None),
                      "detail": getattr(exc, "detail", str(exc)), "close": raw}
            if self.program:
                self._save({"close_attempt": detail})
            evidence = self._describe(detail)
            if not self._evidence_fenced and code == "session_busy":
                return _hold("session_close", "session_busy", "submit_new_request", retry_after_ms=50,
                             evidence=evidence)
            refused = "NO_LEASE" if not self._evidence_fenced and code == "stale_lease" else "HUMAN_NEEDED"
            return self._deny(refused, evidence=evidence)
        evidence = self._describe({"binding": binding, "close": stop})
        code = ("HUMAN_NEEDED" if self._evidence_fenced else "INPUT_UNCERTAIN" if self._read("pending") else None)
        closed = dict(status=status, evidence=evidence, code=code)
        updates = {"closed": closed, "closing": None}
        if self.program:
            closed["native"] = stop
            updates.update(opening=None, activating=None)
        self._save(updates)
        return self._deny(code, evidence=evidence) if code else self._ok(evidence=evidence)

    def _window(self, request, identity):
        return self._deny("host_window_unavailable")

    def _observe(self, request, identity):
        binding = self._read("binding")
        scale = _request_scale()
        if self._read("pending"):
            session = self.client.session(binding["session"])
            frame = session.capture()
            meta = None
            try:
                meta, _, description = describe_native_frame(frame)
                status = self._status(binding)
                epoch = status["control_epoch"]
                require(status["holder"] == "ai" and (meta["host"], meta["session"], meta["control_epoch"]) ==
                        (binding["host"], session.id, epoch)
                        and (epoch == request["context"]["control_epoch"]
                             or self._pending_epoch_bridge(request, binding, status)),
                        "foreign fenced resident observation")
                result = public_observation(_session_context(request), meta["frame_id"], meta, frame, self.images,
                                            kind="program", input_available=False)
                evidence = self._describe(description)
                if self._evidence_fenced:
                    return self._deny("HUMAN_NEEDED")
                expires_ns = observation_expiry(scale)
                self._save({"fenced_observation": {
                    "request_id": request["request_id"], "id": result["observation_id"], "epoch": epoch,
                    "expires_ns": expires_ns, "clock": self._observation_clock}})
                return self._ok(result, evidence=evidence, expires_ns=expires_ns)
            finally:
                cancel_native_frame(session, frame, meta)
        if self.program:
            return self._observe_program(binding, request, scale)
        step = self._read("step") or 0
        if step >= len(self.recording.rows):
            return _hold("observe", "recording_finished", "inspect_session")
        session = self.client.session(binding["session"])
        started = time.monotonic_ns()
        if last := self._read("observation"):
            cancel_frame(session, last["id"])
        self._save({"observation": None})
        frame = session.capture()
        meta = None
        prepared = False
        try:
            meta, _, projection = describe_native_frame(frame)
            require(all(meta[k] == binding["binding"][k] for k in ("pid", "start_time", "xid"))
                    and (meta["host"], meta["session"]) == (binding["host"], session.id)
                    and meta["sha256"] == projection["frame_sha256"], "foreign frame")
            if meta["control_epoch"] != request["context"]["control_epoch"]:
                return self._deny("NO_LEASE")
            issued = decode_message(session.issue(meta["frame_id"]))
            observed, table = issued["observation"], issued["targets"]
            proof_fields = ("frame_id", "sha256", "sequence", "geometry_epoch")
            require(all(observed[k] == meta[k] for k in proof_fields)
                    and observed["source"] == "frame.ocr",
                    "foreign editor projection")
            observation = {"task": self.config["task"], "seed_sha256": digest(self.config["seed"].encode()),
                           "step": step, "width": meta["width"], "height": meta["height"],
                           "observation": {k: observed[k] for k in ("source", "text", "crop")},
                           "elements": {k: v["element_id"] for k, v in table.items()}}
            evidence = self._describe({"observation_id": meta["frame_id"], "frame": meta,
                                       "description": projection, "request": observation,
                                       "project_ns": time.monotonic_ns() - started})
            if not evidence:
                return (self._deny("HUMAN_NEEDED") if self._evidence_fenced
                        else _hold("observe", "observation_unavailable", "observe", retry_after_ms=50))
            x, y, w, h = observed["crop"]
            require(all(type(v) is int for v in (x, y, w, h)) and x >= 0 and y >= 0
                    and 0 < w <= meta["width"] - x and 0 < h <= meta["height"] - y,
                    "foreign editor crop")
            targets = []
            for kind, role, name in (("type", "textbox", "Editor buffer"), ("key", "document", "Editor shortcut")):
                target = table.get(kind)
                if target and isinstance(target["target"], str):
                    targets.append(public_target(target["element_id"], role, name, (x, y, w, h),
                                                 enabled=True, focused=kind == "type", editable=kind == "type",
                                                 source="editor", actions=[kind]))
            result = public_observation(_session_context(request), meta["frame_id"], meta, frame, self.images,
                                        kind="program", targets=targets, source="visual",
                                        input_available=bool(targets), ocr_text=observed["text"],
                                        limitations=("provisioned_editor_recording_only",))
            # Issue() prepares the one-use editor grant. The provisioned resident
            # retains that grant independently of the ordinary capture credit.
            expires_ns = observation_expiry(scale)
            self._save({"observation": dict(id=meta["frame_id"], epoch=meta["control_epoch"],
                                            table=table, request=observation,
                                            expires_ns=expires_ns, clock=self._observation_clock)})
            prepared = True
        finally:
            try:
                if not prepared:
                    cancel_native_frame(session, frame, meta)
            finally:
                del frame
        return self._ok(result, evidence=evidence, expires_ns=expires_ns)

    def _observe_program(self, binding, request, scale):
        epoch = request["context"]["control_epoch"]
        if self._program_open_pending(binding):
            return self._deny("NO_LEASE")
        status = self._status(binding)
        if status["holder"] != "ai" or status["control_epoch"] != epoch:
            return self._deny("NO_LEASE")
        session = self.client.session(binding["session"])
        started = time.monotonic_ns()
        last = self._read("observation")
        self._save({"observation": None})
        meta = None
        frame = None
        try:
            frame = session.capture()
            meta, _, projection = describe_native_frame(frame)
            require(isinstance(projection, dict) and projection.get("schema") == "ve.cu_describe/v1"
                    and projection.get("frame_sha256") == meta["sha256"],
                    "native describe did not join the published frame")
            require((meta["host"], meta["session"]) == (binding["host"], binding["session"])
                    and meta["control_epoch"] == epoch and (last is None or meta["sequence"] > last["sequence"]),
                    "foreign Program frame")
            target = _program_window(session, binding["binding"], meta)
            result = public_observation(_session_context(request), meta["frame_id"], meta, frame, self.images,
                                        kind="program", modal=target.dialog)
            current = self._status(binding)
            require(current["holder"] == "ai" and current["control_epoch"] == epoch, "Program lease changed")
            focus = self._read("focus")
            if focus and (last is None or focus["control_epoch"] == epoch):
                require(focus["control_epoch"] == epoch and target.drawable[0] == focus["focus"],
                        "Program activation differs from frame")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return self._deny("STALE_FRAME", evidence=self._describe({"detail": str(exc)}))
        finally:
            try:
                if frame is not None:
                    cancel_native_frame(session, frame, meta)
            finally:
                del frame
        launch = self.config["launch"]
        program = "gedit" if launch["kind"] == "gedit" else launch["argv"][0]
        profile = wire.Profile("standpoint-program", "program", None, "arm64", None, program)
        evidence = self._describe({"observation_id": meta["frame_id"], "frame": meta, "description": projection,
                                   "program_window": asdict(target), "profile": asdict(profile),
                                   "task": self.config["task"], "project_ns": time.monotonic_ns() - started})
        if not evidence or self._evidence_fenced:
            return self._deny("HUMAN_NEEDED")
        expires_ns = observation_expiry(scale)
        self._save({"observation": {"id": meta["frame_id"], "epoch": epoch, "sequence": meta["sequence"],
                                    "expires_ns": expires_ns, "clock": self._observation_clock}})
        return self._ok(result, evidence=evidence, expires_ns=expires_ns)

    def _propose(self, request, identity):
        observation = self._read("observation")
        frame = request["context"]["observation_id"]
        if (not observation or observation["id"] != frame
                or observation["epoch"] != request["context"]["control_epoch"]):
            return self._deny("STALE_FRAME")
        if self._read("pending") or self._read("claim:" + frame):
            return _hold("propose", "observation_already_claimed", "wait_verify", retry_after_ms=50)
        if not self._observation_live(observation):
            return self._deny("STALE_FRAME")
        if self.program:
            # Program publication currently exposes no proved focused receiver or target.
            return self._deny("UNSUPPORTED_CAPABILITY")
        step = observation["request"]["step"]
        decision = self.source.decide(observation["request"], step, {})
        target = observation["table"].get(decision["action"].get("kind"))
        if not target:
            return self._deny("HUMAN_NEEDED")
        binding = self._read("binding")
        body = dict(run=self.run, proposal_id="step-" + str(step + 1), host=binding["host"],
                    session=binding["session"], frame=frame, target=target["target"], decision=decision)
        if not self._observation_live(observation):
            return self._deny("STALE_FRAME")
        self._save({"pending": frame, "claim:" + frame: {"body": body, "epoch": request["context"]["control_epoch"],
                                                       "expires_ns": observation["expires_ns"]}})
        return self._settle(body, False)

    def _verify(self, request, identity):
        frame = request["context"]["observation_id"]
        claim = self._read("claim:" + frame)
        if not claim or not self._matches_resident_claim(request, claim):
            return self._deny("STALE_FRAME")
        if getattr(self, "verify_deadline", None) is not None:
            _, record = self.verify_poll
            if record is None:
                result = verification_result(claim["body"]["proposal_id"], frame, delivery_evidence(None), pending=True)
                return _hold("verification", "proposal_pending", "wait_verify", retry_after_ms=50, result=result)
            return self._settled_outcome(claim["body"], True, record)
        if self.recovery:
            reply = self._recover(claim["body"])
            if reply:
                return self._settled_outcome(claim["body"], True,
                                             {"native_reply": reply, "proposal": claim["body"]})
            return self._deny("INPUT_UNCERTAIN")
        return self._settle(claim["body"], True)

    def _poll_grant(self, request, binding):
        if self.verify_poll is not None:
            return self.verify_poll[0]
        context = request["context"]
        claim = self._read("claim:" + context["observation_id"])
        if not binding or not claim or not self._matches_resident_claim(request, claim):
            return None
        body = claim["body"]
        if (body["host"], body["session"], body["run"]) != (binding["host"], binding["session"], self.run):
            return None
        # A matched historical claim can return a pending receipt even without a native response.
        grant = self._lease(binding, {"holder": "ai", "control_epoch": context["control_epoch"]})
        if not _admitted(grant, request, self.identity):
            return None
        if not self.recovery and self._read("closed"):
            return None
        poll = self._poll_record(body, binding)
        record = None
        if poll is not None:
            record, historical = poll
            if record is None:
                grant = None
            elif not self.recovery:
                status = record["status"]
                returned = status.get("human_return")
                take_epoch = returned.get("take_epoch") if isinstance(returned, dict) else None
                if (status.get("holder") != "ai" or status["control_epoch"] not in (claim["epoch"], claim["epoch"] + 1)
                        or wire.positive(take_epoch) and take_epoch > claim["epoch"]):
                    grant, record = None, None
                elif historical:
                    # The journal is durable. A status sample from a previous poll cannot publish current authority.
                    record = {key: value for key, value in record.items() if key != "status"}
        self.verify_poll = (grant, record)
        return grant

    def _poll_record(self, body, binding):
        flight = self.verify_flight
        historical = flight is not None and flight[0] == body
        if not historical:
            if flight is not None and not flight[1].done():
                return None
            flight = self.verify_flight = (body, self.verify_pool.submit(self._poll_terminal, body, binding))
        try:
            record = flight[1].result(timeout=max(0, self.verify_deadline - time.monotonic()))
        except TimeoutError:
            return None
        self.verify_flight = None
        return record, historical

    def _poll_terminal(self, body, binding):
        # The worker reads the native journal. The serialized dispatcher owns all SQLite updates.
        record = {"proposal_id": body["proposal_id"]}
        try:
            reply = decode_message(self.client.proposal(json_bytes(body).decode(), True))
            if self._reply_matches(reply, body, self.recovery or self.config["host"]):
                record = {"native_reply": reply, "proposal": body}
        except (OSError, ValueError, KeyError, TypeError) as exc:
            record["native_code"] = getattr(exc, "code", "unknown")
        if self.recovery:
            return record if "native_reply" in record else None
        try:
            record["status"] = self._status(binding)
        except (OSError, ValueError, KeyError, TypeError):
            return None
        return record

    def _replay_verification(self, reply):
        if self.verify_deadline is not None and "status" not in (self.verify_poll[1] or {}):
            return dict(reply, result={key: value for key, value in reply["result"].items()
                                       if key != "next_context"})
        return reply

    @staticmethod
    def _matches_resident_claim(request, claim):
        body = claim["body"]
        context = request["context"]
        proposal_id = request["args"].get("proposal_id")
        # A legacy caller can renew its lease before polling the same observation.
        epochs = (claim["epoch"], claim["epoch"] + 1) if proposal_id is None else (claim["epoch"],)
        return (proposal_id in (None, body["proposal_id"]) and context["control_epoch"] in epochs
                and (context["observation_id"], context["session_id"], context["incarnation"]) ==
                    (body["frame"], body["session"], body["host"]))

    def _recover(self, body):
        # A successor proves enrollment by reading the original journal without dispatch.
        if body["proposal_id"] in self.rejoins:
            return self.rejoins[body["proposal_id"]]
        try:
            reply = decode_message(self.client.proposal(json_bytes(body).decode(), True))
        except ValueError:
            return None
        if self._reply_matches(reply, body, self.recovery or self.config["host"]):
            self.rejoins[body["proposal_id"]] = reply
            return reply

    def _reply_matches(self, reply, body, reply_host):
        return (reply["reply_host"], reply["original_host"], reply["proposal_id"], reply["run"]) == (
            reply_host, self.config["host"], body["proposal_id"], self.run)

    def _advance(self, body):
        if self._read("pending") == body["frame"]:
            observation = self._read("observation")
            require(observation["id"] == body["frame"], "foreign pending observation")
            self._save({"step": observation["request"]["step"] + 1, "pending": None})

    def _settle(self, body, rejoin):
        try:
            reply = (self.rejoins.get(body["proposal_id"]) if rejoin else None)
            if reply is None:
                reply = decode_message(self.client.proposal(json_bytes(body).decode(), rejoin))
        except ValueError as exc:
            code = getattr(exc, "code", "unknown")
            return self._settled_outcome(body, rejoin,
                                         {"native_code": code, "proposal_id": body["proposal_id"]})
        if not self._reply_matches(reply, body, self.config["host"]):
            return self._deny("INPUT_UNCERTAIN")
        status = self._status(self._read("binding"))
        return self._settled_outcome(body, rejoin, {"native_reply": reply, "status": status, "proposal": body})

    def _resident_result(self, body, reply):
        terminal = reply.get("terminal", {})
        before, after = terminal.get("before") or {}, terminal.get("after") or {}
        ack, effect = terminal.get("ack") or {}, terminal.get("effect") or {}
        frame = body["frame"]
        epoch = before.get("control_epoch")
        bound = (before.get("host"), before.get("session"), before.get("frame_id")) == (
            body["host"], body["session"], frame)
        joined = (bound and wire.positive(epoch) and ack.get("native") == "checked_xtest"
                  and ack.get("frame_id") == frame and ack.get("control_epoch") == epoch + 1)
        kind = None
        verb = body["decision"]["action"]["kind"]
        prior = terminal.get("prior_effect") or {}
        if (joined and wire.positive(before.get("sequence")) and wire.positive(after.get("sequence"))
                and after["sequence"] > before["sequence"] and wire.sha256(before.get("sha256"))
                and wire.sha256(after.get("sha256")) and isinstance(after.get("frame_id"), str)
                and after["frame_id"] not in ("", frame)):
            keys = ("host", "session", "xid", "pid", "start_time", "geometry_epoch", "width", "height")
            if all(after.get(key) == before[key] for key in keys) and after.get("control_epoch") == epoch + 1:
                if verb == "type":
                    if (prior.get("source") == effect.get("source") == "frame.ocr"
                            and (prior.get("frame_id"), prior.get("sha256")) == (frame, before["sha256"])
                            and (effect.get("frame_id"), effect.get("sha256")) == (after["frame_id"], after["sha256"])
                            and isinstance(prior.get("text"), str) and isinstance(effect.get("text"), str)
                            and effect["text"] != prior["text"]):
                        kind = "visible-buffer-insert"
                elif (verb == "key" and prior.get("source") == effect.get("source") == "note.txt"
                      and wire.sha256(prior.get("sha256")) and wire.sha256(effect.get("sha256"))
                      and prior["sha256"] != effect["sha256"]):
                    kind = "persisted-program-bytes"
        no_input = bound and terminal.get("status") == "settled" and terminal.get("dispatch_count") == 0
        proof = _EffectProof(kind, verb, body["target"], frame, after["frame_id"]) if kind else None
        return verification_result(body["proposal_id"], frame, delivery_evidence(terminal, joined=joined),
                                   proof=proof,
                                   already_satisfied=no_input,
                                   goal="verified" if no_input and verb == "done" and effect.get("source") == "note.txt"
                                   else "not_evaluated")

    def _settled_outcome(self, body, rejoin, record):
        reply = record.get("native_reply", {})
        result = self._resident_result(body, reply)
        evidence = self._describe(record)
        if self._evidence_fenced:
            return self._deny("HUMAN_NEEDED")
        current = record.get("status")
        if current is not None and result["status"] in {"settled", "already_satisfied"}:
            terminal = reply["terminal"]
            epoch = (terminal.get("ack") or terminal.get("before") or {}).get("control_epoch")
            if current.get("holder") != "ai" or current["control_epoch"] != epoch:
                return self._deny("INPUT_UNCERTAIN", evidence=evidence)
        if result["status"] not in {"settled", "already_satisfied"}:
            code = "REFUSED" if result["status"] == "refused" else "INPUT_UNCERTAIN"
            if code == "REFUSED" and not self.recovery and self._read("pending") == body["frame"]:
                self._save({"pending": None})
            return Outcome(True, code, result, evidence)
        if rejoin:
            self._advance(body)
        if current is not None and result["status"] == "settled":
            lease = self._lease(self._read("binding"), current)
            result["next_context"] = {key: getattr(lease, key) for key in SESSION_CONTEXT}
        return self._ok(result, evidence=evidence)
