"""Serve the bound registry over the parent process's private stdio lane."""

from base64 import b64encode
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from contextvars import copy_context
from copy import deepcopy
from dataclasses import replace
from functools import cache
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
import re
import select
import sys
from threading import Condition, Event, Lock, Thread
from time import monotonic_ns
import tomllib

from contracts import wire
from standpoint.control import (
    MAX_LINE, OBSERVE, PROPOSE, SESSION_CLOSE, ActionContext, Dispatcher, InvalidRequest, LaneIdentity, OpaqueClaim,
    Outcome, _hold, _opaque_proposal_refusal, _past_result, _reply as control_reply, _with_hold_detail, canonical,
    decode_message, project_reply_remedy, stdio_lines,
)
from standpoint.effects import delivery_evidence
from standpoint.observation import PNG, SCHEMA as OBSERVATION_SCHEMA
from standpoint.program import _dispatch_trace
from standpoint.protocol import RUN, RUN_TOOL, endpoint_tools, mcp_input_schema, refusal_message, validate
from standpoint.session import digest, json_bytes


VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
_NATIVE_WORK = {"atspi", "cdp", "dispatch_input", "launch", "observe_capture", "settle_probe"}
_NATIVE_WAIT = {"poll_wait", "queue_wait", "settle_wait"}
_NATIVE_STAGES = _NATIVE_WORK | _NATIVE_WAIT | {"dispatch", "hover"}
_DISPATCH_COMPONENTS = ("program_readback", "discarded_capture", "marks", "successor_projection")
_PROGRAM_COMPONENTS = ("ocr", "open_readiness", "program_open", "program_observe", "request_bookkeeping")
_DISPATCH_PRIORITY = ("program_readback", "discarded_capture", "ocr", "marks", "successor_projection",
                      "open_readiness", "program_open", "program_observe", "request_bookkeeping")
_MAX_PENDING = 16
_MAX_OVERFLOW_REPLIES = _MAX_PENDING
_CANCEL_REPLY_GRACE_NS = 100_000_000
_TIMED_TOOLS = {
    "standpoint_session_open", "standpoint_observe", "standpoint_propose",
    "standpoint_wait_verify", "standpoint_session_close", "standpoint_session_resume", RUN_TOOL,
}
_EOF_QUERIES = {"standpoint_capabilities", "standpoint_launch_list", "standpoint_session_list", "endpoint_status"}


def serve(control, source, sink, *, identity=None, cancelled=None):
    """Serve a live stream or a finite, seekable in-memory batch.

    Live sources should expose a file descriptor for shutdown polling. If
    read() can block without one, the embedding host must supply EOF to
    release the reader when the output disconnects.
    """
    try:
        _serve(control, source, sink, identity=identity, cancelled=cancelled)
    finally:
        clear = getattr(control.dispatcher, "clear_action_contexts", None)
        if clear is not None:
            clear()


@cache
def _server_info():
    project = Path(__file__).resolve().parents[1] / "pyproject.toml"
    if project.is_file():
        release = tomllib.loads(project.read_text(encoding="utf-8"))["project"]["version"]
    else:
        try:
            release = version("standpoint")
        except PackageNotFoundError:
            release = "absent"
    try:
        from standpoint._native import BUILD_REVISION
    except ImportError:
        BUILD_REVISION = None
    return {"name": "standpoint", "version": release, "buildRevision": BUILD_REVISION}


def build_identity():
    revision = _server_info()["buildRevision"]
    app = Path(sys.prefix).resolve()
    generation = app.parent
    if (revision is None or app.name != "app" or not re.fullmatch(r"gen-[0-9a-f]{48}", generation.name)
            or not (generation / "runtime/runtime-manifest.json").is_file()):
        return {"build_revision": revision, "generation": None}
    return {"build_revision": revision, "generation": generation.name}


def _request_id(value):
    if type(value) is str:
        value.encode()
    elif type(value) is not int:
        raise ValueError("invalid RPC id")
    return type(value), value


# A client may show its model the message alone. Each one says what happened and what to send next.
_REFUSALS = {
    "queue_overflow": f"This call did not run because {_MAX_PENDING} calls are waiting; wait for a reply, then send it "
                      "again.",
    "cancelled": "This call was cancelled before it ran and sent no input; send it again if you still need it.",
    "deadline": "timeout_ms ended before this call ran, so it sent no input; send it again with a larger timeout_ms, "
                "up to 30000.",
    "disconnected": "The connection closed before this call ran, so it sent no input; connect again and send it again.",
    "unsupported_dispatcher": "This server cannot run tool calls over MCP; start it with `standpoint mcp`.",
    -32600: f'Expected one JSON-RPC 2.0 request per line of at most {MAX_LINE} bytes, with jsonrpc "2.0", id, method '
            "and params; send initialize first, then tools/list and tools/call.",
    -32601: "Unknown method; use initialize, ping, tools/list or tools/call.",
}


def _transport_error(message_id, reason):
    return _reply(message_id, error={"code": -32000, "message": _REFUSALS[reason], "data": {"reason": reason}})


class _ProposalHandoff(Exception):
    """Return the admitted owner to MCP before the coordinator starts its response wait."""

    def __init__(self, owner, actor, ready):
        self.owner = owner
        self.actor = actor
        self.ready = ready


class _Call:
    """One RPC's clock and interrupt handoff, scoped to its lane and typed id."""

    def __init__(self, ingress_ns, params):
        self.ingress_ns = ingress_ns
        self.queued_ns = None
        self.dequeued_ns = None
        name = params.get("name") if isinstance(params, dict) else None
        self.drain_on_eof = isinstance(name, str) and name in _EOF_QUERIES
        arguments = params.get("arguments") if isinstance(name, str) and name in _TIMED_TOOLS else None
        self.is_proposal = name == "standpoint_propose" and isinstance(arguments, dict)
        timeout = arguments.get("timeout_ms") if isinstance(arguments, dict) else None
        # A zero-duration legacy wait is a poll.
        self.deadline_ns = ingress_ns + timeout * 1_000_000 if type(timeout) is int and 0 < timeout <= 30_000 else None
        self.interrupted_ns = None
        self._lock = Lock()
        self._reason = None
        self._control = None
        self._bound = False
        self._finished = False
        self._owner = None
        self.proposal_request = None
        self._accepted_claim = None
        self.notify_writer = None
        self.proposal_handoff = None
        self._proposal_changed = Condition(self._lock)

    def __deepcopy__(self, _memo):
        # The coordinator copies the normalized request before submitting it.
        # Its owner and the reader must share the same interrupt and clock.
        return self

    def refusal(self, now_ns):
        with self._lock:
            return self._refusal(now_ns)

    def _refusal(self, now_ns):
        if self._reason is not None:
            return self._reason
        if self.deadline_ns is not None and now_ns >= self.deadline_ns:
            return "deadline"

    def admit(self, context=None):
        # Order the final context spend against matching transport control.
        with self._lock:
            reason = self._refusal(monotonic_ns())
            if reason is None and context is not None:
                context.spent = True
            return reason

    @staticmethod
    def _wake(control, reason):
        return control.cancel if reason == "cancelled" else control.disconnect

    def bind_control(self, control):
        """Attach the admitted owner's request-scoped cancel/disconnect handle."""
        with self._lock:
            if self._bound:
                raise RuntimeError("RPC control already bound")
            self._bound = True
            reason = self._reason
            if not self._finished or self._owner is not None:
                self._control = control
        if reason is not None:
            self._wake(control, reason)()

    def bind_input(self):
        gate = _InputGate(self)
        self.bind_control(gate)
        return gate

    def interrupt(self, reason, when):
        # Record early interrupts before the dispatcher attaches an owner. The
        # returned wake must run outside both the call and the transport lock.
        with self._lock:
            if self._reason is not None or (self._finished and self._owner is None):
                return None
            self.interrupted_ns = when
            self._reason = reason
            self._proposal_changed.notify_all()
            if self._control is not None:
                return self._wake(self._control, reason)

    def follow(self, owner):
        # ACCEPTED ends the RPC, but the actor can still be waiting to bind
        # control or send input. Completion can race callback registration.
        with self._lock:
            self._owner = owner
            self._accepted_claim = self.proposal_request
        owner.add_done_callback(self._owner_done)
        if self.notify_writer is not None:
            self.notify_writer()
        if self.proposal_handoff is not None:
            self.proposal_handoff(owner)

    def cancellation(self):
        with self._lock:
            if self._reason == "cancelled":
                return self.interrupted_ns, self._accepted_claim
        return None, None

    def _owner_done(self, _future):
        with self._lock:
            self._owner = None
            self._control = None
            self._proposal_changed.notify_all()

    def wait_for_proposal(self, owner, deadline):
        """Return whether cancellation shortened this response wait."""
        deadline_ns = round(deadline * 1e9)
        with self._proposal_changed:
            while not owner.done():
                cutoff_ns = deadline_ns
                if self._reason == "cancelled":
                    cutoff_ns = min(cutoff_ns, self.interrupted_ns + _CANCEL_REPLY_GRACE_NS)
                remaining_ns = cutoff_ns - monotonic_ns()
                if remaining_ns <= 0:
                    return cutoff_ns < deadline_ns
                self._proposal_changed.wait(remaining_ns / 1e9)
        return False

    def finish(self):
        with self._lock:
            self._finished = True
            if self._owner is None:
                self._control = None
            return self._owner


class _InputGate:
    def __init__(self, call):
        self.call = call
        self.reason = None

    def cancel(self):
        self.reason = "cancelled"

    def disconnect(self):
        self.reason = "disconnected"

    def refusal(self):
        # Admission also sees an interrupt latched before its wake runs.
        return self.reason or self.call.admit()


def _frame(line):
    if line is None:
        return None, None, _reply(None, error={"code": -32600, "message": _REFUSALS[-32600]})
    try:
        message = decode_message(line)
    except (ValueError, RecursionError):
        return None, None, _reply(None, error={"code": -32700, "message": "Parse error"})
    try:
        if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
                or not isinstance(message.get("method"), str)):
            raise ValueError("invalid RPC request")
        key = _request_id(message["id"]) if "id" in message else None
    except ValueError:
        return None, None, _reply(None, error={"code": -32600, "message": _REFUSALS[-32600]})
    return key, message, None


def _fileno(stream):
    try:
        return stream.fileno()
    except (AttributeError, OSError):
        return None


class _Ingress:
    def __init__(self, source, sink, cancelled):
        self.source = source
        self.selectable = _fileno(source) is not None
        self.batch = not self.selectable and getattr(source, "seekable", lambda: False)()
        self.cancelled = cancelled
        self.output = None
        if (fd := _fileno(sink)) is not None:
            self.output = select.poll()
            self.output.register(fd, select.POLLERR | select.POLLHUP | select.POLLNVAL)
        self.stop = Event()
        self.changed = Condition()
        self.pending = deque()
        self.calls = {}
        self.closed = False
        self.error = None
        self.reader = Thread(target=self._read, name="standpoint-mcp-reader")

    def _stopped(self):
        return (self.stop.is_set() or (self.cancelled is not None and self.cancelled())
                or (self.output is not None and bool(self.output.poll(0))))

    def _interrupt(self, message, when):
        if message["method"] != "notifications/cancelled":
            return
        params = message.get("params")
        if (not isinstance(params, dict) or "requestId" not in params
                or ("reason" in params and not isinstance(params["reason"], str))):
            return
        try:
            key = _request_id(params["requestId"])
        except ValueError:
            return
        with self.changed:
            call = self.calls.get(key)
            if call is None:
                return
            wake = call.interrupt("cancelled", when)
            self.changed.notify_all()
        if wake is not None:
            wake()

    def _read(self):
        try:
            for line in stdio_lines(self.source, self._stopped if self.selectable else None):
                started = monotonic_ns()
                if self._stopped():
                    break
                key, message, refusal = _frame(line)
                if key is None and refusal is None:
                    self._interrupt(message, started)
                    continue
                call = _new_call(started, message)
                with self.changed:
                    if key is not None and key in self.calls:
                        # The outstanding request retains its reply ID.
                        continue
                    if self.batch:
                        # A finite in-memory exchange can apply backpressure
                        # instead of refusing the rest of the supplied batch.
                        self.changed.wait_for(lambda: self.stop.is_set() or len(self.pending) < _MAX_PENDING)
                        if self.stop.is_set():
                            break
                    if len(self.pending) >= _MAX_PENDING:
                        # Leave room to parse control notifications during an
                        # ordinary burst. Backpressure bounds sustained bursts.
                        while len(self.pending) >= _MAX_PENDING + _MAX_OVERFLOW_REPLIES and not self._stopped():
                            self.changed.wait(0.1)
                        if self._stopped():
                            break
                        refusal = refusal if refusal is not None else _transport_error(key[1], "queue_overflow")
                        message, call = None, None
                    if call is not None:
                        call.queued_ns = monotonic_ns()
                    if key is not None:
                        self.calls[key] = call
                    self.pending.append((key, message, refusal, call))
                    self.changed.notify()
        except Exception as error:
            self.error = error
        finally:
            self.disconnect(eof=self.error is None and not self._stopped())

    def disconnect(self, *, eof=False):
        # A finite batch drains its supplied requests. A live input half-close
        # drains only discovery and status. Latch before waking the consumer.
        when = monotonic_ns()
        with self.changed:
            self.closed = True
            wakes = [wake for call in self.calls.values()
                     if call is not None and not (eof and (self.batch or call.drain_on_eof))
                     if (wake := call.interrupt("disconnected", when)) is not None]
            self.changed.notify_all()
        for wake in wakes:
            try:
                wake()
            except Exception as error:
                if self.error is None:
                    self.error = error

    def __iter__(self):
        # Read ahead through notifications in a bounded in-memory batch.
        ready = _MAX_PENDING if self.batch else 1
        while True:
            with self.changed:
                self.changed.wait_for(lambda: self.closed or len(self.pending) >= ready)
                if not self.pending:
                    return
                key, message, refusal, call = self.pending.popleft()
                self.changed.notify()
                if call is not None:
                    call.dequeued_ns = monotonic_ns()
            yield key, message, refusal, call

    def release(self, key, owner=None):
        # Keep the typed id reserved until both flush and owner completion.
        # add_done_callback may run inline, outside the transport lock.
        if owner is not None:
            owner.add_done_callback(lambda _: self.release(key))
            return
        if key is not None:
            with self.changed:
                del self.calls[key]

    def notify_writer(self, _future=None):
        with self.changed:
            self.changed.notify_all()

    def _take_cancelled_proposal(self):
        for index, (key, _, _, call) in enumerate(self.pending):
            if call is not None and call.is_proposal and call.cancellation()[0] is not None:
                del self.pending[index]
                self.changed.notify_all()
                return key, call

    def wait_for_response(self, response, call):
        with self.changed:
            while not response.done():
                if call is not None and call.is_proposal:
                    cancelled_ns, claim = call.cancellation()
                    if cancelled_ns is not None and claim is None and response.cancel():
                        # The dispatch pool had yet to start this request.
                        break
                if (queued := self._take_cancelled_proposal()) is not None:
                    return queued
                self.changed.wait()


def _serve(control, source, sink, *, identity, cancelled):
    identity = control.identity if identity is None else identity
    endpoint = _McpSession(control, identity)
    ingress = _Ingress(source, sink, cancelled)
    with ThreadPoolExecutor(max_workers=_MAX_PENDING, thread_name_prefix="standpoint-mcp-dispatch") as pool:
        ingress.reader.start()
        try:
            for key, message, refusal, call in ingress:
                if ingress.batch or not endpoint.initialized or refusal is not None:
                    encoded = endpoint.response(key, message, refusal, call)
                    _send_response(ingress, sink, key, call, encoded)
                    continue
                if call is not None:
                    call.notify_writer = ingress.notify_writer
                response = pool.submit(copy_context().run, endpoint.response, key, message, refusal, call)
                response.add_done_callback(ingress.notify_writer)
                _send_live_response(ingress, sink, key, call, response)
        finally:
            ingress.stop.set()
            # Wake still-live owners before joining either transport worker.
            ingress.disconnect()
            ingress.reader.join()
    if ingress.error is not None:
        raise ingress.error


def _send_live_response(ingress, sink, key, call, response):
    while True:
        queued = ingress.wait_for_response(response, call)
        if queued is not None:
            cancelled_key, cancelled_call = queued
            encoded = _transport_error(cancelled_key[1], "cancelled")
            _send_response(ingress, sink, cancelled_key, cancelled_call, encoded)
        else:
            encoded = _transport_error(key[1], "cancelled") if response.cancelled() else response.result()
            _send_response(ingress, sink, key, call, encoded)
            return


def _send_response(ingress, sink, key, call, encoded):
    owner = call.finish() if call is not None else None
    _write_reply(sink, encoded)
    ingress.release(key, owner)


def _new_call(started, message):
    if message and message["method"] == "tools/call":
        return _Call(started, message.get("params", {}))


def _write_reply(sink, encoded):
    sink.write(encoded + b"\n")
    sink.flush()


def _argument_error_data(data, arguments, dispatcher, name=None, identity=None):
    """Add the call that the request, or its own live view, proves."""
    if not isinstance(dispatcher, Dispatcher):
        return data
    if (data["path"], data["reason"]) == ("/context", "invalid_context"):
        data = data | {"expected": "top-level context string of a new standpoint_observe reply"}
    return dispatcher.correct(name, data, arguments, identity)


class _McpSession:
    def __init__(self, control, identity):
        self.control = control
        self.identity = identity
        self.initialized = False

    def response(self, key, message, refusal, call):
        if refusal is not None:
            return refusal
        message_id = key[1]
        try:
            return self.dispatch(message_id, message, call)
        except InvalidRequest as error:
            code = error.code if type(error.code) is int else -32602
            if code == -32602:
                tools = getattr(self.control, "manifest", {}).get("tools")
                text = refusal_message(error, message.get("params"), tools)
                return _reply(message_id, error={"code": code, "message": text, "data": error.data})
            text = _REFUSALS.get(code, "Internal error")
            if (code, message["method"]) == (-32601, "tools/call"):
                names = ", ".join(tool["name"] for tool in self.control.manifest["tools"])
                text = f"Unknown tool name; use one of {names}."
            return _reply(message_id, error={"code": code, "message": text})
        except Exception:
            return _reply(message_id, error={"code": -32603, "message": "Internal error"})

    def dispatch(self, message_id, message, call):
        method, params = message["method"], message.get("params", {})
        if not isinstance(params, dict):
            raise InvalidRequest(-32602, "/params", "type", "object")
        if method == "initialize":
            version = params.get("protocolVersion")
            if self.initialized or not isinstance(version, str):
                raise InvalidRequest(-32602, "/protocolVersion", "invalid", "protocol version at initialization")
            enable_run = getattr(type(self.control), "enable_mcp_run", None)
            if enable_run is not None:
                enable_run(self.control)
            result = {"protocolVersion": version if version in VERSIONS else "2025-06-18",
                      "serverInfo": _server_info(), "capabilities": {"tools": {}}}
            self.initialized = True
        elif method == "ping":
            result = {}
        elif not self.initialized:
            raise InvalidRequest(-32600)
        elif method == "tools/list":
            result = {"tools": [tool | {"inputSchema": mcp_input_schema(tool["inputSchema"])}
                                for tool in self.control.manifest["tools"]]}
        elif method == "tools/call":
            name, arguments = params.get("name"), params.get("arguments", {})
            if not isinstance(name, str):
                raise InvalidRequest(-32602, "/name", "type", "tool name")
            if not isinstance(arguments, dict):
                raise InvalidRequest(-32602, "/arguments", "type", "object")
            return _tool_reply(message_id, self.control.dispatcher, name, arguments, self.identity, call.ingress_ns,
                               call=call)
        else:
            raise InvalidRequest(-32601)
        return _reply(message_id, result=result)


def _reply(message_id, **body):
    return json_bytes({"jsonrpc": "2.0", "id": message_id, **body})


def _interrupted_reply(request, sha, reason):
    code = "REFUSED" if reason == "deadline" else "CANCELLED"
    if request["op"] == PROPOSE and code == "CANCELLED":
        outcome = Outcome(True, code, {"status": "CANCELLED_BEFORE_INPUT", "dispatch_count": 0, "reason": reason})
    else:
        result = {"status": "REFUSED", "dispatch_count": 0, "reason": reason} if code == "REFUSED" else {}
        outcome = Outcome(False, code, result, error_detail={"stage": request["op"], "reason": reason})
    return control_reply(request, sha, outcome)


def _pre_input_terminal(request, sha, saved):
    if not isinstance(saved, dict):
        return None
    reason = saved["result"].get("reason") or saved.get("error_detail", {}).get("reason")
    if reason in ("cancelled", "disconnected", "deadline"):
        reply = _interrupted_reply(request, sha, reason)
        if saved == reply:
            return reply
        if reason == "deadline":
            if saved == reply | {"result": {}} or saved == {
                    key: value for key, value in reply.items() if key != "error_detail"}:
                return reply


def _journal_interruption(dispatcher, request, identity, sha, reason, saved):
    # Pre-input refusals have no actor proposal_id or successor lease. Replay
    # them under the original authority without consuming the live observation.
    def record():
        if saved is not None:
            return saved
        key = request["request_id"]
        prior = dispatcher.requests.claim(key, sha)
        if prior is not None:
            # A competing claim belongs to the normal dispatcher. It must
            # revalidate its own result, never report a second terminal.
            return _pre_input_terminal(request, sha, prior)
        reply = _interrupted_reply(request, sha, reason)
        dispatcher.requests.complete(key, sha, reply)
        return reply

    if dispatcher.authority is None:
        with dispatcher.lock:
            actor = dispatcher.sessions.get(request["context"]["session_id"])
            if (identity == dispatcher.identity and not dispatcher.stopping.is_set()
                    and actor is not None and actor.admits(request)):
                return record()
    else:
        with dispatcher._serialization(request, identity) as available:
            if isinstance(available, Outcome):
                return control_reply(request, sha, available)
            if dispatcher._has_lease(request, identity):
                return record()
    return control_reply(request, sha, Outcome(False, "NO_LEASE"))


def _bound_proposal(dispatcher, request, identity, sha, opaque, action, call):
    """Provisioned lanes can return a receipt after their own input advanced the lease."""
    key, entry = request["request_id"], opaque.context

    def replay(saved):
        if isinstance(saved, dict):
            if dispatcher.replay_verification is not None:
                return _with_hold_detail(dispatcher.replay_verification(saved))
            return _with_hold_detail(dict(saved, result=_past_result(saved["result"])))
        if saved == "UNCERTAIN_OUTCOME" and key in dispatcher._pending_proposals:
            return control_reply(request, sha, _hold("replay", "original_request_pending", "retry_original",
                                                     retry_after_ms=50, result={"status": "pending"}))
        return control_reply(request, sha, Outcome(False, saved))

    def lookup():
        if opaque.scope != dispatcher._context_scope or entry.identity != identity:
            raise dispatcher._invalid_context()
        saved = dispatcher.requests.lookup(key, sha, opaque=opaque)
        if saved is not None:
            return replay(saved)
        if dispatcher._facade_live is None or dispatcher._contexts.get(entry.token) is not entry:
            raise dispatcher._invalid_context()

    with dispatcher._contexts_lock:
        if (reply := lookup()) is not None:
            return reply
    status = dispatcher._facade_live(entry, True)
    with dispatcher._serialization(request, identity) as available:
        if isinstance(available, Outcome):
            return control_reply(request, sha, available)
        admitted = status is True and dispatcher._has_lease(request, identity)
        with dispatcher._contexts_lock:
            # Native validation ran unlocked. A competing call may now own this ID.
            if (reply := lookup()) is not None:
                return reply
            current = dispatcher._facade_live(entry, False)
            if status is False or current is False:
                raise dispatcher._invalid_context()
            refusal = status if current is True else current
            if current in {"STALE_FRAME", "HOLD"}:
                if status in {"NO_LEASE", "INPUT_UNCERTAIN"}:
                    refusal = status
                elif status is True and not admitted:
                    refusal = "NO_LEASE"
            if refusal is not True:
                return control_reply(request, sha, _opaque_proposal_refusal(refusal))
            if dispatcher._check_action(entry, action) is False:
                return control_reply(request, sha, Outcome(False, "UNSUPPORTED_CAPABILITY"))
            if not admitted:
                return control_reply(request, sha, _opaque_proposal_refusal("NO_LEASE"))
            saved = dispatcher.requests.claim(key, sha, opaque=opaque)
            if saved is not None:
                return replay(saved)
            spend = None if request["dry_run"] else entry
            if call is not None:
                reason = call.admit(spend)
                if reason is not None:
                    reply = _interrupted_reply(request, sha, reason)
                    dispatcher.requests.complete(key, sha, reply)
                    return reply
            elif spend is not None:
                spend.spent = True
            dispatcher._pending_proposals.add(key)
        try:
            # Reuse the serialized facade lease check; BoundControl._propose rechecks lease and publication under lock.
            reply = dispatcher._execute_claim(request, identity, sha, admitted=admitted)
        finally:
            with dispatcher._contexts_lock:
                dispatcher._pending_proposals.remove(key)
    return dispatcher._finish_context(request, reply, identity, publish=True)


def _dispatch_bound_call(dispatcher, tool, params, identity, call):
    """Authenticate opaque bindings for normalization before checking fresh input authority."""
    resolved = action_arg = scope = None

    def resolve(token, action, principal):
        nonlocal resolved, action_arg, scope
        with dispatcher._contexts_lock:
            scope = dispatcher._context_scope
            entry = dispatcher._contexts.get(token)
            if entry is None and action is None and dispatcher.authority is None:
                entry = dispatcher._opaque_cleanup_grant(scope, token, principal)
            if entry is None:
                if not isinstance(principal, LaneIdentity) or not token.isascii():
                    raise dispatcher._invalid_context()
                binding = dispatcher.requests.context_binding(scope, token, principal)
                if binding is None:
                    raise dispatcher._invalid_context()
                entry = ActionContext(token, principal, binding, frozenset(), None, None, spent=True)
            elif entry.identity != principal:
                raise dispatcher._invalid_context()
            resolved = entry
            action_arg = action
            return entry.binding

    request = dispatcher.registry.from_mcp(tool, params, identity, resolve_context=resolve)
    if call is not None and hasattr(request, "started"):
        request.started = call.ingress_ns / 1e9
    saved = None
    op = request["op"]
    opaque = None
    if resolved is not None or (call is not None and op == PROPOSE):
        sha = digest(canonical(request))
        if resolved is not None:
            opaque = OpaqueClaim(scope, resolved, digest(canonical(params)) if op == PROPOSE else None)
            if op == PROPOSE and dispatcher.authority is not None:
                return _bound_proposal(dispatcher, request, identity, sha, opaque, action_arg, call)
        saved = dispatcher.requests.lookup(request["request_id"], sha, opaque=opaque)
    reason = None
    dynamic_opaque = resolved is not None and dispatcher.authority is None
    if dynamic_opaque:
        request.opaque_claim = opaque
        request.opaque_action = action_arg
        if saved is None:
            if op == PROPOSE:
                request.opaque_status = dispatcher._dynamic_context_status(resolved, True)
                request.mcp_call = call
            elif op == SESSION_CLOSE and call is not None:
                reason = call.admit()
    elif resolved is not None and saved is None:
        with dispatcher._contexts_lock:
            if dispatcher._contexts.get(resolved.token) is not resolved:
                raise dispatcher._invalid_context()
            if call is not None:
                reason = call.admit()
    elif call is not None:
        reason = call.admit()
    if call is not None and op == PROPOSE and not dynamic_opaque:
        terminal = _pre_input_terminal(request, sha, saved)
        if (reason is not None and saved is None) or terminal is not None:
            reply = _journal_interruption(dispatcher, request, identity, sha, reason, terminal)
            if reply is not None:
                return reply
        elif saved is None and hasattr(request, "started") and not request["dry_run"]:
            request.mcp_call = call
    elif reason is not None:
        return _interrupted_reply(request, digest(canonical(request)), reason)
    if op == PROPOSE and call is not None and getattr(request, "mcp_call", None) is call:
        # Only follow() confirms that this submission owns the durable claim.
        call.proposal_request = request["request_id"], sha
        reply = _dispatch_proposal(dispatcher, request, identity, sha, call)
    else:
        reply = dispatcher._dispatch(request, identity)
    reply = _with_hold_detail(reply)
    if resolved is not None and not dynamic_opaque and saved is None:
        with dispatcher._contexts_lock:
            if scope == dispatcher._context_scope:
                dispatcher.requests.remember_context(scope, request["request_id"], resolved, sha=sha)
    return dispatcher._finish_context(request, reply, identity, publish=True)


def _dispatch_proposal(dispatcher, request, identity, sha, call):
    from standpoint.coordinator import TransportCoordinator, _with_error_detail

    if not isinstance(dispatcher, TransportCoordinator):
        return dispatcher._dispatch(request, identity)

    request_id = request["request_id"]

    def handoff(owner):
        # follow() runs with the coordinator lock held, after the owner has
        # been registered in both maps. Capture it before those entries can retire.
        raise _ProposalHandoff(owner, dispatcher.flights[request_id], dispatcher.proposal_ready[request_id])

    call.proposal_handoff = handoff
    try:
        return dispatcher._dispatch(request, identity)
    except _ProposalHandoff as admitted:
        # dispatch_mcp_call still pins this reply. Only the RPC waiter moves here.
        reply = _wait_proposal_reply(dispatcher, request, sha, call, admitted)
        return _with_error_detail(reply)
    finally:
        call.proposal_handoff = None


def _wait_proposal_reply(dispatcher, request, sha, call, admitted):
    owner, actor, ready = admitted.owner, admitted.actor, admitted.ready
    shortened = call.wait_for_proposal(owner, ready.deadline)
    try:
        reply = owner.result(timeout=0)
    except TimeoutError:
        reply = None
    with dispatcher.lock:
        if reply is None:
            if request["request_id"] not in dispatcher.flights:
                reply = dispatcher._recorded_reply(request, sha)
            else:
                reply = dispatcher._accepted(request, sha, actor)
                if not shortened or reply["code"] != "ACCEPTED":
                    return reply
                settled = _settled_cancelled_proposal(dispatcher, actor, request, sha, ready)
                if settled is None:
                    return reply
                reply = settled
        return dispatcher._publish_context(actor, request, sha, reply)


def _settled_cancelled_proposal(dispatcher, actor, request, sha, ready):
    # Apply the coordinator's settled fallback at the earlier RPC cutoff.
    # The owner's original deadline still governs delivery and view cleanup.
    request_id = request["request_id"]
    with actor.view_lock:
        proposal = actor.proposal
        if proposal is None or proposal.request_id != request_id or ready.is_set():
            return None
        outcome = proposal.outcome
        if outcome is None or outcome.code not in {"SETTLED", "UNPROVED"}:
            return None
        delivery = outcome.result.get("delivery") or delivery_evidence(None)
        if delivery.get("status") != "delivered":
            return None
        view = actor.successor_view
        if view is not None and view.request_id == request_id:
            view.abandoned = True
            outcome = view.fallback
        elif "next_context" in outcome.result:
            outcome = replace(outcome, result=outcome.result | {"next_action": "observe"})
        if (actor.closing.is_set() or dispatcher.stopping.is_set()) and "next_context" in outcome.result:
            outcome = replace(outcome, result=_past_result(outcome.result))
        reply = dispatcher._record(request, sha, outcome)
        ready.set()
        return reply


def _tool_reply(message_id, dispatcher, name, arguments, identity, started, *, call=None):
    # Keep request evidence pinned through context publication and the last file read.
    scope = getattr(type(dispatcher), "_mcp_reply_scope", None)
    with scope(dispatcher, arguments) if scope is not None else nullcontext():
        return _render_tool_reply(message_id, dispatcher, name, arguments, identity, started, call=call)


def _render_tool_reply(message_id, dispatcher, name, arguments, identity, started, *, call):
    # The cooperative dispatcher binds only an authenticated, request-scoped
    # owner and carries this clock through its last pre-input check.
    cooperative = getattr(dispatcher, "dispatch_mcp_call", None) if call is not None else None
    admitted = monotonic_ns()
    if call is not None and (reason := call.refusal(admitted)) is not None:
        return _transport_error(message_id, reason)
    trace = []
    token = _dispatch_trace.set(trace)
    try:
        if cooperative is not None:
            reply = cooperative(name, arguments, identity, call)
        elif call is not None:
            dispatch = getattr(dispatcher, "dispatch_mcp", None)
            if getattr(dispatch, "__func__", None) is not Dispatcher.dispatch_mcp:
                return _transport_error(message_id, "unsupported_dispatcher")
            reply = _dispatch_bound_call(dispatcher, name, arguments, identity, call)
        else:
            reply = dispatcher.dispatch_mcp(name, arguments, identity)
    except InvalidRequest as error:
        error.data = _argument_error_data(error.data, arguments, dispatcher, name, identity)
        raise
    finally:
        _dispatch_trace.reset(token)
    dispatched = monotonic_ns()
    dispatch_spans = tuple(trace)
    spans = _native_reply_spans(dispatcher, identity, reply)
    if "_run_measurements" in reply:
        reply = {key: value for key, value in reply.items() if key != "_run_measurements"}
    image = reply.get("_endpoint_image")
    result = reply.get("result")
    if "_endpoint_image" in reply:
        reply = {key: value for key, value in reply.items() if key != "_endpoint_image"}
    elif (reply["ok"] and reply.get("op") == OBSERVE and isinstance(result, dict)
          and result.get("schema") == OBSERVATION_SCHEMA):
        reply, image = _observation_content(reply, dispatcher, identity)
    if name.startswith("endpoint_") and isinstance(result := reply.get("result"), dict):
        if "_native_timing" in result:
            result = {key: value for key, value in result.items() if key != "_native_timing"}
        if isinstance(terminal := result.get("terminal"), dict) and "_native_timing" in terminal:
            result = result | {"terminal": {key: value for key, value in terminal.items() if key != "_native_timing"}}
        reply = reply | {"result": result}
    reply = project_reply_remedy(reply)
    if (reply.get("code") == "NO_LEASE" and isinstance(detail := reply.get("error_detail"), dict)
            and isinstance(action := detail.get("next_action"), str) and action):
        reply["next_action"] = action
    return _encode_tool_reply(message_id, reply, image, started=started, admitted=admitted,
                              dispatched=dispatched, call=call, spans=spans, dispatch_spans=dispatch_spans)


def _encode_tool_reply(message_id, reply, image, *, started, admitted, dispatched, call, spans=(), dispatch_spans=()):
    projected = monotonic_ns()
    text = json_bytes(json_bytes(reply).decode())
    prefix = b'{"jsonrpc":"2.0","id":' + json_bytes(message_id) + b',"result":{"isError":'
    is_error = json_bytes(not reply["ok"])
    image_content = b"," + json_bytes(image) if image is not None else b""
    finished = monotonic_ns()
    queue_wait = call.dequeued_ns - call.queued_ns if call is not None and call.dequeued_ns is not None else 0
    elapsed, excluded = _timing_buckets(started, admitted, dispatched, projected, finished, spans, queue_wait)
    timing = _timing_report(elapsed, finished - started)
    timings = {"timing": timing}
    if (dispatch_spans or excluded) and any(stage["name"] == "dispatch" for stage in timing["stages"]):
        components = _dispatch_components(dispatch_spans, excluded, admitted, dispatched)
        if components.keys() - {"request_bookkeeping"}:
            timings["dispatch_breakdown"] = _tool_dispatch_breakdown(elapsed, components)
    timing_text = json_bytes(json_bytes(timings).decode())
    # Both strings enclose JSON objects. Append the escaped timing member inside the reply object.
    return b"".join((prefix, is_error, b',"content":[{"type":"text","text":', text[:-2], b",",
                     timing_text[2:], b"}", image_content, b"]}}"))


def _native_reply_spans(dispatcher, identity, reply):
    """Use the binding, frame and native receipt already joined by the dispatcher."""
    op = reply.get("op")
    if op == RUN:
        # Both timing projections must subtract the same native windows.
        return list(_native_spans({"_native_timing": reply.get("_run_measurements")}))
    result = reply.get("result")
    result = result if isinstance(result, dict) else {}
    spans = list(_native_spans(result))
    if op not in {"standpoint.session.open", "standpoint.observe", "standpoint.propose"}:
        return spans
    observed = result if op == "standpoint.observe" else result.get("observation")
    observed = observed if isinstance(observed, dict) else {}
    session_id = result.get("session_id") or observed.get("session_id")
    actor = getattr(dispatcher, "sessions", {}).get(session_id)
    if op == "standpoint.session.open" and reply["ok"]:
        allocation = getattr(actor, "allocation", None)
        spans.extend(_native_spans(getattr(allocation, "binding", None)))
    retained = getattr(actor, "observation", None)
    if retained is not None and observed.get("observation_id") == retained.identity:
        frame_id = retained.metadata.get("frame_id")
        frame = observed.get("frame")
        if isinstance(frame, dict) and frame_id is not None and frame.get("id") == frame_id:
            spans.extend(_native_spans(retained.metadata))
    if op == "standpoint.propose" and (references := reply.get("evidence")):
        spans.extend(_proposal_spans(getattr(dispatcher, "images", None), identity, references[0]))
    return spans


def _native_spans(result):
    if isinstance(result, dict):
        for value in (result, result.get("terminal")):
            if not isinstance(value, dict):
                continue
            timing = value.get("_native_timing")
            if isinstance(timing, dict):
                yield timing
            elif isinstance(timing, list):
                yield from timing


def _proposal_spans(images, identity, reference):
    from standpoint.cli import _directory_fd, _require_same_directory
    from standpoint.observation import DESCRIPTION_LIMIT

    if images is None or identity != images.owner or not isinstance(reference, dict):
        return ()
    sha = reference.get("sha256")
    if not isinstance(sha, str) or re.fullmatch(r"[a-f0-9]{64}", sha) is None:
        return ()
    name = f"{sha}.json"
    if reference.get("path") != images.prefix + name:
        return ()
    try:
        with _directory_fd(images.directory) as fd:
            images._check_directory(fd)
            data = images._read(fd, name, sha, DESCRIPTION_LIMIT)
            _require_same_directory(images.directory, fd)
        return tuple(_native_spans(json.loads(data)))
    except (OSError, ValueError, RecursionError):
        return ()


def _native_window(record, admitted, dispatched):
    if isinstance(record, dict):
        begin, end = record.get("begin_ns"), record.get("end_ns")
        rows = record.get("stages")
        if not isinstance(rows, list) or not 1 <= len(rows) <= len(_NATIVE_STAGES):
            return None
    elif isinstance(record, (list, tuple)) and len(record) == 3:
        # A persisted terminal may still carry the original interval representation.
        name, begin, end = record
        rows = ((name, begin, end - begin),) if type(begin) is int and type(end) is int else ()
    else:
        return None
    if type(begin) is not int or type(end) is not int or not admitted <= begin < end <= dispatched:
        return None
    elapsed = {}
    previous = begin - 1
    for row in rows:
        if not isinstance(row, (list, tuple)) or len(row) != 3:
            return None
        name, first, duration = row
        if (not isinstance(name, str) or name not in _NATIVE_STAGES or name in elapsed
                or type(first) is not int or type(duration) is not int
                or not previous < first < end or not 0 < duration <= end - first):
            return None
        elapsed[name] = duration
        previous = first
    if elapsed and rows[0][1] == begin and sum(elapsed.values()) == end - begin:
        return begin, end, elapsed
    return None


def _dispatch_components(spans, native_exclusions, admitted, dispatched):
    # Mixed native windows compact repeated slices. Their first timestamps
    # cannot locate the native residual within the window.
    events = [(point, "native", change) for begin, end, _ in native_exclusions
              for point, change in ((begin, 1), (end, -1))]
    for name, begin, end in spans:
        if (name in _DISPATCH_PRIORITY and type(begin) is int and type(end) is int
                and admitted <= begin < end <= dispatched):
            events.extend(((begin, name, 1), (end, name, -1)))

    active, elapsed = Counter(), Counter()
    if hover := sum(stages.get("hover", 0) for _, _, stages in native_exclusions):
        elapsed["hover"] = hover
    previous = admitted
    for point, name, change in sorted(events):
        if point > previous and not active["native"]:
            # Narrow producers take precedence over their enclosing phase.
            if component := next((name for name in _DISPATCH_PRIORITY if active[name]), None):
                elapsed[component] += point - previous
        active[name] += change
        previous = point
    return elapsed


def _timing_buckets(started, admitted, dispatched, projected, finished, spans, queue_wait):
    elapsed = {}

    def add(name, duration):
        if duration:
            elapsed[name] = elapsed.get(name, 0) + duration

    add("queue_wait", queue_wait)
    add("admit", admitted - started - queue_wait)
    native = [window for record in spans if (window := _native_window(record, admitted, dispatched))]
    excluded = []
    cursor = admitted
    for begin, end, breakdown in sorted(native, key=lambda window: window[:2]):
        if begin < cursor:
            continue
        add("dispatch", begin - cursor)
        for name, duration in breakdown.items():
            # Native rows are already exclusive of their nested waits.
            add("dispatch" if name == "hover" else name, duration)
        if breakdown.keys() != {"dispatch"}:
            excluded.append((begin, end, breakdown))
        cursor = end
    add("dispatch", dispatched - cursor)
    add("project", projected - dispatched)
    add("serialize", finished - projected)
    return elapsed, excluded


def _timing_ms(offset, duration):
    # Round cumulative endpoints so the displayed stage totals conserve total_ms.
    return (round((offset + duration) / 1000) - round(offset / 1000)) / 1000


def _timing_stages(elapsed):
    offset = 0
    for name, duration in elapsed.items():
        ms = _timing_ms(offset, duration)
        if ms > 0:
            yield name, offset, duration, ms
        offset += duration


def _tool_timing(started, admitted, dispatched, projected, finished, spans, *, queue_wait=0):
    elapsed, _ = _timing_buckets(started, admitted, dispatched, projected, finished, spans, queue_wait)
    return _timing_report(elapsed, finished - started)


def _timing_report(elapsed, duration):
    stages = [{"name": name, "ms": ms, "kind": "wait" if name in _NATIVE_WAIT else "work"}
              for name, _, _, ms in _timing_stages(elapsed)]
    return {"total_ms": _timing_ms(0, duration), "stages": stages}


def _tool_dispatch_breakdown(elapsed, components):
    offset, duration = next((offset, duration) for name, offset, duration, _ in _timing_stages(elapsed)
                            if name == "dispatch")
    components["unattributed"] = duration - sum(components.values())
    breakdown = {}
    present = [name for name in _PROGRAM_COMPONENTS if components[name]]
    if components["hover"] or "cdp" in elapsed:
        present.append("hover")
    for component in (*_DISPATCH_COMPONENTS, *present, "unattributed"):
        part = components[component]
        if component == "successor_projection" and components["hover"] and not part:
            continue
        breakdown[component] = _timing_ms(offset, part)
        offset += part
    return breakdown


def _observation_content(reply, dispatcher, identity):
    observed = reply["result"]
    reference = observed["image"].get("evidence")
    if reference is None:
        return reply, None
    reader = getattr(dispatcher, "observation_image", None)
    data = reader(reference, identity) if callable(reader) else None
    if data is None or observed["image"]["sha256"] != reference["sha256"]:
        public = observed | {"image": {"status": "failed"},
                             "capabilities": observed["capabilities"] | {"image": False},
                             "limitations": [*observed["limitations"], "image_evidence_unavailable"]}
        return reply | {"result": public}, None
    public = observed | {"image": {"mime_type": PNG, "sha256": reference["sha256"], "content_index": 1}}
    return reply | {"result": public}, {"type": "image", "mimeType": PNG, "data": b64encode(data).decode("ascii")}


class EndpointControl:
    """Expose the exact live binding selected when the stdio process starts."""

    def __init__(self, client, host, selector):
        from standpoint._native import HostError

        self.client, self.identity, self.selector = client, host, selector
        self.error = HostError
        live = self._status()["live"]
        if live is None:
            err = HostError("endpoint_not_open")
            err.rc, err.code, err.detail = 2, "endpoint_not_open", "endpoint_not_open"
            raise err
        self.session = live["session"]
        self.run = live["run"]
        self.frame = None
        self._tools = endpoint_tools()

    @property
    def manifest(self):
        return {"tools": deepcopy(list(self._tools.values()))}

    @property
    def dispatcher(self):
        return self

    def clear_action_contexts(self):
        self.frame = None

    def _status(self):
        return json.loads(self.client.endpoint(self.identity, {"op": "status", "selector": self.selector}))

    def _rejoined_frame(self, proposal, result):
        terminal = result.get("terminal")
        # Native rejoin checks the submitted body's canonical digest against the journal.
        return (self.frame is not None
                and json.loads(self.frame.metadata)["frame_id"] == proposal["frame"]
                and (result.get("run"), result.get("proposal_id"), result.get("original_host"),
                     result.get("reply_host")) == (self.run, proposal["proposal_id"], self.identity, self.identity)
                and isinstance(result.get("body_sha256"), str)
                and re.fullmatch(r"[a-f0-9]{64}", result["body_sha256"])
                and isinstance(terminal, dict) and terminal.get("status") in {"settled", "refused", "unknown"}
                and terminal.get("reason") != "intent_without_terminal")

    def dispatch_mcp(self, name, arguments, _identity):
        return self.dispatch_mcp_call(name, arguments, _identity, None)

    def dispatch_mcp_call(self, name, arguments, _identity, call):
        if not isinstance(name, str) or name not in self._tools:
            raise InvalidRequest(-32601)
        submits = name in {"endpoint_propose", "endpoint_rejoin"}
        schema = self._tools[name]["inputSchema"]
        # Native endpoint validation owns the nested proposal and exact journal match.
        validate(arguments, schema | {"properties": {"proposal": {"type": "object"}}} if submits else schema)
        try:
            if name == "endpoint_status":
                result = self._status()
                live = result["live"] or {}
                if (live.get("session"), live.get("run")) != (self.session, self.run):
                    self.frame = None
                    return {"ok": False, "code": "foreign_endpoint_binding"}
            elif name == "endpoint_observe":
                self.frame = None
                frame = self.client.endpoint_frame(self.identity, self.selector, self.session)
                result = json.loads(frame.metadata)
                image = b64encode(frame.encode_png()).decode("ascii")
                # The guest target stays usable while its native credit is held.
                self.frame = frame
                return {"ok": True, "result": result,
                        "_endpoint_image": {"type": "image", "mimeType": "image/png", "data": image}}
            elif submits:
                proposal = arguments["proposal"]
                gate = call.bind_input() if call is not None and name == "endpoint_propose" else None
                try:
                    encoded = json_bytes(proposal).decode()
                except UnicodeEncodeError:
                    raise InvalidRequest(-32602, "/proposal", "invalid_utf8", "UTF-8 object") from None
                refusal = gate.refusal if gate is not None else call.admit if call is not None else None
                if refusal is not None and (reason := refusal()) is not None:
                    result = {"reason": reason}
                    if name == "endpoint_propose":
                        result["dispatch_count"] = 0
                    return {"ok": False, "code": "REFUSED", "result": result}
                result = json.loads(self.client.endpoint_proposal(
                    self.identity, self.selector, self.session, encoded, name == "endpoint_rejoin",
                ))
                if name == "endpoint_propose" or self._rejoined_frame(proposal, result):
                    self.frame = None
            else:
                raise InvalidRequest(-32601)
            return {"ok": True, "result": result}
        except self.error as error:
            proposal = arguments.get("proposal", {})
            if error.code in {
                "foreign_endpoint", "foreign_host", "retired_session",
                "unknown_endpoint", "endpoint_retired", "stale_endpoint_revision",
            } or (error.code == "foreign_endpoint_binding" and (
                not submits or (proposal.get("session"), proposal.get("host"), proposal.get("run"))
                == (self.session, self.identity, self.run)
            )):
                self.frame = None
            detail = error.detail
            if (error.rc, error.code) == (2, "invalid_message"):
                fields = wire.native_fault_fields(error.code, error.rc, detail)
                detail = json_bytes(fields or {"path": "/", "expected": "valid JSON message"}).decode()
            return {"ok": False, "rc": error.rc, "code": error.code, "detail": detail}
