"""Serve the bound registry over the parent process's private stdio lane."""

from base64 import b64encode
from copy import deepcopy
from functools import cache
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
import re
import sys
from time import monotonic_ns
import tomllib

from standpoint.control import OBSERVE, InvalidRequest, decode_message, project_reply_remedy, stdio_lines
from standpoint.observation import PNG, SCHEMA as OBSERVATION_SCHEMA
from standpoint.protocol import endpoint_tools, mcp_input_schema, validate
from standpoint.session import json_bytes


VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
_NATIVE_WORK = {"atspi", "cdp", "dispatch_input", "launch", "observe_capture", "settle_probe"}
_NATIVE_WAIT = {"poll_wait", "queue_wait", "settle_wait"}
_NATIVE_STAGES = _NATIVE_WORK | _NATIVE_WAIT | {"dispatch"}


def serve(control, source, sink, *, identity=None, cancelled=None):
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


def _serve(control, source, sink, *, identity, cancelled):
    identity = control.identity if identity is None else identity
    initialized = False
    for line in stdio_lines(source, cancelled):
        started = monotonic_ns()
        message_id = None
        try:
            if line is None:
                raise InvalidRequest(-32600)
            try:
                message = decode_message(line)
            except (ValueError, RecursionError):
                encoded = _reply(None, error={"code": -32700, "message": "Parse error"})
            else:
                if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
                        or not isinstance(message.get("method"), str)):
                    raise InvalidRequest(-32600)
                if "id" not in message:
                    continue
                candidate = message["id"]
                if type(candidate) not in (int, str):
                    raise InvalidRequest(-32600)
                if isinstance(candidate, str):
                    try:
                        candidate.encode()
                    except UnicodeError:
                        raise InvalidRequest(-32600) from None
                message_id = candidate
                method, params = message["method"], message.get("params", {})
                if not isinstance(params, dict):
                    raise InvalidRequest(-32602, "/params", "type", "object")
                if method == "initialize":
                    version = params.get("protocolVersion")
                    if initialized or not isinstance(version, str):
                        raise InvalidRequest(-32602, "/protocolVersion", "invalid", "protocol version at initialization")
                    result = {"protocolVersion": version if version in VERSIONS else "2025-06-18",
                              "serverInfo": _server_info(),
                              "capabilities": {"tools": {}}}
                    initialized = True
                elif method == "ping":
                    result = {}
                elif not initialized:
                    raise InvalidRequest(-32600)
                elif method == "tools/list":
                    result = {"tools": [tool | {"inputSchema": mcp_input_schema(tool["inputSchema"])}
                                        for tool in control.manifest["tools"]]}
                elif method == "tools/call":
                    name, arguments = params.get("name"), params.get("arguments", {})
                    if not isinstance(name, str):
                        raise InvalidRequest(-32602, "/name", "type", "tool name")
                    if not isinstance(arguments, dict):
                        raise InvalidRequest(-32602, "/arguments", "type", "object")
                    encoded = _tool_reply(message_id, control.dispatcher, name, arguments, identity, started)
                else:
                    raise InvalidRequest(-32601)
                if method != "tools/call":
                    encoded = _reply(message_id, result=result)
        except InvalidRequest as error:
            code = error.code if type(error.code) is int else -32602
            refusal = {"code": code, "message": "Request refused"}
            if code == -32602:
                refusal["data"] = error.data
            encoded = _reply(message_id, error=refusal)
        except Exception:
            encoded = _reply(message_id, error={"code": -32603, "message": "Internal error"})
        sink.write(encoded + b"\n")
        sink.flush()


def _reply(message_id, **body):
    return json_bytes({"jsonrpc": "2.0", "id": message_id, **body})


def _tool_reply(message_id, dispatcher, name, arguments, identity, started):
    admitted = monotonic_ns()
    reply = dispatcher.dispatch_mcp(name, arguments, identity)
    dispatched = monotonic_ns()
    spans = _native_reply_spans(dispatcher, identity, reply)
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
    projected = monotonic_ns()
    text = json_bytes(json_bytes(reply).decode())
    prefix = b'{"jsonrpc":"2.0","id":' + json_bytes(message_id) + b',"result":{"isError":'
    is_error = json_bytes(not reply["ok"])
    image_content = b"," + json_bytes(image) if image is not None else b""
    finished = monotonic_ns()
    timing = _tool_timing(started, admitted, dispatched, projected, finished, spans)
    timing_text = json_bytes(json_bytes({"timing": timing}).decode())
    # Both strings enclose JSON objects. Append the escaped timing member inside the reply object.
    return b"".join((prefix, is_error, b',"content":[{"type":"text","text":', text[:-2], b",",
                     timing_text[2:], b"}", image_content, b"]}}"))


def _native_reply_spans(dispatcher, identity, reply):
    """Use the binding, frame and native receipt already joined by the dispatcher."""
    result = reply.get("result")
    result = result if isinstance(result, dict) else {}
    spans = list(_native_spans(result))
    op = reply.get("op")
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


def _tool_timing(started, admitted, dispatched, projected, finished, spans):
    elapsed = {}

    def add(name, duration):
        if duration:
            elapsed[name] = elapsed.get(name, 0) + duration

    add("admit", admitted - started)
    native = [window for record in spans if (window := _native_window(record, admitted, dispatched))]
    cursor = admitted
    for begin, end, breakdown in sorted(native, key=lambda window: window[:2]):
        if begin < cursor:
            continue
        add("dispatch", begin - cursor)
        for name, duration in breakdown.items():
            add(name, duration)
        cursor = end
    add("dispatch", dispatched - cursor)
    add("project", projected - dispatched)
    add("serialize", finished - projected)
    stages = []
    cumulative = previous = 0
    for name, duration in elapsed.items():
        cumulative += duration
        # Round cumulative endpoints so the displayed stage totals conserve total_ms.
        rounded = round(cumulative / 1000)
        if rounded > previous:
            stages.append({"name": name, "ms": (rounded - previous) / 1000,
                           "kind": "wait" if name in _NATIVE_WAIT else "work"})
        previous = rounded
    return {"total_ms": round((finished - started) / 1000) / 1000, "stages": stages}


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
                result = json.loads(self.client.endpoint_proposal(
                    self.identity, self.selector, self.session, json_bytes(proposal).decode(),
                    name == "endpoint_rejoin",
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
            return {"ok": False, "rc": error.rc, "code": error.code, "detail": error.detail}
