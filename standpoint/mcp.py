"""Serve the bound registry over the parent process's private stdio lane."""

from base64 import b64encode
from copy import deepcopy
from functools import cache
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
import re
import sys
import tomllib

from standpoint.control import OBSERVE, InvalidRequest, decode_message, stdio_lines
from standpoint.observation import PNG, SCHEMA as OBSERVATION_SCHEMA
from standpoint.protocol import endpoint_tools, mcp_input_schema, remedy, validate
from standpoint.session import json_bytes


VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}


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
                    reply = control.dispatcher.dispatch_mcp(name, arguments, identity)
                    image = reply.get("_endpoint_image")
                    if "_endpoint_image" in reply:
                        reply = {key: value for key, value in reply.items() if key != "_endpoint_image"}
                    elif reply["ok"] and reply.get("op") == OBSERVE and reply["result"].get("schema") == OBSERVATION_SCHEMA:
                        reply, image = _observation_content(reply, control.dispatcher, identity)
                    if (recovery := remedy(reply.get("code"))) is not None:
                        reply = reply | recovery
                    result = {"isError": not reply["ok"],
                              "content": [{"type": "text", "text": json_bytes(reply).decode()}]}
                    if image is not None:
                        result["content"].append(image)
                else:
                    raise InvalidRequest(-32601)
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
