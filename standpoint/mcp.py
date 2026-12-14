"""Serve the bound registry over the parent process's private stdio lane."""

from base64 import b64encode
import json
import re

from standpoint.control import OBSERVE, InvalidRequest, decode_message, stdio_lines
from standpoint.observation import PNG, SCHEMA as OBSERVATION_SCHEMA
from standpoint.session import json_bytes


VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}


def serve(control, source, sink, *, identity=None, cancelled=None):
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
                    raise InvalidRequest(-32602)
                if method == "initialize":
                    version = params.get("protocolVersion")
                    if initialized or not isinstance(version, str):
                        raise InvalidRequest(-32602)
                    result = {"protocolVersion": version if version in VERSIONS else "2025-06-18",
                              "serverInfo": {"name": "standpoint", "version": "0.0.1"},
                              "capabilities": {"tools": {}}}
                    initialized = True
                elif method == "ping":
                    result = {}
                elif not initialized:
                    raise InvalidRequest(-32600)
                elif method == "tools/list":
                    result = {"tools": control.manifest["tools"]}
                elif method == "tools/call":
                    name, arguments = params.get("name"), params.get("arguments", {})
                    if not isinstance(name, str) or not isinstance(arguments, dict):
                        raise InvalidRequest(-32602)
                    reply = control.dispatcher.dispatch_mcp(name, arguments, identity)
                    image = reply.get("_endpoint_image")
                    if "_endpoint_image" in reply:
                        reply = {key: value for key, value in reply.items() if key != "_endpoint_image"}
                    elif reply["ok"] and reply.get("op") == OBSERVE and reply["result"].get("schema") == OBSERVATION_SCHEMA:
                        reply, image = _observation_content(reply, control.dispatcher, identity)
                    result = {"isError": not reply["ok"],
                              "content": [{"type": "text", "text": json_bytes(reply).decode()}]}
                    if image is not None:
                        result["content"].append(image)
                else:
                    raise InvalidRequest(-32601)
                encoded = _reply(message_id, result=result)
        except InvalidRequest as error:
            code = error.code if type(error.code) is int else -32602
            encoded = _reply(message_id, error={"code": code, "message": "Request refused"})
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
        proposal = {field: {"type": "string", "pattern": "^[a-f0-9]{48}$"} for field in
                    ("run", "proposal_id", "host", "session", "frame", "target")}
        proposal["decision"] = {"type": "object", "description": "cu.action/v1 guest_click or guest_key decision"}
        schema = {"type": "object", "properties": proposal, "required": list(proposal),
                  "additionalProperties": False}
        tools = (
            ("endpoint_status", "Inspect the selected live endpoint and run.", {}),
            ("endpoint_observe", "Capture a fresh guest frame and one-use input target.", {}),
            ("endpoint_propose", "Submit a guest action against the issued frame and target.", {"proposal": schema}),
            ("endpoint_rejoin", "Look up a terminal for the original proposal in this binding.", {"proposal": schema}),
        )
        self.manifest = {"tools": [
            {"name": name, "description": text, "inputSchema": {"type": "object", "properties": properties,
             "required": list(properties), "additionalProperties": False}}
            for name, text, properties in tools
        ]}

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
        if name not in {tool["name"] for tool in self.manifest["tools"]}:
            return {"ok": False, "code": "unknown_tool"}
        submits = name in {"endpoint_propose", "endpoint_rejoin"}
        if (submits and (set(arguments) != {"proposal"} or not isinstance(arguments["proposal"], dict))
                or not submits and arguments):
            raise InvalidRequest(-32602)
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
            else:
                proposal = arguments["proposal"]
                result = json.loads(self.client.endpoint_proposal(
                    self.identity, self.selector, self.session, json_bytes(proposal).decode(),
                    name == "endpoint_rejoin",
                ))
                if name == "endpoint_propose" or self._rejoined_frame(proposal, result):
                    self.frame = None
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
