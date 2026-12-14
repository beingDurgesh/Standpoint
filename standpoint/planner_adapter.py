"""Owner-configured command planning over the native observation and process runtime."""

from contextlib import ExitStack
from dataclasses import asdict, dataclass
import json
import math
import os
from pathlib import Path
import re
import stat
from threading import Condition, local
import time
from uuid import uuid4

from .computer_use import PlannerRefused, _native_environment, _planner_extension
from .session import ROOT, json_bytes
from tools.check_pins import identity_digest


_REQUEST_SCHEMA = "standpoint.planner-command/v1"
_ACTIONS = ("click", "key", "type", "done")
_MAX_CONFIG = 64 * 1024
_MAX_TIMEOUT_MS = 120_000
_MAX_REPLY = 256 * 1024
_MISSING = object()
_PRIVATE_ENV = frozenset({"HOME", "PWD", "TMPDIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                          "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR"})


@dataclass(frozen=True)
class AdapterCapabilities:
    id: str
    modalities: tuple[str, ...]
    timeout_ms: int
    max_response_bytes: int
    allow_images: bool
    allow_network: bool
    allowed_actions: tuple[str, ...] = _ACTIONS


@dataclass(frozen=True)
class AdapterReply:
    decision_json: dict
    transport_receipt: dict
    response_sha256: str
    reported_model: str | None
    reported_revision: str | None
    reported_usage: dict | None


@dataclass(frozen=True)
class CancellationResult:
    attempt_id: str
    requested: bool


@dataclass(frozen=True)
class CleanupReceipt:
    verified: bool


def _require(condition, code):
    if not condition:
        raise PlannerRefused(code)


def _unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _invalid_constant(_):
    raise ValueError("nonfinite number")


def _file_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_config(path, optional):
    _require(path.is_absolute() and ".." not in path.parts and path.name, "planner_config_file")
    directory = os.open(path.anchor, os.O_DIRECTORY | os.O_PATH | os.O_CLOEXEC)
    opened = False
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_DIRECTORY | os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        opened = True
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            _require(stat.S_ISREG(info.st_mode), "planner_config_file")
            _require(info.st_uid == os.geteuid() and not info.st_mode & 0o022, "planner_config_owner")
            data = stream.read(_MAX_CONFIG + 1)
            current = os.stat(path, follow_symlinks=False)
            _require(_file_identity(info) == _file_identity(current)
                     == _file_identity(os.fstat(stream.fileno())), "planner_config_changed")
    except FileNotFoundError as error:
        if optional and not opened:
            return _MISSING
        raise PlannerRefused("planner_config_file") from error
    except OSError as error:
        raise PlannerRefused("planner_config_file") from error
    finally:
        os.close(directory)
    _require(len(data) <= _MAX_CONFIG, "planner_config_limit")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as error:
        raise PlannerRefused("planner_config_invalid") from error


def _exact(value, keys):
    _require(isinstance(value, dict) and value.keys() == set(keys.split()), "planner_config_invalid")


def _id(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", value)


def _bounded_int(value, limit):
    return type(value) is int and 0 < value <= limit


def _command_settings(entry):
    _exact(entry, "id enabled transport modalities timeout_ms max_response_bytes allow_images allow_network command")
    _require(entry["transport"] == "command", "planner_transport_unsupported")
    _require(_id(entry["id"]) and all(type(entry[key]) is bool for key in
                                    ("enabled", "allow_images", "allow_network")), "planner_config_invalid")
    modalities = entry["modalities"]
    _require(isinstance(modalities, list) and 1 <= len(modalities) <= 2
             and all(item in ("text", "image") for item in modalities)
             and len(set(modalities)) == len(modalities), "planner_config_invalid")
    _require(entry["allow_images"] == ("image" in modalities), "image_egress_refused")
    _require(entry["allow_network"], "network_isolation_unsupported")
    _require(_bounded_int(entry["timeout_ms"], _MAX_TIMEOUT_MS)
             and _bounded_int(entry["max_response_bytes"], _MAX_REPLY), "planner_config_invalid")

    command = entry["command"]
    _exact(command, "argv sha256 protocol environment image_delivery")
    args, digest, names = command["argv"], command["sha256"], command["environment"]
    _require(isinstance(args, list) and 1 <= len(args) <= 64
             and all(isinstance(arg, str) and "\x00" not in arg for arg in args)
             and Path(args[0]).is_absolute() and isinstance(digest, str)
             and re.fullmatch(r"[0-9a-f]{64}", digest)
             and command["protocol"] == _REQUEST_SCHEMA, "planner_config_invalid")
    _require(isinstance(names, list) and len(names) <= 32
             and all(isinstance(name, str) and re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", name)
                     and name not in _PRIVATE_ENV for name in names)
             and len(names) == len(set(names)), "command_env_refused")
    _require(command["image_delivery"] == ("private_file" if entry["allow_images"] else "none"),
             "image_egress_refused")
    capabilities = AdapterCapabilities(entry["id"], tuple(modalities), entry["timeout_ms"],
                                       entry["max_response_bytes"], entry["allow_images"], entry["allow_network"])
    return capabilities, tuple(args), digest, tuple(names)


def _observation_inputs(task, observation, attempt_id, mode, feedback):
    capture, view = observation.capture, observation.view
    evidence = view.browser_evidence
    choices = {}
    if evidence is not None:
        _require(evidence.frame == capture.frame and evidence.publication == capture.publication,
                 "unbound_browser_evidence")
        choices = dict(evidence.choices)
        if evidence.choice:
            choices.setdefault(*evidence.choice)
    frame = asdict(capture.frame)
    # Frame.binding names the episode; planner admission also needs the live control epoch.
    frame["binding"]["control_epoch"] = capture.publication.control_epoch
    identity = {"attempt_id": attempt_id, "observation_id": observation.identity,
                "lease_id": identity_digest(asdict(capture.frame.binding)),
                "publication": asdict(capture.publication),
                "frame": {**frame, "width": capture.width, "height": capture.height,
                          "stride": 3 * capture.width}}
    authority = {"task": task, "identity": identity, "mode": mode, "allow_image": mode == "image",
                 "choices": [{"element_id": key, "label": value} for key, value in choices.items()]}
    metadata = {"task": task, "identity": identity, "view_publication": asdict(view.publication),
                "describe": observation.description, "feedback": feedback,
                "targets": [target.for_wender() for target in view.targets]}
    return json_bytes(metadata), capture.rgb24, json_bytes(authority)


class PlannerAdapter:
    """Command adapter and planner entry point for the common ComputerUse executor."""

    backend = "command"

    @classmethod
    def from_config(cls, config_path=None, *, adapter_id=None, root=ROOT, task=None, cancellation=None):
        """Return the requested or default adapter when explicitly enabled."""
        optional = config_path is None
        if optional:
            xdg = os.environ.get("XDG_CONFIG_HOME")
            base = Path(xdg) if xdg else Path.home() / ".config"
            config_path = base / "standpoint" / "config.json"
        config = _read_config(Path(config_path), optional)
        if config is _MISSING:
            return None
        _exact(config, "schema planner")
        _require(config["schema"] == "standpoint.config/v1", "planner_config_invalid")
        planner = config["planner"]
        _exact(planner, "enabled default_adapter adapters")
        _require(type(planner["enabled"]) is bool and isinstance(planner["adapters"], list),
                 "planner_config_invalid")
        default = planner["default_adapter"]
        _require(default is None or _id(default), "planner_config_invalid")
        adapters = {}
        for entry in planner["adapters"]:
            command = _command_settings(entry)
            identifier = command[0].id
            _require(identifier not in adapters, "planner_config_invalid")
            adapters[identifier] = command, entry["enabled"]
        _require(default is None or default in adapters, "planner_config_invalid")
        if not planner["enabled"]:
            return None
        if adapter_id is not None:
            _require(adapter_id in adapters, "unknown_adapter")
        selected = adapter_id if adapter_id is not None else default
        if selected is None or not adapters[selected][1]:
            return None
        return cls(*adapters[selected][0], Path(root).resolve(), task, cancellation)

    def __init__(self, capabilities, argv, digest, environment, root, task, cancellation):
        self._capabilities = capabilities
        self._argv, self._digest, self._environment = argv, digest, environment
        self._root, self._task, self._cancellation = root, task, cancellation
        self._state = Condition()
        self._active = {}
        self._closed = False
        self._cleanup_verified = True
        self._local = local()

    def describe(self):
        return self._capabilities

    def admit_runtime(self):
        _native_environment()
        native, extension = _planner_extension(self._root)
        _require(callable(getattr(native, "_planner_run", None))
                 and callable(getattr(native, "_PlannerCancellation", None)), "native planner extension ABI differs")
        return native, extension

    @property
    def attestation(self):
        return getattr(self._local, "attestation", None)

    def replan_feedback(self, detail):
        self._local.feedback = {"validator_message": detail}

    def plan(self, task, observation):
        return self.decide(task, observation, {}, None, None).decision_json

    def decide(self, task, retained_observation, step_context, deadline, cancellation):
        """Decide against one retained observation. Deadlines are absolute monotonic seconds."""
        self._local.attestation = None
        caps = self.describe()
        started = time.monotonic()
        end = started + caps.timeout_ms / 1000
        controllers = [self._cancellation] if self._cancellation is not None else []
        if cancellation is not None and cancellation is not self._cancellation:
            controllers.append(cancellation)
        for controller in controllers:
            controller.check()
            session_end = getattr(controller, "deadline", None)
            if session_end is not None:
                end = min(end, session_end)
        if deadline is not None:
            valid_deadline = ((isinstance(deadline, int) and not isinstance(deadline, bool))
                              or (isinstance(deadline, float) and math.isfinite(deadline)))
            _require(valid_deadline, "invalid_deadline")
            end = min(end, deadline)
        _require(time.monotonic() < end, "timeout")
        _require(self._task is None or self._task == task, "planner_task_mismatch")
        if step_context is None:
            step_context = {}
        _require(isinstance(step_context, dict), "invalid_step_context")
        mode = step_context.get("modality", "image" if caps.allow_images else "text")
        _require(mode in caps.modalities, "planner_modality_unsupported")
        attempt = step_context.get("attempt_id", uuid4().hex)
        _require(isinstance(attempt, str) and 0 < len(attempt) <= 64 and _id(attempt), "invalid_attempt_id")
        inputs = _observation_inputs(task, retained_observation, attempt, mode,
                                     getattr(self._local, "feedback", None))
        native, _ = self.admit_runtime()
        token = native._PlannerCancellation()
        try:
            options = json_bytes({
                "transport": self.backend, "profile": caps.id, "argv": self._argv, "sha256": self._digest,
                "env": {name: value for name in self._environment if (value := os.environ.get(name)) is not None},
                "allow_network": caps.allow_network, "allow_images": caps.allow_images,
                "max_response_bytes": caps.max_response_bytes,
            })
        except UnicodeError as error:
            raise PlannerRefused("invalid_command_options") from error
        with self._state:
            _require(not self._closed, "planner_closed")
            _require(attempt not in self._active, "planner_attempt_active")
            self._active[attempt] = token
        invoked, verified = False, False
        try:
            with ExitStack() as stack:
                for controller in controllers:
                    stack.enter_context(controller.native_attempt(token))
                timeout_ms = int(min(end - time.monotonic(), caps.timeout_ms / 1000) * 1000)
                _require(timeout_ms > 0, "timeout")
                invoked = True
                result = native._planner_run(*inputs, options, timeout_ms, token)
            _require(isinstance(result, dict) and isinstance(result.get("attestation"), dict),
                     "invalid_native_planner_reply")
            receipt = self._local.attestation = result["attestation"]
            outcome = result.get("outcome")
            verified = ((not receipt["phases"] and receipt["workspace_removed"] is None
                         and outcome is not None and outcome["stage"] not in ("cleanup", "launch"))
                        or (receipt["workspace_removed"] is True
                            and (receipt["process_group_cleanup"] is True
                                 or not any(phase["launch"] for phase in receipt["phases"]))))
            if outcome is not None:
                if outcome["stage"] == "decision":
                    self.replan_feedback("Return one grounded action using the published element IDs.")
                raise PlannerRefused(outcome["fault"]["code"])
            expected = {"attempt_id": attempt, "observation_id": retained_observation.identity,
                        "profile": caps.id, "mode": mode, "selected_provider": self.backend,
                        "executable_sha256": self._digest, "network_isolated": False, "status": "ok",
                        "process_group_cleanup": True, "workspace_removed": True}
            _require(all(receipt.get(key) == value for key, value in expected.items()),
                     "native_planner_receipt_mismatch")
            action = result["action"]
            _require(isinstance(action, dict) and action.get("schema") == "cu.action/v1"
                     and action.get("action", {}).get("kind") in _ACTIONS, "invalid_native_planner_action")
            reply = AdapterReply(action, receipt, receipt["reply"]["sha256"], receipt["reported"]["model"],
                                 receipt.get("reported_revision"), receipt["tokens"])
            for controller in controllers:
                controller.check()
            with self._state:
                _require(not token.is_cancelled() and not self._closed, "cancelled")
                _require(time.monotonic() < end, "timeout")
                del self._active[attempt]
                self._state.notify_all()
            self._local.feedback = None
            return reply
        finally:
            with self._state:
                if self._active.get(attempt) is token:
                    self._cleanup_verified &= not invoked or verified
                    del self._active[attempt]
                    self._state.notify_all()

    def cancel(self, attempt_id):
        with self._state:
            token = self._active.get(attempt_id)
            if token is not None:
                token.cancel()
            return CancellationResult(attempt_id, token is not None)

    def close(self):
        with self._state:
            self._closed = True
            for token in self._active.values():
                token.cancel()
            self._state.wait_for(lambda: not self._active)
            return CleanupReceipt(self._cleanup_verified)
