"""Private stdio transport authority and serialized native session lifecycles."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError, wait
from copy import deepcopy
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import re
from threading import Event, Lock, Timer
import time
from uuid import uuid4

from contracts import standpoint_l1 as wire
from standpoint.computer_use import (
    SurfaceView, _prepare, _program_window, _proposal_digest, _same_drawable, _visual_strokes,
    cancel_frame, cancel_native_frame, describe_native_frame, native_status, validate_proposal_reply,
)
from standpoint.control import (
    BOUND, CAPABILITIES, LAUNCH_LIST, OBSERVATION_SECONDS, OBSERVE, PROPOSE, SESSION, SESSION_CLOSE,
    SESSION_LIST, SESSION_OPEN, SESSION_RESUME, WAIT_VERIFY, ControlLease, Dispatcher, LaneIdentity, Outcome,
    RequestStore, _reply, _unbound, canonical,
)
from standpoint.decision_source import SuppliedDecision
from standpoint.effects import (
    _EffectProof, TextSample, box_in_bounds, delivery_evidence, exact_edit, text_effect, verification_result,
)
from standpoint.protocol import InvalidRequest
from standpoint.observation import (
    DESCRIPTION_LIMIT, ObservationEvidence, program_editable, public_observation, public_target,
)
from standpoint.discovery import BrowserInventory, ProgramInventory, _account_root
from standpoint.program import LaunchUnavailable, ProgramActionRefused, open_program
from standpoint.session import digest, json_bytes, require


# This is a response budget. Native execution, including cleanup, retains its own deadlines.
RESPONSE_SECONDS = 0.05
_WINDOW_KEYS = ("host", "session", "xid", "pid", "start_time", "geometry_epoch", "width", "height")
_FRAME_KEYS = (*_WINDOW_KEYS, "frame_id", "sequence", "sha256", "control_epoch")


def _context(lease):
    return {key: getattr(lease, key) for key in (*BOUND, "session_id")}


def _past_result(result):
    return {key: value for key, value in result.items() if key != "next_context"}


class Observation:
    def __init__(self, identity, session, frame, metadata, window, targets=(), document_id=None):
        self.identity, self.frame, self.metadata = identity, frame, metadata
        self.session, self.window = session, window
        self.persist_native = None
        self.targets = targets
        self.document_id = document_id
        self.expires = time.monotonic() + OBSERVATION_SECONDS
        self.lock = Lock()
        self.timer = Timer(max(0, self.expires - time.monotonic()), self.release)
        self.timer.daemon = True
        try:
            self.timer.start()
        except RuntimeError:
            self.timer = None
            raise

    def claim(self):
        with self.lock:
            if self.frame is None or self.expires <= time.monotonic() or self.timer is None:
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
            self.frame = None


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


class DispatchCancellation:
    """Recheck the native grant at the adapter's last pre-dispatch checkpoints."""

    def __init__(self, admitted):
        self.admitted = admitted
        self.cancelled = False

    def is_set(self):
        self.cancelled = self.cancelled or not self.admitted()
        return self.cancelled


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
    browser_documents: tuple[str, str] | None = None
    expected_save: tuple[bytes, ...] = ()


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
    "placement_unavailable": "UNSUPPORTED_CAPABILITY",
    "ambiguous_window": "AMBIGUOUS_WINDOW",
    "launcher_exited": "LAUNCHER_EXITED",
    "wrong_document": "LAUNCH_FAILED",
    "window_profile_unproved": "WINDOW_UNPROVED",
    "window_unproved": "WINDOW_UNPROVED",
}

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
    "staging_replaced",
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

_STALE = {"stale_frame", "rotated_document", "foreign_target", "foreign_frame", "stale_browser_target",
          "stale_focus", "focus_mismatch", "target_mismatch", "unsupported_browser_url"}
_BROWSER_INPUT_STALE = _STALE | {"drawable_obscured", "drawable_clipped", "foreign_drawable",
                                 "stale_geometry", "stale_process"}
_UNSUPPORTED = {"unsupported_capability", "invalid_browser_text", "unproved_browser_field",
                "browser_effect_already_present", "invalid_field_selection"}
_BROWSER_RECAPTURE = {"rotated_document", "late_frame"}


class BrowserActionRefused(Exception):
    def __init__(self, code, *, reason=None):
        super().__init__(code)
        self.code = code
        self.error_detail = {"stage": "browser_input", "reason": reason} if reason else None


def _observe_failure(error):
    reason = getattr(error, "code", None)
    if not isinstance(reason, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason) is None:
        reason = type(error).__name__
    return Outcome(False, "UNCERTAIN_OUTCOME", error_detail={"stage": "browser_observe", "reason": reason})


_SECRETS = ("secrets_grant", "session_bus", "scope", "route", "proxy_identity", "reason", "password_store_requested",
             "service_owner", "scope_proved", "browser_calls", "keyring_reachability", "diagnosis", "site_decision")
_SECRETS_REMOVAL = ("proxy", "proxy_lifecycle", "socket_absent", "removal_proved")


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


def open_browser(allocation, launch):
    from standpoint import cli

    profile, executable, url = launch["profile"], launch["executable"], launch["url"]
    if not isinstance(allocation, cli._DynamicAllocation):
        return allocation.open(), None
    if profile["mode"] == "fresh":
        name = Path(executable).name
        web = url == "about:blank" or url.partition(":")[0].lower() in {"http", "https"}
        packaged = name in {"google-chrome", "google-chrome-stable"} or (
            Path(executable).is_absolute() and name not in {"chromium", "chromium-browser"})
        if not (web and packaged):
            return allocation.open(), None

    allocation.open_stage = "allocation"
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
        cli._owned_host(allocation.run, runtime=runtime, display_reservation=(display, reservation), evidence=host))
    allocation._record("resident.json", status="starting")
    allocation._check_paths()
    allocation._check_reservation(reservation)

    allocation.open_stage = "browser_open"
    root = profile.get("user_data_dir")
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
        rolled_back = _browser_native_attempt(exc).get("rollback_proved") is True
        if rolled_back or (exc.rc == cli.REFUSED and (
                cli._open_refused(exc, program=request)
                or exc.code in _OPEN_REFUSALS
                or exc.code in _RESIDENT_OPEN_REFUSALS)):
            allocation.receipt["open_attempt"]["outcome"] = "refused"
            raise LaunchUnavailable(_OPEN_REFUSALS.get(exc.code, "LAUNCH_FAILED")) from exc
        raise
    allocation.session = session
    allocation.open_stage = "browser_binding"
    binding = cli._visual_session(session, allocation.incarnation, display, True)
    allocation.binding = allocation.receipt["session"] = binding
    require(binding["profile_mode"] == profile["mode"] and
            binding["effective_dependencies"]["chrome"]["image"] == image, "unproved Chrome executable or profile")
    work = Path(host["work"]["path"])
    auth = Path(binding["xauthority"])
    require(auth.name == "Xauthority" and auth.parent.parent == work, "foreign Chrome display")
    with cli._directory_fd(auth.parent) as fd:
        allocation.resources["display_home"] = cli._resource_path(auth.parent, os.fstat(fd))
    allocation._check_reservation(reservation)
    allocation._check_paths()
    allocation._record("allocation.json", status="open")
    return session, OwnedBrowser(session, binding)


def _browser_native_attempt(error):
    detail = getattr(error, "detail", None)
    if isinstance(detail, str):
        try:
            row = json.loads(detail)
        except ValueError:
            return {}
        if isinstance(row, dict) and row.get("stage") in (
            "profile_source", "profile_clone", "profile_prepare", "browser_launch", "cdp_attach"
        ):
            return row
    return {}


def _browser_open_failure(allocation, launch, error):
    cause = error.__cause__ if isinstance(error, LaunchUnavailable) and error.__cause__ else error
    stage = getattr(allocation, "open_stage", "allocation")
    reason = getattr(cause, "code", "launch_failed")
    exit_status = None
    if stage == "display_reservation" and str(cause) == "no unused private display":
        reason = "display_unavailable"
    if stage == "resident_start":
        exit_status = getattr(allocation, "resources", {}).get("host", {}).get("returncode")
    native = _browser_native_attempt(cause)
    if native:
        stage = native["stage"]
        native_reason = native.get("reason")
        if isinstance(native_reason, str) and native_reason.isascii() and native_reason.replace("_", "").isalnum():
            reason = native_reason
        if type(native.get("exit_status")) is int:
            exit_status = native["exit_status"]
    public = {"executable": Path(launch["executable"]).name, "argv_class": launch["profile"]["mode"],
              "stage": stage, "reason": reason, "exit_status": exit_status}
    receipt = getattr(allocation, "receipt", None)
    if isinstance(receipt, dict):
        previous = receipt.get("open_attempt", {})
        outcome = previous.get("outcome", "refused" if not receipt.get("open_started") else "UNCERTAIN_OUTCOME")
        receipt["open_attempt"] = {**public, "code": reason, "rc": getattr(cause, "rc", None), "outcome": outcome}
    return public


class OwnedBrowser:
    def __init__(self, session, binding):
        self.session = session
        self.profile = {"profile_id": binding["profile_id"], "profile_mode": binding["profile_mode"]}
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
        projection = json.loads(self.session.browser_observe(frame["frame_id"]))
        require(projection["publication"] == frame["frame_id"] and
                projection["sequence"] == frame["sequence"] and
                wire.sha256(projection["document_id"]), "foreign Chrome publication")
        targets = tuple(public_target(row["id"], row["role"], row["name"], row["box"], enabled=row["enabled"],
                                      focused=row["focused"], editable=row["editable"], source="cdp",
                                      actions=row["actions"]) for row in projection["targets"])
        return projection["document_id"], targets

    def execute(self, observation, decision, images, cancellation):
        action = decision["action"]
        kind = action["kind"]
        if decision["expectation"]["kind"] != "state_change" or kind not in {"click", "type", "key"}:
            raise BrowserActionRefused("UNSUPPORTED_CAPABILITY", reason="unsupported_capability")
        if kind == "key" and action["keysym"].lower() not in {"return", "enter"}:
            raise BrowserActionRefused("UNSUPPORTED_CAPABILITY", reason="unsupported_capability")
        targets = [row for row in observation.targets if kind in row["actions"] and
                   (row["id"] == action["element_id"] if kind == "click" else row["focused"])]
        if len(targets) != 1:
            raise BrowserActionRefused("STALE_FRAME")
        native_action = {"kind": kind, "target": targets[0]["id"]}
        if kind == "type":
            native_action["text"] = action["text"]
        elif kind == "key":
            native_action["keysym"] = "Enter"
        frame_id = observation.metadata["frame_id"]
        require(not cancellation.is_set(), "control observation was retired")
        try:
            proof = json.loads(self.session.browser_input(frame_id, native_action))
        except ValueError as exc:
            if getattr(exc, "code", None) == "custody_unavailable":
                raise BrowserActionRefused("CANCELLED") from exc
            if getattr(exc, "code", None) in _BROWSER_INPUT_STALE:
                raise BrowserActionRefused("STALE_FRAME") from exc
            if getattr(exc, "code", None) in _UNSUPPORTED:
                raise BrowserActionRefused("UNSUPPORTED_CAPABILITY", reason=exc.code) from exc
            raise
        require(proof["frame_id"] == frame_id and wire.positive(proof["sequence"])
                and proof["sequence"] == observation.metadata["sequence"]
                and proof["target"] == native_action["target"],
                "foreign Chrome settlement")
        # The resident samples the same CDP field before and after input. For
        # typing it checks the exact bounded edit before returning the value hash.
        effect = proof.get("effect")
        browser_effect = None
        browser_documents = None
        if isinstance(effect, dict):
            if kind == "type" and effect.get("kind") == "field_value" and wire.sha256(effect.get("sha256")):
                browser_effect = ("structured-field-value", native_action["target"])
            elif kind == "click" and effect.get("kind") == "focused_control":
                browser_effect = ("structured-field-focus", native_action["target"])
            elif kind in {"click", "key"} and effect.get("kind") == "document_changed":
                before, after = effect.get("before_document_id"), effect.get("after_document_id")
                if wire.sha256(before) and wire.sha256(after) and before == observation.document_id and before != after:
                    browser_documents = (before, after)
                    browser_effect = ("structured-document-change", native_action["target"])
        try:
            evidence = (images.publish(json_bytes(proof), "json", DESCRIPTION_LIMIT),)
        except (OSError, ValueError):
            evidence = ()
        return Settlement(proof["control_epoch"], evidence, browser_effect=browser_effect,
                          browser_documents=browser_documents)


class SessionActor:
    def __init__(self, principal, allocate, stopping, images, requests):
        self.identity = uuid4().hex
        self.principal, self.allocate, self.stopping = principal, allocate, stopping
        self.images, self.requests = images, requests
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="standpoint-session")
        self.pending_jobs = 0
        self.replay_check = None
        self.allocation = self.session = self.lease = self.observation = self.proposal = None
        self.published_lease = None
        self.proposals = {}
        self.program_image = None
        self.browser = None
        self.closing = Event()
        self.close_context = None
        self.state = "OPENING"
        self.input_fenced = False
        self.authority_revoked = False

    def _retire_observation(self):
        observed, self.observation = self.observation, None
        if observed is not None:
            observed.release()

    def snapshot(self):
        # Session lists are status snapshots. Only a joined operation publishes a lease.
        state = self.state
        if self.closing.is_set() and state in {"AGENT", "HUMAN", "HOLD", "INPUT_UNCERTAIN"}:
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
        # A settled async proposal can advance native custody before its new context is returned.
        published = self.published_lease
        return (op in {SESSION_RESUME, SESSION_CLOSE} and published is not None
                and published.authority_epoch == lease.authority_epoch
                and published.admits(request, self.principal))

    def request_close(self, request):
        context = request["context"]
        self.close_context = {key: context[key] for key in (*BOUND, "session_id")}
        self.closing.set()

    def _status(self):
        status = native_status(self.session)
        require(isinstance(status, dict) and status.get("session") == self.session.id
                and status.get("host") == self.allocation.incarnation
                and wire.positive(status.get("control_epoch")), "foreign native status")
        return status

    def _browser_input_fence(self, status):
        # Native capture still checks the underlying holder's read authority.
        return (self.browser is not None and self.input_fenced and status.get("holder") == "fenced"
                and status.get("input_fenced") is True)

    def _native_custody(self):
        try:
            status = self._status()
        except (ValueError, OSError):
            status = {}
        holder = status.get("holder")
        browser_input_fence = self._browser_input_fence(status)
        transition = status.get("human_return")
        if (holder in {"human", "fenced"} and not browser_input_fence or isinstance(transition, dict)
                and wire.positive(transition.get("take_epoch"))
                and transition["take_epoch"] > self.lease.control_epoch):
            self.authority_revoked = True
        if self.authority_revoked or (holder != "ai" and not browser_input_fence):
            self._retire_observation()
            self.state = "HUMAN" if holder == "human" else "HOLD"
        return status

    def _live(self, *, read_only=False):
        if self.closing.is_set() or self.stopping.is_set() or self.lease is None:
            return False
        status = self._native_custody()
        holder_is_ai = status.get("holder") == "ai"
        current_lease = holder_is_ai and status["control_epoch"] == self.lease.control_epoch
        fenced_read = read_only and self.input_fenced and (holder_is_ai or self._browser_input_fence(status))
        if not self.authority_revoked and (current_lease or fenced_read):
            self.state = "INPUT_UNCERTAIN" if self.input_fenced else "AGENT"
            return True
        self._retire_observation()
        if holder_is_ai:
            self.state = "HOLD"
        return False

    def resume(self):
        status = self._native_custody()
        returned = status.get("human_return")
        if (status.get("holder") != "ai" or not isinstance(returned, dict)
                or not wire.positive(returned.get("take_epoch")) or not wire.positive(returned.get("control_epoch"))
                or returned["take_epoch"] <= self.lease.control_epoch
                or returned["take_epoch"] + 1 != returned["control_epoch"]
                or returned["control_epoch"] != status["control_epoch"]):
            return Outcome(False, "NO_LEASE")
        if self.input_fenced:
            delivery = self.proposal.outcome.result.get("delivery", {}) if self.proposal else {}
            if delivery.get("status") not in {"delivered", "not_sent"}:
                return Outcome(False, "INPUT_UNCERTAIN")
        self._retire_observation()
        self.lease = replace(self.lease, control_epoch=status["control_epoch"],
                             authority_epoch=self.lease.authority_epoch + 1)
        self.authority_revoked = self.input_fenced = False
        self.state = "AGENT"
        return Outcome(True, "OK", {**self.snapshot(), "state": self.state, "context": _context(self.lease)})

    def _verification(self, proposal, delivery, *, pending=False, **effect):
        return verification_result(proposal.identity, proposal.observation_id, delivery, pending=pending, **effect)

    def _native_evidence(self, reply):
        if reply is not None:
            try:
                return (self.images.publish(json_bytes(reply), "json", DESCRIPTION_LIMIT),)
            except (OSError, ValueError):
                pass
        return ()

    def pending_verification(self, proposal):
        if proposal is None:
            return Outcome(False, "HOLD")
        return Outcome(True, "HOLD", self._verification(proposal, delivery_evidence(None), pending=True))

    def _terminal(self, proposal, settled):
        original, body = proposal.metadata, settled.native_body
        decision = proposal.supplied.decision
        action = decision["action"]
        bound_save = (action["kind"] == "key" and (action["keysym"] or "").lower() == "ctrl+s"
                      and getattr(self.allocation, "program_document", None) is not None)
        if self.kind == "program" and (action["kind"] == "type" or bound_save):
            target = "edit-" + original["frame_id"]
            require(action["element_id"] in (None, target), "foreign issued editable")
            action = dict(action, element_id=target)
        frame = original["frame_id"]
        expected = {"run": self.allocation.run_id, "proposal_id": proposal.identity,
                    "host": original["host"], "session": original["session"], "frame": frame, "target": frame,
                    "decision": dict(decision, observation=frame, action=action)}
        require(body == expected, "foreign native proposal")
        sha = _proposal_digest(json_bytes(expected).decode(), "visual")
        return validate_proposal_reply(settled.native_reply, expected, expected_digest=sha)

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

    def _probe_program(self, proposal, *, document=None):
        frame = self.session.capture()
        meta = None
        try:
            meta, _, _ = describe_native_frame(frame)
            current = _program_window(self.session, self.allocation.binding["binding"], meta)
            require(proposal.window is not None and _same_drawable(proposal.window, current),
                    "Program settlement drawable changed")
            require(document is None or document.matches(current), "Program document changed")
            edit, _ = program_editable(frame, meta)
            return meta, edit
        finally:
            cancel_native_frame(self.session, frame, meta)
            del frame

    @staticmethod
    def _proves_program_insert(action, original, native_effect, first, after, last):
        native = native_effect.get("editable")
        if native_effect.get("kind") != "visible-buffer-insert" or not all(
                isinstance(edit, dict) for edit in (first, native, last)):
            return False
        bounds = first.get("bounds")
        if not box_in_bounds(bounds, original["width"], original["height"]):
            return False
        for edit, meta in ((first, original), (native, native_effect["after"]), (last, after)):
            if not (edit.get("status") == "available" and edit.get("frame_id") == meta["frame_id"]
                    and edit.get("element_id") == "edit-" + meta["frame_id"]
                    and edit.get("enabled") is True and edit.get("visible") is True and edit.get("focused") is True
                    and "selection" in edit and edit["selection"] is None
                    and edit.get("bounds") == bounds and type(edit.get("caret")) is int
                    and isinstance(edit.get("text"), str) and len(edit["text"]) <= 4096
                    and 0 <= edit["caret"] <= len(edit["text"])):
                return False
        caret = first["caret"]
        return (exact_edit(first["text"], native["text"], (caret, caret), action["text"])
                and last["text"] == native["text"] and last["caret"] == native["caret"] == caret + len(action["text"]))

    def _independent_effect(self, proposal, settled, native_effect, epoch):
        original, native = proposal.metadata, native_effect["after"]
        action = proposal.supplied.decision["action"]
        kind, target, goal = None, None, "not_evaluated"
        after = settled.after
        if self.kind == "program" and action["kind"] == "type":
            after, edit = self._probe_program(proposal)
            if self._follows(after, original, native, epoch) and self._proves_program_insert(
                    action, original, native_effect, settled.issued_editable, after, edit):
                kind, target = "visible-buffer-insert", settled.issued_editable["element_id"]
        elif self.kind == "program" and settled.expected_save:
            if (proposal.supplied.decision["expectation"]["kind"] == "changed_region"
                    and native_effect.get("region_changed") is not True):
                return None, goal
            document = self.allocation.program_document
            deadline = time.monotonic() + 1
            while document.read() not in settled.expected_save and time.monotonic() < deadline:
                time.sleep(0.025)
            after, edit = self._probe_program(proposal, document=document)
            issued = settled.issued_editable
            if (self._follows(after, original, native, epoch) and edit is not None and edit["focused"]
                    and all(edit[key] == issued[key] for key in ("text", "bounds"))
                    and document.read() in settled.expected_save):
                kind, target = "persisted-program-bytes", issued["element_id"]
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

    def _current_authority(self, epoch):
        status = self._native_custody()
        return (not self.closing.is_set() and not self.stopping.is_set()
                and not self.authority_revoked and status.get("holder") == "ai" and status["control_epoch"] == epoch)

    def _browser_settlement(self, proposal, settled):
        original = proposal.metadata
        epoch = original["control_epoch"] + 1
        if not wire.positive(settled.control_epoch) or settled.control_epoch != epoch:
            return self._verification(proposal, delivery_evidence(None))
        delivery = {"status": "delivered", "dispatch_count": 1}
        proof = None
        try:
            if settled.browser_effect is not None and self._current_authority(epoch):
                frame = self.session.capture()
                after = None
                try:
                    after, _, _ = describe_native_frame(frame)
                    documents = settled.browser_documents
                    if documents is not None:
                        after_id, _ = self.browser.observe(after)
                        require(documents == (proposal.document_id, after_id)
                                and documents[0] != documents[1], "foreign Chrome successor")
                finally:
                    cancel_native_frame(self.session, frame, after)
                if self._follows(after, original, original, epoch) and self._current_authority(epoch):
                    kind, target = settled.browser_effect
                    proof = _EffectProof(kind, proposal.supplied.decision["action"]["kind"], target,
                                         original["frame_id"], after["frame_id"])
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return self._verification(proposal, delivery, proof=proof)

    def _settlement(self, proposal, settled):
        require(isinstance(settled, Settlement), "invalid surface settlement")
        original = proposal.metadata
        terminal = self._terminal(proposal, settled)
        epoch = original["control_epoch"]
        if terminal["status"] != "settled" or terminal["dispatch_count"] == 0:
            return self._verification(proposal, delivery_evidence(terminal))
        before, ack = terminal.get("before"), terminal.get("ack")
        strokes = _visual_strokes(settled.native_body["decision"]["action"])
        joined = (isinstance(before, dict) and isinstance(ack, dict)
                  and all(type(before.get(key)) is type(original[key]) and before[key] == original[key]
                          for key in _FRAME_KEYS)
                  and ack.get("native") == "checked_xtest" and ack.get("frame_id") == original["frame_id"]
                  and wire.positive(ack.get("control_epoch")) and ack["control_epoch"] == epoch + 1
                  and type(ack.get("strokes")) is int and ack["strokes"] == strokes)
        delivery = delivery_evidence(terminal, joined=joined)
        native_effect = terminal["effect"]
        native_after = native_effect.get("after")
        if not joined or not self._follows(native_after, original, original, epoch + 1):
            return self._verification(proposal, delivery)
        region_changed = native_effect.get("region_changed") is True and native_after["sha256"] != original["sha256"]
        proof, goal = None, "not_evaluated"
        try:
            if settled.control_epoch == epoch + 1 and self._current_authority(epoch + 1):
                proof, goal = self._independent_effect(proposal, settled, native_effect, epoch + 1)
                if proof is not None and not self._current_authority(epoch + 1):
                    proof, goal = None, "not_evaluated"
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            proof, goal = None, "not_evaluated"
        return self._verification(proposal, delivery, proof=proof, goal=goal, region_changed=region_changed)

    def open(self, request):
        args = request["args"]
        self.kind = args["launch"]["kind"]
        if self.stopping.is_set():
            self.state = "CLOSED"
            return Outcome(False, "CANCELLED")
        try:
            self.allocation = self.allocate(args["launch"])
            if self.kind == "program":
                self.session, self.program_image = open_program(self.allocation, args["launch"]["argv"])
            elif self.kind == "browser":
                self.session, self.browser = open_browser(self.allocation, args["launch"])
            else:
                self.session = self.allocation.open()
            status = self._status()
            require(status["holder"] == "ai", "native custody is not held by the agent")
            require(not self.stopping.is_set(), "transport closed during open")
            self.lease = ControlLease(self.identity, status["host"], self.allocation.display_endpoint,
                                      status["control_epoch"], self.principal.agent_instance, self.principal.caller,
                                      1, status["host"])
        except Exception as error:
            detail = (_browser_open_failure(self.allocation, args["launch"], error)
                      if self.kind == "browser" else None)
            cleaned = self.close()
            if not cleaned.ok:
                return replace(cleaned, error_detail=detail)
            if self.stopping.is_set():
                return Outcome(False, "CANCELLED", error_detail=detail)
            code = error.code if isinstance(error, LaunchUnavailable) else "LAUNCH_FAILED"
            return Outcome(False, code, error_detail=detail)
        self.state = "AGENT"
        context = _context(self.lease)
        profile = self.browser.profile if self.browser else {}
        return Outcome(True, "OK", {"schema": SESSION, **context, "context": context,
                                   "state": self.state, "kind": args["launch"]["kind"],
                                   "pace": args["pace"], "risk_ceiling": args["risk_ceiling"], **profile})

    def close(self):
        if self.state == "CLOSED":
            return Outcome(True, "OK", self.snapshot())
        self.closing.set()
        self.state = "CLOSING"
        self._retire_observation()
        try:
            removed = self.allocation is None or self.allocation.close() is True
        except Exception:
            removed = False
        if not removed:
            self.state = "CLEANUP_UNPROVED"
            return Outcome(False, "CLEANUP_UNPROVED")
        allocation, browser, self.browser = self.allocation, self.browser, None
        self.state = "CLOSED"
        self.session = self.allocation = None
        closed = self.snapshot()
        if browser is not None and browser.removal is not None:
            # The route's end as the native receipt recorded it: its proxy gone and its socket removed.
            name, keys = browser.removal
            stop = getattr(allocation, "receipt", {}).get("stop", {})
            native = stop.get("native") if isinstance(stop, dict) else None
            if isinstance(native, dict) and isinstance(native.get(name), dict):
                closed[name] = {key: deepcopy(native[name][key]) for key in keys if key in native[name]}
        return Outcome(True, "OK", closed)

    def observe(self, request):
        if self.browser is None:
            return self._observe(request)
        try:
            return self._observe(request)
        except ValueError as error:
            if getattr(error, "code", None) not in _BROWSER_RECAPTURE:
                return self._browser_observe_failure(error)
        # A document or geometry change during observation discards that publication.
        # Capture once more and require the complete native join on the successor.
        try:
            return self._observe(request)
        except ValueError as error:
            return self._browser_observe_failure(error)

    @staticmethod
    def _browser_observe_failure(error):
        if getattr(error, "code", None) in _STALE | _BROWSER_RECAPTURE:
            return Outcome(False, "STALE_FRAME")
        return _observe_failure(error)

    def _observe(self, request):
        # Release the previous ordinary credit before capture, leaving room for native readers.
        self._retire_observation()
        frame = self.session.capture()
        metadata = None
        try:
            metadata, _, description = describe_native_frame(frame)
            require((metadata["host"], metadata["session"]) == (self.lease.incarnation, self.session.id)
                    and (self.input_fenced or metadata["control_epoch"] == self.lease.control_epoch),
                    "foreign native frame")
            window = None
            binding = getattr(self.allocation, "binding", None)
            if self.kind == "program" and binding is not None:
                window = _program_window(self.session, binding["binding"], metadata)
            include = request["args"].get("include")
            identity = uuid4().hex
            can_execute = callable(getattr(self.allocation, "execute_decision", None)) and not self.input_fenced
            targets = ()
            document_id = None
            source = "none"
            limitations = []
            document = getattr(self.allocation, "program_document", None)
            can_save = can_execute and document is not None and document.matches(window)
            if self.browser is not None:
                if include is None or {"structure", "targets"}.intersection(include):
                    try:
                        document_id, targets = self.browser.observe(metadata)
                        source = "cdp"
                    except ValueError as error:
                        code = getattr(error, "code", None)
                        if code in {"snapshot_limit", "invalid_snapshot"}:
                            limitations.append(code)
                        elif not self.input_fenced or code != "delivery_uncertain":
                            raise
                can_execute = (not self.input_fenced and (include is None or "targets" in include)
                               and any(target["actions"] for target in targets))
            result = public_observation(_context(self.lease), identity, metadata, frame, self.images,
                                        kind=self.kind, modal=window is not None and window.dialog,
                                        include=include, input_available=can_execute,
                                        targets=targets, source=source, limitations=limitations,
                                        program_save=can_save)
            evidence = ()
            if include is None or "description" in include:
                try:
                    evidence = (self.images.publish(json_bytes(description), "json", DESCRIPTION_LIMIT),)
                except (OSError, ValueError):
                    result["limitations"].append("description_unavailable")
            if not self._live(read_only=True) or (self.input_fenced and
                    metadata["control_epoch"] != self._status()["control_epoch"]):
                return Outcome(False, "NO_LEASE")
            if window is not None and _program_window(self.session, binding["binding"], metadata) != window:
                return Outcome(False, "STALE_FRAME")
            self.observation = Observation(identity, self.session, frame, metadata, window, tuple(result["targets"]),
                                           document_id=document_id)
            return Outcome(True, "OK", result, evidence)
        finally:
            try:
                if self.observation is None:
                    cancel_native_frame(self.session, frame, metadata)
            finally:
                del frame

    def _current_observation(self, observation):
        if observation.frame is None or observation.expires <= time.monotonic():
            return False
        if observation.window is None:
            return True
        try:
            current = _program_window(self.session, self.allocation.binding["binding"], observation.metadata)
            return current == observation.window
        except (OSError, ValueError):
            return False

    def propose(self, request):
        if self.input_fenced:
            return Outcome(False, "INPUT_UNCERTAIN")
        observed = self.observation
        if observed is None or observed.identity != request["context"]["observation_id"]:
            return Outcome(False, "STALE_FRAME")
        if not self._current_observation(observed):
            self._retire_observation()
            return Outcome(False, "STALE_FRAME")
        execute = getattr(self.allocation, "execute_decision", None)
        if self.browser is None and not callable(execute):
            return Outcome(False, "UNSUPPORTED_CAPABILITY")
        if not observed.claim():
            return Outcome(False, "STALE_FRAME")
        proposal = settled = None
        cancellation = DispatchCancellation(lambda: self._current_authority(observed.metadata["control_epoch"]))
        try:
            try:
                self.observation = None
                identity = uuid4().hex
                supplied = self.requests.claim_observation(request, identity)
                if supplied is None:
                    return Outcome(False, "STALE_FRAME")
                proposal = self.proposal = Proposal(identity, dict(request["context"]), observed.identity,
                                                    request["request_id"], supplied, observed.metadata,
                                                    window=observed.window, document_id=observed.document_id)
                self.proposals[identity] = proposal
                observed.persist_native = supplied.persist
                require(not cancellation.is_set(), "control observation was retired")
                if self.browser is None:
                    settled = execute(observed, deepcopy(supplied.decision), proposal.identity, cancellation)
                else:
                    settled = self.browser.execute(observed, supplied.decision, self.images, cancellation)
            finally:
                observed.finish()
            result = (self._settlement(proposal, settled) if self.browser is None
                      else self._browser_settlement(proposal, settled))
            evidence = settled.evidence or self._native_evidence(settled.native_reply)
            result.update(decision_sha256=supplied.sha256, planner_calls=[])
            if result["status"] == "settled":
                if self._current_authority(settled.control_epoch):
                    self.lease = replace(self.lease, control_epoch=settled.control_epoch)
                    result["next_context"] = _context(self.lease)
                proposal.outcome = Outcome(True, "SETTLED", result, evidence)
                return proposal.outcome
            if result["status"] == "refused":
                proposal.outcome = Outcome(True, "REFUSED", result, evidence)
                return proposal.outcome
        except Exception as error:
            adapter_refusal = isinstance(error, (BrowserActionRefused, ProgramActionRefused))
            # Native proposal admission checks custody before creating a journal intent.
            custody_refusal = (settled is None and self.browser is None
                               and getattr(error, "rc", None) == 2
                               and getattr(error, "code", None) == "custody_unavailable")
            if adapter_refusal or custody_refusal:
                code = error.code if adapter_refusal else "CANCELLED"
                detail = error.error_detail if isinstance(error, BrowserActionRefused) else None
                if code == "CANCELLED":
                    self._native_custody()
                if proposal is None:
                    return Outcome(False, code, error_detail=detail)
                result = self._verification(proposal, delivery_evidence(None, attempted=False))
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
                    result = self._verification(proposal, delivery_evidence(None, attempted=not cancellation.cancelled))
                result.update(decision_sha256=proposal.supplied.sha256, planner_calls=[])
                if result["status"] == "refused":
                    proposal.outcome = Outcome(True, "CANCELLED" if cancellation.cancelled else "REFUSED",
                                               result, evidence)
                    return proposal.outcome
        if proposal is not None:
            self.input_fenced = True
            if not self.authority_revoked:
                self.state = "INPUT_UNCERTAIN"
            proposal.outcome = Outcome(True, "INPUT_UNCERTAIN", result, evidence)
            return proposal.outcome
        return Outcome(False, "UNCERTAIN_OUTCOME")

    def _rejoin(self, proposal):
        recover = getattr(self.allocation, "rejoin_proposal", None)
        if recover is None:
            return
        try:
            claim = self.requests.native_claim(proposal.request_id, proposal.identity)
            if claim is None:
                return
            body, sha = claim
            reply = recover(body)
            validate_proposal_reply(reply, body, expected_digest=sha)
            result = self._settlement(proposal, Settlement(
                proposal.metadata["control_epoch"], native_body=body, native_reply=reply))
            if result["delivery"]["status"] == "unknown":
                return
        except (OSError, ValueError, KeyError, TypeError):
            return
        result.update(decision_sha256=proposal.supplied.sha256, planner_calls=[])
        code = "REFUSED" if result["status"] == "refused" else "INPUT_UNCERTAIN"
        proposal.outcome = Outcome(True, code, result, self._native_evidence(reply))

    def verify(self, request):
        proposal = self.proposals[request["args"]["proposal_id"]]
        if proposal.outcome is None:
            return self.pending_verification(proposal)
        if self.session is not None and proposal.outcome.result.get("delivery", {}).get("status") == "unknown":
            self._rejoin(proposal)
        outcome = proposal.outcome
        if ("next_context" in outcome.result
                and (outcome.result["next_context"] != _context(self.lease) or not self._live())):
            return replace(outcome, result=_past_result(outcome.result))
        return outcome

    def dispatch(self, request):
        op = request["op"]
        if self.stopping.is_set() or not self.admits(request):
            return Outcome(False, "NO_LEASE")
        if op == WAIT_VERIFY:
            return self.verify(request)
        if op == SESSION_RESUME:
            return self.resume()
        if op == PROPOSE and self.input_fenced:
            return Outcome(False, "INPUT_UNCERTAIN")
        if not self._live(read_only=op == OBSERVE):
            return Outcome(False, "NO_LEASE")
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
            if (self.state != "INPUT_UNCERTAIN" or op != OBSERVE
                    or result.get("capabilities", {}).get("input") is not False):
                return False
        elif self.state != "AGENT":
            return False
        if op in {SESSION_OPEN, SESSION_RESUME}:
            return result["context"] == _context(lease)
        return (lease.admits(request, self.principal) and observation is not None
                and observation.identity == result.get("observation_id") and observation.expires > time.monotonic()
                and observation.frame is not None)

    def replay_status(self, state, *, observation=False):
        if state == "HOLD":
            return not self._live(read_only=True) and self.state == "HOLD"
        if state in {"AGENT", "INPUT_UNCERTAIN"}:
            fenced = state == "INPUT_UNCERTAIN"
            if self.input_fenced != fenced or not self._live(read_only=fenced):
                return False
            if observation:
                current = self.observation
                if current is None or not self._current_observation(current):
                    self._retire_observation()
                    return False
                if fenced:
                    try:
                        status = self._status()
                    except (ValueError, OSError):
                        return False
                    if ((status["holder"] != "ai" and not self._browser_input_fence(status))
                            or status["control_epoch"] != current.metadata["control_epoch"]):
                        self._retire_observation()
                        return False
            return True
        try:
            return self._native_custody().get("holder") == "human"
        except (ValueError, OSError):
            return False

    def shutdown(self):
        outcome = self.close()
        if self.allocation is not None:
            # Even after failed cleanup the allocator must stop its resident and retain custody.
            dispose = getattr(self.allocation, "dispose", None)
            if dispose is not None:
                dispose()
        return outcome.ok


class TransportCoordinator(Dispatcher):
    """One random principal, private actor table and durable journal per transport."""

    def __init__(self, state, *, allocate):
        self.identity = LaneIdentity("agent", f"transport-{uuid4().hex}")
        self.state = Path(state) / self.identity.agent_instance
        self.state.mkdir(mode=0o700)
        self.images = ObservationEvidence(self.state, self.identity, directory_identity=self.state.stat(),
                                          prefix=self.state.name + "/")
        self.allocate = allocate
        self.programs = ProgramInventory()
        self.browsers = BrowserInventory(state)
        self.lock = Lock()
        self.shutdown_lock = Lock()
        self.stopping = Event()
        # An opening actor becomes listable after publication or a cleanup failure.
        self.sessions, self.flights = {}, {}
        self.listing = set()
        self.closed = None
        # Dispatcher provides the common raw/MCP registry and normalization. The coordinator
        # handles journal replay and asynchronous completion across its actor boundaries.
        handlers = {CAPABILITIES: self._capabilities, LAUNCH_LIST: self._launch_list,
                    SESSION_LIST: self._list, SESSION_OPEN: SessionActor.open,
                    SESSION_CLOSE: SessionActor.close, SESSION_RESUME: SessionActor.resume, OBSERVE: SessionActor.observe,
                    PROPOSE: SessionActor.propose, WAIT_VERIFY: SessionActor.verify}
        requests = RequestStore(self.state / "requests.sqlite", namespace=self.identity.agent_instance)
        super().__init__(requests, authority=None, handlers=handlers, observation_image=self.images.read_image)
        self.dispatcher = self

    def _capabilities(self, _request):
        return Outcome(True, "OK", {"tools": self.manifest["tools"], "async_sessions": True,
                                    "limitations": ["native_input_executor_required"]})

    def _launch_list(self, request):
        args = request["args"]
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
        except LaunchUnavailable as error:
            return Outcome(False, error.code)
        except HostError:
            return Outcome(False, "LAUNCH_INVENTORY_UNAVAILABLE")
        except ValueError:
            return Outcome(False, "INVALID_CURSOR")
        return Outcome(True, "OK", result)

    def _list(self, _request):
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
            done, pending = wait(checks, timeout=RESPONSE_SECONDS)
            if pending or any(check.exception() is not None for check in done):
                return Outcome(False, "HOLD")
        with self.lock:
            return Outcome(True, "OK", {"sessions": [actor.snapshot() for actor in self.sessions.values()]})

    def _record(self, request, sha, outcome):
        reply = _reply(request, sha, outcome)
        self.requests.complete(request["request_id"], sha, reply)
        return reply

    def _publish_context(self, actor, request, sha, reply):
        op, result = request["op"], reply["result"]
        context = result.get("context" if op in {SESSION_OPEN, SESSION_RESUME} else "next_context")
        if context is None:
            return reply
        lease = actor.lease
        if (actor.closing.is_set() or self.stopping.is_set() or actor.authority_revoked
                or lease is None or context != _context(lease)):
            if op in {PROPOSE, WAIT_VERIFY}:
                return dict(reply, result=_past_result(result))
            return _reply(request, sha, Outcome(False, "NO_LEASE"))
        actor.published_lease = lease
        return reply

    def _run(self, actor, request, sha, *, pending=None):
        op = request["op"]
        try:
            if op == SESSION_OPEN:
                outcome = actor.open(request)
            elif op == SESSION_CLOSE:
                # The verified close reservation survives this actor's own in-flight epoch advance.
                outcome = actor.close()
            else:
                outcome = actor.dispatch(request)
        except Exception as error:
            outcome = (_observe_failure(error) if op == OBSERVE and actor.browser is not None
                       else Outcome(False, "UNCERTAIN_OUTCOME"))
        retired = None
        try:
            with self.lock:
                try:
                    if op == OBSERVE and (actor.closing.is_set() or self.stopping.is_set()):
                        retired, actor.observation = actor.observation, None
                        outcome = Outcome(False, "NO_LEASE")
                    if "next_context" in outcome.result and (actor.closing.is_set() or self.stopping.is_set()):
                        outcome = replace(outcome, result=_past_result(outcome.result))
                    if op == SESSION_RESUME and (actor.closing.is_set() or self.stopping.is_set()):
                        outcome = Outcome(False, "NO_LEASE")
                    if op == SESSION_OPEN and actor.state != "CLOSED":
                        self.sessions[actor.identity] = actor
                        if outcome.ok and actor.program_image is not None:
                            self.programs.witness(actor.program_image)
                    if pending is not None:
                        reply = _reply(request, sha, outcome)
                        self.requests.finish_wait(request["request_id"], sha, pending, reply)
                        return reply
                    return self._record(request, sha, outcome)
                except Exception:
                    if op == OBSERVE and retired is None:
                        retired, actor.observation = actor.observation, None
                    if op == SESSION_CLOSE:
                        return _reply(request, sha, Outcome(False, "UNCERTAIN_OUTCOME"))
                    raise
                finally:
                    self.flights.pop(request["request_id"], None)
                    actor.pending_jobs -= 1
                    if actor.state == "CLOSED":
                        actor.pool.shutdown(wait=False)
        finally:
            if retired is not None:
                retired.release()

    def _accepted(self, request, sha, actor):
        if request["op"] == WAIT_VERIFY:
            proposal = actor.proposals[request["args"]["proposal_id"]]
            return _reply(request, sha, actor.pending_verification(proposal))
        if request["op"] == SESSION_OPEN:
            self.sessions[actor.identity] = actor
        result = actor.snapshot()
        result["status"] = "pending"
        proposal = actor.proposal
        if proposal is not None and request["request_id"] == proposal.request_id:
            result.update(actor.pending_verification(proposal).result)
        return _reply(request, sha, Outcome(True, "ACCEPTED", result))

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

    def _check_replay(self, request, sha, saved, actor, targets, checks, historical):
        done, pending = wait(checks, timeout=RESPONSE_SECONDS)
        with self.lock:
            if (self.stopping.is_set() or self._replay_targets(request, saved, actor) != targets
                    or any(not check.result() for check in done)):
                return historical
            if pending or any(target.busy for target in targets):
                return _reply(request, sha, Outcome(False, "HOLD"))
            if request["op"] == SESSION_OPEN:
                actor = self.sessions.get(saved["result"]["session_id"])
            return self._publish_context(actor, request, sha, saved)

    def _dispatch(self, request, identity):
        request = deepcopy(request)
        try:
            sha = digest(canonical(request))
        except ValueError:
            raise InvalidRequest(-32602) from None
        request_id, op = request["request_id"], request["op"]
        denied = _reply(request, sha, Outcome(False, "NO_LEASE"))
        with self.lock:
            if identity != self.identity or self.stopping.is_set():
                return denied
            actor = self.sessions.get(request["context"].get("session_id"))
            if not _unbound(request) and actor is None:
                return denied
            saved = self.requests.lookup(request_id, sha)
            polling = (op == WAIT_VERIFY and isinstance(saved, dict) and saved["result"].get("status") == "pending")
            if saved == "REQUEST_ID_CONFLICT":
                return _reply(request, sha, Outcome(False, saved))
            if saved == "UNCERTAIN_OUTCOME" and request_id in self.listing:
                return _reply(request, sha, Outcome(False, "HOLD"))
            if request_id in self.flights:
                running = self.flights[request_id]
                if op == WAIT_VERIFY and (actor is not running or not running.admits(request)):
                    return denied
                return self._accepted(request, sha, running)
            if polling:
                if not actor.admits(request):
                    return denied
                if actor.state == "CLOSED":
                    reply = _reply(request, sha, actor.verify(request))
                    self.requests.finish_wait(request_id, sha, saved, reply)
                    return reply
                if actor.busy:
                    proposal = actor.proposals[request["args"]["proposal_id"]]
                    return saved if proposal.outcome is None else _reply(request, sha, Outcome(False, "HOLD"))
                actor.pending_jobs += 1
                self.flights[request_id] = actor
                future = actor.pool.submit(self._run, actor, request, sha, pending=saved)
            elif isinstance(saved, dict):
                if not saved["ok"]:
                    return saved if actor is None or actor.admits(request) else denied
                historical = denied
                if op in {PROPOSE, WAIT_VERIFY}:
                    proposal = actor.proposals.get(saved["result"].get("proposal_id"))
                    if proposal is not None and request["context"] == proposal.context:
                        historical = dict(saved, result=_past_result(saved["result"]))
                targets = self._replay_targets(request, saved, actor)
                if targets is None:
                    return historical
                if not targets:
                    return saved
                if any(target.busy or (target.replay_check is not None and not target.replay_check.done())
                       for target in targets):
                    return _reply(request, sha, Outcome(False, "HOLD"))
                checks = []
                for target, state in targets.items():
                    target.replay_check = target.pool.submit(target.replay_status, state, observation=op == OBSERVE)
                    checks.append(target.replay_check)
            else:
                if saved is not None:
                    if (saved == "UNCERTAIN_OUTCOME" and op == SESSION_CLOSE and not request["dry_run"]
                            and actor.state == "CLOSED" and actor.admits(request)):
                        return self._record(request, sha, actor.close())
                    return _reply(request, sha, Outcome(False, saved))
                if actor is not None and not actor.admits(request):
                    return denied
                claim = self.requests.claim(request_id, sha)
                if claim is not None:
                    return _reply(request, sha, Outcome(False, "UNCERTAIN_OUTCOME"))
                if request["dry_run"]:
                    return self._record(request, sha, Outcome(False, "HOLD"))
                if op in {CAPABILITIES, LAUNCH_LIST}:
                    return self._record(request, sha, self.handlers[op](request))
                if op == SESSION_LIST:
                    self.listing.add(request_id)
                else:
                    if op == SESSION_OPEN:
                        actor = SessionActor(self.identity, self.allocate, self.stopping, self.images, self.requests)
                    elif actor.state == "CLOSED":
                        outcome = actor.close() if op == SESSION_CLOSE else actor.verify(request)
                        return self._record(request, sha, outcome)
                    elif op == SESSION_CLOSE and not actor.closing.is_set():
                        actor.request_close(request)
                    elif actor.busy:
                        if op == WAIT_VERIFY:
                            proposal = actor.proposals[request["args"]["proposal_id"]]
                            if proposal.outcome is None:
                                return self._record(request, sha, actor.pending_verification(proposal))
                        return self._record(request, sha, Outcome(False, "HOLD"))
                    actor.pending_jobs += 1
                    self.flights[request_id] = actor
                    future = actor.pool.submit(self._run, actor, request, sha)
        if isinstance(saved, dict) and not polling:
            return self._check_replay(request, sha, saved, actor, targets, checks, historical)
        if op == SESSION_LIST:
            try:
                outcome = self._list(request)
                with self.lock:
                    if self.stopping.is_set():
                        outcome = Outcome(False, "NO_LEASE")
                    return self._record(request, sha, outcome)
            finally:
                with self.lock:
                    self.listing.remove(request_id)
        try:
            timeout = RESPONSE_SECONDS
            if op == WAIT_VERIFY and "timeout_ms" in request["args"]:
                timeout = min(timeout, request["args"]["timeout_ms"] / 1000)
            reply = future.result(timeout=timeout)
            with self.lock:
                return self._publish_context(actor, request, sha, reply)
        except TimeoutError:
            with self.lock:
                if request_id in self.flights:
                    return self._accepted(request, sha, actor)
                # The terminal is durable before the executor marks its future done.
                terminal = self.requests.lookup(request_id, sha)
                if isinstance(terminal, dict):
                    return self._publish_context(actor, request, sha, terminal)
                return _reply(request, sha, Outcome(False, "UNCERTAIN_OUTCOME"))

    def shutdown(self):
        with self.shutdown_lock:
            if self.closed is None:
                self.closed = self._shutdown()
            return self.closed

    def _shutdown(self):
        with self.lock:
            self.stopping.set()
            actors = set(self.sessions.values()) | set(self.flights.values())
            # Queue the cleanup behind each actor's in-flight operation, all at once.
            for actor in actors:
                actor.closing.set()
            futures = {actor: actor.pool.submit(actor.shutdown) for actor in actors if actor.state != "CLOSED"}
        clean = True
        for actor in actors:
            try:
                if actor in futures:
                    clean = futures[actor].result() and clean
            except Exception:
                clean = False
            finally:
                actor.pool.shutdown(wait=True)
        return clean
