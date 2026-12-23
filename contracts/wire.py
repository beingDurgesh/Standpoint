"""Live wire contracts for the isolated Linux surface."""
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Literal


class WireError(ValueError):
    """The evidence cannot be used for dispatch or settlement."""


_OS_KINDS = {"not_found", "permission_denied", "invalid_input", "unsupported", "timed_out",
             "already_exists", "storage_full", "other"}
_WIRE_EXPECTED = {
    "duplicate_key": ("unique object keys",),
    "unknown_field": ("schema-defined fields",),
    "unsupported_tag": ("supported tag",),
    "invalid_integer": ("integer in range",),
    "invalid_utf8": ("UTF-8 JSON",),
    "invalid_request": ("valid Run JSON",),
    "invalid_message": ("valid JSON message", "complete JSON message", "valid JSON syntax (expected value or delimiter)"),
    # src/action.rs::KEY_FORM.
    "unsupported_chord": ("one character or key name, after any of ctrl+, alt+, shift+ and super+, "
                          "like a, Return, ctrl+space, shift+F10 or ctrl+shift+Left",),
}
_STEP_PATH = re.compile(r"/steps/(0|[1-9][0-9]?)/(target|action/kind|action/keysym|expect/kind)")
# Each Run target kind selects the actions that src/run_protocol.rs::Step::check admits with it.
_STEP_ACTIONS = {
    "session": "type | key",
    **dict.fromkeys(("id", "relation"), "click | type | key"),
    **dict.fromkeys(("point", "match"), "click_at | right_click | scroll | type | key | hold"),
}


def os_cause(value):
    if not isinstance(value, dict) or value.keys() != {"kind", "errno"}:
        return None
    kind, errno = value["kind"], value["errno"]
    if (isinstance(kind, str) and kind in _OS_KINDS
            and (errno is None or type(errno) is int and -(2 ** 31) <= errno < 2 ** 31)):
        return {"kind": kind, "errno": errno}
    return None


def _fault_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise WireError("duplicate fault detail key")
    return fields


def _step_expected(steps, path):
    """Name the refusal and corrections that the submitted plan itself supports at a step path."""
    match = _STEP_PATH.fullmatch(path) if isinstance(path, str) else None
    try:
        step = steps[int(match[1])]
        target, action, proof = (step[field]["kind"] for field in ("target", "action", "expect"))
        actions = _STEP_ACTIONS[target]
    except (IndexError, KeyError, TypeError):
        return None, ()
    if match[2] == "action/keysym":
        return ("unsupported_chord", _WIRE_EXPECTED["unsupported_chord"]) if action == "key" else (None, ())
    if match[2] == "target":
        return "unsupported_target", ({"id | relation | point | match", "point | match"} if target == "session" else
                                      {"session"} if target in ("point", "match") else {"session", "point | match"})
    admitted = action in actions.split(" | ")
    if match[2] == "action/kind":
        return "unsupported_expectation", () if admitted else {actions}
    proofs = ({"region"} if target in ("point", "match") else {"value"} if action == "type" else
              # A Browser admits a requested delivery on this click. Only a Program names a correction.
              {"state"} if target == "session" or (action, proof) == ("click", "delivery") else
              {"state", "state | document"})
    return "unsupported_expectation", {kinds for kinds in proofs if admitted and proof not in kinds.split(" | ")}


def native_fault_fields(code, rc, encoded, steps=None):
    """Read the bounded diagnostics carried in the native scalar detail.

    A step path counts only for the fresh plan in ``steps``, when that plan has the fault."""
    if type(rc) is not int or not isinstance(encoded, str) or len(encoded) > 256:
        return {}
    try:
        fields = json.loads(encoded, object_pairs_hook=_fault_fields)
    except ValueError:
        return {}
    if (rc, code) in {(1, "runtime"), (3, "cleanup_unproved")} and (cause := os_cause(fields)) is not None:
        return {"cause": cause}
    if (rc == 2 and isinstance(fields, dict) and fields.keys() == {"path", "expected"}
            and isinstance(fields["expected"], str)):
        if fields["path"] == "/":
            return fields if fields["expected"] in _WIRE_EXPECTED.get(code, ()) else {}
        reason, expected = _step_expected(steps, fields["path"])
        if code == reason and fields["expected"] in expected:
            return fields
    return {}


def positive(value: int) -> bool:
    return type(value) is int and value > 0


def sha256(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Binding:
    run_id: str
    surface_id: str
    window_id: str
    generation: int
    control_epoch: int
    capsule_generation: str

    def __post_init__(self):
        if not all(isinstance(value, str) and value.strip() for value in (
            self.run_id, self.surface_id, self.window_id, self.capsule_generation,
        )):
            raise WireError("incomplete surface identity")
        if not positive(self.generation) or not positive(self.control_epoch):
            raise WireError("invalid generation or control epoch")


@dataclass(frozen=True)
class Frame:
    binding: Binding
    frame_id: str
    seq: int
    sha256_rgb24: str

    def __post_init__(self):
        if not isinstance(self.binding, Binding) or not isinstance(self.frame_id, str):
            raise WireError("invalid frame identity")
        if not self.frame_id.strip() or not positive(self.seq) or not sha256(self.sha256_rgb24):
            raise WireError("invalid frame identity")


@dataclass(frozen=True)
class Profile:
    profile_id: str
    kind: Literal["browser", "program"]
    image_digest: str | None
    architecture: Literal["arm64"]
    desktop_build_sha256: str | None
    program_id: str | None

    def __post_init__(self):
        if not self.profile_id or self.architecture != "arm64":
            raise WireError("profile identity or architecture is absent")
        if not all(value is None or sha256(value) for value in (self.image_digest, self.desktop_build_sha256)):
            raise WireError("profile digest is invalid")
        program = self.program_id
        if not (self.kind == "browser" and program is None or self.kind == "program" and isinstance(program, str)
                and (program in ("gedit", "notepad") or program.startswith("/") and "\0" not in program)):
            raise WireError("profile program is outside the Linux contract")


@dataclass(frozen=True)
class OpenRequest:
    run_id: str
    task: str
    profile: Profile
    exchange: Path
    fixture_origin: str | None


@dataclass(frozen=True)
class Session:
    binding: Binding
    profile: Profile


@dataclass(frozen=True)
class StopReceipt:
    binding: Binding
    removed_verified: bool


@dataclass(frozen=True)
class Click:
    x: int
    y: int
    button: Literal["left", "middle", "right"]


@dataclass(frozen=True)
class Key:
    keys: tuple[str, ...]


@dataclass(frozen=True)
class TypeText:
    text: str


@dataclass(frozen=True)
class Observation:
    observation_id: str
    frame: Frame


@dataclass(frozen=True)
class Proposal:
    proposal_id: str
    observation: Observation
    action: Click | Key | TypeText


@dataclass(frozen=True)
class Dispatch:
    dispatch_id: str
    proposal_id: str
    frame: Frame


@dataclass(frozen=True)
class Verification:
    verification_id: str
    dispatch_id: str
    frame: Frame
    effect_verified: bool


@dataclass(frozen=True)
class PaintWitness:
    witness_id: str
    viewer_window_id: str
    frame: Frame
    visible: bool


@dataclass(frozen=True)
class Episode:
    session: Session
    first_paint: PaintWitness
    stop: StopReceipt
    output_sha256: str


def verify_settlement(
    active: Binding,
    proposal: Proposal,
    dispatch: Dispatch,
    verification: Verification,
) -> None:
    if dispatch.frame.binding != active or proposal.observation.frame.binding != active:
        raise WireError("GENERATION_WIRE_BOUND: dispatch binding differs")
    if dispatch.frame != proposal.observation.frame:
        raise WireError("dispatch observation is stale")
    if not isinstance(proposal.action, (Click, Key, TypeText)):
        raise WireError("action verb is outside the profile contract")
    if verification.frame.binding != active:
        raise WireError("GENERATION_WIRE_BOUND: settlement binding differs")
    if dispatch.proposal_id != proposal.proposal_id or verification.dispatch_id != dispatch.dispatch_id:
        raise WireError("settlement identifiers differ")
    if verification.frame.seq <= dispatch.frame.seq or verification.effect_verified is not True:
        raise WireError("settlement lacks fresh verified effect")


def verify_paint(
    frame: Frame, viewer_window_id: str, observation: PaintWitness, witness_id: str,
) -> None:
    """Join presentation to an observation supplied by the trusted paint observer."""
    if (observation.witness_id != witness_id or observation.viewer_window_id != viewer_window_id
            or observation.frame != frame or observation.visible is not True):
        raise WireError("paint witness does not match the visible bound frame")


def verify_episode(
    active: Binding,
    first_presented: Frame,
    viewer_window_id: str,
    trusted_paint: PaintWitness,
    episode: Episode,
) -> None:
    if episode.session.binding != active or episode.stop.binding != active:
        raise WireError("GENERATION_WIRE_BOUND: episode binding differs")
    if first_presented.binding != active:
        raise WireError("GENERATION_WIRE_BOUND: paint binding differs")
    if episode.first_paint != trusted_paint:
        raise WireError("episode paint witness differs from observer")
    verify_paint(first_presented, viewer_window_id, trusted_paint, episode.first_paint.witness_id)
    if episode.stop.removed_verified is not True or not sha256(episode.output_sha256):
        raise WireError("episode lacks removal or output evidence")


def replay_frame_stream(events, active: Binding, viewer_window_id: str, observations):
    """Reconcile viewer events against independently supplied paint observations."""
    frames: dict[str, Frame] = {}
    pending: set[str] = set()
    retained: dict[str, Frame] = {}
    presented: list[str] = []
    dropped: dict[str, dict] = {}
    used_observations: set[str] = set()
    last_sequence = 0

    for event in events:
        frame_id = event["frame_id"]
        kind = event["event"]
        if kind == "accepted":
            try:
                binding = Binding(**event["binding"])
                frame = Frame(binding, frame_id, event["seq"], event["sha256_rgb24"])
            except (KeyError, TypeError) as error:
                raise WireError("GENERATION_WIRE_BOUND: frame binding is incomplete") from error
            if frame.binding != active:
                raise WireError("GENERATION_WIRE_BOUND: accepted frame differs")
            if frame_id in frames or frame.seq <= last_sequence:
                raise WireError("nonmonotonic frame sequence")
            frames[frame_id] = frame
            pending.add(frame_id)
            last_sequence = frame.seq
            continue

        if frame_id not in pending:
            raise WireError("event requires an accepted, queued frame")
        frame = frames[frame_id]
        if kind == "verifier-retained":
            if frame_id in retained:
                raise WireError("frame retained twice")
            retained[frame_id] = frame
        elif kind == "presented":
            witness_id = event["witness_id"]
            if witness_id in used_observations or witness_id not in observations:
                raise WireError("paint observation absent or already used")
            verify_paint(frame, viewer_window_id, observations[witness_id], witness_id)
            used_observations.add(witness_id)
            pending.remove(frame_id)
            presented.append(frame_id)
        elif kind == "dropped":
            disposition = event["reason"]
            replacement = event.get("replacement")
            if disposition == "coalesced":
                if replacement not in pending or frames[replacement].seq <= frame.seq:
                    raise WireError("coalescence requires a newer queued frame")
            elif disposition != "dropped" or replacement is not None:
                raise WireError("invalid drop disposition")
            pending.remove(frame_id)
            dropped[frame_id] = {"reason": disposition, "replacement": replacement}
        else:
            raise WireError(f"unknown frame event {kind}")

    if used_observations != observations.keys():
        raise WireError("paint observation has no matching presentation")
    return {
        "accepted": list(frames),
        "presented": presented,
        "dropped": dropped,
        "queued": [frame_id for frame_id in frames if frame_id in pending],
        "verifier_retained": list(retained),
    }
