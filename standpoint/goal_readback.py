"""Poll committed fixture state from the admitted run's own storage."""

import json
import time

from contracts.standpoint_l1 import WireError, positive


class ReadbackUnavailable(WireError):
    """The harness cannot establish a valid storage sample."""


class SnapshotPending(ReadbackUnavailable):
    """The admitted storage key has not been committed yet."""


def _invalid_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def browser_readback(session, request, row, frame, *, require_value=False, require_absent=False):
    """Read the admitted key from the host's fixture document at publication frame."""
    key = row.get("readback_storage_key")
    if not (isinstance(request.fixture_origin, str) and request.fixture_origin
            and isinstance(key, str) and key and positive(frame)):
        raise ReadbackUnavailable("readback lacks the admitted origin, storage key or publication")
    try:
        reply = json.loads(session.storage(frame, key), parse_constant=_invalid_constant)
    except ValueError as exc:
        # A host refusal (stale_frame, wrong_document, ...) carries its code; a malformed reply does not.
        raise ReadbackUnavailable(f"readback unavailable: {getattr(exc, 'code', 'invalid storage reply')}") from exc
    if (not isinstance(reply, dict) or reply.keys() != {"frame_seq", "origin", "key", "value"}
            or type(reply["frame_seq"]) is not int or reply["frame_seq"] != frame
            or reply["origin"] != request.fixture_origin or reply["key"] != key
            or not (reply["value"] is None or isinstance(reply["value"], str))):
        raise ReadbackUnavailable("readback does not bind the admitted publication, origin and storage key")
    # null is an absent key; a stored "null" string is a committed JSON value.
    if reply["value"] is None:
        if require_value:
            raise SnapshotPending("committed storage key is absent")
        return None
    if require_absent:
        raise ReadbackUnavailable("pre-start storage key already exists")
    try:
        return json.loads(reply["value"], parse_constant=_invalid_constant)
    except ValueError as exc:
        raise ReadbackUnavailable("readback unavailable: committed value is not strict JSON") from exc


def network_enforcement():
    """The fixture browser runs with the host's ordinary network; nothing is enforced."""
    return {"mode": "unrestricted_default"}


def same_readback(value, expected):
    if isinstance(expected, bytes):
        return isinstance(value, bytes) and value == expected
    return (not isinstance(value, bytes)
            and json.dumps(value, sort_keys=True, allow_nan=False)
            == json.dumps(expected, sort_keys=True, allow_nan=False))


def wait_for_readback(read, expected, *, timeout_s=5, interval_s=.1):
    """Return a match only within the deadline, along with the last sample."""
    deadline = time.monotonic() + timeout_s
    last = None
    while (remaining := deadline - time.monotonic()) > 0:
        last = read(remaining)
        if time.monotonic() >= deadline:
            break
        if same_readback(last, expected):
            return True, last
        time.sleep(min(interval_s, max(0, deadline - time.monotonic())))
    return False, last


def editor_readback(receipt):
    """Join the goal to the last native save and a second file opening at done."""
    steps = receipt["steps"]
    if not steps or steps[-1]["proposal"]["decision"]["action"]["kind"] != "done":
        raise ReadbackUnavailable("editor goal unproved")
    done = steps[-1]["reply"]["terminal"]
    saves = [s for s in steps if s["proposal"]["decision"]["action"]["kind"] == "key"]
    if not saves:
        raise ReadbackUnavailable("editor save absent")
    saved = saves[-1]["reply"]["terminal"]
    if (done["status"] != "settled" or saved["status"] != "settled" or saved["dispatch_count"] != 1
            or saved["after"]["sequence"] <= saved["before"]["sequence"]
            or saved["effect"] != done["effect"] or saved["prior_effect"]["sha256"] == saved["effect"]["sha256"]):
        raise ReadbackUnavailable("editor save witness mismatch")
    return saved["effect"]
