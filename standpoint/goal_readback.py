"""Verify independent storage and file readback for admitted actions."""

import json

from contracts.wire import WireError, positive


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
