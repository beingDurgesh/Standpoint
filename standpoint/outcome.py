"""Project native fault diagnostics and bind fixture, viewer and editor evidence."""

import re

from contracts import wire
from standpoint import measurement
from standpoint.session import json_bytes


def native_fault(error, steps=None):
    code = getattr(error, "code", None)
    if not isinstance(code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
        return None, {}
    return code, wire.native_fault_fields(code, getattr(error, "rc", None), getattr(error, "detail", None),
                                          steps)


def fixture_identity(profiles, task, files):
    if profiles.surface is None or task != profiles.surface[0]:
        raise ValueError("fixture identity requires the attached request")
    digests = {name: measurement.digest(data) for name, data in files.items()}
    return {"source": "request_surface", "task_fixture_sha256": measurement.digest(json_bytes(digests)),
            "files": digests}


def frame_identity(frame):
    return {"binding": frame["binding"], "frame_id": frame["frame_id"], "rgb_sha256": frame["sha256_rgb24"],
            "seq": frame["seq"]}


def viewer_join(paints, output, *, qualified=(), unwitnessed_frames=None):
    def presented(paint):
        witness = paint["witness"]
        return {**frame_identity(witness["frame"]), "witness_id": witness["witness_id"],
                "observed_ns": paint["observed_ns"]}

    visible = {id(paint): presented(paint) for paint in paints if paint["witness"]["visible"] is True}
    rows = list(visible.values())
    joined = {"paint_frame": rows[0], "presented": rows} if rows else {"paint_frame": None, "presented": []}
    if unwitnessed_frames is not None:
        joined["unwitnessed_frames"] = unwitnessed_frames
    for role, name, publication in (("goal_frame", "goal_frame", "goal_publication"),
                                    ("readback_frame", "frame", "publication")):
        identity = json_bytes((output[name], output[publication]))
        matches = [visible[id(paint)] for frame, binding, paint in qualified
                   if json_bytes((frame, binding)) == identity and id(paint) in visible]
        joined[role] = matches[0] if len(matches) == 1 else None
    return joined


def editor_evidence(receipt):
    from standpoint.goal_readback import editor_readback
    effect = editor_readback(receipt)
    if not receipt["owned_objects_absent"]:
        raise ValueError("editor cleanup unproved")
    return {"run_id": receipt["run_id"], "source": "resident_editor",
            "output_sha256": effect["sha256"], "readback": effect,
            "focus": "native_grant", "paint": None}
