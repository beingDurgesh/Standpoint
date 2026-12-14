"""Extract and bind independent readback evidence for Medición."""

from base64 import b64decode
import json
import re

from contracts import standpoint_l1 as wire
from standpoint import measurement
from standpoint.session import json_bytes


SEAL_NAME = "medicion-seal-standpoint-1205"
SEAL_SHA256 = "c1aa190ec01b1be37bc06d2778fdc354f8aecafcbaa31d5f5cc033752233eccb"
OPERATION = "independent_readback"


EVIDENCE_FORMAT = "standpoint.medicion-evidence/v2"
READ_DENIAL = {"status": "absent", "hook": "read_denial", "reason": "awaiting new Medición preregistration"}
RESIDENTS = ("standpoint-host",)
FOCUS_MAPPING = {"steals": "focus_losses", "coverage": {"true": "complete", "false": "incomplete"}}


def fixture_identity(profiles, task, files):
    if profiles.surface is not None and task == profiles.surface[0]:
        digests = {name: measurement.digest(data) for name, data in files.items()}
        return {"source": "request_surface", "task_fixture_sha256": measurement.digest(json_bytes(digests)),
                "files": digests}
    catalogue = (profiles.root / "profiles/public/tasks.json").read_bytes()
    public = json.loads(catalogue)
    lock = public["fixture_lock"]
    scope, task_id, _ = profiles.tasks[task]
    folder = "fixtures/browser" if profiles.profiles[scope].kind == "browser" else f"fixtures/program/{task_id}"
    seed_digests = {name: measurement.digest(data) for name, data in files.items()}
    members = {f"{folder}/{name}": sha for name, sha in seed_digests.items()}
    serialized = "".join(f"{sha}  {path}\n" for path, sha in sorted(lock["files"].items())).encode("utf-8")
    if (measurement.digest(serialized) != lock["sha256"]
            or any(lock["files"].get(path) != sha for path, sha in members.items())):
        raise ValueError("public fixture lock does not bind the task fixture")
    return {"fixture_lock_sha256": lock["sha256"], "catalogue_sha256": measurement.digest(catalogue),
            "task_fixture_sha256": measurement.digest(json_bytes(seed_digests)), "files": members}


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


def focus_evidence(focus, *, desktop=False):
    if desktop:
        covered = focus.get("postmap_passed") is True and "coverage_gap" in focus and focus["coverage_gap"] is None
        return {"steals": focus["steals"], "coverage": "complete" if covered else "incomplete",
                "viewer_removed": focus["viewer_removed"]}
    return {"steals": focus["focus_losses"], "coverage": FOCUS_MAPPING["coverage"][str(focus["covered"]).lower()]}


def limitations(receipt):
    result = ["read_denial evidence is absent pending new Medición preregistration"]
    if receipt.get("viewer_requested") is False:
        result.append("Viewer presentation and focus coverage are absent because viewer mode is none")
    geometry = receipt.get("viewer_geometry")
    if geometry is not None and geometry["requested"] is not None:
        result.append("Desktop viewer uses native 1:1 content size. Requested width and height are recorded.")
    for row in receipt.get("unwitnessed_frames", []):
        result.append(f'UNWITNESSED viewer frame {row["frame"]["frame_id"]} ({row["reason"]})')
    return result


def evidence(receipt, sealed_output):
    """Describe the observed state and the proof that its owned surface was removed."""
    for field in ("run_id", "task", "fixture_sha256", "output_sha256"):
        if sealed_output[field] != receipt[field]:
            raise ValueError(f"foreign readback {field}")
    if "task_sha256" in receipt:
        if (sealed_output.get("task_sha256") != receipt["task_sha256"]
                or sealed_output.get("fixture_manifest_sha256") != receipt["fixture_manifest"]["sha256"]):
            raise ValueError("foreign readback task digest or fixture manifest")
    values = sealed_output["output"]
    observed = json_bytes(values)
    encoding = sealed_output["output_encoding"]
    stop = receipt.get("stop")
    if (receipt.get("owned_objects_absent") is not True or receipt.get("stop_errors")
            or not stop or stop.get("removed_verified") is not True
            or stop["binding"] != receipt["session"]["binding"]):
        raise ValueError("unverified owned removal")
    goal, frame = (sealed_output[name]["sha256_rgb24"] for name in ("goal_frame", "frame"))
    if not wire.sha256(goal) or not wire.sha256(frame) or measurement.digest(observed) != receipt["output_sha256"]:
        raise ValueError("invalid output or frame digest")
    if receipt["profile"]["kind"] == "browser" and encoding == "json":
        readback = {"source": "cdp_dom_storage", "values": values,
                    "values_sha256": measurement.digest(observed)}
    elif receipt["profile"]["kind"] == "program" and encoding == "base64-files" and isinstance(values, dict):
        pre_start = receipt.get("pre_start")
        source = pre_start.get("source") if isinstance(pre_start, dict) else None
        opened = receipt["session"]
        instance, exchange = opened.get("instance"), opened.get("exchange")
        if (source == "host_program_exchange" and isinstance(instance, str) and instance and instance == opened.get("session")
                and isinstance(exchange, str) and exchange.startswith("/") and "\0" not in exchange):
            pattern, source = r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,254}", "host_program_exchange"
        elif (source == "guest_program_exchange" and receipt["profile"].get("program_id") == "notepad"
              and "instance" not in opened):
            pattern, source = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}", "guest_saved_files"
        else:
            raise ValueError("unverified Program readback provenance")
        files = []
        for name, encoded in sorted(values.items()):
            if (not re.fullmatch(pattern, name) or ".." in name
                    or not isinstance(encoded, str)):
                raise ValueError("invalid program readback file")
            data = b64decode(encoded, validate=True)
            entry = {"name": name} if source == "host_program_exchange" else {"guest_path": f"/profile/exchange/{name}"}
            files.append({**entry, "sha256": measurement.digest(data), "byte_length": len(data)})
        readback = {"source": source, "files": files}
    else:
        raise ValueError("invalid independent readback encoding")
    record = {"schema": "standpoint.readback-evidence/v1", "run_id": receipt["run_id"], "task": receipt["task"],
            "fixture_sha256": receipt["fixture_sha256"], "output_sha256": receipt["output_sha256"],
            "sealed_output_sha256": measurement.digest(measurement.encode_line(sealed_output)),
            "goal_frame_sha256": goal, "readback_frame_sha256": frame,
            "readback": readback, "stop": stop, "owned_objects_absent": True}

    if receipt.get("evidence_format") == EVIDENCE_FORMAT:
        record.update(schema="standpoint.readback-evidence/v2", evidence_format=EVIDENCE_FORMAT)
        for name in ("fixture_lock", "focus", "network_enforcement", "viewer", "dispatch_grounding",
                     "pre_start", "reset", "read_denial"):
            record[name] = receipt.get(name)
        for name in ("task_sha256", "task_source", "fixture_manifest", "fixture_definition",
                     "fixture_source_manifest"):
            if name in receipt:
                record[name] = receipt[name]
        if "limitations" in receipt:
            record["limitations"] = receipt["limitations"]
    return record


def sample(at_ns, data):
    return measurement.Sample(at_ns, "gauge", OPERATION, {"value": len(data), "unit": "bytes"})

def editor_evidence(receipt):
    from standpoint.goal_readback import editor_readback
    effect = editor_readback(receipt)
    if not receipt["owned_objects_absent"]:
        raise ValueError("editor cleanup unproved")
    return {"run_id": receipt["run_id"], "source": "resident_editor",
            "output_sha256": effect["sha256"], "readback": effect,
            "focus": "native_grant", "paint": None}
