"""Reconcile trusted episode evidence and write Medición's native sealed rows."""
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
import errno
from fcntl import flock, LOCK_EX
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import time
from types import MappingProxyType
from typing import Literal

from contracts import standpoint_l1 as wire


SCHEMA = "vp.meas.row.v0"
IDENTITY_FIELDS = {"build", "model", "planner", "fixture", "parameters"}
HARNESS_FIELDS = {
    "VP_MEAS_PAIR": "pair_id", "VP_MEAS_ARM": "arm",
    "VP_MEAS_ORDER": "order", "VP_MEAS_BLOCK": "block",
}
CORR_FIELDS = {"capsule_id", "incarnation", "proposal_id", "desk_run_id", "lane"}
STATUSES = ("ok", "error", "killed")


def digest(data):
    return sha256(data).hexdigest()


def identifier(value):
    return isinstance(value, str) and bool(value.strip())


def count(value):
    return type(value) is int and value >= 0


def verify_identity(identity):
    if (not isinstance(identity, Mapping) or identity.keys() != IDENTITY_FIELDS
            or not all(wire.sha256(value) for value in identity.values())):
        raise ValueError("invalid qualification identity")


def verify_companion(data: bytes, expected_sha256: str) -> bytes:
    """Check original companion bytes against a separately frozen registration pin."""
    if not wire.sha256(expected_sha256) or digest(data) != expected_sha256:
        raise ValueError("companion digest mismatch")
    return data


@dataclass(frozen=True)
class Qualification:
    run_id: str
    task_id: str
    profile_id: str
    identity_sha256: Mapping[str, str]

    def __post_init__(self):
        if not all(map(identifier, (self.run_id, self.task_id, self.profile_id))):
            raise ValueError("incomplete run/task/profile identity")
        verify_identity(self.identity_sha256)
        object.__setattr__(self, "identity_sha256", MappingProxyType(dict(self.identity_sha256)))


@dataclass(frozen=True)
class OracleReadback:
    """Evidence from the independent verifier under the receiver's custody."""

    qualification: Qualification
    output_sha256: str
    oracle_verdict: Literal["PASS", "FAIL"]


@dataclass(frozen=True)
class ActionEvidence:
    proposal: wire.Proposal
    dispatch: wire.Dispatch
    verification: wire.Verification


def reconcile_episode(
    episode: wire.Episode, *,
    qualification: Qualification, expected: Qualification,
    active: wire.Binding, viewer_window_id: str, events, paint_observations,
    actions: tuple[ActionEvidence, ...], oracle: OracleReadback,
    focus_complete: bool, focus_steals: int, terminal_reason: str,
) -> bool:
    """Join independent observations to the active lease and frozen qualification.

    The caller supplies authoritative paint observations, oracle and expected
    qualification. A well-formed FAIL remains a failed episode.
    """
    verify_identity(qualification.identity_sha256)
    if (qualification != expected or qualification != oracle.qualification
            or qualification.run_id != active.run_id
            or qualification.profile_id != episode.session.profile.profile_id):
        raise ValueError("episode qualification mismatch")
    if (oracle.oracle_verdict not in ("PASS", "FAIL")
            or oracle.output_sha256 != episode.output_sha256):
        raise ValueError("oracle verdict or output digest mismatch")
    if not identifier(terminal_reason):
        raise ValueError("missing terminal reason")
    if focus_complete is not True or type(focus_steals) is not int or focus_steals != 0:
        raise ValueError("focus witness invalid")

    events = tuple(events)
    actions = tuple(actions)
    disposition = wire.replay_frame_stream(events, active, viewer_window_id, paint_observations)
    frames = {
        event["frame_id"]: wire.Frame(
            wire.Binding(**event["binding"]), event["frame_id"],
            event["seq"], event["sha256_rgb24"],
        )
        for event in events if event["event"] == "accepted"
    }
    trusted_paint = paint_observations.get(episode.first_paint.witness_id)
    if trusted_paint is None or not disposition["presented"]:
        raise ValueError("missing trusted first paint")
    first = frames[disposition["presented"][0]]
    wire.verify_episode(active, first, viewer_window_id, trusted_paint, episode)
    presented = set(disposition["presented"])
    retained = set(disposition["verifier_retained"])
    if any(info["reason"] == "coalesced" and info["replacement"] not in presented
           for info in disposition["dropped"].values()):
        raise ValueError("coalescing replacement not presented")

    if oracle.oracle_verdict == "PASS" and terminal_reason == "completed" and not actions:
        raise ValueError("completed episode lacks action evidence")
    seen = (set(), set(), set(), set())
    frames_used = set()
    prior_settled_seq = 0
    for action in actions:
        proposal, dispatch, verification = action.proposal, action.dispatch, action.verification
        ids = (proposal.observation.observation_id, proposal.proposal_id,
               dispatch.dispatch_id, verification.verification_id)
        for value, prior in zip(ids, seen):
            if not identifier(value) or value in prior:
                raise ValueError("absent or reused action identifier")
            prior.add(value)
        ground = dispatch.frame
        settled = verification.frame
        if ground.frame_id not in presented or frames[ground.frame_id] != ground:
            raise ValueError("dispatch frame not presented")
        if ground.frame_id in frames_used:
            raise ValueError("dispatch frame reused")
        if ground.seq < prior_settled_seq:
            raise ValueError("dispatch frame predates prior settlement")
        frames_used.add(ground.frame_id)
        if settled.frame_id not in retained or frames[settled.frame_id] != settled:
            raise ValueError("verifier frame missing")
        wire.verify_settlement(active, proposal, dispatch, verification)
        prior_settled_seq = settled.seq
    return oracle.oracle_verdict == "PASS" and terminal_reason == "completed"


def check_joined_episode(episode, expected):
    """Validate the public L2 replay against its digest-pinned original."""
    try:
        _check_joined_episode(episode, expected)
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("incomplete synthetic episode") from error


def _check_joined_episode(episode, expected):
    if episode.get("schema") != "standpoint.synthetic-joined-episode/v1" or episode.get("synthetic") is not True:
        raise ValueError("synthetic replay schema mismatch")
    verify_identity(episode.get("identity_sha256"))
    identity_fields = ("run_id", "task_id", "profile_id", "identity_sha256")
    if (not all(identifier(episode.get(key)) for key in identity_fields[:3])
            or any(episode.get(key) != expected[key] for key in identity_fields)):
        raise ValueError("episode qualification mismatch")
    run = episode["run_id"]
    binding, frames, viewer = episode["binding"], episode["frames"], episode["viewer"]
    dispatch, evidence, verifier, stop = (
        episode["dispatch"], episode["evidence"], episode["verifier"], episode["stop"],
    )
    if evidence["run_id"] != run:
        raise ValueError("foreign run")
    if not identifier(evidence.get("effect_readback")):
        raise ValueError("missing effect readback")
    if (binding.keys() != {"surface_id", "window_id", "generation", "epoch"}
            or not all(map(identifier, binding.values())) or dispatch["binding"] != binding
            or binding != expected["binding"]):
        raise ValueError("dispatch binding mismatch")
    if not all(identifier(dispatch.get(key)) for key in (
        "observation_id", "proposal_id", "dispatch_id", "verification_id",
    )):
        raise ValueError("absent action identifier")
    if evidence["binding"] != binding or evidence["verification_id"] != dispatch["verification_id"]:
        raise ValueError("verification binding mismatch")
    focus = episode.get("focus", {})
    if focus.get("coverage") != "complete" or type(focus.get("steals")) is not int or focus["steals"] != 0:
        raise ValueError("focus witness invalid")

    accepted = viewer["accepted"]
    accounted = viewer["presented"] + viewer["dropped"] + list(viewer["coalesced"]) + viewer["queued"]
    if sorted(accounted) != sorted(accepted) or len(accepted) != len(frames) or set(accepted) != set(frames):
        raise ValueError("frame conservation mismatch")
    if viewer["paint_frame"] not in viewer["presented"]:
        raise ValueError("paint frame missing from presented set")
    if viewer["paint_frame"] != viewer["presented"][0]:
        raise ValueError("paint frame is not the first presented frame")
    if verifier["read_frame"] not in verifier["retained"] or set(verifier["retained"]) - frames.keys():
        raise ValueError("verifier frame missing")

    width, height = episode["frame_width"], episode["frame_height"]
    if not wire.positive(width) or not wire.positive(height):
        raise ValueError("invalid frame extent")
    for index, frame_id in enumerate(accepted, start=1):
        frame = frames[frame_id]
        rgb = bytes.fromhex(frame["rgb_hex"])
        if (type(frame["sequence"]) is not int or frame["sequence"] != index
                or len(rgb) != 3 * width * height or digest(rgb) != frame["rgb_sha256"]):
            raise ValueError("frame identity mismatch")
    for replaced, replacement in viewer["coalesced"].items():
        if (replacement not in viewer["presented"]
                or frames[replaced]["sequence"] >= frames[replacement]["sequence"]):
            raise ValueError("invalid coalescing witness")
    if dispatch["frame_id"] not in viewer["presented"]:
        raise ValueError("dispatch frame not presented")
    ground = frames[dispatch["frame_id"]]
    if ground["rgb_sha256"] != dispatch["rgb_sha256"]:
        raise ValueError("dispatch frame mismatch")
    if frames[verifier["read_frame"]]["sequence"] <= ground["sequence"]:
        raise ValueError("settlement frame is not fresh")
    if (digest(evidence["output_text"].encode("utf-8")) != evidence["output_sha256"]
            or evidence["output_sha256"] != expected["evidence"]["output_sha256"]):
        raise ValueError("output digest mismatch")
    if evidence.get("oracle_verdict") != "PASS" or evidence["oracle_verdict"] != expected["evidence"]["oracle_verdict"]:
        raise ValueError("oracle verdict mismatch")
    if not identifier(stop.get("terminal_reason")) or stop["terminal_reason"] != expected["stop"]["terminal_reason"]:
        raise ValueError("missing or foreign terminal reason")
    if stop["run_id"] != run or stop["binding"] != binding or stop.get("removed_verified") is not True:
        raise ValueError("owned stop unverified")


def _safe_name(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", value) is not None


def _native_label(value):
    return (identifier(value) and value.isprintable() and not value.lstrip().startswith("/")
            and not any(prefix in value for prefix in ("/home/", "/Users/", "/root/")))


def read_bound_frame(exchange: Path, filename: str, expected: wire.Frame,
                     active: wire.Binding, width: int, height: int) -> bytes:
    """Read RGB24 from a run-owned exchange using a trusted frame reference."""
    if expected.binding != active:
        raise ValueError("GENERATION_WIRE_BOUND: frame binding differs")
    if not _safe_name(filename) or not wire.positive(width) or not wire.positive(height):
        raise ValueError("invalid exchange frame reference")
    size = 3 * width * height
    root = os.open(exchange, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=root)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != size:
                raise ValueError("exchange frame is not an isolated RGB24 file")
            rgb = handle.read(size + 1)
    finally:
        os.close(root)
    if len(rgb) != size or digest(rgb) != expected.sha256_rgb24:
        raise ValueError("exchange frame digest mismatch")
    return rgb


@dataclass(frozen=True)
class Assignment:
    block_id: str
    stratum: str
    arm: str
    numerator: int | None
    denominator: int | None
    excluded: bool

    def rows(self, at_ns, env, corr=None):
        """Echo the harness assignment and encode only known native operands."""
        if (not all(map(identifier, (self.block_id, self.stratum, self.arm)))
                or self.block_id != env.get("VP_MEAS_BLOCK") or self.arm != env.get("VP_MEAS_ARM")):
            raise ValueError("assignment does not match harness block and arm")
        if type(self.excluded) is not bool:
            raise ValueError("invalid exclusion flag")
        if (any(value is not None and not count(value) for value in (self.numerator, self.denominator))
                or (self.numerator is not None and self.denominator is not None
                    and self.numerator > self.denominator)):
            raise ValueError("invalid assignment operands")
        return tuple(
            Sample(at_ns, "gauge", name, {"value": value, "unit": unit}, corr)
            for name, value, unit in (
                ("numerator", self.numerator, "episodes"),
                ("denominator", self.denominator, "episodes"),
                ("excluded", int(self.excluded), "flag"),
            ) if value is not None
        )


@dataclass(frozen=True)
class Sample:
    t_mono_ns: int
    kind: Literal["span", "counter", "gauge", "censored"]
    name: str
    fields: dict
    corr: dict | None = None

    def row_fields(self):
        required, optional = {
            "span": ({"dur_ns"}, {"bytes", "items"}),
            "counter": ({"value"}, set()),
            "gauge": ({"value", "unit"}, set()),
            "censored": ({"reason"}, set()),
        }.get(self.kind, (set(), set()))
        if (not required or not count(self.t_mono_ns) or not _safe_name(self.name)
                or not required <= self.fields.keys() <= required | optional):
            raise ValueError("invalid native measurement")
        for key, value in self.fields.items():
            valid = {
                "unit": _safe_name,
                "reason": lambda reason: reason in ("timeout", "drop", "backpressure"),
            }.get(key, count)
            if not valid(value):
                raise ValueError("invalid native measurement value")
        row = {"kind": self.kind, "name": self.name, "t_mono_ns": self.t_mono_ns, **self.fields}
        if self.corr is not None:
            _check(isinstance(self.corr, dict), "invalid request correlation")
            if self.corr.keys() - CORR_FIELDS:
                raise ValueError("unknown correlation key")
            for key, value in self.corr.items():
                if key == "incarnation":
                    valid = count(value)
                elif key == "lane":
                    valid = value in ("cli", "mcp")
                else:
                    valid = _native_label(value) and len(value.encode("utf-8")) <= 128
                if not valid:
                    raise ValueError("invalid request correlation")
            row["corr"] = dict(self.corr)
        return row


def episode_outcome_samples(at_ns, succeeded):
    """Count every known start. Unknown or invalid evidence cannot score."""
    if succeeded is not None and type(succeeded) is not bool:
        raise ValueError("invalid episode outcome")
    return (
        Sample(at_ns, "gauge", "all_started", {"value": 1, "unit": "episodes"}),
        Sample(at_ns, "gauge", "all_succeeded", {
            "value": int(succeeded is True), "unit": "episodes",
        }),
    )


def resource_samples(at_ns, scope, peak_bytes, events_before, events_after):
    """Encode raw readings for an identified cgroup, omitting uncovered counters."""
    if not _safe_name(scope) or (peak_bytes is not None and not count(peak_bytes)):
        raise ValueError("invalid memory reading attribution")
    readings = []
    if peak_bytes is not None:
        readings.append(Sample(at_ns, "gauge", f"{scope}.memory.peak", {
            "value": peak_bytes, "unit": "bytes",
        }))
    for event in ("high", "max", "oom", "oom_kill"):
        before, after = events_before.get(event), events_after.get(event)
        if before is None or after is None:
            continue
        if not count(before) or not count(after) or after < before:
            raise ValueError("invalid memory event delta")
        readings.append(Sample(at_ns, "gauge", f"{scope}.memory.events.{event}", {
            "value": after - before, "unit": "events",
        }))
    return tuple(readings)


@dataclass(frozen=True)
class Stream:
    component: str
    build: str
    pid: int
    opened_ns: int
    closed_ns: int
    argv_sha256: str
    config_sha256: str
    samples: tuple[Sample, ...]
    status: Literal["ok", "error", "killed"]

    def rows(self):
        if (not _safe_name(self.component)
                or not isinstance(self.build, str)
                or not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", self.build)
                or not wire.positive(self.pid)
                or not all(map(wire.sha256, (self.argv_sha256, self.config_sha256)))
                or self.status not in STATUSES
                or not count(self.opened_ns) or not count(self.closed_ns)):
            raise ValueError("invalid stream identity or boundary")
        rows = [
            {"kind": "run_open", "t_mono_ns": self.opened_ns,
             "argv_sha256": self.argv_sha256, "config_sha256": self.config_sha256},
            *(sample.row_fields() for sample in self.samples),
            {"kind": "run_close", "t_mono_ns": self.closed_ns,
             "rows": len(self.samples) + 2, "status": self.status},
        ]
        last_time = self.opened_ns
        counters = {}
        for row in rows:
            if row["t_mono_ns"] < last_time:
                raise ValueError("nonmonotonic stream clock")
            last_time = row["t_mono_ns"]
            if row["kind"] == "counter":
                name, value = row["name"], row["value"]
                if name in counters and value < counters[name]:
                    raise ValueError("decreasing stream counter")
                counters[name] = value
        return rows


def encode_line(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode("utf-8")


def _write_rows(path, lines, created, stack=None):
    checksum, rows = sha256(), 0
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    created.append(path)
    if stack is not None:
        stack.callback(os.close, fd)
    try:
        for line in lines:
            pending = memoryview(line)
            while pending:
                written = os.write(fd, pending)
                if not written:
                    raise OSError("incomplete sink row write")
                pending = pending[written:]
            checksum.update(line)
            rows += 1
        if stack is None:
            os.fsync(fd)
        return fd, {"sha256": checksum.hexdigest(), "rows": rows}
    finally:
        if stack is None:
            os.close(fd)


def _sync_dirs(paths):
    for path in paths:
        fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _lock_sink(root):
    # Keep directory creation and rollback serialized with other seals in the
    # same sink. A failed writer may remove a directory while we wait for it.
    root.parent.mkdir(parents=True, exist_ok=True)
    while True:
        try:
            root.mkdir(mode=0o700)
            created = True
        except FileExistsError:
            created = False
        try:
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        try:
            flock(fd, LOCK_EX)
            info = os.fstat(fd)
            if info.st_nlink:
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise PermissionError("measurement sink must be owned by the writer with mode 0700")
                return fd, created
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)


def seal_run(env, streams) -> Path | None:
    return _publish_run(env, streams)


def _publish_run(env, streams, prepare=None):
    """The durable manifest commits all owned names, including the optional hook."""
    sink = env.get("VP_MEAS_DIR")
    if not sink:
        return None
    run = env.get("VP_MEAS_RUN")
    _check(_safe_name(run), "missing or invalid VP_MEAS_RUN")
    labels = {key: env[key] for key in HARNESS_FIELDS if key in env}
    _check(all(map(_native_label, labels.values())), "invalid harness assignment")
    streams = tuple(streams)
    _check(len({s.component for s in streams}) == len(streams), "duplicate component stream")
    root = Path(sink)
    manifest = root / f"{run}.manifest.json"
    hook = root / f"{run}.hook.json"
    lock, created_root = _lock_sink(root)
    dirs, created = [], []
    try:
        if os.path.lexists(manifest) or (prepare and os.path.lexists(hook)):
            raise FileExistsError(errno.EEXIST, "measurement destination exists", root)
        if prepare:
            rows, files, artifacts, handoff = prepare()
        else:
            rows, files, artifacts, handoff = {s.component: s.rows() for s in streams}, {}, {}, None
        _check(streams or files, "absent component stream")
        with ExitStack() as stack:
            fds = []

            def stage(path, lines):
                fd, info = _write_rows(path, lines, created, stack)
                fds.append(fd)
                return info

            for stream in streams:
                folder = root / stream.component
                try:
                    folder.mkdir(mode=0o700)
                    dirs.append(folder)
                except FileExistsError:
                    _check(stat.S_ISDIR(folder.lstat().st_mode), "invalid measurement component directory")
                path = folder / f"{run}.jsonl"
                common = {"schema": SCHEMA, "component": stream.component, "run_id": run,
                          "clock": "monotonic", "pid": stream.pid, "build": stream.build,
                          **{HARNESS_FIELDS[k]: v for k, v in labels.items()}}
                files[path.relative_to(root).as_posix()] = stage(path, (
                    encode_line({**common, **row, "seq": seq}) for seq, row in enumerate(rows[stream.component])))
            manifest_tmp = root / f".{run}.manifest.tmp"
            snapshot = {**labels, "VP_MEAS_DIR": ".", "VP_MEAS_RUN": run}
            manifest_info = stage(manifest_tmp, [encode_line({"status": "CLOSED", "files": files, "env": snapshot})])
            if handoff is not None:
                for name, lines in artifacts.items():
                    handoff["companions"][name] = stage(root / name, lines)
                handoff["manifest_sha256"] = manifest_info["sha256"]
                hook_tmp = root / f".{run}.hook.tmp"
                pin = stage(hook_tmp, [encode_line(handoff)])["sha256"]
            with ThreadPoolExecutor(max_workers=min(8, len(fds))) as pool:
                list(pool.map(os.fsync, fds))
        _sync_dirs({root / s.component for s in streams})
        if handoff is not None:
            os.link(hook_tmp, hook)
            created.append(hook)
            hook_tmp.unlink()
        os.fsync(lock)
        os.link(manifest_tmp, manifest)
        created.append(manifest)
        manifest_tmp.unlink()
        os.fsync(lock)
        if created_root:
            _sync_dirs([root.parent])
        return manifest if handoff is None else pin
    except BaseException:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        for directory in reversed(dirs):
            directory.rmdir()
        if created_root:
            root.rmdir()
        _sync_dirs({path.parent for path in created if path.parent != root and path.parent.exists()})
        os.fsync(lock)
        if created_root:
            _sync_dirs([root.parent])
        raise
    finally:
        os.close(lock)


def _check(condition, reason):
    if not condition:
        raise ValueError(reason)


def _step_offer(step):
    _check(isinstance(step, dict), "assigned_offer_identity")
    frame = key = proposal_id = None
    if "publication" in step:
        publication = step["publication"]
        _check(isinstance(publication, dict) and identifier(publication.get("frame_id")),
               "assigned_offer_identity")
        frame = publication["frame_id"]
    if "offer_key" in step:
        key = step["offer_key"]
        _check(frame is not None and identifier(key), "assigned_offer_identity")
    if "proposal" in step:
        proposal = step["proposal"]
        _check(isinstance(proposal, dict) and identifier(proposal.get("frame"))
               and identifier(proposal.get("proposal_id")), "assigned_offer_identity")
        proposal_id = proposal["proposal_id"]
        if frame is not None:
            _check(proposal["frame"] == frame and (key is None or key == proposal_id), "assigned_offer_mismatch")
    return frame, key if key is not None else proposal_id, proposal_id


def _private_bytes(path, limit=1 << 20):
    """Read one bounded, private regular file, without following a final symlink."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        m = os.fstat(fd)
        _check(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.geteuid()
               and not m.st_mode & 0o077 and m.st_size <= limit, "unsafe_measurement_file")
        data = stream.read(limit + 1)
        _check(len(data) == m.st_size, "unstable_measurement_file")
        return data


def _private_dir(path):
    m = path.lstat()
    _check(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(m.st_mode)
           and m.st_uid == os.geteuid() and stat.S_IMODE(m.st_mode) == 0o700, "unsafe_measurement_dir")


def _object(data):
    from standpoint.session import _unique_fields
    value = json.loads(data, object_pairs_hook=_unique_fields)
    _check(isinstance(value, dict), "expected measurement object")
    return value


def _lines(data):
    return [_object(line) for line in data.splitlines()]


def _info(data):
    return {"sha256": digest(data), "rows": len(data.splitlines())}


def _row(record, rows, component, name, stamp):
    ref = record.get("row_ref")
    _check(isinstance(ref, list) and len(ref) == 2 and ref[0] == component
           and count(ref[1]) and ref[1] < len(rows[component]), "invalid_row_ref")
    row = rows[component][ref[1]]
    _check(row.get("name") in name and count(record[stamp]) and row["t_mono_ns"] == record[stamp],
           "invalid_row_source")
    return row


def _readback_size(receipt):
    evidence = receipt.get("evidence")
    readback = evidence.get("readback") if isinstance(evidence, dict) else None
    return readback.get("size") if isinstance(readback, dict) and count(readback.get("size")) else None


def _clock(component, start, end):
    return {"component": component, "clock_id": "CLOCK_MONOTONIC", "pid": os.getpid(),
            "birth": int(Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]),
            "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "time_namespace": Path("/proc/self/ns/time").stat().st_ino,
            "resolution_ns": round(time.clock_getres(time.CLOCK_MONOTONIC) * 1e9),
            "valid_ns": [start, end]}


def _joined_clock(clock, other):
    return (all(isinstance(c, dict) and {"clock_id", "boot", "time_namespace", "birth", "pid", "resolution_ns"} <= c.keys() for c in (clock, other))
            and clock["clock_id"] == other["clock_id"] == "CLOCK_MONOTONIC"
            and all(isinstance(c["boot"], str) and c["boot"] and wire.positive(c["time_namespace"]) for c in (clock, other))
            and clock["boot"] == other["boot"] and clock["time_namespace"] == other["time_namespace"]
            and all(wire.positive(c[k]) for c in (clock, other) for k in ("birth", "pid", "resolution_ns")))


def movement_join(offer, reads, assigned, clocks):
    """Credit only individually matched readers of the exact published range."""
    size = offer["stride"] * offer["height"]
    _check(offer["format"] == "RGB24" and offer["stride"] == 3 * offer["width"]
           and size > 0 and wire.sha256(offer["sha256"]), "invalid_offer")
    verified, ends = {}, []
    for name in assigned:
        found = [r for r in reads if r["reader"] == name and r["offer_id"] == offer["offer_id"]]
        reason = "missing_reader"
        if len(found) == 1:
            r = found[0]
            producer, reader = clocks["standpoint.surface"], clocks["standpoint"]
            if not (_joined_clock(producer, reader)
                    and producer["valid_ns"][0] <= offer["offer_ns"] <= producer["valid_ns"][1]
                    and reader["valid_ns"][0] <= r["start_ns"] <= r["end_ns"] <= reader["valid_ns"][1]
                    and offer["offer_ns"] <= r["start_ns"]):
                reason = "clock_unproved"
            elif (r["generation"] != offer["generation"] or r["sha256"] != offer["sha256"]
                  or r["range"] != [0, size] or r["incarnation"] != offer["incarnation"]
                  or r["epoch"] != offer["epoch"] or r["control_epoch"] != offer["control_epoch"]):
                reason = "frame_mismatch"
            else:
                reason = None
                ends.append(r["end_ns"])
        verified[name] = {"reason": reason, "useful_bytes": size if reason is None else None}
    return {"offer_id": offer["offer_id"], "generation": offer["generation"], "row_ref": offer["row_ref"],
            "logical_bytes": size, "readers": verified, "all_reader_ns": max(ends) - offer["offer_ns"]
            if assigned and len(ends) == len(assigned) else None}


HOOK_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, RecursionError)
WRITERS = {"standpoint", "standpoint.planner", "standpoint.surface", "standpoint.vision", "standpoint.viewer"}


def enroll_transport(env, control, transport, argv):
    """Pin the logical invocation and this process before serving an assigned lane."""
    hook = HookAssignment(env, control.run)
    a = hook.assignment
    _check(not control.recovery and a["episode_id"] == "resident-control"
           and set(a["writers"]) == {"standpoint.surface"} and not a["readers"]
           and a["surface_process"] == [control.config["pid"], control.config["start_time"]]
           and a["replay_sha256"] == control.config["replay_sha256"]
           and a["lane_sha256"] == digest(encode_line(control.config))
           and a["transport_argv"].get(transport) == digest(encode_line(argv)), "transport_assignment")
    now = time.monotonic_ns()
    record = {"transport": transport, "run_id": control.run, "assignment_sha256": hook.pin,
              "lane_sha256": a["lane_sha256"], "argv_sha256": a["transport_argv"][transport],
              "clock": _clock(transport, now, now)}
    lock, _ = _lock_sink(hook.root)
    try:
        _check(not os.path.lexists(hook.root / (control.run + ".manifest.json")), "already_closed")
        _write_rows(hook.root / f"entry-{transport}-{os.getpid()}.json", [encode_line(record)], [])
        os.fsync(lock)
    finally:
        os.close(lock)


class HookAssignment:
    """Reopen producer-owned bytes before publishing the supervisor handoff."""
    def __init__(self, env, run):
        _check(isinstance(env.get("VP_MEAS_DIR"), str), "foreign_measurement_run")
        root = Path(env["VP_MEAS_DIR"])
        _check(root.name == run == env["VP_MEAS_RUN"] and _safe_name(run), "foreign_measurement_run")
        _private_dir(root)
        _private_dir(root.parent)
        raw = _private_bytes(root / "hook-assignment.json", 16384)
        self.root, self.run, self.pin = root, run, digest(raw)
        _check(self.pin == env["VP_MEAS_PIN"] == _private_bytes(root.parent / (run + ".sha256"), 64).decode(),
               "assignment_digest")
        a = self.assignment = _object(raw)
        self.reads = []
        self.env = {k: env[k] for k in (*HARNESS_FIELDS, "VP_MEAS_RUN", "VP_MEAS_DIR") if k in env}
        _check(a.get("schema") == "standpoint.hook-assignment/v1" and a.get("planned_run_id") == a.get("run_id") == run
               and all(_safe_name(a.get(k)) for k in ("episode_id", "attempt_id")), "foreign_measurement_run")
        self.catalogue = digest(raw_catalogue := (Path(__file__).resolve().parents[1] / "profiles/public/tasks.json").read_bytes())
        public = _object(raw_catalogue)["resident_workload"]
        episodes = {e["id"]: e for e in public["episodes"]}
        self.episode = episodes.get(a["episode_id"])
        _check(public["protocol"] == "standpoint.resident-workloads/v1" and self.episode
               and set(public["freeze"]) <= a.keys() and set(self.episode["freeze"]) <= a.keys()
               and a["catalogue_sha256"] == self.catalogue and a["reset"] in public["reset"], "public_workload")
        writers = a["writers"]
        _check(isinstance(writers, dict) and "standpoint.surface" in writers and writers.keys() <= WRITERS
               and all(map(wire.sha256, writers.values())), "writer_roster")
        _check(isinstance(a["surface_process"], list) and len(a["surface_process"]) == 2
               and all(map(wire.positive, a["surface_process"])), "surface_process")
        _check(all(wire.sha256(a[k]) for k in ("surface_argv_sha256", "argv_sha256", "registry_sha256"))
               and all(wire.sha256(a[k]) for k in ("task_sha256", "fixture_sha256", "replay_sha256", "lane_sha256") if k in a),
               "invalid_workload_pin")
        _check(a["readers"] in ([], ["coordinator.rgb_digest"]), "reader_roster")
        for key in ("proposal_ids", "offer_keys"):
            ids = a[key]
            _check(isinstance(ids, list) and len(ids) <= 32 and all(_safe_name(i) and len(i) <= 32 for i in ids)
                   and len(set(ids)) == len(ids), "invalid_issued_ids")
        _check(set(a["offer_keys"]) <= set(a["proposal_ids"]), "offer_roster")
        labels = {field: env[k] for k, field in HARNESS_FIELDS.items() if k in env}
        _check(isinstance(a["labels"], dict) and labels == a["labels"] and all(_safe_name(v) and len(v) <= 32 for v in labels.values()), "assignment_labels")
        basis = a["clock_basis"]
        _check(isinstance(basis, dict) and basis.keys() == {"clock_id", "boot", "time_namespace"}
               and basis["clock_id"] == "CLOCK_MONOTONIC" and identifier(basis["boot"])
               and wire.positive(basis["time_namespace"]), "clock_basis")
        lanes, attempts = a.get("transport_argv", {}), a.get("transport_attempts", {})
        _check(isinstance(lanes, dict) and isinstance(attempts, dict) and lanes.keys() == attempts.keys()
               and lanes.keys() <= {"control", "mcp"} and all(map(wire.sha256, lanes.values()))
               and all(map(wire.positive, attempts.values())) and bool(lanes) == (a["episode_id"] == "resident-control"),
               "transport_roster")
        for component in writers:
            _private_dir(root / component)
        self.registry()

    def registry(self):
        a = self.assignment
        data = verify_companion(_private_bytes(self.root / "registry.jsonl", 16384), a["registry_sha256"])
        rows = _lines(data)
        fields = {"component", "owner", "entry_point", "schema", "build_pin", "operations_and_units", "clock_domain",
                  "corr_sources", "consumers", "workload_and_assignment", "oracle_and_sidecar_pins", "golden_fixture",
                  "negative_control", "expected_in_runs"}
        _check(all(r.keys() == fields and isinstance(r["oracle_and_sidecar_pins"], dict)
                   and r["oracle_and_sidecar_pins"].get("public-catalogue") == self.catalogue for r in rows),
               "registry_invalid")
        _check(len(rows) == len(a["writers"]) and
               {r["component"]: r["build_pin"] for r in rows if r["expected_in_runs"] == [self.run]
                and r["schema"] == SCHEMA and r["clock_domain"] == "CLOCK_MONOTONIC"} == a["writers"],
               "registry_roster")
        return {"sha256": a["registry_sha256"], "rows": len(rows)}

    def close_resident(self, terminal, removed, *, entry, argv, stop, processes=(), fixture_sha256=None):
        a = self.assignment
        entries = self.episode["entry"]
        _check(entry in (entries if isinstance(entries, list) else [entries, self.episode.get("contrast")])
               and self.episode.get("profile") is None and digest(encode_line(argv)) == a["argv_sha256"]
               and a.get("fixture_sha256") == fixture_sha256,
               "resident_workload")
        _check(set(a["writers"]) == ({"standpoint.surface", "standpoint.viewer"} if a["episode_id"] == "passive-paint"
                                    else {"standpoint.surface"}) and not a["readers"]
               and not a["offer_keys"] and terminal in ("completed", "refused", "cancelled", "unknown")
               and (removed is None or type(removed) is bool), "resident_roster")
        receipt = {"status": terminal, "session": self.run, "steps": [], "owned_objects_absent": removed,
                   "stop": stop}
        return self._publish(receipt, [], {}, {}, processes)

    def _entries(self, processes, read):
        a = self.assignment
        expected = {}
        for lane, pid, birth in processes:
            _check(lane in a.get("transport_argv", {}) and wire.positive(pid) and wire.positive(birth),
                   "foreign_transport")
            name = f"entry-{lane}-{pid}.json"
            _check(name not in expected, "duplicate_transport")
            expected[name] = lane, pid, birth
        _check({p.name for p in self.root.glob("entry-*.json")} == expected.keys() and all(
            sum(v[0] == lane for v in expected.values()) == n for lane, n in a.get("transport_attempts", {}).items()),
            "transport_roster")
        for name, (lane, pid, birth) in expected.items():
            source = _object(read(name))
            clock = source.get("clock")
            _check(isinstance(clock, dict) and _joined_clock(clock, clock) and clock["component"] == lane
                   and all(clock[k] == v for k, v in a["clock_basis"].items())
                   and clock["pid"] == pid and clock["birth"] == birth and isinstance(clock["valid_ns"], list)
                   and len(clock["valid_ns"]) == 2 and count(clock["valid_ns"][0])
                   and clock["valid_ns"][0] == clock["valid_ns"][1] and source["transport"] == lane
                   and source["assignment_sha256"] == self.pin and source["argv_sha256"] == a["transport_argv"][lane]
                   and source["lane_sha256"] == a["lane_sha256"] and source["run_id"] == self.run, "foreign_transport")

    def _publish(self, receipt, streams, clocks, rows, processes=()):
        return _publish_run(self.env, streams, lambda: self._collect(receipt, clocks, rows, processes))

    def _collect(self, receipt, clocks, rows, processes):
        a, root, run = self.assignment, self.root, self.run
        companions = {"registry.jsonl": self.registry()}

        def read(name):
            data = _private_bytes(root / name)
            companions[name] = _info(data)
            return data

        read("hook-assignment.json")
        _check(companions["hook-assignment.json"]["sha256"] == self.pin
               and _private_bytes(root.parent / (run + ".sha256"), 64).decode() == self.pin, "assignment_digest")
        self._entries(processes, read)
        stop = receipt.get("stop")
        _check(isinstance(stop, dict) and stop.get("measurement_close") == "sealed"
               and stop.get("measurement_assignment_sha256") == self.pin, "native_drain_unproved")
        cpu = set(rows)
        native = {}
        for c in sorted(a["writers"].keys() - cpu):
            path = root / c / (run + ".jsonl")
            _private_dir(path.parent)
            deadline = time.monotonic() + 2
            proof = root / ("clock-" + c + ".json")
            while c == "standpoint.viewer" and not proof.exists() and time.monotonic() < deadline:
                if not path.exists():
                    break
                time.sleep(.005)
            data = _private_bytes(path)
            native_rows = rows[c] = _lines(data)
            clock = clocks[c] = _object(read(proof.name))
            argv = a["surface_argv_sha256"]
            if c == "standpoint.viewer":
                binding = _object(_private_bytes(root.parent / (run + ".viewer")))
                _check(binding["assignment_sha256"] == self.pin and wire.sha256(binding["argv_sha256"]), "viewer_binding")
                argv = binding["argv_sha256"]
            _check(len(native_rows) >= 2 and native_rows[0]["kind"] == "run_open"
                   and native_rows[0]["argv_sha256"] == argv and native_rows[0]["config_sha256"] == self.pin and native_rows[-1]["kind"] == "run_close"
                   and native_rows[-1]["rows"] == len(native_rows) and native_rows[-1]["status"] == "ok", "writer_close")
            _check(all(clock[k] == a["clock_basis"][k] for k in ("clock_id", "boot", "time_namespace")) and clock["component"] == c and clock.get("reset") == a["reset"] and clock["valid_ns"] == [native_rows[0]["t_mono_ns"], native_rows[-1]["t_mono_ns"]]
                   and _joined_clock(clock, clock) and (c != "standpoint.surface" or [clock["pid"], clock["birth"]] == a["surface_process"]), "writer_clock")
            last = 0
            for i, row in enumerate(native_rows):
                _check(row["seq"] == i and row["run_id"] == run and row["component"] == c and row["schema"] == SCHEMA
                       and row["build"] == a["writers"][c] and row["clock"] == "monotonic" and row["pid"] == clock["pid"]
                       and count(row["seq"]) and count(row["t_mono_ns"]) and wire.positive(row["pid"])
                       and row["t_mono_ns"] >= last and all(row.get(k) == v for k, v in a["labels"].items()), "writer_identity")
                if 0 < i < len(native_rows) - 1:
                    Sample(row["t_mono_ns"], row["kind"], row["name"], {k: row[k] for k in
                           ("dur_ns", "bytes", "items", "value", "unit", "reason") if k in row}, row.get("corr")).row_fields()
                last = row["t_mono_ns"]
            native[path.relative_to(root).as_posix()] = {"rows": len(native_rows), "sha256": digest(data)}
        occurrences = [{"seq": i, "occurrence_id": f"{c}-{j}", "row_ref": [c, j], "operation": row["name"],
                        "proposal_id": (row.get("corr") or {}).get("proposal_id")} for i, (c, j, row) in enumerate(
                        (c, j, row) for c in sorted(rows) for j, row in enumerate(rows[c]) if "name" in row)]
        offers = _lines(read("surface-offers.jsonl")) if a["readers"] else []
        releases = _lines(read("surface-releases.jsonl")) if a["readers"] else []
        released = {}
        for record in releases:
            _row(record, rows, "standpoint.surface", ("frame.released",), "observed_ns")
            _check(record["event"] == "release" and record["offer_id"] not in released, "release_source")
            released[record["offer_id"]] = record
        movement = []
        for offer in offers:
            _row(offer, rows, "standpoint.surface", ("stage.observe",), "offer_ns")
            item = movement_join(offer, self.reads, a["readers"], clocks)
            release = released.get(offer["offer_id"])
            _check(not release or release["observed_ns"] >= offer["offer_ns"], "release_source")
            item["credit_release_ref"] = release["row_ref"] if release else None
            movement.append(item)
        _check(len({o["offer_id"] for o in offers}) == len(offers) and released.keys() <= {o["offer_id"] for o in offers}, "duplicate_offer")
        quality = [{"seq": n, "observation_id": o["offer_id"], "endpoint": "all_reader_ns", "unit": "ns",
                    "owner": "standpoint.surface", "availability": "observed" if o["all_reader_ns"] is not None else "missing",
                    "origin": "native", "clock_status": "common" if o["all_reader_ns"] is not None else "unknown",
                    "join_status": "verified" if o["all_reader_ns"] is not None else "unresolved",
                    "witness_status": "verified" if o["all_reader_ns"] is not None else "unproved",
                    "reason_codes": [v["reason"] for v in o["readers"].values() if v["reason"]],
                    "evidence_refs": [o["row_ref"]]} for n, o in enumerate(movement)]
        mapped, claimed = {}, set()
        for step in receipt["steps"]:
            frame, key, _ = _step_offer(step)
            if frame is not None and key is not None:
                _check(frame not in mapped and key not in claimed, "duplicate_assigned_offer")
                mapped[frame] = key
                claimed.add(key)
        assigned, observed_keys = set(a["offer_keys"]), set()
        for item, witness in zip(movement, quality, strict=True):
            key = mapped.get(item["offer_id"])
            item["offer_key"] = key if key in assigned else None
            if item["offer_key"] is None:
                witness["join_status"] = "unresolved"
                witness["reason_codes"].append("unassigned_offer")
            else:
                observed_keys.add(key)
        for key in a["offer_keys"]:
            if key not in observed_keys:
                quality.append({"seq": len(quality), "observation_id": key, "endpoint": "all_reader_ns",
                                "unit": "ns", "owner": "standpoint.surface", "availability": "missing", "origin": "native",
                                "clock_status": "unknown", "join_status": "unresolved", "witness_status": "unproved",
                                "reason_codes": ["assigned_offer_unobserved"], "evidence_refs": []})
        product = {"measurement_close": stop["measurement_close"], "measurement_assignment_sha256": self.pin,
                   "terminal_reason": receipt["status"], "assigned": 1, "started": int("session" in receipt),
                   "refused": int(receipt["status"] == "refused"), "cancelled": int(receipt["status"] == "cancelled"),
                   "focus.steals": None, "focus.coverage": None, "viewer.paint_frame": None, "viewer.presented": None,
                   "viewer.coalesced": None, "stop.terminal_reason": "closed" if receipt.get("stop") else None,
                   "stop.removed_verified": receipt["owned_objects_absent"], "provider_inference_ns": None}
        product.update(verified=int(bool(receipt["evidence"])) if "evidence" in receipt else None,
                       independent_readback=_readback_size(receipt))
        if "standpoint.viewer" in rows:
            frames = _lines(read("viewer-frames.jsonl"))
            _check(len(frames) == len(rows["standpoint.viewer"]) - 2, "viewer_frame_roster")
            for seq, frame in enumerate(frames, 1):
                _row(frame, rows, "standpoint.viewer", ("viewer.paint_frame", "viewer.coalesced"), "observed_ns")
                _check(frame["row_ref"][1] == seq and frame["event"] == "viewer" and wire.positive(frame["generation"])
                       and wire.sha256(frame["sha256"]), "viewer_frame_source")
            for marker in ("viewer.paint_frame", "viewer.coalesced"):
                observations = [row["value"] for row in rows["standpoint.viewer"] if row.get("name") == marker]
                product[marker] = observations[-1] if observations else None
        for key in ("focus.steals", "focus.coverage", "viewer.presented", "provider_inference_ns"):
            reason = {"viewer.presented": "external_visibility_required" if "standpoint.viewer" in rows else "viewerless",
                      "provider_inference_ns": "offline_replay"}.get(key, "continuous_focus_witness_absent")
            quality.append({"seq": len(quality), "observation_id": key, "endpoint": key, "unit": "ns" if key.endswith("_ns") else "count",
                            "owner": "standpoint", "availability": "unsupported" if reason in ("viewerless", "offline_replay") else "missing",
                            "origin": "native", "clock_status": "unknown", "join_status": "unresolved", "witness_status": "unproved",
                            "reason_codes": [reason], "evidence_refs": []})
        artifacts = {"hook-product.json": [encode_line(product)], "hook-clocks.json": [encode_line(clocks)], "hook-occurrences.jsonl": map(encode_line, occurrences),
                     "hook-quality.jsonl": map(encode_line, quality),
                     "hook-movement.jsonl": (encode_line(dict(seq=i, **o)) for i, o in enumerate(movement)),
                     "reader-observations.jsonl": map(encode_line, self.reads)}
        _check({p.name for p in root.iterdir() if p.is_dir()} == a["writers"].keys()
               and all({p.name for p in (root / c).iterdir()} == (set() if c in cpu else {run + ".jsonl"})
                       for c in a["writers"]), "writer_inventory")
        handoff = {"schema": "standpoint.hook/v1", "run_id": run, "planned_run_id": run, "episode_id": a["episode_id"],
                   "attempt_id": a["attempt_id"], "assignment_sha256": self.pin, "registry_sha256": a["registry_sha256"],
                   "writers": a["writers"], "readers": a["readers"],
                   "companions": companions, "terminal_reason": receipt["status"]}
        return rows, native, artifacts, handoff


class NativeRun(HookAssignment):
    """One frozen external assignment attached to an ordinary native invocation."""
    def __init__(self, env, receipt, source, reset, profile):
        run = receipt["run_id"]
        super().__init__(env, run)
        a = self.assignment
        _check(a["task_sha256"] == receipt["task_sha256"] and a["fixture_sha256"] == receipt["fixture_manifest"]["sha256"]
               and a["replay_sha256"] == source.sha and a["reset"] == reset
               and a["argv_sha256"] == digest(encode_line(receipt["argv"])), "workload_mismatch")
        _check(self.episode.get("entry") == "standpoint run" and self.episode.get("profile") == profile
               and receipt["argv"][:1] == ["run"] and a["proposal_ids"] == [f"step-{n+1}" for n in range(len(source.rows))]
               and ("readers" not in self.episode or a["readers"] == self.episode["readers"]), "public_episode")
        writers = a["writers"]
        _check(profile != "Browser" or ("standpoint.vision" not in writers and not a["readers"]), "browser_roster")
        if decisions := self.episode.get("decisions"):
            recorded = (source.loads(row["stdout"]) for row in source.rows) if source.mode == "command" else source.rows
            _check([row.get("action", {}).get("kind") if isinstance(row, dict) and isinstance(row.get("action"), dict)
                    else None for row in recorded] == decisions, "episode_decisions")
        _check({"standpoint", "standpoint.planner", "standpoint.surface"} <= writers.keys()
               <= {"standpoint", "standpoint.planner", "standpoint.surface", "standpoint.vision"}
               and all(map(wire.sha256, writers.values())), "writer_roster")
        for component, module in (("standpoint", "cli.py"), ("standpoint.planner", "computer_use.py")):
            _check(writers[component] == digest(Path(__file__).with_name(module).read_bytes()), "writer_build")
        _check(a["readers"] in ([], ["coordinator.rgb_digest"]), "reader_roster")
        _check(a["offer_keys"] == ([f"step-{n+1}" for n in range(len(source.rows))] if a["readers"] else []),
               "offer_roster")
        self.vision = None
        if "standpoint.vision" in writers:
            from standpoint import _native
            _check(writers["standpoint.vision"] == digest(Path(_native.__file__).read_bytes()), "vision_build")
            self.vision = []
        self.edges = []
        self.failure = None

    def described(self, begin, end, description):
        self.vision.extend((Sample(end, "span", "stage.describe", {"dur_ns": end - begin}),
                            Sample(end, "gauge", "describe.rust_duration", {"value": description["timing_us"], "unit": "us"})))

    def read_frame(self, frame, meta):
        if not self.assignment["readers"] or self.failure:
            return
        try:
            start = time.monotonic_ns()
            with memoryview(frame) as data:
                size, checksum = data.nbytes, digest(data)
            end = time.monotonic_ns()
            self.reads.append({"reader": "coordinator.rgb_digest", "offer_id": meta["frame_id"],
                               "generation": meta["sequence"], "epoch": meta["geometry_epoch"],
                               "control_epoch": meta["control_epoch"], "incarnation": meta["host"],
                               "range": [0, size], "sha256": checksum, "start_ns": start, "end_ns": end})
        except (ValueError, KeyError, TypeError, BufferError, OSError):
            self.failure = "frame_reader_failed"

    def finish(self, receipt):
        _check(self.failure is None, self.failure)
        a = self.assignment
        clocks, rows = {}, {}
        start, end = receipt["intake_ns"], receipt["closed_ns"]
        status = "ok" if receipt["status"] == "completed" else "error"
        argv = digest(encode_line(receipt["argv"]))
        _check(argv == a["argv_sha256"], "workload_mismatch")
        planner = []
        for step in receipt["steps"]:
            _, _, proposal_id = _step_offer(step)
            if proposal_id is None:
                continue
            corr = {"proposal_id": proposal_id}
            for name, field in (("planner.total", "planner_total_ns"), ("planner.self", "planner_self_ns"),
                                ("stage.parse", "parse_ns")):
                planner.append(Sample(step["planner_end_mono_ns"], "span", name, {"dur_ns": step[field]}, corr))
        counts = [*self.edges, Sample(end, "gauge", "all_started", {"value": int("session" in receipt), "unit": "episodes"})]
        saved_size = _readback_size(receipt)
        if count(saved_size):
            counts.append(Sample(end, "gauge", "independent_readback", {"value": saved_size, "unit": "bytes"}))
        if receipt["owned_objects_absent"] is not None:
            counts.append(Sample(end, "gauge", "stop.removed_verified",
                                 {"value": int(receipt["owned_objects_absent"]), "unit": "flag"}))
        groups = {"standpoint": counts, "standpoint.planner": planner}
        if self.vision is not None:
            groups["standpoint.vision"] = self.vision
        streams = []
        for c, samples in groups.items():
            stream = Stream(c, a["writers"][c], os.getpid(), start, end, argv, self.pin, tuple(samples), status)
            rows[c] = stream.rows()
            streams.append(stream)
            clocks[c] = _clock(c, start, end)
        return self._publish(receipt, streams, clocks, rows)
