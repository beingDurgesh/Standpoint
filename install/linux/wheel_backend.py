"""Build the product wheel with its checkout-relative runtime resources."""

import base64
import csv
from hashlib import sha1, sha256
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import os
import sys
import sysconfig
import subprocess
import tomllib
import zipfile
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"] if (ROOT / "pyproject.toml").exists() else None
REPLAY_FIXTURE = "fixtures/replay/joined-episode.json"


def _source_bytes(name):
    try:
        return (ROOT / name).read_bytes()
    except FileNotFoundError as error:
        raise ValueError(f"missing committed product files: {[name]}") from error


def public_fixture_paths(catalogue):
    """Admit only the fixture inventory referenced by the frozen task catalogue."""
    browser = "fixtures/browser/"
    expected = {browser + "fixture.css", browser + "storage.js"}
    tasks = catalogue["tasks"]
    if not tasks:
        raise ValueError("empty frozen fixture catalogue")
    for row in tasks:
        if row["profile_class"] == "Browser":
            expected.add(browser + row["entry"])
        elif row["profile_class"] == "Program":
            expected.update(row["seed_dir"] + "/" + name for name in row["seed_files"])
        else:
            raise ValueError("unknown frozen fixture class")
    locked = catalogue["fixture_lock"]["files"]
    if (catalogue["public_joined_episode"] != REPLAY_FIXTURE
            or set(locked) != expected | {REPLAY_FIXTURE}):
        raise ValueError("frozen fixture inventory differs from the catalogue references")
    pins = json.loads(_source_bytes("profiles/linux.json"))
    for path, digest in locked.items():
        name = PurePosixPath(path)
        if name.parts[0] != "fixtures" or ".." in name.parts or name.as_posix() != path:
            raise ValueError(f"invalid frozen fixture path: {path}")
        if path != REPLAY_FIXTURE and sha256(_source_bytes("profiles/public/" + path)).hexdigest() != digest:
            raise ValueError(f"frozen fixture digest differs: {path}")
    if sha256((json.dumps({path: locked[path] for path in expected}, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False)).encode()).hexdigest() != pins["public_stimuli_sha256"]:
        raise ValueError("frozen fixture set differs from the profile pin")
    return {"profiles/public/" + name for name in expected}


SOURCE_FILES = {
    "Cargo.lock",
    "LICENSE",
    "contracts/control-v2.schema.json",
    "contracts/cu_action.schema.json",
    "contracts/decision-v1.schema.json",
    "contracts/launch-v1.schema.json",
    "contracts/observation-v1.schema.json",
    "contracts/planner-adapter-v1.schema.json",
    "contracts/standpoint_l1.py",
    "contracts/task-profiles-l5.json",
    "contracts/timing-v1.schema.json",
    "contracts/tool-map.v1.json",
    "contracts/tool-map.v1.schema.json",
    "install/linux/wheel_backend.py",
    "lab.lock",
    "profiles/linux.json",
    *public_fixture_paths(json.loads(_source_bytes("profiles/public/tasks.json"))),
    "profiles/public/tasks.json",
    "pyproject.toml",
    "standpoint/__init__.py",
    "standpoint/__main__.py",
    "standpoint/cli.py",
    "standpoint/computer_use.py",
    "standpoint/control.py",
    "standpoint/coordinator.py",
    "standpoint/decision_source.py",
    "standpoint/discovery.py",
    "standpoint/effects.py",
    "standpoint/goal_readback.py",
    "standpoint/mcp.py",
    "standpoint/measurement.py",
    "standpoint/observation.py",
    "standpoint/outcome.py",
    "standpoint/planner_adapter.py",
    "standpoint/prepared_vm.py",
    "standpoint/program.py",
    "standpoint/protocol.py",
    "standpoint/runtime_identity.py",
    "standpoint/session.py",
    "standpoint/task_profiles.py",
    "tools/check_pins.py",
}


SOURCE_ONLY = {
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/pull_request_template.md",
    ".github/standpoint_smoke.py",
    ".github/workflows/release-x86_64.yml",
    ".github/workflows/standpoint.yml",
    ".gitignore",
    "AGENTS.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "Cargo.toml",
    "MAP.md",
    "README.md",
    "SECURITY.md",
    "bindings/Cargo.toml",
    "bindings/src/grounding.rs",
    "bindings/src/lib.rs",
    "bindings/src/planner_runtime/attest.rs",
    "bindings/src/planner_runtime/image.rs",
    "bindings/src/planner_runtime/io.rs",
    "bindings/src/planner_runtime/linux.rs",
    "bindings/src/planner_runtime/mod.rs",
    "docs/AGENT_INSTALL.md",
    "docs/CONTEXT.md",
    "docs/RUNBOOK.md",
    "docs/WHY.md",
    "install/linux/install.sh",
    "install/linux/release.py",
    "src/action.rs",
    "src/atspi.rs",
    "src/authority.rs",
    "src/bin/standpoint-host.rs",
    "src/bin/standpoint-install.rs",
    "src/bin/standpoint-viewer.rs",
    "src/cdp.rs",
    "src/custody.rs",
    "src/effect.rs",
    "src/environment.rs",
    "src/frame.rs",
    "src/ipc.rs",
    "src/lib.rs",
    "src/planner/buffer.rs",
    "src/planner/c3.rs",
    "src/planner/ground.rs",
    "src/planner/inventory.rs",
    "src/planner/json.rs",
    "src/planner/mod.rs",
    "src/planner/privacy.rs",
    "src/planner/prompt.rs",
    "src/planner/replay.rs",
    "src/planner/unicode.b64",
    "src/planner/unicode.rs",
    "src/profile.rs",
    "src/provider.rs",
    "src/vision.rs",
    "src/vm.rs",
    "src/x11.rs",
    "tools/secret_scan.py",
    "tools/tool_map.py",
}


def public_path(name):
    return name in SOURCE_FILES


def verify_payload_paths(names):
    if not SOURCE_FILES <= names:
        raise ValueError(f"missing committed product files: {sorted(SOURCE_FILES - names)}")
    if foreign := sorted(names - SOURCE_FILES):
        raise ValueError(f"foreign wheel entry: {foreign[0]}")


def verify_repository_paths(names):
    """Require each committed path in exactly one source inventory."""
    if overlap := SOURCE_FILES & SOURCE_ONLY:
        raise ValueError(f"overlapping source inventories: {sorted(overlap)}")
    approved = SOURCE_FILES | SOURCE_ONLY
    missing = approved - names
    if missing:
        raise ValueError(f"missing committed product files: {sorted(missing)}")
    foreign = names - approved
    if foreign:
        raise ValueError(f"unapproved repository paths (foreign): {sorted(foreign)}")


def file_mode(member):
    mode = member.external_attr >> 16
    if not stat.S_ISREG(mode) or stat.S_IMODE(mode) not in (0o644, 0o755):
        raise ValueError(f"unsafe wheel entry: {member.filename}")
    return stat.S_IMODE(mode)


def record_hash(data):
    return "sha256=" + base64.urlsafe_b64encode(sha256(data).digest()).decode().rstrip("=")


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def committed_payload():
    revision = git("rev-parse", "HEAD").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("invalid wheel build revision")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("build needs a committed source tree")
    entries = git("ls-tree", "-r", "-z", revision).split(b"\0")
    entries_by_path = {}
    for entry in filter(None, entries):
        metadata, raw_path = entry.split(b"\t", 1)
        name = raw_path.decode()
        entries_by_path[name] = metadata.split()
    verify_repository_paths(entries_by_path.keys())
    payload = {}
    for name, (mode, kind, oid) in entries_by_path.items():
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError(f"source is not a regular Git blob: {name}")
        path = ROOT / name
        physical = path.lstat().st_mode
        if (not stat.S_ISREG(physical) or path.resolve(strict=True) != path
                or bool(physical & stat.S_IXUSR) != (mode == b"100755")):
            raise ValueError(f"source mode or origin drift: {name}")
        data = path.read_bytes()
        blob = sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest().encode()
        if blob != oid:
            raise ValueError(f"source drift: {name}")
        if public_path(name):
            payload[name] = (data, int(mode, 8) & 0o777)
    return revision, payload


DIST = "standpoint-" + PROJECT["version"]
INFO = DIST + ".dist-info"
EXTENSION = "standpoint/_native" + sysconfig.get_config_var("EXT_SUFFIX")
RESIDENT = DIST + ".data/scripts/standpoint-host"


def wheel_tag():
    if sys.implementation.name != "cpython" or sys.platform != "linux":
        raise ValueError("the resident wheel requires Linux CPython")
    interpreter = f"cp{sys.version_info.major}{sys.version_info.minor}"
    platform = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    return f"{interpreter}-{interpreter}{sys.abiflags}-{platform}"


def workspace_artifacts(revision: str) -> dict[str, Path]:
    env = dict(os.environ, PYO3_PYTHON=sys.executable, PYO3_BUILD_EXTENSION_MODULE="1",
               STANDPOINT_BUILD_REVISION=revision)
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version=1"], cwd=ROOT, env=env))
    # A fresh Cargo artifact in a shared target can still be from another checkout.
    target_dir = (Path(metadata["target_directory"]) / "standpoint-wheels" / revision).resolve()
    output = subprocess.check_output(
        ["cargo", "build", "--release", "--locked", "--workspace", "--target-dir", target_dir,
         "--message-format=json-render-diagnostics"],
        cwd=ROOT, env=env, text=True)
    kinds = {"_native": ["cdylib"], "standpoint-host": ["bin"],
             "standpoint-install": ["bin"], "standpoint-viewer": ["bin"]}
    artifacts = {}
    for line in output.splitlines():
        row = json.loads(line)
        if row.get("reason") != "compiler-artifact" or row["package_id"] not in metadata["workspace_members"]:
            continue
        target = row["target"]
        if target["kind"] not in kinds.values():
            continue
        name = target["name"]
        if target["kind"] != kinds.get(name):
            raise ValueError(f"unexpected workspace artifact: {name}")
        if name == "_native":
            path, = (Path(f) for f in row["filenames"] if f.endswith(".so"))
        else:
            path = Path(row["executable"])
        if (name in artifacts or not path.is_relative_to(target_dir)
                or path.resolve(strict=True) != path or not path.is_file()):
            raise ValueError(f"invalid workspace artifact: {path}")
        artifacts[name] = path
    if artifacts.keys() != kinds.keys():
        raise ValueError(f"missing workspace artifacts: {sorted(kinds.keys() - artifacts.keys())}")
    for path in artifacts.values():
        with path.open("rb") as stream:
            if not path.stat().st_mode & stat.S_IXUSR or stream.read(4) != b"\x7fELF":
                raise ValueError(f"workspace artifact is not executable ELF: {path.name}")
    return artifacts


def native_payload(revision, artifacts=None):
    paths = workspace_artifacts(revision)
    if artifacts is not None:
        artifacts[revision] = paths
    return {EXTENSION: (paths["_native"].read_bytes(), 0o755),
            RESIDENT: (paths["standpoint-host"].read_bytes(), 0o755)}


def wheel_metadata(tag=None):
    info, tag = INFO, wheel_tag() if tag is None else tag
    metadata = (
        "Metadata-Version: 2.1\n" + f"Name: {PROJECT['name']}\nVersion: {PROJECT['version']}\n"
        f"Summary: {PROJECT['description']}\nRequires-Python: {PROJECT['requires-python']}\n"
        + "".join(f"Requires-Dist: {dep}\n" for dep in PROJECT["dependencies"])
    )
    return {
        f"{info}/METADATA": (metadata.encode(), 0o644),
        f"{info}/WHEEL": (f"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: {tag}\n".encode(), 0o644),
        f"{info}/entry_points.txt": (b"[console_scripts]\nstandpoint = standpoint.cli:main\n", 0o644),
    }


def wheel_members(wheel, tag, extension, *, expected=None):
    """Verify the wheel layout and RECORD before yielding release members."""
    metadata = wheel_metadata(tag)
    native = {RESIDENT, extension}
    record = f"{INFO}/RECORD"
    generated = metadata.keys() | native | {record}
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        if len(set(names)) != len(names) or not generated <= set(names):
            raise ValueError("invalid product wheel inventory")
        verify_payload_paths(set(names) - generated)
        with archive.open(record) as stream:
            rows = list(csv.reader(io.TextIOWrapper(stream, encoding="utf-8", newline=""), strict=True))
        if (len(rows) != len(names) or any(len(row) != 3 for row in rows)
                or {row[0] for row in rows} != set(names)):
            raise ValueError("invalid product wheel RECORD")
        index = {name: (digest, size) for name, digest, size in rows}
        if index[record] != ("", "") or file_mode(archive.getinfo(record)) != 0o644:
            raise ValueError("invalid product wheel RECORD member")
        for name in sorted(set(names) - {record}):
            member = archive.getinfo(name)
            mode = file_mode(member)
            data = archive.read(member)
            if (index[name] != (record_hash(data), str(len(data)))
                    or (expected is not None and expected.get(name) != (data, mode))
                    or (name in metadata and metadata[name] != (data, mode))
                    or (name in native and (mode != 0o755 or not data.startswith(b"\x7fELF")))):
                raise ValueError(f"product wheel member differs: {name}")
            yield name, data, mode


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None, *, _artifacts=None):
    """Assemble both installation routes from one committed product and locked workspace."""
    sys.path.insert(0, str(ROOT))
    from tools import check_pins

    rev, payload = committed_payload()
    check_pins.planner_output_schema(ROOT)
    payload.update(native_payload(rev, _artifacts))
    if git("rev-parse", "HEAD").decode().strip() != rev or git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("source changed during wheel build")
    payload.update(wheel_metadata())
    info, dist, tag = INFO, DIST, wheel_tag()
    record = f"{info}/RECORD"
    index = io.StringIO(newline="")
    writer = csv.writer(index, lineterminator="\n")
    for name, (data, _) in sorted(payload.items()):
        writer.writerow((name, record_hash(data), len(data)))
    writer.writerow((record, "", ""))
    payload[record] = (index.getvalue().encode(), 0o644)
    filename = f"{dist}-{tag}.whl"
    directory = Path(wheel_directory)
    with TemporaryDirectory(dir=directory) as temporary:
        draft = Path(temporary) / filename
        with zipfile.ZipFile(draft, "x") as archive:
            for name, (data, mode) in sorted(payload.items()):
                member = zipfile.ZipInfo(name)
                member.create_system = 3
                member.external_attr = (stat.S_IFREG | mode) << 16
                archive.writestr(member, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        for _ in wheel_members(draft, tag, EXTENSION, expected=payload):
            pass
        os.link(draft, directory / filename)
    return filename
