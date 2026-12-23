"""Build the product wheel with its checkout-relative runtime resources."""

import base64
import csv
from hashlib import sha1, sha256
import io
import json
from pathlib import Path
import re
import runpy
import shutil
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
TOOL_MAP = "contracts/tool-map.v1.json"
TOOL_MAP_COMPILER = "tools/tool_map.py"


SOURCE_FILES = {
    "Cargo.lock",
    "LICENSE",
    "contracts/control-v2.schema.json",
    "contracts/cu_action.schema.json",
    "contracts/decision-v1.schema.json",
    "contracts/launch-v1.schema.json",
    "contracts/observation-v1.schema.json",
    "contracts/planner-adapter-v1.schema.json",
    "contracts/timing-v1.schema.json",
    TOOL_MAP,
    "contracts/tool-map.v1.schema.json",
    "contracts/wire.py",
    "install/linux/wheel_backend.py",
    "lab.lock",
    "profiles/linux.json",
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
    ".github/DISCUSSION_TEMPLATE/announcements.yml",
    ".github/DISCUSSION_TEMPLATE/proposals.yml",
    ".github/DISCUSSION_TEMPLATE/questions.yml",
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
    "contracts/standpoint-run-skill-v1.schema.json",
    "contracts/standpoint-run-v1.schema.json",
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
    "src/profile.rs",
    "src/provider.rs",
    "src/run_ax.rs",
    "src/run_executor.rs",
    "src/run_grounding.rs",
    "src/run_journal.rs",
    "src/run_protocol.rs",
    "src/run_reactor.rs",
    "src/run_serial.rs",
    "src/run_skills.rs",
    "src/vision.rs",
    "src/vm.rs",
    "src/x11.rs",
    "tools/secret_scan.py",
    TOOL_MAP_COMPILER,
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
        if name == TOOL_MAP_COMPILER:
            compiler = data
    # Compile only after the authoring input and compiler match their committed Git blobs.
    path = str(ROOT / TOOL_MAP_COMPILER)
    namespace = {"__file__": path, "__name__": "<wheel tool map>"}
    exec(compile(compiler, path, "exec"), namespace)
    authored, mode = payload[TOOL_MAP]
    payload[TOOL_MAP] = (namespace["compile_map"](authored), mode)
    return revision, payload


DIST = "standpoint-" + PROJECT["version"]
INFO = DIST + ".dist-info"
# The bindings build against CPython's stable ABI (pyo3 ``abi3-py312``): one
# ``cp312-abi3`` wheel and its ``_native.abi3.so`` serve every CPython from 3.12 on.
ABI3_MINIMUM = (3, 12)
ABI3 = "abi3"
ABI3_SUFFIX = ".abi3.so"
EXTENSION = "standpoint/_native" + ABI3_SUFFIX
RESIDENT = DIST + ".data/scripts/standpoint-host"


def interpreter_tag():
    """The building CPython's own ``cpXY-cpXY<abiflags>-<platform>`` tag."""
    if sys.implementation.name != "cpython" or sys.platform != "linux":
        raise ValueError("the resident wheel requires Linux CPython")
    interpreter = f"cp{sys.version_info.major}{sys.version_info.minor}"
    platform = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    return f"{interpreter}-{interpreter}{sys.abiflags}-{platform}"


def wheel_tag():
    found = interpreter_tag()
    if sys.version_info[:2] < ABI3_MINIMUM or sys.abiflags:
        raise ValueError(f"the abi3 wheel needs a CPython >= {'.'.join(map(str, ABI3_MINIMUM))} "
                         f"build without ABI flags, found {found.split('-')[1]}")
    return "cp%d%d-%s-%s" % (*ABI3_MINIMUM, ABI3, found.split("-", 2)[2])


def abi3_release(abi):
    """``(major, minor, platform)`` for a stable-ABI release ``abi`` row, else ``None``."""
    match = re.fullmatch(r"cp3([0-9]+)-abi3-(linux_[A-Za-z0-9_]+)", str(abi.get("tag", "")))
    if (match is None or abi.get("soabi") != ABI3 or abi.get("ext_suffix") != ABI3_SUFFIX
            or (3, int(match.group(1))) < ABI3_MINIMUM):
        return None
    return 3, int(match.group(1)), match.group(2)


def abi3_refusal(abi, interpreter):
    """Name why an interpreter ABI row cannot load the stable-ABI release ``abi``, else ``None``."""
    major, minor, platform = abi3_release(abi)
    match = re.fullmatch(r"cp3([0-9]+)-cp3([0-9]+)([a-z]*)-(linux_[A-Za-z0-9_]+)", str(interpreter.get("tag", "")))
    if match is None or match.group(1) != match.group(2):
        return "python_abi_mismatch", f"unrecognised interpreter tag {interpreter.get('tag')!r}"
    found = f"cp3{match.group(1)}{match.group(3)}"
    if (3, int(match.group(1))) < (major, minor):
        return "python_abi_mismatch", f"wheel cp{major}{minor}-abi3 needs CPython >= {major}.{minor}, found {found}"
    if match.group(3) or match.group(4) != platform:
        return "wrong_python_abi", (f"wheel cp{major}{minor}-abi3-{platform} needs a {platform} CPython without ABI "
                                    f"flags, found {interpreter['tag']}")
    return None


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


def _invalid_tool_map_member(data):
    if not data:
        # Layout-only wheel fixtures use empty source members.
        return False
    try:
        parsed = json.loads(data)
    except ValueError:
        return True
    return not isinstance(parsed, dict) or "authoring" in parsed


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
                    or (name == TOOL_MAP and _invalid_tool_map_member(data))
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


def pin_offline_release(source, source_sha256, wheelhouse, out):
    """Resolve and bundle a release's dependency wheels for the running CPython."""
    release = runpy.run_path(str(Path(__file__).with_name("release.py")))
    manifest_name = "runtime-manifest.json"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(source / manifest_name, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("invalid release manifest")
        contents = stream.read((4 << 20) + 1)
    if len(contents) > 4 << 20 or sha256(contents).hexdigest() != source_sha256:
        raise ValueError("release_pin_mismatch")
    base = json.loads(contents)
    if (not isinstance(base, dict) or not isinstance(base.get("abi"), dict)
            or not isinstance(base.get("wheel"), dict)):
        raise ValueError("invalid release manifest")
    wheel = f"{DIST}-{wheel_tag()}.whl"
    if (base["schema"] != "standpoint.native-release/v1" or base["arch"] != os.uname().machine
            or base["wheel"]["filename"] != wheel or abi3_release(base["abi"]) is None):
        raise ValueError("expected an abi3 release for this version and architecture")

    def copy_artifact(origin, target, pin):
        release["_check_file_row"](pin, origin.name)
        fault = f"artifact_drift: {origin.name}"
        release["_check_artifact"](origin, pin, fault)
        shutil.copy2(origin, target, follow_symlinks=False)
        release["_check_artifact"](target, pin, fault)
        target.chmod(pin["mode"])

    installer, helper = "standpoint-install", "standpoint-viewer"
    with TemporaryDirectory(dir=out.parent) as scratch:
        staged = Path(scratch) / "release"
        staged.mkdir(mode=0o700)
        for name, pin in ((wheel, base["wheel"]["row"]), (installer, base["installer"]), (helper, base["helper"])):
            copy_artifact(source / name, staged / name, pin)
        try:
            manifest = release["manifest"](staged, staged / wheel, staged / installer, staged / helper,
                                           wheelhouse, base["revision"], later_pins=False)
        except subprocess.CalledProcessError:
            raise ValueError(f"offline wheelhouse does not resolve for {interpreter_tag()}") from None
        bundled = staged / "wheelhouse"
        bundled.mkdir(mode=0o700)
        resolved = json.loads(manifest.read_bytes())
        for entry in resolved["dependencies"]:
            name = entry["filename"]
            copy_artifact(wheelhouse / name, bundled / name, entry["row"])
        out.mkdir(mode=0o700)
        try:
            staged.replace(out)
        except OSError:
            out.rmdir()
            raise
    return out / manifest_name


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Bundle an offline release for the CPython running this command.")
    parser.add_argument("--release", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--wheelhouse", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    os.environ["PIP_CONFIG_FILE"] = os.devnull
    try:
        manifest = pin_offline_release(args.release, args.manifest_sha256, args.wheelhouse, args.out.absolute())
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"standpoint wheelhouse: {error}\n")
    contents = manifest.read_bytes()
    print(json.dumps(dict(manifest=str(manifest), manifest_sha256=sha256(contents).hexdigest(),
                          installer_sha256=json.loads(contents)["installer"]["sha256"],
                          wheelhouse=str(manifest.parent / "wheelhouse"))))
