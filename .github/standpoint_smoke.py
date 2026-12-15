#!/usr/bin/env python3
"""Build a committed Standpoint tree offline and exercise its installed Linux MCP server."""

import argparse
import base64
from contextlib import contextmanager, ExitStack, nullcontext
from hashlib import file_digest, sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import re
import runpy
from secrets import token_hex
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import traceback
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
SEAT = Path("/tmp")
SOURCE = SEAT / "s"
RUNS = SEAT / "r"
REVISION = re.compile(r"[0-9a-f]{40}")
TOOLS = {"git", "cargo", "rustc", "bwrap", "gedit", "Xvfb", "dbus-daemon"}
VM_ASSETS = ("qemu", "vm_kernel", "vm_initrd", "vm_viewer", "vm_viewer_origin")
PAGE = b"""<!doctype html><meta charset="utf-8"><title>Standpoint smoke</title>
<style>body { margin: 60px; font: 28px sans-serif } input { font: inherit }</style>
<label>Smoke field <input id="field" autocomplete="off"></label>
<script>
const field = document.getElementById("field");
let clicks = 0, inputs = 0;
const events = [];
const geometry = () => ({screenX, screenY, outerWidth, outerHeight, innerWidth, innerHeight,
                         devicePixelRatio, focused: document.hasFocus()});
let atClick;
function report() {
    const state = {clicks, inputs, value: field.value};
    // Keep typed and stale replay readbacks byte-for-byte comparable.
    if (!inputs) Object.assign(state, {geometry: atClick || geometry(), events});
    fetch("/state", { method: "POST", cache: "no-store",
        body: JSON.stringify(state) }).catch(() => {});
}
for (const type of ["pointermove", "pointerdown", "mousedown", "click"]) {
    window.addEventListener(type, event => {
        if (type === "pointermove" && events.length) return;
        atClick = geometry();
        const {clientX, clientY, screenX, screenY, target} = event;
        events.push({type, clientX, clientY, screenX, screenY, tag: target.tagName,
                     id: target.id, focused: atClick.focused});
        report();
    }, true);
}
field.addEventListener("click", () => { clicks++; report(); });
field.addEventListener("input", () => { inputs++; report(); });
setInterval(report, 100);
report();
</script>"""

CANVAS_PAGE = b"""<!doctype html><meta charset="utf-8"><title>Standpoint canvas</title>
<style>body { margin: 60px; background: white }</style>
<canvas width="420" height="280"></canvas>
<script>
const canvas = document.querySelector("canvas");
const ctx = canvas.getContext("2d");
let clicks = 0;
function paint() {
    ctx.fillStyle = clicks ? "#228855" : "#ee5522";
    ctx.fillRect(74, 68, 272, 138);
    ctx.fillStyle = "black";
    ctx.font = "bold 36px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("COLOR", 210, 149);
}
canvas.addEventListener("click", event => {
    const {offsetX: x, offsetY: y} = event;
    if (x >= 74 && x < 346 && y >= 68 && y < 206) { clicks++; paint(); }
});
setInterval(() => fetch("/state", { method: "POST", cache: "no-store",
    body: JSON.stringify({clicks, inputs: 0, value: ""}) }).catch(() => {}), 100);
paint();
</script>"""


class SmokeError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise SmokeError(reason)


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def elapsed(started):
    return round((time.monotonic() - started) * 1000)


def until(probe, reason, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(0.1)
    raise SmokeError(reason)


def fresh_case(name, expectation):
    return dict(case=name, stage="start", expectation=expectation,
                actual_readback_digest=None, dispatch_count=None, refusal=None,
                cleanup=None, duration_ms=None, status="fail", reason=None)


@contextmanager
def case(report, name, expectation):
    row = fresh_case(name, expectation)
    report["cases"].append(row)
    started = time.monotonic()
    try:
        yield row
    except SmokeError as error:
        row["reason"] = str(error)
    except Exception as error:
        traceback.print_exc(file=sys.stderr)
        row["reason"] = type(error).__name__
    else:
        if row["status"] != "skip":
            row["status"] = "pass"
    finally:
        row["duration_ms"] = elapsed(started)


def command(*args, cwd=SEAT, env=None, seconds=900, label=None, input_data=None):
    """Keep arbitrary child output in the private logs."""
    name = label or Path(args[0]).name
    result = subprocess.run(args, cwd=cwd, env=env, input=input_data,
                            stdout=subprocess.PIPE, stderr=sys.stderr, timeout=seconds)
    if result.returncode:
        sys.stderr.buffer.write(result.stdout)
        raise SmokeError(f"{name} exited with status {result.returncode}")
    return result.stdout


def json_command(*args, **kwargs):
    return json.loads(command(*args, **kwargs))


def namespace_preflight(workdir, report):
    with case(report, "preflight", "Bubblewrap can create private user and network namespaces") as row:
        row["stage"] = "namespace"
        probe = ["bwrap", "--unshare-user", "--unshare-net", "--die-with-parent",
                 "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/lib", "/lib",
                 "--ro-bind-try", "/lib64", "/lib64", "--clearenv", "--chdir", "/", "--", "/usr/bin/true"]
        try:
            result = subprocess.run(probe, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
            if result.returncode == 0:
                return True
            diagnostics = result.stdout + f"\nBubblewrap exited with status {result.returncode}.\n".encode()
        except OSError as error:
            diagnostics = f"{error}\n".encode()
        except subprocess.TimeoutExpired as error:
            diagnostics = (error.output or b"") + b"\nBubblewrap namespace probe timed out.\n"

        row["fix"] = ("Install Bubblewrap if it is missing. On Ubuntu with AppArmor user namespace restrictions, run "
                      "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 on an approved smoke host, "
                      "or use a host that permits both namespaces. Network isolation is required.")
        if workdir:
            workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        log = Path(tempfile.mkdtemp(prefix="sp-preflight-", dir=workdir)).resolve() / "smoke.log"
        log.write_bytes(diagnostics)
        row["log_path"] = str(log)
        raise SmokeError("Bubblewrap must be able to create private user and network namespaces for loopback.")
    return False


def canonical_sha256(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def expected_tools(tool_map, profile):
    return {row["mcp_name"]: variant for row in tool_map["operations"].values()
            if row["mcp_name"] is not None for variant in row["variants"] if profile in variant["profiles"]}


def tool_errors(expected, tools):
    names = [tool["name"] for tool in tools]
    errors = [] if names == list(expected) else [
        f"ordered tool names differ (expected {list(expected)}, observed {names})"]
    for tool in tools:
        name = tool["name"]
        if name in expected:
            variant = expected[name]
            if set(tool) != {"name", "description", "inputSchema"}:
                errors.append(f"{name}: tool fields differ")
            if tool.get("description") != variant["description"]:
                errors.append(f"{name}: description differs")
            if canonical_sha256(tool.get("inputSchema")) != variant["input_sha256"]:
                errors.append(f"{name}: input SHA-256 differs")
    return errors


def native_errors(source, data, action=None, authority=None):
    generator = runpy.run_path(str(source / "tools/tool_map.py"))
    if action is None:
        action = (source / "src/action.rs").read_text()
    if authority is None:
        authority = (source / "src/authority.rs").read_text()
    return generator["check_native"](data, action, authority)


def version_at(source):
    def field(name, section):
        return tomllib.loads((source / name).read_text())[section]["version"]

    version = field("pyproject.toml", "project")
    locked = {row["name"]: row["version"] for row in tomllib.loads((source / "Cargo.lock").read_text())["package"]}
    require(all(item == version for item in (field("Cargo.toml", "package"),
                field("bindings/Cargo.toml", "package"), locked["standpoint-engine"], locked["standpoint-bindings"])),
            "Python, Rust and locked package versions differ")
    require(re.search(rf"^## {re.escape(version)}(?:$| — )", (source / "CHANGELOG.md").read_text(), re.MULTILINE),
            "release version is absent from CHANGELOG.md")
    return version


def exact_projection(document, section):
    start, end = section.splitlines()[0], section.splitlines()[-1]
    return document.count(start) == document.count(end) == 1 and section in document


def reply_without_timing(reply, label):
    if "timing" not in reply:
        return reply

    from jsonschema import Draft202012Validator

    schema = json.loads((ROOT / "contracts/control-v2.schema.json").read_bytes())["$defs"]["Timing"]
    timing = reply["timing"]
    reason = f"{label}: invalid timing"
    require(Draft202012Validator(schema).is_valid(timing), reason)
    stages = timing["stages"]
    names = {stage["name"] for stage in stages}
    require(len(names) == len(stages), f"{reason}: repeated stage")
    total = timing["total_ms"]
    durations = [stage["ms"] for stage in stages]
    require(all(0 <= value <= sys.float_info.max for value in [total, *durations]),
            f"{reason}: duration must be finite and nonnegative")
    # Match the PERF3 reply timing test's tolerance for stage conservation.
    require(abs(sum(map(float, durations)) - float(total)) <= 0.005,
            f"{reason}: stage sum differs from total_ms")
    return {key: value for key, value in reply.items() if key != "timing"}


def projection_probe(source, installed_app=None):
    import io

    if installed_app is None:
        sys.path.insert(0, str(source))
    from standpoint import mcp
    from standpoint.protocol import remedy
    from standpoint.coordinator import TransportCoordinator
    from standpoint.cli import _vm_control_contract

    if installed_app is not None:
        require(Path(mcp.__file__).resolve().is_relative_to(installed_app), "projection imported foreign package")
    generator = runpy.run_path(str(source / "tools/tool_map.py"))
    data = generator["load_map"]()
    generator["validate_map"](data)
    surface = generator["runtime_surface"]()
    errors = generator["check_surface"](data, surface)
    for profile, (tools, _, _) in surface[0].items():
        if [row["name"] for row in tools] != list(expected_tools(data, profile)):
            errors.append(f"{profile}: ordered tool names differ")
    for kind, file in (("map", "MAP.md"), ("runbook", "docs/RUNBOOK.md")):
        section = generator["project"](data, kind, surface)
        document = (source / file).read_text()
        if not exact_projection(document, section):
            errors.append(f"{file}: tool-map projection differs")

    with tempfile.TemporaryDirectory() as directory:
        coordinator = TransportCoordinator(Path(directory), allocate=None)
        with ExitStack() as stack:
            stack.callback(coordinator.shutdown)
            _vm_control_contract(coordinator)
            op = "standpoint.wait_verify"
            args = {"original_request_id": token_hex(12)}
            request_id = token_hex(12)
            packet = dict(schema="standpoint.control.req/v1", op=op, args=args, context={},
                          dry_run=False, request_id=request_id)
            wire = io.BytesIO()
            mcp.serve(coordinator, io.BytesIO(
                b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}\n'
                + json.dumps(dict(jsonrpc="2.0", id=2, method="tools/call",
                                  params=dict(name="standpoint_wait_verify", arguments=args | {
                                      "request_id": request_id, "dry_run": False}))).encode() + b"\n"), wire)
            reply = json.loads(wire.getvalue().splitlines()[1])
            normalized = json.loads(reply["result"]["content"][0]["text"])
            observed = reply_without_timing(normalized, "MCP wait_verify")
            for name in (op, *data["operations"][op]["aliases"]):
                raw = coordinator.dispatch_cli(name, packet | {"op": name}, coordinator.identity)
                expected = reply_without_timing(raw, f"raw {name}") | (remedy(raw["code"]) or {})
                require(expected == observed,
                        "same-principal raw/MCP wait alias reply differs")
    return errors


def contract_cases(entry, report):
    tool_map = json.loads((SOURCE / "contracts/tool-map.v1.json").read_bytes())
    with case(report, "native-parity", "all native gestures are mapped or deferred with a reason") as row:
        errors = native_errors(SOURCE, tool_map)
        require(not errors, "; ".join(errors))
        row["actual_readback_digest"] = digest(SOURCE / "contracts/tool-map.v1.json")
    script = ("import json, runpy, sys; from pathlib import Path; sys.path.append(sys.argv[2]); "
              "smoke=runpy.run_path(sys.argv[1]); "
              "print(json.dumps(smoke['projection_probe'](Path(sys.argv[1]).parents[1], "
              "Path(sys.argv[3]) if len(sys.argv)>3 else None)))")
    for name, python, extra in (("source", sys.executable, ()),
                                ("installed-registry", entry[0], (entry[0].parent.parent,))):
        with case(report, f"{name}-parity", "registry, handlers, schemas, aliases and generated documentation") as row:
            row["stage"] = "profiles"
            import jsonschema

            args = [SOURCE / ".github/standpoint_smoke.py", Path(jsonschema.__file__).parents[1]]
            errors = json_command(python, "-IB", "-c", script, *args, *extra, label=f"{name} projection")
            require(not errors, "; ".join(errors))
            row["actual_readback_digest"] = canonical_sha256(tool_map)


def make_environment(work):
    home = work / "h"
    home.mkdir(mode=0o700)
    env = dict(PATH=os.environ.get("PATH", os.defpath), HOME=str(home), LC_ALL="C.UTF-8",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="file", GIT_NO_REPLACE_OBJECTS="1")
    for key in ("RUSTUP_HOME", "RUSTUP_TOOLCHAIN"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
    return env


def stage_checkout(args, work, env, report, row):
    git_dir = ROOT if args.source_git is None else args.source_git.resolve(strict=True)
    ref = "HEAD" if args.source_git is None else args.expect_rev
    require(ref is not None, "a Git export requires --expect-rev with --source-git")
    row["stage"] = "revision"
    require(args.expect_rev is None or REVISION.fullmatch(args.expect_rev), "invalid --expect-rev")
    require((ROOT / ".git").exists() or args.source_git is not None,
            "a Git export requires --source-git with --expect-rev")

    def git(directory, *argv):
        return command("git", "-C", directory, *argv, cwd=work, env=env, seconds=60)

    if args.source_git is None:
        top, revision = git(ROOT, "rev-parse", "--show-toplevel", "HEAD").decode().splitlines()
        require(Path(top).resolve() == ROOT, "foreign Git checkout")
    else:
        revision = git(git_dir, "rev-parse", "--verify", ref + "^{commit}").decode().strip()
    require(REVISION.fullmatch(revision), "invalid Git revision")
    report["commit"] = revision
    require(args.expect_rev is None or args.expect_rev == revision, "checkout revision mismatch")

    row["stage"] = "dependencies"
    missing = sorted(tool for tool in TOOLS if shutil.which(tool, path=env["PATH"]) is None)
    if not any(shutil.which(name, path=env["PATH"]) for name in ("google-chrome", "google-chrome-stable")):
        missing.append("Chromium-family browser (packaged Google Chrome required by the owned MCP route)")
    require(not missing, "missing required executables: " + ", ".join(missing))
    require(sys.platform == "linux" and sys.version_info >= (3, 12), "Linux with Python 3.12+ is required")
    require(args.wheelhouse is not None, "provide --wheelhouse with offline NumPy and Pillow wheels")

    row["stage"] = "source"
    copy = work / "s"
    copy.mkdir()
    git(copy, "init", "--quiet", "--template=")
    git(copy, "-c", "core.hooksPath=/dev/null", "fetch", "--no-tags", "--depth=1", git_dir.as_uri(), revision)
    git(copy, "-c", "core.hooksPath=/dev/null", "checkout", "--detach", revision)
    tracked = git(copy, "ls-files", "-z").decode().split("\0")
    for name in filter(None, tracked):
        original, staged = ROOT / name, copy / name
        info = original.lstat()
        require(stat.S_ISREG(info.st_mode) and original.resolve() == original
                and bool(info.st_mode & stat.S_IXUSR) == bool(staged.stat().st_mode & stat.S_IXUSR)
                and digest(original) == digest(staged), "source files differ from checkout revision")

    row["stage"] = "cargo-cache"
    rust = Path(command("rustc", "--print", "sysroot", cwd=work, env=env).decode().strip()).resolve(strict=True)
    require((rust / "bin/cargo").is_file(), "Cargo is missing from the selected Rust toolchain")
    registry = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry"
    # Cargo writes locks and unpacked crates. Copy the crates.io cache and sparse index only.
    for category, pattern in (("cache", "*.crate"), ("index", ".cache/**/*")):
        for index in (registry / category).glob("index.crates.io-*"):
            for item in index.glob(pattern):
                if item.is_file() and item.resolve() == item:
                    dest = work / "c/registry" / category / index.name / item.relative_to(index)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(item, dest)
            config = index / "config.json"
            if category == "index" and config.is_file() and config.resolve() == config:
                dest = work / "c/registry" / category / index.name / config.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(config, dest)
    return rust


def mount_input(mounts, path, name, executable=False, directory=False):
    if path is None:
        return None
    path = path.resolve(strict=True)
    require(path.is_dir() if directory else path.is_file(), f"invalid {name} input")
    require(not executable or os.access(path, os.X_OK), f"{name} is not executable")
    target = SEAT / "assets" / name
    mounts.extend(("--ro-bind", path, target))
    return str(target)


def run_isolated(args, work, env, report, row, rust):
    row["stage"] = "namespace"
    (work / "assets").mkdir(mode=0o700)
    runtime = Path("/run/user") / str(os.getuid())
    (work / "xdg").mkdir(mode=0o700)
    for name in ("shm", ".X11-unix", "var-tmp"):
        directory = work / name
        directory.mkdir()
        directory.chmod(0o1777)
    mounts = []
    inputs = dict(display_range=args.display_range, revision=report["commit"],
                  inject_failure=args.inject_failure, skip_vm=args.skip_vm,
                  wheelhouse=mount_input(mounts, args.wheelhouse, "wheelhouse", directory=True))
    supplied = {key: getattr(args, key) for key in VM_ASSETS}
    missing = [key for key, path in supplied.items() if path is None or not path.is_file()
               or (key in {"qemu", "vm_viewer"} and not os.access(path, os.X_OK))]
    inputs["vm_missing"] = missing
    serial_assets = {"serial_qemu": args.qemu, "serial_kernel": args.vm_kernel,
                     "serial_initrd": args.vm_serial_initrd}
    serial_missing = [name for name, path in serial_assets.items() if path is None or not path.is_file()
                      or (name == "serial_qemu" and not os.access(path, os.X_OK))]
    inputs["serial_missing"] = serial_missing
    if not args.skip_vm and not serial_missing:
        for name, path in serial_assets.items():
            filename = "qemu-system-aarch64" if name == "serial_qemu" else name
            inputs[name] = mount_input(mounts, path, filename, executable=name == "serial_qemu")
    firecracker = {name: getattr(args, name) for name in
                   ("firecracker", "firecracker_kernel", "firecracker_initrd")}
    if any(path is not None for path in firecracker.values()):
        firecracker_missing = [name for name, path in firecracker.items() if path is None or not path.is_file()
                               or (name == "firecracker" and not os.access(path, os.X_OK))]
        inputs["firecracker_missing"] = firecracker_missing
        if not args.skip_vm and not firecracker_missing:
            for name, path in firecracker.items():
                inputs[name] = mount_input(mounts, path, name, executable=name == "firecracker")
    # Preserve the admitted viewer path because its origin record binds that path.
    if not args.skip_vm and not missing:
        for name, path in supplied.items():
            if name == "vm_viewer":
                viewer = path.resolve(strict=True)
                mounts.extend(("--ro-bind", viewer, viewer))
                inputs[name] = str(viewer)
            else:
                inputs[name] = mount_input(mounts, path, name, executable=name == "qemu")
        for name in ("vm_viewer_libraries", "vm_viewer_data"):
            directory = getattr(args, name)
            if directory is not None:
                inputs[name] = mount_input(mounts, directory, name, directory=True)
    (work / "inputs.json").write_text(json.dumps(inputs))
    # A fresh mount root is owned by the namespace user. The resident rejects
    # a socket ancestor whose owner is unmapped into the user namespace.
    # Give the resident a process group with an ID visible inside the PID namespace.
    sandbox = [
        "bwrap", "--unshare-net", "--unshare-ipc", "--unshare-pid", "--new-session", "--die-with-parent",
        "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc", "--ro-bind", "/sys", "/sys",
        "--ro-bind-try", "/opt/google/chrome", "/opt/google/chrome",
        "--ro-bind-try", "/var/cache/fontconfig", "/var/cache/fontconfig",
        "--ro-bind-try", "/var/lib/dpkg", "/var/lib/dpkg",
        "--ro-bind-try", "/var/lib/xkb", "/var/lib/xkb",
        "--dev", "/dev", "--dev-bind-try", "/dev/dri", "/dev/dri", "--proc", "/proc", "--bind", work, SEAT,
        "--bind", work / "xdg", runtime, "--bind", work / "shm", "/dev/shm",
        "--bind", work / "var-tmp", "/var/tmp",
        "--ro-bind", rust, SEAT / "rust", "--chdir", SEAT,
    ]
    for name in ("/bin", "/sbin", "/lib", "/lib64"):
        path = Path(name)
        if path.is_symlink():
            sandbox.extend(("--symlink", os.readlink(path), path))
        elif path.is_dir():
            sandbox.extend(("--ro-bind", path, path))
    if not args.skip_vm and (not missing or not serial_missing or inputs.get("firecracker_missing") == []):
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            sandbox += ["--dev-bind", "/dev/kvm", "/dev/kvm"]
    runtime_env = {
        **env, "PATH": "/tmp/rust/bin:/usr/bin:/bin", "HOME": "/tmp/h", "TMPDIR": "/tmp",
        "XDG_RUNTIME_DIR": str(runtime), "XDG_CACHE_HOME": "/tmp/cache",
        "XDG_CONFIG_HOME": "/tmp/config", "XDG_DATA_HOME": "/tmp/data", "XDG_STATE_HOME": "/tmp/state",
        "CARGO_HOME": "/tmp/c", "CARGO_TARGET_DIR": "/tmp/t", "CARGO_NET_OFFLINE": "true",
        "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "4"),
        "STANDPOINT_DISPLAY_RANGE": args.display_range,
        "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/tmp/no-system-bus", "PIP_CONFIG_FILE": "/dev/null",
        "GSETTINGS_BACKEND": "memory",
    }
    runtime_env.pop("RUSTUP_HOME", None)
    runtime_env.pop("RUSTUP_TOOLCHAIN", None)
    runner = "import runpy; runpy.run_path('/tmp/s/.github/standpoint_smoke.py')['isolated']()"
    with (work / "smoke.log").open("wb") as log:
        row["stage"] = "runner"
        if args.workdir:
            row["log_path"] = log.name
        proc = subprocess.Popen([*sandbox, *mounts, sys._base_executable, "-IB", "-c", runner],
                                env=runtime_env, cwd=work, stdout=log, stderr=log)
        try:
            status = proc.wait(timeout=1200)
        finally:
            stop(proc)
    require(status == 0, f"private runner exited with status {status}")
    child = json.loads((work / "report.json").read_bytes())
    report["cases"].extend(child["cases"])
    for key in ("artifact_digests", "dependency_versions", "vm_capability"):
        report[key] = child[key]
    row["cleanup"] = "private runner exited"
    row["stage"] = "complete"


def scan_artifacts(scanner, root, *, wheels=False):
    """Run the repository scanner on artifacts and on unpacked product wheel members."""
    def scan(directory):
        result = subprocess.run([sys.executable, "-IB", scanner, directory], capture_output=True, timeout=180)
        if result.returncode not in (0, 1, 2):
            raise SmokeError("artifact scanner failed")
        findings = [json.loads(line) for output in (result.stdout, result.stderr) for line in output.splitlines()]
        require(bool(findings) == bool(result.returncode), "artifact scanner did not report its status")
        return findings

    findings = scan(root)
    if wheels:
        for wheel in sorted(root.glob("*.whl")):
            require(wheel.is_file() and not wheel.is_symlink(), "invalid product wheel for artifact scan")
            with tempfile.TemporaryDirectory() as directory, ZipFile(wheel) as archive:
                unpacked = Path(directory)
                seen = set()
                for member in archive.infolist():
                    relative = Path(member.filename)
                    require(not relative.is_absolute() and ".." not in relative.parts and relative.parts
                            and relative not in seen and not stat.S_ISLNK(member.external_attr >> 16),
                            "invalid wheel member for artifact scan")
                    seen.add(relative)
                    if not member.is_dir():
                        path = unpacked / relative
                        path.parent.mkdir(parents=True, exist_ok=True)
                        with archive.open(member) as content, path.open("xb") as target:
                            shutil.copyfileobj(content, target)
                findings.extend(dict(finding, path=f"{wheel.name}/{finding['path']}") for finding in scan(unpacked))
    return findings


def scan_run(work, report):
    with case(report, "secret-scan", "SEC1 rejects credentials and profile stores in evidence or release assets") as row:
        row["stage"] = "artifacts"
        staged = work / "s/tools/secret_scan.py"
        scanner = staged if staged.is_file() and staged.resolve() == staged else ROOT / "tools/secret_scan.py"
        findings = []
        with tempfile.TemporaryDirectory(dir=work) as directory:
            retained = Path(directory)
            for name in ("smoke.log", "report.json"):
                artifact = work / name
                if artifact.exists() or artifact.is_symlink():
                    require(artifact.is_file() and not artifact.is_symlink(), "invalid smoke evidence file")
                    os.link(artifact, retained / name)
            findings.extend(scan_artifacts(scanner, retained))
        for name in ("r", "vm", "release"):
            directory = work / name
            if directory.exists() or directory.is_symlink():
                findings.extend(dict(finding, path=f"{name}/{finding['path']}")
                                for finding in scan_artifacts(scanner, directory, wheels=name == "release"))
        row["findings"] = findings
        require(not findings, "SEC1 detected artifact findings")
        row["actual_readback_digest"] = canonical_sha256(findings)


def retain_diagnostics(raw, destination):
    """Publish only the redacted summary and logs that pass the artifact scanner."""
    homes = {"/tmp/h", "/github/home", "/root"}
    home = os.environ.get("HOME")
    if home and Path(home).is_absolute() and home.rstrip("/"):
        homes.add(home.rstrip("/"))
    known_homes = "|".join(re.escape(path) for path in sorted(homes, key=len, reverse=True))
    home_path = re.compile(r"(?:/home/[^/\s:'\"\\,;)\]}>]+|" + known_homes
                           + r")(?=$|[/\s:'\"\\,;)\]}>])")

    def redact(value):
        if isinstance(value, str):
            return home_path.sub("<home>", value)
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, dict):
            return {redact(key): redact(item) for key, item in value.items()}
        return value

    def evidence(path):
        require(not path.is_symlink() and (not path.exists() or path.is_file()),
                "invalid smoke evidence file")
        return path.read_text(errors="replace") if path.is_file() else ""

    runs = sorted(raw.glob("sp-*"))
    require(all(run.is_dir() and not run.is_symlink() for run in runs), "invalid smoke evidence directory")
    report = dict(cases=[dict(case="workflow-smoke", status="fail", reason="smoke summary unavailable")])
    for candidate in [raw / "summary.json", *(run / "report.json" for run in runs)]:
        try:
            summary = json.loads(evidence(candidate))
        except json.JSONDecodeError:
            continue
        if isinstance(summary, dict):
            report = summary
            break
    log = "\n".join(filter(None, (evidence(directory / "smoke.log") for directory in (raw, *runs))))
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        staged = Path(directory) / "diagnostics"
        staged.mkdir(mode=0o700)
        (staged / "summary.json").write_text(json.dumps(redact(report), sort_keys=True) + "\n")
        (staged / "smoke.log").write_text(redact(log))
        require(not scan_artifacts(ROOT / "tools/secret_scan.py", staged), "SEC1 detected artifact findings")
        staged.rename(destination)


def stop(proc):
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


@contextmanager
def child(*argv, **kwargs):
    proc = subprocess.Popen(argv, cwd=SEAT, **kwargs)
    try:
        yield proc
    finally:
        stop(proc)
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                stream.close()


def check_cli_usage(entry):
    # Give argparse a subcommand so it checks the option instead of diagnosing a missing command.
    option = "--split-unknown-option"
    refused = subprocess.run([*entry, "tasks", option], cwd=SEAT, capture_output=True, timeout=15,
                             env={**os.environ, "LC_ALL": "C"})
    require(refused.returncode == 2 and f"unrecognized arguments: {option}".encode() in refused.stderr,
            "installed CLI did not refuse the unknown option")


def install(inputs, report, row, stack):
    py = [sys.executable, "-IB"]
    pip = ["-m", "pip", "--isolated", "--disable-pip-version-check"]
    wheelhouse = inputs["wheelhouse"]
    row["stage"] = "build"
    out = SEAT / "release"
    release = json_command(*py, SOURCE / "install/linux/release.py", "--out", out,
                           "--wheelhouse", wheelhouse, cwd=SOURCE, label="native and wheel build")
    installer = out / "standpoint-install"
    manifest = out / "runtime-manifest.json"
    prefix = SEAT / "i"
    row["stage"] = "install"
    pin = release["manifest_sha256"]
    require(digest(manifest) == pin and digest(installer) == release["installer_sha256"],
            "built native release differs from its manifest receipt")
    added = json_command(SOURCE / "install/linux/install.sh", "native", "--installer", installer,
                         "--installer-sha256", release["installer_sha256"], "--", "install",
                         "--prefix", prefix, "--manifest", manifest, "--manifest-sha256", pin,
                         "--python", sys.executable, "--wheelhouse", wheelhouse, label="native install")
    stack.callback(command, installer, "uninstall", "--prefix", prefix,
                   "--python", sys.executable, label="native uninstall")
    verified = json_command(installer, "verify", "--prefix", prefix, "--manifest", manifest,
                            "--manifest-sha256", pin, "--python", sys.executable, label="native verify")
    require(added == verified and verified["revision"] == inputs["revision"]
            and verified["runtime_manifest_sha256"] == pin, "native install verification differs")
    app = (prefix / "current/app").resolve(strict=True)
    report["artifact_digests"].update(manifest=pin, installer=digest(installer),
                                      viewer=digest(out / "standpoint-viewer"))
    wheel, = out.glob("standpoint-*.whl")
    version = version_at(SOURCE)
    require(wheel.name.startswith(f"standpoint-{version}-"), "release wheel version differs")
    report["artifact_digests"].update(wheel=digest(wheel), host=digest(app / "bin/standpoint-host"))
    entry = [app / "bin/python", "-IB", "-m", "standpoint"]
    row["stage"] = "identity"
    command(app / "bin/python", "-IB", *pip, "check", label="installed dependency check")
    command(*entry, "--help", label="installed help")
    command(*entry, "tasks", label="installed tasks")
    check_cli_usage(entry)
    doctor = json_command(*entry, "doctor", "--runs", RUNS, label="installed doctor")
    extension = doctor["extension"]
    require(doctor["runtime"] == "available" and extension["revision"] == inputs["revision"],
            "installed doctor did not verify the checkout revision")
    report["artifact_digests"]["extension"] = extension["sha256"]
    row["actual_readback_digest"] = extension["sha256"]
    versions = ("import numpy, PIL, sys; from importlib.metadata import version; "
                "print(sys.version.split()[0], numpy.__version__, PIL.__version__, version('standpoint'))")
    values = command(app / "bin/python", "-IB", "-c", versions).decode().split()
    require(len(values) == 4 and values[-1] == version, "installed metadata version differs")
    report["dependency_versions"].update(zip(("python", "numpy", "pillow", "standpoint"), values, strict=True))
    platlib = json.loads(manifest.read_bytes())["abi"]["platlib"]
    return entry, app / platlib / "contracts/tool-map.v1.json"


def release_contrast(report):
    with case(report, "wheel-record", "a mutated packaged contract is rejected by the product wheel verifier") as row:
        wheel, = (SEAT / "release").glob("standpoint-*.whl")
        verifier = runpy.run_path(str(SOURCE / "install/linux/wheel_backend.py"))
        member_name = "contracts/tool-map.v1.json"
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / wheel.name
            with ZipFile(wheel) as original, ZipFile(copy, "w") as mutated:
                require(member_name in original.namelist(), "release wheel lacks the tool map")
                extension, = (name for name in original.namelist() if name.startswith("standpoint/_native")
                              and name.endswith(".so"))
                for member in original.infolist():
                    data = original.read(member)
                    if member.filename == member_name:
                        data += b"\n"
                    mutated.writestr(member, data)
            try:
                for _ in verifier["wheel_members"](copy, verifier["wheel_tag"](), extension):
                    pass
            except ValueError as error:
                require(str(error) == f"product wheel member differs: {member_name}",
                        "wheel rejection did not identify the mutated member")
                row["refusal"] = str(error)
            else:
                raise SmokeError("product accepted a modified wheel member")


class Rpc:
    def __init__(self, process):
        self.process = process
        self.request = 0

    def exchange(self, packet):
        self.process.stdin.write(json.dumps(packet).encode() + b"\n")
        self.process.stdin.flush()
        # A nonblocking selector timeout also covers a partial line from a stalled server.
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + 30
            line = bytearray()
            while not line.endswith(b"\n"):
                require(selector.select(max(0, deadline - time.monotonic())), "MCP reply timed out")
                data = os.read(self.process.stdout.fileno(), 65536)
                require(data, "MCP closed before replying")
                line.extend(data)
                require(len(line) <= 16 * 1024 * 1024, "MCP reply exceeded the smoke limit")
        return json.loads(line)

    def rpc(self, method, params, *, error=None):
        self.request += 1
        reply = self.exchange(dict(jsonrpc="2.0", id=self.request, method=method, params=params))
        require(reply.get("jsonrpc") == "2.0" and reply.get("id") == self.request, "unbound MCP reply")
        if error is not None:
            require(reply.get("error", {}).get("code") == error and "result" not in reply,
                    "MCP did not return the expected RPC error")
            return reply["error"]
        require("result" in reply and "error" not in reply, "MCP returned an RPC error")
        return reply["result"]

    def initialize(self, inputs):
        initialized = self.rpc("initialize", {"protocolVersion": "2025-06-18"})
        require(initialized["protocolVersion"] == "2025-06-18", "MCP protocol version differs")
        require(initialized["serverInfo"] == dict(name="standpoint", version=version_at(SOURCE),
                                                   buildRevision=inputs["revision"]), "MCP package identity differs")
        return self.rpc("tools/list", {})["tools"]

    def call(self, operation, *, endpoint=False, request_id=None, **arguments):
        if not endpoint:
            arguments.update(request_id=request_id or token_hex(12), dry_run=False)
            operation = "standpoint_" + operation

        def terminal():
            response = self.rpc("tools/call", dict(name=operation, arguments=arguments))
            content = response["content"]
            reply = json.loads(content[0]["text"])
            require(response["isError"] is (not reply["ok"]), "MCP error flag differs")
            code = reply.get("code")
            if code == "ACCEPTED" or (code == "HOLD" and reply["result"].get("status") == "pending"):
                return None
            return reply, content[1:]

        return until(terminal, "MCP operation remained pending", seconds=30)

    def expect(self, operation, *, code="OK", endpoint=False, **arguments):
        reply, content = self.call(operation, endpoint=endpoint, **arguments)
        if not reply["ok"] or reply.get("code") != code:
            raise SmokeError(f"{operation} did not return {code} (got {reply.get('code')})")
        return reply["result"], content


@contextmanager
def mcp(*argv, expected_exit=0):
    with child(*argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr) as proc:
        try:
            yield Rpc(proc)
        finally:
            proc.stdin.close()
            status = proc.wait(timeout=25)
            require(status == expected_exit, f"installed transport teardown failed (exit {status})")


def native_display_failure(previous_runs):
    # A failed Program open records the native error in its own run directory.
    # Only the fixed, path-free display diagnostic belongs in the shared summary.
    new_runs = set(RUNS.glob("s*")) - previous_runs
    for run in sorted(new_runs):
        for path in [run / "control-receipt.json", *sorted(run.glob("cleanup-*.json"))]:
            try:
                record = json.loads(path.read_bytes())
            except (OSError, ValueError):
                continue
            attempt = record.get("open_attempt") if isinstance(record, dict) else None
            detail = attempt.get("detail") if isinstance(attempt, dict) else None
            if isinstance(detail, str):
                match = re.search(r"display :[0-9]{1,5}: (?:Xvfb exited with status (?:-?[0-9]+|unavailable)"
                                  r"|Xvfb readiness timed out after [0-9]+ ms"
                                  r"|Xvfb reported an invalid display number|X11 lock or socket already exists)", detail)
                if match:
                    return match[0]
    return None


def browser_open_diagnostic(reply):
    detail = reply.get("error_detail")
    if not isinstance(detail, dict):
        return {}
    result = {key: detail[key] for key in ("stage", "reason")
              if isinstance(detail.get(key), str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", detail[key])}
    if type(detail.get("exit_status")) is int:
        result["exit_status"] = detail["exit_status"]
    return result


class Session:
    def __init__(self, rpc, launch, inputs, *, report_row=None, **options):
        self.rpc = rpc
        display_range = inputs["display_range"]
        previous_runs = set(RUNS.glob("s*"))
        reply, _ = rpc.call("session_open", launch=launch, pace={"min_interval_ms": 0},
                            risk_ceiling="preparar", **options)
        if not reply["ok"] or reply.get("code") != "OK":
            diagnostic = browser_open_diagnostic(reply) if launch["kind"] == "browser" else {}
            if diagnostic and report_row is not None:
                report_row["browser_open"] = diagnostic
            reason = diagnostic.get("reason", "launch_failed") if launch["kind"] == "browser" else (
                reply.get("error_detail", {}).get("reason", "launch_failed"))
            native = native_display_failure(previous_runs)
            raise SmokeError(f"session_open returned {reply.get('code')} in range {display_range} "
                             f"({native or reason})")
        opened = reply["result"]
        self.context = opened["context"]
        self.first, self.last = map(int, display_range.split("-"))
        endpoint = self.context["display_endpoint"]
        serial = opened.get("vm_binding", {}).get("console", {})
        if serial.get("kind") == "serial":
            require(opened["state"] == "AGENT" and endpoint == "display:serial-" + serial["generation"],
                    "session did not acquire an owned serial channel")
            self.guest_pid = opened["vm_binding"]["guest"]["pid"]
            return
        require(re.fullmatch(r"display:[1-9][0-9]*", endpoint)
                and self.first <= int(endpoint.split(":")[1]) <= self.last,
                f"session reported {endpoint} outside the requested display range {display_range}")
        self.startup_limitations = opened.get("limitations", [])
        require(opened["state"] == "AGENT" or
                (launch["kind"] == "program" and opened["state"] == "VISUAL_ONLY"),
                f"session acquired {endpoint} with unexpected state {opened['state']}")
        if launch["kind"] == "browser":
            require(opened["profile_mode"] == launch["profile"]["mode"], "browser profile mode differs")

    def observe(self, predicate, *, reason="expected fresh MCP target was unavailable"):
        def sample():
            seen, _ = self.rpc.expect("observe", **self.context, include=["targets"])
            return seen if predicate(seen) else None

        return until(sample, reason)

    def propose(self, seen, kind, expected="SETTLED", region=None, *, diagnose_click=False, **slots):
        observation = seen["observation_id"]
        action = dict.fromkeys(("x", "y", "keysym", "ms", "text", "element_id", "mark_id"))
        action.update(kind=kind, **slots)
        decision = dict(schema="cu.action/v1", observation=observation, action=action,
                        expectation=dict(kind="changed_region" if region else "state_change", region=region),
                        confidence=1.0, need_reasoning=None)
        reply, _ = self.rpc.call("propose", **self.context, observation_id=observation, decision=decision,
                                 successor_include=[])
        if reply.get("code") != expected or reply["ok"] != (expected == "SETTLED"):
            reason = f"{kind} did not return {expected} (got {reply.get('code')})"
            if diagnose_click:
                reason += " " + json.dumps(browser_click_diagnostic(reply))
            raise SmokeError(reason)
        if expected != "SETTLED":
            return reply
        result = reply["result"]
        self.evidence = reply["evidence"]
        previous = self.context
        self.context = result["next_context"]
        verified, _ = self.rpc.expect("wait_verify", code="SETTLED", **previous, observation_id=observation,
                                      proposal_id=result["proposal_id"])
        require(verified == result and result["delivery"]["dispatch_count"] == 1,
                "wait_verify did not prove exactly one settled dispatch")
        return result

    def close(self):
        closed, _ = self.rpc.expect("session_close", **self.context)
        require(closed["state"] == "CLOSED", "MCP session was not closed")
        return closed


@contextmanager
def page(html=PAGE):
    samples = []
    mutex = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(html)

        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            if self.path != "/state" or not 0 < size < 4096:
                self.send_error(400)
                return
            data = json.loads(self.rfile.read(size))
            with mutex:
                if not samples or (data["clicks"] >= samples[-1]["clicks"]
                                   and data["inputs"] >= samples[-1]["inputs"]):
                    samples.append(data)
            self.send_response(204)
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 2
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            def snapshot():
                with mutex:
                    return list(samples)

            yield f"http://127.0.0.1:{server.server_port}/", snapshot
        finally:
            server.shutdown()
            thread.join(timeout=5)


def browser_click_diagnostic(reply):
    def token(value):
        return value if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value) else None

    result = reply.get("result") or {}
    delivery = result.get("delivery") or {}
    effect = result.get("effect")
    count = delivery.get("dispatch_count")
    return {
        "delivery": {
            "status": token(delivery.get("status")),
            "dispatch_count": count if type(count) is int and count in (0, 1) else None,
            "reason": token(delivery.get("reason")),
        },
        "effect": {"kind": token(effect.get("kind")), "status": token(effect.get("status"))} if effect else None,
    }


def browser_page_diagnostic(sample, box, frame):
    # The loopback page and its POST body are untrusted. Never echo a URL,
    # arbitrary DOM text, field value or unknown identifier into the CI log.
    def integer(value):
        return value if type(value) is int and abs(value) <= 1_000_000 else None

    def focused(row):
        return row.get("focused") if type(row.get("focused")) is bool else None

    geometry = sample.get("geometry")
    geometry = geometry if isinstance(geometry, dict) else {}
    window = {key: integer(geometry.get(key)) for key in
              ("screenX", "screenY", "outerWidth", "outerHeight", "innerWidth", "innerHeight")}
    ratio = geometry.get("devicePixelRatio")
    window.update(devicePixelRatio=ratio if type(ratio) in (float, int) and 0 < ratio <= 32 else None,
                  focused=focused(geometry))
    target = {key: integer(box.get(key)) for key in ("x", "y", "w", "h")}
    point = None
    if None not in (window["screenX"], window["screenY"], *target.values()):
        point = dict(x=window["screenX"] + target["x"] + target["w"] // 2,
                     y=window["screenY"] + target["y"] + target["h"] // 2)
    events = []
    rows = sample.get("events")
    for row in rows[:8] if isinstance(rows, list) else ():
        if not isinstance(row, dict) or row.get("type") not in ("pointermove", "pointerdown", "mousedown", "click"):
            continue
        coords = {key: integer(row.get(key)) for key in ("clientX", "clientY", "screenX", "screenY")}
        events.append(dict(type=row["type"], **coords, focused=focused(row),
                           tag=row.get("tag") if row.get("tag") in ("HTML", "BODY", "LABEL", "INPUT") else None,
                           id=row.get("id") if row.get("id") in ("", "field") else None))
    return dict(page_clicks=integer(sample.get("clicks")), target_box=target,
                frame_size={key: integer(frame.get(key)) for key in ("width", "height")},
                screen_point=point, geometry=window, events=events)


def browser_case(rpc, inputs, report):
    with case(report, "browser", "fresh browser click and type reach the independent loopback page") as row:
        with page() as (url, snapshot):
            row["stage"] = "open"
            session = Session(rpc, dict(kind="browser", executable="google-chrome", url=url,
                                        profile={"mode": "fresh"}), inputs, report_row=row)
            if inputs["inject_failure"]:
                row["stage"] = "injected-after-open"
                raise SmokeError("injected failure after browser open")
            row["stage"] = "click"
            seen = session.observe(lambda event: any("click" in t["actions"] and t["name"] == "Smoke field"
                                                      for t in event["targets"]))
            target, = [t for t in seen["targets"] if t["name"] == "Smoke field" and "click" in t["actions"]]
            try:
                session.propose(seen, "click", element_id=target["id"], diagnose_click=True)
            except SmokeError as error:
                samples = snapshot()
                sample = samples[-1] if samples else {}
                diagnostic = browser_page_diagnostic(sample, target["box"], seen["frame"])
                # Preserve the last event under the release logger's reason limit.
                detail = json.dumps(diagnostic)
                if len(str(error)) + 1 + len(detail) > 1024:
                    detail = json.dumps(diagnostic, separators=(",", ":"))
                raise SmokeError(f"{error} {detail}") from error
            row["stage"] = "type"
            nonce = token_hex(12)
            focused = session.observe(lambda event: any(t["focused"] and "type" in t["actions"]
                                                         for t in event["targets"]))
            typed = session.propose(focused, "type", text=nonce)
            row["dispatch_count"] = 2
            row["stage"] = "page-readback"
            expected = dict(clicks=1, inputs=1, value=nonce)
            observed = until(lambda: next((sample for sample in snapshot() if sample == expected), None),
                             "loopback page did not return the exact typed value")
            row["actual_readback_digest"] = sha256(observed["value"].encode()).hexdigest()
            proof, = session.evidence
            path = (RUNS / proof["path"]).resolve(strict=True)
            require(path.is_relative_to(RUNS) and path.is_file() and digest(path) == proof["sha256"],
                    "Chrome native evidence identity differs")
            native = json.loads(path.read_bytes())
            require(typed["effect"]["kind"] == "structured-field-value"
                    and native["effect"] == {"kind": "field_value", "sha256": row["actual_readback_digest"]},
                    "Chrome field proof did not join the independent page value")

            with case(report, "stale", "a spent browser observation is refused with zero extra dispatches") as stale:
                stale["stage"] = "replay"
                before = len(snapshot())
                refusal = session.propose(seen, "click", expected="STALE_FRAME", element_id=target["id"])
                stale["refusal"] = refusal["code"]
                # A live observation with the same post-dispatch context also checks the native epoch.
                session.observe(lambda event: bool(event["targets"]))
                after = until(lambda: snapshot()[before:] or None, "page stopped reporting after stale proposal")
                require(all(sample == expected for sample in after), "stale proposal changed browser page state")
                stale["dispatch_count"] = 0
                stale["actual_readback_digest"] = sha256(after[-1]["value"].encode()).hexdigest()
            row["stage"] = "close"
            session.close()


def editor_case(rpc, inputs, report):
    with case(report, "gedit", "gedit types a nonce and Ctrl+S writes the exact bytes on disk") as row:
        row["stage"] = "open"
        document = SEAT / "smoke.txt"
        document.touch(mode=0o600)
        session = Session(rpc, dict(kind="program", argv=["gedit", str(document)]), inputs)
        row["stage"] = "type"
        nonce = token_hex(12)
        limitations = ", ".join(session.startup_limitations)
        reason = f"gedit acquired {session.context['display_endpoint']} but editable text remained unavailable"
        if limitations:
            reason += f" (startup: {limitations})"
        seen = session.observe(lambda event: "type" in event["capabilities"]["actions"], reason=reason)
        session.propose(seen, "type", text=nonce)
        row["stage"] = "save"
        dirty = session.observe(lambda event: "key" in event["capabilities"]["actions"])
        result = session.propose(dirty, "key", keysym="ctrl+s")
        require(result["effect"]["kind"] == "persisted-program-bytes", "gedit save did not settle")
        row["dispatch_count"] = 2
        saved = document.read_bytes()
        row["actual_readback_digest"] = sha256(saved).hexdigest()
        require(saved in (nonce.encode(), nonce.encode() + b"\n"), "saved gedit bytes differ")
        row["stage"] = "close"
        session.close()


PAINT = """wm title . {Standpoint Canvas}
wm geometry . 420x280+40+40
canvas .c -width 420 -height 280 -background white -highlightthickness 0
pack .c -fill both -expand 1
.c create rectangle 74 68 346 206 -width 4 -outline black -fill #ee5522 -tags swatch
.c create text 210 137 -text {COLOR} -font {Helvetica 27 bold} -tags swatch
.c bind swatch <ButtonRelease-1> {
    .c itemconfigure 1 -fill #228855
    set stream [open [lindex $argv 0] a]
    puts $stream click
    close $stream
}
"""

PIXELS = """import io, json, sys
from hashlib import sha256
from PIL import Image
image = Image.open(io.BytesIO(sys.stdin.buffer.read())).convert("RGB")
rgb = image.tobytes()
color = bytes.fromhex(sys.argv[1])
pixels = [(i % image.width, i // image.width) for i in range(image.width * image.height)
          if rgb[i*3:i*3+3] == color]
box = None
if pixels:
    xs, ys = zip(*pixels, strict=True)
    box = [min(xs), min(ys), max(xs) + 1, max(ys) + 1]
region = json.loads(sys.argv[2])
crop = sha256(image.crop(region).tobytes()).hexdigest() if region else None
print(json.dumps(dict(box=box, sha256=sha256(rgb).hexdigest(), crop_sha256=crop,
                      width=image.width, height=image.height)))
"""


def image_bytes(content):
    require(len(content) == 1 and content[0].get("type") == "image" and content[0].get("mimeType") == "image/png",
            "MCP did not provide a PNG")
    return base64.b64decode(content[0]["data"], validate=True)


def pixels(python, png, frame, color, region=None):
    view = json_command(python, "-IB", "-c", PIXELS, color, json.dumps(region), input_data=png, seconds=15,
                        label="independent PNG measurement")
    require(all(view[key] == frame[key] for key in ("sha256", "width", "height")), "PNG does not match the RGB frame")
    return view


def metric(hits=None, samples=None):
    return dict(hits=hits, samples=samples, rate=hits / samples if samples else None)


def visual_case(python, rpc, inputs, report, *, browser=False):
    name = "browser-canvas" if browser else "program-visual"
    with case(report, name, "an owned pixel-only canvas changes after exactly one click") as row, ExitStack() as stack:
        row["vision"] = {name: metric() for name in
                         ("mark_recall", "mark_precision", "first_try_pixel_click", "ocr_label_accuracy")}
        row["stage"] = "open"
        if browser:
            url, snapshots = stack.enter_context(page(CANVAS_PAGE))
            launch = dict(kind="browser", executable="google-chrome", url=url, profile={"mode": "fresh"})
        else:
            fixture, readback = SEAT / "paint.tcl", SEAT / "paint-clicks.txt"
            fixture.write_text(PAINT)
            readback.touch(mode=0o600)
            launch = dict(kind="program", argv=["wish", str(fixture), str(readback)])
        session = Session(rpc, launch, inputs, report_row=row, ready_include=[])
        try:
            if browser:
                until(lambda: snapshots() or None, "browser canvas did not report readiness")
            row["stage"] = "grounding"
            seen, content = rpc.expect("observe", **session.context, include=["image", "ocr", "structure", "targets"])
            require((browser or seen["capabilities"]["atspi"] is False)
                    and all(target["source"] not in {"atspi", "cdp"} for target in seen["targets"]),
                    "canvas exposed semantic grounding")
            png = image_bytes(content)
            require(sha256(png).hexdigest() == seen["image"]["sha256"], "PNG evidence hash differs")
            before = pixels(python, png, seen["frame"], "ee5522")
            require(before["box"] is not None, "independent canvas control is absent")
            left, top, right, bottom = before["box"]
            x, y = (left + right) // 2, (top + bottom) // 2
            marks = [target for target in seen["targets"] if target["source"] == "visual"]

            def covers_control(mark):
                box = mark["box"]
                width, height = right - left, bottom - top
                return (abs(box["x"] - left) <= width * .15 and abs(box["y"] - top) <= height * .15
                        and abs(box["w"] - width) <= width * .25 and abs(box["h"] - height) <= height * .25)

            matches = [mark for mark in marks if covers_control(mark)]
            if "visual_marks" in seen:
                row["vision"]["mark_recall"] = metric(int(len(matches) == 1), 1)
                row["vision"]["mark_precision"] = metric(len(matches), len(marks))
            ocr = seen.get("ocr", {})
            ocr_available = ocr.get("status") == "available"
            label = None
            if len(matches) == 1:
                mark_name = (matches[0].get("name") or "").strip()
                if mark_name or ocr_available:
                    label = mark_name
            elif not browser and ocr_available:
                label = ocr["text"]
            if label is not None:
                row["vision"]["ocr_label_accuracy"] = metric(int(" ".join(label.split()) == "COLOR"), 1)
            if browser and "click_at" not in seen["capabilities"]["actions"]:
                row.update(status="skip", reason="public visual click offer is absent for the browser canvas")
                return
            require("click_at" in seen["capabilities"]["actions"], "canvas lacks the visual click offer")
            row["stage"] = "first-click"
            row["vision"]["first_try_pixel_click"] = metric(0, 1)
            region = dict(x=left, y=top, w=right-left, h=bottom-top)
            coordinates = {"element_id": matches[0]["id"]} if len(matches) == 1 else {"x": x, "y": y}
            result = session.propose(seen, "click_at", region=region, **coordinates)
            require(result["effect"]["kind"] == "program-region-change"
                    and result["effect"]["region"] == region and "region_changed" in result["evidence_levels"],
                    "canvas click lacked its declared region proof")
            after, after_content = rpc.expect("observe", **session.context, include=["image"])
            crop = (left, top, right, bottom)
            prior = pixels(python, png, seen["frame"], "ee5522", crop)
            current = pixels(python, image_bytes(after_content), after["frame"], "228855", crop)
            if browser:
                until(lambda: any(sample["clicks"] >= 1 for sample in snapshots()), "canvas page did not report click")
                clicked_once = snapshots()[-1]["clicks"] == 1
            else:
                clicked_once = readback.read_bytes() == b"click\n"
            require(current["box"] == before["box"] and clicked_once
                    and prior["crop_sha256"] == result["effect"]["before_region_sha256"]
                    and current["crop_sha256"] == result["effect"]["after_region_sha256"]
                    and prior["crop_sha256"] != current["crop_sha256"], "independent canvas readback differs")
            row["vision"]["first_try_pixel_click"] = metric(1, 1)
            row["dispatch_count"] = 1
            row["actual_readback_digest"] = current["crop_sha256"]
        finally:
            session.close()


def clone_paths(root):
    return [path for path in root.glob("*/host/e-*/*")
            if path.name in {"chrome", "Local State", "Default", ".standpoint-clone-owner.json",
                             ".standpoint-clone-owner.pending"}]


def assert_no_clones(root):
    require(not clone_paths(root), "private Chrome clone or clone ownership marker remained")


def clone_cases(entry, inputs, report):
    with tempfile.TemporaryDirectory(prefix="generated-chrome-source-", dir=SEAT) as source:
        profile = Path(source)
        (profile / "Default").mkdir(mode=0o700)
        (profile / "Local State").write_text(json.dumps({"profile": {"info_cache": {"Default": {"name": "Smoke"}}}}))
        (profile / "Default/Preferences").write_text("{}")
        launch = dict(kind="browser", executable="google-chrome", url="about:blank",
                      profile=dict(mode="private_clone", user_data_dir=source, profile_label="Default",
                                   secrets_access=False))
        check_clone_teardown(entry, inputs, report, launch)


def check_clone_teardown(entry, inputs, report, launch):
    for mode in ("close", "eof", "sigkill"):
        with case(report, f"clone-{mode}", f"an enrolled disposable Chrome clone is removed after {mode}") as row:
            row["stage"] = "open"
            initial = process_ids()
            exit_code = -signal.SIGKILL if mode == "sigkill" else 0
            # The close and EOF cases must return cleanly. The killed controller cannot write its own receipt.
            with child(*entry, "mcp", "--runs", RUNS, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                       stderr=sys.stderr) as process:
                rpc = Rpc(process)
                rpc.initialize(inputs)
                session = Session(rpc, launch, inputs)
                paths = clone_paths(RUNS)
                require(any(path.name == ".standpoint-clone-owner.json" for path in paths),
                        "private Chrome clone was never witnessed")
                if mode == "close":
                    session.close()
                    assert_no_clones(RUNS)
                row["stage"] = "teardown"
                if mode == "sigkill":
                    report["killed_runs"] = sorted({path.parents[2].name for path in paths})
                    process.kill()
                process.stdin.close()
                require(process.wait(timeout=25) == exit_code, "controller teardown status differs")
            until(lambda: not (process_ids() - initial) and not clone_paths(RUNS),
                  "private clone or owned processes remained after controller exit")
            assert_no_clones(RUNS)
            row["cleanup"] = "verified"


def check_compact_capabilities(reply, installed_tool_map):
    result = reply.get("result")
    require(reply["ok"] and isinstance(result, dict), "MCP capabilities request failed")
    require(result.get("async_sessions") is True, "MCP capabilities do not advertise async sessions")
    require("tools" not in result, "compact MCP capabilities includes tools")
    calibration = result.get("host_calibration")
    require(isinstance(calibration, dict), "MCP capabilities missing host_calibration")
    status, reason = calibration.get("status"), calibration.get("reason")
    scale, probe_ms = calibration.get("scale"), calibration.get("probe_ms")
    reference = calibration.get("reference_id")
    valid_probe = type(probe_ms) in (int, float) and 0 < probe_ms < float("inf")
    valid_reference = isinstance(reference, str) and bool(reference)
    require(type(scale) in (int, float) and 1.0 <= scale <= 2.0 and (
        (status == "calibrated" and reason is None and valid_probe and valid_reference)
        or (status == "uncalibrated" and isinstance(reason, str) and reason and scale == 2.0
            and (probe_ms is None or valid_probe) and (reference is None or valid_reference))
    ), "MCP capabilities contain invalid host_calibration")
    installed_digest = digest(installed_tool_map)
    require(result.get("tool_map_sha256") == installed_digest, "installed tool map digest differs")
    installed_version = json.loads(installed_tool_map.read_bytes())["version"]
    require(result.get("tool_map_version") == installed_version, "installed tool map version differs")
    return installed_digest


def browser_discovery_failure(reply, host=None):
    names = {"brave-browser", "chromium", "chromium-browser", "firefox",
             "google-chrome", "google-chrome-stable", "opera"}
    reasons = {"not_found", "outside_roots", "launcher_identity_mismatch",
               "sandbox_or_userns_unavailable", "wrong_owner_or_mode"}
    entries = [f"{row['name']}: {row['reason']}" for row in (reply.get("result") or {}).get("rejected", [])
               if row.get("name") in names and row.get("reason") in reasons]
    if host is not None:
        try:
            dependencies = json_command(host, "--discover-dependencies", seconds=5)
        except (SmokeError, OSError, ValueError, subprocess.TimeoutExpired):
            dependencies = None
        chrome = dependencies.get("chrome") if isinstance(dependencies, dict) else None
        detail = chrome.get("detail") if isinstance(chrome, dict) else None
        if isinstance(detail, str) and re.fullmatch(
            r"wrong_owner_or_mode: /(?:opt(?:/google(?:/chrome(?:/google-chrome|/chrome)?)?)?)?"
            r" uid=[0-9]+ mode=[0-7]{4}", detail
        ):
            entries.append(f"Chrome package: {detail}")
    return "MCP did not discover a browser with owned input" + (" (" + ", ".join(entries) + ")" if entries else "")


def parity_case(entry, rpc, inputs, report, data, installed_tool_map):
    tools = rpc.initialize(inputs)
    with case(report, "installed-D-parity", "ordered tools, descriptions and schemas match tool-map.v1.json") as row:
        errors = tool_errors(expected_tools(data, "D"), tools)
        require(not errors, "; ".join(errors))
        row["actual_readback_digest"] = canonical_sha256(tools)
    with case(report, "propose-forms", "compact discovery and dispatch reject mixed propose fields") as row:
        from jsonschema import Draft202012Validator

        schema = next(tool["inputSchema"] for tool in tools if tool["name"] == "standpoint_propose")
        require(all("properties" not in form for form in schema["oneOf"]),
                "propose variants repeat property definitions")
        validator = Draft202012Validator(schema)
        modern = dict(request_id=token_hex(12), dry_run=False, context="a" * 43,
                      action=dict(kind="click", target="target"), timeout_ms=100, successor_include=[])
        mixed = modern | {"session_id": "session"}
        require(validator.is_valid(modern) and not validator.is_valid(mixed),
                "propose discovery did not distinguish modern and mixed fields")
        refusal = rpc.rpc("tools/call", dict(name="standpoint_propose", arguments=mixed), error=-32602)
        require(refusal["data"]["path"] == "/context" and refusal["data"]["reason"] == "mixed_forms",
                "MCP did not identify the mixed proposal fields")
        row["refusal"] = refusal["data"]["reason"]
        row["dispatch_count"] = 0
    with case(report, "raw-mcp-parity", "raw and MCP agree on discovery, valid aliases and refused arguments") as row:
        with mcp(*entry, "control", "--runs", RUNS) as raw:
            def raw_call(op, args, request_id):
                return raw.exchange(dict(verb=op, request=dict(schema="standpoint.control.req/v1", op=op,
                    request_id=request_id, args=args, context={}, dry_run=False)))

            def parity_reply(payload, operation, label):
                reply = reply_without_timing(payload, label).copy()
                # The two CLI processes authenticate as separate principals, each bound into its digest.
                request_digest = reply.pop("effective_request_sha256", None)
                require(isinstance(request_digest, str) and re.fullmatch(r"[0-9a-f]{64}", request_digest),
                        f"{label}: invalid effective request digest")
                if operation == "capabilities":
                    check_compact_capabilities(payload, installed_tool_map)
                    result = reply["result"]
                    calibration = {key: value for key, value in result["host_calibration"].items()
                                   if key not in {"scale", "probe_ms"}}
                    reply = reply | {"result": result | {"host_calibration": calibration}}
                return reply

            for operation, op, args in (
                ("capabilities", "standpoint.capabilities", {}),
                ("launch_list", "standpoint.launch.list", {"kind": "program", "query": "gedit"}),
                ("launch_list", "standpoint.launch.list", {"kind": "browser"}),
                ("launch_list", "standpoint.launch.list", {"kind": "vm"}),
                ("session_list", "standpoint.session.list", {}),
                ("wait_verify", "standpoint.wait_verify", {"original_request_id": token_hex(12)}),
            ):
                request_id = token_hex(12)
                reply, _ = rpc.call(operation, request_id=request_id, **args)
                expected = parity_reply(reply, operation, f"MCP {operation}")
                for name in (op, *data["operations"][op]["aliases"]):
                    observed = raw_call(name, args, request_id)
                    require(parity_reply(observed, operation, f"raw {name}") == expected,
                            f"raw/MCP reply differs for {name}")
                if operation == "capabilities":
                    row["actual_readback_digest"] = check_compact_capabilities(reply, installed_tool_map)
                elif args.get("kind") == "program":
                    require(reply["ok"] and any(item["name"] == "gedit" for item in reply["result"]["candidates"]),
                            "MCP did not discover gedit")
                elif args.get("kind") == "browser":
                    if not reply["ok"] or not any("type" in item["capabilities"]
                                                  for item in reply["result"]["candidates"]):
                        raise SmokeError(browser_discovery_failure(reply, Path(entry[0]).with_name("standpoint-host")))
                elif args.get("kind") == "vm":
                    require(reply["ok"] and isinstance(reply["result"]["candidates"], list),
                            "MCP could not reach the VM discovery handler")
                elif operation == "session_list":
                    require(reply["ok"], "MCP could not reach session list")
                else:
                    require(not reply["ok"], "unknown request ID returned a terminal")
            valid = {"request_id": token_hex(12), "dry_run": False}
            extra = token_hex(12)
            params = dict(name="standpoint_launch_list", arguments=valid | {"kind": "program", "extra": extra})
            refused = rpc.rpc("tools/call", params, error=-32602)
            require(refused["data"]["reason"] == "unexpected_property" and extra not in json.dumps(refused),
                    "MCP did not sanitize the extra-field diagnostic")
            missing = rpc.rpc("tools/call", dict(name="standpoint_launch_list", arguments=valid), error=-32602)
            require(missing["data"]["path"] == "/kind" and missing["data"]["reason"] == "required",
                    "MCP did not identify the missing kind")
            require(raw_call("standpoint.launch.list", {"kind": "program", "extra": extra}, valid["request_id"])
                    == {"error": -32602}, "raw accepted fields forbidden by MCP")
            rpc.rpc("tools/call", dict(name="standpoint_unregistered", arguments=valid), error=-32601)
            require(raw_call("standpoint.unregistered", {}, valid["request_id"]) == {"error": -32601},
                    "raw accepted an unregistered operation")
        row["dispatch_count"] = 0


def gui_cases(entry, inputs, report, installed_tool_map):
    data = json.loads((SOURCE / "contracts/tool-map.v1.json").read_bytes())
    with mcp(*entry, "mcp", "--runs", RUNS) as rpc:
        parity_case(entry, rpc, inputs, report, data, installed_tool_map)
        browser_case(rpc, inputs, report)
        if not inputs["inject_failure"]:
            editor_case(rpc, inputs, report)
            visual_case(entry[0], rpc, inputs, report)
            visual_case(entry[0], rpc, inputs, report, browser=True)
    if not inputs["inject_failure"]:
        catalog = json.loads((SOURCE / "profiles/public/tasks.json").read_bytes())
        task, = [item["text"] for item in catalog["tasks"] if item["id"] == "P1"]
        for viewer, profile in (("none", "P"), ("private", "P-viewer")):
            with case(report, f"installed-{profile}-parity", "task-bound CLI selects the expected viewer manifest"):
                with mcp(*entry, "mcp", task, "--viewer", viewer, "--runs", RUNS) as rpc:
                    errors = tool_errors(expected_tools(data, profile), rpc.initialize(inputs))
                    require(not errors, "; ".join(errors))
        clone_cases(entry, inputs, report)


def guest_state(serial, tick=-1):
    states = [tuple(map(int, line.split()[1:])) for line in serial.read_bytes().split(b"\n")[:-1]
              if line.startswith(b"V-GUEST ")] if serial.is_file() else []
    return states[-1] if states and len(states[-1]) >= 8 and states[-1][0] > tick else None


GUEST_CROP = (40, 40, 56, 56)
GUEST_REGION = dict(x=40, y=40, w=16, h=16)


def guest_point(python, frame, content):
    view = pixels(python, image_bytes(content), frame, "ee5522", GUEST_CROP)
    require(view["box"] is not None, "approved guest fixture did not publish its click target")
    left, top, right, bottom = view["box"]
    return (left + right) // 2, (top + bottom) // 2, view["crop_sha256"]


def guest_readback(python, serial, prior, successor, content, expected, row):
    def buttons():
        after = guest_state(serial, prior[0])
        return after if after and after[4] > prior[4] and after[7] > prior[7] else None

    after = until(buttons, "guest did not report both button edges")
    require((after[4] - prior[4], after[7] - prior[7]) == (1, 1),
            "independent guest button counters differ")
    updated = pixels(python, image_bytes(content), successor, "ee5522", GUEST_CROP)
    require(updated["crop_sha256"] == expected, "guest raster did not join the effect")
    row["actual_readback_digest"] = canonical_sha256({"guest": after, "crop": expected})
    row["vision"]["first_try_pixel_click"] = metric(1, 1)


def guest_click(python, rpc, serial, row):
    status, _ = rpc.expect("endpoint_status", endpoint=True, code=None)
    frame, content = rpc.expect("endpoint_observe", endpoint=True, code=None)
    x, y, prior_digest = guest_point(python, frame, content)
    prior = until(lambda: guest_state(serial), "independent guest serial readback absent")
    live = status["live"]
    decision = dict(schema="cu.action/v1", observation="guest", confidence=1.0, need_reasoning=None,
                    action=dict(kind="guest_click", x=x, y=y, keysym=None,
                                text=None, ms=None, element_id=None, mark_id=None),
                    expectation=dict(kind="changed_region", region=GUEST_REGION))
    body = dict(run=live["run"], proposal_id=token_hex(24), host=status["host"], session=live["session"],
                frame=frame["frame_id"], target=frame["guest"]["target"], decision=decision)
    row["stage"] = "guest-click"
    row["vision"] = {"first_try_pixel_click": metric(0, 1)}
    reply, _ = rpc.expect("endpoint_propose", endpoint=True, code=None, proposal=body)
    row["dispatch_count"] = reply["terminal"]["dispatch_count"]
    terminal = reply["terminal"]
    joined, _ = rpc.expect("endpoint_rejoin", endpoint=True, code=None, proposal=body)
    require(terminal == joined["terminal"] and terminal["status"] == "settled" and row["dispatch_count"] == 1
            and terminal["before"]["sha256"] == prior_digest
            and terminal["effect"]["sha256"] != prior_digest, "guest click did not prove one settled dispatch")
    successor, content = rpc.expect("endpoint_observe", endpoint=True, code=None)
    guest_readback(python, serial, prior, successor, content, terminal["effect"]["sha256"], row)


def vm_argv(inputs, acceleration, serial_path):
    arch = platform.machine()
    require(arch in {"aarch64", "x86_64"}, "no QEMU machine for this host architecture")
    machine, serial = ("virt", "ttyAMA0") if arch == "aarch64" else ("q35", "ttyS0")
    return [inputs["qemu"], "-machine", machine, "-accel", acceleration,
            "-cpu", "host" if acceleration == "kvm" else "max", "-m", "512", "-nodefaults",
            "-kernel", inputs["vm_kernel"], "-initrd", inputs["vm_initrd"],
            "-append", f"console=tty0 console={serial} fbcon=nodefer video=Virtual-1:1280x800@60 quiet rdinit=/init",
            "-device", "virtio-gpu-pci,xres=1280,yres=800", "-device", "virtio-keyboard-pci",
            "-device", "virtio-tablet-pci", "-nic", "none", "-monitor", "none", "-serial", f"file:{serial_path}"]


def prepared_guest(entry, inputs, report, acceleration):
    with case(report, "installed-D-guest", "task-free MCP discovers, clicks and closes its prepared guest") as row:
        vm = SEAT / "vm"
        serial = vm / "prepared-serial.log"
        registry = Path(os.environ["XDG_CONFIG_HOME"]) / "standpoint/vms"
        registry.mkdir(mode=0o700, parents=True, exist_ok=True)
        viewer, origin = (inputs[name] for name in ("vm_viewer", "vm_viewer_origin"))
        record = dict(schema="standpoint.prepared-vm/v1", id="smoke", label="Smoke guest", revision=1,
                      launch=dict(mode="supervised", sha256=digest(Path(inputs["qemu"])),
                                  argv=[*vm_argv(inputs, acceleration, serial), "-display", "none",
                                        "-vnc", "unix:{console}"]),
                      assets=[dict(path=inputs[name], sha256=digest(Path(inputs[name])))
                              for name in ("vm_kernel", "vm_initrd")],
                      console=dict(kind="vnc", socket_template=str(vm / "{preparation_id}.sock")),
                      readiness=dict(kind="launcher_receipt", timeout_ms=20000),
                      viewer=dict(kind="remote-viewer", path=viewer, sha256=digest(Path(viewer)),
                                  origin_record=origin, origin_sha256=digest(Path(origin))))
        runtime = {field: [inputs[name]] if name in inputs else [] for field, name in
                   (("library_dirs", "vm_viewer_libraries"), ("data_dirs", "vm_viewer_data"))}
        if any(runtime.values()):
            rows = [(f"{field}/{index}/{path.relative_to(root).as_posix()}", digest(path))
                    for field, roots in runtime.items() for index, value in enumerate(roots)
                    for root in (Path(value),) for path in root.rglob("*") if path.is_file()]
            manifest = json.dumps(sorted(rows), ensure_ascii=True, separators=(",", ":")).encode("ascii")
            record["viewer"]["runtime"] = runtime | {"manifest_sha256": sha256(manifest).hexdigest()}
        record["digest"] = canonical_sha256(record)
        (registry / "smoke.json").write_text(json.dumps(record))
        with mcp(*entry, "mcp", "--runs", RUNS) as rpc:
            rpc.initialize(inputs)
            row["stage"] = "discovery"
            candidates, _ = rpc.expect("launch_list", kind="vm", query=record["label"])
            candidate, = candidates["candidates"]
            require(candidate["digest"] == record["digest"], "VM discovery did not return the registered guest")
            row["stage"] = "open"
            session = Session(rpc, dict(kind="vm", preparation_id=candidate["preparation_id"],
                                        revision=str(candidate["revision"])), inputs)
            try:
                row["stage"] = "guest-click"
                prior = until(lambda: guest_state(serial), "independent guest serial readback absent")
                seen, content = rpc.expect("observe", **session.context, include=["image", "targets"])
                require(seen["frame"]["coordinate_space"] == "guest"
                        and "guest_click" in seen["capabilities"]["actions"], "prepared guest input is unavailable")
                x, y, before = guest_point(entry[0], seen["frame"], content)
                row["vision"] = {"first_try_pixel_click": metric(0, 1)}
                settled = session.propose(seen, "guest_click", x=x, y=y, region=GUEST_REGION)
                effect = settled["effect"]
                require(effect["kind"] == "guest-region-readback" and effect["sha256"] != before,
                        "prepared guest did not prove its declared crop changed")
                row["dispatch_count"] = 1
                successor, content = rpc.expect("observe", **session.context, include=["image"])
                guest_readback(entry[0], serial, prior, successor["frame"], content, effect["sha256"], row)
            finally:
                closed = session.close()
                require(all(closed["vm_cleanup"][key] is True for key in
                            ("endpoint_detached", "owned_objects_absent", "guest_absent", "console_absent")),
                        "prepared guest cleanup is unproved")
                row["cleanup"] = "verified"


def serial_guest(entry, inputs, report, *, firecracker=False):
    suffix = "-firecracker" if firecracker else ""
    with case(report, "installed-D-guest-serial" + suffix,
              "headless MCP settles a guest line and proves teardown") as row:
        missing = inputs["firecracker_missing" if firecracker else "serial_missing"]
        if inputs["skip_vm"] or missing:
            row.update(status="skip", reason=("requested by --skip-vm" if inputs["skip_vm"] else
                                              "missing approved inputs: " + ", ".join(missing)))
            return
        require(entry is not None, "installed MCP is unavailable")
        artifact_names = (("firecracker", "firecracker_kernel", "firecracker_initrd") if firecracker else
                          ("serial_qemu", "serial_kernel", "serial_initrd"))
        binary, kernel, initrd = (inputs[name] for name in artifact_names)
        if firecracker:
            acceleration = "kvm"
            launch_record = dict(backend="firecracker", argv=[binary], kernel=kernel, initrd=initrd)
        else:
            acceleration = ("kvm" if platform.machine() == "aarch64" and os.access("/dev/kvm", os.R_OK | os.W_OK)
                            else "tcg")
            launch_record = dict(argv=[binary, "-accel", acceleration, "-kernel", kernel, "-initrd", initrd])
        launch_record.update(mode="supervised", sha256=digest(Path(binary)))
        row["acceleration"] = acceleration
        registry = Path(os.environ["XDG_CONFIG_HOME"]) / "standpoint/vms"
        registry.mkdir(mode=0o700, parents=True, exist_ok=True)
        preparation = "smoke-serial" + suffix
        record = dict(schema="standpoint.prepared-vm/v1", id=preparation, label="Smoke serial guest" + suffix,
                      revision=1, launch=launch_record,
                      assets=[dict(path=path, sha256=digest(Path(path))) for path in (kernel, initrd)],
                      console=dict(kind="serial", protocol="standpoint-line/v1"),
                      readiness=dict(kind="serial_prompt", timeout_ms=20000))
        record["digest"] = canonical_sha256(record)
        registration = registry / (preparation + ".json")
        fd = os.open(registration, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(record, stream)
        hashes = (launch_record["sha256"], *(asset["sha256"] for asset in record["assets"]))
        report["artifact_digests"].update(zip(artifact_names, hashes))
        launch = dict(kind="vm", preparation_id=record["id"], revision=str(record["revision"]))
        with mcp(*entry, "mcp", "--runs", RUNS) as rpc:
            rpc.initialize(inputs)
            row["stage"] = "discovery"
            candidates, _ = rpc.expect("launch_list", kind="vm", query=record["label"])
            candidate, = candidates["candidates"]
            require(candidate["digest"] == record["digest"] and candidate["console_kind"] == "serial",
                    "serial preparation discovery differs")
            session = Session(rpc, launch, inputs)
            row["stage"] = "serial-line"
            seen = session.observe(lambda value: value.get("text_screen", {}).get("text") == "guest>")
            nonce = token_hex(16)
            session.propose(seen, "type", text="echo " + nonce)
            seen = session.observe(lambda value: "echo " + nonce in value["text_screen"]["text"])
            verified = session.propose(seen, "key", keysym="Enter")
            effect = verified["effect"]
            require(effect["kind"] == "guest-serial-exit" and effect["exit_status"] == 0,
                    "serial Enter did not prove fresh completion")
            row["dispatch_count"] = verified["delivery"]["dispatch_count"]
            seen = session.observe(lambda value: nonce in value["text_screen"]["text"].splitlines())
            session.propose(seen, "type", text="count")
            seen = session.observe(lambda value: value["text_screen"]["text"].splitlines()[-1] == "count")
            session.propose(seen, "key", keysym="Enter")
            readback = session.observe(lambda value: "executions 1" in value["text_screen"]["text"].splitlines())
            row["actual_readback_digest"] = canonical_sha256(readback["text_screen"])
            row["stage"] = "close"
            closed = session.close()
            require(all(closed["vm_cleanup"][key] is True for key in ("guest_absent", "pty_absent",
                                                                      "owned_objects_absent")),
                    "serial VM close did not prove removal")
            if firecracker:
                require(closed["vm_cleanup"]["exit_code"] == 0, "Firecracker guest poweroff did not exit cleanly")
            require(not Path(f"/proc/{session.guest_pid}").exists(), "serial VM launcher survives close")
            row["stage"] = "eof"
            second = Session(rpc, launch, inputs)
        require(not Path(f"/proc/{second.guest_pid}").exists()
                and (registry / ("." + preparation + ".lock")).read_bytes() == b"", "serial VM custody survived EOF")
        row["cleanup"] = "verified"


def vm_case(entry, inputs, report):
    with case(report, "vm", "approved loopback QEMU guest settles a pixel click with serial and raster readback") as row:
        row["stage"] = "assets"
        missing = inputs["vm_missing"]
        if inputs["skip_vm"] or missing:
            reason = "requested by --skip-vm" if inputs["skip_vm"] else "missing approved inputs: " + ", ".join(missing)
            row.update(status="skip", reason=reason)
            report["vm_capability"] = dict(status="skip", acceleration=None, reason=reason)
            return
        require(entry is not None, "the installed VM runtime is unavailable")
        acceleration = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
        report["vm_capability"] = dict(status="available", acceleration=acceleration)
        row["stage"] = "console"
        first = inputs["display_range"].split("-")[0]
        auth = SEAT / "vm.xauth"
        auth.touch(mode=0o600)
        display = f":{first}"
        command("xauth", "-f", auth, input_data=f"add {display} . {token_hex(16)}\n".encode())
        viewer = Path(inputs["vm_viewer"])
        origin = Path(inputs["vm_viewer_origin"])
        host = entry[0].parent / "standpoint-host"
        provenance = ["--viewer", viewer, "--viewer-sha256", digest(viewer),
                      "--viewer-origin", origin, "--viewer-origin-sha256", digest(origin)]
        report["artifact_digests"].update(vm_qemu=digest(Path(inputs["qemu"])),
                                          vm_kernel=digest(Path(inputs["vm_kernel"])),
                                          vm_initrd=digest(Path(inputs["vm_initrd"])),
                                          vm_viewer=digest(viewer), vm_viewer_origin=digest(origin))
        candidate = json_command(host, "--discover-viewer", *provenance, label="VM viewer discovery")
        require(candidate["status"] == "candidate", "VM viewer discovery did not admit the supplied viewer")
        vm = SEAT / "vm"
        vm.mkdir(mode=0o700)
        prepared_guest(entry, inputs, report, acceleration)
        sock = vm / "host.sock"
        bus = os.environ["DBUS_SESSION_BUS_ADDRESS"].removeprefix("unix:path=")
        with ExitStack() as stack:
            xvfb = stack.enter_context(child("Xvfb", display, "-screen", "0", "1280x900x24",
                                             "-auth", auth, "-nolisten", "tcp"))
            until(lambda: Path(f"/tmp/.X11-unix/X{first}").is_socket() and xvfb.poll() is None,
                  "private VM Xvfb did not start")
            guest = stack.enter_context(child(
                *vm_argv(inputs, acceleration, vm / "serial.log"), "-vnc", "127.0.0.1:4"))

            def console_ready():
                try:
                    with socket.create_connection(("127.0.0.1", 5904), timeout=0.25) as peer:
                        return peer.recv(12).startswith(b"RFB ") and guest.poll() is None
                except OSError:
                    return False

            until(console_ready, "QEMU did not provide the loopback VNC console")
            viewer_env = dict(os.environ)
            if "vm_viewer_libraries" in inputs:
                viewer_env["LD_LIBRARY_PATH"] = inputs["vm_viewer_libraries"]
            if "vm_viewer_data" in inputs:
                viewer_env["XDG_DATA_DIRS"] = inputs["vm_viewer_data"] + ":/usr/share"
            resident = stack.enter_context(child(host, "--work-dir", vm, "--socket", sock, *provenance,
                                                 "--viewer-display", display, "--viewer-xauthority", auth,
                                                 "--viewer-bus", bus, env=viewer_env))
            until(lambda: sock.is_socket() and resident.poll() is None, "VM resident did not start")
            endpoint = [*entry, "host", "--socket", sock]
            added = json_command(*endpoint, "endpoint-add", "Smoke VM", "vnc://127.0.0.1:5904",
                                 "--key", token_hex(24), label="VM endpoint add")
            record = added["record"]
            selector = (record["handle"], str(record["revision"]))
            json_command(*endpoint, "endpoint-open", *selector, label="VM endpoint open")
            row["stage"] = "observe"
            try:
                with mcp(*endpoint, "endpoint-mcp", *selector) as rpc:
                    tools = rpc.initialize(inputs)
                    with case(report, "installed-E-parity", "live endpoint tool list matches the map"):
                        data = json.loads((SOURCE / "contracts/tool-map.v1.json").read_bytes())
                        errors = tool_errors(expected_tools(data, "E"), tools)
                        require(not errors, "; ".join(errors))
                    guest_click(entry[0], rpc, vm / "serial.log", row)
                    require(guest.poll() is None, "guest liveness was unproved")
            finally:
                detached = json_command(*endpoint, "endpoint-detach", *selector, label="VM endpoint detach")
                status = json_command(*endpoint, "endpoint-status", *selector, label="VM endpoint status")
                require(detached["detached"] is True and status["live"] is None, "VM detach was unproved")
            row["stage"] = "close"


def process_ids():
    return {entry.name for entry in Path("/proc").iterdir() if entry.name.isdecimal()}


def assert_no_processes(baseline, *, seconds=0):
    reason = "owned processes remained in the private PID namespace"
    if seconds:
        until(lambda: not (process_ids() - baseline), reason, seconds=seconds)
    else:
        require(not (process_ids() - baseline), reason)


def leaked_sockets():
    # Build inputs and recorded evidence are retained. The private runtime must have no live sockets.
    return any(stat.S_ISSOCK(path.lstat().st_mode)
               for path in SEAT.rglob("*") if not path.is_symlink())


def isolated():
    inputs = json.loads((SEAT / "inputs.json").read_bytes())
    report = dict(cases=[], artifact_digests={}, dependency_versions={}, vm_capability=None, killed_runs=[])
    baseline = process_ids()
    entry = None
    try:
        with ExitStack() as stack:
            with case(report, "runtime", "loopback-only network, private D-Bus and installed revision") as row:
                row["stage"] = "isolation"
                require([name for _, name in socket.if_nameindex()] == ["lo"], "network is not loopback-only")
                with socket.socket() as test:
                    test.bind(("127.0.0.1", 0))
                for key in ("XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
                    Path(os.environ[key]).mkdir(mode=0o700)
                RUNS.mkdir(mode=0o700)
                bus = SEAT / "bus"
                daemon = stack.enter_context(child("dbus-daemon", "--session", "--nofork",
                                                    f"--address=unix:path={bus}"))
                until(lambda: bus.is_socket() and daemon.poll() is None, "private D-Bus did not start")
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
                for name, flags in (("cargo", ["--version"]), ("rustc", ["--version"]),
                                    ("gedit", ["--version"]), ("google-chrome", ["--version"]),
                                    ("dbus-daemon", ["--version"])):
                    value = command(name, *flags, seconds=15).decode().splitlines()[0]
                    require(re.fullmatch(r"[a-zA-Z0-9().+ _:-]{1,120}", value), "unexpected dependency version")
                    report["dependency_versions"][name] = value
                # Xvfb -version is unsupported. Read the distribution version where provided.
                if shutil.which("dpkg-query"):
                    value = command("dpkg-query", "-W", "-f=${Version}", "xvfb", seconds=15).decode()
                    if re.fullmatch(r"[0-9A-Za-z.+:~\-]+", value):
                        report["dependency_versions"]["Xvfb"] = value
                entry, installed_tool_map = install(inputs, report, row, stack)
            if entry is not None:
                release_contrast(report)
                contract_cases(entry, report)
                with case(report, "transport", "installed MCP reaches EOF and cleans up its sessions") as transport:
                    transport["stage"] = "stdio"
                    gui_cases(entry, inputs, report, installed_tool_map)
            vm_case(entry, inputs, report)
            serial_guest(entry, inputs, report)
            if "firecracker_missing" in inputs:
                serial_guest(entry, inputs, report, firecracker=True)
    except Exception as error:
        traceback.print_exc(file=sys.stderr)
        with case(report, "teardown", "private install and runtime close") as row:
            raise SmokeError(f"teardown failed ({type(error).__name__})") from error
    finally:
        with case(report, "cleanup", "no owned processes, sockets or displays survive") as row:
            row["stage"] = "inspect"
            assert_no_processes(baseline, seconds=15)
            if RUNS.is_dir():
                assert_no_clones(RUNS)
            require(not leaked_sockets(), "owned sockets remained in the private work directory")
            require(not list(SEAT.glob(".X*-lock")) and not list((SEAT / ".X11-unix").glob("X*")),
                    "an owned display remained after teardown")
            receipts = list(RUNS.glob("*/control-receipt.json"))
            starts = set(p.parent for p in RUNS.glob("*/resident.json"))
            killed = {RUNS / name for name in report["killed_runs"]}
            require(starts - killed <= {path.parent for path in receipts}, "resident close receipt missing")
            for path in receipts:
                closed = json.loads(path.read_bytes())
                require(closed["status"] == "closed" and closed["owned_objects_absent"] is True,
                        "resident close receipt did not prove owned objects absent")
            row["cleanup"] = "verified"
        for item in report["cases"]:
            if item["case"] in {"runtime", "transport", "browser", "stale", "gedit", "vm",
                                "program-visual", "browser-canvas"} and item["status"] != "skip":
                item["cleanup"] = row["cleanup"] or "unproved"
        (SEAT / "report.json").write_text(json.dumps(report))


def cancelled(_signum, _frame):
    raise KeyboardInterrupt


def gate_self_test(*case_names):
    """Run gate contrasts without building or installing Standpoint."""
    from contextlib import redirect_stderr
    from io import StringIO
    import runpy
    import unittest
    from unittest.mock import Mock, patch

    scanner = ROOT / "tools/secret_scan.py"

    class GateTests(unittest.TestCase):
        def test_wait_verify_reply_parity(self):
            with patch.object(sys, "path", [str(ROOT), *sys.path]):
                self.assertEqual(projection_probe(ROOT), [])

        def test_reply_parity_accepts_different_valid_timings(self):
            reply = {"ok": True, "op": "standpoint.session.list", "code": "OK", "result": {"sessions": []}}
            for label, elapsed_ms in (("raw", 2), ("MCP", 1)):
                stage = {"name": "dispatch", "ms": elapsed_ms, "kind": "work"}
                timing = {"total_ms": elapsed_ms + 0.004, "stages": [stage]}
                self.assertEqual(reply_without_timing(reply | {"timing": timing}, label), reply)

        def test_wait_verify_reply_parity_rejects_other_differences(self):
            with patch.object(sys, "path", [str(ROOT), *sys.path]):
                from standpoint import mcp

                project = mcp.project_reply_remedy
                changes = {"ok": True, "op": "standpoint.observe", "code": "OK",
                           "result": {"status": "settled"}, "next_action": "observe",
                           "retryable": None, "evidence": ["different"]}
                for field, value in changes.items():
                    with (self.subTest(field=field),
                          patch.object(mcp, "project_reply_remedy",
                                       side_effect=lambda reply: project(reply) | {field: value}),
                          self.assertRaisesRegex(SmokeError, "same-principal raw/MCP wait alias reply differs")):
                        projection_probe(ROOT)

        def test_wait_verify_reply_parity_rejects_malformed_timing(self):
            with patch.object(sys, "path", [str(ROOT), *sys.path]):
                from standpoint import mcp

                stage = {"name": "poll_wait", "ms": 1, "kind": "wait"}
                malformed = (
                    None,
                    {"total_ms": -1, "stages": []},
                    {"total_ms": 1, "stages": stage},
                    {"total_ms": 1, "stages": [stage | {"ms": -1}]},
                    {"total_ms": 1, "stages": [stage | {"kind": "work"}]},
                    {"total_ms": 2, "stages": [stage, stage]},
                    {"total_ms": 2, "stages": [stage]},
                )
                for timing in malformed:
                    with (self.subTest(timing=timing),
                          patch.object(mcp, "_tool_timing", return_value=timing),
                          self.assertRaisesRegex(SmokeError, "invalid timing")):
                        projection_probe(ROOT)

        def test_program_visual_only_still_acquired_a_display(self):
            opened = {"context": {"display_endpoint": "display:145"}, "state": "VISUAL_ONLY",
                      "limitations": ["ax_witness_unavailable"]}
            rpc = Mock()
            rpc.expect.return_value = opened, []
            rpc.call.return_value = {"ok": True, "code": "OK", "result": opened}, []
            session = Session(rpc, {"kind": "program"}, {"display_range": "140-159"})
            self.assertEqual(session.context, opened["context"])

        def test_program_open_failure_uses_native_display_diagnostic(self):
            with tempfile.TemporaryDirectory() as directory:
                runs = Path(directory)
                rpc = Mock()

                def refused(*_args, **_kwargs):
                    run = runs / "s1"
                    run.mkdir()
                    (run / "control-receipt.json").write_text(json.dumps({"open_attempt": {
                        "detail": "display :145: Xvfb exited with status 37"}}))
                    return {"ok": False, "code": "LAUNCH_FAILED"}, []

                rpc.call.side_effect = refused
                with patch.dict(Session.__init__.__globals__, {"RUNS": runs}):
                    with self.assertRaisesRegex(SmokeError, "140-159.*display :145: Xvfb exited with status 37"):
                        Session(rpc, {"kind": "program"}, {"display_range": "140-159"})

        def test_browser_discovery_reports_native_package_element(self):
            detail = "wrong_owner_or_mode: /opt/google/chrome/chrome uid=0 mode=0775"
            dependencies = {"chrome": {"status": "unavailable", "detail": detail}}
            with patch.dict(browser_discovery_failure.__globals__, {"json_command": Mock(return_value=dependencies)}):
                report = browser_discovery_failure({"result": {"rejected": []}}, "standpoint-host")
            self.assertIn(detail, report)

        def test_browser_discovery_without_host_keeps_typed_refusals(self):
            reply = {"result": {"rejected": [{"name": "google-chrome", "reason": "wrong_owner_or_mode"}]}}
            probe = Mock()
            with patch.dict(browser_discovery_failure.__globals__, json_command=probe):
                report = browser_discovery_failure(reply)
            self.assertEqual(report, "MCP did not discover a browser with owned input "
                                     "(google-chrome: wrong_owner_or_mode)")
            probe.assert_not_called()

        def test_browser_discovery_only_reports_exact_package_metadata(self):
            reply = {"result": {"rejected": [{"name": "google-chrome", "reason": "wrong_owner_or_mode"}]}}
            baseline = "MCP did not discover a browser with owned input (google-chrome: wrong_owner_or_mode)"
            probe = Mock()
            with patch.dict(browser_discovery_failure.__globals__, json_command=probe):
                for path in ("/", "/opt", "/opt/google", "/opt/google/chrome",
                             "/opt/google/chrome/google-chrome", "/opt/google/chrome/chrome"):
                    detail = f"wrong_owner_or_mode: {path} uid=42 mode=0775"
                    with self.subTest(detail=detail):
                        probe.return_value = {"chrome": {"detail": detail}}
                        report = browser_discovery_failure(reply, "standpoint-host")
                        self.assertIn("google-chrome: wrong_owner_or_mode", report)
                        self.assertIn(f"Chrome package: {detail}", report)
                for suffix in ("/home/private/chrome uid=0 mode=0775", "/root/chrome uid=0 mode=0775",
                               "/opt/other/chrome uid=0 mode=0775",
                               "/opt/google/chrome/chrome-sandbox uid=0 mode=4775",
                               "/opt/google/chrome/chrome uid=-1 mode=0775",
                               "/opt/google/chrome/chrome uid=0 mode=00775",
                               "/opt/google/chrome/chrome uid=0 mode=0785",
                               "/opt/google/chrome/chrome uid=0 mode=0775\n"):
                    with self.subTest(suffix=suffix):
                        probe.return_value = {"chrome": {"detail": f"wrong_owner_or_mode: {suffix}"}}
                        self.assertEqual(browser_discovery_failure(reply, "standpoint-host"), baseline)

        def test_browser_discovery_keeps_typed_refusals_when_probe_fails(self):
            reply = {"result": {"rejected": [{"name": "google-chrome", "reason": "wrong_owner_or_mode"}]}}
            baseline = "MCP did not discover a browser with owned input (google-chrome: wrong_owner_or_mode)"
            errors = (SmokeError("probe exited"), FileNotFoundError("probe missing"),
                      json.JSONDecodeError("invalid probe output", "", 0),
                      subprocess.TimeoutExpired("standpoint-host", 5))
            for error in errors:
                with self.subTest(error=type(error).__name__):
                    probe = Mock(side_effect=error)
                    with patch.dict(browser_discovery_failure.__globals__, json_command=probe):
                        self.assertEqual(browser_discovery_failure(reply, "standpoint-host"), baseline)
                    probe.assert_called_once_with("standpoint-host", "--discover-dependencies", seconds=5)

            for response in (None, [], {"chrome": None}, {"chrome": []}, {"chrome": {"detail": []}}):
                with self.subTest(response=response):
                    probe = Mock(return_value=response)
                    with patch.dict(browser_discovery_failure.__globals__, json_command=probe):
                        self.assertEqual(browser_discovery_failure(reply, "standpoint-host"), baseline)

        def test_preflight_retains_probe_failure_without_running_checkout(self):
            with tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                probe = scratch / "bwrap"
                probe.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\" 'forced namespace denial' >&2\nexit 1\n")
                probe.chmod(0o700)
                env = os.environ | {"PATH": f"{scratch}:{os.environ['PATH']}", "TMPDIR": directory}
                for workdir in ([], ["--workdir", str(scratch / "retained")]):
                    with self.subTest(workdir=workdir):
                        result = subprocess.run([sys.executable, "-IB", __file__, "--skip-vm", *workdir],
                                                env=env, capture_output=True, timeout=30)
                        self.assertEqual(result.returncode, 1, result.stderr.decode())
                        preflight, = [row for row in json.loads(result.stdout)["cases"] if row["case"] != "vm"]
                        self.assertEqual((preflight["case"], preflight["stage"], preflight["status"]),
                                         ("preflight", "namespace", "fail"))
                        self.assertIn("user and network namespaces", preflight["reason"])
                        self.assertIn("sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0", preflight["fix"])
                        self.assertIn("Network isolation is required", preflight["fix"])
                        log = Path(preflight["log_path"])
                        self.assertEqual(log.name, "smoke.log")
                        self.assertEqual(log.parent.parent, Path(workdir[1]) if workdir else scratch)
                        self.assertIn(f"Standpoint smoke diagnostics: {log}", result.stderr.decode())
                        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
                        self.assertTrue({"--unshare-user", "--unshare-net", "forced namespace denial"}
                                        <= set(log.read_text().splitlines()))

        def test_checkout_failure_reports_no_log(self):
            with tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                probe = scratch / "bwrap"
                probe.write_text("#!/bin/sh\nexit 0\n")
                probe.chmod(0o700)
                env = os.environ | {"PATH": f"{scratch}:{os.environ['PATH']}"}
                result = subprocess.run([sys.executable, "-IB", __file__, "--skip-vm",
                                         "--workdir", directory, "--expect-rev", "0" * 40],
                                        env=env, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 1, result.stderr.decode())
                checkout, = [row for row in json.loads(result.stdout)["cases"] if row["case"] == "checkout"]
                self.assertEqual((checkout["stage"], checkout["reason"]), ("revision", "checkout revision mismatch"))
                self.assertIn("Standpoint smoke diagnostics: no log", result.stderr.decode())
                self.assertNotIn("smoke.log", result.stderr.decode())

        def test_tools(self):
            tool_map = runpy.run_path(str(ROOT / "tools/tool_map.py"))
            schema = {"type": "object"}
            variant = dict(description="Resume", input_sha256=tool_map["schema_digest"](schema))
            expected = {"standpoint_session_resume": variant}
            valid = [dict(name="standpoint_session_resume", description="Resume", inputSchema=schema)]
            self.assertEqual(tool_errors(expected, valid), [])
            for changed in ([], [valid[0] | {"description": "Changed"}],
                            [valid[0] | {"inputSchema": {"type": "string"}}], valid * 2):
                with self.subTest(changed=changed):
                    self.assertTrue(tool_errors(expected, changed))
            two = expected | {"standpoint_observe": variant}
            observed = valid + [valid[0] | {"name": "standpoint_observe"}]
            self.assertEqual(tool_errors(two, observed), [])
            self.assertTrue(tool_errors(two, observed[::-1]))

        def test_compact_capabilities(self):
            with tempfile.TemporaryDirectory() as directory:
                tool_map = Path(directory) / "tool-map.v1.json"
                version = "standpoint.tool-map/v1"
                packed = json.dumps({"version": version}).encode()
                installed = packed + b"\n"
                tool_map.write_bytes(installed)
                expected = sha256(installed).hexdigest()
                calibration = dict(status="calibrated", reason=None, scale=1.25, probe_ms=32.0,
                                   reference_id="fixture")
                result = dict(async_sessions=True, tool_map_sha256=expected, tool_map_version=version,
                              host_calibration=calibration)
                reply = dict(ok=True, result=result)

                self.assertEqual(check_compact_capabilities(reply, tool_map), expected)
                for changed, reason in (
                    ({"tool_map_sha256": sha256(packed).hexdigest()}, "digest differs"),
                    ({"tools": [dict(name="standpoint_capabilities")]}, "includes tools"),
                    ({"tool_map_version": "other"}, "version differs"),
                    ({"async_sessions": 1}, "async sessions"),
                    ({"host_calibration": None}, "host_calibration"),
                    ({"host_calibration": dict(calibration, scale=True)}, "host_calibration"),
                    ({"host_calibration": dict(calibration, scale=2.5)}, "host_calibration"),
                    ({"host_calibration": dict(calibration, probe_ms=-1)}, "host_calibration"),
                    ({"host_calibration": dict(calibration, reference_id=None)}, "host_calibration"),
                    ({"host_calibration": dict(calibration, status="uncalibrated", reason="incomplete")},
                     "host_calibration"),
                ):
                    with self.subTest(changed=changed), self.assertRaisesRegex(SmokeError, reason):
                        check_compact_capabilities(reply | {"result": result | changed}, tool_map)

        def test_hidden_native_gesture(self):
            data = json.loads((ROOT / "contracts/tool-map.v1.json").read_bytes())
            action = (ROOT / "src/action.rs").read_text()
            authority = (ROOT / "src/authority.rs").read_text()
            errors = native_errors(ROOT, data, action, authority)
            self.assertEqual(errors, [])
            changed = authority.replace("enum Gesture {", "enum Gesture {\n    UnmappedGesture(i16),", 1)
            self.assertNotEqual(changed, authority)
            self.assertIn("unmapped native capability: visual:UnmappedGesture",
                          native_errors(ROOT, data, action, changed))
            for row in data["operations"].values():
                for item in row.get("actions", ()):
                    if "visual:Click" in item["native"]:
                        item["native"].remove("visual:Click")
            self.assertIn("unmapped native capability: visual:Click", native_errors(ROOT, data, action, authority))

        def test_live_description_drift(self):
            generator = runpy.run_path(str(ROOT / "tools/tool_map.py"))
            data = generator["load_map"]()
            with patch.object(sys, "path", [str(ROOT), *sys.path]):
                tools, *_ = generator["runtime_surface"]()[0]["D"]
            expected = expected_tools(data, "D")
            self.assertEqual(tool_errors(expected, tools), [])
            changed = [tools[0] | {"description": tools[0]["description"] + " Changed."}, *tools[1:]]
            self.assertEqual(tool_errors(expected, changed), [f"{tools[0]['name']}: description differs"])

        def test_docs(self):
            generator = runpy.run_path(str(ROOT / "tools/tool_map.py"))
            data = generator["load_map"]()
            for kind, filename in (("map", "MAP.md"), ("runbook", "docs/RUNBOOK.md")):
                section = generator["project"](data, kind, None)
                text = (ROOT / filename).read_text()
                self.assertTrue(exact_projection(text, section))
                self.assertFalse(exact_projection(text.replace(section, section.replace("|", "/", 1)), section))

        def test_artifacts(self):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.assertEqual(scan_artifacts(scanner, root), [])
                for name, value in (("trace.log", "Bearer " + token_hex(16)), ("Cookies", "")):
                    path = root / name
                    path.write_text(value)
                    with self.subTest(name=name):
                        self.assertTrue(scan_artifacts(scanner, root))
                    path.unlink()
                with ZipFile(root / "fixture.whl", "w") as archive:
                    archive.writestr("nested/Cookies", "")
                self.assertTrue(scan_artifacts(scanner, root, wheels=True))

        def test_dependency_cache_exclusions(self):
            with tempfile.TemporaryDirectory() as directory:
                parent = Path(directory)
                root = parent / "sp-fixture0"
                root.mkdir()
                (root / "smoke.log").touch()
                value = "Bearer " + token_hex(16)
                for name in ("c/registry/src", ".cargo/registry/cache", "vendor", "s/vendor"):
                    cache = root / name
                    cache.mkdir(parents=True)
                    (cache / "fixture.log").write_text(value)
                self.assertEqual(scan_artifacts(scanner, root), [])
                self.assertEqual(scan_artifacts(scanner, parent), [])
                for name in ("c/credentials.log", "r/vendor/trace.log", "vendor-copy/trace.log"):
                    evidence = root / name
                    evidence.parent.mkdir(parents=True, exist_ok=True)
                    evidence.write_text(value)
                    self.assertEqual(scan_artifacts(scanner, root), [{"path": name, "pattern": "bearer_token"}])
                    self.assertEqual(scan_artifacts(scanner, parent),
                                     [{"path": f"{root.name}/{name}", "pattern": "bearer_token"}])
                    evidence.unlink()
                unrelated = parent / "sp-unmarked/vendor/trace.log"
                unrelated.parent.mkdir(parents=True)
                unrelated.write_text(value)
                self.assertEqual(scan_artifacts(scanner, parent),
                                 [{"path": "sp-unmarked/vendor/trace.log", "pattern": "bearer_token"}])

        def test_generated_profile_removed_after_clone_failure(self):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                witnessed = []

                def failing_child(*args, **kwargs):
                    source, = root.glob("generated-chrome-source*")
                    self.assertTrue((source / "Local State").is_file())
                    self.assertTrue((source / "Default/Preferences").is_file())
                    witnessed.append(source)
                    raise SmokeError("injected clone failure")

                report = {"cases": []}
                with patch.dict(clone_cases.__globals__, SEAT=root, child=failing_child):
                    clone_cases((sys.executable,), {}, report)
                self.assertEqual([row["reason"] for row in report["cases"]], ["injected clone failure"] * 3)
                self.assertEqual(len(set(witnessed)), 1)
                self.assertEqual(list(root.iterdir()), [])

        def test_scan_run_selects_scanner(self):
            with tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                for name in ("smoke.log", "report.json"):
                    (work / name).write_text("{}")
                staged = work / "s/tools/secret_scan.py"

                def scan(path, retained):
                    self.assertEqual({file.name for file in retained.iterdir()}, {"smoke.log", "report.json"})
                    return []

                with patch.dict(scan_run.__globals__, scan_artifacts=Mock(side_effect=scan)) as namespace:
                    for expected in (scanner, staged):
                        if expected == staged:
                            staged.parent.mkdir(parents=True)
                            staged.touch()
                        report = {"cases": []}
                        scan_run(work, report)
                        self.assertEqual(report["cases"][0]["status"], "pass")
                        self.assertEqual(namespace["scan_artifacts"].call_args.args[0], expected)

        def test_scan_run_rejects_evidence_links(self):
            with tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                target = work / "ordinary"
                target.touch()
                for name in ("smoke.log", "report.json"):
                    for destination in (target, work / "missing"):
                        with self.subTest(name=name, destination=destination.name):
                            artifact = work / name
                            artifact.symlink_to(destination)
                            report = {"cases": []}
                            scan_run(work, report)
                            artifact.unlink()
                            row, = report["cases"]
                            self.assertEqual(row["status"], "fail")
                            self.assertEqual(row["reason"], "invalid smoke evidence file")

        def test_contract_cases_isolate_schema_dependency(self):
            probe = Mock(return_value=[])
            native = Mock(return_value=[])
            for package, status in ((Mock(__file__="/fixture/jsonschema/__init__.py"), "pass"), (None, "fail")):
                with self.subTest(status=status), patch.dict(sys.modules, jsonschema=package), redirect_stderr(StringIO()):
                    report = {"cases": []}
                    with patch.dict(contract_cases.__globals__, SOURCE=ROOT, native_errors=native, json_command=probe):
                        contract_cases((Path(sys.executable),), report)
                    self.assertEqual([(row["case"], row["status"]) for row in report["cases"]],
                                     [("native-parity", "pass"), ("source-parity", status),
                                      ("installed-registry-parity", status)])
                    if package is None:
                        self.assertTrue(all(row["reason"] == "ModuleNotFoundError" for row in report["cases"][1:]))
            self.assertEqual(native.call_count, 2)
            self.assertEqual(probe.call_count, 2)

        def canvas(self, targets, *, browser=True, ocr_text="COLOR", atspi=False):
            png = b"canvas"
            seen = dict(capabilities=dict(atspi=atspi, actions=[]), targets=targets,
                        image={"sha256": sha256(png).hexdigest()}, frame={},
                        ocr={"status": "unavailable"} if ocr_text is None else dict(status="available", text=ocr_text))
            rpc = Mock()
            rpc.expect.return_value = (seen, None)
            session = Mock(context={})
            report = {"cases": []}
            with tempfile.TemporaryDirectory() as directory, patch.dict(
                visual_case.__globals__, SEAT=Path(directory), Session=Mock(return_value=session),
                page=lambda _: nullcontext(("http://fixture/", lambda: [True])),
                image_bytes=lambda _: png, pixels=lambda *_: {"box": (0, 0, 20, 20)},
            ), patch.object(subprocess, "run", side_effect=SmokeError("canvas metric launched a subprocess")) as process:
                visual_case(sys.executable, rpc, {}, report, browser=browser)
            process.assert_not_called()
            session.propose.assert_not_called()
            session.close.assert_called_once_with()
            row, = report["cases"]
            return row

        def test_canvas_rejects_semantic_targets(self):
            for source in ("atspi", "cdp"):
                with self.subTest(source=source):
                    row = self.canvas([{"source": source}])
                    self.assertEqual((row["stage"], row["status"]), ("grounding", "fail"))
                    self.assertEqual(row["vision"]["ocr_label_accuracy"], metric())
            row = self.canvas([], browser=False, atspi=True)
            self.assertEqual((row["stage"], row["status"]), ("grounding", "fail"))
            self.assertEqual(row["vision"]["ocr_label_accuracy"], metric())
            row = self.canvas([], atspi=True, ocr_text=None)
            self.assertEqual(row["status"], "skip")
            self.assertEqual(row["vision"]["ocr_label_accuracy"], metric())
            mark = dict(source="visual", name="COLOR", box=dict(x=0, y=0, w=20, h=20))
            row = self.canvas([mark], atspi=True, ocr_text=None)
            self.assertEqual(row["status"], "skip")
            self.assertEqual(row["vision"]["ocr_label_accuracy"], metric(1, 1))

        def test_canvas_scores_the_control_label(self):
            mark = dict(source="visual", box=dict(x=0, y=0, w=20, h=20))
            for targets, ocr_text, expected in (
                ([mark | {"name": "  COLOR\n"}], None, metric(1, 1)),
                ([mark | {"name": "WRONG"}], "COLOR", metric(0, 1)),
                ([mark | {"name": ""}], "COLOR", metric(0, 1)),
                ([mark | {"name": ""}], None, metric()),
                ([mark | {"name": "COLOR", "box": dict(x=30, y=0, w=20, h=20)}], "COLOR", metric()),
                ([], "COLOR", metric()),
                ([], None, metric()),
            ):
                with self.subTest(targets=targets, ocr_text=ocr_text):
                    row = self.canvas(targets, ocr_text=ocr_text)
                    self.assertEqual(row["status"], "skip")
                    self.assertEqual(row["vision"]["ocr_label_accuracy"], expected)
            row = self.canvas([mark | {"name": ""}], browser=False, ocr_text="COLOR")
            self.assertEqual(row["vision"]["ocr_label_accuracy"], metric(0, 1))
            for text, expected in (("COLOR", metric(1, 1)), ("Other COLOR", metric(0, 1)), (None, metric())):
                with self.subTest(ocr_text=text):
                    row = self.canvas([], browser=False, ocr_text=text)
                    self.assertEqual(row["vision"]["ocr_label_accuracy"], expected)

        def test_residue(self):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                assert_no_clones(root)
                clone = root / "sp-fixture/host/e-fixture/chrome"
                clone.mkdir(parents=True)
                with self.assertRaisesRegex(SmokeError, "private Chrome clone"):
                    assert_no_clones(root)
            initial = process_ids()
            assert_no_processes(initial)
            with child(sys.executable, "-IB", "-c", "import time; time.sleep(20)") as proc:
                self.assertIn(str(proc.pid), process_ids())
                with self.assertRaisesRegex(SmokeError, "owned processes remained"):
                    assert_no_processes(initial)
            assert_no_processes(initial)

    suite = (unittest.TestSuite(GateTests(name) for name in case_names) if case_names
             else unittest.defaultTestLoader.loadTestsFromTestCase(GateTests))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return int(not result.wasSuccessful())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, help="parent directory for retained private logs and scratch")
    parser.add_argument("--display-range", default="140-159", help="inclusive private display range within 140-159")
    parser.add_argument("--expect-rev", help="require this exact checkout commit")
    parser.add_argument("--source-git", type=Path, help="local Git repository backing an extracted git archive")
    parser.add_argument("--wheelhouse", type=Path, help="offline NumPy and Pillow wheels for the native release route")
    parser.add_argument("--skip-vm", action="store_true")
    for option in ("qemu", "vm-kernel", "vm-initrd", "vm-viewer", "vm-viewer-origin"):
        parser.add_argument("--" + option, type=Path)
    parser.add_argument("--vm-serial-initrd", type=Path, help="approved MVC1 line console initramfs from the lab")
    parser.add_argument("--firecracker", type=Path, help="approved local Firecracker executable")
    parser.add_argument("--firecracker-kernel", type=Path, help="approved Firecracker guest kernel")
    parser.add_argument("--firecracker-initrd", type=Path, help="approved standpoint-line/v1 initramfs for Firecracker")
    parser.add_argument("--vm-viewer-libraries", type=Path, help="directory of approved viewer libraries")
    parser.add_argument("--vm-viewer-data", type=Path, help="directory of approved viewer data")
    parser.add_argument("--inject-failure", action="store_true", help="fail after the browser opens to exercise EOF cleanup")
    args = parser.parse_args()
    report = dict(commit=None, os=platform.system(), arch=platform.machine(),
                  dependency_versions={}, artifact_digests={}, vm_capability=None, cases=[])
    began = time.monotonic()
    signal.signal(signal.SIGTERM, cancelled)
    os.umask(0o077)
    row = None
    try:
        if namespace_preflight(args.workdir, report):
            with case(report, "checkout", "committed source, required dependencies and private loopback runner") as row:
                row["stage"] = "arguments"
                require(re.fullmatch(r"1[45][0-9]-1[45][0-9]", args.display_range)
                        and args.display_range[:3] <= args.display_range[4:], "invalid private --display-range")
                if args.workdir:
                    args.workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
                directory = (nullcontext(tempfile.mkdtemp(prefix="sp-", dir=args.workdir))
                             if args.workdir else tempfile.TemporaryDirectory(prefix="sp-", dir="/tmp"))
                with directory as raw:
                    work = Path(raw).resolve()
                    try:
                        env = make_environment(work)
                        rust = stage_checkout(args, work, env, report, row)
                        run_isolated(args, work, env, report, row, rust)
                    finally:
                        scan_run(work, report)
    except KeyboardInterrupt:
        (row or report["cases"][-1]).update(status="fail", reason="interrupted")
    diagnostics = row or report["cases"][0]
    log_path = diagnostics.pop("log_path", None)
    if log_path and Path(log_path).is_file():
        diagnostics["log_path"] = log_path
        print(f"Standpoint smoke diagnostics: {log_path}", file=sys.stderr)
    elif diagnostics["status"] == "fail":
        reason = diagnostics["reason"]
        if diagnostics["stage"] == "runner" and not args.workdir:
            reason = f"{reason}. Runner output is temporary without --workdir"
        print(f"Standpoint smoke diagnostics: no log was retained ({reason})", file=sys.stderr)
    report["duration_ms"] = elapsed(began)
    if report["vm_capability"] is None:
        report["vm_capability"] = dict(status="skip", acceleration=None, reason="VM case unavailable")
        if not any(row["case"] == "vm" for row in report["cases"]):
            vm = fresh_case("vm", "approved local QEMU inputs")
            vm.update(status="skip", stage="assets", reason="required setup did not complete", duration_ms=0)
            report["cases"].append(vm)
    print(json.dumps(report, sort_keys=True))
    return int(any(row["status"] == "fail" for row in report["cases"]))


if __name__ == "__main__":
    sys.exit(main())
