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
PAGE = b"""<!doctype html><meta charset="utf-8"><title>Standpoint smoke</title>
<style>body { margin: 60px; font: 28px sans-serif } input { font: inherit }</style>
<label>Smoke field <input id="field" autocomplete="off"></label>
<script>
const field = document.getElementById("field");
let clicks = 0, inputs = 0;
const events = [];
const geometry = () => ({screenX, screenY, outerWidth, outerHeight, innerWidth, innerHeight,
                         devicePixelRatio, focused: document.hasFocus()});
const rendererStarted = performance.now();
let rafMs = null;
requestAnimationFrame(() => { rafMs = Math.round(performance.now() - rendererStarted); });
const renderer = () => ({
    visibilityState: document.visibilityState, hidden: document.hidden,
    raf_fired: rafMs !== null, raf_ms: rafMs,
    sample_ms: Math.round(performance.now() - rendererStarted),
});
let atClick, atClickRenderer;
function report() {
    const state = {clicks, inputs, value: field.value};
    // Keep typed and stale replay readbacks byte-for-byte comparable.
    if (!inputs) Object.assign(state, {geometry: atClick || geometry(), events,
                                      renderer: atClickRenderer || renderer()});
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
field.addEventListener("click", () => { clicks++; atClickRenderer = renderer(); report(); });
field.addEventListener("input", () => { inputs++; report(); });
setInterval(report, 100);
report();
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
    if "authoring" in tool_map:
        # The extended Lab harness also passes the source document to this oracle.
        generator = runpy.run_path(str(ROOT / "tools/tool_map.py"))
        tool_map = generator["expand_map"](tool_map)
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


def nested_view_contract(reply, label):
    """Validate a nested open or propose view in place, together with the reply that binds it."""
    result = reply.get("result")
    if not isinstance(result, dict) or "observation" not in result:
        return reply
    view = result["observation"]

    from jsonschema import Draft202012Validator

    contracts = ROOT / "contracts"
    names = ("control-v2", "launch-v1", "observation-v1", "decision-v1", "timing-v1")
    documents = {(contracts / f"{name}.schema.json").as_uri(): json.loads(
        (contracts / f"{name}.schema.json").read_bytes()) for name in names}
    control, observation = (contracts / "control-v2.schema.json").as_uri(), (
        contracts / "observation-v1.schema.json").as_uri()
    schemas = ({"$ref": f"{observation}#/$defs/NestedObservation"}, {"$ref": f"{control}#/$defs/Reply"})
    try:
        from referencing import Registry, Resource
    except ImportError:
        from jsonschema import RefResolver

        resolver = RefResolver(control, documents[control], store=documents)
        view_schema, reply_schema = (Draft202012Validator(schema, resolver=resolver) for schema in schemas)
    else:
        registry = Registry().with_resources(
            (uri, Resource.from_contents(document)) for uri, document in documents.items())
        view_schema, reply_schema = (Draft202012Validator(schema, registry=registry) for schema in schemas)
    require(isinstance(view, dict) and view_schema.is_valid(view),
            f"{label}: nested observation differs from NestedObservation")
    require(reply_schema.is_valid(reply), f"{label}: reply with a nested observation differs from Reply")
    return reply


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


def run_isolated(args, work, env, report, row, rust, *, prepare=None):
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
                  release_symbols=args.release_symbols,
                  wheelhouse=mount_input(mounts, args.wheelhouse, "wheelhouse", directory=True))
    runner = "import runpy; runpy.run_path('/tmp/s/.github/standpoint_smoke.py')['isolated']()"
    if prepare is not None:
        runner = prepare(args, inputs, mounts)
    (work / "inputs.json").write_text(json.dumps(inputs))
    # Use the same user namespace mode as preflight. The resident rejects
    # a socket ancestor whose owner is unmapped into the user namespace.
    # Give the resident a process group with an ID visible inside the PID namespace.
    sandbox = [
        "bwrap", "--unshare-user", "--unshare-net", "--unshare-ipc", "--unshare-pid",
        "--new-session", "--die-with-parent",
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
    symbols = ["--symbols"] if inputs.get("release_symbols") else []
    release = json_command(*py, SOURCE / "install/linux/release.py", "--out", out,
                           "--wheelhouse", wheelhouse, *symbols, cwd=SOURCE, label="native and wheel build")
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
    retired = subprocess.run([*entry, "tasks"], cwd=SEAT, capture_output=True, timeout=15)
    require((retired.returncode, retired.stdout, retired.stderr) == (2, b"", b"standpoint: TASKS_RETIRED\n"),
            "installed task catalogue did not report retirement")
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
def mcp(*argv, expected_exit=0, env=None):
    with child(*argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr, env=env) as proc:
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
    result = {key: detail[key] for key in ("stage", "reason", "launch_reason")
              if isinstance(detail.get(key), str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", detail[key])}
    if type(detail.get("exit_status")) is int:
        result["exit_status"] = detail["exit_status"]
    tail = detail.get("child_stderr_tail")
    if isinstance(tail, str) and tail.count("\n") < 3 and len(tail.encode("utf-8", "surrogatepass")) <= 512:
        result["child_stderr_tail"] = tail
    return result


class Session:
    def __init__(self, rpc, launch, inputs, *, report_row=None, **options):
        self.rpc = rpc
        display_range = inputs["display_range"]
        previous_runs = set(RUNS.glob("s*"))
        reply, _ = rpc.call("session_open", launch=launch, pace={"min_interval_ms": 0},
                            risk_ceiling="preparar", **options)
        nested_view_contract(reply, "session_open")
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
        nested_view_contract(reply, f"{kind} propose")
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

    def bounded_ms(value):
        return type(value) in (int, float) and 0 <= value <= 60_000

    result = reply.get("result") or {}
    delivery = result.get("delivery") or {}
    effect = result.get("effect")
    count = delivery.get("dispatch_count")
    detail = reply.get("error_detail") or {}
    reason = delivery.get("reason")
    if not isinstance(reason, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason):
        reason = detail.get("reason") if detail.get("stage") == "browser_input" else None
        if not isinstance(reason, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason):
            reason = None
    diagnostic = {
        "delivery": {
            "status": token(delivery.get("status")),
            "dispatch_count": count if type(count) is int and count in (0, 1) else None,
            "reason": reason,
        },
        "effect": {"kind": token(effect.get("kind")), "status": token(effect.get("status"))} if effect else None,
    }
    trace = {}
    if reason and (rpc := re.search(r"_t([0-9]{1,4})_b([0-9]{1,4})$", reason)):
        trace.update(rpc_elapsed_ms=int(rpc[1]), rpc_remaining_ms=int(rpc[2]))
    timing = reply.get("timing")
    if isinstance(timing, dict):
        total = timing.get("total_ms")
        if bounded_ms(total):
            trace["total_ms"] = total
        stages = timing.get("stages")
        for stage in stages[:24] if isinstance(stages, list) else ():
            if isinstance(stage, dict) and stage.get("name") == "dispatch":
                ms = stage.get("ms")
                if bounded_ms(ms):
                    trace["dispatch_ms"] = ms
                break
    if trace:
        diagnostic["trace"] = trace
    return diagnostic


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
    diagnostic = dict(page_clicks=integer(sample.get("clicks")), target_box=target,
                      frame_size={key: integer(frame.get(key)) for key in ("width", "height")},
                      screen_point=point, geometry=window, events=events)
    renderer = sample.get("renderer", {} if not sample else None)
    if isinstance(renderer, dict):
        visibility = renderer.get("visibilityState")
        trace = {"visibilityState": visibility if visibility in ("visible", "hidden") else None}
        for key in ("hidden", "raf_fired"):
            value = renderer.get(key)
            trace[key] = value if type(value) is bool else None
        for key in ("raf_ms", "sample_ms"):
            value = renderer.get(key)
            trace[key] = value if type(value) in (int, float) and 0 <= value <= 60_000 else None
        diagnostic["renderer"] = trace
    return diagnostic


def browser_host_trace(previous):
    runs = set(RUNS.glob("s*")) - previous
    if len(runs) != 1:
        return None
    run, = runs
    try:
        directory = os.open(run, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open("standpoint-host.log", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    return None
                offset = max(0, info.st_size - 8192)
                os.lseek(fd, offset, os.SEEK_SET)
                lines = os.read(fd, 8192).split(b"\n")
            finally:
                os.close(fd)
        finally:
            os.close(directory)
    except OSError:
        return None
    prefix = b"standpoint-click-trace "
    for line in reversed(lines[int(offset != 0):-1]):
        if line.startswith(prefix):
            try:
                trace = json.loads(line[len(prefix):]) if len(line) <= 2048 else None
            except (ValueError, RecursionError):
                return None
            return browser_host_trace_fields(trace)
    return None


def browser_host_trace_fields(trace):
    if not isinstance(trace, dict):
        return None

    def fields(name, validators):
        group = trace.get(name)
        if not isinstance(group, dict):
            return {}
        return {key: group[key] for key, valid in validators.items()
                if key in group and valid(group[key])}

    def one_of(*choices):
        return lambda value: isinstance(value, str) and value in choices

    def milliseconds(value):
        return type(value) in (int, float) and 0 <= value <= 60_000

    def boolean(value):
        return type(value) is bool

    phases = fields("phases", dict.fromkeys((
        "child_cutoff_ms", "initial_cutoff_ms", "document_ms", "projection_ms", "surface_ms",
        "hover_ms", "arm_ms", "native_start_ms", "native_end_ms", "quiet_start_ms",
        "quiet_end_ms", "move_ms", "move_budget_ms", "move_elapsed_ms", "stability_ms",
    ), milliseconds) | {"move_ack": boolean})
    feature = one_of("enabled", "enabled_on", "enabled_force", "enabled_readback",
                     "disabled_software", "disabled_off", "unavailable_software",
                     "unavailable_off", "disabled", "unavailable", "other")
    gpu = fields("gpu", {
        "compositing": feature, "raster": feature, "software": boolean, "swiftshader": boolean,
        "workarounds": lambda value: type(value) is int and 0 <= value <= 256,
    })
    switches = fields("switches", {
        "gl": one_of("angle", "desktop", "egl", "swiftshader", "disabled", "absent", "other"),
        "angle": one_of("default", "gl", "gles", "vulkan", "swiftshader", "swiftshader-webgl",
                        "null", "absent", "other"),
        "disable_gpu": boolean,
        "unsafe_swiftshader": boolean,
    })
    route = trace.get("route")
    result = {key: fields for key, fields in (("phases", phases), ("gpu", gpu),
                                               ("switches", switches)) if fields}
    if one_of("native", "direct_cdp", "quiet_fallback")(route):
        result["route"] = route
    return result or None


def browser_click_failure(error, diagnostic, host_trace):
    if host_trace:
        diagnostic["host"] = host_trace
    detail = json.dumps(diagnostic)
    if len(error) + 1 + len(detail) > 1024:
        detail = json.dumps(diagnostic, separators=(",", ":"))
    while len(error) + 1 + len(detail) > 1024 and len(diagnostic["events"]) > 1:
        diagnostic["events"].pop(0)
        detail = json.dumps(diagnostic, separators=(",", ":"))
    if host_trace:
        for key in ("frame_size", "screen_point"):
            if len(error) + 1 + len(detail) <= 1024:
                break
            diagnostic.pop(key, None)
            detail = json.dumps(diagnostic, separators=(",", ":"))
    if host_trace and len(error) + 1 + len(detail) > 1024:
        phases = host_trace.get("phases", {})
        for key in ("child_cutoff_ms", "projection_ms", "surface_ms", "arm_ms", "document_ms",
                    "native_start_ms", "native_end_ms", "quiet_start_ms", "quiet_end_ms",
                    "stability_ms"):
            phases.pop(key, None)
            detail = json.dumps(diagnostic, separators=(",", ":"))
            if len(error) + 1 + len(detail) <= 1024:
                break
        for key in ("geometry", "target_box"):
            if len(error) + 1 + len(detail) <= 1024:
                break
            diagnostic.pop(key, None)
            detail = json.dumps(diagnostic, separators=(",", ":"))
    return f"{error} {detail}"


def browser_case(rpc, inputs, report, *, private_entry=None):
    name, expectation = "browser", "fresh browser click and type reach the independent loopback page"
    if private_entry is not None:
        name, expectation = "browser-private-tmpdir", "fresh Chrome uses and cleans its private TMPDIR"
    with case(report, name, expectation) as row, ExitStack() as stack:
        tmpdir = None
        if private_entry is not None:
            path = stack.enter_context(tempfile.TemporaryDirectory(prefix="sp-t-", dir=SEAT))
            tmpdir = Path(path)
            env = os.environ | {"TMPDIR": path}
            rpc = stack.enter_context(mcp(*private_entry, "mcp", "--runs", RUNS, env=env))
            rpc.initialize(inputs)
        with page() as (url, snapshot):
            row["stage"] = "open"
            previous = set(RUNS.glob("s*"))
            try:
                session = Session(rpc, dict(kind="browser", executable="google-chrome", url=url,
                                            profile={"mode": "fresh"}), inputs, report_row=row)
            except SmokeError as error:
                stage = row.get("browser_open", {}).get("stage")
                if stage:
                    raise SmokeError(f"{error} (stage={stage})") from error
                raise
            if inputs["inject_failure"]:
                row["stage"] = "injected-after-open"
                raise SmokeError("injected failure after browser open")
            if tmpdir is not None:
                row["stage"] = "socket"
                run, = set(RUNS.glob("s*")) - previous
                marker, = run.glob("host/e-*/chrome/SingletonSocket")
                socket_path = marker.readlink()
                require(socket_path.is_relative_to(tmpdir) and socket_path.is_socket(),
                        "Chrome singleton socket escaped its private TMPDIR")
            row["stage"] = "click"
            seen = session.observe(lambda event: any("click" in t["actions"] and t["name"] == "Smoke field"
                                                      for t in event["targets"]))
            target, = [t for t in seen["targets"] if t["name"] == "Smoke field" and "click" in t["actions"]]
            try:
                clicked = session.propose(seen, "click", element_id=target["id"], diagnose_click=True)
                require(clicked["delivery"] == {"status": "delivered", "dispatch_count": 1}
                        and clicked["effect"]["kind"] == "structured-field-focus",
                        "browser click did not prove exactly one field-focus action")
            except SmokeError as error:
                samples = snapshot()
                sample = samples[-1] if samples else {}
                diagnostic = browser_page_diagnostic(sample, target["box"], seen["frame"])
                reason = browser_click_failure(str(error), diagnostic, browser_host_trace(previous))
                raise SmokeError(reason) from error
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

            if tmpdir is None:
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
            if tmpdir is not None:
                require(not any(tmpdir.iterdir()), "private TMPDIR retained session objects")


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


def clone_paths(root):
    return [path for path in root.glob("*/host/e-*/*")
            if path.name in {"chrome", "Local State", "Default", ".standpoint-clone-owner.json",
                             ".standpoint-clone-owner.pending"}]


def assert_no_clones(root):
    require(not clone_paths(root), "private Chrome clone or clone ownership marker remained")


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
        require("oneOf" not in schema and {"context", "action"} <= set(schema["required"]),
                "propose discovery lists more than the context and action form")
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
    with case(report, "compact-discovery", "compact capabilities and canonical raw/MCP discovery agree") as row:
        capabilities, _ = rpc.call("capabilities")
        row["actual_readback_digest"] = check_compact_capabilities(capabilities, installed_tool_map)
        with mcp(*entry, "control", "--runs", RUNS) as raw:
            for args in ({"kind": "program", "query": "gedit"}, {"kind": "browser"}):
                request_id = token_hex(12)
                reply, _ = rpc.call("launch_list", request_id=request_id, **args)
                candidates = reply.get("result", {}).get("candidates", [])
                if args["kind"] == "browser":
                    if not reply["ok"] or not any("type" in item["capabilities"] for item in candidates):
                        raise SmokeError(browser_discovery_failure(reply, Path(entry[0]).with_name("standpoint-host")))
                else:
                    require(reply["ok"] and any(item["name"] == "gedit" for item in candidates),
                            "MCP did not discover gedit")
                op = "standpoint.launch.list"
                observed = raw.exchange(dict(verb=op, request=dict(schema="standpoint.control.req/v1", op=op,
                    request_id=request_id, args=args, context={}, dry_run=False)))
                require(reply_without_timing(observed, "raw launch_list")["result"] == reply["result"],
                        "raw/MCP discovery differs")
            valid = {"request_id": token_hex(12), "dry_run": False}
            extra = token_hex(12)
            params = dict(name="standpoint_launch_list", arguments=valid | {"kind": "program", "extra": extra})
            refusal = rpc.rpc("tools/call", params, error=-32602)
            require(refusal["data"]["reason"] == "unexpected_property" and extra not in json.dumps(refusal),
                    "MCP did not sanitize the extra-field diagnostic")
        row["dispatch_count"] = 0


def gui_cases(entry, inputs, report, installed_tool_map):
    generator = runpy.run_path(str(SOURCE / "tools/tool_map.py"))
    expanded = generator["load_map_bytes"]()
    require(installed_tool_map.read_bytes() == expanded, "installed tool map bytes differ from source expansion")
    data = json.loads(expanded)
    with mcp(*entry, "mcp", "--runs", RUNS) as rpc:
        parity_case(entry, rpc, inputs, report, data, installed_tool_map)
        browser_case(rpc, inputs, report)
        if not inputs["inject_failure"]:
            editor_case(rpc, inputs, report)
    if not inputs["inject_failure"]:
        browser_case(None, inputs, report, private_entry=entry)
        provisioned_parity(entry, inputs, report, data)


def provisioned_parity(entry, inputs, report, data):
    # Exercise the installed provisioned transport projections without opening a task.
    script = """
import sys
from pathlib import Path
from unittest.mock import Mock
from standpoint.control import BoundControl
from standpoint.mcp import serve

viewer = sys.argv[2] == "P-viewer"
lane = BoundControl(Path(sys.argv[1]), request=object(), view=Mock() if viewer else None, private_view=viewer)
try:
    serve(lane, sys.stdin.buffer, sys.stdout.buffer)
finally:
    lane.shutdown()
"""
    for profile in ("P", "P-viewer"):
        with case(report, f"installed-{profile}-parity", "installed provisioned MCP tool manifest"):
            with tempfile.TemporaryDirectory(prefix="projection-", dir=RUNS) as state:
                with mcp(*entry[:2], "-c", script, state, profile) as rpc:
                    errors = tool_errors(expected_tools(data, profile), rpc.initialize(inputs))
                    require(not errors, "; ".join(errors))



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


def isolated(acceptance=None, *, extra_cleanup=()):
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
                with case(report, "native-parity", "all native gestures are mapped or deferred with a reason") as row:
                    generator = runpy.run_path(str(SOURCE / "tools/tool_map.py"))
                    tool_map = generator["load_map_bytes"]()
                    errors = native_errors(SOURCE, json.loads(tool_map))
                    require(not errors, "; ".join(errors))
                    row["actual_readback_digest"] = sha256(tool_map).hexdigest()
                with case(report, "transport", "installed MCP reaches EOF and cleans up its sessions") as transport:
                    transport["stage"] = "stdio"
                    gui_cases(entry, inputs, report, installed_tool_map)
                if acceptance is not None:
                    acceptance(entry, inputs, report, installed_tool_map)
            if acceptance is None:
                reason = "requested by --skip-vm" if inputs["skip_vm"] else "extended VM cases run in Lab acceptance"
                for name in ("vm", "installed-D-guest-serial"):
                    with case(report, name, "approved local VM inputs") as row:
                        row.update(status="skip", stage="assets", reason=reason)
                report["vm_capability"] = dict(status="skip", acceleration=None, reason=reason)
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
            if (item["case"] in {"runtime", "transport", "browser", "browser-private-tmpdir", "stale", "gedit",
                                  *extra_cleanup} and item["status"] != "skip"):
                item["cleanup"] = row["cleanup"] or "unproved"
        (SEAT / "report.json").write_text(json.dumps(report))


def cancelled(_signum, _frame):
    raise KeyboardInterrupt


def gate_self_test(*case_names):
    """Run gate contrasts without building or installing Standpoint."""
    import unittest

    scanner = ROOT / "tools/secret_scan.py"

    class GateTests(unittest.TestCase):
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

    suite = (unittest.TestSuite(GateTests(name) for name in case_names) if case_names
             else unittest.defaultTestLoader.loadTestsFromTestCase(GateTests))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return int(not result.wasSuccessful())


def main(argv=None, *, extra_arguments=None, runner=run_isolated):
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "For guest and viewer options, see the Standpoint Lab tests/test_install_acceptance.py "
        "--standalone-smoke PRODUCT --help." if extra_arguments is None else None))
    parser.add_argument("--workdir", type=Path, help="parent directory for retained private logs and scratch")
    parser.add_argument("--display-range", default="140-159", help="inclusive private display range within 140-159")
    parser.add_argument("--expect-rev", help="require this exact checkout commit")
    parser.add_argument("--source-git", type=Path, help="local Git repository backing an extracted git archive")
    parser.add_argument("--wheelhouse", type=Path, help="offline NumPy and Pillow wheels for the native release route")
    parser.add_argument("--skip-vm", action="store_true")
    parser.add_argument("--release-symbols", action="store_true", help="retain optional symbol assets for release staging")
    if extra_arguments is not None:
        extra_arguments(parser)
    parser.add_argument("--inject-failure", action="store_true", help="fail after the browser opens to exercise EOF cleanup")
    args = parser.parse_args(argv)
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
                        runner(args, work, env, report, row, rust)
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
