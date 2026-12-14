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
import traceback


ROOT = Path(__file__).resolve().parents[1]
SEAT = Path("/tmp")
SOURCE = SEAT / "s"
RUNS = SEAT / "r"
REVISION = re.compile(r"[0-9a-f]{40}")
TOOLS = {"git", "cargo", "rustc", "bwrap", "gedit", "Xvfb", "dbus-daemon"}
VM_ASSETS = ("qemu", "vm_kernel", "vm_initrd", "vm_viewer", "vm_viewer_origin")
OPERATIONS = {
    "capabilities", "launch_list", "session_list", "session_open",
    "observe", "propose", "wait_verify", "session_close",
}
PAGE = b"""<!doctype html><meta charset="utf-8"><title>Standpoint smoke</title>
<style>body { margin: 60px; font: 28px sans-serif } input { font: inherit }</style>
<label>Smoke field <input id="field" autocomplete="off"></label>
<script>
const field = document.getElementById("field");
let clicks = 0, inputs = 0;
function report() {
    fetch("/state", { method: "POST", cache: "no-store",
        body: JSON.stringify({clicks, inputs, value: field.value}) }).catch(() => {});
}
field.addEventListener("click", () => { clicks++; report(); });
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
    # Preserve the admitted viewer path because its origin record binds that path.
    if not args.skip_vm and not missing:
        for name, path in supplied.items():
            if name == "vm_viewer":
                viewer = path.resolve(strict=True)
                mounts.extend(("--ro-bind", viewer, viewer))
                inputs[name] = str(viewer)
            else:
                inputs[name] = mount_input(mounts, path, name, executable=name == "qemu")
    (work / "inputs.json").write_text(json.dumps(inputs))
    # A fresh mount root is owned by the namespace user. The resident rejects
    # a socket ancestor whose owner is unmapped into the user namespace.
    sandbox = [
        "bwrap", "--unshare-net", "--unshare-ipc", "--unshare-pid", "--die-with-parent",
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
    if not args.skip_vm and not missing:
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
        proc = subprocess.Popen([*sandbox, *mounts, sys._base_executable, "-IB", "-c", runner],
                                env=runtime_env, cwd=work, stdout=log, stderr=log)
        try:
            require(proc.wait(timeout=1200) == 0, "private runner failed (see smoke.log)")
        finally:
            stop(proc)
    child = json.loads((work / "report.json").read_bytes())
    report["cases"].extend(child["cases"])
    for key in ("artifact_digests", "dependency_versions", "vm_capability"):
        report[key] = child[key]
    row["cleanup"] = "private runner exited"
    row["stage"] = "complete"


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
    report["artifact_digests"].update(wheel=digest(wheel), host=digest(app / "bin/standpoint-host"))
    entry = [app / "bin/python", "-IB", "-m", "standpoint"]
    row["stage"] = "identity"
    command(app / "bin/python", "-IB", *pip, "check", label="installed dependency check")
    command(*entry, "--help", label="installed help")
    command(*entry, "tasks", label="installed tasks")
    bad_cli = subprocess.run([*entry, "--split-unknown-option"], cwd=SEAT, stdout=sys.stderr, timeout=15)
    require(bad_cli.returncode == 2, "installed CLI accepted an unknown option")
    doctor = json_command(*entry, "doctor", "--runs", RUNS, label="installed doctor")
    extension = doctor["extension"]
    require(doctor["runtime"] == "available" and extension["revision"] == inputs["revision"],
            "installed doctor did not verify the checkout revision")
    report["artifact_digests"]["extension"] = extension["sha256"]
    row["actual_readback_digest"] = extension["sha256"]
    versions = "import numpy, PIL, sys; print(sys.version.split()[0], numpy.__version__, PIL.__version__)"
    values = command(app / "bin/python", "-IB", "-c", versions).decode().split()
    report["dependency_versions"].update(zip(("python", "numpy", "pillow"), values))
    return entry


class Rpc:
    def __init__(self, process):
        self.process = process
        self.request = 0

    def rpc(self, method, params):
        self.request += 1
        packet = dict(jsonrpc="2.0", id=self.request, method=method, params=params)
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
        reply = json.loads(line)
        require(reply.get("jsonrpc") == "2.0" and reply.get("id") == self.request
                and "result" in reply, "MCP returned an unbound reply or RPC error")
        return reply["result"]

    def initialize(self):
        initialized = self.rpc("initialize", {"protocolVersion": "2025-06-18"})
        require(initialized["protocolVersion"] == "2025-06-18", "MCP protocol version differs")
        return {row["name"] for row in self.rpc("tools/list", {})["tools"]}

    def call(self, operation, *, endpoint=False, **arguments):
        if not endpoint:
            arguments.update(request_id=token_hex(12), dry_run=False)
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
            print(operation, json.dumps(reply), file=sys.stderr)
            # Do not publish arbitrary server detail or identifiers.
            raise SmokeError(f"{operation} did not return {code}")
        return reply["result"], content


@contextmanager
def mcp(*argv):
    with child(*argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr) as proc:
        try:
            yield Rpc(proc)
        finally:
            proc.stdin.close()
            require(proc.wait(timeout=25) == 0, "installed MCP teardown failed")


class Session:
    def __init__(self, rpc, launch, inputs):
        self.rpc = rpc
        opened, _ = rpc.expect("session_open", launch=launch, pace={"min_interval_ms": 0},
                               risk_ceiling="preparar")
        self.context = opened["context"]
        self.first, self.last = map(int, inputs["display_range"].split("-"))
        endpoint = self.context["display_endpoint"]
        require(opened["state"] == "AGENT" and re.fullmatch(r"display:[1-9][0-9]*", endpoint)
                and self.first <= int(endpoint.split(":")[1]) <= self.last,
                "session did not acquire an owned display in the requested range")
        if launch["kind"] == "browser":
            require(opened["profile_mode"] == "fresh", "browser profile was not freshly allocated")

    def observe(self, predicate):
        def sample():
            seen, _ = self.rpc.expect("observe", **self.context, include=["targets"])
            return seen if predicate(seen) else None

        return until(sample, "expected fresh MCP target was unavailable")

    def propose(self, seen, kind, expected="SETTLED", **slots):
        observation = seen["observation_id"]
        action = dict.fromkeys(("x", "y", "keysym", "ms", "text", "element_id", "mark_id"))
        action.update(kind=kind, **slots)
        decision = dict(schema="cu.action/v1", observation=observation, action=action,
                        expectation=dict(kind="state_change", region=None), confidence=1.0, need_reasoning=None)
        reply, _ = self.rpc.call("propose", **self.context, observation_id=observation, decision=decision)
        if reply.get("code") != expected or reply["ok"] != (expected == "SETTLED"):
            print("propose", json.dumps(reply), file=sys.stderr)
            raise SmokeError(f"{kind} did not return {expected}")
        if expected != "SETTLED":
            return reply
        result = reply["result"]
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


@contextmanager
def page():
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
            self.wfile.write(PAGE)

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


def browser_case(rpc, inputs, report):
    with case(report, "browser", "fresh browser click and type reach the independent loopback page") as row:
        with page() as (url, snapshot):
            row["stage"] = "open"
            session = Session(rpc, dict(kind="browser", executable="google-chrome", url=url,
                                        profile={"mode": "fresh"}), inputs)
            if inputs["inject_failure"]:
                row["stage"] = "injected-after-open"
                raise SmokeError("injected failure after browser open")
            row["stage"] = "click"
            seen = session.observe(lambda event: any("click" in t["actions"] and t["name"] == "Smoke field"
                                                      for t in event["targets"]))
            target, = [t for t in seen["targets"] if t["name"] == "Smoke field" and "click" in t["actions"]]
            session.propose(seen, "click", element_id=target["id"])
            row["stage"] = "type"
            nonce = token_hex(12)
            focused = session.observe(lambda event: any(t["focused"] and "type" in t["actions"]
                                                         for t in event["targets"]))
            session.propose(focused, "type", text=nonce)
            row["dispatch_count"] = 2
            row["stage"] = "page-readback"
            expected = dict(clicks=1, inputs=1, value=nonce)
            observed = until(lambda: next((sample for sample in snapshot() if sample == expected), None),
                             "loopback page did not return the exact typed value")
            row["actual_readback_digest"] = sha256(observed["value"].encode()).hexdigest()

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
        seen = session.observe(lambda event: "type" in event["capabilities"]["actions"])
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


def gui_cases(entry, inputs, report):
    with mcp(*entry, "mcp", "--runs", RUNS) as rpc:
        with case(report, "mcp", "installed initialize, tools/list, capabilities and Program/Browser discovery") as row:
            row["stage"] = "discovery"
            tools = {"standpoint_" + name for name in OPERATIONS}
            require(tools <= rpc.initialize(), "expected MCP tools are missing")
            capabilities, _ = rpc.expect("capabilities")
            require(capabilities["async_sessions"] is True, "MCP session capability is missing")
            programs, _ = rpc.expect("launch_list", kind="program", query="gedit")
            require(any(item["name"] == "gedit" for item in programs["candidates"]), "MCP did not discover gedit")
            private_inventory = SEAT / "empty-chrome-inventory"
            private_inventory.mkdir(mode=0o700)
            browsers, _ = rpc.expect("launch_list", kind="browser", query=str(private_inventory))
            require(any("type" in item["capabilities"] for item in browsers["candidates"]),
                    "MCP did not discover a browser with owned input")
        if row["status"] == "pass":
            browser_case(rpc, inputs, report)
            if not inputs["inject_failure"]:
                editor_case(rpc, inputs, report)


def vm_case(entry, inputs, report):
    with case(report, "vm", "an approved loopback QEMU guest yields an installed MCP console observation") as row:
        row["stage"] = "assets"
        missing = inputs["vm_missing"]
        if inputs["skip_vm"] or missing:
            reason = "requested by --skip-vm" if inputs["skip_vm"] else "missing approved inputs: " + ", ".join(missing)
            row.update(status="skip", reason=reason)
            report["vm_capability"] = dict(status="skip", acceleration=None, reason=reason)
            return
        require(entry is not None, "the installed VM runtime is unavailable")
        arch = platform.machine()
        require(arch in {"aarch64", "x86_64"}, "no QEMU machine for this host architecture")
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
        sock = vm / "host.sock"
        bus = os.environ["DBUS_SESSION_BUS_ADDRESS"].removeprefix("unix:path=")
        with ExitStack() as stack:
            xvfb = stack.enter_context(child("Xvfb", display, "-screen", "0", "1280x900x24",
                                             "-auth", auth, "-nolisten", "tcp"))
            until(lambda: Path(f"/tmp/.X11-unix/X{first}").is_socket() and xvfb.poll() is None,
                  "private VM Xvfb did not start")
            machine, cpu, serial = ("virt", "max", "ttyAMA0") if arch == "aarch64" else ("q35", "max", "ttyS0")
            guest = stack.enter_context(child(
                inputs["qemu"], "-machine", machine, "-accel", acceleration,
                "-cpu", "host" if acceleration == "kvm" else cpu, "-m", "512", "-nodefaults",
                "-kernel", inputs["vm_kernel"], "-initrd", inputs["vm_initrd"],
                "-append", f"console=tty0 console={serial} fbcon=nodefer video=Virtual-1:1280x800@60 quiet rdinit=/init",
                "-device", "virtio-gpu-pci,xres=1280,yres=800", "-device", "virtio-keyboard-pci",
                "-device", "virtio-tablet-pci", "-nic", "none", "-monitor", "none",
                "-serial", f"file:{vm / 'serial.log'}", "-vnc", "127.0.0.1:4"))

            def console_ready():
                try:
                    with socket.create_connection(("127.0.0.1", 5904), timeout=0.25) as peer:
                        return peer.recv(12).startswith(b"RFB ") and guest.poll() is None
                except OSError:
                    return False

            until(console_ready, "QEMU did not provide the loopback VNC console")
            resident = stack.enter_context(child(host, "--work-dir", vm, "--socket", sock, *provenance,
                                                 "--viewer-display", display, "--viewer-xauthority", auth,
                                                 "--viewer-bus", bus))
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
                    require("endpoint_observe" in rpc.initialize(), "VM endpoint observation tool is missing")
                    reply, content = rpc.call("endpoint_observe", endpoint=True)
                    require(reply["ok"] and len(content) == 1 and content[0]["mimeType"] == "image/png",
                            "VM MCP did not provide a guest raster")
                    frame = base64.b64decode(content[0]["data"], validate=True)
                    require(frame.startswith(b"\x89PNG\r\n\x1a\n") and guest.poll() is None,
                            "VM raster or guest liveness was unproved")
                    row["actual_readback_digest"] = sha256(frame).hexdigest()
                    row["dispatch_count"] = 0
            finally:
                detached = json_command(*endpoint, "endpoint-detach", *selector, label="VM endpoint detach")
                status = json_command(*endpoint, "endpoint-status", *selector, label="VM endpoint status")
                require(detached["detached"] is True and status["live"] is None, "VM detach was unproved")
            row["stage"] = "close"


def process_ids():
    return {entry.name for entry in Path("/proc").iterdir() if entry.name.isdecimal()}


def leaked_sockets():
    # Build inputs and recorded evidence are retained. The private runtime must have no live sockets.
    return any(stat.S_ISSOCK(path.lstat().st_mode)
               for path in SEAT.rglob("*") if not path.is_symlink())


def isolated():
    inputs = json.loads((SEAT / "inputs.json").read_bytes())
    report = dict(cases=[], artifact_digests={}, dependency_versions={}, vm_capability=None)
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
                entry = install(inputs, report, row, stack)
            if entry is not None:
                with case(report, "transport", "installed MCP reaches EOF and cleans up its sessions") as transport:
                    transport["stage"] = "stdio"
                    gui_cases(entry, inputs, report)
            vm_case(entry, inputs, report)
    except Exception as error:
        traceback.print_exc(file=sys.stderr)
        with case(report, "teardown", "private install and runtime close") as row:
            raise SmokeError(f"teardown failed ({type(error).__name__})") from error
    finally:
        with case(report, "cleanup", "no owned processes, sockets or displays survive") as row:
            row["stage"] = "inspect"
            until(lambda: not (process_ids() - baseline), "owned processes remained in the private PID namespace")
            require(not leaked_sockets(), "owned sockets remained in the private work directory")
            require(not list(SEAT.glob(".X*-lock")) and not list((SEAT / ".X11-unix").glob("X*")),
                    "an owned display remained after teardown")
            receipts = list(RUNS.glob("*/control-receipt.json"))
            starts = set(p.parent for p in RUNS.glob("*/resident.json"))
            require(starts <= {path.parent for path in receipts}, "resident close receipt missing")
            for path in receipts:
                closed = json.loads(path.read_bytes())
                require(closed["status"] == "closed" and closed["owned_objects_absent"] is True,
                        "resident close receipt did not prove owned objects absent")
            row["cleanup"] = "verified"
        for item in report["cases"]:
            if item["case"] in {"runtime", "transport", "browser", "stale", "gedit", "vm"} and item["status"] != "skip":
                item["cleanup"] = row["cleanup"] or "unproved"
        (SEAT / "report.json").write_text(json.dumps(report))


def cancelled(_signum, _frame):
    raise KeyboardInterrupt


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
    parser.add_argument("--inject-failure", action="store_true", help="fail after the browser opens to exercise EOF cleanup")
    args = parser.parse_args()
    report = dict(commit=None, os=platform.system(), arch=platform.machine(),
                  dependency_versions={}, artifact_digests={}, vm_capability=None, cases=[])
    began = time.monotonic()
    signal.signal(signal.SIGTERM, cancelled)
    os.umask(0o077)
    try:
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
                if args.workdir:
                    print(f"Standpoint smoke diagnostics: {work / 'smoke.log'}", file=sys.stderr)
                env = make_environment(work)
                rust = stage_checkout(args, work, env, report, row)
                run_isolated(args, work, env, report, row, rust)
    except KeyboardInterrupt:
        row.update(status="fail", reason="interrupted")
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
