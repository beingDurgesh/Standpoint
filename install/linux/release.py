"""Build a pinned native release or verify a private MCP installation."""

import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
from secrets import token_hex
import selectors
import shutil
import stat
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory, mkdtemp
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.request import urlopen
from zipfile import ZipFile

_spec = importlib.util.spec_from_file_location("wheel_backend", Path(__file__).with_name("wheel_backend.py"))
wheel_backend = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wheel_backend)


def row(data: bytes, mode: int) -> dict:
    return {"sha256": sha256(data).hexdigest(), "bytes": len(data), "mode": mode}


def _file_row(path: Path) -> dict:
    mode = path.lstat().st_mode
    if not stat.S_ISREG(mode):
        raise ValueError(f"not a regular release file: {path}")
    return row(path.read_bytes(), stat.S_IMODE(mode))


def _native_file_row(path: Path) -> dict:
    mode = path.lstat().st_mode
    if not stat.S_ISREG(mode) or not mode & stat.S_IXUSR:
        raise ValueError(f"not an executable release file: {path}")
    data = path.read_bytes()
    if not data.startswith(b"\x7fELF"):
        raise ValueError(f"not an ELF release file: {path}")
    return row(data, stat.S_IMODE(mode))


def _abi() -> dict:
    platlib = sysconfig.get_path("platlib", scheme="venv", vars={"base": "", "platbase": ""}).lstrip("/")
    return dict(tag=wheel_backend.wheel_tag(), soabi=sysconfig.get_config_var("SOABI"),
                ext_suffix=sysconfig.get_config_var("EXT_SUFFIX"), platlib=platlib)


def _wheel_rows(wheel: Path, abi: dict) -> list[dict]:
    resident = wheel_backend.RESIDENT
    extension = "standpoint/_native" + abi["ext_suffix"]
    files = []
    for name, data, mode in wheel_backend.wheel_members(wheel, abi["tag"], extension):
        path = "bin/standpoint-host" if name == resident else f"{abi['platlib']}/{name}"
        files.append(dict(path=path, row=row(data, mode)))
    return files


def manifest(out: Path, wheel: Path, installer: Path, helper: Path, wheelhouse: Path,
             revision: str, python: Path | None = None) -> Path:
    """Publish the release manifest after resolving its offline wheel closure."""
    current = Path(sys.executable).absolute()
    python = current if python is None else python.absolute()
    interpreter = _file_row(python.resolve(strict=True))
    probe = "import json, runpy, sys; print(json.dumps(runpy.run_path(sys.argv[1])['_abi']()))"
    abi = (_abi() if python == current else json.loads(subprocess.check_output(
        [python, "-IBS", "-c", probe, Path(__file__).resolve()])))
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or wheel.name != f"{wheel_backend.DIST}-{abi['tag']}.whl":
        raise ValueError("invalid revision or product wheel ABI")
    product = {"filename": wheel.name, "row": _file_row(wheel)}
    wheelhouse = wheelhouse.resolve(strict=True)
    out.mkdir(mode=0o700, exist_ok=True)
    result = out / "runtime-manifest.json"
    with TemporaryDirectory(dir=out) as directory:
        scratch = Path(directory)
        subprocess.run([python, "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir",
                        "download", "--quiet", "--no-index", "--only-binary=:all:", "--find-links", wheelhouse,
                        "--dest", scratch, wheel.absolute()], check=True)
        dependencies = []
        for path in sorted(scratch.glob("*.whl")):
            if path.name == wheel.name:
                continue
            pin = _file_row(wheelhouse / path.name)
            if row(path.read_bytes(), pin["mode"]) != pin:
                raise ValueError(f"resolved wheel differs: {path.name}")
            dependencies.append(dict(filename=path.name, row=pin))
        downloaded = scratch / wheel.name
        if (row(downloaded.read_bytes(), product["row"]["mode"]) != product["row"]
                or _file_row(wheel) != product["row"]):
            raise ValueError("product wheel changed during resolution")
        draft = scratch / result.name
        release = dict(schema="standpoint.native-release/v1", revision=revision, arch=os.uname().machine, abi=abi,
                       interpreter=interpreter, installer=_native_file_row(installer), helper=_native_file_row(helper),
                       wheel=product, files=_wheel_rows(downloaded, abi), dependencies=dependencies)
        draft.write_text(json.dumps(release, sort_keys=True) + "\n", encoding="utf-8")
        os.link(draft, result)
    return result


DISPLAY_RANGE = "140-159"
PROTOCOL_VERSION = "2025-06-18"
SMOKE_TOOLS = {"standpoint_session_open", "standpoint_observe", "standpoint_propose",
               "standpoint_wait_verify", "standpoint_session_close"}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _published_assets(arch):
    _require(arch in {"aarch64", "x86_64"}, "unsupported release architecture")
    suffix = "-x86_64" if arch == "x86_64" else ""
    return {"runtime-manifest.json": f"runtime-manifest{suffix}.json",
            "standpoint-install": f"standpoint-install{suffix}",
            "standpoint-viewer": f"standpoint-viewer{suffix}"}


def _published_wheel(payload, arch):
    _require(payload["arch"] == arch, "wrong_release_architecture")
    tag = payload["abi"]["tag"]
    name = payload["wheel"]["filename"]
    _require(re.fullmatch(rf"cp[0-9]+-cp[0-9]+[a-z]*-linux_{arch}", tag)
             and name == f"{wheel_backend.DIST}-{tag}.whl", "wrong_wheel_platform")
    return name


def _fetch_asset(url, path, limit):
    with urlopen(url, timeout=60) as response, path.open("xb") as stream:
        while chunk := response.read(1 << 20):
            limit -= len(chunk)
            _require(limit >= 0, f"release asset exceeds expected size: {path.name}")
            stream.write(chunk)


def _download_release(tag, directory, revision, manifest_pin, installer_pin):
    _require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tag), "invalid release tag")
    arch = os.uname().machine
    assets = _published_assets(arch)
    url = f"{wheel_backend.PROJECT['urls']['Repository']}/releases/download/{tag}"
    directory.mkdir(mode=0o700)
    index = directory / "runtime-manifest.json"
    try:
        _fetch_asset(f"{url}/{assets[index.name]}", index, 4 << 20)
    except HTTPError as error:
        if error.code != 404:
            raise
        error.close()
        directory.rmdir()
        return None
    data = index.read_bytes()
    _require(sha256(data).hexdigest() == manifest_pin, "release_pin_mismatch")
    payload = json.loads(data)
    _require(payload["schema"] == "standpoint.native-release/v1" and payload["revision"] == revision
             and payload["installer"]["sha256"] == installer_pin, "release revision or installer pin differs")
    wheel = _published_wheel(payload, arch)
    assets[wheel] = wheel
    rows = {"standpoint-install": payload["installer"], "standpoint-viewer": payload["helper"],
            wheel: payload["wheel"]["row"]}
    for name, pin in rows.items():
        path = directory / name
        _require(type(pin["bytes"]) is int and pin["bytes"] > 0
                 and type(pin["mode"]) is int and 0 <= pin["mode"] <= 0o777,
                 f"invalid release artifact metadata: {name}")
        _fetch_asset(f"{url}/{assets[name]}", path, pin["bytes"])
        path.chmod(pin["mode"])
        _require(_file_row(path) == pin, f"release artifact differs: {name}")
    return directory


def _stage_x86_release(work, out, revision):
    """Publish the exact artifacts retained by a passing installed smoke."""
    report = json.loads((work / "summary.json").read_bytes())
    cases = {item["case"]: item["status"] for item in report["cases"]}
    _require(report["commit"] == revision and report["arch"] == "x86_64"
             and all(status in {"pass", "skip"} for status in cases.values())
             and all(cases.get(case) == "pass" for case in ("runtime", "transport", "cleanup")),
             "installed smoke did not pass")
    source, = work.glob("sp-*/release")
    index = source / "runtime-manifest.json"
    payload = json.loads(index.read_bytes())
    wheel = _published_wheel(payload, "x86_64")
    _require(payload["revision"] == revision and payload["abi"]["tag"] == "cp312-cp312-linux_x86_64",
             "smoke built a different release revision or wheel ABI")
    checked = {index.name: "manifest", "standpoint-install": "installer",
               "standpoint-viewer": "viewer", wheel: "wheel"}
    digests = {name: _file_row(source / name)["sha256"] for name in checked}
    _require(all(digests[name] == report["artifact_digests"][key] for name, key in checked.items()),
             "release files differ from installed smoke digests")

    def scan(name, data):
        strings = subprocess.run(["strings", "-a"], input=data, capture_output=True, check=True).stdout
        _require(b"/home/" not in strings, f"embedded home path in {name}")

    for name in ("standpoint-install", "standpoint-viewer"):
        scan(name, (source / name).read_bytes())
    with ZipFile(source / wheel) as archive:
        for name in (wheel_backend.RESIDENT, "standpoint/_native" + payload["abi"]["ext_suffix"]):
            scan(name, archive.read(name))

    assets = _published_assets("x86_64") | {wheel: wheel}
    out.mkdir(mode=0o700)
    for name, published in assets.items():
        shutil.copyfile(source / name, out / published)
    (out / "SHA256SUMS-x86_64").write_text(
        "".join(f"{digests[name]}  {published}\n" for name, published in sorted(assets.items())), encoding="ascii")


def _remap_release_paths():
    env = os.environ
    flags = env.get("CARGO_ENCODED_RUSTFLAGS")
    flags = flags.split("\x1f") if flags else env.get("RUSTFLAGS", "").split()
    home = Path.home()
    paths = {Path(env.get("CARGO_HOME", home / ".cargo")).resolve(): "/cargo",
             wheel_backend.ROOT: "/standpoint", home: "/build-home"}
    if "CARGO_TARGET_DIR" in env:
        paths[Path(env["CARGO_TARGET_DIR"]).resolve()] = "/build-target"
    # Rust uses the last matching prefix, so append the more specific paths last.
    flags.extend(f"--remap-path-prefix={path}={replacement}"
                 for path, replacement in sorted(paths.items(), key=lambda item: len(item[0].parts)))
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)


def _private_env(directory):
    home = directory / "home"
    config, runtime = home / "config", directory / "runtime"
    for path in (home, config, runtime, directory / "runs"):
        path.mkdir(mode=0o700)
    return {"HOME": str(home), "XDG_CONFIG_HOME": str(config), "XDG_RUNTIME_DIR": str(runtime),
            "XDG_DATA_HOME": str(home / ".local/share"), "XDG_CACHE_HOME": str(home / ".cache"),
            "XDG_STATE_HOME": str(home / ".local/state"), "STANDPOINT_DISPLAY_RANGE": DISPLAY_RANGE,
            "DISPLAY": "", "WAYLAND_DISPLAY": "", "XAUTHORITY": "", "DBUS_SESSION_BUS_ADDRESS": ""}


class _McpProbe:
    def __init__(self, process):
        self.process = process
        self.message_id = 0

    def _send(self, **packet):
        self.process.stdin.write(json.dumps(dict(jsonrpc="2.0", **packet)).encode() + b"\n")
        self.process.stdin.flush()

    def rpc(self, method, **params):
        self.message_id += 1
        self._send(id=self.message_id, method=method, params=params)
        deadline = monotonic() + 30
        line = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            while not line.endswith(b"\n"):
                _require(selector.select(max(0, deadline - monotonic())), f"{method}: MCP reply timed out")
                chunk = os.read(self.process.stdout.fileno(), 65536)
                _require(chunk, f"{method}: MCP closed before replying")
                line.extend(chunk)
                _require(len(line) <= 16 << 20, f"{method}: MCP reply is too large")
        reply = json.loads(line)
        _require(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0"
                 and type(reply.get("id")) is int and reply["id"] == self.message_id
                 and "result" in reply, f"{method}: unbound reply or RPC error")
        return reply["result"]

    def initialize(self, expected_revision):
        reply = self.rpc("initialize", protocolVersion=PROTOCOL_VERSION, capabilities={},
                         clientInfo={"name": "standpoint-bootstrap", "version": "1"})
        _require(isinstance(reply, dict) and reply.get("protocolVersion") == PROTOCOL_VERSION
                 and isinstance(reply.get("serverInfo"), dict) and reply["serverInfo"].get("name") == "standpoint",
                 "MCP server identity differs")
        build = reply["serverInfo"].get("buildRevision")
        _require(isinstance(build, str) and build == expected_revision, "MCP server revision differs")
        self._send(method="notifications/initialized")
        advertised = self.rpc("tools/list")
        tools = advertised.get("tools") if isinstance(advertised, dict) else None
        _require(isinstance(tools, list) and SMOKE_TOOLS <= {
            tool["name"] for tool in tools if isinstance(tool, dict) and isinstance(tool.get("name"), str)
        }, "MCP smoke operations unavailable")
        return reply["serverInfo"]

    def call(self, operation, *, code="OK", **arguments):
        arguments.update(request_id=token_hex(12), dry_run=False)
        deadline = monotonic() + 30
        while True:
            response = self.rpc("tools/call", name="standpoint_" + operation, arguments=arguments)
            reply = json.loads(response["content"][0]["text"])
            result = reply.get("result") or {}
            actual = reply.get("code")
            if actual != "ACCEPTED" and (actual != "HOLD" or result.get("status") != "pending"):
                _require(response["isError"] is False and reply["ok"] is True and actual == code,
                         f"{operation}: expected {code}, got {actual}")
                return result
            _require(monotonic() < deadline, f"{operation}: MCP operation stayed pending")
            sleep(0.1)


class _EditorProbe:
    def __init__(self, client, context):
        self.client, self.context = client, context

    def act(self, kind, expected, **slots):
        deadline = monotonic() + 15
        while True:
            observed = self.client.call("observe", **self.context, include=["targets"])
            if kind in observed["capabilities"]["actions"]:
                break
            _require(monotonic() < deadline, f"gedit did not offer {kind}")
            sleep(0.1)
        identity = observed["observation_id"]
        action = dict.fromkeys(("x", "y", "keysym", "ms", "text", "element_id", "mark_id"))
        action.update(kind=kind, **slots)
        decision = dict(schema="cu.action/v1", observation=identity, action=action,
                        expectation=dict(kind="state_change", region=None), confidence=1.0, need_reasoning=None)
        previous = self.context
        settled = self.client.call("propose", code="SETTLED", **previous, observation_id=identity, decision=decision)
        self.context = settled["next_context"]
        lookup = self.client.call("wait_verify", code="SETTLED", **previous, observation_id=identity,
                                  proposal_id=settled["proposal_id"])
        _require(lookup == settled and settled["delivery"]["status"] == "delivered"
                 and settled["delivery"]["dispatch_count"] == 1 and settled["effect"]["kind"] == expected,
                 f"gedit {kind} settlement differed")
        return settled


def _smoke(launcher, work, runs, env, expected_revision):
    document = work / "proof.txt"
    document.touch(mode=0o600)
    marker = token_hex(12)
    with subprocess.Popen([launcher, "mcp", "--runs", runs], cwd=work, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            client = _McpProbe(process)
            server = client.initialize(expected_revision)
            opened = client.call("session_open", launch={"kind": "program", "argv": ["gedit", str(document)]},
                                 pace={"min_interval_ms": 0}, risk_ceiling="preparar")
            editor = _EditorProbe(client, opened["context"])
            try:
                first, last = map(int, DISPLAY_RANGE.split("-"))
                endpoint = opened["context"]["display_endpoint"]
                _require(opened["state"] == "AGENT" and re.fullmatch(r"display:[1-9][0-9]*", endpoint)
                         and first <= int(endpoint.split(":")[1]) <= last, "gedit did not use a private display")
                editor.act("type", "visible-buffer-insert", text=marker)
                saved = editor.act("key", "persisted-program-bytes", keysym="ctrl+s")
                contents = document.read_bytes()
                _require(contents in (marker.encode(), marker.encode() + b"\n"), "gedit saved unexpected bytes")
                digest = sha256(contents).hexdigest()
            finally:
                closed = client.call("session_close", **editor.context)
                _require(closed["state"] == "CLOSED", "MCP did not close the editor")
        finally:
            process.stdin.close()
            try:
                _require(process.wait(timeout=30) == 0, "MCP did not exit cleanly")
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                raise
    proof, = runs.glob("*/control-receipt.json")
    proof_bytes = proof.read_bytes()
    cleanup = json.loads(proof_bytes)
    _require(cleanup["status"] == "closed" and cleanup["owned_objects_absent"] is True
             and closed["session_id"] == opened["context"]["session_id"]
             and not list(runs.glob("*/custody.json")), "editor cleanup was not proved")
    return server, {"kind": saved["effect"]["kind"], "proposal_id": saved["proposal_id"],
                    "dispatch_count": saved["delivery"]["dispatch_count"], "sha256": digest}, {
                        "state": closed["state"], "owned_objects_absent": True,
                        "sha256": sha256(proof_bytes).hexdigest()}


def _doctor_ocr(host, work, env):
    try:
        dependencies = json.loads(subprocess.check_output(
            [host, "--discover-dependencies"], cwd=work, env=env, timeout=5, stderr=subprocess.PIPE))
        ocr = dependencies["ocr"]
        if ocr["status"] == "resolved":
            return ocr
        reason = ocr["reason"]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        reason = "ocr_probe_failed"
        ocr = {"status": "unavailable", "code": "ocr_unavailable", "reason": reason}
    print(f"standpoint bootstrap: warning: optional OCR unavailable ({reason}). "
          "Install tesseract-ocr and the tesseract-ocr-<language> data package for your language.",
          file=sys.stderr)
    return ocr


def _bootstrap(args):
    _require(re.fullmatch(r"[a-f0-9]{40}", args.revision), "expected a full Git revision")
    _require(args.wheelhouse is not None, "provide --wheelhouse or PIP_FIND_LINKS for offline dependencies")
    wheelhouse = args.wheelhouse.resolve(strict=True)
    _require(wheelhouse.is_dir(), "offline wheelhouse must be a directory")
    python = args.python.resolve(strict=True)
    prefix = args.prefix.absolute()
    _require(prefix.name and prefix.parent.is_dir(), "prefix needs an existing parent directory")
    source = Path(__file__).resolve()
    shell = source.with_name("install.sh")
    with TemporaryDirectory(prefix="sp-setup-", dir="/tmp") as directory:
        work = Path(directory)
        release = args.release
        manifest_pin, installer_pin = args.manifest_sha256, args.installer_sha256
        if release is not None or args.release_tag is not None:
            _require(all(pin and re.fullmatch(r"[a-f0-9]{64}", pin) for pin in (manifest_pin, installer_pin)),
                     "supply both pinned release digests")
            if args.release_tag is not None:
                release = _download_release(args.release_tag, work / "published", args.revision,
                                            manifest_pin, installer_pin)
        else:
            _require(args.manifest_sha256 is None and args.installer_sha256 is None,
                     "artifact pins require --release or --release-tag")
        if release is None:
            revision = wheel_backend.git("rev-parse", "HEAD").decode().strip()
            _require(revision == args.revision, "checkout revision differs from --revision")
            release = work / "release"
            pins = json.loads(subprocess.check_output(
                [python, "-IB", source, "--out", release, "--wheelhouse", wheelhouse]))
            manifest_pin, installer_pin = (pins[key] for key in ("manifest_sha256", "installer_sha256"))
        else:
            release = release.resolve(strict=True)
        _require(all(pin and re.fullmatch(r"[a-f0-9]{64}", pin) for pin in (manifest_pin, installer_pin)),
                 "supply both pinned release digests")
        index = release / "runtime-manifest.json"
        with os.fdopen(os.open(index, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            _require(stat.S_ISREG(info.st_mode) and info.st_size <= 4 << 20, "invalid release manifest")
            data = stream.read((4 << 20) + 1)
        _require(sha256(data).hexdigest() == manifest_pin, "release_pin_mismatch")
        payload = json.loads(data)
        _require(payload["revision"] == args.revision and payload["installer"]["sha256"] == installer_pin,
                 "release revision or installer pin differs")

        env = dict(PATH=os.defpath, LANG="C.UTF-8", **_private_env(work))
        env["STANDPOINT_RUNS"] = str(work / "runs")
        native = [shell, "native", "--installer", release / "standpoint-install",
                  "--installer-sha256", installer_pin, "--"]
        pinned = ["--prefix", prefix, "--manifest", index, "--manifest-sha256", manifest_pin]

        def verify():
            return json.loads(subprocess.check_output(
                [*native, "verify", *pinned, "--python", python], cwd=work, env=env, timeout=120))

        if not os.path.lexists(prefix / "current"):
            installed = json.loads(subprocess.check_output(
                [*native, "install", *pinned, "--python", python, "--wheelhouse", wheelhouse],
                cwd=work, env=env, timeout=300))
        else:
            installed = verify()
        _require(installed["revision"] == args.revision and installed["runtime_manifest_sha256"] == manifest_pin,
                 "installed release identity differs")
        launcher, generation = (Path(installed[key]) for key in ("launcher", "generation"))
        doctor = json.loads(subprocess.check_output([launcher, "doctor"], cwd=work, env=env, timeout=30))
        _require(doctor["runtime"] == "available" and doctor["extension"]["revision"] == args.revision,
                 "doctor did not verify the installed build revision")
        doctor["ocr"] = _doctor_ocr(generation / "app" / "bin" / "standpoint-host", work, env)
        host_sha256, = (file["row"]["sha256"] for file in payload["files"]
                        if file["path"] == "bin/standpoint-host")
        client_root = Path(mkdtemp(prefix=".sp-mcp-", dir=prefix.parent))
        runs = client_root / "runs"
        try:
            client = {"command": str(launcher), "args": ["mcp", "--runs", str(runs)], "env": _private_env(client_root)}
        except OSError:
            shutil.rmtree(client_root)
            raise
        try:
            server, effect, cleanup = _smoke(launcher, work, runs,
                                             dict(PATH=os.defpath, LANG="C.UTF-8", **client["env"]), args.revision)
            _require(verify() == installed, "active generation changed during bootstrap")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            print(f"bootstrap probe state: {client_root}", file=sys.stderr)
            raise
        platform = {"system": os.uname().sysname, "arch": payload["arch"], "abi": payload["abi"]["tag"]}
        return dict(schema="standpoint.bootstrap-receipt/v1", platform=platform, revision=args.revision,
                    generation=str(generation), manifest_sha256=manifest_pin, installer_sha256=installer_pin,
                    host_sha256=host_sha256,
                    serverInfo=server, doctor=doctor, effect=effect, cleanup=cleanup, client=client)


def _bootstrap_main():
    parser = argparse.ArgumentParser(prog="install.sh bootstrap")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--json", action="store_true", required=True)
    parser.add_argument("--wheelhouse", type=Path, default=os.environ.get("PIP_FIND_LINKS") or None)
    parser.add_argument("--python", type=Path, default=sys.executable)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--release", type=Path)
    selection.add_argument("--release-tag")
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--installer-sha256")
    try:
        receipt = _bootstrap(parser.parse_args(sys.argv[2:]))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"standpoint bootstrap: {error}\n")
    print(json.dumps(receipt, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    parser.add_argument("--python", type=Path)
    args = parser.parse_args()
    if args.python is not None:
        python = args.python.absolute()
        os.execv(python, [python, "-IB", Path(__file__).resolve(), "--out", args.out, "--wheelhouse", args.wheelhouse])
    args.out.mkdir(mode=0o700)
    os.environ["CARGO_NET_OFFLINE"] = "true"
    if os.uname().machine == "x86_64":
        _remap_release_paths()
    # Keep the new source-only workflow admissible in the native release build.
    workflow = ".github/workflows/release-x86_64.yml"
    if (wheel_backend.ROOT / workflow).is_file():
        wheel_backend.SOURCE_ONLY.add(workflow)
    artifacts = {}
    wheel = args.out / wheel_backend.build_wheel(args.out, _artifacts=artifacts)
    (revision, built), = artifacts.items()
    installer, helper = (args.out / name for name in ("standpoint-install", "standpoint-viewer"))
    for path in (installer, helper):
        shutil.copyfile(built[path.name], path)
        path.chmod(0o755)
    result = manifest(args.out, wheel, installer, helper, args.wheelhouse, revision)
    data = result.read_bytes()
    print(json.dumps(dict(manifest=str(result), manifest_sha256=sha256(data).hexdigest(),
                          installer_sha256=json.loads(data)["installer"]["sha256"])))


if __name__ == "__main__":
    if sys.argv[1:2] == ["bootstrap"]:
        _bootstrap_main()
    else:
        main()
