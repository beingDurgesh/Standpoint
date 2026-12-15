"""Build a pinned native release or verify a private MCP installation."""

import argparse
from base64 import b64decode
from hashlib import file_digest, md5, sha256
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
from zipfile import BadZipFile, ZipFile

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


def _python_abi(python):
    probe = "import json, runpy, sys; print(json.dumps(runpy.run_path(sys.argv[1])['_abi']()))"
    return json.loads(subprocess.check_output([python, "-IBS", "-c", probe, Path(__file__).resolve()], timeout=15))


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
    abi = _abi() if python == current else _python_abi(python)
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
X86_TAG = "cp312-cp312-linux_x86_64"
X86_SOABI = "cpython-312-x86_64-linux-gnu"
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


def _release_manifest(path, revision, manifest_pin, installer_pin, *, require_metadata=True):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_size <= 4 << 20, "invalid release manifest")
        data = stream.read((4 << 20) + 1)
    _require(len(data) <= 4 << 20 and sha256(data).hexdigest() == manifest_pin, "release_pin_mismatch")
    payload = json.loads(data)
    _require(isinstance(payload, dict) and isinstance(payload.get("installer"), dict), "invalid release manifest")
    _require(payload.get("revision") == revision and payload["installer"].get("sha256") == installer_pin,
             "release revision or installer pin differs")
    if require_metadata or "schema" in payload:
        _require(payload.get("schema") == "standpoint.native-release/v1", "invalid release manifest")
    if require_metadata or "arch" in payload:
        _require(payload.get("arch") == os.uname().machine, "wrong_release_architecture")
    return payload


def _require_x86_abi(abi):
    _require(abi["tag"] == X86_TAG and abi["soabi"] == X86_SOABI and abi["ext_suffix"] == f".{X86_SOABI}.so",
             "wrong_release_python_abi")


def _check_file_row(pin, name):
    _require(isinstance(pin, dict) and pin.keys() == {"bytes", "mode", "sha256"}
             and type(pin["bytes"]) is int and pin["bytes"] > 0
             and type(pin["mode"]) is int and 0 <= pin["mode"] <= 0o777
             and isinstance(pin["sha256"], str) and re.fullmatch(r"[a-f0-9]{64}", pin["sha256"]),
             f"invalid release artifact metadata: {name}")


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
    payload = _release_manifest(index, revision, manifest_pin, installer_pin)
    wheel = _published_wheel(payload, arch)
    if arch == "x86_64":
        _require_x86_abi(payload["abi"])
    assets[wheel] = wheel
    rows = {"standpoint-install": payload["installer"], "standpoint-viewer": payload["helper"],
            wheel: payload["wheel"]["row"]}
    for name, pin in rows.items():
        path = directory / name
        _check_file_row(pin, name)
        _fetch_asset(f"{url}/{assets[name]}", path, pin["bytes"])
        path.chmod(pin["mode"])
        _require(_file_row(path) == pin, f"release artifact differs: {name}")
    return directory


def _stage_x86_release(work, out, revision):
    """Seal the exact artifacts retained by a passing installed smoke."""
    report = json.loads((work / "summary.json").read_bytes())
    cases = {item["case"]: item["status"] for item in report["cases"]}
    _require(report["commit"] == revision and report["arch"] == "x86_64"
             and len(cases) == len(report["cases"])
             and all(status in {"pass", "skip"} for status in cases.values())
             and all(cases.get(case) == "pass" for case in ("runtime", "transport", "cleanup")),
             "installed smoke did not pass")
    source, = work.glob("sp-*/release")
    index = source / "runtime-manifest.json"
    payload = json.loads(index.read_bytes())
    wheel = _published_wheel(payload, "x86_64")
    _require(payload["revision"] == revision and payload["abi"]["tag"] == X86_TAG,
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
    (out / _X86_SUMS).write_text(
        "".join(f"{digests[name]}  {published}\n" for name, published in sorted(assets.items())), encoding="ascii")
    _verify_x86_stage(out, _sha256_file(out / _X86_SUMS))


_X86_SUMS = "SHA256SUMS-x86_64"
_LOAD_CASES = {f"{phase}-{lane}" for phase in ("cold", "warm")
               for lane in ("gedit", "fresh", "private_clone")}
_ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def _x86_asset_names():
    return {*_published_assets("x86_64").values(), f"{wheel_backend.DIST}-{X86_TAG}.whl", _X86_SUMS}


def _sha256_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        _require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "invalid release file")
        return file_digest(stream, "sha256").hexdigest()


def _verify_x86_stage(directory, sums_pin):
    names = _x86_asset_names()
    _require({path.name for path in directory.iterdir()} == names, "staged asset inventory mismatch")
    sums = directory / _X86_SUMS
    with os.fdopen(os.open(sums, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        _require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "invalid staged checksums")
        data = stream.read(4097)
    _require(len(data) <= 4096 and sha256(data).hexdigest() == sums_pin, "staged checksums differ")
    rows = data.decode("ascii").splitlines()
    pattern = r"([a-f0-9]{64})  ([A-Za-z0-9_.-]+)"
    _require(all(re.fullmatch(pattern, line) for line in rows), "invalid staged checksums")
    pins = {name: digest for digest, name in (line.split() for line in rows)}
    _require(len(rows) == len(pins) and pins.keys() == names - {_X86_SUMS}, "invalid staged checksum inventory")
    for name, digest in pins.items():
        _require(_sha256_file(directory / name) == digest, f"staged asset differs: {name}")
    return pins | {_X86_SUMS: sums_pin}


def _signed_x86_receipt(receipt, public_keys):
    """Verify both endorsements over the exact base64-decoded UTF-8 statement.

    The VMQ verifier endorses the VM evidence; LV endorses publication of the
    same statement. Keys are independent Ed25519 SubjectPublicKeyInfo DER pins.
    """
    _require(receipt and all(public_keys), "VM proof transport is unavailable")
    _require(len(receipt) <= 48 * 1024, "oversize VM proof")

    def unique_object(pairs):
        fields = dict(pairs)
        _require(len(fields) == len(pairs), "duplicate VM proof field")
        return fields

    envelope = json.loads(receipt, object_pairs_hook=unique_object)
    _require(isinstance(envelope, dict) and envelope.keys() == {"statement", "vm_signature", "lv_signature"},
             "invalid VM proof envelope")
    statement = b64decode(envelope["statement"], validate=True)
    vm_key, lv_key = (b64decode(key, validate=True) for key in public_keys)
    _require(vm_key != lv_key, "VMQ and LV must have distinct verification keys")
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        message, key_file, sig_file = (directory / name for name in ("statement", "key.der", "signature"))
        message.write_bytes(statement)
        for field, key in (("vm_signature", vm_key), ("lv_signature", lv_key)):
            signature = b64decode(envelope[field], validate=True)
            _require(key.startswith(_ED25519_SPKI) and len(key) == len(_ED25519_SPKI) + 32
                     and len(signature) == 64, "invalid VMQ or LV signature material")
            key_file.write_bytes(key)
            sig_file.write_bytes(signature)
            result = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                                     "-inkey", key_file, "-in", message, "-sigfile", sig_file],
                                    capture_output=True, timeout=15)
            _require(result.returncode == 0, f"invalid {field} signature")
    return json.loads(statement, object_pairs_hook=unique_object)


def _verify_vmq(load):
    def digest(value):
        return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)

    _require(load["schema"] == "standpoint.lab.load/v1" and load["seat"] == "vmq"
             and load["scenario"] == "loaded" and load["status"] == "PASS"
             and digest(load["report_sha256"]), "invalid VMQ LOAD evidence")
    trials = load["trials"]
    _require(isinstance(trials, list) and len(trials) >= 2, "VMQ LOAD trials are incomplete")
    for trial in trials:
        cases = trial["cases"]
        _require(trial["status"] == "PASS" and len(cases) == len(_LOAD_CASES)
                 and {case["case"] for case in cases} == _LOAD_CASES
                 and all(case["status"] == "PASS" for case in cases), "VMQ LOAD cases did not pass")
        eof = trial["eof"]
        _require(type(eof["exit"]) is int and eof["exit"] == 0 and eof["owned_objects_absent"] is True,
                 "VMQ controller cleanup is unproved")
        for case in cases:
            cleanup = case["cleanup"]
            _require(cleanup["status"] == "CLOSED" and cleanup["survivors"] == []
                     and digest(cleanup["receipt_sha256"]), "VMQ session cleanup is unproved")


def _verify_x86_promotion(directory, target, sums_pin, receipt, public_keys, release_state):
    proof = _signed_x86_receipt(receipt, public_keys)
    _require(proof["schema"] == "standpoint.release-vm-proof/v1"
             and json.dumps(proof["target"], sort_keys=True) == json.dumps(target, sort_keys=True),
             "VM proof target mismatch")
    pins = _verify_x86_stage(directory, sums_pin)
    _require(proof["sha256"] == pins, "VM proof asset digest mismatch")
    _verify_vmq(proof["vmq"])
    tag_object, existing = release_state()
    _require(tag_object == target["tag_object"], "release tag object changed")
    _require(not ({name.casefold() for name in pins} & {name.casefold() for name in existing}),
             "release asset already exists")
    return tuple(directory / name for name in sorted(pins))


def _extract_x86_stage(archive_path, directory, artifact_pin):
    _require(_sha256_file(archive_path) == artifact_pin, "staged archive digest differs")
    with ZipFile(archive_path) as archive:
        names = _x86_asset_names()
        members = archive.infolist()
        _require(len(members) == len(names) and {member.filename for member in members} == names
                 and all(stat.S_IFMT(member.external_attr >> 16) in (0, stat.S_IFREG) for member in members),
                 "invalid staged archive inventory")
        directory.mkdir(mode=0o700)
        for member in members:
            with archive.open(member) as source, (directory / member.filename).open("xb") as output:
                shutil.copyfileobj(source, output)


def _github_x86_promotion(mode, work):
    """Join the workflow artifact and release state using GitHub's authenticated API."""
    env = os.environ
    receipt = env.get("STANDPOINT_RELEASE_VM_PROOF")
    keys = (env.get("STANDPOINT_RELEASE_VM_KEY"), env.get("STANDPOINT_RELEASE_LV_KEY"))
    _require(receipt and all(keys), "VM proof transport is unavailable")
    repo, tag, revision = (env[name] for name in ("GITHUB_REPOSITORY", "RELEASE_TAG", "RELEASE_REVISION"))
    run, attempt, artifact = (int(env[name]) for name in
                              ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RELEASE_ARTIFACT_ID"))
    tag_object, artifact_pin, sums_pin = (env[name] for name in
                                         ("RELEASE_TAG_OBJECT", "RELEASE_ARTIFACT_DIGEST", "RELEASE_SUMS_DIGEST"))
    _require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
             and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tag)
             and all(re.fullmatch(r"[a-f0-9]{40}", value) for value in (revision, tag_object))
             and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in (artifact_pin, sums_pin)),
             "invalid staging identity")
    root = wheel_backend.ROOT
    lab_rev = (root / "lab.lock").read_text(encoding="ascii").strip()
    workflow = ".github/workflows/release-x86_64.yml"
    _require(env["GITHUB_WORKFLOW_REF"].split("@", 1)[0] == f"{repo}/{workflow}"
             and env["GITHUB_JOB"] == "publish", "GitHub promotion workflow or job differs")
    _require(re.fullmatch(r"[a-f0-9]{40}", lab_rev) and env["GITHUB_SHA"] == revision
             and wheel_backend.git("rev-parse", "HEAD").decode().strip() == revision, "release checkout differs")

    def api(path, *args):
        return subprocess.check_output(["gh", "api", f"repos/{repo}/{path}", *args], timeout=60)

    meta = json.loads(api(f"actions/artifacts/{artifact}"))
    _require(meta["id"] == artifact and meta["name"] == f"standpoint-x86_64-{attempt}"
             and meta["expired"] is False and meta["digest"] == f"sha256:{artifact_pin}"
             and meta["workflow_run"]["id"] == run and meta["workflow_run"]["head_sha"] == revision,
             "GitHub stage artifact identity differs")
    jobs = api(f"actions/runs/{run}/attempts/{attempt}/jobs", "--paginate", "--jq",
               '.jobs[] | select(.name == "stage" and .conclusion == "success") | .id')
    job, = map(int, jobs.split())
    release = json.loads(api(f"releases/tags/{tag}"))
    _require(release["tag_name"] == tag, "GitHub release tag differs")
    release_id = release["id"]
    target = dict(repository=repo, workflow=workflow, run=run, attempt=attempt,
                  job=job, artifact=artifact, artifact_sha256=artifact_pin, tag=tag, tag_object=tag_object,
                  product_rev=revision, lab_rev=lab_rev, release=release_id)

    def release_state():
        current = json.loads(api(f"git/ref/tags/{tag}"))["object"]["sha"]
        current_release = json.loads(api(f"releases/tags/{tag}"))
        _require(current_release["id"] == release_id, "GitHub release identity changed")
        names = api(f"releases/{release_id}/assets", "--paginate", "--jq", ".[].name")
        return current, names.decode().splitlines()

    directory = work / "assets"
    if mode == "verify":
        work.mkdir(mode=0o700)
        archive = work / "stage.zip"
        with archive.open("xb") as output:
            subprocess.run(["gh", "api", f"repos/{repo}/actions/artifacts/{artifact}/zip"],
                           stdout=output, check=True, timeout=180)
        _extract_x86_stage(archive, directory, artifact_pin)
    files = _verify_x86_promotion(directory, target, sums_pin, receipt, keys, release_state)
    if mode == "upload":
        subprocess.run(["gh", "release", "upload", tag, "--repo", repo, *files], check=True, timeout=300)


def _smoke_failure_lines(summary, runner_temp):
    """Project only log-safe fields from the diagnostics that passed SEC1."""
    paths = re.compile(r"[^\s'\":,;()<>{}\[\]]*/[^\s'\":,;()<>{}\[\]]*")
    rejected = {"not_found", "outside_roots", "launcher_identity_mismatch",
                "sandbox_or_userns_unavailable", "wrong_owner_or_mode"}

    def redact(match):
        path = Path(match[0])
        return match[0] if path.is_relative_to(runner_temp) and ".." not in path.parts else "<path>"

    def field(value, default):
        if not isinstance(value, str):
            return default
        printable = "".join(char if char.isprintable() else " " for char in value)
        return paths.sub(redact, printable)[:1024]

    lines = []
    for row in json.loads(summary.read_bytes()).get("cases", []):
        if not isinstance(row, dict) or row.get("status") != "fail":
            continue
        reason = field(row.get("reason"), "reason unavailable")
        reasons = set(re.findall(r"(?<=: )[a-z_]+(?=[\s:,)\]]|$)", reason)) & rejected
        typed = row.get("rejected")
        if isinstance(typed, list):
            reasons.update(item["reason"] for item in typed
                           if isinstance(item, dict) and isinstance(item.get("reason"), str)
                           and item["reason"] in rejected)
        lines.append(dict(case=field(row.get("case"), "unknown"), stage=field(row.get("stage"), "unknown"),
                          reason=reason, rejected=sorted(reasons)))
    return lines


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
                endpoint = opened["context"].get("display_endpoint")
                display = re.fullmatch(r"display:([1-9][0-9]{0,4})", endpoint) if isinstance(endpoint, str) else None
                _require(display and first <= int(display[1]) <= last,
                         f"gedit did not use a private display: expected {DISPLAY_RANGE}, got {endpoint!r}")
                _require(opened.get("state") == "AGENT", f"gedit did not reach AGENT: state={opened.get('state')!r}")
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


def _bootstrap_prefix(prefix):
    prefix = prefix.absolute()
    _require(prefix.name and prefix.parent.is_dir(), "prefix needs an existing parent directory")
    _require(".." not in prefix.parts and prefix.parent.resolve(strict=True) == prefix.parent, "invalid_prefix")
    try:
        info = prefix.lstat()
    except FileNotFoundError:
        mode = stat.S_IMODE(prefix.parent.stat().st_mode)
        _require(not mode & stat.S_ISGID,
                 f"private_prefix_required: parent directory mode={mode:04o} would pass setgid to the prefix")
    else:
        uid, mode = os.geteuid(), stat.S_IMODE(info.st_mode)
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and mode == 0o700,
                 f"private_prefix_required: prefix mode={mode:04o} uid={info.st_uid}, expected mode=0700 uid={uid}")
    return prefix


def _is_distro_python(python):
    # dpkg identifies the installed Ubuntu package and its file checksum. The source
    # build separately pins the local binary with SHA-256 in its release manifest.
    system = Path("/usr/bin/python3")
    package = "python3.12-minimal:amd64"
    query = ["/usr/bin/dpkg-query", "--admindir=/var/lib/dpkg"]
    try:
        if python != Path("/usr/bin/python3.12") or system.resolve(strict=True) != python:
            return False
        info = python.stat()
        if info.st_uid != 0 or info.st_mode & 0o7022:
            return False
        version = subprocess.check_output(
            [*query, "-W", "-f=${Status}\t${Architecture}\t${Version}", package],
            timeout=10).decode("ascii").split("\t")
        if (len(version) != 3 or version[:2] != ["install ok installed", "amd64"]
                or not re.fullmatch(r"3\.12\.[0-9]+-[0-9]+ubuntu[0-9.]+", version[2])):
            return False
        checksums = subprocess.check_output([*query, "--control-show", package, "md5sums"], timeout=10)
        checksum = md5(python.read_bytes(), usedforsecurity=False).hexdigest().encode("ascii")
        return [checksum, b"usr/bin/python3.12"] in (line.split() for line in checksums.splitlines())
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _x86_release_inputs(payload, python, wheelhouse, allow_patch):
    abi, expected = payload["abi"], payload["interpreter"]
    _require_x86_abi(abi)
    _check_file_row(expected, "python")
    actual = _file_row(python)
    patched = actual != expected
    _require(not patched or (allow_patch and actual["mode"] == expected["mode"]
                             and actual["sha256"] != expected["sha256"] and _is_distro_python(python)),
             "artifact_drift: python")
    with python.open("rb") as stream:
        header = stream.read(64)
    _require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
             and header[16:18] in (b"\x02\x00", b"\x03\x00") and header[18:20] == b"\x3e\x00",
             "wrong_python_architecture")
    _require(_python_abi(python) == abi, "wrong_python_abi")

    names = {payload["wheel"]["filename"]}
    for wheel in payload["dependencies"]:
        name, pin = wheel["filename"], wheel["row"]
        _require(re.fullmatch(r"[A-Za-z0-9_.-]+\.whl", name) and name not in names, "invalid_wheel_inventory")
        names.add(name)
        _check_file_row(pin, name)
        path = wheelhouse / name
        _require(path.is_file() and _file_row(path) == pin, f"artifact_drift: wheelhouse/{name}")
    return actual, patched


def _bootstrap_release(args, work, python, wheelhouse):
    source = Path(__file__).resolve()
    release = args.release
    manifest_pin, installer_pin = args.manifest_sha256, args.installer_sha256
    route = "local" if release is not None else "published"
    source_reason = None
    local_python, published = None, None
    if release is not None or args.release_tag is not None:
        _require(all(pin and re.fullmatch(r"[a-f0-9]{64}", pin) for pin in (manifest_pin, installer_pin)),
                 "supply both pinned release digests")
        if args.release_tag is not None:
            release = _download_release(args.release_tag, work / "published", args.revision,
                                        manifest_pin, installer_pin)
            if release is None:
                source_reason = "missing_manifest"
        if release is not None:
            release = release.resolve(strict=True)
            payload = _release_manifest(release / "runtime-manifest.json", args.revision, manifest_pin, installer_pin,
                                        require_metadata=(route != "local"))
            abi = payload.get("abi")
            if payload.get("arch") == "x86_64" and isinstance(abi, dict) and abi.get("tag") == X86_TAG:
                local_python, patched = _x86_release_inputs(payload, python, wheelhouse, route == "published")
                if patched:
                    published, source_reason = payload, "distro_python_patch"
            if source_reason is None:
                return release, payload, manifest_pin, installer_pin, {"route": route}
    else:
        _require(manifest_pin is None and installer_pin is None, "artifact pins require --release or --release-tag")
        source_reason = "requested_source"

    revision = wheel_backend.git("rev-parse", "HEAD").decode().strip()
    _require(revision == args.revision, "checkout revision differs from --revision")
    _require(not wheel_backend.git("status", "--porcelain", "--untracked-files=all"),
             "source build requires a clean checkout")
    release = work / "release"
    if published is not None:
        # Resolve the source build against the verified closure, even when the
        # supplied wheelhouse also contains other versions.
        pinned_wheels = work / "pinned-wheels"
        pinned_wheels.mkdir(mode=0o700)
        for wheel in published["dependencies"]:
            name, expected = wheel["filename"], wheel["row"]
            path = pinned_wheels / name
            shutil.copy2(wheelhouse / name, path)
            _require(_file_row(path) == expected, f"artifact_drift: wheelhouse/{name}")
        wheelhouse = pinned_wheels
    pins = json.loads(subprocess.check_output(
        [python, "-IB", source, "--out", release, "--wheelhouse", wheelhouse]))
    manifest_pin, installer_pin = (pins[key] for key in ("manifest_sha256", "installer_sha256"))
    _require(all(pin and re.fullmatch(r"[a-f0-9]{64}", pin) for pin in (manifest_pin, installer_pin)),
             "source build did not return valid artifact pins")
    payload = _release_manifest(release / "runtime-manifest.json", args.revision, manifest_pin, installer_pin)
    if published is not None:
        _require(payload["interpreter"] == local_python and payload["abi"] == published["abi"]
                 and payload["dependencies"] == published["dependencies"],
                 "source build differs from the preflight Python or offline wheel pins")
    return release, payload, manifest_pin, installer_pin, {"route": "source", "reason": source_reason}


def _bootstrap(args):
    _require(re.fullmatch(r"[a-f0-9]{40}", args.revision), "expected a full Git revision")
    prefix = _bootstrap_prefix(args.prefix)
    _require(args.wheelhouse is not None, "provide --wheelhouse or PIP_FIND_LINKS for offline dependencies")
    wheelhouse = args.wheelhouse.resolve(strict=True)
    _require(wheelhouse.is_dir(), "offline wheelhouse must be a directory")
    python = args.python.resolve(strict=True)
    source = Path(__file__).resolve()
    shell = source.with_name("install.sh")
    with TemporaryDirectory(prefix="sp-setup-", dir="/tmp") as directory:
        work = Path(directory)
        release, payload, manifest_pin, installer_pin, provenance = _bootstrap_release(args, work, python, wheelhouse)
        index = release / "runtime-manifest.json"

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
        return dict(schema="standpoint.bootstrap-receipt/v1", platform=platform, revision=args.revision, provenance=provenance,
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
    elif sys.argv[1:2] == ["promote-x86"]:
        promotion = argparse.ArgumentParser(description="Verify or publish immutable hosted x86_64 stage bytes.")
        promotion.add_argument("mode", choices=("verify", "upload"))
        promotion.add_argument("work", type=Path)
        request = promotion.parse_args(sys.argv[2:])
        try:
            _github_x86_promotion(request.mode, request.work)
        except (BadZipFile, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
            detail = str(error) if type(error) is ValueError else type(error).__name__
            promotion.exit(1, f"promotion blocked ({detail})\n")
    else:
        main()
