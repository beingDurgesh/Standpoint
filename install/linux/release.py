"""Build a pinned native release or verify a private MCP installation."""

import argparse
from hashlib import file_digest, md5, sha256
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
from secrets import token_hex
import selectors
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import sysconfig
import tarfile
from tempfile import TemporaryDirectory, mkdtemp
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.request import urlopen
from zipfile import BadZipFile, ZipFile
from zlib import crc32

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


def _platlib() -> str:
    return sysconfig.get_path("platlib", scheme="venv", vars={"base": "", "platbase": ""}).lstrip("/")


def _abi() -> dict:
    """The release ABI row: the stable-ABI wheel installed into this CPython's venv layout."""
    return dict(tag=wheel_backend.wheel_tag(), soabi=wheel_backend.ABI3,
                ext_suffix=wheel_backend.ABI3_SUFFIX, platlib=_platlib())


def _interpreter_abi() -> dict:
    """This CPython's own ABI row, which a stable-ABI release admits from 3.12 on."""
    return dict(tag=wheel_backend.interpreter_tag(), soabi=sysconfig.get_config_var("SOABI"),
                ext_suffix=sysconfig.get_config_var("EXT_SUFFIX"), platlib=_platlib())


def _python_abi(python, probe="_abi"):
    probe = f"import json, runpy, sys; print(json.dumps(runpy.run_path(sys.argv[1])[{probe!r}]()))"
    return json.loads(subprocess.check_output([python, "-IBS", "-c", probe, Path(__file__).resolve()], timeout=15))


def _require_python_abi(python, abi):
    """A legacy ``cpXY-cpXY`` release needs the exact ABI; an abi3 release any CPython >= its minimum."""
    observed = _python_abi(python, "_interpreter_abi")
    if wheel_backend.abi3_release(abi) is None:
        _require(observed == abi, "wrong_python_abi")
    else:
        refusal = wheel_backend.abi3_refusal(abi, observed)
        _require(refusal is None, ": ".join(refusal or ()))
    return observed


def _wheel_rows(wheel: Path, abi: dict) -> list[dict]:
    resident = wheel_backend.RESIDENT
    extension = "standpoint/_native" + abi["ext_suffix"]
    files = []
    for name, data, mode in wheel_backend.wheel_members(wheel, abi["tag"], extension):
        path = "bin/standpoint-host" if name == resident else f"{abi['platlib']}/{name}"
        files.append(dict(path=path, row=row(data, mode)))
    return files


# PyPI file metadata for the stock release's later CPython wheels. Pillow 11.3.0
# also has cp314 wheels. NumPy 2.3.2 is the first stable NumPy with cp314 wheels.
_DEPENDENCY_PINS = {
    "aarch64": (
        ("cp313", "numpy-2.2.6", 17, 14010719, "f92729c95468a2f4f15e9bb94c432a9229d0d50de67304399627a943201baa2f"),
        ("cp313", "pillow-11.3.0", 27, 5973503, "c37d8ba9411d6003bba9e518db0db0c58a680ab9fe5179f040b0463644bc9805"),
        ("cp314", "numpy-2.3.2", 27, 14296292, "af58de8745f7fa9ca1c0c7c943616c6fe28e75d0c81f5c295810e3c83b5be92f"),
        ("cp314", "pillow-11.3.0", 27, 5973336, "41742638139424703b4d01665b807c6468e23e699e8e90cffefe291c5832b027"),
    ),
    "x86_64": (
        ("cp313", "numpy-2.2.6", 17, 16526072, "1bc23a79bfabc5d056d106f9befb8d50c31ced2fbc70eedb8155aec74a45798f"),
        ("cp313", "pillow-11.3.0", 27, 6642574, "13f87d581e71d9189ab21fe0efb5a23e9f28552d5be6979e84001d3b8505abe8"),
        ("cp314", "numpy-2.3.2", 27, 16638913, "fed5527c4cf10f16c6d0b6bee1f89958bccb0ad2522c8cadc2efd318bcd545f5"),
        ("cp314", "pillow-11.3.0", 27, 6642699, "93efb0b4de7e340d99057415c749175e24c8864302369e05914682ba642e5d77"),
    ),
}


def _later_dependency_pins(arch, dependencies):
    base = [entry["filename"].split("-", 3)[:3] for entry in dependencies]
    if base != [["numpy", "2.2.6", "cp312"], ["pillow", "11.3.0", "cp312"]]:
        return {}
    matrix = {}
    for tag, package, glibc, size, digest in _DEPENDENCY_PINS[arch]:
        legacy = f"manylinux2014_{arch}" if glibc == 17 else f"manylinux_2_28_{arch}"
        filename = f"{package}-{tag}-{tag}-manylinux_2_{glibc}_{arch}.{legacy}.whl"
        matrix.setdefault(tag, []).append(dict(filename=filename, row=dict(bytes=size, mode=0o644, sha256=digest)))
    return matrix


def manifest(out: Path, wheel: Path, installer: Path, helper: Path, wheelhouse: Path,
             revision: str, python: Path | None = None, *, later_pins: bool = True) -> Path:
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
        if later_pins and (matrix := _later_dependency_pins(release["arch"], dependencies)):
            release["dependencies_by_python"] = matrix
        draft.write_text(json.dumps(release, sort_keys=True) + "\n", encoding="utf-8")
        os.link(draft, result)
    return result


DISPLAY_RANGE = "140-159"
X86_TAG = "cp312-abi3-linux_x86_64"
X86_SOABI = "abi3"
# Releases published before the stable-ABI wheel; they keep the exact interpreter rule.
X86_LEGACY_TAG = "cp312-cp312-linux_x86_64"
X86_LEGACY_SOABI = "cpython-312-x86_64-linux-gnu"
X86_ABIS = {X86_TAG: X86_SOABI, X86_LEGACY_TAG: X86_LEGACY_SOABI}
# standpoint-install and venv --copies leave every copied interpreter at this mode.
VENV_PYTHON_MODE = 0o755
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


_OBJCOPY = "objcopy"
# The wheel backend and release assembly ship Cargo's ELF bytes directly.
_RELEASE_STRIP = "none"


def _symbol_asset_names(arch):
    return (f"build-identity-{arch}.json", f"standpoint-debug-{arch}.tar.zst",
            f"standpoint-unstripped-{arch}.tar.zst")


def _shipped_natives(directory, payload, scratch, *, published):
    arch = payload["arch"]
    wheel = _published_wheel(payload, arch)
    names = _published_assets(arch)
    extension = "_native" + payload["abi"]["ext_suffix"]
    _require(re.fullmatch(r"_native\.[A-Za-z0-9._-]+\.so", extension), "invalid native extension name")
    natives = {}
    with ZipFile(directory / wheel) as archive:
        for key, name, member in (("_native", extension, f"standpoint/{extension}"),
                                  ("standpoint-host", "standpoint-host", wheel_backend.RESIDENT)):
            path = scratch / name
            with archive.open(member) as content, path.open("xb") as target:
                shutil.copyfileobj(content, target)
            natives[name] = (key, f"{wheel}!{member}", path)
    for key in ("standpoint-install", "standpoint-viewer"):
        natives[key] = (key, names[key], directory / (names[key] if published else key))
    return natives


def _elf_build_id(path, arch, *, symbols=False):
    with path.open("rb") as source:
        header = source.read(20)
    _require(header[:7] == b"\x7fELF\x02\x01\x01" and len(header) == 20
             and int.from_bytes(header[18:20], "little") == {"x86_64": 62, "aarch64": 183}[arch],
             f"wrong ELF format or architecture in {path.name}")
    notes = subprocess.check_output(["readelf", "-W", "-n", "-S", path], stderr=subprocess.PIPE,
                                    env={**os.environ, "LC_ALL": "C"})
    if symbols:
        _require(re.search(rb"\.symtab\s+SYMTAB\b", notes), f"missing ELF symbols in {path.name}")
    build_ids = re.findall(rb"Build ID: ([0-9a-f]+)", notes)
    _require(len(build_ids) == 1, f"missing or ambiguous GNU build ID in {path.name}")
    return build_ids[0].decode("ascii")


def _scan_symbol_paths(path):
    strings = ["strings", "-a", "-n", "3", "-e", "S"]
    folded = subprocess.check_output([*strings, path]).lower()
    roots = {Path.home(), wheel_backend.ROOT}
    roots.update(Path(os.environ[name]) for name in ("CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR")
                 if os.environ.get(name))
    roots.update(root.resolve() for root in tuple(roots))
    prefixes = {os.fsencode(root).lower() for root in roots if root.is_absolute() and root != Path("/")}
    prefixes.update((b"/home", b"/root", b"/users", b"/tmp/s", b"/tmp/c", b"/tmp/rust", b"/tmp/t", b"/tmp/h"))
    message = f"private build string in {path.name}"
    # AT-SPI encodes this object path as a full path or a linked string suffix.
    # Keep any leading build path and check identities in the original strings.
    paths = folded.replace(b"/accessible/root\n", b"/accessible/\n")
    _require(not any(prefix + b"/" in paths or prefix + b"\n" in paths for prefix in prefixes), message)

    identities = {pwd.getpwuid(os.getuid()).pw_name, socket.gethostname(), os.environ.get("RUNNER_NAME")}
    names = b"|".join(re.escape(os.fsencode(name).lower()) for name in sorted(filter(None, identities)))
    if not names:
        return
    identity = re.compile(rb"(?<![\w.-])(?:" + names + rb")(?![\w.-])")
    if not identity.search(folded):
        return

    # Compiler banners can share a host or account name. Keep the full-file path scan above.
    sections = subprocess.check_output(["readelf", "-W", "-S", path], stderr=subprocess.PIPE,
                                       env={**os.environ, "LC_ALL": "C"})
    comments = re.findall(rb"^\s*\[\s*\d+\]\s+\.comment\s+PROGBITS\s+[0-9a-f]+\s+"
                          rb"([0-9a-f]+)\s+([0-9a-f]+)\b", sections, re.MULTILINE)
    _require(len(comments) == 1, message)
    start, size = (int(field, 16) for field in comments[0])
    data = path.read_bytes()
    _require(0 < start < start + size <= len(data), message)
    outside_comment = subprocess.check_output(strings, input=data[:start] + b"\0" + data[start + size:])
    _require(identity.search(outside_comment.lower()) is None, message)


def _copy_elf(*arguments):
    subprocess.run([_OBJCOPY, *arguments], check=True, capture_output=True)


def _write_symbol_archive(path, files, temporary):
    tar = temporary / "symbols.tar"
    with tarfile.open(tar, "w") as archive:
        for source in sorted(files):
            member = tarfile.TarInfo(source.name)
            member.size = source.stat().st_size
            member.mode = 0o644 if source.name.endswith(".debug") else 0o755
            with source.open("rb") as content:
                archive.addfile(member, content)
    subprocess.run(["zstd", "-q", "-o", path, "--", tar], check=True, capture_output=True)


def _read_symbol_archive(path, directory, names):
    directory.mkdir()
    remaining = set(names)
    with TemporaryDirectory() as temporary:
        tar = Path(temporary) / "symbols.tar"
        subprocess.run(["zstd", "-q", "-d", "-o", tar, "--", path], check=True, capture_output=True)
        with tarfile.open(tar, "r:") as archive:
            for member in archive:
                _require(member.isfile() and member.name in remaining, f"invalid members in {path.name}")
                remaining.remove(member.name)
                with archive.extractfile(member) as content, (directory / member.name).open("xb") as target:
                    shutil.copyfileobj(content, target)
    _require(not remaining, f"missing members in {path.name}")


def _symbol_rows(natives, debug, unstripped, scratch, arch, claims=None):
    rows = {}
    for name, (key, location, shipped) in natives.items():
        original, symbols, linked = unstripped / name, debug / f"{name}.debug", debug / name
        for path in (original, symbols, linked):
            _scan_symbol_paths(path)
        digest, original_digest = _sha256_file(shipped), _sha256_file(original)
        _require(original_digest == digest, f"strip reproduction differs in {name}")
        build_id = _elf_build_id(shipped, arch)
        _require(all(_elf_build_id(path, arch, symbols=True) == build_id for path in (original, symbols))
                 and _elf_build_id(linked, arch) == build_id,
                 f"GNU build ID differs in {name}")
        checksum = f"{crc32(symbols.read_bytes()):08x}"
        if claims is not None:
            _require(claims[name]["debuglink_crc32"] == checksum, f"debuglink CRC differs in {name}")
        reproduced = scratch / "reproduced"
        _copy_elf("--only-keep-debug", original, reproduced)
        _require(_sha256_file(reproduced) == _sha256_file(symbols), f"split debug differs in {name}")
        _copy_elf(f"--add-gnu-debuglink={symbols}", shipped, reproduced)
        _require(_sha256_file(reproduced) == _sha256_file(linked), f"debuglink carrier differs in {name}")
        rows[name] = dict(object=key, file=name, format="ELF64", sha256=digest,
                          bytes=shipped.stat().st_size, gnu_build_id=build_id,
                          shipped_path=location, debuglink_crc32=checksum, debug_sha256=_sha256_file(symbols),
                          unstripped_sha256=original_digest, strip_reproduced_sha256=original_digest)
    return rows


def _write_symbol_assets(directory, revision, built):
    payload = json.loads((directory / "runtime-manifest.json").read_bytes())
    arch = payload["arch"]
    identity, debug_asset, unstripped_asset = _symbol_asset_names(arch)
    _require(payload["revision"] == revision, "build identity revision differs")
    with TemporaryDirectory(dir=directory) as temporary:
        scratch = Path(temporary)
        natives = _shipped_natives(directory, payload, scratch, published=False)
        debug, unstripped = scratch / "debug", scratch / "unstripped"
        debug.mkdir()
        unstripped.mkdir()
        for name, (key, _, _) in natives.items():
            symbols = debug / f"{name}.debug"
            original = unstripped / name
            shutil.copyfile(built[key], original)
            _copy_elf("--only-keep-debug", original, symbols)
            _copy_elf(f"--add-gnu-debuglink={symbols}", original, debug / name)
        objects = _symbol_rows(natives, debug, unstripped, scratch, arch)
        _write_symbol_archive(scratch / debug_asset, debug.iterdir(), scratch)
        _write_symbol_archive(scratch / unstripped_asset, unstripped.iterdir(), scratch)
        objcopy_version = subprocess.check_output([_OBJCOPY, "--version"], text=True).splitlines()[0]
        (scratch / identity).write_text(json.dumps(dict(schema="standpoint.build-identity/v1", arch=arch,
                                                        revision=revision, strip=_RELEASE_STRIP,
                                                        debug_tool=dict(tool=_OBJCOPY, version=objcopy_version),
                                                        objects=objects), sort_keys=True) + "\n", encoding="utf-8")
        for name in (identity, debug_asset, unstripped_asset):
            (scratch / name).rename(directory / name)


def _verify_symbol_assets(directory, arch, revision):
    names = _published_assets(arch)
    payload = json.loads((directory / names["runtime-manifest.json"]).read_bytes())
    identity, debug_asset, unstripped_asset = _symbol_asset_names(arch)
    manifest = json.loads((directory / identity).read_bytes())
    _require(payload["arch"] == arch and payload["revision"] == revision
             and manifest["revision"] == revision and manifest["arch"] == arch
             and manifest["schema"] == "standpoint.build-identity/v1"
             and manifest["strip"] == _RELEASE_STRIP, "build identity differs from release")
    with TemporaryDirectory() as temporary:
        scratch = Path(temporary)
        natives = _shipped_natives(directory, payload, scratch, published=True)
        claims = manifest["objects"]
        _require(claims.keys() == natives.keys(), "build identity differs from native inventory")
        debug, unstripped = scratch / "debug", scratch / "unstripped"
        _read_symbol_archive(directory / debug_asset, debug, {*natives, *(f"{name}.debug" for name in natives)})
        _read_symbol_archive(directory / unstripped_asset, unstripped, natives)
        _require(_symbol_rows(natives, debug, unstripped, scratch, arch, claims) == claims,
                 "build identity differs from shipped binaries")


def _published_wheel(payload, arch):
    _require(payload["arch"] == arch, "wrong_release_architecture")
    tag = payload["abi"]["tag"]
    name = payload["wheel"]["filename"]
    _require(re.fullmatch(rf"cp[0-9]+-(cp[0-9]+[a-z]*|abi3)-linux_{arch}", tag)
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
    soabi = X86_ABIS.get(abi["tag"])
    _require(soabi is not None and abi["soabi"] == soabi and abi["ext_suffix"] == f".{soabi}.so",
             "wrong_release_python_abi")


def _check_file_row(pin, name):
    _require(isinstance(pin, dict) and pin.keys() == {"bytes", "mode", "sha256"}
             and type(pin["bytes"]) is int and pin["bytes"] > 0
             and type(pin["mode"]) is int and 0 <= pin["mode"] <= 0o777
             and isinstance(pin["sha256"], str) and re.fullmatch(r"[a-f0-9]{64}", pin["sha256"]),
             f"invalid release artifact metadata: {name}")


def _check_artifact_mode(name, expected, observed):
    prohibited = (expected | observed) & 0o6022
    if prohibited:
        reasons = ", ".join(reason for bit, reason in (
            (stat.S_ISUID, "setuid"),
            (stat.S_ISGID, "setgid"),
            (stat.S_IWGRP, "group-write"),
            (stat.S_IWOTH, "other-write"),
        ) if prohibited & bit)
        acceptable = 0o644 if name.endswith(".whl") else 0o755
        raise ValueError(f"artifact_mode: {name}: expected {expected:04o}, observed {observed:04o}. "
                         f"Prohibited mode bits are {reasons}. Use mode {acceptable:04o}.")


def _check_artifact(path, pin, fault):
    actual = _file_row(path)
    _check_artifact_mode(path.name, pin["mode"], actual["mode"])
    _require(actual["bytes"] == pin["bytes"] and actual["sha256"] == pin["sha256"], fault)


def _fetch_asset(url, path, limit):
    with urlopen(url, timeout=60) as response, os.fdopen(
            os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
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
    if not all(pin and re.fullmatch(r"[a-f0-9]{64}", pin) for pin in (manifest_pin, installer_pin)):
        shutil.rmtree(directory)
        raise ValueError("supply both pinned release digests")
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
        _check_artifact_mode(name, pin["mode"], pin["mode"])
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
    _require(payload["revision"] == revision and payload["abi"]["tag"] in X86_ABIS,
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

    assets = _published_assets("x86_64") | {wheel: wheel} | {
        name: name for name in _symbol_asset_names("x86_64")
    }
    out.mkdir(mode=0o700)
    for name, published in assets.items():
        shutil.copyfile(source / name, out / published)
        if name in digests:
            _require(_sha256_file(out / published) == digests[name], "staged asset differs from installed smoke")
    _write_release_sums(out, _X86_SUMS, assets.values())
    _verify_x86_stage(out, _sha256_file(out / _X86_SUMS), revision)


_X86_SUMS = "SHA256SUMS-x86_64"


def _x86_asset_names(present=()):
    # Exactly one product wheel: the stable-ABI one, or a legacy cp312 one already present.
    wheels = {f"{wheel_backend.DIST}-{tag}.whl" for tag in X86_ABIS}
    found = wheels.intersection(present)
    wheel, = found if len(found) == 1 else {f"{wheel_backend.DIST}-{X86_TAG}.whl"}
    return {*_published_assets("x86_64").values(), wheel, _X86_SUMS,
            *_symbol_asset_names("x86_64")}


def _sha256_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        _require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "invalid release file")
        return file_digest(stream, "sha256").hexdigest()


def _write_release_sums(directory, name, assets):
    (directory / name).write_text(
        "".join(f"{_sha256_file(directory / asset)}  {asset}\n" for asset in sorted(assets)), encoding="ascii")


def _verify_x86_stage(directory, sums_pin, revision):
    present = {path.name for path in directory.iterdir()}
    names = _x86_asset_names(present)
    _require(present == names, "staged asset inventory mismatch")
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
    _verify_symbol_assets(directory, "x86_64", revision)
    return pins | {_X86_SUMS: sums_pin}


def _extract_x86_stage(archive_path, directory, artifact_pin):
    _require(_sha256_file(archive_path) == artifact_pin, "staged archive digest differs")
    with ZipFile(archive_path) as archive:
        members = archive.infolist()
        names = _x86_asset_names(member.filename for member in members)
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
    workflow = ".github/workflows/release-x86_64.yml"
    _require(env["GITHUB_WORKFLOW_REF"].split("@", 1)[0] == f"{repo}/{workflow}"
             and env["GITHUB_JOB"] == "publish", "GitHub promotion workflow or job differs")
    _require(env["GITHUB_SHA"] == revision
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
    _require(re.fullmatch(rb"[0-9]+", jobs.strip()), "expected one successful hosted stage job")

    directory = work / "assets"
    if mode == "verify":
        work.mkdir(mode=0o700)
        archive = work / "stage.zip"
        with archive.open("xb") as output:
            subprocess.run(["gh", "api", f"repos/{repo}/actions/artifacts/{artifact}/zip"],
                           stdout=output, check=True, timeout=180)
        _extract_x86_stage(archive, directory, artifact_pin)
    pins = _verify_x86_stage(directory, sums_pin, revision)

    release = json.loads(api(f"releases/tags/{tag}"))
    _require(release["tag_name"] == tag, "GitHub release tag differs")
    release_id = release["id"]
    assets = api(f"releases/{release_id}/assets", "--paginate", "--jq", ".[] | {name, digest} | @json")
    expected_names = {name.casefold(): name for name in pins}
    pending = set(pins)
    for line in assets.splitlines():
        asset = json.loads(line)
        name = asset["name"]
        expected = expected_names.get(name.casefold())
        if expected is not None:
            _require(name == expected and asset.get("digest") == f"sha256:{pins[expected]}",
                     f"release asset already exists with different name or digest: {expected}")
            pending.discard(name)

    current = json.loads(api(f"git/ref/tags/{tag}"))["object"]["sha"]
    _require(current == tag_object, "release tag object changed")
    current_release = json.loads(api(f"releases/tags/{tag}"))
    _require(current_release["id"] == release_id, "GitHub release identity changed")
    if mode == "upload" and pending:
        files = [directory / name for name in sorted(pending)]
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
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    paths = {Path(env.get("CARGO_HOME", home / ".cargo")).resolve(): "/cargo",
             Path(env.get("RUSTUP_HOME", home / ".rustup")).resolve(): "/rustup",
             Path(sysroot).resolve(strict=True): "/toolchain",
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
        visual_kind = f"{kind}_visible"
        deadline = monotonic() + 15
        while True:
            observed = self.client.call("observe", **self.context, include=["targets"])
            actions = observed["capabilities"]["actions"]
            if kind in actions:
                action_kind, expected_effect = kind, expected
                expectation = dict(kind="state_change", region=None)
                break
            expired = monotonic() >= deadline
            if visual_kind in actions and (observed.get("ax_readiness") != "pending" or expired):
                frame = observed.get("frame")
                _require(isinstance(frame, dict) and type(frame.get("width")) is int and frame["width"] > 0
                         and type(frame.get("height")) is int and frame["height"] > 0,
                         f"gedit observation lacked frame dimensions for {visual_kind}")
                action_kind, expected_effect = visual_kind, "program-region-change"
                expectation = dict(kind="changed_region", region=dict(x=0, y=0, w=frame["width"], h=frame["height"]))
                break
            _require(not expired, f"gedit did not offer {kind}")
            sleep(0.1)
        identity = observed["observation_id"]
        action = dict.fromkeys(("x", "y", "keysym", "ms", "text", "element_id", "mark_id"))
        action.update(kind=action_kind, **slots)
        decision = dict(schema="cu.action/v1", observation=identity, action=action,
                        expectation=expectation, confidence=1.0, need_reasoning=None)
        previous = self.context
        settled = self.client.call("propose", code="SETTLED", **previous, observation_id=identity, decision=decision)
        self.context = settled["next_context"]
        lookup = self.client.call("wait_verify", code="SETTLED", **previous, observation_id=identity,
                                  proposal_id=settled["proposal_id"])
        _require(lookup == settled and settled["delivery"]["status"] == "delivered"
                 and settled["delivery"]["dispatch_count"] == 1 and settled["effect"]["kind"] == expected_effect,
                 f"gedit {action_kind} settlement differed")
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
                _require(opened.get("state") in ("AGENT", "VISUAL_ONLY"),
                         f"gedit did not reach AGENT or VISUAL_ONLY: state={opened.get('state')!r}")
                editor.act("type", "visible-buffer-insert", text=marker)
                saved = editor.act("key", "persisted-program-bytes", keysym="ctrl+s")
                expected_bytes = (marker.encode(), marker.encode() + b"\n")
                read_deadline = monotonic() + 1.5
                contents = document.read_bytes()
                while contents not in expected_bytes and (remaining := read_deadline - monotonic()) > 0:
                    sleep(min(0.05, remaining))
                    contents = document.read_bytes()
                _require(contents in expected_bytes, "gedit saved unexpected bytes")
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


def _is_distro_python(python, expected_sha256):
    # Bind the installed Ubuntu package checksum to the bytes selected for install.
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
        image = python.read_bytes()
        if sha256(image).hexdigest() != expected_sha256:
            return False
        checksum = md5(image, usedforsecurity=False).hexdigest().encode("ascii")
        return [checksum, b"usr/bin/python3.12"] in (line.split() for line in checksums.splitlines())
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _abi3_interpreter(payload, python):
    """The local interpreter row for a stable-ABI release, refused as ``standpoint-install`` would.

    The pinned row admits outright. Any other row, including the pinned bytes under another
    mode, needs a CPython that root or this user owns without setuid, setgid or group/other
    write. A pin whose size contradicts its digest admits nothing.
    """
    expected = payload["interpreter"]
    _check_file_row(expected, "python")
    actual = _file_row(python)
    _require(actual["sha256"] != expected["sha256"] or actual["bytes"] == expected["bytes"],
             "artifact_drift: python")
    if actual != expected:
        info = python.stat()
        _require(not info.st_mode & 0o7022 and info.st_uid in (0, os.geteuid()), "artifact_drift: python")
    return actual


def _x86_release_inputs(payload, python, wheelhouse):
    abi, expected = payload["abi"], payload["interpreter"]
    _require_x86_abi(abi)
    _check_file_row(expected, "python")
    actual = _file_row(python)
    patched = actual != expected
    if wheel_backend.abi3_release(abi) is not None:
        # The installer admits any trusted CPython the abi3 wheel loads into; the manifest stays as published.
        actual = _abi3_interpreter(payload, python)
        patched = False
    _require(not patched or (actual["mode"] == expected["mode"] and actual["sha256"] != expected["sha256"]
                             and _is_distro_python(python, actual["sha256"])),
             "artifact_drift: python")
    with python.open("rb") as stream:
        header = stream.read(64)
    _require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
             and header[16:18] in (b"\x02\x00", b"\x03\x00") and header[18:20] == b"\x3e\x00",
             "wrong_python_architecture")
    _require_python_abi(python, abi)

    if payload.get("dependencies_by_python") is None:
        _require(wheelhouse is not None, "provide --wheelhouse or PIP_FIND_LINKS for offline dependencies")
        _check_dependency_wheels(payload, payload["dependencies"], wheelhouse)
    return actual, patched


def _check_dependency_wheels(payload, dependencies, wheelhouse, missing=None):
    names = {payload["wheel"]["filename"]}
    for wheel in dependencies:
        name, pin = wheel["filename"], wheel["row"]
        _require(re.fullmatch(r"[A-Za-z0-9_.-]+\.whl", name) and name not in names, "invalid_wheel_inventory")
        names.add(name)
        _check_file_row(pin, name)
        path = wheelhouse / name if wheelhouse is not None else None
        if missing is not None and (path is None or not os.path.lexists(path)):
            missing.append(wheel)
            continue
        fault = f"artifact_drift: wheelhouse/{name}"
        _require(path is not None and path.is_file() and not path.is_symlink(), fault)
        _check_artifact(path, pin, fault)


def _dependency_wheelhouse(payload, python, wheelhouse, work, *, published):
    observed = _require_python_abi(python, payload["abi"])
    tag = observed["tag"].split("-", 1)[0]
    label = f"CPython 3.{tag[3:]} ({tag}, {python})"
    dependencies = (payload["dependencies"] if tag == "cp312"
                    else payload["dependencies_by_python"].get(tag))
    _require(dependencies, f"dependency_wheels_unpinned: {label}")
    missing = []
    _check_dependency_wheels(payload, dependencies, wheelhouse, missing)
    if not missing:
        return wheelhouse

    def download_source(wheel):
        name, pin = wheel["filename"], wheel["row"]
        package = name.split("-", 1)[0].lower()
        url = f"https://files.pythonhosted.org/packages/{tag}/{package[0]}/{package}/{name}"
        dest = shlex.quote(str(wheelhouse / name if wheelhouse is not None else Path(name)))
        checksum = shlex.quote(f"{pin['sha256']}  {name}")
        check = f"printf '%s\\n' {checksum} | sha256sum --check"
        if wheelhouse is not None:
            check = f"(cd {shlex.quote(str(wheelhouse))} && {check})"
        remedy = f"artifact_unavailable: {name} for {label}. Run: (umask 022; curl -fL -o {dest} {url} && {check})"
        return url, remedy

    if not published:
        _, remedy = download_source(missing[0])
        raise ValueError(remedy)

    staged = work / "dependency-wheels"
    staged.mkdir(mode=0o700)
    missing_names = {wheel["filename"] for wheel in missing}
    for wheel in dependencies:
        name, pin = wheel["filename"], wheel["row"]
        path = staged / name
        if name in missing_names:
            url, remedy = download_source(wheel)
            try:
                _fetch_asset(url, path, pin["bytes"])
            except OSError as error:
                raise ValueError(f"{remedy} ({error})") from None
        else:
            path.touch(mode=0o600, exist_ok=False)
            shutil.copyfile(wheelhouse / name, path, follow_symlinks=False)
        _check_artifact(path, pin, f"artifact_drift: wheelhouse/{name}")
        path.chmod(pin["mode"])
    return staged


def _stage_distro_release(work, release, payload, interpreter):
    # The native installer still requires an exact interpreter row. Keep the
    # original manifest intact and pin a private copy with just that row replaced.
    staged = work / "distro-release"
    staged.mkdir(mode=0o700)
    wheel = _published_wheel(payload, "x86_64")
    for name, pin in (("standpoint-install", payload["installer"]), ("standpoint-viewer", payload["helper"]),
                      (wheel, payload["wheel"]["row"])):
        _check_file_row(pin, name)
        path = staged / name
        source = release / name
        fault = f"release artifact differs: {name}"
        _check_artifact(source, pin, fault)
        shutil.copyfile(source, path, follow_symlinks=False)
        _require(not path.is_symlink(), fault)
        path.chmod(pin["mode"])
        _check_artifact(path, pin, fault)
    payload = dict(payload, interpreter=interpreter)
    data = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
    (staged / "runtime-manifest.json").write_bytes(data)
    return staged, payload, sha256(data).hexdigest()


def _bootstrap_release(args, work, python, wheelhouse):
    source = Path(__file__).resolve()
    release = args.release
    manifest_pin, installer_pin = args.manifest_sha256, args.installer_sha256
    route = "local" if release is not None else "published"
    if release is not None or args.release_tag is not None:
        if release is not None or manifest_pin is not None or installer_pin is not None:
            _require(all(pin and re.fullmatch(r"[a-f0-9]{64}", pin) for pin in (manifest_pin, installer_pin)),
                     "supply both pinned release digests")
        if args.release_tag is not None:
            release = _download_release(args.release_tag, work / "published", args.revision,
                                        manifest_pin, installer_pin)
        if release is not None:
            release = release.resolve(strict=True)
            payload = _release_manifest(release / "runtime-manifest.json", args.revision, manifest_pin, installer_pin,
                                        require_metadata=(route != "local"))
            provenance = {"route": route}
            abi = payload.get("abi")
            abi3 = isinstance(abi, dict) and wheel_backend.abi3_release(abi) is not None
            local_python, patched = None, False
            if payload.get("arch") == "x86_64" and isinstance(abi, dict) and abi.get("tag") in X86_ABIS:
                local_python, patched = _x86_release_inputs(payload, python, wheelhouse)
            elif abi3:
                local_python = _abi3_interpreter(payload, python)
                _require_python_abi(python, abi)
            # The venv copy is always mode 0755, so the pinned bytes under a private mode install
            # as the pinned interpreter, as standpoint-install reports them.
            if abi3 and dict(local_python, mode=VENV_PYTHON_MODE) != payload["interpreter"]:
                provenance.update(interpreter="abi3", local_interpreter_sha256=local_python["sha256"])
            if patched:
                provenance.update(interpreter="distro_patch", release_manifest_sha256=manifest_pin,
                                  release_interpreter_sha256=payload["interpreter"]["sha256"],
                                  local_interpreter_sha256=local_python["sha256"])
                release, payload, manifest_pin = _stage_distro_release(work, release, payload, local_python)
            return release, payload, manifest_pin, installer_pin, provenance
        source_reason = "missing_manifest"
    else:
        _require(manifest_pin is None and installer_pin is None, "artifact pins require --release or --release-tag")
        source_reason = "requested_source"

    revision = wheel_backend.git("rev-parse", "HEAD").decode().strip()
    _require(revision == args.revision, "checkout revision differs from --revision")
    _require(not wheel_backend.git("status", "--porcelain", "--untracked-files=all"),
             "source build requires a clean checkout")
    release = work / "release"
    _require(wheelhouse is not None, "provide --wheelhouse or PIP_FIND_LINKS for offline dependencies")
    pins = json.loads(subprocess.check_output(
        [python, "-IB", source, "--out", release, "--wheelhouse", wheelhouse]))
    manifest_pin, installer_pin = (pins[key] for key in ("manifest_sha256", "installer_sha256"))
    _require(all(pin and re.fullmatch(r"[a-f0-9]{64}", pin) for pin in (manifest_pin, installer_pin)),
             "source build did not return valid artifact pins")
    payload = _release_manifest(release / "runtime-manifest.json", args.revision, manifest_pin, installer_pin)
    return release, payload, manifest_pin, installer_pin, {"route": "source", "reason": source_reason}


class _NativeRefusal(subprocess.SubprocessError):
    def __init__(self, returncode):
        self.returncode = returncode if returncode > 0 else 128 - returncode


def _native_reply(argv, **kwargs):
    try:
        return json.loads(subprocess.check_output(argv, **kwargs))
    except subprocess.CalledProcessError as error:
        # Native stderr is inherited, so its refusal is already visible to the caller.
        raise _NativeRefusal(error.returncode) from None


def _bootstrap(args):
    _require(re.fullmatch(r"[a-f0-9]{40}", args.revision), "expected a full Git revision")
    prefix = _bootstrap_prefix(args.prefix)
    wheelhouse = args.wheelhouse.resolve(strict=True) if args.wheelhouse is not None else None
    _require(wheelhouse is None or wheelhouse.is_dir(), "offline wheelhouse must be a directory")
    python = args.python.resolve(strict=True)
    source = Path(__file__).resolve()
    shell = source.with_name("install.sh")
    with TemporaryDirectory(prefix="sp-setup-", dir="/tmp") as directory:
        work = Path(directory)
        release, payload, manifest_pin, installer_pin, provenance = _bootstrap_release(args, work, python, wheelhouse)
        index = release / "runtime-manifest.json"

        env = dict(PATH=os.defpath, LANG="C.UTF-8", **_private_env(work))
        env["STANDPOINT_RUNS"] = str(work / "runs")
        installer = release / "standpoint-install"
        _check_artifact(installer, payload["installer"], "artifact_drift: installer")
        native = [shell, "native", "--installer", installer,
                  "--installer-sha256", installer_pin, "--"]
        pinned = ["--prefix", prefix, "--manifest", index, "--manifest-sha256", manifest_pin]

        def verify():
            return _native_reply([*native, "verify", *pinned, "--python", python], cwd=work, env=env, timeout=120)

        if not os.path.lexists(prefix / "current"):
            if payload.get("dependencies_by_python") is not None:
                wheelhouse = _dependency_wheelhouse(payload, python, wheelhouse, work,
                                                    published=provenance["route"] == "published")
            _require(wheelhouse is not None, "provide --wheelhouse or PIP_FIND_LINKS for offline dependencies")
            installed = _native_reply([*native, "install", *pinned, "--python", python, "--wheelhouse", wheelhouse],
                                      cwd=work, env=env, timeout=300)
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
        probe_root = Path(mkdtemp(prefix="sp-mcp-", dir="/tmp"))
        try:
            probe_env = _private_env(probe_root)
            server, effect, cleanup = _smoke(launcher, work, probe_root / "runs",
                                             dict(PATH=os.defpath, LANG="C.UTF-8", **probe_env), args.revision)
            _require(verify() == installed, "active generation changed during bootstrap")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            print(f"bootstrap probe state: {probe_root}", file=sys.stderr)
            raise
        shutil.rmtree(probe_root)

        client_root = Path(mkdtemp(prefix=".sp-mcp-", dir=prefix.parent))
        try:
            client = {"command": str(launcher), "args": ["mcp", "--runs", str(client_root / "runs")],
                      "env": _private_env(client_root)}
        except OSError:
            shutil.rmtree(client_root)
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
    except _NativeRefusal as error:
        parser.exit(error.returncode)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"standpoint bootstrap: {error}\n")
    print(json.dumps(receipt, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    parser.add_argument("--python", type=Path)
    parser.add_argument("--symbols", action="store_true", help="produce optional release symbol archives and checksums")
    args = parser.parse_args()
    if args.python is not None:
        python = args.python.absolute()
        options = ["--symbols"] if args.symbols else []
        os.execv(python, [python, "-IB", Path(__file__).resolve(), "--out", args.out,
                          "--wheelhouse", args.wheelhouse, *options])
    args.out.mkdir(mode=0o700)
    os.environ["CARGO_NET_OFFLINE"] = "true"
    arch = os.uname().machine
    if arch in {"aarch64", "x86_64"}:
        _remap_release_paths()
    # Keep the new source-only workflow admissible in the native release build.
    workflow = ".github/workflows/release-x86_64.yml"
    if (wheel_backend.ROOT / workflow).is_file():
        wheel_backend.SOURCE_ONLY.add(workflow)
    artifacts = {}
    wheel = args.out / wheel_backend.build_wheel(args.out, _artifacts=artifacts)
    wheel.chmod(0o600)
    (revision, built), = artifacts.items()
    installer, helper = (args.out / name for name in ("standpoint-install", "standpoint-viewer"))
    for path in (installer, helper):
        shutil.copyfile(built[path.name], path)
        path.chmod(0o755)
    result = manifest(args.out, wheel, installer, helper, args.wheelhouse, revision)
    if args.symbols:
        _write_symbol_assets(args.out, revision, built)
        sums = _X86_SUMS if arch == "x86_64" else "SHA256SUMS"
        _write_release_sums(args.out, sums,
                            (wheel.name, installer.name, helper.name, result.name, *_symbol_asset_names(arch)))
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
        except (BadZipFile, KeyError, OSError, TypeError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
            detail = str(error) if type(error) is ValueError else type(error).__name__
            promotion.exit(1, f"promotion blocked ({detail})\n")
    else:
        main()
