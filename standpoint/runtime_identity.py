"""Verify the Python extension and resident used for native control."""

from base64 import urlsafe_b64encode
import csv
from dataclasses import dataclass
from hashlib import file_digest
import importlib
from importlib.machinery import ExtensionFileLoader
from importlib.util import find_spec
import inspect
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import sysconfig
import types

from contracts.wire import WireError
from tools.check_pins import contained_file, digest, read_json


_MODULE = "standpoint._native"
_HOST = "bin/standpoint-host"
RUNTIME_MANIFEST = "runtime/runtime-manifest.json"
# Stable-ABI releases ship one ``_native.abi3.so`` for every CPython from their minimum on.
_ABI3_SUFFIX = ".abi3.so"
_ABI3_MINIMUM = (3, 12)
_ABI = {
    "Client": ("verify_peer", "open_fixture", "open_program", "proposal"),
    "Session": ("capture", "status", "program_window", "elements", "storage", "close_owned", "close"),
    "Frame": ("describe", "encode_png", "ocr", "__buffer__"),
}
_ABI_FIELDS = {"Session": ("id", "metadata"), "Frame": ("metadata",)}


class NativeRuntimeError(WireError):
    """The selected native artifacts or their runtime origin differ."""

    def __init__(self, reason=None, *, code=None):
        super().__init__(code or reason)
        if code is not None:
            self.code = code


def _require(condition, reason, *, code=None):
    if not condition:
        raise NativeRuntimeError(reason, code=code)


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True)
class NativeArtifact:
    path: Path
    sha256: str
    info: os.stat_result

    def check_current(self):
        _require(_signature(self.path.lstat()) == _signature(self.info),
                 f"native artifact changed: {self.path.name}")

    def check_running(self, pid):
        running = Path("/proc") / str(pid) / "exe"
        _require(_signature(running.stat()) == _signature(self.info),
                 "running standpoint-host differs from the selected artifact")


@dataclass(frozen=True)
class NativeRuntime:
    module: object
    extension: dict
    host: NativeArtifact


def _artifact(path):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode), f"native artifact is not a regular file: {path.name}")
        artifact = NativeArtifact(path, file_digest(stream, "sha256").hexdigest(), info)
        _require(_signature(os.fstat(stream.fileno())) == _signature(info),
                 f"native artifact changed: {path.name}")
        artifact.check_current()
        return artifact


def _record(root):
    records = list(root.glob("standpoint-*.dist-info/RECORD"))
    _require(len(records) == 1, "installed Standpoint RECORD unavailable or ambiguous")
    path = contained_file(root, records[0].relative_to(root).as_posix())
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.reader(stream, strict=True))


def _check_record(root, record, artifact, kind, *, code=None):
    relative = os.path.relpath(artifact.path, root)
    entries = [row for row in record if row and os.path.normpath(root / row[0]) == str(artifact.path)]
    seal = urlsafe_b64encode(bytes.fromhex(artifact.sha256)).decode("ascii").rstrip("=")
    _require(entries == [[relative, "sha256=" + seal, str(artifact.info.st_size)]],
             f"installed native {kind} RECORD differs", code=code)


def _check_selected(artifact, expected, kind, *, code=None):
    # Pip applies the installer's umask when it writes a wheel member.
    _require(expected.get("sha256") == artifact.sha256 and type(expected.get("bytes")) is int
             and expected["bytes"] == artifact.info.st_size,
             f"native {kind} differs from selected release", code=code)


def _extension_path(root=None):
    suffix = sysconfig.get_config_var("EXT_SUFFIX")
    _require(isinstance(suffix, str) and suffix.startswith(".") and "/" not in suffix,
             "native extension suffix unavailable")
    if root is not None and not sys.abiflags:
        # The import system's order: this CPython's own extension first, then the stable ABI.
        for candidate in (suffix, _ABI3_SUFFIX):
            if os.path.lexists(root / "standpoint" / ("_native" + candidate)):
                return "standpoint/_native" + candidate
    return "standpoint/_native" + suffix


def _abi3_release(abi):
    """Whether this CPython loads the stable-ABI release ``abi`` (``cp3XY-abi3-<platform>``).

    A stable-ABI row is refused unless it targets this host's Linux platform with a wheel
    minimum of at least 3.12 that this CPython, without ABI flags, meets.
    """
    match = re.fullmatch(r"cp3([0-9]{1,3})-abi3-([A-Za-z0-9_]+)", str(abi.get("tag")))
    if match is None or abi.get("soabi") != "abi3" or abi.get("ext_suffix") != _ABI3_SUFFIX:
        return False
    minimum = (3, int(match.group(1)))
    platform = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    _require(sys.implementation.name == "cpython" and sys.platform == "linux" and not sys.abiflags
             and minimum >= _ABI3_MINIMUM and sys.version_info[:2] >= minimum
             and platform.startswith("linux_") and match.group(2) == platform,
             "selected native release layout or ABI differs")
    return True


def _readable_field(cls, field):
    raw = inspect.getattr_static(cls, field, None)
    if type(raw) in (types.GetSetDescriptorType, types.MemberDescriptorType):
        return raw.__objclass__ in cls.__mro__
    return type(raw) is property and callable(raw.fget)


def _extension(root, relative, record, expected_revision=None, expected_extension=None):
    artifact = _artifact(contained_file(root, relative))
    spec = find_spec(_MODULE)
    _require(spec is not None and spec.origin == str(artifact.path)
             and isinstance(spec.loader, ExtensionFileLoader), "foreign native extension origin or loader")
    if record is not None:
        _check_record(root, record, artifact, "extension")
    if expected_extension is not None:
        _check_selected(artifact, expected_extension, "extension")
    native = importlib.import_module(_MODULE)
    artifact.check_current()
    loaded = getattr(native, "__spec__", None)
    _require(getattr(native, "__file__", None) == str(artifact.path)
             and loaded is not None and loaded.name == _MODULE and loaded.origin == str(artifact.path)
             and isinstance(loaded.loader, ExtensionFileLoader), "foreign loaded native extension")
    revision = getattr(native, "BUILD_REVISION", None)
    _require(digest(revision, 40), "native extension build revision is malformed")
    _require(expected_revision is None or revision == expected_revision, "native extension build revision differs")
    error = getattr(native, "HostError", None)
    _require(isinstance(error, type) and issubclass(error, ValueError), "native extension HostError ABI differs")
    for name, methods in _ABI.items():
        cls = getattr(native, name, None)
        _require(isinstance(cls, type)
                 and all(callable(getattr(cls, method, None)) for method in methods)
                 and all(_readable_field(cls, field) for field in _ABI_FIELDS.get(name, ())),
                 f"native extension {name} ABI differs")
    return native, {"path": relative, "sha256": artifact.sha256, "revision": revision,
                    "soabi": sysconfig.get_config_var("SOABI")}


def checkout_revision(root):
    try:
        checkout, revision = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel", "HEAD"], cwd=root, text=True, timeout=5,
            stderr=subprocess.PIPE,
        ).splitlines()
        checkout = Path(checkout).resolve(strict=True)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        raise NativeRuntimeError("Standpoint checkout revision unavailable") from exc
    _require(checkout == root, "foreign Standpoint checkout")
    _require(digest(revision, 40), "Standpoint checkout revision unavailable or invalid")
    return revision


def check_native_runtime(root):
    """Check the extension's origin, seal and direct ABI without loading a planner."""
    try:
        root = Path(root).resolve(strict=True)
        if (root / ".git").exists():
            return _extension(root, _extension_path(root), None, checkout_revision(root))
        return _extension(root, _extension_path(root), _record(root))
    except NativeRuntimeError:
        raise
    except (ImportError, OSError, RuntimeError, TypeError, ValueError, csv.Error) as exc:
        raise NativeRuntimeError(f"native extension unavailable: {exc}") from exc


def _release_row(release, path):
    rows = [member["row"] for member in release["files"] if member["path"] == path]
    _require(len(rows) == 1 and isinstance(rows[0], dict), f"selected native release row unavailable: {path}")
    return rows[0]


def _selected_native_rows(app, root, release, extension):
    if release is None:
        try:
            path = app.parent / RUNTIME_MANIFEST
            path.lstat()
        except FileNotFoundError as exc:
            raise NativeRuntimeError(code="missing_runtime_manifest") from exc
        except OSError as exc:
            raise NativeRuntimeError(code="invalid_runtime_manifest") from exc
    try:
        if release is None:
            release = read_json(contained_file(app.parent, RUNTIME_MANIFEST))
        revision = release["revision"]
        abi = release["abi"]
        _require(release["schema"] == "standpoint.native-release/v1" and digest(revision, 40),
                 "selected native release revision unavailable or malformed")
        platlib = Path(abi["platlib"])
        _require(not platlib.is_absolute() and ".." not in platlib.parts and bool(platlib.parts),
                 "selected native release layout or ABI differs")
        if _abi3_release(abi):
            # standpoint-install placed the release's members in this CPython's venv platlib.
            local = sysconfig.get_path("platlib", scheme="venv", vars={"base": "", "platbase": ""}).lstrip("/")
            _require(root.is_relative_to(app) and (app / local).resolve(strict=True) == root
                     and extension == "standpoint/_native" + _ABI3_SUFFIX,
                     "selected native release layout or ABI differs")
        else:
            _require(root.is_relative_to(app) and (app / platlib).resolve(strict=True) == root
                     and abi["ext_suffix"] == sysconfig.get_config_var("EXT_SUFFIX")
                     and abi["soabi"] == sysconfig.get_config_var("SOABI"),
                     "selected native release layout or ABI differs")
        return revision, _release_row(release, _HOST), _release_row(release, (platlib / extension).as_posix())
    except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
        raise NativeRuntimeError(code="invalid_runtime_manifest") from exc


def admit_native_runtime(root, host_path, *, selected_release=None):
    """Join the installer-selected release, installed RECORD and executable artifacts.

    A wheel installation can supply its independently selected native release manifest.
    Native installations keep that manifest beside the app in the selected generation.
    """
    try:
        root = Path(root).resolve(strict=True)
        host_path = Path(host_path)
        app = host_path.parent.parent.resolve(strict=True)
        _require(host_path.name == Path(_HOST).name and host_path.parent.name == "bin",
                 "foreign standpoint-host installation path")
        relative = _extension_path(root)
        revision, host_row, extension_row = _selected_native_rows(app, root, selected_release, relative)
        record = _record(root)
        host = _artifact(contained_file(app, _HOST))
        _require(host.info.st_mode & 0o111, "selected standpoint-host is not executable")
        _check_record(root, record, host, "host", code="host_record_mismatch")
        _check_selected(host, host_row, "host", code="host_manifest_mismatch")
        module, extension = _extension(root, relative, record, revision, extension_row)
        return NativeRuntime(module, extension, host)
    except NativeRuntimeError:
        raise
    except (ImportError, OSError, RuntimeError, TypeError, ValueError, KeyError, csv.Error) as exc:
        raise NativeRuntimeError("selected native runtime unavailable") from exc
