"""Build the native release and write its pinned runtime manifest."""

import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory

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
    main()
