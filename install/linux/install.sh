#!/bin/sh
set -eu
if [ "${1-}" = bootstrap ]; then
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
    exec /usr/bin/python3 -IB "$script_dir/release.py" "$@"
fi
if [ "${1-}" = native ]; then
    shift
    if [ "$#" -lt 6 ] || [ "$1" != --installer ] || [ "$3" != --installer-sha256 ] || [ "$5" != -- ]; then
        echo 'usage: install.sh native --installer PATH --installer-sha256 SHA256 -- install|verify|uninstall ...' >&2
        exit 2
    fi
    exec /usr/bin/python3 -IBS -c '
import fcntl
import hashlib
import os
import re
import stat
import sys

try:
    source, pin = sys.argv[2], sys.argv[4]
    if not os.path.isabs(source) or not re.fullmatch(r"[a-f0-9]{64}", pin):
        raise ValueError("invalid bootstrap path or digest")
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        mode = info.st_mode
        if not stat.S_ISREG(mode) or mode & 0o7000 or not mode & 0o111:
            raise ValueError("installer must be a regular executable")
        left = info.st_size
        if not 64 <= left <= 64 << 20:
            raise ValueError("bootstrap size out of bounds")
        fd = os.memfd_create("standpoint-install", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        with os.fdopen(os.dup(fd), "wb") as copy:
            while left:
                chunk = src.read(min(left, 1 << 20))
                if not chunk:
                    raise ValueError("bootstrap shortened during copy")
                copy.write(chunk)
                left -= len(chunk)
            if src.read(1):
                raise ValueError("bootstrap grew during copy")
    os.fchmod(fd, 0o500)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    with os.fdopen(os.dup(fd), "rb") as copy:
        copy.seek(0)
        if hashlib.file_digest(copy, "sha256").hexdigest() != pin:
            raise ValueError("bootstrap digest mismatch")
    header = os.pread(fd, 64, 0)
    machine = {"aarch64": 183, "x86_64": 62}.get(os.uname().machine)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or int.from_bytes(header[16:18], "little") not in (2, 3)
            or int.from_bytes(header[18:20], "little") != machine
            or not any(header[24:32])):
        raise ValueError("bootstrap ELF architecture or role mismatch")
    os.execve(fd, [source, *sys.argv[6:]], os.environ)
except (OSError, ValueError) as error:
    sys.exit(f"standpoint installer: {error}")
' "$@"
fi
echo 'usage: install.sh bootstrap --revision REV --prefix DIR --json [--python PATH] [--wheelhouse DIR]' >&2
echo '       [--release DIR | --release-tag TAG] [--manifest-sha256 SHA256 --installer-sha256 SHA256]' >&2
echo 'usage: install.sh native --installer PATH --installer-sha256 SHA256 -- install|verify|uninstall ...' >&2
exit 2
