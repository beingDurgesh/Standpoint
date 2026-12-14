#!/usr/bin/env python3
"""Scan local run artifacts. Emit one JSON line per relative path and pattern.

Dependency directories excluded relative to the scan root are vendor, s/vendor
(the staged checkout), and cache, index and src under c/registry (the smoke's
Cargo home) or .cargo/registry. The same paths are excluded in immediate smoke
run directories named sp-XXXXXXXX that contain smoke.log. All other paths use
the full pattern set.
"""

import argparse
from collections import Counter
import json
import math
import os
from pathlib import PurePosixPath
import re
import stat
import sys


DEPENDENCY_DIRECTORIES = {"vendor", "s/vendor"} | {
    f"{cargo_home}/registry/{category}"
    for cargo_home in ("c", ".cargo")
    for category in ("cache", "index", "src")
}
SMOKE_RUN_DIRECTORY = re.compile(r"sp-[a-z0-9_]{8}")
PROFILE_STORES = {"Cookies", "Login Data", "Web Data", "Local State", "Login Data For Account"}
PROFILE_STORES |= {name + suffix for name in PROFILE_STORES for suffix in ("-wal", "-shm", "-journal")}
PATTERNS = {
    "pem_private_key": re.compile(rb"-----BEGIN (?:[A-Z0-9]+ ){0,5}PRIVATE KEY-----"),
    "bearer_token": re.compile(rb"\bbearer[ \t]{1,16}[A-Za-z0-9._~+/-]{12,}", re.I),
    "oauth_token": re.compile(
        rb"(?:\b(?:access|refresh|oauth|id)[_-]?token[\"']?[ \t]{0,16}[:=][ \t]{0,16}[\"']?"
        rb"[A-Za-z0-9._~+/-]{16,}|\bya29\.[A-Za-z0-9_-]{16,}|"
        rb"\beyJ[A-Za-z0-9_-]{5,256}\.eyJ[A-Za-z0-9_-]{5,256}\.[A-Za-z0-9_-]{12,})", re.I,
    ),
    "provider_token": re.compile(
        rb"\b(?:(?:gh[pousr]_|github_pat_|xox[baprs]-|sk-(?:proj-|ant-)?)[A-Za-z0-9_-]{16,}"
        rb"|(?:AKIA|ASIA)[A-Z0-9]{16}\b)"
    ),
    "high_entropy_assignment": re.compile(
        rb"\b(?:[\w-]{1,48}[_-])?(?:api[_-]?key|token|password|passwd|(?:client[_-]?)?secret|"
        rb"private[_-]?key|key|credential)[\"']?[ \t]{0,16}[:=][ \t]{0,16}"
        # A bare function call can begin with a long, high-entropy identifier.
        rb"(?![A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\()[\"']?([A-Za-z0-9._~+/-]{24,256})", re.I,
    ),
}
LABELS = PATTERNS.keys() | {"profile_store"}
CHUNK_SIZE = 64 * 1024
OVERLAP = 1024


def high_entropy(value):
    size = len(value)
    return -sum((count / size) * math.log2(count / size) for count in Counter(value).values()) >= 3.5


def content_patterns(stream):
    found = set()
    tail = b""
    while chunk := stream.read(CHUNK_SIZE):
        data = tail + chunk
        for label in PATTERNS.keys() - found:
            matches = PATTERNS[label].finditer(data)
            if label == "high_entropy_assignment":
                matched = any(high_entropy(match[1]) for match in matches)
            else:
                matched = next(matches, None) is not None
            if matched:
                found.add(label)
        if found == PATTERNS.keys():
            break
        tail = data[-OVERLAP:]
    return found


def read_allowlist(path):
    with open(path, encoding="utf-8") as stream:
        rows = json.load(stream)
    if not isinstance(rows, dict):
        raise ValueError("allowlist must map relative paths to pattern names")
    for name, patterns in rows.items():
        relative = PurePosixPath(name)
        if (relative.is_absolute() or ".." in relative.parts or relative.as_posix() != name or name == "."
                or not isinstance(patterns, list) or not patterns
                or any(not isinstance(pattern, str) or pattern not in LABELS for pattern in patterns)):
            raise ValueError("invalid allowlist entry")
    return {name: set(patterns) for name, patterns in rows.items()}


def report(path, pattern, stream):
    print(json.dumps({"path": path, "pattern": pattern}), file=stream)


def file_patterns(directory, name):
    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode):
        return {"profile_store"} if name in PROFILE_STORES and stat.S_ISLNK(before.st_mode) else set()
    if name in PROFILE_STORES:
        return {"profile_store"}
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        after = os.fstat(stream.fileno())
        if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
            raise OSError("file changed during scan")
        return content_patterns(stream)


def scan(root, allowlist):
    status = 0
    root = os.path.abspath(root)

    def scan_error(path):
        nonlocal status
        status = 2
        report(path, "scan_error", sys.stderr)

    def walk_error(error):
        scan_error(os.path.normpath(error.filename) if error.filename else ".")

    def scan_entries(root_fd):
        nonlocal status
        smoke_runs = set()
        for parent, directories, files, directory in os.fwalk(".", dir_fd=root_fd, onerror=walk_error):
            first, _, remainder = os.path.normpath(parent).partition(os.sep)
            if not remainder and SMOKE_RUN_DIRECTORY.fullmatch(first) and "smoke.log" in files:
                smoke_runs.add(first)
            dependency_parent = remainder if first in smoke_runs else parent
            directories[:] = sorted(
                name for name in directories
                if os.path.normpath(os.path.join(dependency_parent, name)) not in DEPENDENCY_DIRECTORIES
            )
            for name in sorted(files):
                relative = os.path.normpath(os.path.join(parent, name))
                try:
                    patterns = file_patterns(directory, name) - allowlist.get(relative, set())
                except OSError:
                    scan_error(relative)
                    continue
                for pattern in sorted(patterns):
                    report(relative, pattern, sys.stdout)
                    status = max(status, 1)

    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            scan_entries(root_fd)
        finally:
            os.close(root_fd)
    except (OSError, RecursionError):
        scan_error(".")
    return status


def main():
    parser = argparse.ArgumentParser(description=" ".join(__doc__.split()))
    parser.add_argument("root", help="directory of run artifacts to scan")
    parser.add_argument("--allowlist", help="JSON mapping exact relative fixture paths to allowed pattern names")
    args = parser.parse_args()
    try:
        allowlist = read_allowlist(args.allowlist) if args.allowlist else {}
    except (OSError, ValueError):
        report(args.allowlist, "allowlist_error", sys.stderr)
        return 2
    return scan(args.root, allowlist)


if __name__ == "__main__":
    raise SystemExit(main())
